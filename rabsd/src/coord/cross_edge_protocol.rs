//! Remote multi-host `rabs-edge <-> rabs-coord` cross-edge singleflight and
//! fencing protocol (bead `rabs-root-4pidu.8.3`; plan §1, §4, §10.8, §156 / M6).
//!
//! Composes the previously unwired M6 building blocks over real mutual-TLS
//! ATP sessions while preserving combined single-host [`CoordLive`] mode as a
//! deployment option:
//!
//! 1. **Fleet-wide cross-edge singleflight & overload isolation**
//!    ([`rabs_scheduler::cross_edge_registry::ShardedCoordinatorRegistry`],
//!    `refuse_local_actor_claim`, and [`ActionActor`]): independent remote edges
//!    submitting identical `ActionKey` demands collapse onto **one** primary
//!    worker execution lineage, and every joined edge receives verified
//!    byte-identical CAS artifacts.
//! 2. **Edge boot/incarnation/handoff fencing**
//!    ([`rabs_protocol::edge_fence::EdgeOwnership`], [`HandoffToken`],
//!    [`EdgeIncarnationFenceRecord`], backed by durable SQLite
//!    `RabsMetadataStore::{advance_edge_fence, begin_edge_handoff,
//!    resolve_edge_handoff}`): an edge identity is bound to its SPKI-pinned
//!    mTLS key; during an explicit bounded handoff window the successor cannot
//!    exercise rights until BOTH frontiers report and the predecessor is
//!    fenced; fenced predecessors fail closed even across coordinator restarts.
//! 3. **Authenticated worker control sessions & coordinator-only commit**
//!    ([`rabs_protocol::worker_session::CoordinatorSession`],
//!    [`WorkerFrame`], [`CoordinatorFrame`], and
//!    [`CoordLive::{admit_worker_session, admit_attempt_lease, commit_offer}`]):
//!    every incoming worker frame passes `CoordinatorSession::admit_frame`
//!    (structurally enforcing R50: any worker attempting
//!    `CoordinatorFrame::Commit` is refused with `ForbiddenByRole`).
//! 4. **Reference-counted per-subscriber cancellation & coordinator-restart
//!    term fencing**: cancelling one edge detaches only that subscriber so
//!    shared in-flight attempts finish for remaining edges; cancelling the last
//!    subscriber durably tombstones the active generation and sends
//!    `CoordinatorFrame::Cancel` to drain the worker; restarting the
//!    coordinator advances durable `CoordinatorAuthority.term`, closes prior
//!    active generations, rejects stale worker offers with typed
//!    `CommitRefusal::StaleAuthority`, and fences stale edges with typed
//!    pre-commit fail-open vs post-commit fail-closed posture.

use crate::coord::action_actor::{
    ActionActor, AttemptPurpose, CancelReceipt, JoinRequest, OpenGenerationReceipt,
    PreparedCandidateOffer, RegisterAttempt, RegisterAttemptReceipt, ResultAttestation,
    SubscriptionRequirements,
};
use crate::coord::live::{CommitRefusal, CoordLive};
use crate::janitor::store::LiveCas;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use asupersync::net::TcpStream;
use asupersync::tls::TlsAcceptor;
use rabs_action::state_machines::AttemptState;
use rabs_asupersync::worker_transport::{
    ATP_WIRE_VERSION, AuthenticatedPeer, MAX_JSON_RECORD, TlsFiles, accept_edge_peer, accept_peer,
    connect_coordinator_peer, connect_peer,
};
use rabs_cas::blob_store::{
    DecodedObject, DurabilityPolicy, PutLimits, put_if_absent, read_verified_object,
};
use rabs_cas::digest_set::{ATP_OBJECT_CONTENT_DOMAIN, DigestRequest, digest_set};
use rabs_cas::manifest_codec::{decode_manifest_v1, encode_manifest_v1};
use rabs_cas::metadata_store::{ActionEntryRow, RabsMetadataStore, digest_key};
use rabs_cas::publication::{OfferPreparedActionResult, PublicationOutcome, authority_digest};
use rabs_key::action_key::compute_action_key;
use rabs_key::logical_output_map::{bundle_root_bytes, compute_bundle_root};
use rabs_key::typed_digest::{
    DOMAIN_ACTION_KEY, DOMAIN_DESCRIPTOR, compute as compute_typed_digest,
};
use rabs_protocol::authority::{ClusterId, CoordinatorAuthority, CoordinatorIncarnationId};
use rabs_protocol::authority_matrix::IsolationProfile;
use rabs_protocol::capability_tokens::{CapabilityKind, mint as mint_capability};
use rabs_protocol::descriptor::{ActionClass, ActionDescriptor, SubscriberKind};
use rabs_protocol::durable_ids::{BuildOperationId, DurableWireIdentity};
use rabs_protocol::edge_fence::{
    EdgeIncarnationFenceRecord, EdgeOwnership, FenceError, HandoffToken,
};
use rabs_protocol::envelope::{DEFAULT_LIMITS, PrivacyClass, RabsEnvelope};
use rabs_protocol::generation::{
    ActionGeneration, ActionGenerationId, AttemptAuthority, AttemptId, ExecutionLeaseId,
    LeaseRenewalSeq, WorkerBootGeneration, WorkerIncarnationId,
};
use rabs_protocol::identity_store::{IdentityStore, TransportIdentity, TrustScope};
use rabs_protocol::raw_bytes::{RawBytes, encode_hex};
use rabs_protocol::result_identity::{
    AttemptEvidenceBundle, CanonicalActionResultManifest, DigestAlgorithm, LogicalOutput, ObjectId,
    OutputRole, ResultKind, TypedDigest,
};
use rabs_protocol::version_negotiation::{VersionHello, VersionRange};
use rabs_protocol::wire_time::PeerId;
use rabs_protocol::worker_fence::WorkerSessionOffer;
use rabs_protocol::worker_session::{
    CoordinatorFrame, CoordinatorSession, SessionPolicy, SessionRefusal, WorkerFrame,
    WorkerHelloClaims,
};
use rabs_scheduler::cross_edge_registry::{
    CoordinatorOperationKind, DemandOutcome, LocalClaimRefusal, OverloadDisposition,
    ShardedCoordinatorConfig, ShardedCoordinatorRegistry,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};

/// Protocol version banner for the M6 cross-edge singleflight & fencing wire.
pub const CROSS_EDGE_PROTOCOL_VERSION: u32 = 1;
/// Application version negotiated with authenticated worker sessions.
pub const WORKER_SESSION_APP_VERSION: u32 = 1;
/// Default worker execution lease TTL in milliseconds.
pub const DEFAULT_WORKER_LEASE_TTL_MS: u64 = 60_000;
/// Maximum logical artifact size returned inline in cross-edge delivery frames.
pub const MAX_INLINE_ARTIFACT_BYTES: u64 = 4 << 20;
/// Encoding tag used when persisting deterministic artifact bundle roots.
const BUNDLE_ROOT_ENCODING: &str = "rabs-bundle-root-v1";
/// Maximum total buffered bytes read on a single JSON-over-ATP record.
const MAX_LINE_BYTES: usize = MAX_JSON_RECORD;

/// Whether a subscribing edge has already crossed its wrapper exposure
/// frontier (plan §10 / §62: pre-commit failures may fail open safely;
/// post-commit exposure MUST fail closed without local re-execution).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExposurePhase {
    /// No artifact or metadata has been exposed to the wrapper/compiler yet.
    PreCommit,
    /// Metadata or partial outputs were already exposed across the frontier.
    PostCommitExposed,
}

impl ExposurePhase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreCommit => "pre-commit",
            Self::PostCommitExposed => "post-commit-exposed",
        }
    }

    fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw {
            None | Some("pre-commit") => Ok(Self::PreCommit),
            Some("post-commit-exposed") => Ok(Self::PostCommitExposed),
            Some(other) => Err(format!("invalid exposure phase {other:?}")),
        }
    }
}

/// Deterministic failure-handling posture for an edge whose coordinator
/// session is fenced or lost mid-flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryFailurePosture {
    /// Safe to fail open (local fallback or fresh submission under new term).
    FailOpenLocalFallback,
    /// Wrapper already observed partial/metadata state: local rerun forbidden.
    FailClosedNoRerun,
}

impl DeliveryFailurePosture {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FailOpenLocalFallback => "fail-open-local-fallback",
            Self::FailClosedNoRerun => "fail-closed-no-rerun",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "fail-open-local-fallback" => Ok(Self::FailOpenLocalFallback),
            "fail-closed-no-rerun" => Ok(Self::FailClosedNoRerun),
            other => Err(format!("invalid delivery posture {other:?}")),
        }
    }
}

/// Deterministic delivery failure posture law: pre-commit may fail open,
/// post-commit exposure MUST fail closed.
#[must_use]
pub const fn delivery_failure_posture(phase: ExposurePhase) -> DeliveryFailurePosture {
    match phase {
        ExposurePhase::PreCommit => DeliveryFailurePosture::FailOpenLocalFallback,
        ExposurePhase::PostCommitExposed => DeliveryFailurePosture::FailClosedNoRerun,
    }
}

/// Typed errors across the M6 cross-edge coordinator/edge/worker protocol.
#[derive(Debug)]
pub enum CrossEdgeError {
    Transport(io::Error),
    Protocol(String),
    EdgeFenced {
        code: String,
        detail: String,
    },
    StaleCoordinatorTerm {
        expected_term: u64,
        active_term: u64,
        exposure: ExposurePhase,
        posture: DeliveryFailurePosture,
    },
    WorkerSessionRefused(String),
    CommitRefused {
        code: String,
        offered_term: Option<u64>,
        active_term: Option<u64>,
        detail: String,
    },
    LocalActorClaimRefused {
        action_key_hex: String,
    },
    Overload {
        disposition: String,
        detail: String,
    },
    SubscriberCancelled,
    ActionFailed(String),
}

impl fmt::Display for CrossEdgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(err) => write!(f, "cross-edge transport error: {err}"),
            Self::Protocol(msg) => write!(f, "cross-edge protocol error: {msg}"),
            Self::EdgeFenced { code, detail } => write!(f, "edge fenced ({code}): {detail}"),
            Self::StaleCoordinatorTerm {
                expected_term,
                active_term,
                exposure,
                posture,
            } => write!(
                f,
                "stale coordinator term (expected={expected_term}, active={active_term}, exposure={}, posture={})",
                exposure.as_str(),
                posture.as_str()
            ),
            Self::WorkerSessionRefused(msg) => write!(f, "worker session refused: {msg}"),
            Self::CommitRefused {
                code,
                offered_term,
                active_term,
                detail,
            } => write!(
                f,
                "coordinator commit refused ({code}, offered={offered_term:?}, active={active_term:?}): {detail}"
            ),
            Self::LocalActorClaimRefused { action_key_hex } => write!(
                f,
                "local authoritative actor claim refused for coordinator-owned key {action_key_hex}"
            ),
            Self::Overload {
                disposition,
                detail,
            } => write!(f, "coordinator overload ({disposition}): {detail}"),
            Self::SubscriberCancelled => write!(f, "subscriber cancelled"),
            Self::ActionFailed(msg) => write!(f, "action failed: {msg}"),
        }
    }
}

impl std::error::Error for CrossEdgeError {}

impl From<io::Error> for CrossEdgeError {
    fn from(err: io::Error) -> Self {
        Self::Transport(err)
    }
}

/// Verified artifact output committed in CAS and delivered to every joined edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedArtifact {
    pub virtual_path: String,
    pub content_digest_hex: String,
    pub bytes: Vec<u8>,
}

/// Complete committed result delivered to every edge subscriber converged on an
/// action key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedActionResult {
    pub action_key_hex: String,
    pub manifest_digest_hex: String,
    pub coordinator_term: u64,
    pub executed_by_worker: String,
    pub attempt_id: u128,
    pub from_cache: bool,
    pub outputs: Vec<VerifiedArtifact>,
}

/// Outcome of an edge `submit-action` RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeSubmissionOutcome {
    pub action_key_hex: String,
    pub operation_id: u128,
    pub actor_created: bool,
    pub prior_joins: u64,
    pub coordinator_term: u64,
    pub result: Option<CommittedActionResult>,
}

/// Outcome of an edge `cancel-subscriber` RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeCancelOutcome {
    pub receipt: String,
    pub worker_cancelled: bool,
    pub remaining_subscribers: usize,
}

/// Live coordinator telemetry snapshot returned to authenticated edges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordinatorStatsSnapshot {
    pub cluster_id: String,
    pub coordinator_term: u64,
    pub coordinator_incarnation: u128,
    pub authority_digest_hex: String,
    pub closed_prior_generations: u64,
    pub active_actors: usize,
    pub saved_submissions: u64,
    pub total_submissions: u64,
    pub critical_control_processed: u64,
    pub connected_workers: usize,
}

/// Configuration for [`CrossEdgeCoordinator`].
#[derive(Debug, Clone)]
pub struct CrossEdgeCoordinatorConfig {
    pub cluster_id: String,
    pub allowed_edge_pins: Vec<[u8; 32]>,
    pub allowed_worker_pins: Vec<[u8; 32]>,
    pub sharded_config: ShardedCoordinatorConfig,
    pub worker_lease_ttl_ms: u64,
}

impl CrossEdgeCoordinatorConfig {
    #[must_use]
    pub fn default_with_pins(
        cluster_id: impl Into<String>,
        allowed_edge_pins: Vec<[u8; 32]>,
        allowed_worker_pins: Vec<[u8; 32]>,
    ) -> Self {
        Self {
            cluster_id: cluster_id.into(),
            allowed_edge_pins,
            allowed_worker_pins,
            sharded_config: ShardedCoordinatorConfig {
                shard_count: 16,
                max_actor_mailbox_depth: 64,
                max_serialized_writer_depth: 32,
                max_telemetry_bulk_depth: 64,
            },
            worker_lease_ttl_ms: DEFAULT_WORKER_LEASE_TTL_MS,
        }
    }
}

/// Deterministic action workload submitted by an edge.
///
/// The semantic [`ActionDescriptor`] determines the canonical `ActionKey` via
/// [`compute_action_key`]; `workload` is an opaque JSON object describing the
/// build payload executed by the selected worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossEdgeActionRequest {
    pub operation_id: u128,
    pub descriptor: ActionDescriptor,
    pub workload: Value,
    pub kind: SubscriberKind,
    pub queue_priority: u8,
    pub exposure: ExposurePhase,
    pub wait_for_completion: bool,
    pub expected_coordinator_term: Option<u64>,
}

/// Deterministic descriptor builder helper for tests and simple CLI actions.
#[must_use]
pub fn build_action_descriptor(
    action_class: ActionClass,
    invocation_tag: &str,
    input_bytes: &[u8],
    toolchain_tag: &str,
    output_paths: &[&str],
) -> ActionDescriptor {
    let mut output_hash_input = Vec::new();
    for path in output_paths {
        output_hash_input.extend_from_slice(&(path.len() as u64).to_be_bytes());
        output_hash_input.extend_from_slice(path.as_bytes());
    }
    ActionDescriptor {
        key_epoch: 1,
        projection_epoch: 1,
        action_class,
        normalized_invocation: compute_typed_digest(
            "rabs.invocation.sha256.v1",
            invocation_tag.as_bytes(),
        ),
        virtual_working_directory: compute_typed_digest("rabs.vwd.sha256.v1", b"/__rabs/workspace"),
        action_inputs: compute_typed_digest("rabs.inputs.sha256.v1", input_bytes),
        negative_dependencies: compute_typed_digest("rabs.negdeps.sha256.v1", b""),
        dependency_inputs: compute_typed_digest("rabs.dep-inputs.sha256.v1", b""),
        toolchain: compute_typed_digest("rabs.toolchain.sha256.v1", toolchain_tag.as_bytes()),
        output_platform: compute_typed_digest("rabs.platform.sha256.v1", b"x86_64-unknown-linux"),
        environment: compute_typed_digest("rabs.env.sha256.v1", b"canonical-v1"),
        sandbox_semantic_policy: compute_typed_digest("rabs.sandbox.sha256.v1", b"strict-v1"),
        build_path_semantic_policy: compute_typed_digest("rabs.build-path.sha256.v1", b"remap-v1"),
        execution_semantics: compute_typed_digest("rabs.exec-sem.sha256.v1", b"pure-v1"),
        output_declarations: compute_typed_digest("rabs.outputs.sha256.v1", &output_hash_input),
    }
}

// ---------------------------------------------------------------------------
// Zero-dependency Waker-driven async coordination primitives
// ---------------------------------------------------------------------------

struct WaitCellInner<T> {
    value: Option<T>,
    wakers: Vec<Waker>,
}

/// One-shot async notification cell driven directly by `Waker`s (zero busy
/// polling, zero external channel dependencies, compatible with `asupersync`).
struct WaitCell<T> {
    inner: Mutex<WaitCellInner<T>>,
}

impl<T: Clone> WaitCell<T> {
    fn new() -> Self {
        Self {
            inner: Mutex::new(WaitCellInner {
                value: None,
                wakers: Vec::new(),
            }),
        }
    }

    fn resolve(&self, value: T) {
        let wakers = {
            let Ok(mut guard) = self.inner.lock() else {
                return;
            };
            if guard.value.is_some() {
                return;
            }
            guard.value = Some(value);
            std::mem::take(&mut guard.wakers)
        };
        for waker in wakers {
            waker.wake();
        }
    }

    async fn wait(&self) -> T {
        poll_fn(|cx| {
            let Ok(mut guard) = self.inner.lock() else {
                return Poll::Pending;
            };
            if let Some(value) = guard.value.clone() {
                return Poll::Ready(value);
            }
            if !guard.wakers.iter().any(|w| w.will_wake(cx.waker())) {
                guard.wakers.push(cx.waker().clone());
            }
            Poll::Pending
        })
        .await
    }
}

struct AsyncQueueInner<T> {
    items: VecDeque<T>,
    closed: bool,
    waker: Option<Waker>,
}

/// Bounded-behavior async FIFO queue driven by `Waker`s for dispatching work
/// and urgent cancels to authenticated remote worker sessions.
struct AsyncQueue<T> {
    inner: Mutex<AsyncQueueInner<T>>,
}

impl<T> AsyncQueue<T> {
    fn new() -> Self {
        Self {
            inner: Mutex::new(AsyncQueueInner {
                items: VecDeque::new(),
                closed: false,
                waker: None,
            }),
        }
    }

    fn push(&self, item: T) -> bool {
        let waker = {
            let Ok(mut guard) = self.inner.lock() else {
                return false;
            };
            if guard.closed {
                return false;
            }
            guard.items.push_back(item);
            guard.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        true
    }

    fn close(&self) {
        let waker = {
            let Ok(mut guard) = self.inner.lock() else {
                return;
            };
            guard.closed = true;
            guard.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    async fn pop(&self) -> Option<T> {
        poll_fn(|cx| {
            let Ok(mut guard) = self.inner.lock() else {
                return Poll::Ready(None);
            };
            if let Some(item) = guard.items.pop_front() {
                return Poll::Ready(Some(item));
            }
            if guard.closed {
                return Poll::Ready(None);
            }
            guard.waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

// ---------------------------------------------------------------------------
// Bounded JSON-over-ATP wire framing
// ---------------------------------------------------------------------------

struct JsonAtpLineCodec<S> {
    stream: S,
    read_buf: Vec<u8>,
}

impl<S> JsonAtpLineCodec<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            read_buf: Vec::with_capacity(4096),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> JsonAtpLineCodec<S> {
    async fn send_json(&mut self, value: &Value) -> Result<(), CrossEdgeError> {
        let mut bytes = serde_json::to_vec(value)
            .map_err(|err| CrossEdgeError::Protocol(format!("encode json frame: {err}")))?;
        if bytes.len() > MAX_LINE_BYTES {
            return Err(CrossEdgeError::Protocol(format!(
                "outbound json frame {} bytes exceeds MAX_JSON_RECORD {MAX_LINE_BYTES}",
                bytes.len()
            )));
        }
        if bytes.contains(&b'\n') {
            return Err(CrossEdgeError::Protocol(
                "outbound json frame contains embedded newline".to_owned(),
            ));
        }
        bytes.push(b'\n');
        self.stream.write_all(&bytes).await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn recv_json(&mut self) -> Result<Option<Value>, CrossEdgeError> {
        loop {
            if let Some(newline_pos) = self.read_buf.iter().position(|b| *b == b'\n') {
                if newline_pos > MAX_LINE_BYTES {
                    return Err(CrossEdgeError::Protocol(format!(
                        "inbound json frame {newline_pos} bytes exceeds MAX_JSON_RECORD {MAX_LINE_BYTES}"
                    )));
                }
                let line: Vec<u8> = self.read_buf.drain(..=newline_pos).collect();
                let payload = &line[..newline_pos];
                let parsed: Value = serde_json::from_slice(payload)
                    .map_err(|err| CrossEdgeError::Protocol(format!("decode json frame: {err}")))?;
                return Ok(Some(parsed));
            }
            if self.read_buf.len() > MAX_LINE_BYTES {
                return Err(CrossEdgeError::Protocol(format!(
                    "inbound line exceeded MAX_JSON_RECORD ({MAX_LINE_BYTES}) without delimiter"
                )));
            }
            let mut chunk = [0u8; 4096];
            let n = self.stream.read(&mut chunk).await?;
            if n == 0 {
                if self.read_buf.is_empty() {
                    return Ok(None);
                }
                return Err(CrossEdgeError::Transport(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated JSON-over-ATP frame before newline",
                )));
            }
            let remaining = (MAX_LINE_BYTES + 1).saturating_sub(self.read_buf.len());
            if n > remaining {
                let first_nl = chunk[..n].iter().position(|b| *b == b'\n');
                if first_nl.is_none_or(|pos| pos >= remaining) {
                    return Err(CrossEdgeError::Protocol(format!(
                        "inbound frame exceeded MAX_JSON_RECORD ({MAX_LINE_BYTES})"
                    )));
                }
            }
            self.read_buf.extend_from_slice(&chunk[..n]);
        }
    }

    async fn shutdown(&mut self) -> Result<(), CrossEdgeError> {
        self.stream.flush().await?;
        self.stream.shutdown().await?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Wire encoding helpers for ActionDescriptor, AttemptAuthority, TypedDigest
// ---------------------------------------------------------------------------

fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, CrossEdgeError> {
    if !hex.len().is_multiple_of(2) {
        return Err(CrossEdgeError::Protocol(
            "hex string must have even length".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let nibble = |b: u8| -> Result<u8, CrossEdgeError> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(CrossEdgeError::Protocol(format!(
                "invalid hex digit byte 0x{b:02x}"
            ))),
        }
    };
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Ok(out)
}

fn encode_action_class(class: ActionClass) -> &'static str {
    match class {
        ActionClass::CargoWholeCommandBounded => "cargo-whole-command-bounded",
        ActionClass::RustcDependencyCompile => "rustc-dependency-compile",
        ActionClass::RustcWorkspaceCompile => "rustc-workspace-compile",
        ActionClass::RustdocCompile => "rustdoc-compile",
        ActionClass::Link => "link",
        ActionClass::BuildScriptCompile => "build-script-compile",
        ActionClass::BuildScriptRun => "build-script-run",
        ActionClass::NativeCompileC => "native-compile-c",
        ActionClass::NativeCompileCxx => "native-compile-cxx",
        ActionClass::NativeArchive => "native-archive",
        ActionClass::BindgenGeneration => "bindgen-generation",
        ActionClass::CodeGeneratorRun => "code-generator-run",
        ActionClass::NextestTestCase => "nextest-test-case",
        ActionClass::TestBinaryBatch => "test-binary-batch",
        ActionClass::DoctestCompile => "doctest-compile",
        ActionClass::DoctestRun => "doctest-run",
        ActionClass::ClippyCompile => "clippy-compile",
        ActionClass::BenchmarkCompile => "benchmark-compile",
        ActionClass::BenchmarkRun => "benchmark-run",
        ActionClass::ToolchainProbe => "toolchain-probe",
        ActionClass::WorkerProbe => "worker-probe",
    }
}

fn decode_action_class(raw: &str) -> Result<ActionClass, CrossEdgeError> {
    match raw {
        "cargo-whole-command-bounded" => Ok(ActionClass::CargoWholeCommandBounded),
        "rustc-dependency-compile" => Ok(ActionClass::RustcDependencyCompile),
        "rustc-workspace-compile" => Ok(ActionClass::RustcWorkspaceCompile),
        "rustdoc-compile" => Ok(ActionClass::RustdocCompile),
        "link" => Ok(ActionClass::Link),
        "build-script-compile" => Ok(ActionClass::BuildScriptCompile),
        "build-script-run" => Ok(ActionClass::BuildScriptRun),
        "native-compile-c" => Ok(ActionClass::NativeCompileC),
        "native-compile-cxx" => Ok(ActionClass::NativeCompileCxx),
        "native-archive" => Ok(ActionClass::NativeArchive),
        "bindgen-generation" => Ok(ActionClass::BindgenGeneration),
        "code-generator-run" => Ok(ActionClass::CodeGeneratorRun),
        "nextest-test-case" => Ok(ActionClass::NextestTestCase),
        "test-binary-batch" => Ok(ActionClass::TestBinaryBatch),
        "doctest-compile" => Ok(ActionClass::DoctestCompile),
        "doctest-run" => Ok(ActionClass::DoctestRun),
        "clippy-compile" => Ok(ActionClass::ClippyCompile),
        "benchmark-compile" => Ok(ActionClass::BenchmarkCompile),
        "benchmark-run" => Ok(ActionClass::BenchmarkRun),
        "toolchain-probe" => Ok(ActionClass::ToolchainProbe),
        "worker-probe" => Ok(ActionClass::WorkerProbe),
        other => Err(CrossEdgeError::Protocol(format!(
            "unknown action_class {other:?}"
        ))),
    }
}

fn encode_subscriber_kind(kind: SubscriberKind) -> &'static str {
    match kind {
        SubscriberKind::ForegroundInteractive => "foreground-interactive",
        SubscriberKind::ForegroundAgent => "foreground-agent",
        SubscriberKind::CiRequired => "ci-required",
        SubscriberKind::Speculative => "speculative",
        SubscriberKind::GitPrewarm => "git-prewarm",
        SubscriberKind::VerificationAudit => "verification-audit",
        SubscriberKind::DeterminismAudit => "determinism-audit",
        SubscriberKind::AdministrativeRepair => "administrative-repair",
    }
}

fn decode_subscriber_kind(raw: Option<&str>) -> Result<SubscriberKind, CrossEdgeError> {
    match raw {
        None | Some("foreground-agent") => Ok(SubscriberKind::ForegroundAgent),
        Some("foreground-interactive") => Ok(SubscriberKind::ForegroundInteractive),
        Some("ci-required") => Ok(SubscriberKind::CiRequired),
        Some("speculative") => Ok(SubscriberKind::Speculative),
        Some("git-prewarm") => Ok(SubscriberKind::GitPrewarm),
        Some("verification-audit") => Ok(SubscriberKind::VerificationAudit),
        Some("determinism-audit") => Ok(SubscriberKind::DeterminismAudit),
        Some("administrative-repair") => Ok(SubscriberKind::AdministrativeRepair),
        Some(other) => Err(CrossEdgeError::Protocol(format!(
            "unknown subscriber_kind {other:?}"
        ))),
    }
}

fn decode_digest_32(hex_str: &str, domain: &'static str) -> Result<TypedDigest, CrossEdgeError> {
    let raw = decode_hex_bytes(hex_str)?;
    let bytes: [u8; 32] = raw.try_into().map_err(|_| {
        CrossEdgeError::Protocol(format!("digest for {domain} must be exactly 32 bytes"))
    })?;
    Ok(TypedDigest {
        algorithm: DigestAlgorithm::Sha256V1,
        domain,
        bytes,
    })
}

fn encode_descriptor_json(desc: &ActionDescriptor) -> Value {
    json!({
        "key_epoch": desc.key_epoch,
        "projection_epoch": desc.projection_epoch,
        "action_class": encode_action_class(desc.action_class),
        "normalized_invocation": encode_hex(&desc.normalized_invocation.bytes),
        "virtual_working_directory": encode_hex(&desc.virtual_working_directory.bytes),
        "action_inputs": encode_hex(&desc.action_inputs.bytes),
        "negative_dependencies": encode_hex(&desc.negative_dependencies.bytes),
        "dependency_inputs": encode_hex(&desc.dependency_inputs.bytes),
        "toolchain": encode_hex(&desc.toolchain.bytes),
        "output_platform": encode_hex(&desc.output_platform.bytes),
        "environment": encode_hex(&desc.environment.bytes),
        "sandbox_semantic_policy": encode_hex(&desc.sandbox_semantic_policy.bytes),
        "build_path_semantic_policy": encode_hex(&desc.build_path_semantic_policy.bytes),
        "execution_semantics": encode_hex(&desc.execution_semantics.bytes),
        "output_declarations": encode_hex(&desc.output_declarations.bytes),
    })
}

fn decode_descriptor_json(val: &Value) -> Result<ActionDescriptor, CrossEdgeError> {
    let req_u32 = |field: &str| -> Result<u32, CrossEdgeError> {
        let v = val[field].as_u64().ok_or_else(|| {
            CrossEdgeError::Protocol(format!("descriptor missing integer field {field}"))
        })?;
        u32::try_from(v).map_err(|_| {
            CrossEdgeError::Protocol(format!("descriptor field {field} overflows u32"))
        })
    };
    let req_digest = |field: &str, domain: &'static str| -> Result<TypedDigest, CrossEdgeError> {
        let hex_str = val[field].as_str().ok_or_else(|| {
            CrossEdgeError::Protocol(format!("descriptor missing hex field {field}"))
        })?;
        decode_digest_32(hex_str, domain)
    };
    let action_class =
        decode_action_class(val["action_class"].as_str().ok_or_else(|| {
            CrossEdgeError::Protocol("descriptor missing action_class".to_owned())
        })?)?;
    Ok(ActionDescriptor {
        key_epoch: req_u32("key_epoch")?,
        projection_epoch: req_u32("projection_epoch")?,
        action_class,
        normalized_invocation: req_digest("normalized_invocation", "rabs.invocation.sha256.v1")?,
        virtual_working_directory: req_digest("virtual_working_directory", "rabs.vwd.sha256.v1")?,
        action_inputs: req_digest("action_inputs", "rabs.inputs.sha256.v1")?,
        negative_dependencies: req_digest("negative_dependencies", "rabs.negdeps.sha256.v1")?,
        dependency_inputs: req_digest("dependency_inputs", "rabs.dep-inputs.sha256.v1")?,
        toolchain: req_digest("toolchain", "rabs.toolchain.sha256.v1")?,
        output_platform: req_digest("output_platform", "rabs.platform.sha256.v1")?,
        environment: req_digest("environment", "rabs.env.sha256.v1")?,
        sandbox_semantic_policy: req_digest("sandbox_semantic_policy", "rabs.sandbox.sha256.v1")?,
        build_path_semantic_policy: req_digest(
            "build_path_semantic_policy",
            "rabs.build-path.sha256.v1",
        )?,
        execution_semantics: req_digest("execution_semantics", "rabs.exec-sem.sha256.v1")?,
        output_declarations: req_digest("output_declarations", "rabs.outputs.sha256.v1")?,
    })
}

fn encode_attempt_authority_json(auth: &AttemptAuthority) -> Value {
    json!({
        "cluster_id": auth.coordinator.cluster_id.0,
        "credential_generation": auth.coordinator.credential_generation,
        "coordinator_term": auth.coordinator.term,
        "coordinator_incarnation": auth.coordinator.incarnation_id.0.to_string(),
        "action_key_hex": encode_hex(&auth.action_key.bytes),
        "generation_id": auth.action_generation.generation_id.0.to_string(),
        "per_key_ordinal": auth.action_generation.per_key_ordinal,
        "generation_authority_digest_hex": encode_hex(&auth.action_generation.created_under_authority_digest.bytes),
        "attempt_id": auth.attempt_id.0.to_string(),
        "execution_lease_id": auth.execution_lease_id.0.to_string(),
        "lease_renewal_seq": auth.lease_renewal_seq.0,
        "worker_peer_id": auth.worker_peer_id.0,
        "worker_boot_generation": auth.worker_boot_generation.0,
        "worker_incarnation_id": auth.worker_incarnation_id.0.to_string(),
    })
}

fn decode_u128_field(val: &Value, field: &str) -> Result<u128, CrossEdgeError> {
    if let Some(s) = val[field].as_str() {
        return s.parse::<u128>().map_err(|err| {
            CrossEdgeError::Protocol(format!("invalid u128 string in {field}: {err}"))
        });
    }
    if let Some(n) = val[field].as_u64() {
        return Ok(u128::from(n));
    }
    Err(CrossEdgeError::Protocol(format!(
        "missing u128 field {field}"
    )))
}

fn decode_attempt_authority_json(val: &Value) -> Result<AttemptAuthority, CrossEdgeError> {
    let cluster_id = val["cluster_id"]
        .as_str()
        .ok_or_else(|| CrossEdgeError::Protocol("authority missing cluster_id".to_owned()))?;
    let credential_generation = val["credential_generation"].as_u64().ok_or_else(|| {
        CrossEdgeError::Protocol("authority missing credential_generation".to_owned())
    })?;
    let term = val["coordinator_term"]
        .as_u64()
        .ok_or_else(|| CrossEdgeError::Protocol("authority missing coordinator_term".to_owned()))?;
    let coordinator_incarnation = decode_u128_field(val, "coordinator_incarnation")?;
    let action_key_hex = val["action_key_hex"]
        .as_str()
        .ok_or_else(|| CrossEdgeError::Protocol("authority missing action_key_hex".to_owned()))?;
    let action_key = decode_digest_32(action_key_hex, DOMAIN_ACTION_KEY)?;
    let generation_id = decode_u128_field(val, "generation_id")?;
    let per_key_ordinal = val["per_key_ordinal"]
        .as_u64()
        .ok_or_else(|| CrossEdgeError::Protocol("authority missing per_key_ordinal".to_owned()))?;
    let gen_auth_hex = val["generation_authority_digest_hex"]
        .as_str()
        .ok_or_else(|| {
            CrossEdgeError::Protocol("authority missing generation_authority_digest_hex".to_owned())
        })?;
    let created_under_authority_digest =
        decode_digest_32(gen_auth_hex, rabs_cas::publication::AUTHORITY_DIGEST_DOMAIN)?;
    let attempt_id = decode_u128_field(val, "attempt_id")?;
    let execution_lease_id = decode_u128_field(val, "execution_lease_id")?;
    let lease_renewal_seq = val["lease_renewal_seq"].as_u64().ok_or_else(|| {
        CrossEdgeError::Protocol("authority missing lease_renewal_seq".to_owned())
    })?;
    let worker_peer_id = val["worker_peer_id"]
        .as_str()
        .ok_or_else(|| CrossEdgeError::Protocol("authority missing worker_peer_id".to_owned()))?;
    let worker_boot_generation = val["worker_boot_generation"].as_u64().ok_or_else(|| {
        CrossEdgeError::Protocol("authority missing worker_boot_generation".to_owned())
    })?;
    let worker_incarnation_id = decode_u128_field(val, "worker_incarnation_id")?;

    Ok(AttemptAuthority {
        coordinator: CoordinatorAuthority {
            cluster_id: ClusterId(cluster_id.to_owned()),
            credential_generation,
            term,
            incarnation_id: CoordinatorIncarnationId(coordinator_incarnation),
        },
        action_key,
        action_generation: ActionGeneration {
            generation_id: ActionGenerationId(generation_id),
            per_key_ordinal,
            created_under_authority_digest,
        },
        attempt_id: AttemptId(attempt_id),
        execution_lease_id: ExecutionLeaseId(execution_lease_id),
        lease_renewal_seq: LeaseRenewalSeq(lease_renewal_seq),
        worker_peer_id: PeerId(worker_peer_id.to_owned()),
        worker_boot_generation: WorkerBootGeneration(worker_boot_generation),
        worker_incarnation_id: WorkerIncarnationId(worker_incarnation_id),
    })
}

fn encode_outputs_json(outputs: &[VerifiedArtifact]) -> Value {
    Value::Array(
        outputs
            .iter()
            .map(|o| {
                json!({
                    "virtual_path": o.virtual_path,
                    "content_digest_hex": o.content_digest_hex,
                    "bytes_hex": encode_hex(&o.bytes),
                })
            })
            .collect(),
    )
}

fn decode_outputs_json(val: &Value) -> Result<Vec<VerifiedArtifact>, CrossEdgeError> {
    let arr = val
        .as_array()
        .ok_or_else(|| CrossEdgeError::Protocol("outputs must be a JSON array".to_owned()))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let virtual_path = item["virtual_path"]
            .as_str()
            .ok_or_else(|| CrossEdgeError::Protocol("output missing virtual_path".to_owned()))?
            .to_owned();
        if virtual_path.is_empty()
            || virtual_path.starts_with('/')
            || virtual_path
                .split('/')
                .any(|s| s.is_empty() || s == "." || s == "..")
        {
            return Err(CrossEdgeError::Protocol(format!(
                "unsafe virtual_path {virtual_path:?}"
            )));
        }
        let content_digest_hex = item["content_digest_hex"]
            .as_str()
            .ok_or_else(|| {
                CrossEdgeError::Protocol("output missing content_digest_hex".to_owned())
            })?
            .to_owned();
        let bytes_hex = item["bytes_hex"]
            .as_str()
            .ok_or_else(|| CrossEdgeError::Protocol("output missing bytes_hex".to_owned()))?;
        let bytes = decode_hex_bytes(bytes_hex)?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_INLINE_ARTIFACT_BYTES {
            return Err(CrossEdgeError::Protocol(format!(
                "inline artifact {virtual_path} exceeds MAX_INLINE_ARTIFACT_BYTES"
            )));
        }
        let computed = digest_set(&bytes, DigestRequest::default(), None)
            .map_err(|err| CrossEdgeError::Protocol(format!("digest output: {err:?}")))?
            .atp_content_id;
        let computed_hex = encode_hex(&computed.bytes);
        if computed_hex != content_digest_hex {
            return Err(CrossEdgeError::Protocol(format!(
                "artifact {virtual_path} digest mismatch: declared={content_digest_hex} computed={computed_hex}"
            )));
        }
        out.push(VerifiedArtifact {
            virtual_path,
            content_digest_hex,
            bytes,
        });
    }
    Ok(out)
}

fn store_blob_durable(
    cas: &LiveCas,
    store: &mut dyn RabsMetadataStore,
    bytes: &[u8],
) -> Result<ObjectId, String> {
    let digest = digest_set(bytes, DigestRequest::default(), None)
        .map_err(|err| format!("digest_set: {err:?}"))?
        .atp_content_id;
    let mut cursor = io::Cursor::new(bytes);
    put_if_absent(
        cas.layout(),
        store,
        &digest,
        &mut cursor,
        PutLimits::default(),
        DurabilityPolicy::FULL,
    )
    .map_err(|err| format!("put_if_absent: {err:?}"))?;
    Ok(ObjectId(digest))
}

fn store_bundle_root_durable(
    cas: &LiveCas,
    store: &mut dyn RabsMetadataStore,
    outputs: &[LogicalOutput],
    staging_seq: u64,
) -> Result<(), String> {
    use std::io::Write;
    let Some(bytes) = bundle_root_bytes(outputs) else {
        return Ok(());
    };
    let Some(root) = compute_bundle_root(outputs) else {
        return Ok(());
    };
    if store
        .object_durably_located(&root.0)
        .map_err(|err| format!("object_durably_located: {err:?}"))?
    {
        return Ok(());
    }
    let dir = cas.layout().root().join("bundle-roots");
    std::fs::create_dir_all(&dir).map_err(|err| err.to_string())?;
    let hex = encode_hex(&root.0.bytes);
    let final_path = dir.join(format!("{hex}.{BUNDLE_ROOT_ENCODING}"));
    let staging_path = dir.join(format!(
        "{hex}.{}.{staging_seq}.staging",
        std::process::id()
    ));
    {
        let mut file = std::fs::File::create(&staging_path).map_err(|err| err.to_string())?;
        file.write_all(&bytes).map_err(|err| err.to_string())?;
        file.sync_all().map_err(|err| err.to_string())?;
    }
    std::fs::rename(&staging_path, &final_path).map_err(|err| err.to_string())?;
    std::fs::File::open(&dir)
        .and_then(|d| d.sync_all())
        .map_err(|err| err.to_string())?;
    let path_str = final_path
        .to_str()
        .ok_or_else(|| "non-UTF-8 CAS bundle-root path".to_owned())?;
    store
        .record_object_location(
            &root.0,
            u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            path_str,
            None,
            BUNDLE_ROOT_ENCODING,
            true,
        )
        .map_err(|err| format!("record bundle root location: {err:?}"))?;
    Ok(())
}

fn load_committed_result_from_cas(
    store: &mut dyn RabsMetadataStore,
    action_key: &TypedDigest,
    coordinator_term: u64,
) -> Result<Option<CommittedActionResult>, String> {
    let Some(manifest_key) = store
        .published_manifest_key(action_key)
        .map_err(|err| format!("published_manifest_key: {err:?}"))?
    else {
        return Ok(None);
    };
    // Manifest digest keys have the form "sha256-v1:<domain>:<hex>".
    let manifest_hex = manifest_key
        .rsplit(':')
        .next()
        .ok_or_else(|| format!("malformed manifest key {manifest_key:?}"))?;
    let manifest_digest =
        decode_digest_32(manifest_hex, ATP_OBJECT_CONTENT_DOMAIN).map_err(|err| err.to_string())?;
    let Some(manifest_bytes) = read_verified_object(
        store,
        &manifest_digest,
        MAX_INLINE_ARTIFACT_BYTES,
        |_, _| DecodedObject::UnsupportedEncoding,
    )
    .map_err(|err| format!("read manifest object: {err:?}"))?
    else {
        return Ok(None);
    };
    let manifest =
        decode_manifest_v1(&manifest_bytes).map_err(|err| format!("decode manifest: {err:?}"))?;
    let mut outputs = Vec::with_capacity(manifest.logical_outputs.len());
    for lo in &manifest.logical_outputs {
        let Some(bytes) =
            read_verified_object(store, &lo.object.0, MAX_INLINE_ARTIFACT_BYTES, |_, _| {
                DecodedObject::UnsupportedEncoding
            })
            .map_err(|err| format!("read output blob: {err:?}"))?
        else {
            return Ok(None);
        };
        let virtual_path = std::str::from_utf8(lo.virtual_path.as_bytes())
            .map_err(|_| "manifest output virtual_path is not valid UTF-8".to_owned())?
            .to_owned();
        outputs.push(VerifiedArtifact {
            virtual_path,
            content_digest_hex: encode_hex(&lo.object.0.bytes),
            bytes,
        });
    }
    Ok(Some(CommittedActionResult {
        action_key_hex: encode_hex(&action_key.bytes),
        manifest_digest_hex: manifest_hex.to_owned(),
        coordinator_term,
        executed_by_worker: "cas-cache".to_owned(),
        attempt_id: 0,
        from_cache: true,
        outputs,
    }))
}

// ---------------------------------------------------------------------------
// Internal Coordinator State (flights, edges, workers, dispatch queue)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum ActionDeliveryOutcome {
    Committed(CommittedActionResult),
    Cancelled,
    Failed(String),
    CoordinatorFenced {
        expected_term: u64,
        active_term: u64,
    },
}

#[derive(Debug, Clone)]
enum WorkerCommand {
    DispatchAttempt {
        authority: Box<AttemptAuthority>,
        descriptor_digest_hex: String,
        workload: Value,
    },
    CancelAttempt {
        attempt_id: u128,
        generation_id: u128,
        action_key_hex: String,
        reason: String,
    },
}

struct ConnectedWorker {
    worker_peer_id: PeerId,
    boot_generation: WorkerBootGeneration,
    incarnation: WorkerIncarnationId,
    slots: u32,
    busy_attempts: u32,
    pending_cancel_acks: u32,
    commands: Arc<AsyncQueue<WorkerCommand>>,
}

struct EdgeRecord {
    edge_pin: [u8; 32],
    ownership: EdgeOwnership,
    pending_handoff_successor: Option<u128>,
}

struct EdgeSubscriberBinding {
    edge_id: String,
    waiter: Arc<WaitCell<ActionDeliveryOutcome>>,
}

struct ActiveWorkerAttempt {
    authority: AttemptAuthority,
    worker_session_id: u64,
    cancelled: bool,
}

struct InFlightAction {
    descriptor: ActionDescriptor,
    descriptor_digest: TypedDigest,
    workload: Value,
    actor: ActionActor,
    subscribers: BTreeMap<u128, EdgeSubscriberBinding>,
    active_attempt: Option<ActiveWorkerAttempt>,
}

struct PendingDispatch {
    action_key: TypedDigest,
}

const MAX_RETAINED_COMPLETED_DELIVERIES: usize = 4096;

struct CoordinatorInner {
    registry: ShardedCoordinatorRegistry,
    edges: BTreeMap<String, EdgeRecord>,
    workers: BTreeMap<u64, ConnectedWorker>,
    flights: HashMap<TypedDigest, InFlightAction>,
    completed_deliveries: HashMap<(TypedDigest, u128), (String, ActionDeliveryOutcome)>,
    completed_delivery_order: VecDeque<(TypedDigest, u128)>,
    pending_dispatches: VecDeque<PendingDispatch>,
    handoff_seq: u64,
    next_session_id: u64,
    next_attempt_serial: u64,
    next_staging_seq: u64,
    worker_identities: IdentityStore,
    edge_pins: BTreeSet<[u8; 32]>,
    worker_pins: BTreeSet<[u8; 32]>,
    shutting_down: bool,
}

impl CoordinatorInner {
    fn record_completed_delivery(
        &mut self,
        action_key: &TypedDigest,
        op_id: u128,
        edge_id: String,
        outcome: ActionDeliveryOutcome,
    ) {
        let delivery_key = (action_key.clone(), op_id);
        if let Some(existing) = self.completed_deliveries.get_mut(&delivery_key) {
            *existing = (edge_id, outcome);
            return;
        }
        while self.completed_deliveries.len() >= MAX_RETAINED_COMPLETED_DELIVERIES {
            let Some(oldest) = self.completed_delivery_order.pop_front() else {
                break;
            };
            self.completed_deliveries.remove(&oldest);
        }
        self.completed_deliveries
            .insert(delivery_key.clone(), (edge_id, outcome));
        self.completed_delivery_order.push_back(delivery_key);
        if self.completed_delivery_order.len() > MAX_RETAINED_COMPLETED_DELIVERIES * 2 {
            let live = &self.completed_deliveries;
            self.completed_delivery_order
                .retain(|k| live.contains_key(k));
        }
    }
}

/// Authoritative M6 cross-edge coordinator owning ONE durable
/// [`CoordinatorAuthority`], ONE sharded [`ShardedCoordinatorRegistry`],
/// per-edge [`EdgeOwnership`] fences, authenticated mTLS worker sessions, and
/// durable SQLite/CAS publication through [`CoordLive`].
pub struct CrossEdgeCoordinator {
    coord: Arc<CoordLive>,
    config: CrossEdgeCoordinatorConfig,
    inner: Mutex<CoordinatorInner>,
    boot_nonce: u64,
}

static COORD_BOOT_SEQ: AtomicU64 = AtomicU64::new(1);

impl CrossEdgeCoordinator {
    /// Boot an authoritative cross-edge coordinator over a mounted `LiveCas`
    /// directory. Acquires durable boot authority (advancing `term`
    /// monotonically and closing all prior-authority active generations) and
    /// initializes the sharded cross-edge registry and worker identity store.
    ///
    /// # Errors
    /// Fails closed if `cas_root` cannot be exclusively mounted/reconciled,
    /// `sharded_config` has zero bounds, pins are empty/zero, or durable
    /// authority acquisition fails.
    pub fn boot(
        cas_root: &Path,
        config: CrossEdgeCoordinatorConfig,
    ) -> Result<Arc<Self>, CrossEdgeError> {
        let cas = Arc::new(
            crate::janitor::store::mount_and_reconcile(cas_root)
                .map_err(|err| CrossEdgeError::Protocol(format!("mount CAS: {err}")))?,
        );
        Self::from_live_cas(cas, config)
    }

    /// Construct a cross-edge coordinator over an already-mounted [`LiveCas`]
    /// (also usable in combined single-host deployments sharing one `CoordLive`).
    ///
    /// # Errors
    /// Fails closed on invalid config, missing pins, or authority failure.
    pub fn from_live_cas(
        cas: Arc<LiveCas>,
        config: CrossEdgeCoordinatorConfig,
    ) -> Result<Arc<Self>, CrossEdgeError> {
        if config.allowed_edge_pins.is_empty() || config.allowed_edge_pins.contains(&[0u8; 32]) {
            return Err(CrossEdgeError::Protocol(
                "coordinator requires at least one nonzero edge SPKI pin".to_owned(),
            ));
        }
        if config.allowed_worker_pins.is_empty() || config.allowed_worker_pins.contains(&[0u8; 32])
        {
            return Err(CrossEdgeError::Protocol(
                "coordinator requires at least one nonzero worker SPKI pin".to_owned(),
            ));
        }
        let registry = ShardedCoordinatorRegistry::new(config.sharded_config).ok_or_else(|| {
            CrossEdgeError::Protocol("invalid zero-bound ShardedCoordinatorConfig".to_owned())
        })?;
        let coord = Arc::new(CoordLive::with_cas(cas));
        coord
            .acquire_boot_authority(&config.cluster_id)
            .map_err(|err| CrossEdgeError::Protocol(format!("acquire boot authority: {err}")))?;
        coord.mark_up();

        let mut worker_identities = IdentityStore::default();
        let mut worker_pins = BTreeSet::new();
        for &pin in &config.allowed_worker_pins {
            if worker_pins.insert(pin) {
                worker_identities
                    .create(pin, pin, TrustScope::Worker, 1)
                    .map_err(|err| {
                        CrossEdgeError::Protocol(format!("enroll worker identity: {err:?}"))
                    })?;
            }
        }
        let edge_pins: BTreeSet<[u8; 32]> = config.allowed_edge_pins.iter().copied().collect();
        let boot_nonce = COORD_BOOT_SEQ.fetch_add(1, Ordering::Relaxed);

        Ok(Arc::new(Self {
            coord,
            config,
            inner: Mutex::new(CoordinatorInner {
                registry,
                edges: BTreeMap::new(),
                workers: BTreeMap::new(),
                flights: HashMap::new(),
                completed_deliveries: HashMap::new(),
                completed_delivery_order: VecDeque::new(),
                pending_dispatches: VecDeque::new(),
                handoff_seq: 1,
                next_session_id: 1,
                next_attempt_serial: 1,
                next_staging_seq: 1,
                worker_identities,
                edge_pins,
                worker_pins,
                shutting_down: false,
            }),
            boot_nonce,
        }))
    }

    /// Underlying live coordinator (for combined single-host inspection/interop).
    #[must_use]
    pub fn coord_live(&self) -> &Arc<CoordLive> {
        &self.coord
    }

    /// Active durable coordinator authority.
    #[must_use]
    pub fn authority(&self) -> Option<CoordinatorAuthority> {
        self.coord.authority()
    }

    /// Count of prior-authority generations durably closed on boot.
    #[must_use]
    pub fn closed_prior_generations(&self) -> u64 {
        self.coord.closed_prior_generations()
    }

    /// Snapshot of cross-edge singleflight & authority telemetry.
    #[must_use]
    pub fn stats_snapshot(&self) -> CoordinatorStatsSnapshot {
        let authority = self.coord.authority();
        let (cluster_id, term, incarnation, auth_hex) = match authority {
            Some(ref auth) => (
                auth.cluster_id.0.clone(),
                auth.term,
                auth.incarnation_id.0,
                encode_hex(&authority_digest(auth).bytes),
            ),
            None => (String::new(), 0, 0, String::new()),
        };
        let (
            active_actors,
            saved_submissions,
            total_submissions,
            critical_control_processed,
            connected_workers,
        ) = self.inner.lock().map_or((0, 0, 0, 0, 0), |guard| {
            (
                guard.registry.actor_count(),
                guard.registry.saved_submissions(),
                guard.registry.total_submissions(),
                guard.registry.critical_control_processed(),
                guard.workers.len(),
            )
        });
        CoordinatorStatsSnapshot {
            cluster_id,
            coordinator_term: term,
            coordinator_incarnation: incarnation,
            authority_digest_hex: auth_hex,
            closed_prior_generations: self.coord.closed_prior_generations(),
            active_actors,
            saved_submissions,
            total_submissions,
            critical_control_processed,
            connected_workers,
        }
    }

    /// Gracefully fence all in-flight waiters and close connected worker
    /// command queues before dropping the coordinator (e.g. during a restart).
    pub fn shutdown(&self) {
        let active_term = self.coord.authority().map_or(0, |a| a.term);
        if let Ok(mut guard) = self.inner.lock() {
            guard.shutting_down = true;
            for (_, worker) in std::mem::take(&mut guard.workers) {
                worker.commands.close();
            }
            for (_, flight) in std::mem::take(&mut guard.flights) {
                for (_, sub) in flight.subscribers {
                    sub.waiter
                        .resolve(ActionDeliveryOutcome::CoordinatorFenced {
                            expected_term: active_term,
                            active_term: active_term.saturating_add(1),
                        });
                }
            }
        }
    }

    /// Authenticate and serve ONE accepted remote edge mTLS connection
    /// (`ALPN rabs-edge-coordinator-atp/2`).
    ///
    /// # Errors
    /// Returns [`CrossEdgeError`] on mTLS/enrollment refusal or fatal transport
    /// failure.
    pub async fn serve_edge_connection(
        self: Arc<Self>,
        acceptor: &TlsAcceptor,
        stream: TcpStream,
    ) -> Result<(), CrossEdgeError> {
        let allowed_pins = self.config.allowed_edge_pins.clone();
        let peer = accept_edge_peer(acceptor, stream, &allowed_pins)
            .await
            .map_err(|err| CrossEdgeError::Protocol(format!("edge mTLS accept: {err}")))?;
        self.serve_authenticated_edge(peer).await
    }

    /// Serve an already-authenticated mTLS edge peer.
    async fn serve_authenticated_edge(
        self: Arc<Self>,
        peer: AuthenticatedPeer,
    ) -> Result<(), CrossEdgeError> {
        let edge_pin = peer.identity.peer_id;
        let mut codec = JsonAtpLineCodec::new(peer.stream);

        let Some(hello) = codec.recv_json().await? else {
            return Ok(());
        };
        if hello["kind"] != "edge-hello" {
            let _ = codec
                .send_json(&json!({
                    "kind": "error",
                    "error_code": "expected-edge-hello",
                    "message": "first edge frame must be edge-hello",
                }))
                .await;
            return Err(CrossEdgeError::Protocol(
                "first edge frame must be edge-hello".to_owned(),
            ));
        }

        let (edge_id, incarnation, boot_generation, authority) =
            match self.admit_edge_hello(edge_pin, &hello) {
                Ok(ok) => ok,
                Err(reply) => {
                    let _ = codec.send_json(&reply).await;
                    return Ok(());
                }
            };

        let auth_digest_hex = encode_hex(&authority_digest(&authority).bytes);
        codec
            .send_json(&json!({
                "kind": "edge-hello-ok",
                "protocol_version": CROSS_EDGE_PROTOCOL_VERSION,
                "edge_id": edge_id,
                "boot_generation": boot_generation,
                "incarnation": incarnation.to_string(),
                "cluster_id": authority.cluster_id.0,
                "coordinator_term": authority.term,
                "coordinator_incarnation": authority.incarnation_id.0.to_string(),
                "authority_digest_hex": auth_digest_hex,
            }))
            .await?;

        while let Some(frame) = codec.recv_json().await? {
            let kind = frame["kind"].as_str().unwrap_or("");
            match kind {
                "submit-action" => {
                    let response = self
                        .handle_edge_submit_action(&edge_id, incarnation, &frame)
                        .await;
                    codec.send_json(&response).await?;
                }
                "await-action" => {
                    let response = self
                        .handle_edge_await_action(&edge_id, incarnation, &frame)
                        .await;
                    codec.send_json(&response).await?;
                }
                "cancel-subscriber" => {
                    let response =
                        self.handle_edge_cancel_subscriber(&edge_id, incarnation, &frame);
                    codec.send_json(&response).await?;
                }
                "begin-handoff" => {
                    let response = self.handle_edge_begin_handoff(&edge_id, incarnation, &frame);
                    codec.send_json(&response).await?;
                }
                "report-frontier" => {
                    let response = self.handle_edge_report_frontier(&edge_id, incarnation);
                    codec.send_json(&response).await?;
                }
                "complete-handoff" => {
                    let response = self.handle_edge_complete_handoff(&edge_id, incarnation);
                    codec.send_json(&response).await?;
                }
                "claim-local-actor" => {
                    let response =
                        self.handle_edge_local_actor_claim(&edge_id, incarnation, &frame);
                    codec.send_json(&response).await?;
                }
                "query-stats" => {
                    let stats = self.stats_snapshot();
                    codec
                        .send_json(&json!({
                            "kind": "stats-ok",
                            "cluster_id": stats.cluster_id,
                            "coordinator_term": stats.coordinator_term,
                            "coordinator_incarnation": stats.coordinator_incarnation.to_string(),
                            "authority_digest_hex": stats.authority_digest_hex,
                            "closed_prior_generations": stats.closed_prior_generations,
                            "active_actors": stats.active_actors,
                            "saved_submissions": stats.saved_submissions,
                            "total_submissions": stats.total_submissions,
                            "critical_control_processed": stats.critical_control_processed,
                            "connected_workers": stats.connected_workers,
                        }))
                        .await?;
                }
                other => {
                    codec
                        .send_json(&json!({
                            "kind": "error",
                            "error_code": "unknown-edge-frame",
                            "message": format!("unsupported edge frame kind {other:?}"),
                        }))
                        .await?;
                }
            }
        }
        Ok(())
    }

    fn admit_edge_hello(
        &self,
        edge_pin: [u8; 32],
        hello: &Value,
    ) -> Result<(String, u128, u64, CoordinatorAuthority), Value> {
        let authority = self.coord.authority().ok_or_else(|| {
            json!({
                "kind": "error",
                "error_code": "no-coordinator-authority",
                "message": "coordinator holds no active authority",
            })
        })?;
        let edge_id = hello["edge_id"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 128)
            .ok_or_else(|| {
                json!({
                    "kind": "error",
                    "error_code": "invalid-edge-id",
                    "message": "edge_id must be a non-empty string <= 128 bytes",
                })
            })?
            .to_owned();
        let boot_generation = hello["boot_generation"].as_u64().unwrap_or(1);
        let incarnation = decode_u128_field(hello, "incarnation").map_err(|err| {
            json!({
                "kind": "error",
                "error_code": "invalid-incarnation",
                "message": err.to_string(),
            })
        })?;
        if incarnation == 0 {
            return Err(json!({
                "kind": "error",
                "error_code": "invalid-incarnation",
                "message": "edge incarnation must be nonzero",
            }));
        }
        let is_handoff_successor = hello["handoff_successor"].as_bool().unwrap_or(false);

        let mut guard = self.inner.lock().map_err(|_| {
            json!({
                "kind": "error",
                "error_code": "coordinator-lock-poisoned",
                "message": "coordinator lock unavailable",
            })
        })?;
        if !guard.edge_pins.contains(&edge_pin) {
            return Err(json!({
                "kind": "error",
                "error_code": "edge-not-enrolled",
                "message": "authenticated edge SPKI pin is not enrolled",
            }));
        }
        let _ = guard
            .registry
            .admit_operation(CoordinatorOperationKind::AuthorityFencing, false);

        if let Some(existing) = guard.edges.get(&edge_id) {
            if existing.edge_pin != edge_pin {
                return Err(json!({
                    "kind": "error",
                    "error_code": "edge-identity-mismatch",
                    "message": format!("edge_id {edge_id:?} is bound to a different SPKI key"),
                }));
            }
            if !is_handoff_successor {
                // Ordinary check: only sole owner may exercise rights unless
                // explicitly connecting as a handoff successor (which still
                // fails `check_rights` until fenced!).
                if let Err(err) = existing.ownership.check_rights(incarnation) {
                    return Err(json!({
                        "kind": "error",
                        "error_code": "edge-fenced",
                        "message": format!("{err:?}"),
                    }));
                }
            }
            return Ok((
                edge_id,
                incarnation,
                existing.ownership.boot_generation(),
                authority,
            ));
        }

        if is_handoff_successor {
            return Err(json!({
                "kind": "error",
                "error_code": "edge-fenced",
                "message": format!("edge {edge_id:?} has no active predecessor for handoff"),
            }));
        }

        // Consult durable SQLite edge_fence so fenced predecessors remain
        // rejected even after a coordinator restart!
        let cas = self.coord.live_cas().ok_or_else(|| {
            json!({
                "kind": "error",
                "error_code": "no-cas-store",
                "message": "coordinator has no mounted CAS store",
            })
        })?;
        let auth_digest = authority_digest(&authority);
        let mut store = cas.store().lock().map_err(|_| {
            json!({
                "kind": "error",
                "error_code": "store-lock-poisoned",
                "message": "CAS store lock poisoned",
            })
        })?;
        if let Some(fenced_owner) = store.edge_fence(&edge_id).map_err(|err| {
            json!({
                "kind": "error",
                "error_code": "store-error",
                "message": format!("edge_fence lookup: {err:?}"),
            })
        })? && incarnation < fenced_owner
        {
            return Err(json!({
                "kind": "error",
                "error_code": "edge-fenced",
                "message": format!(
                    "stale edge incarnation {incarnation} < durable fenced owner {fenced_owner}"
                ),
            }));
        }
        store
            .advance_edge_fence(&auth_digest, &edge_id, incarnation)
            .map_err(|err| {
                json!({
                    "kind": "error",
                    "error_code": "edge-fenced",
                    "message": format!("advance_edge_fence: {err:?}"),
                })
            })?;
        let seq = guard.handoff_seq;
        guard.handoff_seq = guard.handoff_seq.saturating_add(1);
        let _ = store.record_peer_authority_high_water(
            &auth_digest,
            &format!("edge:{edge_id}"),
            authority.credential_generation,
            authority.term,
            incarnation,
            seq,
        );
        drop(store);

        let ownership = EdgeOwnership::cold_boot(&edge_id, boot_generation, incarnation);
        guard.edges.insert(
            edge_id.clone(),
            EdgeRecord {
                edge_pin,
                ownership,
                pending_handoff_successor: None,
            },
        );
        Ok((edge_id, incarnation, boot_generation, authority))
    }

    fn verify_edge_rights_and_term(
        &self,
        guard: &CoordinatorInner,
        edge_id: &str,
        incarnation: u128,
        expected_term: Option<u64>,
        exposure: ExposurePhase,
    ) -> Result<CoordinatorAuthority, Value> {
        let authority = self.coord.authority().ok_or_else(|| {
            json!({
                "kind": "error",
                "error_code": "no-coordinator-authority",
                "message": "coordinator holds no active authority",
            })
        })?;
        if let Some(expected) = expected_term
            && expected != authority.term
        {
            let posture = delivery_failure_posture(exposure);
            return Err(json!({
                "kind": "error",
                "error_code": "stale-coordinator-term",
                "expected_term": expected,
                "active_term": authority.term,
                "exposure": exposure.as_str(),
                "delivery_posture": posture.as_str(),
                "message": format!(
                    "stale coordinator term {expected}; active term is {} (posture={})",
                    authority.term,
                    posture.as_str()
                ),
            }));
        }
        let edge = guard.edges.get(edge_id).ok_or_else(|| {
            json!({
                "kind": "error",
                "error_code": "edge-not-registered",
                "message": format!("edge {edge_id:?} has no active ownership record"),
            })
        })?;
        if let Err(err) = edge.ownership.check_rights(incarnation) {
            return Err(json!({
                "kind": "error",
                "error_code": "edge-fenced",
                "message": format!("{err:?}"),
            }));
        }
        Ok(authority)
    }

    async fn handle_edge_submit_action(
        &self,
        edge_id: &str,
        incarnation: u128,
        frame: &Value,
    ) -> Value {
        let exposure = match ExposurePhase::parse(frame["exposure"].as_str()) {
            Ok(p) => p,
            Err(msg) => {
                return json!({
                    "kind": "error",
                    "error_code": "invalid-exposure",
                    "message": msg,
                });
            }
        };
        let expected_term = frame["expected_coordinator_term"].as_u64();
        let wait_for_completion = frame["wait"].as_bool().unwrap_or(true);
        let operation_id = match decode_u128_field(frame, "operation_id") {
            Ok(id) if id != 0 => BuildOperationId(id),
            _ => {
                return json!({
                    "kind": "error",
                    "error_code": "invalid-operation-id",
                    "message": "operation_id must be a nonzero u128",
                });
            }
        };
        let descriptor = match decode_descriptor_json(&frame["descriptor"]) {
            Ok(d) => d,
            Err(err) => {
                return json!({
                    "kind": "error",
                    "error_code": "invalid-descriptor",
                    "message": err.to_string(),
                });
            }
        };
        let kind = match decode_subscriber_kind(frame["subscriber_kind"].as_str()) {
            Ok(k) => k,
            Err(err) => {
                return json!({
                    "kind": "error",
                    "error_code": "invalid-subscriber-kind",
                    "message": err.to_string(),
                });
            }
        };
        let queue_priority =
            u8::try_from(frame["queue_priority"].as_u64().unwrap_or(100)).unwrap_or(u8::MAX);
        let workload = frame["workload"].clone();

        let breakdown = compute_action_key(&descriptor);
        let action_key = breakdown.final_key.clone();
        let action_key_hex = encode_hex(&action_key.bytes);

        enum SubmitPlan {
            Wait {
                actor_created: bool,
                prior_joins: u64,
                coordinator_term: u64,
                waiter: Arc<WaitCell<ActionDeliveryOutcome>>,
            },
            Accepted {
                actor_created: bool,
                prior_joins: u64,
                coordinator_term: u64,
            },
        }

        let plan = {
            let Ok(mut guard) = self.inner.lock() else {
                return json!({
                    "kind": "error",
                    "error_code": "coordinator-lock-poisoned",
                    "message": "coordinator lock unavailable",
                });
            };
            let authority = match self.verify_edge_rights_and_term(
                &guard,
                edge_id,
                incarnation,
                expected_term,
                exposure,
            ) {
                Ok(auth) => auth,
                Err(err_json) => return err_json,
            };

            let _ = guard.registry.admit_operation(
                CoordinatorOperationKind::LookupOrJoin,
                exposure == ExposurePhase::PreCommit,
            );

            // 1. Check durable CAS first (zero worker execution on verified hit!).
            if let Some(cas) = self.coord.live_cas()
                && let Ok(mut store) = cas.store().lock()
                && let Ok(Some(cached)) =
                    load_committed_result_from_cas(&mut *store, &action_key, authority.term)
            {
                return json!({
                    "kind": "action-completed",
                    "action_key_hex": action_key_hex,
                    "operation_id": operation_id.0.to_string(),
                    "actor_created": false,
                    "prior_joins": 0,
                    "coordinator_term": authority.term,
                    "manifest_digest_hex": cached.manifest_digest_hex,
                    "executed_by_worker": cached.executed_by_worker,
                    "attempt_id": cached.attempt_id.to_string(),
                    "from_cache": true,
                    "outputs": encode_outputs_json(&cached.outputs),
                });
            }

            // 2. Validate descriptor consistency & operation_id ownership BEFORE
            //    mutating singleflight accounting in ShardedCoordinatorRegistry.
            if let Some(flight) = guard.flights.get(&action_key) {
                if flight.descriptor != descriptor {
                    return json!({
                        "kind": "error",
                        "error_code": "descriptor-mismatch",
                        "message": "same action key presented with different descriptor",
                    });
                }
                if flight
                    .subscribers
                    .get(&operation_id.0)
                    .is_some_and(|existing| existing.edge_id != edge_id)
                {
                    return json!({
                        "kind": "error",
                        "error_code": "operation-id-conflict",
                        "message": format!("operation_id {} is already owned by another edge", operation_id.0),
                    });
                }
            }

            // 3. Route demand through ShardedCoordinatorRegistry (singleflight +
            //    bounded per-actor mailbox overload protection).
            let demand = match guard.registry.submit_demand(
                edge_id,
                action_key.clone(),
                exposure == ExposurePhase::PreCommit,
            ) {
                Ok(outcome) => outcome,
                Err(overload) => {
                    let (disposition, detail) = match overload {
                        OverloadDisposition::PreFrontierFallback {
                            shard_index,
                            mailbox_depth,
                        } => (
                            "pre-frontier-fallback",
                            format!("shard={shard_index} mailbox_depth={mailbox_depth}"),
                        ),
                        OverloadDisposition::ExplicitDefer { reason } => {
                            ("explicit-defer", format!("{reason:?}"))
                        }
                        OverloadDisposition::ExplicitRefuse { reason } => {
                            ("explicit-refuse", format!("{reason:?}"))
                        }
                    };
                    return json!({
                        "kind": "error",
                        "error_code": "coordinator-overload",
                        "disposition": disposition,
                        "message": detail,
                    });
                }
            };

            let (actor_created, prior_joins) = match demand {
                DemandOutcome::ActorCreated => (true, 0),
                DemandOutcome::JoinedExistingActor { prior_joins } => (false, prior_joins),
            };

            let join_request = JoinRequest {
                operation: operation_id,
                kind,
                queue_priority,
                deadline_unix_micros: None,
                presentation: compute_typed_digest("rabs.presentation.v1", b"cross-edge-v1"),
                requirements: SubscriptionRequirements::unrestricted(),
            };

            let sub_seq = guard.handoff_seq;
            guard.handoff_seq = guard.handoff_seq.saturating_add(1);

            let waiter = if let Some(flight) = guard.flights.get_mut(&action_key) {
                flight.actor.join(join_request, 1, 0);
                let waiter = if let Some(existing) = flight.subscribers.get(&operation_id.0) {
                    // Same edge re-submitting the same operation_id increments
                    // reference-counted interest on ActionActor; reuse the
                    // existing WaitCell so prior waiters are never orphaned.
                    Arc::clone(&existing.waiter)
                } else {
                    if let Some(cas) = self.coord.live_cas()
                        && let Ok(mut store) = cas.store().lock()
                    {
                        let sub_key = format!("{action_key_hex}:{}", operation_id.0);
                        let _ = store.register_edge_subscriber(edge_id, &sub_key, sub_seq);
                    }
                    let cell = Arc::new(WaitCell::new());
                    flight.subscribers.insert(
                        operation_id.0,
                        EdgeSubscriberBinding {
                            edge_id: edge_id.to_owned(),
                            waiter: Arc::clone(&cell),
                        },
                    );
                    cell
                };
                guard.registry.complete_actor_mailbox_item(&action_key);
                waiter
            } else {
                // First demand for this key: create THE authoritative ActionActor,
                // allocate a durable generation bound to the active authority,
                // and schedule ONE primary worker attempt.
                if let Err(overload) = guard.registry.admit_operation(
                    CoordinatorOperationKind::GenerationCreate,
                    exposure == ExposurePhase::PreCommit,
                ) {
                    guard.registry.retire_key(&action_key);
                    return json!({
                        "kind": "error",
                        "error_code": "coordinator-overload",
                        "disposition": format!("{overload:?}"),
                        "message": "serialized metadata writer saturated during generation create",
                    });
                }

                let cas = match self.coord.live_cas() {
                    Some(c) => c,
                    None => {
                        guard.registry.complete_serialized_writer_item();
                        guard.registry.retire_key(&action_key);
                        return json!({
                            "kind": "error",
                            "error_code": "no-cas-store",
                            "message": "coordinator has no mounted CAS store",
                        });
                    }
                };
                let auth_digest = authority_digest(&authority);
                let generation = {
                    let Ok(mut store) = cas.store().lock() else {
                        guard.registry.complete_serialized_writer_item();
                        guard.registry.retire_key(&action_key);
                        return json!({
                            "kind": "error",
                            "error_code": "store-lock-poisoned",
                            "message": "CAS store lock poisoned",
                        });
                    };
                    if let Err(err) = store.upsert_action_entry(&ActionEntryRow {
                        action_key: action_key.clone(),
                        key_epoch: descriptor.key_epoch,
                        projection_epoch: descriptor.projection_epoch,
                    }) {
                        guard.registry.complete_serialized_writer_item();
                        guard.registry.retire_key(&action_key);
                        return json!({
                            "kind": "error",
                            "error_code": "store-error",
                            "message": format!("upsert_action_entry: {err:?}"),
                        });
                    }
                    match store.allocate_bound_generation(&auth_digest, &action_key) {
                        Ok(allocated_gen) => allocated_gen,
                        Err(err) => {
                            guard.registry.complete_serialized_writer_item();
                            guard.registry.retire_key(&action_key);
                            return json!({
                                "kind": "error",
                                "error_code": "generation-allocation-failed",
                                "message": format!("allocate_bound_generation: {err:?}"),
                            });
                        }
                    }
                };
                guard.registry.complete_serialized_writer_item();

                let mut actor =
                    ActionActor::new(descriptor.clone(), &authority, &authority.cluster_id.0, 1);
                let descriptor_digest = TypedDigest {
                    algorithm: DigestAlgorithm::Sha256V1,
                    domain: DOMAIN_DESCRIPTOR,
                    bytes: actor.descriptor_digest().bytes,
                };
                actor.join(join_request, 1, 0);
                if actor.open_generation(generation) != OpenGenerationReceipt::Opened {
                    guard.registry.retire_key(&action_key);
                    return json!({
                        "kind": "error",
                        "error_code": "generation-open-failed",
                        "message": "failed to open action generation",
                    });
                }

                // Register durable edge subscriber ONLY after generation
                // allocation & opening succeeded (prevents dangling SQLite rows).
                if let Ok(mut store) = cas.store().lock() {
                    let sub_key = format!("{action_key_hex}:{}", operation_id.0);
                    let _ = store.register_edge_subscriber(edge_id, &sub_key, sub_seq);
                }

                let cell = Arc::new(WaitCell::new());
                let mut subscribers = BTreeMap::new();
                subscribers.insert(
                    operation_id.0,
                    EdgeSubscriberBinding {
                        edge_id: edge_id.to_owned(),
                        waiter: Arc::clone(&cell),
                    },
                );

                guard.flights.insert(
                    action_key.clone(),
                    InFlightAction {
                        descriptor,
                        descriptor_digest,
                        workload,
                        actor,
                        subscribers,
                        active_attempt: None,
                    },
                );
                guard.pending_dispatches.push_back(PendingDispatch {
                    action_key: action_key.clone(),
                });
                guard.registry.complete_actor_mailbox_item(&action_key);
                self.try_dispatch_pending_locked(&mut guard, &authority);
                cell
            };

            if wait_for_completion {
                SubmitPlan::Wait {
                    actor_created,
                    prior_joins,
                    coordinator_term: authority.term,
                    waiter,
                }
            } else {
                SubmitPlan::Accepted {
                    actor_created,
                    prior_joins,
                    coordinator_term: authority.term,
                }
            }
        };

        match plan {
            SubmitPlan::Accepted {
                actor_created,
                prior_joins,
                coordinator_term,
            } => json!({
                "kind": "action-accepted",
                "action_key_hex": action_key_hex,
                "operation_id": operation_id.0.to_string(),
                "actor_created": actor_created,
                "prior_joins": prior_joins,
                "coordinator_term": coordinator_term,
            }),
            SubmitPlan::Wait {
                actor_created,
                prior_joins,
                coordinator_term,
                waiter,
            } => {
                let outcome = waiter.wait().await;
                self.format_delivery_outcome(
                    &action_key_hex,
                    operation_id,
                    actor_created,
                    prior_joins,
                    coordinator_term,
                    exposure,
                    outcome,
                )
            }
        }
    }

    async fn handle_edge_await_action(
        &self,
        edge_id: &str,
        incarnation: u128,
        frame: &Value,
    ) -> Value {
        let exposure = match ExposurePhase::parse(frame["exposure"].as_str()) {
            Ok(p) => p,
            Err(msg) => {
                return json!({
                    "kind": "error",
                    "error_code": "invalid-exposure",
                    "message": msg,
                });
            }
        };
        let expected_term = frame["expected_coordinator_term"].as_u64();
        let Some(action_key_hex) = frame["action_key_hex"].as_str() else {
            return json!({
                "kind": "error",
                "error_code": "invalid-action-key",
                "message": "await-action requires action_key_hex",
            });
        };
        let action_key = match decode_digest_32(action_key_hex, DOMAIN_ACTION_KEY) {
            Ok(k) => k,
            Err(err) => {
                return json!({
                    "kind": "error",
                    "error_code": "invalid-action-key",
                    "message": err.to_string(),
                });
            }
        };
        let operation_id = match decode_u128_field(frame, "operation_id") {
            Ok(id) if id != 0 => BuildOperationId(id),
            _ => {
                return json!({
                    "kind": "error",
                    "error_code": "invalid-operation-id",
                    "message": "await-action requires nonzero operation_id",
                });
            }
        };

        let (waiter, completed, coordinator_term) = {
            let Ok(mut guard) = self.inner.lock() else {
                return json!({
                    "kind": "error",
                    "error_code": "coordinator-lock-poisoned",
                    "message": "coordinator lock unavailable",
                });
            };
            let authority = match self.verify_edge_rights_and_term(
                &guard,
                edge_id,
                incarnation,
                expected_term,
                exposure,
            ) {
                Ok(auth) => auth,
                Err(err_json) => return err_json,
            };

            if let Some(flight) = guard.flights.get(&action_key)
                && let Some(sub) = flight.subscribers.get(&operation_id.0)
                && sub.edge_id == edge_id
            {
                (Some(Arc::clone(&sub.waiter)), None, authority.term)
            } else if guard
                .completed_deliveries
                .get(&(action_key.clone(), operation_id.0))
                .is_some_and(|(owner, _)| owner == edge_id)
            {
                let outcome = guard
                    .completed_deliveries
                    .remove(&(action_key.clone(), operation_id.0))
                    .map(|(_, o)| o);
                (None, outcome, authority.term)
            } else {
                (None, None, authority.term)
            }
        };

        if let Some(outcome) = completed {
            return self.format_delivery_outcome(
                action_key_hex,
                operation_id,
                false,
                0,
                coordinator_term,
                exposure,
                outcome,
            );
        }

        if let Some(waiter) = waiter {
            let outcome = waiter.wait().await;
            return self.format_delivery_outcome(
                action_key_hex,
                operation_id,
                false,
                0,
                coordinator_term,
                exposure,
                outcome,
            );
        }

        // If the action already committed into CAS before `await-action` arrived,
        // serve directly from durable CAS!
        if let Some(cas) = self.coord.live_cas()
            && let Ok(mut store) = cas.store().lock()
            && let Ok(Some(cached)) =
                load_committed_result_from_cas(&mut *store, &action_key, coordinator_term)
        {
            return json!({
                "kind": "action-completed",
                "action_key_hex": action_key_hex,
                "operation_id": operation_id.0.to_string(),
                "actor_created": false,
                "prior_joins": 0,
                "coordinator_term": coordinator_term,
                "manifest_digest_hex": cached.manifest_digest_hex,
                "executed_by_worker": cached.executed_by_worker,
                "attempt_id": cached.attempt_id.to_string(),
                "from_cache": true,
                "outputs": encode_outputs_json(&cached.outputs),
            });
        }

        json!({
            "kind": "error",
            "error_code": "subscriber-not-found",
            "message": format!("no active subscription for operation {}", operation_id.0),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn format_delivery_outcome(
        &self,
        action_key_hex: &str,
        operation_id: BuildOperationId,
        actor_created: bool,
        prior_joins: u64,
        coordinator_term: u64,
        exposure: ExposurePhase,
        outcome: ActionDeliveryOutcome,
    ) -> Value {
        match outcome {
            ActionDeliveryOutcome::Committed(res) => json!({
                "kind": "action-completed",
                "action_key_hex": action_key_hex,
                "operation_id": operation_id.0.to_string(),
                "actor_created": actor_created,
                "prior_joins": prior_joins,
                "coordinator_term": res.coordinator_term,
                "manifest_digest_hex": res.manifest_digest_hex,
                "executed_by_worker": res.executed_by_worker,
                "attempt_id": res.attempt_id.to_string(),
                "from_cache": res.from_cache,
                "outputs": encode_outputs_json(&res.outputs),
            }),
            ActionDeliveryOutcome::Cancelled => json!({
                "kind": "action-cancelled",
                "action_key_hex": action_key_hex,
                "operation_id": operation_id.0.to_string(),
                "coordinator_term": coordinator_term,
            }),
            ActionDeliveryOutcome::Failed(reason) => json!({
                "kind": "error",
                "error_code": "action-failed",
                "message": reason,
            }),
            ActionDeliveryOutcome::CoordinatorFenced {
                expected_term,
                active_term,
            } => {
                let posture = delivery_failure_posture(exposure);
                json!({
                    "kind": "error",
                    "error_code": "stale-coordinator-term",
                    "expected_term": expected_term,
                    "active_term": active_term,
                    "exposure": exposure.as_str(),
                    "delivery_posture": posture.as_str(),
                    "message": format!(
                        "coordinator authority superseded while waiting (posture={})",
                        posture.as_str()
                    ),
                })
            }
        }
    }

    fn handle_edge_cancel_subscriber(
        &self,
        edge_id: &str,
        incarnation: u128,
        frame: &Value,
    ) -> Value {
        let expected_term = frame["expected_coordinator_term"].as_u64();
        let exposure =
            ExposurePhase::parse(frame["exposure"].as_str()).unwrap_or(ExposurePhase::PreCommit);
        let Some(action_key_hex) = frame["action_key_hex"].as_str() else {
            return json!({
                "kind": "error",
                "error_code": "invalid-action-key",
                "message": "cancel-subscriber requires action_key_hex",
            });
        };
        let action_key = match decode_digest_32(action_key_hex, DOMAIN_ACTION_KEY) {
            Ok(k) => k,
            Err(err) => {
                return json!({
                    "kind": "error",
                    "error_code": "invalid-action-key",
                    "message": err.to_string(),
                });
            }
        };
        let operation_id = match decode_u128_field(frame, "operation_id") {
            Ok(id) if id != 0 => BuildOperationId(id),
            _ => {
                return json!({
                    "kind": "error",
                    "error_code": "invalid-operation-id",
                    "message": "cancel-subscriber requires nonzero operation_id",
                });
            }
        };

        let Ok(mut guard) = self.inner.lock() else {
            return json!({
                "kind": "error",
                "error_code": "coordinator-lock-poisoned",
                "message": "coordinator lock unavailable",
            });
        };
        // Cancellation always runs on CriticalControl lane (isolated from
        // writer backpressure & telemetry floods!).
        let _ = guard
            .registry
            .admit_operation(CoordinatorOperationKind::Cancellation, false);

        if let Err(err_json) =
            self.verify_edge_rights_and_term(&guard, edge_id, incarnation, expected_term, exposure)
        {
            return err_json;
        }

        let Some(flight) = guard.flights.get_mut(&action_key) else {
            return json!({
                "kind": "cancel-ok",
                "receipt": "unknown-subscriber",
                "worker_cancelled": false,
                "remaining_subscribers": 0,
            });
        };

        // Ensure edge A cannot cancel edge B's subscriber operation!
        if let Some(sub) = flight.subscribers.get(&operation_id.0)
            && sub.edge_id != edge_id
        {
            return json!({
                "kind": "error",
                "error_code": "subscriber-owner-mismatch",
                "message": format!("edge {edge_id:?} does not own operation {}", operation_id.0),
            });
        }

        let active_gen_id = flight.actor.active_generation().map(|g| g.generation_id.0);
        let receipt = flight.actor.cancel_subscriber(operation_id);
        let fully_detached = !matches!(
            receipt,
            CancelReceipt::InterestDecremented { .. } | CancelReceipt::UnknownSubscriber
        );
        if fully_detached {
            if let Some(removed) = flight.subscribers.remove(&operation_id.0) {
                removed.waiter.resolve(ActionDeliveryOutcome::Cancelled);
            }
            if let Some(cas) = self.coord.live_cas()
                && let Ok(mut store) = cas.store().lock()
            {
                let sub_key = format!("{action_key_hex}:{}", operation_id.0);
                let _ = store.remove_edge_subscriber(edge_id, &sub_key);
            }
        }
        let remaining_subscribers = flight.subscribers.len();
        let edge_still_has_subs = flight.subscribers.values().any(|s| s.edge_id == edge_id);

        let mut worker_cancelled = false;
        let receipt_label = match receipt {
            CancelReceipt::UnknownSubscriber => "unknown-subscriber",
            CancelReceipt::InterestDecremented { .. } => "interest-decremented",
            CancelReceipt::SharedWorkContinues { .. } => "detached",
            CancelReceipt::LastInterestFinishedForCache => "last-interest-finished-for-cache",
            CancelReceipt::LastInterestCancelledGeneration => {
                // Drain worker and durably tombstone the generation + release lease!
                if let Some(active) = flight.active_attempt.as_mut()
                    && !active.cancelled
                {
                    active.cancelled = true;
                    let worker_sid = active.worker_session_id;
                    let attempt_id = active.authority.attempt_id.0;
                    let generation_id = active.authority.action_generation.generation_id.0;
                    let lease_id = active.authority.execution_lease_id.0;

                    if let Some(cas) = self.coord.live_cas()
                        && let Ok(mut store) = cas.store().lock()
                    {
                        let _ = store.tombstone_generation(generation_id);
                        let _ = store.release_lease(lease_id);
                    }
                    if let Some(worker) = guard.workers.get_mut(&worker_sid) {
                        worker_cancelled = worker.commands.push(WorkerCommand::CancelAttempt {
                            attempt_id,
                            generation_id,
                            action_key_hex: action_key_hex.to_owned(),
                            reason: "last-subscriber-cancelled".to_owned(),
                        });
                        if worker_cancelled {
                            worker.pending_cancel_acks =
                                worker.pending_cancel_acks.saturating_add(1);
                        } else {
                            worker.busy_attempts = worker.busy_attempts.saturating_sub(1);
                        }
                    }
                } else if let Some(gen_id) = active_gen_id
                    && let Some(cas) = self.coord.live_cas()
                    && let Ok(mut store) = cas.store().lock()
                {
                    let _ = store.tombstone_generation(gen_id);
                }
                "last-interest-cancelled-generation"
            }
        };

        if !edge_still_has_subs {
            guard.registry.remove_edge_from_key(edge_id, &action_key);
        }
        if receipt == CancelReceipt::LastInterestCancelledGeneration {
            guard.flights.remove(&action_key);
            guard
                .pending_dispatches
                .retain(|p| p.action_key != action_key);
            guard.registry.retire_key(&action_key);
        }

        json!({
            "kind": "cancel-ok",
            "receipt": receipt_label,
            "worker_cancelled": worker_cancelled,
            "remaining_subscribers": remaining_subscribers,
        })
    }

    fn handle_edge_begin_handoff(&self, edge_id: &str, incarnation: u128, frame: &Value) -> Value {
        let successor_incarnation = match decode_u128_field(frame, "successor_incarnation") {
            Ok(id) if id > incarnation => id,
            _ => {
                return json!({
                    "kind": "error",
                    "error_code": "invalid-successor-incarnation",
                    "message": "successor_incarnation must exceed predecessor incarnation",
                });
            }
        };
        let session_set: Vec<u128> = frame["session_set"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| {
                        v.as_str()
                            .and_then(|s| s.parse::<u128>().ok())
                            .or_else(|| v.as_u64().map(u128::from))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let deadline_delta = frame["deadline_window_seqs"].as_u64().unwrap_or(100);

        let Ok(mut guard) = self.inner.lock() else {
            return json!({
                "kind": "error",
                "error_code": "coordinator-lock-poisoned",
                "message": "coordinator lock unavailable",
            });
        };
        let _ = guard
            .registry
            .admit_operation(CoordinatorOperationKind::AuthorityFencing, false);

        let authority = match self.coord.authority() {
            Some(a) => a,
            None => {
                return json!({
                    "kind": "error",
                    "error_code": "no-coordinator-authority",
                    "message": "coordinator holds no active authority",
                });
            }
        };
        let auth_digest = authority_digest(&authority);
        let current_seq = guard.handoff_seq;
        guard.handoff_seq = guard.handoff_seq.saturating_add(1);
        let deadline_seq = current_seq.saturating_add(deadline_delta);

        let Some(edge) = guard.edges.get_mut(edge_id) else {
            return json!({
                "kind": "error",
                "error_code": "edge-not-registered",
                "message": format!("edge {edge_id:?} not registered"),
            });
        };
        let token = HandoffToken {
            edge_id: edge_id.to_owned(),
            predecessor_incarnation: incarnation,
            successor_incarnation,
            session_set: session_set.clone(),
            authorized_by: auth_digest.clone(),
        };
        let mut next_ownership = edge.ownership.clone();
        if let Err(err) = next_ownership.begin_handoff(token, &auth_digest, deadline_seq) {
            return json!({
                "kind": "error",
                "error_code": "handoff-refused",
                "message": format!("{err:?}"),
            });
        }
        if let Some(cas) = self.coord.live_cas()
            && let Ok(mut store) = cas.store().lock()
            && let Err(err) = store.begin_edge_handoff(
                &auth_digest,
                edge_id,
                successor_incarnation,
                incarnation,
                current_seq,
            )
        {
            return json!({
                "kind": "error",
                "error_code": "handoff-store-refused",
                "message": format!("{err:?}"),
            });
        }
        edge.ownership = next_ownership;
        edge.pending_handoff_successor = Some(successor_incarnation);

        json!({
            "kind": "handoff-begun",
            "edge_id": edge_id,
            "predecessor_incarnation": incarnation.to_string(),
            "successor_incarnation": successor_incarnation.to_string(),
            "deadline_seq": deadline_seq,
            "authorized_by_hex": encode_hex(&auth_digest.bytes),
        })
    }

    fn handle_edge_report_frontier(&self, edge_id: &str, incarnation: u128) -> Value {
        let Ok(mut guard) = self.inner.lock() else {
            return json!({
                "kind": "error",
                "error_code": "coordinator-lock-poisoned",
                "message": "coordinator lock unavailable",
            });
        };
        let _ = guard
            .registry
            .admit_operation(CoordinatorOperationKind::AuthorityFencing, false);

        let Some(edge) = guard.edges.get_mut(edge_id) else {
            return json!({
                "kind": "error",
                "error_code": "edge-not-registered",
                "message": format!("edge {edge_id:?} not registered"),
            });
        };
        match edge.ownership.report_frontier(incarnation) {
            Ok(()) => json!({
                "kind": "frontier-recorded",
                "edge_id": edge_id,
                "incarnation": incarnation.to_string(),
            }),
            Err(err) => json!({
                "kind": "error",
                "error_code": "edge-fenced",
                "message": format!("{err:?}"),
            }),
        }
    }

    fn handle_edge_complete_handoff(&self, edge_id: &str, incarnation: u128) -> Value {
        let Ok(mut guard) = self.inner.lock() else {
            return json!({
                "kind": "error",
                "error_code": "coordinator-lock-poisoned",
                "message": "coordinator lock unavailable",
            });
        };
        let _ = guard
            .registry
            .admit_operation(CoordinatorOperationKind::AuthorityFencing, false);
        let authority = match self.coord.authority() {
            Some(a) => a,
            None => {
                return json!({
                    "kind": "error",
                    "error_code": "no-coordinator-authority",
                    "message": "coordinator holds no active authority",
                });
            }
        };
        let auth_digest = authority_digest(&authority);
        let current_seq = guard.handoff_seq;
        guard.handoff_seq = guard.handoff_seq.saturating_add(1);

        let Some(edge) = guard.edges.get_mut(edge_id) else {
            return json!({
                "kind": "error",
                "error_code": "edge-not-registered",
                "message": format!("edge {edge_id:?} not registered"),
            });
        };
        let authorized_caller = edge.ownership.check_rights(incarnation).is_ok()
            || edge.pending_handoff_successor == Some(incarnation);
        if !authorized_caller {
            return json!({
                "kind": "error",
                "error_code": "edge-fenced",
                "message": format!(
                    "incarnation {incarnation} is neither the sole owner nor the named handoff successor"
                ),
            });
        }
        let mut next_ownership = edge.ownership.clone();
        let record: EdgeIncarnationFenceRecord = match next_ownership.complete_handoff(current_seq)
        {
            Ok(rec) => rec,
            Err(err) => {
                if matches!(err, FenceError::HandoffExpired { .. }) {
                    // Propagate expiry cleanup so the expired window closes cleanly.
                    edge.ownership = next_ownership;
                    edge.pending_handoff_successor = None;
                }
                return json!({
                    "kind": "error",
                    "error_code": "handoff-incomplete",
                    "message": format!("{err:?}"),
                });
            }
        };

        if let Some(cas) = self.coord.live_cas()
            && let Ok(mut store) = cas.store().lock()
            && let Err(err) =
                store.resolve_edge_handoff(&auth_digest, edge_id, record.owner_incarnation)
        {
            return json!({
                "kind": "error",
                "error_code": "handoff-store-refused",
                "message": format!("{err:?}"),
            });
        }
        edge.ownership = next_ownership;
        edge.pending_handoff_successor = None;

        json!({
            "kind": "handoff-completed",
            "edge_id": record.edge_id,
            "boot_generation": record.boot_generation,
            "owner_incarnation": record.owner_incarnation.to_string(),
            "fenced_incarnation": record.fenced_incarnation.to_string(),
            "fenced_at_seq": record.fenced_at_seq,
        })
    }

    fn handle_edge_local_actor_claim(
        &self,
        edge_id: &str,
        incarnation: u128,
        frame: &Value,
    ) -> Value {
        let Some(action_key_hex) = frame["action_key_hex"].as_str() else {
            return json!({
                "kind": "error",
                "error_code": "invalid-action-key",
                "message": "claim-local-actor requires action_key_hex",
            });
        };
        let action_key = match decode_digest_32(action_key_hex, DOMAIN_ACTION_KEY) {
            Ok(k) => k,
            Err(err) => {
                return json!({
                    "kind": "error",
                    "error_code": "invalid-action-key",
                    "message": err.to_string(),
                });
            }
        };
        let Ok(guard) = self.inner.lock() else {
            return json!({
                "kind": "error",
                "error_code": "coordinator-lock-poisoned",
                "message": "coordinator lock unavailable",
            });
        };
        if let Err(err_json) = self.verify_edge_rights_and_term(
            &guard,
            edge_id,
            incarnation,
            frame["expected_coordinator_term"].as_u64(),
            ExposurePhase::PreCommit,
        ) {
            return err_json;
        }
        match guard.registry.refuse_local_actor_claim(&action_key) {
            Ok(()) => json!({
                "kind": "local-claim-unowned",
                "action_key_hex": action_key_hex,
                "message": "key not currently owned; submit to coordinator instead of hosting locally",
            }),
            Err(LocalClaimRefusal { key }) => json!({
                "kind": "error",
                "error_code": "local-actor-claim-refused",
                "action_key_hex": encode_hex(&key.bytes),
                "message": "edges may never host authoritative actors for coordinator-converged keys (I5/R44)",
            }),
        }
    }

    fn fail_flight_locked(
        &self,
        guard: &mut CoordinatorInner,
        action_key: &TypedDigest,
        reason: &str,
    ) {
        if let Some(flight) = guard.flights.remove(action_key) {
            if let Some(active) = flight.active_attempt
                && let Some(cas) = self.coord.live_cas()
                && let Ok(mut store) = cas.store().lock()
            {
                let _ =
                    store.tombstone_generation(active.authority.action_generation.generation_id.0);
                let _ = store.release_lease(active.authority.execution_lease_id.0);
            }
            for (op_id, sub) in flight.subscribers {
                let outcome = ActionDeliveryOutcome::Failed(reason.to_owned());
                sub.waiter.resolve(outcome.clone());
                guard.record_completed_delivery(action_key, op_id, sub.edge_id, outcome);
            }
        }
        guard
            .pending_dispatches
            .retain(|p| p.action_key != *action_key);
        guard.registry.retire_key(action_key);
    }

    fn fail_if_live_attempt_locked(
        &self,
        guard: &mut CoordinatorInner,
        session_id: u64,
        offer_authority: &AttemptAuthority,
        reason: &str,
    ) -> bool {
        let matches_live = guard
            .flights
            .get(&offer_authority.action_key)
            .and_then(|f| f.active_attempt.as_ref())
            .is_some_and(|a| {
                a.worker_session_id == session_id
                    && a.authority.attempt_id == offer_authority.attempt_id
                    && !a.cancelled
            });
        if !matches_live {
            return false;
        }
        if let Some(w) = guard.workers.get_mut(&session_id) {
            w.busy_attempts = w.busy_attempts.saturating_sub(1);
        }
        self.fail_flight_locked(guard, &offer_authority.action_key, reason);
        true
    }

    /// Dispatch any pending flights onto available authenticated workers.
    fn try_dispatch_pending_locked(
        &self,
        guard: &mut CoordinatorInner,
        authority: &CoordinatorAuthority,
    ) {
        while let Some(pending) = guard.pending_dispatches.front() {
            let key = pending.action_key.clone();
            if !guard.flights.contains_key(&key) {
                guard.pending_dispatches.pop_front();
                continue;
            }
            // Pick the connected worker with the fewest busy attempts and an
            // open slot (deterministic tie-break by session_id).
            let chosen_sid = guard
                .workers
                .iter()
                .filter(|(_, w)| w.busy_attempts < w.slots)
                .min_by_key(|(sid, w)| (w.busy_attempts, **sid))
                .map(|(sid, _)| *sid);
            let Some(worker_sid) = chosen_sid else {
                // No idle worker right now; leave queued until a worker joins
                // or finishes an active attempt.
                break;
            };
            guard.pending_dispatches.pop_front();

            let (worker_peer_id, worker_boot_generation, worker_incarnation, worker_queue) = {
                let Some(w) = guard.workers.get(&worker_sid) else {
                    continue;
                };
                (
                    w.worker_peer_id.clone(),
                    w.boot_generation,
                    w.incarnation,
                    Arc::clone(&w.commands),
                )
            };

            let generation = match guard
                .flights
                .get(&key)
                .and_then(|f| f.actor.active_generation().cloned())
            {
                Some(g) => g,
                None => continue,
            };

            let attempt_serial = guard.next_attempt_serial;
            guard.next_attempt_serial = guard.next_attempt_serial.saturating_add(1);
            let lease_serial = guard.next_attempt_serial;
            guard.next_attempt_serial = guard.next_attempt_serial.saturating_add(1);

            let make_id = |counter: u64| (u128::from(self.boot_nonce) << 64) | u128::from(counter);
            let attempt_authority = AttemptAuthority {
                coordinator: authority.clone(),
                action_key: key.clone(),
                action_generation: generation,
                attempt_id: AttemptId(make_id(attempt_serial)),
                execution_lease_id: ExecutionLeaseId(make_id(lease_serial)),
                lease_renewal_seq: LeaseRenewalSeq(0),
                worker_peer_id: worker_peer_id.clone(),
                worker_boot_generation,
                worker_incarnation_id: worker_incarnation,
            };

            let validated = match self
                .coord
                .admit_attempt_lease(&attempt_authority, self.config.worker_lease_ttl_ms)
            {
                Ok(v) => v,
                Err(err) => {
                    self.fail_flight_locked(
                        guard,
                        &key,
                        &format!("admit_attempt_lease refused: {err:?}"),
                    );
                    continue;
                }
            };

            let Some(flight) = guard.flights.get_mut(&key) else {
                continue;
            };
            let reg_receipt = flight.actor.register_attempt(RegisterAttempt {
                validated,
                purpose: AttemptPurpose::Primary,
            });
            if reg_receipt != RegisterAttemptReceipt::Registered {
                if let Some(cas) = self.coord.live_cas()
                    && let Ok(mut store) = cas.store().lock()
                {
                    let _ = store.release_lease(attempt_authority.execution_lease_id.0);
                }
                self.fail_flight_locked(
                    guard,
                    &key,
                    &format!("actor register_attempt refused: {reg_receipt:?}"),
                );
                continue;
            }
            let _ = flight
                .actor
                .advance_attempt(attempt_authority.attempt_id, AttemptState::LeaseAccepted);
            let _ = flight
                .actor
                .advance_attempt(attempt_authority.attempt_id, AttemptState::Running);

            let descriptor_digest_hex = encode_hex(&flight.descriptor_digest.bytes);
            let workload = flight.workload.clone();
            flight.active_attempt = Some(ActiveWorkerAttempt {
                authority: attempt_authority.clone(),
                worker_session_id: worker_sid,
                cancelled: false,
            });

            if let Some(w) = guard.workers.get_mut(&worker_sid) {
                w.busy_attempts = w.busy_attempts.saturating_add(1);
            }

            let _ = worker_queue.push(WorkerCommand::DispatchAttempt {
                authority: Box::new(attempt_authority),
                descriptor_digest_hex,
                workload,
            });
        }
    }

    // -----------------------------------------------------------------------
    // Authenticated Worker Control Sessions (ALPN rabs-worker-atp/1)
    // -----------------------------------------------------------------------

    /// Authenticate and serve ONE remote worker mTLS control session
    /// (`ALPN rabs-worker-atp/1`) via [`CoordinatorSession`] + durable
    /// [`CoordLive::admit_worker_session`].
    ///
    /// # Errors
    /// Returns [`CrossEdgeError`] on mTLS failure or fatal I/O failure.
    pub async fn serve_worker_connection(
        self: Arc<Self>,
        acceptor: &TlsAcceptor,
        stream: TcpStream,
    ) -> Result<(), CrossEdgeError> {
        let peer = accept_peer(acceptor, stream).await.map_err(|err| {
            CrossEdgeError::WorkerSessionRefused(format!("worker mTLS accept: {err}"))
        })?;
        self.serve_authenticated_worker(peer).await
    }

    async fn serve_authenticated_worker(
        self: Arc<Self>,
        peer: AuthenticatedPeer,
    ) -> Result<(), CrossEdgeError> {
        let transport_id = peer.identity;
        let mut codec = JsonAtpLineCodec::new(peer.stream);

        let Some(hello) = codec.recv_json().await? else {
            return Ok(());
        };
        if hello["wire_tag"].as_u64() != Some(u64::from(WorkerFrame::Hello.wire_tag()))
            || hello["kind"] != "worker-hello"
        {
            let _ = codec
                .send_json(&json!({
                    "wire_tag": CoordinatorFrame::SessionRefused.wire_tag(),
                    "kind": "session-refused",
                    "error_code": "expected-worker-hello",
                    "message": "first worker frame must be WorkerFrame::Hello (wire_tag=1)",
                }))
                .await;
            return Ok(());
        }

        let (mut session, session_id, worker_offer, admitted_seq, commands_queue, authority) =
            match self.admit_worker_hello(transport_id, &hello) {
                Ok(admitted) => admitted,
                Err(refusal_json) => {
                    let _ = codec.send_json(&refusal_json).await;
                    return Ok(());
                }
            };

        codec
            .send_json(&json!({
                "wire_tag": CoordinatorFrame::SessionOk.wire_tag(),
                "kind": "session-ok",
                "session_id": session_id,
                "transport_version": session.grant().transport_version,
                "application_version": session.grant().application_version,
                "cluster_id": authority.cluster_id.0,
                "coordinator_term": authority.term,
                "coordinator_incarnation": authority.incarnation_id.0.to_string(),
                "authority_digest_hex": encode_hex(&authority_digest(&authority).bytes),
            }))
            .await?;

        // Drive bidirectional control session: poll both incoming worker frames
        // and coordinator-originated commands (DispatchAttempt / CancelAttempt)
        // cleanly without blocking cancels behind an idle read!
        let result = self
            .run_worker_session_loop(
                &mut codec,
                &mut session,
                session_id,
                &worker_offer,
                &commands_queue,
            )
            .await;

        // Release worker session slot, clean up any orphaned in-flight attempts
        // assigned to this disconnected worker so waiting edges never hang, and
        // release the durable worker incarnation fence on exit.
        // Note: when the coordinator itself is shutting down for restart, leave
        // active generations open in SQLite so the restarted coordinator's
        // `acquire_boot_authority` durably closes prior-authority generations!
        if let Ok(mut guard) = self.inner.lock() {
            guard.workers.remove(&session_id);
            if !guard.shutting_down {
                let orphaned_keys: Vec<TypedDigest> = guard
                    .flights
                    .iter()
                    .filter_map(|(key, flight)| {
                        flight
                            .active_attempt
                            .as_ref()
                            .filter(|att| att.worker_session_id == session_id && !att.cancelled)
                            .map(|_| key.clone())
                    })
                    .collect();
                for key in orphaned_keys {
                    self.fail_flight_locked(
                        &mut guard,
                        &key,
                        "assigned worker disconnected before commit",
                    );
                }
                if let Some(authority) = self.coord.authority() {
                    self.try_dispatch_pending_locked(&mut guard, &authority);
                }
            }
        }
        let _ = self.coord.release_worker_session(
            &worker_offer.worker_peer_id,
            worker_offer.incarnation,
            admitted_seq,
        );
        result
    }

    #[allow(clippy::type_complexity)]
    fn admit_worker_hello(
        &self,
        transport: TransportIdentity,
        hello: &Value,
    ) -> Result<
        (
            CoordinatorSession,
            u64,
            WorkerSessionOffer,
            u64,
            Arc<AsyncQueue<WorkerCommand>>,
            CoordinatorAuthority,
        ),
        Value,
    > {
        let authority = self.coord.authority().ok_or_else(|| {
            json!({
                "wire_tag": CoordinatorFrame::SessionRefused.wire_tag(),
                "kind": "session-refused",
                "error_code": "no-coordinator-authority",
                "message": "coordinator holds no active authority",
            })
        })?;
        let worker_peer_id = hello["worker_peer_id"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 128)
            .ok_or_else(|| {
                json!({
                    "wire_tag": CoordinatorFrame::SessionRefused.wire_tag(),
                    "kind": "session-refused",
                    "error_code": "invalid-worker-peer-id",
                    "message": "worker_peer_id must be non-empty",
                })
            })?
            .to_owned();
        let boot_generation = hello["boot_generation"].as_u64().unwrap_or(1);
        let incarnation = decode_u128_field(hello, "incarnation").map_err(|err| {
            json!({
                "wire_tag": CoordinatorFrame::SessionRefused.wire_tag(),
                "kind": "session-refused",
                "error_code": "invalid-worker-incarnation",
                "message": err.to_string(),
            })
        })?;
        let slots = u32::try_from(hello["slots"].as_u64().unwrap_or(1))
            .unwrap_or(1)
            .max(1);
        let canonical_namespace = hello["canonical_namespace"].as_bool().unwrap_or(true);
        let operation_id = hello["operation_id"].as_u64().unwrap_or(1);
        let token_id = hello["token_id"].as_u64().unwrap_or(1);

        let mut guard = self.inner.lock().map_err(|_| {
            json!({
                "wire_tag": CoordinatorFrame::SessionRefused.wire_tag(),
                "kind": "session-refused",
                "error_code": "coordinator-lock-poisoned",
                "message": "coordinator lock unavailable",
            })
        })?;
        if !guard.worker_pins.contains(&transport.peer_id) {
            return Err(json!({
                "wire_tag": CoordinatorFrame::SessionRefused.wire_tag(),
                "kind": "session-refused",
                "error_code": "worker-not-enrolled",
                "message": "authenticated worker SPKI pin is not enrolled",
            }));
        }

        let session_id = guard.next_session_id;
        guard.next_session_id = guard.next_session_id.saturating_add(1);

        let token = mint_capability(
            token_id,
            CapabilityKind::ExecuteAction,
            session_id,
            operation_id,
            &format!("cross-edge-worker:{worker_peer_id}"),
            100,
        )
        .map_err(|err| {
            json!({
                "wire_tag": CoordinatorFrame::SessionRefused.wire_tag(),
                "kind": "session-refused",
                "error_code": "token-mint-failed",
                "message": format!("{err:?}"),
            })
        })?;

        let claims = WorkerHelloClaims {
            versions: VersionHello {
                transport: VersionRange {
                    minimum_compatible: ATP_WIRE_VERSION,
                    current: ATP_WIRE_VERSION,
                },
                application: VersionRange {
                    minimum_compatible: WORKER_SESSION_APP_VERSION,
                    current: WORKER_SESSION_APP_VERSION,
                },
            },
            claimed_peer: transport.peer_id,
            session_id,
            operation_id,
            token,
            canonical_namespace,
            slots,
        };
        let policy = SessionPolicy {
            ours: VersionHello {
                transport: VersionRange {
                    minimum_compatible: ATP_WIRE_VERSION,
                    current: ATP_WIRE_VERSION,
                },
                application: VersionRange {
                    minimum_compatible: WORKER_SESSION_APP_VERSION,
                    current: WORKER_SESSION_APP_VERSION,
                },
            },
            revoked_token_ids: &[],
            current_seq: 1,
            required_capability: CapabilityKind::ExecuteAction,
            require_canonical: true,
            limits: DEFAULT_LIMITS,
            max_sequence_buffer: 16,
        };
        let session =
            CoordinatorSession::admit_hello(&guard.worker_identities, &transport, &claims, &policy)
                .map_err(|refusal| {
                    json!({
                        "wire_tag": CoordinatorFrame::SessionRefused.wire_tag(),
                        "kind": "session-refused",
                        "error_code": "worker-session-refused",
                        "message": format!("{refusal:?}"),
                    })
                })?;

        let worker_offer = WorkerSessionOffer {
            worker_peer_id: PeerId(worker_peer_id),
            boot_generation: WorkerBootGeneration(boot_generation),
            incarnation: WorkerIncarnationId(incarnation),
            reenrollment_proof: hello["reenrollment_proof"].as_u64(),
        };
        let (admission, admitted_seq) =
            self.coord
                .admit_worker_session(&worker_offer)
                .map_err(|err| {
                    json!({
                        "wire_tag": CoordinatorFrame::SessionRefused.wire_tag(),
                        "kind": "session-refused",
                        "error_code": "worker-fence-store-error",
                        "message": err,
                    })
                })?;
        let Some(admitted_seq) = admitted_seq else {
            return Err(json!({
                "wire_tag": CoordinatorFrame::SessionRefused.wire_tag(),
                "kind": "session-refused",
                "error_code": "worker-fence-rejected",
                "admission": format!("{admission:?}"),
                "message": format!("durable worker incarnation fence rejected session: {admission:?}"),
            }));
        };

        let commands_queue = Arc::new(AsyncQueue::new());
        guard.workers.insert(
            session_id,
            ConnectedWorker {
                worker_peer_id: worker_offer.worker_peer_id.clone(),
                boot_generation: worker_offer.boot_generation,
                incarnation: worker_offer.incarnation,
                slots,
                busy_attempts: 0,
                pending_cancel_acks: 0,
                commands: Arc::clone(&commands_queue),
            },
        );
        self.try_dispatch_pending_locked(&mut guard, &authority);

        Ok((
            session,
            session_id,
            worker_offer,
            admitted_seq,
            commands_queue,
            authority,
        ))
    }

    async fn run_worker_session_loop<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        codec: &mut JsonAtpLineCodec<S>,
        session: &mut CoordinatorSession,
        session_id: u64,
        worker_offer: &WorkerSessionOffer,
        commands_queue: &Arc<AsyncQueue<WorkerCommand>>,
    ) -> Result<(), CrossEdgeError> {
        use std::pin::pin;

        enum LoopEvent {
            Incoming(Result<Option<Value>, CrossEdgeError>),
            Outbound(Option<WorkerCommand>),
        }

        loop {
            let event = {
                let mut recv_fut = pin!(codec.recv_json());
                let mut cmd_fut = pin!(commands_queue.pop());
                poll_fn(|cx| {
                    // Prioritize coordinator control commands (especially Cancel!)
                    if let Poll::Ready(cmd) = cmd_fut.as_mut().poll(cx) {
                        return Poll::Ready(LoopEvent::Outbound(cmd));
                    }
                    if let Poll::Ready(msg) = recv_fut.as_mut().poll(cx) {
                        return Poll::Ready(LoopEvent::Incoming(msg));
                    }
                    Poll::Pending
                })
                .await
            };

            match event {
                LoopEvent::Outbound(None) => return Ok(()),
                LoopEvent::Outbound(Some(WorkerCommand::DispatchAttempt {
                    authority,
                    descriptor_digest_hex,
                    workload,
                })) => {
                    codec
                        .send_json(&json!({
                            "wire_tag": CoordinatorFrame::CanonicalExec.wire_tag(),
                            "kind": "dispatch-attempt",
                            "authority": encode_attempt_authority_json(&authority),
                            "descriptor_digest_hex": descriptor_digest_hex,
                            "workload": workload,
                        }))
                        .await?;
                }
                LoopEvent::Outbound(Some(WorkerCommand::CancelAttempt {
                    attempt_id,
                    generation_id,
                    action_key_hex,
                    reason,
                })) => {
                    codec
                        .send_json(&json!({
                            "wire_tag": CoordinatorFrame::Cancel.wire_tag(),
                            "kind": "cancel-attempt",
                            "attempt_id": attempt_id.to_string(),
                            "generation_id": generation_id.to_string(),
                            "action_key_hex": action_key_hex,
                            "reason": reason,
                        }))
                        .await?;
                }
                LoopEvent::Incoming(Err(err)) => return Err(err),
                LoopEvent::Incoming(Ok(None)) => return Ok(()),
                LoopEvent::Incoming(Ok(Some(frame))) => {
                    let reply = self.handle_worker_frame(session, session_id, worker_offer, &frame);
                    if let Some(reply) = reply {
                        codec.send_json(&reply).await?;
                    }
                }
            }
        }
    }

    fn handle_worker_frame(
        &self,
        session: &mut CoordinatorSession,
        session_id: u64,
        worker_offer: &WorkerSessionOffer,
        frame: &Value,
    ) -> Option<Value> {
        let wire_tag = u16::try_from(frame["wire_tag"].as_u64().unwrap_or(0)).unwrap_or(0);
        let sequence = frame["sequence"].as_u64().unwrap_or(1);
        let payload_len =
            u64::try_from(serde_json::to_vec(frame).map_or(0, |b| b.len())).unwrap_or(u64::MAX);

        let envelope = RabsEnvelope {
            application_version: session.grant().application_version,
            session_id: u128::from(session_id),
            authenticated_roles: vec!["worker".to_owned()],
            // R50: worker-originated frames are never authority-bearing. If a
            // hostile worker claims an authority field on the wire, pass it to
            // CoordinatorSession::admit_frame so it fails closed explicitly.
            coordinator_authority: frame
                .get("claimed_coordinator_authority")
                .filter(|v| !v.is_null())
                .and_then(|_| self.coord.authority()),
            trace_id: u128::from(sequence),
            sender: worker_offer.worker_peer_id.clone(),
            destination: PeerId("coordinator".to_owned()),
            durable_identity: Some(DurableWireIdentity {
                operation: BuildOperationId(1),
                generation: ActionGenerationId(1),
                attempt: AttemptId(1),
                lease: ExecutionLeaseId(1),
            }),
            subscriber_id: None,
            idempotency_key: u128::from(sequence),
            sequence_domain: "action-lifecycle".to_owned(),
            sequence,
            payload_length: payload_len,
            collection_counts: Vec::new(),
            nesting_depth: 4,
            manifest_fanout: 1,
            decompressed_bytes: 0,
            capability_scope: vec!["execute-action".to_owned()],
            privacy: PrivacyClass::FleetShareable,
            response_to: None,
            resume_from: None,
            unknown_authority_fields: Vec::new(),
            unknown_plain_fields: Vec::new(),
        };

        // EVERY worker frame passes CoordinatorSession::admit_frame:
        // R50 structurally rejects CoordinatorFrame::Commit (wire_tag=106)
        // with SessionRefusal::ForbiddenByRole { attempted: Commit }!
        let accepted = {
            let Ok(guard) = self.inner.lock() else {
                return Some(json!({
                    "kind": "offer-refused",
                    "error_code": "coordinator-lock-poisoned",
                    "message": "coordinator lock unavailable",
                }));
            };
            session.admit_frame(&guard.worker_identities, wire_tag, &envelope)
        };
        let accepted = match accepted {
            Ok(a) => a,
            Err(SessionRefusal::ForbiddenByRole { attempted }) => {
                return Some(json!({
                    "kind": "frame-refused",
                    "error_code": "forbidden-by-role",
                    "attempted_frame": format!("{attempted:?}"),
                    "message": format!("worker role cannot originate coordinator-only frame {attempted:?} (R50)"),
                }));
            }
            Err(refusal) => {
                return Some(json!({
                    "kind": "frame-refused",
                    "error_code": "worker-frame-refused",
                    "message": format!("{refusal:?}"),
                }));
            }
        };
        if !accepted.delivered {
            return None;
        }

        match accepted.frame {
            WorkerFrame::Heartbeat => {
                if let Ok(mut guard) = self.inner.lock() {
                    let _ = guard
                        .registry
                        .admit_operation(CoordinatorOperationKind::LeaseRenewal, false);
                }
                Some(json!({
                    "wire_tag": CoordinatorFrame::Ping.wire_tag(),
                    "kind": "heartbeat-ack",
                    "sequence": sequence,
                }))
            }
            WorkerFrame::PreparedOffer | WorkerFrame::ExecResult => {
                Some(self.handle_worker_prepared_offer(session_id, worker_offer, frame))
            }
            WorkerFrame::Error => {
                let reason = frame["message"]
                    .as_str()
                    .unwrap_or("worker reported execution failure")
                    .to_owned();
                let is_cancel_ack = frame["cancelled"].as_bool().unwrap_or(false);
                if let Ok(mut guard) = self.inner.lock() {
                    if is_cancel_ack {
                        if let Some(w) = guard.workers.get_mut(&session_id)
                            && w.pending_cancel_acks > 0
                        {
                            w.pending_cancel_acks -= 1;
                            w.busy_attempts = w.busy_attempts.saturating_sub(1);
                        }
                    } else if let Some(key_hex) = frame["action_key_hex"].as_str()
                        && let Ok(key) = decode_digest_32(key_hex, DOMAIN_ACTION_KEY)
                    {
                        let assigned_to_sender = guard
                            .flights
                            .get(&key)
                            .and_then(|f| f.active_attempt.as_ref())
                            .is_some_and(|a| a.worker_session_id == session_id && !a.cancelled);
                        if assigned_to_sender {
                            if let Some(w) = guard.workers.get_mut(&session_id) {
                                w.busy_attempts = w.busy_attempts.saturating_sub(1);
                            }
                            self.fail_flight_locked(&mut guard, &key, &reason);
                        }
                    }
                    if let Some(authority) = self.coord.authority() {
                        self.try_dispatch_pending_locked(&mut guard, &authority);
                    }
                }
                None
            }
            WorkerFrame::Hello => Some(json!({
                "kind": "frame-refused",
                "error_code": "duplicate-hello",
                "message": "worker session already admitted",
            })),
        }
    }

    fn handle_worker_prepared_offer(
        &self,
        session_id: u64,
        worker_offer: &WorkerSessionOffer,
        frame: &Value,
    ) -> Value {
        let offer_authority = match decode_attempt_authority_json(&frame["authority"]) {
            Ok(a) => a,
            Err(err) => {
                return json!({
                    "kind": "offer-refused",
                    "error_code": "invalid-offer-authority",
                    "message": err.to_string(),
                });
            }
        };
        // Fast-path G019 authority fence check BEFORE touching CAS blobs:
        // guarantees stale worker offers from a dead coordinator incarnation
        // fail closed immediately with exact offered_term & active_term!
        let held_authority = match self.coord.authority() {
            Some(a) => a,
            None => {
                if let Ok(mut guard) = self.inner.lock() {
                    self.fail_if_live_attempt_locked(
                        &mut guard,
                        session_id,
                        &offer_authority,
                        "coordinator holds no active authority",
                    );
                }
                return json!({
                    "kind": "offer-refused",
                    "error_code": "no-coordinator-authority",
                    "message": "coordinator holds no active authority",
                });
            }
        };
        if authority_digest(&offer_authority.coordinator) != authority_digest(&held_authority) {
            if let Ok(mut guard) = self.inner.lock() {
                self.fail_if_live_attempt_locked(
                    &mut guard,
                    session_id,
                    &offer_authority,
                    "offer prepared under stale coordinator authority",
                );
                self.try_dispatch_pending_locked(&mut guard, &held_authority);
            }
            return json!({
                "kind": "offer-refused",
                "error_code": "stale-coordinator-authority",
                "offered_term": offer_authority.coordinator.term,
                "active_term": held_authority.term,
                "message": format!(
                    "offer prepared under stale coordinator authority (offered term {}, active term {})",
                    offer_authority.coordinator.term, held_authority.term
                ),
            });
        }
        // Prevent cross-worker impersonation: an offer must match the
        // authenticated mTLS worker's exact peer_id, boot_generation, and
        // process incarnation! Never disturb any live flight or slot counts on
        // an impersonated offer.
        if offer_authority.worker_peer_id != worker_offer.worker_peer_id
            || offer_authority.worker_boot_generation != worker_offer.boot_generation
            || offer_authority.worker_incarnation_id != worker_offer.incarnation
        {
            return json!({
                "kind": "offer-refused",
                "error_code": "worker-identity-mismatch",
                "message": format!(
                    "offer worker tuple ({}, gen {}, inc {}) does not match authenticated session ({}, gen {}, inc {})",
                    offer_authority.worker_peer_id.0,
                    offer_authority.worker_boot_generation.0,
                    offer_authority.worker_incarnation_id.0,
                    worker_offer.worker_peer_id.0,
                    worker_offer.boot_generation.0,
                    worker_offer.incarnation.0,
                ),
            });
        }
        let outputs = match decode_outputs_json(&frame["outputs"]) {
            Ok(o) => o,
            Err(err) => {
                if let Ok(mut guard) = self.inner.lock() {
                    self.fail_if_live_attempt_locked(
                        &mut guard,
                        session_id,
                        &offer_authority,
                        &format!("worker sent invalid offer outputs: {err}"),
                    );
                    self.try_dispatch_pending_locked(&mut guard, &held_authority);
                }
                return json!({
                    "kind": "offer-refused",
                    "error_code": "invalid-offer-outputs",
                    "message": err.to_string(),
                });
            }
        };
        let worker_descriptor_digest = match frame["descriptor_digest_hex"]
            .as_str()
            .ok_or_else(|| CrossEdgeError::Protocol("missing descriptor_digest_hex".to_owned()))
            .and_then(|hex| decode_digest_32(hex, DOMAIN_DESCRIPTOR))
        {
            Ok(d) => d,
            Err(err) => {
                if let Ok(mut guard) = self.inner.lock() {
                    self.fail_if_live_attempt_locked(
                        &mut guard,
                        session_id,
                        &offer_authority,
                        &format!("worker sent invalid descriptor digest: {err}"),
                    );
                    self.try_dispatch_pending_locked(&mut guard, &held_authority);
                }
                return json!({
                    "kind": "offer-refused",
                    "error_code": "invalid-descriptor-digest",
                    "message": err.to_string(),
                });
            }
        };

        let Some(cas) = self.coord.live_cas() else {
            if let Ok(mut guard) = self.inner.lock() {
                self.fail_if_live_attempt_locked(
                    &mut guard,
                    session_id,
                    &offer_authority,
                    "coordinator has no CAS store mounted",
                );
            }
            return json!({
                "kind": "offer-refused",
                "error_code": "no-cas-store",
                "message": "no CAS store mounted",
            });
        };

        let (staging_seq, authoritative_descriptor_digest, flight_epochs) = {
            let Ok(mut guard) = self.inner.lock() else {
                return json!({
                    "kind": "offer-refused",
                    "error_code": "coordinator-lock-poisoned",
                    "message": "coordinator lock unavailable",
                });
            };
            // Verify worker's claimed descriptor digest against the
            // coordinator's authoritative in-flight descriptor BEFORE staging
            // CAS blobs so `commit_offer` is never a self-comparison tautology!
            let flight_info = guard.flights.get(&offer_authority.action_key).map(|f| {
                (
                    f.descriptor_digest.clone(),
                    (f.descriptor.key_epoch, f.descriptor.projection_epoch),
                )
            });
            if let Some((ref expected_desc, _)) = flight_info
                && *expected_desc != worker_descriptor_digest
            {
                self.fail_if_live_attempt_locked(
                    &mut guard,
                    session_id,
                    &offer_authority,
                    "worker offered mismatched descriptor digest",
                );
                self.try_dispatch_pending_locked(&mut guard, &held_authority);
                return json!({
                    "kind": "offer-refused",
                    "error_code": "descriptor-digest-mismatch",
                    "message": "worker descriptor_digest_hex does not match coordinator's authoritative action descriptor",
                });
            }
            if let Err(overload) = guard
                .registry
                .admit_operation(CoordinatorOperationKind::PublicationCommit, false)
            {
                self.fail_if_live_attempt_locked(
                    &mut guard,
                    session_id,
                    &offer_authority,
                    &format!("serialized writer saturated during commit: {overload:?}"),
                );
                self.try_dispatch_pending_locked(&mut guard, &held_authority);
                return json!({
                    "kind": "offer-refused",
                    "error_code": "coordinator-overload",
                    "message": format!("serialized writer saturated: {overload:?}"),
                });
            }
            let s = guard.next_staging_seq;
            guard.next_staging_seq = guard.next_staging_seq.saturating_add(1);
            let (auth_desc, epochs) = match flight_info {
                Some((desc, ep)) => (desc, Some(ep)),
                None => (worker_descriptor_digest, None),
            };
            (s, auth_desc, epochs)
        };

        // Stage verified output objects, evidence objects, bundle root, and
        // encoded manifest into durable LiveCas, then execute coordinator-only
        // compare-and-set commit via CoordLive::commit_offer!
        let build_result: Result<(OfferPreparedActionResult, String), String> = (|| {
            let mut store = cas
                .store()
                .lock()
                .map_err(|_| "CAS store lock poisoned".to_owned())?;

            let (key_epoch, projection_epoch) = match flight_epochs {
                Some(pair) => pair,
                None => store
                    .lookup_action(&offer_authority.action_key)
                    .map_err(|err| format!("lookup_action: {err:?}"))?
                    .map_or((1, 1), |row| (row.key_epoch, row.projection_epoch)),
            };

            let mut logical_outputs = Vec::with_capacity(outputs.len());
            let mut declared = Vec::with_capacity(outputs.len());
            for out in &outputs {
                let obj_id = store_blob_durable(cas, &mut *store, &out.bytes)?;
                let raw_path = RawBytes::from(out.virtual_path.as_bytes());
                declared.push((OutputRole::Materializable, raw_path.clone()));
                logical_outputs.push(LogicalOutput {
                    role: OutputRole::Materializable,
                    virtual_path: raw_path,
                    object: obj_id,
                });
            }
            logical_outputs
                .sort_by(|a, b| a.virtual_path.as_bytes().cmp(b.virtual_path.as_bytes()));

            store_bundle_root_durable(cas, &mut *store, &logical_outputs, staging_seq)?;

            let obs_bytes = format!(
                "rabs-cross-edge-observation-v1:{}:{}:{}",
                encode_hex(&offer_authority.action_key.bytes),
                offer_authority.worker_peer_id.0,
                offer_authority.attempt_id.0
            );
            let transcript_id = store_blob_durable(cas, &mut *store, obs_bytes.as_bytes())?;
            let snap_id = store_blob_durable(cas, &mut *store, b"rabs-snapshot-v1")?;
            let inp_id = store_blob_durable(cas, &mut *store, b"rabs-observed-inputs-v1")?;
            let proc_id = store_blob_durable(cas, &mut *store, b"rabs-process-evidence-v1")?;
            let prov_id = store_blob_durable(cas, &mut *store, b"rabs-provenance-receipt-v1")?;

            let manifest = CanonicalActionResultManifest {
                action_key: offer_authority.action_key.clone(),
                canonical_descriptor_digest: authoritative_descriptor_digest.clone(),
                key_epoch,
                projection_epoch,
                result_kind: ResultKind::Success,
                artifact_bundle_root: None,
                logical_outputs,
                semantic_result_digest: authoritative_descriptor_digest.clone(),
                observable_result_digest: authoritative_descriptor_digest.clone(),
            };
            let make_evidence = |manifest_id: &ObjectId| AttemptEvidenceBundle {
                action_key: offer_authority.action_key.clone(),
                canonical_result_manifest_id: manifest_id.clone(),
                execution_snapshot_root: snap_id.clone(),
                observed_input_report: inp_id.clone(),
                raw_process_and_event_evidence: proc_id.clone(),
                provenance_receipt: prov_id.clone(),
                incremental_snapshot: None,
            };

            // Pass 1: stamp deterministic bundle root & semantic/observable digests.
            let stamped = OfferPreparedActionResult::build(
                offer_authority.clone(),
                manifest,
                transcript_id.clone(),
                make_evidence(&transcript_id),
                transcript_id.clone(),
                transcript_id.0.clone(),
                &declared,
                Vec::new(),
            )
            .map_err(|err| format!("offer build pass 1: {err:?}"))?;

            let manifest_bytes = encode_manifest_v1(&stamped.manifest);
            let manifest_id = store_blob_durable(cas, &mut *store, &manifest_bytes)?;
            let ev_json = serde_json::to_vec(&json!({
                "kind": "rabs-attempt-evidence-bundle-v1",
                "action_key": digest_key(&offer_authority.action_key),
                "manifest": digest_key(&manifest_id.0),
            }))
            .map_err(|err| err.to_string())?;
            let evidence_id = store_blob_durable(cas, &mut *store, &ev_json)?;

            // Pass 2: final offer bound to real durable manifest_id & evidence_id.
            let offer = OfferPreparedActionResult::build(
                offer_authority.clone(),
                stamped.manifest,
                manifest_id.clone(),
                make_evidence(&manifest_id),
                evidence_id,
                transcript_id.0,
                &declared,
                Vec::new(),
            )
            .map_err(|err| format!("offer build pass 2: {err:?}"))?;
            Ok((offer, encode_hex(&manifest_id.0.bytes)))
        })();

        let (offer, manifest_digest_hex) = match build_result {
            Ok(pair) => pair,
            Err(err) => {
                if let Ok(mut guard) = self.inner.lock() {
                    guard.registry.complete_serialized_writer_item();
                    self.fail_if_live_attempt_locked(
                        &mut guard,
                        session_id,
                        &offer_authority,
                        &format!("offer staging failed: {err}"),
                    );
                    self.try_dispatch_pending_locked(&mut guard, &held_authority);
                }
                return json!({
                    "kind": "offer-refused",
                    "error_code": "offer-staging-failed",
                    "message": err,
                });
            }
        };

        let commit_res = self
            .coord
            .commit_offer(&offer, &authoritative_descriptor_digest);

        let Ok(mut guard) = self.inner.lock() else {
            return json!({
                "kind": "offer-refused",
                "error_code": "coordinator-lock-poisoned",
                "message": "coordinator lock unavailable",
            });
        };
        guard.registry.complete_serialized_writer_item();

        let action_key = offer.manifest.action_key.clone();
        let reply = match commit_res {
            Ok(PublicationOutcome::Committed(_))
            | Ok(PublicationOutcome::IdempotentEvidenceAppended) => {
                let matches_live = guard
                    .flights
                    .get(&action_key)
                    .and_then(|f| f.active_attempt.as_ref())
                    .is_some_and(|a| {
                        a.worker_session_id == session_id
                            && a.authority.attempt_id == offer.authority.attempt_id
                            && !a.cancelled
                    });
                if matches_live && let Some(w) = guard.workers.get_mut(&session_id) {
                    w.busy_attempts = w.busy_attempts.saturating_sub(1);
                }
                let committed = CommittedActionResult {
                    action_key_hex: encode_hex(&action_key.bytes),
                    manifest_digest_hex: manifest_digest_hex.clone(),
                    coordinator_term: held_authority.term,
                    executed_by_worker: offer.authority.worker_peer_id.0.clone(),
                    attempt_id: offer.authority.attempt_id.0,
                    from_cache: false,
                    outputs,
                };
                if let Some(mut flight) = guard.flights.remove(&action_key) {
                    let _ = flight.actor.advance_attempt(
                        offer.authority.attempt_id,
                        AttemptState::PreparedResultOffered,
                    );
                    let _ = flight.actor.offer_candidate(PreparedCandidateOffer {
                        generation: offer.authority.action_generation.generation_id,
                        attempt: offer.authority.attempt_id,
                        canonical_result: offer.manifest.semantic_result_digest.clone(),
                        deterministic_failure: false,
                        evidence_bundle: offer.evidence_id.0.clone(),
                        attestation: ResultAttestation {
                            isolation_attained: IsolationProfile::StrictHermeticLinux,
                            privacy_scope: "fleet".to_owned(),
                            platform: flight.descriptor.output_platform.clone(),
                        },
                    });
                    for (op_id, sub) in flight.subscribers {
                        let outcome = ActionDeliveryOutcome::Committed(committed.clone());
                        sub.waiter.resolve(outcome.clone());
                        guard.record_completed_delivery(&action_key, op_id, sub.edge_id, outcome);
                    }
                }
                guard.registry.retire_key(&action_key);
                json!({
                    "kind": "offer-committed",
                    "action_key_hex": committed.action_key_hex,
                    "manifest_digest_hex": manifest_digest_hex,
                    "coordinator_term": held_authority.term,
                })
            }
            Ok(other) => {
                self.fail_if_live_attempt_locked(
                    &mut guard,
                    session_id,
                    &offer.authority,
                    &format!("publication non-commit outcome: {other:?}"),
                );
                json!({
                    "kind": "offer-refused",
                    "error_code": "publication-non-commit",
                    "message": format!("{other:?}"),
                })
            }
            Err(CommitRefusal::StaleAuthority {
                offered_term,
                active_term,
            }) => {
                self.fail_if_live_attempt_locked(
                    &mut guard,
                    session_id,
                    &offer.authority,
                    &format!(
                        "offer prepared under stale coordinator authority (offered term {offered_term}, active term {active_term})"
                    ),
                );
                json!({
                    "kind": "offer-refused",
                    "error_code": "stale-coordinator-authority",
                    "offered_term": offered_term,
                    "active_term": active_term,
                    "message": format!(
                        "offer prepared under stale coordinator authority (offered term {offered_term}, active term {active_term})"
                    ),
                })
            }
            Err(refusal) => {
                self.fail_if_live_attempt_locked(
                    &mut guard,
                    session_id,
                    &offer.authority,
                    &format!("commit refused: {refusal}"),
                );
                json!({
                    "kind": "offer-refused",
                    "error_code": "commit-refused",
                    "message": refusal.to_string(),
                })
            }
        };

        self.try_dispatch_pending_locked(&mut guard, &held_authority);
        reply
    }
}

// ---------------------------------------------------------------------------
// Authenticated Remote Edge Client (mTLS ALPN rabs-edge-coordinator-atp/2)
// ---------------------------------------------------------------------------

/// Authenticated remote `rabs-edge` client speaking the M6 cross-edge
/// singleflight and fencing protocol to a remote `rabs-coord` over pinned mTLS.
pub struct RemoteEdgeClient {
    edge_id: String,
    incarnation: u128,
    boot_generation: u64,
    coordinator_term: u64,
    authority_digest_hex: String,
    codec: JsonAtpLineCodec<rabs_asupersync::worker_transport::SecureWorkerStream>,
}

impl RemoteEdgeClient {
    /// Connect and authenticate an independent remote edge to its pinned
    /// coordinator (`ALPN rabs-edge-coordinator-atp/2`).
    ///
    /// # Errors
    /// Returns [`CrossEdgeError`] on mTLS refusal, SPKI mismatch, or edge
    /// incarnation fence rejection.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect(
        coordinator_addr: &str,
        server_name: &str,
        tls_files: &TlsFiles,
        coordinator_pin: [u8; 32],
        edge_id: &str,
        boot_generation: u64,
        incarnation: u128,
        handoff_successor: bool,
    ) -> Result<Self, CrossEdgeError> {
        let peer =
            connect_coordinator_peer(coordinator_addr, server_name, tls_files, coordinator_pin)
                .await
                .map_err(|err| {
                    CrossEdgeError::Protocol(format!("edge connect_coordinator_peer: {err}"))
                })?;
        let mut codec = JsonAtpLineCodec::new(peer.stream);
        codec
            .send_json(&json!({
                "kind": "edge-hello",
                "protocol_version": CROSS_EDGE_PROTOCOL_VERSION,
                "edge_id": edge_id,
                "boot_generation": boot_generation,
                "incarnation": incarnation.to_string(),
                "handoff_successor": handoff_successor,
            }))
            .await?;
        let Some(reply) = codec.recv_json().await? else {
            return Err(CrossEdgeError::Transport(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "coordinator closed before edge-hello-ok",
            )));
        };
        if reply["kind"] != "edge-hello-ok" {
            return Err(parse_edge_error(&reply));
        }
        let coordinator_term = reply["coordinator_term"].as_u64().ok_or_else(|| {
            CrossEdgeError::Protocol("edge-hello-ok missing coordinator_term".to_owned())
        })?;
        let authority_digest_hex = reply["authority_digest_hex"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        let resolved_boot = reply["boot_generation"].as_u64().unwrap_or(boot_generation);
        Ok(Self {
            edge_id: edge_id.to_owned(),
            incarnation,
            boot_generation: resolved_boot,
            coordinator_term,
            authority_digest_hex,
            codec,
        })
    }

    #[must_use]
    pub fn edge_id(&self) -> &str {
        &self.edge_id
    }

    #[must_use]
    pub const fn incarnation(&self) -> u128 {
        self.incarnation
    }

    #[must_use]
    pub const fn boot_generation(&self) -> u64 {
        self.boot_generation
    }

    #[must_use]
    pub const fn coordinator_term(&self) -> u64 {
        self.coordinator_term
    }

    #[must_use]
    pub fn authority_digest_hex(&self) -> &str {
        &self.authority_digest_hex
    }

    /// Submit an action demand to the coordinator's singleflight registry.
    ///
    /// # Errors
    /// Returns [`CrossEdgeError`] on fencing, stale coordinator term, overload,
    /// cancellation, or transport failure.
    pub async fn submit_action(
        &mut self,
        request: &CrossEdgeActionRequest,
    ) -> Result<EdgeSubmissionOutcome, CrossEdgeError> {
        let mut msg = json!({
            "kind": "submit-action",
            "operation_id": request.operation_id.to_string(),
            "descriptor": encode_descriptor_json(&request.descriptor),
            "workload": request.workload,
            "subscriber_kind": encode_subscriber_kind(request.kind),
            "queue_priority": request.queue_priority,
            "exposure": request.exposure.as_str(),
            "wait": request.wait_for_completion,
        });
        if let Some(term) = request.expected_coordinator_term {
            msg["expected_coordinator_term"] = json!(term);
        }
        self.codec.send_json(&msg).await?;
        let Some(reply) = self.codec.recv_json().await? else {
            return Err(CrossEdgeError::StaleCoordinatorTerm {
                expected_term: request
                    .expected_coordinator_term
                    .unwrap_or(self.coordinator_term),
                active_term: self.coordinator_term.saturating_add(1),
                exposure: request.exposure,
                posture: delivery_failure_posture(request.exposure),
            });
        };
        parse_submission_reply(&reply)
    }

    /// Wait for completion of a previously accepted (`wait: false`) submission.
    ///
    /// # Errors
    /// Returns [`CrossEdgeError`] on cancellation, fencing, or transport error.
    pub async fn await_action(
        &mut self,
        action_key_hex: &str,
        operation_id: u128,
        exposure: ExposurePhase,
        expected_coordinator_term: Option<u64>,
    ) -> Result<EdgeSubmissionOutcome, CrossEdgeError> {
        let mut msg = json!({
            "kind": "await-action",
            "action_key_hex": action_key_hex,
            "operation_id": operation_id.to_string(),
            "exposure": exposure.as_str(),
        });
        if let Some(term) = expected_coordinator_term {
            msg["expected_coordinator_term"] = json!(term);
        }
        self.codec.send_json(&msg).await?;
        let Some(reply) = self.codec.recv_json().await? else {
            return Err(CrossEdgeError::StaleCoordinatorTerm {
                expected_term: expected_coordinator_term.unwrap_or(self.coordinator_term),
                active_term: self.coordinator_term.saturating_add(1),
                exposure,
                posture: delivery_failure_posture(exposure),
            });
        };
        parse_submission_reply(&reply)
    }

    /// Detach one subscriber's interest (reference-counted cancellation).
    ///
    /// # Errors
    /// Returns [`CrossEdgeError`] on fencing or transport error.
    pub async fn cancel_subscriber(
        &mut self,
        action_key_hex: &str,
        operation_id: u128,
    ) -> Result<EdgeCancelOutcome, CrossEdgeError> {
        self.codec
            .send_json(&json!({
                "kind": "cancel-subscriber",
                "action_key_hex": action_key_hex,
                "operation_id": operation_id.to_string(),
            }))
            .await?;
        let Some(reply) = self.codec.recv_json().await? else {
            return Err(CrossEdgeError::Transport(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "coordinator closed before cancel-ok",
            )));
        };
        if reply["kind"] != "cancel-ok" {
            return Err(parse_edge_error(&reply));
        }
        Ok(EdgeCancelOutcome {
            receipt: reply["receipt"].as_str().unwrap_or("").to_owned(),
            worker_cancelled: reply["worker_cancelled"].as_bool().unwrap_or(false),
            remaining_subscribers: usize::try_from(
                reply["remaining_subscribers"].as_u64().unwrap_or(0),
            )
            .unwrap_or(0),
        })
    }

    /// Open a bounded edge handoff window naming `successor_incarnation`.
    ///
    /// # Errors
    /// Returns [`CrossEdgeError`] on fencing/handoff refusal or transport error.
    pub async fn begin_handoff(
        &mut self,
        successor_incarnation: u128,
        session_set: &[u128],
        deadline_window_seqs: u64,
    ) -> Result<u64, CrossEdgeError> {
        let sessions: Vec<String> = session_set.iter().map(ToString::to_string).collect();
        self.codec
            .send_json(&json!({
                "kind": "begin-handoff",
                "successor_incarnation": successor_incarnation.to_string(),
                "session_set": sessions,
                "deadline_window_seqs": deadline_window_seqs,
            }))
            .await?;
        let Some(reply) = self.codec.recv_json().await? else {
            return Err(CrossEdgeError::Transport(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "coordinator closed before handoff-begun",
            )));
        };
        if reply["kind"] != "handoff-begun" {
            return Err(parse_edge_error(&reply));
        }
        Ok(reply["deadline_seq"].as_u64().unwrap_or(0))
    }

    /// Report this edge incarnation's delivery frontier during an active handoff.
    ///
    /// # Errors
    /// Returns [`CrossEdgeError`] on fencing refusal or transport error.
    pub async fn report_frontier(&mut self) -> Result<(), CrossEdgeError> {
        self.codec
            .send_json(&json!({ "kind": "report-frontier" }))
            .await?;
        let Some(reply) = self.codec.recv_json().await? else {
            return Err(CrossEdgeError::Transport(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "coordinator closed before frontier-recorded",
            )));
        };
        if reply["kind"] != "frontier-recorded" {
            return Err(parse_edge_error(&reply));
        }
        Ok(())
    }

    /// Complete the active handoff, fencing the predecessor durably and
    /// transferring sole ownership to the successor.
    ///
    /// # Errors
    /// Returns [`CrossEdgeError`] if frontiers are incomplete, expired, or
    /// fenced.
    pub async fn complete_handoff(&mut self) -> Result<EdgeIncarnationFenceRecord, CrossEdgeError> {
        self.codec
            .send_json(&json!({ "kind": "complete-handoff" }))
            .await?;
        let Some(reply) = self.codec.recv_json().await? else {
            return Err(CrossEdgeError::Transport(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "coordinator closed before handoff-completed",
            )));
        };
        if reply["kind"] != "handoff-completed" {
            return Err(parse_edge_error(&reply));
        }
        Ok(EdgeIncarnationFenceRecord {
            edge_id: reply["edge_id"].as_str().unwrap_or("").to_owned(),
            boot_generation: reply["boot_generation"].as_u64().unwrap_or(0),
            owner_incarnation: decode_u128_field(&reply, "owner_incarnation")?,
            fenced_incarnation: decode_u128_field(&reply, "fenced_incarnation")?,
            session_set: Vec::new(),
            fenced_at_seq: reply["fenced_at_seq"].as_u64().unwrap_or(0),
        })
    }

    /// Probe whether the coordinator refuses a local authoritative actor claim
    /// for `action_key_hex` (enforces I5/R44 over the wire).
    ///
    /// # Errors
    /// Returns [`CrossEdgeError::LocalActorClaimRefused`] when the coordinator
    /// owns `action_key_hex`.
    pub async fn claim_local_actor(&mut self, action_key_hex: &str) -> Result<(), CrossEdgeError> {
        self.codec
            .send_json(&json!({
                "kind": "claim-local-actor",
                "action_key_hex": action_key_hex,
            }))
            .await?;
        let Some(reply) = self.codec.recv_json().await? else {
            return Err(CrossEdgeError::Transport(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "coordinator closed before local-claim reply",
            )));
        };
        if reply["kind"] == "local-claim-unowned" {
            return Ok(());
        }
        Err(parse_edge_error(&reply))
    }

    /// Query live singleflight & fencing statistics from the coordinator.
    ///
    /// # Errors
    /// Returns [`CrossEdgeError`] on transport or protocol error.
    pub async fn query_stats(&mut self) -> Result<CoordinatorStatsSnapshot, CrossEdgeError> {
        self.codec
            .send_json(&json!({ "kind": "query-stats" }))
            .await?;
        let Some(reply) = self.codec.recv_json().await? else {
            return Err(CrossEdgeError::Transport(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "coordinator closed before stats-ok",
            )));
        };
        if reply["kind"] != "stats-ok" {
            return Err(parse_edge_error(&reply));
        }
        Ok(CoordinatorStatsSnapshot {
            cluster_id: reply["cluster_id"].as_str().unwrap_or("").to_owned(),
            coordinator_term: reply["coordinator_term"].as_u64().unwrap_or(0),
            coordinator_incarnation: decode_u128_field(&reply, "coordinator_incarnation")?,
            authority_digest_hex: reply["authority_digest_hex"]
                .as_str()
                .unwrap_or("")
                .to_owned(),
            closed_prior_generations: reply["closed_prior_generations"].as_u64().unwrap_or(0),
            active_actors: usize::try_from(reply["active_actors"].as_u64().unwrap_or(0))
                .unwrap_or(0),
            saved_submissions: reply["saved_submissions"].as_u64().unwrap_or(0),
            total_submissions: reply["total_submissions"].as_u64().unwrap_or(0),
            critical_control_processed: reply["critical_control_processed"].as_u64().unwrap_or(0),
            connected_workers: usize::try_from(reply["connected_workers"].as_u64().unwrap_or(0))
                .unwrap_or(0),
        })
    }

    /// Cleanly flush and emit TLS `close_notify`.
    ///
    /// # Errors
    /// Returns [`CrossEdgeError::Transport`] on shutdown I/O failure.
    pub async fn shutdown(mut self) -> Result<(), CrossEdgeError> {
        self.codec.shutdown().await
    }
}

fn parse_submission_reply(reply: &Value) -> Result<EdgeSubmissionOutcome, CrossEdgeError> {
    match reply["kind"].as_str() {
        Some("action-accepted") => Ok(EdgeSubmissionOutcome {
            action_key_hex: reply["action_key_hex"].as_str().unwrap_or("").to_owned(),
            operation_id: decode_u128_field(reply, "operation_id")?,
            actor_created: reply["actor_created"].as_bool().unwrap_or(false),
            prior_joins: reply["prior_joins"].as_u64().unwrap_or(0),
            coordinator_term: reply["coordinator_term"].as_u64().unwrap_or(0),
            result: None,
        }),
        Some("action-completed") => {
            let outputs = decode_outputs_json(&reply["outputs"])?;
            let action_key_hex = reply["action_key_hex"].as_str().unwrap_or("").to_owned();
            let coordinator_term = reply["coordinator_term"].as_u64().unwrap_or(0);
            let result = CommittedActionResult {
                action_key_hex: action_key_hex.clone(),
                manifest_digest_hex: reply["manifest_digest_hex"]
                    .as_str()
                    .unwrap_or("")
                    .to_owned(),
                coordinator_term,
                executed_by_worker: reply["executed_by_worker"]
                    .as_str()
                    .unwrap_or("")
                    .to_owned(),
                attempt_id: decode_u128_field(reply, "attempt_id")?,
                from_cache: reply["from_cache"].as_bool().unwrap_or(false),
                outputs,
            };
            Ok(EdgeSubmissionOutcome {
                action_key_hex,
                operation_id: decode_u128_field(reply, "operation_id")?,
                actor_created: reply["actor_created"].as_bool().unwrap_or(false),
                prior_joins: reply["prior_joins"].as_u64().unwrap_or(0),
                coordinator_term,
                result: Some(result),
            })
        }
        Some("action-cancelled") => Err(CrossEdgeError::SubscriberCancelled),
        _ => Err(parse_edge_error(reply)),
    }
}

fn parse_edge_error(reply: &Value) -> CrossEdgeError {
    let code = reply["error_code"].as_str().unwrap_or("unknown").to_owned();
    let msg = reply["message"]
        .as_str()
        .unwrap_or("unknown error")
        .to_owned();
    match code.as_str() {
        "stale-coordinator-term" => {
            let exposure = ExposurePhase::parse(reply["exposure"].as_str())
                .unwrap_or(ExposurePhase::PreCommit);
            let posture = reply["delivery_posture"]
                .as_str()
                .and_then(|s| DeliveryFailurePosture::parse(s).ok())
                .unwrap_or_else(|| delivery_failure_posture(exposure));
            CrossEdgeError::StaleCoordinatorTerm {
                expected_term: reply["expected_term"].as_u64().unwrap_or(0),
                active_term: reply["active_term"].as_u64().unwrap_or(0),
                exposure,
                posture,
            }
        }
        "edge-fenced" | "handoff-refused" | "handoff-incomplete" => {
            CrossEdgeError::EdgeFenced { code, detail: msg }
        }
        "local-actor-claim-refused" => CrossEdgeError::LocalActorClaimRefused {
            action_key_hex: reply["action_key_hex"].as_str().unwrap_or("").to_owned(),
        },
        "coordinator-overload" => CrossEdgeError::Overload {
            disposition: reply["disposition"]
                .as_str()
                .unwrap_or("overload")
                .to_owned(),
            detail: msg,
        },
        "action-failed" => CrossEdgeError::ActionFailed(msg),
        _ => CrossEdgeError::Protocol(format!("{code}: {msg}")),
    }
}

// ---------------------------------------------------------------------------
// Authenticated Remote Worker Client (mTLS ALPN rabs-worker-atp/1)
// ---------------------------------------------------------------------------

/// Authenticated remote worker client speaking the M6 worker control protocol
/// (`ALPN rabs-worker-atp/1`) to a remote `rabs-coord`.
pub struct RemoteWorkerClient {
    worker_peer_id: String,
    session_id: u64,
    coordinator_term: u64,
    next_seq: u64,
    codec: JsonAtpLineCodec<rabs_asupersync::worker_transport::SecureWorkerStream>,
}

/// Incoming command delivered by the coordinator to an authenticated worker.
#[derive(Debug, Clone)]
pub enum WorkerReceivedCommand {
    DispatchAttempt {
        authority: Box<AttemptAuthority>,
        descriptor_digest_hex: String,
        workload: Value,
    },
    CancelAttempt {
        attempt_id: u128,
        generation_id: u128,
        action_key_hex: String,
        reason: String,
    },
}

impl RemoteWorkerClient {
    /// Connect and authenticate a remote worker to the coordinator over pinned
    /// mTLS (`ALPN rabs-worker-atp/1`).
    ///
    /// # Errors
    /// Returns [`CrossEdgeError`] on mTLS refusal or durable worker fence
    /// rejection.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect(
        coordinator_addr: &str,
        server_name: &str,
        tls_files: &TlsFiles,
        worker_peer_id: &str,
        boot_generation: u64,
        incarnation: u128,
        slots: u32,
    ) -> Result<Self, CrossEdgeError> {
        let peer = connect_peer(coordinator_addr, server_name, tls_files)
            .await
            .map_err(|err| {
                CrossEdgeError::WorkerSessionRefused(format!("worker connect_peer: {err}"))
            })?;
        let mut codec = JsonAtpLineCodec::new(peer.stream);
        codec
            .send_json(&json!({
                "wire_tag": WorkerFrame::Hello.wire_tag(),
                "kind": "worker-hello",
                "worker_peer_id": worker_peer_id,
                "boot_generation": boot_generation,
                "incarnation": incarnation.to_string(),
                "slots": slots,
                "canonical_namespace": true,
            }))
            .await?;
        let Some(reply) = codec.recv_json().await? else {
            return Err(CrossEdgeError::Transport(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "coordinator closed before session-ok",
            )));
        };
        if reply["kind"] != "session-ok" {
            return Err(CrossEdgeError::WorkerSessionRefused(format!(
                "{}: {}",
                reply["error_code"].as_str().unwrap_or("refused"),
                reply["message"].as_str().unwrap_or("worker hello refused")
            )));
        }
        Ok(Self {
            worker_peer_id: worker_peer_id.to_owned(),
            session_id: reply["session_id"].as_u64().unwrap_or(0),
            coordinator_term: reply["coordinator_term"].as_u64().unwrap_or(0),
            next_seq: 1,
            codec,
        })
    }

    #[must_use]
    pub fn worker_peer_id(&self) -> &str {
        &self.worker_peer_id
    }

    #[must_use]
    pub const fn session_id(&self) -> u64 {
        self.session_id
    }

    #[must_use]
    pub const fn coordinator_term(&self) -> u64 {
        self.coordinator_term
    }

    /// Receive the next coordinator-originated command (`CanonicalExec` or `Cancel`).
    ///
    /// # Errors
    /// Returns [`CrossEdgeError`] on malformed frames or transport error.
    pub async fn next_command(&mut self) -> Result<Option<WorkerReceivedCommand>, CrossEdgeError> {
        let Some(frame) = self.codec.recv_json().await? else {
            return Ok(None);
        };
        match frame["kind"].as_str() {
            Some("dispatch-attempt") => Ok(Some(WorkerReceivedCommand::DispatchAttempt {
                authority: Box::new(decode_attempt_authority_json(&frame["authority"])?),
                descriptor_digest_hex: frame["descriptor_digest_hex"]
                    .as_str()
                    .unwrap_or("")
                    .to_owned(),
                workload: frame["workload"].clone(),
            })),
            Some("cancel-attempt") => Ok(Some(WorkerReceivedCommand::CancelAttempt {
                attempt_id: decode_u128_field(&frame, "attempt_id")?,
                generation_id: decode_u128_field(&frame, "generation_id")?,
                action_key_hex: frame["action_key_hex"].as_str().unwrap_or("").to_owned(),
                reason: frame["reason"].as_str().unwrap_or("").to_owned(),
            })),
            other => Err(CrossEdgeError::Protocol(format!(
                "unexpected coordinator frame for worker: {other:?}"
            ))),
        }
    }

    /// Submit a `WorkerFrame::PreparedOffer` carrying verified artifacts and
    /// return the coordinator's commit response (`Ok(manifest_digest_hex)`) or
    /// typed [`CrossEdgeError::CommitRefused`].
    ///
    /// # Errors
    /// Returns [`CrossEdgeError::CommitRefused`] if the coordinator fences or
    /// rejects the offer.
    pub async fn send_prepared_offer(
        &mut self,
        authority: &AttemptAuthority,
        descriptor_digest_hex: &str,
        outputs: &[VerifiedArtifact],
    ) -> Result<String, CrossEdgeError> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.codec
            .send_json(&json!({
                "wire_tag": WorkerFrame::PreparedOffer.wire_tag(),
                "kind": "prepared-offer",
                "sequence": seq,
                "authority": encode_attempt_authority_json(authority),
                "descriptor_digest_hex": descriptor_digest_hex,
                "outputs": encode_outputs_json(outputs),
            }))
            .await?;
        let Some(reply) = self.codec.recv_json().await? else {
            return Err(CrossEdgeError::Transport(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "coordinator closed before offer reply",
            )));
        };
        if reply["kind"] == "offer-committed" {
            return Ok(reply["manifest_digest_hex"]
                .as_str()
                .unwrap_or("")
                .to_owned());
        }
        Err(CrossEdgeError::CommitRefused {
            code: reply["error_code"]
                .as_str()
                .unwrap_or("offer-refused")
                .to_owned(),
            offered_term: reply["offered_term"].as_u64(),
            active_term: reply["active_term"].as_u64(),
            detail: reply["message"]
                .as_str()
                .unwrap_or("offer refused")
                .to_owned(),
        })
    }

    /// Report a non-cancellation worker execution failure for `action_key_hex`.
    ///
    /// # Errors
    /// Returns [`CrossEdgeError::Transport`] on write error.
    pub async fn report_error(
        &mut self,
        action_key_hex: &str,
        message: &str,
    ) -> Result<(), CrossEdgeError> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.codec
            .send_json(&json!({
                "wire_tag": WorkerFrame::Error.wire_tag(),
                "kind": "attempt-failed",
                "sequence": seq,
                "action_key_hex": action_key_hex,
                "cancelled": false,
                "message": message,
            }))
            .await
    }

    /// Acknowledge cancellation and resource drain after receiving
    /// `CoordinatorFrame::Cancel`.
    ///
    /// # Errors
    /// Returns [`CrossEdgeError::Transport`] on write error.
    pub async fn ack_cancelled(&mut self, action_key_hex: &str) -> Result<(), CrossEdgeError> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.codec
            .send_json(&json!({
                "wire_tag": WorkerFrame::Error.wire_tag(),
                "kind": "attempt-cancelled-ack",
                "sequence": seq,
                "action_key_hex": action_key_hex,
                "cancelled": true,
                "message": "worker drained cancelled attempt",
            }))
            .await
    }

    /// Send a raw worker frame with an explicit `wire_tag` (used to verify R50
    /// structural refusal of `CoordinatorFrame::Commit` from a worker). Does
    /// not advance the `ActionLifecycle` sequence counter when sending a
    /// coordinator-only or non-lifecycle probe tag.
    ///
    /// # Errors
    /// Returns [`CrossEdgeError`] on I/O failure.
    pub async fn send_raw_frame(
        &mut self,
        wire_tag: u16,
        body: Value,
    ) -> Result<Value, CrossEdgeError> {
        let seq = if matches!(
            WorkerFrame::from_wire_tag(wire_tag),
            Ok(WorkerFrame::ExecResult | WorkerFrame::PreparedOffer | WorkerFrame::Error)
        ) {
            let s = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            s
        } else {
            self.next_seq
        };
        let mut frame = body;
        frame["wire_tag"] = json!(wire_tag);
        frame["sequence"] = json!(seq);
        self.codec.send_json(&frame).await?;
        let Some(reply) = self.codec.recv_json().await? else {
            return Err(CrossEdgeError::Transport(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "coordinator closed before raw frame reply",
            )));
        };
        Ok(reply)
    }

    /// Cleanly flush and emit TLS `close_notify`.
    ///
    /// # Errors
    /// Returns [`CrossEdgeError::Transport`] on shutdown I/O failure.
    pub async fn shutdown(mut self) -> Result<(), CrossEdgeError> {
        self.codec.shutdown().await
    }
}

/// Helper to build a [`VerifiedArtifact`] with its canonical ATP content digest.
///
/// # Errors
/// Returns [`CrossEdgeError::Protocol`] if digest calculation fails.
pub fn make_verified_artifact(
    virtual_path: impl Into<String>,
    bytes: Vec<u8>,
) -> Result<VerifiedArtifact, CrossEdgeError> {
    let digest = digest_set(&bytes, DigestRequest::default(), None)
        .map_err(|err| CrossEdgeError::Protocol(format!("digest artifact: {err:?}")))?
        .atp_content_id;
    Ok(VerifiedArtifact {
        virtual_path: virtual_path.into(),
        content_digest_hex: encode_hex(&digest.bytes),
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync::net::TcpListener;
    use asupersync::runtime::RuntimeBuilder;
    use rabs_asupersync::daemon_runtime::block_on_top_level;
    use rabs_asupersync::worker_transport::runtime_transport_now;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    fn openssl(root: &Path, args: &[&str]) {
        let output = std::process::Command::new("openssl")
            .current_dir(root)
            .args(args)
            .output()
            .expect("openssl required for mTLS cross-edge integration tests");
        assert!(
            output.status.success(),
            "openssl {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    struct MtlsTestBundle {
        _dir: tempfile::TempDir,
        coord_tls: TlsFiles,
        coord_pin: [u8; 32],
        edge_a_tls: TlsFiles,
        edge_a_pin: [u8; 32],
        edge_b_tls: TlsFiles,
        edge_b_pin: [u8; 32],
        worker_1_tls: TlsFiles,
        worker_1_pin: [u8; 32],
        worker_2_tls: TlsFiles,
        worker_2_pin: [u8; 32],
    }

    fn generate_mtls_bundle() -> MtlsTestBundle {
        let dir = crate::test_util::private_tempdir();
        let root = dir.path();

        // Root CA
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
                "-keyout",
                "ca.key",
                "-out",
                "ca.crt",
                "-days",
                "2",
                "-subj",
                "/CN=rabs-m6-test-ca",
            ],
        );

        let issue_leaf = |name: &str, san: &str| -> (TlsFiles, [u8; 32]) {
            let ext_path = root.join(format!("{name}.ext"));
            std::fs::write(&ext_path, format!("subjectAltName={san}\n")).unwrap();
            let key_file = format!("{name}.key");
            let csr_file = format!("{name}.csr");
            let crt_file = format!("{name}.crt");
            let ext_file = format!("{name}.ext");
            openssl(
                root,
                &[
                    "req",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                    "-nodes",
                    "-keyout",
                    &key_file,
                    "-out",
                    &csr_file,
                    "-subj",
                    &format!("/CN={name}"),
                ],
            );
            openssl(
                root,
                &[
                    "x509",
                    "-req",
                    "-in",
                    &csr_file,
                    "-CA",
                    "ca.crt",
                    "-CAkey",
                    "ca.key",
                    "-CAcreateserial",
                    "-out",
                    &crt_file,
                    "-days",
                    "2",
                    "-extfile",
                    &ext_file,
                ],
            );
            let files = TlsFiles {
                ca: root.join("ca.crt"),
                certificate: root.join(&crt_file),
                private_key: root.join(&key_file),
            };
            let pin = files.local_identity().expect("local identity").peer_id;
            (files, pin)
        };

        let (coord_tls, coord_pin) = issue_leaf("coord", "DNS:localhost,IP:127.0.0.1");
        let (edge_a_tls, edge_a_pin) = issue_leaf("edge-a", "DNS:edge-a.local");
        let (edge_b_tls, edge_b_pin) = issue_leaf("edge-b", "DNS:edge-b.local");
        let (worker_1_tls, worker_1_pin) = issue_leaf("worker-1", "DNS:worker-1.local");
        let (worker_2_tls, worker_2_pin) = issue_leaf("worker-2", "DNS:worker-2.local");

        MtlsTestBundle {
            _dir: dir,
            coord_tls,
            coord_pin,
            edge_a_tls,
            edge_a_pin,
            edge_b_tls,
            edge_b_pin,
            worker_1_tls,
            worker_1_pin,
            worker_2_tls,
            worker_2_pin,
        }
    }

    fn test_runtime() -> asupersync::runtime::Runtime {
        RuntimeBuilder::new()
            .worker_threads(4)
            .build()
            .expect("test runtime")
    }

    async fn spawn_coordinator_listeners(
        handle: &asupersync::runtime::RuntimeHandle,
        coord: Arc<CrossEdgeCoordinator>,
        coord_tls: &TlsFiles,
    ) -> (String, String, Arc<std::sync::atomic::AtomicBool>) {
        let edge_acceptor = Arc::new(
            coord_tls
                .edge_coordinator_acceptor()
                .expect("edge acceptor"),
        );
        let worker_acceptor = Arc::new(coord_tls.acceptor().expect("worker acceptor"));
        let edge_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind edge listener");
        let worker_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind worker listener");
        let edge_addr = edge_listener.local_addr().unwrap().to_string();
        let worker_addr = worker_listener.local_addr().unwrap().to_string();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let edge_stop = Arc::clone(&stop);
        let edge_coord = Arc::clone(&coord);
        let handle_for_edges = handle.clone();
        handle.spawn(async move {
            loop {
                if edge_stop.load(Ordering::Relaxed) {
                    break;
                }
                match asupersync::time::timeout(
                    runtime_transport_now(),
                    Duration::from_millis(50),
                    edge_listener.accept(),
                )
                .await
                {
                    Ok(Ok((stream, _))) => {
                        let c = Arc::clone(&edge_coord);
                        let acc = Arc::clone(&edge_acceptor);
                        handle_for_edges.spawn(async move {
                            let _ = c.serve_edge_connection(&acc, stream).await;
                        });
                    }
                    Ok(Err(_)) => break,
                    Err(_) => continue,
                }
            }
        });

        let worker_stop = Arc::clone(&stop);
        let worker_coord = Arc::clone(&coord);
        let handle_for_workers = handle.clone();
        handle.spawn(async move {
            loop {
                if worker_stop.load(Ordering::Relaxed) {
                    break;
                }
                match asupersync::time::timeout(
                    runtime_transport_now(),
                    Duration::from_millis(50),
                    worker_listener.accept(),
                )
                .await
                {
                    Ok(Ok((stream, _))) => {
                        let c = Arc::clone(&worker_coord);
                        let acc = Arc::clone(&worker_acceptor);
                        handle_for_workers.spawn(async move {
                            let _ = c.serve_worker_connection(&acc, stream).await;
                        });
                    }
                    Ok(Err(_)) => break,
                    Err(_) => continue,
                }
            }
        });

        (edge_addr, worker_addr, stop)
    }

    #[test]
    fn two_edges_collapse_onto_one_worker_execution_with_verified_identical_artifacts() {
        let bundle = generate_mtls_bundle();
        let cas_dir = crate::test_util::private_tempdir();
        let rt = test_runtime();
        let handle = rt.handle();

        block_on_top_level(&rt, async move {
            let coord = CrossEdgeCoordinator::boot(
                cas_dir.path(),
                CrossEdgeCoordinatorConfig::default_with_pins(
                    "m6-singleflight-cluster",
                    vec![bundle.edge_a_pin, bundle.edge_b_pin],
                    vec![bundle.worker_1_pin, bundle.worker_2_pin],
                ),
            )
            .expect("boot coordinator");
            assert_eq!(coord.authority().unwrap().term, 1);

            let (edge_addr, worker_addr, stop) =
                spawn_coordinator_listeners(&handle, Arc::clone(&coord), &bundle.coord_tls).await;

            // Connect 2 independent authenticated mTLS workers (`worker-1`, `worker-2`)
            // and gate worker completion with a barrier so BOTH edges are guaranteed
            // to submit concurrently while the primary attempt is in flight!
            let total_worker_execs = Arc::new(AtomicUsize::new(0));
            let worker_started = Arc::new(WaitCell::<String>::new());
            let release_worker = Arc::new(WaitCell::<()>::new());

            for (w_name, w_tls, w_inc) in [
                ("worker-1", bundle.worker_1_tls.clone(), 101_u128),
                ("worker-2", bundle.worker_2_tls.clone(), 202_u128),
            ] {
                let addr = worker_addr.clone();
                let execs = Arc::clone(&total_worker_execs);
                let started = Arc::clone(&worker_started);
                let release = Arc::clone(&release_worker);
                handle.spawn(async move {
                    let mut worker = RemoteWorkerClient::connect(
                        &addr,
                        "localhost",
                        &w_tls,
                        w_name,
                        1,
                        w_inc,
                        2,
                    )
                    .await
                    .expect("worker connect");
                    while let Ok(Some(cmd)) = worker.next_command().await {
                        if let WorkerReceivedCommand::DispatchAttempt {
                            authority,
                            descriptor_digest_hex,
                            workload,
                        } = cmd
                        {
                            execs.fetch_add(1, Ordering::SeqCst);
                            started.resolve(w_name.to_owned());
                            release.wait().await;
                            let payload = format!(
                                "compiled-artifact-for:{}",
                                workload["crate"].as_str().unwrap_or("unknown")
                            );
                            let artifact =
                                make_verified_artifact("deps/libdemo.rlib", payload.into_bytes())
                                    .unwrap();
                            worker
                                .send_prepared_offer(
                                    &authority,
                                    &descriptor_digest_hex,
                                    &[artifact],
                                )
                                .await
                                .expect("worker offer committed");
                        }
                    }
                    let _ = worker.shutdown().await;
                });
            }

            // Wait until both workers are registered in the coordinator pool.
            for _ in 0..40 {
                if coord.stats_snapshot().connected_workers == 2 {
                    break;
                }
                asupersync::time::sleep(runtime_transport_now(), Duration::from_millis(15)).await;
            }
            assert_eq!(coord.stats_snapshot().connected_workers, 2);

            // Connect 2 independent authenticated mTLS edges (`edge-a` and `edge-b`).
            let mut edge_a = RemoteEdgeClient::connect(
                &edge_addr,
                "localhost",
                &bundle.edge_a_tls,
                bundle.coord_pin,
                "edge-a",
                1,
                1001,
                false,
            )
            .await
            .expect("edge-a connect");
            let mut edge_b = RemoteEdgeClient::connect(
                &edge_addr,
                "localhost",
                &bundle.edge_b_tls,
                bundle.coord_pin,
                "edge-b",
                1,
                2001,
                false,
            )
            .await
            .expect("edge-b connect");

            let descriptor = build_action_descriptor(
                ActionClass::RustcDependencyCompile,
                "rustc --crate-name demo --edition=2024",
                b"pub fn hello() -> u32 { 42 }",
                "rustc-nightly-2026-12",
                &["deps/libdemo.rlib"],
            );
            let req_a = CrossEdgeActionRequest {
                operation_id: 11,
                descriptor: descriptor.clone(),
                workload: json!({ "crate": "demo" }),
                kind: SubscriberKind::ForegroundAgent,
                queue_priority: 200,
                exposure: ExposurePhase::PreCommit,
                wait_for_completion: false,
                expected_coordinator_term: Some(1),
            };
            let req_b = CrossEdgeActionRequest {
                operation_id: 22,
                descriptor: descriptor.clone(),
                workload: json!({ "crate": "demo" }),
                kind: SubscriberKind::ForegroundAgent,
                queue_priority: 200,
                exposure: ExposurePhase::PreCommit,
                wait_for_completion: false,
                expected_coordinator_term: Some(1),
            };

            // Edge A submits first -> creates THE actor and dispatches 1 attempt.
            let acc_a = edge_a.submit_action(&req_a).await.expect("edge-a accept");
            assert!(acc_a.actor_created);
            assert_eq!(acc_a.prior_joins, 0);
            let executed_by = worker_started.wait().await;

            // Edge B submits identical action -> JOINS the existing actor (0 duplicate work!).
            let acc_b = edge_b.submit_action(&req_b).await.expect("edge-b join");
            assert!(!acc_b.actor_created);
            assert_eq!(acc_b.prior_joins, 1);
            assert_eq!(acc_a.action_key_hex, acc_b.action_key_hex);

            // I5/R44: An edge attempting to claim a local authoritative actor for
            // this coordinator-converged key MUST be refused with typed error!
            let claim_err = edge_b
                .claim_local_actor(&acc_a.action_key_hex)
                .await
                .unwrap_err();
            assert!(
                matches!(claim_err, CrossEdgeError::LocalActorClaimRefused { .. }),
                "expected LocalActorClaimRefused, got {claim_err:?}"
            );

            // Inspect live ShardedCoordinatorRegistry stats mid-flight:
            // exactly 1 actor, 1 saved submission out of 2 total!
            let stats = edge_a.query_stats().await.expect("stats");
            assert_eq!(stats.active_actors, 1);
            assert_eq!(stats.saved_submissions, 1);
            assert_eq!(stats.total_submissions, 2);

            // Release worker so the single attempt finishes and commits to CAS.
            release_worker.resolve(());

            let res_a = edge_a
                .await_action(&acc_a.action_key_hex, 11, ExposurePhase::PreCommit, Some(1))
                .await
                .expect("edge-a await")
                .result
                .expect("edge-a committed result");
            let res_b = edge_b
                .await_action(&acc_b.action_key_hex, 22, ExposurePhase::PreCommit, Some(1))
                .await
                .expect("edge-b await")
                .result
                .expect("edge-b committed result");

            // EXACTLY ONE worker execution occurred across both edges!
            assert_eq!(total_worker_execs.load(Ordering::SeqCst), 1);
            assert_eq!(res_a.executed_by_worker, executed_by);
            assert_eq!(res_b.executed_by_worker, executed_by);
            assert_eq!(res_a.attempt_id, res_b.attempt_id);
            assert_eq!(res_a.manifest_digest_hex, res_b.manifest_digest_hex);
            assert_eq!(res_a.outputs, res_b.outputs);
            assert_eq!(res_a.outputs.len(), 1);
            assert_eq!(res_a.outputs[0].virtual_path, "deps/libdemo.rlib");
            assert_eq!(res_a.outputs[0].bytes, b"compiled-artifact-for:demo");

            // Subsequent submission from edge-b hits durable CAS directly (still 1 worker exec!).
            let req_c = CrossEdgeActionRequest {
                operation_id: 33,
                descriptor,
                workload: json!({ "crate": "demo" }),
                kind: SubscriberKind::ForegroundAgent,
                queue_priority: 200,
                exposure: ExposurePhase::PreCommit,
                wait_for_completion: true,
                expected_coordinator_term: Some(1),
            };
            let res_c = edge_b
                .submit_action(&req_c)
                .await
                .expect("edge-b cache hit")
                .result
                .expect("cache result");
            assert!(res_c.from_cache);
            assert_eq!(res_c.outputs, res_a.outputs);
            assert_eq!(total_worker_execs.load(Ordering::SeqCst), 1);

            let _ = edge_a.shutdown().await;
            let _ = edge_b.shutdown().await;
            stop.store(true, Ordering::Relaxed);
            coord.shutdown();
        });
    }

    #[test]
    fn independent_edge_cancel_preserves_attempt_and_last_subscriber_cancel_drains_worker() {
        let bundle = generate_mtls_bundle();
        let cas_dir = crate::test_util::private_tempdir();
        let rt = test_runtime();
        let handle = rt.handle();

        block_on_top_level(&rt, async move {
            let coord = CrossEdgeCoordinator::boot(
                cas_dir.path(),
                CrossEdgeCoordinatorConfig::default_with_pins(
                    "m6-cancel-cluster",
                    vec![bundle.edge_a_pin, bundle.edge_b_pin],
                    vec![bundle.worker_1_pin, bundle.worker_2_pin],
                ),
            )
            .expect("boot coordinator");
            let (edge_addr, worker_addr, stop) =
                spawn_coordinator_listeners(&handle, Arc::clone(&coord), &bundle.coord_tls).await;

            // Scenario 1: Edge A cancels while Edge B remains subscribed ->
            // worker MUST NOT receive Cancel and MUST complete cleanly for Edge B!
            let w1_started = Arc::new(WaitCell::<()>::new());
            let w1_release = Arc::new(WaitCell::<()>::new());
            let w1_got_cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
            {
                let addr = worker_addr.clone();
                let tls = bundle.worker_1_tls.clone();
                let started = Arc::clone(&w1_started);
                let release = Arc::clone(&w1_release);
                let got_cancel = Arc::clone(&w1_got_cancel);
                handle.spawn(async move {
                    let mut worker = RemoteWorkerClient::connect(
                        &addr,
                        "localhost",
                        &tls,
                        "worker-1",
                        1,
                        301,
                        1,
                    )
                    .await
                    .expect("worker-1 connect");
                    if let Ok(Some(WorkerReceivedCommand::DispatchAttempt {
                        authority,
                        descriptor_digest_hex,
                        ..
                    })) = worker.next_command().await
                    {
                        started.resolve(());
                        release.wait().await;
                        // Ensure no cancel arrived while waiting
                        let artifact = make_verified_artifact(
                            "deps/libsurvive.rlib",
                            b"survived-edge-a-cancel".to_vec(),
                        )
                        .unwrap();
                        worker
                            .send_prepared_offer(&authority, &descriptor_digest_hex, &[artifact])
                            .await
                            .expect("worker-1 commit after edge-a cancel");
                    }
                    // Second task on worker-1: wait for CoordinatorFrame::Cancel!
                    if let Ok(Some(WorkerReceivedCommand::DispatchAttempt { .. })) =
                        worker.next_command().await
                    {
                        if let Ok(Some(WorkerReceivedCommand::CancelAttempt {
                            action_key_hex,
                            reason,
                            ..
                        })) = worker.next_command().await
                        {
                            assert_eq!(reason, "last-subscriber-cancelled");
                            got_cancel.store(true, Ordering::SeqCst);
                            worker
                                .ack_cancelled(&action_key_hex)
                                .await
                                .expect("ack cancel");
                        }
                    }
                    let _ = worker.shutdown().await;
                });
            }

            for _ in 0..40 {
                if coord.stats_snapshot().connected_workers == 1 {
                    break;
                }
                asupersync::time::sleep(runtime_transport_now(), Duration::from_millis(15)).await;
            }

            let mut edge_a = RemoteEdgeClient::connect(
                &edge_addr,
                "localhost",
                &bundle.edge_a_tls,
                bundle.coord_pin,
                "edge-a",
                1,
                1001,
                false,
            )
            .await
            .unwrap();
            let mut edge_b = RemoteEdgeClient::connect(
                &edge_addr,
                "localhost",
                &bundle.edge_b_tls,
                bundle.coord_pin,
                "edge-b",
                1,
                2001,
                false,
            )
            .await
            .unwrap();

            let desc1 = build_action_descriptor(
                ActionClass::RustcDependencyCompile,
                "rustc --crate-name survive",
                b"pub fn survive() {}",
                "rustc-nightly",
                &["deps/libsurvive.rlib"],
            );
            let acc_a = edge_a
                .submit_action(&CrossEdgeActionRequest {
                    operation_id: 101,
                    descriptor: desc1.clone(),
                    workload: json!({ "crate": "survive" }),
                    kind: SubscriberKind::ForegroundAgent,
                    queue_priority: 200,
                    exposure: ExposurePhase::PreCommit,
                    wait_for_completion: false,
                    expected_coordinator_term: Some(1),
                })
                .await
                .unwrap();
            w1_started.wait().await;
            let acc_b = edge_b
                .submit_action(&CrossEdgeActionRequest {
                    operation_id: 102,
                    descriptor: desc1,
                    workload: json!({ "crate": "survive" }),
                    kind: SubscriberKind::ForegroundAgent,
                    queue_priority: 200,
                    exposure: ExposurePhase::PreCommit,
                    wait_for_completion: false,
                    expected_coordinator_term: Some(1),
                })
                .await
                .unwrap();
            assert!(!acc_b.actor_created);

            // Edge A cancels -> Detached ONLY, worker NOT cancelled, 1 subscriber left!
            let cancel_a = edge_a
                .cancel_subscriber(&acc_a.action_key_hex, 101)
                .await
                .expect("edge-a cancel");
            assert_eq!(cancel_a.receipt, "detached");
            assert!(!cancel_a.worker_cancelled);
            assert_eq!(cancel_a.remaining_subscribers, 1);

            // Release worker -> Edge B gets verified committed artifact!
            w1_release.resolve(());
            let res_b = edge_b
                .await_action(
                    &acc_b.action_key_hex,
                    102,
                    ExposurePhase::PreCommit,
                    Some(1),
                )
                .await
                .expect("edge-b completes cleanly")
                .result
                .expect("result");
            assert_eq!(res_b.outputs[0].bytes, b"survived-edge-a-cancel");
            assert!(!w1_got_cancel.load(Ordering::SeqCst));

            // Scenario 2: Both Edge A and Edge B join a new action, then BOTH
            // cancel -> last subscriber triggers durable generation tombstone +
            // CoordinatorFrame::Cancel draining the worker!
            let desc2 = build_action_descriptor(
                ActionClass::RustcDependencyCompile,
                "rustc --crate-name doomed",
                b"pub fn doomed() {}",
                "rustc-nightly",
                &["deps/libdoomed.rlib"],
            );
            let d_a = edge_a
                .submit_action(&CrossEdgeActionRequest {
                    operation_id: 201,
                    descriptor: desc2.clone(),
                    workload: json!({ "crate": "doomed" }),
                    kind: SubscriberKind::ForegroundAgent,
                    queue_priority: 200,
                    exposure: ExposurePhase::PreCommit,
                    wait_for_completion: false,
                    expected_coordinator_term: Some(1),
                })
                .await
                .unwrap();
            let d_b = edge_b
                .submit_action(&CrossEdgeActionRequest {
                    operation_id: 202,
                    descriptor: desc2,
                    workload: json!({ "crate": "doomed" }),
                    kind: SubscriberKind::ForegroundAgent,
                    queue_priority: 200,
                    exposure: ExposurePhase::PreCommit,
                    wait_for_completion: false,
                    expected_coordinator_term: Some(1),
                })
                .await
                .unwrap();

            let c1 = edge_a
                .cancel_subscriber(&d_a.action_key_hex, 201)
                .await
                .unwrap();
            assert_eq!(c1.receipt, "detached");
            assert!(!c1.worker_cancelled);

            let c2 = edge_b
                .cancel_subscriber(&d_b.action_key_hex, 202)
                .await
                .unwrap();
            assert_eq!(c2.receipt, "last-interest-cancelled-generation");
            assert!(c2.worker_cancelled);
            assert_eq!(c2.remaining_subscribers, 0);

            for _ in 0..40 {
                if w1_got_cancel.load(Ordering::SeqCst) {
                    break;
                }
                asupersync::time::sleep(runtime_transport_now(), Duration::from_millis(15)).await;
            }
            assert!(
                w1_got_cancel.load(Ordering::SeqCst),
                "worker must receive CoordinatorFrame::Cancel and drain on last-subscriber cancel"
            );

            let _ = edge_a.shutdown().await;
            let _ = edge_b.shutdown().await;
            stop.store(true, Ordering::Relaxed);
            coord.shutdown();
        });
    }

    #[test]
    fn coordinator_restart_advances_term_fences_stale_offers_enforces_r50_and_edge_handoff() {
        let bundle = generate_mtls_bundle();
        let cas_dir = crate::test_util::private_tempdir();
        let cas_path: PathBuf = cas_dir.path().to_path_buf();
        let rt = test_runtime();
        let handle = rt.handle();

        block_on_top_level(&rt, async move {
            // === PHASE 1: Boot Coordinator Term 1, exercise EdgeOwnership handoff,
            //     and open an active in-flight generation + attempt under Term 1 ===
            let coord1 = CrossEdgeCoordinator::boot(
                &cas_path,
                CrossEdgeCoordinatorConfig::default_with_pins(
                    "m6-restart-cluster",
                    vec![bundle.edge_a_pin, bundle.edge_b_pin],
                    vec![bundle.worker_1_pin, bundle.worker_2_pin],
                ),
            )
            .expect("boot term 1");
            assert_eq!(coord1.authority().unwrap().term, 1);
            assert_eq!(coord1.closed_prior_generations(), 0);

            let (edge_addr_1, worker_addr_1, stop_1) =
                spawn_coordinator_listeners(&handle, Arc::clone(&coord1), &bundle.coord_tls).await;

            // Connect worker-1 under Term 1 and capture its dispatched Term-1 AttemptAuthority
            // WITHOUT committing it yet (simulating an in-flight worker across a coordinator crash!).
            let captured_term1_dispatch = Arc::new(WaitCell::<(AttemptAuthority, String)>::new());
            let r50_verified = Arc::new(WaitCell::<Value>::new());
            let coord1_stopped = Arc::new(WaitCell::<()>::new());
            {
                let addr = worker_addr_1.clone();
                let tls = bundle.worker_1_tls.clone();
                let cap = Arc::clone(&captured_term1_dispatch);
                let r50 = Arc::clone(&r50_verified);
                let hold_until_restart = Arc::clone(&coord1_stopped);
                handle.spawn(async move {
                    let mut worker = RemoteWorkerClient::connect(
                        &addr,
                        "localhost",
                        &tls,
                        "worker-1",
                        1,
                        501,
                        2,
                    )
                    .await
                    .expect("worker-1 term 1 connect");

                    // Prove R50 structural enforcement: a worker sending
                    // CoordinatorFrame::Commit (wire_tag=106) is refused with ForbiddenByRole!
                    let reply = worker
                        .send_raw_frame(
                            CoordinatorFrame::Commit.wire_tag(),
                            json!({ "kind": "illegal-commit" }),
                        )
                        .await
                        .expect("raw frame reply");
                    r50.resolve(reply);

                    if let Ok(Some(WorkerReceivedCommand::DispatchAttempt {
                        authority,
                        descriptor_digest_hex,
                        ..
                    })) = worker.next_command().await
                    {
                        cap.resolve((*authority, descriptor_digest_hex));
                    }
                    // Keep the in-flight worker connected until coord1 shuts down,
                    // matching a real coordinator crash/restart mid-attempt.
                    hold_until_restart.wait().await;
                    let _ = worker.shutdown().await;
                });
            }

            let r50_reply = r50_verified.wait().await;
            assert_eq!(r50_reply["kind"], "frame-refused");
            assert_eq!(r50_reply["error_code"], "forbidden-by-role");
            assert_eq!(r50_reply["attempted_frame"], "Commit");

            // Exercise full C025 EdgeOwnership bounded handoff on edge-a:
            // predecessor incarnation 10 -> successor incarnation 11.
            let mut edge_a_old = RemoteEdgeClient::connect(
                &edge_addr_1,
                "localhost",
                &bundle.edge_a_tls,
                bundle.coord_pin,
                "edge-a",
                1,
                10,
                false,
            )
            .await
            .expect("edge-a pred connect");
            let mut edge_a_new = RemoteEdgeClient::connect(
                &edge_addr_1,
                "localhost",
                &bundle.edge_a_tls,
                bundle.coord_pin,
                "edge-a",
                1,
                11,
                true,
            )
            .await
            .expect("edge-a succ connect");

            edge_a_old
                .begin_handoff(11, &[1, 2], 50)
                .await
                .expect("begin handoff");

            let desc = build_action_descriptor(
                ActionClass::RustcDependencyCompile,
                "rustc --crate-name fenced",
                b"pub fn fenced() {}",
                "rustc-nightly",
                &["deps/libfenced.rlib"],
            );

            // While handoff window is open, successor (incarnation 11) is REFUSED rights!
            let premature_err = edge_a_new
                .submit_action(&CrossEdgeActionRequest {
                    operation_id: 900,
                    descriptor: desc.clone(),
                    workload: json!({ "crate": "fenced" }),
                    kind: SubscriberKind::ForegroundAgent,
                    queue_priority: 200,
                    exposure: ExposurePhase::PreCommit,
                    wait_for_completion: false,
                    expected_coordinator_term: Some(1),
                })
                .await
                .unwrap_err();
            assert!(
                matches!(premature_err, CrossEdgeError::EdgeFenced { .. }),
                "successor before fence must fail closed: {premature_err:?}"
            );

            // Completing before both frontiers report fails with FrontiersIncomplete!
            assert!(edge_a_old.complete_handoff().await.is_err());

            // Both incarnations report frontiers -> complete_handoff fences predecessor 10!
            edge_a_old.report_frontier().await.unwrap();
            edge_a_new.report_frontier().await.unwrap();
            let fence_rec = edge_a_old
                .complete_handoff()
                .await
                .expect("complete handoff");
            assert_eq!(fence_rec.owner_incarnation, 11);
            assert_eq!(fence_rec.fenced_incarnation, 10);
            assert_eq!(fence_rec.boot_generation, 2);

            // Fenced predecessor (10) is now REFUSED on every subsequent request!
            let pred_err = edge_a_old
                .submit_action(&CrossEdgeActionRequest {
                    operation_id: 901,
                    descriptor: desc.clone(),
                    workload: json!({ "crate": "fenced" }),
                    kind: SubscriberKind::ForegroundAgent,
                    queue_priority: 200,
                    exposure: ExposurePhase::PreCommit,
                    wait_for_completion: false,
                    expected_coordinator_term: Some(1),
                })
                .await
                .unwrap_err();
            assert!(
                matches!(pred_err, CrossEdgeError::EdgeFenced { .. }),
                "fenced predecessor must be rejected: {pred_err:?}"
            );

            // New owner (11) succeeds and opens an active Term-1 generation dispatched to worker-1!
            let acc_term1 = edge_a_new
                .submit_action(&CrossEdgeActionRequest {
                    operation_id: 902,
                    descriptor: desc.clone(),
                    workload: json!({ "crate": "fenced" }),
                    kind: SubscriberKind::ForegroundAgent,
                    queue_priority: 200,
                    exposure: ExposurePhase::PreCommit,
                    wait_for_completion: false,
                    expected_coordinator_term: Some(1),
                })
                .await
                .expect("new sole owner submits under term 1");
            assert!(acc_term1.actor_created);

            let (stale_term1_authority, stale_desc_digest) = captured_term1_dispatch.wait().await;
            assert_eq!(stale_term1_authority.coordinator.term, 1);

            // Shutdown Coordinator Term 1 cleanly (releasing exclusive LiveCas mount lock).
            let _ = edge_a_old.shutdown().await;
            let _ = edge_a_new.shutdown().await;
            stop_1.store(true, Ordering::Relaxed);
            coord1.shutdown();
            coord1_stopped.resolve(());
            // Give listener accept tasks a tick to drop their Arc<CrossEdgeCoordinator>.
            drop(coord1);
            asupersync::time::sleep(runtime_transport_now(), Duration::from_millis(120)).await;

            // === PHASE 2: Restart Coordinator over the SAME persistent SQLite CAS ===
            let coord2 = CrossEdgeCoordinator::boot(
                &cas_path,
                CrossEdgeCoordinatorConfig::default_with_pins(
                    "m6-restart-cluster",
                    vec![bundle.edge_a_pin, bundle.edge_b_pin],
                    vec![bundle.worker_1_pin, bundle.worker_2_pin],
                ),
            )
            .expect("boot term 2 over persistent SQLite CAS");
            assert_eq!(
                coord2.authority().unwrap().term,
                2,
                "restarting coordinator must advance durable term 1 -> 2"
            );
            assert!(
                coord2.closed_prior_generations() >= 1,
                "restarting coordinator must durably close prior active generations (got {})",
                coord2.closed_prior_generations()
            );

            let (edge_addr_2, worker_addr_2, stop_2) =
                spawn_coordinator_listeners(&handle, Arc::clone(&coord2), &bundle.coord_tls).await;

            // 1. Stale worker-1 reconnects to Term 2 coordinator (boot_gen 2) and
            //    attempts to offer its stale Term-1 prepared result -> MUST be refused
            //    with typed `stale-coordinator-authority` (offered_term=1, active_term=2)!
            let mut worker_after_restart = RemoteWorkerClient::connect(
                &worker_addr_2,
                "localhost",
                &bundle.worker_1_tls,
                "worker-1",
                2,
                502,
                2,
            )
            .await
            .expect("worker-1 reconnect under term 2");
            assert_eq!(worker_after_restart.coordinator_term(), 2);

            let stale_artifact =
                make_verified_artifact("deps/libfenced.rlib", b"stale-term-1-bytes".to_vec())
                    .unwrap();
            let offer_err = worker_after_restart
                .send_prepared_offer(
                    &stale_term1_authority,
                    &stale_desc_digest,
                    &[stale_artifact],
                )
                .await
                .unwrap_err();
            match offer_err {
                CrossEdgeError::CommitRefused {
                    code,
                    offered_term,
                    active_term,
                    ..
                } => {
                    assert_eq!(code, "stale-coordinator-authority");
                    assert_eq!(offered_term, Some(1));
                    assert_eq!(active_term, Some(2));
                }
                other => {
                    panic!("expected CommitRefused(stale-coordinator-authority), got {other:?}")
                }
            }

            // Confirm NOTHING was published to the durable CAS index by the stale offer!
            {
                let cas = coord2.coord_live().live_cas().unwrap();
                let mut store = cas.store().lock().unwrap();
                assert!(
                    !store
                        .has_publication(&stale_term1_authority.action_key)
                        .unwrap(),
                    "stale Term-1 offer must never publish under Term 2"
                );
            }

            // 2. Durable edge fence survives restart: fenced predecessor incarnation 10
            //    is STILL refused at handshake on the restarted coordinator!
            let pred_restart_err = RemoteEdgeClient::connect(
                &edge_addr_2,
                "localhost",
                &bundle.edge_a_tls,
                bundle.coord_pin,
                "edge-a",
                1,
                10,
                false,
            )
            .await
            .err()
            .expect("fenced predecessor 10 must remain rejected after coordinator restart");
            assert!(
                matches!(pred_restart_err, CrossEdgeError::EdgeFenced { .. }),
                "expected EdgeFenced after restart, got {pred_restart_err:?}"
            );

            // 3. Old edge holding stale term=1 is fenced with typed pre-commit
            //    fail-open vs post-commit fail-closed posture!
            let mut edge_a_reconnected = RemoteEdgeClient::connect(
                &edge_addr_2,
                "localhost",
                &bundle.edge_a_tls,
                bundle.coord_pin,
                "edge-a",
                2,
                11,
                false,
            )
            .await
            .expect("edge-a incarnation 11 connects to term 2");
            assert_eq!(edge_a_reconnected.coordinator_term(), 2);

            // Pre-commit stale term -> FailOpenLocalFallback!
            let pre_err = edge_a_reconnected
                .submit_action(&CrossEdgeActionRequest {
                    operation_id: 910,
                    descriptor: desc.clone(),
                    workload: json!({ "crate": "fenced" }),
                    kind: SubscriberKind::ForegroundAgent,
                    queue_priority: 200,
                    exposure: ExposurePhase::PreCommit,
                    wait_for_completion: true,
                    expected_coordinator_term: Some(1),
                })
                .await
                .unwrap_err();
            assert!(
                matches!(
                    pre_err,
                    CrossEdgeError::StaleCoordinatorTerm {
                        expected_term: 1,
                        active_term: 2,
                        exposure: ExposurePhase::PreCommit,
                        posture: DeliveryFailurePosture::FailOpenLocalFallback,
                    }
                ),
                "pre-commit stale term must fail open safely: {pre_err:?}"
            );

            // Post-commit exposed stale term -> FailClosedNoRerun!
            let post_err = edge_a_reconnected
                .submit_action(&CrossEdgeActionRequest {
                    operation_id: 911,
                    descriptor: desc,
                    workload: json!({ "crate": "fenced" }),
                    kind: SubscriberKind::ForegroundAgent,
                    queue_priority: 200,
                    exposure: ExposurePhase::PostCommitExposed,
                    wait_for_completion: true,
                    expected_coordinator_term: Some(1),
                })
                .await
                .unwrap_err();
            assert!(
                matches!(
                    post_err,
                    CrossEdgeError::StaleCoordinatorTerm {
                        expected_term: 1,
                        active_term: 2,
                        exposure: ExposurePhase::PostCommitExposed,
                        posture: DeliveryFailurePosture::FailClosedNoRerun,
                    }
                ),
                "post-commit exposed stale term must fail closed without local rerun: {post_err:?}"
            );

            let _ = worker_after_restart.shutdown().await;
            let _ = edge_a_reconnected.shutdown().await;
            stop_2.store(true, Ordering::Relaxed);
            coord2.shutdown();
        });
    }

    #[test]
    fn worker_impersonation_descriptor_mismatch_multi_interest_and_disconnect_hardening() {
        let bundle = generate_mtls_bundle();
        let cas_dir = crate::test_util::private_tempdir();
        let rt = test_runtime();
        let handle = rt.handle();

        block_on_top_level(&rt, async move {
            let coord = CrossEdgeCoordinator::boot(
                cas_dir.path(),
                CrossEdgeCoordinatorConfig::default_with_pins(
                    "m6-hardening-cluster",
                    vec![bundle.edge_a_pin],
                    vec![bundle.worker_1_pin, bundle.worker_2_pin],
                ),
            )
            .expect("boot coordinator");
            let (edge_addr, worker_addr, stop) =
                spawn_coordinator_listeners(&handle, Arc::clone(&coord), &bundle.coord_tls).await;

            // Connect worker-1 (1 slot so any slot leak immediately stalls!)
            // and worker-2 (1 slot, used to attempt cross-worker impersonation
            // and spoofed WorkerFrame::Error).
            let mut w1 = RemoteWorkerClient::connect(
                &worker_addr,
                "localhost",
                &bundle.worker_1_tls,
                "worker-1",
                1,
                701,
                1,
            )
            .await
            .expect("worker-1 connect");
            let mut w2 = RemoteWorkerClient::connect(
                &worker_addr,
                "localhost",
                &bundle.worker_2_tls,
                "worker-2",
                1,
                702,
                1,
            )
            .await
            .expect("worker-2 connect");

            let mut edge_a = RemoteEdgeClient::connect(
                &edge_addr,
                "localhost",
                &bundle.edge_a_tls,
                bundle.coord_pin,
                "edge-a",
                1,
                7001,
                false,
            )
            .await
            .expect("edge-a connect");

            // === 1. Cross-worker impersonation & spoofed WorkerFrame::Error ===
            let desc_a = build_action_descriptor(
                ActionClass::RustcDependencyCompile,
                "rustc --crate-name spoof_guard",
                b"pub fn spoof_guard() {}",
                "rustc-nightly",
                &["deps/libspoof_guard.rlib"],
            );
            let acc_a = edge_a
                .submit_action(&CrossEdgeActionRequest {
                    operation_id: 1001,
                    descriptor: desc_a,
                    workload: json!({ "crate": "spoof_guard" }),
                    kind: SubscriberKind::ForegroundAgent,
                    queue_priority: 200,
                    exposure: ExposurePhase::PreCommit,
                    wait_for_completion: false,
                    expected_coordinator_term: Some(1),
                })
                .await
                .expect("submit action A");

            // Deterministic tie-break picks lower session_id -> worker-1.
            let (auth_a, desc_hex_a) = match w1.next_command().await.unwrap() {
                Some(WorkerReceivedCommand::DispatchAttempt {
                    authority,
                    descriptor_digest_hex,
                    ..
                }) => (*authority, descriptor_digest_hex),
                other => panic!("expected DispatchAttempt on worker-1, got {other:?}"),
            };

            // Rogue worker-2 sends spoofed WorkerFrame::Error for worker-1's action ->
            // coordinator MUST ignore it without cancelling worker-1's flight!
            w2.report_error(&acc_a.action_key_hex, "rogue worker-2 spoofed error")
                .await
                .expect("send spoofed error");
            // Rogue worker-2 tries to submit worker-1's AttemptAuthority ->
            // MUST fail closed with `worker-identity-mismatch`!
            let spoof_artifact =
                make_verified_artifact("deps/libspoof_guard.rlib", b"poison".to_vec()).unwrap();
            let spoof_err = w2
                .send_prepared_offer(&auth_a, &desc_hex_a, &[spoof_artifact])
                .await
                .unwrap_err();
            assert!(
                matches!(
                    spoof_err,
                    CrossEdgeError::CommitRefused { ref code, .. }
                        if code == "worker-identity-mismatch"
                ),
                "expected worker-identity-mismatch, got {spoof_err:?}"
            );

            // Legitimate worker-1 still commits cleanly and edge-a receives its artifact!
            let real_artifact =
                make_verified_artifact("deps/libspoof_guard.rlib", b"authentic".to_vec()).unwrap();
            w1.send_prepared_offer(&auth_a, &desc_hex_a, &[real_artifact])
                .await
                .expect("authentic worker-1 commit succeeds after rogue attempts");
            let res_a = edge_a
                .await_action(
                    &acc_a.action_key_hex,
                    1001,
                    ExposurePhase::PreCommit,
                    Some(1),
                )
                .await
                .expect("edge-a gets authentic commit")
                .result
                .expect("result");
            assert_eq!(res_a.outputs[0].bytes, b"authentic");

            // Disconnect worker-2 so only 1-slot worker-1 remains (proves slot
            // accounting never leaks across rejected offers or multi-interest).
            let _ = w2.shutdown().await;
            for _ in 0..40 {
                if coord.stats_snapshot().connected_workers == 1 {
                    break;
                }
                asupersync::time::sleep(runtime_transport_now(), Duration::from_millis(15)).await;
            }
            assert_eq!(coord.stats_snapshot().connected_workers, 1);

            // === 2. Tampered worker descriptor_digest_hex refused BEFORE staging ===
            let desc_b = build_action_descriptor(
                ActionClass::RustcDependencyCompile,
                "rustc --crate-name desc_mismatch",
                b"pub fn desc_mismatch() {}",
                "rustc-nightly",
                &["deps/libdesc_mismatch.rlib"],
            );
            let acc_b = edge_a
                .submit_action(&CrossEdgeActionRequest {
                    operation_id: 1002,
                    descriptor: desc_b,
                    workload: json!({ "crate": "desc_mismatch" }),
                    kind: SubscriberKind::ForegroundAgent,
                    queue_priority: 200,
                    exposure: ExposurePhase::PreCommit,
                    wait_for_completion: false,
                    expected_coordinator_term: Some(1),
                })
                .await
                .expect("submit action B");

            let auth_b = match w1.next_command().await.unwrap() {
                Some(WorkerReceivedCommand::DispatchAttempt { authority, .. }) => *authority,
                other => panic!("expected DispatchAttempt B, got {other:?}"),
            };
            let bogus_desc_hex = encode_hex(&[0xABu8; 32]);
            let art_b =
                make_verified_artifact("deps/libdesc_mismatch.rlib", b"tampered".to_vec()).unwrap();
            let mismatch_err = w1
                .send_prepared_offer(&auth_b, &bogus_desc_hex, &[art_b])
                .await
                .unwrap_err();
            assert!(
                matches!(
                    mismatch_err,
                    CrossEdgeError::CommitRefused { ref code, .. }
                        if code == "descriptor-digest-mismatch"
                ),
                "expected descriptor-digest-mismatch, got {mismatch_err:?}"
            );
            // Edge-a calling await_action after failure MUST receive ActionFailed
            // from completed_deliveries (never hang and never subscriber-not-found!).
            let edge_b_err = edge_a
                .await_action(
                    &acc_b.action_key_hex,
                    1002,
                    ExposurePhase::PreCommit,
                    Some(1),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(edge_b_err, CrossEdgeError::ActionFailed(_)),
                "expected ActionFailed after descriptor mismatch, got {edge_b_err:?}"
            );

            // === 3. Multi-interest same operation_id + InterestDecremented ===
            // (Also proves worker-1's single slot was cleanly released after B!)
            let desc_c = build_action_descriptor(
                ActionClass::RustcDependencyCompile,
                "rustc --crate-name multi_interest",
                b"pub fn multi_interest() {}",
                "rustc-nightly",
                &["deps/libmulti_interest.rlib"],
            );
            let acc_c1 = edge_a
                .submit_action(&CrossEdgeActionRequest {
                    operation_id: 1003,
                    descriptor: desc_c.clone(),
                    workload: json!({ "crate": "multi_interest" }),
                    kind: SubscriberKind::ForegroundAgent,
                    queue_priority: 200,
                    exposure: ExposurePhase::PreCommit,
                    wait_for_completion: false,
                    expected_coordinator_term: Some(1),
                })
                .await
                .expect("submit C interest #1");
            let acc_c2 = edge_a
                .submit_action(&CrossEdgeActionRequest {
                    operation_id: 1003,
                    descriptor: desc_c,
                    workload: json!({ "crate": "multi_interest" }),
                    kind: SubscriberKind::ForegroundAgent,
                    queue_priority: 200,
                    exposure: ExposurePhase::PreCommit,
                    wait_for_completion: false,
                    expected_coordinator_term: Some(1),
                })
                .await
                .expect("submit C interest #2");
            assert!(!acc_c2.actor_created);

            let (auth_c, desc_hex_c) = match w1.next_command().await.unwrap() {
                Some(WorkerReceivedCommand::DispatchAttempt {
                    authority,
                    descriptor_digest_hex,
                    ..
                }) => (*authority, descriptor_digest_hex),
                other => panic!("expected DispatchAttempt C on freed slot, got {other:?}"),
            };

            // First cancel decrements interest 2 -> 1 WITHOUT dropping subscriber binding!
            let dec = edge_a
                .cancel_subscriber(&acc_c1.action_key_hex, 1003)
                .await
                .expect("decrement interest");
            assert_eq!(dec.receipt, "interest-decremented");
            assert!(!dec.worker_cancelled);
            assert_eq!(dec.remaining_subscribers, 1);

            let art_c =
                make_verified_artifact("deps/libmulti_interest.rlib", b"still-alive".to_vec())
                    .unwrap();
            w1.send_prepared_offer(&auth_c, &desc_hex_c, &[art_c])
                .await
                .expect("commit C");
            let res_c = edge_a
                .await_action(
                    &acc_c1.action_key_hex,
                    1003,
                    ExposurePhase::PreCommit,
                    Some(1),
                )
                .await
                .expect("remaining interest receives committed result")
                .result
                .expect("result");
            assert_eq!(res_c.outputs[0].bytes, b"still-alive");

            // === 4. Unexpected worker disconnect mid-attempt -> ActionFailed ===
            let desc_d = build_action_descriptor(
                ActionClass::RustcDependencyCompile,
                "rustc --crate-name worker_drop",
                b"pub fn worker_drop() {}",
                "rustc-nightly",
                &["deps/libworker_drop.rlib"],
            );
            let acc_d = edge_a
                .submit_action(&CrossEdgeActionRequest {
                    operation_id: 1004,
                    descriptor: desc_d,
                    workload: json!({ "crate": "worker_drop" }),
                    kind: SubscriberKind::ForegroundAgent,
                    queue_priority: 200,
                    exposure: ExposurePhase::PreCommit,
                    wait_for_completion: false,
                    expected_coordinator_term: Some(1),
                })
                .await
                .expect("submit D");
            let _ = w1.next_command().await.unwrap();
            // Worker abruptly disconnects before committing!
            drop(w1);

            let drop_err = edge_a
                .await_action(
                    &acc_d.action_key_hex,
                    1004,
                    ExposurePhase::PreCommit,
                    Some(1),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(drop_err, CrossEdgeError::ActionFailed(ref msg) if msg.contains("disconnected")),
                "expected ActionFailed on worker disconnect, got {drop_err:?}"
            );

            let _ = edge_a.shutdown().await;
            stop.store(true, Ordering::Relaxed);
            coord.shutdown();
        });
    }
}
