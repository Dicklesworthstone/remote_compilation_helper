//! Versioned, dependency-clean action, admission, and recovery contract
//! exported for external hosts (FrankenOS UCR-39 / plan §26.6).
//!
//! This module composes the existing zero-dependency RABS protocol primitives
//! into one cohesive, versioned boundary that downstream hosts can adopt
//! without pulling Tokio, Asupersync, SQLite, or daemon crates into their
//! dependency closure:
//!
//! - **Version & platform class negotiation**: concrete transport,
//!   application, and contract ranges ([`crate::version_negotiation`]) paired
//!   with hard platform/profile/filesystem/SDK-ABI exclusion
//!   ([`crate::portability`], [`crate::authority_matrix`]).
//! - **Route constraints**: snapshot freshness on the coordinator clock
//!   ([`crate::pressure`]), admin intent, disk headroom, retrieval floor,
//!   sandbox capabilities, worker exclusions, and transfer break-even.
//! - **Worker incarnation fencing**: monotonic durable boot generations,
//!   single active incarnation per generation, and fail-closed clone
//!   ambiguity ([`crate::worker_fence`]).
//! - **Isolated replica grants**: primary and speculative attempts each
//!   receive their own isolated [`ReplicaGrant`] (distinct [`AttemptId`],
//!   [`ExecutionLeaseId`], least-privilege [`CapabilityToken`], and
//!   [`MonotonicLease`]) and are each charged via immutable
//!   [`AttemptChargeRecord`]s. A replica grant can only emit a
//!   [`WorkerPublicationMessage::OfferPreparedActionResult`]; it is
//!   structurally distinct from a coordinator-minted [`WinningPublication`]
//!   (R50).
//! - **Publication & ACK fences + delivery recovery**: at most one
//!   coordinator-fenced [`WinningPublication`] commits per action key;
//!   divergent second offers quarantine instead of overwriting. Unacknowledged
//!   stateful delivery records ([`DeliveryRecoveryRecord`]) persist through
//!   [`StorageProvider`] across a delayed first ACK and reconnect under a
//!   successor edge incarnation ([`crate::edge_fence`], [`crate::reconnect`],
//!   [`crate::stateful_delivery`]), fencing out the predecessor incarnation
//!   and resolving uncertain delivery via destination inspection without blind
//!   replay or double exposure.
//! - **Provider hooks**: pure, dependency-clean traits for storage
//!   ([`StorageProvider`]), identity ([`IdentityProvider`]), and ATP control
//!   framing ([`AtpTransportProvider`]), plus deterministic reference
//!   implementations and executable compatibility vectors.

use std::collections::{BTreeMap, BTreeSet};

use crate::authority::{
    AuthorityDecision, ClusterId, CoordinatorAuthority, CoordinatorIncarnationId,
    OperatorResetGeneration, PeerAuthorityHighWaterMark,
};
use crate::authority_matrix::{IsolationProfile, ServingScope};
use crate::capability_tokens::{CapabilityKind, CapabilityToken, MintRefusal, mint};
use crate::durable_ids::{BuildOperationId, DurableWireIdentity};
use crate::edge_fence::{EdgeIncarnationFenceRecord, EdgeOwnership, FenceError, HandoffToken};
use crate::frame_extensions::{decode_extensions, encode_extensions};
use crate::framing::{Decoded, FrameCodec};
use crate::generation::{
    ActionGenerationId, AttemptId, ExecutionLeaseId, LeaseRenewalSeq, WorkerBootGeneration,
    WorkerIncarnationId,
};
use crate::identity_store::{
    BindingRefusal, BindingVerdict, BoundSession, IdentityStore, SessionBinding, TransportIdentity,
    TrustScope, VerifyVerdict,
};
use crate::lease_semantics::MonotonicLease;
use crate::local_protocol::SubscriberFrontierReport;
use crate::portability::{Platform, PlatformFacts, SharingDecision, may_share};
use crate::pressure::{AdminIntent, Freshness, ReceivedSnapshot, judge_freshness};
use crate::publication_messages::{
    AuthorityProof, CoordinatorPublicationMessage, OfferRejectionKind, QuarantineClass,
    WorkerPublicationMessage,
};
use crate::reconnect::{
    EdgeResumeView, ResumableToken, ResumePlan, ResumeRefusal, SubscriberId, WrapperResumeReport,
    reconcile,
};
use crate::redaction::{redact_env, redact_path};
use crate::result_identity::{DigestAlgorithm, ObjectId, TypedDigest};
use crate::stateful_delivery::{
    DeliveryEngine, DeliveryError, DeliveryItemKind, DeliveryPlan, DestinationInspection,
    DurableDeliveryState, PlanError, RecoveryClass, VisibleWorld,
};
use crate::version_negotiation::{
    Negotiation, RefusedLayer, VersionHello, VersionRange, VersionRefusal, negotiate,
};
use crate::wire_time::PeerId;
use crate::worker_fence::{
    WorkerAdmission, WorkerIncarnationFenceRecord, WorkerLeaseBindingRejection, WorkerSessionOffer,
};
use crate::worker_session::{CoordinatorFrame, SessionRefusal, WorkerFrame};

/// Stable schema name of this exported action/admission/recovery contract.
pub const ACTION_ADMISSION_CONTRACT_NAME: &str = "rch-rabs.action-admission-recovery";
/// Current major version of this exported contract interface.
pub const ACTION_ADMISSION_CONTRACT_VERSION: u32 = 1;
/// Oldest compatible major version supported by this contract adapter.
pub const ACTION_ADMISSION_CONTRACT_MIN_COMPATIBLE: u32 = 1;

/// Extension key tags carried inside framed ATP control envelopes for UCR-39
/// compatibility vectors.
pub mod wire_ext {
    /// Contract schema version (4-byte little-endian `u32`).
    pub const CONTRACT_VERSION: u32 = 1;
    /// Negotiated transport version (4-byte little-endian `u32`).
    pub const TRANSPORT_VERSION: u32 = 2;
    /// Negotiated application version (4-byte little-endian `u32`).
    pub const APPLICATION_VERSION: u32 = 3;
    /// Worker frame or coordinator frame wire tag (2-byte little-endian `u16`).
    pub const FRAME_TAG: u32 = 4;
    /// Action/attempt correlation identifier (UTF-8 ASCII tag).
    pub const CORRELATION_ID: u32 = 5;
}

/// Concrete version range advertised for this contract facade.
#[must_use]
pub const fn default_contract_range() -> VersionRange {
    VersionRange {
        minimum_compatible: ACTION_ADMISSION_CONTRACT_MIN_COMPATIBLE,
        current: ACTION_ADMISSION_CONTRACT_VERSION,
    }
}

/// Peer handshake presented to the action/admission boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractPeerHello {
    /// Transport and application version ranges.
    pub versions: VersionHello,
    /// Exported action/admission contract version range.
    pub contract_range: VersionRange,
    /// Worker's actual enforced platform/isolation/filesystem/ABI facts.
    pub platform: PlatformFacts,
    /// Transport-authenticated peer identity (never a config alias).
    pub transport_identity: TransportIdentity,
    /// Wire-claimed peer identity (must equal `transport_identity.peer_id`).
    pub claimed_peer_id: [u8; 32],
    /// Session identifier for identity binding.
    pub session_id: u64,
    /// Worker boot-generation and process-incarnation offer.
    pub worker_offer: WorkerSessionOffer,
}

/// Route and platform constraints an incoming action demands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteConstraints {
    /// Required platform family, isolation profile, filesystem class, and SDK/ABI.
    pub required_platform: PlatformFacts,
    /// Serving/publication scope evaluated against the authority matrix.
    pub serving_scope: ServingScope,
    /// Required enforceable sandbox capabilities.
    pub required_sandbox_capabilities: Vec<String>,
    /// Minimum free disk space in bytes.
    pub min_free_disk_bytes: u64,
    /// Minimum object-retrieval reliability floor (permille, 0..=1000).
    pub min_retrieval_reliability_permille: u16,
    /// Explicitly excluded worker peer IDs.
    pub excluded_workers: Vec<String>,
    /// Whether remote execution is required (fails closed on negative break-even).
    pub remote_required: bool,
    /// Whether speculative replica grants are permitted for this action.
    pub allow_speculative_replicas: bool,
    /// Maximum total replicas (primary + speculative) that may be granted.
    pub max_replicas: u16,
}

/// Snapshot and capability evidence for one candidate worker during routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerRouteCandidate {
    /// Coordinator-stamped worker pressure/eligibility snapshot. The v1
    /// platform label is the full SDK/ABI class or the target component
    /// of a `target.sdk` class. Isolation labels use kebab-case.
    pub received_snapshot: ReceivedSnapshot,
    /// True when the snapshot contradicts fleet records.
    pub evidence_contradictory: bool,
    /// Worker's enforceable sandbox capability names.
    pub sandbox_capabilities: Vec<String>,
    /// Predicted remote transfer break-even verdict.
    pub transfer_break_even_ok: bool,
}

/// Successfully negotiated and admitted worker session at the contract boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedContractSession {
    /// Agreed ATP transport version.
    pub transport_version: u32,
    /// Agreed RABS application version.
    pub application_version: u32,
    /// Agreed action/admission contract version.
    pub contract_version: u32,
    /// Negotiated platform class facts.
    pub platform: PlatformFacts,
    /// Serving scope verified against the authority matrix.
    pub serving_scope: ServingScope,
    /// Identity-store session binding (must stay valid across rotations).
    pub session_binding: BoundSession,
    /// Worker incarnation admission verdict.
    pub worker_admission: WorkerAdmission,
    /// Admitted worker peer ID.
    pub worker_peer_id: PeerId,
    /// Admitted durable boot generation.
    pub worker_boot_generation: WorkerBootGeneration,
    /// Admitted worker process incarnation.
    pub worker_incarnation: WorkerIncarnationId,
}

// Keep the evidence on the coordinator. Public session fields can be
// copied or modified by a caller and cannot themselves authorize work.
struct AdmittedRoute {
    session: NegotiatedContractSession,
    constraints: RouteConstraints,
    admitted_at_ms: u64,
    valid_until_ms: u64,
}

fn advertises_platform(facts: &PlatformFacts, platforms: &[String]) -> bool {
    let Some(class) = facts.sdk_abi_class.as_deref() else {
        return false;
    };
    // The full SDK/ABI class already had to match the request in may_share.
    // Never use a partial target prefix or infer a target from a digest.
    let target = class.split_once('.').and_then(|(target, sdk)| {
        (!target.trim().is_empty() && !sdk.trim().is_empty()).then_some(target)
    });
    platforms
        .iter()
        .any(|name| name == class || Some(name.as_str()) == target)
}

const fn isolation_label(profile: IsolationProfile) -> &'static str {
    match profile {
        IsolationProfile::StrictHermeticLinux => "strict-hermetic-linux",
        IsolationProfile::StrictHermeticVm => "strict-hermetic-vm",
        IsolationProfile::HostSandboxAudit => "host-sandbox-audit",
        IsolationProfile::DependencyImmutableFastPath => "dependency-immutable-fast-path",
        IsolationProfile::VolatileLocal => "volatile-local",
        IsolationProfile::WindowsInitial => "windows-initial",
    }
}

/// Role of an isolated execution replica grant.
///
/// Primary and speculative replicas are structurally kept apart from
/// [`WinningPublication`] so speculative capacity grants can never silently
/// become published results without coordinator fencing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicaRole {
    /// Primary foreground attempt.
    Primary,
    /// Speculative or hedged replica attempt with an independent lease.
    Speculative,
}

impl ReplicaRole {
    /// Stable lowercase label for logs and qualification reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Speculative => "speculative",
        }
    }
}

/// An isolated execution grant issued to one replica attempt.
///
/// Holding a `ReplicaGrant` authorizes execution and preparing a
/// [`WorkerPublicationMessage::OfferPreparedActionResult`], NEVER publishing
/// directly (R50).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicaGrant {
    /// Unique grant identifier.
    pub grant_id: u64,
    /// Primary vs speculative replica role.
    pub role: ReplicaRole,
    /// Action key being executed.
    pub action_key: TypedDigest,
    /// Durable wire tuple (unique attempt and execution lease per replica).
    pub identity: DurableWireIdentity,
    /// Executing worker peer ID.
    pub worker_peer_id: PeerId,
    /// Worker boot generation at grant issuance.
    pub worker_boot_generation: WorkerBootGeneration,
    /// Worker process incarnation at grant issuance.
    pub worker_incarnation: WorkerIncarnationId,
    /// Least-privilege attempt-scoped execution capability token.
    pub capability_token: CapabilityToken,
    /// Independent per-attempt monotonic lease.
    pub lease: MonotonicLease,
    /// Resource charge units billed for this attempt.
    pub charge_units: u64,
}

impl ReplicaGrant {
    /// Build the ONLY publication message a worker replica may originate (R50):
    /// a prepared-result offer bound to this replica's durable identity.
    #[must_use]
    pub fn build_offer(
        &self,
        manifest_id: ObjectId,
        evidence_id: ObjectId,
    ) -> WorkerPublicationMessage {
        WorkerPublicationMessage::OfferPreparedActionResult {
            identity: self.identity,
            action_key: self.action_key.clone(),
            manifest_id,
            evidence_id,
        }
    }
}

/// Immutable accounting record proving an attempt was charged regardless of
/// whether it won the publication fence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptChargeRecord {
    /// Action key charged against.
    pub action_key: TypedDigest,
    /// Action generation.
    pub generation: ActionGenerationId,
    /// Attempt that consumed execution resources.
    pub attempt: AttemptId,
    /// Execution lease associated with the attempt.
    pub lease: ExecutionLeaseId,
    /// Grant identifier.
    pub grant_id: u64,
    /// Primary vs speculative role.
    pub role: ReplicaRole,
    /// Worker that ran the attempt.
    pub worker_peer_id: PeerId,
    /// Worker boot generation.
    pub worker_boot_generation: WorkerBootGeneration,
    /// Worker process incarnation.
    pub worker_incarnation: WorkerIncarnationId,
    /// Charged resource units.
    pub charged_units: u64,
}

/// Coordinator-committed winning publication for an action key.
///
/// Structurally distinct from [`ReplicaGrant`]: can only be committed through
/// [`StorageProvider::commit_publication`] with an [`AuthorityProof`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinningPublication {
    /// Committed action key.
    pub action_key: TypedDigest,
    /// Winning generation.
    pub winner_generation: ActionGenerationId,
    /// Winning attempt.
    pub winner_attempt: AttemptId,
    /// Winning execution lease.
    pub winner_lease: ExecutionLeaseId,
    /// Role of the attempt that won the fence.
    pub winner_role: ReplicaRole,
    /// Canonical manifest CAS object.
    pub manifest_id: ObjectId,
    /// Attempt evidence bundle CAS object.
    pub evidence_id: ObjectId,
    /// Semantic result projection digest.
    pub semantic_digest: TypedDigest,
    /// Observable result projection digest.
    pub observable_digest: TypedDigest,
    /// Coordinator authority that committed this winner.
    pub committed_by: CoordinatorAuthority,
}

/// Outcome of adjudicating a worker's prepared-result offer through the
/// publication fence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicationDecision {
    /// First valid offer committed as the sole winning publication.
    Committed {
        /// The durable winning publication record.
        publication: Box<WinningPublication>,
        /// Coordinator notification carrying [`AuthorityProof`].
        notification: CoordinatorPublicationMessage,
    },
    /// A winning publication already exists with matching semantic and
    /// observable digests; the duplicate/losing replica does not overwrite it.
    AlreadyCommitted {
        /// Winning attempt that already owns publication.
        winning_attempt: AttemptId,
        /// Winning manifest already committed.
        manifest_id: ObjectId,
        /// Typed coordinator rejection for the losing replica.
        rejection: CoordinatorPublicationMessage,
    },
    /// A second candidate under the same action key diverged from the
    /// committed winner; the action is quarantined and the winner is preserved.
    QuarantinedDivergence {
        /// Divergence taxonomy class.
        class: QuarantineClass,
        /// Coordinator quarantine notification carrying [`AuthorityProof`].
        notification: CoordinatorPublicationMessage,
    },
}

/// Durable subscriber delivery record preserved across reconnects and edge
/// incarnation handoffs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryRecoveryRecord {
    /// Build operation owning this delivery stream.
    pub operation: BuildOperationId,
    /// Subscriber receiving the stream.
    pub subscriber: SubscriberId,
    /// Action key whose winning publication is being delivered.
    pub action_key: TypedDigest,
    /// Winning manifest pinned for delivery.
    pub winning_manifest: ObjectId,
    /// Validated delivery item plan.
    pub plan_items: Vec<DeliveryItemKind>,
    /// Write-ahead stateful intents and acknowledged frontier.
    pub durable_delivery: DurableDeliveryState,
    /// Edge identity owning subscriber rights.
    pub owner_edge_id: String,
    /// Current durable edge boot generation.
    pub owner_boot_generation: u64,
    /// Sole owner edge incarnation.
    pub owner_incarnation: u128,
    /// Incarnation that issued the subscriber's resumable token.
    pub token_issued_by_incarnation: u128,
    /// Most recent completed edge incarnation fence record, if a handoff ran.
    pub last_fence_record: Option<EdgeIncarnationFenceRecord>,
}

/// Result of reconnecting a subscriber under a successor edge incarnation with
/// a delayed/lost first ACK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconnectRecoveryOutcome {
    /// Reconciled stream resume point from [`crate::reconnect::reconcile`].
    pub resume_plan: ResumePlan,
    /// Recovery classification observed BEFORE destination resolution.
    pub initial_recovery_class: RecoveryClass,
    /// Unacknowledged stateful intent sequences preserved from durable storage.
    pub preserved_unacked_intents: Vec<u64>,
    /// Durable fence record that fenced out the predecessor incarnation.
    pub fence_record: EdgeIncarnationFenceRecord,
    /// Updated durable delivery state after destination resolution.
    pub resolved_delivery_state: DurableDeliveryState,
    /// Whether delivery reached `DeliveryComplete`.
    pub delivery_complete: bool,
}

/// Storage provider errors (pure data; no runtime or I/O error coupling).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderError {
    /// Storage backend could not satisfy a durable operation.
    StorageUnavailable(String),
    /// Transport provider refused or failed framing/delivery.
    TransportError(String),
    /// Persisted record failed validation.
    CorruptRecord(String),
}

/// Result of attempting an atomic single-winner publication commit in storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicationCommitResult {
    /// Inserted as the sole winning publication for this action key.
    Committed,
    /// Another winning publication already existed; storage left it unchanged.
    AlreadyCommitted(Box<WinningPublication>),
}

/// Dependency-clean storage provider hook for FrankenOS / RABS hosts.
pub trait StorageProvider {
    /// Verify complete CAS object closure before admitting a publication offer.
    ///
    /// # Errors
    /// [`ProviderError`] when the backing store cannot answer.
    fn has_object_closure(&self, objects: &[ObjectId]) -> Result<bool, ProviderError>;

    /// Look up the committed winning publication for `action_key`, if any.
    ///
    /// # Errors
    /// [`ProviderError`] when storage lookup fails.
    fn get_publication(
        &self,
        action_key: &TypedDigest,
    ) -> Result<Option<WinningPublication>, ProviderError>;

    /// Atomically commit a winning publication if none exists yet.
    ///
    /// Implementations MUST require [`AuthorityProof`] and MUST NOT overwrite
    /// an existing winning publication.
    ///
    /// # Errors
    /// [`ProviderError`] when durable persistence fails.
    fn commit_publication(
        &mut self,
        proof: &AuthorityProof,
        publication: WinningPublication,
    ) -> Result<PublicationCommitResult, ProviderError>;

    /// Durably persist a subscriber's delivery recovery record (write-ahead
    /// before visible stateful exposure, and after ack/handoff updates).
    ///
    /// # Errors
    /// [`ProviderError`] when durable persistence fails.
    fn save_delivery_record(
        &mut self,
        record: &DeliveryRecoveryRecord,
    ) -> Result<(), ProviderError>;

    /// Load a subscriber's durable delivery recovery record across a reconnect.
    ///
    /// # Errors
    /// [`ProviderError`] when storage lookup fails.
    fn load_delivery_record(
        &self,
        operation: BuildOperationId,
        subscriber: SubscriberId,
    ) -> Result<Option<DeliveryRecoveryRecord>, ProviderError>;

    /// Append an immutable resource-charge record for an admitted attempt.
    ///
    /// # Errors
    /// [`ProviderError`] when persistence fails.
    fn record_attempt_charge(&mut self, charge: AttemptChargeRecord) -> Result<(), ProviderError>;

    /// Read all attempt charges recorded for `action_key`.
    ///
    /// # Errors
    /// [`ProviderError`] when storage lookup fails.
    fn attempt_charges(
        &self,
        action_key: &TypedDigest,
    ) -> Result<Vec<AttemptChargeRecord>, ProviderError>;
}

/// Dependency-clean identity provider hook for FrankenOS / RABS hosts.
pub trait IdentityProvider {
    /// Verify a peer's fingerprint against its current enrolled generation.
    fn verify_peer(&self, peer_id: &[u8; 32], fingerprint: &[u8; 32]) -> VerifyVerdict;

    /// Bind a session to a transport-authenticated peer identity.
    ///
    /// # Errors
    /// [`BindingRefusal`] when the claimed ID diverges or verification fails.
    fn bind_session(
        &self,
        claimed_peer: &[u8; 32],
        transport: &TransportIdentity,
        session_id: u64,
    ) -> Result<BoundSession, BindingRefusal>;

    /// Re-check a session binding against key rotation and revocation.
    fn check_binding(&self, binding: &SessionBinding) -> BindingVerdict;
}

impl IdentityProvider for IdentityStore {
    fn verify_peer(&self, peer_id: &[u8; 32], fingerprint: &[u8; 32]) -> VerifyVerdict {
        self.verify(peer_id, fingerprint)
    }

    fn bind_session(
        &self,
        claimed_peer: &[u8; 32],
        transport: &TransportIdentity,
        session_id: u64,
    ) -> Result<BoundSession, BindingRefusal> {
        self.bind_transport_identity(claimed_peer, transport, session_id)
    }

    fn check_binding(&self, binding: &SessionBinding) -> BindingVerdict {
        IdentityStore::check_binding(self, binding)
    }
}

/// Decoded control frame returned by [`AtpTransportProvider::recv_control_frame`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedControlFrame {
    /// Role-scoped wire tag (`WorkerFrame` or `CoordinatorFrame`).
    pub wire_tag: u16,
    /// Canonical sorted extension entries excluding `wire_ext::FRAME_TAG`.
    pub extensions: Vec<(u32, Vec<u8>)>,
    /// Bounded payload bytes.
    pub payload: Vec<u8>,
}

/// Dependency-clean ATP control-frame provider hook for FrankenOS / RABS hosts.
pub trait AtpTransportProvider {
    /// Concrete transport + application version ranges supported by this host.
    fn local_hello(&self) -> VersionHello;

    /// Encode and queue one bounded control frame carrying canonical
    /// extensions and payload bytes, returning the encoded wire bytes.
    ///
    /// # Errors
    /// [`ProviderError`] when framing limits or transport rules reject it.
    fn send_control_frame(
        &mut self,
        wire_tag: u16,
        extensions: &[(u32, Vec<u8>)],
        payload: &[u8],
    ) -> Result<Vec<u8>, ProviderError>;

    /// Decode the next queued control frame.
    ///
    /// # Errors
    /// [`ProviderError`] when wire decoding fails.
    fn recv_control_frame(&mut self) -> Result<Option<DecodedControlFrame>, ProviderError>;
}

/// Typed refusals emitted by the versioned action/admission/recovery boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractError {
    /// Transport or application version negotiation failed.
    VersionRefused(VersionRefusal),
    /// Contract major version ranges failed to overlap.
    ContractVersionRefused {
        /// Local contract version range.
        ours: VersionRange,
        /// Peer contract version range.
        theirs: VersionRange,
    },
    /// Transport/identity proof failed.
    IdentityRefused(BindingRefusal),
    /// Authenticated identity holds a different trust scope than required.
    WrongTrustScope {
        /// Required trust scope.
        expected: TrustScope,
        /// Actual verified trust scope.
        actual: TrustScope,
    },
    /// Previously bound session became stale after rotation or revocation.
    SessionBindingInvalid(BindingVerdict),
    /// Platform/profile/filesystem/SDK-ABI hard exclusion (no parity labels).
    IncompatiblePlatform {
        /// Governing exclusion reason from [`crate::portability::may_share`].
        reason: &'static str,
    },
    /// Route constraint refused the worker candidate.
    RouteExcluded {
        /// Stable `WORKER_EXCLUDED_*` reason code.
        reason_code: &'static str,
    },
    /// Worker incarnation fence refused session admission.
    WorkerIncarnationRefused(WorkerAdmission),
    /// Attempt's worker binding no longer matches the active incarnation fence.
    WorkerLeaseBindingRefused(WorkerLeaseBindingRejection),
    /// Speculative replica policy refused the grant.
    SpeculativeReplicaRefused(&'static str),
    /// Capability token minting failed.
    CapabilityRefused(MintRefusal),
    /// Coordinator authority rejected by peer high-water mark.
    AuthorityRefused(AuthorityDecision),
    /// Action generation is closed/tombstoned or unknown.
    GenerationClosed(ActionGenerationId),
    /// Replica execution lease expired on the coordinator monotonic clock.
    LeaseExpired(ExecutionLeaseId),
    /// Offer referenced objects missing from CAS closure.
    IncompleteObjectClosure,
    /// Worker attempted a coordinator-only or unknown frame tag (R50).
    RoleProtocolRefused(SessionRefusal),
    /// Edge incarnation handoff or ownership fence refused the operation.
    EdgeFence(FenceError),
    /// Subscriber reconnect token or frontier failed reconciliation.
    ReconnectRefused(ResumeRefusal),
    /// Delivery plan validation failed.
    InvalidDeliveryPlan(PlanError),
    /// Stateful delivery engine refused an operation (e.g. blind replay).
    DeliveryRefused(DeliveryError),
    /// No persisted delivery recovery record was found for the subscriber.
    DeliveryRecordMissing,
    /// Underlying provider failed.
    Provider(ProviderError),
}

impl From<ProviderError> for ContractError {
    fn from(value: ProviderError) -> Self {
        Self::Provider(value)
    }
}

/// Deterministic in-memory reference [`StorageProvider`] for unit tests, lab
/// verification, and reproducible consumer fixtures.
#[derive(Debug, Default, Clone)]
pub struct InMemoryStorageProvider {
    objects: BTreeSet<[u8; 32]>,
    publications: BTreeMap<[u8; 32], WinningPublication>,
    delivery_records: BTreeMap<(u128, u128), DeliveryRecoveryRecord>,
    charges: BTreeMap<[u8; 32], Vec<AttemptChargeRecord>>,
}

impl InMemoryStorageProvider {
    /// Insert an uploaded CAS object into closure tracking.
    pub fn insert_object(&mut self, object: &ObjectId) {
        self.objects.insert(object.0.bytes);
    }

    /// Number of distinct winning publications committed.
    #[must_use]
    pub fn publication_count(&self) -> usize {
        self.publications.len()
    }
}

impl StorageProvider for InMemoryStorageProvider {
    fn has_object_closure(&self, objects: &[ObjectId]) -> Result<bool, ProviderError> {
        Ok(objects
            .iter()
            .all(|obj| self.objects.contains(&obj.0.bytes)))
    }

    fn get_publication(
        &self,
        action_key: &TypedDigest,
    ) -> Result<Option<WinningPublication>, ProviderError> {
        Ok(self.publications.get(&action_key.bytes).cloned())
    }

    fn commit_publication(
        &mut self,
        _proof: &AuthorityProof,
        publication: WinningPublication,
    ) -> Result<PublicationCommitResult, ProviderError> {
        if let Some(existing) = self.publications.get(&publication.action_key.bytes) {
            return Ok(PublicationCommitResult::AlreadyCommitted(Box::new(
                existing.clone(),
            )));
        }
        self.publications
            .insert(publication.action_key.bytes, publication);
        Ok(PublicationCommitResult::Committed)
    }

    fn save_delivery_record(
        &mut self,
        record: &DeliveryRecoveryRecord,
    ) -> Result<(), ProviderError> {
        self.delivery_records
            .insert((record.operation.0, record.subscriber.0), record.clone());
        Ok(())
    }

    fn load_delivery_record(
        &self,
        operation: BuildOperationId,
        subscriber: SubscriberId,
    ) -> Result<Option<DeliveryRecoveryRecord>, ProviderError> {
        Ok(self
            .delivery_records
            .get(&(operation.0, subscriber.0))
            .cloned())
    }

    fn record_attempt_charge(&mut self, charge: AttemptChargeRecord) -> Result<(), ProviderError> {
        self.charges
            .entry(charge.action_key.bytes)
            .or_default()
            .push(charge);
        Ok(())
    }

    fn attempt_charges(
        &self,
        action_key: &TypedDigest,
    ) -> Result<Vec<AttemptChargeRecord>, ProviderError> {
        Ok(self
            .charges
            .get(&action_key.bytes)
            .cloned()
            .unwrap_or_default())
    }
}

/// Deterministic framed ATP control peer using [`FrameCodec`] and canonical
/// sorted [`crate::frame_extensions`] blocks.
#[derive(Debug, Clone)]
pub struct FramedAtpPeer {
    hello: VersionHello,
    codec: FrameCodec,
    wire_queue: Vec<Vec<u8>>,
}

impl FramedAtpPeer {
    /// Create a peer advertising concrete transport and application ranges.
    #[must_use]
    pub fn new(hello: VersionHello) -> Self {
        Self {
            hello,
            codec: FrameCodec::default(),
            wire_queue: Vec::new(),
        }
    }

    /// Inspect all framed wire messages sent so far.
    #[must_use]
    pub fn sent_frames(&self) -> &[Vec<u8>] {
        &self.wire_queue
    }

    /// Validate a worker-originated wire frame tag against R50 (no worker
    /// commit frame).
    ///
    /// # Errors
    /// [`ContractError::RoleProtocolRefused`] on coordinator-only or unknown tags.
    pub fn validate_worker_wire_tag(tag: u16) -> Result<WorkerFrame, ContractError> {
        WorkerFrame::from_wire_tag(tag).map_err(ContractError::RoleProtocolRefused)
    }
}

impl AtpTransportProvider for FramedAtpPeer {
    fn local_hello(&self) -> VersionHello {
        self.hello
    }

    fn send_control_frame(
        &mut self,
        wire_tag: u16,
        extensions: &[(u32, Vec<u8>)],
        payload: &[u8],
    ) -> Result<Vec<u8>, ProviderError> {
        let mut all_exts = Vec::with_capacity(extensions.len() + 1);
        all_exts.push((wire_ext::FRAME_TAG, wire_tag.to_le_bytes().to_vec()));
        all_exts.extend_from_slice(extensions);
        let ext_bytes = encode_extensions(&all_exts).map_err(|e| {
            ProviderError::TransportError(format!("extension encode failed: {e:?}"))
        })?;
        let mut body = Vec::with_capacity(8 + ext_bytes.len() + payload.len());
        body.extend_from_slice(&(ext_bytes.len() as u64).to_le_bytes());
        body.extend_from_slice(&ext_bytes);
        body.extend_from_slice(payload);
        let framed = self
            .codec
            .encode(&body)
            .map_err(|e| ProviderError::TransportError(format!("frame encode failed: {e:?}")))?;
        self.wire_queue.push(framed.clone());
        Ok(framed)
    }

    fn recv_control_frame(&mut self) -> Result<Option<DecodedControlFrame>, ProviderError> {
        if self.wire_queue.is_empty() {
            return Ok(None);
        }
        let raw = self.wire_queue.remove(0);
        let Decoded::Frame { payload, .. } = self
            .codec
            .decode(&raw)
            .map_err(|e| ProviderError::TransportError(format!("frame decode failed: {e:?}")))?
        else {
            return Err(ProviderError::TransportError("incomplete frame".into()));
        };
        if payload.len() < 8 {
            return Err(ProviderError::TransportError(
                "truncated control frame".into(),
            ));
        }
        let ext_len = usize::try_from(u64::from_le_bytes(
            payload[0..8].try_into().expect("8-byte length prefix"),
        ))
        .map_err(|_| ProviderError::TransportError("extension length overflow".into()))?;
        let ext_end = 8usize
            .checked_add(ext_len)
            .ok_or_else(|| ProviderError::TransportError("extension length overflow".into()))?;
        if payload.len() < ext_end {
            return Err(ProviderError::TransportError(
                "control frame extension slice out of bounds".into(),
            ));
        }
        let decoded_exts = decode_extensions(&payload[8..ext_end]).map_err(|e| {
            ProviderError::TransportError(format!("extension decode failed: {e:?}"))
        })?;
        let mut wire_tag = None;
        let mut rest_exts = Vec::new();
        for (k, v) in decoded_exts {
            if k == wire_ext::FRAME_TAG && v.len() == 2 {
                wire_tag = Some(u16::from_le_bytes([v[0], v[1]]));
            } else {
                rest_exts.push((k, v));
            }
        }
        let tag = wire_tag
            .ok_or_else(|| ProviderError::TransportError("missing wire_tag extension".into()))?;
        Ok(Some(DecodedControlFrame {
            wire_tag: tag,
            extensions: rest_exts,
            payload: payload[ext_end..].to_vec(),
        }))
    }
}

/// Versioned, dependency-clean adapter coordinating admission, worker
/// incarnation fencing, isolated replica grants, coordinator-only publication,
/// and reconnect-safe stateful delivery recovery.
pub struct ActionAdmissionAdapter<S, I, T> {
    authority: CoordinatorAuthority,
    authority_hwm: PeerAuthorityHighWaterMark,
    contract_range: VersionRange,
    storage: S,
    identity: I,
    transport: T,
    worker_fences: BTreeMap<String, WorkerIncarnationFenceRecord>,
    admitted_routes: BTreeMap<String, AdmittedRoute>,
    active_generations: BTreeSet<u128>,
    tombstoned_generations: BTreeSet<u128>,
    generation_high_water: u128,
    next_grant_id: u64,
    next_token_id: u64,
}

impl<S: StorageProvider, I: IdentityProvider, T: AtpTransportProvider>
    ActionAdmissionAdapter<S, I, T>
{
    /// Construct a new adapter bound to one active coordinator authority and
    /// caller-supplied storage, identity, and ATP transport providers.
    #[must_use]
    pub fn new(authority: CoordinatorAuthority, storage: S, identity: I, transport: T) -> Self {
        let authority_hwm = PeerAuthorityHighWaterMark {
            cluster_id: authority.cluster_id.clone(),
            credential_generation: authority.credential_generation,
            highest_term_within_generation: authority.term,
            last_incarnation_id: authority.incarnation_id,
            operator_reset_generation: OperatorResetGeneration(0),
        };
        Self {
            authority,
            authority_hwm,
            contract_range: default_contract_range(),
            storage,
            identity,
            transport,
            worker_fences: BTreeMap::new(),
            admitted_routes: BTreeMap::new(),
            active_generations: BTreeSet::new(),
            tombstoned_generations: BTreeSet::new(),
            generation_high_water: 0,
            next_grant_id: 1,
            next_token_id: 1,
        }
    }

    /// Read-only access to the backing storage provider.
    #[must_use]
    pub const fn storage(&self) -> &S {
        &self.storage
    }

    /// Mutable access to the backing storage provider.
    pub const fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Read-only access to the backing identity provider.
    #[must_use]
    pub const fn identity(&self) -> &I {
        &self.identity
    }

    /// Mutable access to the backing identity provider.
    pub const fn identity_mut(&mut self) -> &mut I {
        &mut self.identity
    }

    /// Read-only access to the backing ATP transport provider.
    #[must_use]
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    /// Active coordinator authority.
    #[must_use]
    pub const fn authority(&self) -> &CoordinatorAuthority {
        &self.authority
    }

    /// Register a freshly minted action generation ID. Enforces BOTH
    /// active/tombstone membership AND the H038/T039 monotone high-water rule
    /// (zero and any ID at or below the highest previously admitted ID are
    /// refused, preventing ABA reuse even after eviction or compaction).
    ///
    /// # Errors
    /// [`ContractError::GenerationClosed`] if `generation` is zero, at/below
    /// the monotone high-water mark, or already seen.
    pub fn open_generation(&mut self, generation: ActionGenerationId) -> Result<(), ContractError> {
        if generation.0 == 0
            || generation.0 <= self.generation_high_water
            || self.active_generations.contains(&generation.0)
            || self.tombstoned_generations.contains(&generation.0)
        {
            return Err(ContractError::GenerationClosed(generation));
        }
        self.generation_high_water = generation.0;
        self.active_generations.insert(generation.0);
        Ok(())
    }

    /// Close and tombstone an action generation so stale offers cannot reuse it.
    pub fn close_generation(&mut self, generation: ActionGenerationId) {
        self.active_generations.remove(&generation.0);
        self.tombstoned_generations.insert(generation.0);
    }

    /// Drop the currently active session incarnation for a worker without
    /// changing its boot high-water mark (models a clean disconnect before
    /// reconnect/resume).
    pub fn disconnect_worker(&mut self, worker_peer_id: &PeerId) {
        self.admitted_routes.remove(&worker_peer_id.0);
        if let Some(fence) = self.worker_fences.get_mut(&worker_peer_id.0) {
            fence.active_incarnation = None;
        }
    }

    /// Negotiate protocol/contract versions, verify transport identity, check
    /// platform portability and route constraints, and admit the worker
    /// incarnation through the F029 fence.
    ///
    /// # Errors
    /// Typed [`ContractError`] on any version, identity, platform, route, or
    /// incarnation failure.
    pub fn negotiate_and_admit_worker(
        &mut self,
        hello: &ContractPeerHello,
        constraints: &RouteConstraints,
        candidate: &WorkerRouteCandidate,
        now_coordinator_ms: u64,
        current_connection_epoch: u64,
    ) -> Result<NegotiatedContractSession, ContractError> {
        // 1. Concrete version negotiation (transport, application, and contract).
        let (transport_version, application_version) =
            match negotiate(&self.transport.local_hello(), &hello.versions) {
                Negotiation::Agreed {
                    transport,
                    application,
                } => (transport, application),
                Negotiation::Refused(refusal) => {
                    return Err(ContractError::VersionRefused(refusal));
                }
            };
        let contract_version = overlap_version(self.contract_range, hello.contract_range).ok_or(
            ContractError::ContractVersionRefused {
                ours: self.contract_range,
                theirs: hello.contract_range,
            },
        )?;

        // 2. Transport-bound identity proof (never trust config labels).
        let session_binding = self
            .identity
            .bind_session(
                &hello.claimed_peer_id,
                &hello.transport_identity,
                hello.session_id,
            )
            .map_err(ContractError::IdentityRefused)?;
        if session_binding.scope != TrustScope::Worker {
            return Err(ContractError::WrongTrustScope {
                expected: TrustScope::Worker,
                actual: session_binding.scope,
            });
        }

        // 3. Negotiated platform class (hard exclusion, zero optimistic parity).
        if let SharingDecision::ExcludedHard { reason } = may_share(
            &hello.platform,
            &constraints.required_platform,
            constraints.serving_scope,
        ) {
            return Err(ContractError::IncompatiblePlatform { reason });
        }

        // 4. An authenticated refresh for this worker replaces the previous
        // route even when new evidence (e.g. a drain) prevents admission.
        // Existing grants still use the separate publication/lease fence.
        let worker_id = &hello.worker_offer.worker_peer_id.0;
        if self.admitted_routes.get(worker_id).is_some_and(|route| {
            route.session.session_binding.binding.peer_id == session_binding.binding.peer_id
                && route.session.worker_boot_generation <= hello.worker_offer.boot_generation
        }) {
            self.admitted_routes.remove(worker_id);
        }
        let snap = &candidate.received_snapshot.snapshot;
        let freshness = judge_freshness(
            &candidate.received_snapshot,
            now_coordinator_ms,
            current_connection_epoch,
        );
        if freshness != Freshness::Fresh
            || candidate.evidence_contradictory
            || snap.retrieval_reliability_permille > 1_000
        {
            return Err(ContractError::RouteExcluded {
                reason_code: "WORKER_EXCLUDED_UNTRUSTED_HEALTH_EVIDENCE",
            });
        }
        if snap.identity != hello.worker_offer.worker_peer_id
            || snap.boot_generation != hello.worker_offer.boot_generation
            || snap.incarnation != hello.worker_offer.incarnation
        {
            return Err(ContractError::RouteExcluded {
                reason_code: "WORKER_EXCLUDED_IDENTITY_MISMATCH",
            });
        }
        if snap.admin_intent != AdminIntent::Active || !snap.eligible {
            return Err(ContractError::RouteExcluded {
                reason_code: "WORKER_EXCLUDED_ADMIN",
            });
        }
        if snap.free_disk_bytes < constraints.min_free_disk_bytes {
            return Err(ContractError::RouteExcluded {
                reason_code: "WORKER_EXCLUDED_INSUFFICIENT_HEADROOM",
            });
        }
        if constraints.excluded_workers.contains(&snap.identity.0) {
            return Err(ContractError::RouteExcluded {
                reason_code: "WORKER_EXCLUDED_PROJECT_POLICY",
            });
        }
        if snap.retrieval_reliability_permille < constraints.min_retrieval_reliability_permille {
            return Err(ContractError::RouteExcluded {
                reason_code: "WORKER_EXCLUDED_UNRELIABLE_RETRIEVAL",
            });
        }
        if !advertises_platform(&hello.platform, &snap.supported_platforms) {
            return Err(ContractError::RouteExcluded {
                reason_code: "WORKER_EXCLUDED_INCOMPATIBLE_PLATFORM",
            });
        }
        if !snap
            .isolation_profiles
            .iter()
            .any(|name| name == isolation_label(hello.platform.profile))
            || !constraints
                .required_sandbox_capabilities
                .iter()
                .all(|cap| !cap.trim().is_empty() && candidate.sandbox_capabilities.contains(cap))
        {
            return Err(ContractError::RouteExcluded {
                reason_code: "WORKER_EXCLUDED_SANDBOX_CAPABILITY",
            });
        }
        if constraints.remote_required && !candidate.transfer_break_even_ok {
            return Err(ContractError::RouteExcluded {
                reason_code: "WORKER_EXCLUDED_TRANSFER_BREAK_EVEN",
            });
        }

        // 5. Worker incarnation fencing (F029; zero sentinels rejected, clone
        //    ambiguity latches closed).
        if hello.worker_offer.boot_generation == WorkerBootGeneration(0) {
            return Err(ContractError::WorkerIncarnationRefused(
                WorkerAdmission::RejectStaleBootGeneration,
            ));
        }
        if hello.worker_offer.incarnation == WorkerIncarnationId(0) {
            return Err(ContractError::WorkerIncarnationRefused(
                WorkerAdmission::RejectIdentityMismatch,
            ));
        }
        let worker_key = hello.worker_offer.worker_peer_id.0.clone();
        let fence =
            self.worker_fences
                .entry(worker_key)
                .or_insert_with(|| WorkerIncarnationFenceRecord {
                    worker_peer_id: hello.worker_offer.worker_peer_id.clone(),
                    highest_boot_generation: WorkerBootGeneration(0),
                    active_incarnation: None,
                    clone_ambiguous: false,
                    operator_reenrollment_generation: 0,
                });
        let worker_admission = fence.evaluate(&hello.worker_offer);
        match worker_admission {
            WorkerAdmission::AdmitNewGeneration
            | WorkerAdmission::AdmitReconnect
            | WorkerAdmission::AdmitResume => {
                fence.highest_boot_generation = hello.worker_offer.boot_generation;
                fence.active_incarnation = Some(hello.worker_offer.incarnation);
            }
            WorkerAdmission::AdmitViaReenrollment => {
                fence.highest_boot_generation = hello.worker_offer.boot_generation;
                fence.active_incarnation = Some(hello.worker_offer.incarnation);
                fence.clone_ambiguous = false;
                if let Some(proof) = hello.worker_offer.reenrollment_proof {
                    fence.operator_reenrollment_generation = proof;
                }
            }
            WorkerAdmission::RejectCloneAmbiguity => {
                fence.clone_ambiguous = true;
                return Err(ContractError::WorkerIncarnationRefused(worker_admission));
            }
            WorkerAdmission::RejectStaleBootGeneration
            | WorkerAdmission::RejectIdentityMismatch => {
                return Err(ContractError::WorkerIncarnationRefused(worker_admission));
            }
        }

        // A failed SessionOk must never leave a previous grant route active.
        self.admitted_routes.remove(worker_id);
        // Record the negotiated handshake over the ATP control transport.
        let _ = self.transport.send_control_frame(
            CoordinatorFrame::SessionOk.wire_tag(),
            &[
                (
                    wire_ext::CONTRACT_VERSION,
                    contract_version.to_le_bytes().to_vec(),
                ),
                (
                    wire_ext::TRANSPORT_VERSION,
                    transport_version.to_le_bytes().to_vec(),
                ),
                (
                    wire_ext::APPLICATION_VERSION,
                    application_version.to_le_bytes().to_vec(),
                ),
            ],
            hello.worker_offer.worker_peer_id.0.as_bytes(),
        )?;

        let session = NegotiatedContractSession {
            transport_version,
            application_version,
            contract_version,
            platform: hello.platform.clone(),
            serving_scope: constraints.serving_scope,
            session_binding,
            worker_admission,
            worker_peer_id: hello.worker_offer.worker_peer_id.clone(),
            worker_boot_generation: hello.worker_offer.boot_generation,
            worker_incarnation: hello.worker_offer.incarnation,
        };
        self.admitted_routes.insert(
            worker_id.clone(),
            AdmittedRoute {
                session: session.clone(),
                constraints: constraints.clone(),
                admitted_at_ms: now_coordinator_ms,
                valid_until_ms: candidate
                    .received_snapshot
                    .received_at_coordinator_ms
                    .saturating_add(snap.valid_for_ms),
            },
        );
        Ok(session)
    }

    /// Issue an isolated replica grant (primary or speculative) with its own
    /// execution lease, attempt-scoped capability token, and immutable charge
    /// record. Use the latest admitted session and its exact route constraints.
    /// `armed_at_monotonic_ms` is on the coordinator's admission clock. A
    /// policy change or expired snapshot requires fresh admission.
    ///
    /// Once the charge is recorded, a transport error leaves the attempt
    /// outstanding. Reconcile it before authorizing a different attempt.
    ///
    /// # Errors
    /// Typed [`ContractError`] if session binding, worker incarnation fence,
    /// generation fence, or speculative replica limits fail.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_replica_grant(
        &mut self,
        session: &NegotiatedContractSession,
        constraints: &RouteConstraints,
        role: ReplicaRole,
        action_key: TypedDigest,
        identity: DurableWireIdentity,
        ttl_ms: u64,
        armed_at_monotonic_ms: u64,
        charge_units: u64,
    ) -> Result<ReplicaGrant, ContractError> {
        let binding_verdict = self
            .identity
            .check_binding(&session.session_binding.binding);
        if binding_verdict != BindingVerdict::Bound {
            return Err(ContractError::SessionBindingInvalid(binding_verdict));
        }
        if !self.active_generations.contains(&identity.generation.0) {
            return Err(ContractError::GenerationClosed(identity.generation));
        }
        let fence = self.worker_fences.get(&session.worker_peer_id.0).ok_or(
            ContractError::WorkerLeaseBindingRefused(WorkerLeaseBindingRejection::IdentityMismatch),
        )?;
        fence
            .validate_lease_binding(
                &session.worker_peer_id,
                session.worker_boot_generation,
                session.worker_incarnation,
            )
            .map_err(ContractError::WorkerLeaseBindingRefused)?;

        let route = self
            .admitted_routes
            .get(&session.worker_peer_id.0)
            .filter(|route| &route.session == session)
            .ok_or(ContractError::RouteExcluded {
                reason_code: "WORKER_EXCLUDED_STALE_SESSION",
            })?;
        if &route.constraints != constraints {
            return Err(ContractError::RouteExcluded {
                reason_code: "WORKER_EXCLUDED_ROUTE_CHANGED",
            });
        }
        if !(route.admitted_at_ms..=route.valid_until_ms).contains(&armed_at_monotonic_ms) {
            return Err(ContractError::RouteExcluded {
                reason_code: "WORKER_EXCLUDED_UNTRUSTED_HEALTH_EVIDENCE",
            });
        }

        if role == ReplicaRole::Speculative && !constraints.allow_speculative_replicas {
            return Err(ContractError::SpeculativeReplicaRefused(
                "speculative replicas disabled by route constraints",
            ));
        }
        // A transport may fail after enqueueing CanonicalExec. Count durable
        // admissions, including uncertain sends, rather than successful writes.
        let charges = self.storage.attempt_charges(&action_key)?;
        if charges.iter().any(|charge| {
            charge.generation == identity.generation
                && (charge.attempt == identity.attempt || charge.lease == identity.lease)
        }) {
            return Err(ContractError::RouteExcluded {
                reason_code: "WORKER_EXCLUDED_ATTEMPT_OR_LEASE_REUSED",
            });
        }
        if charges.len() >= usize::from(constraints.max_replicas) {
            return Err(ContractError::SpeculativeReplicaRefused(
                "replica grant cap reached for action key",
            ));
        }

        let grant_id = self.next_grant_id;
        let token_id = self.next_token_id;

        let scope = format!(
            "action:{}:attempt:{}:lease:{}:role:{}",
            hex_prefix(&action_key.bytes, 8),
            identity.attempt.0,
            identity.lease.0,
            role.as_str()
        );
        let capability_token = mint(
            token_id,
            CapabilityKind::ExecuteAction,
            session.session_binding.binding.session_id,
            u64::try_from(identity.operation.0).unwrap_or(u64::MAX),
            &scope,
            armed_at_monotonic_ms.saturating_add(ttl_ms),
        )
        .map_err(ContractError::CapabilityRefused)?;

        let lease = MonotonicLease {
            ttl_ms,
            armed_at_own_monotonic_ms: armed_at_monotonic_ms,
            renewal_seq: LeaseRenewalSeq(1),
        };

        // Charge EVERY admitted attempt immediately (both primary and
        // speculative/reconnected attempts remain accounted for even when only
        // one publication wins the fence).
        self.storage.record_attempt_charge(AttemptChargeRecord {
            action_key: action_key.clone(),
            generation: identity.generation,
            attempt: identity.attempt,
            lease: identity.lease,
            grant_id,
            role,
            worker_peer_id: session.worker_peer_id.clone(),
            worker_boot_generation: session.worker_boot_generation,
            worker_incarnation: session.worker_incarnation,
            charged_units: charge_units,
        })?;

        // These IDs now name an admitted attempt even if its delivery is
        // uncertain. Never reissue them to another grant on the error path.
        self.next_grant_id += 1;
        self.next_token_id += 1;
        let _ = self.transport.send_control_frame(
            CoordinatorFrame::CanonicalExec.wire_tag(),
            &[
                (
                    wire_ext::CONTRACT_VERSION,
                    session.contract_version.to_le_bytes().to_vec(),
                ),
                (wire_ext::CORRELATION_ID, scope.as_bytes().to_vec()),
            ],
            &action_key.bytes,
        )?;

        Ok(ReplicaGrant {
            grant_id,
            role,
            action_key,
            identity,
            worker_peer_id: session.worker_peer_id.clone(),
            worker_boot_generation: session.worker_boot_generation,
            worker_incarnation: session.worker_incarnation,
            capability_token,
            lease,
            charge_units,
        })
    }

    /// Adjudicate a worker's prepared-result offer through the coordinator-only
    /// publication fence (R50): at most one winning publication commits per
    /// action key, while losing or divergent speculative replicas are fenced
    /// out without overwriting the winner.
    ///
    /// # Errors
    /// Typed [`ContractError`] on stale authority, closed generation, fenced
    /// worker incarnation, expired lease, or incomplete CAS object closure.
    pub fn adjudicate_offer(
        &mut self,
        grant: &ReplicaGrant,
        offer: &WorkerPublicationMessage,
        semantic_digest: TypedDigest,
        observable_digest: TypedDigest,
        now_coordinator_ms: u64,
    ) -> Result<PublicationDecision, ContractError> {
        let WorkerPublicationMessage::OfferPreparedActionResult {
            identity,
            action_key,
            manifest_id,
            evidence_id,
        } = offer;

        if *identity != grant.identity || *action_key != grant.action_key {
            return Err(ContractError::WorkerLeaseBindingRefused(
                WorkerLeaseBindingRejection::IdentityMismatch,
            ));
        }

        // 1. Coordinator authority high-water fence.
        let auth_decision = self.authority_hwm.evaluate(&self.authority, None);
        if !matches!(
            auth_decision,
            AuthorityDecision::AcceptSameIncarnation | AuthorityDecision::AcceptAdvanceTerm
        ) {
            return Err(ContractError::AuthorityRefused(auth_decision));
        }

        // 2. Generation ABA fence.
        if !self.active_generations.contains(&identity.generation.0) {
            return Err(ContractError::GenerationClosed(identity.generation));
        }

        // 3. Worker incarnation fence + coordinator monotonic lease liveness.
        let fence = self.worker_fences.get(&grant.worker_peer_id.0).ok_or(
            ContractError::WorkerLeaseBindingRefused(WorkerLeaseBindingRejection::IdentityMismatch),
        )?;
        fence
            .validate_lease_binding(
                &grant.worker_peer_id,
                grant.worker_boot_generation,
                grant.worker_incarnation,
            )
            .map_err(ContractError::WorkerLeaseBindingRefused)?;
        if !grant.lease.live(now_coordinator_ms) {
            return Err(ContractError::LeaseExpired(grant.identity.lease));
        }

        // 4. Complete CAS object closure.
        if !self
            .storage
            .has_object_closure(&[manifest_id.clone(), evidence_id.clone()])?
        {
            return Err(ContractError::IncompleteObjectClosure);
        }

        let proof = AuthorityProof::new(self.authority.clone());
        let candidate = WinningPublication {
            action_key: action_key.clone(),
            winner_generation: identity.generation,
            winner_attempt: identity.attempt,
            winner_lease: identity.lease,
            winner_role: grant.role,
            manifest_id: manifest_id.clone(),
            evidence_id: evidence_id.clone(),
            semantic_digest,
            observable_digest,
            committed_by: self.authority.clone(),
        };

        match self.storage.commit_publication(&proof, candidate.clone())? {
            PublicationCommitResult::Committed => {
                let _ = self.transport.send_control_frame(
                    CoordinatorFrame::Commit.wire_tag(),
                    &[(
                        wire_ext::CONTRACT_VERSION,
                        ACTION_ADMISSION_CONTRACT_VERSION.to_le_bytes().to_vec(),
                    )],
                    &manifest_id.0.bytes,
                )?;
                let notification = CoordinatorPublicationMessage::ActionResultCommitted {
                    proof,
                    action_key: action_key.clone(),
                    manifest_id: manifest_id.clone(),
                    winner_generation_id: identity.generation.0,
                    winner_attempt: identity.attempt.0,
                };
                Ok(PublicationDecision::Committed {
                    publication: Box::new(candidate),
                    notification,
                })
            }
            PublicationCommitResult::AlreadyCommitted(existing) => {
                if existing.semantic_digest != candidate.semantic_digest {
                    let class = QuarantineClass::SemanticDivergence;
                    let notification = CoordinatorPublicationMessage::ActionResultQuarantined {
                        proof,
                        action_key: action_key.clone(),
                        class,
                    };
                    Ok(PublicationDecision::QuarantinedDivergence {
                        class,
                        notification,
                    })
                } else if existing.observable_digest != candidate.observable_digest {
                    let class = QuarantineClass::ObservableOnlyDivergence;
                    let notification = CoordinatorPublicationMessage::ActionResultQuarantined {
                        proof,
                        action_key: action_key.clone(),
                        class,
                    };
                    Ok(PublicationDecision::QuarantinedDivergence {
                        class,
                        notification,
                    })
                } else {
                    let rejection = CoordinatorPublicationMessage::PreparedResultRejected {
                        proof,
                        identity: *identity,
                        reason: OfferRejectionKind::AuthorityFence,
                    };
                    Ok(PublicationDecision::AlreadyCommitted {
                        winning_attempt: existing.winner_attempt,
                        manifest_id: existing.manifest_id,
                        rejection,
                    })
                }
            }
        }
    }

    /// Start write-ahead stateful delivery of a committed winning publication
    /// under the current edge owner, persisting the unacknowledged delivery
    /// record BEFORE visible exposure so a delayed/lost ACK survives reconnect.
    ///
    /// # Errors
    /// Typed [`ContractError`] on edge-ownership, plan, or delivery violations.
    #[allow(clippy::too_many_arguments)]
    pub fn begin_fenced_stateful_delivery(
        &mut self,
        edge: &EdgeOwnership,
        acting_incarnation: u128,
        operation: BuildOperationId,
        subscriber: SubscriberId,
        publication: &WinningPublication,
        plan_items: Vec<DeliveryItemKind>,
        seq: u64,
        world: &mut VisibleWorld,
    ) -> Result<DeliveryRecoveryRecord, ContractError> {
        edge.check_rights(acting_incarnation)
            .map_err(ContractError::EdgeFence)?;
        let plan =
            DeliveryPlan::new(plan_items.clone()).map_err(ContractError::InvalidDeliveryPlan)?;
        let mut engine = match self.storage.load_delivery_record(operation, subscriber)? {
            Some(existing) => DeliveryEngine::recover_from_durable(plan, existing.durable_delivery),
            None => DeliveryEngine::new(plan),
        };
        if plan_items.get(usize::try_from(seq.saturating_sub(1)).unwrap_or(usize::MAX))
            == Some(&DeliveryItemKind::StatefulWrite)
        {
            engine
                .record_intent(seq)
                .map_err(ContractError::DeliveryRefused)?;
            // Write-ahead persistence BEFORE visible exposure (I43).
            let wal_record = DeliveryRecoveryRecord {
                operation,
                subscriber,
                action_key: publication.action_key.clone(),
                winning_manifest: publication.manifest_id.clone(),
                plan_items: plan_items.clone(),
                durable_delivery: engine.durable_state().clone(),
                owner_edge_id: edge.edge_id().to_owned(),
                owner_boot_generation: edge.boot_generation(),
                owner_incarnation: acting_incarnation,
                token_issued_by_incarnation: acting_incarnation,
                last_fence_record: None,
            };
            self.storage.save_delivery_record(&wal_record)?;
        }
        engine
            .begin_expose(seq, world)
            .map_err(ContractError::DeliveryRefused)?;
        let record = DeliveryRecoveryRecord {
            operation,
            subscriber,
            action_key: publication.action_key.clone(),
            winning_manifest: publication.manifest_id.clone(),
            plan_items,
            durable_delivery: engine.durable_state().clone(),
            owner_edge_id: edge.edge_id().to_owned(),
            owner_boot_generation: edge.boot_generation(),
            owner_incarnation: acting_incarnation,
            token_issued_by_incarnation: acting_incarnation,
            last_fence_record: None,
        };
        self.storage.save_delivery_record(&record)?;
        Ok(record)
    }

    /// Reconnect a subscriber whose first ACK was delayed/lost under a
    /// successor edge incarnation:
    ///
    /// 1. Opens and completes a coordinator-authorized bounded handoff,
    ///    producing [`EdgeIncarnationFenceRecord`] and fencing out the
    ///    predecessor incarnation.
    /// 2. Reconciles the subscriber's [`ResumableToken`] and
    ///    [`WrapperResumeReport`] against the successor's [`EdgeResumeView`].
    /// 3. Reloads the preserved unacknowledged [`DeliveryRecoveryRecord`] from
    ///    [`StorageProvider`], verifies fail-closed uncertainty
    ///    (`RecoveryClass::DeliveryUncertain`), resolves it via destination
    ///    inspection (never blind replay), and persists the resolved record.
    ///
    /// # Errors
    /// Typed [`ContractError`] on handoff, reconnect, or delivery refusal.
    #[allow(clippy::too_many_arguments)]
    pub fn reconnect_and_fence_delivery(
        &mut self,
        edge: &mut EdgeOwnership,
        handoff_token: HandoffToken,
        authority_digest: &TypedDigest,
        handoff_deadline_seq: u64,
        handoff_complete_seq: u64,
        resumable_token: &ResumableToken,
        expected_secret: &[u8; 32],
        report: &WrapperResumeReport,
        world: &mut VisibleWorld,
        ack_remaining_terminal: bool,
    ) -> Result<ReconnectRecoveryOutcome, ContractError> {
        let predecessor = handoff_token.predecessor_incarnation;
        let successor = handoff_token.successor_incarnation;
        let record = self
            .storage
            .load_delivery_record(resumable_token.request, resumable_token.subscriber)?
            .ok_or(ContractError::DeliveryRecordMissing)?;

        // 1. Validate bounded handoff + subscriber resume token on a staged
        //    copy before mutating `edge`, so a refused token never leaves a
        //    dangling open handoff window on the live ownership state.
        let mut staged_edge = edge.clone();
        staged_edge
            .begin_handoff(handoff_token, authority_digest, handoff_deadline_seq)
            .map_err(ContractError::EdgeFence)?;
        let resume_view = EdgeResumeView {
            canonical_stream_len: record.plan_items.len() as u64,
            oldest_replayable_seq: 1,
            current_incarnation: successor,
            named_predecessor_incarnation: staged_edge.honored_predecessor(),
        };
        let resume_plan = reconcile(
            resumable_token,
            record.operation,
            record.subscriber,
            expected_secret,
            &resume_view,
            report,
        )
        .map_err(ContractError::ReconnectRefused)?;

        staged_edge
            .report_frontier(predecessor)
            .map_err(ContractError::EdgeFence)?;
        staged_edge
            .report_frontier(successor)
            .map_err(ContractError::EdgeFence)?;
        let fence_record = staged_edge
            .complete_handoff(handoff_complete_seq)
            .map_err(ContractError::EdgeFence)?;
        *edge = staged_edge;

        // 2. Reload preserved unacknowledged delivery state from durable storage.
        let plan = DeliveryPlan::new(record.plan_items.clone())
            .map_err(ContractError::InvalidDeliveryPlan)?;
        let preserved_unacked_intents: Vec<u64> = record
            .durable_delivery
            .intents
            .iter()
            .copied()
            .filter(|seq| *seq > record.durable_delivery.acked_frontier)
            .collect();
        let mut engine =
            DeliveryEngine::recover_from_durable(plan, record.durable_delivery.clone());
        let initial_recovery_class = engine.classify();

        // 3. Resolve uncertain stateful delivery via destination inspection
        //    (never blind replay).
        if let RecoveryClass::DeliveryUncertain { seq } = initial_recovery_class {
            let inspection = world.inspect(seq);
            engine
                .resolve_uncertain(inspection)
                .map_err(ContractError::DeliveryRefused)?;
            if inspection == DestinationInspection::EffectAbsent {
                engine
                    .begin_expose(seq, world)
                    .map_err(ContractError::DeliveryRefused)?;
                engine.ack(seq).map_err(ContractError::DeliveryRefused)?;
            }
        }

        // 4. Optionally complete remaining terminal item under successor rights.
        if ack_remaining_terminal {
            edge.check_rights(successor)
                .map_err(ContractError::EdgeFence)?;
            while !engine.delivery_complete() {
                let next_seq = engine.acked_frontier() + 1;
                if record
                    .plan_items
                    .get(usize::try_from(next_seq - 1).unwrap_or(usize::MAX))
                    == Some(&DeliveryItemKind::StatefulWrite)
                {
                    engine
                        .record_intent(next_seq)
                        .map_err(ContractError::DeliveryRefused)?;
                }
                engine
                    .begin_expose(next_seq, world)
                    .map_err(ContractError::DeliveryRefused)?;
                engine
                    .ack(next_seq)
                    .map_err(ContractError::DeliveryRefused)?;
            }
        }

        let resolved_delivery_state = engine.durable_state().clone();
        let updated = DeliveryRecoveryRecord {
            durable_delivery: resolved_delivery_state.clone(),
            owner_boot_generation: edge.boot_generation(),
            owner_incarnation: successor,
            last_fence_record: Some(fence_record.clone()),
            ..record
        };
        self.storage.save_delivery_record(&updated)?;

        Ok(ReconnectRecoveryOutcome {
            resume_plan,
            initial_recovery_class,
            preserved_unacked_intents,
            fence_record,
            resolved_delivery_state,
            delivery_complete: engine.delivery_complete(),
        })
    }
}

/// One executable compatibility vector result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatibilityVectorResult {
    /// Stable vector identifier.
    pub id: &'static str,
    /// Human-readable scenario description.
    pub description: &'static str,
    /// Whether this vector is a failing-control check (expected refusal).
    pub is_failing_control: bool,
    /// Expected outcome tag.
    pub expected: &'static str,
    /// Observed outcome tag.
    pub observed: String,
    /// True iff `observed == expected`.
    pub passed: bool,
    /// Deterministic FNV-1a digest over vector inputs + wire/state outcome.
    pub digest_hex: String,
}

/// Summary report produced by running the executable UCR-39 compatibility
/// vectors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatibilityVectorReport {
    /// Exported contract schema name.
    pub contract_name: &'static str,
    /// Exported contract schema version.
    pub contract_version: u32,
    /// Individual vector outcomes, including `unrun:` observations naming
    /// any missing prerequisite.
    pub cases: Vec<CompatibilityVectorResult>,
    /// Executed cases that matched their expected outcomes.
    pub passed_count: usize,
    /// Failed cases (reported separately from unrun).
    pub failed_count: usize,
    /// Unrun cases (reported separately from failed).
    pub unrun_count: usize,
    /// First divergence case ID, if any.
    pub first_divergence: Option<&'static str>,
    /// Deterministic aggregate fixture digest (16-hex FNV-1a).
    pub fixture_digest_hex: String,
}

/// Redact a key/value pair and any user-home path before recording
/// qualification evidence (delegates to [`crate::redaction`]).
#[must_use]
pub fn redact_qualification_field(key: &str, value: &str, home: &str) -> String {
    let path_redacted = redact_path(value, home);
    redact_env(key, &path_redacted)
}

/// Execute the full UCR-39 compatibility vector suite against deterministic
/// reference peers (compatible & incompatible platforms, N/N-1 & N-2 version
/// skew, worker incarnation fencing, speculative vs primary isolated grants
/// with dual charging, single fenced winning publication + divergence
/// quarantine, delayed first ACK + successor incarnation reconnect preserving
/// the unacknowledged delivery record, R50 role fence, and secret redaction).
#[must_use]
pub fn execute_compatibility_vectors() -> CompatibilityVectorReport {
    run_compatibility_vectors(10 << 30, 2)
}

fn run_compatibility_vectors(
    min_free_disk_bytes: u64,
    max_replicas: u16,
) -> CompatibilityVectorReport {
    let mut cases = Vec::new();
    let mut aggregate = Fnv1a::new();

    let linux_strict = PlatformFacts {
        platform: Platform::Linux,
        profile: IsolationProfile::StrictHermeticLinux,
        filesystem_class:
            "case-sensitive.unicode-bytes.symlink-posix.hardlink-posix.perm-execbit.xattr-hidden"
                .to_owned(),
        sdk_abi_class: Some("x86_64-linux-gnu.glibc-2.39".to_owned()),
    };
    let mac_vm = PlatformFacts {
        platform: Platform::MacOs,
        profile: IsolationProfile::StrictHermeticVm,
        filesystem_class: linux_strict.filesystem_class.clone(),
        sdk_abi_class: linux_strict.sdk_abi_class.clone(),
    };
    let constraints = RouteConstraints {
        required_platform: linux_strict.clone(),
        serving_scope: ServingScope::CrossMachinePublication,
        required_sandbox_capabilities: vec!["userns".to_owned(), "mountns".to_owned()],
        min_free_disk_bytes,
        min_retrieval_reliability_permille: 950,
        excluded_workers: vec![],
        remote_required: true,
        allow_speculative_replicas: true,
        max_replicas,
    };

    let mut store = IdentityStore::default();
    let wkr_a_id = [0x11; 32];
    let wkr_a_fp = [0xA1; 32];
    let wkr_b_id = [0x22; 32];
    let wkr_b_fp = [0xB2; 32];
    let _ = store.create(wkr_a_id, wkr_a_fp, TrustScope::Worker, 1);
    let _ = store.create(wkr_b_id, wkr_b_fp, TrustScope::Worker, 2);

    let local_hello = VersionHello {
        transport: VersionRange {
            minimum_compatible: 2,
            current: 3,
        },
        application: VersionRange {
            minimum_compatible: 1,
            current: 2,
        },
    };
    let authority = CoordinatorAuthority {
        cluster_id: ClusterId("ucr39-cluster".to_owned()),
        credential_generation: 1,
        term: 7,
        incarnation_id: CoordinatorIncarnationId(0xC001),
    };
    let mut adapter = ActionAdmissionAdapter::new(
        authority,
        InMemoryStorageProvider::default(),
        store,
        FramedAtpPeer::new(local_hello),
    );

    let make_candidate = |peer: &str, boot: u64, inc: u128| WorkerRouteCandidate {
        received_snapshot: ReceivedSnapshot {
            snapshot: crate::pressure::WorkerPressureSnapshot {
                identity: PeerId(peer.to_owned()),
                boot_generation: WorkerBootGeneration(boot),
                incarnation: WorkerIncarnationId(inc),
                captured_at_causal: 10,
                valid_for_ms: 10_000,
                admin_intent: AdminIntent::Active,
                eligible: true,
                supported_platforms: vec!["x86_64-linux-gnu".to_owned()],
                isolation_profiles: vec!["strict-hermetic-linux".to_owned()],
                queue_depth: 0,
                cpu_utilization_permille: 100,
                memory_psi_permille: 0,
                io_psi_permille: 0,
                free_disk_bytes: 100 << 30,
                cache_warmth_permille: 800,
                toolchain_inventory_digest: sample_digest("rabs.toolchain.sha256.v1", 0x55),
                retrieval_reliability_permille: 995,
                cancellation_debt: 0,
                path_quality_permille: 990,
                confidence_permille: 990,
            },
            received_at_coordinator_ms: 1_000,
            connection_epoch: 1,
        },
        evidence_contradictory: false,
        sandbox_capabilities: vec!["userns".to_owned(), "mountns".to_owned()],
        transfer_break_even_ok: true,
    };

    // Vector 1: Compatible Linux strict worker with N-1 peer version succeeds.
    let n_minus_1_hello = ContractPeerHello {
        versions: VersionHello {
            transport: VersionRange {
                minimum_compatible: 1,
                current: 2,
            },
            application: VersionRange {
                minimum_compatible: 1,
                current: 1,
            },
        },
        contract_range: default_contract_range(),
        platform: linux_strict.clone(),
        transport_identity: TransportIdentity {
            peer_id: wkr_a_id,
            fingerprint: wkr_a_fp,
        },
        claimed_peer_id: wkr_a_id,
        session_id: 101,
        worker_offer: WorkerSessionOffer {
            worker_peer_id: PeerId("wkr-a".to_owned()),
            boot_generation: WorkerBootGeneration(1),
            incarnation: WorkerIncarnationId(1001),
            reenrollment_proof: None,
        },
    };
    let v1_session = adapter.negotiate_and_admit_worker(
        &n_minus_1_hello,
        &constraints,
        &make_candidate("wkr-a", 1, 1001),
        1_500,
        1,
    );
    let v1_obs = match &v1_session {
        Ok(s) => format!(
            "admitted:t{}:a{}:c{}",
            s.transport_version, s.application_version, s.contract_version
        ),
        Err(e) => format!("err:{e:?}"),
    };
    push_case(
        &mut cases,
        &mut aggregate,
        "ucr39.v1.compatible_platform_n_minus_1",
        "Compatible strict-Linux worker negotiates N-1 transport/application and admits",
        false,
        "admitted:t2:a1:c1",
        v1_obs,
    );

    // Vector 2 (failing control): Incompatible platform (macOS VM vs strict Linux) hard-excludes.
    let mac_hello = ContractPeerHello {
        platform: mac_vm,
        transport_identity: TransportIdentity {
            peer_id: wkr_b_id,
            fingerprint: wkr_b_fp,
        },
        claimed_peer_id: wkr_b_id,
        session_id: 102,
        worker_offer: WorkerSessionOffer {
            worker_peer_id: PeerId("wkr-mac".to_owned()),
            boot_generation: WorkerBootGeneration(1),
            incarnation: WorkerIncarnationId(2001),
            reenrollment_proof: None,
        },
        ..n_minus_1_hello.clone()
    };
    let v2_res = adapter.negotiate_and_admit_worker(
        &mac_hello,
        &constraints,
        &make_candidate("wkr-mac", 1, 2001),
        1_500,
        1,
    );
    let v2_obs = match v2_res {
        Err(ContractError::IncompatiblePlatform { .. }) => {
            "refused:incompatible_platform".to_owned()
        }
        other => format!("unexpected:{other:?}"),
    };
    push_case(
        &mut cases,
        &mut aggregate,
        "ucr39.v2.incompatible_platform_control",
        "Cross-platform macOS worker is hard-excluded without parity labels",
        true,
        "refused:incompatible_platform",
        v2_obs,
    );

    // Vector 3 (failing control): N-2 transport version skew is refused.
    let stale_ver_hello = ContractPeerHello {
        versions: VersionHello {
            transport: VersionRange {
                minimum_compatible: 0,
                current: 1,
            },
            application: VersionRange {
                minimum_compatible: 1,
                current: 1,
            },
        },
        ..n_minus_1_hello.clone()
    };
    let v3_obs = match adapter.negotiate_and_admit_worker(
        &stale_ver_hello,
        &constraints,
        &make_candidate("wkr-a", 1, 1001),
        1_500,
        1,
    ) {
        Err(ContractError::VersionRefused(VersionRefusal {
            layer: RefusedLayer::Transport,
            ..
        })) => "refused:transport_version_skew".to_owned(),
        other => format!("unexpected:{other:?}"),
    };
    push_case(
        &mut cases,
        &mut aggregate,
        "ucr39.v3.version_skew_control",
        "N-2 transport version skew returns typed VersionRefusal",
        true,
        "refused:transport_version_skew",
        v3_obs,
    );

    // Vector 4: Admit second compatible worker (wkr-b), issue primary +
    // speculative isolated grants, charge BOTH attempts, allow ONE fenced
    // winning publication, and reject the losing speculative offer cleanly.
    let wkr_b_hello = ContractPeerHello {
        versions: local_hello,
        contract_range: default_contract_range(),
        platform: linux_strict,
        transport_identity: TransportIdentity {
            peer_id: wkr_b_id,
            fingerprint: wkr_b_fp,
        },
        claimed_peer_id: wkr_b_id,
        session_id: 103,
        worker_offer: WorkerSessionOffer {
            worker_peer_id: PeerId("wkr-b".to_owned()),
            boot_generation: WorkerBootGeneration(1),
            incarnation: WorkerIncarnationId(3001),
            reenrollment_proof: None,
        },
    };
    // Keep independent controls running on failure. Only skip a vector
    // when the preceding step could not produce the input it needs.
    let mut unrun_count = 0;
    let (v4_obs, winning_pub) = if let Ok(session_a) = v1_session {
        let admission = adapter.negotiate_and_admit_worker(
            &wkr_b_hello,
            &constraints,
            &make_candidate("wkr-b", 1, 3001),
            1_500,
            1,
        );
        admission
            .and_then(|session_b| {
                qualify_publication(&mut adapter, &constraints, &session_a, &session_b)
            })
            .unwrap_or_else(|error| (format!("err:{error:?}"), None))
    } else {
        unrun_count += 1;
        ("unrun:missing_primary_session".to_owned(), None)
    };
    push_case(
        &mut cases,
        &mut aggregate,
        "ucr39.v4.speculative_isolated_single_winner_both_charged",
        "Primary + speculative replica grants stay isolated, both attempts are charged, and exactly one publication commits",
        false,
        "winner:1:spec_fenced:true:charges:2:pubs:1",
        v4_obs,
    );

    // Vector 5: Recover a delayed first ACK under a successor incarnation.
    let v5_obs = if let Some(publication) = winning_pub {
        qualify_delivery(&mut adapter, &publication)
            .unwrap_or_else(|error| format!("err:{error:?}"))
    } else {
        unrun_count += 1;
        "unrun:missing_winning_publication".to_owned()
    };
    push_case(
        &mut cases,
        &mut aggregate,
        "ucr39.v5.delayed_ack_reconnect_successor_incarnation",
        "Delayed first ACK preserves unacknowledged delivery record across successor-incarnation reconnect without double exposure",
        false,
        "uncertain:true:intents:[1]:fenced_old:true:complete:true:exposed_once:true",
        v5_obs,
    );

    // Vector 6 (failing control): R50 worker-originated Commit tag is refused.
    let v6_obs = match FramedAtpPeer::validate_worker_wire_tag(CoordinatorFrame::Commit.wire_tag())
    {
        Err(ContractError::RoleProtocolRefused(SessionRefusal::ForbiddenByRole {
            attempted: CoordinatorFrame::Commit,
        })) => "refused:worker_commit_forbidden".to_owned(),
        other => format!("unexpected:{other:?}"),
    };
    push_case(
        &mut cases,
        &mut aggregate,
        "ucr39.v6.r50_worker_commit_control",
        "Worker presenting coordinator-only Commit frame tag fails closed with ForbiddenByRole",
        true,
        "refused:worker_commit_forbidden",
        v6_obs,
    );

    // Vector 7: Redaction of sensitive qualification inputs (tokens + home path).
    let redacted_token =
        redact_qualification_field("ATP_BEARER_TOKEN", "s3cr3t-value", "/home/alice");
    let redacted_home =
        redact_qualification_field("FIXTURE_PATH", "/home/alice/work/proj", "/home/alice");
    let v7_obs = format!("{redacted_token}|{redacted_home}");
    push_case(
        &mut cases,
        &mut aggregate,
        "ucr39.v7.sensitive_input_redaction",
        "Sensitive tokens and home directories are redacted in qualification evidence",
        false,
        "ATP_BEARER_TOKEN=[REDACTED:secret]|FIXTURE_PATH=~/work/proj",
        v7_obs,
    );

    let passed_count = cases.iter().filter(|c| c.passed).count();
    let failed_count = cases.len() - passed_count - unrun_count;
    let first_divergence = cases.iter().find(|c| !c.passed).map(|c| c.id);

    CompatibilityVectorReport {
        contract_name: ACTION_ADMISSION_CONTRACT_NAME,
        contract_version: ACTION_ADMISSION_CONTRACT_VERSION,
        cases,
        passed_count,
        failed_count,
        unrun_count,
        first_divergence,
        fixture_digest_hex: format!("{:016x}", aggregate.finish()),
    }
}

fn qualify_publication(
    adapter: &mut ActionAdmissionAdapter<InMemoryStorageProvider, IdentityStore, FramedAtpPeer>,
    constraints: &RouteConstraints,
    session_a: &NegotiatedContractSession,
    session_b: &NegotiatedContractSession,
) -> Result<(String, Option<Box<WinningPublication>>), ContractError> {
    let action_key = sample_digest("rabs.action-key.sha256.v1", 0x42);
    let generation = ActionGenerationId(0x9001);
    adapter.open_generation(generation)?;

    let primary_grant = adapter.issue_replica_grant(
        session_a,
        constraints,
        ReplicaRole::Primary,
        action_key.clone(),
        DurableWireIdentity {
            operation: BuildOperationId(500),
            generation,
            attempt: AttemptId(1),
            lease: ExecutionLeaseId(10),
        },
        30_000,
        2_000,
        100,
    )?;
    let spec_grant = adapter.issue_replica_grant(
        session_b,
        constraints,
        ReplicaRole::Speculative,
        action_key.clone(),
        DurableWireIdentity {
            operation: BuildOperationId(500),
            generation,
            attempt: AttemptId(2),
            lease: ExecutionLeaseId(20),
        },
        30_000,
        2_050,
        100,
    )?;

    let manifest_obj = ObjectId(sample_digest("rabs.object.sha256.v1", 0x71));
    let evidence_a = ObjectId(sample_digest("rabs.object.sha256.v1", 0x72));
    let evidence_b = ObjectId(sample_digest("rabs.object.sha256.v1", 0x73));
    adapter.storage_mut().insert_object(&manifest_obj);
    adapter.storage_mut().insert_object(&evidence_a);
    adapter.storage_mut().insert_object(&evidence_b);

    let sem = sample_digest("rabs.semantic-result-projection.sha256.v1", 0x81);
    let obs = sample_digest("rabs.observable-result-projection.sha256.v1", 0x82);

    let offer_a = primary_grant.build_offer(manifest_obj.clone(), evidence_a);
    let offer_b = spec_grant.build_offer(manifest_obj, evidence_b);

    let pub_a =
        adapter.adjudicate_offer(&primary_grant, &offer_a, sem.clone(), obs.clone(), 2_500)?;
    let winning_pub = match pub_a {
        PublicationDecision::Committed { publication, .. } => publication,
        other => return Ok((format!("unexpected:{other:?}"), None)),
    };
    let pub_b = adapter.adjudicate_offer(&spec_grant, &offer_b, sem, obs, 2_600);
    let charges = adapter.storage().attempt_charges(&action_key)?;
    let v4_obs = format!(
        "winner:{}:spec_fenced:{}:charges:{}:pubs:{}",
        winning_pub.winner_attempt.0,
        matches!(pub_b, Ok(PublicationDecision::AlreadyCommitted { .. })),
        charges.len(),
        adapter.storage().publication_count()
    );
    Ok((v4_obs, Some(winning_pub)))
}

fn qualify_delivery(
    adapter: &mut ActionAdmissionAdapter<InMemoryStorageProvider, IdentityStore, FramedAtpPeer>,
    winning_pub: &WinningPublication,
) -> Result<String, ContractError> {
    let mut edge = EdgeOwnership::cold_boot("edge-ucr39", 1, 7001);
    let mut world = VisibleWorld::default();
    let plan_items = vec![DeliveryItemKind::StatefulWrite, DeliveryItemKind::Terminal];
    adapter.begin_fenced_stateful_delivery(
        &edge,
        7001,
        BuildOperationId(500),
        SubscriberId(9),
        winning_pub,
        plan_items,
        1,
        &mut world,
    )?;
    let secret = [0x5A; 32];
    let resumable_token = ResumableToken {
        request: BuildOperationId(500),
        subscriber: SubscriberId(9),
        issued_by_incarnation: 7001,
        secret,
    };
    let auth_digest = sample_digest("rabs.coordinator-authority.sha256.v1", 0x99);
    let handoff = HandoffToken {
        edge_id: "edge-ucr39".to_owned(),
        predecessor_incarnation: 7001,
        successor_incarnation: 7002,
        session_set: vec![9],
        authorized_by: auth_digest.clone(),
    };
    let report = WrapperResumeReport {
        last_fully_exposed_seq: 0,
        possibly_in_flight_seq: Some(1),
        frontier: SubscriberFrontierReport {
            transcript_exposed: false,
            transcript_uncertain: false,
            stateful_intent_recorded: true,
            stateful_uncertain: true,
            last_fully_delivered_seq: 0,
        },
    };
    let reconnect = adapter.reconnect_and_fence_delivery(
        &mut edge,
        handoff,
        &auth_digest,
        100,
        10,
        &resumable_token,
        &secret,
        &report,
        &mut world,
        true,
    )?;
    let predecessor_fenced = edge.check_rights(7001).is_err();
    let exposed_once = world.exposed == vec![1, 2];
    Ok(format!(
        "uncertain:{}:intents:{:?}:fenced_old:{}:complete:{}:exposed_once:{}",
        matches!(
            reconnect.initial_recovery_class,
            RecoveryClass::DeliveryUncertain { seq: 1 }
        ),
        reconnect.preserved_unacked_intents,
        predecessor_fenced,
        reconnect.delivery_complete,
        exposed_once
    ))
}

const fn overlap_version(a: VersionRange, b: VersionRange) -> Option<u32> {
    if !a.well_formed() || !b.well_formed() {
        return None;
    }
    let low = if a.minimum_compatible > b.minimum_compatible {
        a.minimum_compatible
    } else {
        b.minimum_compatible
    };
    let high = if a.current < b.current {
        a.current
    } else {
        b.current
    };
    if low <= high { Some(high) } else { None }
}

fn hex_prefix(bytes: &[u8], count: usize) -> String {
    let mut out = String::with_capacity(count * 2);
    for byte in bytes.iter().take(count) {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn sample_digest(domain: &'static str, tag: u8) -> TypedDigest {
    TypedDigest {
        algorithm: DigestAlgorithm::Sha256V1,
        domain,
        bytes: [tag; 32],
    }
}

struct Fnv1a(u64);

impl Fnv1a {
    const fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }

    fn eat(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
        self.0 ^= 0xff;
        self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
    }

    const fn finish(&self) -> u64 {
        self.0
    }
}

fn push_case(
    cases: &mut Vec<CompatibilityVectorResult>,
    aggregate: &mut Fnv1a,
    id: &'static str,
    description: &'static str,
    is_failing_control: bool,
    expected: &'static str,
    observed: String,
) {
    let passed = observed == expected;
    let mut case_hash = Fnv1a::new();
    case_hash.eat(id.as_bytes());
    case_hash.eat(expected.as_bytes());
    case_hash.eat(observed.as_bytes());
    let digest_hex = format!("{:016x}", case_hash.finish());
    aggregate.eat(id.as_bytes());
    aggregate.eat(digest_hex.as_bytes());
    cases.push(CompatibilityVectorResult {
        id,
        description,
        is_failing_control,
        expected,
        observed,
        passed,
        digest_hex,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compatibility_vectors_all_pass_with_deterministic_digest() {
        let report_a = execute_compatibility_vectors();
        let report_b = execute_compatibility_vectors();
        assert_eq!(report_a, report_b, "vectors must be 100% deterministic");
        assert_eq!(report_a.contract_name, ACTION_ADMISSION_CONTRACT_NAME);
        assert_eq!(report_a.contract_version, ACTION_ADMISSION_CONTRACT_VERSION);
        assert_eq!(report_a.failed_count, 0, "failures: {:?}", report_a.cases);
        assert_eq!(report_a.unrun_count, 0);
        assert_eq!(report_a.first_divergence, None);
        assert_eq!(report_a.passed_count, 7);
        assert!(
            report_a.cases.iter().any(|c| c.is_failing_control),
            "suite must include explicit failing controls"
        );
    }

    #[test]
    fn qualification_reports_failures_separately_from_missing_prerequisites() {
        let admission = run_compatibility_vectors(u64::MAX, 2);
        assert_eq!(
            admission.first_divergence,
            Some("ucr39.v1.compatible_platform_n_minus_1")
        );
        assert_eq!(admission.passed_count, 4);
        assert_eq!(admission.failed_count, 1);
        assert_eq!(admission.unrun_count, 2);
        assert!(
            admission.cases[0]
                .observed
                .contains("INSUFFICIENT_HEADROOM")
        );
        assert_eq!(admission.cases[3].observed, "unrun:missing_primary_session");

        let grant = run_compatibility_vectors(10 << 30, 1);
        assert_eq!(
            grant.first_divergence,
            Some("ucr39.v4.speculative_isolated_single_winner_both_charged")
        );
        assert_eq!(grant.passed_count, 5);
        assert_eq!(grant.failed_count, 1);
        assert_eq!(grant.unrun_count, 1);
        assert!(
            grant.cases[3]
                .observed
                .contains("SpeculativeReplicaRefused")
        );
        for report in [admission, grant] {
            assert_eq!(
                report.cases[4].observed,
                "unrun:missing_winning_publication"
            );
            assert!(report.cases[5].passed && report.cases[6].passed);
            assert_eq!(
                report.passed_count + report.failed_count + report.unrun_count,
                report.cases.len()
            );
        }
    }

    #[test]
    fn framed_atp_peer_round_trips_control_frames_and_rejects_worker_commit() {
        let hello = VersionHello {
            transport: VersionRange {
                minimum_compatible: 2,
                current: 3,
            },
            application: VersionRange {
                minimum_compatible: 1,
                current: 2,
            },
        };
        let mut peer = FramedAtpPeer::new(hello);
        let raw = peer
            .send_control_frame(
                WorkerFrame::PreparedOffer.wire_tag(),
                &[(wire_ext::CONTRACT_VERSION, 1u32.to_le_bytes().to_vec())],
                b"offer-body",
            )
            .expect("send frame");
        assert!(!raw.is_empty());
        let frame = peer
            .recv_control_frame()
            .expect("recv frame")
            .expect("queued frame");
        assert_eq!(frame.wire_tag, WorkerFrame::PreparedOffer.wire_tag());
        assert_eq!(
            FramedAtpPeer::validate_worker_wire_tag(frame.wire_tag).expect("valid worker tag"),
            WorkerFrame::PreparedOffer
        );
        assert_eq!(
            frame.extensions,
            vec![(wire_ext::CONTRACT_VERSION, 1u32.to_le_bytes().to_vec())]
        );
        assert_eq!(frame.payload, b"offer-body");
        assert!(matches!(
            FramedAtpPeer::validate_worker_wire_tag(CoordinatorFrame::Commit.wire_tag()),
            Err(ContractError::RoleProtocolRefused(
                SessionRefusal::ForbiddenByRole {
                    attempted: CoordinatorFrame::Commit
                }
            ))
        ));
    }
}
