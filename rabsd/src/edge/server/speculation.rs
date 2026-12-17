//! Edge speculation, edit-watcher, git/CI prewarm, pressure-brownout, and ROI
//! gate handlers (bead 16.1 / M14: Q003 + Q005 + Q006 + Q007 + Q008 + Q009 + Q010).
//!
//! Structural authority split is strictly preserved:
//! - Watchers, opt-in/default-on speculation submissions, foreground joins,
//!   pressure updates, git prewarm triggers, ROI status, and gate evaluations
//!   operate exclusively through [`EdgeSubscriber`] (cannot dispatch execution
//!   or publish results).
//! - Signed S011 CI canonical prewarm trust promotion operates exclusively
//!   through [`CiPrewarmAuthority`], which is coordinator-configured with
//!   pinned policy history and pinned signer public keys — wire callers can
//!   never supply their own policy or signer keys.

use crate::coord::action_actor::{
    CancelReceipt, JoinReceipt, JoinRequest, SubscriptionRequirements,
};
use crate::coord::live::{
    ActionSubmission, CoordLive, DEFAULT_SPECULATION_HARD_PRESSURE_PERMILLE,
    DEFAULT_SPECULATION_SOFT_PRESSURE_PERMILLE, EdgeSubscriber, GitPrewarmEvent,
    GitPrewarmEventKind, GitPrewarmReceipt, PrewarmStageOutcome, SubmissionRefusal,
};
use crate::edge::server::liveness::Limit;
use crate::edge::server::rustc_request::LiveEdge;
use rabs_cas::digest_set::{DigestRequest, digest_set};
use rabs_cas::metadata_store::digest_key;
use rabs_key::action_key::action_input_manifest_digest;
use rabs_key::typed_digest::compute;
use rabs_protocol::dashboards::{SpeculationDefaultOnDecisionRecord, SpeculationRoiPanel};
use rabs_protocol::descriptor::{ActionClass, ActionDescriptor, SubscriberKind};
use rabs_protocol::durable_ids::BuildOperationId;
use rabs_protocol::input_evidence::{
    ActionInputManifest, INPUT_EVIDENCE_SCHEMA_VERSION, InputFileType, PositiveInput,
};
use rabs_protocol::provenance_receipt::VerificationLevel;
use rabs_protocol::raw_bytes::RawBytes;
use rabs_protocol::result_identity::{DigestAlgorithm, ObjectId, TypedDigest};
use rabs_protocol::serving::{
    CI_ACTION_KEY_DOMAIN, CI_CANONICAL_WRITER_POLICY_SCHEMA_VERSION, CI_EVIDENCE_SET_DOMAIN,
    CI_POLICY_CLAIM_SCHEMA_VERSION, CI_POLICY_CONTENT_DOMAIN, CI_POLICY_ID_DOMAIN,
    CI_RESULT_MANIFEST_DOMAIN, CI_SIGNER_FINGERPRINT_DOMAIN, CiActionKeyScope,
    CiCanonicalWriterClaim, CiCanonicalWriterPolicy, CiClaimAuthenticator, CiLaneAuthorization,
    CiLaneRole, CiSignatureAlgorithm, MAX_CI_POLICY_AUTHORIZATIONS, TrustEvidenceTier,
};
use rabs_protocol::wire_time::PeerId;
use rabs_sandbox::edit_watcher::{
    BoundaryDecision, DEFAULT_DEBOUNCE_MS, FsEvent, SnapshotAbandonReason, SnapshotPublication,
    SnapshotStartRefusal, SpeculativeSnapshotter,
};
use rabs_sandbox::snapshot_capture::{MemberKind, SealedSourceSnapshot, capture_sealed_source};
use rabs_scheduler::speculation_brownout::{PressureBand, SpeculationProvenance, WorkCategory};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const MAX_WATCHED_WORKSPACES: usize = 64;
const MAX_DEBOUNCE_MS: u64 = 60_000;
const MAX_EVENTS_PER_REQUEST: usize = 128;
const MAX_SOURCE_FILES_PER_ACTION: usize = 256;
const MAX_PREWARM_PARENTS: usize = 32;
const MAX_PREWARM_ACTIONS_PER_STAGE: usize = 32;
const MAX_PREWARM_WORKERS: usize = 64;
const MAX_SNAPSHOT_ATTEMPTS: u32 = 3;
const MAX_SNAPSHOT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CI_POLICIES: usize = 64;
const MAX_CI_SIGNERS: usize = 256;
const MAX_CI_PUBLIC_KEY_BYTES: usize = 128;
const MAX_CI_SIGNATURE_BYTES: usize = 256;
const MAX_CI_POLICY_FILE_BYTES: u64 = 256 * 1024;

/// Dedicated high operation-ID namespace so speculative and prewarm subscriber
/// IDs minted by the edge never collide with explicit caller IDs.
const SPECULATION_OPERATION_BASE: u128 = 1_u128 << 96;

/// Coordinator-configured capability authorizing verified S011 CI canonical
/// prewarm trust promotions over the daemon socket.
///
/// Both policy history and pinned signer public keys live strictly inside this
/// coordinator-owned capability; socket requests supply only the signed claim.
#[derive(Debug)]
pub struct CiPrewarmAuthority {
    coord: Arc<CoordLive>,
    policy_history: Vec<CiCanonicalWriterPolicy>,
    trusted_signers: BTreeMap<([u8; 32], u64), Vec<u8>>,
}

impl CiPrewarmAuthority {
    /// Construct a validated CI prewarm authority binding pinned policy history
    /// to pinned signer public keys `(signer_fingerprint, signer_generation) -> raw_public_key`.
    ///
    /// # Errors
    /// Refuses empty policy history, mismatched policy content digests, or any
    /// signer public key whose SHA-256 fingerprint does not match its declared
    /// `CI_SIGNER_FINGERPRINT_DOMAIN` digest.
    pub fn new(
        coord: Arc<CoordLive>,
        policy_history: Vec<CiCanonicalWriterPolicy>,
        trusted_signers: Vec<(TypedDigest, u64, Vec<u8>)>,
    ) -> Result<Self, String> {
        if policy_history.is_empty() {
            return Err("CI prewarm authority requires at least one policy revision".to_owned());
        }
        for policy in &policy_history {
            let computed = compute(CI_POLICY_CONTENT_DOMAIN, &policy.canonical_bytes());
            if computed != policy.policy_content_digest {
                return Err(format!(
                    "CI policy version {} content digest mismatch",
                    policy.version
                ));
            }
        }
        let mut pinned = BTreeMap::new();
        for (fingerprint, generation, public_key) in trusted_signers {
            if fingerprint.domain != CI_SIGNER_FINGERPRINT_DOMAIN {
                return Err(format!(
                    "unexpected CI signer fingerprint domain {:?}",
                    fingerprint.domain
                ));
            }
            let expected = compute(CI_SIGNER_FINGERPRINT_DOMAIN, &public_key);
            if expected != fingerprint {
                return Err(format!(
                    "CI signer public key does not match pinned fingerprint for generation {generation}"
                ));
            }
            if pinned
                .insert((fingerprint.bytes, generation), public_key)
                .is_some()
            {
                return Err(format!(
                    "duplicate pinned CI signer key for generation {generation}"
                ));
            }
        }
        Ok(Self {
            coord,
            policy_history,
            trusted_signers: pinned,
        })
    }

    /// Load pinned CI policy history and trusted signer public keys from a
    /// bounded regular JSON file (`RABS_CI_PREWARM_POLICY`).
    ///
    /// # Errors
    /// Fails closed on non-regular files, oversized files, malformed JSON, or
    /// mismatched policy/signer digests.
    pub fn from_json_file(coord: Arc<CoordLive>, path: &Path) -> Result<Self, String> {
        let file = std::fs::File::open(path)
            .map_err(|error| format!("open CI prewarm policy {}: {error}", path.display()))?;
        let metadata = file
            .metadata()
            .map_err(|error| format!("stat CI prewarm policy {}: {error}", path.display()))?;
        if !metadata.is_file() {
            return Err(format!(
                "CI prewarm policy {} must be a regular file",
                path.display()
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_CI_POLICY_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("read CI prewarm policy {}: {error}", path.display()))?;
        if bytes.len() as u64 > MAX_CI_POLICY_FILE_BYTES {
            return Err("CI prewarm policy file exceeds byte limit".to_owned());
        }
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|error| format!("parse CI prewarm policy JSON: {error}"))?;
        Self::from_json_value(coord, &value)
    }

    /// Parse pinned CI policy history and trusted signers from JSON.
    ///
    /// # Errors
    /// Fails closed on unknown fields, invalid hex, or mismatched digests.
    pub fn from_json_value(coord: Arc<CoordLive>, value: &Value) -> Result<Self, String> {
        require_exact_fields(value, &["policies", "signers"], &[])?;
        let policies_arr = value["policies"]
            .as_array()
            .ok_or("policies must be an array")?;
        if policies_arr.len() > MAX_CI_POLICIES {
            return Err(format!(
                "policies exceeds maximum {MAX_CI_POLICIES} entries"
            ));
        }
        let mut policies = Vec::with_capacity(policies_arr.len());
        for policy_val in policies_arr {
            policies.push(parse_ci_policy(policy_val)?);
        }
        let signers_arr = value["signers"]
            .as_array()
            .ok_or("signers must be an array")?;
        if signers_arr.len() > MAX_CI_SIGNERS {
            return Err(format!("signers exceeds maximum {MAX_CI_SIGNERS} entries"));
        }
        let mut signers = Vec::with_capacity(signers_arr.len());
        for signer_val in signers_arr {
            require_exact_fields(
                signer_val,
                &[
                    "signer_fingerprint_hex",
                    "signer_generation",
                    "public_key_hex",
                ],
                &[],
            )?;
            let fp_bytes = parse_hex_32(
                signer_val["signer_fingerprint_hex"]
                    .as_str()
                    .ok_or("signer_fingerprint_hex must be a string")?,
                "signer_fingerprint_hex",
            )?;
            let generation = signer_val["signer_generation"]
                .as_u64()
                .ok_or("signer_generation must be u64")?;
            let public_key = parse_hex_bytes(
                signer_val["public_key_hex"]
                    .as_str()
                    .ok_or("public_key_hex must be a string")?,
                "public_key_hex",
                MAX_CI_PUBLIC_KEY_BYTES,
            )?;
            signers.push((
                TypedDigest {
                    algorithm: DigestAlgorithm::Sha256V1,
                    domain: CI_SIGNER_FINGERPRINT_DOMAIN,
                    bytes: fp_bytes,
                },
                generation,
                public_key,
            ));
        }
        Self::new(coord, policies, signers)
    }

    fn promote_claim(&self, request: &Value) -> Result<Value, String> {
        require_exact_fields(
            request,
            &[
                "kind",
                "commit_oid",
                "profile_name",
                "expected_policy_id_hex",
                "observed_verification",
                "claim",
            ],
            &[],
        )?;
        let commit_oid = non_empty_str(&request["commit_oid"], "commit_oid")?;
        let profile_name = non_empty_str(&request["profile_name"], "profile_name")?;
        let policy_id_bytes = parse_hex_32(
            request["expected_policy_id_hex"]
                .as_str()
                .ok_or("expected_policy_id_hex must be a string")?,
            "expected_policy_id_hex",
        )?;
        let expected_policy_id = TypedDigest {
            algorithm: DigestAlgorithm::Sha256V1,
            domain: CI_POLICY_ID_DOMAIN,
            bytes: policy_id_bytes,
        };
        let observed_verification = parse_verification_level(&request["observed_verification"])?;
        let claim = parse_ci_claim(&request["claim"])?;

        let receipt = self
            .coord
            .publish_ci_canonical_prewarm(
                commit_oid,
                profile_name,
                &expected_policy_id,
                &self.policy_history,
                &claim,
                observed_verification,
                |expected_digest, canonical_policy_bytes| {
                    compute(CI_POLICY_CONTENT_DOMAIN, canonical_policy_bytes) == *expected_digest
                },
                |algorithm, signer_fingerprint, signer_generation, message, signature| {
                    if signer_fingerprint.domain != CI_SIGNER_FINGERPRINT_DOMAIN {
                        return false;
                    }
                    let Some(public_key) = self
                        .trusted_signers
                        .get(&(signer_fingerprint.bytes, signer_generation))
                    else {
                        return false;
                    };
                    rabs_asupersync::worker_transport::verify_ci_signature(
                        algorithm, public_key, message, signature,
                    )
                },
            )
            .map_err(|error| format!("ci canonical prewarm refused: {error:?}"))?;

        Ok(json!({
            "kind": "ci-prewarm-promote-result",
            "commit_oid": receipt.commit_oid,
            "profile_name": receipt.profile_name,
            "action_key": hex_bytes(&receipt.action_key.bytes),
            "lane_id": receipt.approval.lane_id(),
            "policy_version": receipt.approval.policy_version(),
            "assigned_tier": trust_tier_label(receipt.assigned_tier),
            "trust_ledger_version": receipt.trust_ledger_version,
            "receipt_seq": receipt.receipt_seq,
        }))
    }
}

#[derive(Debug, Clone)]
struct ActiveSpeculation {
    action_key: TypedDigest,
    operation: BuildOperationId,
}

#[derive(Debug)]
struct WorkspaceSpeculationState {
    debounce_ms: u64,
    snapshotter: SpeculativeSnapshotter,
    active_speculation: Option<ActiveSpeculation>,
}

/// Bounded edge state owning per-workspace [`SpeculativeSnapshotter`] instances
/// and active speculative subscriber handles for clean edit supersession.
#[derive(Debug)]
pub(crate) struct SpeculationEdge {
    workspaces: BTreeMap<PathBuf, WorkspaceSpeculationState>,
    next_operation_id: u128,
}

impl Default for SpeculationEdge {
    fn default() -> Self {
        Self {
            workspaces: BTreeMap::new(),
            next_operation_id: SPECULATION_OPERATION_BASE,
        }
    }
}

impl SpeculationEdge {
    fn alloc_operation_id(&mut self) -> Result<BuildOperationId, String> {
        let id = self.next_operation_id;
        self.next_operation_id = self
            .next_operation_id
            .checked_add(1)
            .ok_or_else(|| "speculation operation id space exhausted".to_owned())?;
        Ok(BuildOperationId(id))
    }

    fn alloc_operation_block(&mut self, count: u128) -> Result<u128, String> {
        let base = self.next_operation_id;
        self.next_operation_id = self
            .next_operation_id
            .checked_add(count.max(1))
            .ok_or_else(|| "speculation operation id space exhausted".to_owned())?;
        Ok(base)
    }

    fn watched_count(&self) -> usize {
        self.workspaces.len()
    }
}

/// Return `true` if `kind` belongs to the edge speculation/prewarm/ROI surface.
pub(super) fn is_speculation_kind(kind: Option<&str>) -> bool {
    matches!(
        kind,
        Some(
            "speculation-edit"
                | "speculation-foreground-join"
                | "speculation-pressure"
                | "git-prewarm"
                | "ci-prewarm-promote"
                | "speculation-status"
                | "speculation-gate"
        )
    )
}

/// Dispatch a speculation/prewarm/ROI request onto the appropriate bounded
/// blocking lane so filesystem capture and coordinator locks never stall the
/// async control reactor.
pub(super) async fn handle_on_lane(
    control_lane: &Limit,
    snapshot_lane: &Limit,
    edge: Arc<Mutex<SpeculationEdge>>,
    coord: EdgeSubscriber,
    live: Option<Arc<LiveEdge>>,
    ci_prewarm: Option<Arc<CiPrewarmAuthority>>,
    request: Value,
) -> String {
    let kind = request
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let lane = match kind.as_str() {
        "speculation-edit" | "speculation-foreground-join" | "git-prewarm" => snapshot_lane,
        _ => control_lane,
    };
    let result = match lane.spawn(move || {
        handle_request(
            &edge,
            &coord,
            live.as_deref(),
            ci_prewarm.as_deref(),
            &request,
        )
    }) {
        Ok(mut work) => work.wait().await,
        Err(error) => Err(error),
    };
    match result {
        Ok(reply) => reply,
        Err(error) => super::refusal("speculation-lane-unavailable", &error.to_string()),
    }
}

fn handle_request(
    edge: &Arc<Mutex<SpeculationEdge>>,
    coord: &EdgeSubscriber,
    live: Option<&LiveEdge>,
    ci_prewarm: Option<&CiPrewarmAuthority>,
    request: &Value,
) -> String {
    let Some(kind) = request.get("kind").and_then(Value::as_str) else {
        return super::refusal("missing-kind", "request requires kind");
    };
    let result = match kind {
        "speculation-edit" => handle_speculation_edit(edge, coord, request),
        "speculation-foreground-join" => handle_foreground_join(edge, coord, request),
        "speculation-pressure" => handle_speculation_pressure(coord, live, request),
        "git-prewarm" => handle_git_prewarm(edge, coord, request),
        "ci-prewarm-promote" => handle_ci_prewarm_promote(ci_prewarm, request),
        "speculation-status" => handle_speculation_status(edge, coord, live, request),
        "speculation-gate" => handle_speculation_gate(coord, request),
        other => Err(("unknown-speculation-frame", other.to_owned())),
    };
    match result {
        Ok(reply) => reply.to_string(),
        Err((reason, detail)) => super::refusal(reason, &detail),
    }
}

fn handle_speculation_edit(
    edge: &Arc<Mutex<SpeculationEdge>>,
    coord: &EdgeSubscriber,
    request: &Value,
) -> Result<Value, (&'static str, String)> {
    require_exact_fields(
        request,
        &["kind", "workspace_root", "now_ms", "events"],
        &["debounce_ms", "action"],
    )
    .map_err(|detail| ("bad-speculation-edit", detail))?;

    let workspace_root = validate_workspace_root(&request["workspace_root"])
        .map_err(|detail| ("bad-workspace-root", detail))?;
    let now_ms = request["now_ms"]
        .as_u64()
        .ok_or(("bad-speculation-edit", "now_ms must be u64".to_owned()))?;
    let explicit_debounce_ms = match request.get("debounce_ms") {
        None | Some(Value::Null) => None,
        Some(value) => {
            let ms = value
                .as_u64()
                .ok_or(("bad-speculation-edit", "debounce_ms must be u64".to_owned()))?;
            if ms == 0 || ms > MAX_DEBOUNCE_MS {
                return Err((
                    "bad-speculation-edit",
                    format!("debounce_ms must be in 1..={MAX_DEBOUNCE_MS}"),
                ));
            }
            Some(ms)
        }
    };
    let initial_debounce_ms = explicit_debounce_ms.unwrap_or(DEFAULT_DEBOUNCE_MS);
    let events =
        parse_fs_events(&request["events"]).map_err(|detail| ("bad-speculation-events", detail))?;
    let action_spec = match request.get("action") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            parse_speculation_action_spec(value)
                .map_err(|detail| ("bad-speculation-action", detail))?,
        ),
    };

    // Phase 1: Observe events under the edge mutex and detect edit supersession
    // without holding the mutex across coordinator calls or filesystem capture.
    let (stale_active, boundary, ticket) = {
        let mut guard = edge
            .lock()
            .map_err(|_| ("speculation-unavailable", "edge lock poisoned".to_owned()))?;
        if !guard.workspaces.contains_key(&workspace_root)
            && guard.workspaces.len() >= MAX_WATCHED_WORKSPACES
        {
            return Err((
                "watched-workspace-limit",
                format!("max {MAX_WATCHED_WORKSPACES} watched workspaces reached"),
            ));
        }
        let state = guard
            .workspaces
            .entry(workspace_root.clone())
            .or_insert_with(|| WorkspaceSpeculationState {
                debounce_ms: initial_debounce_ms,
                snapshotter: SpeculativeSnapshotter::new(initial_debounce_ms),
                active_speculation: None,
            });
        // Re-initialize watcher debounce only when explicitly requested while idle.
        if let Some(requested_ms) = explicit_debounce_ms
            && state.debounce_ms != requested_ms
            && matches!(
                state.snapshotter.boundary(now_ms),
                BoundaryDecision::Stable { ref files } if files.is_empty()
            )
            && state.active_speculation.is_none()
        {
            state.debounce_ms = requested_ms;
            state.snapshotter = SpeculativeSnapshotter::new(requested_ms);
        }
        for event in &events {
            state.snapshotter.observe(event, now_ms);
        }
        // SpeculativeSnapshotter::current() returns None as soon as a real
        // (non-editor-temp) edit increments the watcher generation.
        let stale_active = if state.snapshotter.current().is_none() {
            state.active_speculation.take()
        } else {
            None
        };
        let boundary = state.snapshotter.boundary(now_ms);
        let ticket = match (&boundary, &action_spec) {
            (BoundaryDecision::Stable { files }, Some(_)) if !files.is_empty() => {
                match state.snapshotter.begin_snapshot(now_ms) {
                    Ok(ticket) => Some(ticket),
                    Err(SnapshotStartRefusal::NoChanges) => None,
                    Err(SnapshotStartRefusal::Unstable { .. }) => None,
                    Err(SnapshotStartRefusal::CounterExhausted) => {
                        return Err((
                            "snapshot-counter-exhausted",
                            "speculative snapshot serial counter exhausted".to_owned(),
                        ));
                    }
                }
            }
            _ => None,
        };
        (stale_active, boundary, ticket)
    };

    // Cancel any superseded speculative subscriber outside the edge lock.
    let superseded_json = if let Some(active) = stale_active {
        let cancel_outcome = match coord.cancel_subscriber(&active.action_key, active.operation) {
            Ok(receipt) => cancel_receipt_label(receipt).to_owned(),
            Err(error) => format!("error:{error:?}"),
        };
        json!({
            "reason": "SPECULATION_SUPERSEDED_BY_EDIT",
            "action_key": hex_bytes(&active.action_key.bytes),
            "operation_id": active.operation.0.to_string(),
            "cancel_receipt": cancel_outcome,
        })
    } else {
        Value::Null
    };

    match boundary {
        BoundaryDecision::Unstable { settling } => Ok(json!({
            "kind": "speculation-edit-result",
            "boundary": "unstable",
            "settling": settling,
            "superseded": superseded_json,
            "snapshot_published": false,
            "submission": Value::Null,
        })),
        BoundaryDecision::Stable { files } if files.is_empty() => Ok(json!({
            "kind": "speculation-edit-result",
            "boundary": "idle",
            "files": [],
            "superseded": superseded_json,
            "snapshot_published": false,
            "submission": Value::Null,
        })),
        BoundaryDecision::Stable { files } => {
            let (Some(ticket), Some(action)) = (ticket, action_spec) else {
                return Ok(json!({
                    "kind": "speculation-edit-result",
                    "boundary": "stable",
                    "files": files,
                    "superseded": superseded_json,
                    "snapshot_published": false,
                    "submission": Value::Null,
                }));
            };

            // Phase 2: Capture sealed snapshot outside any lock.
            let captured = ticket
                .capture(
                    &[("workspace".to_owned(), workspace_root.clone())],
                    false,
                    MAX_SNAPSHOT_ATTEMPTS,
                    MAX_SNAPSHOT_BYTES,
                )
                .map_err(|error| {
                    (
                        "snapshot-capture-failed",
                        format!("coherent snapshot capture failed: {error:?}"),
                    )
                })?;

            // Phase 3: Finish publication under edge lock, rejecting stale/edited captures.
            let (source, snapshot_digest, superseded_previous) = {
                let mut guard = edge
                    .lock()
                    .map_err(|_| ("speculation-unavailable", "edge lock poisoned".to_owned()))?;
                let Some(state) = guard.workspaces.get_mut(&workspace_root) else {
                    return Err((
                        "speculation-abandoned",
                        "workspace state disappeared before publish".to_owned(),
                    ));
                };
                match state.snapshotter.finish_snapshot(captured) {
                    SnapshotPublication::Abandoned(reason) => {
                        return Ok(json!({
                            "kind": "speculation-edit-result",
                            "boundary": "abandoned",
                            "files": files,
                            "abandon_reason": abandon_reason_label(reason),
                            "reason_code": reason.reason_code(),
                            "superseded": superseded_json,
                            "snapshot_published": false,
                            "submission": Value::Null,
                        }));
                    }
                    SnapshotPublication::Published {
                        superseded_previous,
                    } => {
                        let source = state.snapshotter.current().cloned().ok_or_else(|| {
                            (
                                "speculation-abandoned",
                                "SPECULATION_SUPERSEDED_BY_EDIT".to_owned(),
                            )
                        })?;
                        let digest = source.closure_digest();
                        (source, digest, superseded_previous)
                    }
                }
            };

            // Phase 4: Build ActionSubmission from sealed bytes and submit to CoordLive.
            // When the caller omits explicit source_files, filter settled paths to
            // regular files present in the sealed snapshot so pure deletions or
            // directory events do not fail-crash the watcher.
            let selected_files = if action.source_files.is_empty() {
                let manifest = source.manifest("workspace");
                files
                    .iter()
                    .filter(|path| {
                        manifest.is_some_and(|m| {
                            m.members
                                .get(*path)
                                .is_some_and(|kind| matches!(kind, MemberKind::Regular { .. }))
                        })
                    })
                    .cloned()
                    .collect::<Vec<_>>()
            } else {
                action.source_files.clone()
            };
            if selected_files.is_empty() {
                return Ok(json!({
                    "kind": "speculation-edit-result",
                    "boundary": "stable",
                    "files": files,
                    "snapshot_published": true,
                    "superseded_previous_snapshot": superseded_previous,
                    "snapshot_digest": hex_bytes(&snapshot_digest),
                    "superseded": superseded_json,
                    "submission": {
                        "status": "no-regular-source-files",
                    },
                }));
            }
            let operation = {
                let mut guard = edge
                    .lock()
                    .map_err(|_| ("speculation-unavailable", "edge lock poisoned".to_owned()))?;
                guard
                    .alloc_operation_id()
                    .map_err(|detail| ("operation-id-exhausted", detail))?
            };
            let submission = build_action_submission(
                &source,
                &selected_files,
                action.action_class,
                &action.invocation_tag,
            )
            .map_err(|detail| ("bad-speculation-submission", detail))?;

            let presentation = compute("rabs.presentation.v1", b"speculation-edit");
            let join_request = JoinRequest {
                operation,
                kind: SubscriberKind::Speculative,
                queue_priority: action.queue_priority,
                deadline_unix_micros: None,
                presentation,
                requirements: SubscriptionRequirements::unrestricted(),
            };
            let submit_result = match action.mode {
                SpeculationMode::OptIn => coord.submit_action(
                    submission,
                    join_request,
                    action.now_unix_micros,
                    action.clock_epoch,
                ),
                SpeculationMode::DefaultOn => coord.submit_default_on_speculation(
                    submission,
                    join_request,
                    action.now_unix_micros,
                    action.clock_epoch,
                ),
            };

            let submission_json = match submit_result {
                Ok(receipt) => {
                    // Only retain as active speculation if the exact published
                    // Arc<SealedSourceSnapshot> is still current (no edit or
                    // newer publish intervened); otherwise cancel immediately
                    // so no orphaned stale speculation survives.
                    let (still_current, replaced) = {
                        let mut guard = edge.lock().map_err(|_| {
                            ("speculation-unavailable", "edge lock poisoned".to_owned())
                        })?;
                        if let Some(state) = guard.workspaces.get_mut(&workspace_root)
                            && state
                                .snapshotter
                                .current()
                                .is_some_and(|cur| Arc::ptr_eq(cur, &source))
                        {
                            let replaced = state.active_speculation.replace(ActiveSpeculation {
                                action_key: receipt.action_key.clone(),
                                operation,
                            });
                            (true, replaced)
                        } else {
                            (false, None)
                        }
                    };
                    if let Some(previous) = replaced {
                        let _ = coord.cancel_subscriber(&previous.action_key, previous.operation);
                    }
                    if !still_current {
                        let _ = coord.cancel_subscriber(&receipt.action_key, operation);
                        json!({
                            "status": "superseded-during-submit",
                            "reason": "SPECULATION_SUPERSEDED_BY_EDIT",
                            "action_key": hex_bytes(&receipt.action_key.bytes),
                            "operation_id": operation.0.to_string(),
                        })
                    } else {
                        json!({
                            "status": "submitted",
                            "mode": action.mode.as_str(),
                            "action_key": hex_bytes(&receipt.action_key.bytes),
                            "operation_id": operation.0.to_string(),
                            "actor_created": receipt.actor_created,
                            "join": join_receipt_label(receipt.join),
                        })
                    }
                }
                Err(SubmissionRefusal::Brownout) => json!({
                    "status": "brownout",
                    "mode": action.mode.as_str(),
                }),
                Err(SubmissionRefusal::Admission(reason)) => json!({
                    "status": "refused",
                    "mode": action.mode.as_str(),
                    "reason": reason,
                }),
                Err(other) => {
                    return Err(("speculation-submit-failed", format!("{other:?}")));
                }
            };

            Ok(json!({
                "kind": "speculation-edit-result",
                "boundary": "stable",
                "files": files,
                "snapshot_published": true,
                "snapshot_digest": hex_bytes(&snapshot_digest),
                "superseded_previous": superseded_previous,
                "superseded": superseded_json,
                "submission": submission_json,
            }))
        }
    }
}

/// Foreground command submission over the edge socket: ALWAYS captures a fresh
/// coherent snapshot (never reuses speculative cache state!) and joins or
/// promotes any matching in-flight speculative actor without restart.
fn handle_foreground_join(
    edge: &Arc<Mutex<SpeculationEdge>>,
    coord: &EdgeSubscriber,
    request: &Value,
) -> Result<Value, (&'static str, String)> {
    require_exact_fields(
        request,
        &["kind", "workspace_root", "invocation_tag", "source_files"],
        &[
            "action_class",
            "queue_priority",
            "deadline_unix_micros",
            "now_unix_micros",
            "clock_epoch",
        ],
    )
    .map_err(|detail| ("bad-foreground-join", detail))?;

    let workspace_root = validate_workspace_root(&request["workspace_root"])
        .map_err(|detail| ("bad-workspace-root", detail))?;
    let invocation_tag = non_empty_str(&request["invocation_tag"], "invocation_tag")
        .map_err(|detail| ("bad-foreground-join", detail))?;
    let source_files = parse_source_file_list(&request["source_files"], true)
        .map_err(|detail| ("bad-foreground-join", detail))?;
    let action_class = parse_optional_action_class(request.get("action_class"))
        .map_err(|detail| ("bad-foreground-join", detail))?;
    let queue_priority = match request.get("queue_priority") {
        None | Some(Value::Null) => 200_u8,
        Some(value) => value.as_u64().and_then(|v| u8::try_from(v).ok()).ok_or((
            "bad-foreground-join",
            "queue_priority must be u8".to_owned(),
        ))?,
    };
    let deadline_unix_micros = match request.get("deadline_unix_micros") {
        None | Some(Value::Null) => None,
        Some(value) => Some(value.as_i64().ok_or((
            "bad-foreground-join",
            "deadline_unix_micros must be i64".to_owned(),
        ))?),
    };
    let now_unix_micros = parse_optional_i64(request.get("now_unix_micros"), current_unix_micros)
        .map_err(|detail| ("bad-foreground-join", detail))?;
    let clock_epoch = parse_optional_u64(request.get("clock_epoch"), 0)
        .map_err(|detail| ("bad-foreground-join", detail))?;

    // Explicit foreground commands ALWAYS capture a fresh coherent snapshot.
    let source = Arc::new(
        capture_sealed_source(
            &[("workspace".to_owned(), workspace_root)],
            false,
            MAX_SNAPSHOT_ATTEMPTS,
            MAX_SNAPSHOT_BYTES,
        )
        .map_err(|error| {
            (
                "snapshot-capture-failed",
                format!("foreground snapshot capture failed: {error:?}"),
            )
        })?,
    );
    let submission = build_action_submission(&source, &source_files, action_class, invocation_tag)
        .map_err(|detail| ("bad-foreground-submission", detail))?;
    let operation = {
        let mut guard = edge
            .lock()
            .map_err(|_| ("speculation-unavailable", "edge lock poisoned".to_owned()))?;
        guard
            .alloc_operation_id()
            .map_err(|detail| ("operation-id-exhausted", detail))?
    };
    let join_request = JoinRequest {
        operation,
        kind: SubscriberKind::ForegroundAgent,
        queue_priority,
        deadline_unix_micros,
        presentation: compute("rabs.presentation.v1", b"foreground-agent"),
        requirements: SubscriptionRequirements::unrestricted(),
    };
    let receipt = coord
        .submit_action(submission, join_request, now_unix_micros, clock_epoch)
        .map_err(|error| ("foreground-submit-failed", format!("{error:?}")))?;

    Ok(json!({
        "kind": "speculation-foreground-join-result",
        "action_key": hex_bytes(&receipt.action_key.bytes),
        "operation_id": operation.0.to_string(),
        "actor_created": receipt.actor_created,
        "promoted_existing_actor": !receipt.actor_created,
        "join": join_receipt_label(receipt.join),
    }))
}

fn handle_speculation_pressure(
    coord: &EdgeSubscriber,
    live: Option<&LiveEdge>,
    request: &Value,
) -> Result<Value, (&'static str, String)> {
    require_exact_fields(
        request,
        &["kind"],
        &[
            "pressure_permille",
            "soft_threshold",
            "hard_threshold",
            "sync_workers",
        ],
    )
    .map_err(|detail| ("bad-speculation-pressure", detail))?;

    let soft = match request.get("soft_threshold") {
        None | Some(Value::Null) => DEFAULT_SPECULATION_SOFT_PRESSURE_PERMILLE,
        Some(value) => parse_permille(value, "soft_threshold")
            .map_err(|detail| ("bad-speculation-pressure", detail))?,
    };
    let hard = match request.get("hard_threshold") {
        None | Some(Value::Null) => DEFAULT_SPECULATION_HARD_PRESSURE_PERMILLE,
        Some(value) => parse_permille(value, "hard_threshold")
            .map_err(|detail| ("bad-speculation-pressure", detail))?,
    };
    if soft > hard {
        return Err((
            "bad-speculation-pressure",
            "soft_threshold must be <= hard_threshold".to_owned(),
        ));
    }
    let sync_workers = match request.get("sync_workers") {
        None | Some(Value::Null) => false,
        Some(value) => value.as_bool().ok_or((
            "bad-speculation-pressure",
            "sync_workers must be bool".to_owned(),
        ))?,
    };
    let explicit_permille = match request.get("pressure_permille") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            parse_permille(value, "pressure_permille")
                .map_err(|detail| ("bad-speculation-pressure", detail))?,
        ),
    };
    if sync_workers && explicit_permille.is_some() {
        return Err((
            "bad-speculation-pressure",
            "specify either pressure_permille or sync_workers, not both".to_owned(),
        ));
    }

    let worker_stall = live.and_then(LiveEdge::worker_stall_permille);
    let band = if let Some(permille) = explicit_permille {
        coord
            .apply_speculation_pressure_permille(permille, soft, hard)
            .map_err(|error| ("speculation-pressure-failed", format!("{error:?}")))?
    } else if sync_workers {
        if let Some(stall) = worker_stall {
            coord
                .apply_speculation_pressure_permille(stall, soft, hard)
                .map_err(|error| ("speculation-pressure-failed", format!("{error:?}")))?
        } else {
            coord
                .speculation_pressure()
                .map_err(|error| ("speculation-pressure-failed", format!("{error:?}")))?
        }
    } else {
        coord
            .speculation_pressure()
            .map_err(|error| ("speculation-pressure-failed", format!("{error:?}")))?
    };

    let provenance = coord
        .speculation_provenance()
        .map_err(|error| ("speculation-pressure-failed", format!("{error:?}")))?;
    let new_spec = coord
        .work_category_admitted(WorkCategory::NewSpeculation)
        .map_err(|error| ("speculation-pressure-failed", format!("{error:?}")))?;
    let foreground = coord
        .work_category_admitted(WorkCategory::Foreground)
        .map_err(|error| ("speculation-pressure-failed", format!("{error:?}")))?;
    let cleanup = coord
        .work_category_admitted(WorkCategory::Cleanup)
        .map_err(|error| ("speculation-pressure-failed", format!("{error:?}")))?;
    let integrity = coord
        .work_category_admitted(WorkCategory::ObjectIntegrity)
        .map_err(|error| ("speculation-pressure-failed", format!("{error:?}")))?;

    Ok(json!({
        "kind": "speculation-pressure-result",
        "band": pressure_band_label(band),
        "worker_stall_permille": worker_stall,
        "new_speculation_admitted": new_spec,
        "foreground_admitted": foreground,
        "cleanup_admitted": cleanup,
        "object_integrity_admitted": integrity,
        "provenance": provenance_json(provenance),
    }))
}

fn handle_git_prewarm(
    edge: &Arc<Mutex<SpeculationEdge>>,
    coord: &EdgeSubscriber,
    request: &Value,
) -> Result<Value, (&'static str, String)> {
    require_exact_fields(
        request,
        &[
            "kind",
            "event_id",
            "event_kind",
            "workspace_root",
            "head_commit_oid",
            "worktree_id",
        ],
        &[
            "parent_commit_oids",
            "lockfile_tag",
            "toolchain_tag",
            "dependency_critical_path",
            "workspace_critical_path",
            "canonical_test_subset",
            "likely_workers",
            "now_unix_micros",
            "clock_epoch",
        ],
    )
    .map_err(|detail| ("bad-git-prewarm", detail))?;

    let event_id = non_empty_str(&request["event_id"], "event_id")
        .map_err(|detail| ("bad-git-prewarm", detail))?
        .to_owned();
    let event_kind = parse_git_prewarm_kind(
        request["event_kind"]
            .as_str()
            .ok_or(("bad-git-prewarm", "event_kind must be string".to_owned()))?,
    )
    .map_err(|detail| ("bad-git-prewarm", detail))?;
    let workspace_root = validate_workspace_root(&request["workspace_root"])
        .map_err(|detail| ("bad-workspace-root", detail))?;
    let head_commit_oid = non_empty_str(&request["head_commit_oid"], "head_commit_oid")
        .map_err(|detail| ("bad-git-prewarm", detail))?
        .to_owned();
    let worktree_id = non_empty_str(&request["worktree_id"], "worktree_id")
        .map_err(|detail| ("bad-git-prewarm", detail))?
        .to_owned();
    let parent_commit_oids = parse_string_array_opt(
        request.get("parent_commit_oids"),
        MAX_PREWARM_PARENTS,
        "parent_commit_oids",
    )
    .map_err(|detail| ("bad-git-prewarm", detail))?;
    let likely_workers = parse_string_array_opt(
        request.get("likely_workers"),
        MAX_PREWARM_WORKERS,
        "likely_workers",
    )
    .map_err(|detail| ("bad-git-prewarm", detail))?
    .into_iter()
    .map(PeerId)
    .collect();
    let lockfile_tag = match request.get("lockfile_tag") {
        None | Some(Value::Null) => "Cargo.lock",
        Some(value) => {
            non_empty_str(value, "lockfile_tag").map_err(|detail| ("bad-git-prewarm", detail))?
        }
    };
    let toolchain_tag = match request.get("toolchain_tag") {
        None | Some(Value::Null) => "rustc-default",
        Some(value) => {
            non_empty_str(value, "toolchain_tag").map_err(|detail| ("bad-git-prewarm", detail))?
        }
    };
    let now_unix_micros = parse_optional_i64(request.get("now_unix_micros"), current_unix_micros)
        .map_err(|detail| ("bad-git-prewarm", detail))?;
    let clock_epoch = parse_optional_u64(request.get("clock_epoch"), 0)
        .map_err(|detail| ("bad-git-prewarm", detail))?;

    let dep_specs = parse_prewarm_stage_specs(
        request.get("dependency_critical_path"),
        "dependency_critical_path",
    )
    .map_err(|detail| ("bad-git-prewarm", detail))?;
    let ws_specs = parse_prewarm_stage_specs(
        request.get("workspace_critical_path"),
        "workspace_critical_path",
    )
    .map_err(|detail| ("bad-git-prewarm", detail))?;
    let test_specs = parse_prewarm_stage_specs(
        request.get("canonical_test_subset"),
        "canonical_test_subset",
    )
    .map_err(|detail| ("bad-git-prewarm", detail))?;

    let total_actions = (dep_specs.len() + ws_specs.len() + test_specs.len()) as u128;
    let source = if total_actions > 0 {
        Some(Arc::new(
            capture_sealed_source(
                &[("workspace".to_owned(), workspace_root)],
                false,
                MAX_SNAPSHOT_ATTEMPTS,
                MAX_SNAPSHOT_BYTES,
            )
            .map_err(|error| {
                (
                    "snapshot-capture-failed",
                    format!("git prewarm snapshot capture failed: {error:?}"),
                )
            })?,
        ))
    } else {
        None
    };

    let build_stage =
        |specs: Vec<PrewarmActionSpec>| -> Result<Vec<ActionSubmission>, (&'static str, String)> {
            let mut out = Vec::with_capacity(specs.len());
            let Some(snapshot) = source.as_ref() else {
                return Ok(out);
            };
            for spec in specs {
                out.push(
                    build_action_submission(
                        snapshot,
                        &spec.source_files,
                        spec.action_class,
                        &spec.invocation_tag,
                    )
                    .map_err(|detail| ("bad-git-prewarm-action", detail))?,
                );
            }
            Ok(out)
        };
    let dependency_critical_path = build_stage(dep_specs)?;
    let workspace_critical_path = build_stage(ws_specs)?;
    let canonical_test_subset = build_stage(test_specs)?;

    let operation_base_id = {
        let mut guard = edge
            .lock()
            .map_err(|_| ("speculation-unavailable", "edge lock poisoned".to_owned()))?;
        guard
            .alloc_operation_block(total_actions.max(1))
            .map_err(|detail| ("operation-id-exhausted", detail))?
    };

    let receipt = coord
        .handle_git_prewarm_event(GitPrewarmEvent {
            event_id,
            kind: event_kind,
            head_commit_oid,
            parent_commit_oids,
            worktree_id,
            lockfile_digest: compute("rabs.lockfile.v1", lockfile_tag.as_bytes()),
            toolchain_digest: compute("rabs.toolchain.v1", toolchain_tag.as_bytes()),
            dependency_critical_path,
            workspace_critical_path,
            canonical_test_subset,
            likely_workers,
            operation_base_id,
            now_unix_micros,
            clock_epoch,
        })
        .map_err(|error| ("git-prewarm-failed", format!("{error:?}")))?;

    Ok(git_prewarm_receipt_json(&receipt))
}

fn handle_ci_prewarm_promote(
    ci_prewarm: Option<&CiPrewarmAuthority>,
    request: &Value,
) -> Result<Value, (&'static str, String)> {
    let Some(authority) = ci_prewarm else {
        return Err((
            "ci-prewarm-unconfigured",
            "coordinator has no pinned CI canonical writer policy configured".to_owned(),
        ));
    };
    authority
        .promote_claim(request)
        .map_err(|detail| ("ci-prewarm-refused", detail))
}

fn handle_speculation_status(
    edge: &Arc<Mutex<SpeculationEdge>>,
    coord: &EdgeSubscriber,
    live: Option<&LiveEdge>,
    request: &Value,
) -> Result<Value, (&'static str, String)> {
    require_exact_fields(request, &["kind"], &[])
        .map_err(|detail| ("bad-speculation-status", detail))?;
    let pressure = coord
        .speculation_pressure()
        .map_err(|error| ("speculation-status-failed", format!("{error:?}")))?;
    let posture = coord
        .speculation_default_on_posture()
        .map_err(|error| ("speculation-status-failed", format!("{error:?}")))?;
    let provenance = coord
        .speculation_provenance()
        .map_err(|error| ("speculation-status-failed", format!("{error:?}")))?;
    let roi = coord
        .speculation_roi_panel()
        .map_err(|error| ("speculation-status-failed", format!("{error:?}")))?;
    let runs_count = coord
        .speculation_runs()
        .map_err(|error| ("speculation-status-failed", format!("{error:?}")))?
        .len();
    let latest_decision = coord
        .latest_speculation_default_on_decision()
        .map_err(|error| ("speculation-status-failed", format!("{error:?}")))?;
    let prewarm_receipts_count = coord
        .prewarm_receipts()
        .map_err(|error| ("speculation-status-failed", format!("{error:?}")))?
        .len();
    let watched_workspaces = edge
        .lock()
        .map_err(|_| ("speculation-unavailable", "edge lock poisoned".to_owned()))?
        .watched_count();
    let worker_stall_permille = live.and_then(LiveEdge::worker_stall_permille);

    Ok(json!({
        "kind": "speculation-status",
        "pressure_band": pressure_band_label(pressure),
        "worker_stall_permille": worker_stall_permille,
        "default_on_posture": posture.token(),
        "default_on_permitted": posture.permits_default_on(),
        "provenance": provenance_json(provenance),
        "roi_panel": roi_panel_json(&roi),
        "runs_count": runs_count,
        "latest_decision": latest_decision.as_ref().map(decision_record_json),
        "watched_workspaces": watched_workspaces,
        "prewarm_receipts_count": prewarm_receipts_count,
    }))
}

fn handle_speculation_gate(
    coord: &EdgeSubscriber,
    request: &Value,
) -> Result<Value, (&'static str, String)> {
    require_exact_fields(
        request,
        &["kind"],
        &[
            "record_foreground_sample",
            "record_pressure_regression",
            "evaluate",
        ],
    )
    .map_err(|detail| ("bad-speculation-gate", detail))?;

    if let Some(sample) = request
        .get("record_foreground_sample")
        .filter(|v| !v.is_null())
    {
        require_exact_fields(sample, &["with_speculation", "latency_ms"], &[])
            .map_err(|detail| ("bad-speculation-gate", detail))?;
        let with_spec = sample["with_speculation"].as_bool().ok_or((
            "bad-speculation-gate",
            "with_speculation must be bool".to_owned(),
        ))?;
        let latency_ms = sample["latency_ms"]
            .as_u64()
            .ok_or(("bad-speculation-gate", "latency_ms must be u64".to_owned()))?;
        coord
            .record_foreground_latency_sample(with_spec, latency_ms)
            .map_err(|error| ("speculation-gate-failed", format!("{error:?}")))?;
    }
    if let Some(regressed) = request
        .get("record_pressure_regression")
        .filter(|v| !v.is_null())
    {
        let flag = regressed.as_bool().ok_or((
            "bad-speculation-gate",
            "record_pressure_regression must be bool".to_owned(),
        ))?;
        if flag {
            coord
                .record_speculation_pressure_regression()
                .map_err(|error| ("speculation-gate-failed", format!("{error:?}")))?;
        }
    }
    let evaluate = match request.get("evaluate") {
        None | Some(Value::Null) => true,
        Some(value) => value
            .as_bool()
            .ok_or(("bad-speculation-gate", "evaluate must be bool".to_owned()))?,
    };
    let decision = if evaluate {
        Some(
            coord
                .evaluate_speculation_default_on_gate()
                .map_err(|error| ("speculation-gate-failed", format!("{error:?}")))?,
        )
    } else {
        coord
            .latest_speculation_default_on_decision()
            .map_err(|error| ("speculation-gate-failed", format!("{error:?}")))?
    };
    let posture = coord
        .speculation_default_on_posture()
        .map_err(|error| ("speculation-gate-failed", format!("{error:?}")))?;
    let roi = coord
        .speculation_roi_panel()
        .map_err(|error| ("speculation-gate-failed", format!("{error:?}")))?;

    Ok(json!({
        "kind": "speculation-gate-result",
        "posture": posture.token(),
        "default_on_permitted": posture.permits_default_on(),
        "roi_panel": roi_panel_json(&roi),
        "decision": decision.as_ref().map(decision_record_json),
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpeculationMode {
    OptIn,
    DefaultOn,
}

impl SpeculationMode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::OptIn => "opt-in",
            Self::DefaultOn => "default-on",
        }
    }
}

struct SpeculationActionSpec {
    mode: SpeculationMode,
    action_class: ActionClass,
    invocation_tag: String,
    source_files: Vec<String>,
    queue_priority: u8,
    now_unix_micros: i64,
    clock_epoch: u64,
}

struct PrewarmActionSpec {
    action_class: ActionClass,
    invocation_tag: String,
    source_files: Vec<String>,
}

fn parse_speculation_action_spec(value: &Value) -> Result<SpeculationActionSpec, String> {
    require_exact_fields(
        value,
        &["mode", "invocation_tag"],
        &[
            "action_class",
            "source_files",
            "queue_priority",
            "now_unix_micros",
            "clock_epoch",
        ],
    )?;
    let mode = match value["mode"].as_str() {
        Some("opt-in") => SpeculationMode::OptIn,
        Some("default-on") => SpeculationMode::DefaultOn,
        _ => return Err("action.mode must be \"opt-in\" or \"default-on\"".to_owned()),
    };
    let invocation_tag =
        non_empty_str(&value["invocation_tag"], "action.invocation_tag")?.to_owned();
    let action_class = parse_optional_action_class(value.get("action_class"))?;
    let source_files = match value.get("source_files") {
        None | Some(Value::Null) => Vec::new(),
        Some(list) => parse_source_file_list(list, false)?,
    };
    let queue_priority = match value.get("queue_priority") {
        None | Some(Value::Null) => 10_u8,
        Some(v) => v
            .as_u64()
            .and_then(|n| u8::try_from(n).ok())
            .ok_or("action.queue_priority must be u8")?,
    };
    let now_unix_micros = parse_optional_i64(value.get("now_unix_micros"), current_unix_micros)?;
    let clock_epoch = parse_optional_u64(value.get("clock_epoch"), 0)?;
    Ok(SpeculationActionSpec {
        mode,
        action_class,
        invocation_tag,
        source_files,
        queue_priority,
        now_unix_micros,
        clock_epoch,
    })
}

fn parse_prewarm_stage_specs(
    value: Option<&Value>,
    field: &str,
) -> Result<Vec<PrewarmActionSpec>, String> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let items = value
        .as_array()
        .ok_or_else(|| format!("{field} must be an array"))?;
    if items.len() > MAX_PREWARM_ACTIONS_PER_STAGE {
        return Err(format!(
            "{field} exceeds maximum {MAX_PREWARM_ACTIONS_PER_STAGE} actions"
        ));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        require_exact_fields(item, &["invocation_tag", "source_files"], &["action_class"])?;
        let invocation_tag = non_empty_str(&item["invocation_tag"], "invocation_tag")?.to_owned();
        let source_files = parse_source_file_list(&item["source_files"], true)?;
        let action_class = parse_optional_action_class(item.get("action_class"))?;
        out.push(PrewarmActionSpec {
            action_class,
            invocation_tag,
            source_files,
        });
    }
    Ok(out)
}

fn build_action_submission(
    source: &Arc<SealedSourceSnapshot>,
    source_files: &[String],
    action_class: ActionClass,
    invocation_tag: &str,
) -> Result<ActionSubmission, String> {
    let ws_manifest = source
        .manifest("workspace")
        .ok_or("sealed snapshot missing workspace root")?;
    let mut unique_files = BTreeSet::new();
    for path in source_files {
        validate_relative_source_path(path)?;
        unique_files.insert(path.as_str());
    }
    if unique_files.is_empty() {
        return Err("at least one workspace source file is required".to_owned());
    }
    let mut inputs = Vec::with_capacity(unique_files.len());
    for relative in unique_files {
        let Some(kind) = ws_manifest.members.get(relative) else {
            return Err(format!(
                "source file {relative:?} absent from sealed workspace snapshot"
            ));
        };
        let MemberKind::Regular { mode, .. } = kind else {
            return Err(format!(
                "source path {relative:?} must be a regular file in sealed snapshot"
            ));
        };
        let Some(bytes) = source.file_bytes("workspace", relative) else {
            return Err(format!("missing sealed bytes for {relative:?}"));
        };
        let digest = digest_set(bytes, DigestRequest::default(), None)
            .map_err(|error| format!("digest source file {relative:?}: {error:?}"))?;
        inputs.push(PositiveInput {
            virtual_path: RawBytes::from(
                format!("{}/{relative}", rabs_sandbox::layout::WORKSPACE).as_str(),
            ),
            object: ObjectId(digest.atp_content_id),
            file_type: InputFileType::Regular,
            executable: (*mode & 0o111) != 0,
            symlink_resolution: Vec::new(),
        });
    }
    let manifest = ActionInputManifest {
        schema_version: INPUT_EVIDENCE_SCHEMA_VERSION,
        inputs,
        ..ActionInputManifest::default()
    };
    let action_inputs = action_input_manifest_digest(&manifest)
        .map_err(|error| format!("action input manifest digest: {error:?}"))?;
    let descriptor = ActionDescriptor {
        key_epoch: 1,
        projection_epoch: 1,
        action_class,
        normalized_invocation: compute("rabs.invocation.v1", invocation_tag.as_bytes()),
        virtual_working_directory: compute(
            "rabs.vwd.v1",
            rabs_sandbox::layout::WORKSPACE.as_bytes(),
        ),
        action_inputs,
        negative_dependencies: compute("rabs.negdeps.v1", b"empty"),
        dependency_inputs: compute("rabs.deps.v1", b"empty"),
        toolchain: compute("rabs.toolchain.v1", b"workspace-speculation"),
        output_platform: compute("rabs.platform.v1", b"host"),
        environment: compute("rabs.env.v1", b"canonical"),
        sandbox_semantic_policy: compute("rabs.sandbox-policy.v1", b"canonical"),
        build_path_semantic_policy: compute("rabs.build-path.v1", b"canonical"),
        execution_semantics: compute("rabs.exec-semantics.v1", b"canonical"),
        output_declarations: compute("rabs.outputs.v1", invocation_tag.as_bytes()),
    };
    ActionSubmission::from_snapshot(
        descriptor,
        &manifest,
        Arc::clone(source),
        &[(
            "workspace".to_owned(),
            rabs_sandbox::layout::WORKSPACE.to_owned(),
        )],
    )
    .map_err(|error| format!("action submission validation failed: {error:?}"))
}

fn validate_workspace_root(value: &Value) -> Result<PathBuf, String> {
    let raw = non_empty_str(value, "workspace_root")?;
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err("workspace_root must be an absolute path".to_owned());
    }
    let canonical = std::fs::canonicalize(&path)
        .map_err(|error| format!("workspace_root {} unavailable: {error}", path.display()))?;
    let meta = std::fs::metadata(&canonical).map_err(|error| {
        format!(
            "workspace_root {} unavailable: {error}",
            canonical.display()
        )
    })?;
    if !meta.is_dir() {
        return Err(format!(
            "workspace_root {} is not a directory",
            canonical.display()
        ));
    }
    Ok(canonical)
}

fn validate_relative_source_path(path: &str) -> Result<(), String> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || path.chars().any(char::is_control)
        || path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(format!("invalid relative source path {path:?}"));
    }
    Ok(())
}

fn parse_fs_events(value: &Value) -> Result<Vec<FsEvent>, String> {
    let list = value.as_array().ok_or("events must be an array")?;
    if list.len() > MAX_EVENTS_PER_REQUEST {
        return Err(format!(
            "events exceeds maximum {MAX_EVENTS_PER_REQUEST} entries"
        ));
    }
    let mut events = Vec::with_capacity(list.len());
    for item in list {
        let op = item
            .get("op")
            .and_then(Value::as_str)
            .ok_or("event requires string op")?;
        match op {
            "create" => {
                require_exact_fields(item, &["op", "path"], &[])?;
                let path = non_empty_str(&item["path"], "event.path")?;
                validate_relative_source_path(path)?;
                events.push(FsEvent::Create(path.to_owned()));
            }
            "write" => {
                require_exact_fields(item, &["op", "path"], &[])?;
                let path = non_empty_str(&item["path"], "event.path")?;
                validate_relative_source_path(path)?;
                events.push(FsEvent::Write(path.to_owned()));
            }
            "remove" => {
                require_exact_fields(item, &["op", "path"], &[])?;
                let path = non_empty_str(&item["path"], "event.path")?;
                validate_relative_source_path(path)?;
                events.push(FsEvent::Remove(path.to_owned()));
            }
            "rename" => {
                require_exact_fields(item, &["op", "from", "to"], &[])?;
                let from = non_empty_str(&item["from"], "event.from")?;
                let to = non_empty_str(&item["to"], "event.to")?;
                validate_relative_source_path(from)?;
                validate_relative_source_path(to)?;
                events.push(FsEvent::Rename {
                    from: from.to_owned(),
                    to: to.to_owned(),
                });
            }
            other => return Err(format!("unknown fs event op {other:?}")),
        }
    }
    Ok(events)
}

fn parse_source_file_list(value: &Value, require_non_empty: bool) -> Result<Vec<String>, String> {
    let items = value.as_array().ok_or("source_files must be an array")?;
    if require_non_empty && items.is_empty() {
        return Err("source_files must not be empty".to_owned());
    }
    if items.len() > MAX_SOURCE_FILES_PER_ACTION {
        return Err(format!(
            "source_files exceeds maximum {MAX_SOURCE_FILES_PER_ACTION} entries"
        ));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let path = non_empty_str(item, "source_files[]")?;
        validate_relative_source_path(path)?;
        out.push(path.to_owned());
    }
    Ok(out)
}

fn parse_string_array_opt(
    value: Option<&Value>,
    limit: usize,
    field: &str,
) -> Result<Vec<String>, String> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let items = value
        .as_array()
        .ok_or_else(|| format!("{field} must be an array"))?;
    if items.len() > limit {
        return Err(format!("{field} exceeds maximum {limit} entries"));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(non_empty_str(item, field)?.to_owned());
    }
    Ok(out)
}

fn parse_optional_action_class(value: Option<&Value>) -> Result<ActionClass, String> {
    match value.filter(|v| !v.is_null()) {
        None => Ok(ActionClass::RustcWorkspaceCompile),
        Some(v) => match v.as_str() {
            Some("rustc-workspace-compile") => Ok(ActionClass::RustcWorkspaceCompile),
            Some("rustc-dependency-compile") => Ok(ActionClass::RustcDependencyCompile),
            Some("clippy-compile") => Ok(ActionClass::ClippyCompile),
            Some("nextest-test-case") => Ok(ActionClass::NextestTestCase),
            Some("test-binary-batch") => Ok(ActionClass::TestBinaryBatch),
            Some("code-generator-run") => Ok(ActionClass::CodeGeneratorRun),
            other => Err(format!("unsupported action_class {other:?}")),
        },
    }
}

fn parse_git_prewarm_kind(raw: &str) -> Result<GitPrewarmEventKind, String> {
    match raw {
        "branch-checkout" => Ok(GitPrewarmEventKind::BranchCheckout),
        "head-change" => Ok(GitPrewarmEventKind::HeadChange),
        "pull-rebase-merge" => Ok(GitPrewarmEventKind::PullRebaseMerge),
        "worktree-creation" => Ok(GitPrewarmEventKind::WorktreeCreation),
        "lockfile-update" => Ok(GitPrewarmEventKind::LockfileUpdate),
        "toolchain-change" => Ok(GitPrewarmEventKind::ToolchainChange),
        "ci-push" => Ok(GitPrewarmEventKind::CiPush),
        other => Err(format!("unknown git prewarm event_kind {other:?}")),
    }
}

fn parse_ci_policy(value: &Value) -> Result<CiCanonicalWriterPolicy, String> {
    require_exact_fields(
        value,
        &[
            "policy_id_hex",
            "policy_content_digest_hex",
            "version",
            "revoked",
            "authorizations",
        ],
        &["schema_version"],
    )?;
    let schema_version = match value.get("schema_version") {
        None | Some(Value::Null) => CI_CANONICAL_WRITER_POLICY_SCHEMA_VERSION,
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or("policy.schema_version must be u32")?,
    };
    let policy_id = TypedDigest {
        algorithm: DigestAlgorithm::Sha256V1,
        domain: CI_POLICY_ID_DOMAIN,
        bytes: parse_hex_32(
            value["policy_id_hex"]
                .as_str()
                .ok_or("policy_id_hex must be string")?,
            "policy_id_hex",
        )?,
    };
    let policy_content_digest = TypedDigest {
        algorithm: DigestAlgorithm::Sha256V1,
        domain: CI_POLICY_CONTENT_DOMAIN,
        bytes: parse_hex_32(
            value["policy_content_digest_hex"]
                .as_str()
                .ok_or("policy_content_digest_hex must be string")?,
            "policy_content_digest_hex",
        )?,
    };
    let version = value["version"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("policy.version must be u32")?;
    let revoked = value["revoked"]
        .as_bool()
        .ok_or("policy.revoked must be bool")?;
    let auths = value["authorizations"]
        .as_array()
        .ok_or("policy.authorizations must be array")?;
    if auths.len() > MAX_CI_POLICY_AUTHORIZATIONS {
        return Err(format!(
            "policy.authorizations exceeds maximum {MAX_CI_POLICY_AUTHORIZATIONS} entries"
        ));
    }
    let mut authorizations = Vec::with_capacity(auths.len());
    for auth in auths {
        authorizations.push(parse_ci_lane_authorization(auth)?);
    }
    Ok(CiCanonicalWriterPolicy {
        schema_version,
        policy_id,
        policy_content_digest,
        version,
        revoked,
        authorizations,
    })
}

fn parse_ci_lane_authorization(value: &Value) -> Result<CiLaneAuthorization, String> {
    require_exact_fields(
        value,
        &[
            "lane_id",
            "signer_fingerprint_hex",
            "signer_generation",
            "signature_algorithm",
            "action_key_scope",
            "role",
            "minimum_verification",
            "revoked",
        ],
        &[],
    )?;
    let lane_id = non_empty_str(&value["lane_id"], "lane_id")?.to_owned();
    let signer_fingerprint = TypedDigest {
        algorithm: DigestAlgorithm::Sha256V1,
        domain: CI_SIGNER_FINGERPRINT_DOMAIN,
        bytes: parse_hex_32(
            value["signer_fingerprint_hex"]
                .as_str()
                .ok_or("signer_fingerprint_hex must be string")?,
            "signer_fingerprint_hex",
        )?,
    };
    let signer_generation = value["signer_generation"]
        .as_u64()
        .ok_or("signer_generation must be u64")?;
    let signature_algorithm = parse_ci_sig_alg(
        value["signature_algorithm"]
            .as_str()
            .ok_or("signature_algorithm must be string")?,
    )?;
    let action_key_scope = match value["action_key_scope"].as_str() {
        Some("any") => CiActionKeyScope::AnyAction {
            algorithm: DigestAlgorithm::Sha256V1,
            domain: CI_ACTION_KEY_DOMAIN.to_owned(),
        },
        Some(hex) => CiActionKeyScope::Exact(TypedDigest {
            algorithm: DigestAlgorithm::Sha256V1,
            domain: CI_ACTION_KEY_DOMAIN,
            bytes: parse_hex_32(hex, "action_key_scope")?,
        }),
        None => return Err("action_key_scope must be \"any\" or 64-char hex".to_owned()),
    };
    let role = parse_ci_lane_role(value["role"].as_str().ok_or("role must be string")?)?;
    let minimum_verification = parse_verification_level(&value["minimum_verification"])?;
    let revoked = value["revoked"]
        .as_bool()
        .ok_or("authorization.revoked must be bool")?;
    Ok(CiLaneAuthorization {
        lane_id,
        signer_fingerprint,
        signer_generation,
        signature_algorithm,
        action_key_scope,
        role,
        minimum_verification,
        revoked,
    })
}

fn parse_ci_claim(value: &Value) -> Result<CiCanonicalWriterClaim, String> {
    require_exact_fields(
        value,
        &[
            "policy_version",
            "policy_id_hex",
            "policy_content_digest_hex",
            "lane_id",
            "signer_fingerprint_hex",
            "signer_generation",
            "action_key_hex",
            "canonical_result_manifest_id_hex",
            "evidence_set_digest_hex",
            "role",
            "verification",
            "evaluated_causal_sequence",
            "signature_algorithm",
            "signature_hex",
        ],
        &["schema_version"],
    )?;
    let schema_version = match value.get("schema_version") {
        None | Some(Value::Null) => CI_POLICY_CLAIM_SCHEMA_VERSION,
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or("claim.schema_version must be u32")?,
    };
    let policy_version = value["policy_version"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("claim.policy_version must be u32")?;
    let policy_id = TypedDigest {
        algorithm: DigestAlgorithm::Sha256V1,
        domain: CI_POLICY_ID_DOMAIN,
        bytes: parse_hex_32(
            value["policy_id_hex"]
                .as_str()
                .ok_or("policy_id_hex must be string")?,
            "policy_id_hex",
        )?,
    };
    let policy_content_digest = TypedDigest {
        algorithm: DigestAlgorithm::Sha256V1,
        domain: CI_POLICY_CONTENT_DOMAIN,
        bytes: parse_hex_32(
            value["policy_content_digest_hex"]
                .as_str()
                .ok_or("policy_content_digest_hex must be string")?,
            "policy_content_digest_hex",
        )?,
    };
    let lane_id = non_empty_str(&value["lane_id"], "claim.lane_id")?.to_owned();
    let signer_fingerprint = TypedDigest {
        algorithm: DigestAlgorithm::Sha256V1,
        domain: CI_SIGNER_FINGERPRINT_DOMAIN,
        bytes: parse_hex_32(
            value["signer_fingerprint_hex"]
                .as_str()
                .ok_or("signer_fingerprint_hex must be string")?,
            "signer_fingerprint_hex",
        )?,
    };
    let signer_generation = value["signer_generation"]
        .as_u64()
        .ok_or("claim.signer_generation must be u64")?;
    let action_key = TypedDigest {
        algorithm: DigestAlgorithm::Sha256V1,
        domain: CI_ACTION_KEY_DOMAIN,
        bytes: parse_hex_32(
            value["action_key_hex"]
                .as_str()
                .ok_or("action_key_hex must be string")?,
            "action_key_hex",
        )?,
    };
    let canonical_result_manifest_id = ObjectId(TypedDigest {
        algorithm: DigestAlgorithm::Sha256V1,
        domain: CI_RESULT_MANIFEST_DOMAIN,
        bytes: parse_hex_32(
            value["canonical_result_manifest_id_hex"]
                .as_str()
                .ok_or("canonical_result_manifest_id_hex must be string")?,
            "canonical_result_manifest_id_hex",
        )?,
    });
    let evidence_set_digest = TypedDigest {
        algorithm: DigestAlgorithm::Sha256V1,
        domain: CI_EVIDENCE_SET_DOMAIN,
        bytes: parse_hex_32(
            value["evidence_set_digest_hex"]
                .as_str()
                .ok_or("evidence_set_digest_hex must be string")?,
            "evidence_set_digest_hex",
        )?,
    };
    let role = parse_ci_lane_role(value["role"].as_str().ok_or("claim.role must be string")?)?;
    let verification = parse_verification_level(&value["verification"])?;
    let evaluated_causal_sequence = value["evaluated_causal_sequence"]
        .as_u64()
        .ok_or("claim.evaluated_causal_sequence must be u64")?;
    let algorithm = parse_ci_sig_alg(
        value["signature_algorithm"]
            .as_str()
            .ok_or("claim.signature_algorithm must be string")?,
    )?;
    let signature_bytes = parse_hex_bytes(
        value["signature_hex"]
            .as_str()
            .ok_or("claim.signature_hex must be string")?,
        "claim.signature_hex",
        MAX_CI_SIGNATURE_BYTES,
    )?;
    Ok(CiCanonicalWriterClaim {
        schema_version,
        policy_version,
        policy_id,
        policy_content_digest,
        lane_id,
        signer_fingerprint,
        signer_generation,
        action_key,
        canonical_result_manifest_id,
        evidence_set_digest,
        role,
        verification,
        evaluated_causal_sequence,
        authenticator: CiClaimAuthenticator {
            algorithm,
            bytes: signature_bytes,
        },
    })
}

fn parse_ci_sig_alg(raw: &str) -> Result<CiSignatureAlgorithm, String> {
    match raw {
        "ed25519-v1" => Ok(CiSignatureAlgorithm::Ed25519V1),
        "ecdsa-p256-sha256-v1" => Ok(CiSignatureAlgorithm::EcdsaP256Sha256V1),
        other => Err(format!("unsupported signature_algorithm {other:?}")),
    }
}

fn parse_ci_lane_role(raw: &str) -> Result<CiLaneRole, String> {
    match raw {
        "producer" => Ok(CiLaneRole::Producer),
        "verifier" => Ok(CiLaneRole::Verifier),
        other => Err(format!("unsupported CI lane role {other:?}")),
    }
}

fn parse_verification_level(value: &Value) -> Result<VerificationLevel, String> {
    match value.as_str() {
        Some("none") => Ok(VerificationLevel::None),
        Some("coordinator-digest-recompute") => Ok(VerificationLevel::CoordinatorDigestRecompute),
        Some("independent-replay") => Ok(VerificationLevel::IndependentReplay),
        Some("stock-toolchain-comparison") => Ok(VerificationLevel::StockToolchainComparison),
        Some(other) => {
            if let Some(count) = other.strip_prefix("cross-worker-consensus:") {
                let distinct_workers = count
                    .parse::<u8>()
                    .map_err(|_| format!("invalid cross-worker-consensus count {other:?}"))?;
                Ok(VerificationLevel::CrossWorkerConsensus { distinct_workers })
            } else {
                Err(format!("unsupported verification level {other:?}"))
            }
        }
        None => Err("verification level must be a string".to_owned()),
    }
}

fn require_exact_fields(value: &Value, required: &[&str], optional: &[&str]) -> Result<(), String> {
    let Some(map) = value.as_object() else {
        return Err("expected JSON object".to_owned());
    };
    for key in required {
        if !map.contains_key(*key) {
            return Err(format!("missing required field {key:?}"));
        }
    }
    for key in map.keys() {
        if !required.contains(&key.as_str()) && !optional.contains(&key.as_str()) {
            return Err(format!("unexpected field {key:?}"));
        }
    }
    Ok(())
}

fn non_empty_str<'a>(value: &'a Value, field: &str) -> Result<&'a str, String> {
    let text = value
        .as_str()
        .ok_or_else(|| format!("{field} must be a string"))?;
    if text.is_empty() || text.chars().any(char::is_control) {
        return Err(format!("{field} must be a non-empty control-free string"));
    }
    Ok(text)
}

fn parse_permille(value: &Value, field: &str) -> Result<u16, String> {
    let raw = value
        .as_u64()
        .ok_or_else(|| format!("{field} must be an integer 0..=1000"))?;
    if raw > 1_000 {
        return Err(format!("{field} must be <= 1000"));
    }
    u16::try_from(raw).map_err(|_| format!("{field} out of range"))
}

fn parse_optional_i64(value: Option<&Value>, default: fn() -> i64) -> Result<i64, String> {
    match value.filter(|v| !v.is_null()) {
        None => Ok(default()),
        Some(v) => v.as_i64().ok_or_else(|| "expected i64".to_owned()),
    }
}

fn parse_optional_u64(value: Option<&Value>, default: u64) -> Result<u64, String> {
    match value.filter(|v| !v.is_null()) {
        None => Ok(default),
        Some(v) => v.as_u64().ok_or_else(|| "expected u64".to_owned()),
    }
}

fn parse_hex_bytes(hex: &str, field: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) || hex.is_empty() {
        return Err(format!("{field} must be non-empty even-length hex"));
    }
    let decoded_len = hex.len() / 2;
    if decoded_len > max_bytes {
        return Err(format!("{field} exceeds maximum {max_bytes} bytes"));
    }
    let mut out = Vec::with_capacity(decoded_len);
    for &[hi_byte, lo_byte] in hex.as_bytes().as_chunks::<2>().0 {
        let hi = hex_nibble(hi_byte).ok_or_else(|| format!("{field} contains invalid hex"))?;
        let lo = hex_nibble(lo_byte).ok_or_else(|| format!("{field} contains invalid hex"))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn parse_hex_32(hex: &str, field: &str) -> Result<[u8; 32], String> {
    if hex.len() != 64 {
        return Err(format!("{field} must be 64 hex characters"));
    }
    let bytes = parse_hex_bytes(hex, field, 32)?;
    bytes
        .try_into()
        .map_err(|_| format!("{field} must decode to 32 bytes"))
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn current_unix_micros() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_micros()),
    )
    .unwrap_or(i64::MAX)
}

const fn pressure_band_label(band: PressureBand) -> &'static str {
    match band {
        PressureBand::Normal => "normal",
        PressureBand::Soft => "soft",
        PressureBand::Hard => "hard",
    }
}

const fn abandon_reason_label(reason: SnapshotAbandonReason) -> &'static str {
    match reason {
        SnapshotAbandonReason::Edited => "edited",
        SnapshotAbandonReason::Superseded => "superseded",
        SnapshotAbandonReason::ForeignWatcher => "foreign-watcher",
    }
}

const fn cancel_receipt_label(receipt: CancelReceipt) -> &'static str {
    match receipt {
        CancelReceipt::SharedWorkContinues { .. } => "shared-work-continues",
        CancelReceipt::InterestDecremented { .. } => "interest-decremented",
        CancelReceipt::LastInterestFinishedForCache => "last-interest-finished-for-cache",
        CancelReceipt::LastInterestCancelledGeneration => "last-interest-cancelled-generation",
        CancelReceipt::UnknownSubscriber => "unknown-subscriber",
    }
}

const fn join_receipt_label(receipt: JoinReceipt) -> &'static str {
    match receipt {
        JoinReceipt::ServedFromCommitted => "served-from-committed",
        JoinReceipt::CommittedButNotServable(_) => "committed-not-servable",
        JoinReceipt::CommittedNeedsAdditionalVerification => "needs-additional-verification",
        JoinReceipt::CommittedRequirementsRefused(_) => "requirements-refused",
        JoinReceipt::JoinedExecution => "joined-execution",
        JoinReceipt::AwaitingGeneration => "awaiting-generation",
        JoinReceipt::Rejoined { .. } => "rejoined",
        JoinReceipt::RefusedChangedRequirements => "refused-changed-requirements",
    }
}

const fn trust_tier_label(tier: TrustEvidenceTier) -> &'static str {
    match tier {
        TrustEvidenceTier::UnverifiedCandidate => "unverified-candidate",
        TrustEvidenceTier::ShadowMatched => "shadow-matched",
        TrustEvidenceTier::ReproducibleSameWorker => "reproducible-same-worker",
        TrustEvidenceTier::ReproducibleCrossWorker => "reproducible-cross-worker",
        TrustEvidenceTier::CiPolicyApproved => "ci-policy-approved",
        TrustEvidenceTier::ProjectReleaseEligible => "project-release-eligible",
    }
}

fn provenance_json(provenance: SpeculationProvenance) -> Value {
    json!({
        "wasted_cancelled": provenance.wasted_cancelled,
        "saved_completed": provenance.saved_completed,
        "admissions_refused": provenance.admissions_refused,
    })
}

fn roi_panel_json(roi: &SpeculationRoiPanel) -> Value {
    json!({
        "promoted": roi.promoted,
        "cancelled": roi.cancelled,
        "wasted": roi.wasted,
        "saved": roi.saved,
        "admissions_refused": roi.admissions_refused,
        "saved_foreground_latency_ms": roi.saved_foreground_latency_ms,
        "saved_p50_ms": roi.saved_p50_ms,
        "saved_p95_ms": roi.saved_p95_ms,
        "total_execution_cost_ms": roi.total_execution_cost_ms,
        "wasted_execution_cost_ms": roi.wasted_execution_cost_ms,
        "wasted_transfer_cost_bytes": roi.wasted_transfer_cost_bytes,
        "wasted_storage_cost_bytes": roi.wasted_storage_cost_bytes,
        "net_saved_minus_wasted_exec_ms": roi.net_saved_minus_wasted_exec_ms,
        "useful_work_permille": roi.useful_work_permille,
        "positive_p95_value": roi.positive_p95_value,
    })
}

fn decision_record_json(record: &SpeculationDefaultOnDecisionRecord) -> Value {
    let block_reasons: Vec<&'static str> = record.block_reasons.iter().map(|r| r.code()).collect();
    json!({
        "posture": record.posture.token(),
        "default_on_permitted": record.default_on_permitted,
        "decision_token": record.decision_token(),
        "reason_summary": record.reason_summary(),
        "baseline_foreground_p95_ms": record.baseline_foreground_p95_ms,
        "with_speculation_foreground_p95_ms": record.with_speculation_foreground_p95_ms,
        "foreground_p95_improvement_ms": record.foreground_p95_improvement_ms,
        "pressure_regressions": record.pressure_regressions,
        "block_reasons": block_reasons,
        "roi_panel": roi_panel_json(&record.roi),
    })
}

fn prewarm_outcome_json(outcome: &PrewarmStageOutcome) -> Value {
    match outcome {
        PrewarmStageOutcome::AlreadyWarm { action_key } => json!({
            "outcome": "already-warm",
            "action_key": hex_bytes(&action_key.bytes),
            "action_key_typed": digest_key(action_key),
        }),
        PrewarmStageOutcome::QueuedPrewarm {
            action_key,
            actor_created,
        } => json!({
            "outcome": "queued-prewarm",
            "action_key": hex_bytes(&action_key.bytes),
            "action_key_typed": digest_key(action_key),
            "actor_created": actor_created,
        }),
        PrewarmStageOutcome::StoppedUnderForegroundPressure { action_key } => json!({
            "outcome": "stopped-under-foreground-pressure",
            "action_key": hex_bytes(&action_key.bytes),
            "action_key_typed": digest_key(action_key),
        }),
    }
}

fn git_prewarm_receipt_json(receipt: &GitPrewarmReceipt) -> Value {
    json!({
        "kind": "git-prewarm-result",
        "event_id": receipt.event_id,
        "event_kind": receipt.kind.as_str(),
        "head_commit_oid": receipt.head_commit_oid,
        "nearest_ancestor_commit_oid": receipt.nearest_ancestor_commit_oid,
        "dependency_actions": receipt.dependency_actions.iter().map(prewarm_outcome_json).collect::<Vec<_>>(),
        "workspace_actions": receipt.workspace_actions.iter().map(prewarm_outcome_json).collect::<Vec<_>>(),
        "canonical_test_actions": receipt.canonical_test_actions.iter().map(prewarm_outcome_json).collect::<Vec<_>>(),
        "seeded_workers": receipt.seeded_workers.iter().map(|peer| peer.0.as_str()).collect::<Vec<_>>(),
        "stopped_under_foreground_pressure": receipt.stopped_under_foreground_pressure,
        "receipt_seq": receipt.receipt_seq,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coord::live::{
        CI_CANONICAL_PREWARM_RECEIPT_KIND, GIT_PREWARM_RECEIPT_KIND,
        SPECULATION_DEFAULT_ON_RECEIPT_KIND,
    };
    use crate::edge::server::{EdgeServerConfig, edge_work};
    use crate::janitor::store::mount_and_reconcile;
    use asupersync::signal::ShutdownController;
    use rabs_action::state_machines::AttemptState;
    use rabs_asupersync::daemon_runtime::{DaemonRunOptions, run_daemon_controlled};
    use rabs_asupersync::worker_transport::sign_ci_claim;
    use rabs_cas::metadata_store::RabsMetadataStore;
    use rabs_cas::test_support::{install_admission_world, install_offer_closure};
    use rabs_protocol::generation::{WorkerBootGeneration, WorkerIncarnationId};
    use rabs_protocol::worker_fence::WorkerSessionOffer;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    fn uds_exchange(socket: &Path, requests: &[Value]) -> Vec<Value> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let stream = loop {
            match UnixStream::connect(socket) {
                Ok(stream) => break stream,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(error) => panic!("connect to {}: {error}", socket.display()),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let hello = json!({
            "kind": "hello",
            "transport": {"minimum_compatible": 1, "current": 1},
            "application": {"minimum_compatible": 1, "current": 1},
        });
        writeln!(writer, "{hello}").unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let hello_reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(hello_reply["kind"], "hello-ok", "{hello_reply}");

        let mut replies = Vec::with_capacity(requests.len());
        for request in requests {
            writeln!(writer, "{request}").unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            let parsed: Value = serde_json::from_str(&line)
                .unwrap_or_else(|e| panic!("invalid JSON reply {line:?}: {e}"));
            replies.push(parsed);
        }
        replies
    }

    fn worker_offer(generation: u64, incarnation: u128) -> WorkerSessionOffer {
        WorkerSessionOffer {
            worker_peer_id: PeerId("worker-spec-1".to_owned()),
            boot_generation: WorkerBootGeneration(generation),
            incarnation: WorkerIncarnationId(incarnation),
            reenrollment_proof: None,
        }
    }

    fn advance_attempt_to_running(
        dispatch: &mut crate::coord::live::ActionDispatch<'_>,
        worker: &WorkerSessionOffer,
    ) {
        let _auth = dispatch.begin(worker, 60_000).unwrap();
        for state in [
            AttemptState::LeaseAccepted,
            AttemptState::AwaitingInputs,
            AttemptState::Materializing,
            AttemptState::Running,
        ] {
            dispatch.advance(state).unwrap();
        }
    }

    fn finish_running_attempt(dispatch: crate::coord::live::ActionDispatch<'_>) {
        for state in [
            AttemptState::ProcessExited,
            AttemptState::Draining,
            AttemptState::Finished,
        ] {
            dispatch.advance(state).unwrap();
        }
        dispatch.complete().unwrap();
    }

    #[test]
    fn live_uds_m14_speculation_edit_promotion_supersession_pressure_prewarm_and_roi_gate() {
        let temp = crate::test_util::private_tempdir();
        let state_dir = temp.path().join("state");
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&state_dir)
                .unwrap();
        }
        let workspace = temp.path().join("workspace");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(workspace.join("src/lib.rs"), b"pub fn v1() -> u32 { 1 }\n").unwrap();
        std::fs::write(workspace.join("src/dep.rs"), b"pub fn dep() -> u32 { 2 }\n").unwrap();

        let cas = Arc::new(mount_and_reconcile(&state_dir.join("cas")).unwrap());
        let coord = Arc::new(CoordLive::with_cas(Arc::clone(&cas)));
        coord
            .acquire_boot_authority("m14-live-uds-cluster")
            .unwrap();
        coord.mark_up();
        let worker = worker_offer(1, 0x42);
        coord.admit_worker_session(&worker).unwrap();

        let socket_path = state_dir.join("rabsd-m14.sock");
        let daemon_socket = socket_path.clone();
        let daemon_state = state_dir.clone();
        let daemon_coord = Arc::clone(&coord);
        let daemon_cas = Arc::clone(&cas);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let controller = Arc::new(ShutdownController::new());
        let daemon_controller = Arc::clone(&controller);

        let coord_work: rabs_asupersync::daemon_runtime::SubsystemWork =
            Box::new(move |_cx, mut shutdown| {
                Box::pin(async move {
                    shutdown.wait().await;
                    Ok(())
                })
            });

        let server_thread = std::thread::spawn(move || {
            let receipt = run_daemon_controlled(
                DaemonRunOptions {
                    run_for: Some(Duration::from_secs(15)),
                    boot_marker: Some(daemon_state.join("rabsd.boot")),
                    edge_work: Some(edge_work(EdgeServerConfig {
                        socket_path: daemon_socket,
                        state_dir: daemon_state,
                        coord: daemon_coord.edge_subscriber(),
                        prepared_operations: None,
                        live_dependency: None,
                        ci_prewarm: None,
                    })),
                    coord_work: Some(coord_work),
                    janitor_work: Some(crate::janitor::store::janitor_work_holding(Ok(daemon_cas))),
                    ..DaemonRunOptions::default()
                },
                daemon_controller,
            )
            .expect("daemon run");
            let _ = done_tx.send(receipt);
        });

        let ws_str = workspace.to_str().unwrap();

        // 1. Editor droppings (.swp, 4913) produce idle boundary; plain write is unstable before debounce.
        let r1 = uds_exchange(
            &socket_path,
            &[
                json!({
                    "kind": "speculation-edit",
                    "workspace_root": ws_str,
                    "now_ms": 1_000,
                    "events": [
                        {"op": "create", "path": "src/.lib.rs.swp"},
                        {"op": "create", "path": "src/4913"},
                        {"op": "remove", "path": "src/4913"},
                    ],
                    "action": {
                        "mode": "opt-in",
                        "invocation_tag": "cargo-check-ws",
                        "source_files": ["src/lib.rs"],
                    }
                }),
                json!({
                    "kind": "speculation-edit",
                    "workspace_root": ws_str,
                    "debounce_ms": 150,
                    "now_ms": 1_010,
                    "events": [
                        {"op": "write", "path": "src/lib.rs"},
                    ],
                    "action": {
                        "mode": "opt-in",
                        "invocation_tag": "cargo-check-ws",
                        "source_files": ["src/lib.rs"],
                    }
                }),
            ],
        );
        assert_eq!(
            r1[0]["boundary"], "idle",
            "editor droppings ignored: {}",
            r1[0]
        );
        assert_eq!(r1[0]["snapshot_published"], false);
        assert_eq!(
            r1[1]["boundary"], "unstable",
            "plain write debouncing: {}",
            r1[1]
        );
        assert_eq!(r1[1]["settling"], "src/lib.rs");

        // 2. Once quiescent (>= 150 ms), edit triggers sealed snapshot + opt-in speculation actor!
        let r2 = uds_exchange(
            &socket_path,
            &[json!({
                "kind": "speculation-edit",
                "workspace_root": ws_str,
                "now_ms": 1_160,
                "events": [],
                "action": {
                    "mode": "opt-in",
                    "invocation_tag": "cargo-check-ws",
                    "source_files": ["src/lib.rs"],
                }
            })],
        );
        assert_eq!(r2[0]["boundary"], "stable", "{}", r2[0]);
        assert_eq!(r2[0]["snapshot_published"], true);
        assert_eq!(r2[0]["submission"]["status"], "submitted");
        assert_eq!(r2[0]["submission"]["actor_created"], true);
        let first_key = r2[0]["submission"]["action_key"]
            .as_str()
            .unwrap()
            .to_owned();

        // Dispatch the speculative actor into Running state, then send a matching foreground
        // command over UDS — it MUST promote the SAME in-flight actor WITHOUT restart!
        let mut s1_dispatch = coord.next_action_dispatch().unwrap().unwrap();
        advance_attempt_to_running(&mut s1_dispatch, &worker);

        let r3 = uds_exchange(
            &socket_path,
            &[json!({
                "kind": "speculation-foreground-join",
                "workspace_root": ws_str,
                "invocation_tag": "cargo-check-ws",
                "source_files": ["src/lib.rs"],
            })],
        );
        assert_eq!(r3[0]["action_key"], first_key, "identical semantic key");
        assert_eq!(
            r3[0]["actor_created"], false,
            "must NOT restart in-flight actor"
        );
        assert_eq!(r3[0]["promoted_existing_actor"], true);
        finish_running_attempt(s1_dispatch);

        // 3. Atomic-rename edit settles immediately, launches a second speculative actor,
        //    then a subsequent edit supersedes it cleanly (SPECULATION_SUPERSEDED_BY_EDIT)!
        std::fs::write(workspace.join("src/lib.rs"), b"pub fn v2() -> u32 { 2 }\n").unwrap();
        let r4 = uds_exchange(
            &socket_path,
            &[json!({
                "kind": "speculation-edit",
                "workspace_root": ws_str,
                "now_ms": 2_000,
                "events": [
                    {"op": "create", "path": "src/lib.rs.tmp"},
                    {"op": "rename", "from": "src/lib.rs.tmp", "to": "src/lib.rs"},
                ],
                "action": {
                    "mode": "opt-in",
                    "invocation_tag": "cargo-check-ws",
                    "source_files": ["src/lib.rs"],
                }
            })],
        );
        assert_eq!(
            r4[0]["boundary"], "stable",
            "atomic rename settles immediately"
        );
        assert_eq!(r4[0]["submission"]["status"], "submitted");
        assert_eq!(r4[0]["submission"]["actor_created"], true);
        let second_key = r4[0]["submission"]["action_key"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_ne!(
            second_key, first_key,
            "modified source changed semantic key"
        );

        // Next edit arrives -> supersedes second speculative actor!
        std::fs::write(workspace.join("src/lib.rs"), b"pub fn v3() -> u32 { 3 }\n").unwrap();
        let r5 = uds_exchange(
            &socket_path,
            &[json!({
                "kind": "speculation-edit",
                "workspace_root": ws_str,
                "now_ms": 2_050,
                "events": [
                    {"op": "rename", "from": "src/lib.rs.tmp", "to": "src/lib.rs"},
                ],
                "action": {
                    "mode": "opt-in",
                    "invocation_tag": "cargo-check-ws",
                    "source_files": ["src/lib.rs"],
                }
            })],
        );
        assert_eq!(
            r5[0]["superseded"]["reason"],
            "SPECULATION_SUPERSEDED_BY_EDIT"
        );
        assert_eq!(r5[0]["superseded"]["action_key"], second_key);
        assert_eq!(
            r5[0]["superseded"]["cancel_receipt"],
            "last-interest-cancelled-generation"
        );
        assert_eq!(r5[0]["submission"]["status"], "submitted");
        let third_key = r5[0]["submission"]["action_key"]
            .as_str()
            .unwrap()
            .to_owned();

        // Dispatch v3 speculation into Running state (unpromoted low-value speculation).
        let mut s3_dispatch = coord.next_action_dispatch().unwrap().unwrap();
        assert_eq!(hex_bytes(&s3_dispatch.input().key().bytes), third_key);
        advance_attempt_to_running(&mut s3_dispatch, &worker);

        // 4. Hard pressure cancels running low-value speculation cleanly while keeping
        //    foreground, cleanup, and object-integrity work admitted!
        let r6 = uds_exchange(
            &socket_path,
            &[
                json!({
                    "kind": "speculation-pressure",
                    "pressure_permille": 900,
                    "soft_threshold": 600,
                    "hard_threshold": 850,
                }),
                json!({
                    "kind": "speculation-edit",
                    "workspace_root": ws_str,
                    "now_ms": 3_000,
                    "events": [
                        {"op": "rename", "from": "src/dep.rs.tmp", "to": "src/dep.rs"},
                    ],
                    "action": {
                        "mode": "opt-in",
                        "invocation_tag": "cargo-check-dep",
                        "source_files": ["src/dep.rs"],
                    }
                }),
            ],
        );
        assert_eq!(r6[0]["band"], "hard");
        assert_eq!(r6[0]["new_speculation_admitted"], false);
        assert_eq!(r6[0]["foreground_admitted"], true);
        assert_eq!(r6[0]["cleanup_admitted"], true);
        assert_eq!(r6[0]["object_integrity_admitted"], true);
        assert_eq!(r6[0]["provenance"]["wasted_cancelled"], 1);
        assert_eq!(r6[1]["submission"]["status"], "brownout");
        assert_eq!(
            s3_dispatch
                .advance(AttemptState::ProcessExited)
                .unwrap_err(),
            SubmissionRefusal::StaleDispatch,
            "hard pressure drained and tombstoned running speculative generation"
        );
        drop(s3_dispatch);

        // Restore Normal pressure and complete one more promoted speculation so ROI is net positive.
        let r7 = uds_exchange(
            &socket_path,
            &[
                json!({
                    "kind": "speculation-pressure",
                    "pressure_permille": 100,
                }),
                json!({
                    "kind": "speculation-edit",
                    "workspace_root": ws_str,
                    "now_ms": 4_000,
                    "events": [
                        {"op": "rename", "from": "src/dep.rs.tmp", "to": "src/dep.rs"},
                    ],
                    "action": {
                        "mode": "opt-in",
                        "invocation_tag": "cargo-check-dep-2",
                        "source_files": ["src/dep.rs"],
                    }
                }),
            ],
        );
        assert_eq!(r7[0]["band"], "normal");
        assert_eq!(r7[1]["submission"]["status"], "submitted");
        let wasted_ms = coord
            .speculation_roi_panel()
            .unwrap()
            .wasted_execution_cost_ms;
        let mut s4_dispatch = coord.next_action_dispatch().unwrap().unwrap();
        advance_attempt_to_running(&mut s4_dispatch, &worker);
        std::thread::sleep(Duration::from_millis(wasted_ms.saturating_add(15)));
        finish_running_attempt(s4_dispatch);

        // 5. Git prewarm warms dep+ws paths, skips AlreadyWarm on child commit, and records durable receipt!
        let r8 = uds_exchange(
            &socket_path,
            &[
                json!({
                    "kind": "git-prewarm",
                    "event_id": "git-hook-1",
                    "event_kind": "branch-checkout",
                    "workspace_root": ws_str,
                    "head_commit_oid": "commit-parent",
                    "parent_commit_oids": ["commit-root"],
                    "worktree_id": "wt-main",
                    "dependency_critical_path": [{
                        "invocation_tag": "dep-crit-1",
                        "source_files": ["src/dep.rs"],
                    }],
                    "workspace_critical_path": [{
                        "invocation_tag": "ws-crit-1",
                        "source_files": ["src/lib.rs"],
                    }],
                    "likely_workers": ["worker-spec-1", "unknown-worker"],
                }),
                json!({
                    "kind": "git-prewarm",
                    "event_id": "git-hook-2",
                    "event_kind": "pull-rebase-merge",
                    "workspace_root": ws_str,
                    "head_commit_oid": "commit-child",
                    "parent_commit_oids": ["commit-parent"],
                    "worktree_id": "wt-main",
                    "dependency_critical_path": [{
                        "invocation_tag": "dep-crit-1",
                        "source_files": ["src/dep.rs"],
                    }],
                    "workspace_critical_path": [{
                        "invocation_tag": "ws-crit-2",
                        "source_files": ["src/lib.rs"],
                    }],
                    "likely_workers": ["worker-spec-1"],
                }),
            ],
        );
        assert_eq!(r8[0]["kind"], "git-prewarm-result");
        assert_eq!(r8[0]["stopped_under_foreground_pressure"], false);
        assert_eq!(r8[0]["seeded_workers"], json!(["worker-spec-1"]));
        assert_eq!(r8[0]["dependency_actions"][0]["outcome"], "queued-prewarm");
        assert_eq!(r8[1]["nearest_ancestor_commit_oid"], "commit-parent");
        assert_eq!(r8[1]["dependency_actions"][0]["outcome"], "already-warm");
        assert_eq!(r8[1]["workspace_actions"][0]["outcome"], "queued-prewarm");

        // 6. Default-on gate starts DefaultOff, refuses default-on speculation,
        //    evaluates real ROI + foreground p95 improvement, authorizes DefaultOn,
        //    and immediately demotes back to DefaultOff on pressure regression!
        let r9 = uds_exchange(
            &socket_path,
            &[
                json!({ "kind": "speculation-status" }),
                json!({
                    "kind": "speculation-edit",
                    "workspace_root": ws_str,
                    "now_ms": 5_000,
                    "events": [
                        {"op": "rename", "from": "src/lib.rs.tmp", "to": "src/lib.rs"},
                    ],
                    "action": {
                        "mode": "default-on",
                        "invocation_tag": "default-on-check-1",
                        "source_files": ["src/lib.rs"],
                    }
                }),
                json!({
                    "kind": "speculation-gate",
                    "record_foreground_sample": {"with_speculation": false, "latency_ms": 480},
                    "evaluate": false,
                }),
                json!({
                    "kind": "speculation-gate",
                    "record_foreground_sample": {"with_speculation": false, "latency_ms": 620},
                    "evaluate": false,
                }),
                json!({
                    "kind": "speculation-gate",
                    "record_foreground_sample": {"with_speculation": true, "latency_ms": 140},
                    "evaluate": false,
                }),
                json!({
                    "kind": "speculation-gate",
                    "record_foreground_sample": {"with_speculation": true, "latency_ms": 190},
                    "evaluate": true,
                }),
                json!({
                    "kind": "speculation-edit",
                    "workspace_root": ws_str,
                    "now_ms": 5_100,
                    "events": [
                        {"op": "rename", "from": "src/lib.rs.tmp", "to": "src/lib.rs"},
                    ],
                    "action": {
                        "mode": "default-on",
                        "invocation_tag": "default-on-check-2",
                        "source_files": ["src/lib.rs"],
                    }
                }),
                json!({
                    "kind": "speculation-gate",
                    "record_pressure_regression": true,
                    "evaluate": true,
                }),
            ],
        );
        assert_eq!(r9[0]["default_on_posture"], "default-off-gated");
        assert_eq!(r9[0]["roi_panel"]["promoted"], 1);
        assert_eq!(r9[0]["roi_panel"]["cancelled"], 1);
        assert_eq!(r9[0]["roi_panel"]["saved"], 2);
        // The live coordinator now has completed, cancelled and refused
        // work. A probe-only command after them must start at zero.
        let replay = uds_exchange(
            &socket_path,
            &[json!({"kind":"replay-telemetry", "since_seq":u64::MAX})],
        );
        assert_eq!(
            replay[0]["speculation_provenance_v1"],
            json!({"saved_completed":2, "wasted_cancelled":1})
        );
        let idle = rabs_replay::cli::run_pair_benchmark(
            &workspace,
            Some(Path::new("/unused/rabs-wrap")),
            Some(&socket_path),
            1,
            false,
            &["/bin/true".to_owned()],
        )
        .unwrap();
        let report = rabs_replay::cli::pair_to_json(&idle);
        assert_eq!(
            report["b008_report"]["speculation"]["speculative_actions_observed"],
            0
        );
        assert!(
            r9[0]["roi_panel"]["wasted_transfer_cost_bytes"]
                .as_u64()
                .unwrap()
                > 0
        );
        assert_eq!(r9[1]["submission"]["status"], "refused");
        assert_eq!(r9[5]["posture"], "default-on-authorized");
        assert_eq!(r9[5]["default_on_permitted"], true);
        assert!(
            r9[5]["decision"]["foreground_p95_improvement_ms"]
                .as_i64()
                .unwrap()
                > 0
        );
        assert_eq!(r9[6]["submission"]["status"], "submitted");
        assert_eq!(r9[6]["submission"]["mode"], "default-on");
        assert_eq!(r9[7]["posture"], "default-off-gated");
        assert_eq!(r9[7]["default_on_permitted"], false);

        // Verify durable decision_receipts rows were persisted in the CAS metadata store!
        {
            let mut store = cas.store().lock().unwrap();
            let git_rows = store
                .query(
                    "SELECT COUNT(*) FROM decision_receipts WHERE kind = ?1",
                    &[rabs_cas::metadata_store::SqlValue::Text(
                        GIT_PREWARM_RECEIPT_KIND.to_owned(),
                    )],
                )
                .unwrap();
            assert_eq!(git_rows[0][0], rabs_cas::metadata_store::SqlValue::Int(2));
            let gate_rows = store
                .query(
                    "SELECT COUNT(*) FROM decision_receipts WHERE kind = ?1",
                    &[rabs_cas::metadata_store::SqlValue::Text(
                        SPECULATION_DEFAULT_ON_RECEIPT_KIND.to_owned(),
                    )],
                )
                .unwrap();
            assert_eq!(gate_rows[0][0], rabs_cas::metadata_store::SqlValue::Int(2));
        }

        // Clean daemon shutdown.
        controller.shutdown();
        let receipt = done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        server_thread.join().unwrap();
        assert!(receipt.clean(), "{}", receipt.to_json_line());
    }

    #[test]
    fn live_uds_ci_canonical_prewarm_verifies_ed25519_signature_and_rejects_tampering() {
        // RFC 8032 §7.1 Test Vector 1 Ed25519 PKCS#8 private key.
        let ed25519_pkcs8: [u8; 48] = [
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20, 0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4,
            0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b,
            0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
        ];
        let (public_key, _) =
            sign_ci_claim(&ed25519_pkcs8, CiSignatureAlgorithm::Ed25519V1, b"probe").unwrap();
        let signer_fp = compute(CI_SIGNER_FINGERPRINT_DOMAIN, &public_key);

        let temp = crate::test_util::private_tempdir();
        let state_dir = temp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let cas = Arc::new(mount_and_reconcile(&state_dir.join("cas")).unwrap());
        let coord = Arc::new(CoordLive::with_cas(Arc::clone(&cas)));
        coord.acquire_boot_authority("ci-prewarm-cluster").unwrap();
        coord.mark_up();
        let held = coord.authority().unwrap();

        let descriptor = rabs_cas::test_support::sample_expected_descriptor();
        let offer = rabs_cas::test_support::offer_under(&held);
        let action_key = offer.manifest.action_key.clone();
        {
            let mut store = cas.store().lock().unwrap();
            install_admission_world(&mut *store, &held);
            install_offer_closure(&mut *store, &offer);
        }
        assert!(matches!(
            coord.commit_offer(&offer, &descriptor).unwrap(),
            rabs_cas::publication::PublicationOutcome::Committed(_)
        ));

        let (manifest_id_hex, evidence_digest, high_water) = {
            let mut store = cas.store().lock().unwrap();
            let manifest_key = store.published_manifest_key(&action_key).unwrap().unwrap();
            let manifest_hex = manifest_key
                .rsplit(':')
                .next()
                .expect("manifest hex")
                .to_owned();
            let evidence_keys = store.list_evidence_keys(&action_key).unwrap();
            let high_water = store
                .latest_trust_evaluation(&action_key)
                .unwrap()
                .map_or(0, |row| row.evaluated_seq);
            (
                manifest_hex,
                rabs_cas::trust_evidence::evidence_set_digest(&evidence_keys),
                high_water,
            )
        };

        let policy_id = compute(CI_POLICY_ID_DOMAIN, b"ci-main-ed25519-policy");
        let mut policy = CiCanonicalWriterPolicy {
            schema_version: CI_CANONICAL_WRITER_POLICY_SCHEMA_VERSION,
            policy_id: policy_id.clone(),
            policy_content_digest: compute(CI_POLICY_CONTENT_DOMAIN, b"placeholder"),
            version: 1,
            revoked: false,
            authorizations: vec![CiLaneAuthorization {
                lane_id: "dsr-canonical-main".to_owned(),
                signer_fingerprint: signer_fp.clone(),
                signer_generation: 1,
                signature_algorithm: CiSignatureAlgorithm::Ed25519V1,
                action_key_scope: CiActionKeyScope::Exact(action_key.clone()),
                role: CiLaneRole::Producer,
                minimum_verification: VerificationLevel::CoordinatorDigestRecompute,
                revoked: false,
            }],
        };
        policy.policy_content_digest = compute(CI_POLICY_CONTENT_DOMAIN, &policy.canonical_bytes());

        let policy_json = json!({
            "policies": [{
                "policy_id_hex": hex_bytes(&policy.policy_id.bytes),
                "policy_content_digest_hex": hex_bytes(&policy.policy_content_digest.bytes),
                "version": 1,
                "revoked": false,
                "authorizations": [{
                    "lane_id": "dsr-canonical-main",
                    "signer_fingerprint_hex": hex_bytes(&signer_fp.bytes),
                    "signer_generation": 1,
                    "signature_algorithm": "ed25519-v1",
                    "action_key_scope": hex_bytes(&action_key.bytes),
                    "role": "producer",
                    "minimum_verification": "coordinator-digest-recompute",
                    "revoked": false,
                }],
            }],
            "signers": [{
                "signer_fingerprint_hex": hex_bytes(&signer_fp.bytes),
                "signer_generation": 1,
                "public_key_hex": hex_bytes(&public_key),
            }],
        });
        let authority = Arc::new(
            CiPrewarmAuthority::from_json_value(Arc::clone(&coord), &policy_json).unwrap(),
        );

        let manifest_bytes = parse_hex_32(&manifest_id_hex, "manifest").unwrap();
        let mut claim = CiCanonicalWriterClaim {
            schema_version: CI_POLICY_CLAIM_SCHEMA_VERSION,
            policy_version: 1,
            policy_id: policy_id.clone(),
            policy_content_digest: policy.policy_content_digest.clone(),
            lane_id: "dsr-canonical-main".to_owned(),
            signer_fingerprint: signer_fp.clone(),
            signer_generation: 1,
            action_key: action_key.clone(),
            canonical_result_manifest_id: ObjectId(TypedDigest {
                algorithm: DigestAlgorithm::Sha256V1,
                domain: CI_RESULT_MANIFEST_DOMAIN,
                bytes: manifest_bytes,
            }),
            evidence_set_digest: evidence_digest.clone(),
            role: CiLaneRole::Producer,
            verification: VerificationLevel::CoordinatorDigestRecompute,
            evaluated_causal_sequence: high_water + 10,
            authenticator: CiClaimAuthenticator {
                algorithm: CiSignatureAlgorithm::Ed25519V1,
                bytes: Vec::new(),
            },
        };
        let (_, valid_sig) = sign_ci_claim(
            &ed25519_pkcs8,
            CiSignatureAlgorithm::Ed25519V1,
            &claim.canonical_bytes(),
        )
        .unwrap();
        claim.authenticator.bytes = valid_sig.clone();

        let mut bad_sig = valid_sig.clone();
        bad_sig[0] ^= 0x55;

        let make_frame = |sig: &[u8]| {
            json!({
                "kind": "ci-prewarm-promote",
                "commit_oid": "commit-ci-head-1",
                "profile_name": "check",
                "expected_policy_id_hex": hex_bytes(&policy_id.bytes),
                "observed_verification": "coordinator-digest-recompute",
                "claim": {
                    "policy_version": 1,
                    "policy_id_hex": hex_bytes(&policy_id.bytes),
                    "policy_content_digest_hex": hex_bytes(&policy.policy_content_digest.bytes),
                    "lane_id": "dsr-canonical-main",
                    "signer_fingerprint_hex": hex_bytes(&signer_fp.bytes),
                    "signer_generation": 1,
                    "action_key_hex": hex_bytes(&action_key.bytes),
                    "canonical_result_manifest_id_hex": manifest_id_hex,
                    "evidence_set_digest_hex": hex_bytes(&evidence_digest.bytes),
                    "role": "producer",
                    "verification": "coordinator-digest-recompute",
                    "evaluated_causal_sequence": high_water + 10,
                    "signature_algorithm": "ed25519-v1",
                    "signature_hex": hex_bytes(sig),
                },
            })
        };

        let edge = Arc::new(Mutex::new(SpeculationEdge::default()));
        // Before CI promotion, CiPolicyApproved lane access requires additional verification.
        assert_eq!(
            coord
                .edge_subscriber()
                .evaluate_trust_tier_access(&action_key, TrustEvidenceTier::CiPolicyApproved)
                .unwrap(),
            crate::coord::live::TrustAccessDecision::NeedsAdditionalVerification {
                observed_tier: TrustEvidenceTier::UnverifiedCandidate,
                required_tier: TrustEvidenceTier::CiPolicyApproved,
            }
        );

        // Tampered signature MUST fail closed!
        let bad_reply: Value = serde_json::from_str(&handle_request(
            &edge,
            &coord.edge_subscriber(),
            None,
            Some(&authority),
            &make_frame(&bad_sig),
        ))
        .unwrap();
        assert_eq!(bad_reply["kind"], "refusal", "{bad_reply}");
        assert_eq!(bad_reply["reason"], "ci-prewarm-refused");

        // Valid Ed25519-signed claim promotes trust tier and writes durable receipt!
        let ok_reply: Value = serde_json::from_str(&handle_request(
            &edge,
            &coord.edge_subscriber(),
            None,
            Some(&authority),
            &make_frame(&valid_sig),
        ))
        .unwrap();
        assert_eq!(ok_reply["kind"], "ci-prewarm-promote-result", "{ok_reply}");
        assert_eq!(ok_reply["assigned_tier"], "ci-policy-approved");
        assert_eq!(ok_reply["lane_id"], "dsr-canonical-main");
        assert_eq!(
            coord
                .edge_subscriber()
                .evaluate_trust_tier_access(&action_key, TrustEvidenceTier::CiPolicyApproved)
                .unwrap(),
            crate::coord::live::TrustAccessDecision::Permitted {
                observed_tier: TrustEvidenceTier::CiPolicyApproved,
                required_tier: TrustEvidenceTier::CiPolicyApproved,
            }
        );

        let mut store = cas.store().lock().unwrap();
        let ci_rows = store
            .query(
                "SELECT COUNT(*) FROM decision_receipts WHERE kind = ?1",
                &[rabs_cas::metadata_store::SqlValue::Text(
                    CI_CANONICAL_PREWARM_RECEIPT_KIND.to_owned(),
                )],
            )
            .unwrap();
        assert_eq!(ci_rows[0][0], rabs_cas::metadata_store::SqlValue::Int(1));
    }

    #[test]
    fn speculation_edge_canonicalizes_workspace_aliases_handles_removals_and_bounds_inputs() {
        let temp = crate::test_util::private_tempdir();
        let state_dir = temp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let workspace = temp.path().join("workspace");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(
            workspace.join("src/keep.rs"),
            b"pub fn keep() -> u32 { 1 }\n",
        )
        .unwrap();
        std::fs::write(
            workspace.join("src/gone.rs"),
            b"pub fn gone() -> u32 { 2 }\n",
        )
        .unwrap();

        let alias = temp.path().join("workspace-symlink");
        std::os::unix::fs::symlink(&workspace, &alias).unwrap();
        let trailing = format!("{}/", workspace.display());

        let cas = Arc::new(mount_and_reconcile(&state_dir.join("cas")).unwrap());
        let coord = Arc::new(CoordLive::with_cas(Arc::clone(&cas)));
        coord
            .acquire_boot_authority("m14-fresh-eyes-cluster")
            .unwrap();
        coord.mark_up();
        let edge = Arc::new(Mutex::new(SpeculationEdge::default()));

        // 1. Trailing slash and symlink alias map to a single watched workspace entry.
        let r_start: Value = serde_json::from_str(&handle_request(
            &edge,
            &coord.edge_subscriber(),
            None,
            None,
            &json!({
                "kind": "speculation-edit",
                "workspace_root": trailing,
                "debounce_ms": 100,
                "now_ms": 1_000,
                "events": [{"op": "write", "path": "src/keep.rs"}],
            }),
        ))
        .unwrap();
        assert_eq!(r_start["boundary"], "unstable", "{r_start}");

        let r_alias: Value = serde_json::from_str(&handle_request(
            &edge,
            &coord.edge_subscriber(),
            None,
            None,
            &json!({
                "kind": "speculation-edit",
                "workspace_root": alias.to_str().unwrap(),
                "now_ms": 1_150,
                "events": [],
                "action": {
                    "mode": "opt-in",
                    "invocation_tag": "alias-check",
                },
            }),
        ))
        .unwrap();
        assert_eq!(r_alias["boundary"], "stable", "{r_alias}");
        assert_eq!(r_alias["submission"]["status"], "submitted", "{r_alias}");
        assert_eq!(
            edge.lock().unwrap().workspaces.len(),
            1,
            "workspace aliases must collapse onto one canonical entry"
        );

        // 2. Pure removal with omitted source_files skips cleanly instead of crashing.
        std::fs::remove_file(workspace.join("src/gone.rs")).unwrap();
        let r_rm_1: Value = serde_json::from_str(&handle_request(
            &edge,
            &coord.edge_subscriber(),
            None,
            None,
            &json!({
                "kind": "speculation-edit",
                "workspace_root": workspace.to_str().unwrap(),
                "debounce_ms": 50,
                "now_ms": 2_000,
                "events": [{"op": "remove", "path": "src/gone.rs"}],
            }),
        ))
        .unwrap();
        assert_eq!(r_rm_1["boundary"], "unstable", "{r_rm_1}");

        let r_rm_2: Value = serde_json::from_str(&handle_request(
            &edge,
            &coord.edge_subscriber(),
            None,
            None,
            &json!({
                "kind": "speculation-edit",
                "workspace_root": workspace.to_str().unwrap(),
                "now_ms": 2_100,
                "events": [],
                "action": {
                    "mode": "opt-in",
                    "invocation_tag": "rm-only-check",
                },
            }),
        ))
        .unwrap();
        assert_eq!(r_rm_2["boundary"], "stable", "{r_rm_2}");
        assert_eq!(
            r_rm_2["submission"]["status"], "no-regular-source-files",
            "{r_rm_2}"
        );

        // 3. Backslashes in relative source paths are refused fail-closed.
        let r_backslash: Value = serde_json::from_str(&handle_request(
            &edge,
            &coord.edge_subscriber(),
            None,
            None,
            &json!({
                "kind": "speculation-edit",
                "workspace_root": workspace.to_str().unwrap(),
                "now_ms": 3_000,
                "events": [{"op": "write", "path": "src\\keep.rs"}],
            }),
        ))
        .unwrap();
        assert_eq!(r_backslash["kind"], "refusal", "{r_backslash}");

        // 4. Oversized CI policy / hex bounds fail closed before allocation.
        let too_many_policies: Vec<Value> = (0..=MAX_CI_POLICIES).map(|_| json!({})).collect();
        let err = CiPrewarmAuthority::from_json_value(
            Arc::clone(&coord),
            &json!({
                "policies": too_many_policies,
                "signers": [],
            }),
        )
        .unwrap_err();
        assert!(err.contains("exceeds maximum"), "{err}");

        let huge_hex = "ab".repeat(MAX_CI_SIGNATURE_BYTES + 1);
        let hex_err =
            parse_hex_bytes(&huge_hex, "claim.signature_hex", MAX_CI_SIGNATURE_BYTES).unwrap_err();
        assert!(hex_err.contains("exceeds maximum"), "{hex_err}");

        // 5. Git prewarm action_key uses 64-char hex consistent with speculation-edit.
        let r_git: Value = serde_json::from_str(&handle_request(
            &edge,
            &coord.edge_subscriber(),
            None,
            None,
            &json!({
                "kind": "git-prewarm",
                "event_id": "git-fmt-1",
                "event_kind": "branch-checkout",
                "workspace_root": workspace.to_str().unwrap(),
                "head_commit_oid": "commit-hex-1",
                "worktree_id": "wt-fmt",
                "dependency_critical_path": [{
                    "invocation_tag": "dep-hex-1",
                    "source_files": ["src/keep.rs"],
                }],
            }),
        ))
        .unwrap();
        let ak = r_git["dependency_actions"][0]["action_key"]
            .as_str()
            .unwrap();
        assert_eq!(ak.len(), 64, "action_key must be 64-char hex: {r_git}");
        assert!(
            r_git["dependency_actions"][0]["action_key_typed"]
                .as_str()
                .unwrap()
                .contains(ak),
            "action_key_typed must retain typed digest form: {r_git}"
        );
    }
}
