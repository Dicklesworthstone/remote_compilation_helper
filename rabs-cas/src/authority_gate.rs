//! FrankenSQLite authority gate (bead H024; risk R59).
//!
//! FrankenSQLite becomes the AUTHORITATIVE metadata engine only after
//! matching the reference SQLite backend under the gate's executed
//! lanes. Production continues to open the reference engine directly.
//! The opt-in `open_authoritative_store` (feature `fsqlite`) opens the
//! candidate only when every lane passed in this process against this build.
//! A verdict is never persisted or trusted across restarts — a
//! regression in the candidate demotes it at the next startup.
//!
//! Qualification runs in a fresh directory on every evaluation.
//!
//! - **Differential**: one deterministic operation script — success
//!   paths AND typed-refusal probes across the full store surface —
//!   runs on both engines; per-step outcome transcripts and the full
//!   table snapshots must match. The first divergent line is named in
//!   the refusal.
//! - **Migration**: fresh open applies the full migration chain;
//!   reopen must be idempotent; schema version, epoch rows, and the
//!   `sqlite_master` table list must match the reference.
//! - **Crash (connection-drop)**: committed work must survive a
//!   dropped connection; an open transaction dropped without COMMIT
//!   must leave no trace. HONEST SCOPE: this exercises rollback and
//!   reopen recovery at the connection level; it is NOT a power-loss /
//!   torn-page injection harness (that torture belongs to the engine's
//!   own suite).
//! - **Concurrency**: a second connection to the same database while a
//!   write transaction is open must behave like the reference (refuse
//!   or serialize — and identically), and the final state must match.
//! - **Publication recovery**: after the basic checks pass, inject H015
//!   SQL failures throughout commit and divergence handling. Compare
//!   cold snapshots and require reconciliation and retry at every step.
//!
//! Outcome normalization: engine-level error TEXT is presentation, not
//! semantics, so `StoreError::Backend(_)` compares by class, never by
//! message. Every TYPED refusal compares exactly. The residual risk —
//! two engines failing the same step with different backend-class
//! causes — is accepted here because the state snapshots that follow
//! must still match; consequential divergence cannot hide.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rabs_protocol::authority::{ClusterId, CoordinatorAuthority, CoordinatorIncarnationId};
use rabs_protocol::generation::{
    ActionGeneration, ActionGenerationId, AttemptAuthority, AttemptId, ExecutionLeaseId,
    LeaseRenewal, LeaseRenewalSeq, WorkerBootGeneration, WorkerIncarnationId,
};
use rabs_protocol::result_identity::{DigestAlgorithm, TypedDigest};
use rabs_protocol::wire_time::PeerId;
use rabs_protocol::worker_fence::WorkerSessionOffer;

use crate::crash_matrix::{CrashMatrixReport, run_crash_matrix};
#[cfg(all(feature = "fsqlite", any(feature = "reference-sqlite", test)))]
use crate::metadata_store::FsqliteEngine;
#[cfg(any(test, all(feature = "reference-sqlite", feature = "fsqlite")))]
use crate::metadata_store::RusqliteEngine;
use crate::metadata_store::{
    ActionEntryRow, AuthorityRow, GcReceiptRow, PublicationRow, RabsMetadataStore, ResultKindTag,
    SCHEMA_VERSION, SqlBackend, SqlEngine, SqlMetadataStore, SqlValue, StoreError,
    TrustEvaluationRow, digest_key,
};

impl SqlEngine for Box<dyn SqlEngine> {
    fn backend(&self) -> SqlBackend {
        self.as_ref().backend()
    }

    fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<usize, StoreError> {
        self.as_mut().execute(sql, params)
    }

    fn query(&mut self, sql: &str, params: &[SqlValue]) -> Result<Vec<Vec<SqlValue>>, StoreError> {
        self.as_mut().query(sql, params)
    }
}

/// Opens one engine over a database path. The gate reopens databases
/// several times per lane, so it needs a factory, not a connection.
pub type EngineOpener<'a> = dyn Fn(&Path) -> Result<Box<dyn SqlEngine>, StoreError> + 'a;

/// The gate lanes, in evaluation order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateLane {
    /// Operation-script transcript + snapshot differential.
    Differential,
    /// Migration chain application + reopen idempotence.
    Migration,
    /// Connection-drop atomicity and committed durability.
    Crash,
    /// Second-connection behavior under an open write transaction.
    Concurrency,
    /// Interrupted publication, quarantine, cold reconciliation and retry.
    PublicationRecovery,
}

impl GateLane {
    const REQUIRED: [Self; 5] = [
        Self::Differential,
        Self::Migration,
        Self::Crash,
        Self::Concurrency,
        Self::PublicationRecovery,
    ];

    /// Stable lane identifier used in qualification reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Differential => "differential",
            Self::Migration => "migration",
            Self::Crash => "crash",
            Self::Concurrency => "concurrency",
            Self::PublicationRecovery => "publication-recovery",
        }
    }
}

/// One lane's executed result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneReport {
    /// Which lane ran.
    pub lane: GateLane,
    /// Whether the candidate matched the reference.
    pub passed: bool,
    /// On failure: the first divergence or error, named. On success: a
    /// short statement of what was compared.
    pub detail: String,
}

/// The full gate verdict: promotion requires EVERY lane to pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateVerdict {
    /// Per-run evidence directory, absent if allocation failed.
    pub evidence_dir: Option<PathBuf>,
    /// All lane reports, in evaluation order.
    pub lanes: Vec<LaneReport>,
}

impl GateVerdict {
    /// Whether the candidate may serve authoritatively.
    #[must_use]
    pub fn promoted(&self) -> bool {
        self.evidence_dir.is_some()
            && self
                .lanes
                .iter()
                .map(|report| report.lane)
                .eq(GateLane::REQUIRED)
            && self.lanes.iter().all(|lane| lane.passed)
    }

    /// The failed lanes, for refusal reporting.
    #[must_use]
    pub fn failures(&self) -> Vec<&LaneReport> {
        self.lanes.iter().filter(|lane| !lane.passed).collect()
    }
}

/// Which engine the gate selected as authoritative.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectedAuthority {
    /// The reference C-SQLite engine (always eligible).
    Reference,
    /// FrankenSQLite, promoted by a fully passed gate in this process.
    FrankenSqlite,
}

/// The gate's runtime decision: which engine is authoritative, plus
/// the verdict that justified it.
#[derive(Debug)]
pub struct AuthoritativeSelection {
    /// The selected engine.
    pub authority: SelectedAuthority,
    /// The verdict the selection branched on.
    pub verdict: GateVerdict,
}

fn digest(domain: &'static str, tag: u8) -> TypedDigest {
    TypedDigest {
        algorithm: DigestAlgorithm::Sha256V1,
        domain,
        bytes: [tag; 32],
    }
}

fn authority(tag: u8) -> AuthorityRow {
    let coordinator = coordinator_authority(tag);
    AuthorityRow {
        digest: rabs_key::authority_binding::coordinator_authority_digest(&coordinator),
        cluster_id: "gate-cluster".to_owned(),
        incarnation: u128::from(tag),
        term: u64::from(tag),
        acquired_seq: 1,
    }
}

fn coordinator_authority(tag: u8) -> CoordinatorAuthority {
    CoordinatorAuthority {
        cluster_id: ClusterId("gate-cluster".to_owned()),
        credential_generation: 1,
        term: u64::from(tag),
        incarnation_id: CoordinatorIncarnationId(u128::from(tag)),
    }
}

fn attempt_authority() -> AttemptAuthority {
    let coordinator = coordinator_authority(1);
    let created_under = rabs_key::authority_binding::coordinator_authority_digest(&coordinator);
    AttemptAuthority {
        coordinator,
        action_key: digest("rabs.action-key.sha256.v1", 7),
        action_generation: ActionGeneration {
            generation_id: ActionGenerationId(11),
            per_key_ordinal: 1,
            created_under_authority_digest: created_under,
        },
        attempt_id: AttemptId(22),
        execution_lease_id: ExecutionLeaseId(30),
        lease_renewal_seq: LeaseRenewalSeq(1),
        worker_peer_id: PeerId("lease-worker".to_owned()),
        worker_boot_generation: WorkerBootGeneration(1),
        worker_incarnation_id: WorkerIncarnationId(5),
    }
}

fn worker_offer(generation: u64, incarnation: u128) -> WorkerSessionOffer {
    WorkerSessionOffer {
        worker_peer_id: PeerId("worker-a".to_owned()),
        boot_generation: WorkerBootGeneration(generation),
        incarnation: WorkerIncarnationId(incarnation),
        reenrollment_proof: None,
    }
}

fn publication(action_tag: u8, descriptor_tag: u8, pin: u128) -> PublicationRow {
    PublicationRow {
        action_key: digest("rabs.action-key.sha256.v1", action_tag),
        descriptor_digest: digest("rabs.descriptor.sha256.v1", descriptor_tag),
        manifest_digest: digest("rabs.result-manifest.sha256.v1", descriptor_tag),
        evidence_digest: digest("rabs.evidence-bundle.sha256.v1", descriptor_tag),
        winner_generation: 11,
        winner_attempt: 20,
        result_kind: ResultKindTag::Success,
        pin_id: pin,
        pin_owner: "coordinator".to_owned(),
        provisional_ancestors: Vec::new(),
    }
}

/// Normalize one step outcome for cross-engine comparison: typed
/// errors compare exactly; backend error TEXT is engine presentation
/// and compares by class only.
fn outcome<T: std::fmt::Debug>(
    transcript: &mut Vec<String>,
    step: &str,
    result: &Result<T, StoreError>,
) {
    let rendered = match result {
        Ok(value) => format!("{step}: Ok({value:?})"),
        Err(StoreError::Backend(_)) => format!("{step}: Err(Backend)"),
        Err(error) => format!("{step}: Err({error:?})"),
    };
    transcript.push(rendered);
}

/// The deterministic gate operation script: success paths and typed
/// refusal probes over the WHOLE store surface, recorded step by step.
/// Returns the transcript and the final differential snapshot.
#[allow(clippy::too_many_lines)]
fn operation_script(store: &mut dyn RabsMetadataStore) -> Result<Vec<String>, StoreError> {
    let mut t = Vec::new();
    let active = authority(1).digest;
    let wrong = authority(2).digest;
    let action = ActionEntryRow {
        action_key: digest("rabs.action-key.sha256.v1", 7),
        key_epoch: 3,
        projection_epoch: 4,
    };

    outcome(&mut t, "schema_version", &store.schema_version());
    outcome(&mut t, "acquire", &store.acquire_authority(&authority(1)));
    outcome(&mut t, "reacquire", &store.acquire_authority(&authority(1)));
    outcome(
        &mut t,
        "acquire-held",
        &store.acquire_authority(&authority(2)),
    );
    outcome(&mut t, "upsert-action", &store.upsert_action_entry(&action));
    outcome(
        &mut t,
        "lookup-hit",
        &store.lookup_action(&action.action_key),
    );
    outcome(
        &mut t,
        "lookup-miss",
        &store.lookup_action(&digest("rabs.action-key.sha256.v1", 99)),
    );
    outcome(
        &mut t,
        "gen-wrong-authority",
        &store.create_generation(&wrong, 10, &action.action_key),
    );
    outcome(
        &mut t,
        "gen-create",
        &store.create_generation(&active, 10, &action.action_key),
    );
    outcome(&mut t, "gen-tombstone", &store.tombstone_generation(10));
    outcome(
        &mut t,
        "gen-reuse",
        &store.create_generation(&active, 10, &action.action_key),
    );
    outcome(
        &mut t,
        "gen-create-2",
        &store.create_bound_generation(
            &active,
            &attempt_authority().action_generation,
            &action.action_key,
        ),
    );
    outcome(
        &mut t,
        "attempt",
        &store.record_attempt(20, 11, "worker-a", 5),
    );
    outcome(
        &mut t,
        "attempt-dup",
        &store.record_attempt(20, 11, "worker-a", 6),
    );
    outcome(
        &mut t,
        "attempt-unknown-gen",
        &store.record_attempt(21, 999, "worker-a", 6),
    );
    let lease_authority = attempt_authority();
    outcome(
        &mut t,
        "lease-worker-session",
        &store.admit_worker_session(
            &active,
            &WorkerSessionOffer {
                worker_peer_id: lease_authority.worker_peer_id.clone(),
                boot_generation: lease_authority.worker_boot_generation,
                incarnation: lease_authority.worker_incarnation_id,
                reenrollment_proof: None,
            },
            4,
        ),
    );
    outcome(
        &mut t,
        "lease",
        &store.admit_attempt_lease(&lease_authority, 5, 100),
    );
    let renewal = LeaseRenewal {
        lease: lease_authority.execution_lease_id,
        seq: LeaseRenewalSeq(2),
    };
    outcome(
        &mut t,
        "lease-renew",
        &store.renew_attempt_lease(&lease_authority, renewal, 200, &|| 10),
    );
    outcome(
        &mut t,
        "lease-stale",
        &store.renew_attempt_lease(&lease_authority, renewal, 300, &|| 10),
    );
    outcome(&mut t, "lease-release", &store.release_lease(30));
    let mut renewed_authority = lease_authority;
    renewed_authority.lease_renewal_seq = LeaseRenewalSeq(2);
    outcome(
        &mut t,
        "lease-renew-released",
        &store.renew_attempt_lease(
            &renewed_authority,
            LeaseRenewal {
                lease: renewed_authority.execution_lease_id,
                seq: LeaseRenewalSeq(3),
            },
            300,
            &|| 10,
        ),
    );
    let publication_row = publication(7, 1, 40);
    outcome(
        &mut t,
        "publish-wrong-authority",
        &store.commit_publication(&wrong, None, &publication_row),
    );
    outcome(
        &mut t,
        "publish",
        &store.commit_publication(&active, None, &publication_row),
    );
    outcome(
        &mut t,
        "publish-idempotent",
        &store.commit_publication(&active, None, &publication_row),
    );
    outcome(
        &mut t,
        "publish-conflict",
        &store.commit_publication(&active, None, &publication(7, 2, 41)),
    );
    let failure_action = ActionEntryRow {
        action_key: digest("rabs.action-key.sha256.v1", 8),
        key_epoch: 3,
        projection_epoch: 4,
    };
    outcome(
        &mut t,
        "failure-upsert-action",
        &store.upsert_action_entry(&failure_action),
    );
    let mut failure_authority = renewed_authority.clone();
    failure_authority.action_key = failure_action.action_key.clone();
    failure_authority.action_generation.generation_id = ActionGenerationId(12);
    failure_authority.action_generation.per_key_ordinal = 1;
    failure_authority.attempt_id = AttemptId(23);
    failure_authority.execution_lease_id = ExecutionLeaseId(31);
    failure_authority.lease_renewal_seq = LeaseRenewalSeq(1);
    outcome(
        &mut t,
        "failure-gen-create",
        &store.create_bound_generation(
            &active,
            &failure_authority.action_generation,
            &failure_action.action_key,
        ),
    );
    outcome(
        &mut t,
        "failure-lease",
        &store.admit_attempt_lease(&failure_authority, 6, 100),
    );
    let mut failure_row = publication(8, 3, 42);
    failure_row.winner_generation = failure_authority.action_generation.generation_id.0;
    failure_row.winner_attempt = failure_authority.attempt_id.0;
    failure_row.result_kind = ResultKindTag::DeterministicFailure;
    outcome(
        &mut t,
        "publish-det-failure",
        &store.commit_publication(&active, Some((&failure_authority, &|| 10)), &failure_row),
    );
    let extra_evidence = digest("rabs.evidence-bundle.sha256.v1", 90);
    let manifest_key = digest_key(&publication_row.manifest_digest);
    outcome(
        &mut t,
        "evidence",
        &store.append_evidence(
            &publication_row.action_key,
            &manifest_key,
            &extra_evidence,
            11,
            publication_row.winner_attempt,
        ),
    );
    outcome(
        &mut t,
        "evidence-idempotent",
        &store.append_evidence(
            &publication_row.action_key,
            &manifest_key,
            &extra_evidence,
            11,
            publication_row.winner_attempt,
        ),
    );

    let object = digest("rabs.object.sha256.v1", 50);
    let child = digest("rabs.object.sha256.v1", 51);
    outcome(&mut t, "object", &store.record_object(&object, 4096));
    outcome(&mut t, "object-child", &store.record_object(&child, 16));
    outcome(
        &mut t,
        "location",
        &store.add_location(&object, "/cas/aa/bb", Some(7), "raw", true),
    );
    outcome(
        &mut t,
        "edge",
        &store.add_object_edge(&object, &child, "manifest-entry"),
    );
    outcome(
        &mut t,
        "pin",
        &store.create_pin(
            60,
            &object,
            "operator",
            "administrative",
            Some(500),
            Some("gate"),
            false,
            "gate script",
        ),
    );
    outcome(
        &mut t,
        "pin-release-wrong-owner",
        &store.release_pin(60, "someone-else"),
    );
    outcome(&mut t, "pin-renew", &store.renew_pin(60, 2));
    outcome(&mut t, "pin-renew-stale", &store.renew_pin(60, 2));
    outcome(
        &mut t,
        "quarantine-location",
        &store.set_location_quarantined(&object, "/cas/aa/bb", true),
    );
    outcome(
        &mut t,
        "located-after-quarantine",
        &store.object_located(&object),
    );
    outcome(
        &mut t,
        "unquarantine-location",
        &store.set_location_quarantined(&object, "/cas/aa/bb", false),
    );
    outcome(
        &mut t,
        "recipe",
        &store.put_recipe(&action.action_key, &digest("rabs.recipe.sha256.v1", 70)),
    );
    outcome(
        &mut t,
        "breakdown",
        &store.put_key_breakdown(
            &action.action_key,
            "toolchain",
            &digest("rabs.component.sha256.v1", 71),
        ),
    );
    outcome(
        &mut t,
        "trust",
        &store.set_trust(&action.action_key, "trusted", "gate"),
    );
    outcome(
        &mut t,
        "verification-sample",
        &store.record_verification_sample(&action.action_key, 20, true, 8),
    );
    outcome(&mut t, "gc-snapshot", &store.gc_snapshot(9));
    outcome(&mut t, "reconciliation", &store.reconciliation_scan());
    outcome(
        &mut t,
        "gc-tombstone",
        &store.add_gc_tombstone("obj-x", "/cas/xx", 10, 20),
    );
    outcome(&mut t, "gc-due", &store.due_gc_tombstones(25));
    outcome(
        &mut t,
        "gc-receipt",
        &store.record_gc_receipt(&GcReceiptRow {
            seq: 26,
            mode: "normal".to_owned(),
            planned: 1,
            reclaimed: 1,
            skipped: 0,
            truncated: false,
        }),
    );
    outcome(
        &mut t,
        "eviction-tombstone",
        &store.record_eviction_tombstone(
            &action.action_key,
            &digest("rabs.semantic.sha256.v1", 60),
            &digest("rabs.observable.sha256.v1", 61),
            30,
        ),
    );
    outcome(
        &mut t,
        "eviction-read",
        &store.eviction_tombstone(&action.action_key),
    );
    outcome(
        &mut t,
        "operator-reset",
        &store.record_operator_reset(1, 31),
    );
    outcome(
        &mut t,
        "operator-reset-stale",
        &store.record_operator_reset(1, 32),
    );

    // H038 surface: fences, high-waters, handoffs, ledgers.
    outcome(
        &mut t,
        "peer-high-water",
        &store.record_peer_authority_high_water(&active, "peer-1", 2, 5, 11, 100),
    );
    outcome(
        &mut t,
        "peer-high-water-stale",
        &store.record_peer_authority_high_water(&active, "peer-1", 2, 4, 11, 101),
    );
    outcome(
        &mut t,
        "worker-fence",
        &store.admit_worker_session(&active, &worker_offer(3, 30), 1_000),
    );
    outcome(
        &mut t,
        "worker-fence-stale",
        &store.admit_worker_session(&active, &worker_offer(2, 20), 1_001),
    );
    outcome(
        &mut t,
        "worker-fence-clone",
        &store.admit_worker_session(&active, &worker_offer(3, 31), 1_002),
    );
    outcome(
        &mut t,
        "worker-fence-read",
        &store.worker_incarnation_fence(&PeerId("worker-a".to_owned())),
    );
    outcome(
        &mut t,
        "worker-session-release-wrong",
        &store.release_worker_session(
            &active,
            &PeerId("worker-a".to_owned()),
            WorkerIncarnationId(31),
            1_000,
            1_003,
        ),
    );
    outcome(
        &mut t,
        "worker-session-release",
        &store.release_worker_session(
            &active,
            &PeerId("worker-a".to_owned()),
            WorkerIncarnationId(30),
            1_000,
            1_003,
        ),
    );
    outcome(
        &mut t,
        "edge-fence",
        &store.advance_edge_fence(&active, "edge-1", 10),
    );
    outcome(
        &mut t,
        "handoff-bad-predecessor",
        &store.begin_edge_handoff(&active, "edge-1", 11, 9, 200),
    );
    outcome(
        &mut t,
        "handoff",
        &store.begin_edge_handoff(&active, "edge-1", 11, 10, 200),
    );
    outcome(
        &mut t,
        "handoff-second-active",
        &store.begin_edge_handoff(&active, "edge-1", 12, 10, 201),
    );
    outcome(
        &mut t,
        "handoff-resolve",
        &store.resolve_edge_handoff(&active, "edge-1", 11),
    );
    outcome(
        &mut t,
        "edge-fence-after-resolve",
        &store.edge_fence("edge-1"),
    );
    outcome(
        &mut t,
        "trust-evaluation",
        &store.append_trust_evaluation(
            &active,
            &action.action_key,
            &TrustEvaluationRow {
                version: 1,
                state: "trusted".to_owned(),
                reason: "gate".to_owned(),
                evaluated_seq: 300,
            },
        ),
    );
    outcome(
        &mut t,
        "trust-evaluation-stale",
        &store.append_trust_evaluation(
            &active,
            &action.action_key,
            &TrustEvaluationRow {
                version: 1,
                state: "trusted".to_owned(),
                reason: "gate".to_owned(),
                evaluated_seq: 301,
            },
        ),
    );
    outcome(
        &mut t,
        "operation",
        &store.create_operation(&active, 400, "transfer", "running", 310),
    );
    outcome(
        &mut t,
        "operation-dup",
        &store.create_operation(&active, 400, "transfer", "running", 311),
    );
    outcome(
        &mut t,
        "operation-update",
        &store.update_operation_state(400, "done", 312),
    );
    outcome(
        &mut t,
        "subscriber",
        &store.register_edge_subscriber("edge-1", "sub-a", 320),
    );
    outcome(
        &mut t,
        "manifest",
        &store.record_manifest(&digest("rabs.result-manifest.sha256.v1", 80), "tree", 12),
    );
    outcome(
        &mut t,
        "manifest-divergence",
        &store.record_manifest(&digest("rabs.result-manifest.sha256.v1", 80), "tree", 13),
    );
    outcome(
        &mut t,
        "worker-session",
        &store.record_worker_session("worker-a", 3, 330),
    );
    outcome(
        &mut t,
        "worker-session-conflict",
        &store.record_worker_session("worker-a", 4, 330),
    );
    outcome(
        &mut t,
        "worker-capability",
        &store.record_worker_capability("worker-a", "cargo"),
    );
    outcome(
        &mut t,
        "health-sample",
        &store.record_worker_health_sample("worker-a", 350, true, "ok"),
    );
    outcome(
        &mut t,
        "decision-receipt",
        &store.record_decision_receipt("gc", "run-1", 360, "reclaim", "pressure"),
    );
    outcome(
        &mut t,
        "provenance",
        &store.add_provenance_edge(&object, &child, "derived-from"),
    );
    outcome(
        &mut t,
        "determinism-audit",
        &store.record_determinism_audit(&action.action_key, 20, 370, "deterministic"),
    );
    outcome(
        &mut t,
        "materialization",
        &store.create_materialization(500, &object, "/work/out", "staging", 380),
    );
    outcome(
        &mut t,
        "materialization-update",
        &store.update_materialization_state(500, "complete", 382),
    );
    outcome(&mut t, "release", &store.release_authority(&active));
    outcome(&mut t, "handover", &store.acquire_authority(&authority(2)));

    // Two engines failing to produce a snapshot is never evidence
    // that their durable state matches. Even an empty store has epochs.
    let snapshot = store.differential_snapshot()?;
    if snapshot.is_empty() {
        return Err(StoreError::Corruption("empty differential snapshot".into()));
    }
    t.extend(snapshot);
    Ok(t)
}

fn open_store(
    opener: &EngineOpener<'_>,
    path: &Path,
) -> Result<SqlMetadataStore<Box<dyn SqlEngine>>, StoreError> {
    SqlMetadataStore::open(opener(path)?)
}

fn first_divergence(reference: &[String], candidate: &[String]) -> Option<String> {
    let max = reference.len().max(candidate.len());
    for i in 0..max {
        let r = reference.get(i);
        let c = candidate.get(i);
        if r != c {
            return Some(format!(
                "line {}: reference={:?} candidate={:?}",
                i,
                r.map_or("<missing>", String::as_str),
                c.map_or("<missing>", String::as_str),
            ));
        }
    }
    None
}

fn differential_lane(
    root: &Path,
    reference: &EngineOpener<'_>,
    candidate: &EngineOpener<'_>,
) -> LaneReport {
    let run = |opener: &EngineOpener<'_>, path: PathBuf| -> Result<Vec<String>, StoreError> {
        let mut store = open_store(opener, &path)?;
        operation_script(&mut store)
    };
    let reference_out = run(reference, root.join("differential-ref.db"));
    let candidate_out = run(candidate, root.join("differential-cand.db"));
    match (reference_out, candidate_out) {
        (Ok(reference_lines), Ok(candidate_lines)) => {
            first_divergence(&reference_lines, &candidate_lines).map_or_else(
                || LaneReport {
                    lane: GateLane::Differential,
                    passed: true,
                    detail: format!(
                        "{} transcript+snapshot lines identical",
                        reference_lines.len()
                    ),
                },
                |divergence| LaneReport {
                    lane: GateLane::Differential,
                    passed: false,
                    detail: divergence,
                },
            )
        }
        (Err(error), _) => LaneReport {
            lane: GateLane::Differential,
            passed: false,
            detail: format!("reference engine failed to run: {error:?}"),
        },
        (_, Err(error)) => LaneReport {
            lane: GateLane::Differential,
            passed: false,
            detail: format!("candidate engine failed to run: {error:?}"),
        },
    }
}

fn migration_lane(
    root: &Path,
    reference: &EngineOpener<'_>,
    candidate: &EngineOpener<'_>,
) -> LaneReport {
    let run = |opener: &EngineOpener<'_>, path: PathBuf| -> Result<Vec<String>, StoreError> {
        let mut lines = Vec::new();
        {
            let mut store = open_store(opener, &path)?;
            lines.push(format!("fresh-version: {:?}", store.schema_version()?));
        }
        // Reopen: migrations must be idempotent, version stable.
        let mut store = open_store(opener, &path)?;
        lines.push(format!("reopen-version: {:?}", store.schema_version()?));
        let mut engine = opener(&path)?;
        for row in engine.query("SELECT version FROM schema_epochs ORDER BY version", &[])? {
            lines.push(format!("epoch: {row:?}"));
        }
        for row in engine.query(
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
            &[],
        )? {
            lines.push(format!("table: {row:?}"));
        }
        Ok(lines)
    };
    let reference_out = run(reference, root.join("migration-ref.db"));
    let candidate_out = run(candidate, root.join("migration-cand.db"));
    match (reference_out, candidate_out) {
        (Ok(reference_lines), Ok(candidate_lines)) => {
            if let Some(divergence) = first_divergence(&reference_lines, &candidate_lines) {
                return LaneReport {
                    lane: GateLane::Migration,
                    passed: false,
                    detail: divergence,
                };
            }
            if reference_lines.first() != Some(&format!("fresh-version: {SCHEMA_VERSION}"))
                || reference_lines.get(1) != Some(&format!("reopen-version: {SCHEMA_VERSION}"))
            {
                return LaneReport {
                    lane: GateLane::Migration,
                    passed: false,
                    detail: format!(
                        "expected schema v{SCHEMA_VERSION} before and after reopen, got {:?} and {:?}",
                        reference_lines.first(),
                        reference_lines.get(1)
                    ),
                };
            }
            LaneReport {
                lane: GateLane::Migration,
                passed: true,
                detail: format!(
                    "v{SCHEMA_VERSION} reached, reopen idempotent, epochs+tables identical"
                ),
            }
        }
        (Err(error), _) => LaneReport {
            lane: GateLane::Migration,
            passed: false,
            detail: format!("reference engine failed to run: {error:?}"),
        },
        (_, Err(error)) => LaneReport {
            lane: GateLane::Migration,
            passed: false,
            detail: format!("candidate engine failed to run: {error:?}"),
        },
    }
}

fn crash_lane(
    root: &Path,
    reference: &EngineOpener<'_>,
    candidate: &EngineOpener<'_>,
) -> LaneReport {
    let run = |opener: &EngineOpener<'_>, path: PathBuf| -> Result<Vec<String>, StoreError> {
        let mut lines = Vec::new();
        {
            // Committed work, then an open transaction dropped without
            // COMMIT: the drop is the simulated crash.
            let mut store = open_store(opener, &path)?;
            let active_authority = authority(1);
            let active = active_authority.digest.clone();
            store.acquire_authority(&active_authority)?;
            let action = ActionEntryRow {
                action_key: digest("rabs.action-key.sha256.v1", 7),
                key_epoch: 0,
                projection_epoch: 0,
            };
            store.upsert_action_entry(&action)?;
            store.create_generation(&active, 10, &action.action_key)?;
            let engine = store.engine_mut();
            engine.execute("BEGIN", &[])?;
            engine.execute(
                "INSERT INTO objects (key, algo, domain, bytes, logical_size) \
                 VALUES ('torn:aa', 'sha256-v1', 'torn', x'00', 1)",
                &[],
            )?;
            // No COMMIT: the store (and its connection) drops here.
        }
        let mut engine = opener(&path)?;
        let objects = engine.query("SELECT COUNT(*) FROM objects", &[])?;
        lines.push(format!("uncommitted-objects: {objects:?}"));
        let generations = engine.query("SELECT COUNT(*) FROM action_generations", &[])?;
        lines.push(format!("committed-generations: {generations:?}"));
        drop(engine);
        let mut store = open_store(opener, &path)?;
        let mut snapshot = store.differential_snapshot()?;
        lines.append(&mut snapshot);
        Ok(lines)
    };
    let reference_out = run(reference, root.join("crash-ref.db"));
    let candidate_out = run(candidate, root.join("crash-cand.db"));
    match (reference_out, candidate_out) {
        (Ok(reference_lines), Ok(candidate_lines)) => {
            if let Some(divergence) = first_divergence(&reference_lines, &candidate_lines) {
                return LaneReport {
                    lane: GateLane::Crash,
                    passed: false,
                    detail: divergence,
                };
            }
            let atomicity = "uncommitted-objects: [[Int(0)]]".to_owned();
            let durability = "committed-generations: [[Int(1)]]".to_owned();
            if reference_lines.first() != Some(&atomicity) {
                return LaneReport {
                    lane: GateLane::Crash,
                    passed: false,
                    detail: format!(
                        "uncommitted transaction survived the drop: {:?}",
                        reference_lines.first()
                    ),
                };
            }
            if reference_lines.get(1) != Some(&durability) {
                return LaneReport {
                    lane: GateLane::Crash,
                    passed: false,
                    detail: format!(
                        "committed work lost across the drop: {:?}",
                        reference_lines.get(1)
                    ),
                };
            }
            LaneReport {
                lane: GateLane::Crash,
                passed: true,
                detail: "uncommitted work discarded, committed work durable, states identical"
                    .to_owned(),
            }
        }
        (Err(error), _) => LaneReport {
            lane: GateLane::Crash,
            passed: false,
            detail: format!("reference engine failed to run: {error:?}"),
        },
        (_, Err(error)) => LaneReport {
            lane: GateLane::Crash,
            passed: false,
            detail: format!("candidate engine failed to run: {error:?}"),
        },
    }
}

fn concurrency_lane(
    root: &Path,
    reference: &EngineOpener<'_>,
    candidate: &EngineOpener<'_>,
) -> LaneReport {
    let run = |opener: &EngineOpener<'_>, path: PathBuf| -> Result<Vec<String>, StoreError> {
        let mut lines = Vec::new();
        // Migrate first, on a single connection.
        drop(open_store(opener, &path)?);
        let mut writer = opener(&path)?;
        writer.execute("BEGIN", &[])?;
        writer.execute(
            "INSERT INTO objects (key, algo, domain, bytes, logical_size) \
             VALUES ('conc:aa', 'sha256-v1', 'conc', x'00', 1)",
            &[],
        )?;
        // A second connection while the write transaction is open.
        match opener(&path) {
            Ok(mut second) => {
                let contended = second.execute(
                    "INSERT INTO objects (key, algo, domain, bytes, logical_size) \
                     VALUES ('conc:bb', 'sha256-v1', 'conc', x'01', 1)",
                    &[],
                );
                lines.push(match &contended {
                    Ok(n) => format!("contended-write: Ok({n})"),
                    Err(StoreError::Backend(_)) => "contended-write: Err(Backend)".to_owned(),
                    Err(error) => format!("contended-write: Err({error:?})"),
                });
                writer.execute("COMMIT", &[])?;
                let after = second.execute(
                    "INSERT INTO objects (key, algo, domain, bytes, logical_size) \
                     VALUES ('conc:cc', 'sha256-v1', 'conc', x'02', 1)",
                    &[],
                );
                lines.push(match &after {
                    Ok(n) => format!("post-commit-write: Ok({n})"),
                    Err(StoreError::Backend(_)) => "post-commit-write: Err(Backend)".to_owned(),
                    Err(error) => format!("post-commit-write: Err({error:?})"),
                });
            }
            Err(StoreError::Backend(_)) => {
                lines.push("second-connection: Err(Backend)".to_owned());
                writer.execute("COMMIT", &[])?;
            }
            Err(error) => {
                lines.push(format!("second-connection: Err({error:?})"));
                writer.execute("COMMIT", &[])?;
            }
        }
        drop(writer);
        let mut check = opener(&path)?;
        let keys = check.query("SELECT key FROM objects ORDER BY key", &[])?;
        lines.push(format!("final-objects: {keys:?}"));
        Ok(lines)
    };
    let reference_out = run(reference, root.join("concurrency-ref.db"));
    let candidate_out = run(candidate, root.join("concurrency-cand.db"));
    match (reference_out, candidate_out) {
        (Ok(reference_lines), Ok(candidate_lines)) => {
            first_divergence(&reference_lines, &candidate_lines).map_or_else(
                || LaneReport {
                    lane: GateLane::Concurrency,
                    passed: true,
                    detail: format!(
                        "second-connection behavior and final state identical: {}",
                        reference_lines.join("; ")
                    ),
                },
                |divergence| LaneReport {
                    lane: GateLane::Concurrency,
                    passed: false,
                    detail: divergence,
                },
            )
        }
        (Err(error), _) => LaneReport {
            lane: GateLane::Concurrency,
            passed: false,
            detail: format!("reference engine failed to run: {error:?}"),
        },
        (_, Err(error)) => LaneReport {
            lane: GateLane::Concurrency,
            passed: false,
            detail: format!("candidate engine failed to run: {error:?}"),
        },
    }
}

fn compare_recovery(
    reference: &CrashMatrixReport,
    candidate: &CrashMatrixReport,
) -> Result<String, String> {
    for (name, report) in [("reference", reference), ("candidate", candidate)] {
        report
            .check_coverage()
            .map_err(|why| format!("{name} {why}"))?;
    }
    if reference.commit_boundaries != candidate.commit_boundaries
        || reference.divergence_boundaries != candidate.divergence_boundaries
    {
        return Err(format!(
            "commit/divergence boundaries differ, reference={}/{} candidate={}/{}",
            reference.commit_boundaries,
            reference.divergence_boundaries,
            candidate.commit_boundaries,
            candidate.divergence_boundaries
        ));
    }
    // Both traces have exactly the declared phase sequence and lengths.
    for ((point, expected), (_, observed)) in reference.snapshots.iter().zip(&candidate.snapshots) {
        if let Some(detail) = first_divergence(expected, observed) {
            return Err(format!("{point}: {detail}"));
        }
    }
    Ok(format!(
        "{} commit and {} divergence boundaries, {} identical cold snapshots, reconciliation and retry passed",
        reference.commit_boundaries,
        reference.divergence_boundaries,
        reference.snapshots.len()
    ))
}

fn publication_recovery(
    root: &Path,
    reference: &EngineOpener<'_>,
    candidate: &EngineOpener<'_>,
) -> Result<String, String> {
    let run = |side: &str, opener: &EngineOpener<'_>| {
        let dir = root.join(format!("recovery-{side}"));
        std::fs::create_dir(&dir).map_err(|e| format!("{side} recovery directory: {e}"))?;
        run_crash_matrix(&dir, opener).map_err(|e| format!("{side} recovery failed: {e:?}"))
    };
    compare_recovery(&run("reference", reference)?, &run("candidate", candidate)?)
}

// Each run commits fixed primary keys. Reusing the previous run's files
// would turn a restart into a duplicate-key refusal. Atomic creation also
// keeps concurrent evaluations and reused process IDs independent.
fn evaluation_root(root: &Path) -> std::io::Result<PathBuf> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let builder = &mut std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = root.join(format!("h024-{}-{n}", std::process::id()));
        match builder.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
}

/// Qualify a candidate against a reference engine. Each evaluation creates
/// a new directory under the caller's writable `root` and keeps its evidence.
pub fn evaluate_gate(
    root: &Path,
    reference: &EngineOpener<'_>,
    candidate: &EngineOpener<'_>,
) -> GateVerdict {
    let root = match evaluation_root(root) {
        Ok(dir) => dir,
        Err(error) => {
            return GateVerdict {
                evidence_dir: None,
                lanes: GateLane::REQUIRED
                    .into_iter()
                    .map(|lane| LaneReport {
                        lane,
                        passed: false,
                        detail: format!("not run, cannot create qualification directory: {error}"),
                    })
                    .collect(),
            };
        }
    };
    let mut lanes = vec![
        differential_lane(&root, reference, candidate),
        migration_lane(&root, reference, candidate),
        crash_lane(&root, reference, candidate),
        concurrency_lane(&root, reference, candidate),
    ];
    let recovery = if lanes.iter().all(|report| report.passed) {
        publication_recovery(&root, reference, candidate)
    } else {
        Err("not run, prerequisite checks failed".to_owned())
    };
    lanes.push(LaneReport {
        lane: GateLane::PublicationRecovery,
        passed: recovery.is_ok(),
        detail: recovery.unwrap_or_else(std::convert::identity),
    });
    GateVerdict {
        evidence_dir: Some(root),
        lanes,
    }
}

#[cfg(any(test, all(feature = "reference-sqlite", feature = "fsqlite")))]
fn reference_opener() -> impl Fn(&Path) -> Result<Box<dyn SqlEngine>, StoreError> {
    |path: &Path| RusqliteEngine::open(path).map(|engine| Box::new(engine) as Box<dyn SqlEngine>)
}

#[cfg(all(feature = "fsqlite", any(feature = "reference-sqlite", test)))]
fn frankensqlite_opener() -> impl Fn(&Path) -> Result<Box<dyn SqlEngine>, StoreError> {
    |path: &Path| FsqliteEngine::open(path).map(|engine| Box::new(engine) as Box<dyn SqlEngine>)
}

/// Run the gate for the real FrankenSQLite engine against the real
/// reference engine.
#[cfg(all(feature = "fsqlite", any(feature = "reference-sqlite", test)))]
pub fn frankensqlite_gate(root: &Path) -> GateVerdict {
    evaluate_gate(root, &reference_opener(), &frankensqlite_opener())
}

/// Opt-in selection (R59). Open the authoritative metadata store
/// at `db_path`, selecting FrankenSQLite only if it passes every gate
/// lane executed under `gate_root` in this process. Any lane failure —
/// including any differential mismatch — keeps the reference engine
/// authoritative; the refusal is carried in the returned selection.
#[cfg(all(feature = "fsqlite", any(feature = "reference-sqlite", test)))]
pub fn open_authoritative_store(
    gate_root: &Path,
    db_path: &Path,
) -> Result<(AuthoritativeSelection, SqlMetadataStore<Box<dyn SqlEngine>>), StoreError> {
    let verdict = frankensqlite_gate(gate_root);
    if verdict.promoted() {
        let store = SqlMetadataStore::open(frankensqlite_opener()(db_path)?)?;
        Ok((
            AuthoritativeSelection {
                authority: SelectedAuthority::FrankenSqlite,
                verdict,
            },
            store,
        ))
    } else {
        let store = SqlMetadataStore::open(reference_opener()(db_path)?)?;
        Ok((
            AuthoritativeSelection {
                authority: SelectedAuthority::Reference,
                verdict,
            },
            store,
        ))
    }
}

/// Render a verdict for logs/incident reports: one line per lane.
#[must_use]
pub fn render_verdict(verdict: &GateVerdict) -> String {
    let mut out = String::new();
    for lane in &verdict.lanes {
        let _ = writeln!(
            out,
            "{}: {} — {}",
            lane.lane.name(),
            if lane.passed { "PASS" } else { "FAIL" },
            lane.detail
        );
    }
    let _ = writeln!(
        out,
        "promotion: {}",
        if verdict.promoted() {
            "FrankenSQLite AUTHORITATIVE"
        } else {
            "refused (reference stays authoritative; FrankenSQLite remains dogfood)"
        }
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh_root(tag: &str) -> PathBuf {
        tempfile::Builder::new()
            .prefix(&format!("rabs-h024-{tag}-"))
            .disable_cleanup(true)
            .tempdir()
            .unwrap()
            .keep()
    }

    #[test]
    fn h024_reference_vs_reference_promotes() {
        // Self-check against false refusals: an engine differentially
        // compared with itself must pass every lane.
        let root = fresh_root("ref-ref");
        let sentinel = root.join("concurrency-ref.db");
        std::fs::write(&sentinel, b"evidence from an earlier release").unwrap();
        let verdict = evaluate_gate(&root, &reference_opener(), &reference_opener());
        assert!(
            verdict.promoted(),
            "reference-vs-reference must pass every lane:\n{}",
            render_verdict(&verdict)
        );
        assert_eq!(verdict.lanes.len(), 5);
        assert_eq!(
            std::fs::read(sentinel).unwrap(),
            b"evidence from an earlier release"
        );
        let evidence = verdict.evidence_dir.as_ref().unwrap();
        assert_eq!(evidence.parent(), Some(root.as_path()));
        assert!(evidence.join("recovery-candidate/commit-0.db").is_file());
        assert!(verdict.lanes[4].detail.contains("identical cold snapshots"));
        let mut missing = verdict.clone();
        missing.lanes.pop();
        assert!(!missing.promoted(), "a passing prefix is incomplete");
        missing.lanes.push(verdict.lanes[0].clone());
        assert!(!missing.promoted(), "a duplicate cannot replace recovery");
        let mut failed = verdict;
        failed.lanes[4].passed = false;
        assert!(!failed.promoted());
    }

    #[test]
    fn h024_repeated_qualification_never_reuses_previous_evidence() {
        let root = fresh_root("restart");
        let sentinel = root.join("concurrency-ref.db");
        std::fs::write(&sentinel, b"evidence from an earlier release").unwrap();
        let first = evaluation_root(&root).unwrap();
        let second = evaluation_root(&root).unwrap();
        assert_ne!(first, second);
        for dir in [&first, &second] {
            assert!(dir.is_dir());
            assert_eq!(std::fs::read_dir(dir).unwrap().count(), 0);
        }
        let unavailable = evaluate_gate(&sentinel, &reference_opener(), &reference_opener());
        assert!(!unavailable.promoted());
        assert!(unavailable.evidence_dir.is_none());
        assert_eq!(unavailable.failures().len(), 5);
        assert_eq!(
            std::fs::read(sentinel).unwrap(),
            b"evidence from an earlier release"
        );
    }

    #[test]
    fn h024_recovery_refuses_shared_violations_truncation_and_snapshot_drift() {
        let root = fresh_root("recovery");
        let reference = run_crash_matrix(&root, &reference_opener()).unwrap();
        let mut candidate = reference.clone();
        let last = candidate.snapshots.last_mut().unwrap();
        let point = last.0.clone();
        last.1.push("unrecorded object".to_owned());
        let failure = compare_recovery(&reference, &candidate).unwrap_err();
        assert!(failure.contains(&point) && failure.contains("unrecorded object"));

        candidate.snapshots.pop();
        let failure = compare_recovery(&candidate, &candidate).unwrap_err();
        assert!(failure.contains("missing snapshot") && failure.contains(&point));

        let mut broken = reference;
        broken
            .violations
            .push("missing reachability pin".to_owned());
        let failure = compare_recovery(&broken, &broken).unwrap_err();
        assert!(failure.contains("missing reachability pin"));
    }

    enum Fault {
        DropPins,
        SnapshotRead,
        RefuseAuthority,
        ReopenedVersion { reads: u32 },
    }

    struct SabotagedEngine {
        inner: RusqliteEngine,
        fault: Fault,
    }

    impl SqlEngine for SabotagedEngine {
        fn execute(&mut self, sql: &str, params: &[SqlValue]) -> Result<usize, StoreError> {
            if matches!(self.fault, Fault::RefuseAuthority)
                && sql.contains("INTO coordinator_authorities")
            {
                return Err(StoreError::Backend("authority write failed".to_owned()));
            }
            if matches!(self.fault, Fault::DropPins) && sql.contains("INSERT INTO pins") {
                return Ok(1); // claims success, writes nothing
            }
            self.inner.execute(sql, params)
        }

        fn query(
            &mut self,
            sql: &str,
            params: &[SqlValue],
        ) -> Result<Vec<Vec<SqlValue>>, StoreError> {
            if matches!(self.fault, Fault::SnapshotRead)
                && sql.starts_with("SELECT version, applied_seq FROM schema_epochs")
            {
                return Err(StoreError::Backend("snapshot read failed".to_owned()));
            }
            if let Fault::ReopenedVersion { reads } = &mut self.fault
                && sql == "SELECT MAX(version) FROM schema_epochs"
            {
                // A fresh file has one version read. Reopening first
                // checks the migration high water, then reads it again.
                *reads += 1;
                if *reads == 2 {
                    return Ok(vec![vec![SqlValue::Int(i64::from(SCHEMA_VERSION) + 1)]]);
                }
            }
            self.inner.query(sql, params)
        }
    }

    #[test]
    fn h024_persistent_write_failure_stops_after_diagnosing_the_first_failed_retry() {
        let root = fresh_root("persistent");
        let report = run_crash_matrix(&root, &|path| {
            Ok(SabotagedEngine {
                inner: RusqliteEngine::open(path)?,
                fault: Fault::RefuseAuthority,
            })
        })
        .unwrap();
        let failure = report.check_coverage().unwrap_err();
        assert!(failure.contains("retry failed"), "{failure}");
        assert!(failure.contains("authority write failed"), "{failure}");
        assert_eq!(report.snapshots.len(), 1);
        assert_eq!(report.snapshots[0].0, "commit-0");
        assert!(!root.join("commit-1.db").exists());
    }

    #[test]
    fn h024_identical_snapshot_failures_are_not_a_match() {
        let root = fresh_root("snapshot");
        let fail = |path: &Path| -> Result<Box<dyn SqlEngine>, StoreError> {
            Ok(Box::new(SabotagedEngine {
                inner: RusqliteEngine::open(path)?,
                fault: Fault::SnapshotRead,
            }))
        };
        let lane = differential_lane(&root, &fail, &fail);
        assert!(!lane.passed, "{}", lane.detail);
        assert!(
            lane.detail.contains("snapshot read failed"),
            "{}",
            lane.detail
        );
    }

    #[test]
    fn h024_same_schema_drift_on_reopen_still_fails_migration() {
        let root = fresh_root("migration");
        let drift = |path: &Path| -> Result<Box<dyn SqlEngine>, StoreError> {
            Ok(Box::new(SabotagedEngine {
                inner: RusqliteEngine::open(path)?,
                fault: Fault::ReopenedVersion { reads: 0 },
            }))
        };
        let lane = migration_lane(&root, &drift, &drift);
        assert!(!lane.passed, "{}", lane.detail);
        assert!(lane.detail.contains("reopen-version"), "{}", lane.detail);
    }

    #[test]
    fn h024_differential_mismatch_blocks_promotion() {
        // THE acceptance: a candidate that diverges (here: silently
        // dropping pin writes while claiming success) must fail the
        // differential lane and be refused promotion.
        let root = fresh_root("sabotage");
        let sabotaged = |path: &Path| -> Result<Box<dyn SqlEngine>, StoreError> {
            RusqliteEngine::open(path).map(|inner| {
                Box::new(SabotagedEngine {
                    inner,
                    fault: Fault::DropPins,
                }) as Box<dyn SqlEngine>
            })
        };
        let verdict = evaluate_gate(&root, &reference_opener(), &sabotaged);
        assert!(!verdict.promoted(), "sabotaged candidate must not promote");
        let differential = &verdict.lanes[0];
        assert_eq!(differential.lane, GateLane::Differential);
        assert!(!differential.passed);
        assert!(
            differential.detail.contains("reference=")
                && differential.detail.contains("candidate="),
            "refusal must name the first divergent line: {}",
            differential.detail
        );
    }

    #[test]
    #[cfg(feature = "fsqlite")]
    fn h024_frankensqlite_gate_runs_and_wires_selection() {
        // The REAL gate against the real FrankenSQLite engine. The
        // selection must branch exactly on the verdict — promotion if
        // and only if every lane passed. This test asserts the wiring
        // invariant, not a hard-coded pass, so an engine regression
        // demotes instead of breaking the build; the verdict itself is
        // printed for the record.
        let root = fresh_root("real");
        let verdict = frankensqlite_gate(&root);
        println!("{}", render_verdict(&verdict));
        assert_eq!(verdict.lanes.len(), 5);
        for lane in &verdict.lanes {
            assert!(!lane.detail.is_empty(), "every lane must explain itself");
        }
        let db_root = fresh_root("real-db");
        let (selection, mut store) =
            open_authoritative_store(&root, &db_root.join("authoritative.db")).unwrap();
        assert_ne!(selection.verdict.evidence_dir, verdict.evidence_dir);
        assert_eq!(
            selection.authority == SelectedAuthority::FrankenSqlite,
            selection.verdict.promoted(),
            "selection must branch exactly on the gate verdict"
        );
        assert_eq!(
            store.backend(),
            match selection.authority {
                SelectedAuthority::Reference => SqlBackend::Rusqlite,
                SelectedAuthority::FrankenSqlite => SqlBackend::FrankenSqlite,
            }
        );
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
    }

    #[test]
    #[cfg(feature = "fsqlite")]
    fn h024_frankensqlite_passes_differential_and_migration_lanes() {
        // Grounded expectation from H009–H041: the FrankenSQLite
        // engine matches the reference across the store surface and
        // the migration chain. If THIS fails, either the engine
        // regressed or the gate's normalization is wrong — both must
        // be looked at, not papered over.
        let root = fresh_root("fsq-lanes");
        let differential = differential_lane(&root, &reference_opener(), &frankensqlite_opener());
        assert!(differential.passed, "differential: {}", differential.detail);
        let migration = migration_lane(&root, &reference_opener(), &frankensqlite_opener());
        assert!(migration.passed, "migration: {}", migration.detail);
    }

    #[test]
    fn h024_crash_lane_enforces_atomicity_and_durability() {
        // The crash lane is not only a differential: even if BOTH
        // engines lost committed work identically, the lane must fail
        // on the absolute check. Prove the absolute checks are wired
        // by running reference-vs-reference and inspecting the PASS
        // detail names both properties.
        let root = fresh_root("crash");
        let lane = crash_lane(&root, &reference_opener(), &reference_opener());
        assert!(lane.passed, "{}", lane.detail);
        assert!(lane.detail.contains("uncommitted work discarded"));
        assert!(lane.detail.contains("committed work durable"));
    }
}
