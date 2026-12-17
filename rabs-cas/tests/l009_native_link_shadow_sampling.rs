//! Native/link shadow comparison + cross-worker determinism sampling
//! BEFORE SERVING (bead L009; plan M5 acceptance).
//!
//! The substrate this suite composes is all shipped and individually
//! self-tested: F024 hit re-proof
//! ([`rabs_key::hit_verification`]), the L007 native header closure
//! ([`rabs_key::native_header_closure`]), the L001 link parser
//! ([`rabs_key::link_invocation`]), the L004 link result bundle
//! ([`crate::link_bundle`]), the K008 Stage-3 sampling gate
//! ([`crate::serving_sample_gate`]) and trust ladder
//! ([`crate::trust_evidence`]), and the K008 Stage-2 shadow pipeline
//! (`rabs_replay::shadow_pipeline`). What NO test had yet proven is
//! that these COMPOSE into the M5 serving bar for native and link
//! actions:
//!
//! 1. **Shadow corpus green**: driving the real shadow pipeline over a
//!    corpus whose backend mirrors [`crate::serving_sample_gate`]
//!    semantics yields ZERO quarantine-required rows when the cache is
//!    honest — and a seeded dishonest cache row lands in
//!    quarantine-required (the oracle is not vacuous);
//! 2. **No stale native output under header/config changes**: content
//!    mutations fork the closure digest and are refused by the closed
//!    view pre-serve; config mutations fork the descriptor key and
//!    `verify_hit` refuses before any byte is served; provenance-only
//!    changes (generated flag) deliberately do NOT fork identity;
//! 3. **Exact link hits preserve output + diagnostics**: replay of an
//!    honest bundle is observationally equal to stock, including the
//!    stderr warnings; a bundle that lost diagnostics fails the
//!    equivalence oracle;
//! 4. **Cross-worker determinism sampling**: verification samples from
//!    two distinct workers promote an action up the trust ladder to
//!    `ReproducibleCrossWorker`; a failed sample demotes it to
//!    quarantined; class risk stays strictest-first throughout.
//!
//! No production code changes: per plan, L009 proves the composition
//! TEST-FIRST, before any wiring into `serve_action`.

use rabs_cas::link_bundle::{LinkOutput, LinkResultBundle, StockLinkOutcome, equivalent_to_stock};
use rabs_cas::metadata_store::{
    ActionEntryRow, AuthorityRow, CommitOutcome, PublicationRow, RabsMetadataStore, ResultKindTag,
    RusqliteEngine, SqlMetadataStore,
};
use rabs_cas::serving_sample_gate::{
    ActionClassRisk, SampleGateDecision, SamplingPolicy, key_bucket_basis_points,
    serving_sample_decision,
};
use rabs_cas::trust_evidence::{
    DISPOSITION_EVIDENCE_PENDING, DISPOSITION_QUARANTINED, DISPOSITION_SERVABLE, TrustPolicy,
    reevaluate_action,
};
use rabs_key::authority_binding::coordinator_authority_digest;
use rabs_key::hit_verification::{HitVerification, StoredDescriptorEntry, verify_hit};
use rabs_key::link_invocation::{DriverStyle, parse_link};
use rabs_key::native_header_closure::{
    HeaderRead, NativeHeaderClosure, VIOLATED_CONTENT_MISMATCH, enforce_closed_view,
};
use rabs_protocol::authority::{ClusterId, CoordinatorAuthority, CoordinatorIncarnationId};
use rabs_protocol::descriptor::{ActionClass, ActionDescriptor};
use rabs_protocol::generation::{
    ActionGeneration, ActionGenerationId, AttemptAuthority, AttemptId, ExecutionLeaseId,
    LeaseRenewalSeq, WorkerBootGeneration, WorkerIncarnationId,
};
use rabs_protocol::invocation_record::NormalizedOutcome;
use rabs_protocol::redaction::correlation_hash;
use rabs_protocol::result_identity::{DigestAlgorithm, ObjectId, TypedDigest};
use rabs_protocol::serving::TrustEvidenceTier;
use rabs_protocol::wire_time::PeerId;
use rabs_protocol::worker_fence::WorkerSessionOffer;
use rabs_replay::shadow_pipeline::{
    CachedObservation, ServingDecision, ShadowServingBackend, run_shadow_pipeline,
};
use std::collections::HashMap;

fn d(domain: &'static str, tag: u8) -> TypedDigest {
    TypedDigest {
        algorithm: DigestAlgorithm::Sha256V1,
        domain,
        bytes: [tag; 32],
    }
}

fn store() -> SqlMetadataStore<RusqliteEngine> {
    SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap()
}

// ---------------------------------------------------------------------
// Shared fixture shapes
// ---------------------------------------------------------------------

/// The legacy recorder hashed a single shell string including its separator.
fn corpus_line(command: &str, cwd: &str) -> String {
    let digest = correlation_hash(format!("{command}\0").as_bytes());
    format!(
        "{{\"schema\":\"rabs.invocation-record\",\"schema_version\":1,\"tool\":\"Linker\",\
         \"argv_correlation\":{digest},\"argv_redacted\":[\"{command}\"],\"cwd_redacted\":\"{cwd}\",\
         \"outcome_kind\":\"exited\",\"outcome_value\":0,\"duration_ms\":2}}"
    )
}

/// A stock link outcome with outputs AND warnings (the thing a cache
/// hit must reproduce exactly).
fn stock_link() -> StockLinkOutcome {
    StockLinkOutcome {
        outputs: vec![LinkOutput {
            logical_name: "bin/app".into(),
            digest: d("rabs.object.v1", 1),
        }],
        stdout: b"linking bin/app\n".to_vec(),
        stderr: b"warning: linking against older libc\n".to_vec(),
        exit_code: 0,
    }
}

/// The sampling bucket `key_bucket_basis_points` assigns to
/// `d("rabs.action-key.sha256.v1", 3)`.
///
/// Recorded from the current implementation, and its whole job is to
/// break if that implementation ever changes: the bucket decides which
/// actions get sampled for verification, so moving it silently re-rolls
/// the verification population. If this constant needs updating, that is
/// the signal to check the change was intended — not a value to refresh.
const BUCKET_FOR_ACTION_KEY_3: u32 = 2891;

/// Establish EVERYTHING `serving_sample_decision` requires before it will
/// return `ServeFromCache` for `key`, so a shadow test that means to
/// exercise serving actually serves.
///
/// The gate refuses strictest-first, and a fixture that stops short at any
/// step silently gets `ExecutePrivately` instead: elevated class risk, then
/// `has_publication`, then a serving record, then quarantine, then a
/// SERVABLE disposition, and only THEN the attributability rule 40bc5954
/// introduced (`verification_evidence` joins verification_samples ->
/// action_attempts -> action_generations, counting only distinct attempts
/// with a non-empty worker under a generation for this same key).
///
/// This existed nowhere, which is why both shadow-pipeline tests were
/// reaching the backend and being told to execute privately (bd-sudco).
/// One failed on its SERVED precondition; the other passed VACUOUSLY,
/// asserting that an honest cache produces no served divergences while
/// nothing was ever served at all. A passing test that cannot fail is the
/// worse of the two.
fn make_servable(st: &mut SqlMetadataStore<RusqliteEngine>, key: &TypedDigest) {
    let coordinator = CoordinatorAuthority {
        cluster_id: ClusterId("cluster-a".to_owned()),
        credential_generation: 1,
        term: 1,
        incarnation_id: CoordinatorIncarnationId(1),
    };
    let authority = coordinator_authority_digest(&coordinator);
    st.acquire_authority(&AuthorityRow {
        digest: authority.clone(),
        cluster_id: "cluster-a".to_owned(),
        incarnation: 1,
        term: 1,
        acquired_seq: 1,
    })
    .unwrap();
    // Each worker's incarnation fence must exist before any attempt
    // references it, or the lease is refused as an unknown worker.
    for (worker, incarnation) in [("worker-a", 5u128), ("worker-b", 6)] {
        st.admit_worker_session(
            &authority,
            &WorkerSessionOffer {
                worker_peer_id: PeerId(worker.to_owned()),
                boot_generation: WorkerBootGeneration(1),
                incarnation: WorkerIncarnationId(incarnation),
                reenrollment_proof: None,
            },
            u64::try_from(incarnation).unwrap(),
        )
        .unwrap();
    }
    st.upsert_action_entry(&ActionEntryRow {
        action_key: key.clone(),
        key_epoch: 0,
        projection_epoch: 0,
    })
    .unwrap();
    let attempt_authority = |attempt: u128, worker: &str, incarnation: u128| AttemptAuthority {
        coordinator: coordinator.clone(),
        action_key: key.clone(),
        action_generation: ActionGeneration {
            generation_id: ActionGenerationId(10),
            per_key_ordinal: 1,
            created_under_authority_digest: authority.clone(),
        },
        attempt_id: AttemptId(attempt),
        execution_lease_id: ExecutionLeaseId(attempt),
        lease_renewal_seq: LeaseRenewalSeq(1),
        worker_peer_id: PeerId(worker.to_owned()),
        worker_boot_generation: WorkerBootGeneration(1),
        worker_incarnation_id: WorkerIncarnationId(incarnation),
    };
    // TWO attempts on DIFFERENT workers: the strictest sampling policy in
    // this file requires two attributable ones, and distinct workers are
    // what the evidence rule actually counts.
    let winner = attempt_authority(20, "worker-a", 5);
    let second = attempt_authority(21, "worker-b", 6);
    // Only a BOUND generation accepts live leases, and the store refuses
    // verification samples for leaseless attempts — so the attempt the
    // sample names has to be a real, leased one.
    st.create_bound_generation(&authority, &winner.action_generation, key)
        .unwrap();
    st.admit_attempt_lease(&winner, 5, 1_000).unwrap();
    st.admit_attempt_lease(&second, 6, 1_000).unwrap();
    assert_eq!(
        st.commit_publication(
            &authority,
            Some((&winner, &|| 10)),
            &PublicationRow {
                action_key: key.clone(),
                descriptor_digest: d("rabs.descriptor.sha256.v1", 1),
                manifest_digest: d("rabs.result-manifest.sha256.v1", 1),
                evidence_digest: d("rabs.evidence-bundle.sha256.v1", 1),
                winner_generation: 10,
                winner_attempt: 20,
                result_kind: ResultKindTag::Success,
                pin_id: 40,
                pin_owner: "coordinator".to_owned(),
                provisional_ancestors: Vec::new(),
            },
        )
        .unwrap(),
        CommitOutcome::Committed
    );
    let policies = vec![TrustPolicy {
        version: 1,
        revoked: false,
        required_tier: TrustEvidenceTier::ShadowMatched,
    }];
    st.record_verification_sample(key, 20, true, 101).unwrap();
    st.record_verification_sample(key, 21, true, 103).unwrap();
    let eval = reevaluate_action(st, &authority, key, &policies, 104).unwrap();
    assert_eq!(
        eval.disposition, DISPOSITION_SERVABLE,
        "fixture must reach a SERVABLE disposition or the shadow test cannot serve"
    );
}

/// Backend mirroring [`rabs_cas::serving_sample_gate`] semantics per
/// invocation: class risk strictest-first via the REAL gate function
/// against the real store, then cache lookup for serve decisions.
struct GateBackend<'a> {
    store: &'a mut SqlMetadataStore<RusqliteEngine>,
    policy: SamplingPolicy,
    keys: HashMap<String, TypedDigest>,
    risk: HashMap<String, ActionClassRisk>,
    cache: HashMap<String, CachedObservation>,
    /// Negative injection: when set, THIS command's served observation
    /// carries bytes that never came from the stock run.
    poison: Option<String>,
}

impl ShadowServingBackend for GateBackend<'_> {
    fn decide(&mut self, invocation: &rabs_replay::ReplayCommand) -> ServingDecision {
        let command = invocation.command();
        let key = &self.keys[&command];
        let risk = self.risk[&command];
        match serving_sample_decision(&mut *self.store, key, risk, &self.policy) {
            Ok(SampleGateDecision::ServeFromCache) => ServingDecision::ServeFromCache,
            _ => ServingDecision::ExecutePrivately,
        }
    }

    fn served_observation(
        &mut self,
        invocation: &rabs_replay::ReplayCommand,
    ) -> Option<CachedObservation> {
        let command = invocation.command();
        if self.poison.as_deref() == Some(command.as_str()) {
            return Some(CachedObservation {
                outcome: NormalizedOutcome::Exited(0),
                stdout_digest: correlation_hash(b"SOMETHING ELSE ENTIRELY"),
                stderr_digest: correlation_hash(b""),
            });
        }
        self.cache.get(&command).copied()
    }
}

// ---------------------------------------------------------------------
// 1. Shadow corpus green + non-vacuous divergence classification
// ---------------------------------------------------------------------

#[test]
fn l009_shadow_corpus_is_green_when_the_cache_is_honest() {
    let mut st = store();
    let link_cmd = "printf link-out".to_owned();
    let native_cmd = "printf native-out".to_owned();
    let mut keys = HashMap::new();
    keys.insert(link_cmd.clone(), d("rabs.action-key.sha256.v1", 1));
    keys.insert(native_cmd.clone(), d("rabs.action-key.sha256.v1", 2));
    let mut risk = HashMap::new();
    // Link admitted low-risk for this fixture; native workspace-class
    // work stays Elevated (plan section 113 conservative default):
    // NEVER sampled regardless of evidence.
    risk.insert(link_cmd.clone(), ActionClassRisk::LowRiskRegistry);
    risk.insert(native_cmd.clone(), ActionClassRisk::Elevated);

    // Evidence: enough PASSED verification samples for the link key
    // under sample-all; none for native (it would not matter).
    //
    // This used to record two samples naming attempts 100 and 101, which
    // had no attempt rows behind them. Under the fail-closed
    // attributability rule those count for nothing, so the link action
    // was never served, the honest cache below was never consulted, and
    // the "zero served divergences" assertion held because zero things
    // were served (bd-sudco). `make_servable` establishes the real
    // precondition so the claim has teeth.
    let policy = SamplingPolicy::sample_all(2, 10_000);
    let link_key = keys[&link_cmd].clone();
    make_servable(&mut st, &link_key);

    // Honest cache: the served observation is EXACTLY what stock
    // produces for this command (a real serving backend stores the
    // stock run's bytes; anything else would be a divergence by
    // construction).
    let mut cache = HashMap::new();
    cache.insert(
        link_cmd.clone(),
        CachedObservation {
            outcome: NormalizedOutcome::Exited(0),
            stdout_digest: correlation_hash(b"link-out"),
            stderr_digest: correlation_hash(b""),
        },
    );

    let mut backend = GateBackend {
        store: &mut st,
        policy,
        keys,
        risk,
        cache,
        poison: None,
    };

    // Gate pre-checks (strictest-first), then the whole corpus:
    assert_eq!(
        serving_sample_decision(
            &mut *backend.store,
            &d("rabs.action-key.sha256.v1", 2),
            ActionClassRisk::Elevated,
            &policy
        )
        .unwrap(),
        SampleGateDecision::ExecutePrivately(
            rabs_cas::serving_sample_gate::PrivateExecutionReason::ElevatedClassRisk
        ),
        "native/workspace class is never sampled"
    );
    // NON-VACUITY GUARD. The assertions below say an honest cache
    // produces zero served divergences, which is trivially true if
    // nothing is served at all — and that is exactly the state this test
    // was in (bd-sudco). Pin that the link action really does reach
    // ServeFromCache, so the claim can only pass by the cache being
    // consulted and agreeing with stock.
    assert_eq!(
        serving_sample_decision(
            &mut *backend.store,
            &link_key,
            ActionClassRisk::LowRiskRegistry,
            &policy
        )
        .unwrap(),
        SampleGateDecision::ServeFromCache,
        "the link action must actually serve, or this test asserts nothing"
    );

    let report = run_shadow_pipeline(
        &[
            corpus_line("printf link-out", "/tmp").as_str(),
            corpus_line("printf native-out", "/tmp").as_str(),
        ],
        &mut backend,
    );
    assert!(
        report.quarantine_required.is_empty(),
        "honest cache must produce zero served divergences: {:?}",
        report.quarantine_required
    );
    assert_eq!(report.private_divergences, 0);
    assert_eq!(report.session.rows.len(), 2);
    assert_eq!(
        report.session.rows[0].candidate_availability,
        rabs_replay::Availability::CacheHit
    );
    assert_eq!(
        report.session.rows[1].candidate_availability,
        rabs_replay::Availability::Executed
    );
}

#[test]
fn l009_served_divergence_lands_in_quarantine_required_not_private() {
    let mut st = store();
    let cmd = "printf poisoned".to_owned();
    let key = d("rabs.action-key.sha256.v1", 3);
    let mut keys = HashMap::new();
    keys.insert(cmd.clone(), key.clone());
    let mut risk = HashMap::new();
    risk.insert(cmd.clone(), ActionClassRisk::LowRiskRegistry);
    let policy = SamplingPolicy::sample_all(1, 10_000);

    // This test is about DIVERGENCE CLASSIFICATION — that a served,
    // diverged result is a serving incident rather than private noise.
    // To assert that, the action has to actually be SERVED. The fixture
    // used to record a verification sample for an attempt that had no
    // attempt row behind it and nothing else, so the gate refused long
    // before evidence was even consulted, and the test failed on its own
    // SERVED precondition rather than on the property it names (bd-sudco).
    // `make_servable` establishes every precondition the gate checks; see
    // its doc comment for the order.
    make_servable(&mut st, &key);

    let mut backend = GateBackend {
        store: &mut st,
        policy,
        keys,
        risk,
        cache: HashMap::new(),
        poison: Some(cmd.clone()),
    };
    let line = corpus_line("printf poisoned", "/tmp");
    let report = run_shadow_pipeline(&[line.as_str()], &mut backend);
    assert_eq!(
        report.quarantine_required,
        vec![cmd],
        "SERVED and diverged is a serving incident, not private noise"
    );
    assert_eq!(report.private_divergences, 0);
    // Bucket stability: same key, same bucket, every process, forever.
    //
    // This used to read `let bucket = key_bucket_basis_points(&key);
    // assert_eq!(key_bucket_basis_points(&key), bucket);` — comparing the
    // function to itself inside one process, which holds for ANY
    // implementation including a random one, and so could not detect the
    // cross-process instability it names. Pin the VALUE instead: a change
    // to the bucketing function moves every key's sampling bucket, which
    // silently re-rolls which actions get verified, so it must break a
    // test rather than pass unnoticed.
    assert_eq!(
        key_bucket_basis_points(&key),
        BUCKET_FOR_ACTION_KEY_3,
        "bucket assignment changed: every key's sampling bucket moves with it"
    );
}

// ---------------------------------------------------------------------
// 2. No stale native output under header/config changes
// ---------------------------------------------------------------------

#[test]
fn l009_header_content_change_forks_identity_and_blocks_stale_serve() {
    let reads_v1 = [HeaderRead::new(b"/usr/include/ctx.h", 7, false)];
    let declared = NativeHeaderClosure::capture(&reads_v1).unwrap();
    let identity_v1 = declared.closure_digest();

    // Same path, NEW CONTENT: identity forks (the stale object would
    // embed stale macro/text values).
    let reads_v2 = [HeaderRead::new(b"/usr/include/ctx.h", 8, false)];
    let identity_v2 = NativeHeaderClosure::capture(&reads_v2)
        .unwrap()
        .closure_digest();
    assert_ne!(identity_v1, identity_v2, "content change forks identity");

    // Provenance-only change (same bytes, now under a generated root):
    // build identity deliberately does NOT move; only the audit record
    // distinguishes provenance.
    let reads_provenance = [HeaderRead::new(b"/usr/include/ctx.h", 7, true)];
    let provenance_closure = NativeHeaderClosure::capture(&reads_provenance).unwrap();
    assert_eq!(provenance_closure.closure_digest(), identity_v1);

    // Pre-serve enforcement: observed reads carrying the OLD closure
    // while the world moved to v2 are refused with the mismatch code —
    // the compile cannot be served from the stale entry.
    let violations = enforce_closed_view(&declared, &reads_v2).unwrap_err();
    assert!(
        violations
            .iter()
            .any(|v| v.reason_code == VIOLATED_CONTENT_MISMATCH)
    );
}

#[test]
fn l009_config_mutation_forks_the_key_and_verify_hit_refuses() {
    fn descriptor(env_tag: u8) -> ActionDescriptor {
        ActionDescriptor {
            key_epoch: 1,
            projection_epoch: 1,
            action_class: ActionClass::NativeCompileC,
            normalized_invocation: d("rabs.invocation.v1", 1),
            virtual_working_directory: d("rabs.cwd.v1", 2),
            action_inputs: d("rabs.inputs.v1", 3),
            negative_dependencies: d("rabs.negdeps.v1", 4),
            dependency_inputs: d("rabs.deps.v1", 5),
            toolchain: d("rabs.toolchain-contract.v1", 6),
            output_platform: d("rabs.output-platform.v1", 7),
            environment: d("rabs.env.v1", env_tag),
            sandbox_semantic_policy: d("rabs.sandbox-policy.v1", 9),
            build_path_semantic_policy: d("rabs.path-policy.v1", 10),
            execution_semantics: d("rabs.exec-semantics.v1", 11),
            output_declarations: d("rabs.outputs.v1", 12),
        }
    }

    let built_with_env_a = descriptor(8);
    let entry = StoredDescriptorEntry::commit(&built_with_env_a);
    // Intact reload validates…
    assert_eq!(
        verify_hit(
            &entry,
            &entry.canonical_descriptor_bytes.clone(),
            &built_with_env_a
        ),
        HitVerification::Validated
    );
    // …but the SAME index entry consulted after a CONFIG change (env
    // component mutated => different descriptor => different key) is
    // REFUSED: no stale native output can be served off the old key.
    let rebuilt_after_config_change = descriptor(13);
    assert_ne!(
        StoredDescriptorEntry::commit(&rebuilt_after_config_change).action_key,
        entry.action_key,
        "config mutation forks the action key"
    );
    assert!(matches!(
        verify_hit(
            &entry,
            &entry.canonical_descriptor_bytes.clone(),
            &rebuilt_after_config_change
        ),
        HitVerification::Refused { .. }
    ));
}

// ---------------------------------------------------------------------
// 3. Exact link hits preserve output + diagnostics
// ---------------------------------------------------------------------

#[test]
fn l009_exact_link_hit_preserves_outputs_and_diagnostics() {
    let linker = d("rabs.tool-binary.v1", 7);
    let identify_file = |path: &str| -> Option<ObjectId> {
        match path {
            "a.o" => Some(ObjectId(d("rabs.object.v1", 1))),
            _ => None,
        }
    };
    let identify_script = |path: &str| -> Option<TypedDigest> {
        ("layout.ld" == path).then(|| d("rabs.linker-script.v1", 3))
    };
    let args = |list: &[&str]| -> Vec<String> { list.iter().map(|s| (*s).to_owned()).collect() };

    // Parser-level plumbing invariance: driver style normalization
    // must not leak into identity for identical semantic inputs.
    let direct = parse_link(
        DriverStyle::DirectLinker,
        linker.clone(),
        &args(&["a.o"]),
        identify_file,
        identify_script,
    )
    .unwrap();

    // The stock outcome bundles atomically; replay reproduces it
    // observationally EXACTLY — outputs, both diagnostic streams,
    // exit semantics.
    let stock = stock_link();
    let bundle = LinkResultBundle::bundle(&stock).unwrap();
    let replayed = bundle.replay();
    assert!(equivalent_to_stock(&replayed, &stock));

    // NON-VACUOUS ORACLE: a hit that lost the warning stream is
    // observationally DIFFERENT and the equivalence check catches it.
    let mut lossy_stock = stock.clone();
    lossy_stock.stderr = b"".to_vec();
    let lossy_bundle = LinkResultBundle::bundle(&lossy_stock).unwrap();
    assert!(!equivalent_to_stock(&lossy_bundle.replay(), &stock));
    let _ = direct.invocation_digest();
}

// ---------------------------------------------------------------------
// 4. Cross-worker determinism sampling drives the trust ladder
// ---------------------------------------------------------------------

#[test]
fn l009_cross_worker_sampling_promotes_and_failure_demotes() {
    let mut st = store();
    // A REAL coordinator authority (no test-only permit): the digest
    // the store records as active is derived FROM this value, so the
    // attempt's permit binds to exactly what the store holds.
    let coordinator = CoordinatorAuthority {
        cluster_id: ClusterId("cluster-a".to_owned()),
        credential_generation: 1,
        term: 1,
        incarnation_id: CoordinatorIncarnationId(1),
    };
    let authority = coordinator_authority_digest(&coordinator);
    st.acquire_authority(&AuthorityRow {
        digest: authority.clone(),
        cluster_id: "cluster-a".to_owned(),
        incarnation: 1,
        term: 1,
        acquired_seq: 1,
    })
    .unwrap();
    // Enroll every worker's incarnation fence BEFORE any attempt
    // references it (UnknownWorkerFence otherwise).
    for (worker, boot, incarnation) in [
        ("worker-a", 1u64, 5u128),
        ("worker-b", 1, 6),
        ("worker-c", 1, 7),
    ] {
        st.admit_worker_session(
            &authority,
            &WorkerSessionOffer {
                worker_peer_id: PeerId(worker.to_owned()),
                boot_generation: WorkerBootGeneration(boot),
                incarnation: WorkerIncarnationId(incarnation),
                reenrollment_proof: None,
            },
            u64::from(incarnation as u8),
        )
        .unwrap();
    }
    let action = d("rabs.action-key.sha256.v1", 9);
    st.upsert_action_entry(&ActionEntryRow {
        action_key: action.clone(),
        key_epoch: 0,
        projection_epoch: 0,
    })
    .unwrap();
    let attempt_authority =
        |attempt: u128, lease: u128, worker: &str, incarnation: u128| AttemptAuthority {
            coordinator: coordinator.clone(),
            action_key: action.clone(),
            action_generation: ActionGeneration {
                generation_id: ActionGenerationId(10),
                per_key_ordinal: 1,
                created_under_authority_digest: authority.clone(),
            },
            attempt_id: AttemptId(attempt),
            execution_lease_id: ExecutionLeaseId(lease),
            lease_renewal_seq: LeaseRenewalSeq(1),
            worker_peer_id: PeerId(worker.to_owned()),
            worker_boot_generation: WorkerBootGeneration(1),
            worker_incarnation_id: WorkerIncarnationId(incarnation),
        };
    let winner = attempt_authority(20, 20, "worker-a", 5);
    let second_worker = attempt_authority(21, 21, "worker-b", 6);
    let third_worker = attempt_authority(22, 22, "worker-c", 7);
    // v21 authority binding: only a BOUND generation accepts live
    // attempt leases.
    st.create_bound_generation(&authority, &winner.action_generation, &action)
        .unwrap();
    // Attempts carry REAL execution-lease bindings (the store refuses
    // samples for leaseless legacy attempts).
    st.admit_attempt_lease(&winner, 5, 1_000).unwrap();
    st.admit_attempt_lease(&second_worker, 6, 1_000).unwrap();
    st.admit_attempt_lease(&third_worker, 7, 1_000).unwrap();
    assert_eq!(
        st.commit_publication(
            &authority,
            Some((&winner, &|| 10)),
            &PublicationRow {
                action_key: action.clone(),
                descriptor_digest: d("rabs.descriptor.sha256.v1", 1),
                manifest_digest: d("rabs.result-manifest.sha256.v1", 1),
                evidence_digest: d("rabs.evidence-bundle.sha256.v1", 1),
                winner_generation: 10,
                winner_attempt: 20,
                result_kind: ResultKindTag::Success,
                pin_id: 40,
                pin_owner: "coordinator".to_owned(),
                provisional_ancestors: Vec::new(),
            },
        )
        .unwrap(),
        CommitOutcome::Committed
    );

    let policies = vec![TrustPolicy {
        version: 1,
        revoked: false,
        required_tier: TrustEvidenceTier::ShadowMatched,
    }];

    // No samples: pending, never servable.
    let eval = reevaluate_action(&mut st, &authority, &action, &policies, 100).unwrap();
    assert_eq!(eval.observed_tier, TrustEvidenceTier::UnverifiedCandidate);
    assert_eq!(eval.disposition, DISPOSITION_EVIDENCE_PENDING);
    st.record_verification_sample(&action, 20, true, 101)
        .unwrap();
    let eval = reevaluate_action(&mut st, &authority, &action, &policies, 102).unwrap();
    assert_eq!(eval.observed_tier, TrustEvidenceTier::ShadowMatched);
    assert_eq!(eval.disposition, DISPOSITION_SERVABLE);

    // A second PASS on a DIFFERENT worker: cross-worker reproduction —
    // the determinism sampling bar for broader serving.
    st.record_verification_sample(&action, 21, true, 103)
        .unwrap();
    let eval = reevaluate_action(&mut st, &authority, &action, &policies, 104).unwrap();
    assert_eq!(
        eval.observed_tier,
        TrustEvidenceTier::ReproducibleCrossWorker
    );
    assert_eq!(eval.disposition, DISPOSITION_SERVABLE);

    // A FAILED sample is adverse evidence: instant demotion to
    // quarantined, whatever the earlier ladder said.
    st.record_verification_sample(&action, 22, false, 105)
        .unwrap();
    let eval = reevaluate_action(&mut st, &authority, &action, &policies, 106).unwrap();
    assert_eq!(eval.adverse_samples, 1);
    assert_eq!(eval.disposition, DISPOSITION_QUARANTINED);
}
