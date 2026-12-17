//! bd-epyez daemon-level acceptance: the H-epic pin/commit/quarantine
//! machinery driven by the LIVE coordinator, under a running daemon.
//!
//! rabs-cas proves `process_offer`'s fences at library fidelity. What was
//! never proven — and until this vertebra was not even reachable — is that
//! the daemon can commit at all: nothing acquired the coordinator
//! authority, so fence #1 (`NotActiveAuthority`) refused every offer.
//!
//! What each test here proves, precisely:
//!
//! 1. `daemon_binary_acquires_and_advances_coordinator_authority` — the
//!    shipped `rabsd` binary acquires a durable authority at boot and
//!    advances the term on the next boot over the same store.
//! 2. `coordinator_commits_then_quarantines_divergence_under_running_daemon`
//!    — with all three regions up under the real `run_daemon` runtime and
//!    the real janitor-mounted store, `CoordLive::commit_offer` commits a
//!    prepared-result offer, and a SECOND offer for the same action key
//!    with a different result is quarantined as `SemanticDivergence`: the
//!    committed pointer survives untouched, an incident row is appended,
//!    the losing candidate is pinned, and serving is switched off.
//! 3. `divergence_is_classified_from_cas_bytes_after_a_restart` — a
//!    coordinator with no memory of the commit still classifies a
//!    same-key candidate correctly, because it reloads the committed
//!    manifest out of its CAS bytes (bd-h8sp5).
//! 4. `committed_state_survives_a_kill_dash_nine_and_reboot` — the
//!    committed pointer, its pin, and its serving state survive SIGKILL
//!    and a reboot that reconciles clean.
//! 5. `a_committed_action_serves_its_real_bytes_into_a_worktree` — the
//!    payoff (bd-iy2e0): `serve_action` materializes the committed
//!    artifact's actual bytes into a fresh worktree, and refuses once a
//!    divergence quarantines the action.
//! 6. `a_hit_whose_outputs_differ_from_the_callers_work_is_refused` —
//!    the interlock (bd-6uuiq): a caller that states what its own work
//!    would produce gets a refusal, and no bytes, whenever the commit
//!    would deliver a different file set.
//! 7. `serving_an_uncommitted_action_is_a_typed_miss_not_an_empty_hit` —
//!    a miss is `NotServable(NoRecord)`, never an empty "hit".
//!
//! NOT proven here (named so nothing is implied): neither the offer nor
//! the serve request arrives over the wire (J024 / bd-1vf05 — these drive
//! the in-process coordinator API a wire handler will call), no wrapper
//! yet skips a compile on the strength of a hit, and the "crash exactly
//! between link and metadata commit" matrix stays at library fidelity in
//! rabs-cas's H015 crash matrix.
#![cfg(unix)]

#[path = "../src/test_util.rs"]
mod test_util;

use std::collections::BTreeSet;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rabs_action::state_machines::AttemptState;
use rabs_asupersync::daemon_runtime::{DaemonRunOptions, SubsystemWork, run_daemon};
use rabs_cas::blob_store::{DurabilityPolicy, PutLimits, PutOutcome, put_if_absent};
use rabs_cas::digest_set::{DigestRequest, digest_set};
use rabs_cas::metadata_store::{RabsMetadataStore, RusqliteEngine, SqlMetadataStore, digest_key};
use rabs_cas::publication::{
    AUTHORITY_DIGEST_DOMAIN, DIVERGENCE_EVIDENCE_PIN_CLASS, OfferPreparedActionResult,
    PublicationOutcome,
};
use rabs_cas::serving_state::{ServeDecision, serving_gate};
use rabs_cas::test_support::{
    divergent_offer_with_manifest_bytes, divergent_offer_with_manifest_bytes_with_ids,
    install_admission_world, install_admission_world_with_ids, install_offer_closure,
    offer_serving_object, offer_under, offer_with_manifest_bytes, sample_action_key,
    sample_expected_descriptor,
};
use rabs_key::action_key::action_input_manifest_digest;
use rabs_key::typed_digest::compute;
use rabs_protocol::descriptor::{ActionClass, ActionDescriptor, SubscriberKind};
use rabs_protocol::durable_ids::BuildOperationId;
use rabs_protocol::generation::{WorkerBootGeneration, WorkerIncarnationId};
use rabs_protocol::input_evidence::{
    ActionInputManifest, INPUT_EVIDENCE_SCHEMA_VERSION, InputFileType, PositiveInput,
};
use rabs_protocol::raw_bytes::RawBytes;
use rabs_protocol::result_identity::DivergenceClass;
use rabs_protocol::result_identity::ObjectId;
use rabs_protocol::wire_time::PeerId;
use rabs_protocol::worker_fence::{WorkerAdmission, WorkerSessionOffer};
use rabs_sandbox::snapshot_capture::{SealedSourceSnapshot, capture_sealed_source};
use rabsd::coord::action_actor::{JoinReceipt, JoinRequest, SubscriptionRequirements};
use rabsd::coord::live::ActionSubmission;
use rabsd::coord::live::{
    CoordLive, ExpectedOutputs, MetadataLookupDecision, ServeOutcome, cluster_id, load_manifest,
};
use rabsd::janitor::store::{LiveCas, mount_and_reconcile};

// Q004 exercises the public in-process submission/lease APIs and a real shell
// process. It does not claim wire delivery, sandbox enforcement or cache serving.
const SUBMISSION_COMMAND: &str = "IFS= read -r value < input.txt || exit 3; printf '%s\\n' \"$$\" >> \"$1\"; printf '%s\\n' \"$value\"; IFS= read -r release || exit 4; test \"$release\" = release";

fn submission_from_source(source: Arc<SealedSourceSnapshot>) -> ActionSubmission {
    let bytes = source.file_bytes("workspace", "input.txt").unwrap();
    let manifest = ActionInputManifest {
        schema_version: INPUT_EVIDENCE_SCHEMA_VERSION,
        inputs: vec![PositiveInput {
            virtual_path: RawBytes::new(b"/__rabs/workspace/input.txt".to_vec()),
            object: ObjectId(
                digest_set(bytes, DigestRequest::default(), None)
                    .unwrap()
                    .atp_content_id,
            ),
            file_type: InputFileType::Regular,
            executable: false,
            symlink_resolution: Vec::new(),
        }],
        ..ActionInputManifest::default()
    };
    let descriptor = ActionDescriptor {
        key_epoch: 1,
        projection_epoch: 1,
        action_class: ActionClass::CodeGeneratorRun,
        normalized_invocation: compute("rabs.invocation.v1", SUBMISSION_COMMAND.as_bytes()),
        virtual_working_directory: compute("rabs.cwd.v1", b"/__rabs/workspace"),
        action_inputs: action_input_manifest_digest(&manifest).unwrap(),
        negative_dependencies: compute("rabs.negdeps.v1", b"none"),
        dependency_inputs: compute("rabs.deps.v1", b"none"),
        toolchain: compute("rabs.toolchain.v1", b"fixture-host-sh"),
        output_platform: compute("rabs.platform.v1", b"fixture-host"),
        environment: compute("rabs.env.v1", b"fixture"),
        sandbox_semantic_policy: compute("rabs.sandbox-policy.v1", b"fixture-process-only"),
        build_path_semantic_policy: compute("rabs.path-policy.v1", b"fixture"),
        execution_semantics: compute("rabs.exec-semantics.v1", b"shell"),
        output_declarations: compute("rabs.outputs.v1", b"stdout"),
    };
    ActionSubmission::from_snapshot(
        descriptor,
        &manifest,
        source,
        &[("workspace".into(), "/__rabs/workspace".into())],
    )
    .unwrap()
}

fn capture_submission_source(root: &std::path::Path) -> Arc<SealedSourceSnapshot> {
    Arc::new(
        capture_sealed_source(&[("workspace".into(), root.to_path_buf())], false, 2, 1024).unwrap(),
    )
}

fn submission_join(operation: u128, kind: SubscriberKind) -> JoinRequest {
    JoinRequest {
        operation: BuildOperationId(operation),
        kind,
        queue_priority: if kind == SubscriberKind::Speculative {
            3
        } else {
            200
        },
        deadline_unix_micros: None,
        presentation: compute("rabs.presentation.v1", b"plain"),
        requirements: SubscriptionRequirements::unrestricted(),
    }
}

fn submission_coordinator(root: &std::path::Path) -> (Arc<CoordLive>, WorkerSessionOffer) {
    let cas = Arc::new(mount_and_reconcile(&root.join("cas")).unwrap());
    let coord = Arc::new(CoordLive::with_cas(cas));
    coord.acquire_boot_authority("q004-fixture").unwrap();
    coord.mark_up();
    let worker = WorkerSessionOffer {
        worker_peer_id: PeerId("fixture-worker".into()),
        boot_generation: WorkerBootGeneration(1),
        incarnation: WorkerIncarnationId(100),
        reenrollment_proof: None,
    };
    let (admission, session) = coord.admit_worker_session(&worker).unwrap();
    assert_eq!(admission, WorkerAdmission::AdmitNewGeneration);
    assert!(session.is_some());
    (coord, worker)
}

/// Kill/reap the owned process on every assertion failure as well as success.
struct SubmissionChild(std::process::Child);

impl SubmissionChild {
    fn wait_until(&mut self, mut ready: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !ready() {
            assert!(
                self.0.try_wait().unwrap().is_none(),
                "submission process exited before readiness"
            );
            assert!(
                std::time::Instant::now() < deadline,
                "submission process readiness deadline"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn release_and_wait(&mut self) {
        use std::io::Write;
        self.0
            .stdin
            .take()
            .unwrap()
            .write_all(b"release\n")
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert!(status.success(), "submission process failed: {status}");
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "submission process exit deadline"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for SubmissionChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn speculative_and_foreground_submissions_share_one_real_process_in_both_orders() {
    for first_kind in [SubscriberKind::Speculative, SubscriberKind::ForegroundAgent] {
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("source");
        std::fs::create_dir(&live).unwrap();
        std::fs::write(live.join("input.txt"), b"sealed input\n").unwrap();
        std::fs::write(live.join("unrelated.txt"), b"first unrelated").unwrap();
        let original = capture_submission_source(&live);
        let (coord, worker) = submission_coordinator(dir.path());
        let first = coord
            .submit_action(
                submission_from_source(Arc::clone(&original)),
                submission_join(1, first_kind),
                now_micros(),
                0,
            )
            .unwrap();
        assert!(first.actor_created);
        let mut dispatch = coord.next_action_dispatch().unwrap().unwrap();
        let backings = dispatch
            .input()
            .materialize_into(&dir.path().join("materialized"))
            .unwrap();
        let backing = &backings["workspace"];
        assert!(!backing.join("unrelated.txt").exists());
        assert_eq!(
            std::fs::read(backing.join("input.txt")).unwrap(),
            b"sealed input\n"
        );
        let attempt = dispatch.begin(&worker, 60_000).unwrap().clone();
        for state in [
            AttemptState::LeaseAccepted,
            AttemptState::AwaitingInputs,
            AttemptState::Materializing,
        ] {
            dispatch.advance(state).unwrap();
        }
        // Change the mutable checkout AFTER capture and materialization. The
        // process must still observe the sealed image's projected bytes.
        std::fs::write(live.join("input.txt"), b"changed live input\n").unwrap();
        let changed_input = submission_from_source(capture_submission_source(&live));
        assert_ne!(changed_input.key(), first.action_key);
        std::fs::write(live.join("input.txt"), b"sealed input\n").unwrap();
        std::fs::write(live.join("unrelated.txt"), b"different unrelated").unwrap();
        let second_source = capture_submission_source(&live);
        assert_ne!(original.closure_digest(), second_source.closure_digest());
        assert_eq!(
            submission_from_source(Arc::clone(&second_source)).key(),
            first.action_key
        );
        std::fs::write(
            live.join("input.txt"),
            b"changed again after both captures\n",
        )
        .unwrap();
        let starts = dir.path().join("process-starts");
        let stdout = dir.path().join("process-output");
        let mut child = SubmissionChild(
            Command::new("/bin/sh")
                .args(["-c", SUBMISSION_COMMAND, "q004"])
                .arg(&starts)
                .current_dir(backing)
                .stdin(Stdio::piped())
                .stdout(std::fs::File::create(&stdout).unwrap())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        dispatch.advance(AttemptState::Running).unwrap();
        let pid = child.0.id().to_string();
        child
            .wait_until(|| std::fs::read_to_string(&starts).is_ok_and(|value| value.trim() == pid));
        let second_kind = if first_kind == SubscriberKind::Speculative {
            SubscriberKind::ForegroundAgent
        } else {
            SubscriberKind::Speculative
        };
        let second = coord
            .submit_action(
                submission_from_source(second_source),
                submission_join(2, second_kind),
                now_micros(),
                0,
            )
            .unwrap();
        assert!(!second.actor_created);
        assert_eq!(second.action_key, first.action_key);
        assert_eq!(second.join, JoinReceipt::JoinedExecution);
        assert!(coord.next_action_dispatch().unwrap().is_none());
        let actor = coord.submitted_actor(&first.action_key).unwrap().unwrap();
        assert!(actor.subscriber(&BuildOperationId(1)).is_some());
        assert!(actor.subscriber(&BuildOperationId(2)).is_some());
        assert_eq!(actor.attempts().count(), 1);
        assert_eq!(actor.attempts().next().unwrap().attempt, attempt.attempt_id);
        assert!(child.0.try_wait().unwrap().is_none());
        child.release_and_wait();
        for state in [
            AttemptState::ProcessExited,
            AttemptState::Draining,
            AttemptState::Finished,
        ] {
            dispatch.advance(state).unwrap();
        }
        dispatch.complete().unwrap();
        assert_eq!(std::fs::read(&stdout).unwrap(), b"sealed input\n");
        assert_eq!(std::fs::read_to_string(&starts).unwrap().lines().count(), 1);
        assert!(coord.next_action_dispatch().unwrap().is_none());
        assert!(
            coord
                .submitted_actor(&first.action_key)
                .unwrap()
                .unwrap()
                .history()
                .is_empty(),
            "raw process output was never committed as a cache result"
        );
        assert!(coord.retire_finished_action(&first.action_key).unwrap());
        assert!(matches!(
            coord.renew_attempt_lease(
                &attempt,
                rabs_protocol::generation::LeaseRenewal {
                    lease: attempt.execution_lease_id,
                    seq: rabs_protocol::generation::LeaseRenewalSeq(1),
                },
                60_000,
            ),
            Err(rabsd::coord::live::AttemptLeaseRefusal::Store(
                rabs_cas::metadata_store::StoreError::GenerationTombstoned
            ))
        ));
        let resubmitted = coord
            .submit_action(
                submission_from_source(Arc::clone(&original)),
                submission_join(4, SubscriberKind::ForegroundAgent),
                now_micros(),
                0,
            )
            .unwrap();
        assert!(resubmitted.actor_created);
        assert_eq!(resubmitted.action_key, first.action_key);
        {
            let mut next = coord.next_action_dispatch().unwrap().unwrap();
            let admitted = next.begin(&worker, 60_000).unwrap();
            assert!(
                admitted.action_generation.per_key_ordinal
                    > attempt.action_generation.per_key_ordinal
            );
            assert!(
                admitted.action_generation.generation_id.0
                    > attempt.action_generation.generation_id.0
            );
            // Admission alone is not another execution. Dropping this unstarted
            // lease conservatively requires reconciliation before any retry.
        }
        let changed = coord
            .submit_action(
                changed_input,
                submission_join(3, SubscriberKind::ForegroundAgent),
                now_micros(),
                0,
            )
            .unwrap();
        assert!(changed.actor_created);
        assert_ne!(changed.action_key, first.action_key);
        let changed_dispatch = coord.next_action_dispatch().unwrap().unwrap();
        assert_eq!(changed_dispatch.input().key(), changed.action_key);
        let changed_backings = changed_dispatch
            .input()
            .materialize_into(&dir.path().join("changed-materialized"))
            .unwrap();
        assert_eq!(
            std::fs::read(changed_backings["workspace"].join("input.txt")).unwrap(),
            b"changed live input\n"
        );
        assert!(!changed_backings["workspace"].join("unrelated.txt").exists());
    }
}

#[test]
fn concurrent_submission_and_dispatch_claims_collapse_at_public_api() {
    let dir = tempfile::tempdir().unwrap();
    let live = dir.path().join("source");
    std::fs::create_dir(&live).unwrap();
    std::fs::write(live.join("input.txt"), b"one source\n").unwrap();
    let source = capture_submission_source(&live);
    let (coord, _) = submission_coordinator(dir.path());
    let barrier = std::sync::Barrier::new(8);
    let edges = [coord.edge_subscriber(), coord.edge_subscriber()];
    let receipts = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|index| {
                let edge = &edges[index as usize % edges.len()];
                let source = &source;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    let input = submission_from_source(Arc::clone(source));
                    edge.submit_action(
                        input,
                        submission_join(
                            index,
                            if index % 2 == 0 {
                                SubscriberKind::Speculative
                            } else {
                                SubscriberKind::ForegroundAgent
                            },
                        ),
                        now_micros(),
                        0,
                    )
                    .unwrap()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(
        receipts
            .iter()
            .filter(|receipt| receipt.actor_created)
            .count(),
        1
    );
    assert!(
        receipts
            .iter()
            .all(|receipt| receipt.action_key == receipts[0].action_key)
    );
    std::thread::scope(|scope| {
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let mut releases = Vec::new();
        let mut handles = Vec::new();
        for _ in 0..8 {
            let coord = &coord;
            let ready_tx = ready_tx.clone();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            releases.push(release_tx);
            handles.push(scope.spawn(move || {
                let claim = coord.next_action_dispatch().unwrap();
                ready_tx.send(claim.is_some()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                drop(claim);
            }));
        }
        let winners = (0..8)
            .filter(|_| ready_rx.recv_timeout(Duration::from_secs(5)).unwrap())
            .count();
        assert_eq!(
            winners, 1,
            "only one caller owns dispatch while all claims are held"
        );
        for release in releases {
            release.send(()).unwrap();
        }
        for handle in handles {
            handle.join().unwrap();
        }
    });
    // All claims were dropped before begin: exactly one queued action survives.
    let claim = coord.next_action_dispatch().unwrap().unwrap();
    assert!(coord.next_action_dispatch().unwrap().is_none());
    assert_eq!(claim.input().key(), receipts[0].action_key);
    let actor = coord
        .submitted_actor(&receipts[0].action_key)
        .unwrap()
        .unwrap();
    assert_eq!(
        actor.attempts().count(),
        0,
        "claims alone never imply execution"
    );
    for operation in 0..8 {
        assert!(actor.subscriber(&BuildOperationId(operation)).is_some());
    }
}

#[test]
fn speculation_browns_out_before_foreground_and_feeds_roi_dashboard() {
    use rabs_scheduler::speculation_brownout::{PressureBand, WorkCategory};
    use rabsd::coord::live::SubmissionRefusal;

    let dir = tempfile::tempdir().unwrap();
    let (coord, worker) = submission_coordinator(dir.path());

    let make_source = |name: &str, contents: &[u8]| {
        let src_dir = dir.path().join(name);
        std::fs::create_dir(&src_dir).unwrap();
        std::fs::write(src_dir.join("input.txt"), contents).unwrap();
        capture_submission_source(&src_dir)
    };

    // 1. Normal pressure: speculative S1 runs a real shell process to completion (saved).
    let s1_source = make_source("s1-src", b"speculative saved\n");
    let s1 = coord
        .submit_action(
            submission_from_source(Arc::clone(&s1_source)),
            submission_join(1, SubscriberKind::Speculative),
            now_micros(),
            0,
        )
        .unwrap();
    let mut s1_dispatch = coord.next_action_dispatch().unwrap().unwrap();
    let s1_backing = &s1_dispatch
        .input()
        .materialize_into(&dir.path().join("s1-mat"))
        .unwrap()["workspace"];
    let _s1_attempt = s1_dispatch.begin(&worker, 60_000).unwrap().clone();
    for state in [
        AttemptState::LeaseAccepted,
        AttemptState::AwaitingInputs,
        AttemptState::Materializing,
    ] {
        s1_dispatch.advance(state).unwrap();
    }
    let s1_starts = dir.path().join("s1-starts");
    let s1_stdout = dir.path().join("s1-stdout");
    let mut s1_child = SubmissionChild(
        Command::new("/bin/sh")
            .args(["-c", SUBMISSION_COMMAND, "q006-s1"])
            .arg(&s1_starts)
            .current_dir(s1_backing)
            .stdin(Stdio::piped())
            .stdout(std::fs::File::create(&s1_stdout).unwrap())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    s1_dispatch.advance(AttemptState::Running).unwrap();
    let s1_pid = s1_child.0.id().to_string();
    s1_child.wait_until(|| std::fs::read_to_string(&s1_starts).is_ok_and(|v| v.trim() == s1_pid));
    std::thread::sleep(Duration::from_millis(25));
    s1_child.release_and_wait();
    for state in [
        AttemptState::ProcessExited,
        AttemptState::Draining,
        AttemptState::Finished,
    ] {
        s1_dispatch.advance(state).unwrap();
    }
    s1_dispatch.complete().unwrap();

    // Start low-value speculative S2 (held running subprocess).
    let s2_source = make_source("s2-src", b"speculative cancelled\n");
    let s2 = coord
        .submit_action(
            submission_from_source(Arc::clone(&s2_source)),
            submission_join(2, SubscriberKind::Speculative),
            now_micros(),
            0,
        )
        .unwrap();
    let mut s2_dispatch = coord.next_action_dispatch().unwrap().unwrap();
    let s2_backing = &s2_dispatch
        .input()
        .materialize_into(&dir.path().join("s2-mat"))
        .unwrap()["workspace"];
    let _s2_attempt = s2_dispatch.begin(&worker, 60_000).unwrap().clone();
    for state in [
        AttemptState::LeaseAccepted,
        AttemptState::AwaitingInputs,
        AttemptState::Materializing,
    ] {
        s2_dispatch.advance(state).unwrap();
    }
    let s2_starts = dir.path().join("s2-starts");
    let s2_stdout = dir.path().join("s2-stdout");
    let mut s2_child = SubmissionChild(
        Command::new("/bin/sh")
            .args(["-c", SUBMISSION_COMMAND, "q006-s2"])
            .arg(&s2_starts)
            .current_dir(s2_backing)
            .stdin(Stdio::piped())
            .stdout(std::fs::File::create(&s2_stdout).unwrap())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    s2_dispatch.advance(AttemptState::Running).unwrap();
    let s2_pid = s2_child.0.id().to_string();
    s2_child.wait_until(|| std::fs::read_to_string(&s2_starts).is_ok_and(|v| v.trim() == s2_pid));

    // 2. Soft pressure: new speculation S3 is refused; running S2 survives; foreground F1 admits.
    assert_eq!(
        coord
            .apply_speculation_pressure_permille(650, 600, 850)
            .unwrap(),
        PressureBand::Soft
    );
    let s3_source = make_source("s3-src", b"speculative shed\n");
    assert_eq!(
        coord
            .submit_action(
                submission_from_source(s3_source),
                submission_join(3, SubscriberKind::Speculative),
                now_micros(),
                0,
            )
            .unwrap_err(),
        SubmissionRefusal::Brownout
    );
    assert!(
        coord
            .submitted_actor(&s2.action_key)
            .unwrap()
            .unwrap()
            .active_generation()
            .is_some(),
        "running speculation survives soft brownout"
    );

    // 3. Hard pressure: low-value running speculation S2 cancels and drains;
    //    foreground F1 admits and runs its real process; cleanup remains unaffected.
    assert_eq!(
        coord
            .apply_speculation_pressure_permille(900, 600, 850)
            .unwrap(),
        PressureBand::Hard
    );
    assert!(
        coord
            .work_category_admitted(WorkCategory::Foreground)
            .unwrap()
    );
    assert!(coord.work_category_admitted(WorkCategory::Cleanup).unwrap());
    assert!(
        coord
            .work_category_admitted(WorkCategory::ObjectIntegrity)
            .unwrap()
    );
    let s2_actor = coord.submitted_actor(&s2.action_key).unwrap().unwrap();
    assert!(s2_actor.active_generation().is_none());
    assert_eq!(
        s2_actor.attempts().next().unwrap().state,
        AttemptState::Draining
    );
    let _ = s2_child.0.kill();
    let _ = s2_child.0.wait();
    drop(s2_dispatch);

    let f1_source = make_source("f1-src", b"foreground unaffected\n");
    let f1 = coord
        .submit_action(
            submission_from_source(f1_source),
            submission_join(4, SubscriberKind::ForegroundAgent),
            now_micros(),
            0,
        )
        .unwrap();
    let mut f1_dispatch = coord.next_action_dispatch().unwrap().unwrap();
    assert_eq!(f1_dispatch.input().key(), f1.action_key);
    let f1_backing = &f1_dispatch
        .input()
        .materialize_into(&dir.path().join("f1-mat"))
        .unwrap()["workspace"];
    let _f1_attempt = f1_dispatch.begin(&worker, 60_000).unwrap().clone();
    for state in [
        AttemptState::LeaseAccepted,
        AttemptState::AwaitingInputs,
        AttemptState::Materializing,
        AttemptState::Running,
        AttemptState::ProcessExited,
        AttemptState::Draining,
        AttemptState::Finished,
    ] {
        f1_dispatch.advance(state).unwrap();
    }
    assert_eq!(
        std::fs::read(f1_backing.join("input.txt")).unwrap(),
        b"foreground unaffected\n"
    );
    f1_dispatch.complete().unwrap();

    // Cleanup succeeds under Hard pressure.
    assert!(coord.retire_finished_action(&s1.action_key).unwrap());
    assert!(coord.retire_finished_action(&f1.action_key).unwrap());

    // Q009 ROI dashboard fed by real speculation runs.
    let roi = coord.speculation_roi_panel().unwrap();
    assert_eq!(roi.saved, 1);
    assert_eq!(roi.cancelled, 1);
    assert_eq!(roi.wasted, 1);
    assert_eq!(roi.admissions_refused, 1);
    assert!(roi.saved_foreground_latency_ms >= 1);
    assert!(roi.wasted_execution_cost_ms >= 1);
    assert_eq!(
        roi.wasted_transfer_cost_bytes,
        b"speculative cancelled\n".len() as u64
    );
    assert_eq!(
        roi.wasted_storage_cost_bytes,
        b"speculative cancelled\n".len() as u64
    );

    // Q010: Default-on speculation ships DefaultOff and writes durable decision receipts.
    use rabs_cas::metadata_store::SqlValue;
    use rabs_protocol::dashboards::SpeculationDefaultOnPosture;
    use rabsd::coord::live::SPECULATION_DEFAULT_ON_RECEIPT_KIND;

    coord
        .set_speculation_pressure(PressureBand::Normal)
        .unwrap();
    assert_eq!(
        coord.speculation_default_on_posture().unwrap(),
        SpeculationDefaultOnPosture::DefaultOff
    );
    let s4_source = make_source("s4-src", b"default-on gated candidate\n");
    assert!(
        coord
            .submit_default_on_speculation(
                submission_from_source(Arc::clone(&s4_source)),
                submission_join(40, SubscriberKind::Speculative),
                now_micros(),
                0,
            )
            .is_err()
    );

    let gated_off = coord.evaluate_speculation_default_on_gate().unwrap();
    assert_eq!(gated_off.posture, SpeculationDefaultOnPosture::DefaultOff);
    assert!(!gated_off.permits_default_on());

    for ms in [350_u64, 480, 620] {
        coord.record_foreground_latency_sample(false, ms).unwrap();
    }
    for ms in [110_u64, 150, 210] {
        coord.record_foreground_latency_sample(true, ms).unwrap();
    }
    let authorized = coord.evaluate_speculation_default_on_gate().unwrap();
    assert_eq!(authorized.posture, SpeculationDefaultOnPosture::DefaultOn);
    assert!(authorized.permits_default_on());

    let admitted_default_on = coord
        .submit_default_on_speculation(
            submission_from_source(s4_source),
            submission_join(40, SubscriberKind::Speculative),
            now_micros(),
            0,
        )
        .unwrap();
    assert!(admitted_default_on.actor_created);

    let receipt_rows = open_store(dir.path())
        .query(
            "SELECT decision, reason FROM decision_receipts WHERE kind = ?1 ORDER BY seq ASC",
            &[SqlValue::Text(
                SPECULATION_DEFAULT_ON_RECEIPT_KIND.to_owned(),
            )],
        )
        .unwrap();
    assert_eq!(receipt_rows.len(), 2);
    assert_eq!(
        receipt_rows[0][0],
        SqlValue::Text("default-off-gated".to_owned())
    );
    assert_eq!(
        receipt_rows[1][0],
        SqlValue::Text("default-on-authorized".to_owned())
    );
}

/// Run the real binary over `state_dir` for a short bounded life.
fn boot_binary(state_dir: &std::path::Path, ms: &str) -> std::process::Output {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    Command::new(env!("CARGO_BIN_EXE_rabsd"))
        .args(["--run-for-ms", ms])
        .env("RABS_SOCKET_PATH", state_dir.join("rabsd.sock"))
        .env("RABS_BOOT_MARKER", state_dir.join("rabsd.boot"))
        .env("RABS_STATE_DIR", state_dir)
        .env("RABS_CONFIG", "/nonexistent-rabs-config")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run rabsd")
}

/// Now, in microseconds since the Unix epoch. The commit writes the
/// H040 serving record at its column defaults (clock epoch 0), so the
/// gate is always asked at epoch 0 in these tests.
fn now_micros() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_micros(),
    )
    .expect("micros fit i64")
}

/// The value of a `"field":N` or `"field":"text"` pair in a JSON line.
fn json_field<'a>(line: &'a str, field: &str) -> Option<&'a str> {
    let start = line.find(&format!("\"{field}\":"))? + field.len() + 3;
    let rest = &line[start..];
    let rest = rest.strip_prefix('"').unwrap_or(rest);
    let end = rest.find(['"', ',', '}'])?;
    Some(&rest[..end])
}

/// Open the daemon's on-disk metadata store directly (only ever while no
/// daemon is running over it).
fn open_store(state_dir: &std::path::Path) -> SqlMetadataStore<RusqliteEngine> {
    let engine = RusqliteEngine::open(&state_dir.join("cas").join("meta.sqlite")).expect("engine");
    let mut store = SqlMetadataStore::open(engine).expect("store");
    // This process wrote none of these rows: declare the domains it reads
    // (R121 — an undeclared domain is a fail-closed read, not a re-type).
    store.intern_domain(AUTHORITY_DIGEST_DOMAIN);
    store.intern_domain("rabs.action-key.sha256.v1");
    store
}

fn short_socket_tempdir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir_in("/tmp").expect("create /tmp socket tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700 socket tempdir");
    dir
}

#[test]
fn daemon_binary_acquires_and_advances_coordinator_authority() {
    let dir = short_socket_tempdir();

    let first = boot_binary(dir.path(), "1200");
    let stdout = String::from_utf8_lossy(&first.stdout);
    assert!(
        first.status.success(),
        "rabsd did not exit clean:\nSTDOUT:{stdout}\nSTDERR:{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let line = stdout
        .lines()
        .find(|l| l.contains("\"kind\":\"coord-authority-acquired\""))
        .unwrap_or_else(|| panic!("no authority acquisition line:\n{stdout}"));
    assert_eq!(json_field(line, "term"), Some("1"), "{line}");
    let first_digest = json_field(line, "digest").expect("digest").to_owned();

    // The row is durable: it is in the store the daemon left behind.
    {
        let mut store = open_store(dir.path());
        let row = store
            .active_authority()
            .expect("active authority")
            .expect("an authority must be held after boot");
        assert_eq!(digest_key(&row.digest), first_digest);
        assert_eq!(row.term, 1);
    }

    // Next boot supersedes the dead incarnation at term + 1 — exactly one
    // authority is ever active.
    let second = boot_binary(dir.path(), "1200");
    let stdout = String::from_utf8_lossy(&second.stdout);
    assert!(second.status.success(), "second boot failed: {stdout}");
    let line = stdout
        .lines()
        .find(|l| l.contains("\"kind\":\"coord-authority-acquired\""))
        .unwrap_or_else(|| panic!("no authority acquisition line on reboot:\n{stdout}"));
    assert_eq!(json_field(line, "term"), Some("2"), "{line}");
    assert_ne!(
        json_field(line, "digest"),
        Some(first_digest.as_str()),
        "a reboot must mint a fresh incarnation, not reuse the dead one"
    );
    {
        let mut store = open_store(dir.path());
        // `active_authority` itself refuses more than one active row.
        let row = store.active_authority().expect("one active").expect("held");
        assert_eq!(row.term, 2);
    }
}

/// What the coord region observed while the daemon was up.
#[derive(Default)]
struct LiveOutcomes {
    commit: Option<Result<PublicationOutcome, String>>,
    divergence: Option<Result<PublicationOutcome, String>>,
}

#[test]
fn coordinator_commits_then_quarantines_divergence_under_running_daemon() {
    let dir = short_socket_tempdir();
    let state_dir = dir.path().to_path_buf();
    let cas_root = state_dir.join("cas");

    // Production mount, production coordinator, production runtime: the
    // only thing this test supplies is the offer a worker would send.
    let cas = Arc::new(mount_and_reconcile(&cas_root).expect("mount"));
    let coord = Arc::new(CoordLive::with_cas(Arc::clone(&cas)));
    let outcomes: Arc<Mutex<LiveOutcomes>> = Arc::default();

    let coord_for_region = Arc::clone(&coord);
    let cas_for_region = Arc::clone(&cas);
    let outcomes_for_region = Arc::clone(&outcomes);
    let coord_work: SubsystemWork = Box::new(move |_cx, mut shutdown| {
        Box::pin(async move {
            // The two production boot steps `coord::live::coord_work`
            // performs; the daemon is fully up from here.
            coord_for_region.mark_up();
            let authority = coord_for_region
                .acquire_boot_authority(&cluster_id())
                .map_err(|e| format!("authority: {e}"))?;

            // A worker's world: the action entry, generation, attempt and
            // lease under THIS coordinator's authority, both manifests'
            // real bytes in the blob store (the coordinator reads the
            // committed one back to classify the second offer), and both
            // closures durably located — an offer whose bytes are not
            // durable is refused before any transaction opens.
            let (first, first_bytes) = offer_with_manifest_bytes(&authority);
            let (second, second_bytes) = divergent_offer_with_manifest_bytes(&authority);
            {
                let mut store = cas_for_region.store().lock().expect("store lock");
                install_admission_world(&mut *store, &authority);
            }
            store_manifest_object(&cas_for_region, &first, &first_bytes);
            store_manifest_object(&cas_for_region, &second, &second_bytes);

            let commit = coord_for_region
                .commit_offer(&first, &sample_expected_descriptor())
                .map_err(|e| e.to_string());
            let divergence = coord_for_region
                .commit_offer(&second, &sample_expected_descriptor())
                .map_err(|e| e.to_string());
            {
                let mut recorded = outcomes_for_region.lock().expect("outcomes lock");
                recorded.commit = Some(commit);
                recorded.divergence = Some(divergence);
            }

            shutdown.wait().await;
            coord_for_region.mark_down();
            Ok(())
        })
    });

    let receipt = run_daemon(DaemonRunOptions {
        run_for: Some(Duration::from_millis(1500)),
        boot_marker: Some(state_dir.join("rabsd.boot")),
        edge_work: Some(rabsd::edge::server::edge_work(
            rabsd::edge::server::EdgeServerConfig {
                socket_path: state_dir.join("rabsd.sock"),
                state_dir: state_dir.clone(),
                coord: coord.edge_subscriber(),
                prepared_operations: None,
                live_dependency: None,
                ci_prewarm: None,
            },
        )),
        coord_work: Some(coord_work),
        janitor_work: Some(rabsd::janitor::store::janitor_work_holding(Ok(Arc::clone(
            &cas,
        )))),
        ..DaemonRunOptions::default()
    })
    .expect("daemon run");
    assert!(
        receipt.clean(),
        "regions must retire clean: {}",
        receipt.to_json_line()
    );

    let outcomes = outcomes.lock().expect("outcomes");
    // 1. The first offer really committed.
    let commit = outcomes
        .commit
        .as_ref()
        .expect("commit ran")
        .as_ref()
        .unwrap_or_else(|e| panic!("first offer must commit, refused: {e}"));
    let PublicationOutcome::Committed(record) = commit else {
        panic!("expected a commit, got {commit:?}");
    };
    let first_manifest_key = digest_key(&record.canonical_result_manifest_id.0);

    // 2. The same-key, different-result offer was quarantined, not
    //    committed and not silently dropped.
    let divergence = outcomes
        .divergence
        .as_ref()
        .expect("second offer ran")
        .as_ref()
        .unwrap_or_else(|e| panic!("divergent offer must be quarantined, refused: {e}"));
    let PublicationOutcome::Quarantined(quarantine) = divergence else {
        panic!("expected a quarantine, got {divergence:?}");
    };
    assert_eq!(quarantine.class, DivergenceClass::SemanticDivergence);

    // 3. Everything the two calls claim is in the daemon's durable store.
    let mut store = open_store(&state_dir);
    let action_key = sample_action_key();
    assert_eq!(
        store
            .published_manifest_key(&action_key)
            .expect("published key"),
        Some(first_manifest_key),
        "the committed pointer must still name the FIRST manifest"
    );
    let incidents = store
        .list_divergence_incidents(&digest_key(&action_key))
        .expect("incidents");
    assert_eq!(incidents.len(), 1, "one appended incident: {incidents:?}");
    assert_eq!(incidents[0].seq, quarantine.incident_seq);
    let candidate_pin = store
        .pin_row(quarantine.candidate_pin_id)
        .expect("pin row")
        .expect("the losing candidate must be pinned so GC cannot eat it");
    assert_eq!(candidate_pin.class, DIVERGENCE_EVIDENCE_PIN_CLASS);
    assert!(!candidate_pin.released);

    // 4. Serving is off. (The commit writes the H040 record at its column
    //    defaults — clock epoch 0 — so the gate is asked at that epoch.)
    let now = now_micros();
    match serving_gate(&mut store, &digest_key(&action_key), now, 0).expect("gate") {
        ServeDecision::NotServable { disposition } => assert_eq!(disposition, "quarantined"),
        other => panic!("a quarantined action must not serve, gate said {other:?}"),
    }
}

/// Put the manifest's canonical bytes into the REAL blob store, so the
/// coordinator can read the committed manifest back the way production
/// will: object bytes on disk, location row in the store.
fn store_manifest_object(cas: &LiveCas, offer: &OfferPreparedActionResult, bytes: &[u8]) {
    let mut store = cas.store().lock().expect("store lock");
    let mut reader = bytes;
    let outcome = put_if_absent(
        cas.layout(),
        &mut *store,
        &offer.manifest_id.0,
        &mut reader,
        PutLimits::default(),
        DurabilityPolicy::FULL,
    )
    .expect("put manifest bytes");
    assert!(
        matches!(
            outcome,
            PutOutcome::Stored { .. } | PutOutcome::IdempotentDuplicate { .. }
        ),
        "manifest bytes must land in the store: {outcome:?}"
    );
    install_offer_closure(&mut *store, offer);
}

#[test]
fn divergence_is_classified_from_cas_bytes_after_a_restart() {
    // The point of bd-h8sp5: A018 classification needs the COMMITTED
    // manifest, and a restarted coordinator remembers nothing. Reading
    // it back out of its CAS bytes is what keeps a same-key,
    // different-result offer a QUARANTINE instead of degrading into a
    // CommittedManifestUnavailable refusal.
    let dir = tempfile::tempdir().unwrap();
    let cas_root = dir.path().join("cas");

    // Incarnation 1: commit the first result.
    {
        let cas = Arc::new(mount_and_reconcile(&cas_root).expect("mount"));
        let coord = CoordLive::with_cas(Arc::clone(&cas));
        let authority = coord
            .acquire_boot_authority(&cluster_id())
            .expect("authority");
        let (offer, bytes) = offer_with_manifest_bytes(&authority);
        {
            let mut store = cas.store().lock().expect("store lock");
            install_admission_world(&mut *store, &authority);
        }
        store_manifest_object(&cas, &offer, &bytes);
        let outcome = coord
            .commit_offer(&offer, &sample_expected_descriptor())
            .expect("commit");
        assert!(
            matches!(outcome, PublicationOutcome::Committed(_)),
            "expected a commit, got {outcome:?}"
        );
    }

    // Incarnation 2: a brand-new process-level coordinator over the same
    // on-disk store — no memory of incarnation 1 whatsoever. G020/R120:
    // its boot CLOSED incarnation 1's generations, so the divergent
    // candidate reissues in a FRESH generation bound to the new authority
    // (ids above the never-reuse high-water mark; the old attempt id is
    // burned) — prior-authority execution may contribute verified blobs
    // but can never publish under the new term.
    let cas = Arc::new(mount_and_reconcile(&cas_root).expect("re-mount"));
    let coord = CoordLive::with_cas(Arc::clone(&cas));
    let authority = coord
        .acquire_boot_authority(&cluster_id())
        .expect("authority");
    assert_eq!(authority.term, 2, "the reboot must advance the term");
    assert_eq!(
        coord.closed_prior_generations(),
        1,
        "boot must close the single generation the prior term left active"
    );

    let reissue_ids = rabs_cas::test_support::FixtureAttemptIds {
        generation: 12,
        attempt: 21,
        lease: 31,
    };
    {
        let mut store = cas.store().lock().expect("store lock");
        install_admission_world_with_ids(&mut *store, &authority, reissue_ids);
    }
    let (divergent, bytes) = divergent_offer_with_manifest_bytes_with_ids(&authority, reissue_ids);
    store_manifest_object(&cas, &divergent, &bytes);
    let outcome = coord
        .commit_offer(&divergent, &sample_expected_descriptor())
        .expect("the divergent offer must be admitted and classified");
    let PublicationOutcome::Quarantined(quarantine) = outcome else {
        panic!("expected a quarantine across the restart, got {outcome:?}");
    };
    assert_eq!(quarantine.class, DivergenceClass::SemanticDivergence);

    // And the committed manifest really was reloaded from bytes, not
    // guessed: it decodes to a manifest whose semantic digest is the one
    // the incident says the candidate diverged from.
    let committed_key = {
        let mut store = cas.store().lock().expect("store lock");
        store
            .published_manifest_key(&sample_action_key())
            .expect("published key")
            .expect("a committed pointer")
    };
    let reloaded = {
        let mut store = cas.store().lock().expect("store lock");
        load_manifest(&mut *store, &committed_key).expect("manifest reloads from its CAS bytes")
    };
    assert_ne!(
        reloaded.semantic_result_digest, divergent.manifest.semantic_result_digest,
        "the two candidates must genuinely differ semantically"
    );
    assert_eq!(
        digest_key(&reloaded.action_key),
        digest_key(&sample_action_key())
    );
}

#[test]
fn committed_state_survives_a_kill_dash_nine_and_reboot() {
    let dir = short_socket_tempdir();
    let state_dir = dir.path().to_path_buf();
    let cas_root = state_dir.join("cas");

    // Commit through the live coordinator, exactly as the test above.
    let committed_key = {
        let cas = Arc::new(mount_and_reconcile(&cas_root).expect("mount"));
        let coord = CoordLive::with_cas(Arc::clone(&cas));
        let authority = coord
            .acquire_boot_authority(&cluster_id())
            .expect("authority");
        let offer = offer_under(&authority);
        {
            let mut store = cas.store().lock().expect("store lock");
            install_admission_world(&mut *store, &authority);
            install_offer_closure(&mut *store, &offer);
        }
        let outcome = coord
            .commit_offer(&offer, &sample_expected_descriptor())
            .expect("commit");
        let PublicationOutcome::Committed(record) = outcome else {
            panic!("expected a commit, got {outcome:?}");
        };
        digest_key(&record.canonical_result_manifest_id.0)
    };

    // A daemon dies hard over that store: SIGKILL, no shutdown, no
    // receipt, boot marker left behind.
    let mut child = Command::new(env!("CARGO_BIN_EXE_rabsd"))
        .args(["--run-for-ms", "30000"])
        .env("RABS_SOCKET_PATH", state_dir.join("rabsd.sock"))
        .env("RABS_BOOT_MARKER", state_dir.join("rabsd.boot"))
        .env("RABS_STATE_DIR", &state_dir)
        .env("RABS_CONFIG", "/nonexistent-rabs-config")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rabsd");
    // Let it get through boot (mount + reconcile + authority) before the
    // kill, so the reboot really is recovering from a live incarnation.
    // Wait for the marker the daemon writes as its first boot act (with a
    // bounded poll — a cold binary on a slow volume can take a moment).
    let marker = state_dir.join("rabsd.boot");
    for _ in 0..100 {
        if marker.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // Let the rest of boot (mount + reconcile + authority) land too.
    std::thread::sleep(Duration::from_millis(300));
    child.kill().expect("kill rabsd");
    let killed = child.wait_with_output().expect("reap rabsd");
    assert!(
        !killed.status.success(),
        "the daemon was supposed to die by signal"
    );
    assert!(
        state_dir.join("rabsd.boot").exists(),
        "a killed daemon must leave its boot marker behind:\nSTDOUT:{}\nSTDERR:{}",
        String::from_utf8_lossy(&killed.stdout),
        String::from_utf8_lossy(&killed.stderr)
    );

    // Reboot: reconcile must come back clean and see the prior death.
    let out = boot_binary(&state_dir, "1200");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "reboot after SIGKILL failed:\nSTDOUT:{stdout}\nSTDERR:{stderr}"
    );
    assert!(
        stdout.contains("\"serving_refused\":false"),
        "reconcile must not refuse serving after a clean-store kill: {stdout}"
    );
    assert!(
        stderr.contains("\"kind\":\"rabsd-recovery\""),
        "the boot marker must report the unclean prior incarnation: {stderr}"
    );

    // The commit is still there, still pinned, still servable.
    let mut store = open_store(&state_dir);
    let action_key = sample_action_key();
    assert_eq!(
        store
            .published_manifest_key(&action_key)
            .expect("published key"),
        Some(committed_key),
        "the committed pointer must survive SIGKILL + reboot"
    );
    let pin_hex = store
        .list_publications()
        .expect("publications")
        .into_iter()
        .find(|(key, _)| *key == digest_key(&action_key))
        .expect("the publication row")
        .1;
    assert_eq!(
        store.pin_released_by_hex(&pin_hex).expect("pin"),
        Some(false),
        "the publication reachability pin must survive and stay held"
    );
    let now = now_micros();
    assert_eq!(
        serving_gate(&mut store, &digest_key(&action_key), now, 0).expect("gate"),
        ServeDecision::Servable,
        "an undisputed commit must still serve after the crash"
    );
}

#[test]
fn a_committed_action_serves_its_real_bytes_into_a_worktree() {
    // The first path in RABS by which a cache hit becomes files on disk
    // (bd-iy2e0): gate -> reload the committed manifest from CAS bytes
    // -> materialize its outputs into a live worktree.
    let dir = test_util::private_tempdir();
    let cas = Arc::new(mount_and_reconcile(&dir.path().join("cas")).expect("mount"));
    let coord = CoordLive::with_cas(Arc::clone(&cas));
    let authority = coord
        .acquire_boot_authority(&cluster_id())
        .expect("authority");

    // The artifact a worker produced, really in the byte store.
    let artifact =
        test_util::closed_rlib_fixture(&b"the compiled rlib bytes a worker uploaded".repeat(64));
    let object = {
        let mut store = cas.store().lock().expect("store lock");
        let declared = digest_set(&artifact, DigestRequest::default(), None)
            .expect("digest")
            .atp_content_id;
        let mut reader: &[u8] = &artifact;
        put_if_absent(
            cas.layout(),
            &mut *store,
            &declared,
            &mut reader,
            PutLimits::default(),
            DurabilityPolicy::FULL,
        )
        .expect("put artifact");
        test_util::record_rlib_fixture_closure(&mut *store, &declared, &artifact);
        ObjectId(declared)
    };

    let (offer, manifest_bytes) = offer_serving_object(&authority, &object);
    {
        let mut store = cas.store().lock().expect("store lock");
        install_admission_world(&mut *store, &authority);
    }
    store_manifest_object(&cas, &offer, &manifest_bytes);
    let outcome = coord
        .commit_offer(&offer, &sample_expected_descriptor())
        .expect("commit");
    assert!(
        matches!(outcome, PublicationOutcome::Committed(_)),
        "expected a commit, got {outcome:?}"
    );

    // Serve it into a worktree that does not exist yet.
    let worktree = dir.path().join("worktree");
    let now = now_micros();
    let served = coord
        .serve_action(
            &sample_action_key(),
            &worktree,
            // The interlock: this caller states exactly what its own
            // work would have produced, and the commit must match.
            &ExpectedOutputs::Exactly(BTreeSet::from(["out/lib.rlib".to_owned()])),
            now,
            0,
        )
        .expect("serve");
    let ServeOutcome::Served { files } = served else {
        panic!("expected a served hit, got {served:?}");
    };
    assert_eq!(files, vec![worktree.join("out").join("lib.rlib")]);
    assert_eq!(
        std::fs::read(&files[0]).expect("read served artifact"),
        artifact,
        "the served file must be the committed bytes"
    );

    // A quarantine switches serving off: same action, now refused.
    let (divergent, divergent_bytes) = divergent_offer_with_manifest_bytes(&authority);
    store_manifest_object(&cas, &divergent, &divergent_bytes);
    let outcome = coord
        .commit_offer(&divergent, &sample_expected_descriptor())
        .expect("classified");
    assert!(
        matches!(outcome, PublicationOutcome::Quarantined(_)),
        "expected a quarantine, got {outcome:?}"
    );
    let after = coord
        .serve_action(
            &sample_action_key(),
            &dir.path().join("worktree2"),
            &ExpectedOutputs::WhateverWasCommitted,
            now,
            0,
        )
        .expect("serve after quarantine");
    match after {
        ServeOutcome::NotServable(ServeDecision::NotServable { disposition }) => {
            assert_eq!(disposition, "quarantined");
        }
        other => panic!("a quarantined action must not serve, got {other:?}"),
    }
    assert!(
        !dir.path().join("worktree2").exists(),
        "a refused serve must write nothing"
    );
}

#[test]
fn the_release_gate_governs_serving_promotion_for_the_whole_build() {
    // T011's acceptance: the stock-differential corpus gate is wired to
    // serving promotion. This drives the REAL gate — a corpus replays,
    // `evaluate_release_gate` authorizes, the authorization is minted
    // into a durable verdict, the store keeps it, and `serve_action`
    // consults it — so what is proven is the whole chain, not the shape
    // of a hand-built row.
    //
    // The build-level question is asked BEFORE the per-action one, so a
    // binary the corpus never cleared cannot serve even an action whose
    // own serving record is perfect. Every case below uses exactly such
    // an action: committed, unquarantined, live.
    use rabs_protocol::release_authorization::{
        ReleaseAuthorization, ReleaseAuthorizationMode, ReleaseVerdict,
    };
    use rabs_protocol::serving::ServingValidity;
    use rabs_replay::ReplayCommand;
    use rabs_replay::release_gate::{ReleasePolicy, evaluate_release_gate};
    use rabs_replay::shadow_pipeline::{
        CachedObservation, ServingDecision, ShadowServingBackend, run_shadow_pipeline,
    };

    const BUILD: &str = "rabsd-build-under-test";

    let dir = tempfile::tempdir().unwrap();
    let cas = Arc::new(mount_and_reconcile(&dir.path().join("cas")).expect("mount"));

    // One committed, servable action to ask about.
    let bootstrap = CoordLive::with_cas(Arc::clone(&cas));
    let authority = bootstrap
        .acquire_boot_authority(&cluster_id())
        .expect("authority");
    let artifact =
        test_util::closed_rlib_fixture(&b"the compiled rlib bytes a worker uploaded".repeat(64));
    let object = {
        let mut store = cas.store().lock().expect("store lock");
        let declared = digest_set(&artifact, DigestRequest::default(), None)
            .expect("digest")
            .atp_content_id;
        let mut reader: &[u8] = &artifact;
        put_if_absent(
            cas.layout(),
            &mut *store,
            &declared,
            &mut reader,
            PutLimits::default(),
            DurabilityPolicy::FULL,
        )
        .expect("put artifact");
        test_util::record_rlib_fixture_closure(&mut *store, &declared, &artifact);
        ObjectId(declared)
    };
    let (offer, manifest_bytes) = offer_serving_object(&authority, &object);
    {
        let mut store = cas.store().lock().expect("store lock");
        install_admission_world(&mut *store, &authority);
    }
    store_manifest_object(&cas, &offer, &manifest_bytes);
    assert!(
        matches!(
            bootstrap
                .commit_offer(&offer, &sample_expected_descriptor())
                .expect("commit"),
            PublicationOutcome::Committed(_)
        ),
        "the fixture action must really be committed"
    );
    let now = now_micros();
    let expected = || ExpectedOutputs::Exactly(BTreeSet::from(["out/lib.rlib".to_owned()]));

    // A coordinator that declares no build identity and no mode is the
    // DEFAULT one. It must serve: wiring the gate in cannot by itself
    // stop a healthy deployment, which is the whole reason the default
    // is advisory rather than fail-closed.
    let mut worktree = 0;
    let mut next_worktree = || {
        worktree += 1;
        dir.path().join(format!("worktree{worktree}"))
    };
    let default_coord = CoordLive::with_cas(Arc::clone(&cas));
    let target = next_worktree();
    assert!(
        matches!(
            default_coord
                .serve_action(&sample_action_key(), &target, &expected(), now, 0)
                .expect("serve"),
            ServeOutcome::Served { .. }
        ),
        "the default (advisory, no verdict) deployment must keep serving"
    );

    // Same store, same impeccable action, but now the deployment has
    // asked for enforcement. With no verdict recorded, nothing serves.
    let required = CoordLive::with_cas(Arc::clone(&cas))
        .with_release_authorization(BUILD, ReleaseAuthorizationMode::Required);
    let target = next_worktree();
    match required
        .serve_action(&sample_action_key(), &target, &expected(), now, 0)
        .expect("serve")
    {
        ServeOutcome::ReleaseUnauthorized { standing } => {
            assert_eq!(standing, ReleaseAuthorization::Absent);
        }
        other => panic!("an unproven build must not serve, got {other:?}"),
    }
    assert!(
        !target.exists(),
        "a build-level refusal must not write a single byte"
    );

    // Run the REAL gate over a real corpus and mint its authorization.
    //
    // The replay paths genuinely `sh -c` every record — that is what
    // makes a differential run evidence rather than a simulation — so
    // the corpus is deliberately trivial shell, not real compiles. The
    // gate cannot tell the difference, which is the point: it is
    // counting agreement between two execution paths.
    struct NeverCached;
    impl ShadowServingBackend for NeverCached {
        fn decide(&mut self, _invocation: &ReplayCommand) -> ServingDecision {
            // Every record executes privately, so nothing in this run is
            // a SERVED divergence. A served divergence is unexplainable
            // by policy and would refuse outright; keeping the corpus
            // clean is what lets the authorized path be exercised.
            ServingDecision::ExecutePrivately
        }
        fn served_observation(&mut self, _invocation: &ReplayCommand) -> Option<CachedObservation> {
            None
        }
    }
    let corpus: Vec<String> = ["true", "echo alpha", "echo beta"]
        .iter()
        .map(|command| {
            serde_json::json!({
                "schema": "rabs.invocation-record",
                "schema_version": 1,
                "tool": "CargoWholeCommand",
                "argv_correlation": rabs_protocol::redaction::correlation_hash(
                    format!("{command}\0").as_bytes()
                ),
                "argv_redacted": [command],
                "cwd_redacted": std::env::temp_dir().to_string_lossy(),
                "outcome_kind": "exited",
                "outcome_value": 0,
                "duration_ms": 1_u64,
            })
            .to_string()
        })
        .collect();
    let lines: Vec<&str> = corpus.iter().map(String::as_str).collect();
    let report = run_shadow_pipeline(&lines, &mut NeverCached);
    let authorized = evaluate_release_gate(
        &report,
        &ReleasePolicy {
            explained: BTreeSet::new(),
            minimum_replayed: 3,
            maximum_skipped_basis_points: 0,
        },
    )
    .expect("a clean corpus must authorize");
    let live_window = ServingValidity {
        evaluated_at_unix_micros: now,
        maximum_age_micros: Some(3_600_000_000),
        clock_uncertainty_micros: 0,
        coordinator_clock_epoch: 0,
    };
    let verdict = authorized.into_verdict(BUILD, "corpus-under-test", live_window);

    // A verdict for ANOTHER build does not authorize this one. The
    // stale-proof-outliving-its-binary case, and the one this gate
    // would be worthless without.
    {
        let mut other = verdict.clone();
        other.build = "some-other-build".to_owned();
        let mut store = cas.store().lock().expect("store lock");
        store.record_release_verdict(&other).expect("record");
    }
    let target = next_worktree();
    match required
        .serve_action(&sample_action_key(), &target, &expected(), now, 0)
        .expect("serve")
    {
        // Keyed by build, so the running build simply has no verdict.
        ServeOutcome::ReleaseUnauthorized { standing } => {
            assert_eq!(standing, ReleaseAuthorization::Absent);
        }
        other => panic!("another build's verdict must not authorize this one, got {other:?}"),
    }
    assert!(!target.exists());

    // A verdict that claims no replayed records cannot authorize,
    // however it reached the table — the consulting side re-checks the
    // gate's own empty-run refusal rather than trusting the row.
    {
        let mut empty = verdict.clone();
        empty.replayed = 0;
        let mut store = cas.store().lock().expect("store lock");
        store.record_release_verdict(&empty).expect("record");
    }
    let target = next_worktree();
    match required
        .serve_action(&sample_action_key(), &target, &expected(), now, 0)
        .expect("serve")
    {
        ServeOutcome::ReleaseUnauthorized { standing } => {
            assert_eq!(standing, ReleaseAuthorization::NoEvidence);
        }
        other => panic!("an evidence-free verdict must not authorize, got {other:?}"),
    }
    assert!(!target.exists());

    // The real, live, matching verdict: NOW it serves, under the
    // strictest mode, and delivers the committed bytes.
    {
        let mut store = cas.store().lock().expect("store lock");
        store.record_release_verdict(&verdict).expect("record");
    }
    let target = next_worktree();
    let served = required
        .serve_action(&sample_action_key(), &target, &expected(), now, 0)
        .expect("serve");
    let ServeOutcome::Served { files } = served else {
        panic!("a release-authorized build must serve, got {served:?}");
    };
    assert_eq!(files, vec![target.join("out").join("lib.rlib")]);
    assert_eq!(
        std::fs::read(&files[0]).expect("read served artifact"),
        artifact,
        "the served file must still be the committed bytes"
    );

    // And the SAME verdict stops authorizing once its window elapses —
    // proof that expiry reaches the serving path rather than only the
    // pure predicate.
    let target = next_worktree();
    let later = now + 7_200_000_000;
    match required
        .serve_action(&sample_action_key(), &target, &expected(), later, 0)
        .expect("serve")
    {
        ServeOutcome::ReleaseUnauthorized { standing } => {
            assert_eq!(standing, ReleaseAuthorization::Expired);
        }
        other => panic!("an expired verdict must stop authorizing, got {other:?}"),
    }
    assert!(!target.exists());

    // Meanwhile the advisory deployment served throughout, including
    // right now, against the very verdict state that refuses above.
    // This is what "advisory" has to mean, and it is what makes the
    // default safe to ship ahead of the enforcement.
    let target = next_worktree();
    assert!(
        matches!(
            default_coord
                .serve_action(&sample_action_key(), &target, &expected(), later, 0)
                .expect("serve"),
            ServeOutcome::Served { .. }
        ),
        "advisory must never refuse on release grounds"
    );

    // bd-dockb: CoordLive derives default_build_identity() automatically, so
    // `with_release_mode(Required)` matches a verdict recorded for the binary's
    // own derived identity without a hand-supplied build string.
    let derived_required =
        CoordLive::with_cas(Arc::clone(&cas)).with_release_mode(ReleaseAuthorizationMode::Required);
    assert_eq!(
        derived_required.build_identity(),
        rabs_protocol::release_authorization::default_build_identity()
    );
    let derived_verdict = ReleaseVerdict {
        build: rabs_protocol::release_authorization::default_build_identity(),
        ..verdict.clone()
    };
    {
        let mut store = cas.store().lock().expect("store lock");
        store
            .record_release_verdict(&derived_verdict)
            .expect("record derived verdict");
    }
    let target = next_worktree();
    assert!(
        matches!(
            derived_required
                .serve_action(&sample_action_key(), &target, &expected(), now, 0)
                .expect("serve with derived build identity"),
            ServeOutcome::Served { .. }
        ),
        "derived build identity must authorize Required mode when recorded"
    );

    // Unused-variable guard: the verdict type is the crossing point
    // between the harness and the coordinator, so name it once more.
    let _: ReleaseVerdict = verdict;
}

#[test]
fn a_hit_whose_outputs_differ_from_the_callers_work_is_refused() {
    // THE interlock (bd-6uuiq). A caller about to skip work states what
    // that work would produce. If the committed result produces anything
    // else, serving it would hand back a build missing files it was
    // promised — so it is not a hit, and not a single byte is written.
    let dir = tempfile::tempdir().unwrap();
    let cas = Arc::new(mount_and_reconcile(&dir.path().join("cas")).expect("mount"));
    let coord = CoordLive::with_cas(Arc::clone(&cas));
    let authority = coord
        .acquire_boot_authority(&cluster_id())
        .expect("authority");

    let artifact = test_util::closed_rlib_fixture(b"a committed rlib");
    let object = {
        let mut store = cas.store().lock().expect("store lock");
        let declared = digest_set(&artifact, DigestRequest::default(), None)
            .expect("digest")
            .atp_content_id;
        let mut reader: &[u8] = &artifact;
        put_if_absent(
            cas.layout(),
            &mut *store,
            &declared,
            &mut reader,
            PutLimits::default(),
            DurabilityPolicy::FULL,
        )
        .expect("put artifact");
        test_util::record_rlib_fixture_closure(&mut *store, &declared, &artifact);
        ObjectId(declared)
    };
    let (offer, manifest_bytes) = offer_serving_object(&authority, &object);
    {
        let mut store = cas.store().lock().expect("store lock");
        install_admission_world(&mut *store, &authority);
    }
    store_manifest_object(&cas, &offer, &manifest_bytes);
    coord
        .commit_offer(&offer, &sample_expected_descriptor())
        .expect("commit");

    // The caller's work would produce a `.rmeta` too — this commit does
    // not have one.
    let worktree = dir.path().join("worktree");
    let outcome = coord
        .serve_action(
            &sample_action_key(),
            &worktree,
            &ExpectedOutputs::Exactly(BTreeSet::from([
                "out/lib.rlib".to_owned(),
                "out/lib.rmeta".to_owned(),
            ])),
            now_micros(),
            0,
        )
        .expect("serve");
    match outcome {
        ServeOutcome::OutputSetMismatch {
            missing,
            unexpected,
        } => {
            assert_eq!(missing, vec!["out/lib.rmeta".to_owned()]);
            assert!(unexpected.is_empty(), "{unexpected:?}");
        }
        other => panic!("a differing output set must refuse, got {other:?}"),
    }
    assert!(
        !worktree.exists(),
        "a refused serve must not create the worktree, let alone files"
    );

    // The mirror case: the caller expects LESS than the commit produces.
    let outcome = coord
        .serve_action(
            &sample_action_key(),
            &worktree,
            &ExpectedOutputs::Exactly(BTreeSet::new()),
            now_micros(),
            0,
        )
        .expect("serve");
    match outcome {
        ServeOutcome::OutputSetMismatch {
            missing,
            unexpected,
        } => {
            assert!(missing.is_empty(), "{missing:?}");
            assert_eq!(unexpected, vec!["out/lib.rlib".to_owned()]);
        }
        other => panic!("an extra committed output must refuse, got {other:?}"),
    }

    // And the matching set still serves.
    let served = coord
        .serve_action(
            &sample_action_key(),
            &worktree,
            &ExpectedOutputs::Exactly(BTreeSet::from(["out/lib.rlib".to_owned()])),
            now_micros(),
            0,
        )
        .expect("serve");
    assert!(
        matches!(served, ServeOutcome::Served { .. }),
        "an exact match must serve, got {served:?}"
    );
    assert_eq!(
        std::fs::read(worktree.join("out").join("lib.rlib")).expect("served"),
        artifact
    );
}

#[test]
fn serving_an_uncommitted_action_is_a_typed_miss_not_an_empty_hit() {
    let dir = tempfile::tempdir().unwrap();
    let cas = Arc::new(mount_and_reconcile(&dir.path().join("cas")).expect("mount"));
    let coord = CoordLive::with_cas(Arc::clone(&cas));
    coord
        .acquire_boot_authority(&cluster_id())
        .expect("authority");
    let outcome = coord
        .serve_action(
            &sample_action_key(),
            &dir.path().join("worktree"),
            &ExpectedOutputs::WhateverWasCommitted,
            now_micros(),
            0,
        )
        .expect("serve");
    assert_eq!(outcome, ServeOutcome::NotServable(ServeDecision::NoRecord));
    assert!(!dir.path().join("worktree").exists());
}

/// Prepare a real distinct offer and pre-store its canonical manifest blob in CAS
/// (so concurrent writer-overlap measurements contend on real SQLite WAL commits,
/// not unrelated blob-file fsyncs; bead `rabs-root-4pidu.43`).
#[allow(clippy::too_many_arguments)]
fn prepare_distinct_wal_offer(
    cas: &LiveCas,
    authority: &rabs_protocol::authority::CoordinatorAuthority,
    action_key: &rabs_protocol::result_identity::TypedDigest,
    output_id: &ObjectId,
    gen_id: u128,
    per_key_ordinal: u64,
    attempt_id: u128,
    lease_id: u128,
) -> (
    OfferPreparedActionResult,
    rabs_protocol::result_identity::TypedDigest,
) {
    use rabs_cas::manifest_codec::encode_manifest_v1;
    use rabs_cas::publication::{OBSERVABLE_PROJECTION_DOMAIN, SEMANTIC_PROJECTION_DOMAIN};
    use rabs_protocol::generation::{
        ActionGeneration, ActionGenerationId, AttemptAuthority, AttemptId, ExecutionLeaseId,
        LeaseRenewalSeq,
    };
    use rabs_protocol::result_identity::{
        AttemptEvidenceBundle, CanonicalActionResultManifest, LogicalOutput, OutputRole, ResultKind,
    };

    let auth_digest = rabs_cas::publication::authority_digest(authority);
    // Derive descriptor_digest from action_key using the canonical manifest descriptor
    // domain so `decode_manifest_v1` loads the committed manifest and classifies a
    // conflicting output as `SemanticDivergence`.
    let descriptor_digest = compute(
        "rabs.descriptor.sha256.v1",
        digest_key(action_key).as_bytes(),
    );
    let attempt_auth = AttemptAuthority {
        coordinator: authority.clone(),
        action_key: action_key.clone(),
        action_generation: ActionGeneration {
            generation_id: ActionGenerationId(gen_id),
            per_key_ordinal,
            created_under_authority_digest: auth_digest,
        },
        attempt_id: AttemptId(attempt_id),
        execution_lease_id: ExecutionLeaseId(lease_id),
        lease_renewal_seq: LeaseRenewalSeq(1),
        worker_peer_id: PeerId("wal-qual-worker".to_owned()),
        worker_boot_generation: WorkerBootGeneration(1),
        worker_incarnation_id: WorkerIncarnationId(500),
    };
    let manifest_template = CanonicalActionResultManifest {
        action_key: action_key.clone(),
        canonical_descriptor_digest: descriptor_digest.clone(),
        key_epoch: 1,
        projection_epoch: 1,
        result_kind: ResultKind::Success,
        artifact_bundle_root: Some(ObjectId(compute(
            "rabs.object.sha256.v1",
            format!("wal-qual-bundle-{gen_id}").as_bytes(),
        ))),
        logical_outputs: vec![LogicalOutput {
            role: OutputRole::Materializable,
            virtual_path: RawBytes::new(b"out/lib.rlib".to_vec()),
            object: output_id.clone(),
        }],
        semantic_result_digest: compute(
            SEMANTIC_PROJECTION_DOMAIN,
            format!("sem-{gen_id}").as_bytes(),
        ),
        observable_result_digest: compute(
            OBSERVABLE_PROJECTION_DOMAIN,
            format!("obs-{gen_id}").as_bytes(),
        ),
    };
    let declared = vec![(
        OutputRole::Materializable,
        RawBytes::new(b"out/lib.rlib".to_vec()),
    )];
    let ev_obj_id = ObjectId(compute(
        "rabs.object.sha256.v1",
        format!("wal-qual-ev-{attempt_id}").as_bytes(),
    ));
    let obs_digest = compute(
        "rabs.observation-stream.sha256.v1",
        format!("wal-qual-obs-{attempt_id}").as_bytes(),
    );
    let dummy_manifest_id = ObjectId(compute(
        "rabs.object.sha256.v1",
        format!("wal-qual-pre-{attempt_id}").as_bytes(),
    ));
    let snapshot_root = ObjectId(compute("rabs.object.sha256.v1", b"wal-qual-snap"));
    let observed_inputs = ObjectId(compute("rabs.object.sha256.v1", b"wal-qual-inputs"));
    let raw_events = ObjectId(compute("rabs.object.sha256.v1", b"wal-qual-events"));
    let provenance = ObjectId(compute("rabs.object.sha256.v1", b"wal-qual-prov"));
    let make_evidence = |manifest_id: &ObjectId| AttemptEvidenceBundle {
        action_key: action_key.clone(),
        canonical_result_manifest_id: manifest_id.clone(),
        execution_snapshot_root: snapshot_root.clone(),
        observed_input_report: observed_inputs.clone(),
        raw_process_and_event_evidence: raw_events.clone(),
        provenance_receipt: provenance.clone(),
        incremental_snapshot: None,
    };

    let pre_offer = OfferPreparedActionResult::build(
        attempt_auth.clone(),
        manifest_template,
        dummy_manifest_id.clone(),
        make_evidence(&dummy_manifest_id),
        ev_obj_id.clone(),
        obs_digest.clone(),
        &declared,
        Vec::new(),
    )
    .expect("build pre-offer");
    let manifest_bytes = encode_manifest_v1(&pre_offer.manifest);
    let manifest_id = ObjectId(
        digest_set(&manifest_bytes, DigestRequest::default(), None)
            .expect("hash manifest bytes")
            .atp_content_id,
    );
    let offer = OfferPreparedActionResult::build(
        attempt_auth,
        pre_offer.manifest,
        manifest_id.clone(),
        make_evidence(&manifest_id),
        ev_obj_id,
        obs_digest,
        &declared,
        Vec::new(),
    )
    .expect("build final offer");
    assert_eq!(encode_manifest_v1(&offer.manifest), manifest_bytes);
    store_manifest_object(cas, &offer, &manifest_bytes);
    {
        let mut store = cas.store().lock().expect("store lock");
        install_offer_closure(&mut *store, &offer);
    }
    (offer, descriptor_digest)
}

/// Commit a pre-prepared distinct offer through `CoordLive::commit_offer` on an on-disk
/// SQLite WAL store.
fn commit_prepared_wal_offer(
    coord: &CoordLive,
    cas: &LiveCas,
    authority: &rabs_protocol::authority::CoordinatorAuthority,
    offer: &OfferPreparedActionResult,
    descriptor_digest: &rabs_protocol::result_identity::TypedDigest,
    seq: u64,
) -> PublicationOutcome {
    use rabs_cas::metadata_store::ActionEntryRow;

    let auth_digest = rabs_cas::publication::authority_digest(authority);
    {
        let mut store = cas.store().lock().expect("store lock");
        store
            .upsert_action_entry(&ActionEntryRow {
                action_key: offer.authority.action_key.clone(),
                key_epoch: 1,
                projection_epoch: 1,
            })
            .expect("upsert action entry");
        store
            .create_bound_generation(
                &auth_digest,
                &offer.authority.action_generation,
                &offer.authority.action_key,
            )
            .expect("create bound generation");
        store
            .admit_attempt_lease(&offer.authority, seq, 3_600_000)
            .expect("admit attempt lease");
    }

    coord
        .commit_offer(offer, descriptor_digest)
        .expect("commit live WAL offer")
}

#[test]
fn bd_4pidu_43_live_coordinator_wal_lookup_qualification_and_negative_controls() {
    use rabs_protocol::dashboards::{
        LOCAL_METADATA_LOOKUP_TARGET_US, MetadataBackendRuntimeKind, MetadataLookupCase,
        MetadataLookupCaseMeasurement, WalLookupQualificationFailure, WalLookupQualificationReport,
        evaluate_wal_lookup_qualification,
    };
    use rabs_replay::benchmark_report::{
        BenchmarkReport, BenchmarkTelemetry, CorpusCandidateMetrics, CorpusRegressionKind,
        RegressionGateOverride, canonical_ci_baseline_snapshot,
        evaluate_corpus_regression_gate_with_wal_lookup, wal_lookup_report_to_json,
    };
    use rabs_replay::{Availability, DivergenceRecord, SessionReport};
    use std::time::Instant;

    const INITIAL_COMMITS: usize = 256;
    const WRITER_OVERLAP_COMMITS: usize = 24;
    const WARMUP_ITERS: usize = 20;
    const MEASURED_ITERS: usize = 200;

    let dir = short_socket_tempdir();
    let cas_root = dir.path().join("cas");
    let cas = Arc::new(mount_and_reconcile(&cas_root).expect("mount real on-disk WAL CAS"));
    let coord = Arc::new(CoordLive::with_cas(Arc::clone(&cas)));
    let authority = coord
        .acquire_boot_authority(&cluster_id())
        .expect("acquire coordinator boot authority");
    coord.mark_up();

    // Admit the worker session once before committing 256 realistic actions.
    let worker_offer = WorkerSessionOffer {
        worker_peer_id: PeerId("wal-qual-worker".to_owned()),
        boot_generation: WorkerBootGeneration(1),
        incarnation: WorkerIncarnationId(500),
        reenrollment_proof: None,
    };
    let (admitted, _) = coord
        .admit_worker_session(&worker_offer)
        .expect("admit worker session");
    assert_eq!(admitted, WorkerAdmission::AdmitNewGeneration);

    // Store two real artifact blobs (primary + divergent) in the on-disk CAS.
    let primary_bytes = b"rabs-wal-qual-artifact-v001";
    let primary_digest = digest_set(primary_bytes, DigestRequest::default(), None)
        .expect("hash primary")
        .atp_content_id;
    let divergent_bytes = b"rabs-wal-qual-artifact-DIFF";
    let divergent_digest = digest_set(divergent_bytes, DigestRequest::default(), None)
        .expect("hash divergent")
        .atp_content_id;
    {
        let mut store = cas.store().lock().expect("store lock");
        let mut c1 = std::io::Cursor::new(primary_bytes.as_slice());
        let _ = put_if_absent(
            cas.layout(),
            &mut *store,
            &primary_digest,
            &mut c1,
            PutLimits::default(),
            DurabilityPolicy::FULL,
        )
        .expect("put primary artifact");
        let mut c2 = std::io::Cursor::new(divergent_bytes.as_slice());
        let _ = put_if_absent(
            cas.layout(),
            &mut *store,
            &divergent_digest,
            &mut c2,
            PutLimits::default(),
            DurabilityPolicy::FULL,
        )
        .expect("put divergent artifact");
    }
    let primary_obj = ObjectId(primary_digest);
    let divergent_obj = ObjectId(divergent_digest);

    // Populate 256 real committed actions through CoordLive::commit_offer.
    let mut keys = Vec::with_capacity(INITIAL_COMMITS);
    for idx in 0..INITIAL_COMMITS {
        let key = compute(
            "rabs.action-key.sha256.v1",
            format!("wal-qual-action-crate-{idx:04}-rustc-metadata").as_bytes(),
        );
        let base = (idx as u128) + 1;
        let (offer, desc) = prepare_distinct_wal_offer(
            &cas,
            &authority,
            &key,
            &primary_obj,
            1_000 + base,
            1,
            10_000 + base,
            100_000 + base,
        );
        let outcome =
            commit_prepared_wal_offer(&coord, &cas, &authority, &offer, &desc, (idx as u64) + 10);
        assert!(
            matches!(outcome, PublicationOutcome::Committed(_)),
            "expected commit for action {idx}, got {outcome:?}"
        );
        keys.push(key);
    }

    // Quarantine keys[1] via a REAL conflicting commit (SemanticDivergence).
    let key_hit = keys[0].clone();
    let key_quarantined = keys[1].clone();
    let key_invalidated = keys[2].clone();
    let key_absent = compute(
        "rabs.action-key.sha256.v1",
        b"wal-qual-definitely-absent-action-key",
    );
    let (div_offer, div_desc) = prepare_distinct_wal_offer(
        &cas,
        &authority,
        &key_quarantined,
        &divergent_obj,
        5_001,
        2,
        50_001,
        500_001,
    );
    let div_outcome =
        commit_prepared_wal_offer(&coord, &cas, &authority, &div_offer, &div_desc, 900);
    assert!(
        matches!(
            div_outcome,
            PublicationOutcome::Quarantined(ref q) if q.class == DivergenceClass::SemanticDivergence
        ),
        "expected semantic divergence quarantine on keys[1], got {div_outcome:?}"
    );

    // Runtime backend verification (must be on-disk rusqlite WAL, never in-memory!).
    let backend = coord
        .inspect_metadata_backend()
        .expect("inspect live backend");
    assert_eq!(
        backend.backend_kind,
        MetadataBackendRuntimeKind::RusqliteOnDiskWal
    );
    assert!(backend.journal_mode.eq_ignore_ascii_case("wal"));
    assert!(backend.file_state_verified);
    assert!(backend.storage_path.ends_with("meta.sqlite"));
    assert_eq!(backend.committed_action_rows, INITIAL_COMMITS as u64);

    let now = now_micros();
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("HOST"))
        .unwrap_or_else(|_| "local-test-host".to_owned());
    let binary_identity = coord.build_identity().to_owned();

    // Helper to record one distinct path cleanly without averaging across paths,
    // verifying the raw decision, storage path, and on-disk file state on EVERY sample.
    fn measure_case<F: FnMut(usize) -> bool>(
        case: MetadataLookupCase,
        backend_info: &rabsd::coord::live::LiveMetadataBackendInfo,
        warmups: usize,
        samples: usize,
        mut op: F,
    ) -> MetadataLookupCaseMeasurement {
        for w in 0..warmups {
            assert!(op(w), "warmup raw decision mismatch in {}", case.as_str());
        }
        let mut durations_us = Vec::with_capacity(samples);
        let mut verified = 0_u64;
        let mut mismatches = 0_u64;
        let mut all_samples_file_state_verified = backend_info.file_state_verified;
        for idx in 0..samples {
            let t0 = Instant::now();
            let ok = op(idx);
            let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
            durations_us.push(elapsed_us);
            if ok {
                verified += 1;
            } else {
                mismatches += 1;
            }
            if case.requires_on_disk_wal() {
                let path_ok = !backend_info.storage_path.trim().is_empty()
                    && !backend_info.storage_path.contains(":memory:")
                    && std::fs::metadata(&backend_info.storage_path)
                        .is_ok_and(|meta| meta.is_file() && meta.len() > 0);
                if !path_ok {
                    all_samples_file_state_verified = false;
                }
            }
        }
        MetadataLookupCaseMeasurement::from_samples_us(
            case,
            &durations_us,
            warmups as u64,
            verified,
            mismatches,
            backend_info.backend_kind,
            backend_info.journal_mode.clone(),
            backend_info.storage_path.clone(),
            all_samples_file_state_verified,
            backend_info.committed_action_rows,
        )
    }

    // 1. L1 cache hit path (warmed then measured separately from SQLite WAL).
    let _ = coord
        .lookup_action_entry_l1(&key_hit)
        .expect("prime l1 cache")
        .expect("key_hit in store");
    let m_l1 = measure_case(
        MetadataLookupCase::L1Hit,
        &backend,
        WARMUP_ITERS,
        MEASURED_ITERS,
        |_| {
            coord
                .lookup_action_entry_l1(&key_hit)
                .is_ok_and(|row| row.is_some())
        },
    );

    // 2. Cold-open SQLite WAL handle + first lookup + serving_gate evaluation (separate path!).
    let m_cold_open = measure_case(MetadataLookupCase::ColdOpenWal, &backend, 0, 5, |_| {
        let engine = RusqliteEngine::open(&cas_root.join("meta.sqlite")).expect("cold open");
        let mut store = SqlMetadataStore::open(engine).expect("open store");
        let key_str = digest_key(&key_hit);
        matches!(
            serving_gate(&mut store, &key_str, now, 0),
            Ok(ServeDecision::Servable)
        ) && store
            .published_manifest_key(&key_hit)
            .is_ok_and(|m| m.is_some())
    });

    // 3. Steady on-disk WAL lookup -> Hit (`Servable`).
    let m_steady_hit = measure_case(
        MetadataLookupCase::SteadyWalHit,
        &backend,
        WARMUP_ITERS,
        MEASURED_ITERS,
        |idx| {
            let k = &keys[idx % INITIAL_COMMITS];
            // Skip keys[1] (quarantined) by mapping it to keys[0].
            let probe = if idx % INITIAL_COMMITS == 1 {
                &key_hit
            } else {
                k
            };
            matches!(
                coord.evaluate_metadata_lookup(probe, now, 0),
                Ok(MetadataLookupDecision::Servable { .. })
            )
        },
    );

    // 4. Steady on-disk WAL lookup -> Absent (`NoRecord`).
    let m_steady_absent = measure_case(
        MetadataLookupCase::SteadyWalAbsent,
        &backend,
        WARMUP_ITERS,
        MEASURED_ITERS,
        |_| {
            matches!(
                coord.evaluate_metadata_lookup(&key_absent, now, 0),
                Ok(MetadataLookupDecision::NotServable(ServeDecision::NoRecord))
            )
        },
    );

    // 5. Steady on-disk WAL lookup -> Quarantined refusal.
    let m_steady_quarantined = measure_case(
        MetadataLookupCase::SteadyWalQuarantined,
        &backend,
        WARMUP_ITERS,
        MEASURED_ITERS,
        |_| {
            matches!(
                coord.evaluate_metadata_lookup(&key_quarantined, now, 0),
                Ok(MetadataLookupDecision::NotServable(
                    ServeDecision::NotServable { .. } | ServeDecision::Blocked { .. }
                ))
            )
        },
    );

    // 6. Steady on-disk WAL lookup -> Invalidated (clock epoch discontinuity -> ExpiredClockEpoch).
    let m_steady_invalidated = measure_case(
        MetadataLookupCase::SteadyWalInvalidated,
        &backend,
        WARMUP_ITERS,
        MEASURED_ITERS,
        |_| {
            matches!(
                coord.evaluate_metadata_lookup(&key_invalidated, now, 1),
                Ok(MetadataLookupDecision::NotServable(
                    ServeDecision::ExpiredClockEpoch
                ))
            )
        },
    );

    // 7. Concurrent writer overlap on the SAME live on-disk WAL database!
    // Pre-stage the 24 manifest blobs before starting the overlap window so the
    // background writer contends on real SQLite WAL commits (not unrelated blob fsyncs).
    // Synchronize via a Barrier after reader warmups so writer commits overlap the
    // actual measured reads (never completing before measurement starts).
    let writer_keys: Vec<_> = (0..WRITER_OVERLAP_COMMITS)
        .map(|i| {
            compute(
                "rabs.action-key.sha256.v1",
                format!("wal-qual-writer-overlap-{i:04}").as_bytes(),
            )
        })
        .collect();
    let prepared_writer_offers: Vec<_> = writer_keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            let base = (i as u128) + 1;
            prepare_distinct_wal_offer(
                &cas,
                &authority,
                key,
                &primary_obj,
                7_000 + base,
                1,
                70_000 + base,
                700_000 + base,
            )
        })
        .collect();
    // Run reader warmups BEFORE releasing the writer barrier.
    for w in 0..WARMUP_ITERS {
        let probe = if w % INITIAL_COMMITS == 1 {
            &key_hit
        } else {
            &keys[w % INITIAL_COMMITS]
        };
        assert!(matches!(
            coord.evaluate_metadata_lookup(probe, now, 0),
            Ok(MetadataLookupDecision::Servable { .. })
        ));
    }
    let overlap_barrier = Arc::new(std::sync::Barrier::new(2));
    let writer_commits_done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let writer_barrier = Arc::clone(&overlap_barrier);
    let writer_counter = Arc::clone(&writer_commits_done);
    let writer_coord = Arc::clone(&coord);
    let writer_cas = Arc::clone(&cas);
    let writer_auth = authority.clone();
    let writer_handle = std::thread::spawn(move || {
        writer_barrier.wait();
        for (i, (offer, desc)) in prepared_writer_offers.iter().enumerate() {
            let outcome = commit_prepared_wal_offer(
                &writer_coord,
                &writer_cas,
                &writer_auth,
                offer,
                desc,
                2_000 + (i as u64),
            );
            assert!(
                matches!(outcome, PublicationOutcome::Committed(_)),
                "writer overlap commit {i} failed: {outcome:?}"
            );
            writer_counter.fetch_add(1, std::sync::atomic::Ordering::Release);
            std::thread::yield_now();
        }
    });
    overlap_barrier.wait();
    let mut m_writer_overlap = measure_case(
        MetadataLookupCase::WriterOverlapWal,
        &backend,
        0,
        MEASURED_ITERS,
        |idx| {
            let probe = if idx % INITIAL_COMMITS == 1 {
                &key_hit
            } else {
                &keys[idx % INITIAL_COMMITS]
            };
            matches!(
                coord.evaluate_metadata_lookup(probe, now, 0),
                Ok(MetadataLookupDecision::Servable { .. })
            )
        },
    );
    m_writer_overlap.warmup_count = WARMUP_ITERS as u64;
    writer_handle.join().expect("concurrent WAL writer thread");
    assert_eq!(
        writer_commits_done.load(std::sync::atomic::Ordering::Acquire),
        WRITER_OVERLAP_COMMITS
    );

    // 8. Independent durable read AFTER full coordinator + LiveCas restart!
    drop(coord);
    drop(cas);
    let cas_restarted = Arc::new(mount_and_reconcile(&cas_root).expect("remount after restart"));
    let coord_restarted = CoordLive::with_cas(Arc::clone(&cas_restarted));
    let _authority2 = coord_restarted
        .acquire_boot_authority(&cluster_id())
        .expect("reacquire authority after restart");
    coord_restarted.mark_up();

    let backend_restarted = coord_restarted
        .inspect_metadata_backend()
        .expect("inspect restarted backend");
    assert_eq!(
        backend_restarted.backend_kind,
        MetadataBackendRuntimeKind::RusqliteOnDiskWal
    );
    assert!(backend_restarted.journal_mode.eq_ignore_ascii_case("wal"));
    assert!(backend_restarted.file_state_verified);
    assert_eq!(
        backend_restarted.committed_action_rows,
        (INITIAL_COMMITS + WRITER_OVERLAP_COMMITS) as u64
    );
    // Independent durability checks after restart:
    assert!(matches!(
        coord_restarted.evaluate_metadata_lookup(&writer_keys[0], now, 0),
        Ok(MetadataLookupDecision::Servable { .. })
    ));
    assert!(matches!(
        coord_restarted.evaluate_metadata_lookup(&key_quarantined, now, 0),
        Ok(MetadataLookupDecision::NotServable(
            ServeDecision::NotServable { .. } | ServeDecision::Blocked { .. }
        ))
    ));
    let m_post_restart = measure_case(
        MetadataLookupCase::PostRestartDurableWal,
        &backend_restarted,
        WARMUP_ITERS,
        MEASURED_ITERS,
        |idx| {
            let probe = &writer_keys[idx % WRITER_OVERLAP_COMMITS];
            matches!(
                coord_restarted.evaluate_metadata_lookup(probe, now, 0),
                Ok(MetadataLookupDecision::Servable { .. })
            )
        },
    );

    let report = WalLookupQualificationReport {
        predeclared_statistic:
            "per-case nearest-rank p95_us < 2000us (2ms) across unaveraged on-disk SQLite WAL lookup + serving_gate policy paths"
                .to_owned(),
        target_p95_us: LOCAL_METADATA_LOOKUP_TARGET_US,
        host: host.clone(),
        clock_source: "std::time::Instant::monotonic".to_owned(),
        binary_identity: binary_identity.clone(),
        cases: vec![
            m_l1,
            m_cold_open,
            m_steady_hit,
            m_steady_absent,
            m_steady_quarantined,
            m_steady_invalidated,
            m_writer_overlap,
            m_post_restart,
        ],
    };
    let report_json = wal_lookup_report_to_json(&report);
    eprintln!("bd-4pidu.43 WAL_QUALIFICATION_JSON={report_json}");
    assert_eq!(
        evaluate_wal_lookup_qualification(&report),
        Ok(()),
        "live on-disk WAL qualification must pass <2ms bound: {report_json}"
    );
    assert_eq!(report_json["qualified"], true);

    // Feed the live qualification report into the B013 consumer (`rabs-replay`).
    let baseline = canonical_ci_baseline_snapshot();
    let mut b013_session = SessionReport::default();
    for i in 0..4 {
        b013_session.rows.push(DivergenceRecord {
            command: format!("cargo check crate-{i}"),
            baseline_path: "stock".to_owned(),
            candidate_path: "rabs-wal".to_owned(),
            baseline_availability: Availability::Executed,
            candidate_availability: Availability::CacheHit,
            outcome_diverged: false,
            stdout_diverged: false,
            stderr_diverged: false,
            baseline_duration_ms: 1_000,
            candidate_duration_ms: 200,
        });
    }
    let b013_candidate = CorpusCandidateMetrics {
        benchmark: BenchmarkReport::from_session_with_telemetry(
            &b013_session,
            BenchmarkTelemetry::default(),
        ),
        wrapper_p95_us: 3_000,
        intent_to_result_p95_ms: 1_200,
        selected_strata: 4,
        storage_transfer_growth_permille: 0,
        cancellation_cleanup_healthy: true,
        has_rollback_and_receipt: true,
        compensating_benefit_documented: false,
    };
    let b013_ok = evaluate_corpus_regression_gate_with_wal_lookup(
        &baseline,
        &b013_candidate,
        Some(&report),
        None,
        1_760_100_000_000,
    );
    assert!(
        b013_ok.passed,
        "B013 consumer must accept qualified WAL report: {b013_ok:?}"
    );

    // =========================================================================
    // Mandatory Negative Controls (prove gate FAILS when unmeasured, delayed,
    // substituted with in-memory SQLite, or mismatched!)
    // =========================================================================

    // Control A: Unmeasured -> B013 refuses and CANNOT be waived even with an override.
    let waiver = RegressionGateOverride {
        override_id: "ovr-attempt".to_owned(),
        approver: "reviewer".to_owned(),
        reason: "attempt to waive unmeasured backend".to_owned(),
        expires_at_unix_ms: 1_760_200_000_000,
        waived_kinds: BTreeSet::from([
            CorpusRegressionKind::MetadataLookupUnmeasuredOrInvalidBackend,
        ]),
    };
    let b013_unmeasured = evaluate_corpus_regression_gate_with_wal_lookup(
        &baseline,
        &b013_candidate,
        None,
        Some(&waiver),
        1_760_100_000_000,
    );
    assert!(!b013_unmeasured.passed);
    assert!(
        b013_unmeasured
            .unwaived_violations
            .iter()
            .any(|v| { v.kind == CorpusRegressionKind::MetadataLookupUnmeasuredOrInvalidBackend })
    );

    // Control B: Real injected >2ms delay in harness -> fails <2ms bound!
    let delayed_case = measure_case(
        MetadataLookupCase::SteadyWalHit,
        &backend_restarted,
        0,
        10,
        |_| {
            std::thread::sleep(Duration::from_millis(3));
            matches!(
                coord_restarted.evaluate_metadata_lookup(&key_hit, now, 0),
                Ok(MetadataLookupDecision::Servable { .. })
            )
        },
    );
    let mut delayed_report = report.clone();
    delayed_report.cases[2] = delayed_case;
    let delay_err = evaluate_wal_lookup_qualification(&delayed_report)
        .expect_err("injected 3ms delay MUST fail <2ms WAL qualification");
    assert!(delay_err.iter().any(|e| matches!(
        e,
        WalLookupQualificationFailure::LatencyBoundExceeded {
            case: MetadataLookupCase::SteadyWalHit,
            ..
        }
    )));
    let b013_delayed = evaluate_corpus_regression_gate_with_wal_lookup(
        &baseline,
        &b013_candidate,
        Some(&delayed_report),
        None,
        1_760_100_000_000,
    );
    assert!(!b013_delayed.passed);
    assert!(
        b013_delayed
            .unwaived_violations
            .iter()
            .any(|v| { v.kind == CorpusRegressionKind::MetadataLookupSloExceeded })
    );

    // Control C: Real in-memory SQLite substitution -> detected by the production
    // `inspect_metadata_store_backend` runtime classifier via PRAGMA, attempt retained,
    // qualification REFUSED (and unwaivable in B013)!
    let mem_engine = RusqliteEngine::open_in_memory().expect("in-memory sqlite");
    let mut mem_store = SqlMetadataStore::open(mem_engine).expect("open in-memory store");
    let mem_backend = rabsd::coord::live::inspect_metadata_store_backend(&mut mem_store)
        .expect("inspect in-memory backend");
    assert_eq!(
        mem_backend.backend_kind,
        MetadataBackendRuntimeKind::InMemoryFallback
    );
    assert!(!mem_backend.journal_mode.eq_ignore_ascii_case("wal"));
    assert!(mem_backend.storage_path.is_empty());
    assert!(!mem_backend.file_state_verified);

    let mut mem_samples = Vec::with_capacity(10);
    for _ in 0..10 {
        let t0 = Instant::now();
        let _ = serving_gate(&mut mem_store, &digest_key(&key_absent), now, 0);
        mem_samples.push(u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX));
    }
    let mut in_mem_report = report.clone();
    in_mem_report.cases[3] = MetadataLookupCaseMeasurement::from_samples_us(
        MetadataLookupCase::SteadyWalAbsent,
        &mem_samples,
        0,
        10,
        0,
        mem_backend.backend_kind,
        mem_backend.journal_mode,
        mem_backend.storage_path,
        mem_backend.file_state_verified,
        INITIAL_COMMITS as u64,
    );
    let mem_err = evaluate_wal_lookup_qualification(&in_mem_report)
        .expect_err("in-memory SQLite substitution MUST refuse qualification");
    assert!(mem_err.iter().any(|e| matches!(
        e,
        WalLookupQualificationFailure::InMemoryOrNonWalBackend {
            case: MetadataLookupCase::SteadyWalAbsent,
            ..
        }
    )));
    let b013_in_mem = evaluate_corpus_regression_gate_with_wal_lookup(
        &baseline,
        &b013_candidate,
        Some(&in_mem_report),
        Some(&waiver),
        1_760_100_000_000,
    );
    assert!(!b013_in_mem.passed);
    assert!(
        b013_in_mem
            .unwaived_violations
            .iter()
            .any(|v| { v.kind == CorpusRegressionKind::MetadataLookupUnmeasuredOrInvalidBackend })
    );

    // Control D: Real on-disk non-WAL journal mode (`PRAGMA journal_mode=DELETE`) ->
    // detected by production runtime classifier, qualification REFUSED & unwaivable!
    let non_wal_path = dir.path().join("non_wal.sqlite");
    let non_wal_engine = RusqliteEngine::open(&non_wal_path).expect("open on-disk sqlite");
    let mut non_wal_store = SqlMetadataStore::open(non_wal_engine).expect("open non-wal store");
    let _ = non_wal_store
        .query("PRAGMA journal_mode=DELETE", &[])
        .expect("switch to DELETE journal mode");
    let non_wal_backend = rabsd::coord::live::inspect_metadata_store_backend(&mut non_wal_store)
        .expect("inspect non-wal backend");
    assert_eq!(
        non_wal_backend.backend_kind,
        MetadataBackendRuntimeKind::NonWalJournalMode
    );
    assert!(!non_wal_backend.journal_mode.eq_ignore_ascii_case("wal"));
    let mut non_wal_report = report;
    non_wal_report.cases[3] = MetadataLookupCaseMeasurement::from_samples_us(
        MetadataLookupCase::SteadyWalAbsent,
        &mem_samples,
        0,
        10,
        0,
        non_wal_backend.backend_kind,
        non_wal_backend.journal_mode,
        non_wal_backend.storage_path,
        non_wal_backend.file_state_verified,
        INITIAL_COMMITS as u64,
    );
    let non_wal_err = evaluate_wal_lookup_qualification(&non_wal_report)
        .expect_err("non-WAL journal mode MUST refuse qualification");
    assert!(non_wal_err.iter().any(|e| matches!(
        e,
        WalLookupQualificationFailure::InMemoryOrNonWalBackend {
            case: MetadataLookupCase::SteadyWalAbsent,
            backend_kind: MetadataBackendRuntimeKind::NonWalJournalMode,
            ..
        }
    )));
    let b013_non_wal = evaluate_corpus_regression_gate_with_wal_lookup(
        &baseline,
        &b013_candidate,
        Some(&non_wal_report),
        Some(&waiver),
        1_760_100_000_000,
    );
    assert!(!b013_non_wal.passed);
    assert!(
        b013_non_wal
            .unwaived_violations
            .iter()
            .any(|v| { v.kind == CorpusRegressionKind::MetadataLookupUnmeasuredOrInvalidBackend })
    );
}
