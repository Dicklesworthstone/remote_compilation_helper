//! Live coordinator/edge replay admission and on-disk manifest integrity.
//!
//! Uses real CAS bytes and the production publication/materialization methods.
//! Offers and class enrollment are synthetic fixtures: these tests do not claim
//! an authenticated remote compile or that a Cargo wrapper skipped rustc.
#![cfg(unix)]

#[path = "../src/test_util.rs"]
mod test_util;

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use rabs_cas::blob_store::{DurabilityPolicy, PutLimits, PutOutcome, put_if_absent};
use rabs_cas::digest_set::{DigestRequest, digest_set};
use rabs_cas::metadata_store::{RabsMetadataStore, digest_key};
use rabs_cas::publication::{OfferPreparedActionResult, PublicationOutcome, authority_digest};
use rabs_cas::serving_state::ServeDecision;
use rabs_cas::test_support::{
    divergent_offer_with_manifest_bytes, install_admission_world, install_admission_world_with_ids,
    install_offer_closure, offer_serving_object, offer_with_manifest_bytes, sample_action_key,
    sample_expected_descriptor,
};
use rabs_protocol::result_identity::ObjectId;
use rabsd::coord::live::{
    CoordLive, ExpectedOutputs, ReplayRefusal, ServeError, ServeOutcome, load_manifest,
};
use rabsd::janitor::store::{LiveCas, mount_and_reconcile};

fn now_micros() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros(),
    )
    .unwrap()
}

fn store_manifest_object(cas: &LiveCas, offer: &OfferPreparedActionResult, bytes: &[u8]) {
    let mut store = cas.store().lock().unwrap();
    let outcome = put_if_absent(
        cas.layout(),
        &mut *store,
        &offer.manifest_id.0,
        &mut &bytes[..],
        PutLimits::default(),
        DurabilityPolicy::FULL,
    )
    .unwrap();
    assert!(matches!(
        outcome,
        PutOutcome::Stored { .. } | PutOutcome::IdempotentDuplicate { .. }
    ));
    install_offer_closure(&mut *store, offer);
}

const REPLAY_ARTIFACT: &[u8] = b"independently verified replay bytes";

fn replay_budget_fixture() -> (
    tempfile::TempDir,
    Arc<LiveCas>,
    Arc<CoordLive>,
    OfferPreparedActionResult,
) {
    let dir = test_util::private_tempdir();
    let cas = Arc::new(mount_and_reconcile(&dir.path().join("cas")).unwrap());
    let coord = Arc::new(CoordLive::with_cas(Arc::clone(&cas)));
    let authority = coord
        .acquire_boot_authority("replay-budget-fixture")
        .unwrap();
    coord.mark_up();
    let artifact = test_util::closed_rlib_fixture(REPLAY_ARTIFACT);
    let object = {
        let mut store = cas.store().lock().unwrap();
        let digest = digest_set(&artifact, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        put_if_absent(
            cas.layout(),
            &mut *store,
            &digest,
            &mut &artifact[..],
            PutLimits::default(),
            DurabilityPolicy::FULL,
        )
        .unwrap();
        test_util::record_rlib_fixture_closure(&mut *store, &digest, &artifact);
        install_admission_world(&mut *store, &authority);
        store
            .record_decision_receipt(
                "rabs-live-action-class-v1",
                &digest_key(&sample_action_key()),
                0,
                "rustc-dependency-compile",
                "synthetic fixture classification",
            )
            .unwrap();
        ObjectId(digest)
    };
    let (offer, bytes) = offer_serving_object(&authority, &object);
    store_manifest_object(&cas, &offer, &bytes);
    assert!(matches!(
        coord
            .commit_offer(&offer, &sample_expected_descriptor())
            .unwrap(),
        PublicationOutcome::Committed(_)
    ));
    (dir, cas, coord, offer)
}

fn matching_comparison(
    cas: &LiveCas,
    coord: &CoordLive,
    original: &OfferPreparedActionResult,
    number: u128,
) -> OfferPreparedActionResult {
    use rabs_cas::test_support::FixtureAttemptIds;
    use rabs_protocol::generation::{ActionGenerationId, AttemptId, ExecutionLeaseId};

    let authority = coord.authority().unwrap();
    let ids = FixtureAttemptIds {
        generation: 11 + number,
        attempt: 20 + number,
        lease: 30 + number,
    };
    install_admission_world_with_ids(&mut *cas.store().lock().unwrap(), &authority, ids);
    let mut comparison = original.clone();
    comparison
        .authority
        .action_generation
        .created_under_authority_digest = authority_digest(&authority);
    comparison.authority.coordinator = authority;
    comparison.authority.action_generation.generation_id = ActionGenerationId(ids.generation);
    comparison.authority.attempt_id = AttemptId(ids.attempt);
    comparison.authority.execution_lease_id = ExecutionLeaseId(ids.lease);
    // Each execution delivers its evidence with its offer. The fixture's
    // evidence has no bytes on disk, so a restart forgets the earlier copies.
    install_offer_closure(&mut *cas.store().lock().unwrap(), &comparison);
    comparison
}

fn commit_comparison(coord: &CoordLive, comparison: &OfferPreparedActionResult) {
    assert_eq!(
        coord
            .commit_offer(comparison, &sample_expected_descriptor())
            .unwrap(),
        PublicationOutcome::IdempotentEvidenceAppended
    );
}

#[test]
fn live_replay_budget_survives_restart_and_only_new_comparisons_renew_it() {
    let (dir, cas, coord, offer) = replay_budget_fixture();
    for number in 1..=2 {
        commit_comparison(&coord, &matching_comparison(&cas, &coord, &offer, number));
    }
    for number in 0..8 {
        let destination = dir.path().join(format!("before-restart-{number}"));
        assert!(matches!(
            coord
                .edge_subscriber()
                .serve_action(
                    &sample_action_key(),
                    &destination,
                    &ExpectedOutputs::WhateverWasCommitted,
                    now_micros(),
                    0,
                )
                .unwrap(),
            ServeOutcome::Served { .. }
        ));
    }
    // The winning offer and unadmitted positive samples are not new executions.
    commit_comparison(&coord, &offer);
    cas.store()
        .lock()
        .unwrap()
        .record_verification_sample(&sample_action_key(), 999, true, 999)
        .unwrap();
    drop(coord);
    drop(cas);

    let cas = Arc::new(mount_and_reconcile(&dir.path().join("cas")).unwrap());
    let coord = Arc::new(CoordLive::with_cas(Arc::clone(&cas)));
    coord
        .acquire_boot_authority("replay-budget-fixture")
        .unwrap();
    coord.mark_up();
    for number in 8..16 {
        let destination = dir.path().join(format!("after-restart-{number}"));
        assert!(matches!(
            coord
                .edge_subscriber()
                .serve_action(
                    &sample_action_key(),
                    &destination,
                    &ExpectedOutputs::WhateverWasCommitted,
                    now_micros(),
                    0,
                )
                .unwrap(),
            ServeOutcome::Served { .. }
        ));
        assert_eq!(
            std::fs::read(destination.join("out/lib.rlib")).unwrap(),
            test_util::closed_rlib_fixture(REPLAY_ARTIFACT)
        );
    }
    let refused = dir.path().join("needs-fresh-comparison");
    assert_eq!(
        coord
            .edge_subscriber()
            .serve_action(
                &sample_action_key(),
                &refused,
                &ExpectedOutputs::WhateverWasCommitted,
                now_micros(),
                0,
            )
            .unwrap(),
        ServeOutcome::ExecutePrivately(ReplayRefusal::FreshVerificationRequired)
    );
    assert!(!refused.exists());
    assert!(
        coord
            .commit_offer(&offer, &sample_expected_descriptor())
            .is_err()
    );

    let comparison = matching_comparison(&cas, &coord, &offer, 3);
    commit_comparison(&coord, &comparison);
    for number in 0..16 {
        // Replaying the newly verified attempt must not replenish its budget.
        commit_comparison(&coord, &comparison);
        let destination = dir.path().join(format!("renewed-{number}"));
        assert!(matches!(
            coord
                .edge_subscriber()
                .serve_action(
                    &sample_action_key(),
                    &destination,
                    &ExpectedOutputs::WhateverWasCommitted,
                    now_micros(),
                    0,
                )
                .unwrap(),
            ServeOutcome::Served { .. }
        ));
    }
    assert_eq!(
        coord
            .edge_subscriber()
            .serve_action(
                &sample_action_key(),
                &refused,
                &ExpectedOutputs::WhateverWasCommitted,
                now_micros(),
                0,
            )
            .unwrap(),
        ServeOutcome::ExecutePrivately(ReplayRefusal::FreshVerificationRequired)
    );
    assert!(!refused.exists());
}

/// Serve until one installation fails, and return how many permits that took.
///
/// The output is staged beside its destination between the check of that
/// destination and the installation, and the installation needs the store
/// lock. A stage that is visible while this thread holds the lock therefore
/// means that the check is over and the installation has not begun, so a
/// directory put in the way now makes the final rename fail. A serve that
/// finishes before it is seen has spent its permit too, and the next one is
/// tried.
fn spend_until_an_installation_fails(cas: &LiveCas, coord: &Arc<CoordLive>, dir: &Path) -> usize {
    for spent in 1..16 {
        let root = dir.join(format!("obstructed-{spent}"));
        let output = root.join("out/lib.rlib");
        let outcome = std::thread::scope(|scope| {
            let serving = scope.spawn(|| {
                coord.edge_subscriber().serve_action(
                    &sample_action_key(),
                    &root,
                    &ExpectedOutputs::WhateverWasCommitted,
                    now_micros(),
                    0,
                )
            });
            while !serving.is_finished() {
                let store = cas.store().lock().unwrap();
                let staged = std::fs::read_dir(root.join("out"))
                    .is_ok_and(|mut entries| entries.next().is_some());
                if staged && !output.exists() {
                    std::fs::create_dir(&output).unwrap();
                    break;
                }
                drop(store);
                std::thread::yield_now();
            }
            serving.join().unwrap()
        });
        match outcome {
            Err(ServeError::Materialize(failure)) => {
                assert!(failure.installed.is_empty(), "{failure:?}");
                assert!(output.is_dir());
                return spent;
            }
            Ok(ServeOutcome::Served { .. }) => assert!(output.is_file()),
            other => panic!("unexpected obstructed replay outcome: {other:?}"),
        }
    }
    panic!("no installation failed in 15 serves");
}

#[test]
fn live_replay_budget_is_atomic_and_failed_installation_spends_its_permit() {
    use rabsd::edge::destination_arbiter::{BundleId, reserve_scoped};
    use std::os::unix::ffi::OsStrExt;

    let (dir, cas, coord, offer) = replay_budget_fixture();
    for number in 1..=2 {
        commit_comparison(&coord, &matching_comparison(&cas, &coord, &offer, number));
    }
    let blocked = dir.path().join("reserved-output");
    let paths = vec![blocked.join("out/lib.rlib").as_os_str().as_bytes().to_vec()];
    let reservation =
        reserve_scoped(coord.arbiter(), BundleId("other-writer".into()), &paths).unwrap();
    assert!(matches!(
        coord.edge_subscriber().serve_action(
            &sample_action_key(),
            &blocked,
            &ExpectedOutputs::WhateverWasCommitted,
            now_micros(),
            0,
        ),
        Err(ServeError::DestinationConflict { .. })
    ));
    assert!(!blocked.exists());
    drop(reservation);

    let occupied = dir.path().join("occupied-output");
    std::fs::create_dir_all(occupied.join("out/lib.rlib/kept")).unwrap();
    let outcome = coord.edge_subscriber().serve_action(
        &sample_action_key(),
        &occupied,
        &ExpectedOutputs::WhateverWasCommitted,
        now_micros(),
        0,
    );
    assert!(
        matches!(outcome, Err(ServeError::Preparation { .. })),
        "{outcome:?}"
    );
    assert!(occupied.join("out/lib.rlib/kept").is_dir());

    // Neither destination above got as far as an installation, so neither
    // spent a permit. The next one passes the first check and then fails.
    let spent = spend_until_an_installation_fails(&cas, &coord, dir.path());

    let outcomes = std::thread::scope(|scope| {
        let barrier = Arc::new(std::sync::Barrier::new(24));
        let threads: Vec<_> = (0..24)
            .map(|number| {
                let edge = coord.edge_subscriber();
                let barrier = Arc::clone(&barrier);
                let destination = dir.path().join(format!("concurrent-{number}"));
                scope.spawn(move || {
                    barrier.wait();
                    let outcome = edge
                        .serve_action(
                            &sample_action_key(),
                            &destination,
                            &ExpectedOutputs::WhateverWasCommitted,
                            now_micros(),
                            0,
                        )
                        .unwrap();
                    (outcome, destination)
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect::<Vec<_>>()
    });
    let mut served = 0;
    let mut refused = 0;
    for (outcome, destination) in outcomes {
        match outcome {
            ServeOutcome::Served { .. } => {
                served += 1;
                assert_eq!(
                    std::fs::read(destination.join("out/lib.rlib")).unwrap(),
                    test_util::closed_rlib_fixture(REPLAY_ARTIFACT)
                );
            }
            ServeOutcome::ExecutePrivately(ReplayRefusal::FreshVerificationRequired) => {
                refused += 1;
                assert!(!destination.exists());
            }
            other => panic!("unexpected concurrent replay outcome: {other:?}"),
        }
    }
    assert_eq!((served, refused), (16 - spent, 24 - (16 - spent)));
}

#[test]
fn historical_samples_without_live_comparison_cannot_start_a_replay_budget() {
    let (dir, cas, coord, offer) = replay_budget_fixture();
    for number in 1..=2 {
        let comparison = matching_comparison(&cas, &coord, &offer, number);
        cas.store()
            .lock()
            .unwrap()
            .record_verification_sample(
                &sample_action_key(),
                comparison.authority.attempt_id.0,
                true,
                u64::try_from(number).unwrap(),
            )
            .unwrap();
    }
    let destination = dir.path().join("legacy-publication");
    assert_eq!(
        coord
            .edge_subscriber()
            .serve_action(
                &sample_action_key(),
                &destination,
                &ExpectedOutputs::WhateverWasCommitted,
                now_micros(),
                0,
            )
            .unwrap(),
        ServeOutcome::ExecutePrivately(ReplayRefusal::FreshVerificationRequired)
    );
    assert!(!destination.exists());
    commit_comparison(&coord, &matching_comparison(&cas, &coord, &offer, 3));
    assert!(matches!(
        coord
            .edge_subscriber()
            .serve_action(
                &sample_action_key(),
                &destination,
                &ExpectedOutputs::WhateverWasCommitted,
                now_micros(),
                0,
            )
            .unwrap(),
        ServeOutcome::Served { .. }
    ));
    assert_eq!(
        std::fs::read(destination.join("out/lib.rlib")).unwrap(),
        test_util::closed_rlib_fixture(REPLAY_ARTIFACT)
    );
}

#[test]
fn live_edge_replay_uses_completed_comparisons_and_blocks_divergence() {
    use rabs_cas::metadata_store::SqlValue;
    use rabs_cas::serving_sample_gate::PrivateExecutionReason;
    use rabs_cas::test_support::FixtureAttemptIds;
    use rabs_protocol::generation::{ActionGenerationId, AttemptId, ExecutionLeaseId};
    use rabsd::coord::live::{ReplayRefusal, ServeError};

    let dir = test_util::private_tempdir();
    let cas = Arc::new(mount_and_reconcile(&dir.path().join("cas")).unwrap());
    let coord = Arc::new(CoordLive::with_cas(Arc::clone(&cas)));
    let authority = coord.acquire_boot_authority("live-replay-fixture").unwrap();
    coord.mark_up();
    let edge = coord.edge_subscriber();
    let artifact =
        test_util::closed_rlib_fixture(b"real bytes behind a verified dependency result");
    let object = {
        let mut store = cas.store().lock().unwrap();
        let digest = digest_set(&artifact, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        put_if_absent(
            cas.layout(),
            &mut *store,
            &digest,
            &mut &artifact[..],
            PutLimits::default(),
            DurabilityPolicy::FULL,
        )
        .unwrap();
        test_util::record_rlib_fixture_closure(&mut *store, &digest, &artifact);
        ObjectId(digest)
    };
    let (offer, bytes) = offer_serving_object(&authority, &object);
    {
        let mut store = cas.store().lock().unwrap();
        install_admission_world(&mut *store, &authority);
    }
    store_manifest_object(&cas, &offer, &bytes);
    assert!(matches!(
        coord
            .commit_offer(&offer, &sample_expected_descriptor())
            .unwrap(),
        PublicationOutcome::Committed(_)
    ));
    let expected = ExpectedOutputs::Exactly(BTreeSet::from(["out/lib.rlib".to_owned()]));
    let destination = dir.path().join("edge-replay");
    assert_eq!(
        edge.serve_action(
            &sample_action_key(),
            &destination,
            &expected,
            now_micros(),
            0
        )
        .unwrap(),
        ServeOutcome::ExecutePrivately(ReplayRefusal::Sampling(
            PrivateExecutionReason::ElevatedClassRisk
        ))
    );
    assert!(!destination.exists());
    {
        // Offer fixtures have synthetic tagged keys. The source-submission unit
        // test separately proves production class enrollment from a descriptor.
        let mut store = cas.store().lock().unwrap();
        store
            .record_decision_receipt(
                "rabs-live-action-class-v1",
                &digest_key(&sample_action_key()),
                0,
                "rustc-dependency-compile",
                "synthetic fixture classification",
            )
            .unwrap();
    }
    for _ in 0..3 {
        assert_eq!(
            coord
                .commit_offer(&offer, &sample_expected_descriptor())
                .unwrap(),
            PublicationOutcome::IdempotentEvidenceAppended
        );
    }
    assert_eq!(
        edge.serve_action(
            &sample_action_key(),
            &destination,
            &expected,
            now_micros(),
            0
        )
        .unwrap(),
        ServeOutcome::ExecutePrivately(ReplayRefusal::Sampling(
            PrivateExecutionReason::InsufficientVerificationSamples {
                observed: 0,
                required: 2,
            }
        ))
    );
    assert!(!destination.exists());

    for n in 1..=2_u128 {
        let ids = FixtureAttemptIds {
            generation: 11 + n,
            attempt: 20 + n,
            lease: 30 + n,
        };
        {
            let mut store = cas.store().lock().unwrap();
            install_admission_world_with_ids(&mut *store, &authority, ids);
        }
        let mut comparison = offer.clone();
        comparison.authority.action_generation.generation_id = ActionGenerationId(ids.generation);
        comparison.authority.attempt_id = AttemptId(ids.attempt);
        comparison.authority.execution_lease_id = ExecutionLeaseId(ids.lease);
        for _ in 0..3 {
            assert_eq!(
                coord
                    .commit_offer(&comparison, &sample_expected_descriptor())
                    .unwrap(),
                PublicationOutcome::IdempotentEvidenceAppended
            );
        }
        let mut store = cas.store().lock().unwrap();
        let samples = store
            .list_verification_samples(&sample_action_key())
            .unwrap();
        assert_eq!(samples.len(), usize::try_from(n).unwrap());
        assert!(samples.iter().all(|sample| sample.passed));
    }
    assert!(matches!(
        edge.serve_action(
            &sample_action_key(),
            &destination,
            &expected,
            now_micros(),
            0
        )
        .unwrap(),
        ServeOutcome::Served { .. }
    ));
    assert_eq!(
        std::fs::read(destination.join("out/lib.rlib")).unwrap(),
        artifact
    );

    let unavailable = dir.path().join("coordinator-down");
    coord.mark_down();
    assert_eq!(
        edge.serve_action(
            &sample_action_key(),
            &unavailable,
            &expected,
            now_micros(),
            0
        ),
        Err(ServeError::CoordinatorUnavailable)
    );
    assert!(!unavailable.exists());
    coord.mark_up();
    let wrong_epoch = dir.path().join("wrong-clock-epoch");
    assert_eq!(
        edge.serve_action(
            &sample_action_key(),
            &wrong_epoch,
            &expected,
            now_micros(),
            1
        )
        .unwrap(),
        ServeOutcome::NotServable(ServeDecision::ExpiredClockEpoch)
    );
    assert!(!wrong_epoch.exists());

    // Unattributed negative evidence cannot disappear in a 100% pass rate
    // calculated using only attributable positive attempts.
    {
        let mut store = cas.store().lock().unwrap();
        store
            .record_verification_sample(&sample_action_key(), 999, false, 10)
            .unwrap();
    }
    let refused = dir.path().join("after-negative-evidence");
    assert_eq!(
        edge.serve_action(&sample_action_key(), &refused, &expected, now_micros(), 0)
            .unwrap(),
        ServeOutcome::ExecutePrivately(ReplayRefusal::FailedVerification { observations: 1 })
    );
    assert!(!refused.exists());

    let (divergent, divergent_bytes) = divergent_offer_with_manifest_bytes(&authority);
    store_manifest_object(&cas, &divergent, &divergent_bytes);
    assert!(matches!(
        coord
            .commit_offer(&divergent, &sample_expected_descriptor())
            .unwrap(),
        PublicationOutcome::Quarantined(_)
    ));
    let refused = dir.path().join("after-live-divergence");
    assert!(matches!(
        edge.serve_action(&sample_action_key(), &refused, &expected, now_micros(), 0)
            .unwrap(),
        ServeOutcome::NotServable(_)
    ));
    assert!(!refused.exists());
    let mut store = cas.store().lock().unwrap();
    let samples = store
        .list_verification_samples(&sample_action_key())
        .unwrap();
    assert_eq!(samples.iter().filter(|sample| !sample.passed).count(), 2);
    assert_eq!(
        store.query(
            "SELECT decision FROM decision_receipts WHERE kind = ?1 AND subject = ?2 AND seq = 0",
            &[
                SqlValue::Text("rabs-live-action-class-v1".to_owned()),
                SqlValue::Text(digest_key(&sample_action_key())),
            ],
        ).unwrap(),
        vec![vec![SqlValue::Text("rustc-dependency-compile".to_owned())]]
    );
}

fn live_manifest_fixture() -> (
    tempfile::TempDir,
    Arc<LiveCas>,
    CoordLive,
    OfferPreparedActionResult,
) {
    let dir = test_util::private_tempdir();
    let cas = Arc::new(mount_and_reconcile(&dir.path().join("cas")).unwrap());
    let coord = CoordLive::with_cas(Arc::clone(&cas));
    let authority = coord.acquire_boot_authority("manifest-fixture").unwrap();
    let (offer, bytes) = offer_with_manifest_bytes(&authority);
    {
        let mut store = cas.store().lock().unwrap();
        install_admission_world(&mut *store, &authority);
    }
    store_manifest_object(&cas, &offer, &bytes);
    coord
        .commit_offer(&offer, &sample_expected_descriptor())
        .unwrap();
    (dir, cas, coord, offer)
}

#[test]
fn live_manifest_loader_rejects_decodable_bytes_under_the_wrong_digest() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, cas, coord, offer) = live_manifest_fixture();
    let key = digest_key(&offer.manifest_id.0);
    let location = {
        let mut store = cas.store().lock().unwrap();
        store
            .object_locations(&offer.manifest_id.0)
            .unwrap()
            .into_iter()
            .find(|(path, _, _)| std::path::Path::new(path).is_file())
            .unwrap()
            .0
    };
    let (_, different_bytes) = divergent_offer_with_manifest_bytes(&offer.authority.coordinator);
    std::fs::set_permissions(&location, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&location, &different_bytes).unwrap();
    {
        let mut store = cas.store().lock().unwrap();
        assert!(load_manifest(&mut *store, &key).is_none());
        assert!(
            store
                .object_locations(&offer.manifest_id.0)
                .unwrap()
                .iter()
                .all(|(path, _, _)| path != &location)
        );
        assert_eq!(
            store.published_manifest_key(&sample_action_key()).unwrap(),
            Some(key)
        );
    }
    let destination = dir.path().join("must-not-install");
    assert!(matches!(
        coord
            .serve_action(
                &sample_action_key(),
                &destination,
                &ExpectedOutputs::WhateverWasCommitted,
                now_micros(),
                0,
            )
            .unwrap(),
        ServeOutcome::ManifestUnavailable { .. }
    ));
    assert!(!destination.exists());
}

#[test]
fn live_manifest_loader_uses_a_good_replica_but_respects_logical_quarantine() {
    use rabs_cas::blob_store::RAW_PROFILE_V1;
    use rabs_cas::metadata_store::QuarantineScope;
    let (dir, cas, _coord, offer) = live_manifest_fixture();
    let key = digest_key(&offer.manifest_id.0);
    let (domain, hex) = key.split_once(':').unwrap();
    let alternate_key = format!("{domain}:{}", hex.to_ascii_uppercase());
    assert_ne!(alternate_key, key);
    let bad_replica = dir.path().join("000-bad-replica");
    std::fs::write(&bad_replica, b"corrupted replica").unwrap();
    let mut store = cas.store().lock().unwrap();
    store
        .add_location(
            &offer.manifest_id.0,
            bad_replica.to_str().unwrap(),
            Some(1),
            RAW_PROFILE_V1,
            true,
        )
        .unwrap();
    assert_eq!(
        load_manifest(&mut *store, &key),
        Some(offer.manifest.clone())
    );
    assert_eq!(
        load_manifest(&mut *store, &alternate_key),
        Some(offer.manifest.clone())
    );
    assert!(
        store
            .object_locations(&offer.manifest_id.0)
            .unwrap()
            .iter()
            .all(|(path, _, _)| path != bad_replica.to_str().unwrap())
    );
    store
        .add_quarantine(QuarantineScope::LogicalObject, &key, "suspect manifest")
        .unwrap();
    assert!(load_manifest(&mut *store, &key).is_none());
    assert!(
        load_manifest(&mut *store, &alternate_key).is_none(),
        "equivalent digest spelling cannot bypass logical object quarantine"
    );
}

#[test]
fn live_manifest_loader_bounds_oversized_files_before_decoding() {
    use std::os::unix::fs::PermissionsExt;
    let (_dir, cas, _coord, offer) = live_manifest_fixture();
    let mut store = cas.store().lock().unwrap();
    let location = store
        .object_locations(&offer.manifest_id.0)
        .unwrap()
        .into_iter()
        .find(|(path, _, _)| std::path::Path::new(path).is_file())
        .unwrap()
        .0;
    std::fs::set_permissions(&location, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::File::create(&location)
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    assert!(load_manifest(&mut *store, &digest_key(&offer.manifest_id.0)).is_none());
}
