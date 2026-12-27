//! G019 lab scenarios: coordinator-authority fencing across restarts
//! (rabs-root-4pidu.25.19).
//!
//! `rabs-cas` proves `process_offer`'s publication fence at library
//! fidelity, and the `ActionActor` unit tests prove lease-admission
//! refusal. What was never proven END-TO-END is the property the bead
//! names: an attempt whose CoordinatorAuthority went STALE — because its
//! coordinator died and a newer incarnation advanced the term — is
//! rejected at the daemon's result-offer door, publishes nothing, and
//! leaves no serving-visible state behind.
//!
//! Scenarios (acceptance names verbatim):
//!
//! 1. `stale_attempt_result_rejected` — an attempt fully PREPARED under
//!    term 1 (admission world installed, manifest bytes in the real blob
//!    store, every closure object durably located) replays its offer into
//!    a coordinator holding term 3. The ONLY thing wrong with the offer is
//!    staleness — everything else would admit — and the refusal is the
//!    daemon-level typed [`CommitRefusal::StaleAuthority`], firing BEFORE
//!    any store transaction opens. A real `rabsd` binary boot sits between
//!    the two incarnations so the term's advance crosses a process
//!    boundary exactly as it would in production.
//!
//! 2. `coordinator_dies_after_prepare_before_commit` — the coordinator
//!    dies AFTER prepare (durable object closure) and BEFORE
//!    `commit_offer`. Post-crash: no publication row exists, nothing is
//!    servable-by-pointer, and the restarted coordinator refuses the dead
//!    attempt's replay while the store stays empty.
//!
//! NOT proven here (named so nothing is implied): wire arrival of offers
//! (J024 handlers), publication-layer divergence handling under a LIVE
//! authority (covered by `coord_commit_live.rs`), and actor-level lease
//! admission (unit tests beside `ActionActor`).

use std::process::{Command, Stdio};
use std::sync::Arc;

use rabs_cas::blob_store::{DurabilityPolicy, PutLimits, PutOutcome, put_if_absent};
use rabs_cas::metadata_store::{AuthorityRow, RabsMetadataStore};
use rabs_cas::publication::{OfferPreparedActionResult, PublicationOutcome, authority_digest};
use rabs_cas::test_support::{
    FixtureAttemptIds, install_admission_world, install_admission_world_with_ids,
    install_offer_closure, offer_with_manifest_bytes, offer_with_manifest_bytes_with_ids,
    sample_action_key, sample_expected_descriptor,
};
use rabsd::coord::live::{CommitRefusal, CoordLive, cluster_id};
use rabsd::janitor::store::{LiveCas, mount_and_reconcile};

/// A store root only its owner can write, whatever the host's umask is: the
/// store refuses a group-writable one, and `tempdir` follows the umask.
fn private_store_root() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

/// Run the shipped `rabsd` binary over `state_dir` for a short bounded
/// life (the cross-process restart step).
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

/// Put the offer's manifest canonical bytes into the REAL blob store and
/// mark every closure object durably located: the full PREPARE step a
/// worker's offer implies (same fixture discipline as
/// `coord_commit_live.rs`).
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

/// Nothing may be published for the sample action: no pointer row, ever.
fn assert_nothing_published(cas: &LiveCas) {
    let mut store = cas.store().lock().expect("store lock");
    assert_eq!(
        store
            .published_manifest_key(&sample_action_key())
            .expect("published key lookup"),
        None,
        "a stale/pre-crash attempt must never leave a publication row"
    );
}

#[test]
fn stale_attempt_result_rejected() {
    // Short enough for a socket path (SUN_LEN), unlike a worker's TMPDIR.
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let state_dir = dir.path().to_path_buf();
    let cas_root = state_dir.join("cas");

    // Incarnation 1, term 1: an attempt is FULLY prepared — admission
    // world, real manifest bytes, durable closure — and then its
    // coordinator dies (the block drops every live handle).
    let stale_offer = {
        let cas = Arc::new(mount_and_reconcile(&cas_root).expect("mount"));
        let coord = CoordLive::with_cas(Arc::clone(&cas));
        let authority = coord
            .acquire_boot_authority(&cluster_id())
            .expect("authority");
        assert_eq!(authority.term, 1, "first incarnation holds term 1");

        let (offer, bytes) = offer_with_manifest_bytes(&authority);
        {
            let mut store = cas.store().lock().expect("store lock");
            install_admission_world(&mut *store, &authority);
        }
        store_manifest_object(&cas, &offer, &bytes);
        // Death mid-attempt: after prepare, before any commit.
        offer
    };

    // A REAL second incarnation boots as another PROCESS over the same
    // durable store: the term advances past the dead one off-process.
    let booted = boot_binary(&state_dir, "800");
    assert!(
        booted.status.success(),
        "reboot binary failed:\nSTDOUT:{}\nSTDERR:{}",
        String::from_utf8_lossy(&booted.stdout),
        String::from_utf8_lossy(&booted.stderr)
    );

    // Incarnation 3 (this process): acquires the next term over the same
    // store — 1 (dead) -> 2 (binary) -> 3 (here).
    let cas = Arc::new(mount_and_reconcile(&cas_root).expect("re-mount"));
    let coord = CoordLive::with_cas(Arc::clone(&cas));
    let live = coord
        .acquire_boot_authority(&cluster_id())
        .expect("authority");
    assert_eq!(live.term, 3, "term must have crossed two incarnations");

    // Replay of the term-1 attempt: refused at the OFFER door with the
    // daemon-typed stale-authority refusal — before the store engine (and
    // its NotActiveAuthority fence) is even consulted.
    let refusal = coord
        .commit_offer(&stale_offer, &sample_expected_descriptor())
        .expect_err("a stale attempt's result must be rejected");
    assert_eq!(
        refusal,
        CommitRefusal::StaleAuthority {
            offered_term: 1,
            active_term: 3,
        },
        "expected the offer-door stale-authority refusal, got {refusal:?}"
    );

    // And the rejection wrote NOTHING: the stale attempt never published.
    assert_nothing_published(&cas);
}

#[test]
fn coordinator_dies_after_prepare_before_commit() {
    let dir = tempfile::tempdir().unwrap();
    let cas_root = dir.path().join("cas");

    // Term-1 coordinator: prepare completes (durable closure), commit
    // NEVER runs, the coordinator dies.
    let uncommitted_offer = {
        let cas = Arc::new(mount_and_reconcile(&cas_root).expect("mount"));
        let coord = CoordLive::with_cas(Arc::clone(&cas));
        let authority = coord
            .acquire_boot_authority(&cluster_id())
            .expect("authority");
        assert_eq!(authority.term, 1);

        let (offer, bytes) = offer_with_manifest_bytes(&authority);
        {
            let mut store = cas.store().lock().expect("store lock");
            install_admission_world(&mut *store, &authority);
        }
        store_manifest_object(&cas, &offer, &bytes);
        offer
        // <-- death here: prepare done, commit_offer never called
    };
    // Post-crash inspection over the same durable store: prepared-but-
    // uncommitted is INVISIBLE — no publication pointer exists.
    let cas = Arc::new(mount_and_reconcile(&cas_root).expect("re-mount"));
    assert_nothing_published(&cas);

    // The restarted coordinator advances the term and refuses the dead
    // attempt's replay; the store stays empty afterwards.
    let coord = CoordLive::with_cas(Arc::clone(&cas));
    let live = coord
        .acquire_boot_authority(&cluster_id())
        .expect("authority");
    assert_eq!(live.term, 2, "the reboot must advance the term");

    let refusal = coord
        .commit_offer(&uncommitted_offer, &sample_expected_descriptor())
        .expect_err("the dead attempt must not publish posthumously");
    assert_eq!(
        refusal,
        CommitRefusal::StaleAuthority {
            offered_term: 1,
            active_term: 2,
        },
        "expected the offer-door stale-authority refusal, got {refusal:?}"
    );
    assert_nothing_published(&cas);
}

#[test]
fn incomplete_generation_history_never_reaches_boot_authority() {
    use rabs_cas::metadata_store::{RusqliteEngine, SqlEngine, SqlMetadataStore};

    let dir = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir_in("/tmp")
        .unwrap();
    let root = dir.path().join("cas");
    let index = root.join("meta.sqlite");
    {
        let cas = Arc::new(mount_and_reconcile(&root).unwrap());
        let coord = CoordLive::with_cas(Arc::clone(&cas));
        let authority = coord.acquire_boot_authority(&cluster_id()).unwrap();
        assert_eq!(authority.term, 1);
        install_admission_world(&mut *cas.store().lock().unwrap(), &authority);
    }

    // Hide only the durable generation floor. Keep the generation, active
    // authority, admitted attempt and original value for the positive control.
    let change = |sql| {
        let mut engine = RusqliteEngine::open(&index).unwrap();
        assert_eq!(engine.execute(sql, &[]).unwrap(), 1);
    };
    change("UPDATE generation_high_water SET kind = 'held' WHERE kind = 'action-generation'");
    let snapshot = || {
        SqlMetadataStore::open_inspection(&index)
            .unwrap()
            .differential_snapshot()
            .unwrap()
    };
    let before = snapshot();
    for _ in 0..2 {
        let reason = mount_and_reconcile(&root).unwrap_err();
        assert!(reason.contains("incomplete authority"), "{reason}");
        let boot = boot_binary(dir.path(), "800");
        let stdout = String::from_utf8_lossy(&boot.stdout);
        assert!(!boot.status.success(), "{stdout}");
        assert!(stdout.contains(&reason), "{stdout}");
        assert!(!stdout.contains("coord-authority-acquired"), "{stdout}");
        assert_eq!(snapshot(), before);
    }

    change("UPDATE generation_high_water SET kind = 'action-generation' WHERE kind = 'held'");
    let boot = boot_binary(dir.path(), "800");
    assert!(boot.status.success(), "{boot:?}");
    let mut store = SqlMetadataStore::open_inspection(&index).unwrap();
    assert_eq!(store.authority_term_high_water(&cluster_id()).unwrap(), 2);
    assert!(store.generation_state(11).unwrap().unwrap().tombstoned);
}

#[test]
fn coordinator_recovers_released_authority_without_reusing_term() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let cas_root = dir.path().join("cas");
    {
        let cas = Arc::new(mount_and_reconcile(&cas_root).unwrap());
        let coord = CoordLive::with_cas(cas);
        assert_eq!(coord.acquire_boot_authority(&cluster_id()).unwrap().term, 1);
    }
    let stale_offer = {
        let cas = Arc::new(mount_and_reconcile(&cas_root).unwrap());
        let coord = CoordLive::with_cas(Arc::clone(&cas));
        let authority = coord.acquire_boot_authority(&cluster_id()).unwrap();
        assert_eq!(authority.term, 2);
        let (offer, bytes) = offer_with_manifest_bytes(&authority);
        install_admission_world(&mut *cas.store().lock().unwrap(), &authority);
        store_manifest_object(&cas, &offer, &bytes);
        // Reproduce the exact durable crash gap in the previous boot path:
        // release committed, replacement acquisition never happened.
        let mut store = cas.store().lock().unwrap();
        store
            .release_authority(&authority_digest(&authority))
            .unwrap();
        assert!(store.active_authority().unwrap().is_none());
        offer
    };

    // A shipped daemon process must recover from released-only history at
    // term 3, not restart at 1. A subsequent reopen must retain that advance.
    let booted = boot_binary(dir.path(), "800");
    assert!(
        booted.status.success(),
        "reboot failed:\nSTDOUT:{}\nSTDERR:{}",
        String::from_utf8_lossy(&booted.stdout),
        String::from_utf8_lossy(&booted.stderr)
    );
    let cas = Arc::new(mount_and_reconcile(&cas_root).unwrap());
    let coord = CoordLive::with_cas(Arc::clone(&cas));
    let authority = coord.acquire_boot_authority(&cluster_id()).unwrap();
    assert_eq!(authority.term, 4);
    assert_eq!(
        coord.commit_offer(&stale_offer, &sample_expected_descriptor()),
        Err(CommitRefusal::StaleAuthority {
            offered_term: 2,
            active_term: 4,
        })
    );
    assert!(
        cas.store()
            .lock()
            .unwrap()
            .generation_state(11)
            .unwrap()
            .unwrap()
            .tombstoned
    );
    assert_nothing_published(&cas);
}

#[test]
fn released_authority_keeps_its_cluster_after_store_reopen() {
    let dir = private_store_root();
    {
        let cas = Arc::new(mount_and_reconcile(dir.path()).unwrap());
        let coord = CoordLive::with_cas(Arc::clone(&cas));
        let authority = coord.acquire_boot_authority("original-cluster").unwrap();
        cas.store()
            .lock()
            .unwrap()
            .release_authority(&authority_digest(&authority))
            .unwrap();
    }
    let cas = Arc::new(mount_and_reconcile(dir.path()).unwrap());
    let coord = CoordLive::with_cas(Arc::clone(&cas));
    let refused = coord
        .acquire_boot_authority("different-cluster")
        .unwrap_err();
    assert!(refused.contains("AuthorityClusterMismatch"), "{refused}");
    assert!(coord.authority().is_none());
    assert!(
        cas.store()
            .lock()
            .unwrap()
            .active_authority()
            .unwrap()
            .is_none()
    );
    assert_eq!(
        coord
            .acquire_boot_authority("original-cluster")
            .unwrap()
            .term,
        2
    );
}

#[test]
fn exhausted_boot_term_does_not_release_the_active_authority() {
    let dir = private_store_root();
    let previous = {
        let cas = Arc::new(mount_and_reconcile(dir.path()).unwrap());
        let coord = CoordLive::with_cas(Arc::clone(&cas));
        let mut authority = coord.acquire_boot_authority(&cluster_id()).unwrap();
        let mut store = cas.store().lock().unwrap();
        store
            .release_authority(&authority_digest(&authority))
            .unwrap();
        authority.term = i64::MAX as u64;
        let row = AuthorityRow {
            digest: authority_digest(&authority),
            cluster_id: authority.cluster_id.0,
            incarnation: authority.incarnation_id.0,
            term: authority.term,
            acquired_seq: 2,
        };
        store.acquire_authority(&row).unwrap();
        row
    };
    let cas = Arc::new(mount_and_reconcile(dir.path()).unwrap());
    let coord = CoordLive::with_cas(Arc::clone(&cas));
    assert_eq!(
        coord.acquire_boot_authority(&cluster_id()),
        Err("coordinator authority term exhausted".into())
    );
    assert!(coord.authority().is_none());
    // Declaring domains is part of the failed boot, so the historical row
    // still round-trips normally and still owns the slot.
    assert_eq!(
        cas.store().lock().unwrap().active_authority().unwrap(),
        Some(previous)
    );
}

#[test]
fn prior_authority_generations_are_closed_and_publication_reissues_fresh() {
    // G020/R120 acceptance (T043 precursor): a term change durably closes
    // the prior authority's still-active generations, a prepared
    // prior-authority candidate can never publish, and publication-
    // eligible work reissues ONLY in a fresh generation bound to the new
    // authority — which then commits end-to-end.
    let dir = tempfile::tempdir().unwrap();
    let cas_root = dir.path().join("cas");

    // Incarnation 1, term 1: generation 11 active, attempt prepared.
    let stale_offer = {
        let cas = Arc::new(mount_and_reconcile(&cas_root).expect("mount"));
        let coord = CoordLive::with_cas(Arc::clone(&cas));
        let authority = coord
            .acquire_boot_authority(&cluster_id())
            .expect("authority");
        assert_eq!(authority.term, 1);
        {
            let mut store = cas.store().lock().expect("store lock");
            install_admission_world(&mut *store, &authority);
            assert!(
                !store
                    .generation_state(11)
                    .expect("generation state")
                    .expect("generation exists")
                    .tombstoned,
                "the prior generation starts ACTIVE"
            );
        }
        let (offer, bytes) = offer_with_manifest_bytes(&authority);
        store_manifest_object(&cas, &offer, &bytes);
        offer
    };

    // Incarnation 2, term 2: boot must DURABLY close generation 11.
    let cas = Arc::new(mount_and_reconcile(&cas_root).expect("re-mount"));
    let coord = CoordLive::with_cas(Arc::clone(&cas));
    let authority = coord
        .acquire_boot_authority(&cluster_id())
        .expect("authority");
    assert_eq!(authority.term, 2);
    assert_eq!(
        coord.closed_prior_generations(),
        1,
        "boot closed exactly the one prior-authority generation"
    );
    {
        let state = cas
            .store()
            .lock()
            .expect("store lock")
            .generation_state(11)
            .expect("generation state")
            .expect("generation row survives");
        assert!(
            state.tombstoned,
            "the prior authority's active generation is TOMBSTONED on disk"
        );
    }

    let refusal = coord
        .commit_offer(&stale_offer, &sample_expected_descriptor())
        .expect_err("prior-authority publication must be refused");
    assert_eq!(
        refusal,
        CommitRefusal::StaleAuthority {
            offered_term: 1,
            active_term: 2,
        }
    );

    // ...while fresh work reissues in a NEW authority-bound generation
    // (id above the never-reuse high-water mark, never-used attempt and
    // lease) and commits END-TO-END under the new term.
    let reissue_ids = FixtureAttemptIds {
        generation: 12,
        attempt: 21,
        lease: 31,
    };
    {
        let mut store = cas.store().lock().expect("store lock");
        install_admission_world_with_ids(&mut *store, &authority, reissue_ids);
    }
    let (fresh, bytes) = offer_with_manifest_bytes_with_ids(&authority, reissue_ids);
    store_manifest_object(&cas, &fresh, &bytes);
    let outcome = coord
        .commit_offer(&fresh, &sample_expected_descriptor())
        .expect("the fresh-generation reissue must commit");
    assert!(
        matches!(outcome, PublicationOutcome::Committed(_)),
        "expected a commit for the fresh reissue, got {outcome:?}"
    );
}

#[test]
fn stale_candidates_contribute_blobs_but_never_publish_after_restart() {
    // T043/R120: the ALLOWANCE side of the fence. A candidate prepared
    // under the old term keeps full value as verified immutable content —
    // its manifest bytes land in the blob store and its closure objects
    // stay durably located — while publication itself stays impossible:
    // the offer door refuses the dead authority, and no serving pointer
    // ever appears. Contribution without authority; safety without loss.
    let dir = tempfile::tempdir().unwrap();
    let cas_root = dir.path().join("cas");

    // Incarnation 1, term 1: prepare a candidate (bytes + durable
    // closure), then die BEFORE committing.
    let prepared = {
        let cas = Arc::new(mount_and_reconcile(&cas_root).expect("mount"));
        let coord = CoordLive::with_cas(Arc::clone(&cas));
        let authority = coord
            .acquire_boot_authority(&cluster_id())
            .expect("authority");
        assert_eq!(authority.term, 1);
        {
            let mut store = cas.store().lock().expect("store lock");
            install_admission_world(&mut *store, &authority);
        }
        let (offer, bytes) = offer_with_manifest_bytes(&authority);
        store_manifest_object(&cas, &offer, &bytes);
        (offer, bytes)
    };

    // Incarnation 2, term 2 over the same store.
    let cas = Arc::new(mount_and_reconcile(&cas_root).expect("re-mount"));
    let coord = CoordLive::with_cas(Arc::clone(&cas));
    let live = coord
        .acquire_boot_authority(&cluster_id())
        .expect("authority");
    assert_eq!(live.term, 2);

    // CONTRIBUTION allowed: the stale candidate's manifest bytes are REAL
    // verified immutable content — they survived the restart's reconcile
    // (which prunes any location whose bytes are not actually on disk)
    // and re-putting them into the NEW incarnation's blob store succeeds
    // idempotently. Fixture-fabricated closure locations, by contrast,
    // are correctly NOT treated as contributed value: reconcile drops
    // locations with nothing behind them.
    {
        let mut store = cas.store().lock().expect("store lock");
        assert!(
            store
                .object_durably_located(&prepared.0.manifest_id.0)
                .expect("location check"),
            "the stale candidate's real manifest bytes survive as durable content"
        );
    }
    let mut reader = prepared.1.as_slice();
    let put = put_if_absent(
        cas.layout(),
        &mut *cas.store().lock().expect("store lock"),
        &prepared.0.manifest_id.0,
        &mut reader,
        PutLimits::default(),
        DurabilityPolicy::FULL,
    )
    .expect("blob contribution must succeed");
    assert!(
        matches!(
            put,
            PutOutcome::Stored { .. } | PutOutcome::IdempotentDuplicate { .. }
        ),
        "stale candidates contribute verified blobs: {put:?}"
    );

    // PUBLICATION refused: same candidate, same door, new term.
    let refusal = coord
        .commit_offer(&prepared.0, &sample_expected_descriptor())
        .expect_err("a stale candidate may contribute but never publish");
    assert_eq!(
        refusal,
        CommitRefusal::StaleAuthority {
            offered_term: 1,
            active_term: 2,
        }
    );
    assert_nothing_published(&cas);
}
