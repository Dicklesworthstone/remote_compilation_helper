//! The production publisher's predecessor lifetime, rollback and old-journal
//! compatibility. Remote completion is fixture input; files, locks, journal
//! writes, cancellation and same-id publication are real local operations.
use super::*;
use std::os::unix::fs::{MetadataExt, symlink};

fn predecessor(index: usize) -> String {
    format!("previous output {index}\n")
}

fn old_outputs(session: &mut RecoverySession, count: usize, obsolete: usize) {
    let local = session.recipe.phases[0].local.clone();
    std::fs::create_dir_all(local.join("doc")).unwrap();
    for index in 0..count {
        std::fs::write(local.join(relative(index)), predecessor(index)).unwrap();
        session.recipe.phases[0].baseline.insert(
            relative(index),
            fingerprint(&local.join(relative(index))).unwrap().unwrap(),
        );
    }
    // Legacy journals can have a preparation-wide inventory, including files
    // unrelated to this invocation. These hashes are explicit old-state input.
    for index in 0..obsolete {
        session.recipe.phases[0].baseline.insert(
            PathBuf::from(format!("other-profile/obsolete-{index:05}.rlib")),
            blake3::hash(format!("old unrelated {index}").as_bytes())
                .to_hex()
                .to_string(),
        );
    }
    session.persist().unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn preparation_does_not_fingerprint_a_reused_local_output_inventory() {
    let _guard = test_guard!();
    let directory = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let local = directory.path().join("caller");
    std::fs::create_dir_all(local.join("doc")).unwrap();
    for index in 0..2048 {
        std::fs::write(local.join(relative(index)), predecessor(index)).unwrap();
    }
    let outside = directory.path().join("unrelated-output");
    std::fs::write(&outside, b"outside this invocation").unwrap();
    let alias = local.join("doc/unselected.html");
    symlink(&outside, &alias).unwrap();
    // The removed glob/hash pass rejected this existing symlink. Preparation
    // must not inspect unselected destination bytes or use them as authority.
    // Publication still rejects a symlink when that destination IS selected.
    let worker = WorkerConfig {
        id: WorkerId::new("baseline-preparation"),
        host: "unreachable.invalid".into(),
        user: "worker".into(),
        identity_file: "/unused/key".into(),
        total_slots: 1,
        priority: 100,
        tags: Vec::new(),
        tools: Vec::new(),
        remote_base: None,
    };
    let writer = DurableLeaseWriter::create_in(
        &directory.path().join("journals"),
        "fixture-results",
        true,
        false,
    )
    .unwrap();
    writer.admit(41, &worker.id).unwrap();
    let identity = uuid::Uuid::new_v4().simple().to_string();
    let remote = "/data/projects/baseline-preparation".to_owned();
    let transfer = TransferConfig {
        retrieval_staging_dir: Some(directory.path().join("staging")),
        ..Default::default()
    };
    let pipeline = TransferPipeline::new(
        local.clone(),
        "baseline-preparation".into(),
        identity.clone(),
        transfer.clone(),
    )
    .with_remote_path_override(remote.clone());
    RecoverySession::begin(
        &writer,
        &worker,
        vec![remote.clone()],
        None,
        None,
        None,
        transfer.clone(),
        local.clone(),
        identity.clone(),
    )
    .unwrap();
    let mut session = RecoverySession::prepare(
        &writer,
        &worker,
        &pipeline,
        vec![remote],
        None,
        None,
        None,
        transfer,
        local.clone(),
        None,
        None,
        "fixture-results",
        &[PathBuf::from("doc")],
        identity,
    )
    .unwrap();
    assert!(
        session
            .recipe
            .phases
            .iter()
            .all(|phase| phase.baseline.is_empty())
    );
    assert_acknowledged(&session);
    let phase_index = session
        .recipe
        .phases
        .iter()
        .position(|phase| phase.name == "result:doc")
        .unwrap();
    session.staging_pipeline("result:doc", &pipeline).unwrap();
    let stage = session.stage(phase_index);
    std::fs::create_dir_all(stage.join("doc")).unwrap();
    std::fs::write(stage.join(relative(0)), bytes(0)).unwrap();
    // A concurrent build may replace an output during remote execution. Only
    // the lock-held publication observation is the relevant predecessor.
    let later = b"another build completed after preparation";
    std::fs::write(local.join(relative(0)), later).unwrap();
    session.starting_execution().unwrap();
    session.completed(0).unwrap();
    let error = session
        .publish_with_observer("result:doc", |point, _| {
            anyhow::ensure!(
                point != PublicationPoint::PendingDurable,
                "pending boundary fixture"
            );
            Ok(())
        })
        .await
        .unwrap_err();
    assert!(error.to_string().contains("pending boundary fixture"));
    let phase = &session.recipe.phases[phase_index];
    assert_eq!(phase.baseline.len(), 1);
    assert_eq!(
        phase.baseline[&relative(0)],
        blake3::hash(later).to_hex().to_string()
    );
    assert!(phase.pending.is_some());
    assert_eq!(std::fs::read(local.join(relative(0))).unwrap(), later);
    assert_acknowledged(&session);
    session.publish("result:doc").await.unwrap();
    assert!(session.recipe.phases[phase_index].baseline.is_empty());
    assert!(session.recipe.phases[phase_index].complete);
    assert_eq!(
        std::fs::read_to_string(local.join(relative(0))).unwrap(),
        bytes(0)
    );
    for index in 1..2048 {
        assert_eq!(
            std::fs::read_to_string(local.join(relative(index))).unwrap(),
            predecessor(index)
        );
    }
    assert_eq!(std::fs::read_link(alias).unwrap(), outside);
    assert_eq!(std::fs::read(&outside).unwrap(), b"outside this invocation");
    assert_acknowledged(&session);
}

#[tokio::test(flavor = "current_thread")]
async fn legacy_baselines_shrink_at_real_durable_publication_boundaries() {
    let _guard = test_guard!();
    let (directory, mut session) = docs(64);
    old_outputs(&mut session, 64, 4096);
    let local = session.recipe.phases[0].local.clone();
    let untouched = local.join("other-profile/obsolete-00000.rlib");
    std::fs::create_dir_all(untouched.parent().unwrap()).unwrap();
    std::fs::write(&untouched, b"unrelated old target artifact").unwrap();
    let journal = session.writer.path.clone();
    let ownership = session.writer.recovery_ownership.clone().unwrap();
    let mut published = 0;
    let result = session
        .publish_with_observer("docs", move |point, _| {
            if point == PublicationPoint::PendingDurable
                || point == PublicationPoint::PublishedDurable
            {
                if point == PublicationPoint::PublishedDurable {
                    published += 1;
                }
                let lease: DurableJobLease = serde_json::from_slice(&std::fs::read(&journal)?)?;
                let stored = lease.recovery.unwrap();
                assert!(stored["phases"][0].get("publication_journal").is_some());
                for runtime in ["baseline", "published", "pending"] {
                    assert!(stored["phases"][0].get(runtime).is_none());
                }
                let recipe = decode_recipe_value(stored, Some(ownership.as_ref()))?;
                let phase = &recipe.phases[0];
                assert_eq!(phase.published.len(), published);
                // Only a pending rename owns a durable predecessor. Other
                // observations expire with the output lock and are refreshed
                // before any later attempt may publish an untouched path.
                assert_eq!(
                    phase.baseline.len(),
                    usize::from(point == PublicationPoint::PendingDurable)
                );
                assert!(phase.baseline.keys().all(|path| path.starts_with("doc")));
                assert!(
                    phase
                        .baseline
                        .keys()
                        .all(|path| !phase.published.contains_key(path))
                );
                assert_eq!(
                    phase.pending.is_some(),
                    point == PublicationPoint::PendingDurable
                );
                if let Some((path, hash)) = &phase.pending {
                    assert_eq!(path, &relative(published));
                    assert_eq!(
                        hash,
                        &blake3::hash(bytes(published).as_bytes())
                            .to_hex()
                            .to_string()
                    );
                    assert_eq!(
                        phase.baseline[path],
                        blake3::hash(predecessor(published).as_bytes())
                            .to_hex()
                            .to_string()
                    );
                }
                anyhow::ensure!(published != 23, "interruption after 23 durable outputs");
            }
            Ok(())
        })
        .await;
    assert!(result.unwrap_err().to_string().contains("23 durable"));
    assert_eq!(session.recipe.phases[0].published.len(), 23);
    assert!(session.recipe.phases[0].baseline.is_empty());
    for index in 0..64 {
        assert_eq!(
            std::fs::read_to_string(local.join(relative(index))).unwrap(),
            if index < 23 {
                bytes(index)
            } else {
                predecessor(index)
            },
            "publication changed the wrong output at {index}"
        );
    }
    assert_acknowledged(&session);
    let first_inode = std::fs::metadata(local.join(relative(0))).unwrap().ino();
    // Reload the actual disk recipe while retaining the exact original owner.
    let mut recovered = RecoverySession {
        recipe: disk_recipe(&session),
        writer: session.writer.clone(),
    };
    recovered.publish("docs").await.unwrap();
    assert_docs(&recovered, 64);
    assert!(recovered.recipe.phases[0].baseline.is_empty());
    assert_eq!(
        std::fs::metadata(local.join(relative(0))).unwrap().ino(),
        first_inode
    );
    assert_eq!(
        std::fs::read(untouched).unwrap(),
        b"unrelated old target artifact"
    );
    assert!(directory.path().join("journals").exists());
}

#[tokio::test(flavor = "current_thread")]
async fn baseline_compaction_failure_restores_selected_and_discarded_entries() {
    let _guard = test_guard!();
    for journal_failure in [false, true] {
        let (directory, mut session) = docs(2);
        old_outputs(&mut session, 2, 128);
        let local = session.recipe.phases[0].local.clone();
        let selected = vec![relative(0), relative(1)];
        if journal_failure {
            // Invalidate the real single-link journal gate without replacing,
            // truncating, deleting, or mocking any retained journal bytes.
            let gate = session.writer.path.with_extension("recovery.lock");
            std::fs::hard_link(&gate, directory.path().join("additional-gate-link")).unwrap();
            std::fs::write(local.join(relative(0)), b"new observed predecessor").unwrap();
        } else {
            let second = local.join(relative(1));
            std::fs::rename(&second, directory.path().join("retained-second-output")).unwrap();
            std::fs::create_dir(&second).unwrap();
        }
        let before_recipe = serde_json::to_value(&session.recipe).unwrap();
        let before_lease = session.writer.snapshot();
        let before_disk = std::fs::read(&session.writer.path).unwrap();
        let _publication = lock_output_root(&local).await.unwrap();
        assert!(session.persist_publication_baseline(0, &selected).is_err());
        assert_eq!(
            serde_json::to_value(&session.recipe).unwrap(),
            before_recipe
        );
        assert_eq!(session.writer.snapshot(), before_lease);
        assert_eq!(std::fs::read(&session.writer.path).unwrap(), before_disk);
        assert_eq!(session.recipe.phases[0].baseline.len(), 130);
        assert!(session.recipe.phases[0].published.is_empty());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn published_checkpoint_failure_keeps_its_pending_predecessor_for_retry() {
    let _guard = test_guard!();
    for previously_published in [false, true] {
        let (directory, mut session) = docs(1);
        old_outputs(&mut session, 1, 4);
        let hash = blake3::hash(bytes(0).as_bytes()).to_hex().to_string();
        session.recipe.phases[0].pending = Some((relative(0), hash.clone()));
        if previously_published {
            session.recipe.phases[0]
                .published
                .insert(relative(0), "earlier receipt".into());
        }
        session.persist().unwrap();
        let before_recipe = serde_json::to_value(&session.recipe).unwrap();
        let before_lease = session.writer.snapshot();
        let before_disk = std::fs::read(&session.writer.path).unwrap();
        let gate = session.writer.path.with_extension("recovery.lock");
        std::fs::hard_link(&gate, directory.path().join("additional-gate-link")).unwrap();
        let _publication = lock_output_root(&session.recipe.phases[0].local)
            .await
            .unwrap();
        assert!(
            session
                .persist_published_output(0, relative(0), hash)
                .is_err()
        );
        assert_eq!(
            serde_json::to_value(&session.recipe).unwrap(),
            before_recipe
        );
        assert_eq!(session.writer.snapshot(), before_lease);
        assert_eq!(std::fs::read(&session.writer.path).unwrap(), before_disk);
        assert_eq!(
            std::fs::read_to_string(session.recipe.phases[0].local.join(relative(0))).unwrap(),
            predecessor(0)
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn pending_conflict_cannot_be_rebaselined_or_compacted_into_permission() {
    let _guard = test_guard!();
    let (directory, mut session) = docs(2);
    old_outputs(&mut session, 2, 128);
    let result = session
        .publish_with_observer("docs", |point, _| {
            anyhow::ensure!(
                point != PublicationPoint::PendingDurable,
                "stop before rename"
            );
            Ok(())
        })
        .await;
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("stop before rename")
    );
    let local = session.recipe.phases[0].local.clone();
    let first = local.join(relative(0));
    let prior = directory.path().join("original-predecessor");
    std::fs::rename(&first, &prior).unwrap();
    std::fs::write(&first, b"another writer's output").unwrap();
    let before = std::fs::read(&session.writer.path).unwrap();
    {
        let _publication = lock_output_root(&local).await.unwrap();
        assert!(session.persist_publication_baseline(0, &[]).is_err());
    }
    assert_eq!(std::fs::read(&session.writer.path).unwrap(), before);
    let error = session.publish("docs").await.unwrap_err();
    assert!(error.to_string().contains("cannot prove ownership"));
    assert_eq!(std::fs::read(&session.writer.path).unwrap(), before);
    assert_eq!(std::fs::read(&first).unwrap(), b"another writer's output");
    assert_eq!(
        session.recipe.phases[0].baseline[&relative(0)],
        blake3::hash(predecessor(0).as_bytes()).to_hex().to_string()
    );
    assert_acknowledged(&session);
    // Restore only the original owned fixture, keeping the competing output
    // too. The same pending copy can now finish without replaying a compiler.
    std::fs::rename(&first, directory.path().join("competing-output")).unwrap();
    std::fs::rename(&prior, &first).unwrap();
    session.publish("docs").await.unwrap();
    assert_docs(&session, 2);
    assert!(session.recipe.phases[0].baseline.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn cancellation_keeps_compacted_predecessors_until_publication_is_durable() {
    let _guard = test_guard!();
    for point in [
        PublicationPoint::PendingDurable,
        PublicationPoint::Renamed,
        PublicationPoint::PublishedDurable,
    ] {
        let (_directory, mut session) = docs(3);
        old_outputs(&mut session, 3, 128);
        let (ready, started) = tokio::sync::oneshot::channel();
        let mut publication =
            Box::pin(session.publish_with_observer("docs", cancellation_gate(point, ready)));
        tokio::select! {
            result = &mut publication => panic!("publication escaped cancellation boundary: {result:?}"),
            started = started => started.unwrap(),
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(25), publication)
                .await
                .is_err()
        );
        let published = usize::from(point == PublicationPoint::PublishedDurable);
        let phase = &session.recipe.phases[0];
        assert_eq!(phase.baseline.len(), usize::from(published == 0));
        assert_eq!(phase.published.len(), published);
        assert_eq!(phase.pending.is_some(), published == 0);
        assert!(phase.baseline.keys().all(|path| path.starts_with("doc")));
        if published == 0 {
            assert_eq!(
                phase.baseline[&relative(0)],
                blake3::hash(predecessor(0).as_bytes()).to_hex().to_string()
            );
        }
        for index in 1..3 {
            assert_eq!(
                std::fs::read_to_string(phase.local.join(relative(index))).unwrap(),
                predecessor(index),
                "cancellation changed an untouched output at {index}"
            );
        }
        assert_eq!(
            std::fs::read_to_string(phase.local.join(relative(0))).unwrap(),
            if point == PublicationPoint::PendingDurable {
                predecessor(0)
            } else {
                bytes(0)
            }
        );
        assert_acknowledged(&session);
        let mut recovered = RecoverySession {
            recipe: disk_recipe(&session),
            writer: session.writer.clone(),
        };
        recovered.publish("docs").await.unwrap();
        assert_docs(&recovered, 3);
        assert!(recovered.recipe.phases[0].baseline.is_empty());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn selected_destination_symlink_still_refuses_without_pruning_the_journal() {
    let _guard = test_guard!();
    let (directory, mut session) = docs(1);
    old_outputs(&mut session, 1, 128);
    let destination = session.recipe.phases[0].local.join(relative(0));
    let retained = directory.path().join("retained-predecessor");
    std::fs::rename(&destination, &retained).unwrap();
    symlink(&retained, &destination).unwrap();
    let before_recipe = serde_json::to_value(&session.recipe).unwrap();
    let before_disk = std::fs::read(&session.writer.path).unwrap();
    let error = session.publish("docs").await.unwrap_err();
    assert!(error.to_string().contains("not a regular file"));
    assert_eq!(
        serde_json::to_value(&session.recipe).unwrap(),
        before_recipe
    );
    assert_eq!(std::fs::read(&session.writer.path).unwrap(), before_disk);
    assert_eq!(std::fs::read_link(&destination).unwrap(), retained);
    assert_eq!(std::fs::read_to_string(&retained).unwrap(), predecessor(0));
    assert_eq!(
        std::fs::read_to_string(session.stage(0).join(relative(0))).unwrap(),
        bytes(0)
    );
    assert_acknowledged(&session);
}

fn prepared_suitability_session(
    local: &Path,
) -> (tempfile::TempDir, RecoverySession, TransferPipeline) {
    prepared_suitability_session_for(local, None, "fixture-suitability", &[PathBuf::from("doc")])
}

fn prepared_suitability_session_for(
    local: &Path,
    kind: Option<CompilationKind>,
    command: &str,
    result_dirs: &[PathBuf],
) -> (tempfile::TempDir, RecoverySession, TransferPipeline) {
    let directory = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let worker = WorkerConfig {
        id: WorkerId::new("publication-suitability"),
        host: "unreachable.invalid".into(),
        user: "worker".into(),
        identity_file: "/unused/key".into(),
        total_slots: 1,
        priority: 100,
        tags: Vec::new(),
        tools: Vec::new(),
        remote_base: None,
    };
    let writer =
        DurableLeaseWriter::create_in(&directory.path().join("journals"), command, true, false)
            .unwrap();
    writer.admit(41, &worker.id).unwrap();
    let identity = uuid::Uuid::new_v4().simple().to_string();
    let remote = "/data/projects/publication-suitability".to_owned();
    let transfer = TransferConfig {
        retrieval_staging_dir: Some(directory.path().join("staging")),
        ..Default::default()
    };
    let pipeline = TransferPipeline::new(
        local.to_owned(),
        "publication-suitability".into(),
        identity.clone(),
        transfer.clone(),
    )
    .with_remote_path_override(remote.clone());
    RecoverySession::begin(
        &writer,
        &worker,
        vec![remote.clone()],
        None,
        None,
        None,
        transfer.clone(),
        local.to_owned(),
        identity.clone(),
    )
    .unwrap();
    let session = RecoverySession::prepare(
        &writer,
        &worker,
        &pipeline,
        vec![remote],
        None,
        None,
        None,
        transfer,
        local.to_owned(),
        None,
        kind,
        command,
        result_dirs,
        identity,
    )
    .unwrap();
    (directory, session, pipeline)
}

/// `make` brings all of `bin/` and `out/` back, whether it wrote there or not.
fn make_patterns() -> Vec<String> {
    get_project_artifact_patterns(Some(CompilationKind::Make), Some("make tools"), false)
}

fn write_tree(root: &Path, files: &[(&str, &str)]) {
    for (relative, text) in files {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_returned_source_does_not_undo_an_edit_made_during_the_build() {
    let _guard = test_guard!();
    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let local = root.path().join("project");
    write_tree(
        &local,
        &[
            ("bin/app", "app 1"),
            ("bin/both.sh", "both 1"),
            ("bin/deleted.sh", "deleted here"),
            ("bin/edited.sh", "edited 1"),
            ("bin/late.sh", "late 1"),
            ("bin/list.txt", "one\ntwo\n"),
            ("bin/uncommitted.sh", "uncommitted"),
            ("out/emptied.txt", "text"),
            ("out/make.err", ""),
            ("out/make.log", "start\n"),
        ],
    );
    // The shell opened this one for `2>> out/make.err`.
    let mut errors = OpenOptions::new()
        .append(true)
        .open(local.join("out/make.err"))
        .unwrap();
    let (_directory, mut session, pipeline) =
        prepared_suitability_session_for(&local, Some(CompilationKind::Make), "make tools", &[]);
    let mut uploaded = hash_returning_sources(&pipeline, &local, &make_patterns()).unwrap();
    assert_eq!(uploaded.len(), 10, "{uploaded:?}");
    // For these two the build gets another version, that of a commit.
    for (relative, text) in [
        ("bin/list.txt", "zero\n"),
        ("bin/uncommitted.sh", "committed"),
    ] {
        *uploaded.get_mut(Path::new(relative)).unwrap() = UploadedFile {
            hash: blake3::hash(text.as_bytes()).to_hex().to_string(),
            differed_here: true,
        };
    }
    session.keep_edits_to(uploaded).unwrap();
    assert_acknowledged(&session);

    // While the build runs, somebody works here.
    std::fs::write(local.join("bin/both.sh"), "both, by hand").unwrap();
    std::fs::write(local.join("out/emptied.txt"), "text, by hand").unwrap();
    std::fs::write(local.join("bin/edited.sh"), "edited 2").unwrap();
    std::fs::write(local.join("out/make.log"), "start\nmiddle\nend\n").unwrap();
    std::fs::remove_file(local.join("bin/deleted.sh")).unwrap();

    session.starting_execution().unwrap();
    session.completed(0).unwrap();
    session.staging_pipeline("project", &pipeline).unwrap();
    write_tree(
        &session.stage(0),
        &[
            ("bin/app", "app 2"),
            ("bin/both.sh", "both 2"),
            ("bin/deleted.sh", "deleted here"),
            ("bin/edited.sh", "edited 1"),
            ("bin/late.sh", "late 1"),
            ("bin/list.txt", "one\n"),
            ("bin/uncommitted.sh", "committed"),
            ("out/emptied.txt", ""),
            ("out/make.err", ""),
            ("out/make.log", "start\nmiddle\n"),
            ("out/new.txt", "new"),
        ],
    );
    // `rch jobs recover` has only what the job stored.
    let mut recovered = reload(&session);
    let late = local.join("bin/late.sh");
    recovered
        .publish_with_observer("project", move |point, destination| {
            if point == PublicationPoint::BeforeFile && destination == late {
                std::fs::write(&late, "late 2")?;
            }
            Ok(())
        })
        .await
        .unwrap();
    // The last lines of `rch` itself come after the outputs.
    errors.write_all(b"summary\n").unwrap();

    for (relative, expected) in [
        ("bin/app", "app 2"),
        // The build wrote these three too, so its version counts, as before.
        ("bin/both.sh", "both 2"),
        ("bin/list.txt", "one\n"),
        ("out/emptied.txt", ""),
        ("bin/deleted.sh", "deleted here"),
        ("bin/edited.sh", "edited 2"),
        ("bin/late.sh", "late 2"),
        ("bin/uncommitted.sh", "uncommitted"),
        ("out/make.err", "summary\n"),
        ("out/make.log", "start\nmiddle\nend\n"),
        ("out/new.txt", "new"),
    ] {
        assert_eq!(
            std::fs::read_to_string(local.join(relative)).unwrap(),
            expected,
            "{relative}"
        );
    }
    let phase = &recovered.recipe.phases[0];
    assert!(phase.complete);
    assert!(phase.uploaded.is_empty(), "finished records stay small");
    for kept in [
        "bin/edited.sh",
        "bin/late.sh",
        "bin/uncommitted.sh",
        "out/make.log",
    ] {
        assert!(!phase.published.contains_key(Path::new(kept)), "{kept}");
    }
    assert_eq!(phase.published.len(), 7);
}

/// The client ended between the two records of a file that it left in place.
#[tokio::test(flavor = "current_thread")]
async fn a_log_that_grows_after_an_interrupted_publication_does_not_block_recovery() {
    let _guard = test_guard!();
    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let local = root.path().join("project");
    write_tree(&local, &[("out/make.err", "")]);
    let (_directory, mut session, pipeline) =
        prepared_suitability_session_for(&local, Some(CompilationKind::Make), "make tools", &[]);
    let uploaded = hash_returning_sources(&pipeline, &local, &make_patterns()).unwrap();
    session.keep_edits_to(uploaded).unwrap();
    session.starting_execution().unwrap();
    session.completed(0).unwrap();
    session.staging_pipeline("project", &pipeline).unwrap();
    write_tree(
        &session.stage(0),
        &[("out/make.err", ""), ("out/new.txt", "new")],
    );
    let error = session
        .publish_with_observer("project", |point, destination| {
            anyhow::ensure!(
                point != PublicationPoint::PendingDurable || !destination.ends_with("out/make.err"),
                "stopped between the records"
            );
            Ok(())
        })
        .await
        .unwrap_err();
    assert!(error.to_string().contains("stopped between the records"));
    std::fs::write(local.join("out/make.err"), "next command\n").unwrap();

    let mut recovered = reload(&session);
    recovered.publish("project").await.unwrap();
    for (relative, expected) in [("out/make.err", "next command\n"), ("out/new.txt", "new")] {
        assert_eq!(
            std::fs::read_to_string(local.join(relative)).unwrap(),
            expected,
            "{relative}"
        );
    }
    assert!(recovered.recipe.phases[0].complete);
}

/// Two outputs in one folder. The first already has the returned bytes here,
/// and the client ends at `stop` while it publishes that one.
async fn interrupted_identical_output(stop: PublicationPoint) -> (PathBuf, RecoverySession) {
    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let local = root.path().join("project");
    write_tree(&local, &[("out/a.o", "same")]);
    let (_directory, mut session, pipeline) =
        prepared_suitability_session_for(&local, Some(CompilationKind::Make), "make tools", &[]);
    session.starting_execution().unwrap();
    session.completed(0).unwrap();
    session.staging_pipeline("project", &pipeline).unwrap();
    write_tree(
        &session.stage(0),
        &[("out/a.o", "same"), ("out/b.o", "new")],
    );
    let error = session
        .publish_with_observer("project", move |point, _| {
            anyhow::ensure!(point != stop, "stopped here");
            Ok(())
        })
        .await
        .unwrap_err();
    assert!(error.to_string().contains("stopped here"), "{error:#}");
    (local, reload(&session))
}

#[tokio::test(flavor = "current_thread")]
async fn a_waiting_copy_of_an_identical_output_does_not_block_the_next_one() {
    let _guard = test_guard!();
    let (local, mut recovered) =
        interrupted_identical_output(PublicationPoint::PendingDurable).await;
    recovered.publish("project").await.unwrap();
    let mut names: Vec<_> = std::fs::read_dir(local.join("out"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["a.o", "b.o"]);
    assert_eq!(std::fs::read(local.join("out/a.o")).unwrap(), b"same");
    assert_eq!(std::fs::read(local.join("out/b.o")).unwrap(), b"new");
    assert!(recovered.recipe.phases[0].complete);
}

#[tokio::test(flavor = "current_thread")]
async fn an_output_that_is_gone_or_changed_after_the_rename_is_not_reported_as_delivered() {
    let _guard = test_guard!();
    for replacement in [None, Some("another build's")] {
        let (local, mut recovered) = interrupted_identical_output(PublicationPoint::Renamed).await;
        std::fs::rename(local.join("out/a.o"), local.join("moved-away")).unwrap();
        if let Some(text) = replacement {
            std::fs::write(local.join("out/a.o"), text).unwrap();
        }
        let error = recovered.publish("project").await.unwrap_err();
        assert!(
            error.to_string().contains("cannot prove ownership"),
            "{replacement:?}: {error:#}"
        );
        assert!(!recovered.recipe.phases[0].complete);
        assert!(recovered.stage(0).join("out/a.o").is_file());
    }
}

#[test]
fn a_failed_build_drops_the_list_of_uploaded_files() {
    let _guard = test_guard!();
    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    write_tree(root.path(), &[("bin/tool.sh", "tool")]);
    let (_directory, mut session, pipeline) = prepared_suitability_session_for(
        root.path(),
        Some(CompilationKind::Make),
        "make tools",
        &[],
    );
    let uploaded = hash_returning_sources(&pipeline, root.path(), &make_patterns()).unwrap();
    session.keep_edits_to(uploaded).unwrap();
    session.starting_execution().unwrap();
    assert_eq!(session.recipe.phases[0].uploaded.len(), 1);
    session.completed(2).unwrap();
    assert!(session.recipe.phases[0].uploaded.is_empty());
}

#[test]
fn only_uploaded_files_that_come_back_are_hashed() {
    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    write_tree(
        root.path(),
        &[
            ("Makefile", "all:"),
            ("bin/deep/er/tool", "deep"),
            ("bin/tool.sh", "tool"),
            ("build/version.sh", "version"),
            ("out/build/not-uploaded.o", "object"),
            ("out/data/table.txt", "table"),
            ("out/report.txt", "report"),
            ("root.o", "object"),
            ("src/main.c", "int main(void) { return 0; }"),
        ],
    );
    symlink(root.path().join("Makefile"), root.path().join("bin/link")).unwrap();
    let mut transfer = TransferConfig::default();
    // Only the folder at the top, not `out/data/`.
    transfer.exclude_patterns.push("/data/".into());
    let pipeline = TransferPipeline::new(
        root.path().to_owned(),
        "returning-sources".into(),
        "identity".into(),
        transfer,
    );
    let names = |hashes: &BTreeMap<PathBuf, UploadedFile>| {
        hashes
            .keys()
            .map(|path| path.to_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let hashes = hash_returning_sources(&pipeline, root.path(), &make_patterns()).unwrap();
    assert_eq!(
        names(&hashes),
        [
            "bin/deep/er/tool",
            "bin/tool.sh",
            "out/data/table.txt",
            "out/report.txt",
            "root.o"
        ]
    );
    assert_eq!(
        hashes[Path::new("bin/tool.sh")],
        UploadedFile {
            hash: blake3::hash(b"tool").to_hex().to_string(),
            differed_here: false,
        }
    );
    // `build/` goes up only when Git tracks a file in it.
    // A user's own ignore file may name `build/`, hence `-f`.
    for args in [&["init", "-q"][..], &["add", "-f", "build/version.sh"][..]] {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(root.path())
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    }
    let tracked = hash_returning_sources(&pipeline, root.path(), &make_patterns()).unwrap();
    assert_eq!(
        names(&tracked),
        [
            "bin/deep/er/tool",
            "bin/tool.sh",
            "build/version.sh",
            "out/data/table.txt",
            "out/report.txt",
            "root.o"
        ]
    );
    // With room for three files, the deepest one is left out.
    let nearest = pipeline
        .uploaded_files_a_retrieval_returns(&make_patterns(), 3)
        .unwrap();
    assert_eq!(nearest.len(), 3);
    assert!(!nearest.contains(&PathBuf::from("bin/deep/er/tool")));
    // An exact output always comes back, even if somebody changed it here.
    let (_directory, mut session, _) = prepared_suitability_session_for(
        root.path(),
        Some(CompilationKind::Gcc),
        "gcc -c src/main.c -o root.o",
        &[],
    );
    session.keep_edits_to(hashes).unwrap();
    assert!(session.recipe.phases[0].uploaded.is_empty());
}

fn prepared_nested_suitability_session(
    local: &Path,
    native: bool,
) -> (tempfile::TempDir, RecoverySession, TransferPipeline) {
    if native {
        let fixture = prepared_suitability_session_for(
            local,
            Some(CompilationKind::Gcc),
            "gcc -c input.c -o build/nested/program.o",
            &[],
        );
        assert_eq!(
            fixture.1.recipe.phases[0]
                .native_outputs
                .as_ref()
                .unwrap()
                .required_files,
            BTreeSet::from([PathBuf::from("build/nested/program.o")])
        );
        fixture
    } else {
        prepared_suitability_session_for(
            local,
            Some(CompilationKind::Job),
            "true",
            &[PathBuf::from("build/nested")],
        )
    }
}

fn assert_suitability_preserved(
    session: &RecoverySession,
    recipe: &serde_json::Value,
    journal: &[u8],
) {
    assert!(!session.recipe.execution_started);
    assert!(session.recipe.prepared);
    assert!(!session.recipe.sources_released);
    assert_eq!(serde_json::to_value(&session.recipe).unwrap(), *recipe);
    assert_eq!(std::fs::read(&session.writer.path).unwrap(), journal);
    assert_acknowledged(session);
}

fn find_probe_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(".rch-pub-probe-"))
        })
        .collect()
}

#[test]
fn publication_suitability_checks_real_payload_after_short_and_interrupted_writes() {
    use std::cell::RefCell;
    use std::os::unix::fs::FileExt;

    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let written = RefCell::new(Vec::new());
    let mut calls = 0;
    let mut synced = Vec::new();
    publication_copy::probe_output_directory_with_io(
        root.path(),
        "short-writes",
        rustix::process::geteuid().as_raw(),
        |probe| {
            assert_eq!(std::fs::read(probe)?, *written.borrow());
            assert!(!written.borrow().is_empty());
            Ok(())
        },
        |file, bytes, offset| {
            calls += 1;
            if calls == 1 {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            assert_eq!(offset as usize, written.borrow().len());
            let count = file.write_at(&bytes[..bytes.len().min(257)], offset)?;
            written.borrow_mut().extend_from_slice(&bytes[..count]);
            Ok(count)
        },
        |file| {
            let metadata = file.metadata()?;
            synced.push(metadata.is_dir());
            if metadata.is_file() {
                assert_eq!(metadata.len() as usize, written.borrow().len());
                assert_eq!(metadata.mode() & 0o7777, 0o600);
            }
            file.sync_all()
        },
    )
    .unwrap();
    assert!(calls > 2, "the probe must complete the short writes");
    assert!(
        written.borrow().len() >= 4096,
        "probe actual data allocation"
    );
    assert_eq!(
        synced,
        [false, true],
        "payload sync precedes directory sync"
    );
    assert!(find_probe_files(root.path()).is_empty());
}

#[test]
fn publication_suitability_io_failures_clean_only_confirmed_owned_prefixes() {
    use std::os::unix::fs::FileExt;

    for failure in [
        "write-zero",
        "write",
        "partial-write",
        "file-sync",
        "directory-sync",
    ] {
        let root = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let sentinel = root.path().join("unowned-output");
        std::fs::write(&sentinel, b"preserve caller output").unwrap();
        let mut writes = 0;
        let mut observed = false;
        let error = publication_copy::probe_output_directory_with_io(
            root.path(),
            failure,
            rustix::process::geteuid().as_raw(),
            |_| {
                observed = true;
                Ok(())
            },
            |file, bytes, offset| {
                writes += 1;
                match failure {
                    "write-zero" => Ok(0),
                    "write" => Err(rustix::io::Errno::NOSPC.into()),
                    "partial-write" if writes == 1 => file.write_at(&bytes[..4], offset),
                    "partial-write" => Err(rustix::io::Errno::NOSPC.into()),
                    _ => file.write_at(bytes, offset),
                }
            },
            |file| {
                let directory = file.metadata()?.is_dir();
                if (failure == "file-sync" && !directory)
                    || (failure == "directory-sync" && directory)
                {
                    Err(rustix::io::Errno::IO.into())
                } else {
                    file.sync_all()
                }
            },
        )
        .unwrap_err();
        let expected = match failure {
            "file-sync" => "sync publication suitability probe",
            "directory-sync" => "sync publication destination directory",
            _ => "write publication suitability probe",
        };
        assert!(error.to_string().contains(expected), "{failure}: {error:#}");
        assert!(!observed, "failed I/O must not reach the success observer");
        assert!(find_probe_files(root.path()).is_empty(), "{failure}");
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"preserve caller output");
        if failure == "partial-write" {
            assert_eq!(writes, 2, "exercise cleanup after a real nonempty prefix");
        }
    }
}

#[test]
fn publication_suitability_preserves_corrupted_readback_evidence() {
    use std::cell::Cell;
    use std::os::unix::fs::FileExt;

    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let mut synced = Vec::new();
    let changed_byte = Cell::new(0);
    let error = publication_copy::probe_output_directory_with_io(
        root.path(),
        "changed-payload",
        rustix::process::geteuid().as_raw(),
        |_| panic!("corrupted readback must refuse before success"),
        File::write_at,
        |file| {
            synced.push(file.metadata()?.is_dir());
            let mut byte = [0];
            file.read_exact_at(&mut byte, 0)?;
            byte[0] ^= 0xff;
            changed_byte.set(byte[0]);
            file.write_all_at(&byte, 0)?;
            file.sync_all()
        },
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("probe contents changed; evidence retained"),
        "{error:#}"
    );
    assert_eq!(
        synced,
        [false],
        "readback must reject before directory sync"
    );
    let probes = find_probe_files(root.path());
    assert_eq!(probes.len(), 1);
    let changed = std::fs::read(&probes[0]).unwrap();
    assert!(changed.len() > 1);
    assert_eq!(changed[0], changed_byte.get());
}

#[test]
fn publication_suitability_sync_failure_preserves_replaced_probe_and_original() {
    use std::os::unix::fs::FileExt;

    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let displaced = root.path().join("displaced-owned-probe");
    let error = publication_copy::probe_output_directory_with_io(
        root.path(),
        "replaced-after-write",
        rustix::process::geteuid().as_raw(),
        |_| panic!("failed sync must refuse before success"),
        File::write_at,
        |file| {
            assert!(file.metadata()?.is_file());
            assert!(file.metadata()?.len() > 0);
            let probes = find_probe_files(root.path());
            assert_eq!(probes.len(), 1);
            std::fs::rename(&probes[0], &displaced)?;
            std::fs::write(&probes[0], b"unowned replacement")?;
            Err(rustix::io::Errno::IO.into())
        },
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("sync publication suitability probe"),
        "{error:#}"
    );
    let probes = find_probe_files(root.path());
    assert_eq!(probes.len(), 1);
    assert_eq!(std::fs::read(&probes[0]).unwrap(), b"unowned replacement");
    assert!(!std::fs::read(displaced).unwrap().is_empty());
}

/// Real Linux write failures, not a quota/NFS simulation. The child inherits
/// ignored SIGXFSZ so EFBIG must reach the preflight instead of killing it.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "current_thread")]
async fn publication_suitability_refuses_real_payload_write_failures_before_execution() {
    const CHILD: &str = "RCH_TEST_PUBLICATION_FSIZE_LIMIT";
    let Some(limit) = std::env::var_os(CHILD) else {
        for limit in [0, 8] {
            let output = tokio::time::timeout(
                Duration::from_secs(30),
                tokio::process::Command::new("sh")
                    .args(["-c", "trap '' XFSZ; exec \"$@\"", "rch-publication-limit-test"])
                    .arg(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "hook::transfer_orchestration::recovery::publication_runtime_tests::baseline_tests::publication_suitability_refuses_real_payload_write_failures_before_execution",
                        "--nocapture",
                        "--test-threads=1",
                    ])
                    .env(CHILD, limit.to_string())
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .expect("bounded publication-limit subprocess")
            .unwrap();
            assert_eq!(output.status.code(), Some(0), "limit {limit}: {output:?}");
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{output:?}"
            );
        }
        return;
    };
    let limit: u64 = limit.to_str().unwrap().parse().unwrap();
    assert!(matches!(limit, 0 | 8));
    let _guard = test_guard!();
    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let local = root.path().join("write-limited");
    std::fs::create_dir_all(&local).unwrap();
    let (_directory, mut session, _pipeline) = prepared_suitability_session(&local);
    let before_recipe = serde_json::to_value(&session.recipe).unwrap();
    let before_disk = std::fs::read(&session.writer.path).unwrap();

    struct RestoreLimit(rustix::process::Rlimit);
    impl Drop for RestoreLimit {
        fn drop(&mut self) {
            rustix::process::setrlimit(rustix::process::Resource::Fsize, self.0)
                .expect("restore child file-size limit");
        }
    }
    let original = rustix::process::getrlimit(rustix::process::Resource::Fsize);
    let restore = RestoreLimit(original);
    rustix::process::setrlimit(
        rustix::process::Resource::Fsize,
        rustix::process::Rlimit {
            current: Some(limit),
            maximum: original.maximum,
        },
    )
    .unwrap();
    let empty = File::create(local.join("empty-create-still-works")).unwrap();
    assert_eq!(empty.metadata().unwrap().len(), 0);
    let outcome = session.verify_publication_suitability().await;
    drop(restore);

    let error = outcome.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("write publication suitability probe"),
        "{error:#}"
    );
    assert!(
        error
            .chain()
            .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
            .any(|cause| cause.raw_os_error() == Some(rustix::io::Errno::FBIG.raw_os_error())),
        "the actual write error must be preserved: {error:#}"
    );
    assert!(!session.recipe.execution_started);
    assert_eq!(
        serde_json::to_value(&session.recipe).unwrap(),
        before_recipe
    );
    assert_eq!(std::fs::read(&session.writer.path).unwrap(), before_disk);
    assert!(find_probe_files(&local).is_empty());
    // No recipe was consumed: the same prepared invocation can enter execution
    // once the filesystem accepts payloads. This filesystem/journal regression
    // does not start a remote workload.
    session.verify_publication_suitability().await.unwrap();
    session.starting_execution().unwrap();
    assert!(reload(&session).recipe.execution_started);
}

#[tokio::test(flavor = "current_thread")]
async fn publication_suitability_allows_current_owner_and_preserves_full_publication_and_reopen() {
    let _guard = test_guard!();
    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let local = root.path().join("caller");
    std::fs::create_dir_all(&local).unwrap();
    std::fs::write(local.join("source-sentinel"), b"not an artifact").unwrap();
    let (_directory, mut session, pipeline) = prepared_suitability_session(&local);
    session.verify_publication_suitability().await.unwrap();
    assert!(find_probe_files(&local).is_empty());
    assert!(!session.recipe.execution_started);
    assert_acknowledged(&session);

    // The fixture's Cargo-default project phase precedes the result phase.
    let phase_index = session
        .recipe
        .phases
        .iter()
        .position(|phase| phase.name == "result:doc")
        .unwrap();
    session.staging_pipeline("result:doc", &pipeline).unwrap();
    let stage = session.stage(phase_index);
    std::fs::create_dir_all(stage.join("doc")).unwrap();
    std::fs::write(stage.join(relative(0)), bytes(0)).unwrap();
    session.starting_execution().unwrap();
    session.completed(0).unwrap();
    let mut reopened = reload(&session);
    reopened.publish("result:doc").await.unwrap();
    reopened.returned(0).unwrap();
    assert_phase_docs(&reopened, phase_index, 1);
    assert_eq!(reopened.recipe.returned, Some(0));
}

#[tokio::test(flavor = "current_thread")]
async fn publication_suitability_probes_nearest_existing_prefix_without_creating_missing_suffix() {
    let _guard = test_guard!();
    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let existing = root.path().join("existing");
    std::fs::create_dir_all(&existing).unwrap();
    let local = existing.join("missing/nested/target");
    let (_directory, mut session, pipeline) = prepared_suitability_session(&local);
    let observed_parent = Arc::new(std::sync::Mutex::new(None));
    let observed_parent_for_obs = Arc::clone(&observed_parent);
    let uid = rustix::process::geteuid().as_raw();
    session
        .verify_publication_suitability_with(uid, move |probe| {
            *observed_parent_for_obs.lock().unwrap() = probe.parent().map(Path::to_path_buf);
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(
        *observed_parent.lock().unwrap(),
        Some(existing.canonicalize().unwrap())
    );
    assert!(!existing.join("missing").exists());
    assert!(find_probe_files(&existing).is_empty());

    let phase_index = session
        .recipe
        .phases
        .iter()
        .position(|phase| phase.name == "result:doc")
        .unwrap();
    session.staging_pipeline("result:doc", &pipeline).unwrap();
    let stage = session.stage(phase_index);
    std::fs::create_dir_all(stage.join("doc")).unwrap();
    std::fs::write(stage.join(relative(0)), bytes(0)).unwrap();
    std::fs::create_dir_all(&local).unwrap();
    std::fs::write(local.join("source-sentinel"), b"not an artifact").unwrap();
    session.starting_execution().unwrap();
    session.completed(0).unwrap();
    session.publish("result:doc").await.unwrap();
    assert_phase_docs(&session, phase_index, 1);
}

#[tokio::test(flavor = "current_thread")]
async fn publication_suitability_refuses_dangling_symlink_prefix_before_execution() {
    let _guard = test_guard!();
    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let dangling = root.path().join("dangling-usb");
    symlink(root.path().join("absent-volume"), &dangling).unwrap();
    let local = dangling.join("project/target");
    let (_directory, mut session, _pipeline) = prepared_suitability_session(&local);
    let before_recipe = serde_json::to_value(&session.recipe).unwrap();
    let before_disk = std::fs::read(&session.writer.path).unwrap();
    let error = session.verify_publication_suitability().await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("cannot resolve existing output root entry"),
        "{error:#}"
    );
    assert!(!session.recipe.execution_started);
    assert_eq!(
        serde_json::to_value(&session.recipe).unwrap(),
        before_recipe
    );
    assert_eq!(std::fs::read(&session.writer.path).unwrap(), before_disk);
    // The refused session is still cancellable preparation: the cancel path
    // journals the cancellation before its remote half, which this fixture's
    // unresolvable worker host must fail.
    let error = cancel_preparation(&session.writer, 1).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("cannot cancel durable source intent"),
        "{error:#}"
    );
    assert!(load_recipe(&session.writer).unwrap().preparation_cancelled);
}

#[tokio::test(flavor = "current_thread")]
async fn publication_suitability_refuses_retargeted_root_during_probe() {
    let _guard = test_guard!();
    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let first = root.path().join("first-target");
    let second = root.path().join("second-target");
    std::fs::create_dir_all(&first).unwrap();
    std::fs::create_dir_all(&second).unwrap();
    let linked = root.path().join("linked-target");
    symlink(&first, &linked).unwrap();
    let local = linked.join("missing-suffix");
    let (_directory, mut session, _pipeline) = prepared_suitability_session(&local);
    let before_recipe = serde_json::to_value(&session.recipe).unwrap();
    let before_disk = std::fs::read(&session.writer.path).unwrap();
    let rebind = root.path().join("rebind-target");
    symlink(&second, &rebind).unwrap();
    let linked_for_obs = linked.clone();
    let uid = rustix::process::geteuid().as_raw();
    let error = session
        .verify_publication_suitability_with(uid, move |_| {
            std::fs::rename(&rebind, &linked_for_obs)?;
            Ok(())
        })
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("output publication root changed during suitability probe"),
        "{error:#}"
    );
    assert!(!session.recipe.execution_started);
    assert!(find_probe_files(&first).is_empty());
    assert!(find_probe_files(&second).is_empty());
    assert_eq!(
        serde_json::to_value(&session.recipe).unwrap(),
        before_recipe
    );
    assert_eq!(std::fs::read(&session.writer.path).unwrap(), before_disk);
}

#[tokio::test(flavor = "current_thread")]
async fn publication_suitability_refuses_injected_wrong_uid_and_preserves_probe_evidence() {
    // Injected expected-UID test (models a writable NFS mount that maps newly
    // created 0600 files to a non-caller UID; distinct from live Mac/NFS runs).
    let _guard = test_guard!();
    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let local = root.path().join("nfs-mapped");
    std::fs::create_dir_all(&local).unwrap();
    let (_directory, mut session, _pipeline) = prepared_suitability_session(&local);
    let before_recipe = serde_json::to_value(&session.recipe).unwrap();
    let before_disk = std::fs::read(&session.writer.path).unwrap();
    let wrong_uid = rustix::process::geteuid().as_raw() ^ 1;
    let error = session
        .verify_publication_suitability_with(wrong_uid, |_| Ok(()))
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("publication copy identity, length, permissions or links changed"),
        "{error:#}"
    );
    assert!(!session.recipe.execution_started);
    let probes = find_probe_files(&local);
    assert_eq!(
        probes.len(),
        1,
        "wrong-UID probe evidence must be preserved"
    );
    assert!(probes[0].is_file());
    assert_eq!(
        serde_json::to_value(&session.recipe).unwrap(),
        before_recipe
    );
    assert_eq!(std::fs::read(&session.writer.path).unwrap(), before_disk);
}

#[tokio::test(flavor = "current_thread")]
async fn publication_suitability_refuses_changed_mode_and_preserves_probe_evidence() {
    use std::os::unix::fs::PermissionsExt;
    let _guard = test_guard!();
    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let local = root.path().join("mode-changed");
    std::fs::create_dir_all(&local).unwrap();
    let (_directory, mut session, _pipeline) = prepared_suitability_session(&local);
    let uid = rustix::process::geteuid().as_raw();
    let error = session
        .verify_publication_suitability_with(uid, |probe| {
            std::fs::set_permissions(probe, std::fs::Permissions::from_mode(0o644))?;
            Ok(())
        })
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("publication copy identity, length, permissions or links changed"),
        "{error:#}"
    );
    assert!(!session.recipe.execution_started);
    let probes = find_probe_files(&local);
    assert_eq!(probes.len(), 1);
    assert_eq!(
        std::fs::metadata(&probes[0]).unwrap().mode() & 0o7777,
        0o644
    );
}

#[tokio::test(flavor = "current_thread")]
async fn publication_suitability_refuses_additional_hard_link_and_preserves_probe_evidence() {
    let _guard = test_guard!();
    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let local = root.path().join("linked-probe");
    std::fs::create_dir_all(&local).unwrap();
    let extra = local.join("extra-link");
    let extra_for_obs = extra.clone();
    let (_directory, mut session, _pipeline) = prepared_suitability_session(&local);
    let uid = rustix::process::geteuid().as_raw();
    let error = session
        .verify_publication_suitability_with(uid, move |probe| {
            std::fs::hard_link(probe, &extra_for_obs)?;
            Ok(())
        })
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("publication copy identity, length, permissions or links changed"),
        "{error:#}"
    );
    assert!(!session.recipe.execution_started);
    let probes = find_probe_files(&local);
    assert_eq!(probes.len(), 1);
    assert!(probes[0].is_file());
    assert!(extra.is_file());
}

#[tokio::test(flavor = "current_thread")]
async fn publication_suitability_refuses_replaced_probe_name_and_preserves_replacement() {
    let _guard = test_guard!();
    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let local = root.path().join("replaced-probe");
    std::fs::create_dir_all(&local).unwrap();
    let moved = local.join("moved-original-probe");
    let moved_for_obs = moved.clone();
    let (_directory, mut session, _pipeline) = prepared_suitability_session(&local);
    let uid = rustix::process::geteuid().as_raw();
    let error = session
        .verify_publication_suitability_with(uid, move |probe| {
            std::fs::rename(probe, &moved_for_obs)?;
            std::fs::write(probe, b"unowned replacement")?;
            Ok(())
        })
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("publication copy identity, length, permissions or links changed"),
        "{error:#}"
    );
    assert!(!session.recipe.execution_started);
    let probes = find_probe_files(&local);
    assert_eq!(probes.len(), 1);
    assert_eq!(std::fs::read(&probes[0]).unwrap(), b"unowned replacement");
    assert!(moved.is_file());
}

#[tokio::test(flavor = "current_thread")]
async fn publication_suitability_refuses_substituted_parent_and_preserves_entries() {
    let _guard = test_guard!();
    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let local = root.path().join("substituted-parent");
    std::fs::create_dir_all(&local).unwrap();
    let displaced = root.path().join("displaced-parent");
    let displaced_for_obs = displaced.clone();
    let local_for_obs = local.clone();
    let (_directory, mut session, _pipeline) = prepared_suitability_session(&local);
    let uid = rustix::process::geteuid().as_raw();
    let error = session
        .verify_publication_suitability_with(uid, move |_| {
            std::fs::rename(&local_for_obs, &displaced_for_obs)?;
            std::fs::create_dir_all(&local_for_obs)?;
            std::fs::write(local_for_obs.join("unowned-entry"), b"keep")?;
            Ok(())
        })
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("publication copy directory changed"),
        "{error:#}"
    );
    assert!(!session.recipe.execution_started);
    assert_eq!(std::fs::read(local.join("unowned-entry")).unwrap(), b"keep");
    assert_eq!(find_probe_files(&displaced).len(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn publication_suitability_cancellation_and_consumed_session_guards_preserve_invariants() {
    let _guard = test_guard!();
    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let local = root.path().join("cancellation-suitability");
    std::fs::create_dir_all(&local).unwrap();
    let (_directory, mut session, _pipeline) = prepared_suitability_session(&local);
    let uid = rustix::process::geteuid().as_raw();

    // Cooperative cancellation cleans up our owned probe and leaves the journal untouched.
    let error = session
        .verify_publication_suitability_with(uid, |probe| {
            assert!(!std::fs::read(probe)?.is_empty());
            Err(publication_runtime::PublicationCancelled.into())
        })
        .await
        .unwrap_err();
    assert!(error.to_string().contains("cancelled"), "{error:#}");
    assert!(find_probe_files(&local).is_empty());
    assert!(!session.recipe.execution_started);
    assert_acknowledged(&session);

    // Dropped-future cancellation drains the worker, cleans up the owned probe,
    // and releases the output-root lock.
    let (ready, started) = tokio::sync::oneshot::channel();
    let mut ready = Some(ready);
    {
        let mut suitability = Box::pin(session.verify_publication_suitability_with(
            uid,
            move |probe| {
                assert!(!std::fs::read(probe)?.is_empty());
                if let Some(ready) = ready.take() {
                    let _ = ready.send(());
                    let deadline = std::time::Instant::now() + Duration::from_secs(3);
                    loop {
                        publication_runtime::checkpoint()?;
                        anyhow::ensure!(
                            std::time::Instant::now() < deadline,
                            "suitability cancellation was not polled"
                        );
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
                Ok(())
            },
        ));
        tokio::select! {
            result = &mut suitability => panic!("suitability escaped cancellation gate: {result:?}"),
            started = started => started.unwrap(),
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(25), suitability)
                .await
                .is_err()
        );
    }
    assert!(find_probe_files(&local).is_empty());
    assert!(!session.recipe.execution_started);
    assert_acknowledged(&session);
    let lock = tokio::time::timeout(Duration::from_secs(1), lock_output_root(&local))
        .await
        .unwrap()
        .unwrap();
    drop(lock);

    // Upfront consumed/cancelled/released session guards refuse before probing
    // and without mutating the recipe or persisted journal.
    for mutate in [
        |r: &mut RecoveryRecipe| r.prepared = false,
        |r: &mut RecoveryRecipe| r.execution_started = true,
        |r: &mut RecoveryRecipe| r.preparation_cancelled = true,
        |r: &mut RecoveryRecipe| r.sources_released = true,
        |r: &mut RecoveryRecipe| r.pair_released = true,
        |r: &mut RecoveryRecipe| r.tree_retired = true,
        |r: &mut RecoveryRecipe| r.retired = true,
        |r: &mut RecoveryRecipe| r.exit_code = Some(0),
        |r: &mut RecoveryRecipe| r.returned = Some(0),
        |r: &mut RecoveryRecipe| r.phases[0].complete = true,
    ] {
        let original = session.recipe.clone();
        let before_disk = std::fs::read(&session.writer.path).unwrap();
        mutate(&mut session.recipe);
        let mutated_snapshot = serde_json::to_value(&session.recipe).unwrap();
        let probed = Arc::new(AtomicUsize::new(0));
        let probed_for_obs = Arc::clone(&probed);
        let error = session
            .verify_publication_suitability_with(uid, move |_| {
                probed_for_obs.fetch_add(1, Ordering::Release);
                Ok(())
            })
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains(
                "pre-execution publication suitability requires an unconsumed prepared session"
            ),
            "{error:#}"
        );
        assert_eq!(probed.load(Ordering::Acquire), 0);
        assert!(find_probe_files(&local).is_empty());
        assert_eq!(
            serde_json::to_value(&session.recipe).unwrap(),
            mutated_snapshot
        );
        assert_eq!(std::fs::read(&session.writer.path).unwrap(), before_disk);
        session.recipe = original;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn publication_suitability_refuses_known_native_and_job_destination_ancestors() {
    let _guard = test_guard!();
    for native in [true, false] {
        for defect in ["symlink", "dangling-symlink", "file"] {
            let root = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let local = root.path().join("caller");
            std::fs::create_dir_all(local.join("build")).unwrap();
            let nested = local.join("build/nested");
            let outside = root.path().join("outside");
            std::fs::create_dir_all(&outside).unwrap();
            std::fs::write(outside.join("sentinel"), b"untouched").unwrap();
            match defect {
                "symlink" => symlink(&outside, &nested).unwrap(),
                "dangling-symlink" => symlink(outside.join("missing"), &nested).unwrap(),
                "file" => std::fs::write(&nested, b"not a directory").unwrap(),
                _ => unreachable!(),
            }
            let inode = std::fs::symlink_metadata(&nested).unwrap().ino();
            let (_directory, mut session, _pipeline) =
                prepared_nested_suitability_session(&local, native);
            let before_recipe = serde_json::to_value(&session.recipe).unwrap();
            let before_disk = std::fs::read(&session.writer.path).unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let calls_for_obs = Arc::clone(&calls);
            let uid = rustix::process::geteuid().as_raw();
            let error = session
                .verify_publication_suitability_with(uid, move |_| {
                    calls_for_obs.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains("output ancestor"),
                "native={native}, defect={defect}: {error:#}"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            assert_suitability_preserved(&session, &before_recipe, &before_disk);
            assert_eq!(std::fs::symlink_metadata(&nested).unwrap().ino(), inode);
            assert_eq!(
                std::fs::read(outside.join("sentinel")).unwrap(),
                b"untouched"
            );
            assert!(find_probe_files(&local).is_empty());
            assert!(find_probe_files(&outside).is_empty());
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn publication_suitability_refuses_nonregular_known_native_output_leaves() {
    let _guard = test_guard!();
    for defect in ["directory", "symlink", "dangling-symlink"] {
        let root = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let local = root.path().join("caller");
        let parent = local.join("build/nested");
        std::fs::create_dir_all(&parent).unwrap();
        let output = parent.join("program.o");
        let outside = root.path().join("unowned-output");
        std::fs::write(&outside, b"untouched").unwrap();
        match defect {
            "directory" => std::fs::create_dir(&output).unwrap(),
            "symlink" => symlink(&outside, &output).unwrap(),
            "dangling-symlink" => symlink(root.path().join("missing"), &output).unwrap(),
            _ => unreachable!(),
        }
        let inode = std::fs::symlink_metadata(&output).unwrap().ino();
        let (_directory, mut session, _pipeline) =
            prepared_nested_suitability_session(&local, true);
        let before_recipe = serde_json::to_value(&session.recipe).unwrap();
        let before_disk = std::fs::read(&session.writer.path).unwrap();
        let error = session.verify_publication_suitability().await.unwrap_err();
        assert!(
            error.to_string().contains("output is not a regular file"),
            "defect={defect}: {error:#}"
        );
        assert_suitability_preserved(&session, &before_recipe, &before_disk);
        assert_eq!(std::fs::symlink_metadata(&output).unwrap().ino(), inode);
        assert_eq!(std::fs::read(&outside).unwrap(), b"untouched");
        assert!(find_probe_files(&local).is_empty());
        assert!(find_probe_files(&parent).is_empty());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn publication_suitability_probes_only_declared_nested_prefixes_once() {
    let _guard = test_guard!();
    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let physical = root.path().join("physical");
    let existing = physical.join("build");
    std::fs::create_dir_all(&existing).unwrap();
    let local = root.path().join("caller-symlink");
    symlink(&physical, &local).unwrap();
    symlink(
        root.path().join("unrelated-missing"),
        local.join("unrelated"),
    )
    .unwrap();
    let (_directory, mut session, _pipeline) = prepared_suitability_session_for(
        &local,
        Some(CompilationKind::Gcc),
        "gcc -c input.c -o build/nested/program.o -MMD -MF build/nested/program.d",
        &[PathBuf::from("build/nested/report")],
    );
    assert_eq!(
        session.recipe.phases[0]
            .native_outputs
            .as_ref()
            .unwrap()
            .required_files,
        BTreeSet::from([
            PathBuf::from("build/nested/program.o"),
            PathBuf::from("build/nested/program.d"),
        ])
    );
    let before_recipe = serde_json::to_value(&session.recipe).unwrap();
    let before_disk = std::fs::read(&session.writer.path).unwrap();
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let observed_for_obs = Arc::clone(&observed);
    let uid = rustix::process::geteuid().as_raw();
    session
        .verify_publication_suitability_with(uid, move |probe| {
            observed_for_obs
                .lock()
                .unwrap()
                .push(probe.parent().unwrap().to_path_buf());
            Ok(())
        })
        .await
        .unwrap();
    let observed = observed.lock().unwrap();
    assert_eq!(
        observed.len(),
        2,
        "shared missing suffixes need only one probe"
    );
    assert_eq!(
        observed.iter().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from([
            physical.canonicalize().unwrap(),
            existing.canonicalize().unwrap(),
        ])
    );
    assert!(!existing.join("nested").exists());
    assert!(
        std::fs::symlink_metadata(local.join("unrelated"))
            .unwrap()
            .is_symlink()
    );
    assert!(find_probe_files(&physical).is_empty());
    assert!(find_probe_files(&existing).is_empty());
    assert_suitability_preserved(&session, &before_recipe, &before_disk);
    drop(observed);
    session.starting_execution().unwrap();
    assert!(reload(&session).recipe.execution_started);
}

#[tokio::test(flavor = "current_thread")]
async fn publication_suitability_accepts_read_only_regular_native_predecessors() {
    use std::os::unix::fs::PermissionsExt;

    let _guard = test_guard!();
    let root = tempfile::Builder::new()
        .disable_cleanup(true)
        .tempdir()
        .unwrap();
    let local = root.path().join("caller");
    let parent = local.join("build/nested");
    std::fs::create_dir_all(&parent).unwrap();
    let output = parent.join("program.o");
    std::fs::write(&output, b"previous output").unwrap();
    std::fs::set_permissions(&output, std::fs::Permissions::from_mode(0o444)).unwrap();
    let (_directory, mut session, _pipeline) = prepared_nested_suitability_session(&local, true);
    session.verify_publication_suitability().await.unwrap();
    assert_eq!(std::fs::read(&output).unwrap(), b"previous output");
    assert_eq!(std::fs::metadata(&output).unwrap().mode() & 0o7777, 0o444);
    assert!(find_probe_files(&parent).is_empty());
    assert_acknowledged(&session);
    session.starting_execution().unwrap();
    assert!(reload(&session).recipe.execution_started);
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "current_thread")]
async fn publication_suitability_refuses_protected_native_and_job_parents_before_execution() {
    use std::os::unix::fs::PermissionsExt;

    const CHILD: &str = "RCH_TEST_PUBLICATION_NESTED_PERMISSION";
    if rustix::process::geteuid().as_raw() == 0 && std::env::var_os(CHILD).is_none() {
        // Root bypasses DAC write permissions. Exercise the real filesystem
        // refusal in an isolated unprivileged child, not an injected error.
        // The child needs a world-writable sticky directory for its cwd,
        // TMPDIR and state. Some root workers keep /tmp private (vmi1152480:
        // 0700), so take the first standard one that is actually shared.
        let shared = ["/tmp", "/var/tmp", "/dev/shm"]
            .into_iter()
            .map(Path::new)
            .find(|path| {
                std::fs::metadata(path)
                    .is_ok_and(|metadata| metadata.is_dir() && metadata.mode() & 0o1777 == 0o1777)
            })
            .expect(
                "no world-writable sticky /tmp, /var/tmp or /dev/shm for the unprivileged child",
            );
        let state = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir_in(shared)
            .unwrap();
        std::fs::set_permissions(state.path(), std::fs::Permissions::from_mode(0o733)).unwrap();
        // Root workers build below private directories (vmi hosts: /data/tmp
        // is root:root 0700), so uid 65534 cannot walk to current_exe() and
        // exec fails with EACCES. Exec the image through an inherited
        // descriptor instead: the kernel still applies the image's own
        // execute permission and every filesystem check in the child.
        let image = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        // dup leaves O_CLOEXEC clear; close it right after spawn so no other
        // concurrently spawned test process keeps inheriting it.
        let inherited = rustix::io::dup(&image).unwrap();
        let child = tokio::process::Command::new(format!(
            "/proc/self/fd/{}",
            std::os::fd::AsRawFd::as_raw_fd(&inherited)
        ))
        .args([
            "--exact",
            "hook::transfer_orchestration::recovery::publication_runtime_tests::baseline_tests::publication_suitability_refuses_protected_native_and_job_parents_before_execution",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .env("TMPDIR", shared)
        .env("RCH_STATE_HOME", state.path().join("state"))
        .current_dir(shared)
        .uid(65534)
        .gid(65534)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
        drop(inherited);
        drop(image);
        let output = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
            .await
            .expect("bounded unprivileged publication subprocess")
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}"
        );
        return;
    }
    assert_ne!(rustix::process::geteuid().as_raw(), 0);
    let _guard = test_guard!();
    for native in [true, false] {
        let root = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let local = root.path().join("caller");
        let parent = local.join("build/nested");
        std::fs::create_dir_all(&parent).unwrap();
        std::fs::write(local.join("root-is-writable"), b"caller owns root").unwrap();
        std::fs::write(parent.join("sentinel"), b"untouched").unwrap();
        let (_directory, mut session, _pipeline) =
            prepared_nested_suitability_session(&local, native);
        let before_recipe = serde_json::to_value(&session.recipe).unwrap();
        let before_disk = std::fs::read(&session.writer.path).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o555)).unwrap();
        let outcome = session.verify_publication_suitability().await;
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        let error = outcome.unwrap_err();
        assert!(
            error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied)
                    || cause.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::ACCESS)
            }),
            "native={native}: the actual permission error must survive: {error:#}"
        );
        assert_suitability_preserved(&session, &before_recipe, &before_disk);
        assert_eq!(
            std::fs::read(parent.join("sentinel")).unwrap(),
            b"untouched"
        );
        assert!(find_probe_files(&local).is_empty());
        assert!(find_probe_files(&parent).is_empty());
        session.verify_publication_suitability().await.unwrap();
        assert_suitability_preserved(&session, &before_recipe, &before_disk);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn publication_suitability_preserves_changed_nested_probes_and_parents() {
    use std::os::unix::fs::PermissionsExt;

    let _guard = test_guard!();
    for replacement in ["mode", "file", "parent"] {
        let root = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let local = root.path().join("caller");
        let parent = local.join("build/nested");
        std::fs::create_dir_all(&parent).unwrap();
        let canonical_parent = parent.canonicalize().unwrap();
        let displaced = local.join("displaced");
        let parent_for_obs = parent.clone();
        let displaced_for_obs = displaced.clone();
        let (_directory, mut session, _pipeline) =
            prepared_nested_suitability_session(&local, true);
        let before_recipe = serde_json::to_value(&session.recipe).unwrap();
        let before_disk = std::fs::read(&session.writer.path).unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let error = session
            .verify_publication_suitability_with(uid, move |probe| {
                if probe.parent() != Some(canonical_parent.as_path()) {
                    return Ok(());
                }
                match replacement {
                    "mode" => {
                        std::fs::set_permissions(probe, std::fs::Permissions::from_mode(0o644))?;
                    }
                    "file" => {
                        std::fs::rename(probe, &displaced_for_obs)?;
                        std::fs::write(probe, b"unowned replacement")?;
                    }
                    "parent" => {
                        std::fs::rename(&parent_for_obs, &displaced_for_obs)?;
                        std::fs::create_dir(&parent_for_obs)?;
                        std::fs::write(parent_for_obs.join("unowned-entry"), b"keep")?;
                    }
                    _ => unreachable!(),
                }
                Ok(())
            })
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("publication copy"),
            "replacement={replacement}: {error:#}"
        );
        assert_suitability_preserved(&session, &before_recipe, &before_disk);
        assert!(find_probe_files(&local).is_empty());
        match replacement {
            "mode" => {
                let probes = find_probe_files(&parent);
                assert_eq!(probes.len(), 1);
                assert_eq!(
                    std::fs::metadata(&probes[0]).unwrap().mode() & 0o7777,
                    0o644
                );
            }
            "file" => {
                let probes = find_probe_files(&parent);
                assert_eq!(probes.len(), 1);
                assert_eq!(std::fs::read(&probes[0]).unwrap(), b"unowned replacement");
                assert!(displaced.is_file());
            }
            "parent" => {
                assert_eq!(
                    std::fs::read(parent.join("unowned-entry")).unwrap(),
                    b"keep"
                );
                assert_eq!(find_probe_files(&displaced).len(), 1);
            }
            _ => unreachable!(),
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn publication_suitability_rechecks_earlier_destinations_after_later_probes() {
    use std::os::unix::fs::PermissionsExt;

    let _guard = test_guard!();
    for replacement in ["symlink", "directory"] {
        let root = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let local = root.path().join("caller");
        let first = local.join("build/alpha");
        let last = local.join("build/zeta");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&last).unwrap();
        std::fs::write(first.join("program"), b"previous output").unwrap();
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("sentinel"), b"untouched").unwrap();
        let displaced = local.join("displaced-alpha");
        let canonical_first = first.canonicalize().unwrap();
        let canonical_last = last.canonicalize().unwrap();
        let observed = Arc::new(std::sync::Mutex::new(BTreeSet::new()));
        let observed_for_obs = Arc::clone(&observed);
        let first_for_obs = first.clone();
        let displaced_for_obs = displaced.clone();
        let outside_for_obs = outside.clone();
        let last_for_obs = canonical_last.clone();
        let (_directory, mut session, _pipeline) = prepared_suitability_session_for(
            &local,
            Some(CompilationKind::Gcc),
            "gcc input.c -o build/alpha/program -MMD -MF build/zeta/program.d",
            &[],
        );
        let before_recipe = serde_json::to_value(&session.recipe).unwrap();
        let before_disk = std::fs::read(&session.writer.path).unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let error = session
            .verify_publication_suitability_with(uid, move |probe| {
                let parent = probe.parent().unwrap();
                observed_for_obs
                    .lock()
                    .unwrap()
                    .insert(parent.to_path_buf());
                if parent == last_for_obs {
                    std::fs::rename(&first_for_obs, &displaced_for_obs)?;
                    if replacement == "symlink" {
                        symlink(&outside_for_obs, &first_for_obs)?;
                    } else {
                        std::fs::create_dir(&first_for_obs)?;
                        std::fs::write(first_for_obs.join("unowned-entry"), b"keep")?;
                        std::fs::set_permissions(
                            &first_for_obs,
                            std::fs::Permissions::from_mode(0o555),
                        )?;
                    }
                }
                Ok(())
            })
            .await
            .unwrap_err();
        let expected = if replacement == "symlink" {
            "output ancestor is a symlink"
        } else {
            "output publication directory changed during suitability probe"
        };
        assert!(
            error.to_string().contains(expected),
            "replacement={replacement}: {error:#}"
        );
        let observed = observed.lock().unwrap();
        assert!(observed.contains(&canonical_first));
        assert!(observed.contains(&canonical_last));
        assert_suitability_preserved(&session, &before_recipe, &before_disk);
        assert_eq!(
            std::fs::read(displaced.join("program")).unwrap(),
            b"previous output"
        );
        assert_eq!(
            std::fs::read(outside.join("sentinel")).unwrap(),
            b"untouched"
        );
        if replacement == "symlink" {
            assert!(std::fs::symlink_metadata(&first).unwrap().is_symlink());
        } else {
            assert_eq!(std::fs::read(first.join("unowned-entry")).unwrap(), b"keep");
            assert_eq!(std::fs::metadata(&first).unwrap().mode() & 0o7777, 0o555);
        }
        assert!(find_probe_files(&displaced).is_empty());
        assert!(find_probe_files(&last).is_empty());
        assert!(find_probe_files(&outside).is_empty());
    }
}
