//! Real native SQLite, blob and pack fixtures. Only monotonic time is injected.
use super::*;
use crate::blob_store::{
    DurabilityPolicy, PackedPutOutcome, PutLimits, PutOutcome, put_encoded_representation,
    put_if_absent, put_packed_members,
};
use crate::digest_set::{DigestRequest, digest_set};
use crate::metadata_store::{QuarantineScope, SqlEngine, digest_key};
use crate::startup_reconciliation::MountLock;
use std::os::unix::fs::{PermissionsExt, symlink};

struct Fixture {
    store: SqlMetadataStore<RusqliteEngine>,
    layout: BlobStoreLayout,
    root: PathBuf,
    mount: MountLock,
    _directory: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let mount = MountLock::acquire(&root).unwrap();
        let layout = BlobStoreLayout::open(&root.join("blobs")).unwrap();
        let store =
            SqlMetadataStore::open(RusqliteEngine::open(&root.join("meta.sqlite")).unwrap())
                .unwrap();
        Self {
            store,
            layout,
            root,
            mount,
            _directory: directory,
        }
    }

    fn put(&mut self, bytes: &[u8]) -> (TypedDigest, PathBuf) {
        let object = digest_set(bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        put_if_absent(
            &self.layout,
            &mut self.store,
            &object,
            &mut &bytes[..],
            PutLimits::default(),
            DurabilityPolicy::FULL,
        )
        .unwrap();
        let path = self.layout.published_path(&object, RAW_PROFILE_V1, &object);
        (object, path)
    }

    fn pack(&mut self) -> (TypedDigest, TypedDigest, PackedPutOutcome) {
        let first = b"small manifest";
        let second = b"small transcript";
        let digest = |bytes: &[u8]| {
            digest_set(bytes, DigestRequest::default(), None)
                .unwrap()
                .atp_content_id
        };
        let member = digest(first);
        let other = digest(second);
        let packed = put_packed_members(
            &self.layout,
            &mut self.store,
            &[
                (member.clone(), first.as_slice()),
                (other.clone(), second.as_slice()),
            ],
            DurabilityPolicy::FULL,
        )
        .unwrap();
        (member, other, packed)
    }

    fn sweep(
        &mut self,
        collector: &mut Reclaimer,
        at: Instant,
        world: &GcWorld,
        limit: usize,
    ) -> Result<ReclaimReport, String> {
        let root = &self.root;
        let mount = &self.mount;
        collector.sweep_clock(
            &mut self.store,
            ReclaimContext {
                cas_root: root,
                layout: &self.layout,
                verify_owner: &|_| mount.verify(root),
            },
            ReclaimOptions {
                grace: Duration::from_secs(10),
                limit,
                world,
                mode: GcMode::Normal,
            },
            &|| at,
        )
    }
}

#[test]
fn shared_physical_gc_defers_for_legacy_publications_without_winner_edges() {
    use crate::metadata_store::{AuthorityRow, CommitOutcome, PublicationRow, ResultKindTag};

    for legacy in [true, false] {
        let mut fixture = Fixture::new();
        let (manifest, _) = fixture.put(b"manifest");
        let (evidence, evidence_path) = fixture.put(b"evidence");
        let (output, output_path) = fixture.put(b"compiler output");
        fixture.put(b"unrelated");
        let authority = TypedDigest {
            algorithm: DigestAlgorithm::Sha256V1,
            domain: "rabs.authority.sha256.v1",
            bytes: [1; 32],
        };
        let store = &mut fixture.store;
        store
            .acquire_authority(&AuthorityRow {
                digest: authority.clone(),
                cluster_id: "gc".into(),
                incarnation: 1,
                term: 1,
                acquired_seq: 1,
            })
            .unwrap();
        let row = PublicationRow {
            action_key: TypedDigest {
                domain: "rabs.action-key.sha256.v1",
                ..authority.clone()
            },
            descriptor_digest: TypedDigest {
                domain: "rabs.descriptor.sha256.v1",
                ..authority.clone()
            },
            manifest_digest: manifest.clone(),
            evidence_digest: evidence.clone(),
            winner_generation: 1,
            winner_attempt: 1,
            result_kind: ResultKindTag::Success,
            pin_id: 1,
            pin_owner: "coordinator".into(),
            provisional_ancestors: Vec::new(),
        };
        if legacy {
            assert_eq!(
                store.commit_publication(&authority, None, &row).unwrap(),
                CommitOutcome::Committed
            );
            // Later evidence cannot prove which outputs an older pin protects.
            store
                .add_object_edge(&manifest, &evidence, "action-evidence")
                .unwrap();
        } else {
            assert_eq!(
                store
                    .commit_publication_with_closure(&authority, None, &row, &[evidence, output])
                    .unwrap(),
                CommitOutcome::Committed
            );
        }
        let before = store.differential_snapshot().unwrap();
        let mut collector = Reclaimer::default();
        let report = fixture
            .sweep(&mut collector, Instant::now(), &GcWorld::default(), 10)
            .unwrap();
        if legacy {
            assert_eq!(report.state, "publication-closure-unknown");
            assert_eq!(fixture.store.differential_snapshot().unwrap(), before);
        } else {
            assert_eq!(report.state, "completed");
            assert_eq!(report.observed, 1, "only the unrelated file is eligible");
        }
        assert!(output_path.is_file());
        assert!(evidence_path.is_file());
    }
}

#[test]
fn shared_physical_gc_reclaims_real_raw_and_encoded_files_with_exact_receipts() {
    let mut fixture = Fixture::new();
    let (raw_object, raw_path) = fixture.put(b"real raw candidate");
    // A valid single stored DEFLATE block, verified by its bounded fixture
    // decoder. The daemon tests separately exercise the real flate2 writer.
    let encoded = b"\x01\x05\x00\xfa\xffhello";
    let encoded_object = digest_set(b"hello", DigestRequest::default(), None)
        .unwrap()
        .atp_content_id;
    let (representation, outcome) = put_encoded_representation(
        &fixture.layout,
        &mut fixture.store,
        &encoded_object,
        DEFLATE_PROFILE_V1,
        &mut &encoded[..],
        &|bytes| {
            if bytes == encoded {
                Ok(bytes[5..].to_vec())
            } else {
                Err("not the fixed stored-block fixture".into())
            }
        },
        PutLimits::default(),
        DurabilityPolicy::FULL,
    )
    .unwrap();
    let (PutOutcome::Stored { path } | PutOutcome::IdempotentDuplicate { path }) = outcome;
    let encoded_path = PathBuf::from(path);
    assert_eq!(representation.encoded_size, encoded.len() as u64);
    let expected_bytes = fs::metadata(&raw_path).unwrap().len() + encoded.len() as u64;
    let mut collector = Reclaimer::default();
    let world = GcWorld::default();
    let start = Instant::now();
    let before = fixture.store.differential_snapshot().unwrap();
    let zero = fixture.sweep(&mut collector, start, &world, 0).unwrap();
    assert_eq!(zero.unlinked_files, 0);
    assert_eq!(zero.seq, None);
    assert_eq!(fixture.store.differential_snapshot().unwrap(), before);
    assert_eq!(
        fixture
            .sweep(&mut collector, start, &world, 2)
            .unwrap()
            .observed,
        2
    );
    assert_eq!(
        fixture
            .sweep(&mut collector, start + Duration::from_secs(9), &world, 2)
            .unwrap()
            .unlinked_files,
        0
    );
    assert!(raw_path.is_file() && encoded_path.is_file());
    let receipt = fixture
        .sweep(&mut collector, start + Duration::from_secs(10), &world, 2)
        .unwrap();
    assert_eq!(receipt.unlinked_files, 2);
    assert_eq!(receipt.unlinked_bytes, expected_bytes);
    assert_eq!(receipt.unlinked.len(), 2);
    assert_eq!(receipt.retired_locations, 2);
    assert_eq!(receipt.recovered_locations, 0);
    assert!(!receipt.truncated);
    assert!(!raw_path.exists() && !encoded_path.exists());
    assert!(
        fixture
            .store
            .object_locations(&raw_object)
            .unwrap()
            .is_empty()
    );
    assert!(
        fixture
            .store
            .object_locations(&encoded_object)
            .unwrap()
            .is_empty()
    );
    let seq = receipt.seq.unwrap();
    assert_eq!(
        fixture
            .store
            .query(
                "SELECT mode, reclaimed FROM gc_receipts WHERE seq=?1",
                &[SqlValue::Int(seq as i64)],
            )
            .unwrap(),
        vec![vec![
            SqlValue::Text("physical-blob-v1".into()),
            SqlValue::Int(2)
        ]]
    );
    let details = fixture
        .store
        .query(
            "SELECT decision, reason FROM decision_receipts \
             WHERE kind='rabs-physical-gc-summary-v1' AND subject='gc' AND seq=?1",
            &[SqlValue::Int(seq as i64)],
        )
        .unwrap();
    let [row] = details.as_slice() else {
        panic!("one durable physical summary")
    };
    let [SqlValue::Text(decision), SqlValue::Text(reason)] = row.as_slice() else {
        panic!("physical summary shape")
    };
    assert_eq!(decision, "completed");
    assert!(
        reason.contains(&format!("\"unlinked_bytes\":{expected_bytes}")),
        "{reason}"
    );
    assert!(reason.contains("\"retired_locations\":2"), "{reason}");
    assert_eq!(
        fixture
            .store
            .query("SELECT COUNT(*) FROM objects", &[])
            .unwrap(),
        vec![vec![SqlValue::Int(2)]]
    );
}

#[test]
fn shared_physical_gc_relative_pack_pins_protect_backing_and_logical_descendants() {
    let mut fixture = Fixture::new();
    let (member, other, packed) = fixture.pack();
    let (child, child_path) = fixture.put(b"backing logical child");
    let intermediate = digest_set(b"unlocated intermediate", DigestRequest::default(), None)
        .unwrap()
        .atp_content_id;
    fixture.store.record_object(&intermediate, 22).unwrap();
    fixture
        .store
        .add_object_edge(&packed.pack_digest, &intermediate, "fixture")
        .unwrap();
    fixture
        .store
        .add_object_edge(&intermediate, &child, "fixture")
        .unwrap();
    fixture
        .store
        .add_object_edge(&child, &packed.pack_digest, "cycle")
        .unwrap();
    let old = fixture.store.object_locations(&member).unwrap()[0]
        .0
        .clone();
    let (backing, offset) = crate::pack::parse_member_location(&old).unwrap();
    let relative = format!(
        "{}#{offset}",
        Path::new(backing)
            .strip_prefix(&fixture.root)
            .unwrap()
            .display()
    );
    fixture
        .store
        .remove_location_by_key(&digest_key(&member), &old)
        .unwrap();
    fixture
        .store
        .add_location(
            &member,
            &relative,
            Some(1),
            crate::pack::PACK_PROFILE_V1,
            true,
        )
        .unwrap();
    fixture
        .store
        .create_pin(
            31,
            &member,
            "reader",
            "fixture",
            None,
            None,
            true,
            "pack reader",
        )
        .unwrap();
    let pack_bytes = fs::read(&packed.pack_path).unwrap();
    let mut collector = Reclaimer::default();
    let world = GcWorld::default();
    let start = Instant::now();
    for at in [start, start + Duration::from_secs(100)] {
        let receipt = fixture.sweep(&mut collector, at, &world, 8).unwrap();
        assert_eq!(receipt.state, "completed");
        assert_eq!(receipt.unlinked_files, 0);
        assert_eq!(receipt.observed, 0);
        assert_eq!(fs::read(&packed.pack_path).unwrap(), pack_bytes);
        assert_eq!(fs::read(&child_path).unwrap(), b"backing logical child");
    }
    fixture.store.release_pin(31, "reader").unwrap();
    let mut reader_world = GcWorld::default();
    reader_world
        .protections
        .open_readers
        .insert(digest_key(&member));
    assert_eq!(
        fixture
            .sweep(
                &mut collector,
                start + Duration::from_secs(110),
                &reader_world,
                8
            )
            .unwrap()
            .observed,
        0
    );
    let unprotected = start + Duration::from_secs(200);
    assert_eq!(
        fixture
            .sweep(&mut collector, unprotected, &world, 8)
            .unwrap()
            .unlinked_files,
        0
    );
    let receipt = fixture
        .sweep(
            &mut collector,
            unprotected + Duration::from_secs(10),
            &world,
            8,
        )
        .unwrap();
    assert_eq!(receipt.unlinked_files, 2);
    assert_eq!(
        receipt.retired_locations, 4,
        "two member rows, backing and child"
    );
    assert_eq!(
        receipt.unlinked_bytes,
        pack_bytes.len() as u64 + b"backing logical child".len() as u64
    );
    for object in [&member, &other, &packed.pack_digest, &child] {
        assert!(fixture.store.object_locations(object).unwrap().is_empty());
    }
    assert!(!Path::new(&packed.pack_path).exists() && !child_path.exists());
}

#[test]
fn shared_physical_gc_intent_commits_before_owner_refusal_and_absence_recovery() {
    let mut fixture = Fixture::new();
    let (object, path) = fixture.put(b"intent frontier");
    let location = LocationRef {
        object_key: digest_key(&object),
        store_path: path.to_str().unwrap().to_owned(),
    };
    let mut collector = Reclaimer::default();
    let world = GcWorld::default();
    let start = Instant::now();
    fixture.sweep(&mut collector, start, &world, 1).unwrap();
    let root = &fixture.root;
    let mount = &fixture.mount;
    let refuse_after_intent = |store: &mut SqlMetadataStore<RusqliteEngine>| {
        mount.verify(root)?;
        if has_intent(store, &location)? {
            Err("fixture owner lost after intent commit".into())
        } else {
            Ok(())
        }
    };
    let error = collector
        .sweep_clock(
            &mut fixture.store,
            ReclaimContext {
                cas_root: root,
                layout: &fixture.layout,
                verify_owner: &refuse_after_intent,
            },
            ReclaimOptions {
                grace: Duration::from_secs(10),
                limit: 1,
                world: &world,
                mode: GcMode::Normal,
            },
            &|| start + Duration::from_secs(10),
        )
        .unwrap_err();
    assert!(
        error.contains("after 0 unlinks") && error.contains("lost after intent"),
        "{error}"
    );
    assert_eq!(fs::read(&path).unwrap(), b"intent frontier");
    let mut independent = RusqliteEngine::open(&fixture.root.join("meta.sqlite")).unwrap();
    assert_eq!(
        independent
            .query(
                INTENT_SQL,
                &[
                    SqlValue::Text(INTENT.into()),
                    SqlValue::Text(intent_subject(&location))
                ]
            )
            .unwrap(),
        vec![vec![SqlValue::Text("unlink".into())]]
    );
    drop(independent);
    // Model a process dying after unlink by preserving the bytes outside the
    // indexed namespace. Recovery must rely on the committed intent, not time.
    fs::rename(&path, fixture.root.join("preserved-unlinked-fixture")).unwrap();
    fixture.store =
        SqlMetadataStore::open(RusqliteEngine::open(&fixture.root.join("meta.sqlite")).unwrap())
            .unwrap();
    let receipt = fixture
        .sweep(&mut Reclaimer::default(), start, &world, 1)
        .unwrap();
    assert_eq!(receipt.unlinked_files, 0);
    assert_eq!(receipt.unlinked_bytes, 0);
    assert_eq!(receipt.recovered_locations, 1);
    assert_eq!(receipt.recovered, vec![location]);
    assert_eq!(receipt.retired_locations, 1);
    assert!(fixture.store.object_locations(&object).unwrap().is_empty());
    assert_eq!(
        fixture
            .sweep(&mut Reclaimer::default(), start, &world, 1)
            .unwrap()
            .recovered_locations,
        0
    );
}

#[test]
fn shared_physical_gc_recovers_failed_pack_retirement_after_reopen() {
    let mut fixture = Fixture::new();
    let (member, other, packed) = fixture.pack();
    let mut collector = Reclaimer::default();
    let world = GcWorld::default();
    let start = Instant::now();
    fixture.sweep(&mut collector, start, &world, 1).unwrap();
    fixture
        .store
        .engine_mut()
        .execute(
            "CREATE TRIGGER refuse_pack_retirement BEFORE DELETE ON object_locations \
         WHEN OLD.encoding='pack-v1' BEGIN SELECT RAISE(ABORT,'fixture retirement failure'); END",
            &[],
        )
        .unwrap();
    let error = fixture
        .sweep(&mut collector, start + Duration::from_secs(10), &world, 1)
        .unwrap_err();
    assert!(error.contains("after 1 unlinks"), "{error}");
    assert!(!Path::new(&packed.pack_path).exists());
    for object in [&member, &other, &packed.pack_digest] {
        assert_eq!(fixture.store.object_locations(object).unwrap().len(), 1);
    }
    fixture
        .store
        .engine_mut()
        .execute("DROP TRIGGER refuse_pack_retirement", &[])
        .unwrap();
    fixture.store =
        SqlMetadataStore::open(RusqliteEngine::open(&fixture.root.join("meta.sqlite")).unwrap())
            .unwrap();
    let receipt = fixture
        .sweep(&mut Reclaimer::default(), start, &world, 1)
        .unwrap();
    assert_eq!(receipt.unlinked_files, 0);
    assert_eq!(receipt.unlinked_bytes, 0);
    assert_eq!(receipt.recovered_locations, 1);
    assert_eq!(receipt.retired_locations, 3);
    for object in [&member, &other, &packed.pack_digest] {
        assert!(fixture.store.object_locations(object).unwrap().is_empty());
    }
}

#[test]
fn shared_physical_gc_refuses_transactions_incidents_and_mismatched_layouts() {
    let mut fixture = Fixture::new();
    let (object, path) = fixture.put(b"retain uncertain candidate");
    let world = GcWorld::default();
    let start = Instant::now();
    let mut collector = Reclaimer::default();
    fixture.sweep(&mut collector, start, &world, 1).unwrap();
    let before = fixture.store.differential_snapshot().unwrap();
    fixture
        .store
        .engine_mut()
        .execute("BEGIN IMMEDIATE", &[])
        .unwrap();
    assert!(
        fixture
            .sweep(&mut collector, start + Duration::from_secs(30), &world, 1)
            .is_err()
    );
    fixture.store.engine_mut().execute("ROLLBACK", &[]).unwrap();
    assert_eq!(fixture.store.differential_snapshot().unwrap(), before);
    fixture
        .store
        .engine_mut()
        .execute("PRAGMA synchronous=NORMAL", &[])
        .unwrap();
    assert!(
        fixture
            .sweep(&mut collector, start + Duration::from_secs(30), &world, 1)
            .is_err()
    );
    fixture
        .store
        .engine_mut()
        .execute("PRAGMA synchronous=FULL", &[])
        .unwrap();
    let other = Fixture::new();
    let root = &fixture.root;
    let mount = &fixture.mount;
    assert!(
        collector
            .sweep(
                &mut fixture.store,
                ReclaimContext {
                    cas_root: root,
                    layout: &other.layout,
                    verify_owner: &|_| mount.verify(root)
                },
                ReclaimOptions {
                    grace: Duration::from_secs(10),
                    limit: 1,
                    world: &world,
                    mode: GcMode::Normal
                },
            )
            .is_err()
    );
    assert_eq!(fixture.store.differential_snapshot().unwrap(), before);
    fixture
        .store
        .add_quarantine(
            QuarantineScope::LogicalObject,
            &digest_key(&object),
            "retain evidence",
        )
        .unwrap();
    let held = fixture.store.differential_snapshot().unwrap();
    assert_eq!(
        fixture
            .sweep(&mut collector, start + Duration::from_secs(30), &world, 1)
            .unwrap()
            .state,
        "quarantine-present"
    );
    assert_eq!(fixture.store.differential_snapshot().unwrap(), held);
    assert_eq!(fs::read(path).unwrap(), b"retain uncertain candidate");
}

#[test]
fn existing_blob_layout_never_initializes_or_follows_a_missing_or_linked_directory() {
    let fixture = Fixture::new();
    assert_eq!(
        BlobStoreLayout::open_existing(fixture.layout.root())
            .unwrap()
            .root(),
        fixture.layout.root()
    );
    let missing = fixture.root.join("missing-layout");
    assert!(BlobStoreLayout::open_existing(&missing).is_err());
    assert!(!missing.exists());
    let staging = fixture.layout.root().join("staging");
    let saved = fixture.root.join("preserved-staging");
    fs::rename(&staging, &saved).unwrap();
    assert!(BlobStoreLayout::open_existing(fixture.layout.root()).is_err());
    assert!(!staging.exists());
    symlink(&saved, &staging).unwrap();
    assert!(BlobStoreLayout::open_existing(fixture.layout.root()).is_err());
    assert!(
        fs::symlink_metadata(&staging)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(saved.is_dir());
}
