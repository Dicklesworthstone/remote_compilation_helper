//! Run the UCR-39 storage-provider contract on each enabled metadata engine.
//!
//! Verifies that `rabs_protocol::action_contract::StorageProvider` integrates
//! cleanly with the production RABS transactional metadata store:
//! - durable object closure check (`object_durably_located`),
//! - single-winner coordinator-fenced publication commit (`commit_publication`),
//! - dual attempt recording/charging across primary + speculative replicas,
//! - durability of the single committed publication across SQLite reopen,
//! - delayed-ACK delivery recovery across successor edge incarnation handoff.
//!
//! Delivery and charge caches are process-local. CAS objects, publication,
//! evidence, pin and attempt ownership are checked across a database reopen.

#![cfg(any(feature = "reference-sqlite", feature = "fsqlite"))]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;

use rabs_cas::blob_store::{
    BlobStoreLayout, DecodedObject, DurabilityPolicy, FaultPoint, PutError, PutLimits, PutOutcome,
    put_if_absent, put_if_absent_with_fault, read_verified_object,
};
use rabs_cas::digest_set::{DigestRequest, digest_set};
use rabs_cas::gc::{GcMode, GcWorld, ProtectionReason, mark_plan, plan_gc, unlink_due};
use rabs_cas::metadata_store::{
    ActionEntryRow, AuthorityRow, CommitOutcome, PublicationRow, RabsMetadataStore, ResultKindTag,
    SqlBackend, SqlEngine, SqlMetadataStore, StoreError, digest_key,
};
use rabs_cas::publication::authority_digest;
use rabs_protocol::action_contract::{
    ActionAdmissionAdapter, AttemptChargeRecord, ContractPeerHello, DeliveryRecoveryRecord,
    FramedAtpPeer, ProviderError, PublicationCommitResult, PublicationDecision, ReplicaRole,
    RouteConstraints, StorageProvider, WinningPublication, WorkerRouteCandidate,
    default_contract_range,
};
use rabs_protocol::authority::{ClusterId, CoordinatorAuthority, CoordinatorIncarnationId};
use rabs_protocol::authority_matrix::{IsolationProfile, ServingScope};
use rabs_protocol::durable_ids::{BuildOperationId, DurableWireIdentity};
use rabs_protocol::edge_fence::{EdgeOwnership, HandoffToken};
use rabs_protocol::generation::{
    ActionGenerationId, AttemptId, ExecutionLeaseId, WorkerBootGeneration, WorkerIncarnationId,
};
use rabs_protocol::identity_store::{IdentityStore, TransportIdentity, TrustScope};
use rabs_protocol::local_protocol::SubscriberFrontierReport;
use rabs_protocol::portability::{Platform, PlatformFacts};
use rabs_protocol::pressure::{AdminIntent, ReceivedSnapshot, WorkerPressureSnapshot};
use rabs_protocol::publication_messages::AuthorityProof;
use rabs_protocol::reconnect::{ResumableToken, SubscriberId, WrapperResumeReport};
use rabs_protocol::result_identity::{DigestAlgorithm, ObjectId, TypedDigest};
use rabs_protocol::stateful_delivery::{DeliveryItemKind, RecoveryClass, VisibleWorld};
use rabs_protocol::version_negotiation::{VersionHello, VersionRange};
use rabs_protocol::wire_time::PeerId;
use rabs_protocol::worker_fence::WorkerSessionOffer;

struct CasSqliteStorageProvider<E: SqlEngine> {
    store: RefCell<SqlMetadataStore<E>>,
    publications_cache: BTreeMap<[u8; 32], WinningPublication>,
    delivery_records: BTreeMap<(u128, u128), DeliveryRecoveryRecord>,
    charges: BTreeMap<[u8; 32], Vec<AttemptChargeRecord>>,
    next_pin_id: u128,
}

impl<E: SqlEngine> CasSqliteStorageProvider<E> {
    fn new(mut store: SqlMetadataStore<E>, authority: &CoordinatorAuthority) -> Self {
        let auth_digest = authority_digest(authority);
        store
            .acquire_authority(&AuthorityRow {
                digest: auth_digest,
                cluster_id: authority.cluster_id.0.clone(),
                incarnation: authority.incarnation_id.0,
                term: authority.term,
                acquired_seq: authority.term,
            })
            .expect("acquire authority");
        Self {
            store: RefCell::new(store),
            publications_cache: BTreeMap::new(),
            delivery_records: BTreeMap::new(),
            charges: BTreeMap::new(),
            next_pin_id: 1,
        }
    }

    fn seed_action_and_generation(
        &mut self,
        authority: &CoordinatorAuthority,
        action_key: &TypedDigest,
        generation: ActionGenerationId,
    ) {
        let mut store = self.store.borrow_mut();
        store
            .upsert_action_entry(&ActionEntryRow {
                action_key: action_key.clone(),
                key_epoch: 1,
                projection_epoch: 1,
            })
            .expect("upsert action entry");
        store
            .create_generation(&authority_digest(authority), generation.0, action_key)
            .expect("create generation");
    }
}

impl<E: SqlEngine> StorageProvider for CasSqliteStorageProvider<E> {
    fn has_object_closure(&self, objects: &[ObjectId]) -> Result<bool, ProviderError> {
        let mut store = self.store.borrow_mut();
        for obj in objects {
            let located = store
                .object_durably_located(&obj.0)
                .map_err(|e| ProviderError::StorageUnavailable(format!("{e:?}")))?;
            if !located {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn get_publication(
        &self,
        action_key: &TypedDigest,
    ) -> Result<Option<WinningPublication>, ProviderError> {
        Ok(self.publications_cache.get(&action_key.bytes).cloned())
    }

    fn commit_publication(
        &mut self,
        proof: &AuthorityProof,
        publication: WinningPublication,
    ) -> Result<PublicationCommitResult, ProviderError> {
        let auth_dig = authority_digest(proof.authority());
        let pin_id = self.next_pin_id;
        self.next_pin_id += 1;
        let row = PublicationRow {
            action_key: publication.action_key.clone(),
            descriptor_digest: publication.semantic_digest.clone(),
            manifest_digest: publication.manifest_id.0.clone(),
            evidence_digest: publication.evidence_id.0.clone(),
            winner_generation: publication.winner_generation.0,
            winner_attempt: publication.winner_attempt.0,
            result_kind: ResultKindTag::Success,
            pin_id,
            pin_owner: format!("ucr39-winner-{}", publication.winner_attempt.0),
            provisional_ancestors: Vec::new(),
        };
        // The v1 adapter checks two objects before commitment. The manifest
        // is the pin root and the winner's evidence is its child.
        let outcome = self
            .store
            .borrow_mut()
            .commit_publication_with_closure(
                &auth_dig,
                None,
                &row,
                std::slice::from_ref(&row.evidence_digest),
            )
            .map_err(|e| ProviderError::StorageUnavailable(format!("{e:?}")))?;
        match outcome {
            CommitOutcome::Committed => {
                self.publications_cache
                    .insert(publication.action_key.bytes, publication);
                Ok(PublicationCommitResult::Committed)
            }
            CommitOutcome::IdempotentDuplicate | CommitOutcome::ConflictQuarantined => {
                let existing = self
                    .publications_cache
                    .get(&publication.action_key.bytes)
                    .cloned()
                    .ok_or_else(|| {
                        ProviderError::CorruptRecord("publication row existed without cache".into())
                    })?;
                Ok(PublicationCommitResult::AlreadyCommitted(Box::new(
                    existing,
                )))
            }
        }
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
        self.store
            .borrow_mut()
            .record_attempt(
                charge.attempt.0,
                charge.generation.0,
                &charge.worker_peer_id.0,
                charge.grant_id,
            )
            .map_err(|e| ProviderError::StorageUnavailable(format!("{e:?}")))?;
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

fn digest(domain: &'static str, tag: u8) -> TypedDigest {
    TypedDigest {
        algorithm: DigestAlgorithm::Sha256V1,
        domain,
        bytes: [tag; 32],
    }
}

fn linux_strict() -> PlatformFacts {
    PlatformFacts {
        platform: Platform::Linux,
        profile: IsolationProfile::StrictHermeticLinux,
        filesystem_class:
            "case-sensitive.unicode-bytes.symlink-posix.hardlink-posix.perm-execbit.xattr-hidden"
                .to_owned(),
        sdk_abi_class: Some("x86_64-linux-gnu.glibc-2.39".to_owned()),
    }
}

fn candidate(peer: &str, boot: u64, inc: u128) -> WorkerRouteCandidate {
    WorkerRouteCandidate {
        received_snapshot: ReceivedSnapshot {
            snapshot: WorkerPressureSnapshot {
                identity: PeerId(peer.to_owned()),
                boot_generation: WorkerBootGeneration(boot),
                incarnation: WorkerIncarnationId(inc),
                captured_at_causal: 7,
                valid_for_ms: 10_000,
                admin_intent: AdminIntent::Active,
                eligible: true,
                supported_platforms: vec!["x86_64-linux-gnu".to_owned()],
                isolation_profiles: vec!["strict-hermetic-linux".to_owned()],
                queue_depth: 0,
                cpu_utilization_permille: 150,
                memory_psi_permille: 0,
                io_psi_permille: 0,
                free_disk_bytes: 128 << 30,
                cache_warmth_permille: 900,
                toolchain_inventory_digest: digest("rabs.toolchain.sha256.v1", 0x22),
                retrieval_reliability_permille: 995,
                cancellation_debt: 0,
                path_quality_permille: 995,
                confidence_permille: 995,
            },
            received_at_coordinator_ms: 1_000,
            connection_epoch: 1,
        },
        evidence_contradictory: false,
        sandbox_capabilities: vec!["userns".to_owned(), "mountns".to_owned()],
        transfer_break_even_ok: true,
    }
}

fn object_id(bytes: &[u8]) -> ObjectId {
    ObjectId(
        digest_set(bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id,
    )
}

fn verified(store: &mut dyn RabsMetadataStore, object: &ObjectId) -> Option<Vec<u8>> {
    read_verified_object(store, &object.0, 1024, |_, _| {
        DecodedObject::UnsupportedEncoding
    })
    .unwrap()
}

// Exercise the two sides of the metadata commit on distinct object paths.
// The same assertions on bytes, rows and GC receipts apply to both engines.
fn exercise_object_recovery<E: SqlEngine>(
    layout: &BlobStoreLayout,
    reopen: &impl Fn() -> SqlMetadataStore<E>,
) {
    let world = GcWorld {
        reclaim_budget: 4,
        reconciliation_complete: true,
        ..GcWorld::default()
    };
    for (seq, fault, bytes) in [
        (10, FaultPoint::DirectorySynced, b"before commit".as_slice()),
        (20, FaultPoint::MetadataRecorded, b"after commit".as_slice()),
    ] {
        let object = object_id(bytes);
        let mut store = reopen();
        let put = |store: &mut SqlMetadataStore<E>, mut data: &[u8], cut| {
            put_if_absent_with_fault(
                layout,
                store,
                &object.0,
                &mut data,
                PutLimits::default(),
                DurabilityPolicy::FULL,
                cut,
            )
        };
        assert!(matches!(
            put(&mut store, b"wrong bytes", None),
            Err(PutError::DeclaredDigestMismatch { .. })
        ));
        assert!(!store.object_located(&object.0).unwrap());
        assert_eq!(
            put(&mut store, bytes, Some(fault)),
            Err(PutError::CrashInjected(fault))
        );
        drop(store);

        let mut store = reopen();
        let committed = fault == FaultPoint::MetadataRecorded;
        assert_eq!(store.object_durably_located(&object.0).unwrap(), committed);
        assert_eq!(
            verified(&mut store, &object).as_deref(),
            committed.then_some(bytes)
        );
        assert!(store.list_publications().unwrap().is_empty());
        // A replay verifies the persisted bytes before repairing a missing
        // location. Neither cut may produce a second object or location.
        let duplicate = put(&mut store, bytes, None).unwrap();
        assert!(matches!(duplicate, PutOutcome::IdempotentDuplicate { .. }));
        assert_eq!(store.object_locations(&object.0).unwrap().len(), 1);
        let pin = u128::from(seq);
        store
            .create_pin(
                pin,
                &object.0,
                "edge",
                "delivery",
                None,
                None,
                true,
                "awaiting ack",
            )
            .unwrap();
        drop(store);

        let mut store = reopen();
        assert_eq!(verified(&mut store, &object).as_deref(), Some(bytes));
        let retained = plan_gc(&mut store, &world, GcMode::Emergency, seq).unwrap();
        assert!(retained.reclaim.is_empty());
        assert_eq!(retained.protected.len(), 1);
        store.release_pin(pin, "edge").unwrap();
        let plan = plan_gc(&mut store, &world, GcMode::Normal, seq + 1).unwrap();
        assert_eq!(mark_plan(&mut store, &plan, 1).unwrap(), 1);
        drop(store);

        let mut store = reopen();
        let receipt = unlink_due(&mut store, &world, GcMode::Normal, seq + 2).unwrap();
        assert_eq!(receipt.unlinked, plan.reclaim);
        drop(store);
        assert!(!reopen().object_located(&object.0).unwrap());
    }
}

#[cfg(feature = "reference-sqlite")]
#[test]
fn ucr39_durable_cas_sqlite_storage_provider_fences_publication_and_survives_reopen() {
    exercise_storage(
        rabs_cas::metadata_store::RusqliteEngine::open,
        SqlBackend::Rusqlite,
    );
}

#[cfg(feature = "fsqlite")]
#[test]
fn ucr39_frankensqlite_storage_provider_fences_publication_and_survives_reopen() {
    exercise_storage(
        rabs_cas::metadata_store::FsqliteEngine::open,
        SqlBackend::FrankenSqlite,
    );
}

fn exercise_storage<E: SqlEngine>(open: fn(&Path) -> Result<E, StoreError>, expected: SqlBackend) {
    exercise_delivery(open, expected, true);
    exercise_delivery(open, expected, false);
}

fn exercise_delivery<E: SqlEngine>(
    open: fn(&Path) -> Result<E, StoreError>,
    expected: SqlBackend,
    interrupt_before_ack: bool,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("ucr39-metadata.db");
    let reopen = || {
        let store = SqlMetadataStore::open(open(&db_path).unwrap()).unwrap();
        assert_eq!(store.backend(), expected);
        store
    };
    let layout = BlobStoreLayout::open(&dir.path().join("cas")).unwrap();
    if !interrupt_before_ack {
        exercise_object_recovery(&layout, &reopen);
    }

    let authority = CoordinatorAuthority {
        cluster_id: ClusterId("ucr39-cas-cluster".to_owned()),
        credential_generation: 1,
        term: 5,
        incarnation_id: CoordinatorIncarnationId(0xCA51),
    };
    let mut store = IdentityStore::default();
    store
        .create([0x11; 32], [0xA1; 32], TrustScope::Worker, 1)
        .unwrap();
    store
        .create([0x22; 32], [0xB2; 32], TrustScope::Worker, 2)
        .unwrap();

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
    let storage = CasSqliteStorageProvider::new(reopen(), &authority);
    let mut adapter =
        ActionAdmissionAdapter::new(authority.clone(), storage, store, FramedAtpPeer::new(hello));

    let constraints = RouteConstraints {
        required_platform: linux_strict(),
        serving_scope: ServingScope::CrossMachinePublication,
        required_sandbox_capabilities: vec!["userns".to_owned(), "mountns".to_owned()],
        min_free_disk_bytes: 16 << 30,
        min_retrieval_reliability_permille: 950,
        excluded_workers: vec![],
        remote_required: true,
        allow_speculative_replicas: true,
        max_replicas: 2,
    };

    let hello_a = ContractPeerHello {
        versions: hello,
        contract_range: default_contract_range(),
        platform: linux_strict(),
        transport_identity: TransportIdentity {
            peer_id: [0x11; 32],
            fingerprint: [0xA1; 32],
        },
        claimed_peer_id: [0x11; 32],
        session_id: 1,
        worker_offer: WorkerSessionOffer {
            worker_peer_id: PeerId("wkr-cas-1".to_owned()),
            boot_generation: WorkerBootGeneration(1),
            incarnation: WorkerIncarnationId(101),
            reenrollment_proof: None,
        },
    };
    let hello_b = ContractPeerHello {
        transport_identity: TransportIdentity {
            peer_id: [0x22; 32],
            fingerprint: [0xB2; 32],
        },
        claimed_peer_id: [0x22; 32],
        session_id: 2,
        worker_offer: WorkerSessionOffer {
            worker_peer_id: PeerId("wkr-cas-2".to_owned()),
            boot_generation: WorkerBootGeneration(1),
            incarnation: WorkerIncarnationId(202),
            reenrollment_proof: None,
        },
        ..hello_a.clone()
    };
    let s1 = adapter
        .negotiate_and_admit_worker(
            &hello_a,
            &constraints,
            &candidate("wkr-cas-1", 1, 101),
            1_500,
            1,
        )
        .unwrap();
    let s2 = adapter
        .negotiate_and_admit_worker(
            &hello_b,
            &constraints,
            &candidate("wkr-cas-2", 1, 202),
            1_500,
            1,
        )
        .unwrap();

    let action_key = digest("rabs.action-key.sha256.v1", 0x31);
    let generation = ActionGenerationId(0xF001);
    adapter.open_generation(generation).unwrap();
    adapter
        .storage_mut()
        .seed_action_and_generation(&authority, &action_key, generation);

    let g1 = adapter
        .issue_replica_grant(
            &s1,
            &constraints,
            ReplicaRole::Primary,
            action_key.clone(),
            DurableWireIdentity {
                operation: BuildOperationId(400),
                generation,
                attempt: AttemptId(1),
                lease: ExecutionLeaseId(10),
            },
            30_000,
            2_000,
            75,
        )
        .unwrap();
    let g2 = adapter
        .issue_replica_grant(
            &s2,
            &constraints,
            ReplicaRole::Speculative,
            action_key.clone(),
            DurableWireIdentity {
                operation: BuildOperationId(400),
                generation,
                attempt: AttemptId(2),
                lease: ExecutionLeaseId(20),
            },
            30_000,
            2_100,
            75,
        )
        .unwrap();

    let manifest = object_id(b"manifest");
    let ev1 = object_id(b"primary");
    let ev2 = object_id(b"speculative");

    // Failing control: before durable CAS object locations exist, offer is refused.
    let sem = digest("rabs.semantic-result-projection.sha256.v1", 0x51);
    let obs = digest("rabs.observable-result-projection.sha256.v1", 0x52);
    assert_eq!(
        adapter.adjudicate_offer(
            &g1,
            &g1.build_offer(manifest.clone(), ev1.clone()),
            sem.clone(),
            obs.clone(),
            2_400,
        ),
        Err(rabs_protocol::action_contract::ContractError::IncompleteObjectClosure)
    );

    // Publish actual bytes before granting closure to either offer.
    for (object, mut bytes) in [
        (&manifest, b"manifest".as_slice()),
        (&ev1, b"primary".as_slice()),
        (&ev2, b"speculative".as_slice()),
    ] {
        let stored = put_if_absent(
            &layout,
            adapter.storage_mut().store.get_mut(),
            &object.0,
            &mut bytes,
            PutLimits::default(),
            DurabilityPolicy::FULL,
        )
        .unwrap();
        assert!(matches!(stored, PutOutcome::Stored { .. }));
    }

    let decision = adapter
        .adjudicate_offer(
            &g1,
            &g1.build_offer(manifest.clone(), ev1),
            sem.clone(),
            obs.clone(),
            2_500,
        )
        .unwrap();
    let winner = adapter
        .storage()
        .get_publication(&action_key)
        .unwrap()
        .expect("primary offer must publish");
    assert!(
        matches!(&decision, PublicationDecision::Committed { publication, .. } if **publication == winner),
        "commit decision {decision:?} must match the provider's winner {winner:?}"
    );
    assert_eq!(winner.winner_attempt, AttemptId(1));
    assert_eq!(winner.manifest_id, manifest);
    assert!(matches!(
        adapter
            .adjudicate_offer(&g2, &g2.build_offer(manifest, ev2), sem, obs, 2_600)
            .unwrap(),
        PublicationDecision::AlreadyCommitted {
            winning_attempt: AttemptId(1),
            manifest_id,
            ..
        } if manifest_id == winner.manifest_id
    ));

    // Delayed ACK + successor incarnation reconnect through CAS-backed provider.
    let mut edge = EdgeOwnership::cold_boot("edge-cas", 1, 6001);
    let mut world = VisibleWorld::default();
    adapter
        .begin_fenced_stateful_delivery(
            &edge,
            6001,
            BuildOperationId(400),
            SubscriberId(5),
            &winner,
            vec![DeliveryItemKind::StatefulWrite, DeliveryItemKind::Terminal],
            1,
            &mut world,
        )
        .unwrap();
    let charges = adapter.storage().attempt_charges(&action_key).unwrap();
    assert_eq!(charges.len(), 2);
    for (charge, (attempt, worker)) in charges.iter().zip([(1, "wkr-cas-1"), (2, "wkr-cas-2")]) {
        assert_eq!(charge.attempt, AttemptId(attempt));
        assert_eq!(charge.worker_peer_id.0, worker);
        assert_eq!(charge.charged_units, 75);
    }

    let verify_reopened = || {
        let mut db = reopen();
        let manifest_key = digest_key(&winner.manifest_id.0);
        assert!(db.has_publication(&action_key).unwrap());
        assert_eq!(
            db.list_publications().unwrap(),
            [(digest_key(&action_key), format!("{:032x}", 1))]
        );
        assert_eq!(
            db.published_manifest_key(&action_key).unwrap(),
            Some(manifest_key.clone())
        );
        let pin = db.pin_row(1).unwrap().unwrap();
        assert_eq!(pin.root_key, manifest_key);
        assert!(!pin.released);
        assert_eq!(
            db.list_evidence_keys_for_manifest(&manifest_key).unwrap(),
            [digest_key(&winner.evidence_id.0)]
        );
        let plan = plan_gc(
            &mut db,
            &GcWorld {
                reconciliation_complete: true,
                reclaim_budget: usize::MAX,
                ..GcWorld::default()
            },
            GcMode::Emergency,
            1000,
        )
        .unwrap();
        for key in [manifest_key, digest_key(&winner.evidence_id.0)] {
            assert!(plan.reclaim.iter().all(|loc| loc.object_key != key));
            assert!(plan.protected.iter().any(|(loc, reason)| {
                loc.object_key == key && *reason == ProtectionReason::PinnedOrReachable
            }));
        }
        assert_eq!(
            verified(&mut db, &winner.manifest_id).as_deref(),
            Some(b"manifest".as_slice())
        );
        assert_eq!(
            verified(&mut db, &winner.evidence_id).as_deref(),
            Some(b"primary".as_slice())
        );
        for charge in &charges {
            let id = charge.attempt.0;
            assert!(db.attempt_exists(id, generation.0).unwrap());
            assert_eq!(
                db.attempt_worker_by_hex(&format!("{id:032x}")).unwrap(),
                Some(charge.worker_peer_id.0.clone())
            );
        }
    };
    if interrupt_before_ack {
        // Lose all session caches after exposure, before the edge can ACK.
        // The metadata alone must still name and protect the single winner.
        drop(adapter);
        verify_reopened();
        return;
    }

    let secret = [0x77; 32];
    let auth_dig = authority_digest(&authority);
    let reconnect = adapter
        .reconnect_and_fence_delivery(
            &mut edge,
            HandoffToken {
                edge_id: "edge-cas".to_owned(),
                predecessor_incarnation: 6001,
                successor_incarnation: 6002,
                session_set: vec![5],
                authorized_by: auth_dig.clone(),
            },
            &auth_dig,
            100,
            10,
            &ResumableToken {
                request: BuildOperationId(400),
                subscriber: SubscriberId(5),
                issued_by_incarnation: 6001,
                secret,
            },
            &secret,
            &WrapperResumeReport {
                last_fully_exposed_seq: 0,
                possibly_in_flight_seq: Some(1),
                frontier: SubscriberFrontierReport {
                    transcript_exposed: false,
                    transcript_uncertain: false,
                    stateful_intent_recorded: true,
                    stateful_uncertain: true,
                    last_fully_delivered_seq: 0,
                },
            },
            &mut world,
            true,
        )
        .unwrap();
    assert_eq!(
        reconnect.initial_recovery_class,
        RecoveryClass::DeliveryUncertain { seq: 1 }
    );
    assert!(reconnect.delivery_complete);
    assert_eq!(world.exposed, vec![1, 2]);
    assert_eq!(
        adapter.storage().attempt_charges(&action_key).unwrap(),
        charges
    );
    drop(adapter);
    verify_reopened();
}
