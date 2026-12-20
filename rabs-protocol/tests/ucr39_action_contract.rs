//! Reproducible consumer fixture for FrankenOS UCR-39 / plan §26.6.
//!
//! Imports ONLY the public, zero-dependency `rabs_protocol::action_contract`
//! boundary (plus re-exported pure protocol types) to verify:
//!
//! - compatible vs incompatible platform class negotiation (hard exclusion, no
//!   optimistic parity labels);
//! - route constraints (freshness, disk headroom, capabilities, exclusions,
//!   transfer break-even);
//! - worker incarnation fencing (boot-generation monotonicity, clone ambiguity
//!   fail-closed latch, operator re-enrollment, stale lease fencing);
//! - isolated primary + speculative replica grants with dual attempt charging
//!   and a single coordinator-fenced winning publication (+ divergence
//!   quarantine);
//! - delayed first ACK followed by reconnect under a successor edge
//!   incarnation, preserving the unacknowledged delivery record across
//!   reconnect, fencing the predecessor incarnation, refusing blind replay,
//!   and exposing the winning result exactly once under both `EffectLanded`
//!   and `EffectAbsent` destination inspections;
//! - zero-dependency closure of `rabs-protocol`;
//! - executable compatibility vectors with independent expected outcomes,
//!   explicit failing controls, and redacted sensitive fields.

use std::fs;
use std::path::Path;

use rabs_protocol::action_contract::{
    ACTION_ADMISSION_CONTRACT_NAME, ACTION_ADMISSION_CONTRACT_VERSION, ActionAdmissionAdapter,
    AtpTransportProvider, ContractError, ContractPeerHello, DecodedControlFrame,
    DeliveryRecoveryRecord, FramedAtpPeer, InMemoryStorageProvider, NegotiatedContractSession,
    ProviderError, PublicationDecision, ReplicaGrant, ReplicaRole, RouteConstraints,
    StorageProvider, WorkerRouteCandidate, default_contract_range, execute_compatibility_vectors,
    redact_qualification_field,
};
use rabs_protocol::authority::{ClusterId, CoordinatorAuthority, CoordinatorIncarnationId};
use rabs_protocol::authority_matrix::{IsolationProfile, ServingScope};
use rabs_protocol::durable_ids::{BuildOperationId, DurableWireIdentity};
use rabs_protocol::edge_fence::{EdgeOwnership, FenceError, HandoffToken};
use rabs_protocol::generation::{
    ActionGenerationId, AttemptId, ExecutionLeaseId, WorkerBootGeneration, WorkerIncarnationId,
};
use rabs_protocol::identity_store::{BindingVerdict, IdentityStore, TransportIdentity, TrustScope};
use rabs_protocol::local_protocol::SubscriberFrontierReport;
use rabs_protocol::portability::{Platform, PlatformFacts};
use rabs_protocol::pressure::{AdminIntent, ReceivedSnapshot, WorkerPressureSnapshot};
use rabs_protocol::publication_messages::QuarantineClass;
use rabs_protocol::reconnect::{ResumableToken, ResumeRefusal, SubscriberId, WrapperResumeReport};
use rabs_protocol::result_identity::{DigestAlgorithm, ObjectId, TypedDigest};
use rabs_protocol::stateful_delivery::{
    DeliveryEngine, DeliveryError, DeliveryItemKind, DeliveryPlan, RecoveryClass, VisibleWorld,
};
use rabs_protocol::version_negotiation::{VersionHello, VersionRange};
use rabs_protocol::wire_time::PeerId;
use rabs_protocol::worker_fence::{
    WorkerAdmission, WorkerLeaseBindingRejection, WorkerSessionOffer,
};
use rabs_protocol::worker_session::{CoordinatorFrame, SessionRefusal};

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

fn route_constraints() -> RouteConstraints {
    RouteConstraints {
        required_platform: linux_strict(),
        serving_scope: ServingScope::CrossMachinePublication,
        required_sandbox_capabilities: vec!["userns".to_owned(), "mountns".to_owned()],
        min_free_disk_bytes: 16 << 30,
        min_retrieval_reliability_permille: 950,
        excluded_workers: vec!["wkr-quarantined".to_owned()],
        remote_required: true,
        allow_speculative_replicas: true,
        max_replicas: 2,
    }
}

fn local_hello() -> VersionHello {
    VersionHello {
        transport: VersionRange {
            minimum_compatible: 2,
            current: 3,
        },
        application: VersionRange {
            minimum_compatible: 1,
            current: 2,
        },
    }
}

fn make_candidate(peer: &str, boot: u64, inc: u128) -> WorkerRouteCandidate {
    WorkerRouteCandidate {
        received_snapshot: ReceivedSnapshot {
            snapshot: WorkerPressureSnapshot {
                identity: PeerId(peer.to_owned()),
                boot_generation: WorkerBootGeneration(boot),
                incarnation: WorkerIncarnationId(inc),
                captured_at_causal: 42,
                valid_for_ms: 10_000,
                admin_intent: AdminIntent::Active,
                eligible: true,
                supported_platforms: vec!["x86_64-linux-gnu".to_owned()],
                isolation_profiles: vec!["strict-hermetic-linux".to_owned()],
                queue_depth: 1,
                cpu_utilization_permille: 200,
                memory_psi_permille: 5,
                io_psi_permille: 5,
                free_disk_bytes: 120 << 30,
                cache_warmth_permille: 850,
                toolchain_inventory_digest: digest("rabs.toolchain.sha256.v1", 0x33),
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
    }
}

fn make_adapter() -> ActionAdmissionAdapter<InMemoryStorageProvider, IdentityStore, FramedAtpPeer> {
    adapter_with_transport(FramedAtpPeer::new(local_hello()))
}

fn adapter_with_transport<T: AtpTransportProvider>(
    transport: T,
) -> ActionAdmissionAdapter<InMemoryStorageProvider, IdentityStore, T> {
    let mut store = IdentityStore::default();
    store
        .create([0x11; 32], [0xA1; 32], TrustScope::Worker, 1)
        .expect("enroll worker 1");
    store
        .create([0x22; 32], [0xB2; 32], TrustScope::Worker, 2)
        .expect("enroll worker 2");
    store
        .create([0x33; 32], [0xC3; 32], TrustScope::Edge, 3)
        .expect("enroll edge");

    let authority = CoordinatorAuthority {
        cluster_id: ClusterId("frankenos-ucr39-fixture".to_owned()),
        credential_generation: 1,
        term: 11,
        incarnation_id: CoordinatorIncarnationId(0xE001),
    };
    ActionAdmissionAdapter::new(
        authority,
        InMemoryStorageProvider::default(),
        store,
        transport,
    )
}

fn compatible_hello() -> ContractPeerHello {
    ContractPeerHello {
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
        platform: linux_strict(),
        transport_identity: TransportIdentity {
            peer_id: [0x11; 32],
            fingerprint: [0xA1; 32],
        },
        claimed_peer_id: [0x11; 32],
        session_id: 1,
        worker_offer: WorkerSessionOffer {
            worker_peer_id: PeerId("wkr-linux-1".to_owned()),
            boot_generation: WorkerBootGeneration(1),
            incarnation: WorkerIncarnationId(101),
            reenrollment_proof: None,
        },
    }
}

#[test]
fn ucr39_compatible_and_incompatible_platform_negotiation_with_failing_controls() {
    let mut adapter = make_adapter();
    let constraints = route_constraints();

    // Compatible strict-Linux peer using N-1 versions passes.
    let ok_hello = compatible_hello();
    let session = adapter
        .negotiate_and_admit_worker(
            &ok_hello,
            &constraints,
            &make_candidate("wkr-linux-1", 1, 101),
            2_000,
            1,
        )
        .expect("compatible Linux strict worker must admit");
    assert_eq!(session.transport_version, 2);
    assert_eq!(session.application_version, 1);
    assert_eq!(session.contract_version, ACTION_ADMISSION_CONTRACT_VERSION);
    assert_eq!(
        session.worker_admission,
        WorkerAdmission::AdmitNewGeneration
    );

    // Failing control 1: macOS VM platform hard-excludes without parity labels.
    let mut mac_hello = ok_hello.clone();
    mac_hello.platform.platform = Platform::MacOs;
    mac_hello.platform.profile = IsolationProfile::StrictHermeticVm;
    assert!(matches!(
        adapter.negotiate_and_admit_worker(
            &mac_hello,
            &constraints,
            &make_candidate("wkr-linux-1", 1, 101),
            2_000,
            1,
        ),
        Err(ContractError::IncompatiblePlatform { .. })
    ));

    // Failing control 2: unknown SDK/ABI reduces authority explicitly.
    let mut unknown_abi = ok_hello.clone();
    unknown_abi.platform.sdk_abi_class = None;
    assert!(matches!(
        adapter.negotiate_and_admit_worker(
            &unknown_abi,
            &constraints,
            &make_candidate("wkr-linux-1", 1, 101),
            2_000,
            1,
        ),
        Err(ContractError::IncompatiblePlatform { .. })
    ));

    // Failing control 3: shadow-only HostSandboxAudit profile cannot serve
    // CrossMachinePublication.
    let mut shadow_only = ok_hello.clone();
    shadow_only.platform.profile = IsolationProfile::HostSandboxAudit;
    assert!(matches!(
        adapter.negotiate_and_admit_worker(
            &shadow_only,
            &constraints,
            &make_candidate("wkr-linux-1", 1, 101),
            2_000,
            1,
        ),
        Err(ContractError::IncompatiblePlatform { .. })
    ));

    // Failing control 4: wrong trust scope (Edge credential presenting as worker).
    let mut edge_as_worker = ok_hello.clone();
    edge_as_worker.transport_identity = TransportIdentity {
        peer_id: [0x33; 32],
        fingerprint: [0xC3; 32],
    };
    edge_as_worker.claimed_peer_id = [0x33; 32];
    assert_eq!(
        adapter.negotiate_and_admit_worker(
            &edge_as_worker,
            &constraints,
            &make_candidate("wkr-linux-1", 1, 101),
            2_000,
            1,
        ),
        Err(ContractError::WrongTrustScope {
            expected: TrustScope::Worker,
            actual: TrustScope::Edge,
        })
    );

    // Failing control 5: stale snapshot across reconnect fails closed.
    assert_eq!(
        adapter.negotiate_and_admit_worker(
            &ok_hello,
            &constraints,
            &make_candidate("wkr-linux-1", 1, 101),
            2_000,
            2, // different connection epoch => StaleByReconnect
        ),
        Err(ContractError::RouteExcluded {
            reason_code: "WORKER_EXCLUDED_UNTRUSTED_HEALTH_EVIDENCE",
        })
    );
}

#[test]
fn ucr39_advertised_classes_must_back_the_negotiated_route_before_session_ok() {
    let mut adapter = make_adapter();
    let hello = compatible_hello();
    let constraints = route_constraints();
    let mut candidate = make_candidate("wkr-linux-1", 1, 101);
    for label in ["x86_64-linux", "x86_64-linux-gnu.glibc-2.38", ""] {
        candidate.received_snapshot.snapshot.supported_platforms = vec![label.into()];
        assert_eq!(
            adapter.negotiate_and_admit_worker(&hello, &constraints, &candidate, 2_000, 1),
            Err(ContractError::RouteExcluded {
                reason_code: "WORKER_EXCLUDED_INCOMPATIBLE_PLATFORM",
            })
        );
    }
    candidate.received_snapshot.snapshot.supported_platforms =
        vec!["x86_64-linux-gnu.glibc-2.39".into()];
    candidate.received_snapshot.snapshot.isolation_profiles = vec!["host-sandbox-audit".into()];
    assert_eq!(
        adapter.negotiate_and_admit_worker(&hello, &constraints, &candidate, 2_000, 1),
        Err(ContractError::RouteExcluded {
            reason_code: "WORKER_EXCLUDED_SANDBOX_CAPABILITY",
        })
    );
    candidate.received_snapshot.snapshot.isolation_profiles = vec!["strict-hermetic-linux".into()];
    candidate
        .received_snapshot
        .snapshot
        .retrieval_reliability_permille = 1_001;
    assert_eq!(
        adapter.negotiate_and_admit_worker(&hello, &constraints, &candidate, 2_000, 1),
        Err(ContractError::RouteExcluded {
            reason_code: "WORKER_EXCLUDED_UNTRUSTED_HEALTH_EVIDENCE",
        })
    );
    assert!(adapter.transport().sent_frames().is_empty());
    candidate
        .received_snapshot
        .snapshot
        .retrieval_reliability_permille = 1_000;
    let admitted = adapter
        .negotiate_and_admit_worker(&hello, &constraints, &candidate, 2_000, 1)
        .unwrap();
    assert_eq!(
        admitted.worker_admission,
        WorkerAdmission::AdmitNewGeneration
    );
    assert_eq!(adapter.transport().sent_frames().len(), 1);
}

fn grant_for_route(
    adapter: &mut ActionAdmissionAdapter<InMemoryStorageProvider, IdentityStore, FramedAtpPeer>,
    session: &NegotiatedContractSession,
    constraints: &RouteConstraints,
    key: &TypedDigest,
    now: u64,
) -> Result<ReplicaGrant, ContractError> {
    adapter.issue_replica_grant(
        session,
        constraints,
        ReplicaRole::Primary,
        key.clone(),
        DurableWireIdentity {
            operation: BuildOperationId(900),
            generation: ActionGenerationId(1),
            attempt: AttemptId(1),
            lease: ExecutionLeaseId(1),
        },
        30_000,
        now,
        120,
    )
}

#[test]
fn ucr39_grant_requires_current_evidence_before_charging_or_dispatch() {
    let mut adapter = make_adapter();
    let constraints = route_constraints();
    let candidate = make_candidate("wkr-linux-1", 1, 101);
    let session = adapter
        .negotiate_and_admit_worker(&compatible_hello(), &constraints, &candidate, 2_000, 1)
        .unwrap();
    adapter.open_generation(ActionGenerationId(1)).unwrap();
    let key = digest("rabs.action-key.sha256.v1", 0x51);
    let mut changed = constraints.clone();
    changed.excluded_workers.push("wkr-linux-1".into());
    assert_eq!(
        grant_for_route(&mut adapter, &session, &changed, &key, 2_000),
        Err(ContractError::RouteExcluded {
            reason_code: "WORKER_EXCLUDED_ROUTE_CHANGED",
        })
    );
    let mut altered = session.clone();
    altered.platform.profile = IsolationProfile::HostSandboxAudit;
    assert_eq!(
        grant_for_route(&mut adapter, &altered, &constraints, &key, 2_000),
        Err(ContractError::RouteExcluded {
            reason_code: "WORKER_EXCLUDED_STALE_SESSION",
        })
    );
    for now in [1_999, 11_001] {
        assert_eq!(
            grant_for_route(&mut adapter, &session, &constraints, &key, now),
            Err(ContractError::RouteExcluded {
                reason_code: "WORKER_EXCLUDED_UNTRUSTED_HEALTH_EVIDENCE",
            })
        );
    }
    assert!(adapter.storage().attempt_charges(&key).unwrap().is_empty());
    assert_eq!(adapter.transport().sent_frames().len(), 1);

    // The validity window starts at receipt, not at negotiation. An
    // already issued lease can finish even after the snapshot expires.
    let grant = grant_for_route(&mut adapter, &session, &constraints, &key, 11_000).unwrap();
    assert_eq!(grant.grant_id, 1);
    assert_eq!(adapter.storage().attempt_charges(&key).unwrap().len(), 1);
    assert_eq!(adapter.transport().sent_frames().len(), 2);
    let manifest = ObjectId(digest("rabs.object.sha256.v1", 0x61));
    let evidence = ObjectId(digest("rabs.object.sha256.v1", 0x62));
    adapter.storage_mut().insert_object(&manifest);
    adapter.storage_mut().insert_object(&evidence);
    assert!(matches!(
        adapter.adjudicate_offer(
            &grant,
            &grant.build_offer(manifest, evidence),
            digest("rabs.semantic-result-projection.sha256.v1", 1),
            digest("rabs.observable-result-projection.sha256.v1", 1),
            11_001,
        ),
        Ok(PublicationDecision::Committed { .. })
    ));
}

#[test]
fn ucr39_uncertain_dispatch_consumes_the_attempt_lease_and_replica_slot() {
    struct LostConfirmation(FramedAtpPeer);

    impl AtpTransportProvider for LostConfirmation {
        fn local_hello(&self) -> VersionHello {
            self.0.local_hello()
        }

        fn send_control_frame(
            &mut self,
            wire_tag: u16,
            extensions: &[(u32, Vec<u8>)],
            payload: &[u8],
        ) -> Result<Vec<u8>, ProviderError> {
            let frame = self.0.send_control_frame(wire_tag, extensions, payload)?;
            if wire_tag == CoordinatorFrame::CanonicalExec.wire_tag()
                && self.0.sent_frames().len() == 2
            {
                return Err(ProviderError::TransportError("lost confirmation".into()));
            }
            Ok(frame)
        }

        fn recv_control_frame(&mut self) -> Result<Option<DecodedControlFrame>, ProviderError> {
            self.0.recv_control_frame()
        }
    }

    let mut adapter = adapter_with_transport(LostConfirmation(FramedAtpPeer::new(local_hello())));
    let constraints = route_constraints();
    let session = adapter
        .negotiate_and_admit_worker(
            &compatible_hello(),
            &constraints,
            &make_candidate("wkr-linux-1", 1, 101),
            2_000,
            1,
        )
        .unwrap();
    let generation = ActionGenerationId(1);
    adapter.open_generation(generation).unwrap();
    let key = digest("rabs.action-key.sha256.v1", 0x51);
    let mut issue = |attempt, lease| {
        adapter.issue_replica_grant(
            &session,
            &constraints,
            ReplicaRole::Primary,
            key.clone(),
            DurableWireIdentity {
                operation: BuildOperationId(900),
                generation,
                attempt: AttemptId(attempt),
                lease: ExecutionLeaseId(lease),
            },
            30_000,
            2_000,
            120,
        )
    };
    assert!(matches!(
        issue(1, 11),
        Err(ContractError::Provider(ProviderError::TransportError(_)))
    ));
    for (attempt, lease) in [(1, 11), (1, 22), (2, 11)] {
        assert_eq!(
            issue(attempt, lease),
            Err(ContractError::RouteExcluded {
                reason_code: "WORKER_EXCLUDED_ATTEMPT_OR_LEASE_REUSED",
            })
        );
    }
    let distinct = issue(2, 22).unwrap();
    assert_eq!(distinct.grant_id, 2);
    assert_eq!(distinct.capability_token.token_id, 2);
    assert!(matches!(
        issue(3, 33),
        Err(ContractError::SpeculativeReplicaRefused(_))
    ));
    let charges = adapter.storage().attempt_charges(&key).unwrap();
    assert_eq!(charges.len(), 2);
    assert_eq!(charges[0].attempt, AttemptId(1));
    assert_eq!(charges[1].attempt, AttemptId(2));
    assert_eq!(adapter.transport().0.sent_frames().len(), 3);
}

#[test]
fn ucr39_reconnect_and_drain_supersede_prior_admissions_in_the_same_incarnation() {
    let mut adapter = make_adapter();
    let constraints = route_constraints();
    let mut hello = compatible_hello();
    let mut candidate = make_candidate("wkr-linux-1", 1, 101);
    let first = adapter
        .negotiate_and_admit_worker(&hello, &constraints, &candidate, 2_000, 1)
        .unwrap();
    adapter.open_generation(ActionGenerationId(1)).unwrap();
    let key = digest("rabs.action-key.sha256.v1", 0x51);
    hello.session_id += 1;
    candidate.received_snapshot.connection_epoch = 2;
    candidate.received_snapshot.received_at_coordinator_ms = 2_100;
    let second = adapter
        .negotiate_and_admit_worker(&hello, &constraints, &candidate, 2_100, 2)
        .unwrap();
    assert_eq!(
        grant_for_route(&mut adapter, &first, &constraints, &key, 2_100),
        Err(ContractError::RouteExcluded {
            reason_code: "WORKER_EXCLUDED_STALE_SESSION",
        })
    );
    candidate.received_snapshot.received_at_coordinator_ms = 2_200;
    candidate.received_snapshot.snapshot.admin_intent = AdminIntent::Draining;
    assert_eq!(
        adapter.negotiate_and_admit_worker(&hello, &constraints, &candidate, 2_200, 2),
        Err(ContractError::RouteExcluded {
            reason_code: "WORKER_EXCLUDED_ADMIN",
        })
    );
    assert_eq!(
        grant_for_route(&mut adapter, &second, &constraints, &key, 2_200),
        Err(ContractError::RouteExcluded {
            reason_code: "WORKER_EXCLUDED_STALE_SESSION",
        })
    );
    assert!(adapter.storage().attempt_charges(&key).unwrap().is_empty());
    assert_eq!(adapter.transport().sent_frames().len(), 2);
}

#[test]
fn ucr39_delayed_first_ack_reconnect_new_incarnation_fenced_result_and_both_attempts_charged() {
    let mut adapter = make_adapter();
    let constraints = route_constraints();

    // Admit worker A (boot gen 1, inc 1001) and worker B (boot gen 1, inc 2001).
    let hello_a = ContractPeerHello {
        versions: local_hello(),
        contract_range: default_contract_range(),
        platform: linux_strict(),
        transport_identity: TransportIdentity {
            peer_id: [0x11; 32],
            fingerprint: [0xA1; 32],
        },
        claimed_peer_id: [0x11; 32],
        session_id: 10,
        worker_offer: WorkerSessionOffer {
            worker_peer_id: PeerId("wkr-a".to_owned()),
            boot_generation: WorkerBootGeneration(1),
            incarnation: WorkerIncarnationId(1001),
            reenrollment_proof: None,
        },
    };
    let hello_b = ContractPeerHello {
        versions: local_hello(),
        contract_range: default_contract_range(),
        platform: linux_strict(),
        transport_identity: TransportIdentity {
            peer_id: [0x22; 32],
            fingerprint: [0xB2; 32],
        },
        claimed_peer_id: [0x22; 32],
        session_id: 20,
        worker_offer: WorkerSessionOffer {
            worker_peer_id: PeerId("wkr-b".to_owned()),
            boot_generation: WorkerBootGeneration(1),
            incarnation: WorkerIncarnationId(2001),
            reenrollment_proof: None,
        },
    };
    let session_a = adapter
        .negotiate_and_admit_worker(
            &hello_a,
            &constraints,
            &make_candidate("wkr-a", 1, 1001),
            1_500,
            1,
        )
        .expect("admit worker A");
    let session_b = adapter
        .negotiate_and_admit_worker(
            &hello_b,
            &constraints,
            &make_candidate("wkr-b", 1, 2001),
            1_500,
            1,
        )
        .expect("admit worker B");

    let action_key = digest("rabs.action-key.sha256.v1", 0x51);
    let generation = ActionGenerationId(0xA001);
    adapter
        .open_generation(generation)
        .expect("open generation");

    // Issue isolated primary and speculative replica grants (distinct attempt +
    // execution lease + scoped capability token).
    let primary_grant = adapter
        .issue_replica_grant(
            &session_a,
            &constraints,
            ReplicaRole::Primary,
            action_key.clone(),
            DurableWireIdentity {
                operation: BuildOperationId(900),
                generation,
                attempt: AttemptId(1),
                lease: ExecutionLeaseId(11),
            },
            30_000,
            2_000,
            120,
        )
        .expect("issue primary grant");
    let speculative_grant = adapter
        .issue_replica_grant(
            &session_b,
            &constraints,
            ReplicaRole::Speculative,
            action_key.clone(),
            DurableWireIdentity {
                operation: BuildOperationId(900),
                generation,
                attempt: AttemptId(2),
                lease: ExecutionLeaseId(22),
            },
            30_000,
            2_100,
            120,
        )
        .expect("issue speculative grant");

    assert_ne!(
        primary_grant.identity.attempt,
        speculative_grant.identity.attempt
    );
    assert_ne!(
        primary_grant.identity.lease,
        speculative_grant.identity.lease
    );
    assert_ne!(
        primary_grant.capability_token.scope,
        speculative_grant.capability_token.scope
    );

    // Failing control: third replica exceeds max_replicas = 2.
    assert!(matches!(
        adapter.issue_replica_grant(
            &session_b,
            &constraints,
            ReplicaRole::Speculative,
            action_key.clone(),
            DurableWireIdentity {
                operation: BuildOperationId(900),
                generation,
                attempt: AttemptId(3),
                lease: ExecutionLeaseId(33),
            },
            30_000,
            2_200,
            120,
        ),
        Err(ContractError::SpeculativeReplicaRefused(_))
    ));

    // Upload CAS objects for both offers; keep speculative distinct from winner.
    let manifest_win = ObjectId(digest("rabs.object.sha256.v1", 0x61));
    let ev_primary = ObjectId(digest("rabs.object.sha256.v1", 0x62));
    let ev_spec = ObjectId(digest("rabs.object.sha256.v1", 0x63));
    adapter.storage_mut().insert_object(&manifest_win);
    adapter.storage_mut().insert_object(&ev_primary);
    adapter.storage_mut().insert_object(&ev_spec);

    let sem = digest("rabs.semantic-result-projection.sha256.v1", 0x71);
    let obs = digest("rabs.observable-result-projection.sha256.v1", 0x72);

    // Primary wins publication fence.
    let offer_primary = primary_grant.build_offer(manifest_win.clone(), ev_primary);
    let winning_pub = match adapter
        .adjudicate_offer(
            &primary_grant,
            &offer_primary,
            sem.clone(),
            obs.clone(),
            2_500,
        )
        .expect("primary offer commits")
    {
        PublicationDecision::Committed { publication, .. } => publication,
        other => panic!("expected Committed, got {other:?}"),
    };

    // Speculative replica with matching digests is fenced out (no overwrite).
    let offer_spec = speculative_grant.build_offer(manifest_win.clone(), ev_spec.clone());
    assert!(matches!(
        adapter
            .adjudicate_offer(&speculative_grant, &offer_spec, sem.clone(), obs, 2_600)
            .expect("matching speculative offer fenced"),
        PublicationDecision::AlreadyCommitted {
            winning_attempt: AttemptId(1),
            ..
        }
    ));

    // Speculative replica with DIVERGENT semantic digest triggers quarantine
    // while leaving the committed winning publication untouched.
    let divergent_sem = digest("rabs.semantic-result-projection.sha256.v1", 0xFF);
    let offer_div = speculative_grant.build_offer(manifest_win, ev_spec);
    assert!(matches!(
        adapter
            .adjudicate_offer(
                &speculative_grant,
                &offer_div,
                divergent_sem,
                digest("rabs.observable-result-projection.sha256.v1", 0xFE),
                2_700,
            )
            .expect("divergent offer quarantined"),
        PublicationDecision::QuarantinedDivergence {
            class: QuarantineClass::SemanticDivergence,
            ..
        }
    ));

    // Verify BOTH attempts are charged, and exactly ONE winning publication exists.
    let charges = adapter
        .storage()
        .attempt_charges(&action_key)
        .expect("read charges");
    assert_eq!(
        charges.len(),
        2,
        "both primary and speculative attempts must be charged"
    );
    assert_eq!(charges[0].role, ReplicaRole::Primary);
    assert_eq!(charges[1].role, ReplicaRole::Speculative);
    assert_eq!(charges.iter().map(|c| c.charged_units).sum::<u64>(), 240);
    assert_eq!(adapter.storage().publication_count(), 1);
    assert_eq!(
        adapter
            .storage()
            .get_publication(&action_key)
            .expect("get pub")
            .expect("winner preserved")
            .winner_attempt,
        AttemptId(1)
    );

    // Delay the first ACK after write-ahead stateful exposure on incarnation 5001.
    let mut edge = EdgeOwnership::cold_boot("edge-primary", 1, 5001);
    let mut world = VisibleWorld::default();
    let plan_items = vec![DeliveryItemKind::StatefulWrite, DeliveryItemKind::Terminal];
    let saved_before_ack = adapter
        .begin_fenced_stateful_delivery(
            &edge,
            5001,
            BuildOperationId(900),
            SubscriberId(77),
            &winning_pub,
            plan_items.clone(),
            1,
            &mut world,
        )
        .expect("expose item 1 without ACK");
    assert_eq!(saved_before_ack.durable_delivery.acked_frontier, 0);
    assert!(saved_before_ack.durable_delivery.intents.contains(&1));
    assert_eq!(world.exposed, vec![1]);

    // Verify blind replay is refused BEFORE destination inspection!
    let mut unrecovered = DeliveryEngine::recover_from_durable(
        DeliveryPlan::new(plan_items).expect("valid plan"),
        saved_before_ack.durable_delivery.clone(),
    );
    assert_eq!(
        unrecovered.classify(),
        RecoveryClass::DeliveryUncertain { seq: 1 }
    );
    assert_eq!(
        unrecovered.begin_expose(1, &mut world),
        Err(DeliveryError::UncertainUnresolved { seq: 1 })
    );

    // Failing control: wrong bearer secret refuses reconnect without losing
    // the persisted unacknowledged delivery record.
    let secret = [0x9E; 32];
    let bad_token = ResumableToken {
        request: BuildOperationId(900),
        subscriber: SubscriberId(77),
        issued_by_incarnation: 5001,
        secret: [0x00; 32],
    };
    let auth_digest = digest("rabs.coordinator-authority.sha256.v1", 0xAA);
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
    // Failing control: wrong bearer secret refuses reconnect on the LIVE `edge`
    // without poisoning its handoff window or losing the persisted unacked record.
    assert_eq!(
        adapter.reconnect_and_fence_delivery(
            &mut edge,
            HandoffToken {
                edge_id: "edge-primary".to_owned(),
                predecessor_incarnation: 5001,
                successor_incarnation: 5002,
                session_set: vec![77],
                authorized_by: auth_digest.clone(),
            },
            &auth_digest,
            100,
            20,
            &bad_token,
            &secret,
            &report,
            &mut world,
            true,
        ),
        Err(ContractError::ReconnectRefused(
            ResumeRefusal::TokenSecretMismatch
        ))
    );

    // Valid reconnect under successor incarnation 5002: preserves the
    // unacknowledged delivery record, fences out 5001, resolves EffectLanded
    // WITHOUT double exposure, and completes terminal ACK.
    let valid_token = ResumableToken {
        request: BuildOperationId(900),
        subscriber: SubscriberId(77),
        issued_by_incarnation: 5001,
        secret,
    };
    let outcome = adapter
        .reconnect_and_fence_delivery(
            &mut edge,
            HandoffToken {
                edge_id: "edge-primary".to_owned(),
                predecessor_incarnation: 5001,
                successor_incarnation: 5002,
                session_set: vec![77],
                authorized_by: auth_digest.clone(),
            },
            &auth_digest,
            100,
            20,
            &valid_token,
            &secret,
            &report,
            &mut world,
            true,
        )
        .expect("successor incarnation reconnect succeeds");
    assert_eq!(
        outcome.initial_recovery_class,
        RecoveryClass::DeliveryUncertain { seq: 1 }
    );
    assert_eq!(outcome.preserved_unacked_intents, vec![1]);
    assert!(outcome.delivery_complete);
    assert_eq!(outcome.fence_record.fenced_incarnation, 5001);
    assert_eq!(outcome.fence_record.owner_incarnation, 5002);
    // Item 1 landed before crash and was NOT re-exposed; item 2 (Terminal) exposed once.
    assert_eq!(world.exposed, vec![1, 2]);
    // Fenced predecessor incarnation cannot deliver anymore.
    assert_eq!(
        edge.check_rights(5001),
        Err(FenceError::NotSoleOwner {
            incarnation: 5001,
            owner: 5002,
        })
    );
    // Persisted record now reflects successor owner + completed frontier.
    let persisted = adapter
        .storage()
        .load_delivery_record(BuildOperationId(900), SubscriberId(77))
        .expect("load record")
        .expect("record survives");
    assert_eq!(persisted.owner_incarnation, 5002);
    assert_eq!(persisted.durable_delivery.acked_frontier, 2);
}

#[test]
fn ucr39_delayed_ack_effect_absent_re_exposes_once_and_worker_incarnation_fences_stale_grant() {
    let mut adapter = make_adapter();
    let constraints = route_constraints();
    let action_key = digest("rabs.action-key.sha256.v1", 0x91);
    let generation = ActionGenerationId(0xB001);
    adapter.open_generation(generation).expect("open gen");

    // Admit worker A at boot generation 1, incarnation 101.
    let hello_v1 = ContractPeerHello {
        versions: local_hello(),
        contract_range: default_contract_range(),
        platform: linux_strict(),
        transport_identity: TransportIdentity {
            peer_id: [0x11; 32],
            fingerprint: [0xA1; 32],
        },
        claimed_peer_id: [0x11; 32],
        session_id: 31,
        worker_offer: WorkerSessionOffer {
            worker_peer_id: PeerId("wkr-a".to_owned()),
            boot_generation: WorkerBootGeneration(1),
            incarnation: WorkerIncarnationId(101),
            reenrollment_proof: None,
        },
    };
    let s1 = adapter
        .negotiate_and_admit_worker(
            &hello_v1,
            &constraints,
            &make_candidate("wkr-a", 1, 101),
            1_500,
            1,
        )
        .expect("admit gen 1");
    let stale_grant = adapter
        .issue_replica_grant(
            &s1,
            &constraints,
            ReplicaRole::Primary,
            action_key.clone(),
            DurableWireIdentity {
                operation: BuildOperationId(901),
                generation,
                attempt: AttemptId(1),
                lease: ExecutionLeaseId(101),
            },
            30_000,
            2_000,
            80,
        )
        .expect("grant on gen 1");

    // Worker A restarts at boot generation 2, incarnation 202.
    let hello_v2 = ContractPeerHello {
        worker_offer: WorkerSessionOffer {
            worker_peer_id: PeerId("wkr-a".to_owned()),
            boot_generation: WorkerBootGeneration(2),
            incarnation: WorkerIncarnationId(202),
            reenrollment_proof: None,
        },
        session_id: 32,
        ..hello_v1.clone()
    };
    let s2 = adapter
        .negotiate_and_admit_worker(
            &hello_v2,
            &constraints,
            &make_candidate("wkr-a", 2, 202),
            2_100,
            1,
        )
        .expect("admit gen 2");
    assert_eq!(s2.worker_admission, WorkerAdmission::AdmitNewGeneration);

    // Stale offer from boot gen 1 is fenced out!
    let manifest = ObjectId(digest("rabs.object.sha256.v1", 0x92));
    let ev = ObjectId(digest("rabs.object.sha256.v1", 0x93));
    adapter.storage_mut().insert_object(&manifest);
    adapter.storage_mut().insert_object(&ev);
    let stale_offer = stale_grant.build_offer(manifest.clone(), ev.clone());
    assert_eq!(
        adapter.adjudicate_offer(
            &stale_grant,
            &stale_offer,
            digest("rabs.semantic-result-projection.sha256.v1", 1),
            digest("rabs.observable-result-projection.sha256.v1", 1),
            2_500,
        ),
        Err(ContractError::WorkerLeaseBindingRefused(
            WorkerLeaseBindingRejection::BootGenerationMismatch
        ))
    );

    // Reconnected boot gen 2 gets a second attempt grant; BOTH attempts are charged
    // and only boot gen 2 commits!
    let fresh_grant = adapter
        .issue_replica_grant(
            &s2,
            &constraints,
            ReplicaRole::Primary,
            action_key.clone(),
            DurableWireIdentity {
                operation: BuildOperationId(901),
                generation,
                attempt: AttemptId(2),
                lease: ExecutionLeaseId(202),
            },
            30_000,
            2_600,
            80,
        )
        .expect("grant on gen 2");
    let fresh_offer = fresh_grant.build_offer(manifest.clone(), ev);
    let winner = match adapter
        .adjudicate_offer(
            &fresh_grant,
            &fresh_offer,
            digest("rabs.semantic-result-projection.sha256.v1", 1),
            digest("rabs.observable-result-projection.sha256.v1", 1),
            2_700,
        )
        .expect("gen 2 commits")
    {
        PublicationDecision::Committed { publication, .. } => publication,
        other => panic!("expected Committed, got {other:?}"),
    };
    assert_eq!(winner.winner_attempt, AttemptId(2));
    assert_eq!(
        adapter
            .storage()
            .attempt_charges(&action_key)
            .expect("charges")
            .len(),
        2
    );

    // EffectAbsent path: write-ahead intent persisted, crash BEFORE effect landed
    // (empty VisibleWorld) -> reconnect under successor incarnation exposes item 1
    // once and completes.
    let mut edge = EdgeOwnership::cold_boot("edge-absent", 1, 8001);
    let mut world = VisibleWorld::default();
    let plan_items = vec![DeliveryItemKind::StatefulWrite, DeliveryItemKind::Terminal];
    let mut wal_only = DeliveryEngine::new(DeliveryPlan::new(plan_items.clone()).unwrap());
    wal_only.record_intent(1).unwrap();
    adapter
        .storage_mut()
        .save_delivery_record(&DeliveryRecoveryRecord {
            operation: BuildOperationId(901),
            subscriber: SubscriberId(88),
            action_key,
            winning_manifest: manifest,
            plan_items,
            durable_delivery: wal_only.durable_state().clone(),
            owner_edge_id: "edge-absent".to_owned(),
            owner_boot_generation: 1,
            owner_incarnation: 8001,
            token_issued_by_incarnation: 8001,
            last_fence_record: None,
        })
        .expect("save wal-only record");

    let secret = [0x4D; 32];
    let auth_digest = digest("rabs.coordinator-authority.sha256.v1", 0xBB);
    let outcome = adapter
        .reconnect_and_fence_delivery(
            &mut edge,
            HandoffToken {
                edge_id: "edge-absent".to_owned(),
                predecessor_incarnation: 8001,
                successor_incarnation: 8002,
                session_set: vec![88],
                authorized_by: auth_digest.clone(),
            },
            &auth_digest,
            100,
            15,
            &ResumableToken {
                request: BuildOperationId(901),
                subscriber: SubscriberId(88),
                issued_by_incarnation: 8001,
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
        .expect("effect-absent reconnect succeeds");
    assert_eq!(
        outcome.initial_recovery_class,
        RecoveryClass::DeliveryUncertain { seq: 1 }
    );
    assert!(outcome.delivery_complete);
    assert_eq!(world.exposed, vec![1, 2]);

    // Identity rotation invalidates old session binding cleanly.
    adapter
        .identity_mut()
        .rotate([0x11; 32], [0xD4; 32], 10)
        .expect("rotate worker A key");
    assert_eq!(
        adapter.issue_replica_grant(
            &s2,
            &constraints,
            ReplicaRole::Primary,
            digest("rabs.action-key.sha256.v1", 0x99),
            DurableWireIdentity {
                operation: BuildOperationId(902),
                generation,
                attempt: AttemptId(3),
                lease: ExecutionLeaseId(303),
            },
            30_000,
            2_800,
            50,
        ),
        Err(ContractError::SessionBindingInvalid(
            BindingVerdict::StaleGeneration {
                bound: 1,
                current: 2,
            }
        ))
    );
}

#[test]
fn ucr39_compatibility_vectors_and_dependency_closure() {
    // 1. Verify exported contract crate has ZERO runtime dependencies.
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path).expect("read rabs-protocol Cargo.toml");
    let parsed: toml::Value = toml::from_str(&manifest).expect("valid TOML");
    let runtime_deps = parsed
        .get("dependencies")
        .and_then(toml::Value::as_table)
        .map_or(0, toml::map::Map::len);
    assert_eq!(
        runtime_deps, 0,
        "rabs-protocol must maintain a zero-dependency runtime closure"
    );

    // 2. Run executable compatibility vectors and verify independent expected
    //    outcomes + failing controls + redacted report output.
    let report = execute_compatibility_vectors();
    let failing_controls = report.cases.iter().filter(|c| c.is_failing_control).count();
    // Print the evidence before checking the verdict so a failed run
    // still identifies the first divergence and skipped prerequisites.
    println!(
        "UCR39_QUALIFICATION contract={} version={} passed={} failed={} unrun={} failing_controls={} first_divergence={} fixture_digest={}",
        report.contract_name,
        report.contract_version,
        report.passed_count,
        report.failed_count,
        report.unrun_count,
        failing_controls,
        report.first_divergence.unwrap_or("none"),
        report.fixture_digest_hex,
    );
    assert_eq!(report.contract_name, ACTION_ADMISSION_CONTRACT_NAME);
    assert_eq!(report.contract_version, ACTION_ADMISSION_CONTRACT_VERSION);
    assert_eq!(report.passed_count, 7);
    assert_eq!(report.failed_count, 0);
    assert_eq!(report.unrun_count, 0);
    assert_eq!(report.first_divergence, None);
    assert_eq!(failing_controls, 3);
    assert_eq!(report.fixture_digest_hex.len(), 16);

    // 3. Verify R50 role refusal and sensitive-input redaction directly.
    assert!(matches!(
        FramedAtpPeer::validate_worker_wire_tag(CoordinatorFrame::Commit.wire_tag()),
        Err(ContractError::RoleProtocolRefused(
            SessionRefusal::ForbiddenByRole {
                attempted: CoordinatorFrame::Commit
            }
        ))
    ));
    let redacted = redact_qualification_field("RABS_SECRET_TOKEN", "top-secret", "/home/ubuntu");
    assert_eq!(redacted, "RABS_SECRET_TOKEN=[REDACTED:secret]");
    assert!(!redacted.contains("top-secret"));
}
