//! Executable UCR-39 compatibility vectors against the real Asupersync ATP
//! frame codec (`AtpFrameCodec`, `FrameType::Control`, `ATP_WIRE_VERSION`).
//!
//! Proves that the zero-dependency `rabs_protocol::action_contract` provider
//! boundary (`AtpTransportProvider`) drives actual ATP wire frames end-to-end
//! across compatible/incompatible platforms, isolated primary + speculative
//! replica grants with dual attempt charging, single coordinator-fenced
//! publication, and delayed-ACK reconnect under a successor edge incarnation.

use asupersync::bytes::BytesMut;
use asupersync::codec::{Decoder, Encoder};
use asupersync::net::atp::protocol::codec::AtpFrameCodec;
use asupersync::net::atp::protocol::frames::{Frame, FrameType, ProtocolVersion};
use rabs_asupersync::worker_transport::{ATP_WIRE_VERSION, MAX_WIRE_FRAME};
use rabs_protocol::action_contract::{
    ActionAdmissionAdapter, AtpTransportProvider, ContractError, ContractPeerHello,
    DecodedControlFrame, InMemoryStorageProvider, ProviderError, PublicationDecision, ReplicaRole,
    RouteConstraints, StorageProvider, WorkerRouteCandidate, default_contract_range, wire_ext,
};
use rabs_protocol::authority::{ClusterId, CoordinatorAuthority, CoordinatorIncarnationId};
use rabs_protocol::authority_matrix::{IsolationProfile, ServingScope};
use rabs_protocol::durable_ids::{BuildOperationId, DurableWireIdentity};
use rabs_protocol::edge_fence::{EdgeOwnership, HandoffToken};
use rabs_protocol::frame_extensions::{decode_extensions, encode_extensions};
use rabs_protocol::generation::{
    ActionGenerationId, AttemptId, ExecutionLeaseId, WorkerBootGeneration, WorkerIncarnationId,
};
use rabs_protocol::identity_store::{IdentityStore, TransportIdentity, TrustScope};
use rabs_protocol::local_protocol::SubscriberFrontierReport;
use rabs_protocol::portability::{Platform, PlatformFacts};
use rabs_protocol::pressure::{AdminIntent, ReceivedSnapshot, WorkerPressureSnapshot};
use rabs_protocol::reconnect::{ResumableToken, SubscriberId, WrapperResumeReport};
use rabs_protocol::result_identity::{DigestAlgorithm, ObjectId, TypedDigest};
use rabs_protocol::stateful_delivery::{DeliveryItemKind, RecoveryClass, VisibleWorld};
use rabs_protocol::version_negotiation::{VersionHello, VersionRange};
use rabs_protocol::wire_time::PeerId;
use rabs_protocol::worker_fence::WorkerSessionOffer;
use rabs_protocol::worker_session::CoordinatorFrame;

/// Real ATP transport provider backed by Asupersync's `AtpFrameCodec`.
struct RealAtpCodecProvider {
    hello: VersionHello,
    codec: AtpFrameCodec,
    wire_frames: Vec<Vec<u8>>,
}

impl RealAtpCodecProvider {
    fn new(hello: VersionHello) -> Self {
        Self {
            hello,
            codec: AtpFrameCodec::with_max_frame_size(MAX_WIRE_FRAME as u64),
            wire_frames: Vec::new(),
        }
    }
}

impl AtpTransportProvider for RealAtpCodecProvider {
    fn local_hello(&self) -> VersionHello {
        self.hello
    }

    fn send_control_frame(
        &mut self,
        wire_tag: u16,
        extensions: &[(u32, Vec<u8>)],
        payload: &[u8],
    ) -> Result<Vec<u8>, ProviderError> {
        let mut all_exts = Vec::with_capacity(extensions.len() + 1);
        all_exts.push((wire_ext::FRAME_TAG, wire_tag.to_le_bytes().to_vec()));
        all_exts.extend_from_slice(extensions);
        let ext_bytes = encode_extensions(&all_exts)
            .map_err(|e| ProviderError::TransportError(format!("encode_extensions: {e:?}")))?;
        let mut body = Vec::with_capacity(8 + ext_bytes.len() + payload.len());
        body.extend_from_slice(&(ext_bytes.len() as u64).to_le_bytes());
        body.extend_from_slice(&ext_bytes);
        body.extend_from_slice(payload);

        let frame = Frame::new(ProtocolVersion::CURRENT, FrameType::Control, body)
            .map_err(|e| ProviderError::TransportError(format!("Frame::new: {e:?}")))?;
        let mut out = BytesMut::new();
        self.codec
            .encode(frame, &mut out)
            .map_err(|e| ProviderError::TransportError(format!("AtpFrameCodec::encode: {e:?}")))?;
        let raw = out.to_vec();
        self.wire_frames.push(raw.clone());
        Ok(raw)
    }

    fn recv_control_frame(&mut self) -> Result<Option<DecodedControlFrame>, ProviderError> {
        if self.wire_frames.is_empty() {
            return Ok(None);
        }
        let raw = self.wire_frames.remove(0);
        let mut buf = BytesMut::from(raw.as_slice());
        let Some(frame) = self
            .codec
            .decode(&mut buf)
            .map_err(|e| ProviderError::TransportError(format!("AtpFrameCodec::decode: {e:?}")))?
        else {
            return Err(ProviderError::TransportError(
                "incomplete ATP control frame".into(),
            ));
        };
        if frame.frame_type() != FrameType::Control {
            return Err(ProviderError::TransportError(
                "unexpected non-control ATP frame".into(),
            ));
        }
        let payload = &frame.payload;
        if payload.len() < 8 {
            return Err(ProviderError::TransportError("truncated ATP body".into()));
        }
        let ext_len = usize::try_from(u64::from_le_bytes(
            payload[0..8].try_into().expect("8-byte ext len"),
        ))
        .map_err(|_| ProviderError::TransportError("ext len overflow".into()))?;
        let ext_end = 8usize
            .checked_add(ext_len)
            .ok_or_else(|| ProviderError::TransportError("ext len overflow".into()))?;
        if payload.len() < ext_end {
            return Err(ProviderError::TransportError(
                "ATP extension slice out of bounds".into(),
            ));
        }
        let decoded = decode_extensions(&payload[8..ext_end])
            .map_err(|e| ProviderError::TransportError(format!("decode_extensions: {e:?}")))?;
        let mut tag = None;
        let mut rest = Vec::new();
        for (k, v) in decoded {
            if k == wire_ext::FRAME_TAG && v.len() == 2 {
                tag = Some(u16::from_le_bytes([v[0], v[1]]));
            } else {
                rest.push((k, v));
            }
        }
        let wire_tag =
            tag.ok_or_else(|| ProviderError::TransportError("missing FRAME_TAG extension".into()))?;
        Ok(Some(DecodedControlFrame {
            wire_tag,
            extensions: rest,
            payload: payload[ext_end..].to_vec(),
        }))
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
                captured_at_causal: 10,
                valid_for_ms: 10_000,
                admin_intent: AdminIntent::Active,
                eligible: true,
                supported_platforms: vec!["x86_64-linux-gnu".to_owned()],
                isolation_profiles: vec!["strict-hermetic-linux".to_owned()],
                queue_depth: 0,
                cpu_utilization_permille: 120,
                memory_psi_permille: 0,
                io_psi_permille: 0,
                free_disk_bytes: 128 << 30,
                cache_warmth_permille: 900,
                toolchain_inventory_digest: digest("rabs.toolchain.sha256.v1", 0x44),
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

#[test]
fn ucr39_real_atp_codec_peer_vectors_and_delayed_ack_reconnect() {
    let mut store = IdentityStore::default();
    store
        .create([0x11; 32], [0xA1; 32], TrustScope::Worker, 1)
        .unwrap();
    store
        .create([0x22; 32], [0xB2; 32], TrustScope::Worker, 2)
        .unwrap();

    let hello = VersionHello {
        transport: VersionRange {
            minimum_compatible: ATP_WIRE_VERSION,
            current: ATP_WIRE_VERSION,
        },
        application: VersionRange {
            minimum_compatible: 1,
            current: 1,
        },
    };
    let authority = CoordinatorAuthority {
        cluster_id: ClusterId("ucr39-real-atp".to_owned()),
        credential_generation: 1,
        term: 3,
        incarnation_id: CoordinatorIncarnationId(0xA701),
    };
    let mut adapter = ActionAdmissionAdapter::new(
        authority,
        InMemoryStorageProvider::default(),
        store,
        RealAtpCodecProvider::new(hello),
    );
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

    // Compatible peer admits on actual ATP_WIRE_VERSION.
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
            worker_peer_id: PeerId("wkr-atp-1".to_owned()),
            boot_generation: WorkerBootGeneration(1),
            incarnation: WorkerIncarnationId(11),
            reenrollment_proof: None,
        },
    };
    let session_a = adapter
        .negotiate_and_admit_worker(
            &hello_a,
            &constraints,
            &candidate("wkr-atp-1", 1, 11),
            1_200,
            1,
        )
        .expect("compatible ATP worker admits");
    assert_eq!(session_a.transport_version, ATP_WIRE_VERSION);

    // Failing control: incompatible Windows platform rejected before any frame emits.
    let mut win_hello = hello_a.clone();
    win_hello.platform.platform = Platform::Windows;
    assert!(matches!(
        adapter.negotiate_and_admit_worker(
            &win_hello,
            &constraints,
            &candidate("wkr-atp-1", 1, 11),
            1_200,
            1,
        ),
        Err(ContractError::IncompatiblePlatform { .. })
    ));

    // Admit second worker for speculative replica grant.
    let hello_b = ContractPeerHello {
        transport_identity: TransportIdentity {
            peer_id: [0x22; 32],
            fingerprint: [0xB2; 32],
        },
        claimed_peer_id: [0x22; 32],
        session_id: 2,
        worker_offer: WorkerSessionOffer {
            worker_peer_id: PeerId("wkr-atp-2".to_owned()),
            boot_generation: WorkerBootGeneration(1),
            incarnation: WorkerIncarnationId(22),
            reenrollment_proof: None,
        },
        ..hello_a
    };
    let session_b = adapter
        .negotiate_and_admit_worker(
            &hello_b,
            &constraints,
            &candidate("wkr-atp-2", 1, 22),
            1_200,
            1,
        )
        .expect("second ATP worker admits");

    let action_key = digest("rabs.action-key.sha256.v1", 0x77);
    let generation = ActionGenerationId(0xD001);
    adapter.open_generation(generation).unwrap();
    let g1 = adapter
        .issue_replica_grant(
            &session_a,
            &constraints,
            ReplicaRole::Primary,
            action_key.clone(),
            DurableWireIdentity {
                operation: BuildOperationId(1234),
                generation,
                attempt: AttemptId(1),
                lease: ExecutionLeaseId(101),
            },
            30_000,
            2_000,
            50,
        )
        .unwrap();
    let g2 = adapter
        .issue_replica_grant(
            &session_b,
            &constraints,
            ReplicaRole::Speculative,
            action_key.clone(),
            DurableWireIdentity {
                operation: BuildOperationId(1234),
                generation,
                attempt: AttemptId(2),
                lease: ExecutionLeaseId(202),
            },
            30_000,
            2_050,
            50,
        )
        .unwrap();

    let manifest = ObjectId(digest("rabs.object.sha256.v1", 0x88));
    let ev1 = ObjectId(digest("rabs.object.sha256.v1", 0x89));
    let ev2 = ObjectId(digest("rabs.object.sha256.v1", 0x8A));
    adapter.storage_mut().insert_object(&manifest);
    adapter.storage_mut().insert_object(&ev1);
    adapter.storage_mut().insert_object(&ev2);
    let sem = digest("rabs.semantic-result-projection.sha256.v1", 0x10);
    let obs = digest("rabs.observable-result-projection.sha256.v1", 0x11);

    let winner = match adapter
        .adjudicate_offer(
            &g1,
            &g1.build_offer(manifest.clone(), ev1),
            sem.clone(),
            obs.clone(),
            2_500,
        )
        .unwrap()
    {
        PublicationDecision::Committed { publication, .. } => publication,
        other => panic!("expected Committed, got {other:?}"),
    };
    assert!(matches!(
        adapter
            .adjudicate_offer(&g2, &g2.build_offer(manifest, ev2), sem, obs, 2_600)
            .unwrap(),
        PublicationDecision::AlreadyCommitted {
            winning_attempt: AttemptId(1),
            ..
        }
    ));
    assert_eq!(
        adapter
            .storage()
            .attempt_charges(&action_key)
            .unwrap()
            .len(),
        2
    );

    // Delayed first ACK -> reconnect under successor edge incarnation.
    let mut edge = EdgeOwnership::cold_boot("edge-atp", 1, 9001);
    let mut world = VisibleWorld::default();
    adapter
        .begin_fenced_stateful_delivery(
            &edge,
            9001,
            BuildOperationId(1234),
            SubscriberId(42),
            &winner,
            vec![DeliveryItemKind::StatefulWrite, DeliveryItemKind::Terminal],
            1,
            &mut world,
        )
        .unwrap();
    let secret = [0x3C; 32];
    let auth_digest = digest("rabs.coordinator-authority.sha256.v1", 0xCC);
    let reconnect = adapter
        .reconnect_and_fence_delivery(
            &mut edge,
            HandoffToken {
                edge_id: "edge-atp".to_owned(),
                predecessor_incarnation: 9001,
                successor_incarnation: 9002,
                session_set: vec![42],
                authorized_by: auth_digest.clone(),
            },
            &auth_digest,
            100,
            12,
            &ResumableToken {
                request: BuildOperationId(1234),
                subscriber: SubscriberId(42),
                issued_by_incarnation: 9001,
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

    // Verify every ATP control frame emitted over the real AtpFrameCodec
    // decodes cleanly with expected tags: 2 SessionOk + 2 CanonicalExec + 1 Commit.
    let expected_tags = [
        CoordinatorFrame::SessionOk.wire_tag(),
        CoordinatorFrame::SessionOk.wire_tag(),
        CoordinatorFrame::CanonicalExec.wire_tag(),
        CoordinatorFrame::CanonicalExec.wire_tag(),
        CoordinatorFrame::Commit.wire_tag(),
    ];
    let raw_frames = adapter.transport().wire_frames.clone();
    assert_eq!(raw_frames.len(), expected_tags.len());
    let mut verifier = RealAtpCodecProvider::new(hello);
    verifier.wire_frames = raw_frames;
    for expected in expected_tags {
        let frame = verifier
            .recv_control_frame()
            .expect("decode ATP wire frame")
            .expect("frame present");
        assert_eq!(frame.wire_tag, expected);
    }
    assert!(verifier.recv_control_frame().unwrap().is_none());
}
