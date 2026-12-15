//! # rabs-protocol — stable RABS domain and wire schemas
//!
//! Shared by tiny wrappers, `rabs-edge`, `rabs-coord`, `rabs-wkr`, optional
//! gateways, fixtures, and test harnesses. This crate is the single canonical
//! owner of every type that crosses a process, wire, or persistence boundary
//! in RABS (invariant I14: stable public boundaries).
//!
//! ## Dependency rules (binding; enforced by dependency-direction CI, bead A002)
//!
//! - **No Asupersync dependency.** Asupersync implementation types must never
//!   appear in stable wire formats, durable rows, or public CLI JSON.
//!   Adapters in `rabs-asupersync` convert in both directions.
//! - **No Tokio dependency.**
//! - **No filesystem or process effects.** This crate defines data, codecs,
//!   and schema versions only.
//! - Canonical codecs and explicit schema versions for every type; bounded
//!   collections, recursion, and payloads; explicit forward/unknown-field
//!   policy; golden wire fixtures; compatibility tests for current and
//!   previous supported versions (N/N-1).
//!
//! ## Planned primary types (populated by beads A014, A017–A020, A023, A024,
//! F023, and Epic J)
//!
//! `ActionKey`, `ActionKeyEpoch`, `ActionClass`, `ResultKind`,
//! `ActionDescriptor`, `ActionSubscriptionContext`, `AttemptDispatchContext`,
//! `CanonicalActionResultManifest`, `AttemptEvidenceBundle`,
//! `ActionPublicationRecord`, `ActionTrustEvaluationRecord`, `ActionFailure`,
//! `BuildPathSemanticPolicyId`, `TrustEvidenceTier`, `SubscriberDeliveryState`,
//! `ObservableCommitKind`, `ExecutionSnapshotRoot`, `ActionInputManifest`,
//! `NegativeDependencySet`, `BuildOperationId`, `SubscriberId`,
//! `ActionGeneration`, `ActionGenerationId`, `AttemptId`, `ExecutionLeaseId`,
//! `LeaseRenewalSeq`, `CoordinatorAuthority`, `WorkerBootGeneration`,
//! `WorkerIncarnationId`, `EdgeBootGeneration`, `EdgeIncarnationId`,
//! `OutputPlatformContract`, `ExecutionEligibility`, `ToolchainContract`,
//! `SandboxSemanticPolicyId`, `PresentationContract`,
//! `CanonicalCompilerEvent`, `PathTranslationTable`, `DeadlineBudget`,
//! `CausalTimestamp`, `SequenceDomain`, `ObservedInputRecipe`,
//! `OutputDeclaration`, `TrustEvidenceRecord`, `WorkerCapabilities`,
//! `WorkerPressureSnapshot`, `DecisionReceipt`, `ProvenanceReceipt`, local
//! wrapper request/response/event envelopes, and ATP application payloads.
//!
//! On Unix, paths, argv elements, environment keys/values, and symlink
//! targets are canonical **byte strings**, never assumed UTF-8 (bead A019);
//! human/JSON displays use escaped presentation forms without changing the
//! keyed bytes.

pub mod action_contract;
pub mod authority;
pub mod authority_matrix;
pub mod build_script_policy;
pub mod canonical_service;
pub mod capability_tokens;
pub mod class_policy;
pub mod compat_doctor;
pub mod computation_registry;
pub mod control_reserve;
pub mod coverage_ledger;
pub mod dashboards;
pub mod decision_receipt;
pub mod dep_links;
pub mod descriptor;
pub mod directive_manifest;
#[cfg(feature = "experimental-unwired-models")]
pub mod directive_validation;
#[cfg(feature = "experimental-unwired-models")]
pub mod domain_plumbing;
pub mod durable_ids;
pub mod edge_fence;
pub mod envelope;
pub mod failure_post_state;
pub mod frame_extensions;
pub mod framing;
pub mod generation;
pub mod generator_detection;
pub mod identity_store;
pub mod incident_bundle;
pub mod incremental_snapshot;
pub mod input_evidence;
pub mod invocation_record;
pub mod lease_semantics;
pub mod local_protocol;
#[cfg(feature = "experimental-unwired-models")]
pub mod materialization_rights;
pub mod messages;
pub mod metadata_prefetch;
pub mod native_archive_options;
pub mod nextest_runner;
#[cfg(feature = "experimental-m12-test-cache")]
pub mod nextest_serving_gate;
pub mod object_model;
pub mod object_transfer;
#[cfg(feature = "experimental-unwired-models")]
pub mod operation_checks;
pub mod output_manifest;
pub mod peer_limits;
pub mod peer_queues;
pub mod portability;
pub mod post_state_replacement;
pub mod pressure;
pub mod provenance_receipt;
pub mod publication_messages;
pub mod raw_bytes;
pub mod reason_codes;
pub mod reconnect;
pub mod redaction;
pub mod release_authorization;
pub mod resource_envelope;
pub mod result_identity;
pub mod rolling_upgrade;
#[cfg(feature = "experimental-m12-test-cache")]
pub mod run_cache_gate;
pub mod run_publish_policy;
pub mod schema_registry;
pub mod secret_redaction;
#[cfg(feature = "experimental-unwired-models")]
pub mod self_host_bypass;
pub mod sequence_domains;
pub mod serving;
pub mod snapshot_lineage;
pub mod socket_admission;
pub mod stateful_delivery;
pub mod stream_chunker;
pub mod subscriber_interest;
#[cfg(feature = "experimental-unwired-models")]
pub mod subscriber_queue;
pub mod test_log;
pub mod transcript_sequencing;
pub mod trust_domain;
pub mod version_negotiation;
pub mod volatility;
pub mod wire_time;
pub mod worker_fence;
pub mod worker_session;
pub mod worker_standby;
#[cfg(feature = "experimental-unwired-models")]
pub mod workspace_lane;
pub mod wrapper_breaker;
#[cfg(feature = "experimental-unwired-models")]
pub mod wrapper_diagnostics;
#[cfg(feature = "experimental-unwired-models")]
pub mod wrapper_panic;
pub mod zero_rtt_policy;
