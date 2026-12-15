//! # rabs-key — canonical semantic key construction and explainability
//!
//! Builds `ActionKey`s that are simultaneously **sound** (every semantically
//! relevant input included) and **stable** (no irrelevant instability):
//! goal G2 — the system never chooses between correctness and hit rate.
//!
//! Responsibilities (populated by Epic F beads F001–F035):
//!
//! - normalized invocation model, including full nested wrapper-chain
//!   decoding (`$RUSTC_WRAPPER $RUSTC_WORKSPACE_WRAPPER $RUSTC …`);
//! - separation of the full command-snapshot identity from the fine-grained
//!   minimal action-input closure (I3/I4; risk R41);
//! - positive and negative filesystem dependency normalization;
//! - exact presented-environment normalization (I21 — never inferred from
//!   `getenv` tracing);
//! - conservative dependency-artifact identity (I22) with versioned, gated
//!   projections;
//! - toolchain and output-platform contract hashing (I23 splits keyed
//!   output semantics from scheduler-only execution eligibility);
//! - sandbox and build-path semantic-policy hashing (I41);
//! - canonical compiler-event and presentation-variant keys (I24);
//! - `ActionKeyBreakdown` with every key, plus key diffing for `rch why`;
//! - versioned key/projection epochs — an epoch bump creates a cold
//!   namespace and never reinterprets old entries.
//!
//! V1 authoritative digests are SHA-256 over length-delimited canonical
//! bytes with typed algorithm + domain identifiers (e.g.
//! `"rabs.action-key.sha256.v1"`); raw 32-byte values from different domains
//! are never interchangeable (bead F034; risk R121).
//!
//! ## Dependency rules (binding; enforced by dependency-direction CI, bead A002)
//!
//! - May depend on `rabs-protocol` only (a pure digest crate may be added
//!   under explicit review when F034 lands).
//! - **Zero filesystem, network, or process effects**: callers supply all
//!   observed bytes; this crate only normalizes, serializes, and hashes.
//! - No Tokio, no Asupersync.

#[cfg(feature = "experimental-unwired-models")]
pub mod action_class_detection;
pub mod action_dag;
pub mod action_key;
pub mod advise;
#[cfg(feature = "experimental-m12-test-cache")]
pub mod affected_tests;
pub mod authority_binding;
pub mod binary_dep_info;
#[cfg(feature = "experimental-m11-build-scripts")]
pub mod build_script_cacheability;
pub mod build_script_directives;
#[cfg(feature = "experimental-m11-build-scripts")]
pub mod build_script_reexec_audit;
pub mod canonical;
#[cfg(feature = "experimental-unwired-models")]
pub mod canonical_layout;
#[cfg(feature = "experimental-unwired-models")]
pub mod capability_policy;
#[cfg(feature = "experimental-unwired-models")]
pub mod cargo_config_path_resolution;
pub mod cargo_config_provenance;
pub mod dag_browser;
pub mod dep_info;
pub mod dependency_identity;
#[cfg(feature = "experimental-unwired-models")]
pub mod dependency_lane;
pub mod dependency_projection;
#[cfg(feature = "experimental-m12-test-cache")]
pub mod doctest_actions;
pub mod environment;
pub mod epochs;
#[cfg(feature = "experimental-unwired-models")]
pub mod event_contracts;
#[cfg(feature = "experimental-unwired-models")]
pub mod event_stream_separation;
pub mod extern_resolution;
#[cfg(feature = "experimental-unwired-models")]
pub mod family_key;
#[cfg(feature = "experimental-unwired-models")]
pub mod filesystem_class;
pub mod fragmentation;
pub mod fragmentation_analyzer;
#[cfg(feature = "experimental-diagnostics")]
pub mod fragmentation_dashboard;
#[cfg(feature = "experimental-m12-test-cache")]
pub mod full_suite_verification;
pub mod hit_verification;
#[cfg(feature = "experimental-diagnostics")]
pub mod inspect;
pub mod invocation;
pub mod key_diff;
pub mod layer0_pack;
pub mod link_invocation;
pub mod linker_profiles;
pub mod live_dependency;
pub mod logical_output_map;
pub mod native_archive;
pub mod native_compile;
pub mod native_header_closure;
pub mod native_wrappers;
pub mod output_declarations;
pub mod output_derivation;
pub mod output_platform;
pub mod path_policy;
pub mod presentation;
#[cfg(feature = "experimental-unwired-models")]
pub mod projection_differential;
#[cfg(feature = "experimental-m16-frontier")]
pub mod public_api_hash;
pub mod response_files;
pub mod suite_coupling;
pub mod system_context;
#[cfg(feature = "experimental-m12-test-cache")]
pub mod test_cache_eligibility;
#[cfg(feature = "experimental-m12-test-cache")]
pub mod test_classification;
#[cfg(feature = "experimental-m12-test-cache")]
pub mod test_config_keys;
#[cfg(feature = "experimental-m12-test-cache")]
pub mod test_keys;
pub mod test_observation;
#[cfg(feature = "experimental-m12-test-cache")]
pub mod test_pass_cache;
pub mod toolchain;
pub mod typed_digest;
pub mod why;
#[cfg(feature = "experimental-m16-frontier")]
pub mod workspace_api_hash;
#[cfg(feature = "experimental-m12-test-cache")]
pub mod zero_incorrect_pass;
