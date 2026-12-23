//! # rabs-cas — durable CAS, action cache, and publication transactions
//!
//! Owns immutable blob/pack/chunk storage, the action-cache index, object
//! lifecycle, and the coordinator-only atomic publication transaction
//! (invariants I8/I10/I15/I33; Epic H beads H001–H041).
//!
//! Core commitments encoded here as they land:
//!
//! - streaming digest verification and atomic `put_if_absent` (private temp
//!   → verify → fsync per durability policy → atomic rename + directory
//!   fsync; no partial path ever published; same-digest/different-bytes is a
//!   collision **incident**, never a pick-one);
//! - logical object identity separate from stored representation
//!   (`StoredRepresentationId`; risk R81) — raw/zstd/packed encodings
//!   coexist without path ambiguity and never change action keys;
//! - deterministic small-object packs and content-defined chunk manifests,
//!   acyclic and bounded (risk R95);
//! - pins/leases with authority-scoped monotonic renewal — expiry never
//!   compares unsynchronized wall clocks (risk R127); workers can never
//!   release a publication root;
//! - mark → tombstone → grace → recheck → unlink GC that provably preserves
//!   pinned/reachable objects (risk R26/R58);
//! - scoped quarantine: location < logical object/manifest < action entry
//!   (risk R51);
//! - metadata-store abstraction: reference SQLite-compatible backend is the
//!   differential/crash truth; FrankenSQLite is dogfood, authoritative only
//!   after passing the identical suite (risk R59);
//! - large object bytes never enter the metadata database; the database
//!   never lives on NFS/shared mutable storage.
//!
//! ## Dependency rules (binding; enforced by dependency-direction CI, bead A002)
//!
//! - May depend on `rabs-protocol` (and, as Epic H lands, explicitly
//!   reviewed pure digest/compression/storage crates).
//! - No direct Tokio or Asupersync dependency. Storage APIs are synchronous;
//!   caller-side async adaptation happens in `rabs-asupersync`. The reviewed
//!   FrankenSQLite backend encapsulates its runtime and worker lifecycle.
//! - Filesystem effects are this crate's business; network effects are not.

// Inspection and offline physical reclamation rely on rusqlite's read-only
// connections, transaction behavior and exclusive locking semantics.
#[cfg(any(feature = "reference-sqlite", test))]
pub mod action_inspection;
pub mod ancestor_selection;
pub mod ancestry_index;
pub mod authority_gate;
pub mod blob_store;
pub mod cache_inventory;
pub mod chunking;
pub mod closure_validation;
pub mod collision_policy;
pub mod compression_policy;
pub mod crash_matrix;
pub mod daemon_paths;
pub mod dependency_snapshot;
pub mod digest_set;
pub mod filesystem_inventory;
pub mod gc;
pub mod link_bundle;
pub mod manifest_codec;
pub mod manifest_validation;
pub mod materialization;
#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(feature = "reference-sqlite", test)
))]
pub mod metadata_backup;
pub mod metadata_store;
pub mod native_children;
pub mod object_verification;
pub mod pack;
#[cfg(all(unix, any(feature = "reference-sqlite", test)))]
pub mod physical_gc;
pub mod pin_leases;
pub mod provisional_pins;
pub mod provisional_recovery;
pub mod publication;
pub mod read_indexes;
pub mod rollout_config;
pub mod serving_sample_gate;
pub mod serving_state;
pub mod sparse_writer;
pub mod staging_journal;
pub mod startup_reconciliation;
#[cfg(feature = "experimental-unwired-models")]
pub mod terminal_gate;
pub mod tree_manifest;
pub mod trust_evidence;
pub mod worker_reconcile;

pub mod l1_cache;
/// Public offer / ready-store builders for downstream live commit tests
/// (bd-g900u). Feature-gated; never compiled into a normal build.
#[cfg(feature = "test-support")]
pub mod test_support;
