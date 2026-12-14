//! Portable content-defined chunked incremental snapshots (M13 / bead
//! `remote_compilation_helper-rabs-root-4pidu.15.1`).
//!
//! Wires the six previously standalone M13 components directly into `CoordLive`
//! and `LiveCas`:
//! - [`rabs_cas::chunking`]: deterministic versioned FastCDC chunking
//!   (`PROFILE_V1`) + exact coverage validation;
//! - [`rabs_cas::ancestry_index`]: bounded `(CommitId, dirty_digest)` ancestry
//!   graph walk + rebase/amend orphan detection;
//! - [`rabs_cas::ancestor_selection`]: nearest compatible ancestor selection
//!   with historical warm-vs-cold cost gating;
//! - [`rabs_action::incremental_gate`]: P-gate-derived [`IncrementalMode`]
//!   (never a raw stored serve boolean);
//! - [`rabs_protocol::incremental_snapshot`]: exact 6-dimension compatibility
//!   contract (`P001`), FastCDC dedup metrics (`P003`), break-even transfer ROI
//!   gating (`P006`), branch/worktree prewarm planning (`P007`), and paired
//!   branch ping-pong / cross-worker portability evaluation (`P009`);
//! - [`crate::edge::snapshot_lineage`]: sealed command-generation binding so
//!   captures and restores never mix pre- and post-mutation Cargo resolution
//!   states (invariant I53 / T041).
//!
//! ## Safety Invariants Enforced
//! 1. **Auxiliary only (I4):** captured incremental snapshots attach to
//!    `AttemptEvidenceBundle.incremental_snapshot` and never enter `ActionKey`
//!    or `CanonicalActionResultManifest`.
//! 2. **Quiescent capture:** refuses active `*-working` rustc sessions, locked
//!    `*.lock` files, symlinks, non-regular files, and any file whose `FileSig`
//!    changes during reading.
//! 3. **Exact compatibility (P001):** cross-toolchain, cross-target,
//!    cross-profile, cross-projection-epoch, cross-platform, or cross-isolation
//!    reuse is unconditionally refused.
//! 4. **Private writable CoW/copy restore (I33):** never creates writable
//!    hardlinks into CAS; uses `decide_materialization` + `try_verified_reflink`
//!    with private-copy fallback, verifies every restored file's SHA-256 and
//!    `nlink() == 1`, and publishes atomically.
//! 5. **GC & retention safety:** every chunk is linked via `add_object_edge`
//!    from its pinned manifest object so `rabs_cas::gc` preserves all live
//!    chunks while reclaiming unreferenced chunks once orphaned/evicted pins
//!    are released.

use crate::coord::live::{CoordLive, read_live_object};
use crate::edge::live_facts::FileSig;
use crate::edge::snapshot_lineage::{LineageError, ResolvedExecutionSnapshot, SnapshotLineage};
use rabs_action::incremental_gate::{IncrementalMode, PGate, PGateStanding, incremental_mode};
use rabs_cas::ancestor_selection::{
    CandidateSnapshot, ColdCause, CompatClass, CostHistory, Selection, select as select_ancestor,
};
use rabs_cas::ancestry_index::{AncestryIndex, CommitGraph, CommitId, SnapshotId, SourceState};
use rabs_cas::blob_store::{DurabilityPolicy, PutLimits, RAW_PROFILE_V1, put_if_absent};
use rabs_cas::chunking::{
    ChunkManifest, ChunkSpan, ChunkingProfile, PROFILE_V1, chunk as chunk_bytes, validate_coverage,
};
use rabs_cas::digest_set::{DigestRequest, digest_set};
use rabs_cas::gc::{GcExecutionReceipt, GcMode, GcPlan, GcWorld, execute_gc, plan_gc};
use rabs_cas::materialization::{
    MaterializationMode, decide_materialization, publish_new_directory, try_verified_reflink,
};
use rabs_cas::metadata_store::{RabsMetadataStore, digest_key};
use rabs_protocol::incremental_snapshot::{
    BranchPingPongBenchmarkReport, BranchWorktreePrewarmPlan, FastCdcSnapshotManifest,
    FastCdcSnapshotProfile, IncrementalCompatibilityClass, MismatchDimension,
    PrewarmSnapshotCandidate, SnapshotSelection, SnapshotTransferRoiDecision,
    SnapshotTransferRoiInput, build_fastcdc_snapshot_manifest,
    evaluate_branch_ping_pong_and_portability_differential, evaluate_snapshot_transfer_roi,
    measure_sequential_edit_dedup_permille, plan_branch_worktree_prewarm, select_snapshot,
};
use rabs_protocol::result_identity::{DigestAlgorithm, ObjectId, TypedDigest};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Schema version tag embedded in every portable chunked incremental snapshot
/// manifest stored in CAS.
pub const INCREMENTAL_SNAPSHOT_MANIFEST_KIND: &str = "rabs-portable-incremental-snapshot-v1";
/// CAS object-edge kind linking a snapshot manifest to each content-defined
/// chunk object so `rabs_cas::gc` preserves every live chunk.
pub const INCREMENTAL_CHUNK_EDGE_KIND: &str = "incremental-chunk";
/// Pin owner string used when creating and releasing incremental snapshot pins.
pub const INCREMENTAL_PIN_OWNER: &str = "rabs-incremental-snapshots";
/// Pin class string used in `meta.sqlite`.
pub const INCREMENTAL_PIN_CLASS: &str = "incremental-snapshot";

const MAX_INCREMENTAL_FILES: usize = 16_384;
const MAX_INCREMENTAL_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_INCREMENTAL_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_SNAPSHOT_MANIFEST_BYTES: u64 = 32 * 1024 * 1024;
const FASTCDC_SAMPLE_CAP_BYTES: usize = 256 * 1024;

static NEXT_SNAPSHOT_ID: AtomicU64 = AtomicU64::new(1);

/// Serializable compatibility class mirror stored inside the CAS snapshot
/// manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCompatibilityClass {
    toolchain_domain: String,
    toolchain_hex: String,
    target: String,
    profile: String,
    projection_epoch: u32,
    output_platform_domain: String,
    output_platform_hex: String,
    isolation_class: String,
}

impl WireCompatibilityClass {
    fn from_protocol(class: &IncrementalCompatibilityClass) -> Self {
        Self {
            toolchain_domain: class.toolchain.domain.to_owned(),
            toolchain_hex: encode_hex(&class.toolchain.bytes),
            target: class.target.clone(),
            profile: class.profile.clone(),
            projection_epoch: class.projection_epoch,
            output_platform_domain: class.output_platform.domain.to_owned(),
            output_platform_hex: encode_hex(&class.output_platform.bytes),
            isolation_class: class.isolation_class.clone(),
        }
    }

    fn matches(&self, wanted: &IncrementalCompatibilityClass) -> Result<(), MismatchDimension> {
        let mismatch_bytes = |expected: [u8; 32]| {
            let mut inverted = expected;
            inverted[0] ^= 0xff;
            inverted
        };
        let toolchain_domain = if self.toolchain_domain == wanted.toolchain.domain {
            wanted.toolchain.domain
        } else {
            "__rabs_domain_mismatch__"
        };
        let output_platform_domain = if self.output_platform_domain == wanted.output_platform.domain
        {
            wanted.output_platform.domain
        } else {
            "__rabs_domain_mismatch__"
        };
        let reconstructed = IncrementalCompatibilityClass {
            toolchain: TypedDigest {
                algorithm: DigestAlgorithm::Sha256V1,
                domain: toolchain_domain,
                bytes: decode_hex_32(&self.toolchain_hex)
                    .unwrap_or_else(|| mismatch_bytes(wanted.toolchain.bytes)),
            },
            target: self.target.clone(),
            profile: self.profile.clone(),
            projection_epoch: self.projection_epoch,
            output_platform: TypedDigest {
                algorithm: DigestAlgorithm::Sha256V1,
                domain: output_platform_domain,
                bytes: decode_hex_32(&self.output_platform_hex)
                    .unwrap_or_else(|| mismatch_bytes(wanted.output_platform.bytes)),
            },
            isolation_class: self.isolation_class.clone(),
        };
        match select_snapshot(&reconstructed, wanted) {
            SnapshotSelection::Selectable => Ok(()),
            SnapshotSelection::Refused(dim) => Err(dim),
        }
    }
}

/// One content-defined chunk reference inside an incremental file entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkObjectRef {
    /// Byte offset inside the reconstructed file.
    pub offset: u64,
    /// Uncompressed chunk byte length.
    pub length: u64,
    /// Hex-encoded SHA-256 content digest (`rabs.object.sha256.v1`).
    pub object_hex: String,
}

/// One file captured inside a portable chunked incremental snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncrementalFileEntry {
    /// Normalized relative path inside the incremental directory.
    pub rel_path: String,
    /// Unix permission bits (`mode & 0o777`).
    pub mode: u32,
    /// Logical uncompressed byte size.
    pub size: u64,
    /// Whole-file SHA-256 content digest (`rabs.object.sha256.v1`).
    pub whole_file_hex: String,
    /// Ordered content-defined chunks tiling `0..size`.
    pub chunks: Vec<ChunkObjectRef>,
}

/// Immutable CAS-stored manifest describing a portable chunked incremental
/// snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableIncrementalSnapshotManifest {
    /// Versioned manifest kind tag.
    pub kind: String,
    /// Chunking profile version from [`rabs_cas::chunking::ChunkingProfile`].
    pub chunking_profile_version: u32,
    /// Full 6-dimension compatibility class (P001).
    compatibility: WireCompatibilityClass,
    /// Source commit ID (`CommitId`).
    pub commit_id: u64,
    /// Optional dirty worktree digest (`SourceState.dirty_digest`).
    pub dirty_digest: Option<u64>,
    /// Sealed command lineage generation if bound to a `SnapshotLineage`.
    pub lineage_generation: Option<u32>,
    /// Sorted list of captured files.
    pub entries: Vec<IncrementalFileEntry>,
    /// Total logical uncompressed bytes across all files.
    pub total_logical_bytes: u64,
}

/// Metadata retained in the coordinator's bounded ancestry index for one
/// captured incremental snapshot.
#[derive(Debug, Clone)]
pub struct RetainedIncrementalSnapshot {
    /// Coordinator-assigned snapshot identifier.
    pub snapshot_id: SnapshotId,
    /// Content-addressed CAS object ID of the serialized manifest.
    pub manifest_object_id: ObjectId,
    /// Exact 6-dimension compatibility class (P001).
    pub compatibility: IncrementalCompatibilityClass,
    /// Derived 64-bit class tag for `rabs_cas::ancestor_selection`.
    pub compat_class: CompatClass,
    /// Source state `(CommitId, dirty_digest)` that produced this snapshot.
    pub source_state: SourceState,
    /// Active CAS pin ID protecting the manifest + all chunk edges from GC.
    pub pin_id: u128,
    /// Total uncompressed logical bytes.
    pub logical_bytes: u64,
    /// Unique chunk object digests referenced by this snapshot.
    pub chunk_digests: Vec<TypedDigest>,
    /// Exact byte lengths of unique chunks keyed by `digest_key(&chunk_id)`.
    pub chunk_sizes: BTreeMap<String, u64>,
    /// FastCDC dedup profile manifest for telemetry & sequential-edit accounting.
    pub fastcdc_manifest: FastCdcSnapshotManifest,
    /// Optional sealed `SnapshotLineage` generation.
    pub lineage: Option<ResolvedExecutionSnapshot>,
}

/// Receipt returned from a quiescent portable incremental snapshot capture.
#[derive(Debug, Clone)]
pub struct CapturedIncrementalSnapshot {
    /// Coordinator-assigned snapshot identifier.
    pub snapshot_id: SnapshotId,
    /// CAS object ID of the immutable snapshot manifest (attachable to
    /// `AttemptEvidenceBundle.incremental_snapshot`).
    pub manifest_object_id: ObjectId,
    /// Total logical uncompressed bytes captured.
    pub logical_bytes: u64,
    /// Bytes newly written to CAS (non-deduplicated chunks).
    pub newly_stored_chunk_bytes: u64,
    /// Bytes skipped because identical chunks already existed durably in CAS.
    pub deduped_chunk_bytes: u64,
    /// Number of regular files captured.
    pub file_count: usize,
    /// Total chunk references across all files.
    pub chunk_count: usize,
    /// Distinct chunk objects referenced by this snapshot.
    pub unique_chunk_count: usize,
    /// FastCDC manifest for corpus sequential-edit deduplication reporting.
    pub fastcdc_manifest: FastCdcSnapshotManifest,
    /// Optional sealed generation if captured under a `SnapshotLineage`.
    pub lineage: Option<ResolvedExecutionSnapshot>,
}

/// Request to select a warm-start incremental snapshot.
#[derive(Debug, Clone)]
pub struct WarmStartRequest {
    /// Whether the caller/profile wants incremental compilation at all.
    pub wants_incremental: bool,
    /// Whether this caller requires shared cross-peer incremental serving
    /// (requires all 4 [`PGate`]s passed) vs local private session reuse.
    pub require_shared_serving: bool,
    /// Target commit + dirty worktree digest.
    pub target_state: SourceState,
    /// Required exact 6-dimension compatibility class (P001).
    pub wanted_class: IncrementalCompatibilityClass,
    /// Historical compile & materialization costs (ms).
    pub cost_history: CostHistory,
    /// Effective transfer bandwidth (bytes/ms) for break-even ROI gating.
    pub network_bytes_per_ms: u64,
    /// Chunks already present locally on the executing worker (0 transfer cost).
    pub locally_present_chunks: BTreeSet<String>,
}

/// Typed warm-start decision produced by [`IncrementalSnapshotCoordinator::select_warm_start`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarmStartDecision {
    /// Warm-start approved from a compatible ancestor snapshot with positive ROI.
    WarmStart {
        /// Effective P-gate mode (`SharedServing` or `PrivateNonShareable`).
        mode: IncrementalMode,
        /// Selected snapshot ID.
        snapshot_id: SnapshotId,
        /// CAS object ID of the selected manifest.
        manifest_object_id: ObjectId,
        /// Ancestor distance in commits (`0` = exact commit).
        distance: u32,
        /// Estimated wall-clock saving vs cold build (ms).
        estimated_saving_ms: u64,
        /// Missing chunk bytes that would need transfer before restore.
        missing_transfer_bytes: u64,
        /// Net saving computed by [`evaluate_snapshot_transfer_roi`] (ms).
        roi_net_saved_ms: u64,
    },
    /// Incremental compilation disabled for shared serving.
    ColdDisabled,
    /// Caller requested shared incremental serving, but not all 4 `PGate`s passed.
    RefusedUnqualifiedSharedGate {
        /// Effective mode derived by `rabs_action::incremental_gate`.
        mode: IncrementalMode,
    },
    /// No compatible ancestor exists (includes refusal breakdown for mismatched
    /// classes so cross-toolchain/profile refusals are auditable).
    ColdNoCompatibleAncestor {
        /// Mismatched dimensions observed among incompatible candidates.
        refused_dimensions: Vec<MismatchDimension>,
    },
    /// Nearest compatible ancestor is too far to beat a cold build.
    ColdWarmNotWorthIt {
        /// Estimated warm-start cost (ms).
        warm_ms: u64,
        /// Historical cold build cost (ms).
        full_ms: u64,
    },
    /// Transfer + restore + warm compile costs at least as much as a cold build.
    ColdRoiNegative {
        /// Estimated warm path cost (ms).
        total_warm_path_ms: u64,
        /// Historical cold build cost (ms).
        predicted_cold_compile_ms: u64,
        /// Stable receipt reason code (`"SNAPSHOT_ROI_NEGATIVE_SKIP_TRANSFER"`).
        receipt_reason_code: &'static str,
    },
}

/// Receipt returned after restoring a private writable incremental clone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoredIncrementalClone {
    /// Restored snapshot ID.
    pub snapshot_id: SnapshotId,
    /// Number of files materialized into the private destination.
    pub file_count: usize,
    /// Total logical bytes materialized.
    pub logical_bytes: u64,
    /// Number of files materialized via verified CoW reflink (remainder used
    /// private copy; zero hardlinks ever).
    pub reflinked_files: usize,
    /// Effective materialization mode selected by [`decide_materialization`].
    pub mode: MaterializationMode,
}

/// Receipt returned from orphan/retention reaping + CAS garbage collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncrementalGcReceipt {
    /// Orphaned snapshots evicted from the ancestry index and unpinned.
    pub evicted_snapshots: Vec<SnapshotId>,
    /// Dry-run GC plan computed over the metadata store snapshot.
    pub gc_plan: GcPlan,
    /// Actual GC execution receipt.
    pub gc_execution: GcExecutionReceipt,
}

/// Typed errors for portable chunked incremental snapshot operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncrementalSnapshotError {
    /// Coordinator has no mounted `LiveCas` or no active authority.
    CoordinatorUnavailable(String),
    /// Snapshot directory is not quiescent (active `-working` session, held
    /// `.lock`, or file mutated during capture).
    NotQuiescent(String),
    /// Path or file type safety violation (symlink, traversal, special bits,
    /// non-regular file, or size/count limit exceeded).
    UnsafeTree(String),
    /// Command lineage refused capture/restore (unsealed or downgraded).
    Lineage(LineageError),
    /// Compatibility class mismatch detected at restore time (P001 defense in depth).
    IncompatibleClass(MismatchDimension),
    /// CAS store, manifest decoding, chunk coverage, or content-digest failure.
    Cas(String),
    /// Filesystem I/O failure during staging or atomic publication.
    Io(String),
}

impl std::fmt::Display for IncrementalSnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CoordinatorUnavailable(msg) => write!(f, "coordinator unavailable: {msg}"),
            Self::NotQuiescent(msg) => write!(f, "incremental directory not quiescent: {msg}"),
            Self::UnsafeTree(msg) => write!(f, "unsafe incremental tree: {msg}"),
            Self::Lineage(err) => write!(f, "snapshot lineage refused: {err:?}"),
            Self::IncompatibleClass(dim) => {
                write!(f, "incompatible incremental snapshot class: {dim:?}")
            }
            Self::Cas(msg) => write!(f, "incremental CAS error: {msg}"),
            Self::Io(msg) => write!(f, "incremental I/O error: {msg}"),
        }
    }
}

impl std::error::Error for IncrementalSnapshotError {}

/// Derive a deterministic 64-bit [`CompatClass`] identifier from the full
/// 6-dimension [`IncrementalCompatibilityClass`]. Selection ALWAYS verifies
/// exact 6-dimension equality via [`select_snapshot`] in addition to this tag.
#[must_use]
pub fn compat_class_tag(class: &IncrementalCompatibilityClass) -> CompatClass {
    let mut hasher = Sha256::new();
    hasher.update(b"rabs.incremental-compat-class.v1\0");
    hasher.update(class.toolchain.domain.as_bytes());
    hasher.update([0]);
    hasher.update(class.toolchain.bytes);
    hasher.update((class.target.len() as u64).to_le_bytes());
    hasher.update(class.target.as_bytes());
    hasher.update((class.profile.len() as u64).to_le_bytes());
    hasher.update(class.profile.as_bytes());
    hasher.update(class.projection_epoch.to_le_bytes());
    hasher.update(class.output_platform.domain.as_bytes());
    hasher.update([0]);
    hasher.update(class.output_platform.bytes);
    hasher.update((class.isolation_class.len() as u64).to_le_bytes());
    hasher.update(class.isolation_class.as_bytes());
    let digest = hasher.finalize();
    let tag = u64::from_le_bytes(digest[..8].try_into().expect("8 bytes"));
    CompatClass(tag)
}

/// Coordinator-owned portable chunked incremental snapshot index and CAS
/// lifecycle manager.
#[derive(Debug)]
pub struct IncrementalSnapshotCoordinator {
    coord: Arc<CoordLive>,
    chunking_profile: ChunkingProfile,
    fastcdc_profile: FastCdcSnapshotProfile,
    p_gate_standing: PGateStanding,
    commit_graph: CommitGraph,
    ancestry: AncestryIndex,
    max_retained: usize,
    retained: BTreeMap<u64, RetainedIncrementalSnapshot>,
    insertion_order: Vec<SnapshotId>,
}

impl IncrementalSnapshotCoordinator {
    /// Create a new coordinator-backed portable incremental snapshot manager
    /// with a strict retention capacity bound and default un-enrolled P-gate
    /// standing (shared incremental serving disabled until all 4 [`PGate`]s pass).
    #[must_use]
    pub fn new(coord: Arc<CoordLive>, max_retained: usize) -> Self {
        let cap = max_retained.max(1);
        Self {
            coord,
            chunking_profile: PROFILE_V1,
            fastcdc_profile: FastCdcSnapshotProfile::default(),
            p_gate_standing: PGateStanding::default(),
            commit_graph: CommitGraph::default(),
            ancestry: AncestryIndex::new(cap),
            max_retained: cap,
            retained: BTreeMap::new(),
            insertion_order: Vec::new(),
        }
    }

    /// Record a passed [`PGate`] backed by empirical qualification evidence.
    pub fn record_passed_p_gate(&mut self, gate: PGate) {
        if !self.p_gate_standing.passed.contains(&gate) {
            self.p_gate_standing.passed.push(gate);
        }
    }

    /// Current derived [`IncrementalMode`] from [`rabs_action::incremental_gate`].
    #[must_use]
    pub fn effective_mode(&self, wants_incremental: bool) -> IncrementalMode {
        incremental_mode(&self.p_gate_standing, wants_incremental)
    }

    /// Record a git commit and its parent commit IDs in the ancestry graph.
    pub fn record_commit(&mut self, commit: CommitId, parents: &[CommitId]) {
        self.commit_graph.insert(commit, parents);
    }

    /// Look up retained metadata for a captured snapshot.
    #[must_use]
    pub fn retained_snapshot(&self, id: SnapshotId) -> Option<&RetainedIncrementalSnapshot> {
        self.retained.get(&id.0)
    }

    /// Number of retained incremental snapshots currently indexed and pinned.
    #[must_use]
    pub fn retained_count(&self) -> usize {
        self.retained.len()
    }

    /// Measure sequential-edit deduplication permille across all currently
    /// retained snapshots using [`measure_sequential_edit_dedup_permille`].
    #[must_use]
    pub fn retained_dedup_permille(&self) -> u32 {
        let manifests: Vec<FastCdcSnapshotManifest> = self
            .insertion_order
            .iter()
            .filter_map(|id| self.retained.get(&id.0))
            .map(|r| r.fastcdc_manifest.clone())
            .collect();
        measure_sequential_edit_dedup_permille(&manifests)
    }

    /// Capture a quiescent incremental directory into content-defined CAS chunks,
    /// record manifest -> chunk edges, pin the manifest in `LiveCas`, and index
    /// it by `(CommitId, dirty_digest)`.
    ///
    /// # Errors
    /// Returns [`IncrementalSnapshotError`] if the directory is not quiescent,
    /// contains unsafe entries, violates command lineage, or fails CAS writes.
    pub fn capture_quiescent_snapshot(
        &mut self,
        incremental_dir: &Path,
        compatibility: IncrementalCompatibilityClass,
        source_state: SourceState,
        lineage: Option<&mut SnapshotLineage>,
    ) -> Result<CapturedIncrementalSnapshot, IncrementalSnapshotError> {
        let cas = self
            .coord
            .live_cas()
            .ok_or_else(|| {
                IncrementalSnapshotError::CoordinatorUnavailable("no CAS mounted".into())
            })?
            .clone();
        if self.coord.authority().is_none() {
            return Err(IncrementalSnapshotError::CoordinatorUnavailable(
                "coordinator holds no active authority".into(),
            ));
        }

        let bound_lineage = if let Some(machine) = lineage {
            let binding = machine
                .register_action(&format!(
                    "incremental-capture:{}:{:?}",
                    source_state.commit.0, source_state.dirty_digest
                ))
                .map_err(IncrementalSnapshotError::Lineage)?;
            Some(binding.sealed)
        } else {
            None
        };

        let root_meta = fs::symlink_metadata(incremental_dir).map_err(|err| {
            IncrementalSnapshotError::Io(format!(
                "stat incremental dir {}: {err}",
                incremental_dir.display()
            ))
        })?;
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            return Err(IncrementalSnapshotError::UnsafeTree(format!(
                "incremental root is not a real directory: {}",
                incremental_dir.display()
            )));
        }

        let mut collected_files: Vec<(String, PathBuf)> = Vec::new();
        scan_quiescent_tree(incremental_dir, incremental_dir, &mut collected_files)?;
        collected_files.sort_by(|a, b| a.0.cmp(&b.0));

        let mut entries = Vec::with_capacity(collected_files.len());
        let mut total_logical_bytes = 0_u64;
        let mut newly_stored_chunk_bytes = 0_u64;
        let mut deduped_chunk_bytes = 0_u64;
        let mut chunk_count = 0_usize;
        let mut unique_chunks: BTreeMap<String, (TypedDigest, u64)> = BTreeMap::new();
        let mut fastcdc_sample = Vec::new();

        for (rel_path, full_path) in collected_files {
            let (mode, bytes) = read_quiescent_regular_file(&full_path)?;
            total_logical_bytes = total_logical_bytes
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| {
                    IncrementalSnapshotError::UnsafeTree(
                        "incremental snapshot byte overflow".into(),
                    )
                })?;
            if total_logical_bytes > MAX_INCREMENTAL_TOTAL_BYTES {
                return Err(IncrementalSnapshotError::UnsafeTree(format!(
                    "incremental snapshot exceeds max size {MAX_INCREMENTAL_TOTAL_BYTES}"
                )));
            }

            if fastcdc_sample.len() < FASTCDC_SAMPLE_CAP_BYTES {
                let take = (FASTCDC_SAMPLE_CAP_BYTES - fastcdc_sample.len()).min(bytes.len());
                fastcdc_sample.extend_from_slice(&bytes[..take]);
            }

            let whole_file_digest = cas_object_id(&bytes)?;
            let chunk_manifest = chunk_bytes(&bytes, &self.chunking_profile);
            validate_coverage(&chunk_manifest, bytes.len()).map_err(|msg| {
                IncrementalSnapshotError::Cas(format!("chunk coverage invariant failed: {msg}"))
            })?;

            let mut chunk_refs = Vec::with_capacity(chunk_manifest.spans.len());
            {
                let mut store = cas
                    .store()
                    .lock()
                    .map_err(|_| IncrementalSnapshotError::Cas("CAS store lock poisoned".into()))?;
                for span in &chunk_manifest.spans {
                    let slice = &bytes[span.offset..span.offset + span.length];
                    let chunk_id = cas_object_id(slice)?;
                    let chunk_key = digest_key(&chunk_id);
                    let already_durable = store
                        .object_durably_located(&chunk_id)
                        .map_err(|err| IncrementalSnapshotError::Cas(format!("{err:?}")))?;
                    if already_durable {
                        deduped_chunk_bytes =
                            deduped_chunk_bytes.saturating_add(slice.len() as u64);
                    } else {
                        put_if_absent(
                            cas.layout(),
                            &mut *store,
                            &chunk_id,
                            &mut &slice[..],
                            PutLimits {
                                max_logical_bytes: Some(slice.len() as u64),
                                expected_size: Some(slice.len() as u64),
                            },
                            DurabilityPolicy::FULL,
                        )
                        .map_err(|err| {
                            IncrementalSnapshotError::Cas(format!(
                                "store incremental chunk: {err:?}"
                            ))
                        })?;
                        newly_stored_chunk_bytes =
                            newly_stored_chunk_bytes.saturating_add(slice.len() as u64);
                    }
                    unique_chunks
                        .entry(chunk_key)
                        .or_insert_with(|| (chunk_id.clone(), slice.len() as u64));
                    chunk_refs.push(ChunkObjectRef {
                        offset: span.offset as u64,
                        length: span.length as u64,
                        object_hex: encode_hex(&chunk_id.bytes),
                    });
                    chunk_count += 1;
                }
            }

            entries.push(IncrementalFileEntry {
                rel_path,
                mode,
                size: bytes.len() as u64,
                whole_file_hex: encode_hex(&whole_file_digest.bytes),
                chunks: chunk_refs,
            });
        }

        let manifest = PortableIncrementalSnapshotManifest {
            kind: INCREMENTAL_SNAPSHOT_MANIFEST_KIND.to_owned(),
            chunking_profile_version: self.chunking_profile.profile_version,
            compatibility: WireCompatibilityClass::from_protocol(&compatibility),
            commit_id: source_state.commit.0,
            dirty_digest: source_state.dirty_digest,
            lineage_generation: bound_lineage.map(|s| s.generation),
            entries,
            total_logical_bytes,
        };
        let manifest_bytes = serde_json::to_vec(&manifest)
            .map_err(|err| IncrementalSnapshotError::Cas(format!("serialize manifest: {err}")))?;
        if manifest_bytes.len() as u64 > MAX_SNAPSHOT_MANIFEST_BYTES {
            return Err(IncrementalSnapshotError::UnsafeTree(
                "incremental snapshot manifest exceeds byte bound".into(),
            ));
        }
        let manifest_digest = cas_object_id(&manifest_bytes)?;
        let pin_id = self.coord.allocate_pin_id();
        let mut chunk_digests = Vec::with_capacity(unique_chunks.len());
        let mut chunk_sizes = BTreeMap::new();
        for (key, (digest, len)) in unique_chunks {
            chunk_digests.push(digest);
            chunk_sizes.insert(key, len);
        }
        let unique_chunk_count = chunk_digests.len();

        {
            let mut store = cas
                .store()
                .lock()
                .map_err(|_| IncrementalSnapshotError::Cas("CAS store lock poisoned".into()))?;
            put_if_absent(
                cas.layout(),
                &mut *store,
                &manifest_digest,
                &mut manifest_bytes.as_slice(),
                PutLimits {
                    max_logical_bytes: Some(manifest_bytes.len() as u64),
                    expected_size: Some(manifest_bytes.len() as u64),
                },
                DurabilityPolicy::FULL,
            )
            .map_err(|err| {
                IncrementalSnapshotError::Cas(format!("store snapshot manifest: {err:?}"))
            })?;
            store
                .add_object_edges(
                    &manifest_digest,
                    &chunk_digests,
                    INCREMENTAL_CHUNK_EDGE_KIND,
                )
                .map_err(|err| {
                    IncrementalSnapshotError::Cas(format!("add chunk edges: {err:?}"))
                })?;
            store
                .create_pin(
                    pin_id,
                    &manifest_digest,
                    INCREMENTAL_PIN_OWNER,
                    INCREMENTAL_PIN_CLASS,
                    None,
                    None,
                    true,
                    "portable chunked incremental snapshot",
                )
                .map_err(|err| IncrementalSnapshotError::Cas(format!("pin snapshot: {err:?}")))?;
        }

        let snapshot_id = SnapshotId(NEXT_SNAPSHOT_ID.fetch_add(1, Ordering::Relaxed));
        let fastcdc_manifest =
            build_fastcdc_snapshot_manifest(&fastcdc_sample, self.fastcdc_profile);
        let compat_class = compat_class_tag(&compatibility);
        let file_count = manifest.entries.len();

        // Enforce bounded retention: evict & unpin oldest retained snapshot if
        // at capacity, or if re-recording an identical SourceState. If any
        // eviction fails after `pin_id` was created above, roll back `pin_id`
        // so CAS never leaks an orphaned pin.
        let evict_result: Result<(), IncrementalSnapshotError> = (|| {
            let replaced_ids: Vec<SnapshotId> = self
                .retained
                .values()
                .filter(|r| r.source_state == source_state && r.compatibility == compatibility)
                .map(|r| r.snapshot_id)
                .collect();
            for old_id in replaced_ids {
                self.release_and_remove_snapshot(old_id)?;
            }
            while self.retained.len() >= self.max_retained {
                if let Some(oldest) = self.insertion_order.first().copied() {
                    self.release_and_remove_snapshot(oldest)?;
                } else {
                    break;
                }
            }
            Ok(())
        })();
        if let Err(err) = evict_result {
            if let Ok(mut store) = cas.store().lock() {
                let _ = store.release_pin(pin_id, INCREMENTAL_PIN_OWNER);
            }
            return Err(err);
        }

        let record = RetainedIncrementalSnapshot {
            snapshot_id,
            manifest_object_id: ObjectId(manifest_digest.clone()),
            compatibility,
            compat_class,
            source_state,
            pin_id,
            logical_bytes: total_logical_bytes,
            chunk_digests,
            chunk_sizes,
            fastcdc_manifest: fastcdc_manifest.clone(),
            lineage: bound_lineage,
        };
        self.ancestry.record(source_state, snapshot_id);
        self.retained.insert(snapshot_id.0, record);
        self.insertion_order.push(snapshot_id);

        Ok(CapturedIncrementalSnapshot {
            snapshot_id,
            manifest_object_id: ObjectId(manifest_digest),
            logical_bytes: total_logical_bytes,
            newly_stored_chunk_bytes,
            deduped_chunk_bytes,
            file_count,
            chunk_count,
            unique_chunk_count,
            fastcdc_manifest,
            lineage: bound_lineage,
        })
    }

    /// Select the nearest P001-compatible ancestor snapshot that passes the
    /// P-gate, historical cost-benefit check, and transfer ROI gate.
    #[must_use]
    pub fn select_warm_start(&self, req: &WarmStartRequest) -> WarmStartDecision {
        let mode = self.effective_mode(req.wants_incremental);
        if mode == IncrementalMode::DisabledForSharedServing {
            return WarmStartDecision::ColdDisabled;
        }
        if req.require_shared_serving && mode != IncrementalMode::SharedServing {
            return WarmStartDecision::RefusedUnqualifiedSharedGate { mode };
        }

        let wanted_tag = compat_class_tag(&req.wanted_class);
        let mut candidates = Vec::new();
        let mut refused_dimensions = Vec::new();
        for id in self.insertion_order.iter().rev() {
            let Some(rec) = self.retained.get(&id.0) else {
                continue;
            };
            match select_snapshot(&rec.compatibility, &req.wanted_class) {
                SnapshotSelection::Selectable => {
                    candidates.push(CandidateSnapshot {
                        snapshot_id: rec.snapshot_id.0,
                        state: rec.source_state,
                        class: wanted_tag,
                    });
                }
                SnapshotSelection::Refused(dim) => {
                    if !refused_dimensions.contains(&dim) {
                        refused_dimensions.push(dim);
                    }
                }
            }
        }

        match select_ancestor(
            &candidates,
            req.target_state,
            wanted_tag,
            &self.commit_graph,
            &req.cost_history,
        ) {
            Selection::ColdBuild(ColdCause::NoCompatibleAncestor) => {
                WarmStartDecision::ColdNoCompatibleAncestor { refused_dimensions }
            }
            Selection::ColdBuild(ColdCause::WarmNotWorthIt { warm_ms, full_ms }) => {
                WarmStartDecision::ColdWarmNotWorthIt { warm_ms, full_ms }
            }
            Selection::WarmStart {
                snapshot_id,
                distance,
                estimated_saving_ms,
            } => {
                let Some(record) = self.retained.get(&snapshot_id) else {
                    return WarmStartDecision::ColdNoCompatibleAncestor { refused_dimensions };
                };
                let missing_transfer_bytes =
                    self.estimate_missing_transfer_bytes(record, &req.locally_present_chunks);
                let effective_generations =
                    if distance == 0 && record.source_state != req.target_state {
                        1_u64
                    } else {
                        u64::from(distance)
                    };
                let roi_input = SnapshotTransferRoiInput {
                    missing_transfer_bytes,
                    network_bytes_per_ms: req.network_bytes_per_ms,
                    restore_and_clone_ms: req.cost_history.materialize_ms,
                    predicted_cold_compile_ms: req.cost_history.full_build_ms,
                    predicted_warm_compile_ms: effective_generations
                        .saturating_mul(req.cost_history.per_generation_ms),
                };
                match evaluate_snapshot_transfer_roi(&roi_input) {
                    SnapshotTransferRoiDecision::TransferAndWarmStart { net_saved_ms, .. } => {
                        WarmStartDecision::WarmStart {
                            mode,
                            snapshot_id: record.snapshot_id,
                            manifest_object_id: record.manifest_object_id.clone(),
                            distance,
                            estimated_saving_ms,
                            missing_transfer_bytes,
                            roi_net_saved_ms: net_saved_ms,
                        }
                    }
                    SnapshotTransferRoiDecision::SkipTransferRebuildCold {
                        total_warm_path_ms,
                        predicted_cold_compile_ms,
                        receipt_reason_code,
                    } => WarmStartDecision::ColdRoiNegative {
                        total_warm_path_ms,
                        predicted_cold_compile_ms,
                        receipt_reason_code,
                    },
                }
            }
        }
    }

    /// Plan a branch-switch or worktree-creation prewarm using the nearest
    /// P001-compatible ancestor snapshot via [`plan_branch_worktree_prewarm`].
    #[must_use]
    pub fn plan_branch_prewarm(
        &self,
        target_commit: CommitId,
        wanted_class: &IncrementalCompatibilityClass,
    ) -> BranchWorktreePrewarmPlan {
        let mut prewarm_candidates = Vec::new();
        for rec in self.retained.values() {
            if let Some(distance) = self.commit_distance(target_commit, rec.source_state.commit) {
                prewarm_candidates.push(PrewarmSnapshotCandidate {
                    snapshot_id: rec.snapshot_id.0,
                    commit_id: rec.source_state.commit.0,
                    ancestor_distance: distance,
                    compatibility_class: rec.compatibility.clone(),
                    critical_path_artifacts: vec![rec.snapshot_id.0],
                });
            }
        }
        plan_branch_worktree_prewarm(&prewarm_candidates, wanted_class)
    }

    /// Restore a verified, private, writable clone of `snapshot_id` into
    /// `destination` (invariant I33: NEVER writable hardlinks into CAS!).
    ///
    /// Uses `decide_materialization` + `try_verified_reflink` (falling back to
    /// private copy on filesystems without verified CoW isolation), validates
    /// every chunk and whole-file SHA-256 before atomic publication, and leaves
    /// `destination` untouched on any error or corruption.
    ///
    /// # Errors
    /// Returns [`IncrementalSnapshotError`] on compatibility mismatch, corrupt
    /// CAS chunks, lineage downgrade, or I/O failure.
    pub fn restore_private_writable_clone(
        &self,
        snapshot_id: SnapshotId,
        wanted_class: &IncrementalCompatibilityClass,
        destination: &Path,
        lineage: Option<&mut SnapshotLineage>,
    ) -> Result<RestoredIncrementalClone, IncrementalSnapshotError> {
        let cas = self
            .coord
            .live_cas()
            .ok_or_else(|| {
                IncrementalSnapshotError::CoordinatorUnavailable("no CAS mounted".into())
            })?
            .clone();
        if let Some(machine) = lineage {
            let _ = machine
                .register_action(&format!("incremental-restore:{}", snapshot_id.0))
                .map_err(IncrementalSnapshotError::Lineage)?;
        }

        let record = self.retained.get(&snapshot_id.0).ok_or_else(|| {
            IncrementalSnapshotError::Cas(format!("unknown snapshot id {}", snapshot_id.0))
        })?;
        if let SnapshotSelection::Refused(dim) =
            select_snapshot(&record.compatibility, wanted_class)
        {
            return Err(IncrementalSnapshotError::IncompatibleClass(dim));
        }

        let manifest_bytes = {
            let mut store = cas
                .store()
                .lock()
                .map_err(|_| IncrementalSnapshotError::Cas("CAS store lock poisoned".into()))?;
            read_live_object(
                &mut *store,
                &record.manifest_object_id.0,
                MAX_SNAPSHOT_MANIFEST_BYTES,
            )
            .map_err(|err| IncrementalSnapshotError::Cas(format!("read manifest: {err:?}")))?
            .ok_or_else(|| {
                IncrementalSnapshotError::Cas("snapshot manifest missing or quarantined".into())
            })?
        };
        let manifest: PortableIncrementalSnapshotManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|err| {
                IncrementalSnapshotError::Cas(format!("corrupt snapshot manifest JSON: {err}"))
            })?;
        if manifest.kind != INCREMENTAL_SNAPSHOT_MANIFEST_KIND {
            return Err(IncrementalSnapshotError::Cas(format!(
                "unsupported snapshot manifest kind: {}",
                manifest.kind
            )));
        }
        if manifest.chunking_profile_version != self.chunking_profile.profile_version {
            return Err(IncrementalSnapshotError::Cas(format!(
                "unsupported chunking profile version {} (expected {})",
                manifest.chunking_profile_version, self.chunking_profile.profile_version
            )));
        }
        if manifest.entries.len() > MAX_INCREMENTAL_FILES {
            return Err(IncrementalSnapshotError::UnsafeTree(format!(
                "snapshot manifest exceeds max file count {MAX_INCREMENTAL_FILES}"
            )));
        }
        manifest
            .compatibility
            .matches(wanted_class)
            .map_err(IncrementalSnapshotError::IncompatibleClass)?;

        if !destination.is_absolute() {
            return Err(IncrementalSnapshotError::UnsafeTree(format!(
                "restore destination must be absolute: {}",
                destination.display()
            )));
        }
        let dest_parent = destination.parent().ok_or_else(|| {
            IncrementalSnapshotError::UnsafeTree("restore destination has no parent".into())
        })?;
        fs::create_dir_all(dest_parent)
            .map_err(|err| IncrementalSnapshotError::Io(format!("mkdir parent: {err}")))?;

        let staging = tempfile::Builder::new()
            .prefix(".rabs-incr-restore-")
            .tempdir_in(dest_parent)
            .map_err(|err| IncrementalSnapshotError::Io(format!("create staging dir: {err}")))?;
        let staging_root = staging.path().join("tree");
        fs::create_dir(&staging_root)
            .map_err(|err| IncrementalSnapshotError::Io(format!("create staging tree: {err}")))?;

        let mut seen_paths = BTreeSet::new();
        let mut total_bytes = 0_u64;
        let mut reflinked_files = 0_usize;

        for entry in &manifest.entries {
            validate_relative_path(&entry.rel_path)?;
            if !seen_paths.insert(entry.rel_path.clone()) {
                return Err(IncrementalSnapshotError::Cas(format!(
                    "duplicate file in snapshot manifest: {}",
                    entry.rel_path
                )));
            }
            if entry.mode & !0o777 != 0 {
                return Err(IncrementalSnapshotError::UnsafeTree(format!(
                    "invalid special mode bits {:o} on {}",
                    entry.mode, entry.rel_path
                )));
            }
            if entry.size > MAX_INCREMENTAL_FILE_BYTES {
                return Err(IncrementalSnapshotError::UnsafeTree(format!(
                    "snapshot entry {} exceeds max file bytes {MAX_INCREMENTAL_FILE_BYTES}",
                    entry.rel_path
                )));
            }
            total_bytes = total_bytes.checked_add(entry.size).ok_or_else(|| {
                IncrementalSnapshotError::UnsafeTree("restore byte count overflow".into())
            })?;
            if total_bytes > MAX_INCREMENTAL_TOTAL_BYTES {
                return Err(IncrementalSnapshotError::UnsafeTree(format!(
                    "snapshot restore exceeds max total bytes {MAX_INCREMENTAL_TOTAL_BYTES}"
                )));
            }

            let mut spans = Vec::with_capacity(entry.chunks.len());
            for c in &entry.chunks {
                let offset = usize::try_from(c.offset).map_err(|_| {
                    IncrementalSnapshotError::UnsafeTree(
                        "chunk offset exceeds address space".into(),
                    )
                })?;
                let length = usize::try_from(c.length).map_err(|_| {
                    IncrementalSnapshotError::UnsafeTree(
                        "chunk length exceeds address space".into(),
                    )
                })?;
                spans.push(ChunkSpan { offset, length });
            }
            let expected_len = usize::try_from(entry.size).map_err(|_| {
                IncrementalSnapshotError::UnsafeTree("file size exceeds address space".into())
            })?;
            validate_coverage(
                &ChunkManifest {
                    profile_version: manifest.chunking_profile_version,
                    spans,
                },
                expected_len,
            )
            .map_err(|msg| {
                IncrementalSnapshotError::Cas(format!(
                    "invalid chunk coverage for {}: {msg}",
                    entry.rel_path
                ))
            })?;

            let out_path = staging_root.join(&entry.rel_path);
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent).map_err(|err| {
                    IncrementalSnapshotError::Io(format!("mkdir {}: {err}", parent.display()))
                })?;
            }

            let expected_whole = decode_hex_32(&entry.whole_file_hex).ok_or_else(|| {
                IncrementalSnapshotError::Cas(format!(
                    "malformed whole_file_hex for {}",
                    entry.rel_path
                ))
            })?;

            let mut did_reflink = false;
            if entry.chunks.len() == 1 {
                let chunk_digest = typed_object_digest(&entry.chunks[0].object_hex)?;
                let raw_path = {
                    let mut store = cas.store().lock().map_err(|_| {
                        IncrementalSnapshotError::Cas("CAS store lock poisoned".into())
                    })?;
                    store
                        .object_locations(&chunk_digest)
                        .map_err(|err| IncrementalSnapshotError::Cas(format!("{err:?}")))?
                        .into_iter()
                        .find(|(_, enc, durable)| enc == RAW_PROFILE_V1 && *durable)
                        .map(|(path, _, _)| PathBuf::from(path))
                };
                if let Some(cas_blob_path) = raw_path
                    && let Ok(input_file) = File::open(&cas_blob_path)
                    && let Ok(mut out_file) = OpenOptions::new()
                        .create_new(true)
                        .read(true)
                        .write(true)
                        .open(&out_path)
                {
                    let parent = out_path.parent().unwrap_or(&staging_root);
                    if try_verified_reflink(&input_file, &out_file, parent) {
                        out_file.seek(SeekFrom::Start(0)).map_err(|err| {
                            IncrementalSnapshotError::Io(format!("rewind reflink: {err}"))
                        })?;
                        let mut cloned = Vec::with_capacity(expected_len);
                        Read::by_ref(&mut out_file)
                            .take(MAX_INCREMENTAL_FILE_BYTES.saturating_add(1))
                            .read_to_end(&mut cloned)
                            .map_err(|err| {
                                IncrementalSnapshotError::Io(format!("read reflink: {err}"))
                            })?;
                        let cloned_digest = cas_object_id(&cloned)?;
                        if cloned.len() == expected_len && cloned_digest.bytes == expected_whole {
                            did_reflink = true;
                            reflinked_files += 1;
                        } else {
                            drop(out_file);
                            let _ = fs::remove_file(&out_path);
                            return Err(IncrementalSnapshotError::Cas(format!(
                                "reflinked chunk digest mismatch for {}",
                                entry.rel_path
                            )));
                        }
                    } else {
                        drop(out_file);
                        let _ = fs::remove_file(&out_path);
                    }
                }
            }

            if !did_reflink {
                let mut reassembled = Vec::with_capacity(expected_len);
                {
                    let mut store = cas.store().lock().map_err(|_| {
                        IncrementalSnapshotError::Cas("CAS store lock poisoned".into())
                    })?;
                    for chunk_ref in &entry.chunks {
                        let chunk_digest = typed_object_digest(&chunk_ref.object_hex)?;
                        let chunk_bytes =
                            read_live_object(&mut *store, &chunk_digest, chunk_ref.length)
                                .map_err(|err| {
                                    IncrementalSnapshotError::Cas(format!(
                                        "read chunk {} for {}: {err:?}",
                                        chunk_ref.object_hex, entry.rel_path
                                    ))
                                })?
                                .ok_or_else(|| {
                                    IncrementalSnapshotError::Cas(format!(
                                        "missing or quarantined chunk {} for {}",
                                        chunk_ref.object_hex, entry.rel_path
                                    ))
                                })?;
                        if chunk_bytes.len() as u64 != chunk_ref.length {
                            return Err(IncrementalSnapshotError::Cas(format!(
                                "chunk length mismatch for {}",
                                entry.rel_path
                            )));
                        }
                        reassembled.extend_from_slice(&chunk_bytes);
                    }
                }
                let actual_digest = cas_object_id(&reassembled)?;
                if actual_digest.bytes != expected_whole {
                    return Err(IncrementalSnapshotError::Cas(format!(
                        "whole-file digest mismatch on restore for {}",
                        entry.rel_path
                    )));
                }
                let mut file = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(&out_path)
                    .map_err(|err| {
                        IncrementalSnapshotError::Io(format!(
                            "create {}: {err}",
                            out_path.display()
                        ))
                    })?;
                file.write_all(&reassembled).map_err(|err| {
                    IncrementalSnapshotError::Io(format!("write {}: {err}", out_path.display()))
                })?;
            }

            // Apply private writable mode (preserving owner write so rustc can
            // update incremental files in its private session) and enforce I33
            // (`nlink == 1`, never a hardlink to CAS).
            let writable_mode = (entry.mode & 0o777) | 0o600;
            fs::set_permissions(&out_path, fs::Permissions::from_mode(writable_mode)).map_err(
                |err| IncrementalSnapshotError::Io(format!("chmod {}: {err}", out_path.display())),
            )?;
            let restored_meta = fs::symlink_metadata(&out_path).map_err(|err| {
                IncrementalSnapshotError::Io(format!("stat restored {}: {err}", out_path.display()))
            })?;
            if !restored_meta.is_file() || restored_meta.nlink() != 1 {
                return Err(IncrementalSnapshotError::UnsafeTree(format!(
                    "I33 violation: restored file {} is not a private nlink=1 file",
                    entry.rel_path
                )));
            }
        }
        if total_bytes != manifest.total_logical_bytes {
            return Err(IncrementalSnapshotError::Cas(format!(
                "manifest total_logical_bytes mismatch: header={} actual={total_bytes}",
                manifest.total_logical_bytes
            )));
        }

        // Publish atomically into `destination` without following symlinks or
        // replacing non-directory files.
        match fs::symlink_metadata(destination) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(IncrementalSnapshotError::UnsafeTree(format!(
                        "restore destination must be a real directory or absent: {}",
                        destination.display()
                    )));
                }
                let backup = staging.path().join("replaced-previous");
                fs::rename(destination, &backup).map_err(|err| {
                    IncrementalSnapshotError::Io(format!(
                        "rotate previous destination {}: {err}",
                        destination.display()
                    ))
                })?;
                if let Err(err) = fs::rename(&staging_root, destination) {
                    let _ = fs::rename(&backup, destination);
                    return Err(IncrementalSnapshotError::Io(format!(
                        "publish restored incremental tree {}: {err}",
                        destination.display()
                    )));
                }
                File::open(dest_parent)
                    .and_then(|dir| dir.sync_all())
                    .map_err(|err| {
                        IncrementalSnapshotError::Io(format!(
                            "fsync restore parent {}: {err}",
                            dest_parent.display()
                        ))
                    })?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let sibling_stage = dest_parent.join(format!(
                    ".rabs-incr-pub-{}-{}",
                    std::process::id(),
                    NEXT_SNAPSHOT_ID.fetch_add(1, Ordering::Relaxed)
                ));
                fs::rename(&staging_root, &sibling_stage).map_err(|err| {
                    IncrementalSnapshotError::Io(format!("stage sibling dir: {err}"))
                })?;
                if let Err(err) = publish_new_directory(&sibling_stage, destination) {
                    let _ = fs::remove_dir_all(&sibling_stage);
                    return Err(IncrementalSnapshotError::Io(format!(
                        "publish_new_directory {}: {err}",
                        destination.display()
                    )));
                }
            }
            Err(err) => {
                return Err(IncrementalSnapshotError::Io(format!(
                    "lstat restore destination {}: {err}",
                    destination.display()
                )));
            }
        }

        let mode = decide_materialization(true, reflinked_files > 0, reflinked_files > 0);
        Ok(RestoredIncrementalClone {
            snapshot_id,
            file_count: manifest.entries.len(),
            logical_bytes: total_bytes,
            reflinked_files,
            mode,
        })
    }

    /// Evict snapshots orphaned by rebase/amend (`AncestryIndex::orphans`),
    /// release their CAS pins, and run [`plan_gc`] + [`execute_gc`] cleanly.
    ///
    /// # Errors
    /// Returns [`IncrementalSnapshotError`] if CAS lock or GC execution fails.
    pub fn reap_orphans_and_run_gc(
        &mut self,
        live_tips: &[CommitId],
        reclaim_budget: usize,
    ) -> Result<IncrementalGcReceipt, IncrementalSnapshotError> {
        let orphan_states: BTreeSet<SourceState> = self
            .ancestry
            .orphans(&self.commit_graph, live_tips)
            .into_iter()
            .collect();
        let to_evict: Vec<SnapshotId> = self
            .retained
            .values()
            .filter(|rec| orphan_states.contains(&rec.source_state))
            .map(|rec| rec.snapshot_id)
            .collect();
        for id in &to_evict {
            self.release_and_remove_snapshot(*id)?;
        }

        let cas = self
            .coord
            .live_cas()
            .ok_or_else(|| {
                IncrementalSnapshotError::CoordinatorUnavailable("no CAS mounted".into())
            })?
            .clone();
        let seq = self.coord.allocate_seq();
        let mut store = cas
            .store()
            .lock()
            .map_err(|_| IncrementalSnapshotError::Cas("CAS store lock poisoned".into()))?;
        let world = GcWorld {
            reconciliation_complete: true,
            reclaim_budget,
            ..GcWorld::default()
        };
        let gc_plan = plan_gc(&mut *store, &world, GcMode::Normal, seq)
            .map_err(|err| IncrementalSnapshotError::Cas(format!("plan_gc: {err:?}")))?;
        let gc_execution = execute_gc(&mut *store, &gc_plan)
            .map_err(|err| IncrementalSnapshotError::Cas(format!("execute_gc: {err:?}")))?;
        Ok(IncrementalGcReceipt {
            evicted_snapshots: to_evict,
            gc_plan,
            gc_execution,
        })
    }

    /// Evaluate the M13 paired branch ping-pong benchmark and cross-worker
    /// portability differential using [`evaluate_branch_ping_pong_and_portability_differential`].
    #[must_use]
    pub fn evaluate_ping_pong_benchmark(
        baseline_ping_pong_ms: u64,
        snapshot_ping_pong_ms: u64,
        worker_a_output_digest: &TypedDigest,
        worker_b_output_digest: &TypedDigest,
        same_class: &IncrementalCompatibilityClass,
        different_class: &IncrementalCompatibilityClass,
    ) -> BranchPingPongBenchmarkReport {
        evaluate_branch_ping_pong_and_portability_differential(
            baseline_ping_pong_ms,
            snapshot_ping_pong_ms,
            worker_a_output_digest,
            worker_b_output_digest,
            same_class,
            different_class,
        )
    }

    fn release_and_remove_snapshot(
        &mut self,
        id: SnapshotId,
    ) -> Result<(), IncrementalSnapshotError> {
        let Some(pin_id) = self.retained.get(&id.0).map(|rec| rec.pin_id) else {
            return Ok(());
        };
        let cas = self
            .coord
            .live_cas()
            .ok_or_else(|| {
                IncrementalSnapshotError::CoordinatorUnavailable("no CAS mounted".into())
            })?
            .clone();
        {
            let mut store = cas
                .store()
                .lock()
                .map_err(|_| IncrementalSnapshotError::Cas("CAS store lock poisoned".into()))?;
            store
                .release_pin(pin_id, INCREMENTAL_PIN_OWNER)
                .map_err(|err| IncrementalSnapshotError::Cas(format!("release_pin: {err:?}")))?;
        }
        self.retained.remove(&id.0);
        self.insertion_order.retain(|item| *item != id);
        self.rebuild_ancestry();
        Ok(())
    }

    fn rebuild_ancestry(&mut self) {
        let mut rebuilt = AncestryIndex::new(self.max_retained);
        for id in &self.insertion_order {
            if let Some(rec) = self.retained.get(&id.0) {
                rebuilt.record(rec.source_state, rec.snapshot_id);
            }
        }
        self.ancestry = rebuilt;
    }

    fn estimate_missing_transfer_bytes(
        &self,
        record: &RetainedIncrementalSnapshot,
        locally_present: &BTreeSet<String>,
    ) -> u64 {
        record
            .chunk_sizes
            .iter()
            .filter(|(key, _)| !locally_present.contains(*key))
            .map(|(_, len)| *len)
            .fold(0_u64, u64::saturating_add)
    }

    fn commit_distance(&self, from: CommitId, ancestor: CommitId) -> Option<u32> {
        let mut frontier = vec![from];
        let mut seen = BTreeSet::new();
        let mut dist = 0_u32;
        while !frontier.is_empty() {
            if frontier.contains(&ancestor) {
                return Some(dist);
            }
            let mut next = Vec::new();
            for commit in frontier {
                if !seen.insert(commit) {
                    continue;
                }
                next.extend(self.commit_graph.parents_of(commit));
            }
            frontier = next;
            dist = dist.saturating_add(1);
        }
        None
    }
}

fn scan_quiescent_tree(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), IncrementalSnapshotError> {
    let entries = fs::read_dir(dir).map_err(|err| {
        IncrementalSnapshotError::Io(format!("read_dir {}: {err}", dir.display()))
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            IncrementalSnapshotError::Io(format!("dir entry in {}: {err}", dir.display()))
        })?;
        let name = entry.file_name();
        let name_str = name.to_str().ok_or_else(|| {
            IncrementalSnapshotError::UnsafeTree(format!(
                "non-UTF-8 incremental entry in {}",
                dir.display()
            ))
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|err| {
            IncrementalSnapshotError::Io(format!("lstat {}: {err}", path.display()))
        })?;
        if meta.file_type().is_symlink() {
            return Err(IncrementalSnapshotError::UnsafeTree(format!(
                "symlink refused inside incremental tree: {}",
                path.display()
            )));
        }
        if meta.is_dir() {
            if name_str.ends_with("-working") {
                return Err(IncrementalSnapshotError::NotQuiescent(format!(
                    "active/unfinalized rustc incremental session directory: {}",
                    path.display()
                )));
            }
            scan_quiescent_tree(root, &path, out)?;
        } else if meta.is_file() {
            if name_str.ends_with(".lock") {
                // Probe non-blocking exclusive flock: an active rustc holds
                // this lock until quiescence. Unlocked ephemeral `.lock` files
                // are skipped (rustc recreates them on demand). Open with
                // `O_NOFOLLOW` so a concurrent symlink swap fails closed, and
                // fall back to read-only open when a lock file is 0o444 (Unix
                // `flock(2)` succeeds on read-only descriptors).
                let nofollow_nonblock = i32::try_from(
                    (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits(),
                )
                .map_err(|_| {
                    IncrementalSnapshotError::Io("invalid O_NOFOLLOW|O_NONBLOCK bitmask".into())
                })?;
                let lock_file = match OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(nofollow_nonblock)
                    .open(&path)
                {
                    Ok(file) => file,
                    Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                        OpenOptions::new()
                            .read(true)
                            .custom_flags(nofollow_nonblock)
                            .open(&path)
                            .map_err(|err2| {
                                IncrementalSnapshotError::NotQuiescent(format!(
                                    "cannot probe rustc lock {}: {err2}",
                                    path.display()
                                ))
                            })?
                    }
                    Err(err) => {
                        return Err(IncrementalSnapshotError::NotQuiescent(format!(
                            "cannot probe rustc lock {}: {err}",
                            path.display()
                        )));
                    }
                };
                let lock_meta = lock_file.metadata().map_err(|err| {
                    IncrementalSnapshotError::Io(format!("fstat lock {}: {err}", path.display()))
                })?;
                if !lock_meta.is_file()
                    || lock_meta.dev() != meta.dev()
                    || lock_meta.ino() != meta.ino()
                {
                    return Err(IncrementalSnapshotError::NotQuiescent(format!(
                        "rustc lock replaced during quiescence probe: {}",
                        path.display()
                    )));
                }
                if lock_file.try_lock().is_err() {
                    return Err(IncrementalSnapshotError::NotQuiescent(format!(
                        "rustc incremental lock is actively held: {}",
                        path.display()
                    )));
                }
                let _ = lock_file.unlock();
                continue;
            }
            if name_str.ends_with(".tmp") || name_str.ends_with(".part") {
                return Err(IncrementalSnapshotError::NotQuiescent(format!(
                    "temporary staging file present: {}",
                    path.display()
                )));
            }
            if out.len() >= MAX_INCREMENTAL_FILES {
                return Err(IncrementalSnapshotError::UnsafeTree(format!(
                    "incremental tree exceeds max file count {MAX_INCREMENTAL_FILES}"
                )));
            }
            let rel = path.strip_prefix(root).map_err(|_| {
                IncrementalSnapshotError::UnsafeTree(format!(
                    "path escapes incremental root: {}",
                    path.display()
                ))
            })?;
            let rel_str = rel
                .to_str()
                .ok_or_else(|| {
                    IncrementalSnapshotError::UnsafeTree("non-UTF-8 relative path".into())
                })?
                .to_owned();
            validate_relative_path(&rel_str)?;
            out.push((rel_str, path));
        } else {
            return Err(IncrementalSnapshotError::UnsafeTree(format!(
                "non-regular file refused in incremental tree: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn read_quiescent_regular_file(path: &Path) -> Result<(u32, Vec<u8>), IncrementalSnapshotError> {
    let nofollow_nonblock =
        i32::try_from((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits())
            .map_err(|_| {
                IncrementalSnapshotError::Io("invalid O_NOFOLLOW|O_NONBLOCK bitmask".into())
            })?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(nofollow_nonblock)
        .open(path)
        .map_err(|err| {
            if err.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
                IncrementalSnapshotError::UnsafeTree(format!(
                    "symlink refused while opening incremental file: {}",
                    path.display()
                ))
            } else {
                IncrementalSnapshotError::Io(format!("open {}: {err}", path.display()))
            }
        })?;
    let before = file
        .metadata()
        .map_err(|err| IncrementalSnapshotError::Io(format!("fstat {}: {err}", path.display())))?;
    if !before.is_file() {
        return Err(IncrementalSnapshotError::UnsafeTree(format!(
            "not a regular file: {}",
            path.display()
        )));
    }
    let lstat_now = fs::symlink_metadata(path)
        .map_err(|err| IncrementalSnapshotError::Io(format!("lstat {}: {err}", path.display())))?;
    if lstat_now.file_type().is_symlink()
        || lstat_now.dev() != before.dev()
        || lstat_now.ino() != before.ino()
    {
        return Err(IncrementalSnapshotError::NotQuiescent(format!(
            "incremental file replaced during capture: {}",
            path.display()
        )));
    }
    if before.len() > MAX_INCREMENTAL_FILE_BYTES {
        return Err(IncrementalSnapshotError::UnsafeTree(format!(
            "incremental file {} exceeds max bytes {}",
            path.display(),
            MAX_INCREMENTAL_FILE_BYTES
        )));
    }
    let sig_before = FileSig::of(&before);
    let mut bytes = Vec::with_capacity(usize::try_from(before.len()).unwrap_or(0));
    Read::by_ref(&mut file)
        .take(MAX_INCREMENTAL_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| IncrementalSnapshotError::Io(format!("read {}: {err}", path.display())))?;
    if bytes.len() as u64 > MAX_INCREMENTAL_FILE_BYTES {
        return Err(IncrementalSnapshotError::UnsafeTree(format!(
            "incremental file {} grew beyond max bytes {}",
            path.display(),
            MAX_INCREMENTAL_FILE_BYTES
        )));
    }
    let after = file.metadata().map_err(|err| {
        IncrementalSnapshotError::Io(format!("fstat after read {}: {err}", path.display()))
    })?;
    if FileSig::of(&after) != sig_before || bytes.len() as u64 != before.len() {
        return Err(IncrementalSnapshotError::NotQuiescent(format!(
            "incremental file mutated during capture: {}",
            path.display()
        )));
    }
    Ok((before.mode() & 0o777, bytes))
}

fn validate_relative_path(rel: &str) -> Result<(), IncrementalSnapshotError> {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\0') {
        return Err(IncrementalSnapshotError::UnsafeTree(format!(
            "invalid relative path: {rel:?}"
        )));
    }
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(IncrementalSnapshotError::UnsafeTree(format!(
                    "path traversal component refused: {rel:?}"
                )));
            }
        }
    }
    Ok(())
}

fn cas_object_id(bytes: &[u8]) -> Result<TypedDigest, IncrementalSnapshotError> {
    digest_set(bytes, DigestRequest::default(), None)
        .map(|set| set.atp_content_id)
        .map_err(|err| IncrementalSnapshotError::Cas(format!("digest_set: {err:?}")))
}

fn typed_object_digest(hex_str: &str) -> Result<TypedDigest, IncrementalSnapshotError> {
    let bytes = decode_hex_32(hex_str).ok_or_else(|| {
        IncrementalSnapshotError::Cas(format!("malformed chunk digest hex: {hex_str:?}"))
    })?;
    Ok(TypedDigest {
        algorithm: DigestAlgorithm::Sha256V1,
        domain: "rabs.object.sha256.v1",
        bytes,
    })
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[idx * 2..idx * 2 + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edge::snapshot_lineage::{MutationResponse, RequestedCommandSnapshot};
    use crate::janitor::store::mount_and_reconcile;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    fn boot_coord() -> (tempfile::TempDir, Arc<CoordLive>) {
        let dir = crate::test_util::private_tempdir();
        let cas = Arc::new(mount_and_reconcile(dir.path()).expect("mount cas"));
        let coord = Arc::new(CoordLive::with_cas(cas));
        coord
            .acquire_boot_authority("m13-incremental-snapshots")
            .unwrap();
        coord.mark_up();
        (dir, coord)
    }

    fn compat(tag: u8, profile: &str) -> IncrementalCompatibilityClass {
        IncrementalCompatibilityClass {
            toolchain: TypedDigest {
                algorithm: DigestAlgorithm::Sha256V1,
                domain: "rabs.incremental-toolchain.v1",
                bytes: [tag; 32],
            },
            target: "x86_64-unknown-linux-gnu".to_owned(),
            profile: profile.to_owned(),
            projection_epoch: 1,
            output_platform: TypedDigest {
                algorithm: DigestAlgorithm::Sha256V1,
                domain: "rabs.incremental-platform.v1",
                bytes: [0x55; 32],
            },
            isolation_class: "linux-bwrap-v1".to_owned(),
        }
    }

    fn pseudo_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut s = seed;
        (0..len)
            .map(|_| {
                s = s
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (s >> 56) as u8
            })
            .collect()
    }

    #[test]
    fn quiescent_capture_chunk_dedup_private_writable_restore_and_non_quiescent_refusal() {
        let (_cas_dir, coord) = boot_coord();
        let mut mgr = IncrementalSnapshotCoordinator::new(Arc::clone(&coord), 8);
        mgr.record_commit(CommitId(1), &[]);
        mgr.record_commit(CommitId(2), &[CommitId(1)]);

        // Build a synthetic quiescent incremental dir (~512 KiB query cache + dep-graph).
        let src1 = crate::test_util::private_tempdir();
        let session = src1.path().join("crate_a-1234/s-001-abc");
        fs::create_dir_all(&session).unwrap();
        let big_cache = pseudo_bytes(512 * 1024, 42);
        fs::write(session.join("query-cache.bin"), &big_cache).unwrap();
        fs::write(session.join("dep-graph.bin"), pseudo_bytes(128 * 1024, 99)).unwrap();
        // Unlocked 0-byte rustc .lock file (including read-only 0o444) is quiescent and skipped safely.
        let ro_lock = src1.path().join("crate_a-1234/s-001-abc.lock");
        fs::write(&ro_lock, b"").unwrap();
        fs::set_permissions(&ro_lock, fs::Permissions::from_mode(0o444)).unwrap();
        // Empty 0-byte stamp file restores cleanly.
        fs::write(session.join("empty.stamp"), b"").unwrap();

        let class = compat(1, "dev");
        let cap1 = mgr
            .capture_quiescent_snapshot(
                src1.path(),
                class.clone(),
                SourceState {
                    commit: CommitId(1),
                    dirty_digest: None,
                },
                None,
            )
            .expect("capture #1");
        assert_eq!(cap1.file_count, 3);
        assert!(cap1.chunk_count > 4, "512+128 KiB must cut into CDC chunks");
        assert!(cap1.newly_stored_chunk_bytes > 500 * 1024);

        // Second commit mutates only 64 bytes inside query-cache.bin: FastCDC
        // deduplicates the majority of chunks directly in CAS!
        let src2 = crate::test_util::private_tempdir();
        let session2 = src2.path().join("crate_a-1234/s-001-abc");
        fs::create_dir_all(&session2).unwrap();
        let mut edited_cache = big_cache.clone();
        edited_cache[32_000..32_064].fill(0xAA);
        fs::write(session2.join("query-cache.bin"), &edited_cache).unwrap();
        fs::write(session2.join("dep-graph.bin"), pseudo_bytes(128 * 1024, 99)).unwrap();
        fs::write(session2.join("empty.stamp"), b"").unwrap();

        let cap2 = mgr
            .capture_quiescent_snapshot(
                src2.path(),
                class.clone(),
                SourceState {
                    commit: CommitId(2),
                    dirty_digest: None,
                },
                None,
            )
            .expect("capture #2");
        assert!(
            cap2.deduped_chunk_bytes * 2 > cap2.logical_bytes,
            "sequential edit must dedup >50% of bytes in CAS (deduped={} / logical={})",
            cap2.deduped_chunk_bytes,
            cap2.logical_bytes
        );

        // Private writable restore (I33): mutating restored bytes MUST NOT
        // corrupt CAS chunks, and every restored file must have nlink == 1!
        let dest_root = crate::test_util::private_tempdir();
        let dest = dest_root.path().join("restored-incr");
        let restored = mgr
            .restore_private_writable_clone(cap1.snapshot_id, &class, &dest, None)
            .expect("restore #1");
        assert_eq!(restored.file_count, 3);
        assert!(restored.mode.mutation_permitted());
        let restored_cache = dest.join("crate_a-1234/s-001-abc/query-cache.bin");
        assert_eq!(fs::read(&restored_cache).unwrap(), big_cache);
        assert_eq!(fs::symlink_metadata(&restored_cache).unwrap().nlink(), 1);
        // Mutate the restored private file — CAS remains completely untouched!
        fs::write(&restored_cache, b"mutated-by-rustc").unwrap();
        let dest2 = dest_root.path().join("restored-incr-2");
        mgr.restore_private_writable_clone(cap1.snapshot_id, &class, &dest2, None)
            .expect("restore #2 after mutating #1");
        assert_eq!(
            fs::read(dest2.join("crate_a-1234/s-001-abc/query-cache.bin")).unwrap(),
            big_cache,
            "mutating one private restore must never mutate CAS"
        );
        // Restoring over an existing real directory atomically replaces stale files.
        fs::write(dest2.join("stale-leftover.bin"), b"stale").unwrap();
        mgr.restore_private_writable_clone(cap2.snapshot_id, &class, &dest2, None)
            .expect("restore over existing directory");
        assert!(!dest2.join("stale-leftover.bin").exists());
        assert_eq!(
            fs::read(dest2.join("crate_a-1234/s-001-abc/query-cache.bin")).unwrap(),
            edited_cache
        );

        // Non-quiescent refusals: `-working` dir and actively locked `.lock` file!
        let working = crate::test_util::private_tempdir();
        fs::create_dir_all(working.path().join("crate_a-1234/s-002-working")).unwrap();
        assert!(matches!(
            mgr.capture_quiescent_snapshot(
                working.path(),
                class.clone(),
                SourceState {
                    commit: CommitId(2),
                    dirty_digest: Some(1),
                },
                None,
            ),
            Err(IncrementalSnapshotError::NotQuiescent(_))
        ));

        let locked = crate::test_util::private_tempdir();
        let lock_path = locked.path().join("s-003.lock");
        let lock_holder = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        lock_holder.try_lock().expect("acquire exclusive flock");
        assert!(matches!(
            mgr.capture_quiescent_snapshot(
                locked.path(),
                class,
                SourceState {
                    commit: CommitId(2),
                    dirty_digest: Some(2),
                },
                None,
            ),
            Err(IncrementalSnapshotError::NotQuiescent(_))
        ));
        let _ = lock_holder.unlock();
    }

    #[test]
    fn compatibility_fencing_pgate_lineage_roi_and_gc_orphan_reclamation() {
        let (_cas_dir, coord) = boot_coord();
        let mut mgr = IncrementalSnapshotCoordinator::new(Arc::clone(&coord), 8);
        // Commit graph: main(1) -> branchA(10), orphan(99) -> main(1)
        mgr.record_commit(CommitId(1), &[]);
        mgr.record_commit(CommitId(10), &[CommitId(1)]);
        mgr.record_commit(CommitId(99), &[CommitId(1)]);

        // Lineage machine binding: unsealed refuses, sealed binds, downgrade refuses!
        let mut lineage = SnapshotLineage::new(RequestedCommandSnapshot {
            manifest_sha256: [7; 32],
        });
        let dir_main = crate::test_util::private_tempdir();
        fs::write(
            dir_main.path().join("shared.bin"),
            pseudo_bytes(128 * 1024, 1),
        )
        .unwrap();
        let class_dev = compat(1, "dev");
        assert!(matches!(
            mgr.capture_quiescent_snapshot(
                dir_main.path(),
                class_dev.clone(),
                SourceState {
                    commit: CommitId(1),
                    dirty_digest: None,
                },
                Some(&mut lineage),
            ),
            Err(IncrementalSnapshotError::Lineage(LineageError::NotSealed))
        ));
        let sealed = lineage.seal([11; 32]).unwrap();
        let cap_main = mgr
            .capture_quiescent_snapshot(
                dir_main.path(),
                class_dev.clone(),
                SourceState {
                    commit: CommitId(1),
                    dirty_digest: None,
                },
                Some(&mut lineage),
            )
            .expect("capture under sealed lineage");
        assert_eq!(cap_main.lineage, Some(sealed));

        // Capture orphan snapshot sharing `shared.bin` + its own `orphan_only.bin`.
        let dir_orphan = crate::test_util::private_tempdir();
        fs::write(
            dir_orphan.path().join("shared.bin"),
            pseudo_bytes(128 * 1024, 1),
        )
        .unwrap();
        fs::write(
            dir_orphan.path().join("orphan_only.bin"),
            pseudo_bytes(96 * 1024, 777),
        )
        .unwrap();
        let cap_orphan = mgr
            .capture_quiescent_snapshot(
                dir_orphan.path(),
                class_dev.clone(),
                SourceState {
                    commit: CommitId(99),
                    dirty_digest: None,
                },
                Some(&mut lineage),
            )
            .expect("capture orphan");

        // Downgrading lineage refuses any further capture/restore!
        assert_eq!(
            lineage.observe_post_seal_mutation(None),
            MutationResponse::Downgraded
        );
        let restore_dir = crate::test_util::private_tempdir();
        assert!(matches!(
            mgr.restore_private_writable_clone(
                cap_main.snapshot_id,
                &class_dev,
                &restore_dir.path().join("out"),
                Some(&mut lineage),
            ),
            Err(IncrementalSnapshotError::Lineage(LineageError::Downgraded))
        ));

        // P-gate enforcement: shared serving refused until all 4 PGates pass!
        let cost = CostHistory {
            full_build_ms: 10_000,
            materialize_ms: 500,
            per_generation_ms: 1_000,
        };
        let req_shared = WarmStartRequest {
            wants_incremental: true,
            require_shared_serving: true,
            target_state: SourceState {
                commit: CommitId(10),
                dirty_digest: None,
            },
            wanted_class: class_dev.clone(),
            cost_history: cost,
            network_bytes_per_ms: 100_000,
            locally_present_chunks: BTreeSet::new(),
        };
        assert!(matches!(
            mgr.select_warm_start(&req_shared),
            WarmStartDecision::RefusedUnqualifiedSharedGate {
                mode: IncrementalMode::PrivateNonShareable
            }
        ));
        for gate in [
            PGate::CompatibilityContract,
            PGate::AtomicPairedCapture,
            PGate::ExplicitStateAccounting,
            PGate::WarmStartDifferential,
        ] {
            mgr.record_passed_p_gate(gate);
        }
        assert!(matches!(
            mgr.select_warm_start(&req_shared),
            WarmStartDecision::WarmStart {
                mode: IncrementalMode::SharedServing,
                distance: 1,
                ..
            }
        ));

        // Cross-toolchain and cross-profile reuse MUST be refused at BOTH select & restore!
        let class_release = compat(1, "release");
        let class_other_tc = compat(2, "dev");
        assert!(matches!(
            mgr.select_warm_start(&WarmStartRequest {
                wanted_class: class_release.clone(),
                ..req_shared.clone()
            }),
            WarmStartDecision::ColdNoCompatibleAncestor { ref refused_dimensions }
                if refused_dimensions.contains(&MismatchDimension::Profile)
        ));
        assert!(matches!(
            mgr.select_warm_start(&WarmStartRequest {
                wanted_class: class_other_tc.clone(),
                ..req_shared.clone()
            }),
            WarmStartDecision::ColdNoCompatibleAncestor { ref refused_dimensions }
                if refused_dimensions.contains(&MismatchDimension::Toolchain)
        ));
        assert_eq!(
            mgr.restore_private_writable_clone(
                cap_main.snapshot_id,
                &class_other_tc,
                &restore_dir.path().join("bad-tc"),
                None,
            ),
            Err(IncrementalSnapshotError::IncompatibleClass(
                MismatchDimension::Toolchain
            ))
        );

        // Negative transfer ROI refuses warm transfer with stable receipt reason code!
        assert!(matches!(
            mgr.select_warm_start(&WarmStartRequest {
                network_bytes_per_ms: 1, // tiny bandwidth -> transfer > cold compile
                ..req_shared.clone()
            }),
            WarmStartDecision::ColdRoiNegative {
                receipt_reason_code: "SNAPSHOT_ROI_NEGATIVE_SKIP_TRANSFER",
                ..
            }
        ));

        // Prewarm plan selects main(1) at distance 1 for branchA(10).
        let prewarm = mgr.plan_branch_prewarm(CommitId(10), &class_dev);
        assert_eq!(prewarm.selected_snapshot_id, Some(cap_main.snapshot_id.0));
        assert_eq!(prewarm.ancestor_distance, Some(1));

        // GC safety: while both snapshots are pinned, GC reclaims 0 objects!
        let gc_before = mgr
            .reap_orphans_and_run_gc(&[CommitId(10), CommitId(99)], 1024)
            .expect("gc while both live");
        assert!(gc_before.evicted_snapshots.is_empty());
        assert!(
            gc_before.gc_execution.reclaimed.is_empty(),
            "pinned snapshots + chunk edges must protect every chunk from GC"
        );

        // Once commit 99 is orphaned (only branchA(10) is live), orphan snapshot
        // is evicted & unpinned, GC reclaims orphan-only chunks + manifest, AND
        // surviving `cap_main` still restores 100% intact!
        let gc_after = mgr
            .reap_orphans_and_run_gc(&[CommitId(10)], 1024)
            .expect("gc after orphan");
        assert_eq!(gc_after.evicted_snapshots, vec![cap_orphan.snapshot_id]);
        assert!(
            !gc_after.gc_execution.reclaimed.is_empty(),
            "orphaned manifest and orphan-only chunks must be reclaimed by GC"
        );
        let verify_main = restore_dir.path().join("main-after-gc");
        mgr.restore_private_writable_clone(cap_main.snapshot_id, &class_dev, &verify_main, None)
            .expect("shared chunks must survive orphan GC");
        assert_eq!(
            fs::read(verify_main.join("shared.bin")).unwrap(),
            pseudo_bytes(128 * 1024, 1)
        );
    }

    #[test]
    fn custom_domains_dangling_symlink_refusal_and_i4_evidence_invariance() {
        use crate::coord::live::CommitRefusal;
        use rabs_cas::manifest_codec::encode_manifest_v1;
        use rabs_cas::publication::{OfferPreparedActionResult, OfferRefusal, PublicationOutcome};
        use rabs_cas::test_support::{
            install_admission_world, install_offer_closure, offer_under, sample_evidence,
            sample_expected_descriptor,
        };

        let (_cas_dir, coord) = boot_coord();
        let mut mgr = IncrementalSnapshotCoordinator::new(Arc::clone(&coord), 4);
        mgr.record_commit(CommitId(1), &[]);

        // 1. Custom compatibility domains outside any static allowlist must match
        //    identically AND refuse domain mismatches cleanly.
        let custom_class = IncrementalCompatibilityClass {
            toolchain: TypedDigest {
                algorithm: DigestAlgorithm::Sha256V1,
                domain: "rabs.custom-toolchain-contract.v9",
                bytes: [0xaa; 32],
            },
            target: "x86_64-unknown-linux-gnu".to_owned(),
            profile: "dev".to_owned(),
            projection_epoch: 7,
            output_platform: TypedDigest {
                algorithm: DigestAlgorithm::Sha256V1,
                domain: "rabs.custom-platform-contract.v9",
                bytes: [0xbb; 32],
            },
            isolation_class: "linux-bwrap-v2".to_owned(),
        };
        let mut wrong_domain_class = custom_class.clone();
        wrong_domain_class.toolchain.domain = "rabs.other-toolchain-contract.v9";

        let src = crate::test_util::private_tempdir();
        fs::write(src.path().join("dep-graph.bin"), pseudo_bytes(80 * 1024, 5)).unwrap();
        let cap = mgr
            .capture_quiescent_snapshot(
                src.path(),
                custom_class.clone(),
                SourceState {
                    commit: CommitId(1),
                    dirty_digest: None,
                },
                None,
            )
            .expect("capture custom domain snapshot");

        let dest_root = crate::test_util::private_tempdir();
        let restored_dir = dest_root.path().join("custom-ok");
        mgr.restore_private_writable_clone(cap.snapshot_id, &custom_class, &restored_dir, None)
            .expect("custom domain class must round-trip cleanly");
        assert_eq!(
            mgr.restore_private_writable_clone(
                cap.snapshot_id,
                &wrong_domain_class,
                &dest_root.path().join("wrong-domain"),
                None,
            ),
            Err(IncrementalSnapshotError::IncompatibleClass(
                MismatchDimension::Toolchain
            ))
        );

        // 2. Dangling symlink at destination MUST fail closed (never follow/overwrite).
        let dangling = dest_root.path().join("dangling-dest");
        std::os::unix::fs::symlink(dest_root.path().join("does-not-exist"), &dangling).unwrap();
        assert!(matches!(
            mgr.restore_private_writable_clone(cap.snapshot_id, &custom_class, &dangling, None),
            Err(IncrementalSnapshotError::UnsafeTree(_))
        ));

        // 2b. Forged CAS manifests with wrong profile version or wrong total_logical_bytes
        //     MUST fail closed before touching destination.
        let store_forged_manifest = |mgr: &mut IncrementalSnapshotCoordinator,
                                     forged: &PortableIncrementalSnapshotManifest|
         -> SnapshotId {
            let bytes = serde_json::to_vec(forged).unwrap();
            let digest = cas_object_id(&bytes).unwrap();
            let cas = coord.live_cas().unwrap();
            {
                let mut store = cas.store().lock().unwrap();
                put_if_absent(
                    cas.layout(),
                    &mut *store,
                    &digest,
                    &mut bytes.as_slice(),
                    PutLimits {
                        max_logical_bytes: Some(bytes.len() as u64),
                        expected_size: Some(bytes.len() as u64),
                    },
                    DurabilityPolicy::FULL,
                )
                .unwrap();
            }
            let forged_id = SnapshotId(NEXT_SNAPSHOT_ID.fetch_add(1, Ordering::Relaxed));
            let mut rec = mgr.retained.get(&cap.snapshot_id.0).unwrap().clone();
            rec.snapshot_id = forged_id;
            rec.manifest_object_id = ObjectId(digest);
            mgr.retained.insert(forged_id.0, rec);
            forged_id
        };
        let orig_manifest_bytes = {
            let cas = coord.live_cas().unwrap();
            let mut store = cas.store().lock().unwrap();
            read_live_object(
                &mut *store,
                &cap.manifest_object_id.0,
                MAX_SNAPSHOT_MANIFEST_BYTES,
            )
            .unwrap()
            .unwrap()
        };
        let orig_manifest: PortableIncrementalSnapshotManifest =
            serde_json::from_slice(&orig_manifest_bytes).unwrap();

        let mut bad_prof = orig_manifest.clone();
        bad_prof.chunking_profile_version = 999;
        let bad_prof_id = store_forged_manifest(&mut mgr, &bad_prof);
        assert!(matches!(
            mgr.restore_private_writable_clone(
                bad_prof_id,
                &custom_class,
                &dest_root.path().join("bad-prof-ver"),
                None,
            ),
            Err(IncrementalSnapshotError::Cas(msg)) if msg.contains("chunking profile version")
        ));

        let mut bad_total = orig_manifest;
        bad_total.total_logical_bytes = bad_total.total_logical_bytes.saturating_add(1);
        let bad_total_id = store_forged_manifest(&mut mgr, &bad_total);
        assert!(matches!(
            mgr.restore_private_writable_clone(
                bad_total_id,
                &custom_class,
                &dest_root.path().join("bad-total"),
                None,
            ),
            Err(IncrementalSnapshotError::Cas(msg)) if msg.contains("total_logical_bytes")
        ));
        mgr.retained.remove(&bad_prof_id.0);
        mgr.retained.remove(&bad_total_id.0);

        // 3. Invariant I4: attaching an incremental snapshot manifest to
        //    `AttemptEvidenceBundle.incremental_snapshot` MUST NOT alter
        //    `ActionKey` or `CanonicalActionResultManifest`, an unstored
        //    snapshot MUST be refused with `IncompleteObjectClosure`, and a
        //    real captured snapshot MUST commit cleanly under the active authority!
        let held = coord.authority().expect("active boot authority");
        let base = offer_under(&held);
        let declared: Vec<_> = base
            .manifest
            .logical_outputs
            .iter()
            .map(|o| (o.role, o.virtual_path.clone()))
            .collect();
        let ev_without = sample_evidence(&base.manifest_id);
        let mut ev_with = sample_evidence(&base.manifest_id);
        ev_with.incremental_snapshot = Some(cap.manifest_object_id.clone());

        let offer_without = OfferPreparedActionResult::build(
            base.authority.clone(),
            base.manifest.clone(),
            base.manifest_id.clone(),
            ev_without,
            base.evidence_id.clone(),
            base.canonical_observations.clone(),
            &declared,
            Vec::new(),
        )
        .expect("offer without incremental snapshot");
        let offer_with = OfferPreparedActionResult::build(
            base.authority.clone(),
            base.manifest.clone(),
            base.manifest_id.clone(),
            ev_with,
            base.evidence_id.clone(),
            base.canonical_observations.clone(),
            &declared,
            Vec::new(),
        )
        .expect("offer with incremental snapshot");

        assert_eq!(
            offer_without.manifest.action_key, offer_with.manifest.action_key,
            "I4: incremental snapshot must never change ActionKey"
        );
        assert_eq!(
            encode_manifest_v1(&offer_without.manifest),
            encode_manifest_v1(&offer_with.manifest),
            "I4: incremental snapshot must never change CanonicalActionResultManifest"
        );
        assert_eq!(
            offer_with.evidence.incremental_snapshot,
            Some(cap.manifest_object_id.clone())
        );

        let cas = coord.live_cas().unwrap();
        {
            let mut store = cas.store().lock().unwrap();
            assert!(
                store
                    .object_durably_located(&cap.manifest_object_id.0)
                    .unwrap(),
                "captured snapshot manifest must be durably located in CAS"
            );
            install_admission_world(&mut *store, &held);
            install_offer_closure(&mut *store, &offer_without);
        }

        // Missing snapshot object MUST fail closed with IncompleteObjectClosure!
        let missing_snap = ObjectId(TypedDigest {
            algorithm: DigestAlgorithm::Sha256V1,
            domain: "rabs.object.sha256.v1",
            bytes: [0xde; 32],
        });
        let mut ev_missing = sample_evidence(&base.manifest_id);
        ev_missing.incremental_snapshot = Some(missing_snap.clone());
        let offer_missing = OfferPreparedActionResult::build(
            base.authority,
            base.manifest,
            base.manifest_id,
            ev_missing,
            base.evidence_id,
            base.canonical_observations,
            &declared,
            Vec::new(),
        )
        .unwrap();
        let err = coord
            .commit_offer(&offer_missing, &sample_expected_descriptor())
            .expect_err("offer with missing snapshot object must fail closed");
        assert_eq!(
            err,
            CommitRefusal::Offer(OfferRefusal::IncompleteObjectClosure {
                missing: digest_key(&missing_snap.0),
            })
        );

        // Real durably-captured incremental snapshot commits cleanly with identical manifest ID!
        let outcome = coord
            .commit_offer(&offer_with, &sample_expected_descriptor())
            .expect("offer referencing durably captured incremental snapshot must commit");
        match outcome {
            PublicationOutcome::Committed(rec) => {
                assert_eq!(rec.canonical_result_manifest_id, offer_without.manifest_id);
            }
            other => panic!("expected Committed outcome, got {other:?}"),
        }
    }

    fn write_ping_pong_workspace(root: &Path, branch_tag: u32, tweak: u32) {
        fs::create_dir_all(root.join("crates/core_gen/src")).unwrap();
        fs::create_dir_all(root.join("crates/app/src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/core_gen\", \"crates/app\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/core_gen/Cargo.toml"),
            "[package]\nname = \"core_gen\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\ncore_gen = { path = \"../core_gen\" }\n",
        )
        .unwrap();

        // Generate 24 independent modules in `core_gen`:
        // - `m0..m15` diverge between branch A and branch B (modeling two
        //   real parallel feature branches that touch many modules);
        // - `m16..m23` are shared unchanged across both branches;
        // - each incremental `tweak` modifies ONLY `m0::calc_0` (1 function).
        // Using `write_if_changed` preserves mtimes on unchanged files just
        // like `git checkout` / a real developer edit.
        let write_if_changed = |path: PathBuf, content: &str| {
            if fs::read_to_string(&path).ok().as_deref() != Some(content) {
                fs::write(path, content).unwrap();
            }
        };
        let mut core_lib = String::new();
        for m in 0..24_u32 {
            core_lib.push_str(&format!("pub mod m{m};\n"));
            let mut body = String::new();
            let branch_salt = if m < 16 { branch_tag } else { 0 };
            for f in 0..32_u32 {
                let salt = if m == 0 && f == 0 {
                    branch_salt.wrapping_mul(1000).wrapping_add(tweak)
                } else {
                    branch_salt
                        .wrapping_mul(97)
                        .wrapping_add(m * 31)
                        .wrapping_add(f)
                };
                body.push_str(&format!(
                    "#[inline(never)] pub fn calc_{f}<const N: usize>(x: [u64; N]) -> u64 {{\n\
                     let mut acc = {salt}u64;\n\
                     for v in x {{ acc = acc.wrapping_mul(6364136223846793005).wrapping_add(v ^ {f}u64); }}\n\
                     acc\n}}\n"
                ));
            }
            write_if_changed(root.join(format!("crates/core_gen/src/m{m}.rs")), &body);
        }
        core_lib.push_str("pub fn total() -> u64 {\n    let mut s = 0u64;\n");
        for m in 0..24_u32 {
            core_lib.push_str(&format!(
                "    s = s.wrapping_add(m{m}::calc_0([1, 2, 3, 4]));\n\
                 s = s.wrapping_add(m{m}::calc_1([5, 6, 7, 8]));\n\
                 s = s.wrapping_add(m{m}::calc_2([9, 10, 11, 12]));\n\
                 s = s.wrapping_add(m{m}::calc_3([13, 14, 15, 16]));\n"
            ));
        }
        core_lib.push_str("    s\n}\n");
        write_if_changed(root.join("crates/core_gen/src/lib.rs"), &core_lib);
        write_if_changed(
            root.join("crates/app/src/main.rs"),
            &format!(
                "fn main() {{ println!(\"branch={branch_tag} tweak={tweak} sum={{}}\", core_gen::total()); }}\n"
            ),
        );
    }

    fn find_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                find_files_recursive(&path, out);
            } else if path.is_file() {
                out.push(path);
            }
        }
    }

    fn run_cargo_mode(subcmd: &str, ws: &Path, target_dir: &Path) -> (u64, TypedDigest) {
        let started = Instant::now();
        let out = Command::new("cargo")
            .args([subcmd, "--offline", "--quiet"])
            .current_dir(ws)
            .env("CARGO_TARGET_DIR", target_dir)
            .env("CARGO_INCREMENTAL", "1")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .env_remove("RUSTC_WRAPPER")
            .env_remove("RUSTC_WORKSPACE_WRAPPER")
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("spawn cargo");
        assert!(
            out.status.success(),
            "cargo {subcmd} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        // Hash produced libcore_gen `.rmeta` (supports both classic
        // `debug/deps/` and Cargo 1.100+ `debug/build/<crate>/<unit>/out/`
        // layouts; falls back to `.rlib` if `.rmeta` is absent) so we verify
        // cross-worker bit-for-bit parity.
        let mut all_files = Vec::new();
        find_files_recursive(&target_dir.join("debug"), &mut all_files);
        let mut candidates: Vec<PathBuf> = all_files
            .into_iter()
            .filter(|p| {
                p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.starts_with("libcore_gen-") && (n.ends_with(".rmeta") || n.ends_with(".rlib"))
                })
            })
            .collect();
        candidates.sort();
        let artifact_path = candidates
            .iter()
            .find(|p| p.to_str().is_some_and(|s| s.ends_with(".rmeta")))
            .or_else(|| candidates.first())
            .unwrap_or_else(|| {
                panic!(
                    "expected libcore_gen artifact under {}",
                    target_dir.join("debug").display()
                )
            });
        let artifact_bytes = fs::read(artifact_path).unwrap();
        assert!(
            !artifact_bytes.is_empty(),
            "expected non-empty libcore_gen artifact"
        );
        (elapsed_ms, cas_object_id(&artifact_bytes).unwrap())
    }

    #[test]
    fn real_paired_branch_ping_pong_benchmark_and_portability_differential() {
        if Command::new("cargo")
            .arg("--version")
            .output()
            .is_err_and(|_| true)
        {
            return;
        }
        let (_cas_dir, coord) = boot_coord();
        let mut mgr = IncrementalSnapshotCoordinator::new(Arc::clone(&coord), 16);
        // Commit graph: main(1) -> branch_a(10), branch_b(20)
        mgr.record_commit(CommitId(1), &[]);
        mgr.record_commit(CommitId(10), &[CommitId(1)]);
        mgr.record_commit(CommitId(20), &[CommitId(1)]);
        let class_a = compat(1, "dev");
        let class_b_diff = compat(2, "dev");

        // RABS executes every worker at a single canonical workspace path
        // (`/__rabs/workspace` in production); reuse one canonical workspace
        // root across independent fresh worker `target/` directories so Cargo's
        // SourceId / `-C metadata` matches across workers exactly as in RABS.
        let canonical_ws = crate::test_util::private_tempdir();

        for subcmd in ["check", "build"] {
            let class_mode = compat(if subcmd == "check" { 1 } else { 3 }, "dev");

            // 1. Capture quiescent incremental snapshots for branch-a and branch-b
            //    from completely separate fresh target directories (worker A1 & A2).
            let target_a = crate::test_util::private_tempdir();
            write_ping_pong_workspace(canonical_ws.path(), 10, 0);
            let (cold_a_ms, rmeta_a_stock) =
                run_cargo_mode(subcmd, canonical_ws.path(), target_a.path());
            let cap_a = mgr
                .capture_quiescent_snapshot(
                    &target_a.path().join("debug/incremental"),
                    class_mode.clone(),
                    SourceState {
                        commit: CommitId(10),
                        dirty_digest: None,
                    },
                    None,
                )
                .expect("capture branch-a incremental snapshot");

            let target_b = crate::test_util::private_tempdir();
            write_ping_pong_workspace(canonical_ws.path(), 20, 0);
            let (cold_b_ms, _) = run_cargo_mode(subcmd, canonical_ws.path(), target_b.path());
            let cap_b = mgr
                .capture_quiescent_snapshot(
                    &target_b.path().join("debug/incremental"),
                    class_mode.clone(),
                    SourceState {
                        commit: CommitId(20),
                        dirty_digest: None,
                    },
                    None,
                )
                .expect("capture branch-b incremental snapshot");

            let switches = [(20_u64, 1_u32), (10, 1), (20, 2), (10, 2)];

            // 2a. Stock Cargo sharing ONE `target/` across branch ping-pong.
            let target_stock = crate::test_util::private_tempdir();
            write_ping_pong_workspace(canonical_ws.path(), 10, 0);
            let _ = run_cargo_mode(subcmd, canonical_ws.path(), target_stock.path());
            let mut stock_switch_ms = 0_u64;
            for (branch, tweak) in switches {
                write_ping_pong_workspace(canonical_ws.path(), branch as u32, tweak);
                let (ms, _) = run_cargo_mode(subcmd, canonical_ws.path(), target_stock.path());
                stock_switch_ms = stock_switch_ms.saturating_add(ms);
            }

            // 2b. Exact-artifact RABS (no incremental snapshot warm-start):
            //     every edited switch misses exact-key cache on the edited crate
            //     and builds in a fresh target dir.
            let mut exact_rabs_switch_ms = 0_u64;
            for (branch, tweak) in switches {
                let target_exact = crate::test_util::private_tempdir();
                write_ping_pong_workspace(canonical_ws.path(), branch as u32, tweak);
                let (ms, _) = run_cargo_mode(subcmd, canonical_ws.path(), target_exact.path());
                exact_rabs_switch_ms = exact_rabs_switch_ms.saturating_add(ms);
            }

            // 2c. Portable chunked incremental snapshot RABS: restore nearest
            //     compatible branch snapshot from CAS into a fresh private
            //     writable `target/debug/incremental` dir before each switch.
            let mut snap_compile_ms = 0_u64;
            let mut snap_restore_ms = 0_u64;
            let mut total_restored_bytes = 0_u64;
            for (branch_id, tweak) in switches {
                let target_snap = crate::test_util::private_tempdir();
                write_ping_pong_workspace(canonical_ws.path(), branch_id as u32, tweak);
                let decision = mgr.select_warm_start(&WarmStartRequest {
                    wants_incremental: true,
                    require_shared_serving: false,
                    target_state: SourceState {
                        commit: CommitId(branch_id),
                        dirty_digest: Some(u64::from(tweak)),
                    },
                    wanted_class: class_mode.clone(),
                    cost_history: CostHistory {
                        full_build_ms: cold_a_ms.max(cold_b_ms).max(1000),
                        materialize_ms: 20,
                        per_generation_ms: 50,
                    },
                    network_bytes_per_ms: 100_000,
                    locally_present_chunks: BTreeSet::new(),
                });
                let WarmStartDecision::WarmStart { snapshot_id, .. } = decision else {
                    panic!(
                        "expected compatible warm start for branch {branch_id}, got {decision:?}"
                    );
                };
                let t_restore = Instant::now();
                let incr_dest = target_snap.path().join("debug/incremental");
                let restored = mgr
                    .restore_private_writable_clone(snapshot_id, &class_mode, &incr_dest, None)
                    .expect("restore branch snapshot");
                snap_restore_ms = snap_restore_ms
                    .saturating_add(u64::try_from(t_restore.elapsed().as_millis()).unwrap_or(0));
                total_restored_bytes = total_restored_bytes.saturating_add(restored.logical_bytes);
                let (ms, _) = run_cargo_mode(subcmd, canonical_ws.path(), target_snap.path());
                snap_compile_ms = snap_compile_ms.saturating_add(ms);
            }

            // 3. Cross-worker portability parity: restore branch-a snapshot on a
            //    completely fresh target dir and verify byte-identical rmeta!
            let target_worker_b = crate::test_util::private_tempdir();
            write_ping_pong_workspace(canonical_ws.path(), 10, 0);
            mgr.restore_private_writable_clone(
                cap_a.snapshot_id,
                &class_mode,
                &target_worker_b.path().join("debug/incremental"),
                None,
            )
            .expect("restore on worker B");
            let (worker_b_ms, rmeta_a_worker_b) =
                run_cargo_mode(subcmd, canonical_ws.path(), target_worker_b.path());

            let snap_total_ms = snap_compile_ms.saturating_add(snap_restore_ms);
            let report_vs_stock = IncrementalSnapshotCoordinator::evaluate_ping_pong_benchmark(
                stock_switch_ms,
                snap_total_ms,
                &rmeta_a_stock,
                &rmeta_a_worker_b,
                &class_a,
                &class_b_diff,
            );
            let report_vs_exact = IncrementalSnapshotCoordinator::evaluate_ping_pong_benchmark(
                exact_rabs_switch_ms,
                snap_total_ms,
                &rmeta_a_stock,
                &rmeta_a_worker_b,
                &class_a,
                &class_b_diff,
            );
            assert!(
                report_vs_stock.cross_worker_portability_verified,
                "same compatibility class on fresh target dir must yield byte-identical rmeta for cargo {subcmd}"
            );
            assert!(
                report_vs_stock.cross_class_refusal_verified,
                "cross-class reuse must be refused"
            );
            eprintln!(
                "M13_BENCHMARK mode={subcmd} cold_a_ms={cold_a_ms} cold_b_ms={cold_b_ms} \
                 stock_4switch_ms={stock_switch_ms} exact_rabs_4switch_ms={exact_rabs_switch_ms} \
                 snap_restore_ms={snap_restore_ms} snap_compile_ms={snap_compile_ms} \
                 snap_total_ms={snap_total_ms} worker_b_ms={worker_b_ms} \
                 speedup_vs_stock_permille={} meets_3x_stock={} \
                 speedup_vs_exact_permille={} meets_3x_exact={} \
                 cap_a_files={} cap_a_chunks={} cap_a_logical={} cap_a_new={} cap_a_dedup={} \
                 cap_b_files={} cap_b_chunks={} cap_b_logical={} cap_b_new={} cap_b_dedup={} \
                 fastcdc_dedup_permille={} restored_bytes={total_restored_bytes}",
                report_vs_stock.speedup_permille,
                report_vs_stock.meets_three_x_target,
                report_vs_exact.speedup_permille,
                report_vs_exact.meets_three_x_target,
                cap_a.file_count,
                cap_a.chunk_count,
                cap_a.logical_bytes,
                cap_a.newly_stored_chunk_bytes,
                cap_a.deduped_chunk_bytes,
                cap_b.file_count,
                cap_b.chunk_count,
                cap_b.logical_bytes,
                cap_b.newly_stored_chunk_bytes,
                cap_b.deduped_chunk_bytes,
                mgr.retained_dedup_permille(),
            );
        }
    }
}
