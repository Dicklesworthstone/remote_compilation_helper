//! `rch rabs gc` — operator surface over the H014 CAS garbage-collection
//! engine ([`rabs_cas::gc`]).
//!
//! Three subcommands, one bounded receipt each:
//!
//! - `plan` — dry-run receipt: what would be reclaimed and why, per
//!   retention layer, plus every protected location under a stable
//!   `STORAGE_*` reason code. Nothing is mutated.
//! - `run` — computes a fresh metadata-retirement plan; `--physical` opts
//!   into the shared daemon collector's durable mark/grace/unlink path.
//!   Both honor durable pins and operator `--protect` holds and persist
//!   actual work separately from bounded output listings.
//! - `history` — prior runs from the store's persisted receipts with
//!   planned-vs-actual deltas.
//!
//! This command never invents GC policy: eviction ordering, pin
//! reachability, protection rules, and receipt persistence belong to the
//! engine. The CLI classifies, bounds, and renders.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use clap::Subcommand;
use rabs_cas::gc::{
    self, ActiveProtections, GcMode, GcWorld, ObjectPolicy, PolicyClass, ProtectionReason,
};
use rabs_cas::metadata_store::{
    RabsMetadataStore, RusqliteEngine, SqlMetadataStore, SqlValue, StoreError,
};
use serde::Serialize;

use crate::ui::context::OutputContext;
use rch_common::{ApiError, ApiResponse, ErrorCode};

/// Default cap on listed locations per receipt section (output stays
/// bounded regardless of store size).
pub const DEFAULT_MAX_LISTED: usize = 200;
/// Default reclaim budget handed to the engine.
pub const DEFAULT_RECLAIM_BUDGET: usize = 256;
/// Match the daemon's conservative default monotonic observation interval.
pub const DEFAULT_PHYSICAL_GRACE_SECS: u64 = 300;
pub const MAX_PHYSICAL_RECLAIM_BUDGET: usize = 1_024;
/// Default and maximum number of history rows rendered.
pub const DEFAULT_HISTORY_LIMIT: usize = 50;
pub const MAX_HISTORY_LIMIT: usize = 1_000;

// Stable reason codes (R005). These spell out WHY a location is or is not
// in the reclaim plan; consumers may match on the exact strings.
pub const RC_PINNED_OR_REACHABLE: &str = "STORAGE_GC_PROTECTED_PINNED_OR_REACHABLE";
pub const RC_ACTIVE_BUILD: &str = "STORAGE_GC_PROTECTED_ACTIVE_BUILD";
pub const RC_MATERIALIZATION: &str = "STORAGE_GC_PROTECTED_MATERIALIZATION";
pub const RC_TRANSFER: &str = "STORAGE_GC_PROTECTED_TRANSFER";
pub const RC_OPEN_READER: &str = "STORAGE_GC_PROTECTED_OPEN_READER";
pub const RC_AUTHORITATIVE_EVIDENCE: &str = "STORAGE_GC_PROTECTED_AUTHORITATIVE_EVIDENCE";
pub const RC_AWAITING_RECONCILIATION: &str = "STORAGE_GC_PROTECTED_AWAITING_RECONCILIATION";
pub const RC_RETAINED_BY_POLICY: &str = "STORAGE_GC_RETAINED_BY_POLICY";
pub const RC_BUDGET_TRUNCATED: &str = "STORAGE_GC_BUDGET_TRUNCATED";
pub const RC_QUARANTINE_RECLAIM_CANDIDATE: &str = "QUARANTINE_GC_RECLAIM_CANDIDATE";
pub const RC_CAS_ROOT_MISSING: &str = "STORAGE_GC_CAS_ROOT_MISSING";

/// The stable reason code for one engine protection verdict.
#[must_use]
pub const fn reason_code_for(reason: ProtectionReason) -> &'static str {
    match reason {
        ProtectionReason::PinnedOrReachable => RC_PINNED_OR_REACHABLE,
        ProtectionReason::ActiveBuild => RC_ACTIVE_BUILD,
        ProtectionReason::Materialization => RC_MATERIALIZATION,
        ProtectionReason::Transfer => RC_TRANSFER,
        ProtectionReason::OpenReader => RC_OPEN_READER,
        ProtectionReason::AuthoritativeEvidence => RC_AUTHORITATIVE_EVIDENCE,
        ProtectionReason::AwaitingReconciliation => RC_AWAITING_RECONCILIATION,
        ProtectionReason::RetainedByPolicy => RC_RETAINED_BY_POLICY,
        ProtectionReason::BudgetTruncated => RC_BUDGET_TRUNCATED,
    }
}

/// Retention-layer name for one policy class (stable wire spelling).
#[must_use]
pub const fn layer_name(class: PolicyClass) -> &'static str {
    match class {
        PolicyClass::ProvisionalStaging => "provisional-staging",
        PolicyClass::CommittedResult => "committed-result",
        PolicyClass::HotDependency => "hot-dependency",
        PolicyClass::Toolchain => "toolchain",
        PolicyClass::AuthoritativeEvidence => "authoritative-evidence",
    }
}

/// One store location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocationDto {
    /// Object digest key (`domain:hex`).
    pub object_key: String,
    /// Recorded store path of this copy.
    pub store_path: String,
}

/// One protected location plus its stable reason code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtectedDto {
    /// Object digest key.
    pub object_key: String,
    /// Store path of this copy.
    pub store_path: String,
    /// Stable `STORAGE_*` reason code.
    pub reason_code: &'static str,
}

/// Count of locations sharing one reason code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReasonCount {
    /// Stable `STORAGE_*`/`QUARANTINE_*` reason code.
    pub reason_code: &'static str,
    /// Locations carrying it.
    pub count: u64,
}

/// Per-retention-layer reclaim/protected totals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LayerCount {
    /// Layer name (stable wire spelling).
    pub layer: &'static str,
    /// Locations in the reclaim plan from this layer.
    pub reclaim: u64,
    /// Locations protected in this layer.
    pub protected_locations: u64,
}

/// Dry-run receipt for `rch rabs gc plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GcPlanReceipt {
    /// Receipt schema tag.
    pub schema: &'static str,
    /// Run mode (`normal`/`emergency`).
    pub mode: &'static str,
    /// Snapshot sequence the plan was computed from.
    pub seq: u64,
    /// Reclaim budget in effect.
    pub budget: usize,
    /// Whether the budget truncated the plan.
    pub truncated: bool,
    /// Total reclaimable locations.
    pub reclaim_total: u64,
    /// Reclaimable locations actually listed (bounded).
    pub reclaim: Vec<LocationDto>,
    /// Whether `reclaim` was truncated by `max_listed`.
    pub reclaim_truncated: bool,
    /// Total protected locations.
    pub protected_total: u64,
    /// Protected locations actually listed (bounded).
    pub protected: Vec<ProtectedDto>,
    /// Whether `protected` was truncated by `max_listed`.
    pub protected_truncated: bool,
    /// Counts per reason code (sorted by code).
    pub reason_counts: Vec<ReasonCount>,
    /// Per-layer reclaim/protected totals.
    pub layers: Vec<LayerCount>,
    /// Planned reclaims whose copy is currently quarantined
    /// ([`RC_QUARANTINE_RECLAIM_CANDIDATE`]); informational only.
    pub quarantine_reclaim_candidates: u64,
}

/// Execution receipt for `rch rabs gc run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GcRunReceipt {
    /// Receipt schema tag.
    pub schema: &'static str,
    /// Run mode (`normal`/`emergency`).
    pub mode: &'static str,
    /// Snapshot sequence the executed plan was computed from.
    pub seq: u64,
    /// Locations the plan intended to reclaim.
    pub planned: u64,
    /// Metadata locations actually retired, before any listing limit.
    pub reclaimed_total: u64,
    /// Bounded detail for the retired locations.
    pub reclaimed: Vec<LocationDto>,
    /// Whether the listing limit omitted retired locations.
    pub reclaimed_truncated: bool,
    /// Locations protected or already gone at execution time.
    pub skipped_total: u64,
    /// Bounded detail for the skipped locations.
    pub skipped: Vec<LocationDto>,
    /// Whether the listing limit omitted skipped locations.
    pub skipped_truncated: bool,
    /// Whether the underlying plan was budget-truncated.
    pub truncated: bool,
    /// Quarantined copies among the reclaimed ([`RC_QUARANTINE_RECLAIM_CANDIDATE`]).
    pub quarantine_reclaimed: u64,
}

/// A physical pass keeps its own sequence and candidate count. A command uses
/// at most two passes: observation, then a fresh plan after monotonic grace.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GcPhysicalPassReceipt {
    pub seq: Option<u64>,
    pub state: &'static str,
    pub observed: usize,
    pub unlinked_files: u64,
    pub unlinked_bytes: u64,
    pub recovered_locations: u64,
    pub retired_locations: u64,
    pub retained: u64,
    pub truncated: bool,
}

/// Actual physical work from one explicitly requested offline command. Listing
/// limits never alter the totals; bytes are stored lengths, not freed blocks.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GcPhysicalRunReceipt {
    pub schema: &'static str,
    pub state: &'static str,
    pub mode: &'static str,
    pub budget: usize,
    pub grace_secs: u64,
    pub passes: Vec<GcPhysicalPassReceipt>,
    pub unlinked_files: u64,
    pub unlinked_bytes: u64,
    pub recovered_locations: u64,
    pub retired_locations: u64,
    pub unlinked: Vec<LocationDto>,
    pub unlinked_truncated: bool,
    pub recovered: Vec<LocationDto>,
    pub recovered_truncated: bool,
}

struct PhysicalGcRequest<'a> {
    mode: GcMode,
    protect: &'a [String],
    budget: usize,
    reconciled: bool,
    grace_secs: u64,
    max_listed: usize,
}

/// One persisted prior run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GcHistoryEntry {
    /// Logical sequence of the run.
    pub seq: u64,
    /// Run mode (`normal`/`emergency`).
    pub mode: String,
    /// Locations the run planned to reclaim.
    pub planned: u64,
    /// Locations actually reclaimed.
    pub reclaimed: u64,
    /// Planned locations skipped (already gone).
    pub skipped: u64,
    /// Whether the run was budget-truncated.
    pub truncated: bool,
    /// `planned - reclaimed - skipped`; nonzero means the receipt is
    /// internally inconsistent (a bug worth surfacing, never papering over).
    pub unaccounted: i64,
    /// Whether `reclaimed` counts metadata locations or physical files.
    pub reclaim_unit: &'static str,
    /// Actual physical effects. Old physical receipts lack byte/retirement
    /// details; missing evidence remains null instead of becoming zero.
    pub unlinked_files: u64,
    pub unlinked_bytes: Option<u64>,
    pub recovered_locations: Option<u64>,
    pub retired_locations: Option<u64>,
}

/// History receipt for `rch rabs gc history`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GcHistoryReceipt {
    /// Receipt schema tag.
    pub schema: &'static str,
    /// Entries, newest first.
    pub entries: Vec<GcHistoryEntry>,
    /// Number of entries returned (after bounding).
    pub count: u64,
}

const PLAN_SCHEMA: &str = "rch.rabs-gc-plan.v1";
const RUN_SCHEMA: &str = "rch.rabs-gc-run.v2";
const HISTORY_SCHEMA: &str = "rch.rabs-gc-history.v2";

/// Next monotonic run sequence: one past the highest persisted receipt.
///
/// # Errors
/// Store errors from the aggregate query.
pub fn next_seq(store: &mut dyn RabsMetadataStore) -> Result<u64, StoreError> {
    let rows = store.query("SELECT COALESCE(MAX(seq), 0) FROM gc_receipts", &[])?;
    let last = match rows.first().and_then(|r| r.first()) {
        // MAX over persisted u64 counts is non-negative by construction;
        // a negative value would be store corruption, clamped to restart.
        Some(SqlValue::Int(n)) => u64::try_from((*n).max(0)).unwrap_or(0),
        _ => 0,
    };
    // The NEXT sequence is one past the last persisted receipt: a fresh
    // store starts at 1, and every executed run advances by exactly one.
    // Returning the max itself made the first plan seq 0 and pinned every
    // later run to the same number once a receipt was recorded.
    Ok(last.saturating_add(1))
}

/// Build the engine [`GcWorld`] from operator input. Protections enter as
/// ACTIVE BUILD holds (`--protect`, repeatable). Reconciliation defaults
/// to INCOMPLETE so unreconciled provisional state stays protected unless
/// the caller asserts otherwise. Resolve every hold in the same snapshot
/// (for a run, the same maintenance transaction) used to compute the plan.
///
/// # Errors
/// Refuse the entire request if any key is absent from the selected store.
fn build_world(
    store: &mut dyn RabsMetadataStore,
    protected_keys: &[String],
    budget: usize,
    reconciled: bool,
) -> anyhow::Result<GcWorld> {
    let active_builds: BTreeSet<_> = protected_keys.iter().cloned().collect();
    for key in &active_builds {
        let rows = store.query(
            "SELECT 1 FROM objects WHERE key = ?1",
            &[SqlValue::Text(key.clone())],
        )?;
        if rows.is_empty() {
            return Err(ApiError {
                message: format!("unknown --protect key {key:?} in this store"),
                remediation: vec![
                    "Check --cas-root and copy the full domain:hex object_key from rch --json rabs gc plan".into(),
                ],
                ..ApiError::from_code(ErrorCode::ConfigValidationError)
            }
            .into());
        }
    }
    Ok(GcWorld {
        protections: ActiveProtections {
            active_builds,
            ..ActiveProtections::default()
        },
        policies: BTreeMap::new(),
        reconciliation_complete: reconciled,
        reclaim_budget: budget,
    })
}

/// Parse `--mode`.
///
/// # Errors
/// Any value other than `normal`/`emergency` (case-insensitive).
pub fn parse_mode(mode: Option<&str>) -> anyhow::Result<GcMode> {
    match mode.map(str::to_ascii_lowercase).as_deref() {
        None | Some("normal") => Ok(GcMode::Normal),
        Some("emergency") => Ok(GcMode::Emergency),
        Some(other) => Err(anyhow::anyhow!(
            "invalid --mode '{other}' (expected normal|emergency)"
        )),
    }
}

const fn mode_str(mode: GcMode) -> &'static str {
    match mode {
        GcMode::Normal => "normal",
        GcMode::Emergency => "emergency",
    }
}

/// Resolve the CAS root: `--cas-root` > `RABS_STATE_DIR/cas` >
/// `~/.cache/rch/rabs-state/cas` (mirrors rabsd's boot layout).
///
/// # Errors
/// Refuses an empty flag or an ambiguous implicit state directory.
pub fn resolve_cas_root(flag: Option<&Path>) -> anyhow::Result<PathBuf> {
    if let Some(path) = flag {
        return explicit_root(path, "--cas-root");
    }
    Ok(resolve_rabs_state_dir(None)?.join("cas"))
}

fn resolve_rabs_state_dir(flag: Option<&Path>) -> anyhow::Result<PathBuf> {
    if let Some(path) = flag {
        return explicit_root(path, "--state-dir");
    }
    Ok(rabs_cas::daemon_paths::state_directory().map_err(|error| ApiError {
        message: error.to_string(),
        remediation: vec![
            "Set RABS_STATE_DIR to the daemon's absolute state directory, or unset it and use an absolute HOME".into(),
        ],
        ..ApiError::from_code(ErrorCode::ConfigValidationError)
    })?)
}

fn explicit_root(path: &Path, flag: &str) -> anyhow::Result<PathBuf> {
    if path.as_os_str().is_empty() {
        return Err(ApiError {
            message: format!("{flag} must not be empty"),
            remediation: vec![format!(
                "Pass a directory to {flag} or omit it to use the daemon default"
            )],
            ..ApiError::from_code(ErrorCode::ConfigValidationError)
        }
        .into());
    }
    Ok(path.to_owned())
}

/// Pin a single inspection snapshot. No migrations, repairs or journal changes.
///
/// # Errors
/// [`RC_CAS_ROOT_MISSING`] when the index file does not exist; engine and
/// store open failures otherwise.
pub fn open_store(cas_root: &Path) -> anyhow::Result<SqlMetadataStore<RusqliteEngine>> {
    let meta = cas_root.join("meta.sqlite");
    if !meta.exists() {
        anyhow::bail!(
            "{RC_CAS_ROOT_MISSING}: no RABS metadata index at {} (boot rabsd first or pass --cas-root)",
            meta.display()
        );
    }
    Ok(SqlMetadataStore::open_inspection(&meta)?)
}

fn maintain<T>(
    root: &Path,
    command: &'static str,
    apply: impl FnOnce(&mut SqlMetadataStore<RusqliteEngine>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let cluster = match std::env::var("RABS_CLUSTER_ID") {
        Ok(cluster) if !cluster.trim().is_empty() => cluster,
        Err(std::env::VarError::NotPresent) => "local".to_owned(),
        _ => anyhow::bail!("RABS_CLUSTER_ID must be nonempty UTF-8"),
    };
    let initialize = command == "release-verdict record";
    if initialize {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder.create(root)?;
    } else if !root.join("meta.sqlite").try_exists()? {
        anyhow::bail!(
            "{RC_CAS_ROOT_MISSING}: no RABS metadata index in {}",
            root.display()
        );
    }
    #[cfg(unix)]
    let actor = {
        use std::os::unix::fs::MetadataExt as _;
        let uid = rustix::process::geteuid().as_raw();
        anyhow::ensure!(
            root.metadata()?.uid() == uid,
            "CAS root belongs to another user"
        );
        format!("uid={uid} pid={}", std::process::id())
    };
    #[cfg(not(unix))]
    let actor = format!("pid={}", std::process::id());
    SqlMetadataStore::with_offline_maintenance(root, &cluster, &actor, command, initialize, apply)
}

/// Quarantined `(object_key, store_path)` pairs, from one scan.
fn quarantined_set(
    store: &mut dyn RabsMetadataStore,
) -> Result<BTreeSet<(String, String)>, StoreError> {
    Ok(store
        .reconciliation_scan()?
        .into_iter()
        .filter(|row| row.quarantined)
        .map(|row| (row.object_key, row.store_path))
        .collect())
}

fn intersect_quarantine(
    locations: &[rabs_cas::gc::LocationRef],
    quarantined: &BTreeSet<(String, String)>,
) -> u64 {
    locations
        .iter()
        .filter(|loc| quarantined.contains(&(loc.object_key.clone(), loc.store_path.clone())))
        .count() as u64
}

/// Class of one object under `world` (mirrors the engine's default rule:
/// unlisted objects are cold committed results).
fn class_of(world: &GcWorld, object_key: &str) -> PolicyClass {
    world
        .policies
        .get(object_key)
        .map_or(PolicyClass::CommittedResult, |p: &ObjectPolicy| p.class)
}

/// Dry-run receipt over the H014 engine. Pure given store contents: the
/// engine guarantees identical plans on unchanged stores.
///
/// # Errors
/// Store errors from snapshot/scan queries.
pub fn plan_receipt(
    store: &mut dyn RabsMetadataStore,
    world: &GcWorld,
    mode: GcMode,
    max_listed: usize,
) -> Result<GcPlanReceipt, StoreError> {
    let seq = next_seq(store)?;
    let plan = gc::plan_gc(store, world, mode, seq)?;
    let quarantined = quarantined_set(store)?;

    // Per-location classification for LAYER summaries only; protection
    // and ordering remain entirely engine-owned.
    let mut layer_totals: BTreeMap<&'static str, (u64, u64)> = BTreeMap::new();
    for loc in &plan.reclaim {
        let entry = layer_totals
            .entry(layer_name(class_of(world, &loc.object_key)))
            .or_insert((0, 0));
        entry.0 += 1;
    }
    let mut reason_counts: BTreeMap<&'static str, u64> = BTreeMap::new();
    for (loc, reason) in &plan.protected {
        let entry = layer_totals
            .entry(layer_name(class_of(world, &loc.object_key)))
            .or_insert((0, 0));
        entry.1 += 1;
        *reason_counts.entry(reason_code_for(*reason)).or_insert(0) += 1;
    }

    let reclaim: Vec<LocationDto> = plan
        .reclaim
        .iter()
        .take(max_listed)
        .map(|l| LocationDto {
            object_key: l.object_key.clone(),
            store_path: l.store_path.clone(),
        })
        .collect();
    let protected: Vec<ProtectedDto> = plan
        .protected
        .iter()
        .take(max_listed)
        .map(|(l, r)| ProtectedDto {
            object_key: l.object_key.clone(),
            store_path: l.store_path.clone(),
            reason_code: reason_code_for(*r),
        })
        .collect();

    Ok(GcPlanReceipt {
        schema: PLAN_SCHEMA,
        mode: mode_str(mode),
        seq: plan.seq,
        budget: world.reclaim_budget,
        truncated: plan.truncated,
        reclaim_total: plan.reclaim.len() as u64,
        reclaim_truncated: plan.reclaim.len() > reclaim.len(),
        reclaim,
        protected_total: plan.protected.len() as u64,
        protected_truncated: plan.protected.len() > protected.len(),
        protected,
        reason_counts: reason_counts
            .into_iter()
            .map(|(reason_code, count)| ReasonCount { reason_code, count })
            .collect(),
        layers: layer_totals
            .into_iter()
            .map(|(layer, (reclaim, protected_locations))| LayerCount {
                layer,
                reclaim,
                protected_locations,
            })
            .collect(),
        quarantine_reclaim_candidates: intersect_quarantine(&plan.reclaim, &quarantined),
    })
}

/// Execute a freshly computed plan and return the actual reclaim receipt.
/// The engine records the persisted `gc_receipts` row.
///
/// # Errors
/// Store errors from planning, scanning, execution, or receipt recording.
pub fn run_receipt(
    store: &mut dyn RabsMetadataStore,
    world: &GcWorld,
    mode: GcMode,
    max_listed: usize,
) -> Result<GcRunReceipt, StoreError> {
    let seq = next_seq(store)?;
    let plan = gc::plan_gc(store, world, mode, seq)?;
    let quarantined = quarantined_set(store)?;
    let receipt = gc::execute_gc(store, &plan)?;
    Ok(execution_receipt(&plan, &receipt, &quarantined, max_listed))
}

fn execution_receipt(
    plan: &gc::GcPlan,
    receipt: &gc::GcExecutionReceipt,
    quarantined: &BTreeSet<(String, String)>,
    max_listed: usize,
) -> GcRunReceipt {
    let bounded = |locs: &[rabs_cas::gc::LocationRef]| {
        locs.iter()
            .take(max_listed)
            .map(|l| LocationDto {
                object_key: l.object_key.clone(),
                store_path: l.store_path.clone(),
            })
            .collect::<Vec<LocationDto>>()
    };

    GcRunReceipt {
        schema: RUN_SCHEMA,
        mode: mode_str(plan.mode),
        seq: plan.seq,
        planned: receipt.planned as u64,
        reclaimed_total: receipt.reclaimed.len() as u64,
        reclaimed: bounded(&receipt.reclaimed),
        reclaimed_truncated: receipt.reclaimed.len() > max_listed,
        skipped_total: receipt.skipped.len() as u64,
        skipped: bounded(&receipt.skipped),
        skipped_truncated: receipt.skipped.len() > max_listed,
        truncated: plan.truncated,
        quarantine_reclaimed: intersect_quarantine(&receipt.reclaimed, quarantined),
    }
}

fn run_physical_gc(
    root: &Path,
    request: &PhysicalGcRequest<'_>,
    ctx: &OutputContext,
) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        let receipt = physical_run_receipt(root, request)?;
        if ctx.is_json() || ctx.is_toon() {
            ctx.json(&ApiResponse::ok("rabs gc run", &receipt))?;
        } else {
            println!(
                "physical GC state={} mode={} unlinked_files={} unlinked_bytes={} retired_locations={} recovered_locations={}",
                receipt.state,
                receipt.mode,
                receipt.unlinked_files,
                receipt.unlinked_bytes,
                receipt.retired_locations,
                receipt.recovered_locations,
            );
            print_locations("UNLINKED", &receipt.unlinked);
            if receipt.unlinked_truncated {
                println!(
                    "UNLINKED ... listing truncated at {}",
                    receipt.unlinked.len()
                );
            }
            print_locations("RECOVERED", &receipt.recovered);
            if receipt.recovered_truncated {
                println!(
                    "RECOVERED ... listing truncated at {}",
                    receipt.recovered.len()
                );
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let PhysicalGcRequest {
            mode,
            protect,
            budget,
            reconciled,
            grace_secs,
            max_listed,
        } = request;
        let _ = (
            root, mode, protect, budget, reconciled, grace_secs, max_listed, ctx,
        );
        anyhow::bail!("STORAGE_GC_PHYSICAL_UNSUPPORTED: physical GC requires native Unix ownership")
    }
}

#[cfg(unix)]
fn physical_run_receipt(
    root: &Path,
    request: &PhysicalGcRequest<'_>,
) -> anyhow::Result<GcPhysicalRunReceipt> {
    use rabs_cas::blob_store::BlobStoreLayout;
    use rabs_cas::filesystem_inventory::OsFilesystem;
    use rabs_cas::physical_gc::{ReclaimContext, ReclaimOptions, ReclaimReport, Reclaimer};
    use std::os::unix::fs::MetadataExt as _;
    use std::time::Duration;

    anyhow::ensure!(
        request.budget <= MAX_PHYSICAL_RECLAIM_BUDGET,
        "STORAGE_GC_INVALID_LIMIT: physical GC budget must be 0..={MAX_PHYSICAL_RECLAIM_BUDGET}",
    );
    anyhow::ensure!(
        (1..=86_400).contains(&request.grace_secs),
        "STORAGE_GC_INVALID_GRACE: physical GC grace must be 1..=86400 seconds",
    );
    let cluster = match std::env::var("RABS_CLUSTER_ID") {
        Ok(cluster) if !cluster.trim().is_empty() => cluster,
        Err(std::env::VarError::NotPresent) => "local".to_owned(),
        _ => anyhow::bail!("RABS_CLUSTER_ID must be nonempty UTF-8"),
    };
    let uid = rustix::process::geteuid().as_raw();
    anyhow::ensure!(
        root.metadata()?.uid() == uid,
        "CAS root belongs to another user"
    );
    let actor = format!("uid={uid} pid={}", std::process::id());
    SqlMetadataStore::with_offline_reclamation(root, &cluster, &actor, |store, fence| {
        let layout = BlobStoreLayout::open_existing(&fence.root().join("blobs"))
            .map_err(|error| anyhow::anyhow!("physical GC layout: {error:?}"))?;
        let world = build_world(store, request.protect, request.budget, request.reconciled)?;
        if request.budget > 0 {
            // Finish the complete fallible inventory before marking or unlinking.
            // Do not run reconciliation here: missing locations with durable
            // unlink intents still need their exact recovery bindings.
            OsFilesystem::for_cas_root(fence.root(), &store.reconciliation_scan()?)
                .map_err(|error| anyhow::anyhow!("physical GC inventory refused: {error}"))?;
        }
        let verify = |store: &mut SqlMetadataStore<RusqliteEngine>| {
            fence.verify(store).map_err(|error| error.to_string())
        };
        let context = ReclaimContext {
            cas_root: fence.root(),
            layout: &layout,
            verify_owner: &verify,
        };
        let grace = Duration::from_secs(request.grace_secs);
        let mut collector = Reclaimer::default();
        let first = if store.active_authority()?.is_none() {
            ReclaimReport::deferred("no-authority")
        } else {
            collector
                .sweep(
                    store,
                    context,
                    ReclaimOptions {
                        grace,
                        limit: request.budget,
                        world: &world,
                        mode: request.mode,
                    },
                )
                .map_err(anyhow::Error::msg)?
        };
        // Recoveries consume the same command-wide physical-location budget.
        // A fresh collector cannot unlink present bytes in its first pass.
        let remaining = request
            .budget
            .saturating_sub(first.recovered_locations as usize);
        let mut reports = Vec::with_capacity(2);
        let observe_again = first.state == "completed"
            && first.observed > first.recovered_locations as usize
            && remaining > 0;
        reports.push(first);
        if observe_again {
            std::thread::sleep(grace);
            fence.verify(store)?;
            let fresh_world = build_world(store, request.protect, remaining, request.reconciled)?;
            match collector.sweep(
                store,
                context,
                ReclaimOptions {
                    grace,
                    limit: remaining,
                    world: &fresh_world,
                    mode: request.mode,
                },
            ) {
                Ok(report) => reports.push(report),
                Err(error) => anyhow::bail!(
                    "physical GC first pass recovered {} locations and retired {} metadata rows; second pass: {error}",
                    reports[0].recovered_locations,
                    reports[0].retired_locations,
                ),
            }
        }
        Ok(physical_execution_receipt(&reports, request))
    })
}

#[cfg(unix)]
fn physical_execution_receipt(
    reports: &[rabs_cas::physical_gc::ReclaimReport],
    request: &PhysicalGcRequest<'_>,
) -> GcPhysicalRunReceipt {
    let bounded = |locations: Vec<&gc::LocationRef>| {
        locations
            .into_iter()
            .take(request.max_listed)
            .map(|location| LocationDto {
                object_key: location.object_key.clone(),
                store_path: location.store_path.clone(),
            })
            .collect::<Vec<_>>()
    };
    let unlinked_files = reports.iter().map(|report| report.unlinked_files).sum();
    let recovered_locations = reports
        .iter()
        .map(|report| report.recovered_locations)
        .sum();
    let unlinked = bounded(reports.iter().flat_map(|report| &report.unlinked).collect());
    let recovered = bounded(
        reports
            .iter()
            .flat_map(|report| &report.recovered)
            .collect(),
    );
    GcPhysicalRunReceipt {
        schema: "rch.rabs-gc-physical-run.v1",
        state: reports.last().map_or("not-started", |report| report.state),
        mode: mode_str(request.mode),
        budget: request.budget,
        grace_secs: request.grace_secs,
        passes: reports
            .iter()
            .map(|report| GcPhysicalPassReceipt {
                seq: report.seq,
                state: report.state,
                observed: report.observed,
                unlinked_files: report.unlinked_files,
                unlinked_bytes: report.unlinked_bytes,
                recovered_locations: report.recovered_locations,
                retired_locations: report.retired_locations,
                retained: report.retained,
                truncated: report.truncated,
            })
            .collect(),
        unlinked_files,
        unlinked_bytes: reports.iter().map(|report| report.unlinked_bytes).sum(),
        recovered_locations,
        retired_locations: reports.iter().map(|report| report.retired_locations).sum(),
        unlinked_truncated: unlinked_files > unlinked.len() as u64,
        unlinked,
        recovered_truncated: recovered_locations > recovered.len() as u64,
        recovered,
    }
}

/// Prior runs, newest first, from persisted receipts.
///
/// # Errors
/// Store errors from the history query, or a malformed receipt row (the
/// schema is stable; a shape mismatch is surfaced, not guessed around).
pub fn history_receipt(
    store: &mut dyn RabsMetadataStore,
    limit: usize,
) -> Result<GcHistoryReceipt, StoreError> {
    let rows = store.query(
        "SELECT g.seq, g.mode, g.planned, g.reclaimed, g.skipped, g.truncated, d.reason \
         FROM gc_receipts g LEFT JOIN decision_receipts d \
         ON g.mode='physical-blob-v1' AND d.kind='rabs-physical-gc-summary-v1' \
         AND d.subject='gc' AND d.seq=g.seq \
         ORDER BY g.seq DESC, g.id DESC LIMIT ?1",
        &[SqlValue::Int(i64::try_from(limit).unwrap_or(i64::MAX))],
    )?;
    let mut entries = Vec::with_capacity(rows.len());
    for row in rows {
        let mut cols = row.into_iter();
        let Some(SqlValue::Int(seq)) = cols.next() else {
            return Err(StoreError::Backend(
                "gc_receipts.seq missing or not an integer".to_owned(),
            ));
        };
        let Some(SqlValue::Text(mode)) = cols.next() else {
            return Err(StoreError::Backend(
                "gc_receipts.mode missing or not text".to_owned(),
            ));
        };
        // A fixed-size array pattern always matches; the counters are
        // Option<SqlValue> and mapped to 0 below when absent.
        let numbers = [cols.next(), cols.next(), cols.next()];
        let [planned, reclaimed, skipped] = numbers.map(|v| match v {
            Some(SqlValue::Int(n)) => u64::try_from(n.max(0)).unwrap_or(0),
            _ => 0,
        });
        let truncated = matches!(cols.next(), Some(SqlValue::Int(1)));
        let physical = mode == "physical-blob-v1";
        let detail = match cols.next() {
            Some(SqlValue::Text(text)) if physical => {
                let value: serde_json::Value = serde_json::from_str(&text).map_err(|error| {
                    StoreError::Corruption(format!("invalid physical GC history: {error}"))
                })?;
                if value
                    .get("unlinked_files")
                    .and_then(serde_json::Value::as_u64)
                    != Some(reclaimed)
                {
                    return Err(StoreError::Corruption(
                        "physical GC history count mismatch".into(),
                    ));
                }
                let number = |key: &str| {
                    value
                        .get(key)
                        .and_then(serde_json::Value::as_u64)
                        .ok_or_else(|| {
                            StoreError::Corruption(format!("invalid physical GC history {key}"))
                        })
                };
                Some((
                    number("unlinked_bytes")?,
                    number("recovered_locations")?,
                    number("retired_locations")?,
                ))
            }
            Some(SqlValue::Null) | None => None,
            _ => {
                return Err(StoreError::Corruption(
                    "unexpected physical GC history detail".into(),
                ));
            }
        };
        entries.push(GcHistoryEntry {
            seq: u64::try_from(seq.max(0)).unwrap_or(0),
            mode,
            planned,
            reclaimed,
            skipped,
            truncated,
            unaccounted: i64::try_from(planned).unwrap_or(i64::MAX)
                - i64::try_from(reclaimed).unwrap_or(i64::MAX)
                - i64::try_from(skipped).unwrap_or(i64::MAX),
            reclaim_unit: if physical {
                "files"
            } else {
                "metadata-locations"
            },
            unlinked_files: if physical { reclaimed } else { 0 },
            unlinked_bytes: if physical {
                detail.map(|value| value.0)
            } else {
                Some(0)
            },
            recovered_locations: if physical {
                detail.map(|value| value.1)
            } else {
                Some(0)
            },
            retired_locations: if physical {
                detail.map(|value| value.2)
            } else {
                Some(reclaimed)
            },
        });
    }
    Ok(GcHistoryReceipt {
        schema: HISTORY_SCHEMA,
        count: entries.len() as u64,
        entries,
    })
}

fn print_plan(receipt: &GcPlanReceipt) {
    println!(
        "plan seq={} mode={} budget={} reclaim={} protected={} truncated={}",
        receipt.seq,
        receipt.mode,
        receipt.budget,
        receipt.reclaim_total,
        receipt.protected_total,
        receipt.truncated
    );
    print_locations("RECLAIM", &receipt.reclaim);
    if receipt.reclaim_truncated {
        println!("RECLAIM ... listing truncated at {}", receipt.reclaim.len());
    }
    for p in &receipt.protected {
        println!(
            "PROTECTED {} {} {}",
            p.reason_code, p.object_key, p.store_path
        );
    }
    if receipt.protected_truncated {
        println!(
            "PROTECTED ... listing truncated at {}",
            receipt.protected.len()
        );
    }
    for rc in &receipt.reason_counts {
        println!("REASON {} count={}", rc.reason_code, rc.count);
    }
    if receipt.quarantine_reclaim_candidates > 0 {
        println!(
            "{} count={}",
            RC_QUARANTINE_RECLAIM_CANDIDATE, receipt.quarantine_reclaim_candidates
        );
    }
}

/// One line per reclaimed-or-skipped location, prefixed by its section label.
fn print_locations(label: &str, locations: &[LocationDto]) {
    for location in locations {
        println!("{label} {} {}", location.object_key, location.store_path);
    }
}

fn print_run(receipt: &GcRunReceipt) {
    println!(
        "run seq={} mode={} planned={} reclaimed={} skipped={} truncated={}",
        receipt.seq,
        receipt.mode,
        receipt.planned,
        receipt.reclaimed_total,
        receipt.skipped_total,
        receipt.truncated
    );
    print_locations("RECLAIMED", &receipt.reclaimed);
    if receipt.reclaimed_truncated {
        println!(
            "RECLAIMED ... listing truncated at {}",
            receipt.reclaimed.len()
        );
    }
    print_locations("SKIPPED", &receipt.skipped);
    if receipt.skipped_truncated {
        println!("SKIPPED ... listing truncated at {}", receipt.skipped.len());
    }
    if receipt.quarantine_reclaimed > 0 {
        println!(
            "{} count={}",
            RC_QUARANTINE_RECLAIM_CANDIDATE, receipt.quarantine_reclaimed
        );
    }
}

fn print_history(receipt: &GcHistoryReceipt) {
    println!("history count={}", receipt.count);
    for e in &receipt.entries {
        println!(
            "run seq={} mode={} planned={} reclaimed={} unit={} skipped={} truncated={} unaccounted={}",
            e.seq,
            e.mode,
            e.planned,
            e.reclaimed,
            e.reclaim_unit,
            e.skipped,
            e.truncated,
            e.unaccounted
        );
        if e.reclaim_unit == "files" {
            println!(
                "PHYSICAL unlinked_files={} unlinked_bytes={} retired_locations={} recovered_locations={}",
                e.unlinked_files,
                e.unlinked_bytes
                    .map_or_else(|| "unknown".into(), |value| value.to_string()),
                e.retired_locations
                    .map_or_else(|| "unknown".into(), |value| value.to_string()),
                e.recovered_locations
                    .map_or_else(|| "unknown".into(), |value| value.to_string()),
            );
        }
    }
}

/// Entry point for `rch rabs gc <action>`.
///
/// # Errors
/// Propagates store/mount/parse failures under the caller's exit-code
/// convention.
pub async fn run_gc(action: GcAction, ctx: &OutputContext) -> anyhow::Result<()> {
    run_gc_inner(action, ctx).await
}

async fn run_gc_inner(action: GcAction, ctx: &OutputContext) -> anyhow::Result<()> {
    match action {
        GcAction::Plan {
            cas_root,
            mode,
            protect,
            budget,
            reconciled,
            max_listed,
        } => {
            let parsed = parse_mode(mode.as_deref())?;
            let mut store = open_store(&resolve_cas_root(cas_root.as_deref())?)?;
            let world = build_world(
                &mut store,
                &protect,
                budget.unwrap_or(DEFAULT_RECLAIM_BUDGET),
                reconciled,
            )?;
            let receipt = plan_receipt(&mut store, &world, parsed, max_listed)?;
            if ctx.is_json() || ctx.is_toon() {
                ctx.json(&ApiResponse::ok("rabs gc plan", &receipt))?;
            } else {
                print_plan(&receipt);
            }
        }
        GcAction::Run {
            cas_root,
            mode,
            protect,
            budget,
            reconciled,
            max_listed,
            physical,
            grace_secs,
        } => {
            let parsed = parse_mode(mode.as_deref())?;
            let root = resolve_cas_root(cas_root.as_deref())?;
            if physical {
                run_physical_gc(
                    &root,
                    &PhysicalGcRequest {
                        mode: parsed,
                        protect: &protect,
                        budget: budget.unwrap_or(DEFAULT_RECLAIM_BUDGET),
                        reconciled,
                        grace_secs: grace_secs.unwrap_or(DEFAULT_PHYSICAL_GRACE_SECS),
                        max_listed,
                    },
                    ctx,
                )?;
                return Ok(());
            }
            let receipt = maintain(&root, "gc run", |store| {
                let world = build_world(
                    store,
                    &protect,
                    budget.unwrap_or(DEFAULT_RECLAIM_BUDGET),
                    reconciled,
                )?;
                Ok(run_receipt(store, &world, parsed, max_listed)?)
            })?;
            if ctx.is_json() || ctx.is_toon() {
                ctx.json(&ApiResponse::ok("rabs gc run", &receipt))?;
            } else {
                print_run(&receipt);
            }
        }
        GcAction::History { cas_root, limit } => {
            let mut store = open_store(&resolve_cas_root(cas_root.as_deref())?)?;
            let receipt = history_receipt(
                &mut store,
                limit
                    .unwrap_or(DEFAULT_HISTORY_LIMIT)
                    .min(MAX_HISTORY_LIMIT),
            )?;
            if ctx.is_json() || ctx.is_toon() {
                ctx.json(&ApiResponse::ok("rabs gc history", &receipt))?;
            } else {
                print_history(&receipt);
            }
        }
    }
    Ok(())
}

/// Entry point for `rch rabs worker reconcile <worker>` (R006).
///
/// # Errors
/// Propagates store/mount failures under the caller's exit-code
/// convention.
pub async fn run_worker_reconcile(
    worker: String,
    cas_root: Option<PathBuf>,
    ctx: &OutputContext,
) -> anyhow::Result<()> {
    let root = resolve_cas_root(cas_root.as_deref())?;
    let report = maintain(&root, "worker reconcile", |store| {
        worker_reconcile_receipt(store, &root, &worker)
    })?;
    if ctx.is_json() || ctx.is_toon() {
        ctx.json(&ApiResponse::ok(
            "rabs worker reconcile",
            &JsonReport::of(&report),
        ))?;
    } else {
        print_worker_report(&report);
    }
    Ok(())
}

/// Entry point for `rch rabs doctor` (R006, read-only half).
///
/// # Errors
/// Propagates store/mount failures under the caller's exit-code
/// convention.
pub async fn run_doctor(
    cas_root: Option<PathBuf>,
    min_seq_lag: u64,
    ctx: &OutputContext,
) -> anyhow::Result<()> {
    let root = resolve_cas_root(cas_root.as_deref())?;
    let mut store = open_store(&root)?;
    let now_seq = operations_watermark(&mut store)?;
    let proposals = rabs_cas::worker_reconcile::find_stale_state(&mut store, now_seq, min_seq_lag)?;
    if ctx.is_json() || ctx.is_toon() {
        let shim: Vec<JsonProposal> = proposals.iter().map(JsonProposal::of).collect();
        ctx.json(&ApiResponse::ok("rabs doctor", &shim))?;
    } else if proposals.is_empty() {
        println!("rabs doctor: no stale operations or expired-looking pins");
    } else {
        println!("rabs doctor: {} proposed resolution(s):", proposals.len());
        for p in &proposals {
            println!("  {} -> {}", p.target, p.action);
            println!("      {}", p.remediation);
        }
    }
    Ok(())
}

/// Entry point for `rch rabs inventory` (K010).
///
/// # Errors
/// Propagates store/mount failures under the caller's exit-code
/// convention.
pub async fn run_inventory(
    cas_root: Option<PathBuf>,
    l2_root: Option<PathBuf>,
    allow_namespace: Vec<String>,
    ctx: &OutputContext,
) -> anyhow::Result<()> {
    let root = resolve_cas_root(cas_root.as_deref())?;
    let mut store = open_store(&root)?;
    let l2 = l2_root.unwrap_or_else(default_l2_root);
    let policy = rabs_cas::cache_inventory::NamespacePolicy::allowing(allow_namespace.clone());
    let l1_snapshot = rabs_cas::cache_inventory::read_l1_snapshot(&root);
    let report =
        rabs_cas::cache_inventory::build_report_with_l1(&mut store, l1_snapshot, &l2, &policy)?;

    if ctx.is_json() || ctx.is_toon() {
        ctx.json(&ApiResponse::ok(
            "rabs inventory",
            &JsonInventory::of(&report),
        ))?;
    } else {
        print_inventory(&report);
    }
    Ok(())
}

fn default_l2_root() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME") {
        PathBuf::from(home).join(".cache").join("rch")
    } else {
        PathBuf::from("/tmp")
    }
}

#[derive(Debug, Serialize)]
struct JsonInventory {
    l1_present: bool,
    l1_capacity: Option<usize>,
    l1_live_entries: Option<usize>,
    l1_hits: Option<u64>,
    l1_misses: Option<u64>,
    l1_evictions: Option<u64>,
    restricted_project_count: u32,
    visible_projects: Vec<String>,
    toolchain_workers: Vec<String>,
    action_entries: u64,
}

impl JsonInventory {
    fn of(r: &rabs_cas::cache_inventory::CacheInventoryReport) -> Self {
        Self {
            l1_present: r.l1.is_some(),
            l1_capacity: r.l1.as_ref().map(|l| l.capacity),
            l1_live_entries: r.l1.as_ref().map(|l| l.live_entries),
            l1_hits: r.l1.as_ref().map(|l| l.stats.hits),
            l1_misses: r.l1.as_ref().map(|l| l.stats.misses),
            l1_evictions: r.l1.as_ref().map(|l| l.stats.evictions),
            restricted_project_count: r.restricted_project_count,
            visible_projects: r.l2_visible.iter().map(|p| p.project.clone()).collect(),
            toolchain_workers: r.toolchains.iter().map(|t| t.worker.clone()).collect(),
            action_entries: r.store.action_entries,
        }
    }
}

fn print_inventory(report: &rabs_cas::cache_inventory::CacheInventoryReport) {
    match &report.l1 {
        Some(l1) => println!(
            "L1 edge cache: capacity {}, live entries {}, hits {}, misses {}, evictions {}",
            l1.capacity, l1.live_entries, l1.stats.hits, l1.stats.misses, l1.stats.evictions
        ),
        None => println!("L1 edge cache: no live daemon snapshot found"),
    }
    for p in &report.l2_visible {
        println!("L2 project {}: {} result dir(s)", p.project, p.hash_dirs);
    }
    println!(
        "restricted projects (names hidden): {}",
        report.restricted_project_count
    );
    for t in &report.toolchains {
        println!("toolchains on {}: {}", t.worker, t.toolchains.join(", "));
    }
    println!(
        "store: {} action entries, {} workers with recorded capabilities",
        report.store.action_entries, report.store.workers_with_capabilities
    );
}

/// Operations lagging the live-progress watermark by more than this are
/// stale by default.
pub const DEFAULT_MIN_SEQ_LAG: u64 = 1_000;

fn operations_watermark<E: rabs_cas::metadata_store::SqlEngine>(
    store: &mut rabs_cas::metadata_store::SqlMetadataStore<E>,
) -> anyhow::Result<u64> {
    Ok(store.operation_update_high_water()?)
}

/// Capture a complete physical inventory before ending any worker session or
/// removing location/tombstone metadata. The caller holds `maintain` ownership
/// throughout capture, reconciliation and the durable maintenance receipt.
fn worker_reconcile_receipt(
    store: &mut SqlMetadataStore<RusqliteEngine>,
    root: &Path,
    worker: &str,
) -> anyhow::Result<rabs_cas::worker_reconcile::WorkerReconcileReport> {
    let root = std::fs::canonicalize(root)?;
    let rows = store.reconciliation_scan()?;
    let filesystem = rabs_cas::filesystem_inventory::OsFilesystem::for_cas_root(&root, &rows)
        .map_err(anyhow::Error::msg)?;
    let now_seq = operations_watermark(store)?;
    Ok(rabs_cas::worker_reconcile::reconcile_worker(
        store,
        &filesystem,
        worker,
        now_seq,
        DEFAULT_MIN_SEQ_LAG,
    )?)
}

#[derive(Debug, Serialize)]
struct JsonProposal {
    target: String,
    action: String,
    remediation: String,
}

impl JsonProposal {
    fn of(p: &rabs_cas::worker_reconcile::ProposedResolution) -> Self {
        Self {
            target: p.target.clone(),
            action: p.action.clone(),
            remediation: p.remediation.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
struct JsonReport {
    worker: String,
    sessions_ended: u32,
    repaired_count: usize,
    reported_orphans: Vec<String>,
    serving_allowed: bool,
    stale_operations: Vec<JsonProposal>,
    proposals: Vec<JsonProposal>,
}

impl JsonReport {
    fn of(r: &rabs_cas::worker_reconcile::WorkerReconcileReport) -> Self {
        Self {
            worker: r.worker.clone(),
            sessions_ended: r.sessions_ended,
            repaired_count: r.repaired.len(),
            reported_orphans: r.reported_orphans.clone(),
            serving_allowed: matches!(
                r.serving,
                rabs_cas::startup_reconciliation::ServingDecision::Allowed
            ),
            stale_operations: r
                .stale_operations
                .iter()
                .map(operation_json_proposal)
                .collect(),
            proposals: r.proposals.iter().map(JsonProposal::of).collect(),
        }
    }
}

fn operation_json_proposal(op: &rabs_cas::worker_reconcile::StaleOperation) -> JsonProposal {
    JsonProposal {
        target: format!("operation:{}", op.id_hex),
        action: format!("update_operation_state({}, \"abandoned\")", op.id_hex),
        remediation: format!("non-terminal '{}' untouched for {} seqs", op.state, op.lag),
    }
}

fn print_worker_report(report: &rabs_cas::worker_reconcile::WorkerReconcileReport) {
    println!(
        "worker reconcile {}: {} session(s) ended, {} location drift repaired, \
         {} orphan(s) reported, serving {}",
        report.worker,
        report.sessions_ended,
        report.repaired.len(),
        report.reported_orphans.len(),
        if matches!(
            report.serving,
            rabs_cas::startup_reconciliation::ServingDecision::Allowed
        ) {
            "allowed"
        } else {
            "REFUSED"
        }
    );
    if report.proposals.is_empty() {
        println!("  no stale operations or expired-looking pins");
    } else {
        println!("  proposed resolution(s): {}", report.proposals.len());
        for p in &report.proposals {
            println!("    {} -> {}", p.target, p.action);
            println!("        {}", p.remediation);
        }
    }
}

/// Schema identifier for `rch rabs release-verdict` receipts (`bd-dockb`).
const RELEASE_VERDICT_SCHEMA: &str = "rch.rabs-release-verdict.v1";

/// Serialized durable [`rabs_protocol::release_authorization::ReleaseVerdict`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JsonReleaseVerdict {
    pub build: String,
    pub corpus: String,
    pub replayed: u64,
    pub explained: u64,
    pub evaluated_at_unix_micros: i64,
    pub maximum_age_micros: Option<u64>,
    pub clock_uncertainty_micros: u64,
    pub coordinator_clock_epoch: u64,
}

impl From<&rabs_protocol::release_authorization::ReleaseVerdict> for JsonReleaseVerdict {
    fn from(v: &rabs_protocol::release_authorization::ReleaseVerdict) -> Self {
        Self {
            build: v.build.clone(),
            corpus: v.corpus.clone(),
            replayed: v.replayed,
            explained: v.explained,
            evaluated_at_unix_micros: v.validity.evaluated_at_unix_micros,
            maximum_age_micros: v.validity.maximum_age_micros,
            clock_uncertainty_micros: v.validity.clock_uncertainty_micros,
            coordinator_clock_epoch: v.validity.coordinator_clock_epoch,
        }
    }
}

/// Receipt emitted by `rch rabs release-verdict show` and `record` (`bd-dockb`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReleaseVerdictReceipt {
    pub schema: &'static str,
    pub cas_root: String,
    pub build: String,
    pub standing: &'static str,
    pub permits_advisory: bool,
    pub permits_required: bool,
    pub evaluated_at_unix_micros: i64,
    pub clock_epoch: u64,
    pub verdict: Option<JsonReleaseVerdict>,
}

fn current_unix_micros() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
}

fn build_release_verdict_receipt(
    store: &mut dyn RabsMetadataStore,
    cas_root: &Path,
    build: &str,
    now_unix_micros: i64,
    clock_epoch: u64,
) -> anyhow::Result<ReleaseVerdictReceipt> {
    use rabs_protocol::release_authorization::{ReleaseAuthorizationMode, authorization};

    let stored = store
        .release_verdict(build)
        .map_err(|e| anyhow::anyhow!("read release verdict: {e:?}"))?;
    let standing = authorization(stored.as_ref(), build, now_unix_micros, clock_epoch);
    Ok(ReleaseVerdictReceipt {
        schema: RELEASE_VERDICT_SCHEMA,
        cas_root: cas_root.display().to_string(),
        build: build.to_owned(),
        standing: standing.token(),
        permits_advisory: standing.permits_serving(ReleaseAuthorizationMode::Advisory),
        permits_required: standing.permits_serving(ReleaseAuthorizationMode::Required),
        evaluated_at_unix_micros: now_unix_micros,
        clock_epoch,
        verdict: stored.as_ref().map(JsonReleaseVerdict::from),
    })
}

fn record_and_verify_release_verdict(
    cas_root: &Path,
    verdict: &rabs_protocol::release_authorization::ReleaseVerdict,
    now_unix_micros: i64,
    clock_epoch: u64,
) -> anyhow::Result<ReleaseVerdictReceipt> {
    if verdict.build.trim().is_empty() {
        anyhow::bail!("release verdict build identity must not be empty");
    }
    if verdict.corpus.trim().is_empty() {
        anyhow::bail!("release verdict corpus identity must not be empty");
    }
    if verdict.replayed == 0 {
        anyhow::bail!(
            "release verdict requires replayed > 0 (zero replayed records can never authorize serving)"
        );
    }
    // Validate before bootstrapping a missing index. A rejected request
    // should leave the next operator with the same filesystem they started with.
    maintain(cas_root, "release-verdict record", |store| {
        store
            .record_release_verdict(verdict)
            .map_err(|e| anyhow::anyhow!("record release verdict: {e:?}"))?;
        build_release_verdict_receipt(
            store,
            cas_root,
            &verdict.build,
            now_unix_micros,
            clock_epoch,
        )
    })
}

fn print_release_verdict(receipt: &ReleaseVerdictReceipt) {
    println!(
        "release verdict [{}]: build={} standing={} (advisory={}, required={})",
        receipt.cas_root,
        receipt.build,
        receipt.standing,
        if receipt.permits_advisory {
            "permitted"
        } else {
            "refused"
        },
        if receipt.permits_required {
            "permitted"
        } else {
            "refused"
        },
    );
    if let Some(v) = &receipt.verdict {
        println!(
            "  corpus={} replayed={} explained={} evaluated_at_us={} max_age_us={:?} epoch={}",
            v.corpus,
            v.replayed,
            v.explained,
            v.evaluated_at_unix_micros,
            v.maximum_age_micros,
            v.coordinator_clock_epoch,
        );
    } else {
        println!(
            "  no verdict recorded for build {} (run `rch rabs release-verdict record ...`)",
            receipt.build
        );
    }
}

/// Entry point for `rch rabs release-verdict <action>` (`bd-dockb`).
///
/// # Errors
/// Propagates store and validation failures under the caller's exit-code
/// convention.
pub async fn run_release_verdict(
    action: ReleaseVerdictAction,
    ctx: &OutputContext,
) -> anyhow::Result<()> {
    match action {
        ReleaseVerdictAction::Show {
            cas_root,
            build,
            now_micros,
            clock_epoch,
        } => {
            let root = resolve_cas_root(cas_root.as_deref())?;
            let mut store = open_store(&root)?;
            let build =
                build.unwrap_or_else(rabs_protocol::release_authorization::default_build_identity);
            let now = now_micros.unwrap_or_else(current_unix_micros);
            let receipt =
                build_release_verdict_receipt(&mut store, &root, &build, now, clock_epoch)?;
            if ctx.is_json() || ctx.is_toon() {
                ctx.json(&ApiResponse::ok("rabs release-verdict show", &receipt))?;
            } else {
                print_release_verdict(&receipt);
            }
            Ok(())
        }
        ReleaseVerdictAction::Record {
            cas_root,
            build,
            corpus,
            replayed,
            explained,
            max_age_secs,
            evaluated_at_micros,
            clock_uncertainty_micros,
            clock_epoch,
        } => {
            let root = resolve_cas_root(cas_root.as_deref())?;
            let build =
                build.unwrap_or_else(rabs_protocol::release_authorization::default_build_identity);
            let evaluated_at = evaluated_at_micros.unwrap_or_else(current_unix_micros);
            let maximum_age_micros = max_age_secs.map(|s| s.saturating_mul(1_000_000));
            let verdict = rabs_protocol::release_authorization::ReleaseVerdict {
                build,
                corpus,
                replayed,
                explained,
                validity: rabs_protocol::serving::ServingValidity {
                    evaluated_at_unix_micros: evaluated_at,
                    maximum_age_micros,
                    clock_uncertainty_micros,
                    coordinator_clock_epoch: clock_epoch,
                },
            };
            let receipt =
                record_and_verify_release_verdict(&root, &verdict, evaluated_at, clock_epoch)?;
            if ctx.is_json() || ctx.is_toon() {
                ctx.json(&ApiResponse::ok("rabs release-verdict record", &receipt))?;
            } else {
                print_release_verdict(&receipt);
            }
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------
// R004: CAS verify, locate, and quarantine list/inspect/release commands
// ---------------------------------------------------------------------

const VERIFY_SCHEMA: &str = "rch.rabs-cas-verify.v1";
const LOCATE_SCHEMA: &str = "rch.rabs-cas-locate.v1";
const QUARANTINE_LIST_SCHEMA: &str = "rch.rabs-quarantine-list.v1";
const QUARANTINE_INSPECT_SCHEMA: &str = "rch.rabs-quarantine-inspect.v1";
const QUARANTINE_RELEASE_SCHEMA: &str = "rch.rabs-quarantine-release.v1";

/// Receipt emitted by `rch rabs verify` (R004 / H023).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CasVerifyReceipt {
    pub schema: &'static str,
    pub cas_root: String,
    pub scanned_locations: usize,
    pub healthy_locations: usize,
    pub quarantined_locations: Vec<String>,
    pub repaired_locations: Vec<String>,
    pub escalated_logical_objects: Vec<String>,
}

/// Replica location row emitted by `rch rabs locate` (R004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocatedReplicaDto {
    pub store_path: String,
    pub encoding_profile: String,
    /// True only when this observation read and verified raw bytes.
    pub verified_raw: bool,
    pub quarantined: bool,
    pub exists_on_disk: bool,
}

/// Receipt emitted by `rch rabs locate <object_key>` (R004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CasLocateReceipt {
    pub schema: &'static str,
    pub object_key: String,
    pub logical_quarantined: bool,
    pub replicas: Vec<LocatedReplicaDto>,
}

/// Serialized quarantine row for `rch rabs quarantine` (R004 / H012).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QuarantineEntryDto {
    pub scope: String,
    pub subject: String,
    pub reason: String,
}

impl From<&rabs_cas::materialization::QuarantineRow> for QuarantineEntryDto {
    fn from(row: &rabs_cas::materialization::QuarantineRow) -> Self {
        Self {
            scope: row.scope.as_str().to_owned(),
            subject: row.subject.clone(),
            reason: row.reason.clone(),
        }
    }
}

/// Receipt emitted by `rch rabs quarantine list` (R004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QuarantineListReceipt {
    pub schema: &'static str,
    pub count: usize,
    pub entries: Vec<QuarantineEntryDto>,
}

/// Receipt emitted by `rch rabs quarantine inspect` (R004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QuarantineInspectReceipt {
    pub schema: &'static str,
    pub scope: String,
    pub subject: String,
    pub quarantined: bool,
    pub entry: Option<QuarantineEntryDto>,
}

/// Successful byte verification leaves the incident on hold.
#[derive(Debug, Serialize)]
struct QuarantineVerification {
    schema: &'static str,
    scope: &'static str,
    subject: String,
    repair_receipt_id: String,
}

/// Receipt emitted by `rch rabs quarantine release` (R004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QuarantineReleaseReceipt {
    pub schema: &'static str,
    pub scope: String,
    pub subject: String,
    pub repair_receipt_id: String,
    pub seq: u64,
    pub released: bool,
}

fn parse_quarantine_scope(
    scope: &str,
) -> anyhow::Result<rabs_cas::metadata_store::QuarantineScope> {
    rabs_cas::metadata_store::QuarantineScope::from_str_name(&scope.to_ascii_lowercase())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "invalid quarantine scope '{scope}' (expected location|logical-object|action-entry)"
            )
        })
}

/// Compute the `rch rabs verify` receipt over `store` (R004 / H023).
pub fn verify_cas_receipt(
    store: &mut dyn RabsMetadataStore,
    cas_root: &Path,
) -> anyhow::Result<CasVerifyReceipt> {
    let seq = next_seq(store).map_err(|e| anyhow::anyhow!("allocate verify seq: {e:?}"))?;
    let report = rabs_cas::materialization::scrub_and_repair_locations(store, seq)
        .map_err(|e| anyhow::anyhow!("CAS verify/scrub failed: {e:?}"))?;
    Ok(CasVerifyReceipt {
        schema: VERIFY_SCHEMA,
        cas_root: cas_root.display().to_string(),
        scanned_locations: report.scanned_locations,
        healthy_locations: report.healthy_locations,
        quarantined_locations: report.quarantined_locations,
        repaired_locations: report.repaired_locations,
        escalated_logical_objects: report.escalated_logical_objects,
    })
}

/// Compute the `rch rabs locate <object_key>` receipt over `store` (R004).
pub fn locate_object_receipt(
    store: &mut dyn RabsMetadataStore,
    object_key: &str,
) -> anyhow::Result<CasLocateReceipt> {
    let rows = store
        .query(
            "SELECT store_path, encoding, quarantined \
             FROM object_locations WHERE object_key = ?1 ORDER BY store_path ASC",
            &[SqlValue::Text(object_key.to_owned())],
        )
        .map_err(|e| anyhow::anyhow!("query object_locations: {e:?}"))?;
    let mut replicas = Vec::with_capacity(rows.len());
    for row in rows {
        if let [
            SqlValue::Text(store_path),
            SqlValue::Text(encoding_profile),
            SqlValue::Int(quarantined),
        ] = row.as_slice()
        {
            let backing_path = if encoding_profile == rabs_cas::pack::PACK_PROFILE_V1 {
                store_path
                    .rsplit_once('#')
                    .map_or(store_path.as_str(), |(pack_path, _)| pack_path)
            } else {
                store_path.as_str()
            };
            let exists_on_disk = Path::new(backing_path).exists();
            replicas.push(LocatedReplicaDto {
                store_path: store_path.clone(),
                encoding_profile: encoding_profile.clone(),
                verified_raw: encoding_profile == rabs_cas::blob_store::RAW_PROFILE_V1
                    && rabs_cas::materialization::verify_file_matches_object_key(
                        store_path, object_key,
                    ),
                quarantined: *quarantined != 0,
                exists_on_disk,
            });
        }
    }
    let logical_quarantined = rabs_cas::materialization::inspect_quarantine(
        store,
        rabs_cas::metadata_store::QuarantineScope::LogicalObject,
        object_key,
    )
    .map_err(|e| anyhow::anyhow!("inspect logical quarantine: {e:?}"))?
    .is_some();

    Ok(CasLocateReceipt {
        schema: LOCATE_SCHEMA,
        object_key: object_key.to_owned(),
        logical_quarantined,
        replicas,
    })
}

/// Compute the `rch rabs quarantine list` receipt over `store` (R004).
pub fn quarantine_list_receipt(
    store: &mut dyn RabsMetadataStore,
    scope: Option<&str>,
) -> anyhow::Result<QuarantineListReceipt> {
    let parsed_scope = match scope {
        Some(s) => Some(parse_quarantine_scope(s)?),
        None => None,
    };
    let rows = rabs_cas::materialization::list_quarantines(store, parsed_scope)
        .map_err(|e| anyhow::anyhow!("list quarantines: {e:?}"))?;
    let entries: Vec<QuarantineEntryDto> = rows.iter().map(QuarantineEntryDto::from).collect();
    Ok(QuarantineListReceipt {
        schema: QUARANTINE_LIST_SCHEMA,
        count: entries.len(),
        entries,
    })
}

/// Compute the `rch rabs quarantine inspect` receipt over `store` (R004).
pub fn quarantine_inspect_receipt(
    store: &mut dyn RabsMetadataStore,
    scope: &str,
    subject: &str,
) -> anyhow::Result<QuarantineInspectReceipt> {
    let parsed_scope = parse_quarantine_scope(scope)?;
    let row = rabs_cas::materialization::inspect_quarantine(store, parsed_scope, subject)
        .map_err(|e| anyhow::anyhow!("inspect quarantine: {e:?}"))?;
    let entry = row.as_ref().map(QuarantineEntryDto::from);
    Ok(QuarantineInspectReceipt {
        schema: QUARANTINE_INSPECT_SCHEMA,
        scope: parsed_scope.as_str().to_owned(),
        subject: subject.to_owned(),
        quarantined: entry.is_some(),
        entry,
    })
}

fn repair_error(error: StoreError) -> anyhow::Error {
    if matches!(error, StoreError::QuarantineRequiresRepair) {
        return ApiError {
            message: "No verified replacement for this quarantine incident".into(),
            details: Some("QuarantineRequiresRepair".into()),
            remediation: vec![
                "Inspect the exact scope and subject with rch rabs quarantine inspect".into(),
                "For a checksum failure, restore and verify the location before the logical object. Use the ID from rch rabs quarantine verify".into(),
                "Byte verification cannot release action, trust or collision holds".into(),
            ],
            ..ApiError::from_code(ErrorCode::ConfigValidationError)
        }
        .into();
    }
    error.into()
}

/// Execute `rch rabs quarantine release` against the current scoped incident.
pub fn quarantine_release_receipt(
    store: &mut dyn RabsMetadataStore,
    scope: &str,
    subject: &str,
    repair_receipt_id: &str,
    seq: Option<u64>,
) -> anyhow::Result<QuarantineReleaseReceipt> {
    let parsed_scope = parse_quarantine_scope(scope)?;
    let release_seq = match seq {
        Some(s) => s,
        None => next_seq(store).map_err(|e| anyhow::anyhow!("allocate release seq: {e:?}"))?,
    };
    let released = store
        .release_quarantine_with_receipt(parsed_scope, subject, repair_receipt_id, release_seq)
        .map_err(repair_error)?;
    Ok(QuarantineReleaseReceipt {
        schema: QUARANTINE_RELEASE_SCHEMA,
        scope: parsed_scope.as_str().to_owned(),
        subject: subject.to_owned(),
        repair_receipt_id: repair_receipt_id.to_owned(),
        seq: release_seq,
        released,
    })
}

/// Entry point for `rch rabs verify` (R004).
pub async fn run_verify(cas_root: Option<PathBuf>, ctx: &OutputContext) -> anyhow::Result<()> {
    let root = resolve_cas_root(cas_root.as_deref())?;
    let receipt = maintain(&root, "verify", |store| verify_cas_receipt(store, &root))?;
    if ctx.is_json() || ctx.is_toon() {
        ctx.json(&ApiResponse::ok("rabs verify", &receipt))?;
    } else {
        println!(
            "rabs verify [{}]: scanned={} healthy={} quarantined={} repaired={} escalated={}",
            receipt.cas_root,
            receipt.scanned_locations,
            receipt.healthy_locations,
            receipt.quarantined_locations.len(),
            receipt.repaired_locations.len(),
            receipt.escalated_logical_objects.len(),
        );
    }
    Ok(())
}

/// Entry point for `rch rabs locate <object_key>` (R004).
pub async fn run_locate(
    object_key: String,
    cas_root: Option<PathBuf>,
    ctx: &OutputContext,
) -> anyhow::Result<()> {
    let root = resolve_cas_root(cas_root.as_deref())?;
    let mut store = open_store(&root)?;
    let receipt = locate_object_receipt(&mut store, &object_key)?;
    if ctx.is_json() || ctx.is_toon() {
        ctx.json(&ApiResponse::ok("rabs locate", &receipt))?;
    } else {
        println!(
            "rabs locate {}: logical_quarantined={} replicas={}",
            receipt.object_key,
            receipt.logical_quarantined,
            receipt.replicas.len()
        );
        for r in &receipt.replicas {
            println!(
                "  {} profile={} verified_raw={} quarantined={} exists={}",
                r.store_path, r.encoding_profile, r.verified_raw, r.quarantined, r.exists_on_disk
            );
        }
    }
    Ok(())
}

/// Entry point for `rch rabs quarantine <action>` (R004).
pub async fn run_quarantine(action: QuarantineAction, ctx: &OutputContext) -> anyhow::Result<()> {
    match action {
        QuarantineAction::List { cas_root, scope } => {
            let root = resolve_cas_root(cas_root.as_deref())?;
            let mut store = open_store(&root)?;
            let receipt = quarantine_list_receipt(&mut store, scope.as_deref())?;
            if ctx.is_json() || ctx.is_toon() {
                ctx.json(&ApiResponse::ok("rabs quarantine list", &receipt))?;
            } else {
                println!("rabs quarantine list: count={}", receipt.count);
                for e in &receipt.entries {
                    println!("  [{}] {} -> {}", e.scope, e.subject, e.reason);
                }
            }
            Ok(())
        }
        QuarantineAction::Inspect {
            scope,
            subject,
            cas_root,
        } => {
            let root = resolve_cas_root(cas_root.as_deref())?;
            let mut store = open_store(&root)?;
            let receipt = quarantine_inspect_receipt(&mut store, &scope, &subject)?;
            if ctx.is_json() || ctx.is_toon() {
                ctx.json(&ApiResponse::ok("rabs quarantine inspect", &receipt))?;
            } else if let Some(entry) = &receipt.entry {
                println!(
                    "rabs quarantine inspect: [{}] {} QUARANTINED ({})",
                    entry.scope, entry.subject, entry.reason
                );
            } else {
                println!(
                    "rabs quarantine inspect: [{}] {} not quarantined",
                    receipt.scope, receipt.subject
                );
            }
            Ok(())
        }
        QuarantineAction::Verify {
            scope,
            subject,
            cas_root,
        } => {
            let root = resolve_cas_root(cas_root.as_deref())?;
            let scope = parse_quarantine_scope(&scope)?;
            let repair_receipt_id = maintain(&root, "quarantine verify", |store| {
                store
                    .verify_quarantine_repair(scope, &subject)
                    .map_err(repair_error)
            })?;
            let receipt = QuarantineVerification {
                schema: "rch.rabs-quarantine-verify.v1",
                scope: scope.as_str(),
                subject,
                repair_receipt_id,
            };
            if ctx.is_json() || ctx.is_toon() {
                ctx.json(&ApiResponse::ok("rabs quarantine verify", &receipt))?;
            } else {
                println!(
                    "Verified [{}] {} (still quarantined) receipt_id={}",
                    receipt.scope, receipt.subject, receipt.repair_receipt_id
                );
            }
            Ok(())
        }
        QuarantineAction::Release {
            scope,
            subject,
            receipt_id,
            seq,
            cas_root,
        } => {
            let root = resolve_cas_root(cas_root.as_deref())?;
            let receipt = maintain(&root, "quarantine release", |store| {
                quarantine_release_receipt(store, &scope, &subject, &receipt_id, seq)
            })?;
            if ctx.is_json() || ctx.is_toon() {
                ctx.json(&ApiResponse::ok("rabs quarantine release", &receipt))?;
            } else {
                println!(
                    "rabs quarantine release: [{}] {} receipt_id={} seq={} released={}",
                    receipt.scope,
                    receipt.subject,
                    receipt.repair_receipt_id,
                    receipt.seq,
                    receipt.released
                );
            }
            Ok(())
        }
    }
}

/// One grouped telemetry counter pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct TelemetryCountDto {
    /// Grouped label recorded in CAS metadata.
    pub label: String,
    /// Recorded row count for this label.
    pub count: u64,
}

/// Read-only CAS telemetry receipt for `rch rabs telemetry` (M15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct CasTelemetryReceipt {
    /// Receipt schema tag.
    pub schema: &'static str,
    /// Existing metadata database path read by the command.
    pub metadata_path: String,
    /// Observed SQLite schema version.
    pub schema_version: u32,
    /// Always `recorded_cas_snapshot_only`: reflects persisted CAS rows, not live request counters.
    pub telemetry_scope: &'static str,
    /// Always false: live coordinator clock/authority serving gates are not evaluated here.
    pub serving_authorization_evaluated: bool,
    /// Total rows in `action_entries`.
    pub action_entries: u64,
    /// Total rows in `action_key_headers` (None on schema 25).
    pub action_key_headers: Option<u64>,
    /// Distinct action keys with recorded component breakdowns.
    pub actions_with_breakdowns: u64,
    /// Total committed publications across all result kinds.
    pub publications_total: u64,
    /// Committed publications grouped by `result_kind`.
    pub publications_by_result_kind: Vec<TelemetryCountDto>,
    /// Serving-state rows grouped by `disposition`.
    pub serving_states_by_disposition: Vec<TelemetryCountDto>,
    /// Recorded `servable` disposition share of committed publications (permille), when publications exist.
    pub recorded_servable_fraction_permille: Option<u32>,
    /// Active quarantines grouped by `scope`.
    pub quarantines_by_scope: Vec<TelemetryCountDto>,
    /// Total unresolved divergence incidents.
    pub unresolved_divergence_incidents: u64,
    /// Total logical CAS objects.
    pub objects_total: u64,
    /// Sum of logical byte sizes across `objects`.
    pub objects_logical_bytes: u64,
    /// Non-quarantined physical object locations.
    pub object_locations_healthy: u64,
    /// Quarantined physical object locations.
    pub object_locations_quarantined: u64,
    /// Physical object locations marked durable.
    pub object_locations_durable: u64,
    /// Unreleased reachability pins.
    pub active_pins: u64,
    /// Released reachability pins.
    pub released_pins: u64,
    /// Total persisted GC receipts.
    pub gc_receipts_total: u64,
    /// Cumulative reclaimed locations recorded in `gc_receipts`.
    pub gc_total_reclaimed: u64,
    /// Admitted actions grouped by `rabs-live-action-class-v1` decision receipt.
    pub runtime_classes: Vec<TelemetryCountDto>,
    /// Persisted decision receipts grouped by `kind`.
    pub decision_receipts_by_kind: Vec<TelemetryCountDto>,
    /// Persisted release-gate verdict rows.
    pub release_verdicts_total: u64,
    /// Distinct workers with recorded capabilities.
    pub worker_capabilities_workers: u64,
}

const TELEMETRY_SCHEMA: &str = "rch.rabs-telemetry.v1";

/// Read durable CAS telemetry from an existing `meta.sqlite` without creating
/// or migrating the store.
///
/// # Errors
/// Missing/incompatible store or corrupt metadata rows.
pub fn telemetry_receipt(cas_root: &Path) -> anyhow::Result<CasTelemetryReceipt> {
    let database = cas_root.join("meta.sqlite");
    let raw = rabs_cas::action_inspection::inspect_cas_telemetry(&database)
        .map_err(|error| anyhow::anyhow!("{}: {error}", database.display()))?;
    let servable_count = raw
        .serving_states_by_disposition
        .iter()
        .find(|row| row.label == "servable")
        .map_or(0, |row| row.count);
    let recorded_servable_fraction_permille = (raw.publications_total > 0).then(|| {
        let permille = servable_count
            .saturating_mul(1_000)
            .checked_div(raw.publications_total)
            .unwrap_or(0)
            .min(1_000);
        u32::try_from(permille).unwrap_or(1_000)
    });
    let map_counts = |rows: Vec<rabs_cas::action_inspection::LabelCount>| {
        rows.into_iter()
            .map(|row| TelemetryCountDto {
                label: row.label,
                count: row.count,
            })
            .collect()
    };
    Ok(CasTelemetryReceipt {
        schema: TELEMETRY_SCHEMA,
        metadata_path: database.display().to_string(),
        schema_version: raw.schema_version,
        telemetry_scope: "recorded_cas_snapshot_only",
        serving_authorization_evaluated: false,
        action_entries: raw.action_entries,
        action_key_headers: raw.action_key_headers,
        actions_with_breakdowns: raw.actions_with_breakdowns,
        publications_total: raw.publications_total,
        publications_by_result_kind: map_counts(raw.publications_by_result_kind),
        serving_states_by_disposition: map_counts(raw.serving_states_by_disposition),
        recorded_servable_fraction_permille,
        quarantines_by_scope: map_counts(raw.quarantines_by_scope),
        unresolved_divergence_incidents: raw.unresolved_divergence_incidents,
        objects_total: raw.objects_total,
        objects_logical_bytes: raw.objects_logical_bytes,
        object_locations_healthy: raw.object_locations_healthy,
        object_locations_quarantined: raw.object_locations_quarantined,
        object_locations_durable: raw.object_locations_durable,
        active_pins: raw.active_pins,
        released_pins: raw.released_pins,
        gc_receipts_total: raw.gc_receipts_total,
        gc_total_reclaimed: raw.gc_total_reclaimed,
        runtime_classes: map_counts(raw.runtime_classes),
        decision_receipts_by_kind: map_counts(raw.decision_receipts_by_kind),
        release_verdicts_total: raw.release_verdicts_total,
        worker_capabilities_workers: raw.worker_capabilities_workers,
    })
}

fn print_telemetry(receipt: &CasTelemetryReceipt) {
    println!(
        "rabs telemetry [{}] (schema {}, {})",
        receipt.metadata_path, receipt.schema_version, receipt.telemetry_scope
    );
    println!(
        "  actions: {} entries, {} with breakdowns, headers={}",
        receipt.action_entries,
        receipt.actions_with_breakdowns,
        receipt
            .action_key_headers
            .map_or_else(|| "n/a (schema 25)".to_owned(), |n| n.to_string())
    );
    println!(
        "  publications: {} total (recorded servable share: {})",
        receipt.publications_total,
        receipt
            .recorded_servable_fraction_permille
            .map_or_else(|| "n/a".to_owned(), |p| format!("{p}‰"))
    );
    for row in &receipt.publications_by_result_kind {
        println!("    result_kind {}: {}", row.label, row.count);
    }
    for row in &receipt.serving_states_by_disposition {
        println!("    serving_state {}: {}", row.label, row.count);
    }
    println!(
        "  objects: {} ({} logical bytes), locations healthy={} quarantined={} durable={}",
        receipt.objects_total,
        receipt.objects_logical_bytes,
        receipt.object_locations_healthy,
        receipt.object_locations_quarantined,
        receipt.object_locations_durable
    );
    println!(
        "  pins: active={} released={}, gc_receipts={} (reclaimed={})",
        receipt.active_pins,
        receipt.released_pins,
        receipt.gc_receipts_total,
        receipt.gc_total_reclaimed
    );
    println!(
        "  incidents: unresolved_divergence={}, quarantines={}, release_verdicts={}, workers={}",
        receipt.unresolved_divergence_incidents,
        receipt
            .quarantines_by_scope
            .iter()
            .map(|r| r.count)
            .sum::<u64>(),
        receipt.release_verdicts_total,
        receipt.worker_capabilities_workers
    );
    for row in &receipt.runtime_classes {
        println!("  runtime_class {}: {}", row.label, row.count);
    }
    println!(
        "  note: recorded snapshot only; live coordinator authorization and request hit rates are not inferred"
    );
}

/// Entry point for `rch rabs telemetry` (M15).
///
/// # Errors
/// Propagates store open/inspection failures under the caller's exit-code convention.
pub async fn run_telemetry(cas_root: Option<PathBuf>, ctx: &OutputContext) -> anyhow::Result<()> {
    let root = resolve_cas_root(cas_root.as_deref())?;
    let receipt = telemetry_receipt(&root)?;
    if ctx.is_json() || ctx.is_toon() {
        ctx.json(&ApiResponse::ok("rabs telemetry", &receipt))?;
    } else {
        print_telemetry(&receipt);
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct JsonOperationLinks<T> {
    total: u64,
    items: Vec<T>,
    truncated: bool,
}

#[derive(Debug, Serialize)]
struct JsonOperationEvent {
    seq: u64,
    schema_version: u32,
    operation_id: String,
    phase: &'static str,
    request_id: Option<String>,
    build_id: Option<String>,
    action_key: Option<String>,
    manifest_key: Option<String>,
    worker_id: Option<String>,
    outcome: Option<String>,
    reason_code: Option<String>,
    scheduler_wait_us: Option<u64>,
    compiler_skip_authorized: Option<bool>,
    materialization_succeeded: Option<bool>,
}

impl From<rabs_cas::action_inspection::OperationEventInspection> for JsonOperationEvent {
    fn from(event: rabs_cas::action_inspection::OperationEventInspection) -> Self {
        let record = event.record;
        Self {
            seq: event.seq,
            schema_version: record.schema_version,
            operation_id: record.operation_id,
            phase: record.phase.as_str(),
            request_id: record.request_id,
            build_id: record.build_id,
            action_key: record.action_key,
            manifest_key: record.manifest_key,
            worker_id: record.worker_id,
            outcome: record.outcome,
            reason_code: record.reason_code,
            scheduler_wait_us: record.scheduler_wait_us,
            compiler_skip_authorized: record.compiler_skip_authorized,
            materialization_succeeded: record.materialization_succeeded,
        }
    }
}

#[derive(Debug, Serialize)]
struct JsonOperationList {
    schema: &'static str,
    metadata_path: String,
    schema_version: u32,
    receipts_scanned: usize,
    older_receipts: bool,
    distinct_operations: usize,
    listing_truncated: bool,
    latest_observations: Vec<JsonOperationEvent>,
}

#[derive(Debug, Serialize)]
struct JsonOperationLocation {
    store_path: String,
    encoding: String,
    durable: bool,
    quarantined: bool,
}

#[derive(Debug, Serialize)]
struct JsonOperationObject {
    object_key: String,
    logical_size: Option<u64>,
    quarantined: bool,
    locations: JsonOperationLinks<JsonOperationLocation>,
    children: JsonOperationLinks<String>,
}

#[derive(Debug, Serialize)]
struct JsonOperationReceipt {
    schema: &'static str,
    metadata_path: String,
    schema_version: u32,
    operation_id: String,
    observed: bool,
    total_events: u64,
    events_truncated: bool,
    event_window: &'static str,
    link_scope: &'static str,
    serving_authorization_evaluated: bool,
    events: Vec<JsonOperationEvent>,
    current_actions: JsonOperationLinks<super::why::ActionExplanation>,
    current_objects: JsonOperationLinks<JsonOperationObject>,
}

fn operation_receipt(root: &Path, id: &str, limit: usize) -> anyhow::Result<JsonOperationReceipt> {
    let database = root.join("meta.sqlite");
    let inspection = rabs_cas::action_inspection::inspect_operation(&database, id, limit)?;
    Ok(JsonOperationReceipt {
        schema: "rch.rabs-operation.v1",
        metadata_path: database.display().to_string(),
        schema_version: inspection.schema_version,
        operation_id: inspection.operation_id,
        observed: inspection.observed,
        total_events: inspection.total_events,
        events_truncated: inspection.truncated,
        event_window: "earliest-recorded-events",
        link_scope: "exact-references-in-returned-events",
        serving_authorization_evaluated: false,
        events: inspection.events.into_iter().map(Into::into).collect(),
        current_actions: JsonOperationLinks {
            total: inspection.current_actions.total,
            truncated: inspection.current_actions.truncated,
            items: inspection
                .current_actions
                .items
                .into_iter()
                .map(|action| super::why::ActionExplanation::from_inspection(&database, action))
                .collect(),
        },
        current_objects: JsonOperationLinks {
            total: inspection.current_objects.total,
            truncated: inspection.current_objects.truncated,
            items: inspection
                .current_objects
                .items
                .into_iter()
                .map(|object| JsonOperationObject {
                    object_key: object.object_key,
                    logical_size: object.logical_size,
                    quarantined: object.quarantined,
                    locations: JsonOperationLinks {
                        total: object.locations.total,
                        truncated: object.locations.truncated,
                        items: object
                            .locations
                            .items
                            .into_iter()
                            .map(|location| JsonOperationLocation {
                                store_path: location.store_path,
                                encoding: location.encoding,
                                durable: location.durable,
                                quarantined: location.quarantined,
                            })
                            .collect(),
                    },
                    children: JsonOperationLinks {
                        total: object.children.total,
                        truncated: object.children.truncated,
                        items: object.children.items,
                    },
                })
                .collect(),
        },
    })
}

fn list_operations(root: &Path, limit: usize, ctx: &OutputContext) -> anyhow::Result<()> {
    use std::fmt::Write as _;
    let database = root.join("meta.sqlite");
    let window = rabs_cas::action_inspection::recent_operations(&database, limit)?;
    let list = JsonOperationList {
        schema: "rch.rabs-operation-list.v1",
        metadata_path: database.display().to_string(),
        schema_version: window.schema_version,
        receipts_scanned: window.receipts_scanned,
        older_receipts: window.older_receipts,
        distinct_operations: window.distinct_operations,
        listing_truncated: window.latest.len() < window.distinct_operations,
        latest_observations: window.latest.into_iter().map(Into::into).collect(),
    };
    if ctx.is_json() || ctx.is_toon() {
        ctx.json(&ApiResponse::ok("rabs operation list", &list))?;
        return Ok(());
    }
    let mut report = format!(
        "Latest recorded observations, newest receipt first. Showing {}/{} operations in {} receipts.\n",
        list.latest_observations.len(),
        list.distinct_operations,
        list.receipts_scanned
    );
    if list.older_receipts {
        writeln!(report, "Older receipts were outside the search window.")?;
    }
    if list.listing_truncated {
        writeln!(
            report,
            "Additional IDs in this window were omitted by --limit."
        )?;
    }
    if list.latest_observations.is_empty() {
        report.push_str("No operation IDs in this window. Execution is unknown.");
    } else {
        for event in &list.latest_observations {
            writeln!(
                report,
                "{}  {} outcome={} build={} worker={} action={}",
                event.operation_id,
                event.phase,
                event.outcome.as_deref().unwrap_or("unknown"),
                event.build_id.as_deref().unwrap_or("unknown"),
                event.worker_id.as_deref().unwrap_or("unknown"),
                event.action_key.as_deref().unwrap_or("unknown"),
            )?;
        }
        report.push_str("Inspect an exact ID with rch rabs operation show ID on the same store.");
    }
    ctx.write_document(&report)?;
    Ok(())
}

/// Inspect admitted requests without creating or changing their store.
pub fn run_operation(action: OperationAction, ctx: &OutputContext) -> anyhow::Result<()> {
    let receipt = match action {
        OperationAction::List { cas_root, limit } => {
            let root = resolve_cas_root(cas_root.as_deref())?;
            return list_operations(&root, limit as usize, ctx);
        }
        OperationAction::Show {
            id,
            cas_root,
            limit,
        } => {
            let root = resolve_cas_root(cas_root.as_deref())?;
            operation_receipt(&root, &id, limit as usize)?
        }
    };
    if ctx.is_json() || ctx.is_toon() {
        ctx.json(&ApiResponse::ok("rabs operation show", &receipt))?;
    } else {
        use std::fmt::Write as _;
        let mut report = String::new();
        writeln!(
            report,
            "operation {}  recorded={} events={} listed={} truncated={}",
            receipt.operation_id,
            receipt.observed,
            receipt.total_events,
            receipt.events.len(),
            receipt.events_truncated
        )?;
        if !receipt.observed {
            writeln!(
                report,
                "  No retained request history. Execution is unknown."
            )?;
        } else if receipt.events_truncated {
            writeln!(
                report,
                "  Showing the earliest events. Later outcomes may be missing."
            )?;
        }
        for event in &receipt.events {
            writeln!(
                report,
                "  seq={} {} outcome={} reason={}",
                event.seq,
                event.phase,
                event.outcome.as_deref().unwrap_or("unknown"),
                event.reason_code.as_deref().unwrap_or("unknown")
            )?;
            writeln!(
                report,
                "    request={} build={} worker={}",
                event.request_id.as_deref().unwrap_or("unknown"),
                event.build_id.as_deref().unwrap_or("unknown"),
                event.worker_id.as_deref().unwrap_or("unknown")
            )?;
            writeln!(
                report,
                "    action={} manifest={}",
                event.action_key.as_deref().unwrap_or("unknown"),
                event.manifest_key.as_deref().unwrap_or("unknown")
            )?;
            writeln!(
                report,
                "    scheduler_wait_us={} compiler_skip_authorized={} materialization_succeeded={}",
                event
                    .scheduler_wait_us
                    .map_or_else(|| "unknown".into(), |n| n.to_string()),
                event
                    .compiler_skip_authorized
                    .map_or_else(|| "unknown".into(), |b| b.to_string()),
                event
                    .materialization_succeeded
                    .map_or_else(|| "unknown".into(), |b| b.to_string())
            )?;
        }
        writeln!(
            report,
            "  Current linked actions  total={} listed={} truncated={}",
            receipt.current_actions.total,
            receipt.current_actions.items.len(),
            receipt.current_actions.truncated
        )?;
        for action in &receipt.current_actions.items {
            writeln!(report, "    {}  {}", action.action_key, action.code)?;
        }
        writeln!(
            report,
            "  Current linked objects  total={} listed={} truncated={}",
            receipt.current_objects.total,
            receipt.current_objects.items.len(),
            receipt.current_objects.truncated
        )?;
        for object in &receipt.current_objects.items {
            writeln!(
                report,
                "    {} size={} quarantined={} replicas={}/{} children={}/{}",
                object.object_key,
                object
                    .logical_size
                    .map_or_else(|| "unknown".into(), |s| s.to_string()),
                object.quarantined,
                object.locations.items.len(),
                object.locations.total,
                object.children.items.len(),
                object.children.total
            )?;
            for location in &object.locations.items {
                writeln!(
                    report,
                    "      replica {:?} encoding={:?} durable={} quarantined={}",
                    location.store_path, location.encoding, location.durable, location.quarantined
                )?;
            }
            for child in &object.children.items {
                writeln!(report, "      child {child}")?;
            }
        }
        report.push_str("  Links reflect current metadata for the listed events. Serving authorization was not evaluated.");
        ctx.write_document(&report)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------
// R012: Persisted feature modes, canary orchestration, one-command rollback
// ---------------------------------------------------------------------

const ROLLOUT_MODE_SCHEMA: &str = "rch.rabs-rollout-mode.v1";

#[derive(Debug, Clone, Serialize)]
struct JsonScopeOverride {
    scope: String,
    mode: String,
}

#[derive(Debug, Clone, Serialize)]
struct JsonClassQuarantine {
    action_class: String,
    reason: String,
    incident_revision: u64,
    affected_workload: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct JsonRolloutStateReceipt {
    schema: &'static str,
    state_dir: String,
    configured: bool,
    schema_version: u32,
    revision: u64,
    default_mode: String,
    prior_default_mode: Option<String>,
    overrides: Vec<JsonScopeOverride>,
    canary_coordinator_id: u64,
    canary_worker_ids: Vec<u64>,
    quarantined_worker_ids: Vec<u64>,
    quarantined_action_classes: Vec<JsonClassQuarantine>,
    selected_workspace_crates: Vec<String>,
    last_rollback_reason: Option<String>,
    operation_result: Option<String>,
}

fn build_rollout_state_receipt(
    state_dir: &Path,
    configured: bool,
    cfg: &rabs_protocol::rolling_upgrade::FleetRolloutConfig,
    operation_result: Option<String>,
) -> JsonRolloutStateReceipt {
    use rabs_protocol::rolling_upgrade::action_class_token;

    JsonRolloutStateReceipt {
        schema: ROLLOUT_MODE_SCHEMA,
        state_dir: state_dir.display().to_string(),
        configured,
        schema_version: cfg.schema_version,
        revision: cfg.revision,
        default_mode: cfg.active.mode_matrix.default_mode.as_str().to_owned(),
        prior_default_mode: cfg
            .prior
            .as_deref()
            .map(|p| p.mode_matrix.default_mode.as_str().to_owned()),
        overrides: cfg
            .active
            .mode_matrix
            .overrides
            .iter()
            .map(|(s, m)| JsonScopeOverride {
                scope: s.to_token(),
                mode: m.as_str().to_owned(),
            })
            .collect(),
        canary_coordinator_id: cfg.active.canary_coordinator_id,
        canary_worker_ids: cfg.active.canary_worker_ids.clone(),
        quarantined_worker_ids: cfg.active.quarantined_worker_ids.clone(),
        quarantined_action_classes: cfg
            .active
            .quarantined_action_classes
            .iter()
            .map(|q| JsonClassQuarantine {
                action_class: action_class_token(q.action_class).to_owned(),
                reason: q.reason.clone(),
                incident_revision: q.incident_revision,
                affected_workload: q.affected_workload.clone(),
            })
            .collect(),
        selected_workspace_crates: cfg.active.selected_workspace_crates.clone(),
        last_rollback_reason: cfg.last_rollback_reason.clone(),
        operation_result,
    }
}

fn print_rollout_state(receipt: &JsonRolloutStateReceipt) {
    println!(
        "RABS rollout config (state={}, configured={}, schema=v{}, rev={})",
        receipt.state_dir, receipt.configured, receipt.schema_version, receipt.revision
    );
    println!(
        "  default_mode={} prior_default_mode={}",
        receipt.default_mode,
        receipt.prior_default_mode.as_deref().unwrap_or("(none)")
    );
    if !receipt.overrides.is_empty() {
        println!("  overrides ({}):", receipt.overrides.len());
        for ov in &receipt.overrides {
            println!("    {} => {}", ov.scope, ov.mode);
        }
    }
    println!(
        "  canary: coordinator={} workers={:?} quarantined_workers={:?} quarantined_classes={}",
        receipt.canary_coordinator_id,
        receipt.canary_worker_ids,
        receipt.quarantined_worker_ids,
        receipt.quarantined_action_classes.len()
    );
    if let Some(res) = &receipt.operation_result {
        println!("  result: {res}");
    }
    if let Some(rb) = &receipt.last_rollback_reason {
        println!("  last_rollback_reason: {rb}");
    }
}

/// Entry point for `rch rabs mode <action>` (bead R012).
///
/// # Errors
/// Fails closed on unknown mode tokens, invalid scopes, malformed persisted files,
/// or optimistic-concurrency revision conflicts.
pub async fn run_mode(action: ModeAction, ctx: &OutputContext) -> anyhow::Result<()> {
    use rabs_cas::rollout_config::FleetRolloutStore;
    use rabs_protocol::rolling_upgrade::{
        DaemonRoutingContext, FeatureModeScope, FleetRolloutConfig, RabsFeatureMode,
        RolloutApplyResult, evaluate_daemon_routing, parse_action_class_token,
        parse_trust_tier_token,
    };

    match action {
        ModeAction::Show { state_dir } => {
            let root = resolve_rabs_state_dir(state_dir.as_deref())?;
            let store = FleetRolloutStore::new(&root);
            let loaded = store.load_optional()?;
            let (configured, cfg) = match loaded {
                Some(c) => (true, c),
                None => (false, FleetRolloutConfig::default()),
            };
            let receipt = build_rollout_state_receipt(&root, configured, &cfg, None);
            if ctx.is_json() || ctx.is_toon() {
                ctx.json(&ApiResponse::ok("rabs mode show", &receipt))?;
            } else {
                print_rollout_state(&receipt);
            }
            Ok(())
        }
        ModeAction::Set {
            mode,
            scope,
            operation_id,
            expected_revision,
            state_dir,
        } => {
            let parsed_mode = RabsFeatureMode::from_token(&mode).ok_or_else(|| {
                anyhow::anyhow!(
                    "unknown RABS feature mode `{mode}` (expected one of the 14 canonical R012 modes)"
                )
            })?;
            let parsed_scope = match scope {
                Some(s) => Some(FeatureModeScope::parse_token(&s).map_err(|e| anyhow::anyhow!(e))?),
                None => None,
            };
            let root = resolve_rabs_state_dir(state_dir.as_deref())?;
            let store = FleetRolloutStore::new(&root);
            let (cfg, res) = store.set_mode(
                parsed_scope,
                parsed_mode,
                operation_id.as_deref(),
                expected_revision,
            )?;
            let op_note = match res {
                RolloutApplyResult::Applied { revision } => format!("applied rev={revision}"),
                RolloutApplyResult::IdempotentReplay { revision } => {
                    format!("idempotent-replay rev={revision}")
                }
            };
            let receipt = build_rollout_state_receipt(&root, true, &cfg, Some(op_note));
            if ctx.is_json() || ctx.is_toon() {
                ctx.json(&ApiResponse::ok("rabs mode set", &receipt))?;
            } else {
                print_rollout_state(&receipt);
            }
            Ok(())
        }
        ModeAction::Resolve {
            repo,
            action_class,
            worker,
            trust_tier,
            crate_name,
            remote_available,
            state_dir,
        } => {
            let parsed_class = parse_action_class_token(&action_class)
                .ok_or_else(|| anyhow::anyhow!("unknown action class `{action_class}`"))?;
            let parsed_tier = parse_trust_tier_token(&trust_tier)
                .ok_or_else(|| anyhow::anyhow!("unknown trust tier `{trust_tier}`"))?;
            let root = resolve_rabs_state_dir(state_dir.as_deref())?;
            let store = FleetRolloutStore::new(&root);
            let loaded = store.load_optional()?;
            let (configured, cfg) = match loaded {
                Some(c) => (true, c),
                None => (false, FleetRolloutConfig::default()),
            };
            let dec = evaluate_daemon_routing(
                &cfg,
                &DaemonRoutingContext {
                    repo: &repo,
                    action_class: parsed_class,
                    worker_id: worker,
                    trust_tier: parsed_tier,
                    crate_name: crate_name.as_deref(),
                    remote_worker_available: remote_available,
                },
            );
            let payload = serde_json::json!({
                "configured": configured,
                "config_revision": dec.config_revision,
                "effective_mode": dec.effective_mode.as_str(),
                "decision_action": dec.decision_action.as_str(),
                "quarantined": dec.quarantined,
                "reason": dec.reason,
                "record_corpus": dec.record_corpus,
                "compute_shadow_key": dec.compute_shadow_key,
                "execute_shadow": dec.execute_shadow,
                "serve_cache": dec.serve_cache,
                "route_canary_lane": dec.route_canary_lane,
                "remote_control_shadow": dec.remote_control_shadow,
                "native_atp_control_enabled": dec.native_atp_control_enabled,
                "native_atp_data_enabled": dec.native_atp_data_enabled,
                "speculation_allowed": dec.speculation_allowed,
                "tests_cache_allowed": dec.tests_cache_allowed,
                "incremental_snapshots_allowed": dec.incremental_snapshots_allowed,
                "require_remote_execution": dec.require_remote_execution,
            });
            if ctx.is_json() || ctx.is_toon() {
                ctx.json(&ApiResponse::ok("rabs mode resolve", &payload))?;
            } else {
                println!(
                    "resolved mode={} action={} serve={} quarantined={} rev={} ({})",
                    dec.effective_mode.as_str(),
                    dec.decision_action.as_str(),
                    dec.serve_cache,
                    dec.quarantined,
                    dec.config_revision,
                    dec.reason
                );
            }
            Ok(())
        }
    }
}

fn parse_canary_samples_json(
    raw: &str,
) -> anyhow::Result<(
    rabs_protocol::rolling_upgrade::CanaryCohortSpec,
    Vec<rabs_protocol::rolling_upgrade::MatchedCanarySample>,
)> {
    use rabs_protocol::rolling_upgrade::{
        CanaryCohortSpec, CanarySampleOutcome, MatchedCanarySample, parse_action_class_token,
        parse_trust_tier_token,
    };

    let root: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| anyhow::anyhow!("malformed canary JSON: {e}"))?;
    let parse_cohort = |obj: &serde_json::Value| -> anyhow::Result<CanaryCohortSpec> {
        let workload = obj
            .get("workload")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("cohort missing workload"))?
            .to_owned();
        let build_id = obj
            .get("build_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("cohort missing build_id"))?
            .to_owned();
        let worker_id = obj
            .get("worker_id")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| anyhow::anyhow!("cohort missing worker_id"))?;
        let tier_tok = obj
            .get("trust_tier")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("cohort missing trust_tier"))?;
        let trust_tier = parse_trust_tier_token(tier_tok)
            .ok_or_else(|| anyhow::anyhow!("unknown trust_tier `{tier_tok}`"))?;
        let class_tok = obj
            .get("action_class")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("cohort missing action_class"))?;
        let action_class = parse_action_class_token(class_tok)
            .ok_or_else(|| anyhow::anyhow!("unknown action_class `{class_tok}`"))?;
        let window_start_unix_secs = obj
            .get("window_start_unix_secs")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| anyhow::anyhow!("cohort missing window_start_unix_secs"))?;
        let window_end_unix_secs = obj
            .get("window_end_unix_secs")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| anyhow::anyhow!("cohort missing window_end_unix_secs"))?;
        let spec = CanaryCohortSpec {
            workload,
            build_id,
            worker_id,
            trust_tier,
            action_class,
            window_start_unix_secs,
            window_end_unix_secs,
        };
        spec.validate().map_err(|e| anyhow::anyhow!(e))?;
        Ok(spec)
    };

    let expected_cohort = parse_cohort(
        root.get("cohort")
            .ok_or_else(|| anyhow::anyhow!("missing `cohort` object"))?,
    )?;
    let arr = root
        .get("samples")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("missing `samples` array"))?;
    let mut samples = Vec::with_capacity(arr.len());
    for item in arr {
        let sample_cohort = match item.get("cohort") {
            Some(c) => parse_cohort(c)?,
            None => expected_cohort.clone(),
        };
        let ts = item
            .get("sample_timestamp_unix_secs")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| anyhow::anyhow!("sample missing sample_timestamp_unix_secs"))?;
        let outcome_tok = item
            .get("outcome")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("sample missing outcome"))?;
        let outcome = CanarySampleOutcome::from_token(outcome_tok)
            .ok_or_else(|| anyhow::anyhow!("unknown sample outcome `{outcome_tok}`"))?;
        samples.push(MatchedCanarySample {
            cohort: sample_cohort,
            sample_timestamp_unix_secs: ts,
            baseline_rch_latency_ms: item
                .get("baseline_rch_latency_ms")
                .and_then(serde_json::Value::as_u64),
            canary_rabs_latency_ms: item
                .get("canary_rabs_latency_ms")
                .and_then(serde_json::Value::as_u64),
            outcome,
            coverage_complete: item
                .get("coverage_complete")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            cleanup_incident: item
                .get("cleanup_incident")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            corruption_incident: item
                .get("corruption_incident")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            identity_incident: item
                .get("identity_incident")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            divergence_incident: item
                .get("divergence_incident")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
        });
    }
    Ok((expected_cohort, samples))
}

/// Entry point for `rch rabs canary <action>` (bead R012).
///
/// # Errors
/// Propagates malformed inputs, missing files, or store errors.
pub async fn run_canary(action: CanaryAction, ctx: &OutputContext) -> anyhow::Result<()> {
    use rabs_cas::rollout_config::FleetRolloutStore;
    use rabs_protocol::rolling_upgrade::{
        FeatureModeScope, MatchedCanaryOutcome, PeerRolloutAck, PeerRolloutStatus, RabsFeatureMode,
        RolloutApplyResult, RolloutDrainReceipt, action_class_token,
    };

    match action {
        CanaryAction::Configure {
            coordinator,
            workers,
            min_samples,
            max_latency_permille,
            selected_crates,
            operation_id,
            expected_revision,
            state_dir,
        } => {
            let root = resolve_rabs_state_dir(state_dir.as_deref())?;
            let store = FleetRolloutStore::new(&root);
            let (cfg, res) = store.configure_canary(
                coordinator,
                workers,
                min_samples,
                max_latency_permille,
                selected_crates,
                operation_id.as_deref(),
                expected_revision,
            )?;
            let note = match res {
                RolloutApplyResult::Applied { revision } => format!("configured rev={revision}"),
                RolloutApplyResult::IdempotentReplay { revision } => {
                    format!("idempotent-replay rev={revision}")
                }
            };
            let receipt = build_rollout_state_receipt(&root, true, &cfg, Some(note));
            if ctx.is_json() || ctx.is_toon() {
                ctx.json(&ApiResponse::ok("rabs canary configure", &receipt))?;
            } else {
                print_rollout_state(&receipt);
            }
            Ok(())
        }
        CanaryAction::Evaluate {
            samples_file,
            target_mode,
            scope,
            allow_live_fleet_promotion,
            drained_in_flight,
            operation_id,
            expected_revision,
            state_dir,
        } => {
            let parsed_mode = RabsFeatureMode::from_token(&target_mode)
                .ok_or_else(|| anyhow::anyhow!("unknown target mode `{target_mode}`"))?;
            let parsed_scope = match scope {
                Some(s) => Some(FeatureModeScope::parse_token(&s).map_err(|e| anyhow::anyhow!(e))?),
                None => None,
            };
            let raw = std::fs::read_to_string(&samples_file)
                .map_err(|e| anyhow::anyhow!("read {}: {e}", samples_file.display()))?;
            let (cohort, samples) = parse_canary_samples_json(&raw)?;
            let drain = RolloutDrainReceipt {
                in_flight_drained: drained_in_flight,
                in_flight_remaining: 0,
                drain_confirmed: true,
                ownership_preserved: true,
                duplicate_work_detected: false,
            };
            let root = resolve_rabs_state_dir(state_dir.as_deref())?;
            let store = FleetRolloutStore::new(&root);
            let (cfg, outcome) = store.evaluate_matched_canary(
                &cohort,
                &samples,
                parsed_mode,
                parsed_scope,
                allow_live_fleet_promotion,
                Some(drain),
                operation_id.as_deref(),
                expected_revision,
            )?;
            let (outcome_kind, detail) = match &outcome {
                MatchedCanaryOutcome::IdempotentReplay { revision } => {
                    ("idempotent-replay", format!("rev={revision}"))
                }
                MatchedCanaryOutcome::Promoted {
                    promoted_to,
                    samples_evaluated,
                    revision,
                    ..
                } => (
                    "promoted",
                    format!(
                        "promoted_to={} samples={} rev={revision}",
                        promoted_to.as_str(),
                        samples_evaluated
                    ),
                ),
                MatchedCanaryOutcome::Refused { reason, revision } => {
                    ("refused", format!("{reason:?} rev={revision}"))
                }
                MatchedCanaryOutcome::QuarantinedAndRolledBack {
                    trigger,
                    quarantined_action_class,
                    restored_default_mode,
                    revision,
                    ..
                } => (
                    "quarantined-and-rolled-back",
                    format!(
                        "trigger={trigger:?} class={} restored={} rev={revision}",
                        action_class_token(*quarantined_action_class),
                        restored_default_mode.as_str()
                    ),
                ),
            };
            let receipt = build_rollout_state_receipt(
                &root,
                true,
                &cfg,
                Some(format!("{outcome_kind}: {detail}")),
            );
            if ctx.is_json() || ctx.is_toon() {
                ctx.json(&ApiResponse::ok("rabs canary evaluate", &receipt))?;
            } else {
                print_rollout_state(&receipt);
            }
            Ok(())
        }
        CanaryAction::PeerAck {
            peer,
            revision,
            status,
            detail,
            state_dir,
        } => {
            let parsed_status = PeerRolloutStatus::from_token(&status)
                .ok_or_else(|| anyhow::anyhow!("unknown peer status `{status}`"))?;
            let root = resolve_rabs_state_dir(state_dir.as_deref())?;
            let store = FleetRolloutStore::new(&root);
            let (_, summary) = store.record_peer_ack(PeerRolloutAck {
                peer_id: peer,
                applied_revision: revision,
                status: parsed_status,
                detail,
            })?;
            let payload = serde_json::json!({
                "target_revision": summary.target_revision,
                "fully_converged": summary.fully_converged(),
                "applied_peers": summary.applied_peers,
                "pending_peers": summary.pending_peers,
                "lost_peers": summary.lost_peers,
            });
            if ctx.is_json() || ctx.is_toon() {
                ctx.json(&ApiResponse::ok("rabs canary peer-ack", &payload))?;
            } else {
                println!(
                    "peer rollout target_rev={} converged={} applied={:?} pending={:?} lost={:?}",
                    summary.target_revision,
                    summary.fully_converged(),
                    summary.applied_peers,
                    summary.pending_peers,
                    summary.lost_peers
                );
            }
            Ok(())
        }
    }
}

/// Entry point for ONE-COMMAND `rch rabs rollback` (bead R012).
///
/// # Errors
/// Refuses rollback when in-flight drain is unconfirmed/incomplete or no prior snapshot exists.
#[allow(clippy::too_many_arguments)]
pub async fn run_rollback(
    state_dir: Option<PathBuf>,
    reason: String,
    drained_in_flight: u32,
    remaining_in_flight: u32,
    drain_unconfirmed: bool,
    operation_id: Option<String>,
    ctx: &OutputContext,
) -> anyhow::Result<()> {
    use rabs_cas::rollout_config::FleetRolloutStore;
    use rabs_protocol::rolling_upgrade::{RolloutApplyResult, RolloutDrainReceipt};

    let root = resolve_rabs_state_dir(state_dir.as_deref())?;
    let store = FleetRolloutStore::new(&root);
    let drain = RolloutDrainReceipt {
        in_flight_drained: drained_in_flight,
        in_flight_remaining: remaining_in_flight,
        drain_confirmed: !drain_unconfirmed,
        ownership_preserved: true,
        duplicate_work_detected: false,
    };
    let (cfg, res) = store.one_command_rollback(&reason, &drain, operation_id.as_deref())?;
    let note = match res {
        RolloutApplyResult::Applied { revision } => format!("rolled-back rev={revision}"),
        RolloutApplyResult::IdempotentReplay { revision } => {
            format!("idempotent-replay rev={revision}")
        }
    };
    let receipt = build_rollout_state_receipt(&root, true, &cfg, Some(note));
    if ctx.is_json() || ctx.is_toon() {
        ctx.json(&ApiResponse::ok("rabs rollback", &receipt))?;
    } else {
        print_rollout_state(&receipt);
    }
    Ok(())
}

/// Read-only inspection of an explicitly selected action.
#[derive(Debug, Subcommand)]
pub enum ActionAction {
    /// Show recorded publication, serving state and exact key components
    Show {
        /// Full action key, bare or prefixed with rabs.action-key.sha256.v1:
        key: String,
        /// Existing CAS root directory
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
    },
}

/// Read-only history of admitted compiler requests.
#[derive(Debug, Subcommand)]
pub enum OperationAction {
    /// Find operation IDs in the last 4096 durable receipts, newest first
    List {
        /// Existing CAS root directory
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
        /// Maximum distinct IDs to display from this window
        #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..=256))]
        limit: u32,
    },
    /// Show durable request events and their exact action/object references
    Show {
        /// Exact operation_id returned by the edge daemon
        id: String,
        /// Existing CAS root directory
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
        /// Maximum chronological events to display; totals remain complete
        #[arg(long, default_value_t = 64, value_parser = clap::value_parser!(u32).range(1..=256))]
        limit: u32,
    },
}

/// `rch rabs <group>` command groups (R004 lands `verify`, `locate`,
/// `quarantine`; R005 lands `gc`; R006 lands `worker` + `doctor`;
/// `bd-dockb` lands `release-verdict`; M15 lands `telemetry`).
#[derive(Debug, Subcommand)]
pub enum RabsCommand {
    /// Inspect an action using the same recorded state as why action
    Action {
        #[command(subcommand)]
        action: ActionAction,
    },
    /// Inspect durable admission, decision and terminal delivery history
    Operation {
        #[command(subcommand)]
        action: OperationAction,
    },
    /// Content-addressed store garbage collection (H014 engine)
    #[command(
        after_help = "EXAMPLES:\n    rch rabs gc plan\n    rch rabs gc plan --mode emergency --protect \"$object_key\" --budget 32\n    rch rabs gc history --limit 20\n\nUse a complete object_key from this store's JSON plan for every --protect."
    )]
    Gc {
        /// GC operation
        #[command(subcommand)]
        action: GcAction,
    },
    /// Worker reconciliation + stale-operation doctor (R006)
    #[command(
        after_help = "EXAMPLES:\n    rch rabs worker reconcile worker-a\n    rch rabs worker reconcile worker-a --json\n    rch rabs doctor --min-seq-lag 1000"
    )]
    Worker {
        /// Worker operation
        #[command(subcommand)]
        action: WorkerAction,
    },
    /// Find stale operations/pins and propose safe resolution (read-only)
    Doctor {
        /// CAS root directory (default: rabsd's state dir)
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
        /// Operations lagging the live-progress watermark by more than this
        /// many seqs count as stale
        #[arg(long, value_name = "SEQS", default_value_t = 1_000)]
        min_seq_lag: u64,
    },
    /// Scrub and verify physical CAS locations, repairing corrupt copies from healthy replicas (R004 / H023)
    Verify {
        /// CAS root directory (default: rabsd's state dir)
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
    },
    /// Back up the metadata index and check existing backups
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[command(
        after_help = "EXAMPLES:\n    rch rabs backup create --dir /backups/rabs\n    rch --json rabs backup status --dir /backups/rabs\n    rch rabs backup verify --dir /backups/rabs --generation 12\n\nRABS_BACKUP_DIR replaces --dir. Set it for rabsd to back up on a schedule."
    )]
    Backup {
        /// Backup operation
        #[command(subcommand)]
        action: super::rabs_backup::BackupAction,
    },
    /// Bounded, read-only inspection of individual CAS objects
    #[command(
        after_help = "EXAMPLES:\n    rch rabs object stat <object_key>\n    rch --json rabs object stat <object_key> --max-replicas 0\n    rch rabs object verify <object_key>\n    rch --json rabs object verify <object_key> --max-bytes 67108864\n\nStat reads recorded metadata only. Verification reports observations without repairing copies or releasing quarantine."
    )]
    Object {
        /// Object inspection operation
        #[command(subcommand)]
        action: super::rabs_object::ObjectAction,
    },
    /// Locate physical CAS replicas and quarantine state for an object key (R004)
    Locate {
        /// Object digest key (`domain:hex`)
        #[arg(value_name = "OBJECT_KEY")]
        object_key: String,
        /// CAS root directory (default: rabsd's state dir)
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
    },
    /// Inspect quarantines, verify restored bytes or release a verified repair
    Quarantine {
        /// Quarantine operation
        #[command(subcommand)]
        action: QuarantineAction,
    },
    /// What is cached where: edge L1, local L2 projects, toolchains,
    /// store facts — with namespace existence-hiding (K006/K010 ACL)
    Inventory {
        /// CAS root directory (default: rabsd's state dir)
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
        /// L2 cache root to enumerate (default: ~/.cache/rch)
        #[arg(long, value_name = "DIR")]
        l2_root: Option<PathBuf>,
        /// Project namespace whose names this viewer may see
        /// (repeatable; unlisted namespaces collapse into a count)
        #[arg(long, value_name = "NAMESPACE")]
        allow_namespace: Vec<String>,
    },
    /// Inspect or record durable T011 release-gate verdicts (`bd-dockb`)
    #[command(
        name = "release-verdict",
        after_help = "EXAMPLES:\n    rch rabs release-verdict show\n    rch rabs release-verdict show --build rabs-2.1.34 --json\n    rch rabs release-verdict record --corpus shadow-ci --replayed 128 --max-age-secs 86400"
    )]
    ReleaseVerdict {
        /// Release-verdict operation
        #[command(subcommand)]
        action: ReleaseVerdictAction,
    },
    /// Read-only durable CAS telemetry snapshot: publications, serving states, quarantines, objects, pins, and receipts (M15)
    #[command(
        after_help = "EXAMPLES:\n    rch rabs telemetry\n    rch --json rabs telemetry --cas-root /path/to/rabs-state/cas"
    )]
    Telemetry {
        /// CAS root directory (default: rabsd's state dir)
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
    },
    /// Inspect, set, or resolve persisted RABS rollout feature modes across all 14 modes (R012)
    #[command(
        after_help = "EXAMPLES:\n    rch rabs mode show\n    rch rabs mode set serve-dependencies --scope repo:my-app --operation-id op-1\n    rch rabs mode resolve --repo my-app --action-class rustc-dependency-compile --worker 7"
    )]
    Mode {
        /// Feature-mode operation
        #[command(subcommand)]
        action: ModeAction,
    },
    /// Configure canary cohorts, evaluate matched-cohort samples, or record peer rollout acks (R012)
    #[command(
        after_help = "EXAMPLES:\n    rch rabs canary configure --coordinator 1 --worker 7 --min-samples 3\n    rch rabs canary evaluate --samples-file samples.json --target-mode serve-dependencies --scope repo:cohort-a\n    rch rabs canary peer-ack --peer worker-7 --revision 3 --status applied"
    )]
    Canary {
        /// Canary orchestration operation
        #[command(subcommand)]
        action: CanaryAction,
    },
    /// Execute ONE-COMMAND atomic rollback of persisted RABS rollout configuration after in-flight drain (R012)
    #[command(
        after_help = "EXAMPLES:\n    rch rabs rollback --reason \"canary regression\" --drained-in-flight 4 --operation-id rb-1\n    rch --json rabs rollback --state-dir /path/to/rabs-state --reason \"operator rollback\""
    )]
    Rollback {
        /// RABS state directory containing rollout-config.v1.json (default: $RABS_STATE_DIR or ~/.cache/rch/rabs-state)
        #[arg(long, value_name = "DIR")]
        state_dir: Option<PathBuf>,
        /// Human-readable reason for rollback
        #[arg(
            long,
            value_name = "REASON",
            default_value = "operator one-command rollback"
        )]
        reason: String,
        /// Number of in-flight actions drained before rollback
        #[arg(long, value_name = "N", default_value_t = 0)]
        drained_in_flight: u32,
        /// Remaining undrained in-flight actions (non-zero refuses rollback to prevent lost ownership)
        #[arg(long, value_name = "N", default_value_t = 0)]
        remaining_in_flight: u32,
        /// Mark drain unconfirmed (refuses rollback fail-closed)
        #[arg(long)]
        drain_unconfirmed: bool,
        /// Idempotent operation ID so retries do not double-mutate rollback history
        #[arg(long, value_name = "ID")]
        operation_id: Option<String>,
    },
}

/// One feature-mode operation (`rch rabs mode ...`; bead R012).
#[derive(Debug, Subcommand)]
pub enum ModeAction {
    /// Show the persisted versioned rollout configuration and all scoped overrides
    Show {
        /// RABS state directory (default: $RABS_STATE_DIR or ~/.cache/rch/rabs-state)
        #[arg(long, value_name = "DIR")]
        state_dir: Option<PathBuf>,
    },
    /// Set the global default or a scoped override to one of the 14 RABS feature modes
    Set {
        /// Feature mode token (off|record-only|shadow-key|shadow-execute|serve-dependencies|serve-selected-workspace|serve-all-eligible|remote-control-shadow|native-atp-control|native-atp-data|speculation-enabled|tests-enabled|incremental-snapshots-enabled|require-remote)
        #[arg(value_name = "MODE")]
        mode: String,
        /// Optional override scope (`repo:<name>`, `action-class:<class>`, `worker:<id>`, `trust-tier:<tier>`)
        #[arg(long, value_name = "SCOPE")]
        scope: Option<String>,
        /// Idempotent operation ID
        #[arg(long, value_name = "ID")]
        operation_id: Option<String>,
        /// Expected current configuration revision for optimistic concurrency
        #[arg(long, value_name = "REV")]
        expected_revision: Option<u64>,
        /// RABS state directory (default: $RABS_STATE_DIR or ~/.cache/rch/rabs-state)
        #[arg(long, value_name = "DIR")]
        state_dir: Option<PathBuf>,
    },
    /// Resolve the live daemon routing decision for a `(repo, action_class, worker, trust_tier)` tuple
    Resolve {
        /// Repository / workload identifier
        #[arg(long, value_name = "REPO", default_value = "default")]
        repo: String,
        /// Action class token (e.g. `rustc-dependency-compile`, `rustc-workspace-compile`, `nextest-test-case`)
        #[arg(long, value_name = "CLASS", default_value = "rustc-dependency-compile")]
        action_class: String,
        /// Target worker ID
        #[arg(long, value_name = "ID", default_value_t = 0)]
        worker: u64,
        /// Trust evidence tier token
        #[arg(long, value_name = "TIER", default_value = "reproducible-cross-worker")]
        trust_tier: String,
        /// Optional crate name (consulted by `serve-selected-workspace`)
        #[arg(long = "crate", value_name = "NAME")]
        crate_name: Option<String>,
        /// Whether an eligible remote worker is available
        #[arg(long)]
        remote_available: bool,
        /// RABS state directory (default: $RABS_STATE_DIR or ~/.cache/rch/rabs-state)
        #[arg(long, value_name = "DIR")]
        state_dir: Option<PathBuf>,
    },
}

/// One canary orchestration operation (`rch rabs canary ...`; bead R012).
#[derive(Debug, Subcommand)]
pub enum CanaryAction {
    /// Persist canary coordinator/worker cohort designations and thresholds
    Configure {
        /// Designated canary coordinator ID
        #[arg(long, value_name = "ID")]
        coordinator: u64,
        /// Designated canary worker IDs (repeatable)
        #[arg(long = "worker", value_name = "ID")]
        workers: Vec<u64>,
        /// Minimum clean matched samples required for promotion
        #[arg(long, value_name = "N", default_value_t = 3)]
        min_samples: usize,
        /// Maximum allowed canary latency ratio in permille of baseline (`1050` = +5%)
        #[arg(long, value_name = "PERMILLE", default_value_t = 1_050)]
        max_latency_permille: u32,
        /// Selected workspace crates eligible under `serve-selected-workspace` (repeatable)
        #[arg(long = "selected-crate", value_name = "NAME")]
        selected_crates: Vec<String>,
        /// Idempotent operation ID
        #[arg(long, value_name = "ID")]
        operation_id: Option<String>,
        /// Expected current revision
        #[arg(long, value_name = "REV")]
        expected_revision: Option<u64>,
        /// RABS state directory (default: $RABS_STATE_DIR or ~/.cache/rch/rabs-state)
        #[arg(long, value_name = "DIR")]
        state_dir: Option<PathBuf>,
    },
    /// Evaluate matched-cohort canary samples from a JSON file (promotes isolated cohort, refuses invalid/unknown data, or quarantines & rolls back on incidents)
    Evaluate {
        /// Path to JSON file containing `{ "cohort": {...}, "samples": [...] }`
        #[arg(long, value_name = "PATH")]
        samples_file: PathBuf,
        /// Target feature mode to promote to on clean canary pass
        #[arg(long, value_name = "MODE")]
        target_mode: String,
        /// Isolated scope to promote (e.g. `repo:cohort-a`); omit only with `--allow-live-fleet-promotion`
        #[arg(long, value_name = "SCOPE")]
        scope: Option<String>,
        /// Explicitly allow fleet-wide default promotion (blocked by default)
        #[arg(long)]
        allow_live_fleet_promotion: bool,
        /// In-flight actions drained before incident rollback
        #[arg(long, value_name = "N", default_value_t = 0)]
        drained_in_flight: u32,
        /// Idempotent operation ID
        #[arg(long, value_name = "ID")]
        operation_id: Option<String>,
        /// Expected current revision
        #[arg(long, value_name = "REV")]
        expected_revision: Option<u64>,
        /// RABS state directory (default: $RABS_STATE_DIR or ~/.cache/rch/rabs-state)
        #[arg(long, value_name = "DIR")]
        state_dir: Option<PathBuf>,
    },
    /// Record a peer rollout acknowledgment or peer loss event
    PeerAck {
        /// Peer identifier (e.g. `worker-7`)
        #[arg(long, value_name = "PEER")]
        peer: String,
        /// Last revision applied on that peer
        #[arg(long, value_name = "REV")]
        revision: u64,
        /// Peer status (`applied|pending|lost`)
        #[arg(long, value_name = "STATUS")]
        status: String,
        /// Optional diagnostic detail
        #[arg(long, value_name = "TEXT")]
        detail: Option<String>,
        /// RABS state directory (default: $RABS_STATE_DIR or ~/.cache/rch/rabs-state)
        #[arg(long, value_name = "DIR")]
        state_dir: Option<PathBuf>,
    },
}

/// One quarantine operation (R004 / H012).
#[derive(Debug, Subcommand)]
pub enum QuarantineAction {
    /// List active quarantines (optionally filtered by scope)
    List {
        /// CAS root directory (default: rabsd's state dir)
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
        /// Optional scope filter (`location|logical-object|action-entry`)
        #[arg(long, value_name = "SCOPE")]
        scope: Option<String>,
    },
    /// Inspect quarantine status for a specific (scope, subject)
    Inspect {
        /// Quarantine scope (`location|logical-object|action-entry`)
        #[arg(value_name = "SCOPE")]
        scope: String,
        /// Quarantine subject (store path, object key, or action key)
        #[arg(value_name = "SUBJECT")]
        subject: String,
        /// CAS root directory (default: rabsd's state dir)
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
    },
    /// Verify a restored raw or packed replica offline and issue a repair ID without releasing
    Verify {
        /// Scrub quarantine scope (`location` or `logical-object`)
        #[arg(value_name = "SCOPE")]
        scope: String,
        /// Exact recorded store path or complete object key
        #[arg(value_name = "SUBJECT")]
        subject: String,
        /// CAS root directory (default: rabsd's state dir)
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
    },
    /// Release a quarantine after rechecking the current repair and replica
    Release {
        /// Quarantine scope (`location|logical-object|action-entry`)
        #[arg(value_name = "SCOPE")]
        scope: String,
        /// Quarantine subject (store path, object key, or action key)
        #[arg(value_name = "SUBJECT")]
        subject: String,
        /// Repair ID from `rch rabs quarantine verify` for this incident
        #[arg(long, value_name = "RECEIPT_ID")]
        receipt_id: String,
        /// Optional decision sequence override
        #[arg(long, value_name = "SEQ")]
        seq: Option<u64>,
        /// CAS root directory (default: rabsd's state dir)
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
    },
}

/// One release-verdict operation (`bd-dockb`).
#[derive(Debug, Subcommand)]
pub enum ReleaseVerdictAction {
    /// Inspect the durable release verdict and standing for a build
    Show {
        /// CAS root directory (default: rabsd's state dir)
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
        /// Build identity to inspect (default: this binary's derived identity)
        #[arg(long, value_name = "BUILD")]
        build: Option<String>,
        /// Evaluation timestamp in Unix microseconds (default: current wall clock)
        #[arg(long, value_name = "MICROS")]
        now_micros: Option<i64>,
        /// Coordinator clock epoch to evaluate against
        #[arg(long, value_name = "EPOCH", default_value_t = 0)]
        clock_epoch: u64,
    },
    /// Record a durable release verdict for a build after a passing corpus run
    Record {
        /// CAS root directory (default: rabsd's state dir; initialized if absent)
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
        /// Build identity to authorize (default: this binary's derived identity)
        #[arg(long, value_name = "BUILD")]
        build: Option<String>,
        /// Corpus identifier that produced this verdict
        #[arg(long, value_name = "CORPUS")]
        corpus: String,
        /// Number of records that replayed under both stock and RABS (> 0)
        #[arg(long, value_name = "N")]
        replayed: u64,
        /// Number of divergences explicitly explained by operator policy
        #[arg(long, value_name = "N", default_value_t = 0)]
        explained: u64,
        /// Optional validity window in seconds
        #[arg(long, value_name = "SECS")]
        max_age_secs: Option<u64>,
        /// Evaluation timestamp in Unix microseconds (default: current wall clock)
        #[arg(long, value_name = "MICROS")]
        evaluated_at_micros: Option<i64>,
        /// Conservative clock uncertainty in microseconds
        #[arg(long, value_name = "MICROS", default_value_t = 0)]
        clock_uncertainty_micros: u64,
        /// Coordinator clock epoch
        #[arg(long, value_name = "EPOCH", default_value_t = 0)]
        clock_epoch: u64,
    },
}

/// One worker operation.
#[derive(Debug, Subcommand)]
pub enum WorkerAction {
    /// A gone worker's open sessions are ended, store drift is repaired
    /// against filesystem reality, and safe-resolution proposals are
    /// listed for anything stale. Proposals are NEVER auto-applied.
    Reconcile {
        /// Worker identity
        #[arg(value_name = "WORKER")]
        worker: String,
        /// CAS root directory (default: rabsd's state dir)
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
    },
}

/// One GC operation.
#[derive(Debug, Subcommand)]
pub enum GcAction {
    /// Dry-run receipt: what would be reclaimed, why, per layer
    Plan {
        /// CAS root directory (default: rabsd's state dir)
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
        /// GC mode
        #[arg(long, value_name = "normal|emergency")]
        mode: Option<String>,
        /// Complete object_key in this store to hold as an active build (repeatable)
        #[arg(long = "protect", value_name = "KEY")]
        protect: Vec<String>,
        /// Maximum locations to select (zero selects none)
        #[arg(long, value_name = "N")]
        budget: Option<usize>,
        /// Assert reconciliation has completed (unlocks provisional eviction)
        #[arg(long)]
        reconciled: bool,
        /// Maximum locations listed per receipt section
        #[arg(long, value_name = "N", default_value_t = DEFAULT_MAX_LISTED)]
        max_listed: usize,
    },
    /// Execute a fresh plan; emits the actual reclaim receipt
    Run {
        /// CAS root directory (default: rabsd's state dir)
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
        /// GC mode
        #[arg(long, value_name = "normal|emergency")]
        mode: Option<String>,
        /// Complete object_key in this store to hold as an active build (repeatable)
        #[arg(long = "protect", value_name = "KEY")]
        protect: Vec<String>,
        /// Maximum locations to retire, or physical backing candidates with --physical (zero does no reclamation)
        #[arg(long, value_name = "N")]
        budget: Option<usize>,
        /// Assert reconciliation has completed (unlocks provisional eviction)
        #[arg(long)]
        reconciled: bool,
        /// Maximum locations listed per receipt section
        #[arg(long, value_name = "N", default_value_t = DEFAULT_MAX_LISTED)]
        max_listed: usize,
        /// Unlink eligible payload files under exclusive offline ownership
        #[arg(long)]
        physical: bool,
        /// Positive monotonic grace before a second observation (default: 300)
        #[arg(long, value_name = "SECONDS", requires = "physical", value_parser = clap::value_parser!(u64).range(1..=86_400))]
        grace_secs: Option<u64>,
    },
    /// Prior runs with planned-vs-actual deltas
    History {
        /// CAS root directory (default: rabsd's state dir)
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
        /// Rows to show (newest first)
        #[arg(long, value_name = "N")]
        limit: Option<usize>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use rabs_protocol::result_identity::{DigestAlgorithm, TypedDigest};
    use tempfile::TempDir;

    struct TestStore {
        _dir: TempDir,
        store: SqlMetadataStore<RusqliteEngine>,
    }

    fn fresh_store(_tag: &str) -> TestStore {
        let dir = TempDir::new().expect("tempdir");
        let engine = RusqliteEngine::open(&dir.path().join("meta.sqlite")).expect("engine opens");
        let store = SqlMetadataStore::open(engine).expect("store opens");
        TestStore { _dir: dir, store }
    }

    fn test_index(cas_root: &Path) -> SqlMetadataStore<RusqliteEngine> {
        let engine = RusqliteEngine::open(&cas_root.join("meta.sqlite")).expect("engine opens");
        SqlMetadataStore::open(engine).expect("store opens")
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    async fn invoke_gc(root: &Path, args: &[&str]) -> anyhow::Result<serde_json::Value> {
        let mut command = vec!["gc"];
        command.extend_from_slice(args);
        invoke_rabs(root, &command).await
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    async fn invoke_rabs(root: &Path, args: &[&str]) -> anyhow::Result<serde_json::Value> {
        let output =
            invoke_rabs_output(root, args, Some(crate::ui::context::OutputFormat::Json)).await?;
        Ok(serde_json::from_str(&output)?)
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    async fn invoke_rabs_output(
        root: &Path,
        args: &[&str],
        format: Option<crate::ui::context::OutputFormat>,
    ) -> anyhow::Result<String> {
        use clap::Parser as _;
        let mut argv = vec!["rch".to_owned()];
        if let Some(format) = format {
            argv.extend([
                "--json".to_owned(),
                "--format".to_owned(),
                format.to_string(),
            ]);
        }
        argv.push("rabs".to_owned());
        argv.extend(args.iter().map(|arg| (*arg).to_owned()));
        argv.extend(["--cas-root".to_owned(), root.to_str().unwrap().to_owned()]);
        let cli = crate::Cli::try_parse_from(argv)?;
        let stdout = crate::ui::writer::SharedOutputBuffer::new();
        let stderr = crate::ui::writer::SharedOutputBuffer::new();
        let ctx = std::sync::Arc::new(OutputContext::with_writers(
            crate::ui::context::OutputConfig {
                json: format.is_some(),
                format: format.unwrap_or_default(),
                color: crate::ui::context::ColorChoice::Never,
                ..Default::default()
            },
            stdout.as_writer(false),
            stderr.as_writer(false),
        ));
        // Match the executable's main-thread stack when dispatching its large
        // unoptimized command future from a small Rust test thread.
        let (sender, receiver) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("rabs-command-test".to_owned())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let result = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("CLI test runtime")
                    .block_on(crate::dispatch_command(cli, ctx));
                let _ = sender.send(result);
            })?;
        receiver.await??;
        assert!(stderr.to_string_lossy().is_empty());
        Ok(stdout.to_string_lossy())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    async fn assert_operation_toon(root: &Path, args: &[&str], expected: &serde_json::Value) {
        // tru returns f64 for every number. These fixtures contain only small
        // unsigned integers, so require exact, lossless equality for all fields.
        fn expected_numbers(value: &mut serde_json::Value) {
            use serde_json::Value;
            match value {
                Value::Number(number) => {
                    let exact = u32::try_from(number.as_u64().unwrap()).unwrap();
                    *value = Value::from(f64::from(exact));
                }
                Value::Array(values) => values.iter_mut().for_each(expected_numbers),
                Value::Object(map) => map.values_mut().for_each(expected_numbers),
                _ => {}
            }
        }
        let toon = invoke_rabs_output(root, args, Some(crate::ui::context::OutputFormat::Toon))
            .await
            .unwrap();
        let decoded: serde_json::Value =
            serde_json::from_str(&toon_rust::toon_to_json(&toon).unwrap()).unwrap();
        assert_eq!(decoded["command"], expected["command"]);
        assert_eq!(decoded["success"], true);
        let mut data = expected["data"].clone();
        expected_numbers(&mut data);
        assert_eq!(decoded["data"], data);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test(flavor = "current_thread")]
    async fn operation_show_dispatch_preserves_history_unknowns_and_read_only_store() {
        use rabs_cas::action_inspection::{
            OperationEventRecord, OperationPhase, record_operation_event,
        };
        use std::os::unix::fs::PermissionsExt as _;
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let id = "edge-request:authority:7";
        let key = format!("rabs.action-key.sha256.v1:{}", "ab".repeat(32));
        let mut store = test_index(root);
        let mut admitted = OperationEventRecord::new(id, OperationPhase::Admitted);
        admitted.build_id = Some("build-7".to_owned());
        admitted.request_id = Some("request-42".to_owned());
        record_operation_event(&mut store, 1, &admitted).unwrap();
        let other = OperationEventRecord::new("edge-request:other:1", OperationPhase::Admitted);
        record_operation_event(&mut store, 90, &other).unwrap();
        let manifest = digest(81);
        let child = digest(82);
        let manifest_key = rabs_cas::metadata_store::digest_key(&manifest);
        let child_key = rabs_cas::metadata_store::digest_key(&child);
        store.record_object(&manifest, 123).unwrap();
        store.record_object(&child, 11).unwrap();
        store.add_object_edge(&manifest, &child, "output").unwrap();
        store
            .add_location(&manifest, "blobs/manifest", Some(1), "raw", true)
            .unwrap();
        let mut terminal = OperationEventRecord::new(id, OperationPhase::Terminal);
        terminal.action_key = Some(key.clone());
        terminal.manifest_key = Some(manifest_key.clone());
        terminal.outcome = Some("serve-failed".to_owned());
        terminal.compiler_skip_authorized = Some(false);
        terminal.materialization_succeeded = Some(false);
        record_operation_event(&mut store, 2, &terminal).unwrap();
        let before_rows = store.differential_snapshot().unwrap();
        drop(store);
        let before = std::fs::read(root.join("meta.sqlite")).unwrap();
        let names = || {
            root.read_dir()
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<std::collections::BTreeSet<_>>()
        };
        let before_names = names();

        let list_args = ["operation", "list", "--limit", "1"];
        let list = invoke_rabs(root, &list_args).await.unwrap();
        assert_eq!(list["command"], "rabs operation list");
        assert_eq!(list["data"]["schema"], "rch.rabs-operation-list.v1");
        assert_eq!(list["data"]["distinct_operations"], 2);
        assert_eq!(list["data"]["older_receipts"], false);
        assert_eq!(list["data"]["listing_truncated"], true);
        let entries = list["data"]["latest_observations"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        let discovered = entries[0]["operation_id"].as_str().unwrap();
        assert_eq!(discovered, id);
        assert_eq!(entries[0]["phase"], "terminal");
        assert_eq!(entries[0]["action_key"], key);
        assert_eq!(entries[0]["build_id"], serde_json::Value::Null);
        assert_operation_toon(root, &list_args, &list).await;
        let plain_list = invoke_rabs_output(root, &list_args, None).await.unwrap();
        assert!(plain_list.contains("edge-request:authority:7  terminal outcome=serve-failed"));
        assert!(plain_list.contains("omitted by --limit"));
        assert!(!plain_list.contains(&other.operation_id));
        for invalid in ["0", "257"] {
            assert!(
                invoke_rabs(root, &["operation", "list", "--limit", invalid])
                    .await
                    .is_err()
            );
        }
        let shown = invoke_rabs(root, &["operation", "show", discovered])
            .await
            .unwrap();
        assert_eq!(shown["data"]["events"][1], entries[0]);
        assert_eq!(shown["command"], "rabs operation show");
        assert_eq!(shown["data"]["schema"], "rch.rabs-operation.v1");
        assert_eq!(shown["data"]["total_events"], 2);
        assert_eq!(shown["data"]["events"][1]["outcome"], "serve-failed");
        assert_eq!(
            shown["data"]["events"][1]["materialization_succeeded"],
            false
        );
        assert_eq!(
            shown["data"]["events"][1]["build_id"],
            serde_json::Value::Null
        );
        assert_eq!(
            shown["data"]["events"][1]["worker_id"],
            serde_json::Value::Null
        );
        assert_eq!(
            shown["data"]["current_actions"]["items"][0]["action_key"],
            key
        );
        assert_eq!(shown["data"]["serving_authorization_evaluated"], false);
        let object = &shown["data"]["current_objects"]["items"][0];
        assert_eq!(object["object_key"], manifest_key);
        assert_eq!(
            object["locations"]["items"][0]["store_path"],
            "blobs/manifest"
        );
        assert_eq!(object["children"]["items"][0], child_key);
        let args = ["operation", "show", id];
        assert_operation_toon(root, &args, &shown).await;
        let plain = invoke_rabs_output(root, &args, None).await.unwrap();
        for fact in [
            "request=request-42 build=build-7 worker=unknown",
            "request=unknown build=unknown worker=unknown",
            "materialization_succeeded=false",
            "replicas=1/1 children=1/1",
            "replica \"blobs/manifest\" encoding=\"raw\" durable=true quarantined=false",
            &manifest_key,
            &child_key,
        ] {
            assert!(plain.contains(fact), "missing {fact} in {plain}");
        }
        let limited = invoke_rabs(root, &["operation", "show", id, "--limit", "1"])
            .await
            .unwrap();
        assert_eq!(limited["data"]["total_events"], 2);
        assert_eq!(limited["data"]["events_truncated"], true);
        assert_eq!(limited["data"]["events"].as_array().unwrap().len(), 1);
        assert_eq!(limited["data"]["current_actions"]["total"], 0);
        assert_eq!(limited["data"]["current_objects"]["total"], 0);
        let clipped = invoke_rabs_output(root, &["operation", "show", id, "--limit", "1"], None)
            .await
            .unwrap();
        assert!(clipped.contains("Showing the earliest events"));
        assert!(!clipped.contains("blobs/manifest"));
        assert!(!clipped.contains(&child_key));
        let unknown = invoke_rabs(root, &["operation", "show", "never-recorded"])
            .await
            .unwrap();
        assert_eq!(unknown["data"]["observed"], false);
        assert_eq!(unknown["data"]["total_events"], 0);
        for action in [
            OperationAction::Show {
                id: id.into(),
                cas_root: Some(root.into()),
                limit: 64,
            },
            OperationAction::List {
                cas_root: Some(root.into()),
                limit: 20,
            },
        ] {
            let (output, closed) = std::os::unix::net::UnixStream::pair().unwrap();
            drop(closed);
            let ctx = OutputContext::with_writers(
                crate::ui::context::OutputConfig {
                    force_mode: Some(crate::ui::context::OutputMode::Plain),
                    ..Default::default()
                },
                crate::ui::OutputWriter::new(output, false),
                crate::ui::writer::SharedOutputBuffer::new().as_writer(false),
            );
            let error = run_operation(action, &ctx).unwrap_err();
            assert!(crate::output_delivery_failed(&error));
        }
        let action = invoke_rabs(root, &["action", "show", &key]).await.unwrap();
        assert_eq!(action["command"], "rabs action show");
        assert_eq!(action["data"]["action_key"], key);
        assert_eq!(std::fs::read(root.join("meta.sqlite")).unwrap(), before);
        assert_eq!(names(), before_names);
        assert_eq!(
            open_store(root).unwrap().differential_snapshot().unwrap(),
            before_rows
        );
        let absent = root.join("absent-store");
        assert!(
            invoke_rabs(&absent, &["operation", "show", id])
                .await
                .is_err()
        );
        assert!(
            invoke_rabs(root, &["operation", "show", id, "--limit", "0"])
                .await
                .is_err()
        );
        assert!(!absent.exists());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn physical_fixture() -> (TempDir, Vec<(TypedDigest, PathBuf, Vec<u8>)>) {
        use rabs_cas::blob_store::{
            BlobStoreLayout, DurabilityPolicy, PutLimits, RAW_PROFILE_V1, put_if_absent,
        };
        use rabs_cas::digest_set::{DigestRequest, digest_set};
        use std::os::unix::fs::PermissionsExt as _;
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let layout = BlobStoreLayout::open(&root.join("blobs")).unwrap();
        let mut store = test_index(&root);
        store
            .acquire_authority(&rabs_cas::metadata_store::AuthorityRow {
                digest: TypedDigest {
                    algorithm: DigestAlgorithm::Sha256V1,
                    domain: rabs_cas::publication::AUTHORITY_DIGEST_DOMAIN,
                    bytes: [31; 32],
                },
                cluster_id: std::env::var("RABS_CLUSTER_ID").unwrap_or_else(|_| "local".into()),
                incarnation: 1,
                term: 1,
                acquired_seq: 1,
            })
            .unwrap();
        let mut copies = Vec::new();
        for bytes in [
            b"first disposable file".as_slice(),
            b"second disposable file",
            b"durable pin",
            b"operator hold",
        ] {
            let object = digest_set(bytes, DigestRequest::default(), None)
                .unwrap()
                .atp_content_id;
            put_if_absent(
                &layout,
                &mut store,
                &object,
                &mut &bytes[..],
                PutLimits::default(),
                DurabilityPolicy::FULL,
            )
            .unwrap();
            copies.push((
                object.clone(),
                layout.published_path(&object, RAW_PROFILE_V1, &object),
                bytes.to_vec(),
            ));
        }
        store
            .create_pin(
                91,
                &copies[2].0,
                "physical-cli-test",
                "open-reader",
                None,
                None,
                true,
                "physical CLI retention",
            )
            .unwrap();
        (dir, copies)
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test(flavor = "current_thread")]
    async fn physical_gc_dispatch_unlinks_real_files_and_preserves_pins_and_requested_holds() {
        let (dir, copies) = physical_fixture();
        let hold = rabs_cas::metadata_store::digest_key(&copies[3].0);
        let zero = invoke_gc(
            dir.path(),
            &[
                "run",
                "--physical",
                "--grace-secs",
                "1",
                "--budget",
                "0",
                "--max-listed",
                "0",
            ],
        )
        .await
        .unwrap();
        assert_eq!(zero["data"]["unlinked_files"], 0);
        assert_eq!(zero["data"]["retired_locations"], 0);
        for (_, path, bytes) in &copies {
            assert_eq!(std::fs::read(path).unwrap(), *bytes);
        }
        let response = invoke_gc(
            dir.path(),
            &[
                "run",
                "--physical",
                "--grace-secs",
                "1",
                "--budget",
                "2",
                "--protect",
                &hold,
                "--max-listed",
                "0",
            ],
        )
        .await
        .unwrap();
        let report = &response["data"];
        assert_eq!(response["success"], true);
        assert_eq!(report["schema"], "rch.rabs-gc-physical-run.v1");
        assert_eq!(report["state"], "completed");
        assert_eq!(report["passes"].as_array().unwrap().len(), 2);
        assert_eq!(report["unlinked_files"], 2);
        assert_eq!(
            report["unlinked_bytes"],
            (copies[0].2.len() + copies[1].2.len()) as u64
        );
        assert_eq!(report["retired_locations"], 2);
        assert_eq!(report["recovered_locations"], 0);
        assert_eq!(report["unlinked"], serde_json::json!([]));
        assert_eq!(report["unlinked_truncated"], true);
        assert!(!copies[0].1.exists());
        assert!(!copies[1].1.exists());
        for (_, path, bytes) in &copies[2..] {
            assert_eq!(std::fs::read(path).unwrap(), *bytes);
        }
        let history = invoke_gc(dir.path(), &["history"]).await.unwrap();
        let actual = &history["data"]["entries"][0];
        assert_eq!(actual["reclaim_unit"], "files");
        assert_eq!(actual["unlinked_files"], 2);
        assert_eq!(actual["unlinked_bytes"], report["unlinked_bytes"]);
        assert_eq!(actual["retired_locations"], 2);
        let mut inspection = open_store(dir.path()).unwrap();
        assert!(
            inspection
                .object_locations(&copies[0].0)
                .unwrap()
                .is_empty()
        );
        assert_eq!(inspection.object_locations(&copies[2].0).unwrap().len(), 1);
        assert_eq!(inspection.object_locations(&copies[3].0).unwrap().len(), 1);
        assert_eq!(
            inspection
                .pin_released_by_hex(&format!("{:032x}", 91))
                .unwrap(),
            Some(false)
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test(flavor = "current_thread")]
    async fn physical_gc_dispatch_refuses_active_owner_and_incomplete_inventory() {
        let (dir, copies) = physical_fixture();
        let owner = rabs_cas::startup_reconciliation::MountLock::acquire(dir.path()).unwrap();
        let args = ["run", "--physical", "--grace-secs", "1", "--budget", "1"];
        assert!(invoke_gc(dir.path(), &args).await.is_err());
        drop(owner);
        let before = open_store(dir.path())
            .unwrap()
            .differential_snapshot()
            .unwrap();
        std::os::unix::fs::symlink(&copies[0].1, dir.path().join("blobs/ambiguous-link")).unwrap();
        assert!(
            invoke_gc(dir.path(), &args)
                .await
                .unwrap_err()
                .to_string()
                .contains("inventory")
        );
        assert_eq!(
            open_store(dir.path())
                .unwrap()
                .differential_snapshot()
                .unwrap(),
            before
        );
        for (_, path, bytes) in &copies {
            assert_eq!(std::fs::read(path).unwrap(), *bytes);
        }
    }

    #[test]
    fn physical_gc_history_distinguishes_same_sequence_metadata_receipts_and_unknown_old_bytes() {
        use rabs_cas::metadata_store::{GcReceiptRow, PhysicalGcReceiptRow};
        let mut ts = fresh_store("physical-history");
        ts.store
            .record_gc_receipt(&GcReceiptRow {
                seq: 1,
                mode: "normal".into(),
                planned: 3,
                reclaimed: 3,
                skipped: 0,
                truncated: false,
            })
            .unwrap();
        ts.store
            .record_physical_gc_receipt(&PhysicalGcReceiptRow {
                gc: GcReceiptRow {
                    seq: 1,
                    mode: "physical-blob-v1".into(),
                    planned: 1,
                    reclaimed: 1,
                    skipped: 0,
                    truncated: false,
                },
                unlinked_bytes: 123,
                recovered_locations: 0,
                retired_locations: 3,
            })
            .unwrap();
        ts.store
            .record_gc_receipt(&GcReceiptRow {
                seq: 2,
                mode: "physical-blob-v1".into(),
                planned: 1,
                reclaimed: 1,
                skipped: 0,
                truncated: false,
            })
            .unwrap();
        let history = history_receipt(&mut ts.store, 10).unwrap();
        assert_eq!(history.entries.len(), 3);
        assert_eq!(history.entries[0].unlinked_files, 1);
        assert_eq!(history.entries[0].unlinked_bytes, None);
        assert_eq!(history.entries[0].retired_locations, None);
        assert_eq!(history.entries[1].unlinked_bytes, Some(123));
        assert_eq!(history.entries[1].retired_locations, Some(3));
        assert_eq!(history.entries[2].reclaim_unit, "metadata-locations");
        assert_eq!(history.entries[2].unlinked_files, 0);
        assert_eq!(history.entries[2].unlinked_bytes, Some(0));
        assert_eq!(history.entries[2].retired_locations, Some(3));
    }

    fn digest(tag: u8) -> TypedDigest {
        TypedDigest {
            algorithm: DigestAlgorithm::Sha256V1,
            domain: "rabs.object.sha256.v1",
            bytes: [tag; 32],
        }
    }

    fn key(tag: u8) -> String {
        rabs_cas::metadata_store::digest_key(&digest(tag))
    }

    /// Seed: cold committed 1..=3 (reclaimable), hot dependency 4,
    /// toolchain 5, authoritative evidence 6, provisional 7.
    fn seed(store: &mut SqlMetadataStore<RusqliteEngine>) -> GcWorld {
        for tag in 1..=7_u8 {
            store.record_object(&digest(tag), 64).expect("object");
            store
                .add_location(&digest(tag), &format!("/cas/{tag}"), Some(1), "raw", true)
                .expect("location");
        }
        let mut policies = BTreeMap::new();
        for (tag, class, last_use) in [
            (4_u8, PolicyClass::HotDependency, 9_u64),
            (5, PolicyClass::Toolchain, 9),
            (6, PolicyClass::AuthoritativeEvidence, 9),
            (7, PolicyClass::ProvisionalStaging, 1),
        ] {
            policies.insert(
                key(tag),
                ObjectPolicy {
                    class,
                    last_use_seq: last_use,
                },
            );
        }
        GcWorld {
            protections: ActiveProtections::default(),
            policies,
            reconciliation_complete: false,
            reclaim_budget: DEFAULT_RECLAIM_BUDGET,
        }
    }

    #[test]
    fn reason_codes_cover_every_protection_reason_and_prefix() {
        for reason in [
            ProtectionReason::PinnedOrReachable,
            ProtectionReason::ActiveBuild,
            ProtectionReason::Materialization,
            ProtectionReason::Transfer,
            ProtectionReason::OpenReader,
            ProtectionReason::AuthoritativeEvidence,
            ProtectionReason::AwaitingReconciliation,
            ProtectionReason::RetainedByPolicy,
            ProtectionReason::BudgetTruncated,
        ] {
            let code = reason_code_for(reason);
            assert!(
                code.starts_with("STORAGE_") || code.starts_with("QUARANTINE_"),
                "{code} outside the stable families"
            );
        }
    }

    #[test]
    fn normal_mode_plans_only_cold_committed_results() {
        let mut ts = fresh_store("plan-normal");
        let world = seed(&mut ts.store);
        let receipt = plan_receipt(&mut ts.store, &world, GcMode::Normal, 50).expect("plan");
        assert_eq!(receipt.schema, PLAN_SCHEMA);
        assert_eq!(receipt.seq, 1);
        assert!(!receipt.truncated);
        let reclaimed_keys: BTreeSet<String> = receipt
            .reclaim
            .iter()
            .map(|l| l.object_key.clone())
            .collect();
        assert_eq!(
            reclaimed_keys.len(),
            3,
            "cold committed 1..=3: {reclaimed_keys:?}"
        );
        for tag in 4..=7_u8 {
            assert!(!reclaimed_keys.contains(&key(tag)));
        }
        let codes: BTreeSet<&str> = receipt
            .reason_counts
            .iter()
            .map(|rc| rc.reason_code)
            .collect();
        assert!(codes.contains(RC_RETAINED_BY_POLICY), "{codes:?}");
        assert!(codes.contains(RC_AUTHORITATIVE_EVIDENCE), "{codes:?}");
        assert!(
            codes.contains(RC_AWAITING_RECONCILIATION),
            "unreconciled provisional must be protected: {codes:?}"
        );
    }

    #[test]
    fn emergency_mode_widens_to_hot_dependency_and_toolchain() {
        let mut ts = fresh_store("plan-emergency");
        let mut world = seed(&mut ts.store);
        world.reconciliation_complete = true;
        let receipt = plan_receipt(&mut ts.store, &world, GcMode::Emergency, 50).expect("plan");
        let reclaimed_keys: BTreeSet<String> = receipt
            .reclaim
            .iter()
            .map(|l| l.object_key.clone())
            .collect();
        assert!(reclaimed_keys.contains(&key(4)), "hot dep under emergency");
        assert!(
            reclaimed_keys.contains(&key(5)),
            "toolchain under emergency"
        );
        assert!(reclaimed_keys.contains(&key(7)), "reconciled provisional");
        assert!(!reclaimed_keys.contains(&key(6)), "evidence never evicted");
    }

    #[test]
    fn zero_budget_retires_nothing_even_in_emergency_mode() {
        let mut ts = fresh_store("zero-budget");
        seed(&mut ts.store);
        let before = ts.store.reconciliation_scan().unwrap();
        assert_eq!(before.len(), 7);
        for mode in [GcMode::Normal, GcMode::Emergency] {
            let world = build_world(&mut ts.store, &[], 0, true).unwrap();
            let plan = plan_receipt(&mut ts.store, &world, mode, 0).unwrap();
            assert_eq!(plan.budget, 0);
            assert_eq!(plan.reclaim_total, 0);
            assert_eq!(plan.protected_total, 7);
            assert!(plan.truncated && plan.protected_truncated);
            assert_eq!(plan.reason_counts.len(), 1);
            assert_eq!(plan.reason_counts[0].reason_code, RC_BUDGET_TRUNCATED);
            assert_eq!(plan.reason_counts[0].count, 7);
            let run = run_receipt(&mut ts.store, &world, mode, 50).unwrap();
            assert!(run.truncated);
            assert_eq!(run.planned, 0);
            assert_eq!(run.reclaimed_total, 0);
            assert_eq!(run.skipped_total, 0);
            assert_eq!(ts.store.reconciliation_scan().unwrap(), before);
        }
        assert_eq!(history_receipt(&mut ts.store, 0).unwrap().count, 0);
        let recent = history_receipt(&mut ts.store, 1).unwrap();
        assert_eq!(recent.count, 1);
        assert_eq!(recent.entries[0].mode, "emergency");
        assert_eq!(recent.entries[0].reclaimed, 0);
    }

    #[test]
    fn budget_truncation_marks_overflow_as_budget_truncated() {
        let mut ts = fresh_store("plan-budget");
        let world = seed(&mut ts.store);
        let mut world = world;
        world.reclaim_budget = 1;
        let receipt = plan_receipt(&mut ts.store, &world, GcMode::Normal, 50).expect("plan");
        assert!(receipt.truncated);
        assert_eq!(receipt.reclaim_total, 1);
        // Normal mode admits exactly the three cold committed results as
        // candidates (see `normal_mode_plans_only_cold_committed_results`);
        // policy-protected objects keep their own reason code and never
        // enter the budget pass. Budget 1 therefore truncates the other 2.
        assert!(
            receipt
                .reason_counts
                .iter()
                .any(|rc| rc.reason_code == RC_BUDGET_TRUNCATED && rc.count == 2),
            "{:?}",
            receipt.reason_counts
        );
        assert_eq!(receipt.protected_total, 6, "4 by policy + 2 by budget");
    }

    #[test]
    fn listing_bounds_apply_with_truncation_flags() {
        let mut ts = fresh_store("plan-bounds");
        let world = seed(&mut ts.store);
        let receipt = plan_receipt(&mut ts.store, &world, GcMode::Normal, 2).expect("plan");
        assert_eq!(receipt.reclaim.len(), 2);
        assert!(receipt.reclaim_truncated);
        assert_eq!(receipt.reclaim_total, 3);
    }

    #[test]
    fn run_executes_and_history_records_planned_vs_actual() {
        let mut ts = fresh_store("run-history");
        let world = seed(&mut ts.store);
        let run = run_receipt(&mut ts.store, &world, GcMode::Normal, 50).expect("run");
        assert_eq!(run.planned, 3);
        assert_eq!(run.reclaimed.len(), 3, "all three exist, none skipped");
        assert_eq!(run.seq, 1);

        let history = history_receipt(&mut ts.store, 10).expect("history");
        assert_eq!(history.count, 1);
        let entry = &history.entries[0];
        assert_eq!(entry.seq, 1);
        assert_eq!(entry.mode, "normal");
        assert_eq!(entry.planned, 3);
        assert_eq!(entry.reclaimed, 3);
        assert_eq!(entry.skipped, 0);
        assert_eq!(entry.unaccounted, 0);

        // Second run sees a bumped sequence and nothing left to reclaim.
        let second = run_receipt(&mut ts.store, &world, GcMode::Normal, 50).expect("run 2");
        assert_eq!(second.seq, 2);
        assert_eq!(second.planned, 0);
    }

    #[test]
    fn vanished_planned_location_is_skipped_never_silent() {
        let mut ts = fresh_store("run-skip");
        let world = seed(&mut ts.store);
        ts.store
            .set_location_quarantined(&digest(1), "/cas/1", true)
            .unwrap();
        let quarantined = quarantined_set(&mut ts.store).unwrap();
        // Compute the plan manually so we can delete one candidate between
        // plan and execute — the exact SKIP contract.
        let seq = next_seq(&mut ts.store).expect("seq");
        let plan = rabs_cas::gc::plan_gc(&mut ts.store, &world, GcMode::Normal, seq).expect("plan");
        assert_eq!(plan.reclaim.len(), 3);
        let held_key = key(1);
        let victim = plan
            .reclaim
            .iter()
            .find(|loc| loc.object_key == held_key)
            .unwrap();
        assert!(
            ts.store
                .remove_location_by_key(&victim.object_key, &victim.store_path)
                .expect("remove")
        );
        let receipt = rabs_cas::gc::execute_gc(&mut ts.store, &plan).expect("execute");
        assert_eq!(receipt.planned, 3);
        assert_eq!(receipt.reclaimed.len(), 2);
        assert_eq!(receipt.skipped.len(), 1);
        for limit in [0, 1, 2, 50] {
            let run = execution_receipt(&plan, &receipt, &quarantined, limit);
            assert_eq!(run.reclaimed_total, 2);
            assert_eq!(run.skipped_total, 1);
            assert_eq!(run.reclaimed.len(), limit.min(2));
            assert_eq!(run.skipped.len(), limit.min(1));
            assert_eq!(run.reclaimed_truncated, limit < 2);
            assert_eq!(run.skipped_truncated, limit == 0);
            assert_eq!(run.quarantine_reclaimed, 0, "quarantined copy skipped");
            assert!(!run.truncated);
        }
        let history = history_receipt(&mut ts.store, 5).expect("history");
        assert_eq!(history.entries[0].skipped, 1);
        assert_eq!(history.entries[0].unaccounted, 0);
    }

    #[test]
    fn every_requested_hold_must_resolve_in_the_selected_store() {
        let mut ts = fresh_store("gc-protect-keys");
        seed(&mut ts.store);
        for unknown in [String::new(), "sha256:abc".to_owned(), key(8)] {
            let error = build_world(&mut ts.store, &[key(1), unknown], 7, false).unwrap_err();
            let api = crate::top_level_api_error(&error);
            assert_eq!(api.code, ErrorCode::ConfigValidationError.code_string());
            assert!(api.message.contains("unknown --protect key"));
            assert!(api.remediation.iter().any(|s| s.contains("object_key")));
        }
        let holds = [key(1), key(2), key(1)];
        let world = build_world(&mut ts.store, &holds, 7, false).unwrap();
        let plan = plan_receipt(&mut ts.store, &world, GcMode::Emergency, 7).unwrap();
        assert_eq!(plan.protected_total, 2);
        let run = run_receipt(&mut ts.store, &world, GcMode::Emergency, 7).unwrap();
        assert_eq!(run.reclaimed_total, 5);
        let remaining = ts.store.reconciliation_scan().unwrap();
        assert_eq!(remaining.len(), 2);
        assert!(remaining.iter().all(|loc| holds.contains(&loc.object_key)));
    }

    #[test]
    fn protect_flag_holds_objects_out_of_the_plan() {
        let mut ts = fresh_store("plan-protect");
        let world = seed(&mut ts.store);
        let mut world = world;
        let held = key(2);
        world.protections.active_builds.insert(held.clone());
        let receipt = plan_receipt(&mut ts.store, &world, GcMode::Normal, 50).expect("plan");
        assert!(!receipt.reclaim.iter().any(|l| l.object_key == held));
        assert!(
            receipt
                .protected
                .iter()
                .any(|p| p.object_key == held && p.reason_code == RC_ACTIVE_BUILD)
        );
    }

    #[test]
    fn quarantine_intersection_is_informational_only() {
        let mut ts = fresh_store("plan-quarantine");
        let world = seed(&mut ts.store);
        ts.store
            .set_location_quarantined(&digest(1), "/cas/1", true)
            .expect("quarantine");
        let receipt = plan_receipt(&mut ts.store, &world, GcMode::Normal, 50).expect("plan");
        assert_eq!(receipt.quarantine_reclaim_candidates, 1);
        // Engine semantics untouched: object 1 remains reclaim-planned.
        assert!(receipt.reclaim.iter().any(|l| l.object_key == key(1)));
        let actual = run_receipt(&mut ts.store, &world, GcMode::Normal, 0).unwrap();
        assert_eq!(actual.quarantine_reclaimed, 1);
        assert!(actual.reclaimed.is_empty());
        assert_eq!(actual.reclaimed_total, 3);
        let history = history_receipt(&mut ts.store, 1).unwrap();
        assert_eq!(history.entries[0].reclaimed, actual.reclaimed_total);
    }

    #[test]
    fn mode_parsing_is_strict() {
        assert!(matches!(parse_mode(None), Ok(GcMode::Normal)));
        assert!(matches!(
            parse_mode(Some("EMERGENCY")),
            Ok(GcMode::Emergency)
        ));
        assert!(parse_mode(Some("bogus")).is_err());
    }

    #[test]
    fn history_on_fresh_store_is_empty_not_an_error() {
        let mut ts = fresh_store("history-empty");
        let receipt = history_receipt(&mut ts.store, 10).expect("history");
        assert_eq!(receipt.count, 0);
        assert!(receipt.entries.is_empty());
    }

    #[test]
    fn missing_cas_root_refuses_without_creating() {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path().join("nope");
        let err = match open_store(&root) {
            Err(err) => err,
            Ok(_) => panic!("must refuse a missing CAS root"),
        };
        assert!(err.to_string().contains(RC_CAS_ROOT_MISSING), "{err}");
        assert!(!root.exists(), "must not create anything");
    }

    #[cfg(unix)]
    #[test]
    fn inspection_and_gc_plan_preserve_closed_database_bytes_metadata_and_siblings() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let dir = tempfile::Builder::new().prefix("cas?#%").tempdir().unwrap();
        let root = dir.path();
        let mut writer = test_index(root);
        let world = seed(&mut writer);
        drop(writer);
        let path = root.join("meta.sqlite");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let capture = || {
            let meta = path.metadata().unwrap();
            let names: BTreeSet<_> = root
                .read_dir()
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            (
                names,
                std::fs::read(&path).unwrap(),
                meta.ino(),
                meta.mode(),
                meta.mtime(),
                meta.mtime_nsec(),
                meta.ctime(),
                meta.ctime_nsec(),
                root.metadata().unwrap().mtime_nsec(),
            )
        };
        let before = capture();
        {
            let mut reader = open_store(root).unwrap();
            let plan = plan_receipt(&mut reader, &world, GcMode::Normal, 50).unwrap();
            assert_eq!(plan.reclaim_total, 3);
            assert_eq!(history_receipt(&mut reader, 10).unwrap().count, 0);
            assert_eq!(
                locate_object_receipt(&mut reader, &key(1))
                    .unwrap()
                    .replicas
                    .len(),
                1
            );
            assert_eq!(quarantine_list_receipt(&mut reader, None).unwrap().count, 0);
            assert!(
                !quarantine_inspect_receipt(&mut reader, "location", "/cas/1")
                    .unwrap()
                    .quarantined
            );
            assert_eq!(
                build_release_verdict_receipt(&mut reader, root, "unseen", 1, 0)
                    .unwrap()
                    .standing,
                "absent"
            );
            let watermark = operations_watermark(&mut reader).unwrap();
            rabs_cas::worker_reconcile::find_stale_state(&mut reader, watermark, 1).unwrap();
            telemetry_receipt(root).unwrap();
            assert!(reader.record_object(&digest(10), 1).is_err());
            assert_eq!(capture(), before);
        }
        assert_eq!(capture(), before);
    }

    #[cfg(unix)]
    #[test]
    fn live_wal_inspection_pins_one_view_and_offline_gc_observes_new_pin() {
        use rabs_cas::startup_reconciliation::MountLock;
        use std::os::unix::fs::PermissionsExt as _;
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_path_buf();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let owner = MountLock::acquire(&root).unwrap();
        let mut writer = test_index(&root);
        let world = seed(&mut writer);
        let mut reader = open_store(&root).unwrap();
        let plan = plan_receipt(&mut reader, &world, GcMode::Normal, 50).unwrap();
        assert_eq!(plan.reclaim_total, 3);
        let blocked = maintain(&root, "gc run", |store| {
            Ok(run_receipt(store, &world, GcMode::Normal, 50)?)
        });
        let blocked = blocked.unwrap_err();
        assert!(blocked.to_string().contains("already mounted"));
        let api = crate::top_level_api_error(&blocked);
        assert!(api.remediation.iter().any(|s| s.contains("rabsd")));
        assert!(
            api.remediation
                .iter()
                .any(|s| s.contains("leave lock files"))
        );
        assert!(!api.remediation.iter().any(|s| s.contains("Clear")));
        writer
            .create_pin(
                8,
                &digest(1),
                "reader",
                "transfer",
                Some(1),
                None,
                true,
                "concurrent",
            )
            .unwrap();
        let pinned = plan_receipt(&mut reader, &world, GcMode::Normal, 50).unwrap();
        assert_eq!(pinned, plan);
        drop(reader);
        let new_plan =
            plan_receipt(&mut open_store(&root).unwrap(), &world, GcMode::Normal, 50).unwrap();
        assert_eq!(new_plan.reclaim_total, 2);
        drop(writer);
        drop(owner);
        let receipt = maintain(&root, "gc run", |store| {
            Ok(run_receipt(store, &world, GcMode::Normal, 50)?)
        })
        .unwrap();
        assert_eq!(receipt.reclaimed.len(), 2);
        let mut after = open_store(&root).unwrap();
        assert_eq!(
            locate_object_receipt(&mut after, &key(1))
                .unwrap()
                .replicas
                .len(),
            1
        );
        assert_eq!(history_receipt(&mut after, 5).unwrap().count, 1);
        let rows = after.query(
            "SELECT reason FROM decision_receipts WHERE kind='offline-maintenance' AND subject='gc run'",
            &[],
        ).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(matches!(&rows[0][0], SqlValue::Text(reason)
            if reason.contains("actor=uid=") && reason.contains("term=0")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn release_handlers_bootstrap_only_on_valid_record_and_respect_legacy_owner() {
        use crate::ui::test_utils::{OutputCapture, assert_valid_json};
        let dir = TempDir::new().unwrap();
        let root = dir.path().join("cas");
        let show = || ReleaseVerdictAction::Show {
            cas_root: Some(root.clone()),
            build: Some("fixture".into()),
            now_micros: Some(2_000),
            clock_epoch: 0,
        };
        let record = |replayed| ReleaseVerdictAction::Record {
            cas_root: Some(root.clone()),
            build: Some("fixture".into()),
            corpus: "test".into(),
            replayed,
            explained: 0,
            max_age_secs: Some(1),
            evaluated_at_micros: Some(1_000),
            clock_uncertainty_micros: 0,
            clock_epoch: 0,
        };
        let output = OutputCapture::json();
        assert!(
            run_release_verdict(show(), &output.context())
                .await
                .is_err()
        );
        assert!(
            run_release_verdict(record(0), &output.context())
                .await
                .is_err()
        );
        assert!(!root.exists());
        run_release_verdict(record(1), &output.context())
            .await
            .unwrap();
        let recorded = assert_valid_json(&output.stdout_string());
        assert_eq!(recorded["data"]["standing"], "authorized");

        // A deployed daemon may only hold the original .mount.lock inode.
        let lock =
            std::fs::File::open(root.join(rabs_cas::startup_reconciliation::MOUNT_LOCK)).unwrap();
        lock.try_lock().unwrap();
        let output = OutputCapture::json();
        let error = run_release_verdict(record(2), &output.context())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("already mounted"));
        lock.unlock().unwrap();
        run_release_verdict(show(), &output.context())
            .await
            .unwrap();
        let shown = assert_valid_json(&output.stdout_string());
        assert_eq!(shown["data"]["verdict"]["replayed"], 1);
    }

    #[test]
    fn release_verdict_show_and_record_round_trip_and_enforce_evidence_and_expiry() {
        let mut ts = fresh_store("release-verdict");
        let build = rabs_protocol::release_authorization::default_build_identity();
        let root = ts._dir.path().to_path_buf();

        let initial =
            build_release_verdict_receipt(&mut ts.store, &root, &build, 1_000, 0).expect("show");
        assert_eq!(initial.standing, "absent");
        assert!(initial.permits_advisory);
        assert!(!initial.permits_required);
        assert!(initial.verdict.is_none());
        drop(ts.store);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let zero_replayed = rabs_protocol::release_authorization::ReleaseVerdict {
            build: build.clone(),
            corpus: "shadow-ci".to_owned(),
            replayed: 0,
            explained: 0,
            validity: rabs_protocol::serving::ServingValidity {
                evaluated_at_unix_micros: 1_000,
                maximum_age_micros: Some(10_000),
                clock_uncertainty_micros: 0,
                coordinator_clock_epoch: 0,
            },
        };
        assert!(
            record_and_verify_release_verdict(&root, &zero_replayed, 1_000, 0).is_err(),
            "zero-replayed verdicts must be refused at record time"
        );

        let valid = rabs_protocol::release_authorization::ReleaseVerdict {
            build: build.clone(),
            corpus: "shadow-ci".to_owned(),
            replayed: 64,
            explained: 1,
            validity: rabs_protocol::serving::ServingValidity {
                evaluated_at_unix_micros: 1_000,
                maximum_age_micros: Some(10_000),
                clock_uncertainty_micros: 0,
                coordinator_clock_epoch: 0,
            },
        };
        let recorded = record_and_verify_release_verdict(&root, &valid, 2_000, 0).expect("record");
        assert_eq!(recorded.standing, "authorized");
        assert!(recorded.permits_advisory);
        assert!(recorded.permits_required);
        assert_eq!(
            recorded.verdict.as_ref().map(|v| v.replayed),
            Some(64),
            "{recorded:?}"
        );

        let mut reader = open_store(&root).expect("open recorded verdict");
        let expired = build_release_verdict_receipt(&mut reader, &root, &build, 25_000, 0)
            .expect("show expired");
        assert_eq!(expired.standing, "expired");
        assert!(expired.permits_advisory);
        assert!(!expired.permits_required);
    }

    #[test]
    fn locate_verifies_raw_contents_independently_of_durability() {
        let mut ts = fresh_store("locate-contents");
        let bytes = b"same bytes, different metadata";
        let object = rabs_cas::digest_set::digest_set(
            bytes,
            rabs_cas::digest_set::DigestRequest::default(),
            None,
        )
        .unwrap()
        .atp_content_id;
        let key = rabs_cas::metadata_store::digest_key(&object);
        for (name, encoding, durable) in [
            ("a-missing", "raw-v1", true),
            ("b-raw", "raw-v1", false),
            ("c-encoded", "deflate-v1", true),
        ] {
            let path = ts._dir.path().join(name);
            if name != "a-missing" {
                std::fs::write(&path, bytes).unwrap();
            }
            ts.store
                .record_object_location(
                    &object,
                    bytes.len() as u64,
                    path.to_str().unwrap(),
                    Some(1),
                    encoding,
                    durable,
                )
                .unwrap();
        }
        let locations = locate_object_receipt(&mut ts.store, &key).unwrap();
        let observed: Vec<_> = locations
            .replicas
            .iter()
            .map(|r| (r.exists_on_disk, r.verified_raw))
            .collect();
        assert_eq!(observed, [(false, false), (true, true), (true, false)]);
    }

    #[cfg(unix)]
    #[test]
    fn r006_worker_reconcile_defers_incomplete_inventory_then_recovers_exact_state() {
        use rabs_cas::metadata_store::{AuthorityRow, QuarantineScope};
        use rabs_cas::publication::authority_digest;
        use rabs_protocol::authority::{ClusterId, CoordinatorAuthority, CoordinatorIncarnationId};
        use rabs_protocol::generation::{WorkerBootGeneration, WorkerIncarnationId};
        use rabs_protocol::wire_time::PeerId;
        use rabs_protocol::worker_fence::{WorkerAdmission, WorkerSessionOffer};
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let directory = TempDir::new().unwrap();
        let root = directory.path().canonicalize().unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::create_dir(root.join("blobs")).unwrap();
        let raw = root.join("blobs/healthy");
        let orphan = root.join("blobs/unregistered");
        std::fs::write(&raw, b"healthy copy").unwrap();
        std::fs::write(&orphan, b"unregistered bytes are retained").unwrap();
        let mut writer = test_index(&root);
        let cluster = std::env::var("RABS_CLUSTER_ID").unwrap_or_else(|_| "local".into());
        let authority = CoordinatorAuthority {
            cluster_id: ClusterId(cluster.clone()),
            credential_generation: 1,
            term: 1,
            incarnation_id: CoordinatorIncarnationId(72),
        };
        let authority_key = authority_digest(&authority);
        writer
            .acquire_authority(&AuthorityRow {
                digest: authority_key.clone(),
                cluster_id: cluster,
                incarnation: 72,
                term: 1,
                acquired_seq: 1,
            })
            .unwrap();
        let worker = PeerId("reconcile-worker".into());
        assert_eq!(
            writer
                .admit_worker_session(
                    &authority_key,
                    &WorkerSessionOffer {
                        worker_peer_id: worker.clone(),
                        boot_generation: WorkerBootGeneration(1),
                        incarnation: WorkerIncarnationId(9),
                        reenrollment_proof: None,
                    },
                    10,
                )
                .unwrap(),
            WorkerAdmission::AdmitNewGeneration
        );
        writer
            .create_operation(&authority_key, 14, "build", "completed", 100)
            .unwrap();
        writer
            .record_object_location(&digest(71), 12, "blobs/healthy", Some(1), "raw-v1", true)
            .unwrap();
        writer
            .record_object_location(&digest(72), 12, "blobs/missing", Some(1), "raw-v1", true)
            .unwrap();
        writer
            .add_gc_tombstone(&key(72), "blobs/missing", 1, 2)
            .unwrap();
        writer
            .record_object_location(
                &digest(73),
                12,
                "blobs/held-missing",
                Some(1),
                "raw-v1",
                true,
            )
            .unwrap();
        writer
            .add_quarantine(
                QuarantineScope::Location,
                "blobs/held-missing",
                "trust-review-required",
            )
            .unwrap();
        let before = writer.differential_snapshot().unwrap();
        drop(writer);
        let obstruction = root.join("blobs/cycle");
        symlink(root.join("blobs"), &obstruction).unwrap();

        // Exercise the exact operator ownership transaction and receipt path.
        // The old walker ignored its depth cutoff and still ended this session.
        let refused = maintain(&root, "worker reconcile", |store| {
            worker_reconcile_receipt(store, &root, &worker.0)
        })
        .unwrap_err();
        assert!(refused.to_string().contains("symlink"), "{refused}");
        let mut inspection = open_store(&root).unwrap();
        assert_eq!(inspection.differential_snapshot().unwrap(), before);
        assert_eq!(
            inspection
                .worker_incarnation_fence(&worker)
                .unwrap()
                .unwrap()
                .active_incarnation,
            Some(WorkerIncarnationId(9))
        );
        drop(inspection);
        std::fs::rename(obstruction, root.join("retained-cycle")).unwrap();

        let recovered = maintain(&root, "worker reconcile", |store| {
            worker_reconcile_receipt(store, &root, &worker.0)
        })
        .unwrap();
        assert_eq!(recovered.sessions_ended, 1);
        assert_eq!(recovered.repaired.len(), 2);
        assert_eq!(
            recovered.reported_orphans,
            vec![orphan.to_str().unwrap().to_owned()]
        );
        let json = serde_json::to_value(ApiResponse::ok(
            "rabs worker reconcile",
            &JsonReport::of(&recovered),
        ))
        .unwrap();
        assert_eq!(json["data"]["sessions_ended"], 1);
        assert_eq!(json["data"]["repaired_count"], 2);
        assert_eq!(
            json["data"]["reported_orphans"],
            serde_json::json!([orphan])
        );
        let mut inspection = open_store(&root).unwrap();
        let locations = inspection.reconciliation_scan().unwrap();
        assert_eq!(locations.len(), 2);
        assert!(
            locations
                .iter()
                .any(|row| row.store_path == "blobs/healthy" && !row.quarantined)
        );
        assert!(
            locations
                .iter()
                .any(|row| row.store_path == "blobs/held-missing" && row.quarantined)
        );
        assert!(inspection.due_gc_tombstones(u64::MAX).unwrap().is_empty());
        assert_eq!(
            inspection
                .worker_incarnation_fence(&worker)
                .unwrap()
                .unwrap()
                .active_incarnation,
            None
        );
        assert_eq!(inspection.query("SELECT seq FROM decision_receipts WHERE kind = 'offline-maintenance' AND subject = 'worker reconcile'", &[]).unwrap().len(), 1);
        assert_eq!(std::fs::read(raw).unwrap(), b"healthy copy");
        assert_eq!(
            std::fs::read(&orphan).unwrap(),
            b"unregistered bytes are retained"
        );
        assert!(root.join("meta.sqlite").is_file());
        assert!(
            std::fs::symlink_metadata(root.join("retained-cycle"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[cfg(unix)]
    #[test]
    fn r004_verify_repairs_a_retained_quarantine_when_a_donor_arrives() {
        use rabs_cas::blob_store::RAW_PROFILE_V1;
        use rabs_cas::digest_set::{DigestRequest, digest_set};
        use rabs_cas::metadata_store::digest_key;
        use std::os::unix::fs::PermissionsExt as _;

        let dir = TempDir::new().unwrap();
        let root = dir.path();
        // Offline maintenance mounts the root exclusively, which refuses a
        // group-writable root; a tempdir follows the umask (002 for non-root).
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let bytes = b"offline verify restores the previously quarantined replica";
        let object = digest_set(bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        let key = digest_key(&object);
        let primary = root.join("retained.raw");
        std::fs::write(&primary, bytes).unwrap();
        let mut writer = test_index(root);
        writer
            .record_object_location(
                &object,
                bytes.len() as u64,
                primary.to_str().unwrap(),
                Some(1),
                RAW_PROFILE_V1,
                true,
            )
            .unwrap();
        drop(writer);
        std::fs::write(&primary, b"damaged before the first verify").unwrap();

        // Use the same mount fence and maintenance transaction as run_verify.
        let first = maintain(root, "verify", |store| verify_cas_receipt(store, root)).unwrap();
        assert_eq!(
            first.quarantined_locations,
            vec![primary.to_str().unwrap().to_owned()]
        );
        assert_eq!(first.escalated_logical_objects, vec![key.clone()]);
        assert!(first.repaired_locations.is_empty());

        let donor = root.join("new-donor.raw");
        std::fs::write(&donor, bytes).unwrap();
        std::fs::File::open(&donor).unwrap().sync_all().unwrap();
        let mut writer = test_index(root);
        writer
            .add_location(
                &object,
                donor.to_str().unwrap(),
                Some(2),
                RAW_PROFILE_V1,
                true,
            )
            .unwrap();
        drop(writer);

        let repaired = maintain(root, "verify", |store| verify_cas_receipt(store, root)).unwrap();
        assert_eq!(repaired.scanned_locations, 1);
        assert_eq!(repaired.healthy_locations, 1);
        assert_eq!(
            repaired.repaired_locations,
            vec![primary.to_str().unwrap().to_owned()]
        );
        assert!(repaired.quarantined_locations.is_empty());
        assert!(repaired.escalated_logical_objects.is_empty());
        assert_eq!(std::fs::read(&primary).unwrap(), bytes);
        let json = serde_json::to_value(ApiResponse::ok("rabs verify", &repaired)).unwrap();
        assert_eq!(json["data"]["schema"], VERIFY_SCHEMA);
        assert_eq!(
            json["data"]["repaired_locations"][0],
            primary.to_str().unwrap()
        );

        let mut inspection = open_store(root).unwrap();
        let located = locate_object_receipt(&mut inspection, &key).unwrap();
        assert!(!located.logical_quarantined);
        assert_eq!(located.replicas.len(), 2);
        assert!(
            located
                .replicas
                .iter()
                .all(|copy| copy.verified_raw && !copy.quarantined)
        );
        assert_eq!(
            quarantine_list_receipt(&mut inspection, None)
                .unwrap()
                .count,
            0
        );
        assert_eq!(
            inspection
                .query("SELECT seq FROM decision_receipts WHERE kind = 'offline-maintenance' AND subject = 'verify'", &[])
                .unwrap().len(),
            2
        );
    }

    #[test]
    fn r004_verify_locate_and_quarantine_list_inspect_release_enforce_receipts() {
        let mut ts = fresh_store("r004");
        let root = ts._dir.path().to_path_buf();
        let bytes = b"r004-verified-cas-payload";
        let obj = rabs_cas::digest_set::digest_set(
            bytes,
            rabs_cas::digest_set::DigestRequest::default(),
            None,
        )
        .expect("digest")
        .atp_content_id;
        let obj_key = rabs_cas::metadata_store::digest_key(&obj);

        let replica_path = root.join("replica.bin");
        std::fs::write(&replica_path, bytes).expect("write replica");
        let replica_str = replica_path.to_str().expect("utf8").to_owned();

        ts.store
            .record_object(&obj, bytes.len() as u64)
            .expect("record object");
        ts.store
            .add_location(&obj, &replica_str, Some(1), "raw-v1", true)
            .expect("add location");

        // 1. Locate healthy replica
        let located = locate_object_receipt(&mut ts.store, &obj_key).expect("locate");
        assert!(!located.logical_quarantined);
        assert_eq!(located.replicas.len(), 1);
        assert!(!located.replicas[0].quarantined);
        assert!(located.replicas[0].exists_on_disk);
        assert!(located.replicas[0].verified_raw);

        // 2. Corrupt the single replica and run `verify` -> escalates to logical-object quarantine
        std::fs::write(&replica_path, b"corrupt-r004-bytes").expect("corrupt replica");
        let damaged = locate_object_receipt(&mut ts.store, &obj_key).unwrap();
        assert!(damaged.replicas[0].exists_on_disk);
        assert!(!damaged.replicas[0].verified_raw);
        assert!(!damaged.replicas[0].quarantined, "locate is read-only");
        let verify = verify_cas_receipt(&mut ts.store, &root).expect("verify");
        assert_eq!(verify.scanned_locations, 1);
        assert_eq!(verify.healthy_locations, 0);
        assert_eq!(verify.quarantined_locations, vec![replica_str.clone()]);
        assert_eq!(verify.escalated_logical_objects, vec![obj_key.clone()]);

        // 3. Quarantine list and inspect
        let list = quarantine_list_receipt(&mut ts.store, None).expect("list");
        assert_eq!(list.count, 2);
        let loc_list = quarantine_list_receipt(&mut ts.store, Some("location")).expect("list loc");
        assert_eq!(loc_list.count, 1);
        assert_eq!(loc_list.entries[0].subject, replica_str);

        let inspected =
            quarantine_inspect_receipt(&mut ts.store, "logical-object", &obj_key).expect("inspect");
        assert!(inspected.quarantined);

        // 4. Release without a verified repair receipt must be refused
        assert!(
            quarantine_release_receipt(
                &mut ts.store,
                "logical-object",
                &obj_key,
                "missing-receipt-id",
                None,
            )
            .is_err(),
            "quarantine release without a verified repair receipt must be refused"
        );

        // 5. Restore bytes, record verified repair receipt, and release both quarantines
        std::fs::write(&replica_path, bytes).expect("restore replica");
        let restored = locate_object_receipt(&mut ts.store, &obj_key).unwrap();
        assert!(restored.replicas[0].verified_raw);
        assert!(restored.replicas[0].quarantined);
        let loc_id = ts
            .store
            .verify_quarantine_repair(parse_quarantine_scope("location").unwrap(), &replica_str)
            .expect("loc receipt");
        let logical = parse_quarantine_scope("logical-object").unwrap();
        assert_eq!(
            ts.store.verify_quarantine_repair(logical, &obj_key),
            Err(StoreError::QuarantineRequiresRepair)
        );

        let rel_loc =
            quarantine_release_receipt(&mut ts.store, "location", &replica_str, &loc_id, None)
                .expect("release location");
        assert!(rel_loc.released);
        let obj_id = ts
            .store
            .verify_quarantine_repair(logical, &obj_key)
            .expect("obj receipt");
        assert_ne!(obj_id, loc_id);
        assert!(
            quarantine_release_receipt(&mut ts.store, "logical-object", &obj_key, &loc_id, None)
                .is_err()
        );
        let rel_obj =
            quarantine_release_receipt(&mut ts.store, "logical-object", &obj_key, &obj_id, None)
                .expect("release logical object");
        assert!(rel_obj.released);

        let after_verify = verify_cas_receipt(&mut ts.store, &root).expect("verify after repair");
        assert_eq!(after_verify.scanned_locations, 1);
        assert_eq!(after_verify.healthy_locations, 1);
        assert!(after_verify.quarantined_locations.is_empty());
    }

    #[test]
    fn telemetry_receipt_reads_real_store_and_refuses_missing_cas_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing-cas");
        assert!(telemetry_receipt(&missing).is_err());
        assert!(!missing.exists());

        let cas_root = dir.path().join("cas");
        std::fs::create_dir_all(&cas_root).expect("mkdir");
        let mut store = test_index(&cas_root);
        let authority = rabs_cas::metadata_store::AuthorityRow {
            digest: rabs_key::typed_digest::compute("rabs.telemetry-auth.v1", b"active"),
            cluster_id: "telemetry-test".to_owned(),
            incarnation: 1,
            term: 1,
            acquired_seq: 1,
        };
        store.acquire_authority(&authority).expect("authority");
        let base = rabs_key::typed_digest::compute("rabs.telemetry-base.v1", b"item");
        let descriptor = rabs_protocol::descriptor::ActionDescriptor {
            key_epoch: 1,
            projection_epoch: 1,
            action_class: rabs_protocol::descriptor::ActionClass::RustcDependencyCompile,
            normalized_invocation: base.clone(),
            virtual_working_directory: base.clone(),
            action_inputs: base.clone(),
            negative_dependencies: base.clone(),
            dependency_inputs: base.clone(),
            toolchain: base.clone(),
            output_platform: base.clone(),
            environment: base.clone(),
            sandbox_semantic_policy: base.clone(),
            build_path_semantic_policy: base.clone(),
            execution_semantics: base.clone(),
            output_declarations: base,
        };
        store
            .record_action_key_provenance(
                &authority.digest,
                &descriptor,
                "rustc-dependency-compile",
            )
            .expect("provenance");
        drop(store);

        let before = std::fs::read(cas_root.join("meta.sqlite")).expect("read before");
        let receipt = telemetry_receipt(&cas_root).expect("telemetry receipt");
        assert_eq!(receipt.schema, TELEMETRY_SCHEMA);
        assert_eq!(receipt.telemetry_scope, "recorded_cas_snapshot_only");
        assert!(!receipt.serving_authorization_evaluated);
        assert_eq!(receipt.action_key_headers, Some(1));
        assert_eq!(receipt.actions_with_breakdowns, 1);
        assert_eq!(receipt.publications_total, 0);
        assert!(receipt.recorded_servable_fraction_permille.is_none());
        assert_eq!(receipt.runtime_classes.len(), 1);
        assert_eq!(receipt.runtime_classes[0].label, "rustc-dependency-compile");
        assert_eq!(
            before,
            std::fs::read(cas_root.join("meta.sqlite")).expect("read after")
        );
    }

    #[test]
    fn pack_v1_locations_verify_and_locate_and_inventory_reads_l1_snapshot() {
        use rabs_cas::blob_store::{BlobStoreLayout, DurabilityPolicy, put_packed_members};
        use rabs_cas::cache_inventory::{
            NamespacePolicy, build_report_with_l1, read_l1_snapshot, write_l1_snapshot,
        };
        use rabs_cas::digest_set::{DigestRequest, digest_set};
        use rabs_cas::l1_cache::L1ActionCache;
        use rabs_cas::metadata_store::{ActionEntryRow, digest_key};

        let dir = tempfile::tempdir().expect("tempdir");
        let cas_root = dir.path().join("cas");
        let layout = BlobStoreLayout::open(&cas_root.join("blobs")).expect("layout");
        let mut store = test_index(&cas_root);

        let alpha = b"dep-info-alpha: src/lib.rs\n";
        let beta = b"dep-info-beta: src/main.rs\n";
        let alpha_id = digest_set(alpha, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        let beta_id = digest_set(beta, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;

        let packed = put_packed_members(
            &layout,
            &mut store,
            &[
                (alpha_id.clone(), alpha.as_slice()),
                (beta_id.clone(), beta.as_slice()),
            ],
            DurabilityPolicy::FULL,
        )
        .expect("pack put");
        assert_eq!(packed.member_count, 2);

        // Locate resolves the backing pack file cleanly (strips `#<offset>`).
        let alpha_key = digest_key(&alpha_id);
        let located = locate_object_receipt(&mut store, &alpha_key).expect("locate");
        assert!(!located.logical_quarantined);
        assert_eq!(located.replicas.len(), 1);
        assert_eq!(
            located.replicas[0].encoding_profile,
            rabs_cas::pack::PACK_PROFILE_V1
        );
        assert!(located.replicas[0].exists_on_disk);
        assert!(!located.replicas[0].quarantined);

        // Verify scrubs both the pack blob and the two pack-v1 member locations cleanly.
        let verified = verify_cas_receipt(&mut store, &cas_root).expect("verify");
        assert_eq!(verified.scanned_locations, 3);
        assert_eq!(verified.healthy_locations, 3);
        assert!(verified.quarantined_locations.is_empty());

        // Inventory loads the daemon's L1 snapshot instead of reporting None.
        let mut l1 = L1ActionCache::new(64, None);
        let action_key = rabs_key::typed_digest::compute("rabs.action-key.sha256.v1", b"action");
        l1.insert(
            action_key.clone(),
            ActionEntryRow {
                action_key: action_key.clone(),
                key_epoch: 1,
                projection_epoch: 2,
            },
        );
        let _ = l1.lookup_through(&action_key, |_| Ok::<_, ()>(None));
        write_l1_snapshot(&cas_root, &l1).expect("write snapshot");

        let snapshot = read_l1_snapshot(&cas_root);
        let report = build_report_with_l1(
            &mut store,
            snapshot,
            dir.path(),
            &NamespacePolicy::default(),
        )
        .expect("inventory report");
        let json = JsonInventory::of(&report);
        assert!(json.l1_present);
        assert_eq!(json.l1_capacity, Some(64));
        assert_eq!(json.l1_live_entries, Some(1));
        assert_eq!(json.l1_hits, Some(1));
        assert_eq!(json.l1_misses, Some(0));
    }

    #[tokio::test]
    async fn r012_mode_canary_and_one_command_rollback_cli_persist_and_enforce_gates() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().join("rabs-state");
        let ctx = OutputContext::new(crate::ui::context::OutputConfig {
            force_mode: Some(crate::ui::context::OutputMode::Plain),
            ..Default::default()
        });

        // 1. Default show when unconfigured preserves defaults unchanged.
        run_mode(
            ModeAction::Show {
                state_dir: Some(state_dir.clone()),
            },
            &ctx,
        )
        .await
        .expect("show default");

        // 2. Unknown mode fails closed.
        assert!(
            run_mode(
                ModeAction::Set {
                    mode: "not-a-real-mode".to_owned(),
                    scope: None,
                    operation_id: None,
                    expected_revision: None,
                    state_dir: Some(state_dir.clone()),
                },
                &ctx
            )
            .await
            .is_err()
        );

        // 3. Configure canary + set unaffected cohort B + isolated cohort A, then rollback.
        run_canary(
            CanaryAction::Configure {
                coordinator: 1,
                workers: vec![7],
                min_samples: 2,
                max_latency_permille: 1_050,
                selected_crates: vec!["core-crate".to_owned()],
                operation_id: Some("cli-cfg-1".to_owned()),
                expected_revision: None,
                state_dir: Some(state_dir.clone()),
            },
            &ctx,
        )
        .await
        .expect("configure canary");

        run_mode(
            ModeAction::Set {
                mode: "serve-dependencies".to_owned(),
                scope: Some("repo:cohort-b".to_owned()),
                operation_id: Some("cli-mode-b".to_owned()),
                expected_revision: Some(2),
                state_dir: Some(state_dir.clone()),
            },
            &ctx,
        )
        .await
        .expect("set cohort B");

        run_mode(
            ModeAction::Set {
                mode: "serve-selected-workspace".to_owned(),
                scope: Some("repo:cohort-a".to_owned()),
                operation_id: Some("cli-mode-a".to_owned()),
                expected_revision: Some(3),
                state_dir: Some(state_dir.clone()),
            },
            &ctx,
        )
        .await
        .expect("set cohort A");

        // Idempotent retry succeeds without advancing revision.
        run_mode(
            ModeAction::Set {
                mode: "serve-selected-workspace".to_owned(),
                scope: Some("repo:cohort-a".to_owned()),
                operation_id: Some("cli-mode-a".to_owned()),
                expected_revision: Some(3),
                state_dir: Some(state_dir.clone()),
            },
            &ctx,
        )
        .await
        .expect("idempotent retry");

        // Unconfirmed drain refuses rollback!
        assert!(
            run_rollback(
                Some(state_dir.clone()),
                "test-rollback".to_owned(),
                1,
                1,
                false,
                Some("cli-rb-bad".to_owned()),
                &ctx
            )
            .await
            .is_err()
        );

        // Clean one-command rollback succeeds and persists.
        run_rollback(
            Some(state_dir.clone()),
            "test-rollback".to_owned(),
            2,
            0,
            false,
            Some("cli-rb-ok".to_owned()),
            &ctx,
        )
        .await
        .expect("clean rollback");

        let reloaded = rabs_cas::rollout_config::FleetRolloutStore::new(&state_dir)
            .load_optional()
            .unwrap()
            .expect("persisted after rollback");
        assert_eq!(reloaded.revision, 5);
        assert_eq!(
            reloaded.active.mode_matrix.resolve(
                "cohort-a",
                rabs_protocol::descriptor::ActionClass::RustcDependencyCompile,
                7,
                rabs_protocol::serving::TrustEvidenceTier::ReproducibleCrossWorker
            ),
            rabs_protocol::rolling_upgrade::RabsFeatureMode::Off
        );
        // Unaffected cohort B stayed intact!
        assert_eq!(
            reloaded.active.mode_matrix.resolve(
                "cohort-b",
                rabs_protocol::descriptor::ActionClass::RustcDependencyCompile,
                8,
                rabs_protocol::serving::TrustEvidenceTier::ReproducibleCrossWorker
            ),
            rabs_protocol::rolling_upgrade::RabsFeatureMode::ServeDependencies
        );
    }
}
