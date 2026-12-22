//! Physical reclamation shared by the live janitor and an exclusive offline owner.
//!
//! The metadata GC planner supplies the pin, reachability and policy judgment.
//! This collector deletes only canonical raw-v1 or deflate-v1 files belonging
//! to that plan. Pack backings are raw objects protected by their live members;
//! member locators retire after the backing unlink and directory sync.
//!
//! The caller must exclude other metadata writers for the whole pass, using the
//! daemon's mount plus store mutex or the offline owner's mount plus retained
//! SQLite exclusion. Every write commits independently: a surrounding database
//! transaction would make an unlink intent non-durable and is refused. The
//! ownership callback revalidates the caller's root, index and generation fences
//! before physical effects. No coordinator authority is created or released.
//!
//! Two matching inode/version observations separated by positive monotonic
//! grace are required. Restart discards observations and restarts grace. An
//! unlink intent commits before unlink; parent sync precedes metadata retirement.
//! Interrupted unlinks retain their intent and location for roll-forward. This
//! uses the existing cooperative same-UID writer model, not a filesystem sandbox
//! against a malicious process with the same UID.

use crate::blob_store::{
    BlobStoreLayout, DEFLATE_PROFILE_V1, ENCODED_REPRESENTATION_DOMAIN, RAW_PROFILE_V1,
};
use crate::digest_set::ATP_OBJECT_CONTENT_DOMAIN;
use crate::gc::{GcMode, GcPlan, GcWorld, LocationRef, mark_plan, plan_gc};
use crate::metadata_store::{
    GcReceiptRow, PhysicalGcReceiptRow, RabsMetadataStore, RusqliteEngine, SqlMetadataStore,
    SqlValue,
};
use rabs_protocol::result_identity::{DigestAlgorithm, TypedDigest};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

const INTENT: &str = "rabs-physical-gc-unlink-v1";
const SEQUENCE_SQL: &str = "SELECT MAX(seq) FROM (SELECT seq FROM gc_receipts \
    UNION ALL SELECT marked_seq AS seq FROM gc_tombstones)";
const LOCATION_SQL: &str = "SELECT encoding, quarantined FROM object_locations \
    WHERE object_key = ?1 AND store_path = ?2";
const INTENT_SQL: &str = "SELECT decision FROM decision_receipts \
    WHERE kind = ?1 AND subject = ?2 AND seq = 0";

/// Ownership retained by the caller through every committed write and unlink.
/// The callback must verify its held mount and metadata identity, and any
/// authority/schema fence belonging to that owner. It must not open a transaction.
#[derive(Clone, Copy)]
pub struct ReclaimContext<'a> {
    /// Canonical CAS root containing the metadata index and mount lock.
    pub cas_root: &'a Path,
    /// Existing byte layout at `cas_root/blobs`.
    pub layout: &'a BlobStoreLayout,
    /// Revalidate ownership without releasing the caller's exclusion.
    pub verify_owner: &'a dyn Fn(&mut SqlMetadataStore<RusqliteEngine>) -> Result<(), String>,
}

/// One physical pass's policy and operation bounds.
#[derive(Debug, Clone, Copy)]
pub struct ReclaimOptions<'a> {
    /// Positive monotonic grace between matching file observations.
    pub grace: Duration,
    /// Maximum supported physical candidates, from zero through 1,024.
    pub limit: usize,
    /// Current runtime protections and retention policy. `limit` replaces this
    /// world's planning budget so unsupported locations cannot starve blobs.
    pub world: &'a GcWorld,
    /// Existing metadata planner policy; no mode overrides pins or incident holds.
    pub mode: GcMode,
}

/// Actual filesystem work, not a count of deleted metadata rows. Unlinked
/// representation bytes need not equal logical bytes or freed blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReclaimReport {
    pub state: &'static str,
    /// The persisted physical-GC sequence, absent for a deferred or zero pass.
    pub seq: Option<u64>,
    pub truncated: bool,
    pub observed: usize,
    pub unlinked_files: u64,
    pub unlinked_bytes: u64,
    /// Unlinked backing or representation files, bounded by the operation limit.
    pub unlinked: Vec<LocationRef>,
    pub recovered_locations: u64,
    /// Already-absent locations retired from a prior durable intent.
    pub recovered: Vec<LocationRef>,
    /// All removed rows, including members of a reclaimed pack backing.
    pub retired_locations: u64,
    pub retained: u64,
}

impl ReclaimReport {
    /// A caller-side admission refusal which performed no collector work.
    #[must_use]
    pub fn deferred(state: &'static str) -> Self {
        Self {
            state,
            seq: None,
            truncated: false,
            observed: 0,
            unlinked_files: 0,
            unlinked_bytes: 0,
            unlinked: Vec::new(),
            recovered_locations: 0,
            recovered: Vec::new(),
            retired_locations: 0,
            retained: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
    len: u64,
    mode: u32,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl Stamp {
    fn of(meta: &fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mode: meta.mode(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

#[derive(Debug)]
struct Observation {
    stamp: Stamp,
    since: Instant,
}

/// One owner's collector. Observations are bounded by the location limit.
/// Full-index planning, pack-membership and backing-identity scans remain
/// unbounded: the limit bounds reclamation, not all filesystem observations.
#[derive(Debug, Default)]
pub struct Reclaimer {
    observed: BTreeMap<LocationRef, Observation>,
}

impl Reclaimer {
    /// Reclaim eligible files while the caller retains exclusive ownership.
    ///
    /// # Errors
    /// Invalid limits, non-durable writes, lost ownership, or filesystem/store
    /// errors. An error can follow physical progress; committed unlink intents
    /// remain available for recovery and the message reports completed work.
    pub fn sweep(
        &mut self,
        store: &mut SqlMetadataStore<RusqliteEngine>,
        context: ReclaimContext<'_>,
        options: ReclaimOptions<'_>,
    ) -> Result<ReclaimReport, String> {
        self.sweep_inner(store, context, options, &Instant::now)
    }

    /// Deterministic monotonic observations for real filesystem/SQLite fixtures.
    /// Production callers use [`Self::sweep`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn sweep_clock(
        &mut self,
        store: &mut SqlMetadataStore<RusqliteEngine>,
        context: ReclaimContext<'_>,
        options: ReclaimOptions<'_>,
        clock: &impl Fn() -> Instant,
    ) -> Result<ReclaimReport, String> {
        self.sweep_inner(store, context, options, clock)
    }

    /// Number of retained observations, for checking bounded progress in callers.
    #[must_use]
    pub fn observed_locations(&self) -> usize {
        self.observed.len()
    }

    fn sweep_inner(
        &mut self,
        store: &mut SqlMetadataStore<RusqliteEngine>,
        context: ReclaimContext<'_>,
        options: ReclaimOptions<'_>,
        clock: &impl Fn() -> Instant,
    ) -> Result<ReclaimReport, String> {
        if options.grace.is_zero() || options.limit > 1024 {
            return Err("physical GC requires positive grace and 0..=1024 locations".into());
        }
        verify_owner(store, &context)?;
        if context.layout.root() != context.cas_root.join("blobs") {
            return Err("physical GC layout does not belong to this CAS root".into());
        }
        // A zero budget must not acquire tombstones, consume prior intents or
        // retire locations, even if an earlier interrupted unlink is recoverable.
        if options.limit == 0 {
            self.observed.clear();
            return Ok(ReclaimReport::deferred("completed"));
        }
        for (sql, reason) in [
            (
                "SELECT 1 FROM action_generations WHERE tombstoned != 1 LIMIT 1",
                "active-generation",
            ),
            ("SELECT 1 FROM quarantines LIMIT 1", "quarantine-present"),
            (
                "SELECT 1 FROM divergence_incidents LIMIT 1",
                "divergence-evidence",
            ),
            (
                "SELECT 1 FROM object_locations WHERE quarantined != 0 LIMIT 1",
                "quarantined-location",
            ),
            // Older publishers pinned just the manifest. No safe subset of
            // apparently orphaned files can be inferred for those results.
            // Require edges from the winning transaction itself, since a
            // subsequent attempt can have different evidence.
            (
                "SELECT 1 FROM action_publications a LEFT JOIN pins p ON p.id_hex = a.pin_hex \
                 WHERE p.id_hex IS NULL OR (p.released = 0 AND NOT EXISTS ( \
                     SELECT 1 FROM object_edges e WHERE e.parent_key = p.root_key \
                     AND e.kind = 'action-publication' \
                 )) LIMIT 1",
                "publication-closure-unknown",
            ),
        ] {
            if !store.query(sql, &[]).map_err(db_error)?.is_empty() {
                return Ok(ReclaimReport::deferred(reason));
            }
        }
        let root = fs::symlink_metadata(context.cas_root).map_err(|e| e.to_string())?;
        if !root.file_type().is_dir() || root.mode() & 0o077 != 0 {
            return Ok(ReclaimReport::deferred("private-root-required"));
        }
        let mut report = ReclaimReport::deferred("completed");
        let result = self.collect(store, &context, root.uid(), options, clock, &mut report);
        result.map_err(|error| format!(
            "physical GC interrupted after {} unlinks ({} stored bytes) and {} metadata recoveries: {error}",
            report.unlinked_files, report.unlinked_bytes, report.recovered_locations,
        ))?;
        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    fn collect(
        &mut self,
        store: &mut SqlMetadataStore<RusqliteEngine>,
        context: &ReclaimContext<'_>,
        uid: u32,
        options: ReclaimOptions<'_>,
        clock: &impl Fn() -> Instant,
        report: &mut ReclaimReport,
    ) -> Result<(), String> {
        let layout = context.layout;
        let seq = next_sequence(store)?;
        // Preserve all supplied protection and policy inputs. The complete plan
        // is filtered to supported physical candidates before the operation cap;
        // unsupported replicas must not monopolize that cap on every pass.
        let world = GcWorld {
            reclaim_budget: usize::MAX,
            ..options.world.clone()
        };
        let mut plan = plan_gc(store, &world, options.mode, seq).map_err(db_error)?;
        // Capture every member locator under the same write exclusion as the
        // protection judgment, before any physical effect. A malformed member
        // refuses the pass rather than allowing an incomplete pack inventory.
        let pack_inventory = pack_inventory(store, context.cas_root, layout, uid, &plan)?;
        if pack_inventory.unresolved_protected {
            self.observed.clear();
            report.state = "unresolved-protected-pack";
            return Ok(());
        }
        plan.reclaim.retain(|location| {
            !pack_inventory
                .protected_objects
                .contains(&location.object_key)
        });
        let packed_locations = pack_inventory.members;
        plan.reclaim.sort_by(|a, b| {
            (!self.observed.contains_key(a), a).cmp(&(!self.observed.contains_key(b), b))
        });
        let due: BTreeSet<_> = store
            .due_gc_tombstones(seq)
            .map_err(db_error)?
            .into_iter()
            .map(|row| LocationRef {
                object_key: row.object_key,
                store_path: row.store_path,
            })
            .collect();
        let mut selected = Vec::new();
        let mut stamps = BTreeMap::new();
        for location in &plan.reclaim {
            if selected.len() == options.limit {
                break;
            }
            let parameters = [
                SqlValue::Text(location.object_key.clone()),
                SqlValue::Text(location.store_path.clone()),
            ];
            let rows = store.query(LOCATION_SQL, &parameters).map_err(db_error)?;
            let path = match rows.as_slice() {
                [row] => match row.as_slice() {
                    [SqlValue::Text(encoding), SqlValue::Int(0)] => {
                        canonical_blob_path(layout, location, encoding)
                    }
                    _ => None,
                },
                _ => None,
            };
            let Some(path) = path else {
                report.retained += 1;
                continue;
            };
            let stamp = match inspect(layout, &path, uid) {
                Ok(stamp) => stamp,
                Err(_) => {
                    report.retained += 1;
                    continue;
                }
            };
            if stamp.is_none() && !has_intent(store, location)? {
                // Unexplained absence belongs to reconciliation and does not
                // authorize this collector to retire metadata or claim bytes.
                report.retained += 1;
                continue;
            }
            stamps.insert(location.clone(), stamp);
            selected.push(location.clone());
        }
        verify_owner(store, context)?;
        let keep: BTreeSet<_> = selected.iter().cloned().collect();
        for location in self
            .observed
            .keys()
            .filter(|location| !keep.contains(*location))
        {
            store
                .remove_gc_tombstone(&location.object_key, &location.store_path)
                .map_err(db_error)?;
        }
        self.observed.retain(|location, _| keep.contains(location));
        plan.truncated |= plan.reclaim.len() > selected.len();
        plan.reclaim = selected;
        mark_plan(store, &plan, 1).map_err(db_error)?;
        report.observed = plan.reclaim.len();

        for location in &plan.reclaim {
            let stamp = stamps.get(location).ok_or("lost candidate observation")?;
            let path = Path::new(&location.store_path);
            let Some(stamp) = stamp else {
                // An earlier durable intent may have crossed the unlink
                // frontier. Confirm and sync absence before retiring metadata;
                // never count a second physical unlink for this recovery.
                verify_owner(store, context)?;
                if inspect(layout, path, uid)?.is_some() {
                    return Err("missing candidate reappeared before metadata recovery".into());
                }
                sync_parent(path)?;
                verify_owner(store, context)?;
                report.retired_locations += retire_location(store, location, &packed_locations)?;
                self.observed.remove(location);
                report.recovered_locations += 1;
                report.recovered.push(location.clone());
                continue;
            };
            let ready = self.observed.get(location).is_some_and(|old| {
                old.stamp == *stamp && clock().saturating_duration_since(old.since) >= options.grace
            }) && due.contains(location);
            if !ready {
                if self
                    .observed
                    .get(location)
                    .is_none_or(|old| old.stamp != *stamp)
                {
                    self.observed.insert(
                        location.clone(),
                        Observation {
                            stamp: stamp.clone(),
                            since: clock(),
                        },
                    );
                }
                continue;
            }
            let total = report
                .unlinked_bytes
                .checked_add(stamp.len)
                .ok_or("byte count overflow")?;
            verify_owner(store, context)?;
            store
                .record_decision_receipt(
                    INTENT,
                    &intent_subject(location),
                    0,
                    "unlink",
                    "canonical-blob-v1",
                )
                .map_err(db_error)?;
            // Verify after COMMIT as well: no caller may substitute a savepoint
            // or lose its retained root/index fence across this durable frontier.
            verify_owner(store, context)?;
            if inspect(layout, path, uid)? != Some(stamp.clone()) {
                return Err("candidate changed before physical unlink".into());
            }
            fs::remove_file(path).map_err(|e| format!("unlink {}: {e}", path.display()))?;
            report.unlinked_files += 1;
            report.unlinked_bytes = total;
            report.unlinked.push(location.clone());
            sync_parent(path)?;
            verify_owner(store, context)?;
            report.retired_locations += retire_location(store, location, &packed_locations)?;
            self.observed.remove(location);
        }
        verify_owner(store, context)?;
        store
            .record_physical_gc_receipt(&PhysicalGcReceiptRow {
                gc: GcReceiptRow {
                    seq,
                    mode: "physical-blob-v1".into(),
                    planned: report.observed as u64,
                    reclaimed: report.unlinked_files,
                    skipped: (report.observed as u64).saturating_sub(report.unlinked_files),
                    truncated: plan.truncated,
                },
                unlinked_bytes: report.unlinked_bytes,
                recovered_locations: report.recovered_locations,
                retired_locations: report.retired_locations,
            })
            .map_err(db_error)?;
        report.seq = Some(seq);
        report.truncated = plan.truncated;
        Ok(())
    }
}

fn verify_owner(
    store: &mut SqlMetadataStore<RusqliteEngine>,
    context: &ReclaimContext<'_>,
) -> Result<(), String> {
    store.ensure_physical_gc_ready().map_err(db_error)?;
    (context.verify_owner)(store)?;
    store.ensure_physical_gc_ready().map_err(db_error)
}

fn db_error(error: impl std::fmt::Debug) -> String {
    format!("{error:?}")
}

fn next_sequence(store: &mut dyn RabsMetadataStore) -> Result<u64, String> {
    let rows = store.query(SEQUENCE_SQL, &[]).map_err(db_error)?;
    let value = match rows.as_slice() {
        [row] => match row.as_slice() {
            [SqlValue::Null] => 0,
            [SqlValue::Int(value)] if *value >= 0 => *value,
            _ => return Err("invalid GC sequence".into()),
        },
        _ => return Err("ambiguous GC sequence".into()),
    };
    value
        .checked_add(1)
        .filter(|value| *value < i64::MAX)
        .map(|value| value as u64)
        .ok_or_else(|| "GC sequence exhausted".into())
}

fn intent_subject(location: &LocationRef) -> String {
    format!("{}\n{}", location.object_key, location.store_path)
}

fn has_intent(store: &mut dyn RabsMetadataStore, location: &LocationRef) -> Result<bool, String> {
    let rows = store
        .query(
            INTENT_SQL,
            &[
                SqlValue::Text(INTENT.into()),
                SqlValue::Text(intent_subject(location)),
            ],
        )
        .map_err(db_error)?;
    match rows.as_slice() {
        [] => Ok(false),
        [row] if matches!(row.as_slice(), [SqlValue::Text(decision)] if decision == "unlink") => {
            Ok(true)
        }
        _ => Err("invalid physical GC intent".into()),
    }
}

struct PackInventory {
    members: BTreeMap<String, Vec<LocationRef>>,
    protected_objects: BTreeSet<String>,
    unresolved_protected: bool,
}

/// Complete root-aware storage dependencies. Historical relative locators may
/// refer to a canonical absolute backing row; the generic metadata-only planner
/// deliberately has no filesystem root with which to resolve that spelling.
fn pack_inventory(
    store: &mut dyn RabsMetadataStore,
    root: &Path,
    layout: &BlobStoreLayout,
    uid: u32,
    plan: &GcPlan,
) -> Result<PackInventory, String> {
    let rows = store
        .query(
            "SELECT object_key, store_path, encoding FROM object_locations \
             WHERE encoding = ?1 OR encoding = ?2",
            &[
                SqlValue::Text(crate::pack::PACK_PROFILE_V1.into()),
                SqlValue::Text(RAW_PROFILE_V1.into()),
            ],
        )
        .map_err(db_error)?;
    let mut locations: BTreeMap<String, Vec<LocationRef>> = BTreeMap::new();
    let mut raw_backings: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in rows {
        let [
            SqlValue::Text(object_key),
            SqlValue::Text(store_path),
            SqlValue::Text(encoding),
        ] = row.as_slice()
        else {
            return Err("invalid pack inventory row".into());
        };
        if encoding == RAW_PROFILE_V1 {
            // A malformed raw replica is never a physical candidate. A member
            // depending on an unresolvable backing remains unresolved below.
            if let Ok(path) = normalized_storage_path(root, store_path)
                && canonical_blob_path(
                    layout,
                    &LocationRef {
                        object_key: object_key.clone(),
                        store_path: path.clone(),
                    },
                    RAW_PROFILE_V1,
                )
                .is_some()
            {
                raw_backings
                    .entry(path)
                    .or_default()
                    .push(object_key.clone());
            }
            continue;
        }
        let (backing, _) =
            crate::pack::parse_member_location(store_path).ok_or("invalid pack member locator")?;
        let backing = normalized_storage_path(root, backing)?;
        locations.entry(backing).or_default().push(LocationRef {
            object_key: object_key.clone(),
            store_path: store_path.clone(),
        });
    }
    let mut protected_objects: BTreeSet<_> = plan
        .protected
        .iter()
        .map(|(location, _)| location.object_key.clone())
        .collect();
    if locations.is_empty() {
        return Ok(PackInventory {
            members: locations,
            protected_objects,
            unresolved_protected: false,
        });
    }
    let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut unresolved_members = BTreeSet::new();
    for (backing_path, members) in &locations {
        let ordinary_backing = raw_backings.contains_key(backing_path)
            && inspect(layout, Path::new(backing_path), uid).is_ok_and(|stamp| stamp.is_some());
        for member in members {
            if let Some(backings) = raw_backings.get(backing_path).filter(|_| ordinary_backing) {
                children
                    .entry(member.object_key.clone())
                    .or_default()
                    .extend(backings.iter().cloned());
            } else {
                // Do not interpret an unresolved protected alias as evidence
                // that no eligible backing can be referenced through it.
                unresolved_members.insert(member.object_key.clone());
            }
        }
    }
    for row in store
        .query("SELECT parent_key, child_key FROM object_edges", &[])
        .map_err(db_error)?
    {
        let [SqlValue::Text(parent), SqlValue::Text(child)] = row.as_slice() else {
            return Err("invalid object edge during physical GC".into());
        };
        children
            .entry(parent.clone())
            .or_default()
            .push(child.clone());
    }
    let mut frontier: Vec<_> = protected_objects.iter().cloned().collect();
    let mut unresolved_protected = false;
    while let Some(object) = frontier.pop() {
        unresolved_protected |= unresolved_members.contains(&object);
        if let Some(next) = children.get(&object) {
            for child in next {
                if protected_objects.insert(child.clone()) {
                    frontier.push(child.clone());
                }
            }
        }
    }
    Ok(PackInventory {
        members: locations,
        protected_objects,
        unresolved_protected,
    })
}

fn normalized_storage_path(root: &Path, path: &str) -> Result<String, String> {
    let path = Path::new(path);
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|component| !matches!(component, Component::RootDir | Component::Normal(_)))
    {
        return Err("ambiguous pack backing path".into());
    }
    let physical = if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    };
    let normalized: PathBuf = physical.components().collect();
    normalized
        .into_os_string()
        .into_string()
        .map_err(|_| "non-UTF-8 pack backing path".into())
}

fn retire_location(
    store: &mut dyn RabsMetadataStore,
    location: &LocationRef,
    packed_locations: &BTreeMap<String, Vec<LocationRef>>,
) -> Result<u64, String> {
    // After the physical file is absent and its parent synced, retire members
    // first. A failed write leaves the backing and intent to finish this exact
    // retirement on a later pass.
    let mut retired = 0;
    for member in packed_locations
        .get(&location.store_path)
        .into_iter()
        .flatten()
    {
        store
            .remove_gc_tombstone(&member.object_key, &member.store_path)
            .map_err(db_error)?;
        if store
            .remove_location_by_key(&member.object_key, &member.store_path)
            .map_err(db_error)?
        {
            retired += 1;
        }
    }
    store
        .remove_gc_tombstone(&location.object_key, &location.store_path)
        .map_err(db_error)?;
    if store
        .remove_location_by_key(&location.object_key, &location.store_path)
        .map_err(db_error)?
    {
        retired += 1;
    }
    Ok(retired)
}

fn canonical_blob_path(
    layout: &BlobStoreLayout,
    location: &LocationRef,
    encoding: &str,
) -> Option<PathBuf> {
    let hex = location
        .object_key
        .strip_prefix(ATP_OBJECT_CONTENT_DOMAIN)?
        .strip_prefix(':')?;
    let object = digest_from_hex(hex, ATP_OBJECT_CONTENT_DOMAIN)?;
    let encoded = match encoding {
        RAW_PROFILE_V1 => object.clone(),
        DEFLATE_PROFILE_V1 => {
            let name = Path::new(&location.store_path).file_name()?.to_str()?;
            let prefix = format!("{hex}.{DEFLATE_PROFILE_V1}.");
            let encoded_hex = name.strip_prefix(&prefix)?;
            digest_from_hex(encoded_hex, ENCODED_REPRESENTATION_DOMAIN)?
        }
        _ => return None,
    };
    let expected = layout.published_path(&object, encoding, &encoded);
    (expected.as_os_str() == Path::new(&location.store_path).as_os_str()).then_some(expected)
}

fn digest_from_hex(hex: &str, domain: &'static str) -> Option<TypedDigest> {
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(TypedDigest {
        algorithm: DigestAlgorithm::Sha256V1,
        domain,
        bytes,
    })
}

fn inspect(layout: &BlobStoreLayout, path: &Path, uid: u32) -> Result<Option<Stamp>, String> {
    let parent = path.parent().ok_or("missing blob shard directory")?;
    for directory in [
        layout.root().to_path_buf(),
        layout.root().join("objects"),
        parent.to_path_buf(),
    ] {
        let meta = fs::symlink_metadata(&directory).map_err(|e| e.to_string())?;
        if !meta.file_type().is_dir() || meta.uid() != uid {
            return Err("CAS blob parent is not an owned real directory".into());
        }
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() && meta.nlink() == 1 && meta.uid() == uid => {
            Ok(Some(Stamp::of(&meta)))
        }
        Ok(_) => Err("CAS blob candidate is linked, non-regular, or foreign-owned".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

fn sync_parent(path: &Path) -> Result<(), String> {
    let parent = path.parent().ok_or("missing blob shard directory")?;
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|e| format!("sync blob shard {}: {e}", parent.display()))
}

#[cfg(test)]
mod tests;
