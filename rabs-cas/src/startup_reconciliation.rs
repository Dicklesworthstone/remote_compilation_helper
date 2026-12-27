//! Startup consistency reconciliation (bead H013; plan §62; risk R119).
//!
//! On start, the coordinator checks metadata rows against filesystem
//! reality before it serves anything:
//!
//! - a LOCATION row whose path is gone is drift: the row is repaired
//!   away (the object's logical identity is untouched — losing a copy
//!   degrades to a miss, never to source loss);
//! - a TOMBSTONE whose location row is already gone is stale staging/
//!   journal state: cleared;
//! - a filesystem path with no metadata row is an ORPHAN: reported for
//!   operator adoption or deletion, never auto-deleted (RULE: repair
//!   metadata to match reality, report reality that metadata never
//!   claimed);
//! - AUTHORITY/PUBLICATION/FENCE incompleteness is NOT drift, it is a
//!   torn authoritative state: serving is REFUSED (fail-closed) until
//!   restore/reconciliation or an explicit operator reset. Concretely:
//!   publications with a missing or released reachability pin, missing
//!   serving state, or missing winner evidence; publications or
//!   generations present while the authority history is empty;
//!   generations present without the never-reuse high-water mark.
//!
//! The distinction is the point: losing nonauthority location/index
//! metadata degrades to misses and reindex; losing authority,
//! publication, or fence state must never be treated as an ordinary
//! cold cache (plan §62).

use crate::metadata_store::{PublicationPinState, QuarantineScope, RabsMetadataStore, StoreError};
use std::fs::{File, OpenOptions};
use std::path::Path;

/// One fencing inode shared with deployed daemons. Never unlink it on unlock.
pub const MOUNT_LOCK: &str = ".mount.lock";

/// Explicit unlock is essential. A concurrent fork can retain an open file
/// description until exec, even with CLOEXEC (bd-oxi0c).
#[derive(Debug)]
pub(crate) struct LockedFile(pub(crate) File);

impl Drop for LockedFile {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Process ownership of an offline store or a live daemon mount. Keep this
/// guard until after closing SQLite. The directory lock also fences creation
/// of the first lock file against a reader of an old, sidecar-free snapshot.
#[derive(Debug)]
pub struct MountLock {
    file: Option<LockedFile>,
    #[cfg(unix)]
    directory: LockedFile,
}

impl MountLock {
    /// Acquire exclusive ownership before any writable open, including startup.
    pub fn acquire(root: &Path) -> Result<Self, String> {
        Self::lock(root, true)
    }

    /// A shared inspection must never initialize the directory or lock file.
    #[cfg(all(unix, any(feature = "reference-sqlite", test)))]
    pub(crate) fn inspect(root: &Path) -> Result<Self, String> {
        Self::lock(root, false)
    }

    fn lock(root: &Path, exclusive: bool) -> Result<Self, String> {
        let hold = |file: File| {
            if exclusive {
                file.try_lock()
            } else {
                file.try_lock_shared()
            }
            .map_err(|e| format!("CAS already mounted or lock unavailable: {e}"))?;
            Ok::<_, String>(LockedFile(file))
        };
        #[cfg(unix)]
        let directory = {
            use std::os::unix::fs::MetadataExt as _;
            let dir = File::open(root).map_err(|e| format!("open CAS root: {e}"))?;
            let meta = dir.metadata().map_err(|e| e.to_string())?;
            if !meta.is_dir() || (exclusive && meta.mode() & 0o022 != 0) {
                return Err(
                    "CAS root must be a directory and must not be writable by group or other users"
                        .into(),
                );
            }
            hold(dir)?
        };
        // A completed backup has the same index filename as a live store.
        // Never install a mount lock or open it for writes, even when the
        // manifest is unreadable. Shared inspection remains available.
        #[cfg(all(
            any(target_os = "linux", target_os = "macos"),
            any(feature = "reference-sqlite", test)
        ))]
        if exclusive {
            match root
                .join(crate::metadata_backup::BACKUP_MANIFEST)
                .symlink_metadata()
            {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(format!("check CAS backup manifest: {error}")),
                Ok(_) => return Err("refusing writable mount of a metadata backup".into()),
            }
        }
        let path = root.join(MOUNT_LOCK);
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = if exclusive {
            match options.write(true).create_new(true).open(&path) {
                Ok(file) => Some(hold(file)?),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    validate_lock(&path)?;
                    let file = options
                        .create_new(false)
                        .open(&path)
                        .map_err(|e| format!("open CAS mount lock: {e}"))?;
                    Some(hold(file)?)
                }
                Err(error) => return Err(format!("create CAS mount lock: {error}")),
            }
        } else if path
            .symlink_metadata()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            None
        } else {
            validate_lock(&path)?;
            Some(hold(options.open(&path).map_err(|e| e.to_string())?)?)
        };
        let guard = Self {
            file,
            #[cfg(unix)]
            directory,
        };
        guard.verify(root)?;
        Ok(guard)
    }

    /// Check the index before a writable open can create a database. Both
    /// daemon startup and offline recording must distinguish a new store
    /// from a missing index. Keep this lock through the open.
    ///
    /// # Errors
    /// Refuses an ambiguous layout, including a surviving blob directory
    /// or SQLite sidecar without the index it belongs to.
    pub fn index_present(&self, root: &Path) -> Result<bool, String> {
        self.verify(root)?;
        let exists = match root.join("meta.sqlite").symlink_metadata() {
            Ok(meta) if meta.is_file() && meta.len() != 0 => true,
            Ok(_) => return Err("CAS recovery required for an empty or non-regular index".into()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(format!("inspect CAS index: {error}")),
        };
        for name in [
            "blobs",
            "meta.sqlite-wal",
            "meta.sqlite-shm",
            "meta.sqlite-journal",
        ] {
            match root.join(name).symlink_metadata() {
                Ok(_) if !exists => {
                    return Err("CAS recovery required for a missing index".into());
                }
                Ok(meta) if name != "blobs" && !meta.is_file() => {
                    return Err("CAS index sidecar is not a regular file".into());
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(format!("inspect CAS {name}: {error}")),
            }
        }
        Ok(exists)
    }

    /// Identify the directory we actually locked, even if a pathname is
    /// replaced between verification and the caller publishing its status.
    ///
    /// # Errors
    /// Refuses a changed mount or an unreadable directory descriptor.
    #[cfg(unix)]
    pub fn verified_directory_identity(&self, root: &Path) -> Result<(u64, u64), String> {
        use std::os::unix::fs::MetadataExt as _;

        self.verify(root)?;
        let held = self.directory.0.metadata().map_err(|e| e.to_string())?;
        Ok((held.dev(), held.ino()))
    }

    /// Revalidate the retained identities before committing a maintenance pass.
    pub fn verify(&self, root: &Path) -> Result<(), String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let named = root.symlink_metadata().map_err(|e| e.to_string())?;
            let held = self.directory.0.metadata().map_err(|e| e.to_string())?;
            if !named.is_dir() || (named.dev(), named.ino()) != (held.dev(), held.ino()) {
                return Err("CAS root changed after mounting".into());
            }
        }
        let path = root.join(MOUNT_LOCK);
        let Some(file) = &self.file else {
            return match path.symlink_metadata() {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                _ => Err("CAS mount lock appeared during inspection".into()),
            };
        };
        let named = validate_lock(&path)?;
        let held = file.0.metadata().map_err(|e| e.to_string())?;
        if !held.is_file() {
            return Err("opened CAS mount lock is not a regular file".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if (named.dev(), named.ino(), named.uid()) != (held.dev(), held.ino(), held.uid())
                || held.nlink() != 1
            {
                return Err("CAS mount lock changed after mounting".into());
            }
        }
        #[cfg(not(unix))]
        let _ = named;
        Ok(())
    }
}

fn validate_lock(path: &Path) -> Result<std::fs::Metadata, String> {
    let metadata = path
        .symlink_metadata()
        .map_err(|e| format!("CAS mount lock metadata: {e}"))?;
    if !metadata.is_file() {
        return Err("CAS mount lock must be an ordinary file, not a link or directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if metadata.nlink() != 1 || metadata.mode() & 0o077 != 0 {
            return Err("CAS mount lock must be private and have one link".into());
        }
    }
    Ok(metadata)
}

/// Filesystem reality as the reconciler sees it. The production adapter
/// wraps real IO; tests use a set-backed view.
pub trait FilesystemReality {
    /// Whether the stored path currently exists with readable content.
    fn exists(&self, store_path: &str) -> bool;
    /// Every path present under the store roots (orphan detection).
    fn all_paths(&self) -> Vec<String>;
    /// Physical spelling used by this captured view. A relative historical
    /// locator can name the same file as an absolute inventory entry without
    /// changing its metadata key. Set-backed and already-normalized views
    /// retain their original spelling.
    fn normalize_path(&self, store_path: &str) -> String {
        store_path.to_owned()
    }
}

/// A set-backed filesystem view (tests, dry runs, remote reports).
#[derive(Debug, Clone, Default)]
pub struct SetFilesystem {
    /// Present paths.
    pub paths: std::collections::BTreeSet<String>,
}

impl FilesystemReality for SetFilesystem {
    fn exists(&self, store_path: &str) -> bool {
        self.paths.contains(store_path)
    }

    fn all_paths(&self) -> Vec<String> {
        self.paths.iter().cloned().collect()
    }
}

/// One observed drift item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Drift {
    /// A vanished replica is still under a scoped hold. Retain the binding
    /// needed to verify restored bytes without making the copy selectable.
    MissingQuarantinedLocation {
        /// Expected object digest key.
        object_key: String,
        /// Subject of the location hold.
        store_path: String,
    },
    /// Metadata claimed a location whose path is gone; row removed.
    MissingLocationRepaired {
        /// Object digest key.
        object_key: String,
        /// The vanished path.
        store_path: String,
    },
    /// A tombstone pointed at a location row that no longer exists;
    /// tombstone cleared.
    StaleTombstoneCleared {
        /// Object digest key.
        object_key: String,
        /// The tombstoned path.
        store_path: String,
    },
    /// A path exists on disk that no metadata row claims. Reported only —
    /// never auto-deleted.
    OrphanPathReported {
        /// The unclaimed path.
        store_path: String,
    },
}

/// Why serving is refused (torn authoritative state; R119).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncompleteState {
    /// A publication's reachability pin is missing entirely.
    PublicationPinMissing {
        /// The action key.
        action_key: String,
    },
    /// A publication's reachability pin exists but was released.
    PublicationPinReleased {
        /// The action key.
        action_key: String,
    },
    /// The pin id survived but no longer protects this publication.
    PublicationPinMismatched {
        /// The action key.
        action_key: String,
    },
    /// A publication has no serving-state row.
    ServingStateMissing {
        /// The action key.
        action_key: String,
    },
    /// A publication has no winner evidence row.
    EvidenceMissing {
        /// The action key.
        action_key: String,
    },
    /// Publications or generations exist but the authority history is
    /// empty (restored/rolled-back database).
    AuthorityHistoryMissing,
    /// Generations exist without the never-reuse high-water mark.
    GenerationHighWaterMissing,
    /// A publication names a winner generation the store can no longer
    /// account for (bd-9nnqm). Losing the generation lineage under a
    /// surviving publication is metadata loss, not a cold cache: it
    /// frees the very ids R108 exists to burn.
    PublicationGenerationMissing {
        /// The action key whose winner generation has no row.
        action_key: String,
    },
}

/// Serving decision after reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServingDecision {
    /// Authoritative state is complete; serving may start.
    Allowed,
    /// Torn authoritative state: REFUSE serving until restored or
    /// explicitly reset by an operator.
    Refused(Vec<IncompleteState>),
}

/// The reconciliation product.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupReport {
    /// Drift repaired in the metadata (rows removed/cleared).
    pub repaired: Vec<Drift>,
    /// Drift reported for the operator (nothing touched).
    pub reported: Vec<Drift>,
    /// Whether this store may serve.
    pub serving: ServingDecision,
}

pub(crate) fn physical_location_path(
    row: &crate::metadata_store::ReconciliationRow,
) -> Result<&str, StoreError> {
    if row.encoding == crate::pack::PACK_PROFILE_V1 {
        crate::pack::parse_member_location(&row.store_path)
            .map(|(path, _)| path)
            .ok_or_else(|| StoreError::Corruption("malformed pack member location".into()))
    } else {
        Ok(&row.store_path)
    }
}

/// Check authoritative completeness before repairing location/tombstone
/// drift or reporting orphans. Preserve the original index on refusal.
///
/// # Errors
/// Store errors from the underlying queries/repairs.
pub fn reconcile_startup(
    store: &mut dyn RabsMetadataStore,
    filesystem: &dyn FilesystemReality,
) -> Result<StartupReport, StoreError> {
    let mut repaired = Vec::new();
    let mut reported = Vec::new();

    // Missing replicas may be a consequence of looking at the wrong
    // generation. Preserve their bindings and pending GC evidence until
    // the authority and publication records have been reconciled.
    let incomplete = authoritative_incompleteness(store)?;
    if !incomplete.is_empty() {
        return Ok(StartupReport {
            repaired,
            reported,
            serving: ServingDecision::Refused(incomplete),
        });
    }

    // Resolve every physical backing before repairing any metadata. A pack
    // location's #offset suffix is not part of its filesystem pathname, and a
    // malformed locator is uncertainty, not evidence of a missing file.
    let locations = store
        .reconciliation_scan()?
        .into_iter()
        .map(|row| {
            let physical = filesystem.normalize_path(physical_location_path(&row)?);
            Ok((row, physical))
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    // 1. Drop vanished copies except for the identity of a replica under
    // quarantine. Losing its key and encoding would make repair impossible.
    let mut claimed_paths = std::collections::BTreeSet::new();
    for (row, physical) in locations {
        claimed_paths.insert(physical.clone());
        if !filesystem.exists(&physical) {
            if row.quarantined
                && crate::materialization::inspect_quarantine(
                    store,
                    QuarantineScope::Location,
                    &row.store_path,
                )?
                .is_some()
            {
                reported.push(Drift::MissingQuarantinedLocation {
                    object_key: row.object_key,
                    store_path: row.store_path,
                });
                continue;
            }
            store.remove_location_by_key(&row.object_key, &row.store_path)?;
            repaired.push(Drift::MissingLocationRepaired {
                object_key: row.object_key,
                store_path: row.store_path,
            });
        }
    }

    // 2. Tombstones whose location row is gone (stale staging/journal
    // state — includes rows repaired in step 1).
    let live_locations: std::collections::BTreeSet<(String, String)> = store
        .reconciliation_scan()?
        .into_iter()
        .map(|r| (r.object_key, r.store_path))
        .collect();
    for tombstone in store.due_gc_tombstones(u64::MAX)? {
        let key = (tombstone.object_key.clone(), tombstone.store_path.clone());
        if !live_locations.contains(&key) {
            store.remove_gc_tombstone(&tombstone.object_key, &tombstone.store_path)?;
            repaired.push(Drift::StaleTombstoneCleared {
                object_key: tombstone.object_key,
                store_path: tombstone.store_path,
            });
        }
    }

    // 3. Orphan paths: reality no metadata row claims. Reported, never
    // deleted.
    for path in filesystem.all_paths() {
        if !claimed_paths.contains(&path) {
            reported.push(Drift::OrphanPathReported { store_path: path });
        }
    }

    Ok(StartupReport {
        repaired,
        reported,
        serving: ServingDecision::Allowed,
    })
}

/// Evaluate authoritative completeness without repairing or changing the store.
///
/// Startup, the H037 reset path, and the offline physical-GC ownership fence
/// share this judgment. Physical GC must check it before irreversible work
/// without running startup's location repair: an absent copy can still need its
/// durable unlink intent and location binding to finish crash recovery.
///
/// A publication whose serving disposition is
/// `"quarantined"` has already been adjudicated — its torn rows no
/// longer refuse serving. The history-wide gaps (empty authority
/// history, missing generation high-water) refuse serving only until an
/// operator reset has been consumed: the reset opens a NEW authority
/// lineage in which the old lineage's guarantees are void by
/// declaration, not by accident.
///
/// # Errors
/// Store errors while reading the retained publication and authority state.
pub fn authoritative_incompleteness(
    store: &mut dyn RabsMetadataStore,
) -> Result<Vec<IncompleteState>, StoreError> {
    let mut incomplete = Vec::new();
    let publications = store.list_publications()?;
    for (action_key, _) in &publications {
        let disposition = store.serving_disposition_key(action_key)?;
        if disposition.as_deref() == Some("quarantined") {
            continue;
        }
        let (pin, winner_evidence) = store.publication_bindings(action_key)?;
        match pin {
            PublicationPinState::Missing => {
                incomplete.push(IncompleteState::PublicationPinMissing {
                    action_key: action_key.clone(),
                });
            }
            PublicationPinState::Released => {
                incomplete.push(IncompleteState::PublicationPinReleased {
                    action_key: action_key.clone(),
                });
            }
            PublicationPinState::Mismatched => {
                incomplete.push(IncompleteState::PublicationPinMismatched {
                    action_key: action_key.clone(),
                });
            }
            PublicationPinState::Live => {}
        }
        if disposition.is_none() {
            incomplete.push(IncompleteState::ServingStateMissing {
                action_key: action_key.clone(),
            });
        }
        if !winner_evidence {
            incomplete.push(IncompleteState::EvidenceMissing {
                action_key: action_key.clone(),
            });
        }
    }
    let reset_consumed = store.highest_operator_reset()?.is_some();
    let generations = store.generation_count()?;
    if (!publications.is_empty() || generations > 0)
        && store.authority_count()? == 0
        && !reset_consumed
    {
        incomplete.push(IncompleteState::AuthorityHistoryMissing);
    }
    if generations > 0 && !store.has_generation_high_water()? && !reset_consumed {
        incomplete.push(IncompleteState::GenerationHighWaterMissing);
    }
    // The check above is guarded by `generations > 0`, so it only fires
    // when generation ROWS survived and the watermark did not. Total
    // loss makes the count zero and skips it entirely, which let a store
    // that had forgotten its whole generation lineage present as an
    // ordinary cold cache — serving allowed, no reset, and the winning
    // generation id of a still-published action mintable again
    // (bd-9nnqm). Ask the precise question instead: a store with
    // publications must be able to account for the generations that
    // produced them. This also catches PARTIAL row loss, where some
    // generations survive and the winner's does not, which no
    // count-based rule can see.
    //
    // Deliberately NOT guarded by `reset_consumed`, unlike the two
    // history-wide gaps above. This is a PER-PUBLICATION tear, the same
    // shape as a missing pin, so it follows that rule instead: it is
    // always detected, and `apply_operator_reset` quarantines the
    // affected publication rather than declaring it fine. (A
    // reset-guarded check would also be invisible to the reset itself,
    // which records the reset BEFORE evaluating completeness.) Once
    // quarantined it has been adjudicated and stops refusing, exactly
    // like the per-publication checks above.
    for action_key in store.publications_missing_their_generation()? {
        if store.serving_disposition_key(&action_key)?.as_deref() == Some("quarantined") {
            continue;
        }
        incomplete.push(IncompleteState::PublicationGenerationMissing { action_key });
    }
    Ok(incomplete)
}

/// Outcome of consuming an operator reset (H037).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResetOutcome {
    /// The consumed reset generation.
    pub generation: u64,
    /// Action keys whose torn publications were quarantined under the
    /// reset (they will never serve as cache hits from the old lineage).
    pub quarantined_actions: Vec<String>,
}

/// H037: consume an explicit operator-reset generation over a store
/// whose authoritative state is torn. Every publication that is
/// currently incomplete is quarantined (serving disposition
/// `"quarantined"` + a scoped quarantine row — adjudicated, never
/// silently trusted), and the reset generation is recorded monotonically
/// (a replayed or stale proof is `StoreError::StaleOperatorReset`).
/// After a successful reset, `reconcile_startup` allows serving under
/// the new lineage.
///
/// # Errors
/// `StaleOperatorReset` for replayed proofs; store errors otherwise.
pub fn apply_operator_reset(
    store: &mut dyn RabsMetadataStore,
    generation: u64,
    seq: u64,
) -> Result<ResetOutcome, StoreError> {
    // Record FIRST: a stale proof must not quarantine anything.
    store.record_operator_reset(generation, seq)?;
    let incomplete = authoritative_incompleteness(store)?;
    let mut quarantined_actions = Vec::new();
    for state in incomplete {
        let action_key = match state {
            IncompleteState::PublicationPinMissing { action_key }
            | IncompleteState::PublicationPinReleased { action_key }
            | IncompleteState::PublicationPinMismatched { action_key }
            | IncompleteState::ServingStateMissing { action_key }
            | IncompleteState::EvidenceMissing { action_key }
            | IncompleteState::PublicationGenerationMissing { action_key } => action_key,
            IncompleteState::AuthorityHistoryMissing
            | IncompleteState::GenerationHighWaterMissing => continue,
        };
        if quarantined_actions.contains(&action_key) {
            continue;
        }
        store.set_serving_disposition_key(&action_key, "quarantined")?;
        store.add_quarantine(
            QuarantineScope::ActionEntry,
            &action_key,
            "operator reset: pre-reset publication state incomplete",
        )?;
        quarantined_actions.push(action_key);
    }
    Ok(ResetOutcome {
        generation,
        quarantined_actions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "fsqlite")]
    use crate::metadata_store::FsqliteEngine;
    use crate::metadata_store::{
        ActionEntryRow, AuthorityRow, PublicationRow, ResultKindTag, RusqliteEngine, SqlEngine,
        SqlMetadataStore, digest_key,
    };
    use rabs_protocol::result_identity::{DigestAlgorithm, TypedDigest};
    #[cfg(feature = "fsqlite")]
    use std::sync::atomic::{AtomicU64, Ordering};

    #[cfg(feature = "fsqlite")]
    static DB_COUNTER: AtomicU64 = AtomicU64::new(0);

    #[cfg(feature = "fsqlite")]
    fn fresh_path(tag: &str) -> std::path::PathBuf {
        let n = DB_COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!("rabs-h013-{}-{}-{}.db", std::process::id(), tag, n))
    }

    fn digest(domain: &'static str, tag: u8) -> TypedDigest {
        TypedDigest {
            algorithm: DigestAlgorithm::Sha256V1,
            domain,
            bytes: [tag; 32],
        }
    }

    fn object(tag: u8) -> TypedDigest {
        digest("rabs.object.sha256.v1", tag)
    }

    /// A healthy store: authority, action, generation, attempt, lease,
    /// committed publication, two located objects.
    fn healthy<E: SqlEngine>(store: &mut SqlMetadataStore<E>) {
        let auth = digest("rabs.authority.sha256.v1", 1);
        store
            .acquire_authority(&AuthorityRow {
                digest: auth.clone(),
                cluster_id: "c".to_owned(),
                incarnation: 1,
                term: 1,
                acquired_seq: 1,
            })
            .unwrap();
        let action = digest("rabs.action-key.sha256.v1", 7);
        store
            .upsert_action_entry(&ActionEntryRow {
                action_key: action.clone(),
                key_epoch: 0,
                projection_epoch: 0,
            })
            .unwrap();
        store.create_generation(&auth, 11, &action).unwrap();
        store.record_attempt(20, 11, "w", 1).unwrap();
        for tag in [50u8, 51] {
            store.record_object(&object(tag), 64).unwrap();
            store
                .add_location(&object(tag), &format!("/cas/{tag}"), Some(1), "raw", true)
                .unwrap();
        }
        store
            .commit_publication(
                &auth,
                None,
                &PublicationRow {
                    action_key: action,
                    descriptor_digest: digest("rabs.descriptor.sha256.v1", 8),
                    manifest_digest: object(50),
                    evidence_digest: object(51),
                    winner_generation: 11,
                    winner_attempt: 20,
                    result_kind: ResultKindTag::Success,
                    pin_id: 40,
                    pin_owner: "coordinator".to_owned(),
                    provisional_ancestors: Vec::new(),
                },
            )
            .unwrap();
    }

    fn full_filesystem() -> SetFilesystem {
        SetFilesystem {
            paths: ["/cas/50", "/cas/51"]
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }

    #[test]
    fn missing_replica_keeps_its_repair_binding_across_startup() {
        use crate::digest_set::{DigestRequest, digest_set};

        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("meta.sqlite");
        let open = || SqlMetadataStore::open(RusqliteEngine::open(&db).unwrap()).unwrap();
        let mut store = open();
        let path = dir.path().join("missing.raw");
        let path = path.to_str().unwrap();
        let bytes = b"restored after restart";
        let object = digest_set(bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        let key = digest_key(&object);
        store
            .record_object_location(
                &object,
                bytes.len() as u64,
                path,
                Some(1),
                crate::blob_store::RAW_PROFILE_V1,
                true,
            )
            .unwrap();
        crate::materialization::scrub_and_repair_locations(&mut store, 2).unwrap();
        drop(store);

        let mut store = open();
        let report = reconcile_startup(&mut store, &SetFilesystem::default()).unwrap();
        assert!(report.repaired.is_empty());
        assert_eq!(
            report.reported,
            [Drift::MissingQuarantinedLocation {
                object_key: key.clone(),
                store_path: path.into(),
            }]
        );
        assert!(!store.object_located(&object).unwrap());
        let location = QuarantineScope::Location;
        assert_eq!(
            store.verify_quarantine_repair(location, path),
            Err(StoreError::QuarantineRequiresRepair)
        );
        std::fs::write(path, bytes).unwrap();
        for (scope, subject) in [(location, path), (QuarantineScope::LogicalObject, &key)] {
            let id = store.verify_quarantine_repair(scope, subject).unwrap();
            assert!(
                store
                    .release_quarantine_with_receipt(scope, subject, &id, 3)
                    .unwrap()
            );
        }
        assert!(store.object_located(&object).unwrap());
    }

    #[test]
    fn packed_locations_reconcile_their_backing_without_reporting_a_false_orphan() {
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
        store
            .record_object_location(
                &object(60),
                5,
                "/cas/pack#17",
                None,
                crate::pack::PACK_PROFILE_V1,
                true,
            )
            .unwrap();
        store
            .record_object_location(
                &object(61),
                80,
                "/cas/pack",
                None,
                crate::blob_store::RAW_PROFILE_V1,
                true,
            )
            .unwrap();
        let present = SetFilesystem {
            paths: ["/cas/pack".to_owned()].into(),
        };
        let report = reconcile_startup(&mut store, &present).unwrap();
        assert!(report.repaired.is_empty());
        assert!(report.reported.is_empty());
        assert!(store.object_durably_located(&object(60)).unwrap());

        let missing = reconcile_startup(&mut store, &SetFilesystem::default()).unwrap();
        assert_eq!(missing.repaired.len(), 2);
        assert!(!store.object_located(&object(60)).unwrap());
        assert!(!store.object_located(&object(61)).unwrap());
    }

    #[test]
    fn malformed_pack_locator_refuses_before_any_startup_location_repairs() {
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
        store
            .record_object_location(
                &object(60),
                1,
                "/cas/missing",
                None,
                crate::blob_store::RAW_PROFILE_V1,
                true,
            )
            .unwrap();
        store
            .record_object_location(
                &object(61),
                1,
                "/cas/pack#invalid",
                None,
                crate::pack::PACK_PROFILE_V1,
                true,
            )
            .unwrap();
        let before = store.differential_snapshot().unwrap();
        assert!(reconcile_startup(&mut store, &SetFilesystem::default()).is_err());
        assert_eq!(store.differential_snapshot().unwrap(), before);
    }

    #[test]
    fn h013_healthy_store_serves_with_no_drift() {
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
        healthy(&mut store);
        let report = reconcile_startup(&mut store, &full_filesystem()).unwrap();
        assert!(report.repaired.is_empty());
        assert!(report.reported.is_empty());
        assert_eq!(report.serving, ServingDecision::Allowed);
    }

    #[test]
    fn h013_seeded_drift_is_repaired_and_reported() {
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
        healthy(&mut store);
        // Extra object with a location AND a tombstone; its path vanishes.
        store.record_object(&object(60), 64).unwrap();
        store
            .add_location(&object(60), "/cas/60", None, "raw", true)
            .unwrap();
        store
            .add_gc_tombstone(&digest_key(&object(60)), "/cas/60", 1, 2)
            .unwrap();
        // Filesystem: /cas/60 is GONE; /cas/99 is an unclaimed orphan.
        let mut filesystem = full_filesystem();
        filesystem.paths.insert("/cas/99".to_owned());

        let report = reconcile_startup(&mut store, &filesystem).unwrap();
        assert_eq!(
            report.repaired,
            vec![
                Drift::MissingLocationRepaired {
                    object_key: digest_key(&object(60)),
                    store_path: "/cas/60".to_owned(),
                },
                Drift::StaleTombstoneCleared {
                    object_key: digest_key(&object(60)),
                    store_path: "/cas/60".to_owned(),
                },
            ]
        );
        assert_eq!(
            report.reported,
            vec![Drift::OrphanPathReported {
                store_path: "/cas/99".to_owned(),
            }]
        );
        // Drift is NOT torn authority: serving still allowed.
        assert_eq!(report.serving, ServingDecision::Allowed);
        // Repairs are durable: a second pass finds nothing.
        let again = reconcile_startup(&mut store, &filesystem).unwrap();
        assert!(again.repaired.is_empty());
    }

    #[test]
    fn refused_authority_preserves_location_and_tombstone_evidence() {
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
        healthy(&mut store);
        store
            .add_gc_tombstone(&digest_key(&object(50)), "/cas/50", 1, 2)
            .unwrap();
        store
            .engine_mut()
            .execute("UPDATE generation_high_water SET kind = 'other'", &[])
            .unwrap();
        let before = store.differential_snapshot().unwrap();
        for _ in 0..2 {
            let report = reconcile_startup(&mut store, &SetFilesystem::default()).unwrap();
            assert_eq!(
                report.serving,
                ServingDecision::Refused(vec![IncompleteState::GenerationHighWaterMissing])
            );
            assert!(report.repaired.is_empty());
            assert_eq!(store.differential_snapshot().unwrap(), before);
            assert!(store.object_located(&object(50)).unwrap());
            assert_eq!(store.due_gc_tombstones(u64::MAX).unwrap().len(), 1);
        }
    }

    #[test]
    fn surviving_rows_must_belong_to_the_published_winner() {
        let action = digest("rabs.action-key.sha256.v1", 7);
        let key = digest_key(&action);
        let evidence = IncompleteState::EvidenceMissing {
            action_key: key.clone(),
        };
        let pin = IncompleteState::PublicationPinMismatched {
            action_key: key.clone(),
        };
        let generation = IncompleteState::PublicationGenerationMissing {
            action_key: key.clone(),
        };
        for (mutation, expected) in [
            (
                "UPDATE action_evidence_index SET attempt_hex = 'other'",
                &evidence,
            ),
            (
                "UPDATE action_evidence_index SET generation_hex = 'other'",
                &evidence,
            ),
            (
                "UPDATE action_evidence_index SET manifest_key = ''",
                &evidence,
            ),
            ("UPDATE pins SET root_key = 'other'", &pin),
            ("UPDATE pins SET class = 'temporary'", &pin),
            ("UPDATE pins SET durable = 0", &pin),
            ("UPDATE pins SET expires_at_seq = 5", &pin),
            ("UPDATE pins SET evidence = 'other'", &pin),
            (
                "UPDATE action_generations SET action_key = 'other'",
                &generation,
            ),
        ] {
            let mut store =
                SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
            healthy(&mut store);
            // A second candidate is legitimate, but cannot stand in for
            // the winner if the winner's evidence later disappears.
            store
                .append_evidence(&action, "other", &object(52), 11, 21)
                .unwrap();
            assert!(authoritative_incompleteness(&mut store).unwrap().is_empty());
            store.engine_mut().execute(mutation, &[]).unwrap();
            let before = store.differential_snapshot().unwrap();
            let report = reconcile_startup(&mut store, &full_filesystem()).unwrap();
            assert_eq!(
                report.serving,
                ServingDecision::Refused(vec![expected.clone()]),
                "{mutation}"
            );
            assert_eq!(store.differential_snapshot().unwrap(), before);
            let reset = apply_operator_reset(&mut store, 1, 2).unwrap();
            assert_eq!(reset.quarantined_actions, std::slice::from_ref(&key));
            assert_eq!(
                store.serving_disposition_key(&key).unwrap().as_deref(),
                Some("quarantined")
            );
            assert!(authoritative_incompleteness(&mut store).unwrap().is_empty());
            assert!(matches!(
                apply_operator_reset(&mut store, 1, 3),
                Err(StoreError::StaleOperatorReset)
            ));
        }
    }

    #[test]
    fn h013_incomplete_authoritative_state_refuses_serving() {
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
        healthy(&mut store);
        let action_key = digest_key(&digest("rabs.action-key.sha256.v1", 7));

        // Seed torn state the public API refuses to produce: the
        // publication's pin, serving state, evidence, and the entire
        // authority history vanish (restored/rolled-back database).
        for sql in [
            "DELETE FROM pins",
            "DELETE FROM action_serving_states",
            "DELETE FROM action_evidence_index",
            "DELETE FROM coordinator_authorities",
            "DELETE FROM generation_high_water",
        ] {
            store.engine_mut().execute(sql, &[]).unwrap();
        }

        let report = reconcile_startup(&mut store, &full_filesystem()).unwrap();
        let ServingDecision::Refused(reasons) = report.serving else {
            panic!("torn authoritative state must refuse serving");
        };
        assert_eq!(
            reasons,
            vec![
                IncompleteState::PublicationPinMissing {
                    action_key: action_key.clone(),
                },
                IncompleteState::ServingStateMissing {
                    action_key: action_key.clone(),
                },
                IncompleteState::EvidenceMissing { action_key },
                IncompleteState::AuthorityHistoryMissing,
                IncompleteState::GenerationHighWaterMissing,
            ]
        );
    }

    #[test]
    fn authoritative_preflight_preserves_interrupted_gc_in_a_read_only_reopened_store() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("meta.sqlite");
        let mut writer = SqlMetadataStore::open(RusqliteEngine::open(&database).unwrap()).unwrap();
        healthy(&mut writer);
        let action_key = digest_key(&digest("rabs.action-key.sha256.v1", 7));
        let object_key = digest_key(&object(50));
        writer
            .add_gc_tombstone(&object_key, "/cas/50", 10, 11)
            .unwrap();
        writer
            .record_decision_receipt(
                "rabs-physical-gc-unlink-v1",
                &format!("{object_key}\n/cas/50"),
                0,
                "unlink",
                "canonical-blob-v1",
            )
            .unwrap();
        // Faults which a live writer cannot produce: the completed
        // publication survives loss of its pin and winning generation.
        for sql in ["DELETE FROM pins", "DELETE FROM action_generations"] {
            writer.engine_mut().execute(sql, &[]).unwrap();
        }
        drop(writer);

        let mut reader = SqlMetadataStore::open_inspection(&database).unwrap();
        let before = reader.differential_snapshot().unwrap();
        assert_eq!(
            authoritative_incompleteness(&mut reader).unwrap(),
            vec![
                IncompleteState::PublicationPinMissing {
                    action_key: action_key.clone(),
                },
                IncompleteState::PublicationGenerationMissing { action_key },
            ]
        );
        assert_eq!(reader.differential_snapshot().unwrap(), before);
        let tombstones = reader.due_gc_tombstones(u64::MAX).unwrap();
        assert_eq!(tombstones.len(), 1);
        assert_eq!(tombstones[0].object_key, object_key);
        assert_eq!(tombstones[0].store_path, "/cas/50");
        assert!(
            reader
                .reconciliation_scan()
                .unwrap()
                .iter()
                .any(|row| row.store_path == "/cas/50"),
            "preflight must preserve the missing copy's recovery binding"
        );
    }

    #[test]
    fn h013_released_publication_pin_refuses_serving() {
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
        healthy(&mut store);
        store.release_pin(40, "coordinator").unwrap();
        let report = reconcile_startup(&mut store, &full_filesystem()).unwrap();
        assert_eq!(
            report.serving,
            ServingDecision::Refused(vec![IncompleteState::PublicationPinReleased {
                action_key: digest_key(&digest("rabs.action-key.sha256.v1", 7)),
            }])
        );
    }

    #[test]
    #[cfg(feature = "fsqlite")]
    fn h013_differential_reference_vs_frankensqlite() {
        fn scenario<E: SqlEngine>(store: &mut SqlMetadataStore<E>) -> Vec<String> {
            healthy(store);
            store.record_object(&object(60), 64).unwrap();
            store
                .add_location(&object(60), "/cas/60", None, "raw", true)
                .unwrap();
            let report = reconcile_startup(store, &full_filesystem()).unwrap();
            assert_eq!(report.repaired.len(), 1); // /cas/60 vanished
            assert_eq!(report.serving, ServingDecision::Allowed);
            store.differential_snapshot().unwrap()
        }
        let mut reference =
            SqlMetadataStore::open(RusqliteEngine::open(&fresh_path("ref")).unwrap()).unwrap();
        let mut candidate =
            SqlMetadataStore::open(FsqliteEngine::open(&fresh_path("fsq")).unwrap()).unwrap();
        assert_eq!(scenario(&mut reference), scenario(&mut candidate));
    }

    /// Seed the T039-style rolled-back database: authoritative rows
    /// survive but their authority history, pins, serving states,
    /// evidence, and generation high-water are gone.
    fn roll_back<E: SqlEngine>(store: &mut SqlMetadataStore<E>) {
        for sql in [
            "DELETE FROM pins",
            "DELETE FROM action_serving_states",
            "DELETE FROM action_evidence_index",
            "DELETE FROM coordinator_authorities",
            "DELETE FROM generation_high_water",
        ] {
            store.engine_mut().execute(sql, &[]).unwrap();
        }
    }

    #[test]
    fn h037_rolled_back_db_refuses_until_reset_then_serves_quarantined() {
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
        healthy(&mut store);
        roll_back(&mut store);
        let action_key = digest_key(&digest("rabs.action-key.sha256.v1", 7));

        // NEVER an ordinary cold cache: startup refuses.
        let before = reconcile_startup(&mut store, &full_filesystem()).unwrap();
        assert!(matches!(before.serving, ServingDecision::Refused(_)));

        // Operator reset: torn publication quarantined, reset recorded.
        let outcome = apply_operator_reset(&mut store, 1, 500).unwrap();
        assert_eq!(outcome.generation, 1);
        assert_eq!(outcome.quarantined_actions, vec![action_key.clone()]);
        assert_eq!(
            store
                .serving_disposition_key(&action_key)
                .unwrap()
                .as_deref(),
            Some("quarantined")
        );

        // Serving resumes under the new lineage; the quarantined action
        // never counts as incomplete again.
        let after = reconcile_startup(&mut store, &full_filesystem()).unwrap();
        assert_eq!(after.serving, ServingDecision::Allowed);

        // A replayed or stale reset proof is refused, and quarantines
        // nothing further.
        assert_eq!(
            apply_operator_reset(&mut store, 1, 501),
            Err(crate::metadata_store::StoreError::StaleOperatorReset)
        );
        assert_eq!(store.highest_operator_reset().unwrap(), Some(1));
    }

    #[test]
    fn h037_reset_covers_history_gaps_without_publications() {
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
        healthy(&mut store);
        // Drop the publication too: only generations remain, with the
        // authority history and high-water gone.
        for sql in [
            "DELETE FROM action_publications",
            "DELETE FROM pins",
            "DELETE FROM action_serving_states",
            "DELETE FROM action_evidence_index",
            "DELETE FROM coordinator_authorities",
            "DELETE FROM generation_high_water",
        ] {
            store.engine_mut().execute(sql, &[]).unwrap();
        }
        let before = reconcile_startup(&mut store, &full_filesystem()).unwrap();
        assert_eq!(
            before.serving,
            ServingDecision::Refused(vec![
                IncompleteState::AuthorityHistoryMissing,
                IncompleteState::GenerationHighWaterMissing,
            ])
        );
        let outcome = apply_operator_reset(&mut store, 3, 600).unwrap();
        assert!(outcome.quarantined_actions.is_empty());
        let after = reconcile_startup(&mut store, &full_filesystem()).unwrap();
        assert_eq!(after.serving, ServingDecision::Allowed);
    }

    #[test]
    #[cfg(feature = "fsqlite")]
    fn h037_differential_reference_vs_frankensqlite() {
        fn scenario<E: SqlEngine>(store: &mut SqlMetadataStore<E>) -> Vec<String> {
            healthy(store);
            roll_back(store);
            assert!(matches!(
                reconcile_startup(store, &full_filesystem())
                    .unwrap()
                    .serving,
                ServingDecision::Refused(_)
            ));
            apply_operator_reset(store, 2, 700).unwrap();
            assert_eq!(
                reconcile_startup(store, &full_filesystem())
                    .unwrap()
                    .serving,
                ServingDecision::Allowed
            );
            store.differential_snapshot().unwrap()
        }
        let mut reference =
            SqlMetadataStore::open(RusqliteEngine::open(&fresh_path("ref37")).unwrap()).unwrap();
        let mut candidate =
            SqlMetadataStore::open(FsqliteEngine::open(&fresh_path("fsq37")).unwrap()).unwrap();
        assert_eq!(scenario(&mut reference), scenario(&mut candidate));
    }

    /// T039: the R113 x R108 crossing that neither H037 nor F031 asked
    /// about. The generation fence is a monotone WATERMARK, not a
    /// tombstone set, which is what lets it refuse ids that were never
    /// minted (F031's wraparound case; pinned in
    /// `tests/t039_generation_aba_scenarios.rs`). But the watermark is
    /// itself a row, and `roll_back` shows it is exactly the kind of row
    /// a rollback loses.
    ///
    /// So: lose ONLY the watermark, leave everything else intact, take
    /// the operator reset that H037 says restores serving, and ask what
    /// the fence still guarantees afterwards.
    #[test]
    fn t039_generation_fence_after_the_watermark_is_lost_and_a_reset_consumed() {
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
        healthy(&mut store);
        let auth = digest("rabs.authority.sha256.v1", 1);
        let action = digest("rabs.action-key.sha256.v1", 7);

        // Lose the watermark alone. Pins, serving state, evidence and the
        // authority history all survive, so this gap is the ONLY reason
        // serving refuses — the scenario is about the fence, not a torn
        // publication.
        store
            .engine_mut()
            .execute("DELETE FROM generation_high_water", &[])
            .unwrap();
        assert_eq!(
            reconcile_startup(&mut store, &full_filesystem())
                .unwrap()
                .serving,
            ServingDecision::Refused(vec![IncompleteState::GenerationHighWaterMissing]),
            "a lost watermark must refuse serving before any reset"
        );

        // The operator reset restores serving (H037).
        let outcome = apply_operator_reset(&mut store, 1, 500).unwrap();
        assert!(outcome.quarantined_actions.is_empty());
        assert_eq!(
            reconcile_startup(&mut store, &full_filesystem())
                .unwrap()
                .serving,
            ServingDecision::Allowed
        );

        // What the surviving `action_generations` rows still guarantee:
        // an id that WAS minted cannot be minted again. The primary key
        // carries this even with the watermark gone.
        assert!(
            store.create_generation(&auth, 11, &action).is_err(),
            "an id that was actually minted must stay burned even without the watermark"
        );

        // bd-9nnqm, fixed. The watermark row is gone, but the
        // `action_generations` rows it was summarising survive, and
        // `generation_high_water` now takes the MAXIMUM of the stored row
        // and the highest surviving id. So an id BELOW the lost watermark
        // that was never minted is still refused, exactly as it would be
        // with the row present
        // (`t039_the_watermark_burns_ids_that_were_never_minted_at_all`).
        //
        // Before the fix this returned Ok(()): the fence had silently
        // degraded from a monotone watermark to primary-key uniqueness,
        // which is the weaker set-membership semantics F031 replaced.
        assert_eq!(
            store.create_generation(&auth, 7, &action),
            Err(StoreError::GenerationIdNotAboveHighWater),
            "a lost watermark row must be recovered from the surviving generation \
             rows, not silently read as zero (R108)"
        );
        // And the recovered watermark is the real one, not merely
        // non-zero: minting must resume strictly above the highest id the
        // store still remembers.
        assert_eq!(
            store.create_generation(&auth, 11, &action),
            Err(StoreError::GenerationIdNotAboveHighWater)
        );
        store
            .create_generation(&auth, 12, &action)
            .expect("minting resumes above the recovered watermark");
    }

    /// T039's sharper half, now fixed (bd-9nnqm). R113 says loss of
    /// generation-fence metadata must refuse serving until an explicit
    /// reset and must NEVER be treated as an ordinary cold cache.
    ///
    /// The old check was guarded by `generations > 0`, so it fired only
    /// for PARTIAL loss — rows survive, watermark gone. TOTAL loss made
    /// the count zero and skipped the check entirely: serving was
    /// allowed with no reset and no operator, and the exact id the
    /// surviving publication named as its winner was mintable again.
    ///
    /// Total loss is the one case the watermark cannot be recovered
    /// from, because nothing in the store remembers the ids any more. So
    /// the fix is not memory, it is ADJUDICATION: refuse, and make an
    /// operator open a new lineage. The store was never short of signal
    /// — the publication names a `winner_generation` it cannot account
    /// for — the check simply did not look.
    #[test]
    fn t039_total_generation_state_loss_refuses_until_an_operator_resets() {
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();
        healthy(&mut store);
        let auth = digest("rabs.authority.sha256.v1", 1);
        let action = digest("rabs.action-key.sha256.v1", 7);

        // Lose the whole generation lineage — rows and watermark — while
        // the authority history and the publication survive.
        for sql in [
            "DELETE FROM action_generations",
            "DELETE FROM generation_high_water",
        ] {
            store.engine_mut().execute(sql, &[]).unwrap();
        }
        assert_eq!(store.generation_count().unwrap(), 0);
        assert!(!store.list_publications().unwrap().is_empty());

        // Partial loss refuses (the test above), and so does total loss.
        let action_key = digest_key(&action);
        assert_eq!(
            reconcile_startup(&mut store, &full_filesystem())
                .unwrap()
                .serving,
            ServingDecision::Refused(vec![IncompleteState::PublicationGenerationMissing {
                action_key: action_key.clone(),
            }]),
            "total generation-state loss must refuse serving, never present as an \
             ordinary cold cache (R113)"
        );
        assert_eq!(store.highest_operator_reset().unwrap(), None);

        // An operator reset is what resumes serving — and it ADJUDICATES
        // rather than trusts: the publication whose lineage was lost is
        // quarantined, so it can never serve as a cache hit from the old
        // lineage.
        let outcome = apply_operator_reset(&mut store, 1, 500).unwrap();
        assert_eq!(outcome.quarantined_actions, vec![action_key.clone()]);
        assert_eq!(
            store
                .serving_disposition_key(&action_key)
                .unwrap()
                .as_deref(),
            Some("quarantined")
        );
        assert_eq!(
            reconcile_startup(&mut store, &full_filesystem())
                .unwrap()
                .serving,
            ServingDecision::Allowed,
            "the reset opens a new lineage and serving resumes"
        );

        // The id space really is free afterwards — but only because an
        // operator declared a new lineage, which is the whole point.
        // Nothing in the store remembers the old ids, so the watermark
        // cannot be recovered here the way the partial-loss test
        // recovers it; the refusal above is what stands in for that.
        store
            .create_generation(&auth, 11, &action)
            .expect("a post-reset lineage may reuse the id space it declared new");
    }
}
