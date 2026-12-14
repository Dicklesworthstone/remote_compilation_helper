//! Complete filesystem observations shared by startup and operator recovery.
//!
//! Capture every fallible observation before any session or location changes.
//! Only confirmed absence permits removal of location metadata. The caller
//! retains exclusive CAS ownership from capture through reconciliation.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use crate::metadata_store::ReconciliationRow;
use crate::startup_reconciliation::FilesystemReality;

/// A fully inspected inventory. Unknown paths retain their metadata; links,
/// unsupported nodes, IO failures and exhausted budgets refuse the capture.
///
/// This does not verify content and is not an atomic filesystem snapshot.
/// Cooperative writers must be excluded by the caller's CAS mount ownership.
/// Deliberate same-user pathname races are outside that ownership model.
#[derive(Debug)]
pub struct OsFilesystem {
    present: BTreeSet<String>,
    missing: BTreeSet<String>,
    aliases: BTreeMap<String, String>,
}

impl OsFilesystem {
    /// Inspect complete payload roots and every claimed absolute physical path.
    /// No file contents are read, created or changed.
    pub fn new(roots: Vec<PathBuf>, claimed: &[String]) -> Result<Self, String> {
        Self::with_limits(roots, claimed, 1_000_000, 256 * 1024 * 1024)
    }

    /// Capture with explicit inventory bounds. Exhaustion returns an error,
    /// never a partial view. The bounds do not cover the preceding SQL scan.
    pub fn with_limits(
        roots: Vec<PathBuf>,
        claimed: &[String],
        max_entries: usize,
        max_path_bytes: usize,
    ) -> Result<Self, String> {
        if roots.is_empty() {
            return Err("CAS inventory requires a payload root".into());
        }
        Self::capture(roots, claimed, max_entries, max_path_bytes)
    }

    /// Capture an operator's CAS payload inventory and all registered copies.
    ///
    /// Enumerate only `blobs/`, keeping SQLite, locks and receipts out of orphan
    /// reports. Resolve pack members to their physical file and historical
    /// relative locators against the mounted CAS root. Stored locator keys and
    /// pack offsets remain unchanged. Copies outside this root require their
    /// own owner and refuse this operation rather than becoming missing copies.
    pub fn for_cas_root(root: &Path, rows: &[ReconciliationRow]) -> Result<Self, String> {
        Self::for_cas_root_with_limits(root, rows, 1_000_000, 256 * 1024 * 1024)
    }

    fn for_cas_root_with_limits(
        root: &Path,
        rows: &[ReconciliationRow],
        max_entries: usize,
        max_path_bytes: usize,
    ) -> Result<Self, String> {
        if rows.len() > max_entries {
            return Err("CAS inventory location limit exceeded".into());
        }
        let root_metadata = Self::inspect_path(root)?.ok_or("CAS inventory root disappeared")?;
        if !root_metadata.is_dir() {
            return Err("CAS inventory root is not a directory".into());
        }
        let mut aliases = BTreeMap::new();
        let mut claimed = Vec::with_capacity(rows.len());
        let mut bytes_left = max_path_bytes;
        Self::charge_path(root, &mut bytes_left)?;
        for row in rows {
            let path = crate::startup_reconciliation::physical_location_path(row)
                .map_err(|error| format!("CAS inventory locator: {error:?}"))?;
            Self::charge_path(Path::new(path), &mut bytes_left)?;
            if path.is_empty()
                || Path::new(path).components().any(|component| {
                    !matches!(component, Component::RootDir | Component::Normal(_))
                })
            {
                return Err("CAS inventory locator is not a physical path".into());
            }
            let physical = if Path::new(path).is_absolute() {
                PathBuf::from(path)
            } else {
                root.join(path)
            };
            if !physical.starts_with(root) || physical == root {
                return Err("CAS inventory locator is outside the mounted root".into());
            }
            let relative = physical
                .strip_prefix(root)
                .map_err(|_| "CAS inventory locator is outside the mounted root")?;
            if matches!(
                relative.to_str(),
                Some("meta.sqlite" | "meta.sqlite-wal" | "meta.sqlite-shm" | ".mount.lock")
            ) {
                return Err("CAS inventory locator names store metadata".into());
            }
            // Path components provide one spelling for duplicate separators.
            let normalized: PathBuf = physical.components().collect();
            let normalized = Self::charge_path(&normalized, &mut bytes_left)?.to_owned();
            if path != normalized {
                // Account for both retained expanded copies before allocating
                // them; short historical locators can have a long root prefix.
                Self::charge_path(Path::new(&normalized), &mut bytes_left)?;
                aliases.insert(path.to_owned(), normalized.clone());
            }
            claimed.push(normalized);
        }
        let blobs = root.join("blobs");
        let roots = match Self::inspect_path(&blobs)? {
            Some(metadata) if metadata.is_dir() => vec![blobs],
            Some(_) => return Err("CAS payload root is not a directory".into()),
            // A genuinely vanished payload directory is not an IO failure.
            // Every claimed copy still receives its own absence observation.
            None => Vec::new(),
        };
        let mut inventory = Self::capture(roots, &claimed, max_entries, bytes_left)?;
        inventory.aliases = aliases;
        Ok(inventory)
    }

    fn capture(
        roots: Vec<PathBuf>,
        claimed: &[String],
        max_entries: usize,
        max_path_bytes: usize,
    ) -> Result<Self, String> {
        if roots.len() > max_entries || claimed.len() > max_entries {
            return Err("CAS inventory root/location limit exceeded".into());
        }
        let mut inventory = Self {
            present: BTreeSet::new(),
            missing: BTreeSet::new(),
            aliases: BTreeMap::new(),
        };
        let mut bytes_left = max_path_bytes;
        let mut entries_left = max_entries;
        let mut pending = Vec::new();
        let mut visited = BTreeSet::new();
        for root in roots {
            Self::charge_path(&root, &mut bytes_left)?;
            pending.push(root);
        }
        while let Some(directory) = pending.pop() {
            if !visited.insert(directory.clone()) {
                continue;
            }
            let before = Self::inspect_path(&directory)?.ok_or_else(|| {
                format!("CAS inventory root disappeared: {}", directory.display())
            })?;
            if !before.is_dir() {
                return Err(format!(
                    "CAS inventory root is not a directory: {}",
                    directory.display()
                ));
            }
            let entries = std::fs::read_dir(&directory)
                .map_err(|error| format!("CAS inventory read directory: {error}"))?;
            for entry in entries {
                entries_left = entries_left
                    .checked_sub(1)
                    .ok_or("CAS inventory entry limit exceeded")?;
                let path = entry
                    .map_err(|error| format!("CAS inventory entry: {error}"))?
                    .path();
                let text = Self::charge_path(&path, &mut bytes_left)?;
                let metadata = Self::inspect_path(&path)?.ok_or_else(|| {
                    format!("CAS inventory entry disappeared: {}", path.display())
                })?;
                if metadata.is_dir() {
                    pending.push(path);
                } else if metadata.is_file() {
                    inventory.present.insert(text.to_owned());
                } else {
                    return Err(format!(
                        "CAS inventory unsupported node: {}",
                        path.display()
                    ));
                }
            }
            let after = Self::inspect_path(&directory)?
                .ok_or("CAS inventory directory disappeared during traversal")?;
            if !same_directory(&before, &after) {
                return Err("CAS inventory directory changed during traversal".into());
            }
        }
        // Finish every negative observation before the reconciler can remove
        // its first row. Permission errors and ENOTDIR are never absence.
        for path in claimed {
            let physical = Path::new(path);
            Self::charge_path(physical, &mut bytes_left)?;
            match Self::inspect_path(physical)? {
                Some(metadata) if metadata.is_file() => {
                    if inventory.missing.contains(path) {
                        return Err(format!("CAS location changed during inventory: {path}"));
                    }
                    inventory.present.insert(path.clone());
                }
                Some(_) => return Err(format!("CAS location is not a regular file: {path}")),
                None if inventory.present.contains(path) => {
                    return Err(format!("CAS location changed during inventory: {path}"));
                }
                None => {
                    inventory.missing.insert(path.clone());
                }
            }
        }
        Ok(inventory)
    }

    fn charge_path<'a>(path: &'a Path, bytes_left: &mut usize) -> Result<&'a str, String> {
        let text = path.to_str().ok_or("CAS inventory path is not UTF-8")?;
        *bytes_left = bytes_left
            .checked_sub(text.len())
            .ok_or("CAS inventory path-byte limit exceeded")?;
        Ok(text)
    }

    fn inspect_path(path: &Path) -> Result<Option<std::fs::Metadata>, String> {
        if !path.is_absolute() {
            return Err("CAS inventory requires absolute physical paths".into());
        }
        if path
            .components()
            .any(|component| !matches!(component, Component::RootDir | Component::Normal(_)))
        {
            return Err("CAS inventory path is not a physical path".into());
        }
        let mut prefix = PathBuf::new();
        let mut components = path.components().peekable();
        let mut last = None;
        while let Some(component) = components.next() {
            prefix.push(component.as_os_str());
            let metadata = match std::fs::symlink_metadata(&prefix) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(format!("CAS inventory metadata: {error}")),
            };
            if metadata.file_type().is_symlink() {
                return Err(format!(
                    "CAS inventory refuses symlink: {}",
                    prefix.display()
                ));
            }
            if components.peek().is_some() && !metadata.is_dir() {
                return Err(format!(
                    "CAS inventory parent is not a directory: {}",
                    prefix.display()
                ));
            }
            last = Some(metadata);
        }
        Ok(last)
    }
}

fn same_directory(before: &std::fs::Metadata, after: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        after.is_dir()
            && (
                before.dev(),
                before.ino(),
                before.mtime(),
                before.mtime_nsec(),
                before.ctime(),
                before.ctime_nsec(),
            ) == (
                after.dev(),
                after.ino(),
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec(),
            )
    }
    #[cfg(not(unix))]
    {
        // Offline maintenance already requires Unix file identity. Never
        // substitute timestamps alone for the directory identity proof.
        let _ = (before, after);
        false
    }
}

impl FilesystemReality for OsFilesystem {
    fn exists(&self, store_path: &str) -> bool {
        !self.missing.contains(&self.normalize_path(store_path))
    }

    fn all_paths(&self) -> Vec<String> {
        self.present.iter().cloned().collect()
    }

    fn normalize_path(&self, store_path: &str) -> String {
        self.aliases
            .get(store_path)
            .cloned()
            .unwrap_or_else(|| store_path.to_owned())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::metadata_store::{
        AuthorityRow, RabsMetadataStore, RusqliteEngine, SqlMetadataStore, StoreError,
    };
    use crate::publication::authority_digest;
    use crate::startup_reconciliation::Drift;
    use rabs_protocol::authority::{ClusterId, CoordinatorAuthority, CoordinatorIncarnationId};
    use std::os::unix::fs::symlink;

    fn store_at(root: &Path) -> SqlMetadataStore<RusqliteEngine> {
        SqlMetadataStore::open(RusqliteEngine::open(&root.join("meta.sqlite")).unwrap()).unwrap()
    }

    /// A tempdir follows the umask, and an exclusive mount refuses a
    /// group-writable CAS root (umask 002 on the non-root workers), so give
    /// the fixture root the private mode a real CAS root has.
    fn private_root(directory: &tempfile::TempDir) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let root = directory.path().canonicalize().unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        root
    }

    fn record_worker(store: &mut SqlMetadataStore<RusqliteEngine>) {
        let authority = CoordinatorAuthority {
            cluster_id: ClusterId("local".into()),
            credential_generation: 1,
            term: 1,
            incarnation_id: CoordinatorIncarnationId(81),
        };
        store
            .acquire_authority(&AuthorityRow {
                digest: authority_digest(&authority),
                cluster_id: "local".into(),
                incarnation: 81,
                term: 1,
                acquired_seq: 1,
            })
            .unwrap();
        store.record_worker_session("worker-a", 41, 10).unwrap();
    }

    fn row(path: impl Into<String>, encoding: &str) -> ReconciliationRow {
        ReconciliationRow {
            object_key: "object-key".into(),
            store_path: path.into(),
            verified_seq: Some(1),
            encoding: encoding.into(),
            quarantined: false,
        }
    }

    #[test]
    fn cas_inventory_normalizes_relative_and_packed_locations_without_metadata_orphans() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("blobs")).unwrap();
        let raw = root.join("blobs/raw");
        let pack = root.join("blobs/pack");
        std::fs::write(&raw, b"raw bytes").unwrap();
        std::fs::write(&pack, b"packed bytes").unwrap();
        std::fs::write(root.join("meta.sqlite"), b"index is not a payload").unwrap();
        std::fs::write(root.join(".mount.lock"), b"lock is not a payload").unwrap();
        std::fs::write(root.join("operator-note"), b"operator evidence").unwrap();
        let rows = [
            row(raw.to_str().unwrap(), "raw-v1"),
            row("blobs/raw", "raw-v1"),
            row("blobs/pack#42", crate::pack::PACK_PROFILE_V1),
            row("blobs/missing", "raw-v1"),
        ];
        let inventory = OsFilesystem::for_cas_root(&root, &rows).unwrap();
        assert_eq!(
            inventory.all_paths(),
            vec![
                pack.to_str().unwrap().to_owned(),
                raw.to_str().unwrap().to_owned()
            ]
        );
        assert_eq!(inventory.normalize_path("blobs/raw"), raw.to_str().unwrap());
        assert_eq!(
            inventory.normalize_path("blobs/pack"),
            pack.to_str().unwrap()
        );
        assert!(inventory.exists("blobs/raw"));
        assert!(!inventory.exists("blobs/missing"));
        assert!(inventory.exists("never-inspected"));
        assert_eq!(
            std::fs::read(root.join("meta.sqlite")).unwrap(),
            b"index is not a payload"
        );
    }

    #[test]
    fn cas_inventory_requires_complete_deep_traversal_and_bounded_path_storage() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let mut nested = root.join("blobs");
        for _ in 0..12 {
            nested.push("level");
        }
        std::fs::create_dir_all(&nested).unwrap();
        let payload = nested.join("actual-payload");
        std::fs::write(&payload, b"beyond the former depth-eight cutoff").unwrap();
        let complete = OsFilesystem::for_cas_root(&root, &[]).unwrap();
        assert_eq!(
            complete.all_paths(),
            vec![payload.to_str().unwrap().to_owned()]
        );
        let entries =
            OsFilesystem::for_cas_root_with_limits(&root, &[], 12, 64 * 1024).unwrap_err();
        assert!(entries.contains("entry limit"), "{entries}");
        let bytes = OsFilesystem::for_cas_root_with_limits(&root, &[], 100, 1).unwrap_err();
        assert!(bytes.contains("path-byte limit"), "{bytes}");
        assert_eq!(
            std::fs::read(payload).unwrap(),
            b"beyond the former depth-eight cutoff"
        );
    }

    #[test]
    fn cas_inventory_rejects_escaping_metadata_malformed_pack_and_uncertain_paths() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("blobs")).unwrap();
        std::fs::write(root.join("blobs/not-a-directory"), b"preserved").unwrap();
        std::fs::write(root.join("meta.sqlite"), b"index").unwrap();
        for candidate in [
            row("../outside", "raw-v1"),
            row("/outside-the-mounted-cas", "raw-v1"),
            row("meta.sqlite", "raw-v1"),
            row("blobs/pack-without-offset", crate::pack::PACK_PROFILE_V1),
            row("blobs/not-a-directory/child", "raw-v1"),
        ] {
            let error =
                OsFilesystem::for_cas_root(&root, std::slice::from_ref(&candidate)).unwrap_err();
            assert!(error.contains("CAS inventory"), "{candidate:?}: {error}");
        }
        let outside = tempfile::tempdir().unwrap();
        let evidence = outside.path().join("evidence");
        std::fs::write(&evidence, b"outside preserved").unwrap();
        symlink(outside.path(), root.join("blobs/external-link")).unwrap();
        let error = OsFilesystem::for_cas_root(&root, &[]).unwrap_err();
        assert!(error.contains("symlink"), "{error}");
        assert_eq!(std::fs::read(evidence).unwrap(), b"outside preserved");
    }

    #[test]
    fn cas_inventory_distinguishes_missing_payload_directory_from_obstructed_parent() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let rows = [row("blobs/gone", "raw-v1")];
        let missing = OsFilesystem::for_cas_root(&root, &rows).unwrap();
        assert!(!missing.exists("blobs/gone"));
        assert!(missing.all_paths().is_empty());
        assert!(
            !root.join("blobs").exists(),
            "capture must not recreate payloads"
        );

        std::fs::write(root.join("blobs"), b"unexpected file remains evidence").unwrap();
        assert!(OsFilesystem::for_cas_root(&root, &rows).is_err());
        assert_eq!(
            std::fs::read(root.join("blobs")).unwrap(),
            b"unexpected file remains evidence"
        );
    }

    #[test]
    fn cas_inventory_real_reconciliation_keeps_pack_and_legacy_locations() {
        use crate::blob_store::{BlobStoreLayout, DurabilityPolicy, put_packed_members};
        use crate::digest_set::{DigestRequest, digest_set};
        use crate::metadata_store::digest_key;

        let directory = tempfile::tempdir().unwrap();
        let root = private_root(&directory);
        let layout = BlobStoreLayout::open(&root.join("blobs")).unwrap();
        let mut store = store_at(&root);
        record_worker(&mut store);
        let bytes = b"the packed member remains readable";
        let object = digest_set(bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        let packed = put_packed_members(
            &layout,
            &mut store,
            &[(object.clone(), bytes.as_slice())],
            DurabilityPolicy::FULL,
        )
        .unwrap();
        let pack_before = std::fs::read(&packed.pack_path).unwrap();
        let raw = root.join("blobs/legacy-raw");
        std::fs::write(&raw, bytes).unwrap();
        store
            .add_location(&object, "blobs/legacy-raw", Some(1), "raw-v1", true)
            .unwrap();
        let pack_locator = store
            .reconciliation_scan()
            .unwrap()
            .into_iter()
            .find(|row| {
                row.object_key == digest_key(&object)
                    && row.encoding == crate::pack::PACK_PROFILE_V1
            })
            .unwrap()
            .store_path;
        let relative_pack = Path::new(&pack_locator)
            .strip_prefix(&root)
            .unwrap()
            .to_str()
            .unwrap();
        store
            .add_location(
                &object,
                relative_pack,
                Some(1),
                crate::pack::PACK_PROFILE_V1,
                true,
            )
            .unwrap();
        let before = store.reconciliation_scan().unwrap();
        let orphan = root.join("blobs/unregistered-payload");
        std::fs::write(&orphan, b"report without deletion").unwrap();
        std::fs::write(root.join("operator-receipt"), b"not a payload").unwrap();
        drop(store);

        let report = SqlMetadataStore::with_offline_maintenance(
            &root,
            "local",
            "inventory-test",
            "worker reconcile",
            false,
            |store| -> Result<_, StoreError> {
                let rows = store.reconciliation_scan()?;
                let inventory =
                    OsFilesystem::for_cas_root(&root, &rows).map_err(StoreError::Backend)?;
                crate::worker_reconcile::reconcile_worker(store, &inventory, "worker-a", 100, 10)
            },
        )
        .unwrap();
        assert_eq!(report.sessions_ended, 1);
        assert!(report.repaired.is_empty());
        assert_eq!(
            report.reported_orphans,
            vec![orphan.to_str().unwrap().to_owned()]
        );
        let mut reopened = store_at(&root);
        assert_eq!(reopened.reconciliation_scan().unwrap(), before);
        assert_eq!(std::fs::read(&packed.pack_path).unwrap(), pack_before);
        assert_eq!(std::fs::read(raw).unwrap(), bytes);
        assert_eq!(std::fs::read(orphan).unwrap(), b"report without deletion");
        assert_eq!(
            std::fs::read(root.join("operator-receipt")).unwrap(),
            b"not a payload"
        );
    }

    #[test]
    fn cas_inventory_failure_precedes_session_and_location_changes() {
        use crate::digest_set::{DigestRequest, digest_set};
        use crate::metadata_store::digest_key;

        for fault in [
            "symlink",
            "invalid-parent",
            "malformed-pack",
            "entry-budget",
        ] {
            let directory = tempfile::tempdir().unwrap();
            let root = private_root(&directory);
            std::fs::create_dir(root.join("blobs")).unwrap();
            let mut store = store_at(&root);
            record_worker(&mut store);
            let object = digest_set(b"missing copy", DigestRequest::default(), None)
                .unwrap()
                .atp_content_id;
            store
                .record_object_location(&object, 12, "blobs/missing", Some(1), "raw-v1", true)
                .unwrap();
            store
                .add_gc_tombstone(&digest_key(&object), "blobs/missing", 1, 2)
                .unwrap();
            let obstruction = root.join("blobs/obstruction");
            match fault {
                "symlink" => symlink(root.join("blobs"), &obstruction).unwrap(),
                "invalid-parent" => {
                    std::fs::write(&obstruction, b"not a directory").unwrap();
                    store
                        .add_location(&object, "blobs/obstruction/child", Some(1), "raw-v1", true)
                        .unwrap();
                }
                "malformed-pack" => {
                    store
                        .add_location(
                            &object,
                            "blobs/pack-without-offset",
                            Some(1),
                            crate::pack::PACK_PROFILE_V1,
                            true,
                        )
                        .unwrap();
                }
                "entry-budget" => {
                    std::fs::write(&obstruction, b"preserved first entry").unwrap();
                    std::fs::write(root.join("blobs/second"), b"preserved second entry").unwrap();
                }
                _ => unreachable!(),
            }
            let before = store.differential_snapshot().unwrap();
            drop(store);
            let failed = SqlMetadataStore::with_offline_maintenance(
                &root,
                "local",
                "inventory-test",
                "worker reconcile",
                false,
                |store| -> Result<_, StoreError> {
                    let rows = store.reconciliation_scan()?;
                    let inventory = if fault == "entry-budget" {
                        OsFilesystem::for_cas_root_with_limits(&root, &rows, 1, 64 * 1024)
                    } else {
                        OsFilesystem::for_cas_root(&root, &rows)
                    }
                    .map_err(StoreError::Backend)?;
                    crate::worker_reconcile::reconcile_worker(
                        store, &inventory, "worker-a", 100, 10,
                    )
                },
            );
            assert!(failed.is_err(), "{fault}");
            let mut reopened = store_at(&root);
            assert_eq!(reopened.differential_snapshot().unwrap(), before, "{fault}");
            if fault == "symlink" {
                drop(reopened);
                // Preserve the exact obstruction outside the payload namespace;
                // the subsequent complete pass may repair genuine absence.
                std::fs::rename(&obstruction, root.join("retained-obstruction")).unwrap();
                let recovered = SqlMetadataStore::with_offline_maintenance(
                    &root,
                    "local",
                    "inventory-test",
                    "worker reconcile",
                    false,
                    |store| -> Result<_, StoreError> {
                        let rows = store.reconciliation_scan()?;
                        let inventory = OsFilesystem::for_cas_root(&root, &rows)
                            .map_err(StoreError::Backend)?;
                        crate::worker_reconcile::reconcile_worker(
                            store, &inventory, "worker-a", 100, 10,
                        )
                    },
                )
                .unwrap();
                assert_eq!(recovered.sessions_ended, 1);
                assert_eq!(recovered.repaired.len(), 2);
                assert!(recovered.repaired.iter().any(|drift| matches!(drift, Drift::MissingLocationRepaired { store_path, .. } if store_path == "blobs/missing")));
                assert!(recovered.reported_orphans.is_empty());
                let mut reopened = store_at(&root);
                assert!(reopened.reconciliation_scan().unwrap().is_empty());
                assert!(reopened.due_gc_tombstones(u64::MAX).unwrap().is_empty());
                assert!(
                    std::fs::symlink_metadata(root.join("retained-obstruction"))
                        .unwrap()
                        .file_type()
                        .is_symlink()
                );
            }
        }
    }
}
