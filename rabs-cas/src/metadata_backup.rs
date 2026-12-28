//! Consistent, bounded and verifiable backups of the metadata index
//! (bead 4pidu.59).
//!
//! The index is the only record of which results are published, trusted,
//! pinned or quarantined. The blob store cannot rebuild any of that.
//!
//! A backup copies the index page by page from one read-only SQLite snapshot.
//! The daemon that owns the index keeps writing meanwhile, and commits that
//! are still only in the write-ahead log are part of the snapshot. The copy is
//! checked before it becomes a generation, so a failed, damaged or cancelled
//! run leaves the earlier generations as they were.
//!
//! The recorded SHA-256 finds damage. It does not stop somebody who can write
//! to the backup directory from replacing a copy together with its manifest;
//! compare the digest with the one the daemon or the command reported for that.
//!
//! Restoring is not part of this module. An older index brings back older
//! authority terms and generation ids, which needs its own checks.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::backup::{Backup, StepResult};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, InterruptHandle, OpenFlags};
use sha2::{Digest as _, Sha256};

use crate::action_inspection::{immutable_connection, inspection_connection};
use crate::metadata_store::{
    RabsMetadataStore, RusqliteEngine, SCHEMA_VERSION, SqlMetadataStore, SqlValue, StoreError,
    digest_key,
};
use crate::startup_reconciliation::{LockedFile, authoritative_incompleteness};

/// First line of every manifest.
pub const BACKUP_SCHEMA: &str = "rch.rabs-metadata-backup.v1";
/// The copied index inside a generation directory.
pub const BACKUP_DATABASE: &str = "meta.sqlite";
/// The recorded facts inside a generation directory.
pub const BACKUP_MANIFEST: &str = "manifest.txt";

/// The daemon and the offline tools keep their index in this engine only.
const BACKEND: &str = "rusqlite";
const GENERATION_PREFIX: &str = "generation-";
const UNFINISHED_PREFIX: &str = ".unfinished-";
const FAILURE_RECORD: &str = "last-failure.txt";
const GENERATION_DIGITS: usize = 20;
/// For a manifest and for the failure record.
const MAX_RECORD_BYTES: u64 = 64 * 1024;
/// One step is about 1 MiB, so a shutdown does not wait for the whole copy. It
/// does wait for the disk after the last step: a sync cannot be cancelled.
const PAGES_PER_STEP: i32 = 256;
/// Start a copy only if this much of the backup disk stays free after it.
const FREE_SPACE_FLOOR: u64 = 256 * 1024 * 1024;

/// Asked between steps; `true` ends the run without a new generation.
pub type Cancelled<'a> = &'a (dyn Fn() -> bool + Sync);

/// How much a backup directory may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupLimits {
    /// Readable generations to keep, including the new one.
    pub keep: usize,
    /// Upper bound for all of them together. It wins over `keep`, and only the
    /// new generation is safe from it. While a new copy is being written, the
    /// directory holds one more.
    pub max_total_bytes: u64,
}

/// What the copied index says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexFacts {
    pub schema_version: u32,
    /// Name of the cluster, which can be empty.
    pub cluster_id: String,
    /// Highest authority term the index has seen, released ones included.
    pub authority_term: u64,
    /// Digest key of the authority with that term. Empty until a coordinator
    /// has taken authority over the store.
    pub authority: String,
    /// Generation ids at or below this mark are never issued again.
    pub generation_high_water: u128,
    /// Entries in the append-only decision history.
    pub history_position: u64,
    /// SHA-256 over those entries and all publications, in the order they were
    /// made. A later state of the same index starts with the same history.
    pub history_sha256: String,
    pub publications: u64,
    pub objects: u64,
    pub live_pins: u64,
    pub quarantines: u64,
}

/// One finished generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupManifest {
    pub generation: u64,
    /// When the snapshot was taken.
    pub created_unix_ms: u64,
    /// The CAS root the index came from.
    pub source_root: String,
    pub facts: IndexFacts,
    pub database_bytes: u64,
    pub database_sha256: String,
}

/// Facts saved separately by the operator when creating a backup.
pub struct RecoveryExpectation<'a> {
    pub generation: u64,
    pub source_root: &'a str,
    pub cluster_id: &'a str,
    pub database_sha256: &'a str,
}

/// Separate offline copy of the CAS payload tree. Compression belongs to
/// the client. The store always recomputes logical identity after decoding.
pub struct RecoveryReplica<'a> {
    pub root: &'a Path,
    /// Decode exactly one complete deflate stream of the given logical size.
    pub decode_deflate: fn(&[u8], usize) -> Option<Vec<u8>>,
}

/// Evidence for offline inspection only. No writer has been fenced.
#[derive(Debug, PartialEq, Eq)]
pub struct RecoveryInspection {
    pub manifest: BackupManifest,
    pub generations_checked: usize,
    pub peer_fences: usize,
    pub operator_resets: usize,
    /// None means the operator supplied no replica.
    pub replica: Option<ReplicaInspection>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ReplicaInspection {
    /// Distinct objects reachable from unreleased pins in the newest image.
    pub pinned_objects_verified: usize,
    /// These observations were verified by digest alone. No index was repaired.
    pub publications_without_transcript_index: usize,
}

/// A generation directory as found on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupEntry {
    pub generation: u64,
    /// The manifest, or why this generation cannot be used. Listing compares
    /// the file size only; [`verify_backup`] reads the whole copy.
    pub manifest: Result<BackupManifest, String>,
}

/// Outcome of [`create_backup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupReport {
    pub manifest: BackupManifest,
    /// Readable generations now in the directory.
    pub kept: usize,
    /// Older generations removed to stay within the limits.
    pub retired: usize,
    /// Generations whose files are missing, cut or altered in size. They are
    /// neither counted nor removed.
    pub unusable: usize,
    /// The new backup is good, but these leftovers could not be removed.
    pub problems: Vec<String>,
}

/// A failed attempt, as [`last_failure`] finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupFailure {
    pub failed_unix_ms: u64,
    /// [`BackupError::code`] of the attempt.
    pub code: String,
    pub reason: String,
}

impl BackupFailure {
    fn encode(&self) -> String {
        // One line per field, whatever a path or SQLite put into the reason.
        let reason: String = self
            .reason
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        format!("{}\n{}\n{reason}\n", self.failed_unix_ms, self.code)
    }

    fn decode(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        let failure = Self {
            failed_unix_ms: lines.next()?.parse().ok()?,
            code: lines.next()?.to_owned(),
            reason: lines.next()?.to_owned(),
        };
        (failure.encode() == text).then_some(failure)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupError {
    Cancelled,
    /// The live index cannot be read as one consistent snapshot.
    Source(String),
    /// The directory cannot hold backups, or another run is using it.
    Destination(String),
    /// The directory holds backups of another store.
    ForeignDestination {
        recorded: String,
    },
    /// The index is not a later state of the newest backup. A fresh or older
    /// index in the same place must not push the good backups out.
    NotASuccessor {
        generation: u64,
        reason: &'static str,
    },
    /// The backup is intact, but this version reads another schema.
    OtherSchema {
        found: u32,
    },
    TooLarge {
        needed: u64,
        limit: u64,
    },
    NoSpace {
        needed: u64,
        available: u64,
    },
    /// The copy failed its checks.
    Unsound(String),
    /// Only static reasons may reach the operator from an untrusted image.
    RecoveryRefused(&'static str),
    UnknownGeneration(Option<u64>),
    Io(String),
}

impl BackupError {
    /// Stable code for events and machine output.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::Source(_) => "source-unavailable",
            Self::Destination(_) => "destination-unusable",
            Self::ForeignDestination { .. } => "foreign-destination",
            Self::NotASuccessor { .. } => "not-a-successor",
            Self::OtherSchema { .. } => "other-schema",
            Self::TooLarge { .. } => "too-large",
            Self::NoSpace { .. } => "no-space",
            Self::Unsound(_) => "unsound",
            Self::RecoveryRefused(_) => "recovery-refused",
            Self::UnknownGeneration(_) => "unknown-generation",
            Self::Io(_) => "io",
        }
    }
}

impl fmt::Display for BackupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("the backup was cancelled"),
            Self::Source(detail) => write!(f, "cannot read the metadata index: {detail}"),
            Self::Destination(detail) => write!(f, "cannot use the backup directory: {detail}"),
            Self::ForeignDestination { recorded } => write!(
                f,
                "the backup directory belongs to another store ({recorded}); use a separate directory for each store"
            ),
            Self::NotASuccessor { generation, reason } => write!(
                f,
                "the metadata index does not continue backup generation {generation}: {reason}. If the store was replaced on purpose, back it up to a new directory"
            ),
            Self::OtherSchema { found } => write!(
                f,
                "the file matches its manifest, but it has schema {found} and this version reads schema {SCHEMA_VERSION}"
            ),
            Self::TooLarge { needed, limit } => write!(
                f,
                "the metadata index needs {needed} bytes, more than the limit of {limit} bytes for all backups"
            ),
            Self::NoSpace { needed, available } => write!(
                f,
                "the backup needs {needed} bytes free, {available} are available"
            ),
            Self::Unsound(detail) => write!(f, "the copy failed its checks: {detail}"),
            Self::RecoveryRefused(reason) => {
                write!(f, "backup inspection refused because {reason}")
            }
            Self::UnknownGeneration(Some(generation)) => {
                write!(f, "no backup generation {generation} in this directory")
            }
            Self::UnknownGeneration(None) => f.write_str("no readable backup in this directory"),
            Self::Io(detail) => f.write_str(detail),
        }
    }
}

impl std::error::Error for BackupError {}

fn io(action: &str, path: &Path) -> impl FnOnce(std::io::Error) -> BackupError {
    let place = path.display().to_string();
    let action = action.to_owned();
    move |error| BackupError::Io(format!("{action} {place}: {error}"))
}

fn unsound(error: impl fmt::Display) -> BackupError {
    BackupError::Unsound(error.to_string())
}

fn unusable(directory: &Path, detail: impl fmt::Display) -> BackupError {
    BackupError::Destination(format!("{}: {detail}", directory.display()))
}

/// The CAS root, if this process runs as its owner. The daemon could neither
/// read nor retire what another user, such as root, leaves in its directory.
fn owned_root(cas_root: &Path) -> Result<PathBuf, BackupError> {
    let source =
        |error: std::io::Error| BackupError::Source(format!("{}: {error}", cas_root.display()));
    let root = cas_root.canonicalize().map_err(source)?;
    let owner = root.metadata().map_err(source)?.uid();
    check_user(owner, rustix::process::geteuid().as_raw())?;
    Ok(root)
}

fn check_user(owner: u32, user: u32) -> Result<(), BackupError> {
    if owner == user {
        return Ok(());
    }
    Err(BackupError::Source(format!(
        "the CAS root belongs to user {owner}, but this runs as user {user}; run it as the owner"
    )))
}

/// Make a private backup directory unless there already is one.
///
/// [`create_backup`] never does that by itself. While the backup disk is not
/// mounted, a directory below its mount point would fill the system disk.
///
/// # Errors
/// The place is unsuitable. Nothing was created.
pub fn create_backup_directory(cas_root: &Path, directory: &Path) -> Result<(), BackupError> {
    let root = owned_root(cas_root)?;
    let parent = directory
        .parent()
        .filter(|_| directory.is_absolute() && directory.file_name().is_some())
        .ok_or_else(|| unusable(directory, "expected an absolute path"))?
        .canonicalize()
        .map_err(|error| unusable(directory, format!("its parent directory: {error}")))?;
    if parent.starts_with(&root) {
        return Err(unusable(
            directory,
            "it lies inside the CAS root it should protect",
        ));
    }
    match fs::DirBuilder::new().mode(0o700).create(directory) {
        Ok(()) => sync_directory(&parent),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(unusable(directory, error)),
    }
}

/// Copy the index of `cas_root` into a new generation below the existing
/// `directory`, then remove the oldest generations beyond `limits`.
///
/// # Errors
/// Every error leaves the earlier generations untouched.
pub fn create_backup(
    cas_root: &Path,
    directory: &Path,
    limits: BackupLimits,
    cancelled: Cancelled<'_>,
) -> Result<BackupReport, BackupError> {
    if limits.keep == 0 {
        return Err(BackupError::Destination(
            "at least one generation must be kept".into(),
        ));
    }
    let root = owned_root(cas_root)?;
    let source_root = plain_text(root.to_str(), "CAS root")?;
    let place = BackupDirectory::claim(directory, &root)?;
    let outcome = add_generation(&place, &root, source_root, limits, cancelled);
    match &outcome {
        // The directory of another store keeps that store's record.
        Ok(_) | Err(BackupError::Cancelled | BackupError::ForeignDestination { .. }) => {}
        // The caller gets the error in any case. A full disk can refuse this.
        Err(error) => drop(place.record_failure(error)),
    }
    outcome
}

fn add_generation(
    place: &BackupDirectory,
    root: &Path,
    source_root: String,
    limits: BackupLimits,
    cancelled: Cancelled<'_>,
) -> Result<BackupReport, BackupError> {
    let entries = read_entries(&place.path)?;
    let readable = || {
        entries
            .iter()
            .filter_map(|entry| entry.manifest.as_ref().ok())
    };
    if let Some(other) = readable().find(|manifest| manifest.source_root != source_root) {
        return Err(BackupError::ForeignDestination {
            recorded: other.source_root.clone(),
        });
    }
    let mut kept: Vec<&BackupManifest> = readable().collect();
    let mut total: u128 = kept.iter().map(|m| u128::from(m.database_bytes)).sum();
    let over_limit = |count: usize, bytes: u128| {
        count > limits.keep || bytes > u128::from(limits.max_total_bytes)
    };
    let mut problems = place.clear_unfinished()?;
    let generation = entries
        .last()
        .map_or(0, |entry| entry.generation)
        .checked_add(1)
        .ok_or_else(|| BackupError::Destination("generation numbers are exhausted".into()))?;

    // The time keeps this apart from a leftover that could not be cleared.
    let staging = place.path.join(format!(
        "{UNFINISHED_PREFIX}{generation:0GENERATION_DIGITS$}-{}",
        unix_ms()?
    ));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .map_err(io("create", &staging))?;
    let built = build_generation(root, &staging, generation, source_root, limits, cancelled)
        .and_then(|manifest| {
            // The first cancellation callback must observe the live snapshot
            // already fixed. Check retained ledgers after copying, still under
            // the directory lock and before publishing or retiring anything.
            let mut fences = RecoveryFences::default();
            for prior in &kept {
                let folder = generation_path(&place.path, prior.generation);
                check_no_journal(&folder)
                    .and_then(|()| fences.advance(&folder.join(BACKUP_DATABASE), cancelled))
                    .map_err(|error| match error {
                        BackupError::RecoveryRefused(reason) => BackupError::Unsound(format!(
                            "retained generation {}: {reason}",
                            prior.generation
                        )),
                        _ => error,
                    })?;
            }
            let copy = staging.join(BACKUP_DATABASE);
            let previous = kept.last().copied();
            if let Some(newest) = previous {
                check_successor(&place.path, &copy, &manifest.facts, newest, cancelled)?;
            }
            fences
                .advance(&copy, cancelled)
                .map_err(|error| match (error, previous) {
                    (BackupError::RecoveryRefused(reason), Some(prior)) => {
                        BackupError::NotASuccessor {
                            generation: prior.generation,
                            reason,
                        }
                    }
                    (BackupError::RecoveryRefused(reason), None) => {
                        BackupError::Unsound(reason.into())
                    }
                    (error, _) => error,
                })?;
            total += u128::from(manifest.database_bytes);
            if over_limit(kept.len() + 1, total) {
                // Before retiring any predecessor, prove that the retained
                // publication history is continuous too. Avoid rereading
                // these long prefixes on ordinary append-only backups.
                for pair in kept.windows(2) {
                    let later = generation_path(&place.path, pair[1].generation);
                    check_successor(
                        &place.path,
                        &later.join(BACKUP_DATABASE),
                        &pair[1].facts,
                        pair[0],
                        cancelled,
                    )
                    .map_err(|error| match error {
                        BackupError::Cancelled => error,
                        _ => BackupError::Unsound("retained index history diverges".into()),
                    })?;
                }
            }
            let published = generation_path(&place.path, generation);
            fs::rename(&staging, &published).map_err(io("publish", &published))?;
            Ok(manifest)
        });
    let manifest = match built {
        Ok(manifest) => manifest,
        Err(error) => {
            // The next run clears whatever this cannot remove.
            let _ = remove_generation(&staging);
            return Err(error);
        }
    };
    sync_directory(&place.path)?;

    kept.push(&manifest);
    let mut retired = 0;
    let mut oldest = 0;
    while oldest + 1 < kept.len() && over_limit(kept.len(), total) {
        if place.retire(kept[oldest].generation, &mut problems) {
            total -= u128::from(kept.remove(oldest).database_bytes);
            retired += 1;
        } else {
            // It still counts, so the next one goes in its place.
            oldest += 1;
        }
    }
    // A linked generation never counts as a readable copy. Once it is
    // older than the retention window, move just the link out of the
    // generation namespace. Its target must never be opened or pruned.
    let bounded = retired > 0 || kept.len() >= limits.keep;
    let mut unusable = 0;
    for entry in entries.iter().filter(|entry| entry.manifest.is_err()) {
        if bounded
            && entry.generation < kept[0].generation
            && generation_path(&place.path, entry.generation).is_symlink()
            && place.retire(entry.generation, &mut problems)
        {
            retired += 1;
        } else {
            unusable += 1;
        }
    }
    Ok(BackupReport {
        kept: kept.len(),
        retired,
        unusable,
        problems,
        manifest,
    })
}

/// List the generations in a backup directory, oldest first. Changes nothing.
///
/// # Errors
/// The directory cannot be read.
pub fn list_backups(directory: &Path) -> Result<Vec<BackupEntry>, BackupError> {
    read_entries(directory)
}

/// The last failed attempt, if no readable backup is newer than it. An attempt
/// that could not use the directory at all left no record there. A record that
/// cannot be read still says that, and when, an attempt failed.
///
/// # Errors
/// The directory cannot be read.
pub fn last_failure(directory: &Path) -> Result<Option<BackupFailure>, BackupError> {
    let path = directory.join(FAILURE_RECORD);
    let metadata = match path.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io("inspect", &path)(error)),
    };
    let text = if metadata.is_file() && metadata.len() <= MAX_RECORD_BYTES {
        fs::read_to_string(&path).ok()
    } else {
        None
    };
    let failure = text
        .and_then(|text| BackupFailure::decode(&text))
        .unwrap_or_else(|| BackupFailure {
            failed_unix_ms: u64::try_from(metadata.mtime()).map_or(0, |s| s.saturating_mul(1000)),
            code: "unreadable-record".into(),
            reason: format!("{} is damaged", path.display()),
        });
    let newest = read_entries(directory)?
        .into_iter()
        .rev()
        .find_map(|entry| entry.manifest.ok());
    Ok(newest
        .is_none_or(|newest| newest.created_unix_ms <= failure.failed_unix_ms)
        .then_some(failure))
}

/// Read a whole generation again (the newest readable one by default) and
/// compare it with its manifest. Needs neither the store nor its daemon.
///
/// # Errors
/// [`BackupError::Unsound`] if the copy is damaged, incomplete or belongs to
/// another manifest.
pub fn verify_backup(
    directory: &Path,
    generation: Option<u64>,
    cancelled: Cancelled<'_>,
) -> Result<BackupManifest, BackupError> {
    let _held = lock_for_inspection(directory)?;
    let entries = read_entries(directory)?;
    let manifest = match generation {
        Some(wanted) => entries
            .into_iter()
            .find(|entry| entry.generation == wanted)
            .ok_or(BackupError::UnknownGeneration(Some(wanted)))?
            .manifest
            .map_err(BackupError::Unsound)?,
        None => entries
            .into_iter()
            .rev()
            .find_map(|entry| entry.manifest.ok())
            .ok_or(BackupError::UnknownGeneration(None))?,
    };
    verify_manifest(directory, &manifest, cancelled)?;
    Ok(manifest)
}

fn lock_for_inspection(directory: &Path) -> Result<LockedFile, BackupError> {
    let held = File::open(directory).map_err(io("open", directory))?;
    held.try_lock_shared()
        .map_err(|error| unusable(directory, format!("a backup run is using it: {error}")))?;
    Ok(LockedFile(held))
}

fn verify_manifest(
    directory: &Path,
    manifest: &BackupManifest,
    cancelled: Cancelled<'_>,
) -> Result<(), BackupError> {
    let database = generation_path(directory, manifest.generation).join(BACKUP_DATABASE);
    let (bytes, sha256) = digest_file(&database, cancelled)?;
    if (bytes, &sha256) != (manifest.database_bytes, &manifest.database_sha256) {
        return Err(BackupError::Unsound(format!(
            "generation {} has {bytes} bytes with SHA-256 {sha256}, its manifest says {} bytes with {}",
            manifest.generation, manifest.database_bytes, manifest.database_sha256
        )));
    }
    if manifest.facts.schema_version != SCHEMA_VERSION {
        return Err(BackupError::OtherSchema {
            found: manifest.facts.schema_version,
        });
    }
    if examine(&database, cancelled)? != manifest.facts {
        return Err(BackupError::Unsound(format!(
            "generation {} does not contain what its manifest says",
            manifest.generation
        )));
    }
    Ok(())
}

/// Inspect the newest retained generation against an independent receipt.
/// Check each retained predecessor under the same directory lock, including
/// damaged entries that ordinary verification can skip. This never opens
/// the original CAS, takes authority, or marks an image eligible to serve.
///
/// # Errors
/// Refuses missing, ambiguous or inconsistent evidence. A successful check
/// cannot prove what happened after the operator captured the receipt.
pub fn inspect_recovery(
    directory: &Path,
    expected: RecoveryExpectation<'_>,
    replica: Option<RecoveryReplica<'_>>,
    cancelled: Cancelled<'_>,
) -> Result<RecoveryInspection, BackupError> {
    use BackupError::RecoveryRefused;

    let _held = lock_for_inspection(directory)?;
    let entries = read_entries(directory)?;
    let generations_checked = entries.len();
    let newest = entries
        .last()
        .ok_or(RecoveryRefused("no backup is present"))?;
    if expected.generation == 0 || newest.generation != expected.generation {
        return Err(RecoveryRefused(
            "the receipt does not name the newest generation",
        ));
    }
    let candidate = newest
        .manifest
        .as_ref()
        .map_err(|_| RecoveryRefused("the newest generation is damaged"))?;
    if candidate.database_sha256 != expected.database_sha256 {
        return Err(RecoveryRefused(
            "the database digest differs from the receipt",
        ));
    }
    if candidate.facts.authority.is_empty() || candidate.facts.authority_term == 0 {
        return Err(RecoveryRefused(
            "the index has no coordinator authority history",
        ));
    }
    let mut previous = None;
    let mut fences = RecoveryFences::default();
    for entry in entries {
        if cancelled() {
            return Err(BackupError::Cancelled);
        }
        let manifest = entry
            .manifest
            .map_err(|_| RecoveryRefused("a retained generation is damaged"))?;
        if !Path::new(expected.source_root).is_absolute()
            || manifest.source_root != expected.source_root
        {
            return Err(RecoveryRefused("the source root differs from the receipt"));
        }
        if !manifest.facts.authority.is_empty() && manifest.facts.cluster_id != expected.cluster_id
        {
            return Err(RecoveryRefused("the cluster differs from the receipt"));
        }
        let folder = generation_path(directory, manifest.generation);
        check_no_journal(&folder)?;
        verify_manifest(directory, &manifest, cancelled).map_err(|error| match error {
            BackupError::Cancelled | BackupError::OtherSchema { .. } => error,
            _ => RecoveryRefused("a retained index failed verification"),
        })?;
        let database = folder.join(BACKUP_DATABASE);
        if let Some(earlier) = &previous {
            check_successor(directory, &database, &manifest.facts, earlier, cancelled).map_err(
                |error| match error {
                    BackupError::Cancelled => error,
                    _ => RecoveryRefused("the retained index history diverges"),
                },
            )?;
        }
        fences.advance(&database, cancelled)?;
        previous = Some(manifest);
    }
    let manifest = previous.ok_or(RecoveryRefused("no backup is present"))?;
    let replica = replica
        .map(|copy| copy.verify(directory, &manifest, cancelled))
        .transpose()?;
    Ok(RecoveryInspection {
        manifest,
        generations_checked,
        peer_fences: fences.peers.len(),
        operator_resets: fences.resets.len(),
        replica,
    })
}

impl RecoveryReplica<'_> {
    fn verify(
        &self,
        directory: &Path,
        manifest: &BackupManifest,
        cancelled: Cancelled<'_>,
    ) -> Result<ReplicaInspection, BackupError> {
        use BackupError::RecoveryRefused;
        use SqlValue::Text;

        let source = Path::new(&manifest.source_root);
        let invalid = RecoveryRefused("use a separate absolute offline replica root");
        let backups = directory.canonicalize().map_err(|_| invalid.clone())?;
        if !self.root.is_absolute()
            || [source, backups.as_path()]
                .into_iter()
                .any(|other| self.root.starts_with(other) || other.starts_with(self.root))
            || self.root.canonicalize().as_deref().ok() != Some(self.root)
        {
            return Err(invalid);
        }
        let database = generation_path(directory, manifest.generation).join(BACKUP_DATABASE);
        let unreadable = |_| RecoveryRefused("the pin graph cannot be read");
        let mut store = SqlMetadataStore::open_sealed(&database).map_err(unreadable)?;
        // A non-boolean release flag would silently remove a pin from the
        // traversal. SQLite's text substr also stops at embedded NULs, so
        // refuse those before a bounded stat could shorten a held locator.
        if !store
            .query(
                "SELECT 1 WHERE EXISTS(SELECT 1 FROM pins WHERE released NOT IN (0, 1)) \
                 OR EXISTS(SELECT 1 FROM object_locations WHERE instr(store_path, char(0)) \
                 OR instr(encoding, char(0)))",
                &[],
            )
            .map_err(unreadable)?
            .is_empty()
        {
            return Err(RecoveryRefused("a pin or locator is malformed"));
        }
        // On a sealed store this is a read-only traversal. It includes the
        // implicit edge from every packed member to its backing object.
        let graph = store.gc_snapshot(0).map_err(unreadable)?;
        if graph.pinned_roots.is_empty() {
            return Err(RecoveryRefused("there are no live pins to verify"));
        }
        // Check the three linked records first, regardless of digest order.
        // The remaining walk need not read them twice or cache their bytes.
        let mut remaining: BTreeSet<_> = graph.reachable_from_pins.into_iter().collect();
        let pinned_objects_verified = remaining.len();
        let mut publications_without_transcript_index = 0;
        let rows = store
            .query(
                "SELECT i.root_key, p.action_key FROM action_publications p \
                 JOIN pins i ON i.id_hex = p.pin_hex",
                &[],
            )
            .map_err(unreadable)?;
        if rows.len() as u64 != manifest.facts.publications {
            return Err(RecoveryRefused("a publication has no pin"));
        }
        for row in rows {
            if cancelled() {
                return Err(BackupError::Cancelled);
            }
            let [Text(root), Text(action)] = row.as_slice() else {
                return Err(RecoveryRefused("a publication pin is malformed"));
            };
            if store.publication_bindings(action).map_err(unreadable)?
                != (crate::metadata_store::PublicationPinState::Live, true)
                || !remaining.remove(root)
            {
                return Err(RecoveryRefused(
                    "a publication lacks a unique live pin and winner",
                ));
            }
            let bytes =
                self.read_object(&mut store, source, root, MAX_MANIFEST_BYTES, cancelled)?;
            let winner = check_published_manifest(store.connection(), action, root, &bytes)?;
            publications_without_transcript_index += usize::from(!winner.transcript_indexed);
            let bundle = self.read_object(
                &mut store,
                source,
                &winner.evidence,
                MAX_RECORD_BYTES,
                cancelled,
            )?;
            let receipt = check_evidence_bundle(store.connection(), action, root, &bundle)?;
            let provenance =
                self.read_object(&mut store, source, &receipt, MAX_RECORD_BYTES, cancelled)?;
            winner.check_provenance(store.connection(), &provenance)?;
            if !remaining.remove(&winner.evidence) || !remaining.remove(&receipt) {
                return Err(RecoveryRefused("winner evidence is unreachable or reused"));
            }
        }
        for key in remaining {
            if cancelled() {
                return Err(BackupError::Cancelled);
            }
            self.read_object(&mut store, source, &key, MAX_REPLICA_BYTES, cancelled)?;
        }
        Ok(ReplicaInspection {
            pinned_objects_verified,
            publications_without_transcript_index,
        })
    }

    fn read_object(
        &self,
        store: &mut SqlMetadataStore<RusqliteEngine>,
        source: &Path,
        key: &str,
        max_logical_bytes: u64,
        cancelled: Cancelled<'_>,
    ) -> Result<Vec<u8>, BackupError> {
        use crate::digest_set::{ATP_OBJECT_CONTENT_DOMAIN, DigestRequest, digest_set};
        use crate::object_verification::{MAX_REPLICAS, stat_in_domain};
        use BackupError::RecoveryRefused;
        use rabs_key::logical_output_map::DOMAIN_ARTIFACT_BUNDLE_ROOT;

        let bundle = crate::materialization::is_bundle_root_key(key);
        let domain = if bundle {
            DOMAIN_ARTIFACT_BUNDLE_ROOT
        } else {
            ATP_OBJECT_CONTENT_DOMAIN
        };
        let stat = stat_in_domain(store, key, domain, MAX_REPLICAS)
            .map_err(|_| RecoveryRefused("invalid pinned object metadata"))?;
        let size = stat
            .logical_size
            .ok_or(RecoveryRefused("a pinned object has no index row"))?;
        if stat.logical_quarantined {
            return Err(RecoveryRefused("a pinned object is quarantined"));
        }
        if size > max_logical_bytes || stat.replicas_truncated {
            return Err(RecoveryRefused("a pinned object exceeds inspection limits"));
        }
        let mut reason = "a pinned object has no durable, unquarantined location";
        for location in stat.replicas.iter().filter(|l| l.durable && !l.quarantined) {
            if cancelled() {
                return Err(BackupError::Cancelled);
            }
            let bytes = match self.read_location(store.connection(), source, key, location, size) {
                Ok(bytes) => bytes,
                Err(problem) => {
                    reason = problem;
                    continue;
                }
            };
            let digest = if bundle {
                rabs_key::typed_digest::compute(domain, &bytes)
            } else {
                digest_set(&bytes, DigestRequest::default(), None)
                    .map_err(|_| RecoveryRefused("cannot hash a pinned object"))?
                    .atp_content_id
            };
            if bytes.len() as u64 == size && digest_key(&digest) == key {
                return Ok(bytes);
            }
            reason = "a pinned object's logical size or digest differs";
        }
        Err(RecoveryRefused(reason))
    }

    fn read_location(
        &self,
        conn: &Connection,
        source: &Path,
        key: &str,
        location: &crate::object_verification::ReplicaStat,
        size: u64,
    ) -> Result<Vec<u8>, &'static str> {
        use crate::blob_store::{DEFLATE_PROFILE_V1, RAW_PROFILE_V1};
        use crate::object_verification::{VerifyOutcome, read_recovery_payload};

        let invalid = "invalid offline payload locator";
        let encoding = location.encoding_profile.as_str();
        let locator = location.store_path.as_str();
        let (path, offset) = if encoding == crate::pack::PACK_PROFILE_V1 {
            let (path, offset) = crate::pack::parse_member_location(locator).ok_or(invalid)?;
            if locator != format!("{path}#{offset}") {
                return Err(invalid);
            }
            let backing: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM object_locations WHERE store_path = ?1 \
                     AND encoding = ?2 AND durable = 1 AND quarantined = 0 AND NOT EXISTS \
                     (SELECT 1 FROM quarantines WHERE scope = 'location' AND subject = ?1))",
                    [path, RAW_PROFILE_V1],
                    |row| row.get(0),
                )
                .map_err(|_| invalid)?;
            if !backing {
                return Err("a pack lacks a durable, unquarantined backing");
            }
            (path, Some(offset))
        } else {
            (locator, None)
        };
        // Never canonicalize or open a locator from the lost store. Accept
        // only the two payload subtrees and reject aliases of a held row.
        let original = Path::new(path);
        let relative = original.strip_prefix(source).map_err(|_| invalid)?;
        let normalized: PathBuf = relative.components().collect();
        if normalized
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
            || source.join(&normalized).as_os_str() != original.as_os_str()
        {
            return Err(invalid);
        }
        if crate::materialization::is_bundle_root_key(key) {
            if !matches!(encoding, "artifact-bundle-root-v1" | "rabs-bundle-root-v1")
                || !normalized.starts_with("blobs/bundle-roots")
            {
                return Err(invalid);
            }
        } else if !matches!(
            encoding,
            RAW_PROFILE_V1 | DEFLATE_PROFILE_V1 | crate::pack::PACK_PROFILE_V1
        ) || !normalized.starts_with("blobs/objects")
        {
            return Err(invalid);
        }
        let bytes = read_recovery_payload(
            &self.root.join(normalized),
            key,
            encoding,
            offset,
            MAX_REPLICA_BYTES,
        )
        .map_err(|outcome| match outcome {
            VerifyOutcome::Missing => "a pinned payload is missing",
            VerifyOutcome::Corrupt => "a pinned representation or pack is corrupt",
            VerifyOutcome::BudgetExhausted => "a pinned payload exceeds inspection limits",
            _ => "a pinned payload is unsafe, unreadable or changed",
        })?;
        if encoding == DEFLATE_PROFILE_V1 {
            (self.decode_deflate)(&bytes, size as usize).ok_or("a deflate payload is invalid")
        } else {
            Ok(bytes)
        }
    }
}

// Bound both the encoded input and its decoded allocation, one object at a time.
const MAX_REPLICA_BYTES: u64 = 128 << 20;
// Same upper bound as the coordinator's live manifest reader.
const MAX_MANIFEST_BYTES: u64 = 16 << 20;

struct PublicationWinner {
    evidence: String,
    generation: String,
    attempt: String,
    worker: String,
    transcript_indexed: bool,
}

// Walking the recorded graph alone would miss a lost edge. Reconstruct the
// required output edges from the bytes and the winner from the publication.
fn check_published_manifest(
    conn: &Connection,
    action: &str,
    key: &str,
    bytes: &[u8],
) -> Result<PublicationWinner, BackupError> {
    use crate::manifest_codec::{decode_manifest_v1, encode_manifest_v1};
    use BackupError::RecoveryRefused;
    use rabs_protocol::result_identity::ResultKind;

    let invalid = || RecoveryRefused("a publication manifest is invalid or mismatched");
    let manifest = decode_manifest_v1(bytes).map_err(|_| invalid())?;
    if digest_key(&manifest.action_key) != action
        || rabs_key::logical_output_map::verify_manifest_bundle_root(&manifest).is_err()
        || crate::publication::semantic_result_digest_v1(&manifest)
            != manifest.semantic_result_digest
        || encode_manifest_v1(&manifest) != bytes
    {
        return Err(invalid());
    }
    let kind = match manifest.result_kind {
        ResultKind::Success => "success",
        ResultKind::DeterministicFailure => "deterministic-failure",
    };
    let descriptor = &manifest.canonical_descriptor_digest;
    let binding = "SELECT g.child_key, t.generation_hex, t.id_hex, t.worker \
         FROM action_publications p \
         JOIN action_entries a ON p.action_key = a.key \
         JOIN action_generations n ON n.id_hex = p.winner_generation_hex \
           AND n.action_key = p.action_key AND length(n.id) = 16 AND lower(hex(n.id)) = n.id_hex \
         JOIN coordinator_authorities c ON c.key = n.authority_key \
         JOIN action_attempts t ON t.id_hex = p.winner_attempt_hex AND t.generation_hex = n.id_hex \
           AND length(t.id) = 16 AND lower(hex(t.id)) = t.id_hex \
         JOIN action_evidence_index e ON e.action_key = p.action_key \
           AND e.generation_hex = p.winner_generation_hex AND e.attempt_hex = p.winner_attempt_hex \
         JOIN object_edges g ON g.parent_key = e.manifest_key AND g.kind = 'action-publication' \
           AND g.child_key = e.evidence_domain || ':' || lower(hex(e.evidence_bytes)) \
         WHERE p.action_key = ?1 AND e.manifest_key = ?2 AND p.result_kind = ?3 \
           AND p.descriptor_algo = 'sha256-v1' AND p.descriptor_domain = ?4 AND p.descriptor_bytes = ?5 \
           AND a.key_epoch = ?6 AND a.projection_epoch = ?7 AND p.manifest_algo = 'sha256-v1' \
           AND e.evidence_algo = 'sha256-v1' AND e.evidence_domain = ?8 LIMIT 2";
    let params = rusqlite::params![
        action,
        key,
        kind,
        descriptor.domain,
        &descriptor.bytes[..],
        manifest.key_epoch,
        manifest.projection_epoch,
        crate::digest_set::ATP_OBJECT_CONTENT_DOMAIN,
    ];
    let mut statement = conn.prepare(binding).map_err(|_| invalid())?;
    let mut matches = statement.query(params).map_err(|_| invalid())?;
    let Some(row) = matches.next().map_err(|_| invalid())? else {
        return Err(RecoveryRefused(
            "a publication lacks its descriptor or winner evidence edge",
        ));
    };
    let evidence: String = row.get(0).map_err(|_| invalid())?;
    let generation = row.get(1).map_err(|_| invalid())?;
    let attempt = row.get(2).map_err(|_| invalid())?;
    let worker = row.get(3).map_err(|_| invalid())?;
    crate::object_verification::validate_object_key(&evidence).map_err(|_| invalid())?;
    if matches.next().map_err(|_| invalid())?.is_some() {
        return Err(RecoveryRefused(
            "a publication has ambiguous winner evidence",
        ));
    }
    let mut edge = conn
        .prepare(
            "SELECT EXISTS(SELECT 1 FROM object_edges WHERE parent_key = ?1 \
             AND child_key = ?2 AND kind = 'action-publication')",
        )
        .map_err(|_| invalid())?;
    for object in manifest
        .artifact_bundle_root
        .iter()
        .chain(manifest.logical_outputs.iter().map(|output| &output.object))
    {
        let found: bool = edge
            .query_row([key, &digest_key(&object.0)], |row| row.get(0))
            .map_err(|_| invalid())?;
        if !found {
            return Err(RecoveryRefused(
                "a publication lacks a required output edge",
            ));
        }
    }
    Ok(PublicationWinner {
        evidence,
        generation,
        attempt,
        worker,
        transcript_indexed: check_transcript(conn, key, &manifest)?,
    })
}

// These are the flat JSON records emitted by the dependency and native
// publishers. SQLite's json_each exposes duplicate keys, unlike a lookup
// by JSON path. Never let a first or last occurrence decide attribution.
fn evidence_fields(conn: &Connection, bytes: &[u8]) -> Option<BTreeMap<String, String>> {
    let json = std::str::from_utf8(bytes).ok()?;
    if bytes.len() as u64 > MAX_RECORD_BYTES || json.contains('\0') || json.contains("\\u0000") {
        return None;
    }
    let mut statement = conn
        .prepare("SELECT key, type, atom FROM json_each(?1) WHERE json_valid(?1)")
        .ok()?;
    let mut rows = statement.query([json]).ok()?;
    let mut fields = BTreeMap::new();
    while let Some(row) = rows.next().ok()? {
        let name: String = row.get(0).ok()?;
        let kind: String = row.get(1).ok()?;
        let value = match (name.as_str(), kind.as_str()) {
            // SQLite integers are signed; a time before 1970 is no publication time.
            ("finished_unix_micros", "integer") => {
                u64::try_from(row.get::<_, i64>(2).ok()?).ok()?.to_string()
            }
            ("finished_unix_micros", _) => return None,
            (_, "text") => row.get::<_, String>(2).ok()?,
            _ => return None,
        };
        if value.is_empty() || fields.insert(name, value).is_some() || fields.len() > 8 {
            return None;
        }
    }
    Some(fields)
}

fn check_evidence_bundle(
    conn: &Connection,
    action: &str,
    manifest: &str,
    bytes: &[u8],
) -> Result<String, BackupError> {
    use BackupError::RecoveryRefused;

    let invalid = || RecoveryRefused("the winning evidence bundle is incomplete or mismatched");
    let mut fields = evidence_fields(conn, bytes).ok_or_else(invalid)?;
    if fields.remove("kind").as_deref() != Some("rabs-attempt-evidence-bundle-v1")
        || fields.remove("action_key").as_deref() != Some(action)
        || fields.remove("manifest").as_deref() != Some(manifest)
    {
        return Err(invalid());
    }
    let provenance = fields.remove("provenance").ok_or_else(invalid)?;
    let required = [
        fields.remove("snapshot").ok_or_else(invalid)?,
        fields.remove("observed_inputs").ok_or_else(invalid)?,
        fields.remove("process").ok_or_else(invalid)?,
    ];
    let incremental = fields.remove("incremental_snapshot");
    if !fields.is_empty() {
        return Err(invalid());
    }
    // The publication transaction pins these as direct manifest children.
    // A re-offer or an unrelated pin must not substitute for the original.
    let mut edge = conn
        .prepare(
            "SELECT 1 FROM object_edges WHERE parent_key = ?1 AND child_key = ?2 \
             AND kind = 'action-publication'",
        )
        .map_err(|_| invalid())?;
    for child in required.iter().chain(&incremental).chain([&provenance]) {
        crate::object_verification::validate_object_key(child).map_err(|_| invalid())?;
        if !edge.exists([manifest, child]).map_err(|_| invalid())? {
            return Err(RecoveryRefused(
                "a publication lacks a winning evidence link",
            ));
        }
    }
    Ok(provenance)
}

impl PublicationWinner {
    fn check_provenance(&self, conn: &Connection, bytes: &[u8]) -> Result<(), BackupError> {
        let invalid = || BackupError::RecoveryRefused("provenance does not identify the winner");
        let fields = evidence_fields(conn, bytes).ok_or_else(invalid)?;
        if fields.len() != 6
            || !matches!(
                fields.get("kind").map(String::as_str),
                Some(
                    "rabs-live-dependency-provenance-v1"
                        | "rabs-native-archive-provenance-v1"
                        | "rabs-native-compile-provenance-v1"
                        | "rabs-native-link-provenance-v1"
                )
            )
            || fields.get("attempt") != Some(&self.attempt)
            || fields.get("generation") != Some(&self.generation)
            || fields.get("worker") != Some(&self.worker)
            || !fields.contains_key("finished_unix_micros")
            || !fields.contains_key("rabsd_version")
        {
            return Err(invalid());
        }
        Ok(())
    }
}

fn check_transcript(
    conn: &Connection,
    key: &str,
    manifest: &rabs_protocol::result_identity::CanonicalActionResultManifest,
) -> Result<bool, BackupError> {
    use crate::digest_set::ATP_OBJECT_CONTENT_DOMAIN;
    use crate::publication::{LIVE_TRANSCRIPT_RECEIPT, observable_from_semantic_v1};
    use rabs_protocol::result_identity::{DigestAlgorithm, TypedDigest};
    use rusqlite::OptionalExtension as _;

    let invalid = |_| BackupError::RecoveryRefused("invalid transcript metadata");
    let hint: Option<String> = conn
        .query_row(
            "SELECT decision FROM decision_receipts WHERE kind = ?1 AND subject = ?2 AND seq = 0",
            [LIVE_TRANSCRIPT_RECEIPT, &digest_key(&manifest.action_key)],
            |row| row.get(0),
        )
        .optional()
        .map_err(invalid)?;
    // The coordinator records this hint after the publication transaction.
    // A crash in between can lose the index while retaining the transcript.
    let mut candidates = conn
        .prepare(
            "SELECT o.bytes FROM object_edges g JOIN objects o ON o.key = g.child_key \
             WHERE g.parent_key = ?1 AND g.kind = 'action-publication' AND o.domain = ?2 \
             AND (?3 IS NULL OR g.child_key = ?3)",
        )
        .map_err(invalid)?;
    let mut rows = candidates
        .query(rusqlite::params![key, ATP_OBJECT_CONTENT_DOMAIN, hint])
        .map_err(invalid)?;
    while let Some(row) = rows.next().map_err(invalid)? {
        let id = TypedDigest {
            algorithm: DigestAlgorithm::Sha256V1,
            domain: ATP_OBJECT_CONTENT_DOMAIN,
            bytes: row.get(0).map_err(invalid)?,
        };
        if observable_from_semantic_v1(&manifest.semantic_result_digest, &id)
            == manifest.observable_result_digest
        {
            return Ok(hint.is_some());
        }
    }
    Err(BackupError::RecoveryRefused(
        "no pinned transcript matches the observable result",
    ))
}

fn check_no_journal(folder: &Path) -> Result<(), BackupError> {
    for name in ["meta.sqlite-wal", "meta.sqlite-shm", "meta.sqlite-journal"] {
        if !folder
            .join(name)
            .symlink_metadata()
            .is_err_and(|e| e.kind() == ErrorKind::NotFound)
        {
            return Err(BackupError::RecoveryRefused(
                "the backup may have a separate SQLite journal",
            ));
        }
    }
    Ok(())
}

/// A higher credential generation may restart at a lower term. Equal pairs
/// must name the same incarnation, just as on live peer admission.
#[derive(Default)]
struct RecoveryFences {
    peers: BTreeMap<String, (i64, i64, [u8; 16])>,
    resets: Vec<(i64, i64)>,
}

impl RecoveryFences {
    fn advance(&mut self, database: &Path, cancelled: Cancelled<'_>) -> Result<(), BackupError> {
        use BackupError::RecoveryRefused;
        use SqlValue::{Blob, Int, Text};

        if cancelled() {
            return Err(BackupError::Cancelled);
        }
        let unreadable = |_| RecoveryRefused("the authority fences cannot be read");
        let mut store = SqlMetadataStore::open_sealed(database).map_err(unreadable)?;
        let rows = store
            .query(
                "SELECT generation, applied_seq FROM operator_resets ORDER BY generation",
                &[],
            )
            .map_err(unreadable)?;
        let mut resets = Vec::new();
        for row in rows {
            if cancelled() {
                return Err(BackupError::Cancelled);
            }
            let [Int(generation), Int(seq)] = row.as_slice() else {
                return Err(RecoveryRefused("an operator reset is malformed"));
            };
            if *generation <= 0 || *seq < 0 {
                return Err(RecoveryRefused("an operator reset is malformed"));
            }
            resets.push((*generation, *seq));
        }
        if !resets.starts_with(&self.resets) {
            return Err(RecoveryRefused("the operator reset history diverges"));
        }
        let mut peers = BTreeMap::new();
        let rows = store
            .query(
                "SELECT peer_id, credential_generation, term, incarnation \
                 FROM peer_authority_high_water",
                &[],
            )
            .map_err(unreadable)?;
        for row in rows {
            if cancelled() {
                return Err(BackupError::Cancelled);
            }
            let [Text(peer), Int(generation), Int(term), Blob(incarnation)] = row.as_slice() else {
                return Err(RecoveryRefused("a peer fence is incomplete"));
            };
            if peer.is_empty() || *generation <= 0 || *term <= 0 {
                return Err(RecoveryRefused("a peer fence is malformed"));
            }
            let id: [u8; 16] = incarnation
                .as_slice()
                .try_into()
                .map_err(|_| RecoveryRefused("a peer incarnation is malformed"))?;
            let current = (*generation, *term);
            if let Some((old_generation, old_term, old_id)) = self.peers.remove(peer) {
                let old = (old_generation, old_term);
                if current < old || (current == old && old_id != id) {
                    return Err(RecoveryRefused(
                        "a peer fence regressed or changed incarnation",
                    ));
                }
            }
            if peers
                .insert(peer.clone(), (*generation, *term, id))
                .is_some()
            {
                return Err(RecoveryRefused("a peer has multiple authority fences"));
            }
        }
        if !self.peers.is_empty() {
            return Err(RecoveryRefused("a peer fence disappeared"));
        }
        self.peers = peers;
        self.resets = resets;
        Ok(())
    }
}

fn build_generation(
    root: &Path,
    staging: &Path,
    generation: u64,
    source_root: String,
    limits: BackupLimits,
    cancelled: Cancelled<'_>,
) -> Result<BackupManifest, BackupError> {
    let database = staging.join(BACKUP_DATABASE);
    let created_unix_ms = unix_ms()?;
    copy_index(&root.join("meta.sqlite"), &database, limits, cancelled)?;
    let facts = examine(&database, cancelled)?;
    let (database_bytes, database_sha256) = digest_file(&database, cancelled)?;
    let manifest = BackupManifest {
        generation,
        created_unix_ms,
        source_root,
        facts,
        database_bytes,
        database_sha256,
    };
    let path = staging.join(BACKUP_MANIFEST);
    let mut file = create_private(&path)?;
    file.write_all(manifest.encode().as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(io("write", &path))?;
    sync_directory(staging)?;
    Ok(manifest)
}

fn copy_index(
    source: &Path,
    target: &Path,
    limits: BackupLimits,
    cancelled: Cancelled<'_>,
) -> Result<(), BackupError> {
    let unreadable = |error: rusqlite::Error| BackupError::Source(error.to_string());
    let (live, _mount) =
        inspection_connection(source).map_err(|error| BackupError::Source(error.to_string()))?;
    // The first read fixes the snapshot, and the open transaction keeps it for
    // every later step. In WAL mode this blocks no writer.
    live.execute_batch("BEGIN DEFERRED").map_err(unreadable)?;
    let schema: Option<u32> = live
        .query_row("SELECT MAX(version) FROM schema_epochs", [], |row| {
            row.get(0)
        })
        .map_err(unreadable)?;
    if schema != Some(SCHEMA_VERSION) {
        return Err(BackupError::Source(format!(
            "its schema is {schema:?}, expected {SCHEMA_VERSION}"
        )));
    }
    let pragma = |name: &str| -> Result<u64, BackupError> {
        live.query_row(&format!("PRAGMA {name}"), [], |row| row.get::<_, i64>(0))
            .map_err(unreadable)
            .and_then(|value| u64::try_from(value).map_err(|_| BackupError::Source(name.into())))
    };
    let needed = pragma("page_count")?.saturating_mul(pragma("page_size")?);
    if needed > limits.max_total_bytes {
        return Err(BackupError::TooLarge {
            needed,
            limit: limits.max_total_bytes,
        });
    }
    let disk = rustix::fs::statvfs(target.parent().unwrap_or(target))
        .map_err(|error| BackupError::Io(format!("read free space: {error}")))?;
    check_space(needed, disk.f_bavail.saturating_mul(disk.f_frsize))?;

    drop(create_private(target)?);
    let open_copy = || {
        Connection::open_with_flags(
            target,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|error| BackupError::Io(error.to_string()))
    };
    let mut copy = open_copy()?;
    {
        let backup = Backup::new(&live, &mut copy)
            .map_err(|error| BackupError::Io(format!("start the copy: {error}")))?;
        loop {
            if cancelled() {
                return Err(BackupError::Cancelled);
            }
            match backup.step(PAGES_PER_STEP) {
                Ok(StepResult::Done) => break,
                Ok(StepResult::More) => {}
                Ok(_) => return Err(BackupError::Source("the index is locked".into())),
                Err(error) => return Err(BackupError::Io(format!("copy the index: {error}"))),
            }
        }
    }
    drop(copy);
    // The copy still asks for a write-ahead log, like its source. Turn it into
    // one ordinary file that any SQLite can read on its own, even read-only.
    let copy = open_copy()?;
    let mode: String = copy
        .query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))
        .map_err(unsound)?;
    if mode != "delete" {
        return Err(BackupError::Unsound(format!("journal mode {mode}")));
    }
    copy.close().map_err(|(_, error)| unsound(error))?;
    File::open(target)
        .and_then(|file| file.sync_all())
        .map_err(io("sync", target))
}

fn unix_ms() -> Result<u64, BackupError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|age| u64::try_from(age.as_millis()).ok())
        .ok_or_else(|| BackupError::Io("the system clock is out of range".into()))
}

fn check_space(needed: u64, available: u64) -> Result<(), BackupError> {
    let needed = needed.saturating_add(FREE_SPACE_FLOOR);
    if needed > available {
        return Err(BackupError::NoSpace { needed, available });
    }
    Ok(())
}

/// Check a finished copy on its own terms and read its facts.
fn examine(database: &Path, cancelled: Cancelled<'_>) -> Result<IndexFacts, BackupError> {
    let store_error = |error: StoreError| BackupError::Unsound(format!("{error:?}"));
    let mut store = SqlMetadataStore::open_sealed(database).map_err(store_error)?;
    let interrupt = store.connection().get_interrupt_handle();
    interruptible(&interrupt, cancelled, || {
        let verdict: String = store
            .connection()
            .query_row("PRAGMA integrity_check(1)", [], |row| row.get(0))
            .map_err(unsound)?;
        if verdict != "ok" {
            return Err(BackupError::Unsound(verdict));
        }
        let facts = IndexFacts::read(&mut store, cancelled)?;
        // A store that has lost part of its authority or publication records
        // is refused by the daemon, too. It must not displace a good backup.
        let incomplete = authoritative_incompleteness(&mut store).map_err(store_error)?;
        if let Some(first) = incomplete.first() {
            return Err(BackupError::Unsound(format!(
                "{} incomplete authoritative records, first {first:?}",
                incomplete.len()
            )));
        }
        Ok(facts)
    })
}

/// Run SQL that has no steps of its own. When the caller cancels, a second
/// thread interrupts the current statement, and again until the work ends.
fn interruptible<T>(
    interrupt: &InterruptHandle,
    cancelled: Cancelled<'_>,
    work: impl FnOnce() -> Result<T, BackupError>,
) -> Result<T, BackupError> {
    /// Ends the watcher even if the work panics. The scope waits for it.
    struct Finish<'a>(&'a AtomicBool, std::thread::Thread);
    impl Drop for Finish<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
            self.1.unpark();
        }
    }
    let finished = AtomicBool::new(false);
    let outcome = std::thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            while !finished.load(Ordering::Acquire) {
                if cancelled() {
                    interrupt.interrupt();
                }
                std::thread::park_timeout(Duration::from_millis(50));
            }
        });
        let _finish = Finish(&finished, watcher.thread().clone());
        work()
    });
    if cancelled() {
        return Err(BackupError::Cancelled);
    }
    outcome
}

/// Authority terms, generation ids, publications and the decision history only
/// ever grow, and an index never forgets an authority. So a later state of the
/// backed-up index has all of what the backup recorded.
///
/// The numbers alone are not enough: a store that was set back to an older
/// state overtakes them as soon as it has done enough new work.
fn check_successor(
    directory: &Path,
    database: &Path,
    facts: &IndexFacts,
    earlier: &BackupManifest,
    cancelled: Cancelled<'_>,
) -> Result<(), BackupError> {
    let refuse = |reason| {
        Err(BackupError::NotASuccessor {
            generation: earlier.generation,
            reason,
        })
    };
    if facts.authority_term < earlier.facts.authority_term {
        return refuse("its authority term is lower");
    }
    if facts.generation_high_water < earlier.facts.generation_high_water {
        return refuse("it has issued fewer generation ids");
    }
    if facts.history_position < earlier.facts.history_position {
        return refuse("its decision history is shorter");
    }
    let conn = immutable_connection(database).map_err(unsound)?;
    if !earlier.facts.authority.is_empty() {
        let known: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM coordinator_authorities WHERE key = ?1)",
                [&earlier.facts.authority],
                |row| row.get(0),
            )
            .map_err(unsound)?;
        if !known {
            return refuse("it does not know the authority recorded there");
        }
    }
    let shared = history_digest(
        &conn,
        earlier.facts.publications,
        earlier.facts.history_position,
        cancelled,
    )?;
    if shared != earlier.facts.history_sha256 {
        return refuse("it has other publications or decisions where that backup ends");
    }
    let prior = generation_path(directory, earlier.generation).join(BACKUP_DATABASE);
    let prior = immutable_connection(&prior).map_err(unsound)?;
    if !serving_history_preserved(&prior, &conn, cancelled)? {
        return refuse("it has lost or rewritten publication, serving or quarantine evidence");
    }
    Ok(())
}

/// Serving can be withdrawn without a new publication or decision receipt.
/// Compare one old row at a time against the newer index by primary key.
/// Neither database needs a journal, an attachment, or a full in-memory copy.
fn serving_history_preserved(
    prior: &Connection,
    next: &Connection,
    cancelled: Cancelled<'_>,
) -> Result<bool, BackupError> {
    const STATES: &str = "SELECT action_key, state_revision, disposition, version, authority_key, \
                         evaluated_at_micros, max_age_micros, clock_uncertainty_micros, clock_epoch \
                         FROM action_serving_states";
    let mut scan = prior.prepare(STATES).map_err(unsound)?;
    let columns = scan.column_count();
    let mut lookup = next
        .prepare(&format!("{STATES} WHERE action_key = ?1"))
        .map_err(unsound)?;
    let mut rows = scan.query([]).map_err(unsound)?;
    while let Some(old) = rows.next().map_err(unsound)? {
        if cancelled() {
            return Err(BackupError::Cancelled);
        }
        let key = old.get_ref(0).map_err(unsound)?.as_str().map_err(unsound)?;
        let mut found = lookup.query([key]).map_err(unsound)?;
        let Some(new) = found.next().map_err(unsound)? else {
            return Ok(false);
        };
        let before: i64 = old.get(1).map_err(unsound)?;
        let after: i64 = new.get(1).map_err(unsound)?;
        if before < 0 || after < before {
            return Ok(false);
        }
        if after == before {
            // Even a validity extension needs a new revision.
            for i in 2..columns {
                if old.get_ref(i).map_err(unsound)? != new.get_ref(i).map_err(unsound)? {
                    return Ok(false);
                }
            }
        } else {
            let from = old.get_ref(2).map_err(unsound)?.as_str().map_err(unsound)?;
            let to = new.get_ref(2).map_err(unsound)?.as_str().map_err(unsound)?;
            if SqlMetadataStore::<RusqliteEngine>::require_quarantine_preserved(from, to).is_err() {
                return Ok(false);
            }
        }
    }

    // A crash can leave these vetoes as the only evidence against a hit.
    // Action quarantines cannot be lifted by byte repair. Location and
    // logical-object quarantines can, so do not freeze those here.
    for (select, contains) in [
        // A re-offer may append evidence. It cannot change which attempt
        // supplied an existing bundle or the manifest it supported.
        (
            "SELECT action_key, evidence_domain, evidence_bytes, evidence_algo, generation_hex, \
             attempt_hex, manifest_key FROM action_evidence_index",
            "SELECT 1 FROM action_evidence_index WHERE action_key = ?1 AND evidence_domain = ?2 \
             AND evidence_bytes = ?3 AND evidence_algo = ?4 AND generation_hex = ?5 \
             AND attempt_hex = ?6 AND manifest_key = ?7",
        ),
        (
            "SELECT subject FROM quarantines WHERE scope = 'action-entry'",
            "SELECT 1 FROM quarantines WHERE scope = 'action-entry' AND subject = ?1",
        ),
        (
            "SELECT action_key, seq, class, committed_manifest_key, candidate_manifest_key, \
             candidate_evidence_key, candidate_pin_hex, generation_hex, attempt_hex, detail \
             FROM divergence_incidents",
            "SELECT 1 FROM divergence_incidents WHERE action_key = ?1 AND seq = ?2 AND class = ?3 \
             AND committed_manifest_key = ?4 AND candidate_manifest_key = ?5 \
             AND candidate_evidence_key = ?6 AND candidate_pin_hex = ?7 AND generation_hex = ?8 \
             AND attempt_hex = ?9 AND detail = ?10",
        ),
        (
            "SELECT action_key, version, state, reason, evaluated_seq FROM action_trust_evaluations",
            "SELECT 1 FROM action_trust_evaluations WHERE action_key = ?1 AND version = ?2 \
             AND state = ?3 AND reason = ?4 AND evaluated_seq = ?5",
        ),
    ] {
        let mut scan = prior.prepare(select).map_err(unsound)?;
        let columns = scan.column_count();
        let mut lookup = next.prepare(contains).map_err(unsound)?;
        let mut rows = scan.query([]).map_err(unsound)?;
        while let Some(row) = rows.next().map_err(unsound)? {
            if cancelled() {
                return Err(BackupError::Cancelled);
            }
            let values = (0..columns)
                .map(|i| row.get::<_, rusqlite::types::Value>(i))
                .collect::<Result<Vec<_>, _>>()
                .map_err(unsound)?;
            if !lookup
                .exists(rusqlite::params_from_iter(values))
                .map_err(unsound)?
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Hash the first entries of the two tables that nothing is ever removed from
/// or changed in. The columns are named, so that a migration which adds one
/// does not end the history.
fn history_digest(
    conn: &Connection,
    publications: u64,
    decisions: u64,
    cancelled: Cancelled<'_>,
) -> Result<String, BackupError> {
    let mut hasher = Sha256::new();
    for (sql, entries) in [
        (
            "SELECT action_key, descriptor_algo, descriptor_domain, descriptor_bytes, \
             manifest_algo, manifest_domain, manifest_bytes, winner_generation_hex, \
             winner_attempt_hex, result_kind, pin_hex \
             FROM action_publications ORDER BY rowid LIMIT ?1",
            publications,
        ),
        (
            "SELECT kind, subject, seq, decision, reason \
             FROM decision_receipts ORDER BY rowid LIMIT ?1",
            decisions,
        ),
    ] {
        let mut statement = conn.prepare(sql).map_err(unsound)?;
        let columns = statement.column_count();
        let limit = i64::try_from(entries).map_err(unsound)?;
        let mut rows = statement.query([limit]).map_err(unsound)?;
        let mut read = 0_u64;
        while let Some(row) = rows.next().map_err(unsound)? {
            if read.is_multiple_of(1024) && cancelled() {
                return Err(BackupError::Cancelled);
            }
            read += 1;
            for column in 0..columns {
                // A type, a length and the bytes: no two rows look the same.
                match row.get_ref(column).map_err(unsound)? {
                    ValueRef::Null => hasher.update([0]),
                    ValueRef::Integer(value) => {
                        hasher.update([1]);
                        hasher.update(value.to_be_bytes());
                    }
                    ValueRef::Real(value) => {
                        hasher.update([2]);
                        hasher.update(value.to_bits().to_be_bytes());
                    }
                    ValueRef::Text(bytes) => {
                        hasher.update([3]);
                        hasher.update((bytes.len() as u64).to_be_bytes());
                        hasher.update(bytes);
                    }
                    ValueRef::Blob(bytes) => {
                        hasher.update([4]);
                        hasher.update((bytes.len() as u64).to_be_bytes());
                        hasher.update(bytes);
                    }
                }
            }
        }
        // The end of a table, which no value starts with.
        hasher.update([5]);
    }
    Ok(hex(&hasher.finalize()))
}

impl IndexFacts {
    fn read(
        store: &mut SqlMetadataStore<RusqliteEngine>,
        cancelled: Cancelled<'_>,
    ) -> Result<Self, BackupError> {
        let error = |error: StoreError| BackupError::Unsound(format!("{error:?}"));
        let newest = store
            .query(
                "SELECT cluster_id, key FROM coordinator_authorities ORDER BY term DESC LIMIT 1",
                &[],
            )
            .map_err(error)?;
        let (cluster_id, authority) = match newest.first().map(Vec::as_slice) {
            None => (String::new(), String::new()),
            Some([SqlValue::Text(cluster), SqlValue::Text(key)]) => (
                plain_text(Some(cluster), "cluster")?,
                plain_text(Some(key), "authority")?,
            ),
            Some(_) => return Err(BackupError::Unsound("unreadable authority".into())),
        };
        // This also refuses invalid terms and authorities of two clusters.
        let authority_term = if authority.is_empty() {
            0
        } else {
            store
                .authority_term_high_water(&cluster_id)
                .map_err(error)?
        };
        let mut number = |sql: &str| -> Result<u64, BackupError> {
            let rows = store.query(sql, &[]).map_err(error)?;
            match rows.first().map(Vec::as_slice) {
                Some([SqlValue::Int(value)]) => u64::try_from(*value).map_err(unsound),
                _ => Err(BackupError::Unsound(format!("no number from {sql}"))),
            }
        };
        let history_position = number("SELECT COUNT(*) FROM decision_receipts")?;
        let publications = number("SELECT COUNT(*) FROM action_publications")?;
        Ok(Self {
            cluster_id,
            authority_term,
            authority,
            history_position,
            publications,
            objects: number("SELECT COUNT(*) FROM objects")?,
            live_pins: number("SELECT COUNT(*) FROM pins WHERE released = 0")?,
            quarantines: number("SELECT COUNT(*) FROM quarantines")?,
            schema_version: store.schema_version().map_err(error)?,
            generation_high_water: store.generation_mark().map_err(error)?,
            history_sha256: history_digest(
                store.connection(),
                publications,
                history_position,
                cancelled,
            )?,
        })
    }
}

impl BackupManifest {
    fn encode(&self) -> String {
        let facts = &self.facts;
        format!(
            "{BACKUP_SCHEMA}\n\
             generation={}\n\
             created_unix_ms={}\n\
             source_root={}\n\
             backend={BACKEND}\n\
             schema_version={}\n\
             cluster_id={}\n\
             authority_term={}\n\
             authority={}\n\
             generation_high_water={:032x}\n\
             history_position={}\n\
             history_sha256={}\n\
             publications={}\n\
             objects={}\n\
             live_pins={}\n\
             quarantines={}\n\
             database_bytes={}\n\
             database_sha256={}\n",
            self.generation,
            self.created_unix_ms,
            self.source_root,
            facts.schema_version,
            facts.cluster_id,
            facts.authority_term,
            facts.authority,
            facts.generation_high_water,
            facts.history_position,
            facts.history_sha256,
            facts.publications,
            facts.objects,
            facts.live_pins,
            facts.quarantines,
            self.database_bytes,
            self.database_sha256,
        )
    }

    /// Accept exactly what [`Self::encode`] writes.
    fn decode(text: &str) -> Result<Self, String> {
        fn number<T: std::str::FromStr>(value: &str) -> Result<T, String> {
            value
                .parse()
                .map_err(|_| format!("the manifest has a bad number: {value:?}"))
        }
        let mut lines = text.lines();
        if lines.next() != Some(BACKUP_SCHEMA) {
            return Err(format!("the manifest is not {BACKUP_SCHEMA}"));
        }
        let mut field = |name: &str| {
            lines
                .next()
                .and_then(|line| line.strip_prefix(name))
                .and_then(|line| line.strip_prefix('='))
                .ok_or_else(|| format!("the manifest has no {name} where it belongs"))
        };
        let generation = number(field("generation")?)?;
        let created_unix_ms = number(field("created_unix_ms")?)?;
        let source_root = field("source_root")?.to_owned();
        let backend = field("backend")?;
        if backend != BACKEND {
            return Err(format!("backups of a {backend} index are not supported"));
        }
        let manifest = Self {
            generation,
            created_unix_ms,
            source_root,
            facts: IndexFacts {
                schema_version: number(field("schema_version")?)?,
                cluster_id: field("cluster_id")?.to_owned(),
                authority_term: number(field("authority_term")?)?,
                authority: field("authority")?.to_owned(),
                generation_high_water: u128::from_str_radix(field("generation_high_water")?, 16)
                    .map_err(|_| "the manifest has a bad generation mark".to_owned())?,
                history_position: number(field("history_position")?)?,
                history_sha256: field("history_sha256")?.to_owned(),
                publications: number(field("publications")?)?,
                objects: number(field("objects")?)?,
                live_pins: number(field("live_pins")?)?,
                quarantines: number(field("quarantines")?)?,
            },
            database_bytes: number(field("database_bytes")?)?,
            database_sha256: field("database_sha256")?.to_owned(),
        };
        // A cut or extended manifest differs from its own encoding.
        if manifest.encode() != text {
            return Err("the manifest is damaged".into());
        }
        Ok(manifest)
    }
}

/// An existing directory of ours, held against other backup runs.
struct BackupDirectory {
    path: PathBuf,
    /// Released by an explicit unlock, whatever inherited the descriptor.
    _held: LockedFile,
}

impl BackupDirectory {
    /// `root` is the result of [`owned_root`].
    fn claim(directory: &Path, root: &Path) -> Result<Self, BackupError> {
        let refuse = |detail: &str| unusable(directory, detail);
        if !directory.is_absolute() {
            return Err(refuse("expected an absolute path"));
        }
        let named = directory
            .symlink_metadata()
            .map_err(|error| unusable(directory, error))?;
        if !named.is_dir() {
            return Err(refuse("expected a directory, not a link or a file"));
        }
        if named.uid() != rustix::process::geteuid().as_raw() || named.mode() & 0o022 != 0 {
            return Err(refuse(
                "it must belong to the owner of the CAS root and be writable by nobody else",
            ));
        }
        let path = directory
            .canonicalize()
            .map_err(|error| unusable(directory, error))?;
        if path.starts_with(root) {
            return Err(refuse("it lies inside the CAS root it should protect"));
        }
        let held = File::open(&path).map_err(|error| unusable(directory, error))?;
        held.try_lock()
            .map_err(|error| unusable(directory, format!("another run is using it: {error}")))?;
        Ok(Self {
            path,
            _held: LockedFile(held),
        })
    }

    /// Replace the failure record whole, so that a reader never sees half.
    fn record_failure(&self, error: &BackupError) -> Result<(), BackupError> {
        let text = BackupFailure {
            failed_unix_ms: unix_ms()?,
            code: error.code().to_owned(),
            reason: error.to_string(),
        }
        .encode();
        let path = self.path.join(FAILURE_RECORD);
        let draft = self.path.join(format!(".{FAILURE_RECORD}"));
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
            .open(&draft)
            .and_then(|mut file| {
                file.write_all(text.as_bytes())?;
                file.sync_all()
            })
            .and_then(|()| fs::rename(&draft, &path))
            .map_err(io("write", &path))?;
        sync_directory(&self.path)
    }

    /// Remove what a killed run left behind. Nobody else can be writing it:
    /// this process holds the directory. Whatever cannot be removed is only
    /// reported, because it must not stop the backups.
    fn clear_unfinished(&self) -> Result<Vec<String>, BackupError> {
        let mut problems = Vec::new();
        for entry in fs::read_dir(&self.path).map_err(io("read", &self.path))? {
            let entry = entry.map_err(io("read", &self.path))?;
            let name = entry.file_name();
            if name
                .to_str()
                .is_some_and(|name| name.starts_with(UNFINISHED_PREFIX))
                && let Err(error) = remove_generation(&entry.path())
            {
                problems.push(error.to_string());
            }
        }
        Ok(problems)
    }

    /// Whether this generation is no longer one. Rename first, so that an
    /// interrupted removal is an unfinished directory and never a generation
    /// with a missing file.
    fn retire(&self, generation: u64, problems: &mut Vec<String>) -> bool {
        let from = generation_path(&self.path, generation);
        let doomed = self.path.join(format!(
            "{UNFINISHED_PREFIX}retired-{generation:0GENERATION_DIGITS$}"
        ));
        if !doomed
            .symlink_metadata()
            .is_err_and(|error| error.kind() == ErrorKind::NotFound)
        {
            problems.push(format!(
                "cannot retire generation {generation} over an existing entry"
            ));
            return false;
        }
        if let Err(error) = fs::rename(&from, &doomed).map_err(io("retire", &from)) {
            problems.push(error.to_string());
            return false;
        }
        if let Err(error) = remove_generation(&doomed).and_then(|()| sync_directory(&self.path)) {
            problems.push(error.to_string());
        }
        true
    }
}

/// The directory of one generation inside a backup directory.
#[must_use]
pub fn generation_path(directory: &Path, generation: u64) -> PathBuf {
    directory.join(format!(
        "{GENERATION_PREFIX}{generation:0GENERATION_DIGITS$}"
    ))
}

/// Remove the files a backup writes and then the empty directory. Anything
/// else in there stays, and the directory with it. A link is not followed.
fn remove_generation(directory: &Path) -> Result<(), BackupError> {
    let named = directory
        .symlink_metadata()
        .map_err(io("inspect", directory))?;
    if !named.is_dir() {
        return Err(BackupError::Destination(format!(
            "{} is not a directory",
            directory.display()
        )));
    }
    for name in [
        BACKUP_MANIFEST,
        BACKUP_DATABASE,
        "meta.sqlite-journal",
        "meta.sqlite-wal",
        "meta.sqlite-shm",
    ] {
        let path = directory.join(name);
        match fs::remove_file(&path) {
            Err(error) if error.kind() != ErrorKind::NotFound => {
                return Err(io("remove", &path)(error));
            }
            _ => {}
        }
    }
    fs::remove_dir(directory).map_err(io("remove", directory))
}

fn read_entries(directory: &Path) -> Result<Vec<BackupEntry>, BackupError> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(directory).map_err(io("read", directory))? {
        let entry = entry.map_err(io("read", directory))?;
        let Some(generation) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.strip_prefix(GENERATION_PREFIX))
            .filter(|digits| {
                digits.len() == GENERATION_DIGITS && digits.bytes().all(|b| b.is_ascii_digit())
            })
            .and_then(|digits| digits.parse::<u64>().ok())
        else {
            continue;
        };
        entries.push(BackupEntry {
            generation,
            manifest: read_manifest(&entry.path(), generation),
        });
    }
    entries.sort_by_key(|entry| entry.generation);
    Ok(entries)
}

fn read_manifest(directory: &Path, generation: u64) -> Result<BackupManifest, String> {
    if !directory.symlink_metadata().is_ok_and(|meta| meta.is_dir()) {
        return Err("the generation is not an ordinary directory".into());
    }
    let ordinary = |name: &str| {
        let path = directory.join(name);
        match path.symlink_metadata() {
            Ok(metadata) if metadata.is_file() => Ok((path, metadata.len())),
            Ok(_) => Err(format!("{name} is not an ordinary file")),
            Err(error) => Err(format!("{name}: {error}")),
        }
    };
    let (path, length) = ordinary(BACKUP_MANIFEST)?;
    if length > MAX_RECORD_BYTES {
        return Err("the manifest is too long".into());
    }
    let text = fs::read_to_string(path).map_err(|error| format!("{BACKUP_MANIFEST}: {error}"))?;
    let manifest = BackupManifest::decode(&text)?;
    if manifest.generation != generation {
        return Err(format!(
            "the manifest belongs to generation {}",
            manifest.generation
        ));
    }
    let (_, length) = ordinary(BACKUP_DATABASE)?;
    if length != manifest.database_bytes {
        return Err(format!(
            "the copy has {length} bytes, its manifest says {}",
            manifest.database_bytes
        ));
    }
    Ok(manifest)
}

fn digest_file(path: &Path, cancelled: Cancelled<'_>) -> Result<(u64, String), BackupError> {
    let mut file = File::open(path).map_err(io("open", path))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
    let mut bytes = 0_u64;
    loop {
        if cancelled() {
            return Err(BackupError::Cancelled);
        }
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                hasher.update(&buffer[..read]);
                bytes += read as u64;
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(io("read", path)(error)),
        }
    }
    Ok((bytes, hex(&hasher.finalize())))
}

fn hex(digest: &[u8]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn create_private(path: &Path) -> Result<File, BackupError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(io("create", path))
}

fn sync_directory(path: &Path) -> Result<(), BackupError> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(io("sync", path))
}

/// The manifest has one field per line, so its values must not contain a line
/// break. They may be empty: `RABS_CLUSTER_ID` accepts that.
fn plain_text(value: Option<&str>, what: &str) -> Result<String, BackupError> {
    value
        .filter(|value| !value.chars().any(char::is_control))
        .map(str::to_owned)
        .ok_or_else(|| {
            BackupError::Source(format!("its {what} is not plain UTF-8 text on one line"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata_store::{ActionEntryRow, AuthorityRow};
    use crate::startup_reconciliation::MountLock;
    use rabs_protocol::result_identity::{DigestAlgorithm, TypedDigest};
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    type Store = SqlMetadataStore<RusqliteEngine>;

    fn digest(domain: &'static str, tag: u8) -> TypedDigest {
        TypedDigest {
            algorithm: DigestAlgorithm::Sha256V1,
            domain,
            bytes: [tag; 32],
        }
    }

    fn authority(term: u64, tag: u8) -> AuthorityRow {
        AuthorityRow {
            digest: digest("rabs.test.authority.v1", tag),
            cluster_id: "cluster-a".into(),
            incarnation: u128::from(tag),
            term,
            acquired_seq: term,
        }
    }

    /// A real index file in WAL mode, with the store that owns it still open,
    /// next to a place for its backups.
    struct World {
        temp: tempfile::TempDir,
        root: PathBuf,
        backups: PathBuf,
        store: Store,
    }

    fn open_index(root: &Path, term: u64, tag: u8) -> Store {
        fs::DirBuilder::new().mode(0o700).create(root).unwrap();
        let engine = RusqliteEngine::open(&root.join("meta.sqlite")).unwrap();
        let mut store = SqlMetadataStore::open(engine).unwrap();
        store.acquire_authority(&authority(term, tag)).unwrap();
        store
    }

    impl World {
        fn new() -> Self {
            let temp = tempfile::tempdir().unwrap();
            let base = temp.path().canonicalize().unwrap();
            let root = base.join("cas");
            let store = open_index(&root, 1, 1);
            let backups = base.join("backups");
            create_backup_directory(&root, &backups).unwrap();
            Self {
                temp,
                backups,
                root,
                store,
            }
        }

        fn writer(&self) -> Connection {
            let writer = Connection::open(self.root.join("meta.sqlite")).unwrap();
            writer.busy_timeout(Duration::ZERO).unwrap();
            writer
        }

        fn back_up(&self, keep: usize) -> Result<BackupReport, BackupError> {
            self.back_up_within(BackupLimits {
                keep,
                max_total_bytes: 1 << 30,
            })
        }

        fn back_up_within(&self, limits: BackupLimits) -> Result<BackupReport, BackupError> {
            create_backup(&self.root, &self.backups, limits, &|| false)
        }

        fn verify(&self, generation: Option<u64>) -> Result<BackupManifest, BackupError> {
            verify_backup(&self.backups, generation, &|| false)
        }

        fn database(&self, generation: u64) -> PathBuf {
            generation_path(&self.backups, generation).join(BACKUP_DATABASE)
        }

        /// Readable generations by number, and the damaged ones.
        fn listed(&self) -> (Vec<u64>, Vec<u64>) {
            let (good, bad): (Vec<_>, Vec<_>) = list_backups(&self.backups)
                .unwrap()
                .into_iter()
                .partition(|entry| entry.manifest.is_ok());
            let numbers =
                |entries: Vec<BackupEntry>| entries.iter().map(|entry| entry.generation).collect();
            (numbers(good), numbers(bad))
        }

        /// Everything in the backup directory except the failure record.
        fn names(&self) -> Vec<String> {
            let mut names = names(&self.backups);
            names.retain(|name| name != FAILURE_RECORD);
            names
        }

        fn failure(&self) -> Option<BackupFailure> {
            last_failure(&self.backups).unwrap()
        }
    }

    fn names(directory: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// One transaction that touches two tables, so a torn copy shows.
    fn commit(writer: &Connection, number: u64) {
        writer
            .execute_batch(&format!(
                "BEGIN IMMEDIATE;
                 INSERT INTO objects VALUES ('object-{number}', 'sha256-v1', 'd', x'00', 1);
                 INSERT INTO decision_receipts VALUES ('test', 'subject-{number}', {number}, 'd', 'r');
                 COMMIT;"
            ))
            .unwrap();
    }

    /// Make the index large enough for several copy steps.
    fn grow(writer: &Connection) {
        writer
            .execute(
                "INSERT INTO key_breakdowns SELECT 'padding', 'padding', 'sha256-v1', 'd', \
                 zeroblob(3145728)",
                [],
            )
            .unwrap();
    }

    fn mode(path: &Path) -> u32 {
        path.symlink_metadata().unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn every_generation_is_one_state_of_an_index_that_is_being_written() {
        let world = World::new();
        let writer = world.writer();
        grow(&writer);
        commit(&writer, 1);
        // The copy asks this between its steps, with its snapshot open. Every
        // commit here must succeed at once: the writer does not wait. A copy
        // without a fixed snapshot would start again after each one, so the
        // answer ends it at some point.
        let writer = Mutex::new((writer, 1_u64));
        let under_a_snapshot = AtomicUsize::new(0);
        let commit_meanwhile = || {
            let mut held = writer.lock().unwrap();
            held.1 += 1;
            commit(&held.0, held.1);
            // SQLite cannot reset its log while somebody reads an older state.
            let busy: bool = held
                .0
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
                .unwrap();
            under_a_snapshot.fetch_add(usize::from(busy), Ordering::Relaxed);
            held.1 > 1000
        };
        let limits = BackupLimits {
            keep: 3,
            max_total_bytes: 1 << 30,
        };
        let mut seen = Vec::new();
        for generation in 1..=2 {
            let before = writer.lock().unwrap().1;
            under_a_snapshot.store(0, Ordering::Relaxed);
            let report =
                create_backup(&world.root, &world.backups, limits, &commit_meanwhile).unwrap();
            let steps = under_a_snapshot.load(Ordering::Relaxed);
            assert!(steps >= 3, "{steps} commits while the copy was running");
            let facts = &report.manifest.facts;
            assert_eq!(report.manifest.generation, generation);
            assert_eq!(facts.objects, before);
            assert_eq!(facts.history_position, before);
            seen.push(report.manifest);
        }
        assert!(seen[1].facts.objects > seen[0].facts.objects);
        // Each one is readable without the store and without the other one.
        drop(writer);
        drop(world.store);
        fs::rename(&world.root, world.temp.path().join("gone")).unwrap();
        for manifest in &seen {
            let again =
                verify_backup(&world.backups, Some(manifest.generation), &|| false).unwrap();
            assert_eq!(&again, manifest);
        }
    }

    #[test]
    fn commits_that_are_only_in_the_write_ahead_log_are_included() {
        let world = World::new();
        let writer = world.writer();
        writer
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
        writer.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
        commit(&writer, 1);
        let main_file_alone: i64 = immutable_connection(&world.root.join("meta.sqlite"))
            .unwrap()
            .query_row("SELECT COUNT(*) FROM objects", [], |row| row.get(0))
            .unwrap();
        assert_eq!(main_file_alone, 0);
        assert_eq!(world.back_up(1).unwrap().manifest.facts.objects, 1);
    }

    #[test]
    fn a_copy_is_private_and_one_ordinary_database_file() {
        let mut world = World::new();
        let key = digest(rabs_key::typed_digest::DOMAIN_ACTION_KEY, 7);
        world
            .store
            .upsert_action_entry(&ActionEntryRow {
                action_key: key.clone(),
                key_epoch: 1,
                projection_epoch: 1,
            })
            .unwrap();
        world
            .store
            .create_generation(&authority(1, 1).digest, 41, &key)
            .unwrap();
        let manifest = world.back_up(1).unwrap().manifest;
        assert_eq!(manifest.facts.schema_version, SCHEMA_VERSION);
        assert_eq!(manifest.facts.cluster_id, "cluster-a");
        assert_eq!(manifest.facts.authority_term, 1);
        assert_eq!(
            manifest.facts.authority,
            crate::metadata_store::digest_key(&authority(1, 1).digest)
        );
        assert_eq!(manifest.facts.generation_high_water, 41);
        assert_eq!(manifest.source_root, world.root.to_str().unwrap());

        let directory = generation_path(&world.backups, 1);
        assert_eq!(names(&directory), [BACKUP_MANIFEST, BACKUP_DATABASE]);
        assert_eq!(mode(&world.backups), 0o700);
        assert_eq!(mode(&directory), 0o700);
        assert_eq!(mode(&directory.join(BACKUP_MANIFEST)), 0o600);
        assert_eq!(mode(&directory.join(BACKUP_DATABASE)), 0o600);
        let plain =
            Connection::open_with_flags(world.database(1), OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        let journal: String = plain
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(journal, "delete");
        assert_eq!(names(&directory), [BACKUP_MANIFEST, BACKUP_DATABASE]);
    }

    #[test]
    fn a_closed_index_can_be_backed_up_and_stays_as_it_was() {
        let world = World::new();
        commit(&world.writer(), 1);
        let World {
            temp: _temp,
            root,
            backups,
            store,
        } = world;
        drop(store);
        let before = (names(&root), fs::read(root.join("meta.sqlite")).unwrap());
        let limits = BackupLimits {
            keep: 1,
            max_total_bytes: 1 << 30,
        };
        let report = create_backup(&root, &backups, limits, &|| false).unwrap();
        assert_eq!(report.manifest.facts.objects, 1);
        let after = (names(&root), fs::read(root.join("meta.sqlite")).unwrap());
        assert!(before == after, "the backup changed its source");

        // An owner without a write-ahead log cannot be read consistently.
        let _owner = MountLock::acquire(&root).unwrap();
        let error = create_backup(&root, &backups, limits, &|| false).unwrap_err();
        assert_eq!(error.code(), "source-unavailable", "{error}");
        assert_eq!(list_backups(&backups).unwrap().len(), 1);
    }

    fn expectation(manifest: &BackupManifest) -> RecoveryExpectation<'_> {
        RecoveryExpectation {
            generation: manifest.generation,
            source_root: &manifest.source_root,
            cluster_id: &manifest.facts.cluster_id,
            database_sha256: &manifest.database_sha256,
        }
    }

    fn inspect_copy(
        world: &World,
        manifest: &BackupManifest,
        root: &Path,
    ) -> Result<RecoveryInspection, BackupError> {
        let replica = RecoveryReplica {
            root,
            decode_deflate: |_, _| None,
        };
        inspect_recovery(
            &world.backups,
            expectation(manifest),
            Some(replica),
            &|| false,
        )
    }

    fn object_id(bytes: &[u8]) -> TypedDigest {
        crate::digest_set::digest_set(bytes, Default::default(), None)
            .unwrap()
            .atp_content_id
    }

    fn put_raw(world: &mut World, mut bytes: &[u8]) -> (TypedDigest, PathBuf) {
        use crate::blob_store::{BlobStoreLayout, DurabilityPolicy, RAW_PROFILE_V1, put_if_absent};

        let layout = BlobStoreLayout::open(&world.root.join("blobs")).unwrap();
        let id = object_id(bytes);
        put_if_absent(
            &layout,
            &mut world.store,
            &id,
            &mut bytes,
            Default::default(),
            DurabilityPolicy::FULL,
        )
        .unwrap();
        let path = layout.published_path(&id, RAW_PROFILE_V1, &id);
        (id, path)
    }

    #[test]
    fn replica_is_separate_and_checks_transitive_bytes_without_repairing_them() {
        let mut world = World::new();
        let replica = world.root.with_file_name("private-replica");
        fs::create_dir(&replica).unwrap();
        let (root, _) = put_raw(&mut world, b"root");
        let (child, path) = put_raw(&mut world, b"child");
        let empty = world.back_up(5).unwrap().manifest;
        assert!(inspect_copy(&world, &empty, &replica).is_err());
        world.store.add_object_edge(&root, &child, "child").unwrap();
        world.store.add_object_edge(&child, &root, "cycle").unwrap();
        world
            .store
            .create_pin(1, &root, "operator", "manual", None, None, true, "keep")
            .unwrap();
        let latest = world.back_up(5).unwrap().manifest;
        for invalid in [&world.root, &world.backups, world.root.parent().unwrap()] {
            assert!(inspect_copy(&world, &latest, invalid).is_err());
        }
        let inspect = || inspect_copy(&world, &latest, &replica);
        // All bytes are present in the original. Never fall back to them.
        let missing = inspect().unwrap_err().to_string();
        assert!(missing.contains("payload is missing"), "{missing}");
        assert!(!missing.contains("private-replica"));
        let copied = replica.join(path.strip_prefix(&world.root).unwrap());
        fs::rename(world.root.join("blobs"), replica.join("blobs")).unwrap();
        let intact = inspect().unwrap();
        assert_eq!(intact.replica.as_ref().unwrap().pinned_objects_verified, 2);
        assert_eq!(inspect().unwrap(), intact);
        let original = replica.join("original");
        fs::rename(&copied, &original).unwrap();
        symlink(&original, &copied).unwrap();
        assert!(inspect().is_err());
        fs::rename(&copied, replica.join("alias")).unwrap();
        fs::hard_link(&original, &copied).unwrap();
        assert!(inspect().is_err());
        fs::rename(&copied, replica.join("link")).unwrap();
        fs::write(&copied, b"chIld").unwrap();
        let failure = inspect().unwrap_err().to_string();
        assert!(failure.contains("logical size or digest"), "{failure}");
        assert_eq!(fs::read(&copied).unwrap(), b"chIld");
        assert_eq!(world.verify(None).unwrap(), latest);
        assert!(!world.root.join("blobs").exists());
    }

    #[test]
    fn replica_refuses_held_volatile_oversize_or_misdirected_locations() {
        for (mutation, reason) in [
            ("UPDATE pins SET released=2", "malformed"),
            (
                "UPDATE object_locations SET store_path=store_path||char(0)||'suffix'",
                "malformed",
            ),
            ("UPDATE object_locations SET durable=0", "no durable"),
            ("UPDATE object_locations SET quarantined=1", "no durable"),
            ("UPDATE objects SET logical_size=1", "logical size"),
            ("UPDATE objects SET logical_size=134217729", "limits"),
            (
                "UPDATE object_locations SET store_path='/elsewhere'",
                "locator",
            ),
            ("UPDATE object_locations SET encoding='unknown'", "locator"),
            ("logical-object", "is quarantined"),
            ("location", "no durable"),
        ] {
            use crate::metadata_store::QuarantineScope;

            let mut world = World::new();
            let (id, path) = put_raw(&mut world, b"object");
            world
                .store
                .create_pin(9, &id, "operator", "manual", None, None, true, "retain")
                .unwrap();
            match mutation {
                "logical-object" => world
                    .store
                    .add_quarantine(QuarantineScope::LogicalObject, &digest_key(&id), "hold")
                    .unwrap(),
                "location" => world
                    .store
                    .add_quarantine(QuarantineScope::Location, path.to_str().unwrap(), "hold")
                    .unwrap(),
                sql => world.writer().execute_batch(sql).unwrap(),
            }
            let replica = world.root.with_file_name("replica");
            fs::create_dir(&replica).unwrap();
            fs::rename(world.root.join("blobs"), replica.join("blobs")).unwrap();
            let latest = world.back_up(1).unwrap().manifest;
            let failure = inspect_copy(&world, &latest, &replica).unwrap_err();
            assert!(
                failure.to_string().contains(reason),
                "{mutation}: {failure}"
            );
        }
    }

    #[test]
    fn winning_evidence_rejects_ambiguous_or_incomplete_records() {
        let conn = Connection::open_in_memory().unwrap();
        let winner = PublicationWinner {
            evidence: digest_key(&object_id(b"evidence")),
            generation: format!("{:032x}", 11),
            attempt: format!("{:032x}", 20),
            worker: "private-worker".into(),
            transcript_indexed: true,
        };
        let provenance = |family: &str| {
            format!(
                r#"{{"kind":"rabs-{family}-provenance-v1","attempt":"{}","generation":"{}",
                     "worker":"private-worker","finished_unix_micros":42,"rabsd_version":"2.1.52"}}"#,
                winner.attempt, winner.generation
            )
        };
        for family in [
            "live-dependency",
            "native-link",
            "native-archive",
            "native-compile",
        ] {
            winner
                .check_provenance(&conn, provenance(family).as_bytes())
                .unwrap();
        }
        let record = provenance("live-dependency");
        for bad in [
            provenance("unknown"),
            record.replace(&winner.generation, &winner.attempt),
            record.replace(&winner.attempt, &winner.generation),
            record.replace("private-worker", "other"),
            record.replace("private-worker", r"private-worker\u0000suffix"),
            record.replace("42", r#""42""#),
            record.replace("42", "true"),
            record.replace("42", "-1"),
            record.replace("42", "42,"),
            record.replace("42", r#"42,"worker":"private-worker""#),
            record.replace("42", r#"42,"w\u006frker":"other""#),
            format!("{record}{}", " ".repeat(MAX_RECORD_BYTES as usize)),
        ] {
            let error = winner.check_provenance(&conn, bad.as_bytes()).unwrap_err();
            assert!(!error.to_string().contains("private-worker"));
        }
        // A short-format record names a manifest but provides no evidence
        // references. It cannot certify the closure.
        let short =
            br#"{"kind":"rabs-attempt-evidence-bundle-v1","action_key":"k","manifest":"m"}"#;
        assert!(check_evidence_bundle(&conn, "k", "m", short).is_err());
    }

    #[test]
    fn replica_checks_the_publication_even_if_other_pins_keep_its_outputs_alive() {
        use crate::blob_store::{BlobStoreLayout, DurabilityPolicy, put_packed_members};
        use crate::manifest_codec::encode_manifest_v1;
        use crate::metadata_store::{PublicationRow, ResultKindTag};
        use crate::publication::{observable_result_digest_v1, semantic_result_digest_v1};
        use rabs_key::logical_output_map::{bundle_root_bytes, compute_bundle_root};
        use rabs_key::typed_digest::{DOMAIN_ACTION_KEY, DOMAIN_DESCRIPTOR};
        use rabs_protocol::raw_bytes::RawBytes;
        use rabs_protocol::result_identity::{
            CanonicalActionResultManifest, LogicalOutput, ObjectId, OutputRole, ResultKind,
        };

        let mut world = World::new();
        let action = digest(DOMAIN_ACTION_KEY, 7);
        let owner = authority(1, 1).digest;
        world
            .store
            .upsert_action_entry(&ActionEntryRow {
                action_key: action.clone(),
                key_epoch: 2,
                projection_epoch: 3,
            })
            .unwrap();
        world.store.create_generation(&owner, 11, &action).unwrap();
        world.store.record_attempt(20, 11, "w", 1).unwrap();
        let layout = BlobStoreLayout::open(&world.root.join("blobs")).unwrap();
        let output = object_id(b"packed");
        let pack = put_packed_members(
            &layout,
            &mut world.store,
            &[(output.clone(), b"packed")],
            DurabilityPolicy::FULL,
        )
        .unwrap();
        world
            .store
            .create_pin(1, &output, "test", "manual", None, None, true, "retain")
            .unwrap();
        let outputs = vec![LogicalOutput {
            role: OutputRole::Materializable,
            virtual_path: RawBytes::new(b"lib.rlib".to_vec()),
            object: ObjectId(output.clone()),
        }];
        let bundle = compute_bundle_root(&outputs).unwrap();
        let bytes = bundle_root_bytes(&outputs).unwrap();
        let directory = layout.root().join("bundle-roots");
        fs::create_dir(&directory).unwrap();
        let encoding = "artifact-bundle-root-v1";
        let hex = rabs_protocol::raw_bytes::encode_hex(&bundle.0.bytes);
        let path = directory.join(format!("{hex}.{encoding}"));
        fs::write(&path, &bytes).unwrap();
        world
            .store
            .record_object_location(
                &bundle.0,
                bytes.len() as u64,
                path.to_str().unwrap(),
                None,
                encoding,
                true,
            )
            .unwrap();
        let (transcript, _) = put_raw(&mut world, b"diagnostic transcript");
        let mut result = CanonicalActionResultManifest {
            action_key: action.clone(),
            canonical_descriptor_digest: digest(DOMAIN_DESCRIPTOR, 8),
            key_epoch: 2,
            projection_epoch: 3,
            result_kind: ResultKind::Success,
            artifact_bundle_root: Some(bundle.clone()),
            logical_outputs: outputs,
            semantic_result_digest: transcript.clone(),
            observable_result_digest: transcript.clone(),
        };
        result.semantic_result_digest = semantic_result_digest_v1(&result);
        result.observable_result_digest = observable_result_digest_v1(&result, &transcript);
        let (manifest, _) = put_raw(&mut world, &encode_manifest_v1(&result));
        let (snapshot, _) = put_raw(&mut world, b"snapshot");
        let (inputs, _) = put_raw(&mut world, b"observed inputs");
        let (process, _) = put_raw(&mut world, b"process");
        let (incremental, _) = put_raw(&mut world, b"incremental snapshot");
        let (provenance, _) = put_raw(
            &mut world,
            br#"{"kind":"rabs-live-dependency-provenance-v1","worker":"w",
                 "attempt":"00000000000000000000000000000014",
                 "generation":"0000000000000000000000000000000b",
                 "finished_unix_micros":1234567890,"rabsd_version":"2.1.52"}"#,
        );
        let manifest_key = digest_key(&manifest);
        let action_key = digest_key(&action);
        let fields = format!(
            r#""kind":"rabs-attempt-evidence-bundle-v1","action_key":"{action_key}","manifest":"{manifest_key}",
                 "snapshot":"{}","observed_inputs":"{}","process":"{}","provenance":"{}""#,
            digest_key(&snapshot),
            digest_key(&inputs),
            digest_key(&process),
            digest_key(&provenance),
        );
        let record = format!(
            r#"{{{fields},"incremental_snapshot":"{}"}}"#,
            digest_key(&incremental)
        );
        let (evidence, _) = put_raw(&mut world, record.as_bytes());
        world
            .store
            .commit_publication_with_closure(
                &owner,
                None,
                &PublicationRow {
                    action_key: action.clone(),
                    descriptor_digest: result.canonical_descriptor_digest,
                    manifest_digest: manifest,
                    evidence_digest: evidence.clone(),
                    winner_generation: 11,
                    winner_attempt: 20,
                    result_kind: ResultKindTag::Success,
                    pin_id: 40,
                    pin_owner: "coordinator".into(),
                    provisional_ancestors: vec![],
                },
                &[
                    bundle.0,
                    output.clone(),
                    evidence.clone(),
                    transcript.clone(),
                    snapshot.clone(),
                    inputs.clone(),
                    process.clone(),
                    provenance.clone(),
                    incremental.clone(),
                ],
            )
            .unwrap();
        let writer = world.writer();
        let without_incremental = format!("{{{fields}}}");
        assert_eq!(
            check_evidence_bundle(
                &writer,
                &action_key,
                &manifest_key,
                without_incremental.as_bytes()
            )
            .unwrap(),
            digest_key(&provenance)
        );
        for bad in [
            record.replace(&action_key, &manifest_key),
            record.replace(&manifest_key, &action_key),
            record.replace("observed_inputs", "undeclared"),
            record.replace(&digest_key(&snapshot), &action_key),
        ] {
            assert!(
                check_evidence_bundle(&writer, &action_key, &manifest_key, bad.as_bytes()).is_err()
            );
        }
        let replica = world.root.with_file_name("replica");
        fs::create_dir(&replica).unwrap();
        fs::rename(layout.root(), replica.join("blobs")).unwrap();
        let good = world.back_up(5).unwrap().manifest;
        let checked = inspect_copy(&world, &good, &replica).unwrap();
        // Manifest, evidence bundle and its five children, transcript, output,
        // pack backing and typed bundle root.
        assert_eq!(
            checked.replica,
            Some(ReplicaInspection {
                pinned_objects_verified: 11,
                publications_without_transcript_index: 1,
            })
        );
        let backing = replica.join(
            Path::new(&pack.pack_path)
                .strip_prefix(&world.root)
                .unwrap(),
        );
        let missing = replica.join("missing");
        fs::rename(&backing, &missing).unwrap();
        assert!(inspect_copy(&world, &good, &replica).is_err());
        fs::rename(&missing, &backing).unwrap();
        assert_eq!(inspect_copy(&world, &good, &replica).unwrap(), checked);

        world
            .store
            .record_decision_receipt(
                crate::publication::LIVE_TRANSCRIPT_RECEIPT,
                &digest_key(&action),
                0,
                &digest_key(&transcript),
                "replay",
            )
            .unwrap();
        let indexed = world.back_up(5).unwrap().manifest;
        let checked = inspect_copy(&world, &indexed, &replica).unwrap();
        let report = checked.replica.unwrap();
        assert_eq!(report.publications_without_transcript_index, 0);
        writer
            .execute("UPDATE action_attempts SET worker = 'private-other'", [])
            .unwrap();
        let reassigned = world.back_up(5).unwrap().manifest;
        let failure = inspect_copy(&world, &reassigned, &replica).unwrap_err();
        assert!(failure.to_string().contains("provenance"), "{failure}");
        assert!(!failure.to_string().contains("private-other"));
        writer
            .execute("UPDATE action_attempts SET worker = 'w'", [])
            .unwrap();
        for (child, reason) in [
            (snapshot, "winning evidence link"),
            (inputs, "winning evidence link"),
            (process, "winning evidence link"),
            (provenance, "winning evidence link"),
            (incremental, "winning evidence link"),
            (transcript, "observable result"),
            (output.clone(), "output edge"),
            (evidence, "winner evidence edge"),
        ] {
            // A later attempt's edge cannot vouch for the original publication.
            writer
                .execute(
                    "UPDATE object_edges SET kind = 'action-evidence' WHERE child_key = ?1",
                    [digest_key(&child)],
                )
                .unwrap();
            let damaged = world.back_up(5).unwrap().manifest;
            assert_eq!(world.verify(None).unwrap(), damaged);
            let failure = inspect_copy(&world, &damaged, &replica).unwrap_err();
            assert!(failure.to_string().contains(reason), "{failure}");
            writer
                .execute(
                    "UPDATE object_edges SET kind = 'action-publication' WHERE child_key = ?1",
                    [digest_key(&child)],
                )
                .unwrap();
        }
        let intact = world.back_up(5).unwrap().manifest;
        assert_eq!(
            inspect_copy(&world, &intact, &replica).unwrap().replica,
            Some(report)
        );
        // An appended association must not displace the winner. If it
        // purports to be another original winner, neither is authoritative.
        world
            .store
            .append_evidence(&action, &manifest_key, &output, 11, 20)
            .unwrap();
        let ambiguous = world.back_up(5).unwrap().manifest;
        let failure = inspect_copy(&world, &ambiguous, &replica).unwrap_err();
        assert!(failure.to_string().contains("ambiguous"), "{failure}");
    }

    #[test]
    fn recovery_inspection_binds_the_newest_copy_and_preserves_every_generation() {
        let mut world = World::new();
        let coordinator = authority(1, 1).digest;
        world.store.record_operator_reset(1, 12).unwrap();
        world
            .store
            .record_peer_authority_high_water(&coordinator, "p", 1, 9, 100, 13)
            .unwrap();
        let first = world.back_up(3).unwrap().manifest;
        // A credential rotation restarts the peer's term.
        world
            .store
            .record_peer_authority_high_water(&coordinator, "p", 2, 1, 101, 14)
            .unwrap();
        commit(&world.writer(), 1);
        let latest = world.back_up(3).unwrap().manifest;
        let inspect = |expected| inspect_recovery(&world.backups, expected, None, &|| false);
        let before = world.names();
        for _ in 0..2 {
            let report = inspect(expectation(&latest)).unwrap();
            assert_eq!(report.manifest, latest);
            assert_eq!(report.generations_checked, 2);
            assert_eq!(report.peer_fences, 1);
            assert_eq!(report.operator_resets, 1);
        }
        for wrong in [
            expectation(&first),
            RecoveryExpectation {
                source_root: "/other",
                ..expectation(&latest)
            },
            RecoveryExpectation {
                cluster_id: "other",
                ..expectation(&latest)
            },
            RecoveryExpectation {
                database_sha256: &first.database_sha256,
                ..expectation(&latest)
            },
        ] {
            assert!(matches!(
                inspect(wrong),
                Err(BackupError::RecoveryRefused(_))
            ));
        }
        assert_eq!(
            inspect_recovery(&world.backups, expectation(&latest), None, &|| true),
            Err(BackupError::Cancelled)
        );
        let locked = File::open(&world.backups).unwrap();
        locked.try_lock().unwrap();
        assert!(matches!(
            inspect(expectation(&latest)),
            Err(BackupError::Destination(_))
        ));
        drop(locked);
        assert_eq!(world.names(), before);
        for saved in [&first, &latest] {
            let folder = generation_path(&world.backups, saved.generation);
            assert_eq!(names(&folder), [BACKUP_MANIFEST, BACKUP_DATABASE]);
            assert_eq!(&world.verify(Some(saved.generation)).unwrap(), saved);
        }
        // Never fall back to a sound older generation on a damaged newer one.
        fs::create_dir(generation_path(&world.backups, 3)).unwrap();
        assert_eq!(world.verify(None).unwrap(), latest);
        assert!(inspect(expectation(&latest)).is_err());
    }

    #[test]
    fn serving_renewal_and_stricter_quarantine_survive_rotation() {
        let mut world = World::new();
        let coordinator = authority(1, 1).digest;
        let key = "private-action";
        for revision in 1..=2 {
            world
                .store
                .put_serving_record(
                    &coordinator,
                    key,
                    "servable",
                    revision,
                    &rabs_protocol::serving::ServingValidity {
                        evaluated_at_unix_micros: 10,
                        maximum_age_micros: Some(revision * 10),
                        clock_uncertainty_micros: 1,
                        coordinator_clock_epoch: 2,
                    },
                    &[],
                )
                .unwrap();
            world.back_up(2).unwrap();
        }
        for disposition in ["presentation-quarantined", "quarantined", "quarantined"] {
            world
                .store
                .set_serving_disposition_key(key, disposition)
                .unwrap();
            let latest = world.back_up(2).unwrap().manifest;
            let report =
                inspect_recovery(&world.backups, expectation(&latest), None, &|| false).unwrap();
            assert_eq!(report.generations_checked, 2);
        }
        assert_eq!(world.listed(), (vec![4, 5], vec![]));
        world
            .writer()
            .execute("UPDATE action_serving_states SET state_revision = -1", [])
            .unwrap();
        assert_eq!(world.back_up(1).unwrap_err().code(), "not-a-successor");
        assert_eq!(world.listed(), (vec![4, 5], vec![]));
    }

    #[test]
    fn recovery_inspection_refuses_individually_valid_but_divergent_snapshots() {
        for (mutation, reason) in [
            (
                "UPDATE decision_receipts SET decision = 'other'",
                "history diverges",
            ),
            (
                "UPDATE operator_resets SET applied_seq = 7",
                "reset history",
            ),
            (
                "UPDATE peer_authority_high_water SET credential_generation = 1, term = 99",
                "regressed",
            ),
            (
                "UPDATE peer_authority_high_water SET incarnation = zeroblob(16)",
                "incarnation",
            ),
            (
                "UPDATE peer_authority_high_water SET peer_id = 'other'",
                "disappeared",
            ),
            (
                "UPDATE peer_authority_high_water SET credential_generation = NULL",
                "incomplete",
            ),
            (
                "UPDATE action_serving_states SET disposition = 'servable', state_revision = 0",
                "history diverges",
            ),
            (
                "UPDATE action_serving_states SET disposition = 'servable', state_revision = 8",
                "history diverges",
            ),
            (
                "UPDATE action_serving_states SET max_age_micros = 999",
                "history diverges",
            ),
            (
                "UPDATE action_serving_states SET action_key = 'unrelated'",
                "history diverges",
            ),
            (
                "UPDATE quarantines SET subject = 'unrelated'",
                "history diverges",
            ),
            (
                "UPDATE divergence_incidents SET class = 'observable-only'",
                "history diverges",
            ),
            (
                "UPDATE action_trust_evaluations SET state = 'trusted'",
                "history diverges",
            ),
            (
                "UPDATE action_evidence_index SET manifest_key = 'other'",
                "history diverges",
            ),
            (
                "UPDATE action_evidence_index SET attempt_hex = 'other'",
                "history diverges",
            ),
            (
                "UPDATE action_evidence_index SET evidence_bytes = x'01'",
                "history diverges",
            ),
        ] {
            let mut world = World::new();
            commit(&world.writer(), 1);
            // These vetoes can exist independently, including before a
            // publication or before an incident gains a decision receipt.
            world
                .writer()
                .execute_batch(
                    "INSERT INTO action_serving_states
                         (action_key, disposition, version, state_revision, max_age_micros)
                         VALUES ('private-action', 'quarantined', 1, 7, 10);
                     INSERT INTO quarantines (scope, subject, reason)
                         VALUES ('action-entry', 'private-held', 'conflict');
                     INSERT INTO divergence_incidents VALUES
                         ('private-incident', 1, 'semantic', 'm1', 'm2', 'e', 'p', 'g', 'a', 'd');
                     INSERT INTO action_trust_evaluations VALUES
                         ('private-trust', 1, 'denied', 'divergence', 3);
                     INSERT INTO action_evidence_index VALUES
                         ('private-trust', 'sha256-v1', 'evidence', zeroblob(32), 'g', 'a', 'm');",
                )
                .unwrap();
            world.store.record_operator_reset(1, 12).unwrap();
            let coordinator = authority(1, 1).digest;
            world
                .store
                .record_peer_authority_high_water(&coordinator, "private-peer", 2, 3, 5, 14)
                .unwrap();
            let first = world.back_up(2).unwrap().manifest;
            assert_eq!(world.writer().execute(mutation, []).unwrap(), 1);
            // Even the tightest retention must leave the sound generation
            // intact. A failed attempt must not consume a generation number.
            for _ in 0..2 {
                let error = world.back_up(1).unwrap_err();
                assert_eq!(error.code(), "not-a-successor", "{mutation}: {error}");
                assert!(!error.to_string().contains("private-"));
                assert_eq!(world.listed(), (vec![1], vec![]));
                assert_eq!(world.verify(None).unwrap(), first);
            }
            // Write a second self-consistent snapshot without using the
            // scheduler's successor check. It models a foreign restore.
            let folder = generation_path(&world.backups, 2);
            fs::create_dir(&folder).unwrap();
            let latest = build_generation(
                &world.root,
                &folder,
                2,
                world.root.to_str().unwrap().to_owned(),
                BackupLimits {
                    keep: 2,
                    max_total_bytes: 1 << 30,
                },
                &|| false,
            )
            .unwrap();
            assert_eq!(world.verify(Some(2)).unwrap(), latest);
            let error = inspect_recovery(&world.backups, expectation(&latest), None, &|| false)
                .unwrap_err();
            assert_eq!(error.code(), "recovery-refused");
            assert!(error.to_string().contains(reason), "{mutation}: {error}");
            assert!(!error.to_string().contains("private-"));
            // The new copy agrees with generation 2, which already lost
            // history. Comparing only that pair would evict generation 1.
            assert_eq!(world.back_up(1).unwrap_err().code(), "unsound");
            assert_eq!(world.listed(), (vec![1, 2], vec![]));
            assert_eq!(world.verify(Some(1)).unwrap(), first);
        }
    }

    #[test]
    fn recovery_inspection_refuses_sqlite_sidecars_and_generation_links() {
        let world = World::new();
        let manifest = world.back_up(1).unwrap().manifest;
        let folder = generation_path(&world.backups, 1);
        let elsewhere = world.temp.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        symlink(&folder, generation_path(&elsewhere, 1)).unwrap();
        assert!(inspect_recovery(&elsewhere, expectation(&manifest), None, &|| false).is_err());
        let wal = folder.join("meta.sqlite-wal");
        fs::write(&wal, b"preserve").unwrap();
        let error =
            inspect_recovery(&world.backups, expectation(&manifest), None, &|| false).unwrap_err();
        assert!(error.to_string().contains("journal"));
        assert_eq!(fs::read(wal).unwrap(), b"preserve");
    }

    #[test]
    fn damage_is_found_and_the_other_generations_stay_usable() {
        let world = World::new();
        world.back_up(3).unwrap();
        commit(&world.writer(), 1);
        world.back_up(3).unwrap();

        // Same length, one changed byte: only reading the copy finds it.
        let second = world.database(2);
        let mut bytes = fs::read(&second).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        fs::write(&second, &bytes).unwrap();
        assert_eq!(world.verify(None).unwrap_err().code(), "unsound");
        assert_eq!(world.verify(Some(1)).unwrap().generation, 1);

        // A cut copy is not even listed as readable.
        fs::write(&second, &bytes[..middle]).unwrap();
        assert_eq!(world.listed(), (vec![1], vec![2]));
        assert_eq!(world.verify(Some(2)).unwrap_err().code(), "unsound");
        assert_eq!(world.verify(None).unwrap().generation, 1);
        assert_eq!(
            world.verify(Some(9)).unwrap_err(),
            BackupError::UnknownGeneration(Some(9))
        );

        // The damaged one is reported, but neither counted nor removed.
        let report = world.back_up(2).unwrap();
        assert_eq!((report.kept, report.retired, report.unusable), (2, 0, 1));
        assert_eq!(world.listed(), (vec![1, 3], vec![2]));

        // Two good halves of different generations are not a backup.
        fs::copy(world.database(1), world.database(3)).unwrap();
        assert_eq!(world.verify(Some(3)).unwrap_err().code(), "unsound");
        let manifest =
            |generation| generation_path(&world.backups, generation).join(BACKUP_MANIFEST);
        fs::copy(manifest(1), manifest(3)).unwrap();
        assert_eq!(world.listed(), (vec![1], vec![2, 3]));
    }

    #[test]
    fn a_failure_is_on_record_until_a_newer_backup_exists() {
        let world = World::new();
        assert_eq!(world.back_up(2).unwrap().kept, 1);
        assert_eq!(world.failure(), None);
        let error = world
            .back_up_within(BackupLimits {
                keep: 2,
                max_total_bytes: 1,
            })
            .unwrap_err();
        let failure = world.failure().unwrap();
        assert_eq!(failure.code, "too-large");
        assert_eq!(failure.reason, error.to_string());
        assert_eq!(mode(&world.backups.join(FAILURE_RECORD)), 0o600);
        // Being cancelled is not a failure and leaves the record alone.
        let limits = BackupLimits {
            keep: 2,
            max_total_bytes: 1 << 30,
        };
        assert_eq!(
            create_backup(&world.root, &world.backups, limits, &|| true),
            Err(BackupError::Cancelled)
        );
        assert_eq!(world.failure(), Some(failure.clone()));
        std::thread::sleep(Duration::from_millis(2));
        world.back_up(2).unwrap();
        assert_eq!(world.failure(), None);

        let odd = BackupFailure {
            reason: "two\nlines".into(),
            ..failure
        };
        let read = BackupFailure::decode(&odd.encode()).unwrap();
        assert_eq!(read.reason, "two lines");

        // A damaged record still tells that the last attempt failed. The next
        // backup makes it history.
        fs::write(world.backups.join(FAILURE_RECORD), "x").unwrap();
        let hour_ahead = SystemTime::now() + Duration::from_secs(3600);
        let record = File::options()
            .write(true)
            .open(world.backups.join(FAILURE_RECORD))
            .unwrap();
        record.set_modified(hour_ahead).unwrap();
        assert_eq!(world.failure().unwrap().code, "unreadable-record");
        record.set_modified(UNIX_EPOCH).unwrap();
        assert_eq!(world.failure(), None);
    }

    /// The kernel refuses to let the copy grow past a limit, as a full disk or
    /// a quota would. A limit holds for a whole process, so this runs the test
    /// again in a child.
    #[test]
    fn a_copy_that_cannot_be_written_leaves_the_good_backup_alone() {
        const ROOT: &str = "RABS_BACKUP_WRITE_LIMIT_TEST";
        let limits = BackupLimits {
            keep: 1,
            max_total_bytes: 1 << 30,
        };
        if let Some(base) = std::env::var_os(ROOT) {
            let base = PathBuf::from(base);
            let error = create_backup(&base.join("cas"), &base.join("backups"), limits, &|| false)
                .unwrap_err();
            assert_eq!(error.code(), "io", "{error}");
            return;
        }
        let world = World::new();
        world.back_up(1).unwrap();
        grow(&world.writer());
        let name = concat!(
            module_path!(),
            "::a_copy_that_cannot_be_written_leaves_the_good_backup_alone"
        );
        // At most 1 or 2 MiB per file, depending on the shell. The copy has 3.
        let output = std::process::Command::new("sh")
            .args(["-c", "trap '' XFSZ; ulimit -f 2048; exec \"$0\" \"$@\""])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", name.split_once("::").unwrap().1])
            .env(ROOT, world.root.parent().unwrap())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{text}");
        assert!(text.contains("1 passed"), "{text}");
        assert_eq!(world.names().len(), 1);
        assert_eq!(world.verify(None).unwrap().generation, 1);
        assert_eq!(world.failure().unwrap().code, "io");
        assert_eq!(world.back_up(1).unwrap().manifest.generation, 2);
        assert_eq!(world.failure(), None);
    }

    #[test]
    fn an_index_that_lost_records_never_becomes_a_generation() {
        let world = World::new();
        world.back_up(1).unwrap();
        world
            .writer()
            .execute(
                "INSERT INTO action_publications VALUES \
                 ('rabs.test:07', 'sha256-v1', 'd', x'00', 'sha256-v1', 'd', x'00', \
                  '00', '00', 'k', 'ff')",
                [],
            )
            .unwrap();
        let error = world.back_up(1).unwrap_err();
        assert_eq!(error.code(), "unsound", "{error}");
        assert_eq!(world.names().len(), 1);
        assert_eq!(world.verify(None).unwrap().generation, 1);
    }

    #[test]
    fn a_replaced_index_never_pushes_out_the_good_backups() {
        let mut world = World::new();
        world
            .store
            .replace_authority_for_boot(&authority(2, 2))
            .unwrap();
        commit(&world.writer(), 1);
        world.back_up(1).unwrap();
        let lost = world.temp.path().join("lost");
        fs::rename(&world.root, &lost).unwrap();

        // A fresh index in the same place, first behind the backup and then
        // ahead of it in every number.
        let mut fresh = open_index(&world.root, 1, 8);
        let refused = world.back_up(1).unwrap_err();
        assert_eq!(refused.code(), "not-a-successor", "{refused}");
        fresh.replace_authority_for_boot(&authority(9, 9)).unwrap();
        for number in 1..=5 {
            commit(&world.writer(), number);
        }
        let refused = world.back_up(1).unwrap_err();
        assert_eq!(refused.code(), "not-a-successor", "{refused}");
        assert_eq!(world.names().len(), 1);
        drop(fresh);

        // The original continues under a later coordinator.
        fs::rename(&world.root, world.temp.path().join("fresh")).unwrap();
        fs::rename(&lost, &world.root).unwrap();
        world
            .store
            .replace_authority_for_boot(&authority(3, 3))
            .unwrap();
        assert_eq!(world.back_up(1).unwrap().manifest.generation, 2);
    }

    /// The same authority, and after some new work also the same or higher
    /// numbers: only the history itself tells the two apart.
    #[test]
    fn an_index_that_was_set_back_never_pushes_out_the_good_backups() {
        let world = World::new();
        commit(&world.writer(), 1);
        world.back_up(3).unwrap();
        commit(&world.writer(), 2);
        let newest = world.back_up(3).unwrap().manifest;

        // Somebody puts the older copy in the place of the index.
        let older = world.database(1);
        let World {
            temp,
            root,
            backups,
            store,
        } = world;
        drop(store);
        fs::rename(&root, temp.path().join("lost")).unwrap();
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        fs::copy(older, root.join("meta.sqlite")).unwrap();
        let engine = RusqliteEngine::open(&root.join("meta.sqlite")).unwrap();
        let world = World {
            store: SqlMetadataStore::open(engine).unwrap(),
            temp,
            root,
            backups,
        };
        let refused = |reason: &str| match world.back_up(1) {
            Err(BackupError::NotASuccessor {
                generation: 2,
                reason: found,
            }) => assert!(found.contains(reason), "{found}"),
            other => panic!("{other:?}"),
        };
        refused("shorter");
        for number in 11..=14 {
            commit(&world.writer(), number);
            refused("other publications or decisions");
        }
        assert_eq!(world.listed(), (vec![1, 2], vec![]));
        assert_eq!(world.verify(None).unwrap(), newest);
    }

    #[test]
    fn an_empty_cluster_name_is_a_name() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let (root, backups) = (base.join("cas"), base.join("backups"));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let engine = RusqliteEngine::open(&root.join("meta.sqlite")).unwrap();
        let mut store: Store = SqlMetadataStore::open(engine).unwrap();
        create_backup_directory(&root, &backups).unwrap();
        let limits = BackupLimits {
            keep: 2,
            max_total_bytes: 1 << 30,
        };
        let facts = || {
            let report = create_backup(&root, &backups, limits, &|| false).unwrap();
            assert_eq!(
                verify_backup(&backups, None, &|| false),
                Ok(report.manifest.clone())
            );
            report.manifest.facts
        };
        // First without any authority, then with one of the unnamed cluster.
        assert_eq!((facts().authority_term, facts().authority), (0, "".into()));
        let unnamed = AuthorityRow {
            cluster_id: String::new(),
            ..authority(7, 7)
        };
        store.acquire_authority(&unnamed).unwrap();
        let named = facts();
        assert_eq!((named.authority_term, named.cluster_id), (7, "".into()));
        assert_eq!(
            named.authority,
            crate::metadata_store::digest_key(&unnamed.digest)
        );
    }

    #[test]
    fn old_generations_go_by_number_and_by_size() {
        let world = World::new();
        for _ in 0..4 {
            world.back_up(2).unwrap();
        }
        assert_eq!(world.listed(), (vec![3, 4], vec![]));

        let size = world.verify(None).unwrap().database_bytes;
        let report = world
            .back_up_within(BackupLimits {
                keep: 9,
                max_total_bytes: size * 2 - 1,
            })
            .unwrap();
        assert_eq!((report.kept, report.retired), (1, 2));
        assert!(report.problems.is_empty(), "{:?}", report.problems);
        assert_eq!(world.listed(), (vec![5], vec![]));

        let error = world
            .back_up_within(BackupLimits {
                keep: 9,
                max_total_bytes: size - 1,
            })
            .unwrap_err();
        assert_eq!(error.code(), "too-large");
        assert_eq!(world.names().len(), 1);
        assert_eq!(world.back_up(0).unwrap_err().code(), "destination-unusable");
    }

    #[test]
    fn a_backup_can_be_cancelled_at_every_point() {
        let world = World::new();
        grow(&world.writer());
        let limits = BackupLimits {
            keep: 1,
            max_total_bytes: 1 << 30,
        };
        world.back_up(1).unwrap();
        let mut allowed = 0;
        loop {
            let asked = AtomicUsize::new(0);
            let cancel = || asked.fetch_add(1, Ordering::Relaxed) >= allowed;
            match create_backup(&world.root, &world.backups, limits, &cancel) {
                Err(BackupError::Cancelled) => {
                    assert_eq!(world.names().len(), 1, "after {allowed} questions");
                    assert_eq!(world.listed(), (vec![1], vec![]));
                }
                Ok(report) => {
                    assert_eq!(report.manifest.generation, 2);
                    break;
                }
                Err(error) => panic!("after {allowed} questions: {error}"),
            }
            allowed += 1;
        }
        assert!(allowed > 5, "only {allowed} points to cancel");
    }

    #[test]
    fn an_unsuitable_directory_is_refused_unchanged() {
        let world = World::new();
        let base = world.temp.path().canonicalize().unwrap();
        let limits = BackupLimits {
            keep: 1,
            max_total_bytes: 1 << 30,
        };
        let refused = |directory: &Path| {
            create_backup(&world.root, directory, limits, &|| false)
                .unwrap_err()
                .code()
        };
        let not_made = |directory: &Path| {
            let error = create_backup_directory(&world.root, directory).unwrap_err();
            assert_eq!(error.code(), "destination-unusable", "{error}");
            assert!(!directory.exists());
        };
        assert_eq!(refused(Path::new("backups")), "destination-unusable");
        not_made(Path::new("backups"));
        not_made(&base.join("missing/backups"));
        let inside = world.root.join("backups");
        not_made(&inside);
        fs::DirBuilder::new().mode(0o700).create(&inside).unwrap();
        assert_eq!(refused(&inside), "destination-unusable");
        assert!(names(&inside).is_empty());
        // As long as the backup disk is not mounted, a run makes nothing.
        let unmounted = base.join("unmounted");
        assert_eq!(refused(&unmounted), "destination-unusable");
        assert!(!unmounted.exists());
        create_backup_directory(&world.root, &unmounted).unwrap();
        assert_eq!(mode(&unmounted), 0o700);
        create_backup_directory(&world.root, &unmounted).unwrap();
        let file = base.join("file");
        fs::write(&file, "kept").unwrap();
        assert_eq!(refused(&file), "destination-unusable");
        assert_eq!(fs::read(&file).unwrap(), b"kept");
        let shared = base.join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o770)).unwrap();
        assert_eq!(refused(&shared), "destination-unusable");
        assert_eq!(mode(&shared), 0o770);
        let link = base.join("link");
        symlink(&shared, &link).unwrap();
        assert_eq!(refused(&link), "destination-unusable");
        assert!(names(&shared).is_empty());

        // Another store changes nothing here, not even what looks abandoned.
        world.back_up(1).unwrap();
        fs::create_dir(world.backups.join(format!("{UNFINISHED_PREFIX}2-1"))).unwrap();
        let before = names(&world.backups);
        let other = World::new();
        let error = create_backup(&other.root, &world.backups, limits, &|| false).unwrap_err();
        assert_eq!(error.code(), "foreign-destination");
        assert_eq!(names(&world.backups), before);
        let held = File::open(&world.backups).unwrap();
        held.lock().unwrap();
        assert_eq!(refused(&world.backups), "destination-unusable");
        assert_eq!(
            world.verify(None).unwrap_err().code(),
            "destination-unusable"
        );
        drop(held);
        assert_eq!(world.listed(), (vec![1], vec![]));
        assert!(matches!(
            create_backup(&base.join("nowhere"), &world.backups, limits, &|| false),
            Err(BackupError::Source(_))
        ));
    }

    #[test]
    fn only_the_owner_of_the_store_makes_backups() {
        assert_eq!(check_user(1000, 1000), Ok(()));
        for (owner, user) in [(1000, 0), (0, 1000), (1000, 1001)] {
            let error = check_user(owner, user).unwrap_err();
            assert_eq!(error.code(), "source-unavailable");
            assert!(error.to_string().contains(&format!("user {owner},")));
        }
    }

    /// A process started meanwhile can keep the descriptor for a moment.
    #[test]
    fn a_finished_run_frees_the_directory_even_if_its_descriptor_lives_on() {
        let world = World::new();
        let place = BackupDirectory::claim(&world.backups, &world.root).unwrap();
        let inherited = place._held.0.try_clone().unwrap();
        assert_eq!(world.back_up(1).unwrap_err().code(), "destination-unusable");
        drop(place);
        world.back_up(1).unwrap();
        drop(inherited);
    }

    #[test]
    fn leftovers_of_a_killed_run_are_cleared_but_nothing_else() {
        let world = World::new();
        world.back_up(2).unwrap();
        // Killed while copying, and killed while removing an old generation.
        for (name, file) in [("2-1", BACKUP_DATABASE), ("retired-0", BACKUP_DATABASE)] {
            let leftover = world.backups.join(format!("{UNFINISHED_PREFIX}{name}"));
            fs::create_dir(&leftover).unwrap();
            fs::write(leftover.join(file), "half a copy").unwrap();
        }
        fs::write(world.backups.join("notes.txt"), "mine").unwrap();
        let report = world.back_up(2).unwrap();
        assert_eq!(report.manifest.generation, 2);
        assert!(report.problems.is_empty(), "{:?}", report.problems);
        assert_eq!(world.names().len(), 3);

        // A file no backup writes stays, and a link is not followed. Both are
        // reported each time, and the backups go on.
        let strange = world.backups.join(format!("{UNFINISHED_PREFIX}strange"));
        fs::create_dir(&strange).unwrap();
        fs::write(strange.join("precious"), "mine").unwrap();
        let elsewhere = world.temp.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::write(elsewhere.join(BACKUP_DATABASE), "mine").unwrap();
        let link = world.backups.join(format!("{UNFINISHED_PREFIX}link"));
        symlink(&elsewhere, &link).unwrap();
        for generation in 3..=4 {
            let report = world.back_up(2).unwrap();
            assert_eq!(report.manifest.generation, generation);
            assert_eq!((report.kept, report.retired), (2, 1));
            assert_eq!(report.problems.len(), 2, "{:?}", report.problems);
        }
        assert_eq!(fs::read(strange.join("precious")).unwrap(), b"mine");
        assert_eq!(names(&elsewhere), [BACKUP_DATABASE]);
        assert_eq!(world.failure(), None);
    }

    #[test]
    fn a_generation_link_cannot_evict_a_copy_or_overwrite_a_retired_link() {
        let world = World::new();
        world.back_up(2).unwrap();
        let link = generation_path(&world.backups, 2);
        let target = world.temp.path().join("unavailable");
        symlink(&target, &link).unwrap();
        let report = world.back_up(2).unwrap();
        assert_eq!((report.kept, report.retired, report.unusable), (2, 0, 1));
        assert_eq!(world.listed(), (vec![1, 3], vec![2]));
        let prior = world
            .backups
            .join(format!("{UNFINISHED_PREFIX}retired-{:020}", 2));
        let original = world.temp.path().join("prior");
        symlink(&original, &prior).unwrap();
        let report = world.back_up(2).unwrap();
        assert_eq!((report.kept, report.retired, report.unusable), (2, 1, 1));
        assert_eq!(world.listed(), (vec![3, 4], vec![2]));
        assert_eq!(fs::read_link(link).unwrap(), target);
        assert_eq!(fs::read_link(prior).unwrap(), original);
    }

    #[test]
    fn a_stray_file_or_link_in_an_old_generation_stops_neither_backups_nor_bounds() {
        let world = World::new();
        for _ in 0..3 {
            world.back_up(3).unwrap();
        }
        let generation = |number| generation_path(&world.backups, number);
        fs::write(generation(1).join("notes"), "mine").unwrap();
        let moved = world.temp.path().join("moved");
        fs::rename(generation(2), &moved).unwrap();
        symlink(&moved, generation(2)).unwrap();
        assert_eq!(world.listed(), (vec![1, 3], vec![2]));
        assert!(world.verify(Some(2)).is_err());

        // Both leave the list. Only what a backup wrote here is removed.
        let report = world.back_up(2).unwrap();
        assert_eq!((report.kept, report.retired), (2, 2));
        assert_eq!(report.unusable, 0);
        assert_eq!(report.problems.len(), 2, "{:?}", report.problems);
        assert_eq!(world.listed(), (vec![3, 4], vec![]));
        let retired = world
            .backups
            .join(format!("{UNFINISHED_PREFIX}retired-{:020}", 1));
        assert_eq!(names(&retired), ["notes"]);
        let link = world
            .backups
            .join(format!("{UNFINISHED_PREFIX}retired-{:020}", 2));
        assert_eq!(fs::read_link(&link).unwrap(), moved);
        assert_eq!(names(&moved), [BACKUP_MANIFEST, BACKUP_DATABASE]);
        let report = world.back_up(2).unwrap();
        assert_eq!((report.kept, report.retired), (2, 1));
        assert_eq!(report.problems.len(), 2, "{:?}", report.problems);
        assert_eq!(fs::read(retired.join("notes")).unwrap(), b"mine");
        assert_eq!(fs::read_link(link).unwrap(), moved);
        assert_eq!(names(&moved), [BACKUP_MANIFEST, BACKUP_DATABASE]);
        fs::rename(&retired, world.temp.path().join("handled")).unwrap();
        assert_eq!(world.back_up(2).unwrap().problems.len(), 1);
    }

    #[test]
    fn a_manifest_is_read_exactly_or_not_at_all() {
        let world = World::new();
        let manifest = world.back_up(1).unwrap().manifest;
        let text = manifest.encode();
        assert_eq!(BackupManifest::decode(&text), Ok(manifest.clone()));
        let lines: Vec<&str> = text.lines().collect();
        for missing in 0..lines.len() {
            let mut cut = lines.clone();
            cut.remove(missing);
            let cut = cut.join("\n") + "\n";
            assert!(BackupManifest::decode(&cut).is_err(), "without {missing}");
        }
        for changed in [
            format!("{text}extra=1\n"),
            text.trim_end().to_owned(),
            text.replace("generation=1\n", "generation=01\n"),
            text.replace("backend=rusqlite", "backend=fsqlite"),
            String::new(),
        ] {
            assert!(BackupManifest::decode(&changed).is_err(), "{changed}");
        }

        // An intact backup from another version says so instead of "damaged".
        let mut older = manifest;
        older.facts.schema_version = SCHEMA_VERSION - 1;
        let path = generation_path(&world.backups, 1).join(BACKUP_MANIFEST);
        fs::write(path, older.encode()).unwrap();
        assert_eq!(
            world.verify(None).unwrap_err(),
            BackupError::OtherSchema {
                found: SCHEMA_VERSION - 1
            }
        );
    }

    #[test]
    fn some_disk_space_is_left_for_everybody_else() {
        assert_eq!(check_space(10, FREE_SPACE_FLOOR + 10), Ok(()));
        assert_eq!(
            check_space(10, FREE_SPACE_FLOOR + 9),
            Err(BackupError::NoSpace {
                needed: FREE_SPACE_FLOOR + 10,
                available: FREE_SPACE_FLOOR + 9
            })
        );
        assert!(check_space(u64::MAX, u64::MAX - 1).is_err());
    }
}
