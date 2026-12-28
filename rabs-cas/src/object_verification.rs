//! Bounded, read-only observations of one object's recorded replicas.
//!
//! The caller supplies one pinned metadata inspection snapshot. Payload bytes
//! are observed separately through held file descriptors; a changed file or
//! pathname is never reported as verified or corrupt. No quarantine, location,
//! receipt, pin or serving state is changed. These observations cannot authorize
//! serving, repair or quarantine release.

use crate::digest_set::ATP_OBJECT_CONTENT_DOMAIN;
use crate::metadata_store::{RabsMetadataStore, SqlValue, StoreError};
use std::fmt;
use std::path::Path;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::path::{Component, PathBuf};

pub const DEFAULT_MAX_REPLICAS: usize = 32;
pub const DEFAULT_MAX_READ_BYTES: u64 = 64 << 20;
pub const MAX_REPLICAS: usize = 256;
pub const MAX_READ_BYTES: u64 = 1 << 30;
const MAX_PATH_BYTES: usize = 4096;
const MAX_PROFILE_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyLimits {
    pub max_replicas: usize,
    /// Total bytes actually read from payload files, including pack headers
    /// and indexes. Metadata queries and filesystem stat calls are separate.
    pub max_read_bytes: u64,
}

impl Default for VerifyLimits {
    fn default() -> Self {
        Self {
            max_replicas: DEFAULT_MAX_REPLICAS,
            max_read_bytes: DEFAULT_MAX_READ_BYTES,
        }
    }
}

impl VerifyLimits {
    pub fn validate(self) -> Result<(), VerifyError> {
        if self.max_replicas > MAX_REPLICAS {
            return Err(VerifyError::InvalidLimits(
                "at most 256 replicas may be inspected",
            ));
        }
        if self.max_read_bytes > MAX_READ_BYTES {
            return Err(VerifyError::InvalidLimits("at most 1 GiB may be read"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// The raw object or selected pack member matches the logical ATP key.
    VerifiedLogical,
    /// Encoded bytes match their H030 representation checksum. The logical
    /// object was not decoded or verified, even when this outcome is returned.
    VerifiedRepresentation,
    Corrupt,
    Missing,
    Unreadable,
    Changed,
    Unsupported,
    BudgetExhausted,
}

impl VerifyOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedLogical => "verified-logical",
            Self::VerifiedRepresentation => "verified-representation",
            Self::Corrupt => "corrupt",
            Self::Missing => "missing",
            Self::Unreadable => "unreadable",
            Self::Changed => "changed",
            Self::Unsupported => "unsupported",
            Self::BudgetExhausted => "budget-exhausted",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicaVerification {
    pub store_path: String,
    pub encoding_profile: String,
    /// Preserves either a legacy location flag or a scoped location hold.
    pub quarantined: bool,
    pub outcome: VerifyOutcome,
    pub read_bytes: u64,
    pub detail: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub object_key: String,
    pub known_object: bool,
    pub logical_quarantined: bool,
    /// Additional metadata rows exist beyond the caller's replica bound.
    pub replicas_truncated: bool,
    pub read_bytes: u64,
    pub replicas: Vec<ReplicaVerification>,
}

/// A recorded replica, without opening or hashing its payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicaStat {
    pub store_path: String,
    pub encoding_profile: String,
    pub verified_seq: Option<u64>,
    pub durable: bool,
    pub quarantined: bool,
}

/// Object metadata from one inspection snapshot. Counts include every recorded
/// replica even when the caller requests no replica details. These are stored
/// observations, not proof that a payload still exists or may be served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectStatReport {
    pub object_key: String,
    pub logical_size: Option<u64>,
    pub logical_quarantined: bool,
    pub replicas_total: u64,
    pub replicas_durable: u64,
    pub replicas_quarantined: u64,
    pub replicas_truncated: bool,
    pub replicas: Vec<ReplicaStat>,
}

#[derive(Debug)]
pub enum VerifyError {
    InvalidObjectKey,
    InvalidLimits(&'static str),
    InvalidMetadata(&'static str),
    Store(StoreError),
    Root(std::io::Error),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidObjectKey => write!(
                f,
                "expected {ATP_OBJECT_CONTENT_DOMAIN}: followed by 64 lowercase hexadecimal digits"
            ),
            Self::InvalidLimits(detail) => write!(f, "invalid object verification limit: {detail}"),
            Self::InvalidMetadata(detail) => {
                write!(f, "invalid object verification metadata: {detail}")
            }
            Self::Store(error) => write!(f, "cannot inspect object metadata: {error}"),
            Self::Root(error) => write!(f, "cannot inspect CAS root: {error}"),
        }
    }
}

impl std::error::Error for VerifyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(error) => Some(error),
            Self::Root(error) => Some(error),
            _ => None,
        }
    }
}

impl From<StoreError> for VerifyError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// Validate before opening a store. No alternate digest domain can be treated
/// as native logical-object identity, and SQL keys retain canonical spelling.
pub fn validate_object_key(key: &str) -> Result<(), VerifyError> {
    let valid = key
        .strip_prefix(ATP_OBJECT_CONTENT_DOMAIN)
        .and_then(|rest| rest.strip_prefix(':'))
        .is_some_and(canonical_hex);
    if valid {
        Ok(())
    } else {
        Err(VerifyError::InvalidObjectKey)
    }
}

fn canonical_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Inspect recorded object size, replica state and verification sequence
/// without touching payloads. The caller must hold a pinned read snapshot,
/// such as `SqlMetadataStore::open_inspection`.
pub fn stat_object(
    store: &mut dyn RabsMetadataStore,
    object_key: &str,
    max_replicas: usize,
) -> Result<ObjectStatReport, VerifyError> {
    validate_object_key(object_key)?;
    stat_in_domain(store, object_key, ATP_OBJECT_CONTENT_DOMAIN, max_replicas)
}

// Recovery also encounters bundle roots. Their typed digest has its own
// framing, so never reinterpret one as a logical ATP object.
pub(crate) fn stat_in_domain(
    store: &mut dyn RabsMetadataStore,
    object_key: &str,
    expected_domain: &'static str,
    max_replicas: usize,
) -> Result<ObjectStatReport, VerifyError> {
    VerifyLimits {
        max_replicas,
        max_read_bytes: 0,
    }
    .validate()?;
    let key = SqlValue::Text(object_key.to_owned());
    let objects = store.query(
        "SELECT substr(algo, 1, 129), substr(domain, 1, 129), \
         substr(bytes, 1, 33), logical_size FROM objects WHERE key = ?1",
        std::slice::from_ref(&key),
    )?;
    let logical_size = match objects.as_slice() {
        [] => None,
        [row] => {
            let [
                SqlValue::Text(algorithm),
                SqlValue::Text(domain),
                SqlValue::Blob(bytes),
                SqlValue::Int(size),
            ] = row.as_slice()
            else {
                return Err(VerifyError::InvalidMetadata("object row shape"));
            };
            let digest = rabs_protocol::result_identity::TypedDigest {
                algorithm: rabs_protocol::result_identity::DigestAlgorithm::Sha256V1,
                domain: expected_domain,
                bytes: bytes.as_slice().try_into().map_err(|_| {
                    VerifyError::InvalidMetadata("object digest must contain 32 bytes")
                })?,
            };
            if algorithm != "sha256-v1"
                || domain != expected_domain
                || crate::metadata_store::digest_key(&digest) != object_key
            {
                return Err(VerifyError::InvalidMetadata(
                    "object identity does not match its key",
                ));
            }
            Some(
                u64::try_from(*size)
                    .map_err(|_| VerifyError::InvalidMetadata("negative logical object size"))?,
            )
        }
        _ => return Err(VerifyError::InvalidMetadata("duplicate object identity")),
    };
    let logical_quarantined = !store
        .query(
            "SELECT 1 FROM quarantines WHERE scope = 'logical-object' AND subject = ?1 LIMIT 1",
            std::slice::from_ref(&key),
        )?
        .is_empty();
    let counts = store.query(
        "SELECT COUNT(*), COALESCE(SUM(l.durable = 1), 0), \
         COALESCE(SUM(l.quarantined = 1 OR EXISTS(SELECT 1 FROM quarantines q \
             WHERE q.scope = 'location' AND q.subject = l.store_path)), 0), \
         COALESCE(SUM(typeof(l.durable) != 'integer' OR l.durable NOT IN (0, 1) \
             OR typeof(l.quarantined) != 'integer' OR l.quarantined NOT IN (0, 1) \
             OR (l.verified_seq IS NOT NULL AND \
                 (typeof(l.verified_seq) != 'integer' OR l.verified_seq < 0))), 0) \
         FROM object_locations l WHERE l.object_key = ?1",
        std::slice::from_ref(&key),
    )?;
    let Some(
        [
            SqlValue::Int(total),
            SqlValue::Int(durable),
            SqlValue::Int(quarantined),
            SqlValue::Int(invalid),
        ],
    ) = counts.first().map(Vec::as_slice)
    else {
        return Err(VerifyError::InvalidMetadata("replica count row shape"));
    };
    if counts.len() != 1
        || *invalid != 0
        || *total < 0
        || *durable < 0
        || *quarantined < 0
        || durable > total
        || quarantined > total
    {
        return Err(VerifyError::InvalidMetadata(
            "invalid replica state or counts",
        ));
    }
    let rows = store.query(
        "SELECT substr(l.store_path, 1, 4097), substr(l.encoding, 1, 129), \
         l.verified_seq, l.durable, l.quarantined, EXISTS(SELECT 1 FROM quarantines q \
             WHERE q.scope = 'location' AND q.subject = l.store_path) \
         FROM object_locations l WHERE l.object_key = ?1 ORDER BY l.store_path LIMIT ?2",
        &[key, SqlValue::Int(max_replicas as i64)],
    )?;
    let mut replicas = Vec::with_capacity(rows.len());
    for row in rows {
        let [
            SqlValue::Text(path),
            SqlValue::Text(encoding),
            verified,
            SqlValue::Int(durable),
            SqlValue::Int(flag),
            SqlValue::Int(hold),
        ] = row.as_slice()
        else {
            return Err(VerifyError::InvalidMetadata("replica stat row shape"));
        };
        if path.len() > MAX_PATH_BYTES || encoding.len() > MAX_PROFILE_BYTES {
            return Err(VerifyError::InvalidMetadata(
                "replica path or profile exceeds its bound",
            ));
        }
        let verified_seq = match verified {
            SqlValue::Null => None,
            SqlValue::Int(seq) if *seq >= 0 => Some(*seq as u64),
            _ => {
                return Err(VerifyError::InvalidMetadata(
                    "invalid verification sequence",
                ));
            }
        };
        replicas.push(ReplicaStat {
            store_path: path.clone(),
            encoding_profile: encoding.clone(),
            verified_seq,
            durable: *durable == 1,
            quarantined: *flag == 1 || *hold == 1,
        });
    }
    Ok(ObjectStatReport {
        object_key: object_key.to_owned(),
        logical_size,
        logical_quarantined,
        replicas_total: *total as u64,
        replicas_durable: *durable as u64,
        replicas_quarantined: *quarantined as u64,
        replicas_truncated: (*total as u64) > replicas.len() as u64,
        replicas,
    })
}

/// Inspect the bounded recorded replica set without changing any store state.
/// Use `SqlMetadataStore::open_inspection` to keep all metadata in one existing
/// read-only snapshot, including a live daemon's WAL. A physical observation
/// is not an atomic snapshot of every replica and cannot release any hold.
pub fn verify_object(
    store: &mut dyn RabsMetadataStore,
    cas_root: &Path,
    object_key: &str,
    limits: VerifyLimits,
) -> Result<VerifyReport, VerifyError> {
    validate_object_key(object_key)?;
    limits.validate()?;
    let key = SqlValue::Text(object_key.to_owned());
    let known_object = !store
        .query(
            "SELECT 1 FROM objects WHERE key = ?1 LIMIT 1",
            std::slice::from_ref(&key),
        )?
        .is_empty();
    let logical_quarantined = !store
        .query(
            "SELECT 1 FROM quarantines WHERE scope = 'logical-object' AND subject = ?1 LIMIT 1",
            std::slice::from_ref(&key),
        )?
        .is_empty();
    // The extra row establishes truncation without a full result allocation.
    // SQL substr bounds even malformed stored strings before decoding them.
    let rows = store.query(
        "SELECT substr(l.store_path, 1, 4097), substr(l.encoding, 1, 129), \
         l.quarantined, EXISTS(SELECT 1 FROM quarantines q \
         WHERE q.scope = 'location' AND q.subject = l.store_path) \
         FROM object_locations l WHERE l.object_key = ?1 \
         ORDER BY l.store_path LIMIT ?2",
        &[key, SqlValue::Int((limits.max_replicas + 1) as i64)],
    )?;
    let replicas_truncated = rows.len() > limits.max_replicas;
    let mut replicas = Vec::with_capacity(rows.len().min(limits.max_replicas));
    for row in rows.into_iter().take(limits.max_replicas) {
        let [
            SqlValue::Text(path),
            SqlValue::Text(encoding),
            SqlValue::Int(flag),
            SqlValue::Int(hold),
        ] = row.as_slice()
        else {
            return Err(VerifyError::InvalidMetadata("replica row shape"));
        };
        if path.len() > MAX_PATH_BYTES || encoding.len() > MAX_PROFILE_BYTES {
            return Err(VerifyError::InvalidMetadata(
                "replica path or profile exceeds its bound",
            ));
        }
        if !matches!(*flag, 0 | 1) || !matches!(*hold, 0 | 1) {
            return Err(VerifyError::InvalidMetadata("invalid quarantine flag"));
        }
        replicas.push(ReplicaVerification {
            store_path: path.clone(),
            encoding_profile: encoding.clone(),
            quarantined: *flag != 0 || *hold != 0,
            outcome: VerifyOutcome::Unsupported,
            read_bytes: 0,
            detail: None,
        });
    }
    let mut budget = ReadBudget {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        remaining: limits.max_read_bytes,
        read: 0,
    };
    if !replicas.is_empty() {
        let root = cas_root.canonicalize().map_err(VerifyError::Root)?;
        if !root.is_dir() {
            return Err(VerifyError::InvalidMetadata("CAS root is not a directory"));
        }
        for replica in &mut replicas {
            let before = budget.read;
            let result = verify_replica(&root, object_key, replica, &mut budget);
            replica.read_bytes = budget.read - before;
            let observation = result.unwrap_or_else(|failure| failure);
            replica.outcome = observation.outcome;
            replica.detail = observation.detail;
        }
    }
    Ok(VerifyReport {
        object_key: object_key.to_owned(),
        known_object,
        logical_quarantined,
        replicas_truncated,
        read_bytes: budget.read,
        replicas,
    })
}

#[derive(Debug, Clone, Copy)]
struct Observation {
    outcome: VerifyOutcome,
    detail: Option<&'static str>,
}

impl Observation {
    const fn new(outcome: VerifyOutcome, detail: &'static str) -> Self {
        Self {
            outcome,
            detail: Some(detail),
        }
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    const fn verified(outcome: VerifyOutcome) -> Self {
        Self {
            outcome,
            detail: None,
        }
    }
}

struct ReadBudget {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    remaining: u64,
    read: u64,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn physical_path(root: &Path, locator: &str) -> Result<PathBuf, Observation> {
    let path = Path::new(locator);
    if locator.is_empty()
        || path
            .components()
            .any(|component| !matches!(component, Component::RootDir | Component::Normal(_)))
    {
        return Err(Observation::new(
            VerifyOutcome::Unsupported,
            "non-physical-locator",
        ));
    }
    let path = if path.is_absolute() {
        path.to_owned()
    } else {
        root.join(path)
    };
    if !path.starts_with(root) || path == root {
        return Err(Observation::new(
            VerifyOutcome::Unsupported,
            "outside-cas-root",
        ));
    }
    if matches!(
        path.strip_prefix(root).ok().and_then(Path::to_str),
        Some("meta.sqlite" | "meta.sqlite-wal" | "meta.sqlite-shm" | ".mount.lock")
    ) {
        return Err(Observation::new(
            VerifyOutcome::Unsupported,
            "store-control-file",
        ));
    }
    Ok(path)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn verify_replica(
    root: &Path,
    object_key: &str,
    replica: &ReplicaVerification,
    budget: &mut ReadBudget,
) -> Result<Observation, Observation> {
    let (physical, offset) = if replica.encoding_profile == crate::pack::PACK_PROFILE_V1 {
        let (path, offset) = crate::pack::parse_member_location(&replica.store_path).ok_or(
            Observation::new(VerifyOutcome::Corrupt, "malformed-pack-locator"),
        )?;
        (physical_path(root, path)?, Some(offset))
    } else {
        (physical_path(root, &replica.store_path)?, None)
    };
    let mut opened = native::ObservedFile::open(&physical)?;
    native::verify_opened(
        &mut opened,
        object_key,
        &replica.encoding_profile,
        offset,
        budget,
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn verify_replica(
    _root: &Path,
    _object_key: &str,
    _replica: &ReplicaVerification,
    _budget: &mut ReadBudget,
) -> Result<Observation, Observation> {
    Err(Observation::new(
        VerifyOutcome::Unsupported,
        "file-witness-unavailable",
    ))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use native::read_pack_payload;

#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(feature = "reference-sqlite", test)
))]
pub(crate) use native::read_recovery_payload;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod native {
    use super::*;
    use rustix::fs::{Mode, OFlags};
    use sha2::{Digest as _, Sha256};
    use std::fs::{File, Metadata};
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::fs::MetadataExt as _;

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Version {
        dev: u64,
        ino: u64,
        size: u64,
        mode: u32,
        uid: u32,
        gid: u32,
        links: u64,
        mtime: (i64, i64),
        ctime: (i64, i64),
    }

    impl Version {
        fn of(metadata: &Metadata) -> Self {
            Self {
                dev: metadata.dev(),
                ino: metadata.ino(),
                size: metadata.len(),
                mode: metadata.mode(),
                uid: metadata.uid(),
                gid: metadata.gid(),
                links: metadata.nlink(),
                mtime: (metadata.mtime(), metadata.mtime_nsec()),
                ctime: (metadata.ctime(), metadata.ctime_nsec()),
            }
        }
    }

    struct Directory {
        path: PathBuf,
        file: File,
        identity: (u64, u64, u32, u32, u32),
    }

    fn directory_identity(metadata: &Metadata) -> (u64, u64, u32, u32, u32) {
        (
            metadata.dev(),
            metadata.ino(),
            metadata.mode(),
            metadata.uid(),
            metadata.gid(),
        )
    }

    impl Directory {
        fn validate(&self) -> Result<(), Observation> {
            let held = self.file.metadata().map_err(|_| changed())?;
            let named = self.path.symlink_metadata().map_err(|_| changed())?;
            if !held.is_dir()
                || !named.is_dir()
                || directory_identity(&held) != self.identity
                || directory_identity(&named) != self.identity
            {
                return Err(changed());
            }
            Ok(())
        }
    }

    pub(super) struct ObservedFile {
        pub(super) file: File,
        path: PathBuf,
        version: Version,
        parents: Vec<Directory>,
    }

    fn changed() -> Observation {
        Observation::new(VerifyOutcome::Changed, "file-or-path-changed")
    }
    fn unreadable() -> Observation {
        Observation::new(VerifyOutcome::Unreadable, "file-io-failed")
    }
    fn unsupported() -> Observation {
        Observation::new(VerifyOutcome::Unsupported, "non-regular-or-symlink")
    }
    fn stat(path: &Path) -> Result<Metadata, Observation> {
        path.symlink_metadata().map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                Observation::new(VerifyOutcome::Missing, "path-absent")
            } else {
                unreadable()
            }
        })
    }

    impl ObservedFile {
        pub(super) fn open(path: &Path) -> Result<Self, Observation> {
            let parent = path.parent().ok_or_else(unsupported)?;
            let mut parents: Vec<Directory> = Vec::new();
            let mut prefix = PathBuf::new();
            let flags = OFlags::RDONLY
                | OFlags::DIRECTORY
                | OFlags::NOFOLLOW
                | OFlags::CLOEXEC
                | OFlags::NONBLOCK;
            for component in parent.components() {
                prefix.push(component.as_os_str());
                let metadata = stat(&prefix)?;
                if !metadata.is_dir() {
                    return Err(unsupported());
                }
                let descriptor = if let Some(prior) = parents.last() {
                    rustix::fs::openat(&prior.file, component.as_os_str(), flags, Mode::empty())
                } else {
                    rustix::fs::open(&prefix, flags, Mode::empty())
                }
                .map_err(|_| unreadable())?;
                let directory = Directory {
                    path: prefix.clone(),
                    file: File::from(descriptor),
                    identity: directory_identity(&metadata),
                };
                directory.validate()?;
                parents.push(directory);
            }
            let metadata = stat(path)?;
            if !metadata.is_file() || metadata.nlink() == 0 {
                return Err(unsupported());
            }
            let descriptor = rustix::fs::openat(
                &parents.last().ok_or_else(unsupported)?.file,
                path.file_name().ok_or_else(unsupported)?,
                OFlags::RDONLY
                    | OFlags::CLOEXEC
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::NOCTTY,
                Mode::empty(),
            )
            .map_err(|_| unreadable())?;
            let opened = Self {
                file: File::from(descriptor),
                path: path.to_owned(),
                version: Version::of(&metadata),
                parents,
            };
            opened.validate()?;
            Ok(opened)
        }

        fn validate(&self) -> Result<(), Observation> {
            let held = self.file.metadata().map_err(|_| changed())?;
            let named = self.path.symlink_metadata().map_err(|_| changed())?;
            if !held.is_file()
                || !named.is_file()
                || Version::of(&held) != self.version
                || Version::of(&named) != self.version
            {
                return Err(changed());
            }
            for parent in &self.parents {
                parent.validate()?;
            }
            Ok(())
        }
    }

    impl ReadBudget {
        fn read_exact(
            &mut self,
            file: &mut File,
            mut output: &mut [u8],
        ) -> Result<(), Observation> {
            if output.len() as u64 > self.remaining {
                return Err(Observation::new(
                    VerifyOutcome::BudgetExhausted,
                    "read-byte-limit",
                ));
            }
            while !output.is_empty() {
                let count = match file.read(output) {
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return Err(unreadable()),
                    Ok(0) => return Err(changed()),
                    Ok(count) => count,
                };
                self.remaining -= count as u64;
                self.read += count as u64;
                output = &mut output[count..];
            }
            Ok(())
        }

        fn hash(
            &mut self,
            file: &mut File,
            length: u64,
            domain: &str,
        ) -> Result<String, Observation> {
            if length > self.remaining {
                return Err(Observation::new(
                    VerifyOutcome::BudgetExhausted,
                    "read-byte-limit",
                ));
            }
            let mut hasher = Sha256::new();
            hasher.update((domain.len() as u64).to_be_bytes());
            hasher.update(domain.as_bytes());
            let mut remaining = length;
            let mut buffer = [0_u8; 64 * 1024];
            while remaining != 0 {
                let length = remaining.min(buffer.len() as u64) as usize;
                self.read_exact(file, &mut buffer[..length])?;
                hasher.update(&buffer[..length]);
                remaining -= length as u64;
            }
            Ok(rabs_protocol::raw_bytes::encode_hex(&hasher.finalize()))
        }
    }

    pub(super) fn verify_opened(
        opened: &mut ObservedFile,
        object_key: &str,
        encoding: &str,
        offset: Option<u64>,
        budget: &mut ReadBudget,
    ) -> Result<Observation, Observation> {
        let result = if encoding == crate::blob_store::RAW_PROFILE_V1 {
            let digest = budget.hash(
                &mut opened.file,
                opened.version.size,
                ATP_OBJECT_CONTENT_DOMAIN,
            );
            digest.map(|digest| {
                if object_key == format!("{ATP_OBJECT_CONTENT_DOMAIN}:{digest}") {
                    Observation::verified(VerifyOutcome::VerifiedLogical)
                } else {
                    Observation::new(VerifyOutcome::Corrupt, "logical-digest-mismatch")
                }
            })
        } else if encoding == crate::pack::PACK_PROFILE_V1 {
            verify_pack(opened, object_key, offset, budget)
        } else {
            verify_encoded(opened, object_key, encoding, budget)
        };
        // The recorded length bounds every read. A stable descriptor and full
        // path witness establish completion without an uncharged EOF probe.
        // Changed bytes must not be mistaken for a static checksum failure.
        opened.validate()?;
        result
    }

    // Both the inspector and the live reader must validate the complete
    // index, exact tiling and recorded offset before seeking to a member.
    fn seek_pack_member(
        opened: &mut ObservedFile,
        object_key: &str,
        offset: Option<u64>,
        budget: &mut ReadBudget,
    ) -> Result<u64, Observation> {
        let corrupt = || Observation::new(VerifyOutcome::Corrupt, "invalid-pack-index-or-locator");
        if opened.version.size < 20 {
            return Err(corrupt());
        }
        let mut header = [0_u8; 20];
        budget.read_exact(&mut opened.file, &mut header)?;
        if &header[..8] != crate::pack::PACK_MAGIC_V1 {
            return Err(corrupt());
        }
        let index_len = u64::from_be_bytes(header[12..20].try_into().map_err(|_| corrupt())?);
        if index_len > crate::pack::MAX_PACK_INDEX_BYTES {
            return Err(corrupt());
        }
        let payload_start = 20 + index_len;
        if payload_start > opened.version.size {
            return Err(corrupt());
        }
        if index_len > budget.remaining {
            return Err(Observation::new(
                VerifyOutcome::BudgetExhausted,
                "pack-index-read-limit",
            ));
        }
        let mut prefix = Vec::with_capacity(payload_start as usize);
        prefix.extend_from_slice(&header);
        prefix.resize(payload_start as usize, 0);
        budget.read_exact(&mut opened.file, &mut prefix[20..])?;
        let index = crate::pack::PackIndex::parse_prefix(&prefix, opened.version.size)
            .map_err(|_| corrupt())?;
        let member = index
            .members
            .binary_search_by(|member| member.key.as_str().cmp(object_key))
            .ok()
            .and_then(|position| index.members.get(position))
            .ok_or_else(corrupt)?;
        if Some(member.offset) != offset {
            return Err(corrupt());
        }
        let start = payload_start
            .checked_add(member.offset)
            .ok_or_else(corrupt)?;
        if start
            .checked_add(member.length)
            .is_none_or(|end| end > opened.version.size)
        {
            return Err(corrupt());
        }
        opened
            .file
            .seek(SeekFrom::Start(start))
            .map_err(|_| unreadable())?;
        Ok(member.length)
    }

    fn verify_pack(
        opened: &mut ObservedFile,
        object_key: &str,
        offset: Option<u64>,
        budget: &mut ReadBudget,
    ) -> Result<Observation, Observation> {
        let length = seek_pack_member(opened, object_key, offset, budget)?;
        let digest = budget.hash(&mut opened.file, length, ATP_OBJECT_CONTENT_DOMAIN)?;
        Ok(
            if object_key == format!("{ATP_OBJECT_CONTENT_DOMAIN}:{digest}") {
                Observation::verified(VerifyOutcome::VerifiedLogical)
            } else {
                Observation::new(VerifyOutcome::Corrupt, "logical-digest-mismatch")
            },
        )
    }

    /// Fetch untrusted bytes for the live CAS reader. It still verifies the
    /// typed digest and enforces quarantine. Only stable structural failures
    /// can identify a corrupt location. A racing replacement is unavailable.
    pub(crate) fn read_pack_payload(
        path: &Path,
        object: &rabs_protocol::result_identity::TypedDigest,
        offset: u64,
        maximum: u64,
    ) -> crate::blob_store::PackRead {
        use crate::blob_store::PackRead;
        let Ok(mut opened) = ObservedFile::open(path) else {
            return PackRead::Unavailable;
        };
        let limit = maximum
            .saturating_add(crate::pack::MAX_PACK_INDEX_BYTES)
            .saturating_add(64 << 20);
        if opened.version.size > limit {
            return PackRead::Unavailable;
        }
        let mut budget = ReadBudget {
            remaining: maximum.saturating_add(20 + crate::pack::MAX_PACK_INDEX_BYTES),
            read: 0,
        };
        let key = crate::metadata_store::digest_key(object);
        let result = read_member(&mut opened, &key, offset, maximum, &mut budget);
        if opened.validate().is_err() {
            return PackRead::Unavailable;
        }
        match result {
            Ok(bytes) => PackRead::Bytes(bytes),
            Err(error) if error.outcome == VerifyOutcome::Corrupt => PackRead::Corrupt,
            Err(_) => PackRead::Unavailable,
        }
    }

    pub(super) fn read_member(
        opened: &mut ObservedFile,
        key: &str,
        offset: u64,
        maximum: u64,
        budget: &mut ReadBudget,
    ) -> Result<Vec<u8>, Observation> {
        let length = seek_pack_member(opened, key, Some(offset), budget)?;
        if length > maximum {
            return Err(Observation::new(
                VerifyOutcome::BudgetExhausted,
                "member-read-limit",
            ));
        }
        let length = usize::try_from(length).map_err(|_| unsupported())?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(length).map_err(|_| unreadable())?;
        bytes.resize(length, 0);
        budget.read_exact(&mut opened.file, &mut bytes)?;
        Ok(bytes)
    }

    /// Return stable bytes from an isolated copy. The caller must still check
    /// logical length and identity, including after decoding a representation.
    #[cfg(any(feature = "reference-sqlite", test))]
    pub(crate) fn read_recovery_payload(
        path: &Path,
        key: &str,
        encoding: &str,
        offset: Option<u64>,
        maximum: u64,
    ) -> Result<Vec<u8>, VerifyOutcome> {
        let mut opened = ObservedFile::open(path).map_err(|error| error.outcome)?;
        if opened.version.links != 1 {
            return Err(VerifyOutcome::Unsupported);
        }
        let mut budget = ReadBudget {
            remaining: maximum + 20 + crate::pack::MAX_PACK_INDEX_BYTES,
            read: 0,
        };
        let result = (|| {
            if let Some(offset) = offset {
                return read_member(&mut opened, key, offset, maximum, &mut budget);
            }
            if opened.version.size > maximum {
                return Err(Observation::new(
                    VerifyOutcome::BudgetExhausted,
                    "file-read-limit",
                ));
            }
            if encoding == crate::blob_store::DEFLATE_PROFILE_V1 {
                let check = verify_encoded(&mut opened, key, encoding, &mut budget)?;
                if check.outcome != VerifyOutcome::VerifiedRepresentation {
                    return Err(check);
                }
                opened.file.rewind().map_err(|_| unreadable())?;
                budget.remaining = maximum;
            }
            let size = usize::try_from(opened.version.size).map_err(|_| unsupported())?;
            let mut bytes = Vec::new();
            bytes.try_reserve_exact(size).map_err(|_| unreadable())?;
            bytes.resize(size, 0);
            budget.read_exact(&mut opened.file, &mut bytes)?;
            Ok(bytes)
        })();
        opened.validate().map_err(|error| error.outcome)?;
        result.map_err(|error| error.outcome)
    }

    fn verify_encoded(
        opened: &mut ObservedFile,
        object_key: &str,
        encoding: &str,
        budget: &mut ReadBudget,
    ) -> Result<Observation, Observation> {
        let unsupported =
            || Observation::new(VerifyOutcome::Unsupported, "unbound-encoded-representation");
        if encoding.is_empty()
            || !encoding
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(unsupported());
        }
        let logical = object_key
            .strip_prefix(ATP_OBJECT_CONTENT_DOMAIN)
            .and_then(|rest| rest.strip_prefix(':'))
            .ok_or_else(unsupported)?;
        let expected_prefix = format!("{logical}.{encoding}.");
        let expected = opened
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix(&expected_prefix))
            .filter(|hex| canonical_hex(hex))
            .ok_or_else(unsupported)?
            .to_owned();
        let digest = budget.hash(
            &mut opened.file,
            opened.version.size,
            crate::blob_store::ENCODED_REPRESENTATION_DOMAIN,
        )?;
        Ok(if digest == expected {
            Observation::verified(VerifyOutcome::VerifiedRepresentation)
        } else {
            Observation::new(VerifyOutcome::Corrupt, "representation-digest-mismatch")
        })
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;
    use crate::blob_store::{
        BlobStoreLayout, DurabilityPolicy, PutLimits, put_encoded_representation,
        put_packed_members,
    };
    use crate::digest_set::{DigestRequest, digest_set};
    use crate::metadata_store::{
        QuarantineScope, RusqliteEngine, SqlEngine, SqlMetadataStore, digest_key,
    };
    use crate::startup_reconciliation::MountLock;
    use rabs_protocol::result_identity::TypedDigest;
    use std::fs;
    use std::os::unix::fs::symlink;

    fn store() -> (tempfile::TempDir, PathBuf, SqlMetadataStore<RusqliteEngine>) {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        // A tempdir follows the umask, and an exclusive mount refuses a
        // group-writable CAS root (umask 002 on the non-root workers).
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(root.join("blobs")).unwrap();
        let store =
            SqlMetadataStore::open(RusqliteEngine::open(&root.join("meta.sqlite")).unwrap())
                .unwrap();
        (directory, root, store)
    }

    fn id_for(bytes: &[u8]) -> TypedDigest {
        digest_set(bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id
    }

    fn record_raw(
        store: &mut dyn RabsMetadataStore,
        root: &Path,
        name: &str,
        object: &TypedDigest,
        bytes: &[u8],
    ) -> PathBuf {
        let path = root.join("blobs").join(name);
        fs::write(&path, bytes).unwrap();
        fs::File::open(&path).unwrap().sync_all().unwrap();
        store
            .record_object_location(
                object,
                bytes.len() as u64,
                path.to_str().unwrap(),
                Some(1),
                crate::blob_store::RAW_PROFILE_V1,
                true,
            )
            .unwrap();
        path
    }

    #[test]
    fn object_stat_reports_full_counts_from_one_snapshot_without_reading_payloads() {
        let (_directory, root, mut writer) = store();
        let object = id_for(b"logical bytes whose replicas need not exist for stat");
        let key = digest_key(&object);
        writer.record_object(&object, 55).unwrap();
        for (path, verified, durable) in [
            ("blobs/a", Some(10), true),
            ("blobs/b", Some(11), false),
            ("blobs/c", None, true),
        ] {
            writer
                .add_location(&object, path, verified, "raw-v1", durable)
                .unwrap();
        }
        writer
            .engine_mut()
            .execute(
                "UPDATE object_locations SET quarantined = 1 WHERE store_path = 'blobs/a'",
                &[],
            )
            .unwrap();
        writer
            .add_quarantine(QuarantineScope::Location, "blobs/b", "incident")
            .unwrap();
        writer
            .engine_mut()
            .execute(
                "UPDATE object_locations SET quarantined = 0 WHERE store_path = 'blobs/b'",
                &[],
            )
            .unwrap();
        writer
            .add_quarantine(QuarantineScope::LogicalObject, &key, "review")
            .unwrap();
        let _owner = MountLock::acquire(&root).unwrap();
        let mut reader = SqlMetadataStore::open_inspection(&root.join("meta.sqlite")).unwrap();
        writer
            .add_location(&object, "blobs/late", Some(12), "raw-v1", true)
            .unwrap();
        let before = writer.differential_snapshot().unwrap();

        let report = stat_object(&mut reader, &key, 2).unwrap();
        assert_eq!(report.logical_size, Some(55));
        assert!(report.logical_quarantined);
        assert_eq!(report.replicas_total, 3);
        assert_eq!(report.replicas_durable, 2);
        assert_eq!(report.replicas_quarantined, 2);
        assert!(report.replicas_truncated);
        assert_eq!(report.replicas.len(), 2);
        assert!(report.replicas.iter().all(|replica| replica.quarantined));
        assert_eq!(report.replicas[0].verified_seq, Some(10));
        assert!(!report.replicas[1].durable);
        let counts_only = stat_object(&mut reader, &key, 0).unwrap();
        assert_eq!(counts_only.replicas_total, 3);
        assert_eq!(counts_only.replicas_quarantined, 2);
        assert!(counts_only.replicas.is_empty());
        assert!(counts_only.replicas_truncated);
        assert!(root.join("blobs").read_dir().unwrap().next().is_none());
        assert_eq!(writer.differential_snapshot().unwrap(), before);
    }

    #[test]
    fn object_stat_distinguishes_unknown_empty_and_invalid_metadata() {
        let (_directory, _root, mut writer) = store();
        let object = id_for(b"");
        let key = digest_key(&object);
        let unknown = stat_object(&mut writer, &key, 0).unwrap();
        assert_eq!(unknown.logical_size, None);
        assert_eq!(unknown.replicas_total, 0);
        assert!(!unknown.replicas_truncated);
        writer.record_object(&object, 0).unwrap();
        assert_eq!(
            stat_object(&mut writer, &key, 0).unwrap().logical_size,
            Some(0)
        );
        assert!(stat_object(&mut writer, &key, MAX_REPLICAS + 1).is_err());
        assert!(stat_object(&mut writer, "invalid", 0).is_err());

        writer
            .engine_mut()
            .execute("UPDATE objects SET logical_size = -1", &[])
            .unwrap();
        assert!(matches!(
            stat_object(&mut writer, &key, 0),
            Err(VerifyError::InvalidMetadata(_))
        ));
        writer.record_object(&object, 0).unwrap();
        writer
            .engine_mut()
            .execute("UPDATE objects SET bytes = zeroblob(32)", &[])
            .unwrap();
        assert!(matches!(
            stat_object(&mut writer, &key, 0),
            Err(VerifyError::InvalidMetadata(_))
        ));
        writer.record_object(&object, 0).unwrap();
        writer
            .add_location(&object, "blobs/missing", Some(1), "raw-v1", true)
            .unwrap();
        writer
            .engine_mut()
            .execute("UPDATE object_locations SET durable = 2", &[])
            .unwrap();
        // A zero presentation limit cannot hide invalid state in the totals.
        assert!(matches!(
            stat_object(&mut writer, &key, 0),
            Err(VerifyError::InvalidMetadata(_))
        ));
    }

    #[test]
    fn object_verification_validates_keys_limits_and_zero_bounds() {
        let (_directory, root, mut writer) = store();
        let bytes = b"bounded raw payload";
        let object = id_for(bytes);
        let key = digest_key(&object);
        record_raw(&mut writer, &root, "payload", &object, bytes);
        for invalid in [
            "",
            "00",
            "rabs.encoded-representation.sha256.v1:00",
            &key.to_uppercase(),
        ] {
            assert!(validate_object_key(invalid).is_err(), "{invalid}");
        }
        assert!(
            VerifyLimits {
                max_replicas: MAX_REPLICAS + 1,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            VerifyLimits {
                max_read_bytes: MAX_READ_BYTES + 1,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        let before = writer.differential_snapshot().unwrap();
        let no_replicas = verify_object(
            &mut writer,
            &root,
            &key,
            VerifyLimits {
                max_replicas: 0,
                max_read_bytes: 0,
            },
        )
        .unwrap();
        assert!(no_replicas.known_object);
        assert!(no_replicas.replicas_truncated);
        assert!(no_replicas.replicas.is_empty());
        assert_eq!(no_replicas.read_bytes, 0);
        let no_bytes = verify_object(
            &mut writer,
            &root,
            &key,
            VerifyLimits {
                max_replicas: 1,
                max_read_bytes: 0,
            },
        )
        .unwrap();
        assert_eq!(no_bytes.read_bytes, 0);
        assert_eq!(no_bytes.replicas[0].outcome, VerifyOutcome::BudgetExhausted);
        assert!(!no_bytes.replicas_truncated);
        let exact = verify_object(
            &mut writer,
            &root,
            &key,
            VerifyLimits {
                max_replicas: 1,
                max_read_bytes: bytes.len() as u64,
            },
        )
        .unwrap();
        assert_eq!(exact.replicas[0].outcome, VerifyOutcome::VerifiedLogical);
        assert_eq!(exact.read_bytes, bytes.len() as u64);
        assert_eq!(writer.differential_snapshot().unwrap(), before);

        let empty = id_for(&[]);
        record_raw(&mut writer, &root, "empty", &empty, &[]);
        let empty = verify_object(
            &mut writer,
            &root,
            &digest_key(&empty),
            VerifyLimits {
                max_replicas: 1,
                max_read_bytes: 0,
            },
        )
        .unwrap();
        assert_eq!(empty.replicas[0].outcome, VerifyOutcome::VerifiedLogical);
        assert_eq!(empty.read_bytes, 0);
        let unknown = verify_object(
            &mut writer,
            &root,
            &digest_key(&id_for(b"unknown")),
            VerifyLimits::default(),
        )
        .unwrap();
        assert!(!unknown.known_object);
        assert!(unknown.replicas.is_empty());
    }

    #[test]
    fn object_verification_reads_a_live_wal_snapshot_without_changing_holds_or_rows() {
        let (_directory, root, mut writer) = store();
        let bytes = b"verified raw contents";
        let object = id_for(bytes);
        let key = digest_key(&object);
        let raw = record_raw(&mut writer, &root, "00-raw", &object, bytes);
        let corrupt = root.join("blobs/01-corrupt");
        fs::write(&corrupt, b"wrong").unwrap();
        writer
            .add_location(&object, corrupt.to_str().unwrap(), Some(1), "raw-v1", true)
            .unwrap();
        let missing = root.join("blobs/02-missing");
        writer
            .add_location(&object, missing.to_str().unwrap(), Some(1), "raw-v1", true)
            .unwrap();
        let linked = root.join("blobs/03-link");
        symlink(&raw, &linked).unwrap();
        writer
            .add_location(&object, linked.to_str().unwrap(), Some(1), "raw-v1", true)
            .unwrap();
        let directory = root.join("blobs/04-directory");
        fs::create_dir(&directory).unwrap();
        writer
            .add_location(
                &object,
                directory.to_str().unwrap(),
                Some(1),
                "raw-v1",
                true,
            )
            .unwrap();
        // Historical flag-only damage predates scoped incident records.
        writer
            .engine_mut()
            .execute(
                "UPDATE object_locations SET quarantined = 1 WHERE store_path = ?1",
                &[SqlValue::Text(raw.to_str().unwrap().to_owned())],
            )
            .unwrap();
        writer
            .add_quarantine(
                QuarantineScope::Location,
                corrupt.to_str().unwrap(),
                "manual-review",
            )
            .unwrap();
        writer
            .engine_mut()
            .execute(
                "UPDATE object_locations SET quarantined = 0 WHERE store_path = ?1",
                &[SqlValue::Text(corrupt.to_str().unwrap().to_owned())],
            )
            .unwrap();
        writer
            .add_quarantine(QuarantineScope::LogicalObject, &key, "logical-review")
            .unwrap();
        let original = writer.differential_snapshot().unwrap();
        let _owner = MountLock::acquire(&root).unwrap();
        let mut reader = SqlMetadataStore::open_inspection(&root.join("meta.sqlite")).unwrap();
        let late = root.join("blobs/05-later");
        fs::write(&late, bytes).unwrap();
        writer
            .add_location(&object, late.to_str().unwrap(), Some(2), "raw-v1", true)
            .unwrap();
        let current = writer.differential_snapshot().unwrap();
        let report = verify_object(&mut reader, &root, &key, VerifyLimits::default()).unwrap();
        assert!(report.logical_quarantined);
        assert_eq!(
            report
                .replicas
                .iter()
                .map(|replica| replica.outcome)
                .collect::<Vec<_>>(),
            [
                VerifyOutcome::VerifiedLogical,
                VerifyOutcome::Corrupt,
                VerifyOutcome::Missing,
                VerifyOutcome::Unsupported,
                VerifyOutcome::Unsupported
            ]
        );
        assert!(
            report.replicas[0].quarantined,
            "legacy flag remains visible"
        );
        assert!(
            report.replicas[1].quarantined,
            "scoped hold remains visible without its flag"
        );
        assert_eq!(report.read_bytes, bytes.len() as u64 + 5);
        assert_eq!(
            report.read_bytes,
            report
                .replicas
                .iter()
                .map(|replica| replica.read_bytes)
                .sum::<u64>()
        );
        assert_eq!(reader.differential_snapshot().unwrap(), original);
        assert_eq!(writer.differential_snapshot().unwrap(), current);
        assert_eq!(fs::read(raw).unwrap(), bytes);
        assert_eq!(fs::read(corrupt).unwrap(), b"wrong");
        assert!(
            fs::symlink_metadata(linked)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn object_verification_pack_reads_only_its_index_and_selected_member() {
        let (_directory, root, mut writer) = store();
        let layout = BlobStoreLayout::open(&root.join("blobs")).unwrap();
        let bytes = b"selected member";
        let selected = id_for(bytes);
        let other_bytes = vec![42_u8; 1 << 20];
        let other = id_for(&other_bytes);
        let packed = put_packed_members(
            &layout,
            &mut writer,
            &[(selected.clone(), bytes.as_slice()), (other, &other_bytes)],
            DurabilityPolicy::FULL,
        )
        .unwrap();
        let packed_bytes = fs::read(&packed.pack_path).unwrap();
        let prefix_len = 20 + u64::from_be_bytes(packed_bytes[12..20].try_into().unwrap());
        let needed = prefix_len + bytes.len() as u64;
        assert!(packed_bytes.len() as u64 > needed);
        let key = digest_key(&selected);
        let before = writer.differential_snapshot().unwrap();
        let report = verify_object(
            &mut writer,
            &root,
            &key,
            VerifyLimits {
                max_replicas: 1,
                max_read_bytes: needed,
            },
        )
        .unwrap();
        assert_eq!(report.replicas[0].outcome, VerifyOutcome::VerifiedLogical);
        assert_eq!(report.read_bytes, needed);
        for (maximum, read) in [(19, 0), (20, 20), (needed - 1, prefix_len)] {
            let report = verify_object(
                &mut writer,
                &root,
                &key,
                VerifyLimits {
                    max_replicas: 1,
                    max_read_bytes: maximum,
                },
            )
            .unwrap();
            assert_eq!(report.replicas[0].outcome, VerifyOutcome::BudgetExhausted);
            assert_eq!(report.read_bytes, read);
            assert!(report.read_bytes <= maximum);
        }
        assert_eq!(writer.differential_snapshot().unwrap(), before);
        let locator = writer
            .reconciliation_scan()
            .unwrap()
            .into_iter()
            .find(|row| row.object_key == key)
            .unwrap()
            .store_path;
        let (_, offset) = crate::pack::parse_member_location(&locator).unwrap();
        let path = Path::new(&packed.pack_path);
        let mut opened = native::ObservedFile::open(path).unwrap();
        let mut budget = ReadBudget {
            remaining: needed,
            read: 0,
        };
        let member =
            native::read_member(&mut opened, &key, offset, bytes.len() as u64, &mut budget)
                .unwrap();
        assert_eq!(member, bytes);
        assert_eq!(budget.read, needed);
        assert_eq!(budget.remaining, 0);
        use crate::blob_store::PackRead;
        assert!(matches!(
            read_pack_payload(path, &selected, offset, bytes.len() as u64 - 1),
            PackRead::Unavailable
        ));
        assert!(matches!(
            read_pack_payload(path, &selected, offset + 1, bytes.len() as u64),
            PackRead::Corrupt
        ));
        let wrong_offset = format!("{}#{}", packed.pack_path, offset + 1);
        writer
            .add_location(
                &selected,
                &wrong_offset,
                Some(1),
                crate::pack::PACK_PROFILE_V1,
                true,
            )
            .unwrap();
        let malformed = root.join("blobs/00-malformed-pack");
        let mut malformed_bytes = packed_bytes.clone();
        malformed_bytes.push(0);
        fs::write(&malformed, malformed_bytes).unwrap();
        assert!(matches!(
            read_pack_payload(&malformed, &selected, offset, bytes.len() as u64),
            PackRead::Corrupt
        ));
        writer
            .add_location(
                &selected,
                &format!("{}#{offset}", malformed.display()),
                Some(1),
                crate::pack::PACK_PROFILE_V1,
                true,
            )
            .unwrap();
        let before = writer.differential_snapshot().unwrap();
        let report = verify_object(&mut writer, &root, &key, VerifyLimits::default()).unwrap();
        assert_eq!(
            report
                .replicas
                .iter()
                .filter(|replica| replica.outcome == VerifyOutcome::Corrupt)
                .count(),
            2
        );
        assert_eq!(
            report
                .replicas
                .iter()
                .filter(|replica| replica.outcome == VerifyOutcome::VerifiedLogical)
                .count(),
            1
        );
        assert_eq!(writer.differential_snapshot().unwrap(), before);
        assert_eq!(fs::read(packed.pack_path).unwrap(), packed_bytes);
    }

    #[test]
    fn object_verification_encoded_checksum_is_never_logical_verification() {
        let (_directory, root, mut writer) = store();
        let layout = BlobStoreLayout::open(&root.join("blobs")).unwrap();
        let bytes = b"logical bytes with a different representation";
        let object = id_for(bytes);
        let encoded: Vec<u8> = bytes.iter().rev().copied().collect();
        // A real H030 stored representation using an explicit reversible test
        // codec. No installed zstd/deflate decoder is being impersonated.
        let (representation, _) = put_encoded_representation(
            &layout,
            &mut writer,
            &object,
            "fixture-reversed-v1",
            &mut encoded.as_slice(),
            &|bytes| Ok(bytes.iter().rev().copied().collect()),
            PutLimits::default(),
            DurabilityPolicy::FULL,
        )
        .unwrap();
        let path = layout.published_path(
            &object,
            &representation.storage_profile,
            &representation.encoded_digest,
        );
        let key = digest_key(&object);
        let before = writer.differential_snapshot().unwrap();
        let limits = VerifyLimits {
            max_replicas: 1,
            max_read_bytes: encoded.len() as u64,
        };
        let report = verify_object(&mut writer, &root, &key, limits).unwrap();
        assert_eq!(
            report.replicas[0].outcome,
            VerifyOutcome::VerifiedRepresentation
        );
        assert_eq!(report.read_bytes, encoded.len() as u64);
        assert_eq!(writer.differential_snapshot().unwrap(), before);
        let mut corrupt = encoded.clone();
        corrupt[0] ^= 0xff;
        fs::write(&path, &corrupt).unwrap();
        let report = verify_object(&mut writer, &root, &key, limits).unwrap();
        assert_eq!(report.replicas[0].outcome, VerifyOutcome::Corrupt);
        assert_eq!(writer.differential_snapshot().unwrap(), before);
        assert_eq!(fs::read(path).unwrap(), corrupt);
        let unbound = root.join("blobs/00-unbound-encoded");
        fs::write(&unbound, &encoded).unwrap();
        writer
            .add_location(
                &object,
                unbound.to_str().unwrap(),
                Some(1),
                "unknown-profile",
                true,
            )
            .unwrap();
        let report = verify_object(&mut writer, &root, &key, limits).unwrap();
        assert_eq!(report.replicas[0].outcome, VerifyOutcome::Unsupported);
        assert_eq!(report.read_bytes, 0);
        assert!(report.replicas_truncated);
    }

    #[test]
    fn object_verification_live_file_changes_cannot_become_verified_or_corrupt() {
        for change in ["same-size", "growth", "replacement", "parent-replacement"] {
            let directory = tempfile::tempdir().unwrap();
            let root = directory.path().canonicalize().unwrap();
            fs::create_dir(root.join("blobs")).unwrap();
            let path = root.join("blobs/payload");
            let bytes = b"held original bytes";
            fs::write(&path, bytes).unwrap();
            let mut opened = native::ObservedFile::open(&path).unwrap();
            match change {
                "same-size" => {
                    fs::write(&path, vec![b'x'; bytes.len()]).unwrap();
                    fs::File::open(&path)
                        .unwrap()
                        .set_modified(
                            std::time::SystemTime::now() + std::time::Duration::from_secs(2),
                        )
                        .unwrap();
                }
                "growth" => fs::write(&path, [bytes.as_slice(), b"extra bytes"].concat()).unwrap(),
                "replacement" => {
                    fs::rename(&path, root.join("retained-payload")).unwrap();
                    fs::write(&path, bytes).unwrap();
                }
                "parent-replacement" => {
                    fs::rename(root.join("blobs"), root.join("retained-blobs")).unwrap();
                    fs::create_dir(root.join("blobs")).unwrap();
                    fs::write(&path, bytes).unwrap();
                }
                _ => unreachable!(),
            }
            let mut budget = ReadBudget {
                remaining: bytes.len() as u64,
                read: 0,
            };
            let result = native::verify_opened(
                &mut opened,
                &digest_key(&id_for(bytes)),
                "raw-v1",
                None,
                &mut budget,
            )
            .unwrap_err();
            assert_eq!(result.outcome, VerifyOutcome::Changed, "{change}");
            assert_eq!(
                budget.read,
                bytes.len() as u64,
                "{change}: no uncharged growth-detection byte"
            );
        }
    }
}
