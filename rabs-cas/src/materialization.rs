//! Materialization: turning a committed CAS object into a file in a
//! live worktree (bead bd-bres9), under the D023 mode policy.
//!
//! Two halves:
//!
//! - [`decide_materialization`] — the mode policy (D023; invariant I33;
//!   risk R65), unchanged: a writable hardlink to an immutable CAS inode
//!   is unrepresentable, not merely discouraged.
//! - [`materialize_object`] — the byte path. It resolves a
//!   non-quarantined raw copy through the metadata store, independently
//!   refuses quarantined logical objects, and streams a regular file into
//!   staging beside the destination while hashing, REFUSES if the recomputed
//!   content id is not the object's identity, and only then renames it
//!   into place. Unverified bytes are never installed, and a partially
//!   written file is never visible at the destination path. A corrupt
//!   replica is durably quarantined without deleting its forensic bytes, then
//!   other replicas are independently verified before one can be installed.
//!
//! [`MaterializationMode::VerifiedCowReflink`] attempts Linux FICLONE
//! only after a private filesystem probe verifies content and metadata
//! isolation. Unsupported or failed clones fall back to a verified private
//! copy (I33). Both paths verify the object identity before publication;
//! the reflink path hashes the actual staged clone.
//! `ReadOnlyBind` still needs mount privileges and is a typed refusal.
//!
//! ## Why the mode policy looks like this
//!
//! A writable hardlink to an immutable CAS inode is the classic cache
//! corruption: the "copy" IS the original, and one `cargo` touching
//! its output rewrites the shared bytes for the whole fleet. The rule
//! is structural here:
//!
//! - [`MaterializationMode`] has NO writable-hardlink variant — the
//!   forbidden mode is unrepresentable, not discouraged;
//! - mutable destinations (target/OUT_DIR/temp/incremental) get
//!   [`MaterializationMode::PrivateCopy`] or a CoW reflink whose
//!   isolation was VERIFIED on this filesystem; an unverified reflink
//!   implementation falls back to copy;
//! - immutable views use read-only binds;
//! - mtime adjustments apply only to private materializations (the
//!   mode carries the permission).

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod staged;

use std::io::{Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime};

#[cfg(test)]
use filetime::FileTime;
use rabs_protocol::raw_bytes::RawBytes;
use rabs_protocol::result_identity::{OutputRole, TypedDigest};

use crate::blob_store::RAW_PROFILE_V1;
use crate::digest_set::{DigestRequest, StreamingObjectWriter};
use crate::metadata_store::{RabsMetadataStore, SqlValue, StoreError, digest_key};

/// Process-wide uniquifier for materialization staging names, so two
/// concurrent materializations of the same destination never share a
/// temp path.
static MATERIALIZE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Atomically publish a verified private output directory beside its final
/// destination, without replacing even an empty existing directory. Both names
/// resolve against one open parent. There is no check-then-rename fallback.
/// An error after rename (directory sync) is an uncertain durability outcome;
/// callers must verify an existing destination before retrying.
pub fn publish_new_directory(staging: &Path, destination: &Path) -> std::io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let parent = staging
            .parent()
            .filter(|parent| {
                staging.is_absolute()
                    && destination.is_absolute()
                    && Some(*parent) == destination.parent()
            })
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "output directories must be absolute siblings",
                )
            })?;
        let source = staging.file_name().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "staging directory needs a name",
            )
        })?;
        let target = destination.file_name().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "destination directory needs a name",
            )
        })?;
        if !std::fs::symlink_metadata(staging)?.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "staging must be an ordinary directory",
            ));
        }
        let directory = std::fs::File::open(parent)?;
        rustix::fs::renameat_with(
            &directory,
            source,
            &directory,
            target,
            rustix::fs::RenameFlags::NOREPLACE,
        )?;
        directory.sync_all()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (staging, destination);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "atomic output directory installation is unsupported on this platform",
        ))
    }
}

/// Why a materialization did not happen. Every variant leaves the
/// destination path exactly as it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaterializeError {
    /// The mode is not implemented on this path (see the module docs).
    ModeUnsupported(MaterializationMode),
    /// The store knows no usable copy of the object: no location at all,
    /// none non-quarantined, or none in a representation this profile
    /// can read.
    NoUsableCopy {
        /// The object's digest key.
        object: String,
    },
    /// The logical object is quarantined. Even a byte-correct physical
    /// replica cannot authorize its installation until the repair flow runs.
    QuarantinedObject {
        /// The object's digest key.
        object: String,
    },
    /// Every candidate copy failed to read.
    Unreadable {
        /// The last path tried.
        path: String,
        /// The io error.
        error: String,
    },
    /// The stored bytes do not hash to the object's identity. The CAS
    /// copy is corrupt; nothing is installed.
    ContentMismatch {
        /// The object the caller asked for.
        expected: String,
        /// What the bytes actually digest to.
        found: String,
        /// Where those bytes live.
        path: String,
    },
    /// A filesystem step failed.
    Io {
        /// Which step.
        step: &'static str,
        /// The error text.
        error: String,
    },
    /// A metadata lookup or mutation failed.
    Store(String),
    /// An action-level plan declared the same destination path twice
    /// (K004): refused before any installation begins, because two
    /// writers to one path have no coherent ordering.
    DuplicateDestination {
        /// The duplicated destination path.
        path: String,
    },
    /// A file output is also an ancestor of another output. Neither can be
    /// installed coherently as a regular file in the same bundle.
    OverlappingDestinations {
        /// The output that would need to be both a file and a directory.
        parent: String,
        /// The output beneath it.
        child: String,
    },
    /// A destination is not a named file or contains parent traversal.
    /// Parent components cannot be collapsed safely through possible symlinks.
    UnsafeDestination {
        /// The rejected path, for diagnostics only.
        path: String,
    },
}

impl std::fmt::Display for MaterializeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ModeUnsupported(mode) => write!(f, "materialization mode {mode:?} unimplemented"),
            Self::NoUsableCopy { object } => write!(f, "no usable copy of {object}"),
            Self::QuarantinedObject { object } => {
                write!(f, "logical object {object} is quarantined")
            }
            Self::Unreadable { path, error } => write!(f, "unreadable copy {path}: {error}"),
            Self::ContentMismatch {
                expected,
                found,
                path,
            } => write!(f, "{path} holds {found}, not {expected}"),
            Self::Io { step, error } => write!(f, "{step}: {error}"),
            Self::Store(error) => write!(f, "store: {error}"),
            Self::DuplicateDestination { path } => {
                write!(f, "action plan declares {path} as a destination twice")
            }
            Self::OverlappingDestinations { parent, child } => {
                write!(f, "action output {parent} is an ancestor of output {child}")
            }
            Self::UnsafeDestination { path } => {
                write!(f, "action destination {path} is not a safe named file")
            }
        }
    }
}

fn io_err(step: &'static str) -> impl Fn(std::io::Error) -> MaterializeError {
    move |error| MaterializeError::Io {
        step,
        error: error.to_string(),
    }
}

/// Materialize `object` at `destination`.
///
/// The bytes are verified against the object's identity BEFORE the file
/// becomes visible. Corrupt replicas are quarantined and skipped; exhaustion
/// returns a typed refusal. The destination is replaced atomically (staging
/// file + rename), so a reader either sees the previous file or the
/// complete new one.
///
/// Returns the number of bytes written.
///
/// # Errors
/// A typed [`MaterializeError`]; on any of them the destination path is
/// untouched and the staging file is removed.
pub fn materialize_object(
    store: &mut dyn RabsMetadataStore,
    object: &TypedDigest,
    destination: &Path,
    mode: MaterializationMode,
) -> Result<u64, MaterializeError> {
    materialize_object_prepared(store, object, destination, mode, |_| Ok(()))
}

/// Run all fallible metadata preparation on the verified, private staging
/// inode. The destination is not published until preparation succeeds, so an
/// error cannot leave an installed output absent from the action receipt.
fn materialize_object_prepared(
    store: &mut dyn RabsMetadataStore,
    object: &TypedDigest,
    destination: &Path,
    mode: MaterializationMode,
    prepare_metadata: impl Fn(&std::fs::File) -> std::io::Result<()>,
) -> Result<u64, MaterializeError> {
    if mode == MaterializationMode::ReadOnlyBind {
        return Err(MaterializeError::ModeUnsupported(mode));
    }
    let key = digest_key(object);
    // A location lookup only chooses physical replicas. Logical quarantine
    // dominates every replica, including one whose content digest is correct.
    // Check before creating destination directories or staging any bytes.
    if !store
        .query(
            "SELECT 1 FROM quarantines WHERE scope = 'logical-object' AND subject = ?1 LIMIT 1",
            &[SqlValue::Text(key.clone())],
        )
        .map_err(|error| MaterializeError::Store(format!("{error:?}")))?
        .is_empty()
    {
        return Err(MaterializeError::QuarantinedObject { object: key });
    }
    let locations = store
        .object_locations(object)
        .map_err(|e: StoreError| MaterializeError::Store(format!("{e:?}")))?;
    let raw: Vec<String> = locations
        .into_iter()
        .filter(|(_, encoding, _)| encoding == RAW_PROFILE_V1)
        .map(|(path, _, _)| path)
        .collect();
    if raw.is_empty() {
        return Err(MaterializeError::NoUsableCopy { object: key });
    }

    let parent = destination
        .parent()
        .ok_or_else(|| MaterializeError::Io {
            step: "destination-parent",
            error: "destination has no parent directory".to_owned(),
        })?
        .to_path_buf();
    std::fs::create_dir_all(&parent).map_err(io_err("create-destination-dir"))?;

    let mut last: Option<MaterializeError> = None;
    let mut corruption = None;
    for source in raw {
        match copy_verified(
            &source,
            object,
            &key,
            &parent,
            destination,
            mode,
            &prepare_metadata,
        ) {
            Ok((bytes, _reflinked)) => return Ok(bytes),
            // A bad location does not invalidate the logical object. Persist
            // containment BEFORE trying another independently verified copy;
            // inability to record the corruption must still stop delivery.
            Err(error @ MaterializeError::ContentMismatch { .. }) => {
                store
                    .set_location_quarantined(object, &source, true)
                    .map_err(|quarantine| MaterializeError::Store(format!("{quarantine:?}")))?;
                corruption.get_or_insert(error);
            }
            Err(error @ MaterializeError::Unreadable { .. }) => last = Some(error),
            // Destination writes and subscriber preparation are not replica
            // failures. Retrying them against another copy cannot repair them
            // and may repeat a fallible subscriber transformation.
            Err(error) => return Err(error),
        }
    }
    Err(corruption
        .or(last)
        .unwrap_or(MaterializeError::NoUsableCopy { object: key }))
}

/// A CAS copy must be an ordinary file, never a stream/device or a symlink.
/// Reject obvious bad paths before opening, and inspect the opened handle as
/// well. Linux also prevents a raced final-component symlink and uses a
/// nonblocking open, so a swapped FIFO cannot stall opening the recorded copy.
fn open_cas_copy(source: &str) -> Result<std::fs::File, MaterializeError> {
    let unreadable = |error: std::io::Error| MaterializeError::Unreadable {
        path: source.to_owned(),
        error: error.to_string(),
    };
    let not_regular = || {
        unreadable(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "CAS copy is not a regular file",
        ))
    };
    if !std::fs::symlink_metadata(source)
        .map_err(unreadable)?
        .file_type()
        .is_file()
    {
        return Err(not_regular());
    }
    #[cfg(target_os = "linux")]
    let file = {
        use rustix::fs::{Mode, OFlags, open};

        open(
            source,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map(std::fs::File::from)
        .map_err(|error| unreadable(std::io::Error::from(error)))?
    };
    #[cfg(not(target_os = "linux"))]
    let file = std::fs::File::open(source).map_err(unreadable)?;
    if !file.metadata().map_err(unreadable)?.is_file() {
        return Err(not_regular());
    }
    Ok(file)
}

/// Stream one copy into a staging file next to `destination`, verifying
/// the content id as the bytes go past, prepare its metadata, then rename.
fn copy_verified(
    source: &str,
    object: &TypedDigest,
    key: &str,
    parent: &Path,
    destination: &Path,
    mode: MaterializationMode,
    prepare_metadata: &impl Fn(&std::fs::File) -> std::io::Result<()>,
) -> Result<(u64, bool), MaterializeError> {
    copy_verified_with_cloner(
        source,
        object,
        key,
        parent,
        destination,
        mode,
        prepare_metadata,
        try_verified_reflink,
    )
}

#[allow(clippy::too_many_arguments)]
fn copy_verified_with_cloner(
    source: &str,
    object: &TypedDigest,
    key: &str,
    parent: &Path,
    destination: &Path,
    mode: MaterializationMode,
    prepare_metadata: &impl Fn(&std::fs::File) -> std::io::Result<()>,
    cloner: impl Fn(&std::fs::File, &std::fs::File, &Path) -> bool,
) -> Result<(u64, bool), MaterializeError> {
    let mut input = open_cas_copy(source)?;
    let staging = staging_path(parent, destination);
    let mut output = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&staging)
        .map_err(io_err("create-staging"))?;
    let reflinked =
        mode == MaterializationMode::VerifiedCowReflink && cloner(&input, &output, parent);
    let prepare = if reflinked {
        // Hash the actual private clone, not a potentially changing source.
        output
            .rewind()
            .and_then(|()| output.try_clone())
            .map(|clone| input = clone)
            .map_err(io_err("read-cloned-staging"))
    } else {
        // A failed ioctl may have touched the staging file. The fallback must
        // not retain a suffix from that attempt, even for an empty CAS object.
        output
            .set_len(0)
            .map_err(io_err("reset-staging"))
            .and_then(|()| output.rewind().map_err(io_err("rewind-staging")))
    };
    if let Err(error) = prepare {
        let _ = std::fs::remove_file(&staging);
        return Err(error);
    }
    let mut writer = StreamingObjectWriter::new(DigestRequest::default(), None);
    let mut buffer = vec![0_u8; 64 * 1024];
    let outcome = loop {
        let read = match input.read(&mut buffer) {
            Ok(0) => break Ok(()),
            Ok(n) => n,
            Err(e) => {
                break Err(MaterializeError::Unreadable {
                    path: source.to_owned(),
                    error: e.to_string(),
                });
            }
        };
        if let Err(e) = writer.write(&buffer[..read]) {
            break Err(MaterializeError::Io {
                step: "digest",
                error: format!("{e:?}"),
            });
        }
        if !reflinked && let Err(e) = std::io::Write::write_all(&mut output, &buffer[..read]) {
            break Err(MaterializeError::Io {
                step: "write-staging",
                error: e.to_string(),
            });
        }
    };
    if let Err(error) = outcome {
        let _ = std::fs::remove_file(&staging);
        return Err(error);
    }
    let computed = match writer.finish() {
        Ok(set) => set.atp_content_id,
        Err(e) => {
            let _ = std::fs::remove_file(&staging);
            return Err(MaterializeError::Io {
                step: "digest-finish",
                error: format!("{e:?}"),
            });
        }
    };
    if computed != *object {
        let _ = std::fs::remove_file(&staging);
        return Err(MaterializeError::ContentMismatch {
            expected: key.to_owned(),
            found: digest_key(&computed),
            path: source.to_owned(),
        });
    }
    if let Err(error) = prepare_metadata(&output) {
        // The reflink input can also hold the staging inode open. Close both
        // handles before unlinking, including on platforms denying open-file
        // deletion. Never touch the previous destination on this path.
        drop(input);
        drop(output);
        let _ = std::fs::remove_file(&staging);
        return Err(io_err("prepare-staging-metadata")(error));
    }
    // Subscriber preparation may change the private bytes (for example a
    // canonical .d file becomes subscriber-specific). Report the installed
    // length, not the canonical source length. Do this before visibility.
    let written = match output.metadata() {
        Ok(metadata) => metadata.len(),
        Err(error) => {
            drop(input);
            drop(output);
            let _ = std::fs::remove_file(&staging);
            return Err(io_err("prepared-staging-metadata")(error));
        }
    };
    // Both bytes and freshness metadata are ready. There must be no fallible
    // preparation after this rename: success transfers output ownership to
    // the caller, and an error must still mean the destination was untouched.
    if let Err(error) = std::fs::rename(&staging, destination) {
        let _ = std::fs::remove_file(&staging);
        return Err(MaterializeError::Io {
            step: "rename-into-place",
            error: error.to_string(),
        });
    }
    Ok((written, reflinked))
}

/// Try to make a private copy-on-write clone into an already-created file.
///
/// Both files must be ordinary, distinct inodes on the same filesystem. The
/// destination filesystem's content and metadata isolation are independently
/// probed before cloning. Only Linux's safe FICLONE binding is enabled; other
/// platforms return false until they have equivalent isolation tests.
///
/// This is a copy optimization, not content verification. Callers must hash the
/// actual destination clone, revalidate their retained source, and apply the
/// destination's private metadata before publishing it. A false return requires
/// truncating and rewinding the destination before a normal copy: an unsuccessful
/// clone attempt is not a promise that the destination stayed empty.
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "sparc", target_arch = "sparc64"))
))]
pub fn try_verified_reflink(input: &std::fs::File, output: &std::fs::File, parent: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    let (Ok(source), Ok(target)) = (input.metadata(), output.metadata()) else {
        return false;
    };
    if !source.is_file()
        || !target.is_file()
        || source.dev() != target.dev()
        || source.ino() == target.ino()
    {
        return false;
    }
    // Do not cache a probe by st_dev alone: remounts/device reuse and differing
    // filesystem policies can invalidate it. Anonymous probes are bounded (4KiB)
    // and leave no named files behind.
    verify_reflink_isolation(parent).unwrap_or(false)
        && rustix::fs::ioctl_ficlone(output, input).is_ok()
}

#[cfg(not(all(
    target_os = "linux",
    not(any(target_arch = "sparc", target_arch = "sparc64"))
)))]
pub fn try_verified_reflink(
    _input: &std::fs::File,
    _output: &std::fs::File,
    _parent: &Path,
) -> bool {
    false
}

#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "sparc", target_arch = "sparc64"))
))]
fn verify_reflink_isolation(parent: &Path) -> std::io::Result<bool> {
    use rustix::fs::{Mode, OFlags, open};
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let anonymous = || {
        open(
            parent,
            OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map(std::fs::File::from)
        .map_err(std::io::Error::from)
    };
    let mut source = anonymous()?;
    let mut clone = anonymous()?;
    let bytes = [0x5a; 4096];
    source.write_all(&bytes)?;
    source.set_modified(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(100))?;
    let before = source.metadata()?;
    if rustix::fs::ioctl_ficlone(&clone, &source).is_err()
        || clone.metadata()?.ino() == before.ino()
    {
        return Ok(false);
    }
    clone.write_all(b"changed private content")?;
    clone.set_len(23)?;
    clone.set_permissions(std::fs::Permissions::from_mode(0o640))?;
    clone.set_modified(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(200))?;
    let after = source.metadata()?;
    source.rewind()?;
    let mut original = Vec::new();
    source.read_to_end(&mut original)?;
    Ok(original == bytes
        && before.len() == after.len()
        && before.mode() == after.mode()
        && before.modified()? == after.modified()?)
}

fn staging_path(parent: &Path, destination: &Path) -> PathBuf {
    let n = MATERIALIZE_COUNTER.fetch_add(1, Ordering::SeqCst);
    let name = destination
        .file_name()
        .map_or_else(|| "object".to_owned(), |n| n.to_string_lossy().into_owned());
    parent.join(format!(".rabs-mat-{}-{n}-{name}.tmp", std::process::id()))
}

/// How a CAS object may be materialized. There is deliberately no
/// writable-hardlink variant (I33).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaterializationMode {
    /// Full private copy: mutation and mtime changes permitted.
    PrivateCopy,
    /// Prefer a copy-on-write reflink after verifying isolation on this
    /// filesystem; fall back to a private copy if unsupported or unverified.
    /// Both outcomes permit mutation and mtime changes (I33).
    VerifiedCowReflink,
    /// Read-only bind of the CAS bytes: no mutation, no mtime change.
    ReadOnlyBind,
}

impl MaterializationMode {
    /// Whether the materialized path may be mutated.
    #[must_use]
    pub const fn mutation_permitted(self) -> bool {
        matches!(self, Self::PrivateCopy | Self::VerifiedCowReflink)
    }

    /// Whether mtime adjustments are permitted (private forms only).
    #[must_use]
    pub const fn mtime_permitted(self) -> bool {
        self.mutation_permitted()
    }
}

/// Choose the materialization mode for a destination.
///
/// `reflink_isolation_verified` — whether THIS filesystem's reflink
/// was differentially proven to isolate content AND metadata; an
/// unsupported/unverified implementation falls back to copy.
#[must_use]
pub const fn decide_materialization(
    destination_mutable: bool,
    reflink_available: bool,
    reflink_isolation_verified: bool,
) -> MaterializationMode {
    if !destination_mutable {
        return MaterializationMode::ReadOnlyBind;
    }
    if reflink_available && reflink_isolation_verified {
        return MaterializationMode::VerifiedCowReflink;
    }
    // Unverified reflink or none: PRIVATE COPY, never a hardlink.
    MaterializationMode::PrivateCopy
}

// ---------------------------------------------------------------------
// Action-level pipelined materialization (K004; plan §87; invariant I12).
//
// Cargo completes its internal metadata dependency edge when it parses
// a rustc artifact-notification line whose path ends in `.rmeta`. On a
// cache hit, serving therefore has ONE ordering obligation: the exact
// `.rmeta` output must be fetched, verified, and fully materialized —
// including its freshness metadata — before any other output is touched,
// because the caller may replay the notification the moment this
// function's head phase is done (the replay itself is K005's contract).
// ---------------------------------------------------------------------

/// One declared output of a cached action, resolved to its local
/// destination. The caller owns the virtual-to-real mapping (plan §87
/// step 1: "resolve the exact `.rmeta` logical output and
/// Cargo-requested path"); this layer owns ordering, verification,
/// atomicity, and freshness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedActionOutput {
    /// Role tag from the canonical logical-output map. Rows with
    /// [`OutputRole::ProvisionalMetadata`] are the pipelining head.
    pub role: OutputRole,
    /// Canonical virtual path (byte-preserving receipt identity).
    pub virtual_path: RawBytes,
    /// The committed CAS object this destination must receive.
    pub object: TypedDigest,
    /// The local path Cargo requested.
    pub destination: PathBuf,
}

/// One installed output with its measured latency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputMaterialized {
    /// Role tag.
    pub role: OutputRole,
    /// Canonical virtual path.
    pub virtual_path: RawBytes,
    /// Where the bytes were installed.
    pub destination: PathBuf,
    /// Verified bytes written.
    pub bytes: u64,
    /// This output's install latency, nanoseconds.
    pub nanos: u128,
}

/// Success receipt for one action materialization. Latencies here are
/// MEASURED, not assumed: the bead's small-artifact hit target (<50ms)
/// is a property callers observe through `head_nanos`, not a claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionMaterializationReceipt {
    /// Wall-clock nanoseconds for the whole call.
    pub total_nanos: u128,
    /// Wall-clock nanoseconds from call start through completion of
    /// the LAST `.rmeta`-role output — the pipelining gate. Zero when
    /// the plan declares no provisional metadata.
    pub head_nanos: u128,
    /// Wall-clock nanoseconds spent on the tail phase alone.
    pub tail_nanos: u128,
    /// Outputs in installation order (head first, then tail).
    pub installed: Vec<OutputMaterialized>,
}

/// Why an action-level materialization aborted. The already-installed
/// prefix stays on disk (each file was verified before its rename) but
/// is reported so no caller can mistake it for a servable result:
/// plan §87 replays events only against a FULLY materializable result,
/// so any failure means bypass serving for this action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionMaterializeFailure {
    /// Successfully installed prefix, in order.
    pub installed: Vec<OutputMaterialized>,
    /// The refusal that stopped the action.
    pub error: MaterializeError,
}

/// Deterministic within-phase order: byte order by canonical virtual
/// path, then role rank, then destination path. Not input order — this
/// function's receipt must be reproducible even for hand-built plans.
fn role_rank(role: OutputRole) -> u8 {
    match role {
        OutputRole::ProvisionalMetadata => 0,
        OutputRole::DepInfo => 1,
        OutputRole::BuildScriptMetadata => 2,
        OutputRole::TestSideEffect => 3,
        OutputRole::Materializable => 4,
    }
}

fn planned_order_key(p: &PlannedActionOutput) -> (Vec<u8>, u8, PathBuf) {
    (
        p.virtual_path.as_bytes().to_vec(),
        role_rank(p.role),
        p.destination.clone(),
    )
}

/// Install ONE declared output: verify, stamp the private staging inode,
/// then atomically rename it into place (plan §30:
/// outputs newer than inputs from Cargo's perspective). Stamping is
/// gated on `mode.mtime_permitted()` structurally — mtime changes are
/// ever applied only to private materializations.
fn install_one(
    store: &mut dyn RabsMetadataStore,
    out: &PlannedActionOutput,
    freshness: SystemTime,
    mode: MaterializationMode,
    prepare: &impl Fn(&PlannedActionOutput, &std::fs::File) -> std::io::Result<()>,
) -> Result<OutputMaterialized, MaterializeError> {
    let began = Instant::now();
    let bytes =
        materialize_object_prepared(store, &out.object, &out.destination, mode, |staged| {
            prepare(out, staged)?;
            if mode.mtime_permitted() {
                staged.set_modified(freshness)
            } else {
                Ok(())
            }
        })?;
    Ok(OutputMaterialized {
        role: out.role,
        virtual_path: out.virtual_path.clone(),
        destination: out.destination.clone(),
        bytes,
        nanos: began.elapsed().as_nanos(),
    })
}

/// Byte-preserving, whole-bundle lexical preflight. Resolve relative names
/// against one working-directory snapshot, ignore `.` components, and reject
/// duplicate or ancestor destinations before the first filesystem mutation.
/// This is NOT filesystem containment: the caller's destination ownership and
/// symlink/case-sensitivity policy remain required.
fn validate_action_destinations(outputs: &[PlannedActionOutput]) -> Result<(), MaterializeError> {
    use std::path::Component;

    if outputs.is_empty() {
        return Ok(());
    }
    let cwd = std::env::current_dir().map_err(io_err("destination-working-directory"))?;
    let mut seen = std::collections::BTreeSet::<PathBuf>::new();
    for out in outputs {
        let path = &out.destination;
        if path.file_name().is_none() || path.components().any(|part| part == Component::ParentDir)
        {
            return Err(MaterializeError::UnsafeDestination {
                path: path.to_string_lossy().into_owned(),
            });
        }
        let absolute = cwd.join(path);
        if !absolute.is_absolute() {
            return Err(MaterializeError::UnsafeDestination {
                path: path.to_string_lossy().into_owned(),
            });
        }
        let key: PathBuf = absolute
            .components()
            .filter(|part| *part != Component::CurDir)
            .collect();
        if !seen.insert(key.clone()) {
            return Err(MaterializeError::DuplicateDestination {
                path: key.to_string_lossy().into_owned(),
            });
        }
    }
    // Path ordering groups descendants immediately after their ancestor.
    // Adjacent checks therefore cover all overlaps without a quadratic scan.
    let mut previous: Option<&PathBuf> = None;
    for path in &seen {
        if let Some(parent) = previous
            && path.starts_with(parent)
        {
            return Err(MaterializeError::OverlappingDestinations {
                parent: parent.to_string_lossy().into_owned(),
                child: path.to_string_lossy().into_owned(),
            });
        }
        previous = Some(path);
    }
    Ok(())
}

/// Materialize a cached action's outputs with `.rmeta` first (K004;
/// plan §87 steps 1–3 and 6).
///
/// Ordering contract: every [`OutputRole::ProvisionalMetadata`] output
/// is fetched, byte-verified, freshness-stamped while private, and
/// atomically renamed into place BEFORE any other output begins. Within each
/// phase the order is deterministic ([`planned_order_key`]). Every installed
/// file carries the SAME freshness timestamp captured once at call
/// start, so the bundle is coherent from Cargo's mtime-sensitive
/// freshness view (risk R6: incoherent hit mtimes cause rebuild storms
/// or false freshness) and repeated hits stay storm-free.
///
/// An unmaterializable output aborts the action and returns the installed
/// prefix plus the error. Corrupt locations are durably quarantined before
/// another replica is independently verified; exhaustion preserves the
/// `ContentMismatch` diagnostic. A destination/preparation failure is terminal.
///
/// # Errors
/// [`ActionMaterializeFailure`] with the installed prefix; duplicate,
/// ancestor-overlapping, and parent-traversing destinations are refused
/// before anything is touched.
pub fn materialize_action_outputs(
    store: &mut dyn RabsMetadataStore,
    outputs: &[PlannedActionOutput],
    mode: MaterializationMode,
) -> Result<ActionMaterializationReceipt, ActionMaterializeFailure> {
    materialize_action_outputs_prepared(store, outputs, mode, SystemTime::now(), &|_, _| Ok(()))
}

/// Materialize a complete plan with subscriber-specific preparation of each
/// verified PRIVATE staging inode, before its freshness stamp and atomic rename.
///
/// The callback never sees unverified CAS bytes and cannot mutate a CAS inode.
/// It may derive dep-info or apply an independently established output mode.
/// Its result is subscriber-local: never publish derived bytes under the source
/// object identity. `freshness` is a caller-established floor, not an assertion
/// that live inputs still match the action. The normal authority, destination
/// ownership and input-validation requirements remain the caller's responsibility.
///
/// # Errors
/// Preparation failure leaves that destination untouched and reports any
/// previously installed prefix. A prefix is NOT permission to execute locally;
/// subscriber delivery/ownership recovery must resolve the exposure frontier.
pub fn materialize_action_outputs_prepared(
    store: &mut dyn RabsMetadataStore,
    outputs: &[PlannedActionOutput],
    mode: MaterializationMode,
    freshness: SystemTime,
    prepare: &impl Fn(&PlannedActionOutput, &std::fs::File) -> std::io::Result<()>,
) -> Result<ActionMaterializationReceipt, ActionMaterializeFailure> {
    // This validates one bundle; it is not a cross-request reservation.
    // The operation's destination arbiter remains the caller's obligation.
    validate_action_destinations(outputs).map_err(|error| ActionMaterializeFailure {
        installed: Vec::new(),
        error,
    })?;

    let mut ordered: Vec<&PlannedActionOutput> = outputs.iter().collect();
    ordered.sort_by_key(|p| planned_order_key(p));
    let (heads, tails): (Vec<_>, Vec<_>) = ordered
        .into_iter()
        .partition(|out| out.role == OutputRole::ProvisionalMetadata);

    let started = Instant::now();
    let mut installed = Vec::with_capacity(outputs.len());

    for out in &heads {
        match install_one(store, out, freshness, mode, prepare) {
            Ok(done) => installed.push(done),
            Err(error) => {
                return Err(ActionMaterializeFailure { installed, error });
            }
        }
    }
    let head_nanos = started.elapsed().as_nanos();

    let tail_started = Instant::now();
    for out in &tails {
        match install_one(store, out, freshness, mode, prepare) {
            Ok(done) => installed.push(done),
            Err(error) => {
                return Err(ActionMaterializeFailure { installed, error });
            }
        }
    }
    let tail_nanos = tail_started.elapsed().as_nanos();

    Ok(ActionMaterializationReceipt {
        total_nanos: started.elapsed().as_nanos(),
        head_nanos,
        tail_nanos,
        installed,
    })
}

// ---------------------------------------------------------------------
// Gated verbatim artifact-notification replay (K005; plan §87 steps
// 4–7; verified against Cargo source at pin 04b8ad83).
//
// Cargo's CURRENT process parses the rustc artifact-notification line
// (the JSON with an "artifact" key) and — when the path ends in
// `.rmeta` — marks its internal metadata dependency edge complete,
// unblocking dependents. This is NOT Cargo's outward `compiler-artifact`
// message: only Cargo generates that, and nothing here ever constructs
// it (D008 rule 2). The replay emits ONLY bytes a previous real build
// stored: this module has no serde model of any notification shape and
// no constructor for one — synthesis is structurally impossible.
//
// The gating invariant is the whole point: a line becomes emittable
// exactly when its announced output is FULLY materialized (verified +
// renamed + stamped), never before. On a cache hit the stream Cargo
// observes therefore matches stock pipelining where it matters: the
// `.rmeta` notification arrives first and every other notification
// arrives after its file exists.
// ---------------------------------------------------------------------

/// One rustc artifact-notification line stored from the winning
/// attempt, bound to the output it announces. `exact_line` is replayed
/// BYTE-VERBATIM — it carries the exact output path Cargo requested,
/// and rewriting it would hand Cargo a path it never asked for (D008
/// rule 1; subscriber translation is a separate layer's concern and
/// deliberately does not apply to notifications).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredArtifactNotification {
    /// Byte-verbatim JSON line (no trailing newline).
    pub exact_line: Vec<u8>,
    /// The destination path this line announces; must equal the
    /// `PlannedActionOutput::destination` it gates on.
    pub announced_destination: PathBuf,
}

/// Why a replay plan cannot be built. Every variant is a refusal to
/// serve, never a best-effort stream: emitting an event whose output
/// cannot be proven complete would corrupt Cargo's dependency state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayPlanError {
    /// A line announces a path that is not in the materialization
    /// plan: there is no proof its file exists.
    UnboundLine {
        /// The unbindable announced path.
        path: String,
    },
    /// Two lines announce the same output. Exactly-once replay makes
    /// duplicates unrepresentable rather than deduplicated.
    DuplicateAnnouncement {
        /// The twice-announced path.
        path: String,
    },
    /// A zero-byte stored line: not a notification.
    EmptyLine,
}

impl std::fmt::Display for ReplayPlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnboundLine { path } => {
                write!(f, "notification names {path}, which is not in the plan")
            }
            Self::DuplicateAnnouncement { path } => {
                write!(f, "two notifications announce {path}")
            }
            Self::EmptyLine => write!(f, "stored notification line is empty"),
        }
    }
}

impl std::error::Error for ReplayPlanError {}

/// Build the gated replay stream for a SUCCESSFUL action
/// materialization (plan §87 steps 4–7).
///
/// The returned lines are the caller's own stored bytes verbatim, in
/// emission order: each line appears exactly once, positioned at the
/// point its announced output completed installation — so `.rmeta`
/// lines lead (K004 head phase), and no line can ever precede its
/// file. Outputs without a stored notification produce no event.
///
/// The empty stream is valid: some actions (deterministic failures
/// bypass serving entirely; some outputs have no notification) replay
/// nothing.
///
/// # Errors
/// [`ReplayPlanError`] — the caller must bypass serving rather than
/// emit a partial or unprovable stream.
pub fn plan_notification_replay(
    receipt: &ActionMaterializationReceipt,
    lines: &[StoredArtifactNotification],
) -> Result<Vec<Vec<u8>>, ReplayPlanError> {
    if lines.iter().any(|l| l.exact_line.is_empty()) {
        return Err(ReplayPlanError::EmptyLine);
    }
    let mut by_destination: std::collections::HashMap<&Path, &StoredArtifactNotification> =
        std::collections::HashMap::with_capacity(lines.len());
    for line in lines {
        if by_destination
            .insert(line.announced_destination.as_path(), line)
            .is_some()
        {
            return Err(ReplayPlanError::DuplicateAnnouncement {
                path: line.announced_destination.to_string_lossy().into_owned(),
            });
        }
    }
    // Every announced path must be a planned, installed output;
    // otherwise no proof of completeness exists for it.
    let installed_by_destination: std::collections::HashMap<&Path, usize> = receipt
        .installed
        .iter()
        .enumerate()
        .map(|(position, done)| (done.destination.as_path(), position))
        .collect();
    for line in lines {
        if !installed_by_destination.contains_key(line.announced_destination.as_path()) {
            return Err(ReplayPlanError::UnboundLine {
                path: line.announced_destination.to_string_lossy().into_owned(),
            });
        }
    }

    // Walk installation order; emit each announcing line at the point
    // its output became complete. The gate is structural: the loop
    // iterates INSTALLED outputs only, so a line cannot precede its
    // file under any input ordering.
    let mut stream = Vec::with_capacity(lines.len());
    for done in &receipt.installed {
        if let Some(line) = by_destination.get(done.destination.as_path()) {
            stream.push(line.exact_line.clone());
        }
    }
    Ok(stream)
}

// ---------------------------------------------------------------------
// H012 & H023: Scoped quarantine flows + periodic scrub & location repair
// (invariants I15/I33; risk R51).
// ---------------------------------------------------------------------

use crate::metadata_store::QuarantineScope;

/// Decision-receipt kind recorded when a location or logical object is
/// verified-repaired (required before [`RabsMetadataStore::release_quarantine_with_receipt`]).
pub const REPAIR_RECEIPT_KIND: &str = "rabs-quarantine-repair-v2";

/// Decision-receipt kind recorded when a location or logical object enters
/// quarantine or escalates during scrub/materialization.
pub const QUARANTINE_RECEIPT_KIND: &str = "rabs-quarantine-v1";

/// One durable row from the `quarantines` table (H012 / R004).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineRow {
    /// Quarantine scope (`Location < LogicalObject < ActionEntry`).
    pub scope: QuarantineScope,
    /// Quarantined subject (store path, object digest key, or action digest key).
    pub subject: String,
    /// Recorded quarantine reason.
    pub reason: String,
}

/// Outcome of quarantining a corrupt physical location (H012; risk R51).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuarantineEscalationOutcome {
    /// At least one other healthy replica exists: only the bad physical location
    /// is quarantined; the logical object and dependent action entries remain valid.
    LocationIsolated {
        /// Object digest key.
        object_key: String,
        /// The quarantined store path.
        quarantined_path: String,
        /// Number of remaining non-quarantined replicas for this object.
        remaining_healthy_locations: usize,
    },
    /// Every replica is corrupt or no healthy replica remains: escalates to
    /// [`QuarantineScope::LogicalObject`].
    EscalatedToLogicalObject {
        /// Object digest key.
        object_key: String,
        /// The quarantined store path that triggered escalation.
        quarantined_path: String,
    },
}

/// Report emitted by [`scrub_and_repair_locations`] (bead H023; R004 `verify`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScrubReport {
    /// Total non-quarantined locations inspected, including encoded copies.
    pub scanned_locations: usize,
    /// Locations whose on-disk bytes matched their declared object digest.
    pub healthy_locations: usize,
    /// Locations that failed scrub and were quarantined (`QuarantineScope::Location`).
    pub quarantined_locations: Vec<String>,
    /// Quarantined locations that were repaired from a verified alternate replica
    /// and released with a durable repair receipt.
    pub repaired_locations: Vec<String>,
    /// Logical objects (`domain:hex`) escalated to `QuarantineScope::LogicalObject`
    /// because all replicas failed verification.
    pub escalated_logical_objects: Vec<String>,
}

/// Limits for one background scrub pass. Oversized replica sets are reported
/// and skipped, never mistaken for a complete inventory of an object.
#[derive(Debug, Clone, Copy)]
pub struct ScrubLimits {
    pub max_objects: usize,
    pub max_replicas: usize,
    pub max_bytes: u64,
}

/// Progress through the ordered object index. The owner may persist
/// `next_object_key` after the pass; `None` means the end of this sweep.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScrubBatchReport {
    pub scrub: ScrubReport,
    pub next_object_key: Option<String>,
    pub inspected_objects: usize,
    pub deferred_objects: usize,
    pub scanned_bytes: u64,
    /// Conservative byte reservation for the metadata store's synchronous
    /// repair-proof rereads, separate from the instrumented streamed bytes.
    /// The sum of these fields never exceeds the pass's `max_bytes`. A proof
    /// transaction already admitted may finish after cancellation is requested.
    pub proof_read_bytes_reserved: u64,
    pub repaired_bytes: u64,
    pub interrupted: bool,
}

struct ScrubReadBudget<'a> {
    remaining: u64,
    scanned: u64,
    proof_read_bytes_reserved: u64,
    repaired: u64,
    interrupted: bool,
    keep_running: &'a dyn Fn() -> bool,
}

impl<'a> ScrubReadBudget<'a> {
    fn new(remaining: u64, keep_running: &'a dyn Fn() -> bool) -> Self {
        Self {
            remaining,
            scanned: 0,
            proof_read_bytes_reserved: 0,
            repaired: 0,
            interrupted: false,
            keep_running,
        }
    }

    fn checkpoint(&mut self) -> bool {
        if !(self.keep_running)() {
            self.interrupted = true;
            return false;
        }
        true
    }

    fn reserve_proof_reads(&mut self, bytes: u64) -> bool {
        if !self.checkpoint() || bytes > self.remaining {
            self.interrupted = true;
            return false;
        }
        self.remaining -= bytes;
        self.proof_read_bytes_reserved += bytes;
        true
    }

    fn read(&mut self, reader: &mut impl Read, bytes: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 || !(self.keep_running)() {
            self.interrupted = true;
            return Err(std::io::Error::other("scrub budget exhausted or cancelled"));
        }
        let limit = usize::try_from(self.remaining)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        let count = reader.read(&mut bytes[..limit])?;
        self.remaining -= count as u64;
        self.scanned += count as u64;
        Ok(count)
    }
}

// verify_quarantine_repair may reverify after advancing a changed receipt's
// incident, and release_quarantine_with_receipt independently verifies again.
// All three reads must fit before admitting that synchronous proof phase.
const MAX_REPAIR_PROOF_READS: u64 = 3;

fn repairable_location_hold(reason: &str) -> bool {
    matches!(
        reason,
        "scrub-checksum-mismatch" | crate::metadata_store::LOCATION_INTEGRITY_QUARANTINE_REASON
    )
}

/// List scoped quarantines and legacy physical-copy holds, optionally filtered
/// by [`QuarantineScope`]. Reading a flag-only hold never creates an incident;
/// only successful byte verification may adopt it into the repair lifecycle.
///
/// # Errors
/// Store errors from querying `quarantines`.
pub fn list_quarantines(
    store: &mut dyn RabsMetadataStore,
    scope_filter: Option<QuarantineScope>,
) -> Result<Vec<QuarantineRow>, StoreError> {
    let mut rows = match scope_filter {
        Some(scope) => store.query(
            "SELECT scope, subject, reason FROM quarantines \
             WHERE scope = ?1 ORDER BY scope, subject",
            &[SqlValue::Text(scope.as_str().to_owned())],
        )?,
        None => store.query(
            "SELECT scope, subject, reason FROM quarantines ORDER BY scope, subject",
            &[],
        )?,
    };
    if scope_filter.is_none_or(|scope| scope == QuarantineScope::Location) {
        rows.extend(store.query(
            "SELECT 'location', locations.store_path, ?1 FROM object_locations AS locations \
             WHERE locations.quarantined != 0 AND NOT EXISTS \
             (SELECT 1 FROM quarantines WHERE scope = 'location' \
              AND subject = locations.store_path) GROUP BY locations.store_path",
            &[SqlValue::Text(
                crate::metadata_store::LOCATION_INTEGRITY_QUARANTINE_REASON.to_owned(),
            )],
        )?);
    }
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let [
            SqlValue::Text(scope_str),
            SqlValue::Text(subject),
            SqlValue::Text(reason),
        ] = row.as_slice()
        else {
            return Err(StoreError::Corruption("quarantines row shape".to_owned()));
        };
        let scope = QuarantineScope::from_str_name(scope_str).ok_or_else(|| {
            StoreError::Corruption(format!("unknown quarantine scope {scope_str}"))
        })?;
        out.push(QuarantineRow {
            scope,
            subject: subject.clone(),
            reason: reason.clone(),
        });
    }
    out.sort_by(|left, right| {
        (left.scope.as_str(), &left.subject).cmp(&(right.scope.as_str(), &right.subject))
    });
    Ok(out)
}

/// Inspect one quarantine entry by `(scope, subject)`.
///
/// # Errors
/// Store errors from querying `quarantines`.
pub fn inspect_quarantine(
    store: &mut dyn RabsMetadataStore,
    scope: QuarantineScope,
    subject: &str,
) -> Result<Option<QuarantineRow>, StoreError> {
    let rows = store.query(
        "SELECT reason FROM quarantines WHERE scope = ?1 AND subject = ?2 LIMIT 1",
        &[
            SqlValue::Text(scope.as_str().to_owned()),
            SqlValue::Text(subject.to_owned()),
        ],
    )?;
    let Some(first) = rows.first() else {
        if scope == QuarantineScope::Location
            && !store
                .query(
                    "SELECT 1 FROM object_locations \
                     WHERE store_path = ?1 AND quarantined != 0 LIMIT 1",
                    &[SqlValue::Text(subject.to_owned())],
                )?
                .is_empty()
        {
            return Ok(Some(QuarantineRow {
                scope,
                subject: subject.to_owned(),
                reason: crate::metadata_store::LOCATION_INTEGRITY_QUARANTINE_REASON.to_owned(),
            }));
        }
        return Ok(None);
    };
    let [SqlValue::Text(reason)] = first.as_slice() else {
        return Err(StoreError::Corruption(
            "quarantines reason shape".to_owned(),
        ));
    };
    Ok(Some(QuarantineRow {
        scope,
        subject: subject.to_owned(),
        reason: reason.clone(),
    }))
}

/// An artifact bundle root is stored as its own canonical bytes, and its key
/// is their digest under the bundle root's domain.
pub(crate) fn is_bundle_root_key(object_key: &str) -> bool {
    object_key
        .strip_prefix(rabs_key::logical_output_map::DOMAIN_ARTIFACT_BUNDLE_ROOT)
        .is_some_and(|rest| rest.starts_with(':'))
}

/// Whether a verified copy proves the object itself. Checking an encoded file's
/// representation checksum alone cannot establish that identity.
fn copy_proves_object(encoding: &str, object_key: &str) -> bool {
    matches!(encoding, RAW_PROFILE_V1 | crate::pack::PACK_PROFILE_V1)
        || is_bundle_root_key(object_key)
}

/// Repair needs a logical content digest.
pub(crate) fn verified_repair_bytes(path: &str, encoding: &str, key: &str) -> bool {
    copy_proves_object(encoding, key) && verify_location_matches_object_key(path, encoding, key)
}

/// Verify one recorded location (`raw-v1`, `pack-v1`, or an encoded H030
/// representation such as `deflate-v1`/`zstd-3`) against its expected digest.
pub(crate) fn verify_location_matches_object_key(
    path: &str,
    encoding: &str,
    expected_object_key: &str,
) -> bool {
    verify_location_with_budget(
        path,
        encoding,
        expected_object_key,
        &mut ScrubReadBudget::new(u64::MAX, &|| true),
    )
}

fn verify_location_with_budget(
    path: &str,
    encoding: &str,
    expected_object_key: &str,
    budget: &mut ScrubReadBudget<'_>,
) -> bool {
    if is_bundle_root_key(expected_object_key) {
        return verify_bundle_root_with_budget(path, expected_object_key, budget);
    }
    if encoding == RAW_PROFILE_V1 {
        return verify_file_with_budget(path, expected_object_key, budget);
    }
    if encoding == crate::pack::PACK_PROFILE_V1 {
        let Some((pack_path, offset_str)) = path.rsplit_once('#') else {
            return false;
        };
        let Ok(declared_offset) = offset_str.parse::<u64>() else {
            return false;
        };
        let Some(hex) = expected_object_key
            .strip_prefix(crate::digest_set::ATP_OBJECT_CONTENT_DOMAIN)
            .and_then(|rest| rest.strip_prefix(':'))
        else {
            return false;
        };
        if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return false;
        }
        let mut digest_bytes = [0u8; 32];
        for (i, slot) in digest_bytes.iter_mut().enumerate() {
            let Ok(b) = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) else {
                return false;
            };
            *slot = b;
        }
        let expected = TypedDigest {
            algorithm: rabs_protocol::result_identity::DigestAlgorithm::Sha256V1,
            domain: crate::digest_set::ATP_OBJECT_CONTENT_DOMAIN,
            bytes: digest_bytes,
        };
        let Ok(mut file) = open_cas_copy(pack_path) else {
            return false;
        };
        let mut pack_bytes = Vec::new();
        let mut buffer = [0_u8; 64 * 1024];
        // Bound both allocation and IO, including when a file grows during
        // verification. Cancellation is not a checksum mismatch.
        loop {
            match budget.read(&mut file, &mut buffer) {
                Ok(0) => break,
                Ok(count) if pack_bytes.len() + count <= (128 << 20) => {
                    pack_bytes.extend_from_slice(&buffer[..count]);
                }
                _ => return false,
            }
        }
        let Ok(index) = crate::pack::PackIndex::parse(&pack_bytes) else {
            return false;
        };
        let offset_matches = index
            .members
            .binary_search_by(|m| m.key.as_str().cmp(expected_object_key))
            .ok()
            .is_some_and(|i| index.members[i].offset == declared_offset);
        if !offset_matches {
            return false;
        }
        let Some(member) = index.member_bytes(&pack_bytes, &expected) else {
            return false;
        };
        return crate::digest_set::digest_set(member, DigestRequest::default(), None)
            .is_ok_and(|set| digest_key(&set.atp_content_id) == expected_object_key);
    }
    verify_encoded_file_matches_layout(path, encoding, expected_object_key, budget)
}

/// The digest covers the length before the bytes, so a root is read whole. It
/// has one short row for each output of the action.
fn verify_bundle_root_with_budget(
    path: &str,
    expected_object_key: &str,
    budget: &mut ScrubReadBudget<'_>,
) -> bool {
    let Ok(mut file) = open_cas_copy(path) else {
        return false;
    };
    let mut root = Vec::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        match budget.read(&mut file, &mut buffer) {
            Ok(0) => break,
            Ok(count) if root.len() + count <= (128 << 20) => {
                root.extend_from_slice(&buffer[..count]);
            }
            _ => return false,
        }
    }
    digest_key(&rabs_key::typed_digest::compute(
        rabs_key::logical_output_map::DOMAIN_ARTIFACT_BUNDLE_ROOT,
        &root,
    )) == expected_object_key
}

/// Verify an H030 encoded representation file (`<logical_hex>.<profile>.<encoded_hex>`)
/// against its own `ENCODED_REPRESENTATION_DOMAIN` digest so `scrub_and_repair_locations`
/// detects on-disk bit-rot for compressed blobs without requiring codec dependencies
/// or falsely quarantining healthy encoded replicas.
fn verify_encoded_file_matches_layout(
    path: &str,
    encoding: &str,
    expected_object_key: &str,
    budget: &mut ScrubReadBudget<'_>,
) -> bool {
    use sha2::{Digest as _, Sha256};

    let Some(logical_hex) = expected_object_key
        .strip_prefix(crate::digest_set::ATP_OBJECT_CONTENT_DOMAIN)
        .and_then(|rest| rest.strip_prefix(':'))
    else {
        return false;
    };
    if logical_hex.len() != 64 {
        return false;
    }
    let Some(file_name) = Path::new(path).file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let expected_prefix = format!("{logical_hex}.{encoding}.");
    let Some(expected_encoded_hex) = file_name.strip_prefix(&expected_prefix) else {
        return false;
    };
    if expected_encoded_hex.len() != 64
        || !expected_encoded_hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return false;
    }
    let Ok(mut file) = open_cas_copy(path) else {
        return false;
    };
    let domain = crate::blob_store::ENCODED_REPRESENTATION_DOMAIN;
    let mut hasher = Sha256::new();
    hasher.update((domain.len() as u64).to_be_bytes());
    hasher.update(domain.as_bytes());
    let mut buf = [0_u8; 64 * 1024];
    loop {
        match budget.read(&mut file, &mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return false,
        }
    }
    let actual_bytes: [u8; 32] = hasher.finalize().into();
    let actual_hex = rabs_protocol::raw_bytes::encode_hex(&actual_bytes);
    actual_hex == expected_encoded_hex
}

/// Stream a raw replica and compare its ATP content key. Missing, unreadable
/// and non-regular files fail verification without changing any metadata.
pub fn verify_file_matches_object_key(path: &str, expected_object_key: &str) -> bool {
    verify_file_with_budget(
        path,
        expected_object_key,
        &mut ScrubReadBudget::new(u64::MAX, &|| true),
    )
}

fn verify_file_with_budget(
    path: &str,
    expected_object_key: &str,
    budget: &mut ScrubReadBudget<'_>,
) -> bool {
    let Ok(mut file) = open_cas_copy(path) else {
        return false;
    };
    let mut writer = StreamingObjectWriter::new(DigestRequest::default(), None);
    let mut buf = [0_u8; 64 * 1024];
    loop {
        match budget.read(&mut file, &mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if writer.write(&buf[..n]).is_err() {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    let Ok(set) = writer.finish() else {
        return false;
    };
    digest_key(&set.atp_content_id) == expected_object_key
}

/// Quarantine a corrupt physical location (`QuarantineScope::Location`) and
/// escalate to `QuarantineScope::LogicalObject` ONLY when no other verified
/// replica of `object` remains (H012; risk R51).
///
/// # Errors
/// Store errors from updating location/quarantine/receipt rows.
pub fn quarantine_corrupt_location(
    store: &mut dyn RabsMetadataStore,
    object: &TypedDigest,
    bad_path: &str,
    reason: &str,
    seq: u64,
) -> Result<QuarantineEscalationOutcome, StoreError> {
    let object_key = digest_key(object);
    if store
        .query(
            "SELECT 1 FROM object_locations WHERE object_key = ?1 AND store_path = ?2",
            &[
                SqlValue::Text(object_key.clone()),
                SqlValue::Text(bad_path.into()),
            ],
        )?
        .is_empty()
    {
        return Err(StoreError::Corruption("unknown location".into()));
    }
    store.add_quarantine(
        QuarantineScope::Location,
        bad_path,
        "scrub-checksum-mismatch",
    )?;
    store.record_decision_receipt(
        QUARANTINE_RECEIPT_KIND,
        bad_path,
        seq,
        "quarantine-location",
        reason,
    )?;

    // Check remaining non-quarantined locations (raw, pack, or encoded) and
    // verify their bytes on disk before deciding whether to escalate.
    let remaining_locations = store.object_locations(object)?;
    let healthy_count = remaining_locations
        .iter()
        .filter(|(path, encoding, _)| {
            path != bad_path && verify_location_matches_object_key(path, encoding, &object_key)
        })
        .count();

    if healthy_count > 0 {
        Ok(QuarantineEscalationOutcome::LocationIsolated {
            object_key,
            quarantined_path: bad_path.to_owned(),
            remaining_healthy_locations: healthy_count,
        })
    } else {
        store.add_quarantine(
            QuarantineScope::LogicalObject,
            &object_key,
            "scrub-all-replicas-corrupt",
        )?;
        store.record_decision_receipt(
            QUARANTINE_RECEIPT_KIND,
            &object_key,
            seq,
            "escalate-logical-object",
            reason,
        )?;
        Ok(QuarantineEscalationOutcome::EscalatedToLogicalObject {
            object_key,
            quarantined_path: bad_path.to_owned(),
        })
    }
}

/// Periodic scrub and location-repair workflow (bead H023):
///
/// 1. Scans all recorded locations via `reconciliation_scan()`.
/// 2. Verifies non-quarantined copies and retains supported quarantined copies
///    as repair targets. Stronger physical investigations defer their object.
/// 3. Any corrupt/unreadable location is quarantined under `QuarantineScope::Location`
///    (and `object_locations.quarantined = 1`) with an incident receipt.
/// 4. If a healthy verified replica exists for the same `object_key`, repairs the
///    corrupt location atomically from the verified replica, records a
///    [`REPAIR_RECEIPT_KIND`] receipt, and releases the location quarantine.
/// 5. If no healthy replica exists, escalates to `QuarantineScope::LogicalObject`.
///
/// # Errors
/// Store errors from scanning or updating metadata.
pub fn scrub_and_repair_locations(
    store: &mut dyn RabsMetadataStore,
    seq: u64,
) -> Result<ScrubReport, StoreError> {
    let rows = store.reconciliation_scan()?;
    let mut report = ScrubReport::default();

    // Keep the complete replica set, including damage discovered by a previous
    // sweep or serving reader. Filtering held copies here would let a later
    // donor restore availability without ever repairing those retained targets.
    let holds: std::collections::BTreeMap<_, _> =
        list_quarantines(store, Some(QuarantineScope::Location))?
            .into_iter()
            .map(|row| (row.subject, row.reason))
            .collect();
    let mut by_object: std::collections::BTreeMap<String, Vec<(String, String, bool)>> =
        std::collections::BTreeMap::new();
    let mut deferred_objects = std::collections::BTreeSet::new();
    for row in rows {
        let hold = holds.get(&row.store_path);
        if hold.is_some_and(|reason| !repairable_location_hold(reason)) {
            // Dropping just this copy would make the remaining inventory
            // incomplete and could authorize a false logical escalation.
            // Never overwrite evidence held for a stronger investigation.
            deferred_objects.insert(row.object_key.clone());
        }
        by_object.entry(row.object_key).or_default().push((
            row.store_path,
            row.encoding,
            row.quarantined || hold.is_some(),
        ));
    }

    let mut receipt_seq = seq.max(1);
    let mut budget = ScrubReadBudget::new(u64::MAX, &|| true);
    for (object_key, entries) in by_object {
        if deferred_objects.contains(&object_key) {
            continue;
        }
        scrub_object_locations(
            store,
            &object_key,
            &entries,
            &mut receipt_seq,
            &mut report,
            &mut budget,
            0, // Explicit operator sweep has no read-byte bound.
        )?;
    }

    Ok(report)
}

/// Scrub a bounded page through the object index under the caller's exclusive
/// maintenance ownership. All replicas of an object must fit the inventory
/// bound and be checked before a checksum failure can escalate. Only physical
/// paths inside `root` are admitted; external replicas remain an operator job.
///
/// The callback is checked between reads and before metadata changes. A byte,
/// time or cancellation stop never becomes evidence of corruption. The caller
/// must keep the store mount and authority stable through this function.
///
/// # Errors
/// Invalid limits, malformed metadata, or failed quarantine/repair writes.
pub fn scrub_and_repair_batch(
    store: &mut dyn RabsMetadataStore,
    root: &Path,
    seq: u64,
    after_object_key: Option<&str>,
    limits: ScrubLimits,
    keep_running: &dyn Fn() -> bool,
) -> Result<ScrubBatchReport, StoreError> {
    if !(1..=1024).contains(&limits.max_objects)
        || !(1..=1024).contains(&limits.max_replicas)
        || limits.max_bytes == 0
        || !root.is_absolute()
    {
        return Err(StoreError::Corruption("invalid scrub limits/root".into()));
    }
    let mut report = ScrubBatchReport {
        next_object_key: after_object_key.map(str::to_owned),
        ..ScrubBatchReport::default()
    };
    if !keep_running() {
        report.interrupted = true;
        return Ok(report);
    }
    // The object_locations primary key supports this seek without retaining
    // or sorting the entire store inventory in the maintenance process.
    let objects = store.query(
        "SELECT DISTINCT object_key FROM object_locations \
         WHERE object_key > ?1 ORDER BY object_key LIMIT ?2",
        &[
            SqlValue::Text(after_object_key.unwrap_or("").into()),
            SqlValue::Int((limits.max_objects + 1) as i64),
        ],
    )?;
    let mut budget = ScrubReadBudget::new(limits.max_bytes, keep_running);
    let mut receipt_seq = seq.max(1);
    for row in objects.iter().take(limits.max_objects) {
        let [SqlValue::Text(key)] = row.as_slice() else {
            return Err(StoreError::Corruption("scrub object key shape".into()));
        };
        if !keep_running() {
            report.interrupted = true;
            break;
        }
        let rows = store.query(
            "SELECT l.store_path, l.encoding, l.quarantined, q.reason FROM object_locations l \
             LEFT JOIN quarantines q ON q.scope = 'location' AND q.subject = l.store_path \
             WHERE l.object_key = ?1 ORDER BY l.store_path LIMIT ?2",
            &[
                SqlValue::Text(key.clone()),
                SqlValue::Int((limits.max_replicas + 1) as i64),
            ],
        )?;
        let mut entries = Vec::new();
        let mut location_sizes = Vec::new();
        let mut required = Some(0_u64);
        let mut raw_locations = 0_u64;
        let mut largest_raw_donor: Option<u64> = None;
        for row in &rows {
            let [
                SqlValue::Text(path),
                SqlValue::Text(encoding),
                SqlValue::Int(flag),
                reason,
            ] = row.as_slice()
            else {
                return Err(StoreError::Corruption("scrub location shape".into()));
            };
            let quarantined = *flag != 0 || !matches!(reason, SqlValue::Null);
            if quarantined
                && !matches!(reason, SqlValue::Null)
                && !matches!(reason, SqlValue::Text(reason)
                    if repairable_location_hold(reason))
            {
                // A checksum sweep cannot overwrite a collision/trust hold
                // or count its quarantined bytes as a usable donor.
                required = None;
            }
            // Reserve one EOF probe per file. Byte budgets count actual reads,
            // not metadata lengths, so growth cannot overrun the bound.
            let location_size = scrub_location_size(root, path, encoding);
            required = required.and_then(|size| {
                location_size
                    .and_then(|len| len.checked_add(1))
                    .and_then(|len| size.checked_add(len))
            });
            if encoding == RAW_PROFILE_V1 {
                raw_locations += 1;
                if !quarantined && let Some(size) = location_size {
                    largest_raw_donor = Some(largest_raw_donor.unwrap_or(0).max(size));
                }
            }
            location_sizes.push(location_size);
            entries.push((path.clone(), encoding.clone(), quarantined));
        }
        // A new checksum failure may require a copy plus independent proof
        // rereads. Reserve the entire worst-case repair before scanning: an
        // object which only fits its initial scan must not retry forever at
        // the same cursor while exhausting every pass halfway through repair.
        if let Some(donor_bytes) = largest_raw_donor {
            required = required.and_then(|size| {
                donor_bytes
                    .checked_add(1)
                    .and_then(|bytes| bytes.checked_mul(1 + MAX_REPAIR_PROOF_READS))
                    .and_then(|bytes| bytes.checked_mul(raw_locations.saturating_sub(1)))
                    .and_then(|bytes| size.checked_add(bytes))
            });
        }
        let release_logical_hold = inspect_quarantine(store, QuarantineScope::LogicalObject, key)?
            .is_some_and(|row| row.reason == "scrub-all-replicas-corrupt");
        let logical_proof_bytes = if release_logical_hold {
            entries
                .iter()
                .zip(&location_sizes)
                .try_fold(0_u64, |total, ((_, encoding, _), size)| {
                    if !copy_proves_object(encoding, key) {
                        return Some(total);
                    }
                    // A repaired raw location will have the donor's length,
                    // not the corrupt/missing file's observed length.
                    size.and_then(|size| {
                        let size = if encoding == RAW_PROFILE_V1 {
                            size.max(largest_raw_donor.unwrap_or(0))
                        } else {
                            size
                        };
                        size.checked_add(1).and_then(|size| total.checked_add(size))
                    })
                })
                .and_then(|bytes| bytes.checked_mul(MAX_REPAIR_PROOF_READS))
        } else {
            Some(0)
        };
        required =
            required.and_then(|size| logical_proof_bytes.and_then(|bytes| size.checked_add(bytes)));
        if rows.len() > limits.max_replicas || required.is_none_or(|bytes| bytes > limits.max_bytes)
        {
            report.deferred_objects += 1;
        } else if required.is_some_and(|bytes| bytes > budget.remaining) {
            // Retry this object with a fresh pass budget, not a partial set.
            report.interrupted = true;
            break;
        } else {
            scrub_object_locations(
                store,
                key,
                &entries,
                &mut receipt_seq,
                &mut report.scrub,
                &mut budget,
                logical_proof_bytes.unwrap_or(0),
            )?;
            if budget.interrupted {
                report.interrupted = true;
                break;
            }
        }
        report.inspected_objects += 1;
        report.next_object_key = Some(key.clone());
    }
    if !report.interrupted && objects.len() <= limits.max_objects {
        report.next_object_key = None;
    }
    report.scanned_bytes = budget.scanned;
    report.proof_read_bytes_reserved = budget.proof_read_bytes_reserved;
    report.repaired_bytes = budget.repaired;
    Ok(report)
}

fn scrub_location_size(root: &Path, locator: &str, encoding: &str) -> Option<u64> {
    let physical = if encoding == crate::pack::PACK_PROFILE_V1 {
        locator.rsplit_once('#')?.0
    } else {
        locator
    };
    let path = Path::new(physical);
    let relative = path.strip_prefix(root).ok()?;
    if relative.as_os_str().is_empty()
        || !relative
            .components()
            .all(|component| matches!(component, std::path::Component::Normal(_)))
    {
        return None;
    }
    let mut current = root.to_path_buf();
    let mut components = relative.components().peekable();
    while let Some(component) = components.next() {
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if components.peek().is_some() && metadata.is_dir() => {}
            Ok(metadata) if components.peek().is_none() && metadata.is_file() => {
                return Some(metadata.len());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(0),
            _ => return None,
        }
    }
    None
}

fn scrub_object_locations(
    store: &mut dyn RabsMetadataStore,
    object_key: &str,
    entries: &[(String, String, bool)],
    receipt_seq: &mut u64,
    report: &mut ScrubReport,
    budget: &mut ScrubReadBudget<'_>,
    logical_proof_bytes: u64,
) -> Result<(), StoreError> {
    let mut healthy_raw_paths = Vec::new();
    let mut healthy_any = false;
    let mut healthy_logical_copy = false;
    let mut corrupt_entries = Vec::new();
    for (path, encoding, quarantined) in entries {
        if *quarantined {
            // Retain a failed pass's repair target across cancellation and
            // restart. A quarantined copy can never nominate itself donor.
            corrupt_entries.push((path.clone(), encoding.clone(), true));
            continue;
        }
        report.scanned_locations += 1;
        if verify_location_with_budget(path, encoding, object_key, budget) {
            report.healthy_locations += 1;
            healthy_any = true;
            healthy_logical_copy |= copy_proves_object(encoding, object_key);
            if encoding == RAW_PROFILE_V1 {
                healthy_raw_paths.push(path.clone());
            }
        } else {
            corrupt_entries.push((path.clone(), encoding.clone(), false));
        }
        if budget.interrupted {
            return Ok(());
        }
    }

    if !budget.checkpoint() {
        return Ok(());
    }

    for (bad_path, _, quarantined) in &corrupt_entries {
        if *quarantined {
            continue;
        }
        if !budget.checkpoint() {
            return Ok(());
        }
        store.add_quarantine(
            QuarantineScope::Location,
            bad_path,
            "scrub-checksum-mismatch",
        )?;
        store.record_decision_receipt(
            QUARANTINE_RECEIPT_KIND,
            bad_path,
            *receipt_seq,
            "quarantine-location",
            "scrub-checksum-mismatch",
        )?;
        *receipt_seq = receipt_seq.saturating_add(1);
        report.quarantined_locations.push(bad_path.clone());
    }

    if let Some(donor) = healthy_raw_paths.first() {
        // Repair corrupt raw replicas from a verified raw donor replica.
        // Never overwrite a shared pack file in place with a single member.
        for (bad_path, bad_encoding, _) in &corrupt_entries {
            if !budget.checkpoint() {
                return Ok(());
            }
            if bad_encoding != RAW_PROFILE_V1 {
                continue;
            }
            if store
                .query(
                    "SELECT 1 FROM object_locations WHERE store_path = ?1 LIMIT 2",
                    &[SqlValue::Text(bad_path.clone())],
                )?
                .len()
                != 1
            {
                continue;
            }
            let bad_dest = Path::new(bad_path);
            let Some(parent) = bad_dest.parent() else {
                continue;
            };
            let staging = staging_path(parent, bad_dest);
            let Some(copied) = copy_scrub_replica(donor, &staging, object_key, budget) else {
                if budget.interrupted {
                    return Ok(());
                }
                continue;
            };
            if std::fs::rename(&staging, bad_dest).is_ok()
                && std::fs::File::open(parent)
                    .and_then(|dir| dir.sync_all())
                    .is_ok()
            {
                let Some(proof_bytes) = copied
                    .checked_add(1)
                    .and_then(|bytes| bytes.checked_mul(MAX_REPAIR_PROOF_READS))
                else {
                    return Err(StoreError::Corruption(
                        "scrub proof read bound overflow".into(),
                    ));
                };
                if !budget.reserve_proof_reads(proof_bytes) {
                    return Ok(());
                }
                let repair_id =
                    store.verify_quarantine_repair(QuarantineScope::Location, bad_path)?;
                if !budget.checkpoint() {
                    return Ok(());
                }
                if store.release_quarantine_with_receipt(
                    QuarantineScope::Location,
                    bad_path,
                    &repair_id,
                    *receipt_seq,
                )? {
                    report.repaired_locations.push(bad_path.clone());
                    budget.repaired = budget.repaired.saturating_add(copied);
                }
                *receipt_seq = receipt_seq.saturating_add(1);
            } else {
                let _ = std::fs::remove_file(&staging);
            }
        }
    } else if !healthy_any
        && !corrupt_entries.is_empty()
        && inspect_quarantine(store, QuarantineScope::LogicalObject, object_key)?
            .is_none_or(|row| row.reason == "scrub-all-replicas-corrupt")
    {
        // All replicas of this object are corrupt: escalate to LogicalObject.
        if !budget.checkpoint() {
            return Ok(());
        }
        store.add_quarantine(
            QuarantineScope::LogicalObject,
            object_key,
            "scrub-all-replicas-corrupt",
        )?;
        store.record_decision_receipt(
            QUARANTINE_RECEIPT_KIND,
            object_key,
            *receipt_seq,
            "escalate-logical-object",
            "scrub-all-replicas-corrupt",
        )?;
        *receipt_seq = receipt_seq.saturating_add(1);
        report.escalated_logical_objects.push(object_key.to_owned());
    }

    // A recovered physical copy does not silently clear stronger logical or
    // action holds. Only the scrub's own all-replicas-damaged incident may be
    // released, through the same generation-bound byte proof as operator repair.
    if !budget.interrupted
        && healthy_logical_copy
        && inspect_quarantine(store, QuarantineScope::LogicalObject, object_key)?
            .is_some_and(|row| row.reason == "scrub-all-replicas-corrupt")
    {
        if !budget.reserve_proof_reads(logical_proof_bytes) {
            return Ok(());
        }
        let repair = store.verify_quarantine_repair(QuarantineScope::LogicalObject, object_key)?;
        if !budget.checkpoint() {
            return Ok(());
        }
        store.release_quarantine_with_receipt(
            QuarantineScope::LogicalObject,
            object_key,
            &repair,
            *receipt_seq,
        )?;
        *receipt_seq = receipt_seq.saturating_add(1);
    }

    Ok(())
}

fn copy_scrub_replica(
    donor: &str,
    staging: &Path,
    object_key: &str,
    budget: &mut ScrubReadBudget<'_>,
) -> Option<u64> {
    use std::io::Write as _;
    let mut source = open_cas_copy(donor).ok()?;
    let mut target = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(staging)
        .ok()?;
    let copied = (|| {
        let mut writer = StreamingObjectWriter::new(DigestRequest::default(), None);
        let mut bytes = 0_u64;
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let count = budget.read(&mut source, &mut buffer).ok()?;
            if count == 0 {
                break;
            }
            target.write_all(&buffer[..count]).ok()?;
            writer.write(&buffer[..count]).ok()?;
            bytes = bytes.checked_add(count as u64)?;
        }
        if digest_key(&writer.finish().ok()?.atp_content_id) != object_key {
            return None;
        }
        target.sync_all().ok()?;
        Some(bytes)
    })();
    if copied.is_none() {
        // Only clean staging created by this invocation. A create_new
        // collision above must preserve the previous owner's file.
        let _ = std::fs::remove_file(staging);
    }
    copied
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    /// Simple content fingerprint for the corruption tests (FNV-1a —
    /// test-local; real CAS identity uses typed SHA-256 digests).
    fn fingerprint(path: &PathBuf) -> u64 {
        let bytes = fs::read(path).unwrap();
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in bytes {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir()
            .join("rabs-d023-tests")
            .join(format!("{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn writable_hardlinks_are_unrepresentable_and_fallbacks_apply() {
        // Structural: exhaustive match — no hardlink variant exists.
        for mode in [
            MaterializationMode::PrivateCopy,
            MaterializationMode::VerifiedCowReflink,
            MaterializationMode::ReadOnlyBind,
        ] {
            match mode {
                MaterializationMode::PrivateCopy
                | MaterializationMode::VerifiedCowReflink
                | MaterializationMode::ReadOnlyBind => {}
            }
        }
        // Decision table: immutable -> read-only bind; mutable with
        // UNVERIFIED reflink -> private copy (the fallback rule);
        // verified reflink -> CoW.
        assert_eq!(
            decide_materialization(false, true, true),
            MaterializationMode::ReadOnlyBind
        );
        assert_eq!(
            decide_materialization(true, true, false),
            MaterializationMode::PrivateCopy,
            "unverified reflink implementations fall back to copy"
        );
        assert_eq!(
            decide_materialization(true, false, false),
            MaterializationMode::PrivateCopy
        );
        assert_eq!(
            decide_materialization(true, true, true),
            MaterializationMode::VerifiedCowReflink
        );
    }

    #[test]
    fn private_copy_mutation_never_changes_cas_bytes() {
        // THE acceptance: materialize via private copy, mutate the
        // materialization aggressively — the CAS object's fingerprint
        // is unchanged.
        let dir = scratch_dir("private-copy");
        let cas_object = dir.join("cas-object.rlib");
        fs::write(&cas_object, b"immutable cas bytes").unwrap();
        let before = fingerprint(&cas_object);

        let materialized = dir.join("target-out.rlib");
        fs::copy(&cas_object, &materialized).unwrap();
        // Mutate the materialization (what cargo/rustc might do).
        fs::write(&materialized, b"locally rewritten output").unwrap();

        assert_eq!(
            fingerprint(&cas_object),
            before,
            "CAS digest must never change after materialization mutation"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A store with `bytes` really put into a real blob layout.
    fn store_with_object(
        dir: &Path,
        bytes: &[u8],
    ) -> (
        crate::metadata_store::SqlMetadataStore<crate::metadata_store::RusqliteEngine>,
        crate::blob_store::BlobStoreLayout,
        TypedDigest,
    ) {
        use crate::blob_store::{BlobStoreLayout, DurabilityPolicy, PutLimits, put_if_absent};
        use crate::digest_set::digest_set;
        use crate::metadata_store::{RusqliteEngine, SqlMetadataStore};

        let layout = BlobStoreLayout::open(&dir.join("blobs")).unwrap();
        let engine = RusqliteEngine::open(&dir.join("meta.sqlite")).unwrap();
        let mut store = SqlMetadataStore::open(engine).unwrap();
        let declared = digest_set(bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        let mut reader = bytes;
        put_if_absent(
            &layout,
            &mut store,
            &declared,
            &mut reader,
            PutLimits::default(),
            DurabilityPolicy::FULL,
        )
        .expect("put");
        (store, layout, declared)
    }

    #[test]
    fn h017_production_materialization_preserves_cas_content_and_metadata() {
        let dir = tempfile::tempdir().unwrap().keep();
        let bytes = b"shared immutable artifact".repeat(4096);
        let (mut store, _layout, object) = store_with_object(&dir, &bytes);
        let source = PathBuf::from(&store.object_locations(&object).unwrap()[0].0);
        let before = fs::metadata(&source).unwrap();
        let target = dir.join("target.rlib");
        assert_eq!(
            materialize_object(
                &mut store,
                &object,
                &target,
                MaterializationMode::VerifiedCowReflink
            )
            .unwrap(),
            bytes.len() as u64
        );
        assert_eq!(fs::read(&target).unwrap(), bytes);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            assert_ne!(before.ino(), fs::metadata(&target).unwrap().ino());
            fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(fs::metadata(&source).unwrap().mode(), before.mode());
        }
        filetime::set_file_mtime(&target, FileTime::from_unix_time(123, 0)).unwrap();
        fs::write(&target, b"mutated subscriber output").unwrap();
        assert_eq!(fs::read(&source).unwrap(), bytes);
        assert_eq!(
            fs::metadata(&source).unwrap().modified().unwrap(),
            before.modified().unwrap()
        );
        eprintln!(
            "H017 production content/metadata isolation evidence: {}",
            dir.display()
        );
    }

    #[test]
    fn h017_reflink_request_still_refuses_corrupt_bytes_before_publication() {
        let dir = tempfile::tempdir().unwrap().keep();
        let (mut store, _layout, object) = store_with_object(&dir, b"original object");
        let source = &store.object_locations(&object).unwrap()[0].0;
        fs::write(source, b"corrupt object").unwrap();
        let target = dir.join("existing.rlib");
        fs::write(&target, b"previous artifact").unwrap();
        assert!(matches!(
            materialize_object(
                &mut store,
                &object,
                &target,
                MaterializationMode::VerifiedCowReflink
            ),
            Err(MaterializeError::ContentMismatch { .. })
        ));
        assert_eq!(fs::read(&target).unwrap(), b"previous artifact");
    }

    #[test]
    fn h017_empty_object_replaces_existing_output_without_stale_suffix() {
        let dir = tempfile::tempdir().unwrap().keep();
        let (mut store, _layout, object) = store_with_object(&dir, b"");
        let target = dir.join("empty.rlib");
        fs::write(&target, b"previous nonempty output").unwrap();
        assert_eq!(
            materialize_object(
                &mut store,
                &object,
                &target,
                MaterializationMode::VerifiedCowReflink
            )
            .unwrap(),
            0
        );
        assert!(fs::read(&target).unwrap().is_empty());
    }

    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "sparc", target_arch = "sparc64"))
    ))]
    #[test]
    fn h017_tmpfs_unsupported_reflink_falls_back_to_verified_copy() {
        let dir = tempfile::tempdir_in("/dev/shm").unwrap().keep();
        let source = dir.join("source");
        let target = dir.join("target");
        let bytes = b"tmpfs fallback artifact";
        fs::write(&source, bytes).unwrap();
        // This case requires a genuinely unsupported filesystem, not an injected
        // ioctl failure. The separate opt-in test requires real reflink success.
        assert!(!verify_reflink_isolation(&dir).unwrap());
        let object = crate::digest_set::digest_set(bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        let (count, reflinked) = copy_verified(
            source.to_str().unwrap(),
            &object,
            &digest_key(&object),
            &dir,
            &target,
            MaterializationMode::VerifiedCowReflink,
            &|_| Ok(()),
        )
        .unwrap();
        assert!(!reflinked);
        assert_eq!(count, bytes.len() as u64);
        assert_eq!(fs::read(&target).unwrap(), bytes);
        fs::write(&target, b"independent").unwrap();
        assert_eq!(fs::read(&source).unwrap(), bytes);
        eprintln!(
            "H017 tmpfs verified-copy fallback evidence: {}",
            dir.display()
        );
    }

    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "sparc", target_arch = "sparc64"))
    ))]
    #[test]
    #[ignore = "requires RABS_REFLINK_TEST_ROOT on a real reflink-capable filesystem"]
    fn h017_real_reflink_backend_is_required_and_mutation_independent() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let root = std::env::var_os("RABS_REFLINK_TEST_ROOT").expect("explicit capable filesystem");
        let dir = tempfile::tempdir_in(root).unwrap().keep();
        assert!(
            verify_reflink_isolation(&dir).unwrap(),
            "filesystem must support real reflinks"
        );
        let source = dir.join("source");
        let target = dir.join("target");
        let bytes = b"reflink immutable artifact".repeat(4096);
        fs::write(&source, &bytes).unwrap();
        let before = fs::metadata(&source).unwrap();
        let object = crate::digest_set::digest_set(&bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        let (count, reflinked) = copy_verified(
            source.to_str().unwrap(),
            &object,
            &digest_key(&object),
            &dir,
            &target,
            MaterializationMode::VerifiedCowReflink,
            &|_| Ok(()),
        )
        .unwrap();
        assert!(
            reflinked,
            "copy fallback must not satisfy the positive reflink gate"
        );
        assert_eq!(count, bytes.len() as u64);
        assert_eq!(fs::read(&target).unwrap(), bytes);
        assert_ne!(before.ino(), fs::metadata(&target).unwrap().ino());
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        filetime::set_file_mtime(&target, FileTime::from_unix_time(123, 0)).unwrap();
        fs::write(&target, b"target changed").unwrap();
        assert_eq!(fs::read(&source).unwrap(), bytes);
        let after = fs::metadata(&source).unwrap();
        assert_eq!(after.mode(), before.mode());
        assert_eq!(after.modified().unwrap(), before.modified().unwrap());
        fs::write(&source, b"source changed later").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"target changed");
        eprintln!(
            "H017 real reflink content+metadata evidence: {}",
            dir.display()
        );
    }

    #[test]
    fn materializes_real_bytes_and_the_copy_is_private() {
        let dir = scratch_dir("materialize");
        let bytes = b"the committed artifact bytes".repeat(1000);
        let (mut store, _layout, object) = store_with_object(&dir, &bytes);

        // Into a path whose parent does not exist yet (a fresh worktree).
        let destination = dir
            .join("worktree")
            .join("target")
            .join("debug")
            .join("lib.rlib");
        let written = materialize_object(
            &mut store,
            &object,
            &destination,
            MaterializationMode::PrivateCopy,
        )
        .expect("materialize");
        assert_eq!(written as usize, bytes.len());
        assert_eq!(fs::read(&destination).unwrap(), bytes);

        // The D023 property, now on the REAL path: mutating what we
        // materialized cannot reach back into the CAS bytes.
        let cas_path = store.object_locations(&object).unwrap()[0].0.clone();
        let before = fingerprint(&PathBuf::from(&cas_path));
        fs::write(&destination, b"cargo rewrote its output").unwrap();
        assert_eq!(
            fingerprint(&PathBuf::from(&cas_path)),
            before,
            "materialization must never alias the CAS inode"
        );

        // No staging litter beside the destination.
        let leftovers: Vec<_> = fs::read_dir(destination.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".rabs-mat-"))
            .collect();
        assert!(leftovers.is_empty(), "staging files left behind");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_corrupt_store_copy_is_refused_and_nothing_is_installed() {
        let dir = scratch_dir("corrupt");
        let bytes = b"honest bytes";
        let (mut store, _layout, object) = store_with_object(&dir, bytes);

        // Rot the stored copy behind the store's back (bit rot, a bad
        // disk, a careless operator).
        let cas_path = store.object_locations(&object).unwrap()[0].0.clone();
        fs::write(&cas_path, b"tampered!!!!").unwrap();

        let destination = dir.join("out.rlib");
        let outcome = materialize_object(
            &mut store,
            &object,
            &destination,
            MaterializationMode::PrivateCopy,
        );
        assert!(
            matches!(outcome, Err(MaterializeError::ContentMismatch { .. })),
            "corrupt bytes must be refused, got {outcome:?}"
        );
        assert!(
            !destination.exists(),
            "a refused materialization must install nothing"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_object_with_no_copy_and_an_unimplemented_mode_are_typed_refusals() {
        let dir = scratch_dir("no-copy");
        let (mut store, _layout, object) = store_with_object(&dir, b"present");
        let absent = crate::digest_set::digest_set(b"never stored", DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;

        assert!(matches!(
            materialize_object(
                &mut store,
                &absent,
                &dir.join("a.rlib"),
                MaterializationMode::PrivateCopy
            ),
            Err(MaterializeError::NoUsableCopy { .. })
        ));
        // Copy is not a substitute for a requested read-only bind.
        assert_eq!(
            materialize_object(
                &mut store,
                &object,
                &dir.join("b.rlib"),
                MaterializationMode::ReadOnlyBind,
            ),
            Err(MaterializeError::ModeUnsupported(
                MaterializationMode::ReadOnlyBind
            ))
        );
        assert!(!dir.join("b.rlib").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn logical_quarantine_blocks_byte_correct_artifacts_before_destination_creation() {
        use crate::metadata_store::QuarantineScope;

        let dir = tempfile::tempdir().unwrap();
        let (mut store, _layout, object) = store_with_object(dir.path(), b"valid bytes");
        let key = digest_key(&object);
        store
            .add_quarantine(QuarantineScope::LogicalObject, &key, "unresolved incident")
            .unwrap();
        for mode in [
            MaterializationMode::PrivateCopy,
            MaterializationMode::VerifiedCowReflink,
        ] {
            let destination = dir.path().join("subscriber/target/out.rlib");
            assert_eq!(
                materialize_object(&mut store, &object, &destination, mode),
                Err(MaterializeError::QuarantinedObject {
                    object: key.clone()
                })
            );
            assert!(!dir.path().join("subscriber").exists());
        }
        let existing = dir.path().join("existing.rlib");
        fs::write(&existing, b"older output").unwrap();
        assert!(matches!(
            materialize_object(
                &mut store,
                &object,
                &existing,
                MaterializationMode::PrivateCopy
            ),
            Err(MaterializeError::QuarantinedObject { .. })
        ));
        assert_eq!(fs::read(&existing).unwrap(), b"older output");
    }

    #[test]
    fn corrupt_materialization_durably_excludes_the_bad_location() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, _layout, object) = store_with_object(dir.path(), b"valid bytes");
        let source = PathBuf::from(&store.object_locations(&object).unwrap()[0].0);
        fs::write(&source, b"corrupt bytes").unwrap();
        let destination = dir.path().join("out.rlib");
        fs::write(&destination, b"old output").unwrap();
        assert!(matches!(
            materialize_object(
                &mut store,
                &object,
                &destination,
                MaterializationMode::PrivateCopy
            ),
            Err(MaterializeError::ContentMismatch { .. })
        ));
        assert_eq!(fs::read(&destination).unwrap(), b"old output");
        // Preserve the bad bytes for inspection instead of deleting evidence.
        assert_eq!(fs::read(&source).unwrap(), b"corrupt bytes");
        drop(store);

        let engine = RusqliteEngine::open(&dir.path().join("meta.sqlite")).unwrap();
        let mut reopened = SqlMetadataStore::open(engine).unwrap();
        reopened.intern_domain(object.domain);
        assert!(reopened.object_locations(&object).unwrap().is_empty());
        assert!(matches!(
            materialize_object(
                &mut reopened,
                &object,
                &destination,
                MaterializationMode::PrivateCopy
            ),
            Err(MaterializeError::NoUsableCopy { .. })
        ));
        assert_eq!(fs::read(&destination).unwrap(), b"old output");
    }

    #[test]
    fn corrupt_replicas_fail_over_to_verified_bytes_and_stay_quarantined_after_reopen() {
        for mode in [
            MaterializationMode::PrivateCopy,
            MaterializationMode::VerifiedCowReflink,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let bytes = b"replicated artifact bytes";
            let (mut store, _layout, object) = store_with_object(dir.path(), bytes);
            let primary = store.object_locations(&object).unwrap()[0].0.clone();
            let bad_replica = dir.path().join("replica-bad");
            let good_replica = dir.path().join("replica-good");
            fs::write(&primary, b"corrupt primary").unwrap();
            fs::write(&bad_replica, b"corrupt replica").unwrap();
            fs::write(&good_replica, bytes).unwrap();
            for path in [&bad_replica, &good_replica] {
                store
                    .add_location(
                        &object,
                        path.to_str().unwrap(),
                        Some(2),
                        RAW_PROFILE_V1,
                        true,
                    )
                    .unwrap();
            }
            let destination = dir.path().join("subscriber/artifact");
            let preparations = std::cell::Cell::new(0);
            let written =
                materialize_object_prepared(&mut store, &object, &destination, mode, |_| {
                    preparations.set(preparations.get() + 1);
                    Ok(())
                })
                .unwrap();
            assert_eq!(written, bytes.len() as u64);
            assert_eq!(preparations.get(), 1, "only verified bytes may be prepared");
            assert_eq!(fs::read(&destination).unwrap(), bytes);
            assert_eq!(fs::read(&primary).unwrap(), b"corrupt primary");
            assert_eq!(fs::read(&bad_replica).unwrap(), b"corrupt replica");
            fs::write(&destination, b"subscriber mutation").unwrap();
            assert_eq!(fs::read(&good_replica).unwrap(), bytes);

            drop(store);
            let engine = RusqliteEngine::open(&dir.path().join("meta.sqlite")).unwrap();
            let mut reopened = SqlMetadataStore::open(engine).unwrap();
            reopened.intern_domain(object.domain);
            let locations = reopened.object_locations(&object).unwrap();
            assert_eq!(locations.len(), 1);
            assert_eq!(locations[0].0, good_replica.to_str().unwrap());
            assert!(
                inspect_quarantine(
                    &mut reopened,
                    crate::metadata_store::QuarantineScope::LogicalObject,
                    &digest_key(&object),
                )
                .unwrap()
                .is_none(),
                "a corrupt location must not quarantine a healthy logical object"
            );
        }
    }

    #[test]
    fn exhausted_replicas_preserve_corruption_error_and_previous_destination() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, _layout, object) = store_with_object(dir.path(), b"valid bytes");
        let primary = store.object_locations(&object).unwrap()[0].0.clone();
        let corrupt = dir.path().join("replica-corrupt");
        let absent = dir.path().join("replica-missing");
        fs::write(&primary, b"corrupt primary").unwrap();
        fs::write(&corrupt, b"corrupt replica").unwrap();
        for path in [&corrupt, &absent] {
            store
                .add_location(
                    &object,
                    path.to_str().unwrap(),
                    Some(2),
                    RAW_PROFILE_V1,
                    true,
                )
                .unwrap();
        }
        let destination = dir.path().join("artifact");
        fs::write(&destination, b"previous artifact").unwrap();
        let failure = materialize_object(
            &mut store,
            &object,
            &destination,
            MaterializationMode::PrivateCopy,
        )
        .unwrap_err();
        assert!(matches!(
            failure,
            MaterializeError::ContentMismatch { path, .. } if path == primary
        ));
        assert_eq!(fs::read(destination).unwrap(), b"previous artifact");
        let remaining = store.object_locations(&object).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].0, absent.to_str().unwrap());
        assert_eq!(fs::read(corrupt).unwrap(), b"corrupt replica");
    }

    #[test]
    fn failed_quarantine_write_stops_before_healthy_replica_preparation() {
        use crate::metadata_store::SqlEngine;

        let dir = tempfile::tempdir().unwrap();
        let bytes = b"valid bytes";
        let (mut store, _layout, object) = store_with_object(dir.path(), bytes);
        let primary = store.object_locations(&object).unwrap()[0].0.clone();
        let healthy = dir.path().join("replica-healthy");
        fs::write(&primary, b"corrupt primary").unwrap();
        fs::write(&healthy, bytes).unwrap();
        store
            .add_location(
                &object,
                healthy.to_str().unwrap(),
                Some(2),
                RAW_PROFILE_V1,
                true,
            )
            .unwrap();
        store
            .engine_mut()
            .execute(
                "CREATE TRIGGER refuse_quarantine BEFORE UPDATE OF quarantined ON object_locations \
                 WHEN NEW.quarantined = 1 BEGIN SELECT RAISE(ABORT, 'quarantine unavailable'); END",
                &[],
            )
            .unwrap();
        let destination = dir.path().join("artifact");
        fs::write(&destination, b"previous artifact").unwrap();
        let preparations = std::cell::Cell::new(0);
        let failure = materialize_object_prepared(
            &mut store,
            &object,
            &destination,
            MaterializationMode::PrivateCopy,
            |_| {
                preparations.set(preparations.get() + 1);
                Ok(())
            },
        )
        .unwrap_err();
        assert!(matches!(failure, MaterializeError::Store(_)));
        assert_eq!(preparations.get(), 0);
        assert_eq!(fs::read(destination).unwrap(), b"previous artifact");
        assert_eq!(store.object_locations(&object).unwrap().len(), 2);
    }

    #[test]
    fn subscriber_preparation_failure_is_not_retried_on_another_replica() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = b"valid bytes";
        let (mut store, _layout, object) = store_with_object(dir.path(), bytes);
        let replica = dir.path().join("replica-healthy");
        fs::write(&replica, bytes).unwrap();
        store
            .add_location(
                &object,
                replica.to_str().unwrap(),
                Some(2),
                RAW_PROFILE_V1,
                true,
            )
            .unwrap();
        let destination = dir.path().join("artifact");
        fs::write(&destination, b"previous artifact").unwrap();
        let preparations = std::cell::Cell::new(0);
        let failure = materialize_object_prepared(
            &mut store,
            &object,
            &destination,
            MaterializationMode::PrivateCopy,
            |_| {
                preparations.set(preparations.get() + 1);
                Err(std::io::Error::other("subscriber preparation failed"))
            },
        )
        .unwrap_err();
        assert!(matches!(
            failure,
            MaterializeError::Io {
                step: "prepare-staging-metadata",
                ..
            }
        ));
        assert_eq!(preparations.get(), 1);
        assert_eq!(fs::read(destination).unwrap(), b"previous artifact");
        assert_eq!(store.object_locations(&object).unwrap().len(), 2);
    }

    #[test]
    fn cas_copy_opening_accepts_only_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("copy");
        fs::write(&source, b"regular bytes").unwrap();
        let mut file = open_cas_copy(source.to_str().unwrap()).unwrap();
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"regular bytes");
        assert!(matches!(
            open_cas_copy(dir.path().to_str().unwrap()),
            Err(MaterializeError::Unreadable { .. })
        ));
        assert!(matches!(
            open_cas_copy(dir.path().join("missing").to_str().unwrap()),
            Err(MaterializeError::Unreadable { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn cas_copy_opening_refuses_symlinks_and_unbounded_devices() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("copy");
        let alias = dir.path().join("alias");
        fs::write(&source, b"valid object bytes").unwrap();
        std::os::unix::fs::symlink(&source, &alias).unwrap();
        assert!(matches!(
            open_cas_copy(alias.to_str().unwrap()),
            Err(MaterializeError::Unreadable { .. })
        ));
        // A raw File::open + read-to-EOF loop would never finish on this
        // device. It must be rejected before any content hashing begins.
        assert!(matches!(
            open_cas_copy("/dev/zero"),
            Err(MaterializeError::Unreadable { .. })
        ));
    }

    #[test]
    fn materializing_over_an_existing_file_replaces_it_atomically() {
        let dir = scratch_dir("replace");
        let bytes = b"new committed output";
        let (mut store, _layout, object) = store_with_object(&dir, bytes);
        let destination = dir.join("out.rlib");
        fs::write(&destination, b"a stale artifact from an older build").unwrap();

        materialize_object(
            &mut store,
            &object,
            &destination,
            MaterializationMode::PrivateCopy,
        )
        .expect("materialize");
        assert_eq!(fs::read(&destination).unwrap(), bytes);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_staging_metadata_preserves_existing_bytes_and_freshness() {
        for mode in [
            MaterializationMode::PrivateCopy,
            MaterializationMode::VerifiedCowReflink,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (mut store, _layout, object) = store_with_object(dir.path(), b"new bytes");
            let destination = dir.path().join("out.rmeta");
            fs::write(&destination, b"previous output").unwrap();
            let previous = FileTime::from_unix_time(1_000_000_000, 0);
            filetime::set_file_mtime(&destination, previous).unwrap();
            let original_stamp = fs::metadata(&destination).unwrap().modified().unwrap();
            let calls = std::cell::Cell::new(0);

            let failure =
                materialize_object_prepared(&mut store, &object, &destination, mode, |staged| {
                    calls.set(calls.get() + 1);
                    assert_eq!(staged.metadata()?.len(), 9);
                    assert_eq!(fs::read(&destination)?, b"previous output");
                    staged.set_modified(SystemTime::UNIX_EPOCH)?;
                    Err(std::io::Error::other("injected metadata failure"))
                })
                .unwrap_err();

            assert_eq!(
                calls.get(),
                1,
                "metadata is prepared before one publication"
            );
            assert!(matches!(
                failure,
                MaterializeError::Io {
                    step: "prepare-staging-metadata",
                    ..
                }
            ));
            assert_eq!(fs::read(&destination).unwrap(), b"previous output");
            assert_eq!(
                fs::metadata(&destination).unwrap().modified().unwrap(),
                original_stamp
            );
            assert!(fs::read_dir(dir.path()).unwrap().all(|entry| {
                !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".rabs-mat-")
            }));
        }
    }

    #[test]
    fn failed_staging_metadata_does_not_publish_a_new_destination() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, _layout, object) = store_with_object(dir.path(), b"new bytes");
        let destination = dir.path().join("new.rmeta");
        let result = materialize_object_prepared(
            &mut store,
            &object,
            &destination,
            MaterializationMode::PrivateCopy,
            |_| Err(std::io::Error::other("injected metadata failure")),
        );
        assert!(result.is_err());
        assert!(!destination.exists());
        assert!(fs::read_dir(dir.path()).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".rabs-mat-")
        }));
    }

    #[test]
    fn action_freshness_is_installed_without_changing_cas_metadata() {
        for mode in [
            MaterializationMode::PrivateCopy,
            MaterializationMode::VerifiedCowReflink,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (mut store, _layout, object) = store_with_object(dir.path(), b"metadata bytes");
            let source = PathBuf::from(&store.object_locations(&object).unwrap()[0].0);
            let source_stamp = fs::metadata(&source).unwrap().modified().unwrap();
            let output = PlannedActionOutput {
                role: OutputRole::ProvisionalMetadata,
                virtual_path: RawBytes::from("out.rmeta"),
                object,
                destination: dir.path().join("out.rmeta"),
            };
            let freshness = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_234_567_890);

            let receipt =
                install_one(&mut store, &output, freshness, mode, &|_, _| Ok(())).unwrap();

            assert_eq!(receipt.bytes, 14);
            assert_eq!(receipt.destination, output.destination);
            assert_eq!(fs::read(&output.destination).unwrap(), b"metadata bytes");
            assert_eq!(
                fs::metadata(&output.destination)
                    .unwrap()
                    .modified()
                    .unwrap(),
                freshness
            );
            assert_eq!(
                fs::metadata(&source).unwrap().modified().unwrap(),
                source_stamp
            );
        }
    }

    #[test]
    fn the_forbidden_hardlink_mode_demonstrably_corrupts() {
        // The negative control: WHY the variant does not exist. A
        // writable hardlink aliases the inode — mutating through the
        // alias changes the CAS bytes. This test documents the hazard
        // the policy kills (and doubles as the inode-alias corruption
        // probe for filesystems under test).
        let dir = scratch_dir("hardlink-hazard");
        let cas_object = dir.join("cas-object.rlib");
        fs::write(&cas_object, b"immutable cas bytes").unwrap();
        let before = fingerprint(&cas_object);

        let alias = dir.join("aliased-out.rlib");
        fs::hard_link(&cas_object, &alias).unwrap();
        fs::write(&alias, b"corrupted through the alias").unwrap();

        assert_ne!(
            fingerprint(&cas_object),
            before,
            "the hazard is real: alias mutation rewrites CAS bytes — \
             which is exactly why no writable-hardlink mode exists"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------
    // K004: pipelined action materialization (.rmeta first; plan §87).
    // -----------------------------------------------------------------

    use crate::blob_store::{BlobStoreLayout, DurabilityPolicy, PutLimits, put_if_absent};
    use crate::digest_set::digest_set;
    use crate::metadata_store::{RusqliteEngine, SqlMetadataStore};
    use rabs_protocol::raw_bytes::RawBytes;
    use rabs_protocol::result_identity::OutputRole;

    type TestStore = SqlMetadataStore<RusqliteEngine>;

    /// One action, ONE store: every output object of an action goes
    /// into this store, because a served hit resolves through a single
    /// CAS. Returns the scratch dir (destination parent), the layout,
    /// and the store.
    fn k004_fixture(name: &str) -> (PathBuf, BlobStoreLayout, TestStore) {
        let dir = scratch_dir(name);
        let layout = BlobStoreLayout::open(&dir.join("blobs")).unwrap();
        let engine = RusqliteEngine::open(&dir.join("meta.sqlite")).unwrap();
        let store = SqlMetadataStore::open(engine).unwrap();
        (dir, layout, store)
    }

    /// Commit `bytes` into the shared store and declare the planned
    /// output Cargo asked for.
    fn planned(
        dir: &Path,
        layout: &BlobStoreLayout,
        store: &mut TestStore,
        role: OutputRole,
        name: &str,
        bytes: &[u8],
    ) -> PlannedActionOutput {
        let declared = digest_set(bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        let mut reader = bytes;
        put_if_absent(
            layout,
            store,
            &declared,
            &mut reader,
            PutLimits::default(),
            DurabilityPolicy::FULL,
        )
        .expect("put");
        PlannedActionOutput {
            role,
            virtual_path: RawBytes::new(name.as_bytes().to_vec()),
            object: declared,
            destination: dir.join(name),
        }
    }

    /// Rot the stored copy of `object` behind the store's back.
    fn rot(store: &mut TestStore, object: &TypedDigest) {
        let cas_path = store.object_locations(object).unwrap()[0].0.clone();
        fs::write(cas_path, b"tampered!!!!").unwrap();
    }

    #[test]
    fn rmeta_installs_before_everything_else_even_when_tail_copy_is_corrupt() {
        // THE ordering proof, black-box: corrupt ONE tail object's
        // stored copy. The action must fail — but the `.rmeta` must
        // already be on disk with exact verified bytes, proving the
        // head phase completed before the failing tail began.
        let (dir, layout, mut store) = k004_fixture("k004-head-first");
        let head = planned(
            &dir,
            &layout,
            &mut store,
            OutputRole::ProvisionalMetadata,
            "libfeat.rmeta",
            b"the exact provisional metadata",
        );
        let tail_a = planned(
            &dir,
            &layout,
            &mut store,
            OutputRole::Materializable,
            "b_libfeat.rlib",
            b"codegen a",
        );
        let tail_b = planned(
            &dir,
            &layout,
            &mut store,
            OutputRole::Materializable,
            "a_libfeat.rlib",
            b"codegen b",
        );
        rot(&mut store, &tail_b.object);

        let failure = materialize_action_outputs(
            &mut store,
            &[tail_a, tail_b.clone(), head.clone()],
            MaterializationMode::PrivateCopy,
        )
        .expect_err("corrupt tail copy must abort");
        assert!(
            matches!(failure.error, MaterializeError::ContentMismatch { .. }),
            "unexpected error: {:?}",
            failure.error
        );
        // Head installed BEFORE any tail work:
        assert_eq!(
            fs::read(&head.destination).unwrap(),
            b"the exact provisional metadata",
            ".rmeta must be fully installed before the tail failed"
        );
        // The deterministic tail order ran a_libfeat (corrupt) first,
        // so NOTHING of the tail survived; only the head is installed.
        assert_eq!(failure.installed.len(), 1);
        assert_eq!(failure.installed[0].virtual_path, head.virtual_path);
        assert!(
            !tail_b.destination.exists(),
            "the corrupt copy must install nothing"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_rmeta_aborts_before_any_tail_output_is_installed() {
        let (dir, layout, mut store) = k004_fixture("k004-corrupt-head");
        let head = planned(
            &dir,
            &layout,
            &mut store,
            OutputRole::ProvisionalMetadata,
            "libx.rmeta",
            b"provisional metadata bytes",
        );
        let tail = planned(
            &dir,
            &layout,
            &mut store,
            OutputRole::Materializable,
            "libx.rlib",
            b"codegen",
        );
        rot(&mut store, &head.object);

        let failure = materialize_action_outputs(
            &mut store,
            &[tail, head.clone()],
            MaterializationMode::PrivateCopy,
        )
        .expect_err("corrupt head must abort");
        assert!(matches!(
            failure.error,
            MaterializeError::ContentMismatch { .. }
        ));
        assert!(failure.installed.is_empty());
        assert!(!dir.join("libx.rlib").exists(), "no tail output may exist");
        assert!(!head.destination.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn freshness_stamp_is_one_coherent_instant_newer_than_preexisting_state() {
        // Plan §30 / risk R6: every output carries the SAME fresh mtime
        // so Cargo's mtime-sensitive freshness sees one coherent bundle,
        // newer than anything that predated the hit.
        let (dir, layout, mut store) = k004_fixture("k004-freshness");
        let head = planned(
            &dir,
            &layout,
            &mut store,
            OutputRole::ProvisionalMetadata,
            "m.rmeta",
            b"meta",
        );
        let depinfo = planned(
            &dir,
            &layout,
            &mut store,
            OutputRole::DepInfo,
            "lib.d",
            b"dep info",
        );
        let rlib = planned(
            &dir,
            &layout,
            &mut store,
            OutputRole::Materializable,
            "lib.rlib",
            b"codegen",
        );

        // Pre-existing files at the destinations (an older build's
        // outputs): the hit must land strictly NEWER than these.
        for out in [&head, &depinfo, &rlib] {
            fs::write(&out.destination, b"stale older build").unwrap();
        }
        let stale = filetime::FileTime::from_system_time(
            std::time::SystemTime::now() - std::time::Duration::from_secs(3600),
        );
        for out in [&head, &depinfo, &rlib] {
            filetime::set_file_mtime(&out.destination, stale).unwrap();
        }

        let receipt = materialize_action_outputs(
            &mut store,
            &[rlib, depinfo, head],
            MaterializationMode::PrivateCopy,
        )
        .expect("hit");
        assert_eq!(receipt.installed.len(), 3);

        let stamps: Vec<_> = receipt
            .installed
            .iter()
            .map(|done| {
                filetime::FileTime::from_last_modification_time(
                    &fs::metadata(&done.destination).unwrap(),
                )
            })
            .collect();
        assert_eq!(stamps[0], stamps[1], "one coherent bundle stamp");
        assert_eq!(stamps[1], stamps[2], "one coherent bundle stamp");
        assert!(
            stamps[0]
                > filetime::FileTime::from_system_time(
                    std::time::SystemTime::now() - std::time::Duration::from_secs(60)
                ),
            "hit outputs must be newer than recent inputs"
        );

        // Bytes are the committed objects, not the stale files.
        assert_eq!(fs::read(dir.join("m.rmeta")).unwrap(), b"meta");
        assert_eq!(fs::read(dir.join("lib.rlib")).unwrap(), b"codegen");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn receipt_order_is_deterministic_and_head_phase_is_measured() {
        let (dir, layout, mut store) = k004_fixture("k004-receipt");
        let head = planned(
            &dir,
            &layout,
            &mut store,
            OutputRole::ProvisionalMetadata,
            "z.rmeta",
            b"m",
        );
        let t1 = planned(
            &dir,
            &layout,
            &mut store,
            OutputRole::Materializable,
            "c.rlib",
            b"1",
        );
        let t2 = planned(
            &dir,
            &layout,
            &mut store,
            OutputRole::Materializable,
            "a.rlib",
            b"2",
        );
        let t3 = planned(&dir, &layout, &mut store, OutputRole::DepInfo, "b.d", b"3");

        // Input order deliberately scrambled; head declared LAST.
        let receipt = materialize_action_outputs(
            &mut store,
            &[t3, t1, head.clone(), t2],
            MaterializationMode::PrivateCopy,
        )
        .expect("hit");

        let names: Vec<String> = receipt
            .installed
            .iter()
            .map(|d| d.virtual_path.as_utf8().unwrap().to_owned())
            .collect();
        assert_eq!(
            names,
            vec![
                "z.rmeta".to_owned(),
                "a.rlib".to_owned(),
                "b.d".to_owned(),
                "c.rlib".to_owned()
            ],
            "head first, then deterministic virtual-path byte order"
        );
        assert!(receipt.head_nanos >= receipt.installed[0].nanos);
        assert!(receipt.tail_nanos > 0);
        assert!(receipt.total_nanos >= receipt.head_nanos + receipt.tail_nanos);
        assert!(
            receipt.head_nanos < 50_000_000,
            "small-artifact head phase took {}ns; the <50ms hit target is \
             a property this layer must exhibit on trivial inputs",
            receipt.head_nanos
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_destinations_are_refused_before_any_installation() {
        let (dir, layout, mut store) = k004_fixture("k004-duplicate");
        let a = planned(
            &dir,
            &layout,
            &mut store,
            OutputRole::Materializable,
            "same.rlib",
            b"1",
        );
        let other = planned(
            &dir,
            &layout,
            &mut store,
            OutputRole::DepInfo,
            "other.d",
            b"2",
        );
        let collision = PlannedActionOutput {
            role: OutputRole::Materializable,
            virtual_path: RawBytes::new(b"different-virtual".to_vec()),
            object: other.object.clone(),
            destination: a.destination.clone(),
        };
        let failure = materialize_action_outputs(
            &mut store,
            &[a.clone(), collision],
            MaterializationMode::PrivateCopy,
        )
        .expect_err("duplicate destination");
        assert!(matches!(
            failure.error,
            MaterializeError::DuplicateDestination { .. }
        ));
        assert!(failure.installed.is_empty());
        assert!(!a.destination.exists(), "nothing installed");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lexical_destination_aliases_are_refused_without_installation() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, _layout, object) = store_with_object(dir.path(), b"artifact");
        let first = PlannedActionOutput {
            role: OutputRole::Materializable,
            virtual_path: RawBytes::from("first"),
            object,
            destination: dir.path().join("out.rlib"),
        };
        let alias = PlannedActionOutput {
            virtual_path: RawBytes::from("second"),
            destination: dir.path().join(".").join("out.rlib"),
            ..first.clone()
        };
        let failure = materialize_action_outputs(
            &mut store,
            &[first.clone(), alias],
            MaterializationMode::PrivateCopy,
        )
        .unwrap_err();
        assert!(matches!(
            failure.error,
            MaterializeError::DuplicateDestination { .. }
        ));
        assert!(failure.installed.is_empty());
        assert!(!first.destination.exists());

        // Relative and absolute spelling must name the same reservation key.
        let relative = PlannedActionOutput {
            destination: PathBuf::from("relative-output.rlib"),
            ..first.clone()
        };
        let absolute = PlannedActionOutput {
            destination: std::env::current_dir().unwrap().join(&relative.destination),
            ..first
        };
        assert!(matches!(
            validate_action_destinations(&[relative, absolute]),
            Err(MaterializeError::DuplicateDestination { .. })
        ));
    }

    #[test]
    fn ancestor_destinations_are_refused_before_either_installation_order() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, _layout, object) = store_with_object(dir.path(), b"artifact");
        let parent = PlannedActionOutput {
            role: OutputRole::Materializable,
            virtual_path: RawBytes::from("parent"),
            object,
            destination: dir.path().join("bundle"),
        };
        let child = PlannedActionOutput {
            role: OutputRole::ProvisionalMetadata,
            virtual_path: RawBytes::from("child"),
            destination: parent.destination.join("child.rmeta"),
            ..parent.clone()
        };
        for outputs in [
            [parent.clone(), child.clone()],
            [child.clone(), parent.clone()],
        ] {
            let failure =
                materialize_action_outputs(&mut store, &outputs, MaterializationMode::PrivateCopy)
                    .unwrap_err();
            assert!(matches!(
                failure.error,
                MaterializeError::OverlappingDestinations { .. }
            ));
            assert!(failure.installed.is_empty());
            assert!(!parent.destination.exists());
        }
    }

    #[test]
    fn parent_traversal_is_not_lexically_collapsed_through_possible_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, _layout, object) = store_with_object(dir.path(), b"artifact");
        let output = PlannedActionOutput {
            role: OutputRole::ProvisionalMetadata,
            virtual_path: RawBytes::from("out.rmeta"),
            object,
            destination: dir.path().join("untrusted/../out.rmeta"),
        };
        let failure =
            materialize_action_outputs(&mut store, &[output], MaterializationMode::PrivateCopy)
                .unwrap_err();
        assert!(matches!(
            failure.error,
            MaterializeError::UnsafeDestination { .. }
        ));
        assert!(failure.installed.is_empty());
        assert!(!dir.path().join("untrusted").exists());
        assert!(!dir.path().join("out.rmeta").exists());
    }

    #[cfg(unix)]
    #[test]
    fn distinct_non_utf8_destinations_do_not_collide_through_lossy_display() {
        use std::os::unix::ffi::OsStringExt;

        let dir = tempfile::tempdir().unwrap();
        let (mut store, _layout, object) = store_with_object(dir.path(), b"artifact");
        let first = PlannedActionOutput {
            role: OutputRole::Materializable,
            virtual_path: RawBytes::from("first"),
            object,
            destination: dir
                .path()
                .join(std::ffi::OsString::from_vec(b"out-\xff".to_vec())),
        };
        let second = PlannedActionOutput {
            virtual_path: RawBytes::from("second"),
            destination: dir
                .path()
                .join(std::ffi::OsString::from_vec(b"out-\xfe".to_vec())),
            ..first.clone()
        };
        assert_eq!(
            first.destination.to_string_lossy(),
            second.destination.to_string_lossy()
        );
        let receipt = materialize_action_outputs(
            &mut store,
            &[first.clone(), second.clone()],
            MaterializationMode::PrivateCopy,
        )
        .unwrap();
        assert_eq!(receipt.installed.len(), 2);
        assert_eq!(fs::read(&first.destination).unwrap(), b"artifact");
        assert_eq!(fs::read(&second.destination).unwrap(), b"artifact");
    }

    #[test]
    fn empty_plan_is_a_vacuous_success_and_unsupported_modes_refuse() {
        let (dir, layout, mut store) = k004_fixture("k004-empty");
        let receipt = materialize_action_outputs(&mut store, &[], MaterializationMode::PrivateCopy)
            .expect("empty plan");
        assert_eq!(receipt.installed, Vec::new());
        // Vacuous phases still cost the elapsed() call itself — a few
        // hundred ns — so the honest assertion is the <50ms gate, not
        // a literal zero.
        assert!(receipt.head_nanos < 50_000_000);
        assert!(receipt.tail_nanos < 50_000_000);

        // The mode policy still rules at action level: an unimplemented
        // mode is refused, never downgraded.
        let out = planned(
            &dir,
            &layout,
            &mut store,
            OutputRole::Materializable,
            "x.rlib",
            b"x",
        );
        assert!(matches!(
            materialize_action_outputs(&mut store, &[out], MaterializationMode::ReadOnlyBind),
            Err(ActionMaterializeFailure {
                error: MaterializeError::ModeUnsupported(MaterializationMode::ReadOnlyBind),
                ..
            })
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------
    // K005: gated verbatim artifact-notification replay.
    // -----------------------------------------------------------------

    use crate::materialization::StoredArtifactNotification;

    fn notification(destination: &Path, body: &str) -> StoredArtifactNotification {
        StoredArtifactNotification {
            exact_line: body.as_bytes().to_vec(),
            announced_destination: destination.to_path_buf(),
        }
    }

    #[test]
    fn replay_is_gated_on_materialization_and_byte_verbatim() {
        let (dir, layout, mut store) = k004_fixture("k005-gated");
        let head = planned(
            &dir,
            &layout,
            &mut store,
            OutputRole::ProvisionalMetadata,
            "libg.rmeta",
            b"meta",
        );
        let depinfo = planned(
            &dir,
            &layout,
            &mut store,
            OutputRole::DepInfo,
            "libg.d",
            b"d",
        );
        let rlib = planned(
            &dir,
            &layout,
            &mut store,
            OutputRole::Materializable,
            "libg.rlib",
            b"code",
        );
        let receipt = materialize_action_outputs(
            &mut store,
            &[depinfo.clone(), rlib.clone(), head.clone()],
            MaterializationMode::PrivateCopy,
        )
        .expect("hit");

        // dep-info carries NO stored notification: no event for it.
        let lines = [
            notification(
                &rlib.destination,
                r#"{"artifact":"/wt/target/debug/libg.rlib","notification":true}"#,
            ),
            notification(
                &head.destination,
                r#"{"artifact":"/wt/target/debug/libg.rmeta","notification":true}"#,
            ),
        ];
        let stream = plan_notification_replay(&receipt, &lines).expect("stream");
        assert_eq!(stream.len(), 2, "exactly the stored lines, once each");
        assert!(
            stream[0].windows(11).any(|w| w == b"libg.rmeta\""),
            ".rmeta notification must lead: it is what unblocks dependents"
        );
        assert_eq!(
            stream[1], lines[0].exact_line,
            "tail line is byte-verbatim after its output"
        );
    }

    #[test]
    fn unbound_duplicate_and_empty_lines_are_typed_refusals() {
        let (dir, layout, mut store) = k004_fixture("k005-refusals");
        let head = planned(
            &dir,
            &layout,
            &mut store,
            OutputRole::ProvisionalMetadata,
            "m.rmeta",
            b"m",
        );
        let receipt = materialize_action_outputs(
            &mut store,
            std::slice::from_ref(&head),
            MaterializationMode::PrivateCopy,
        )
        .expect("hit");

        let stranger = dir.join("not-in-plan.rlib");
        assert_eq!(
            plan_notification_replay(&receipt, &[notification(&stranger, r#"{"artifact":"x"}"#)],),
            Err(ReplayPlanError::UnboundLine {
                path: stranger.to_string_lossy().into_owned()
            }),
            "no proof of completeness -> refuse, never emit"
        );
        let line = notification(&head.destination, r#"{"artifact":"m"}"#);
        assert_eq!(
            plan_notification_replay(&receipt, &[line.clone(), line]),
            Err(ReplayPlanError::DuplicateAnnouncement {
                path: head.destination.to_string_lossy().into_owned()
            }),
            "exactly-once makes duplicates unrepresentable"
        );
        assert_eq!(
            plan_notification_replay(&receipt, &[notification(&head.destination, "")]),
            Err(ReplayPlanError::EmptyLine),
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_hit_stream_matches_stock_pipelining() {
        // THE acceptance scenario. Stock pipelining observable order:
        // the .rmeta notification FIRST (Cargo's metadata edge
        // completes; dependents start), then remaining notifications,
        // each only after its output exists on disk. The cache-hit
        // stream must reproduce exactly that, from verbatim bytes.
        let (dir, layout, mut store) = k004_fixture("k005-stock-pipelining");
        let head = planned(
            &dir,
            &layout,
            &mut store,
            OutputRole::ProvisionalMetadata,
            "libs.rmeta",
            b"meta",
        );
        let rlib = planned(
            &dir,
            &layout,
            &mut store,
            OutputRole::Materializable,
            "libs.rlib",
            b"code",
        );
        let receipt = materialize_action_outputs(
            &mut store,
            &[rlib.clone(), head.clone()],
            MaterializationMode::PrivateCopy,
        )
        .expect("hit");

        let rmeta_line =
            br#"{"artifact":"/wt/target/debug/deps/libs.rmeta","focus":["Meta"]}"#.to_vec();
        let rlib_line =
            br#"{"artifact":"/wt/target/debug/deps/libs.rlib","focus":["Codegen"]}"#.to_vec();
        let stock_order = vec![rmeta_line.clone(), rlib_line.clone()];

        // Input deliberately REVERSED vs stock: gating, not input
        // order, produces the pipelining sequence.
        let stream = plan_notification_replay(
            &receipt,
            &[
                StoredArtifactNotification {
                    exact_line: rlib_line,
                    announced_destination: rlib.destination.clone(),
                },
                StoredArtifactNotification {
                    exact_line: rmeta_line,
                    announced_destination: head.destination.clone(),
                },
            ],
        )
        .expect("stream");

        assert_eq!(
            stream, stock_order,
            ".rmeta leads; each line follows its file"
        );

        // Structural anti-synthesis: every emitted byte came from a
        // stored line — the module exposes no constructor that could
        // have produced these bytes by itself.
        for (emitted, stored) in stream.iter().zip(stock_order.iter()) {
            assert_eq!(emitted, stored);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn h017_reflink_clone_branch_verifies_cloned_staging_and_isolates_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = b"cow-cloned-artifact-payload".repeat(256);
        let source = dir.path().join("source.rlib");
        let target = dir.path().join("target.rlib");
        fs::write(&source, &bytes).unwrap();
        let before = fs::metadata(&source).unwrap();
        let object = crate::digest_set::digest_set(&bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;

        // Exercise the `reflinked == true` branch deterministically via `copy_verified_with_cloner`.
        let (written, reflinked) = copy_verified_with_cloner(
            source.to_str().unwrap(),
            &object,
            &digest_key(&object),
            dir.path(),
            &target,
            MaterializationMode::VerifiedCowReflink,
            &|_| Ok(()),
            |mut src_file, mut dst_file, _parent| {
                src_file.rewind().unwrap();
                std::io::copy(&mut src_file, &mut dst_file).unwrap() == bytes.len() as u64
            },
        )
        .expect("verified CoW clone branch must succeed");
        assert!(reflinked);
        assert_eq!(written, bytes.len() as u64);
        assert_eq!(fs::read(&target).unwrap(), bytes);

        // Mutating the materialized target never mutates the CAS source.
        fs::write(&target, b"mutated target").unwrap();
        assert_eq!(fs::read(&source).unwrap(), bytes);
        assert_eq!(
            fs::metadata(&source).unwrap().modified().unwrap(),
            before.modified().unwrap()
        );

        // If the clone produces corrupt bytes, the `reflinked == true` branch catches the digest mismatch
        // and leaves the destination untouched.
        let untouched = dir.path().join("untouched.rlib");
        let mismatch = copy_verified_with_cloner(
            source.to_str().unwrap(),
            &object,
            &digest_key(&object),
            dir.path(),
            &untouched,
            MaterializationMode::VerifiedCowReflink,
            &|_| Ok(()),
            |_src_file, mut dst_file, _parent| {
                std::io::Write::write_all(&mut dst_file, b"corrupt-cloned-bytes").is_ok()
            },
        );
        assert!(matches!(
            mismatch,
            Err(MaterializeError::ContentMismatch { .. })
        ));
        assert!(!untouched.exists());
    }

    #[test]
    fn h012_t017_location_quarantine_preserves_logical_and_action_validity_when_healthy_replica_exists()
     {
        let dir = tempfile::tempdir().unwrap();
        let bytes = b"replicated cas artifact bytes";
        let (mut store, _layout, object) = store_with_object(dir.path(), bytes);
        let obj_key = digest_key(&object);
        let primary_path = store.object_locations(&object).unwrap()[0].0.clone();

        // Add a second verified replica on disk.
        let replica_b = dir.path().join("replica-b.raw");
        fs::write(&replica_b, bytes).unwrap();
        let replica_b_str = replica_b.to_string_lossy().into_owned();
        store
            .add_location(&object, &replica_b_str, Some(2), RAW_PROFILE_V1, true)
            .unwrap();

        // Corrupt replica A on disk.
        fs::write(&primary_path, b"corrupted replica A").unwrap();

        // Quarantining corrupt replica A isolates the location without escalating to LogicalObject!
        let outcome = quarantine_corrupt_location(
            &mut store,
            &object,
            &primary_path,
            "bit-rot-on-disk-a",
            10,
        )
        .expect("quarantine_corrupt_location");
        assert_eq!(
            outcome,
            QuarantineEscalationOutcome::LocationIsolated {
                object_key: obj_key.clone(),
                quarantined_path: primary_path.clone(),
                remaining_healthy_locations: 1,
            }
        );
        assert!(
            inspect_quarantine(&mut store, QuarantineScope::Location, &primary_path)
                .unwrap()
                .is_some()
        );
        assert!(
            inspect_quarantine(&mut store, QuarantineScope::LogicalObject, &obj_key)
                .unwrap()
                .is_none(),
            "valid alternate replica must prevent logical-object over-quarantine (R51)"
        );

        // Materialization succeeds immediately from healthy replica B!
        let dest = dir.path().join("materialized-from-b.rlib");
        let written =
            materialize_object(&mut store, &object, &dest, MaterializationMode::PrivateCopy)
                .expect("must materialize from healthy replica B");
        assert_eq!(written, bytes.len() as u64);
        assert_eq!(fs::read(&dest).unwrap(), bytes);

        // Release without a verified repair receipt is refused.
        assert_eq!(
            store.release_quarantine_with_receipt(
                QuarantineScope::Location,
                &primary_path,
                "forged-receipt",
                11,
            ),
            Err(StoreError::QuarantineRequiresRepair)
        );

        // Now corrupt replica B too: quarantining replica B escalates to LogicalObject!
        fs::write(&replica_b, b"corrupted replica B").unwrap();
        let escalated = quarantine_corrupt_location(
            &mut store,
            &object,
            &replica_b_str,
            "bit-rot-on-disk-b",
            12,
        )
        .expect("escalate when all replicas corrupt");
        assert_eq!(
            escalated,
            QuarantineEscalationOutcome::EscalatedToLogicalObject {
                object_key: obj_key.clone(),
                quarantined_path: replica_b_str,
            }
        );
        assert!(
            inspect_quarantine(&mut store, QuarantineScope::LogicalObject, &obj_key)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn h012_repeated_corruption_invalidates_old_proof_even_at_the_same_scrub_sequence() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = b"restored content";
        let (mut store, _, object) = store_with_object(dir.path(), bytes);
        let path = store.object_locations(&object).unwrap()[0].0.clone();
        let scope = QuarantineScope::Location;
        let refused = StoreError::QuarantineRequiresRepair;
        fs::write(&path, b"bad").unwrap();
        scrub_and_repair_locations(&mut store, 1).unwrap();
        assert_eq!(
            store.verify_quarantine_repair(scope, &path),
            Err(refused.clone())
        );
        assert_eq!(
            store.set_location_quarantined(&object, &path, false),
            Err(refused.clone())
        );
        fs::write(&path, bytes).unwrap();
        let first = store.verify_quarantine_repair(scope, &path).unwrap();
        assert_eq!(store.verify_quarantine_repair(scope, &path).unwrap(), first);
        assert!(!store.object_located(&object).unwrap());
        fs::write(&path, b"bad again").unwrap();
        assert_eq!(
            store.release_quarantine_with_receipt(scope, &path, &first, 8),
            Err(refused.clone())
        );
        fs::write(&path, bytes).unwrap();
        assert!(
            store
                .release_quarantine_with_receipt(scope, &path, &first, 8)
                .unwrap()
        );
        assert!(
            !store
                .release_quarantine_with_receipt(scope, &path, &first, 8)
                .unwrap()
        );
        fs::write(&path, b"new incident").unwrap();
        scrub_and_repair_locations(&mut store, 1).unwrap();
        fs::write(&path, bytes).unwrap();
        let second = store.verify_quarantine_repair(scope, &path).unwrap();
        assert_ne!(first, second);
        assert_eq!(
            store.release_quarantine_with_receipt(scope, &path, &first, 8),
            Err(refused.clone())
        );
        store
            .add_quarantine(QuarantineScope::ActionEntry, &path, "trust revoked")
            .unwrap();
        assert_eq!(
            store.release_quarantine_with_receipt(QuarantineScope::ActionEntry, &path, &second, 8),
            Err(refused.clone())
        );
        assert_eq!(
            store.verify_quarantine_repair(QuarantineScope::ActionEntry, &path),
            Err(refused)
        );
        assert!(
            store
                .release_quarantine_with_receipt(scope, &path, &second, 8)
                .unwrap()
        );
        assert!(store.object_located(&object).unwrap());
        assert!(
            inspect_quarantine(&mut store, QuarantineScope::ActionEntry, &path)
                .unwrap()
                .is_some()
        );
        let rows = store.query(
            "SELECT decision FROM decision_receipts WHERE kind = 'rabs-quarantine-release-v2' ORDER BY seq",
            &[],
        ).unwrap();
        assert_eq!(
            rows,
            vec![vec![SqlValue::Text(first)], vec![SqlValue::Text(second)]]
        );
    }

    #[test]
    fn h012_repairs_cannot_clear_a_collision_or_an_ambiguous_path() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, _, object) = store_with_object(dir.path(), b"first");
        let path = store.object_locations(&object).unwrap()[0].0.clone();
        let key = digest_key(&object);
        let logical = QuarantineScope::LogicalObject;
        store.add_quarantine(logical, &key, "collision").unwrap();
        assert!(store.verify_quarantine_repair(logical, &key).is_err());
        assert!(
            store
                .add_quarantine(logical, &key, "scrub-all-replicas-corrupt")
                .is_err()
        );
        assert_eq!(
            inspect_quarantine(&mut store, logical, &key)
                .unwrap()
                .unwrap()
                .reason,
            "collision"
        );

        let scope = QuarantineScope::Location;
        store
            .add_quarantine(scope, &path, "scrub-checksum-mismatch")
            .unwrap();
        let id = store.verify_quarantine_repair(scope, &path).unwrap();
        let mut other = object.clone();
        other.bytes[0] ^= 1;
        store.record_object(&other, 5).unwrap();
        store
            .add_location(&other, &path, Some(2), RAW_PROFILE_V1, true)
            .unwrap();
        assert!(store.verify_quarantine_repair(scope, &path).is_err());
        assert!(
            store
                .release_quarantine_with_receipt(scope, &path, &id, 3)
                .is_err()
        );
        assert!(!store.object_located(&other).unwrap());
        assert!(!store.object_located(&object).unwrap());
    }

    #[test]
    fn h012_release_rolls_back_as_one_unit_and_only_one_racing_writer_wins() {
        use crate::metadata_store::{RusqliteEngine, SqlMetadataStore};
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("meta.sqlite");
        let open = || SqlMetadataStore::open(RusqliteEngine::open(&db).unwrap()).unwrap();
        let (mut store, _, object) = store_with_object(dir.path(), b"good copy");
        let path = store.object_locations(&object).unwrap()[0].0.clone();
        let scope = QuarantineScope::Location;
        store
            .add_quarantine(scope, &path, "scrub-checksum-mismatch")
            .unwrap();
        let id = store.verify_quarantine_repair(scope, &path).unwrap();
        store.query(
            "INSERT INTO serving_blocking_quarantines (action_key, scope, subject) VALUES ('dependent', 'location', ?1)",
            &[SqlValue::Text(path.clone())],
        ).unwrap();
        // Abort the last write, after the replica and its serving block moved.
        store
            .query(
                "CREATE TRIGGER interrupt_release BEFORE INSERT ON decision_receipts \
             WHEN NEW.kind = 'rabs-quarantine-release-v2' AND NEW.reason = 'location seq=99' \
             BEGIN SELECT RAISE(ABORT, 'interrupted release'); END",
                &[],
            )
            .unwrap();
        let err = store
            .release_quarantine_with_receipt(scope, &path, &id, 99)
            .unwrap_err();
        assert!(err.to_string().contains("interrupted release"));
        drop(store);
        let mut store = open();
        assert!(!store.object_located(&object).unwrap());
        assert!(
            inspect_quarantine(&mut store, scope, &path)
                .unwrap()
                .is_some()
        );
        let blockers =
            "SELECT subject FROM serving_blocking_quarantines WHERE action_key = 'dependent'";
        assert_eq!(store.query(blockers, &[]).unwrap().len(), 1);
        let mut other = open();
        let gate = std::sync::Barrier::new(2);
        let release = |store: &mut SqlMetadataStore<RusqliteEngine>| {
            gate.wait();
            match store.release_quarantine_with_receipt(scope, &path, &id, 100) {
                Ok(won) => won,
                Err(StoreError::Backend(message)) if message.contains("locked") => false,
                Err(err) => panic!("unexpected failure: {err}"),
            }
        };
        let winners = std::thread::scope(|threads| {
            let a = threads.spawn(|| release(&mut store));
            let b = release(&mut other);
            usize::from(a.join().unwrap()) + usize::from(b)
        });
        assert_eq!(winners, 1);
        drop((store, other));
        let mut reopened = open();
        assert!(reopened.object_located(&object).unwrap());
        assert!(reopened.query(blockers, &[]).unwrap().is_empty());
        assert!(
            !reopened
                .release_quarantine_with_receipt(scope, &path, &id, 100)
                .unwrap()
        );
        assert_eq!(
            reopened
                .query(
                    "SELECT seq FROM decision_receipts WHERE kind = 'rabs-quarantine-release-v2'",
                    &[]
                )
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn h023_periodic_scrub_detects_seeded_corruption_repairs_from_verified_replica_and_emits_receipt()
     {
        let dir = tempfile::tempdir().unwrap();
        let bytes = b"scrubbable-and-repairable-artifact";
        let (mut store, _layout, object) = store_with_object(dir.path(), bytes);
        let obj_key = digest_key(&object);
        let primary_path = store.object_locations(&object).unwrap()[0].0.clone();

        // Add a second replica and corrupt the primary replica.
        let replica_b = dir.path().join("healthy-donor.raw");
        fs::write(&replica_b, bytes).unwrap();
        let replica_b_str = replica_b.to_string_lossy().into_owned();
        store
            .add_location(&object, &replica_b_str, Some(1), RAW_PROFILE_V1, true)
            .unwrap();
        fs::write(&primary_path, b"corrupted-by-bit-rot").unwrap();

        // Run H023 periodic scrub & location repair.
        let report = scrub_and_repair_locations(&mut store, 100).expect("scrub");
        assert_eq!(report.scanned_locations, 2);
        assert_eq!(report.healthy_locations, 1);
        assert_eq!(report.quarantined_locations, vec![primary_path.clone()]);
        assert_eq!(report.repaired_locations, vec![primary_path.clone()]);
        assert!(report.escalated_logical_objects.is_empty());

        // Primary replica on disk is now repaired back to exact bytes and its quarantine is released!
        assert_eq!(fs::read(&primary_path).unwrap(), bytes);
        assert!(
            inspect_quarantine(&mut store, QuarantineScope::Location, &primary_path)
                .unwrap()
                .is_none()
        );
        assert!(
            inspect_quarantine(&mut store, QuarantineScope::LogicalObject, &obj_key)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn offline_scrub_repairs_retained_damage_after_restart_when_a_donor_arrives() {
        use crate::metadata_store::{RusqliteEngine, SqlMetadataStore};

        let dir = tempfile::tempdir().unwrap();
        let bytes = b"restore the copy retained by the first offline sweep";
        let (mut store, _layout, object) = store_with_object(dir.path(), bytes);
        let key = digest_key(&object);
        let primary = store.object_locations(&object).unwrap()[0].0.clone();
        fs::write(&primary, b"retained damaged bytes").unwrap();
        let first = scrub_and_repair_locations(&mut store, 100).unwrap();
        assert_eq!(first.quarantined_locations, vec![primary.clone()]);
        assert_eq!(first.escalated_logical_objects, vec![key.clone()]);
        store
            .add_quarantine(QuarantineScope::ActionEntry, "held-action", "trust-revoked")
            .unwrap();
        drop(store);

        let reopen = || {
            SqlMetadataStore::open(RusqliteEngine::open(&dir.path().join("meta.sqlite")).unwrap())
                .unwrap()
        };
        let mut store = reopen();
        let without_donor = scrub_and_repair_locations(&mut store, 200).unwrap();
        assert!(without_donor.repaired_locations.is_empty());
        assert!(!store.object_located(&object).unwrap());
        assert_eq!(fs::read(&primary).unwrap(), b"retained damaged bytes");
        assert!(
            inspect_quarantine(&mut store, QuarantineScope::LogicalObject, &key)
                .unwrap()
                .is_some()
        );

        let donor = dir.path().join("new-donor.raw");
        fs::write(&donor, bytes).unwrap();
        fs::File::open(&donor).unwrap().sync_all().unwrap();
        store
            .add_location(
                &object,
                donor.to_str().unwrap(),
                Some(2),
                RAW_PROFILE_V1,
                true,
            )
            .unwrap();
        let recovered = scrub_and_repair_locations(&mut store, 300).unwrap();
        assert_eq!(
            recovered.scanned_locations, 1,
            "held bytes cannot be donors"
        );
        assert_eq!(recovered.healthy_locations, 1);
        assert_eq!(recovered.repaired_locations, vec![primary.clone()]);
        assert_eq!(fs::read(&primary).unwrap(), bytes);
        assert!(
            inspect_quarantine(&mut store, QuarantineScope::Location, &primary)
                .unwrap()
                .is_none()
        );
        assert!(
            inspect_quarantine(&mut store, QuarantineScope::LogicalObject, &key)
                .unwrap()
                .is_none()
        );
        assert_eq!(store.object_locations(&object).unwrap().len(), 2);
        drop(store);

        let mut store = reopen();
        let holds = list_quarantines(&mut store, None).unwrap();
        assert_eq!(holds.len(), 1);
        assert_eq!(holds[0].scope, QuarantineScope::ActionEntry);
        assert_eq!(holds[0].reason, "trust-revoked");
        assert!(store.object_durably_located(&object).unwrap());
        let repeat = scrub_and_repair_locations(&mut store, 400).unwrap();
        assert_eq!(repeat.healthy_locations, 2);
        assert!(repeat.repaired_locations.is_empty());
        assert!(repeat.quarantined_locations.is_empty());
    }

    #[test]
    fn offline_scrub_repairs_serving_and_legacy_copy_holds() {
        use crate::metadata_store::SqlEngine as _;

        for legacy in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let bytes = b"recover a copy rejected by a serving reader";
            let (mut store, _layout, object) = store_with_object(dir.path(), bytes);
            let primary = store.object_locations(&object).unwrap()[0].0.clone();
            fs::write(&primary, b"bad serving copy").unwrap();
            if legacy {
                // Historical durable state had only the physical flag.
                store
                    .engine_mut()
                    .execute(
                        "UPDATE object_locations SET quarantined = 1 WHERE store_path = ?1",
                        &[SqlValue::Text(primary.clone())],
                    )
                    .unwrap();
            } else {
                store
                    .set_location_quarantined(&object, &primary, true)
                    .unwrap();
            }
            let donor = dir.path().join("verified-donor.raw");
            fs::write(&donor, bytes).unwrap();
            store
                .add_location(
                    &object,
                    donor.to_str().unwrap(),
                    None,
                    RAW_PROFILE_V1,
                    false,
                )
                .unwrap();

            let report = scrub_and_repair_locations(&mut store, 1).unwrap();
            assert_eq!(
                report.repaired_locations,
                vec![primary.clone()],
                "legacy={legacy}"
            );
            assert_eq!(fs::read(&primary).unwrap(), bytes);
            assert_eq!(store.object_locations(&object).unwrap().len(), 2);
            assert!(list_quarantines(&mut store, None).unwrap().is_empty());
        }
    }

    #[test]
    fn offline_scrub_defers_stronger_physical_holds_but_repairs_other_objects() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = b"this object remains under investigation";
        let (mut store, _layout, object) = store_with_object(dir.path(), bytes);
        let key = digest_key(&object);
        let primary = store.object_locations(&object).unwrap()[0].0.clone();
        fs::write(&primary, b"physical incident evidence").unwrap();
        let donor = dir.path().join("held-object-donor.raw");
        fs::write(&donor, bytes).unwrap();
        store
            .add_location(
                &object,
                donor.to_str().unwrap(),
                Some(1),
                RAW_PROFILE_V1,
                true,
            )
            .unwrap();
        store
            .add_quarantine(
                QuarantineScope::Location,
                &primary,
                "operator-investigation",
            )
            .unwrap();
        store
            .add_quarantine(
                QuarantineScope::LogicalObject,
                &key,
                "scrub-all-replicas-corrupt",
            )
            .unwrap();
        let before = store.differential_snapshot().unwrap();
        let deferred = scrub_and_repair_locations(&mut store, 1).unwrap();
        assert_eq!(deferred.scanned_locations, 0);
        assert!(deferred.repaired_locations.is_empty());
        assert_eq!(store.differential_snapshot().unwrap(), before);
        assert_eq!(fs::read(&primary).unwrap(), b"physical incident evidence");

        // A protected object must not suppress repair of an independent object.
        let other_bytes = b"independent repairable object";
        let other = crate::digest_set::digest_set(other_bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        let other_bad = dir.path().join("other-damaged.raw");
        let other_donor = dir.path().join("other-donor.raw");
        fs::write(&other_bad, b"other damage").unwrap();
        fs::write(&other_donor, other_bytes).unwrap();
        store
            .record_object_location(
                &other,
                other_bytes.len() as u64,
                other_bad.to_str().unwrap(),
                None,
                RAW_PROFILE_V1,
                false,
            )
            .unwrap();
        store
            .add_location(
                &other,
                other_donor.to_str().unwrap(),
                None,
                RAW_PROFILE_V1,
                false,
            )
            .unwrap();
        let repaired = scrub_and_repair_locations(&mut store, 2).unwrap();
        assert_eq!(repaired.scanned_locations, 2);
        assert_eq!(
            repaired.repaired_locations,
            vec![other_bad.to_str().unwrap().to_owned()]
        );
        assert_eq!(fs::read(other_bad).unwrap(), other_bytes);
        assert_eq!(fs::read(&primary).unwrap(), b"physical incident evidence");
        assert_eq!(
            inspect_quarantine(&mut store, QuarantineScope::Location, &primary)
                .unwrap()
                .unwrap()
                .reason,
            "operator-investigation"
        );
        assert!(
            inspect_quarantine(&mut store, QuarantineScope::LogicalObject, &key)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn bounded_scrub_repairs_a_previously_quarantined_copy_and_its_logical_hold() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = b"recover this retained logical object";
        let (mut store, _layout, object) = store_with_object(dir.path(), bytes);
        let key = digest_key(&object);
        let primary = store.object_locations(&object).unwrap()[0].0.clone();
        fs::write(&primary, b"damaged").unwrap();
        let limits = ScrubLimits {
            max_objects: 2,
            max_replicas: 4,
            max_bytes: 4096,
        };
        let first =
            scrub_and_repair_batch(&mut store, dir.path(), 100, None, limits, &|| true).unwrap();
        assert_eq!(first.scrub.escalated_logical_objects, vec![key.clone()]);
        assert!(!store.object_located(&object).unwrap());

        // This is a later pass, not an in-memory promise that a donor exists.
        let donor = dir.path().join("replacement.raw");
        fs::write(&donor, bytes).unwrap();
        store
            .add_location(
                &object,
                donor.to_str().unwrap(),
                Some(2),
                RAW_PROFILE_V1,
                true,
            )
            .unwrap();
        let repaired =
            scrub_and_repair_batch(&mut store, dir.path(), 200, None, limits, &|| true).unwrap();
        assert_eq!(repaired.scrub.repaired_locations, vec![primary.clone()]);
        assert_eq!(repaired.repaired_bytes, bytes.len() as u64);
        assert!(repaired.proof_read_bytes_reserved > 0);
        assert!(repaired.scanned_bytes + repaired.proof_read_bytes_reserved <= limits.max_bytes);
        assert_eq!(fs::read(&primary).unwrap(), bytes);
        assert!(store.object_located(&object).unwrap());
        assert!(
            inspect_quarantine(&mut store, QuarantineScope::LogicalObject, &key)
                .unwrap()
                .is_none()
        );

        store
            .add_quarantine(QuarantineScope::ActionEntry, &key, "semantic-divergence")
            .unwrap();
        scrub_and_repair_batch(&mut store, dir.path(), 300, None, limits, &|| true).unwrap();
        assert!(
            inspect_quarantine(&mut store, QuarantineScope::ActionEntry, &key)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn bounded_scrub_defers_a_repair_that_cannot_fit_copy_and_proof_reads() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = vec![0x5a; 1024];
        let (mut store, _layout, object) = store_with_object(dir.path(), &bytes);
        let primary = store.object_locations(&object).unwrap()[0].0.clone();
        fs::write(&primary, b"damaged").unwrap();
        let donor = dir.path().join("donor.raw");
        fs::write(&donor, &bytes).unwrap();
        store
            .add_location(
                &object,
                donor.to_str().unwrap(),
                Some(1),
                RAW_PROFILE_V1,
                true,
            )
            .unwrap();
        let limits = ScrubLimits {
            max_objects: 1,
            max_replicas: 4,
            max_bytes: 1536,
        };
        // Both initial reads fit. A copy and its independent proof rereads do
        // not: defer this object instead of retrying the same partial repair
        // on every tick and starving the rest of the ordered index.
        let deferred =
            scrub_and_repair_batch(&mut store, dir.path(), 1, None, limits, &|| true).unwrap();
        assert_eq!(deferred.deferred_objects, 1);
        assert_eq!(deferred.inspected_objects, 1);
        assert!(!deferred.interrupted);
        assert_eq!(deferred.scanned_bytes, 0);
        assert_eq!(deferred.proof_read_bytes_reserved, 0);
        assert!(list_quarantines(&mut store, None).unwrap().is_empty());

        let sufficient = ScrubLimits {
            max_bytes: 8 * 1024,
            ..limits
        };
        let repaired =
            scrub_and_repair_batch(&mut store, dir.path(), 2, None, sufficient, &|| true).unwrap();
        assert_eq!(repaired.scrub.repaired_locations, vec![primary.clone()]);
        assert!(
            repaired.scanned_bytes + repaired.proof_read_bytes_reserved <= sufficient.max_bytes
        );
        assert!(repaired.proof_read_bytes_reserved >= 2 * bytes.len() as u64);
        assert_eq!(fs::read(primary).unwrap(), bytes);
    }

    #[test]
    fn bounded_scrub_releases_its_logical_hold_after_independent_physical_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = b"already physically recovered";
        let (mut store, _layout, object) = store_with_object(dir.path(), bytes);
        let key = digest_key(&object);
        store
            .add_quarantine(
                QuarantineScope::LogicalObject,
                &key,
                "scrub-all-replicas-corrupt",
            )
            .unwrap();
        let report = scrub_and_repair_batch(
            &mut store,
            dir.path(),
            1,
            None,
            ScrubLimits {
                max_objects: 1,
                max_replicas: 4,
                max_bytes: 4096,
            },
            &|| true,
        )
        .unwrap();
        assert_eq!(report.scrub.healthy_locations, 1);
        assert!(report.scrub.repaired_locations.is_empty());
        assert!(report.proof_read_bytes_reserved >= 2 * bytes.len() as u64);
        assert!(
            inspect_quarantine(&mut store, QuarantineScope::LogicalObject, &key)
                .unwrap()
                .is_none()
        );
        assert!(store.object_located(&object).unwrap());
    }

    #[test]
    fn bounded_scrub_preserves_stronger_logical_holds_without_stalling_the_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, _layout, object) = store_with_object(dir.path(), b"expected bytes");
        let key = digest_key(&object);
        let primary = store.object_locations(&object).unwrap()[0].0.clone();
        fs::write(&primary, b"corrupt").unwrap();
        store
            .add_quarantine(
                QuarantineScope::LogicalObject,
                &key,
                "operator-investigation",
            )
            .unwrap();
        let report = scrub_and_repair_batch(
            &mut store,
            dir.path(),
            1,
            None,
            ScrubLimits {
                max_objects: 1,
                max_replicas: 4,
                max_bytes: 4096,
            },
            &|| true,
        )
        .unwrap();
        assert_eq!(report.inspected_objects, 1);
        assert!(!report.interrupted);
        assert_eq!(report.scrub.quarantined_locations, vec![primary]);
        assert!(report.scrub.escalated_logical_objects.is_empty());
        assert_eq!(
            inspect_quarantine(&mut store, QuarantineScope::LogicalObject, &key)
                .unwrap()
                .unwrap()
                .reason,
            "operator-investigation"
        );
    }

    #[test]
    fn bounded_scrub_never_escalates_a_truncated_replica_inventory() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = b"healthy donor beyond the bounded inventory";
        let (mut store, _layout, object) = store_with_object(dir.path(), bytes);
        let primary = store.object_locations(&object).unwrap()[0].0.clone();
        fs::write(&primary, b"damaged").unwrap();
        let donor = dir.path().join("z-donor.raw");
        fs::write(&donor, bytes).unwrap();
        store
            .add_location(
                &object,
                donor.to_str().unwrap(),
                Some(1),
                RAW_PROFILE_V1,
                true,
            )
            .unwrap();
        let report = scrub_and_repair_batch(
            &mut store,
            dir.path(),
            1,
            None,
            ScrubLimits {
                max_objects: 1,
                max_replicas: 1,
                max_bytes: 4096,
            },
            &|| true,
        )
        .unwrap();
        assert_eq!(report.deferred_objects, 1);
        assert_eq!(report.scanned_bytes, 0);
        assert!(list_quarantines(&mut store, None).unwrap().is_empty());
        assert_eq!(fs::read(&primary).unwrap(), b"damaged");
    }

    #[test]
    fn bounded_scrub_cancellation_and_byte_limit_do_not_quarantine_partial_reads() {
        use std::cell::Cell;
        let dir = tempfile::tempdir().unwrap();
        let bytes = vec![0x5a; 192 * 1024];
        let (mut store, _layout, object) = store_with_object(dir.path(), &bytes);
        let limits = ScrubLimits {
            max_objects: 1,
            max_replicas: 4,
            max_bytes: 1024 * 1024,
        };
        let checks = Cell::new(0);
        let report = scrub_and_repair_batch(&mut store, dir.path(), 1, None, limits, &|| {
            checks.set(checks.get() + 1);
            checks.get() < 4
        })
        .unwrap();
        assert!(report.interrupted);
        assert!(report.scanned_bytes > 0 && report.scanned_bytes < bytes.len() as u64);
        assert!(report.next_object_key.is_none());
        assert!(list_quarantines(&mut store, None).unwrap().is_empty());

        let limited = scrub_and_repair_batch(
            &mut store,
            dir.path(),
            2,
            None,
            ScrubLimits {
                max_bytes: 16,
                ..limits
            },
            &|| true,
        )
        .unwrap();
        assert_eq!(limited.deferred_objects, 1);
        assert_eq!(limited.scanned_bytes, 0);
        let complete =
            scrub_and_repair_batch(&mut store, dir.path(), 3, None, limits, &|| true).unwrap();
        assert_eq!(complete.scrub.healthy_locations, 1);
        assert!(store.object_located(&object).unwrap());
    }

    #[test]
    fn bounded_scrub_cursor_visits_later_objects_and_defers_external_paths() {
        use crate::blob_store::{DurabilityPolicy, PutLimits, put_if_absent};
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let (mut store, layout, first) = store_with_object(dir.path(), b"first object");
        let second_bytes = b"second object";
        let second = crate::digest_set::digest_set(second_bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        put_if_absent(
            &layout,
            &mut store,
            &second,
            &mut &second_bytes[..],
            PutLimits::default(),
            DurabilityPolicy::FULL,
        )
        .unwrap();
        let external = outside.path().join("donor.raw");
        fs::write(&external, b"first object").unwrap();
        store
            .add_location(
                &first,
                external.to_str().unwrap(),
                Some(1),
                RAW_PROFILE_V1,
                true,
            )
            .unwrap();
        let limits = ScrubLimits {
            max_objects: 1,
            max_replicas: 4,
            max_bytes: 4096,
        };
        let first_page =
            scrub_and_repair_batch(&mut store, dir.path(), 1, None, limits, &|| true).unwrap();
        assert!(first_page.next_object_key.is_some());
        let second_page = scrub_and_repair_batch(
            &mut store,
            dir.path(),
            2,
            first_page.next_object_key.as_deref(),
            limits,
            &|| true,
        )
        .unwrap();
        assert_eq!(
            first_page.inspected_objects + second_page.inspected_objects,
            2
        );
        assert_eq!(
            first_page.deferred_objects + second_page.deferred_objects,
            1
        );
        assert_eq!(
            first_page.scrub.healthy_locations + second_page.scrub.healthy_locations,
            1
        );
        assert!(second_page.next_object_key.is_none());
        assert!(list_quarantines(&mut store, None).unwrap().is_empty());
    }

    #[test]
    fn t006_disk_full_never_exposes_partial_result_and_preserves_committed_cas() {
        use crate::blob_store::{DurabilityPolicy, PutError, PutLimits, put_if_absent};
        use crate::gc::{ActiveProtections, GcMode, GcWorld, execute_gc, plan_gc};
        use crate::serving_state::{
            FailureRefusal, TerminalOutcome, classify_deterministic_failure,
        };

        let dir = tempfile::tempdir().unwrap();
        let (mut store, layout, committed_object) =
            store_with_object(dir.path(), b"committed-baseline-bytes");
        let committed_key = digest_key(&committed_object);

        // 1. Simulate ENOSPC / disk full mid-stream during put_if_absent of a new object.
        struct DiskFullReader {
            emitted: usize,
        }
        impl std::io::Read for DiskFullReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.emitted == 0 {
                    let prefix = b"partial-staging-bytes";
                    buf[..prefix.len()].copy_from_slice(prefix);
                    self.emitted += prefix.len();
                    Ok(prefix.len())
                } else {
                    Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
                }
            }
        }

        let failing_declared = crate::digest_set::digest_set(
            b"intended-complete-object",
            DigestRequest::default(),
            None,
        )
        .unwrap()
        .atp_content_id;
        let mut reader = DiskFullReader { emitted: 0 };
        let put_res = put_if_absent(
            &layout,
            &mut store,
            &failing_declared,
            &mut reader,
            PutLimits::default(),
            DurabilityPolicy::FULL,
        );
        assert!(
            matches!(
                &put_res,
                Err(PutError::Io {
                    step: "read-source" | "stream-to-staging",
                    error,
                }) if error.contains("storage") || error.contains("space")
            ),
            "disk-full write must fail explicitly without publishing: {put_res:?}"
        );

        // 2. No partial object is published or indexed; staging directory has no leftover temp files.
        assert!(
            store
                .object_locations(&failing_declared)
                .unwrap()
                .is_empty()
        );
        let staging_leftovers: Vec<_> = fs::read_dir(layout.root().join("staging"))
            .unwrap()
            .flatten()
            .collect();
        assert!(
            staging_leftovers.is_empty(),
            "incomplete staging must be cleaned up on disk-full failure"
        );

        // 3. Committed CAS remains intact and materializable.
        let dest = dir.path().join("recovered.rlib");
        materialize_object(
            &mut store,
            &committed_object,
            &dest,
            MaterializationMode::PrivateCopy,
        )
        .expect("committed CAS must remain intact after disk-full write");
        assert_eq!(fs::read(&dest).unwrap(), b"committed-baseline-bytes");

        // 4. Safe GC reclaim under disk pressure preserves active-build objects while reclaiming cold ones.
        let cold_bytes = b"cold-evictable-object";
        let cold_obj = crate::digest_set::digest_set(cold_bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        let mut cold_reader = &cold_bytes[..];
        put_if_absent(
            &layout,
            &mut store,
            &cold_obj,
            &mut cold_reader,
            PutLimits::default(),
            DurabilityPolicy::FULL,
        )
        .unwrap();
        let world = GcWorld {
            protections: ActiveProtections {
                active_builds: std::collections::BTreeSet::from([committed_key.clone()]),
                ..ActiveProtections::default()
            },
            reclaim_budget: 16,
            ..GcWorld::default()
        };
        let plan = plan_gc(&mut store, &world, GcMode::Emergency, 1).unwrap();
        assert_eq!(plan.reclaim.len(), 1);
        assert_eq!(plan.reclaim[0].object_key, digest_key(&cold_obj));
        let receipt = execute_gc(&mut store, &plan).unwrap();
        assert_eq!(receipt.reclaimed.len(), 1);
        assert_eq!(store.object_locations(&committed_object).unwrap().len(), 1);

        // 5. Disk-full / transport failure is NEVER misclassified as a deterministic compile failure (R28).
        assert_eq!(
            classify_deterministic_failure(
                TerminalOutcome::TransportFailed,
                true,
                true,
                true,
                true,
                true
            ),
            Err(FailureRefusal::NotDeterministic("transport-failure"))
        );
    }

    #[test]
    fn scrub_verifies_healthy_encoded_representation_and_catches_bitrot() {
        use crate::blob_store::{
            BlobStoreLayout, DurabilityPolicy, PutLimits, put_encoded_representation,
        };

        let dir = tempfile::tempdir().unwrap();
        let layout = BlobStoreLayout::open(&dir.path().join("blobs")).unwrap();
        let mut store = SqlMetadataStore::open(RusqliteEngine::open_in_memory().unwrap()).unwrap();

        let logical = b"encoded-scrub-payload-repeated-repeated-repeated";
        let logical_id = crate::digest_set::digest_set(logical, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        // Invert every byte as a trivial deterministic encoding distinct from raw bytes.
        let encoded: Vec<u8> = logical.iter().map(|b| !b).collect();
        let decoder = |bytes: &[u8]| Ok::<Vec<u8>, String>(bytes.iter().map(|b| !b).collect());
        let mut reader = encoded.as_slice();
        let (rep, outcome) = put_encoded_representation(
            &layout,
            &mut store,
            &logical_id,
            "invert-test-v1",
            &mut reader,
            &decoder,
            PutLimits::default(),
            DurabilityPolicy::FULL,
        )
        .unwrap();
        assert_eq!(rep.storage_profile, "invert-test-v1");
        let path = match outcome {
            crate::blob_store::PutOutcome::Stored { path }
            | crate::blob_store::PutOutcome::IdempotentDuplicate { path } => path,
        };

        // Healthy encoded replica must pass scrub without false quarantine.
        let clean = scrub_and_repair_locations(&mut store, 1).unwrap();
        assert_eq!(clean.scanned_locations, 1);
        assert_eq!(clean.healthy_locations, 1);
        assert!(clean.quarantined_locations.is_empty());
        assert!(clean.escalated_logical_objects.is_empty());

        // Flip a byte on disk: scrub must detect bit-rot, quarantine, and escalate.
        let mut bytes = fs::read(&path).unwrap();
        bytes[0] ^= 0x01;
        fs::write(&path, &bytes).unwrap();
        let corrupted = scrub_and_repair_locations(&mut store, 10).unwrap();
        assert_eq!(corrupted.scanned_locations, 1);
        assert_eq!(corrupted.healthy_locations, 0);
        assert_eq!(corrupted.quarantined_locations, vec![path]);
        assert_eq!(
            corrupted.escalated_logical_objects,
            vec![digest_key(&logical_id)]
        );
    }
}
