//! Descriptor-bound disk samples, output scans, and warm-pool accounting.
//!
//! Learning metadata is bounded separately from enforcement. A large or changing
//! output tree can lose its pool fingerprint without losing the streaming charge
//! for allocations that differ from its immutable admission snapshot.

use super::{Failure, Result};
use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

const MAX_INCREMENTAL_ENTRIES: usize = 100_000;
const MAX_WALKED_CACHE_ENTRIES: usize = 25_000;
/// Write rate assumed for every filesystem while its free-space sample is late.
const LATE_SAMPLE_WRITE_RATE: u64 = 8 * 1024 * 1024 * 1024;
/// Write rate assumed for one build's own output between two walks.
const BUILD_WRITE_RATE: u64 = 512 * 1024 * 1024;
/// How long one thread walks before it gets help. Most walks end before that.
const WALK_ALONE_FOR: Duration = Duration::from_secs(1);
/// Eight lookups at once were two to three times as fast as one on the Mac
/// worker's network share, and sixteen were no faster than eight (bd-5hrwy).
const WALK_HELPERS: usize = 7;
const LOOK_UP_AT_ONCE: usize = 128;
/// How much earlier than the others a build stops that uses more room than it
/// has reserved ([`Accounting::make_way`]).
const MAKE_WAY_DISTANCE: u64 = 4 * 1024 * 1024 * 1024;
/// How often folders that a build made elsewhere are looked for and counted. A
/// slow count rests longer, like a slow output walk.
const ELSEWHERE_INTERVAL: Duration = Duration::from_secs(5);
const MAX_ELSEWHERE_INTERVAL: Duration = Duration::from_secs(300);
const MAX_ELSEWHERE_FOLDERS: usize = 16;
const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
/// The rest between two looks at a disk that did not answer in time.
const LATE_ANSWER_PAUSE: Duration = Duration::from_millis(100);

type Identity = (u64, u64);
type Records = BTreeMap<Identity, Signature>;
type Bindings = BTreeMap<PathBuf, Identity>;
type Aliases = BTreeMap<PathBuf, PathBuf>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Signature {
    allocated: u64,
    /// How many names the file has.
    links: u64,
    mode: u32,
    size: i64,
    modified_ns: i128,
    changed_ns: i128,
}

impl Signature {
    // Stat field widths differ across the supported Unix platforms.
    #[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
    fn of(info: &Stat) -> Result<Self> {
        let allocated = u64::try_from(info.st_blocks)
            .ok()
            .and_then(|blocks| blocks.checked_mul(512))
            .ok_or_else(|| Failure::unavailable("invalid allocated output size"))?;
        Ok(Self {
            allocated,
            links: info.st_nlink as u64,
            mode: info.st_mode as u32,
            size: info.st_size as i64,
            modified_ns: (info.st_mtime as i64 as i128) * 1_000_000_000
                + info.st_mtime_nsec as i128,
            changed_ns: (info.st_ctime as i64 as i128) * 1_000_000_000 + info.st_ctime_nsec as i128,
        })
    }

    /// Whether nothing wrote to this file since `earlier`. The block count is
    /// no evidence of a write: the kernel allocates blocks when it flushes a
    /// file, up to half a minute after the build that wrote it, and ext4 then
    /// adds an index block to a file in many pieces.
    ///
    /// Nor is a new change time alone, when the file has or had several names:
    /// every link that is made or removed moves it. Cargo links a repository's
    /// packs, hundreds of megabytes each, into its checkouts, so a checkout
    /// that another build makes, or a trim removes, must not be charged here.
    fn untouched_since(&self, earlier: &Self) -> bool {
        (self.mode, self.size, self.modified_ns)
            == (earlier.mode, earlier.size, earlier.modified_ns)
            && (self.changed_ns == earlier.changed_ns || self.links.max(earlier.links) > 1)
    }

    /// Bytes to charge a build for this file: all of it when it is new or
    /// was written, and only additional blocks when it was not.
    fn added_since(&self, baseline: Option<&Self>) -> u64 {
        match baseline {
            Some(earlier) if self.untouched_since(earlier) => {
                self.allocated.saturating_sub(earlier.allocated)
            }
            _ => self.allocated,
        }
    }
}

#[allow(clippy::unnecessary_cast)]
fn identity(info: &Stat) -> Identity {
    (info.st_dev as u64, info.st_ino as u64)
}

fn vanished(error: rustix::io::Errno) -> bool {
    use rustix::io::Errno;
    // `STALE` is a network share's word for a removed entry that is still open.
    matches!(
        error,
        Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::STALE
    )
}

/// Whether `device` is a Linux loop device whose back file is a regular file
/// inside an output root, on a monitored filesystem. A test that mounts such an
/// image under its TMPDIR (which lies inside the job's output root) adds no
/// bytes beyond that file, and the walk counts the file where it finds it, so
/// the mount is a boundary rather than unknown space (bd-lpmnt). Anything else
/// on an unmonitored filesystem keeps failing closed: tmpfs, FUSE, another
/// disk, or a loop device whose back file was deleted or lies outside the
/// outputs.
#[cfg(target_os = "linux")]
fn loop_back_file_inside_outputs(
    sysfs: &Path,
    device: u64,
    devices: &BTreeSet<u64>,
    output_roots: &BTreeSet<Identity>,
) -> bool {
    const LOOP_MAJOR: u32 = 7;
    if rustix::fs::major(device) != LOOP_MAJOR {
        return false;
    }
    let record = sysfs.join(format!(
        "dev/block/{LOOP_MAJOR}:{}/loop/backing_file",
        rustix::fs::minor(device)
    ));
    let Ok(text) = fs::read_to_string(record) else {
        return false;
    };
    let path = Path::new(text.strip_suffix('\n').unwrap_or(&text));
    // The kernel names an unlinked back file "<path> (deleted)".
    if !path.is_absolute() || path.as_os_str().as_bytes().ends_with(b" (deleted)") {
        return false;
    }
    let Ok(file) = fs::symlink_metadata(path) else {
        return false;
    };
    if !file.file_type().is_file() || !devices.contains(&file.dev()) {
        return false;
    }
    path.ancestors().skip(1).any(|folder| {
        fs::symlink_metadata(folder)
            .is_ok_and(|info| output_roots.contains(&(info.dev(), info.ino())))
    })
}

#[cfg(not(target_os = "linux"))]
fn loop_back_file_inside_outputs(
    _sysfs: &Path,
    _device: u64,
    _devices: &BTreeSet<u64>,
    _output_roots: &BTreeSet<Identity>,
) -> bool {
    false
}

fn can_skip_entry_error(error: rustix::io::Errno, is_output_root: bool) -> bool {
    vanished(error)
        || (!is_output_root && matches!(error, rustix::io::Errno::ACCESS | rustix::io::Errno::PERM))
}

pub(super) fn growth_buffer(budget: u64) -> u64 {
    (budget / 16).clamp(1, 256 * 1024 * 1024)
}

fn positive(value: &Value) -> bool {
    value
        .as_u64()
        .is_some_and(|v| v > 0 && v <= i64::MAX as u64)
}

fn exact_keys(value: &Value, keys: &[&str]) -> bool {
    value.as_object().is_some_and(|object| {
        object.len() == keys.len() && keys.iter().all(|key| object.contains_key(*key))
    })
}

fn digest(value: &Value) -> bool {
    value.as_array().is_some_and(|bytes| {
        bytes.len() == 32
            && bytes
                .iter()
                .all(|byte| byte.as_u64().is_some_and(|byte| byte <= 255))
            && bytes.iter().any(|byte| byte.as_u64() != Some(0))
    })
}

pub(super) fn validate_warm_policy(policy: Option<&Value>, budget: u64) -> Result<()> {
    let Some(policy) = policy.filter(|policy| !policy.is_null()) else {
        return Ok(());
    };
    let valid = budget > 0
        && budget <= i64::MAX as u64
        && exact_keys(policy, &["cold_growth_bytes", "pools"])
        && positive(&policy["cold_growth_bytes"])
        && policy["cold_growth_bytes"]
            .as_u64()
            .is_some_and(|cold| cold > budget)
        && policy["pools"].as_array().is_some_and(|pools| {
            pools.len() == 8
                && pools.iter().any(|pool| !pool.is_null())
                && pools.iter().all(|pool| {
                    pool.is_null()
                        || (exact_keys(pool, &["identity", "state", "retained_bytes"])
                            && digest(&pool["identity"])
                            && digest(&pool["state"])
                            && positive(&pool["retained_bytes"]))
                })
        });
    if !valid {
        return Err(Failure::unavailable("invalid warm disk policy"));
    }
    let mut identities = BTreeSet::new();
    for pool in policy["pools"].as_array().expect("validated pools") {
        if !pool.is_null() {
            let bytes: Vec<u64> = pool["identity"]
                .as_array()
                .expect("validated identity")
                .iter()
                .map(|byte| byte.as_u64().expect("validated byte"))
                .collect();
            if !identities.insert(bytes) {
                return Err(Failure::unavailable("duplicate warm disk pool identity"));
            }
        }
    }
    Ok(())
}

pub(super) fn validate_cargo_cache_plan(plan: Option<&Value>, required: bool) -> Result<()> {
    let plan = plan.filter(|plan| !plan.is_null());
    if plan.is_none() && !required {
        return Ok(());
    }
    let valid = plan.is_some_and(|plan| {
        exact_keys(plan, &["name", "additional_home", "verified"])
            && plan["verified"].is_boolean()
            && plan["name"].as_str().is_some_and(|name| {
                name.starts_with("rch-cargo-cache-")
                    && name.len() > 16
                    && name.len() <= 255
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            })
            && (plan["additional_home"].is_null()
                || plan["additional_home"]
                    .as_str()
                    .is_some_and(|home| Path::new(home).is_absolute() && !home.contains('\0')))
    });
    if !valid {
        return Err(Failure::unavailable(
            "missing or invalid original-command Cargo cache scope",
        ));
    }
    if plan.expect("validated plan")["verified"] != Value::Bool(true) {
        return Err(Failure::unavailable(
            "Cargo cache scope is unresolved; use a literal absolute CARGO_HOME and supported env prefix",
        ));
    }
    Ok(())
}

// Receipts cross the worker boundary. Identify the operation and position
// in the effective plan without copying arbitrary project paths into them.
fn root_error(operation: &str, index: usize, error: rustix::io::Errno) -> Failure {
    Failure::unavailable(format!(
        "{operation}[{index}]: {}",
        std::io::Error::from(error)
    ))
}

/// Look again when a network share did not answer in time. A share mounted
/// `soft` reports that as an error of the one lookup it hit, and that ended
/// healthy builds (bd-m1nfs). A share that stays away is no different from a
/// stalled disk: the supervisor waits for its helper threads only until their
/// deadline. So only they may call this.
fn answered<T>(mut look: impl FnMut() -> rustix::io::Result<T>) -> rustix::io::Result<T> {
    loop {
        #[cfg(test)]
        let mut look = || tests::late_answer().map_or_else(&mut look, Err);
        match look() {
            Err(rustix::io::Errno::TIMEDOUT) => thread::sleep(LATE_ANSWER_PAUSE),
            result => return result,
        }
    }
}

fn output_identity(path: &Path, index: usize) -> Result<Identity> {
    let look = || rustix::fs::statat(rustix::fs::CWD, path, AtFlags::SYMLINK_NOFOLLOW);
    let info = answered(look).map_err(|error| root_error("stat output", index, error))?;
    if FileType::from_raw_mode(info.st_mode) != FileType::Directory {
        return Err(Failure::unavailable(format!(
            "output[{index}] root is not a physical directory"
        )));
    }
    Ok(identity(&info))
}

fn output_bindings(paths: &[PathBuf]) -> Result<Bindings> {
    paths
        .iter()
        .enumerate()
        .map(|(index, path)| Ok((path.clone(), output_identity(path, index)?)))
        .collect()
}

fn verify_output_bindings(paths: &[PathBuf], bindings: &Bindings) -> Result<()> {
    // Keep admission order even when the map sorts a later root first.
    if paths.len() != bindings.len() {
        return Err(Failure::unavailable(
            "output root set changed during execution",
        ));
    }
    for (index, path) in paths.iter().enumerate() {
        if bindings.get(path) != Some(&output_identity(path, index)?) {
            return Err(Failure::unavailable(format!(
                "output[{index}] root changed during execution"
            )));
        }
    }
    Ok(())
}

/// A build's cache is created before the supervisor starts and stays empty until
/// Cargo writes to it. Until `hold_outputs` has it open, a worker cleaner can
/// take it for abandoned and remove it, and the build was then refused after its
/// whole upload (bd-7hqpw). Put that one directory back. A missing parent, or
/// anything else in its place, is left for the root check to refuse. A restored
/// cache has no retained output, so it cannot match a warm pool's proof.
fn restore_removed_target(target: &Path) -> Result<()> {
    let removed = matches!(
        fs::symlink_metadata(target),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    );
    let physical_parent = target
        .parent()
        .and_then(|parent| fs::symlink_metadata(parent).ok())
        .is_some_and(|info| info.file_type().is_dir());
    if !removed || !physical_parent {
        return Ok(());
    }
    match fs::create_dir(target) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(Failure::unavailable(format!(
            "restore removed target: {error}"
        ))),
    }
}

/// Keep every output root open while the job is supervised. Worker cleaners
/// spare a cache that a live process has open and otherwise judge it by its
/// newest file, so a cache the build had not written to yet looked abandoned
/// and was removed under it (bd-4vup3).
fn hold_outputs(paths: &[PathBuf], bindings: &Bindings) -> Result<Vec<OwnedFd>> {
    paths
        .iter()
        .enumerate()
        .map(|(index, path)| {
            let held = answered(|| rustix::fs::open(path, DIRECTORY_FLAGS, Mode::empty()))
                .map_err(|error| root_error("open output", index, error))?;
            let opened = answered(|| rustix::fs::fstat(&held))
                .map_err(|error| root_error("stat held output", index, error))?;
            if bindings.get(path) != Some(&identity(&opened)) {
                return Err(Failure::unavailable(format!(
                    "output[{index}] root changed during execution"
                )));
            }
            Ok(held)
        })
        .collect()
}

/// Resolve known cache redirects even when their final directory is absent.
/// Unlike create_dir_all, this never seeds missing ancestor trees.
fn resolve_cache_path(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(Failure::unavailable("Cargo cache path is not absolute"));
    }
    enum Step {
        Component(OsString),
        ResolvedLink(PathBuf),
    }
    let mut pending: VecDeque<Step> = path
        .components()
        .map(|component| Step::Component(component.as_os_str().to_owned()))
        .collect();
    let mut resolved = PathBuf::new();
    let mut resolving = BTreeSet::new();
    while let Some(step) = pending.pop_front() {
        let component = match step {
            Step::Component(component) => component,
            Step::ResolvedLink(path) => {
                resolving.remove(&path);
                continue;
            }
        };
        match Path::new(&component).components().next() {
            Some(Component::RootDir) => resolved = PathBuf::from("/"),
            Some(Component::CurDir) | None => {}
            Some(Component::ParentDir) => {
                resolved.pop();
            }
            Some(Component::Normal(_)) => {
                resolved.push(&component);
                let at = rustix::fs::CWD;
                let info =
                    answered(|| rustix::fs::statat(at, &resolved, AtFlags::SYMLINK_NOFOLLOW));
                match info.map(|info| FileType::from_raw_mode(info.st_mode)) {
                    Ok(FileType::Symlink) => {
                        if !resolving.insert(resolved.clone()) {
                            return Err(Failure::unavailable("Cargo cache redirect loop"));
                        }
                        let destination =
                            answered(|| rustix::fs::readlinkat(at, &resolved, Vec::new()))?;
                        let destination = Path::new(OsStr::from_bytes(destination.to_bytes()));
                        pending.push_front(Step::ResolvedLink(resolved.clone()));
                        resolved.pop();
                        for part in destination.components().rev() {
                            pending.push_front(Step::Component(part.as_os_str().to_owned()));
                        }
                    }
                    Ok(_) | Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            Some(Component::Prefix(_)) => unreachable!("Unix paths have no prefix"),
        }
    }
    Ok(resolved)
}

fn prepare_cargo_cache_roots(
    plan: Option<&Value>,
    base: Option<&OsStr>,
) -> Result<(Vec<PathBuf>, Aliases)> {
    let Some(plan) = plan.filter(|plan| !plan.is_null()) else {
        return Ok((Vec::new(), BTreeMap::new()));
    };
    validate_cargo_cache_plan(Some(plan), false)?;
    let base = Path::new(base.unwrap_or_else(|| OsStr::new("")));
    if !base.is_absolute()
        || !fs::canonicalize(base).is_ok_and(|resolved| resolved.as_os_str() == base.as_os_str())
        || !base.is_dir()
    {
        return Err(Failure::unavailable(
            "worker Cargo cache base is not a resolved physical directory",
        ));
    }
    let mut homes = vec![base.join(plan["name"].as_str().expect("validated cache name"))];
    if let Some(additional) = plan["additional_home"].as_str() {
        push_unique(&mut homes, PathBuf::from(additional));
    }
    let mut roots = Vec::new();
    let mut aliases = BTreeMap::new();
    for home in homes {
        for logical in [home.clone(), home.join("registry"), home.join("git")] {
            let physical = resolve_cache_path(&logical)?;
            if !physical.parent().is_some_and(Path::is_dir) {
                return Err(Failure::unavailable(
                    "Cargo cache parent must already exist before admission",
                ));
            }
            match fs::create_dir(&physical) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
            if !fs::symlink_metadata(&physical)?.file_type().is_dir() {
                return Err(Failure::unavailable(
                    "Cargo cache output root is not a physical directory",
                ));
            }
            push_unique(&mut roots, physical.clone());
            aliases.insert(logical, physical);
        }
    }
    verify_cargo_cache_bindings(&aliases)?;
    Ok((roots, aliases))
}

fn verify_cargo_cache_bindings(aliases: &Aliases) -> Result<()> {
    for (logical, physical) in aliases {
        if resolve_cache_path(logical)? != *physical {
            return Err(Failure::unavailable(
                "Cargo cache redirect changed during execution",
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CacheWalk {
    Bounded,
    TooLarge,
    Inaccessible,
}

fn cache_walk_status(roots: &[PathBuf], limit: usize) -> Result<CacheWalk> {
    let mut entries = 0usize;
    let mut visited = BTreeSet::new();
    let mut pending = roots.to_vec();
    while let Some(path) = pending.pop() {
        if !visited.insert(path.clone()) {
            continue;
        }
        let listing = match fs::read_dir(&path) {
            Ok(listing) => listing,
            // An inaccessible subtree cannot prove that this shared cache is
            // small enough to walk. Keep its existing filesystem floor probes.
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                return Ok(CacheWalk::Inaccessible);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        for entry in listing {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                    return Ok(CacheWalk::Inaccessible);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    break;
                }
                Err(error) => return Err(error.into()),
            };
            entries += 1;
            if entries > limit {
                return Ok(CacheWalk::TooLarge);
            }
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => pending.push(entry.path()),
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                    return Ok(CacheWalk::Inaccessible);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    break;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(CacheWalk::Bounded)
}

fn push_unique(paths: &mut Vec<PathBuf>, path: PathBuf) {
    if !paths.contains(&path) {
        paths.push(path);
    }
}

pub(super) fn filesystem_sample(paths: &[PathBuf]) -> Result<BTreeMap<u64, u64>> {
    free_space(paths, false)
}

/// `patient` looks again after a late answer, see [`answered`].
fn free_space(paths: &[PathBuf], patient: bool) -> Result<BTreeMap<u64, u64>> {
    let mut samples = BTreeMap::<u64, u64>::new();
    for (index, path) in paths.iter().enumerate() {
        let mut operation = "open probe";
        // One open directory binds the device and unprivileged available blocks.
        // Probes may be symlinks; managed output roots are checked separately.
        let mut look = || -> rustix::io::Result<_> {
            operation = "open probe";
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
            let descriptor = rustix::fs::open(path, flags, Mode::empty())?;
            operation = "fstat probe";
            let stat = rustix::fs::fstat(&descriptor)?;
            operation = "fstatvfs probe";
            Ok((stat, rustix::fs::fstatvfs(&descriptor)?))
        };
        let looked = if patient { answered(look) } else { look() };
        let (stat, info) = looked.map_err(|error| root_error(operation, index, error))?;
        let device = identity(&stat).0;
        #[allow(clippy::unnecessary_cast)]
        let available = (info.f_bavail as u64)
            .checked_mul(info.f_frsize as u64)
            .ok_or_else(|| Failure::unavailable("invalid available filesystem size"))?;
        samples
            .entry(device)
            .and_modify(|value| *value = (*value).min(available))
            .or_insert(available);
    }
    Ok(samples)
}

/// Decode Unix names with the same surrogate-escape representation used by the
/// original pool protocol. Invalid UTF-8 bytes remain distinct in its digest.
fn path_codepoints(mut bytes: &[u8]) -> Vec<u32> {
    let mut points = Vec::with_capacity(bytes.len());
    while !bytes.is_empty() {
        match std::str::from_utf8(bytes) {
            Ok(text) => {
                points.extend(text.chars().map(u32::from));
                break;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                points.extend(
                    std::str::from_utf8(&bytes[..valid])
                        .expect("validated UTF-8 prefix")
                        .chars()
                        .map(u32::from),
                );
                let invalid = error.error_len().unwrap_or(bytes.len() - valid);
                points.extend(
                    bytes[valid..valid + invalid]
                        .iter()
                        .map(|byte| 0xdc00 + u32::from(*byte)),
                );
                bytes = &bytes[valid + invalid..];
            }
        }
    }
    points
}

fn ascii_json_string(points: &[u32], output: &mut String) {
    output.push('"');
    for &point in points {
        match point {
            0x22 => output.push_str("\\\""),
            0x5c => output.push_str("\\\\"),
            0x08 => output.push_str("\\b"),
            0x0c => output.push_str("\\f"),
            0x0a => output.push_str("\\n"),
            0x0d => output.push_str("\\r"),
            0x09 => output.push_str("\\t"),
            0x20..=0x7e => output.push(char::from_u32(point).expect("ASCII code point")),
            0..=0xffff => write!(output, "\\u{point:04x}").expect("writing a String"),
            _ => {
                let point = point - 0x10000;
                write!(
                    output,
                    "\\u{:04x}\\u{:04x}",
                    0xd800 + (point >> 10),
                    0xdc00 + (point & 1023)
                )
                .expect("writing a String");
            }
        }
    }
    output.push('"');
}

fn absolute_pool_name(target: &Path) -> Vec<u32> {
    // The input is absolute. Normalize '.' and '..' without resolving symlinks,
    // matching the identity protocol's abspath rather than canonicalize.
    let raw = target.as_os_str().as_bytes();
    let double_root = raw.starts_with(b"//") && !raw.starts_with(b"///");
    let mut parts: Vec<&[u8]> = Vec::new();
    for part in raw.split(|byte| *byte == b'/') {
        match part {
            b"" | b"." => {}
            b".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    let mut name = if double_root {
        b"//".to_vec()
    } else {
        b"/".to_vec()
    };
    for (index, part) in parts.iter().enumerate() {
        if index != 0 {
            name.push(b'/');
        }
        name.extend_from_slice(part);
    }
    path_codepoints(&name)
}

fn pool_identity(target: &Path, boot: &str, binding: Identity) -> [u8; 32] {
    let mut input = String::from("[\"rch-pool-identity-v1\",");
    ascii_json_string(&absolute_pool_name(target), &mut input);
    input.push(',');
    ascii_json_string(&boot.chars().map(u32::from).collect::<Vec<_>>(), &mut input);
    write!(input, ",{},{}]", binding.0, binding.1).expect("writing a String");
    Sha256::digest(input.as_bytes()).into()
}

struct PoolEntry {
    relative: Vec<u32>,
    identity: Identity,
    signature: Signature,
}

/// Which files a pool holds and when each was last written. Block counts are
/// left out, see [`Signature::untouched_since`].
fn pool_fingerprint(mut entries: Vec<PoolEntry>) -> [u8; 32] {
    entries.sort_unstable_by(|left, right| left.relative.cmp(&right.relative));
    let mut digest = Sha256::new();
    digest.update(b"rch-pool-state-v2\0");
    let mut encoded = String::new();
    for entry in entries {
        encoded.clear();
        encoded.push('[');
        ascii_json_string(&entry.relative, &mut encoded);
        writeln!(
            encoded,
            ",{},{},{},{},{},{}]",
            entry.identity.0,
            entry.identity.1,
            entry.signature.mode,
            entry.signature.size,
            entry.signature.modified_ns,
            entry.signature.changed_ns,
        )
        .expect("writing a String");
        digest.update(encoded.as_bytes());
    }
    digest.finalize().into()
}

#[derive(Clone, Debug)]
pub(super) struct OutputScan {
    total: u64,
    output_complete: bool,
    records: Option<Arc<Records>>,
    pool_state: Option<[u8; 32]>,
    pool_bytes: u64,
    added: Option<u64>,
}

/// A directory that [`Walker::record`] has counted and nobody has opened yet.
struct Found {
    name: OsString,
    relative: Option<Vec<u32>>,
    identity: Identity,
    signature: Signature,
    is_output_root: bool,
}

/// An open directory. Everything still to do below it holds a reference, so
/// the last one to finish can check whether it changed during the walk.
struct Directory {
    file: File,
    signature: Signature,
    relative: Option<Vec<u32>>,
    parent: Option<Arc<Directory>>,
}

enum Task {
    Open(Option<Arc<Directory>>, Found),
    LookUp(Arc<Directory>, Vec<OsString>),
}

/// What a walk has counted, in whatever order its threads found it.
struct Walker<'a> {
    total: u64,
    output_complete: bool,
    added: Option<u64>,
    pool_bytes: u64,
    seen: BTreeSet<Identity>,
    devices: BTreeSet<u64>,
    output_roots: BTreeSet<Identity>,
    baseline: Option<&'a Records>,
    records: Option<Records>,
    pool_entries: Option<Vec<PoolEntry>>,
    limit: usize,
}

impl Walker<'_> {
    fn incomplete(&mut self) {
        self.records = None;
        self.pool_entries = None;
    }

    fn skip_entry_error(&mut self, error: rustix::io::Errno, is_output_root: bool) -> bool {
        if !can_skip_entry_error(error, is_output_root) {
            return false;
        }
        self.incomplete();
        if matches!(error, rustix::io::Errno::ACCESS | rustix::io::Errno::PERM) {
            // Unlike bounded learning metadata or vanished entries, inaccessible
            // descendants leave allocated bytes unknown. Keep the measured lower
            // bound for enforcement without learning a smaller disk requirement.
            self.output_complete = false;
        }
        true
    }

    /// Count one entry, and return it if it is a directory seen for the first
    /// time.
    fn record(
        &mut self,
        name: OsString,
        relative: Option<Vec<u32>>,
        info: &Stat,
        is_output_root: bool,
    ) -> Result<Option<Found>> {
        let identity = identity(info);
        // An explicit root may also be nested below an earlier root. Its first
        // visit must retain root checks before inode deduplication can skip it.
        let is_output_root = is_output_root || self.output_roots.contains(&identity);
        let signature = Signature::of(info)?;
        if let (Some(relative), Some(entries)) = (&relative, &mut self.pool_entries) {
            if entries.len() >= self.limit {
                self.incomplete();
            } else {
                entries.push(PoolEntry {
                    relative: relative.clone(),
                    identity,
                    signature: signature.clone(),
                });
            }
        }
        if self.seen.contains(&identity) {
            return Ok(None);
        }
        if !self.devices.contains(&identity.0) {
            if loop_back_file_inside_outputs(
                Path::new("/sys"),
                identity.0,
                &self.devices,
                &self.output_roots,
            ) {
                // A mounted loop image holds no bytes but its back file's,
                // which this walk counts where it meets that file.
                self.seen.insert(identity);
                return Ok(None);
            }
            return Err(Failure::unavailable(
                "unmonitored filesystem inside output root",
            ));
        }
        self.seen.insert(identity);
        self.total = self
            .total
            .checked_add(signature.allocated)
            .ok_or_else(|| Failure::unavailable("output allocation counter overflow"))?;
        if let (Some(added), Some(baseline)) = (&mut self.added, self.baseline) {
            *added = added
                .checked_add(signature.added_since(baseline.get(&identity)))
                .ok_or_else(|| Failure::unavailable("output growth counter overflow"))?;
        }
        if relative.is_some() {
            self.pool_bytes = self
                .pool_bytes
                .checked_add(signature.allocated)
                .ok_or_else(|| Failure::unavailable("pool allocation counter overflow"))?;
        }
        if let Some(records) = &mut self.records {
            if records.len() >= self.limit {
                self.incomplete();
            } else {
                records.insert(identity, signature.clone());
            }
        }
        let is_directory = FileType::from_raw_mode(info.st_mode) == FileType::Directory;
        Ok(is_directory.then_some(Found {
            name,
            relative,
            identity,
            signature,
            is_output_root,
        }))
    }
}

/// The names in a directory, and the error that ended the listing before its
/// end. After a late answer nothing says where the listing stood, so that is an
/// error of the whole listing.
fn directory_names(file: &File) -> rustix::io::Result<(Vec<OsString>, Option<rustix::io::Errno>)> {
    let mut names = Vec::new();
    for entry in Dir::read_from(file)? {
        match entry {
            Ok(entry) if matches!(entry.file_name().to_bytes(), b"." | b"..") => {}
            Ok(entry) => names.push(OsStr::from_bytes(entry.file_name().to_bytes()).to_owned()),
            Err(rustix::io::Errno::TIMEDOUT) => return Err(rustix::io::Errno::TIMEDOUT),
            Err(error) => return Ok((names, Some(error))),
        }
    }
    Ok((names, None))
}

/// One walk, shared by the threads that work on it. They wait for the disk
/// without holding the lock.
struct Walk<'a, F> {
    shared: Mutex<Shared<'a>>,
    changed: Condvar,
    looked_up: &'a AtomicU64,
    observe_directory: Mutex<F>,
}

struct Shared<'a> {
    walker: Walker<'a>,
    /// The newest is taken first, which keeps few directories open.
    tasks: Vec<Task>,
    busy: usize,
    failure: Option<Failure>,
    over: bool,
}

impl<'a, F: FnMut() + Send> Walk<'a, F> {
    fn shared(&self) -> MutexGuard<'_, Shared<'a>> {
        self.shared.lock().expect("no thread panicked in this walk")
    }

    /// Pass over an entry that is gone or closed to this user, or fail.
    fn skip(&self, error: rustix::io::Errno, is_output_root: bool) -> Result<()> {
        // Tests may deliberately remove all permissions from their temporary
        // directories. Keep any blocks already measured, but never certify a
        // partial tree for pool learning. Output roots and filesystem
        // capacity probes remain mandatory.
        if self.shared().walker.skip_entry_error(error, is_output_root) {
            Ok(())
        } else {
            Err(std::io::Error::from(error).into())
        }
    }

    fn begin(&self, root: PathBuf, relative: Option<Vec<u32>>) -> Result<()> {
        let at = rustix::fs::CWD;
        match answered(|| rustix::fs::statat(at, &root, AtFlags::SYMLINK_NOFOLLOW)) {
            Ok(info) => {
                let mut shared = self.shared();
                let root = root.into_os_string();
                let found = shared.walker.record(root, relative, &info, true)?;
                (shared.tasks).extend(found.map(|found| Task::Open(None, found)));
                Ok(())
            }
            Err(error) => self.skip(error, true),
        }
    }

    fn open(&self, parent: Option<Arc<Directory>>, mut found: Found) -> Result<Vec<Task>> {
        let at = (parent.as_ref()).map_or(rustix::fs::CWD, |parent| parent.file.as_fd());
        let look = || rustix::fs::openat(at, &found.name, DIRECTORY_FLAGS, Mode::empty());
        let file = match answered(look) {
            Ok(descriptor) => File::from(descriptor),
            Err(error) => {
                self.skip(error, found.is_output_root)?;
                return Ok(Vec::new());
            }
        };
        let current = match answered(|| rustix::fs::fstat(&file)) {
            Ok(current) => current,
            Err(error) => {
                self.skip(error, found.is_output_root)?;
                return Ok(Vec::new());
            }
        };
        if identity(&current) != found.identity {
            if found.is_output_root {
                return Err(Failure::unavailable("output directory changed during scan"));
            }
            // A build may replace its directories at any time, and this one
            // waited for a free thread. Count what is there now as well.
            let mut shared = self.shared();
            shared.walker.incomplete();
            let replaced = (shared.walker).record(found.name, found.relative, &current, false)?;
            let Some(replacement) = replaced else {
                return Ok(Vec::new());
            };
            found = replacement;
        } else if Signature::of(&current)? != found.signature {
            self.shared().walker.incomplete();
        }
        (self.observe_directory.lock().expect("no observer panicked"))();
        let (names, ended_early) = match answered(|| directory_names(&file)) {
            Ok(listing) => listing,
            Err(error) => {
                self.skip(error, found.is_output_root)?;
                return Ok(Vec::new());
            }
        };
        if let Some(error) = ended_early {
            self.skip(error, found.is_output_root)?;
        }
        let directory = Arc::new(Directory {
            file,
            signature: found.signature,
            relative: found.relative,
            parent,
        });
        let tasks = (names.chunks(LOOK_UP_AT_ONCE))
            .map(|names| Task::LookUp(Arc::clone(&directory), names.to_vec()))
            .collect();
        self.finish(directory)?;
        Ok(tasks)
    }

    fn look_up(&self, directory: Arc<Directory>, names: Vec<OsString>) -> Result<Vec<Task>> {
        let mut entries = Vec::with_capacity(names.len());
        for name in names {
            let at = &directory.file;
            match answered(|| rustix::fs::statat(at, &name, AtFlags::SYMLINK_NOFOLLOW)) {
                Ok(info) => {
                    let relative = directory.relative.as_ref().map(|parent| {
                        let mut child = parent.clone();
                        child.push(u32::from('/'));
                        child.extend(path_codepoints(name.as_bytes()));
                        child
                    });
                    entries.push((name, relative, info));
                }
                Err(error) => self.skip(error, false)?,
            }
            self.looked_up.fetch_add(1, Ordering::Relaxed);
        }
        let mut tasks = Vec::new();
        let mut shared = self.shared();
        for (name, relative, info) in entries {
            if let Some(found) = shared.walker.record(name, relative, &info, false)? {
                tasks.push(Task::Open(Some(Arc::clone(&directory)), found));
            }
        }
        drop(shared);
        self.finish(directory)?;
        Ok(tasks)
    }

    /// Let go of a directory. The last to do so checks that it is unchanged,
    /// and lets go of the one above it. A build may have removed it since it
    /// was opened, and a network share then has no answer for it (bd-5hrwy).
    fn finish(&self, directory: Arc<Directory>) -> Result<()> {
        let mut above = Some(directory);
        while let Some(finished) = above.and_then(Arc::into_inner) {
            match answered(|| rustix::fs::fstat(&finished.file)) {
                Ok(info) if Signature::of(&info)? == finished.signature => {}
                Ok(_) => self.shared().walker.incomplete(),
                Err(error) => self.skip(error, finished.parent.is_none())?,
            }
            above = finished.parent;
        }
        Ok(())
    }

    /// Do one task, or return false when there will be none. A helper waits
    /// for the end of the walk, the walk's own thread only until this root is
    /// done.
    fn step(&self, helper: bool) -> bool {
        let mut shared = self.shared();
        let task = loop {
            if shared.over || shared.failure.is_some() {
                return false;
            }
            if let Some(task) = shared.tasks.pop() {
                break task;
            }
            if !helper && shared.busy == 0 {
                return false;
            }
            shared = (self.changed.wait(shared)).expect("no thread panicked in this walk");
        };
        shared.busy += 1;
        drop(shared);
        let result = match task {
            Task::Open(parent, found) => self.open(parent, found),
            Task::LookUp(directory, names) => self.look_up(directory, names),
        };
        let mut shared = self.shared();
        shared.busy -= 1;
        match result {
            Ok(tasks) => shared.tasks.extend(tasks),
            Err(failure) => {
                shared.failure.get_or_insert(failure);
            }
        }
        drop(shared);
        self.changed.notify_all();
        true
    }
}

fn measure_outputs(
    paths: &[PathBuf],
    target: &Path,
    baseline: Option<&Records>,
    limit: usize,
    observe_directory: impl FnMut() + Send,
) -> Result<OutputScan> {
    walk_outputs(
        paths,
        target,
        baseline,
        limit,
        WALK_ALONE_FOR,
        &AtomicU64::new(0),
        observe_directory,
    )
}

/// A network share answers each lookup after a round trip, which made one
/// thread too slow for a large output (bd-5hrwy). A walk that is not done
/// after `alone` therefore gets helpers. `looked_up` counts the entries while
/// it runs.
fn walk_outputs(
    paths: &[PathBuf],
    target: &Path,
    baseline: Option<&Records>,
    limit: usize,
    alone: Duration,
    looked_up: &AtomicU64,
    observe_directory: impl FnMut() + Send,
) -> Result<OutputScan> {
    let bindings = output_bindings(paths)?;
    let devices = bindings.values().map(|identity| identity.0).collect();
    let walker = Walker {
        total: 0,
        output_complete: true,
        added: baseline.map(|_| 0),
        pool_bytes: 0,
        seen: BTreeSet::new(),
        devices,
        output_roots: bindings.into_values().collect(),
        baseline,
        records: Some(BTreeMap::new()),
        pool_entries: Some(Vec::new()),
        limit,
    };
    let mut ordered = vec![target.to_owned()];
    for path in paths {
        push_unique(&mut ordered, path.clone());
    }
    let walk = Walk {
        shared: Mutex::new(Shared {
            walker,
            tasks: Vec::new(),
            busy: 0,
            failure: None,
            over: false,
        }),
        changed: Condvar::new(),
        looked_up,
        observe_directory: Mutex::new(observe_directory),
    };
    let began = Instant::now();
    let walked = thread::scope(|scope| {
        let mut alone = Some(alone);
        // One root after the other: a file that several of them reach belongs
        // to the first, and that is the target.
        let walked = ordered.into_iter().try_for_each(|path| {
            let relative = (path == target).then(|| vec![u32::from('.')]);
            walk.begin(path, relative)?;
            while walk.step(false) {
                if alone.take_if(|alone| began.elapsed() >= *alone).is_some() {
                    for _ in 0..WALK_HELPERS {
                        // Without another thread the walk is only slower.
                        let _ =
                            thread::Builder::new().spawn_scoped(scope, || while walk.step(true) {});
                    }
                }
            }
            walk.shared().failure.take().map_or(Ok(()), Err)
        });
        walk.shared().over = true;
        walk.changed.notify_all();
        walked
    });
    walked?;
    let shared = walk.shared.into_inner();
    let walker = shared.expect("no thread panicked in this walk").walker;
    Ok(OutputScan {
        total: walker.total,
        output_complete: walker.output_complete,
        records: walker.records.map(Arc::new),
        pool_state: walker.pool_entries.map(pool_fingerprint),
        pool_bytes: walker.pool_bytes,
        added: walker.added,
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct Pool {
    identity: [u8; 32],
    state: [u8; 32],
    retained_bytes: u64,
}

pub(super) struct Scanner {
    target: PathBuf,
    paths: Vec<PathBuf>,
    outputs: Vec<PathBuf>,
    bindings: Bindings,
    /// Every folder that the build was given, also a cache too large to walk.
    given: BTreeSet<Identity>,
    /// Never read: being open is what protects the roots (`hold_outputs`).
    _held_outputs: Vec<OwnedFd>,
    cargo_aliases: Aliases,
    pool_identity: [u8; 32],
    initial: OutputScan,
    pub(super) devices: BTreeSet<u64>,
}

impl Scanner {
    /// The first scan counts its lookups in `looked_up` while it runs.
    pub(super) fn new(
        target: &Path,
        probes: &[PathBuf],
        outputs: &[PathBuf],
        cargo: Option<&Value>,
        boot: &str,
        looked_up: &AtomicU64,
    ) -> Result<Self> {
        Self::with_limits(
            target,
            probes,
            outputs,
            cargo,
            boot,
            std::env::var_os("RCH_CH_BASE").as_deref(),
            MAX_WALKED_CACHE_ENTRIES,
            MAX_INCREMENTAL_ENTRIES,
            looked_up,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_limits(
        target: &Path,
        probes: &[PathBuf],
        outputs: &[PathBuf],
        cargo: Option<&Value>,
        boot: &str,
        cargo_base: Option<&OsStr>,
        cache_limit: usize,
        record_limit: usize,
        looked_up: &AtomicU64,
    ) -> Result<Self> {
        let (cache_outputs, cargo_aliases) = prepare_cargo_cache_roots(cargo, cargo_base)?;
        let mut selected_outputs = vec![target.to_owned()];
        for path in outputs {
            push_unique(&mut selected_outputs, path.clone());
        }
        let cache_walk = cache_walk_status(&cache_outputs, cache_limit)?;
        if cache_walk == CacheWalk::Bounded {
            for path in &cache_outputs {
                push_unique(&mut selected_outputs, path.clone());
            }
        }
        let mut paths = probes.to_vec();
        for path in selected_outputs.iter().chain(&cache_outputs) {
            push_unique(&mut paths, path.clone());
        }
        restore_removed_target(target)?;
        let bindings = output_bindings(&selected_outputs)?;
        let pool_identity = pool_identity(target, boot, bindings[target]);
        let caches = cache_outputs.iter().map(|path| output_identity(path, 0));
        let given = (caches.filter_map(Result::ok))
            .chain(bindings.values().copied())
            .collect();
        let mut scanner = Self {
            target: target.to_owned(),
            paths,
            outputs: selected_outputs,
            bindings,
            given,
            _held_outputs: Vec::new(),
            cargo_aliases,
            pool_identity,
            initial: OutputScan {
                total: 0,
                output_complete: false,
                records: None,
                pool_state: None,
                pool_bytes: 0,
                added: None,
            },
            devices: BTreeSet::new(),
        };
        let samples = scanner.sample()?.0;
        let free = samples.values().copied().min().unwrap_or(0);
        scanner.devices = samples.into_keys().collect();
        (scanner._held_outputs, scanner.initial) = (|| {
            let held = hold_outputs(&scanner.outputs, &scanner.bindings)?;
            scanner.verify_bindings()?;
            let initial = walk_outputs(
                &scanner.outputs,
                target,
                None,
                record_limit,
                WALK_ALONE_FOR,
                looked_up,
                || {},
            )?;
            scanner.verify_bindings()?;
            Ok((held, initial))
        })()
        .map_err(|mut failure: Failure| {
            failure.free = free;
            failure
        })?;
        if cache_walk == CacheWalk::Inaccessible {
            scanner.initial.output_complete = false;
            // The unreadable cache baseline cannot support warm admission.
            // Keep visible-root records for streaming growth enforcement.
            scanner.initial.pool_state = None;
        }
        Ok(scanner)
    }

    fn verify_bindings(&self) -> Result<()> {
        verify_cargo_cache_bindings(&self.cargo_aliases)?;
        verify_output_bindings(&self.outputs, &self.bindings)
    }

    pub(super) fn sample(&self) -> Result<(BTreeMap<u64, u64>, Instant)> {
        self.verify_bindings()?;
        let samples = free_space(&self.paths, true)?;
        // Timestamp receipt, before post-probe validation or supervisor delay.
        let sampled_at = Instant::now();
        verify_output_bindings(&self.outputs, &self.bindings)?;
        verify_cargo_cache_bindings(&self.cargo_aliases)?;
        Ok((samples, sampled_at))
    }

    pub(super) fn scan(&self) -> Result<OutputScan> {
        self.verify_bindings()?;
        let result = measure_outputs(
            &self.outputs,
            &self.target,
            self.initial.records.as_deref(),
            MAX_INCREMENTAL_ENTRIES,
            || {},
        )?;
        verify_output_bindings(&self.outputs, &self.bindings)?;
        verify_cargo_cache_bindings(&self.cargo_aliases)?;
        Ok(result)
    }

    pub(super) fn baseline_output_bytes(&self) -> u64 {
        self.initial.total
    }

    /// The outermost folder around `cwd` that was made after `since`, by this
    /// account and on a watched filesystem. `None` if `cwd` lies in a folder
    /// that the build was given.
    fn made_elsewhere(&self, cwd: &Path, since: SystemTime) -> Option<(PathBuf, Identity)> {
        let mut made = None;
        for path in cwd.ancestors() {
            let info = fs::symlink_metadata(path).ok()?;
            let identity = (info.dev(), info.ino());
            if self.given.contains(&identity) {
                return None;
            }
            if info.is_dir()
                && info.uid() == rustix::process::getuid().as_raw()
                && self.devices.contains(&identity.0)
                && info.created().is_ok_and(|created| created >= since)
            {
                made = Some((path.to_owned(), identity));
            }
        }
        made
    }
}

/// What a build has written in folders that it made outside the ones it was
/// given. Its budget does not cover them, but they use up the room of the other
/// builds (bd-0xodr).
///
/// They are looked for and counted on a thread of their own: a stalled disk may
/// delay this count, never the supervisor. It ends with the process.
#[derive(Clone, Default)]
pub(super) struct Elsewhere(Arc<Mutex<ElsewhereCount>>);

#[derive(Default)]
struct ElsewhereCount {
    bytes: u64,
    peak: u64,
    devices: BTreeSet<u64>,
    /// The folder that holds most of it.
    folder: PathBuf,
}

impl Elsewhere {
    /// Watch the folders in which the processes of `group` work and that were
    /// made after `since`. Only Linux says where a process works.
    pub(super) fn watch(scanner: &Arc<Scanner>, group: u32, since: SystemTime) -> Self {
        let elsewhere = Self::default();
        if cfg!(target_os = "linux") {
            let (scanner, counted) = (Arc::clone(scanner), elsewhere.clone());
            // Without this thread the build is watched as it was before.
            let _ = thread::Builder::new()
                .name("rch-disk-elsewhere".into())
                .spawn(move || {
                    let mut folders = Bindings::new();
                    let mut rest = ELSEWHERE_INTERVAL;
                    loop {
                        thread::sleep(rest);
                        let began = Instant::now();
                        if let Ok(processes) = super::ledger::process_snapshot(&mut || Ok(())) {
                            let members = processes.values().filter(|one| one.group == group);
                            folders.extend(members.filter_map(|process| {
                                let cwd = fs::read_link(format!("/proc/{}/cwd", process.pid));
                                scanner.made_elsewhere(&cwd.ok()?, since)
                            }));
                        }
                        counted.count(&mut folders);
                        rest = (began.elapsed())
                            .saturating_mul(super::unix::WALK_REST_FACTOR)
                            .clamp(ELSEWHERE_INTERVAL, MAX_ELSEWHERE_INTERVAL);
                    }
                });
        }
        elsewhere
    }

    fn last(&self) -> MutexGuard<'_, ElsewhereCount> {
        self.0.lock().expect("no thread panicked with this count")
    }

    /// Count what `folders` hold now, and forget those that are gone. A build
    /// may work in many small ones, such as the sources of its dependencies.
    fn count(&self, folders: &mut Bindings) {
        let mut sizes: Vec<_> = std::mem::take(folders)
            .into_iter()
            .filter_map(|(folder, identity)| {
                let paths = [folder];
                (output_bindings(&paths).ok()?[&paths[0]] == identity).then_some(())?;
                let walk = walk_outputs(
                    &paths,
                    &paths[0],
                    None,
                    0,
                    Duration::MAX,
                    &AtomicU64::new(0),
                    || {},
                );
                let [folder] = paths;
                Some((walk.ok()?.total, folder, identity))
            })
            .collect();
        sizes.sort_unstable_by(|left, right| right.cmp(left));
        sizes.truncate(MAX_ELSEWHERE_FOLDERS);
        let mut last = self.last();
        last.bytes = sizes.iter().fold(0, |sum, one| one.0.saturating_add(sum));
        last.peak = last.peak.max(last.bytes);
        last.devices = sizes.iter().map(|(_, _, identity)| identity.0).collect();
        if let Some((_, folder, _)) = sizes.first() {
            last.folder.clone_from(folder);
        }
        drop(last);
        folders.extend(sizes.into_iter().map(|(_, folder, id)| (folder, id)));
    }
}

pub(super) struct Accounting {
    /// What the build may grow by now.
    budget: u64,
    /// The budget it was admitted with. Receipts name this one, because
    /// clients accept only the budget they sent.
    admitted_budget: u64,
    floor: u64,
    devices: BTreeSet<u64>,
    baseline: u64,
    baseline_records: Option<Arc<Records>>,
    pool_identity: [u8; 32],
    baseline_pool: Option<Pool>,
    final_pool: Option<Pool>,
    admitted_pool: Option<Pool>,
    output_complete: bool,
    incremental_reliable: bool,
    strict_tracking: bool,
    peak_added: u64,
    unproven_baseline: u64,
    pub(super) peak_output: u64,
    pub(super) peak_growth: u64,
    free: BTreeMap<u64, u64>,
    free_start: BTreeMap<u64, u64>,
    free_min: BTreeMap<u64, u64>,
    floors: BTreeMap<u64, u64>,
    previous: Option<(Instant, BTreeMap<u64, u64>)>,
    /// How far above its floor a filesystem had to be at the last sample.
    margin: u64,
    /// The budget uses room that other builds have reserved (bd-xpan4.12).
    borrows: bool,
    pub(super) elsewhere: Elsewhere,
    pub(super) memory: super::ledger::BuildMemory,
    /// Free space last observed before the running output walk began.
    walk_start_free: Option<BTreeMap<u64, u64>>,
    /// Growth proven by the last complete walk since admission, and the free
    /// space observed before that walk began.
    proven_walk: Option<(u64, BTreeMap<u64, u64>)>,
    /// Net growth found by the last walk, if it was complete.
    last_growth: Option<u64>,
    /// The same with the free space observed before that walk began.
    counted: Option<(u64, BTreeMap<u64, u64>)>,
    /// The smaller net growth of the last two walks, if both were complete,
    /// and the free space observed before the second began.
    written: Option<(u64, BTreeMap<u64, u64>)>,
}

impl Accounting {
    pub(super) fn new(
        budget: u64,
        floor: u64,
        scanner: &Scanner,
        warm: Option<&Value>,
        strict: bool,
    ) -> Result<Self> {
        let baseline_pool = scanner.initial.pool_state.map(|state| Pool {
            identity: scanner.pool_identity,
            state,
            retained_bytes: scanner.initial.pool_bytes,
        });
        let mut accounting = Self {
            budget,
            admitted_budget: budget,
            floor,
            devices: scanner.devices.clone(),
            baseline: scanner.initial.total,
            baseline_records: scanner.initial.records.clone(),
            pool_identity: scanner.pool_identity,
            final_pool: baseline_pool.clone(),
            admitted_pool: None,
            output_complete: scanner.initial.output_complete,
            incremental_reliable: scanner.initial.records.is_some() && baseline_pool.is_some(),
            baseline_pool,
            strict_tracking: false,
            peak_added: 0,
            unproven_baseline: 0,
            peak_output: scanner.initial.total,
            peak_growth: 0,
            free: BTreeMap::new(),
            free_start: BTreeMap::new(),
            free_min: BTreeMap::new(),
            floors: scanner
                .devices
                .iter()
                .map(|device| (*device, floor))
                .collect(),
            previous: None,
            margin: 0,
            borrows: false,
            elsewhere: Elsewhere::default(),
            memory: super::ledger::BuildMemory::default(),
            walk_start_free: None,
            proven_walk: None,
            last_growth: None,
            counted: None,
            written: None,
        };
        accounting.require_warm_pool(warm)?;
        if strict && scanner.initial.records.is_none() {
            return Err(Failure::unavailable(
                "bounded initial output tracking is unavailable",
            ));
        }
        accounting.strict_tracking |= strict;
        Ok(accounting)
    }

    fn require_warm_pool(&mut self, policy: Option<&Value>) -> Result<()> {
        validate_warm_policy(policy, self.budget)?;
        let Some(policy) = policy.filter(|policy| !policy.is_null()) else {
            return Ok(());
        };
        // An untouched pool can hold more blocks than its proof, which was taken
        // before the kernel flushed its files. The difference is charged below
        // as unproven baseline. Clients accept only the proof they sent, so
        // that is what the receipt names.
        let proof = self.baseline_pool.as_ref().and_then(|pool| {
            let proofs = policy["pools"].as_array().expect("validated pools");
            proofs.iter().find_map(|proof| {
                let retained_bytes = proof["retained_bytes"].as_u64()?;
                (retained_bytes <= pool.retained_bytes
                    && proof["identity"] == json!(pool.identity)
                    && proof["state"] == json!(pool.state))
                .then(|| Pool {
                    retained_bytes,
                    ..pool.clone()
                })
            })
        });
        let Some(proof) = proof else {
            let mut failure = Failure::new(
                "cold_required",
                0,
                0,
                "retained output pool no longer matches its warm reservation",
            );
            failure.required_growth_bytes = policy["cold_growth_bytes"].as_u64();
            return Err(failure);
        };
        let unproven = self.baseline.saturating_sub(proof.retained_bytes);
        if unproven.saturating_add(growth_buffer(self.budget)) >= self.budget {
            let mut failure = Failure::new(
                "cold_required",
                0,
                0,
                format!(
                    "unproven output baseline ({unproven} bytes) leaves insufficient warm growth allowance"
                ),
            );
            failure.required_growth_bytes = policy["cold_growth_bytes"].as_u64();
            return Err(failure);
        }
        self.unproven_baseline = unproven;
        self.strict_tracking = true;
        self.peak_growth = self.peak_growth.max(unproven);
        self.baseline_pool = Some(proof.clone());
        self.admitted_pool = Some(proof);
        Ok(())
    }

    pub(super) fn admit(
        &mut self,
        free: BTreeMap<u64, u64>,
        floors: BTreeMap<u64, u64>,
        sampled_at: Instant,
    ) {
        self.free = free.clone();
        self.free_start = free.clone();
        self.free_min = free.clone();
        self.floors = floors;
        self.previous = Some((sampled_at, free));
        self.walk_start_free = None;
        self.proven_walk = None;
    }

    pub(super) fn observe_free(&mut self, samples: BTreeMap<u64, u64>, at: Instant) -> Result<()> {
        if samples.keys().copied().collect::<BTreeSet<_>>() != self.devices {
            return Err(Failure::unavailable(
                "monitored filesystem identity changed",
            ));
        }
        self.margin = 0;
        for (&device, &free) in &samples {
            self.free_min
                .entry(device)
                .and_modify(|value| *value = (*value).min(free))
                .or_insert(free);
            let base = growth_buffer(self.budget);
            let margin = if let Some((previous_time, previous)) = &self.previous {
                let elapsed = at
                    .saturating_duration_since(*previous_time)
                    .as_secs_f64()
                    .max(0.001);
                // Space that was reserved in one step between two close samples
                // is not a rate that goes on: no disk here writes that fast.
                let rate = (previous[&device].saturating_sub(free) as f64 / elapsed)
                    .min(LATE_SAMPLE_WRITE_RATE as f64);
                base.max((rate * 2.0) as u64)
            } else {
                base
            };
            if free <= self.floors[&device].saturating_add(margin) {
                return Err(Failure::new(
                    "free_floor",
                    free,
                    self.peak_growth,
                    "protected floor or observed write-rate buffer reached",
                ));
            }
            self.margin = self.margin.max(margin);
        }
        self.free = samples.clone();
        self.previous = Some((at, samples));
        Ok(())
    }

    /// A build lives on room that the ledger promised to others if it has
    /// outgrown its budget with what it wrote elsewhere, or got a larger budget
    /// out of their share. When that runs out it has to stop before they do. The
    /// space it has taken may come back too late for them, so it stops
    /// [`MAKE_WAY_DISTANCE`] earlier.
    ///
    /// A raised build stops for its `growth`, as if the ledger had refused. That
    /// lets the daemon start the command with more the next time.
    pub(super) fn make_way(&self) -> Result<()> {
        let distance = self.margin.saturating_add(MAKE_WAY_DISTANCE);
        let short = |device: &u64| {
            let free = self.free[device];
            (free <= self.floors[device].saturating_add(distance)).then_some(free)
        };
        let elsewhere = self.elsewhere.last();
        let outgrown =
            elsewhere.bytes > 0 && self.peak_growth.saturating_add(elsewhere.bytes) > self.budget;
        if outgrown && let Some(free) = elsewhere.devices.iter().find_map(short) {
            return Err(Failure::new(
                "free_floor",
                free,
                self.peak_growth,
                format!(
                    "this build has {} MiB in folders that its budget does not cover, so it stops before the others; use $TMPDIR or set compilation.disk_headroom_gib; folder: {}",
                    elsewhere.bytes >> 20,
                    elsewhere.folder.display()
                ),
            ));
        }
        if self.borrows
            && let Some(free) = self.free.keys().find_map(short)
        {
            return Err(Failure::new(
                "growth",
                free,
                self.peak_growth,
                format!(
                    "this build outgrew its budget and was raised to {} bytes with space that other builds have reserved; the disk is filling up, so it stops before them",
                    self.budget
                ),
            ));
        }
        Ok(())
    }

    /// How much longer the last free-space sample keeps every protected floor
    /// safe, even if each filesystem is written at `LATE_SAMPLE_WRITE_RATE`.
    pub(super) fn free_sample_cover(&self, now: Instant) -> Duration {
        let Some((at, free)) = &self.previous else {
            return Duration::ZERO;
        };
        let spare = free
            .iter()
            .map(|(device, free)| {
                free.saturating_sub(self.floors[device].saturating_add(growth_buffer(self.budget)))
            })
            .min()
            .unwrap_or(0);
        Duration::from_millis(spare / (LATE_SAMPLE_WRITE_RATE / 1000))
            .saturating_sub(now.saturating_duration_since(*at))
    }

    /// Whether free space has fallen by less than this build's own budget since
    /// admission. Other builds were admitted expecting at least that much loss,
    /// so a late output walk cannot hide growth that harms them.
    pub(super) fn free_drop_within_budget(&self) -> bool {
        let drop = self.free_start.iter().fold(0u64, |sum, (device, start)| {
            sum.saturating_add(start.saturating_sub(self.free[device]))
        });
        !self.free_start.is_empty() && drop.saturating_add(growth_buffer(self.budget)) < self.budget
    }

    /// Mark the start of an output walk after admission. Anything this build
    /// writes from now on can only lower free space below the last sample.
    pub(super) fn begin_output_walk(&mut self) {
        self.walk_start_free = (!self.free_start.is_empty()).then(|| self.free.clone());
    }

    /// Whether the growth proven by the last complete walk, plus everything
    /// the monitored filesystems lost since the free sample taken before that
    /// walk began, still fits this build's budget. Unlike
    /// [`Self::free_drop_within_budget`], other builds' writes before that
    /// walk are not charged to this one (bd-q2po3). Like it, a shortfall
    /// can only come from space that someone else freed meanwhile.
    pub(super) fn growth_since_walk_within_budget(&self) -> bool {
        let Some((proven, start)) = &self.proven_walk else {
            return false;
        };
        let drop = start.iter().fold(0u64, |sum, (device, start)| {
            sum.saturating_add(start.saturating_sub(self.free[device]))
        });
        proven
            .saturating_add(drop)
            .saturating_add(growth_buffer(self.budget))
            < self.budget
    }

    /// How long after the last complete walk began its answer still covers
    /// this build: the time the build needs to write the rest of its budget at
    /// `BUILD_WRITE_RATE`. Zero unless free space, too, shows no overrun.
    ///
    /// Free space alone is not enough to walk less often. Space that someone
    /// else frees hides any growth from it, and an oversized build then ran on
    /// for as long as the walks rested (bd-o9wqe).
    pub(super) fn walk_cover(&self) -> Duration {
        let Some((proven, _)) = &self.proven_walk else {
            return Duration::ZERO;
        };
        if !self.free_drop_within_budget() && !self.growth_since_walk_within_budget() {
            return Duration::ZERO;
        }
        let room = self
            .budget
            .saturating_sub(proven.saturating_add(growth_buffer(self.budget)));
        Duration::from_millis(room / (BUILD_WRITE_RATE / 1000))
    }

    pub(super) fn observe_output(&mut self, scan: OutputScan) -> Result<()> {
        self.peak_output = self.peak_output.max(scan.total);
        self.output_complete &= scan.output_complete;
        let net_growth = scan.total.saturating_sub(self.baseline);
        self.final_pool = scan.pool_state.map(|state| Pool {
            identity: self.pool_identity,
            state,
            retained_bytes: scan.pool_bytes,
        });
        if scan.records.is_none() || self.final_pool.is_none() {
            self.incremental_reliable = false;
        }
        let mut added = scan.added;
        if added.is_none()
            && let (Some(baseline), Some(records)) = (&self.baseline_records, &scan.records)
        {
            added = Some(
                records
                    .iter()
                    .try_fold(0u64, |sum, (identity, signature)| {
                        sum.checked_add(signature.added_since(baseline.get(identity)))
                    })
                    .ok_or_else(|| Failure::unavailable("output growth counter overflow"))?,
            );
        }
        if added.is_none() && self.strict_tracking {
            self.incremental_reliable = false;
            added = Some(scan.total);
        }
        if let Some(added) = added {
            self.peak_added = self.peak_added.max(added);
        }
        self.peak_growth = self.peak_growth.max(
            self.unproven_baseline
                .saturating_add(net_growth.max(self.peak_added)),
        );
        // Inaccessible output leaves its bytes unknown, so only a complete
        // walk proves growth.
        let start = self.walk_start_free.take();
        let growth = scan.output_complete.then_some(net_growth);
        self.written = (self.last_growth.zip(growth))
            .and_then(|(before, now)| Some((before.min(now), start.clone()?)));
        self.last_growth = growth;
        self.counted = growth.zip(start.clone());
        if let Some(start) = start
            && self.output_complete
        {
            self.proven_walk = Some((self.peak_growth, start));
        }
        // Last, so that the walk also counts if the budget is raised.
        if self.peak_growth > self.budget {
            let mut detail = "allocated build output exceeded its reservation".to_owned();
            if self.budget > self.admitted_budget {
                detail.push_str(&format!(", raised to {} bytes", self.budget));
            }
            return Err(Failure::new(
                "growth",
                self.free.values().copied().min().unwrap_or(0),
                self.peak_growth,
                detail,
            ));
        }
        Ok(())
    }

    /// The budget to ask for once the build has outgrown the one it has: half
    /// as much again, and room to go on writing however far it is past that.
    /// `None` if `limit` leaves it no such room.
    pub(super) fn larger_budget(&self, limit: u64) -> Option<u64> {
        let room = (self.budget / 4).max(self.peak_growth / 8);
        let wanted = self
            .budget
            .saturating_add(self.budget / 2)
            .max(self.peak_growth.saturating_add(room))
            .min(limit);
        (wanted > self.peak_growth.saturating_add(growth_buffer(wanted))).then_some(wanted)
    }

    /// Only after the worker's ledger has granted it. `borrows` says whether
    /// that took room that other builds have reserved.
    pub(super) fn raise_budget(&mut self, budget: u64, borrows: bool) {
        self.budget = budget;
        self.borrows = borrows;
    }

    /// The build has ended past its budget. It writes nothing more, so it needs
    /// no more room than it has taken, and stopping it would free nothing. Only
    /// `limit` can still refuse it here; the floor is sampled separately.
    pub(super) fn settle_finished(&mut self, limit: u64) -> bool {
        let within = self.peak_growth <= limit;
        if within {
            self.budget = self.peak_growth;
        }
        within
    }

    /// What the last walk alone found, for this build's own request: whatever
    /// it deletes later also gives the space back.
    pub(super) fn counted(&self) -> Option<&(u64, BTreeMap<u64, u64>)> {
        self.counted.as_ref()
    }

    /// What this build has written of its budget and still occupies, and the
    /// free space with those bytes written. Other builds may be admitted on
    /// them, so files that existed for one walk only do not count.
    pub(super) fn written(&self) -> Option<&(u64, BTreeMap<u64, u64>)> {
        self.written.as_ref()
    }

    pub(super) fn last_free_bytes(&self) -> Option<u64> {
        self.free.values().copied().min()
    }

    pub(super) fn usage(&self, complete: bool, exit_code: Option<i32>) -> Value {
        let incremental = self.incremental_reliable.then(|| {
            json!({
                "version": 1,
                "baseline_output_bytes": self.baseline,
                "peak_added_output_bytes": self.peak_added,
                "peak_free_drop_bytes": self.free_start.iter().fold(0u64, |sum, (device, start)| {
                    sum.saturating_add(start.saturating_sub(self.free_min[device]))
                }),
                "baseline_pool": self.baseline_pool,
                "final_pool": self.final_pool,
            })
        });
        let mut usage = json!({
            "max_growth_bytes": self.admitted_budget, "min_free_bytes": self.floor,
            "peak_output_bytes": self.peak_output, "peak_growth_bytes": self.peak_growth,
            "output_complete": self.output_complete,
            "incremental": incremental, "admitted_pool": self.admitted_pool,
            "complete": complete, "exit_code": exit_code,
        });
        if self.budget > self.admitted_budget {
            usage["granted_growth_bytes"] = json!(self.budget);
        }
        let elsewhere = self.elsewhere.last().peak;
        if elsewhere > 0 {
            usage["elsewhere_bytes"] = json!(elsewhere);
        }
        if let Some((together, largest)) = self.memory.peaks() {
            usage["build_memory_bytes"] = json!(together);
            usage["largest_process_bytes"] = json!(largest);
        }
        usage
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tempfile::TempDir;

    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;

    thread_local! {
        /// Whether the next look of this thread is answered late, and how many
        /// were. Without a value the disk answers in time.
        static LATE: Cell<Option<(bool, usize)>> = const { Cell::new(None) };
    }

    /// Stands in for a network share that stalls. [`answered`] asks before each
    /// look.
    pub(super) fn late_answer() -> Option<rustix::io::Errno> {
        let (late, count) = LATE.get()?;
        LATE.set(Some((!late, count + usize::from(late))));
        late.then_some(rustix::io::Errno::TIMEDOUT)
    }

    /// Do `work` on a disk that answers every look late at first. Returns the
    /// number of looks as well.
    fn on_a_late_disk<T>(work: impl FnOnce() -> T) -> (T, usize) {
        LATE.set(Some((true, 0)));
        let result = work();
        let (_, looks) = LATE.take().expect("only this function ends the lateness");
        (result, looks)
    }

    fn tree() -> (TempDir, PathBuf) {
        let temporary = fs::canonicalize(std::env::temp_dir()).unwrap();
        let root = tempfile::tempdir_in(temporary).unwrap();
        let target = root.path().join("target");
        fs::create_dir(&target).unwrap();
        (root, target)
    }

    fn write_output(path: &Path, bytes: usize) -> u64 {
        fs::write(path, vec![0x5a; bytes]).unwrap();
        fs::metadata(path).unwrap().blocks() * 512
    }

    fn scanner(target: &Path, outputs: &[PathBuf]) -> Scanner {
        let probes = [target.to_owned()];
        Scanner::new(
            target,
            &probes,
            outputs,
            None,
            "test-boot",
            &AtomicU64::new(0),
        )
        .unwrap()
    }

    #[test]
    fn missing_disk_root_keeps_plan_order_and_cannot_rebind() {
        let (root, target) = tree();
        let earlier = root.path().join("a private name");
        fs::create_dir(&earlier).unwrap();
        let value = scanner(&target, &[target.clone(), earlier.clone()]);

        // A descendant can move without invalidating either bound root.
        fs::create_dir(earlier.join("child")).unwrap();
        fs::rename(earlier.join("child"), target.join("moved")).unwrap();
        value.sample().unwrap();
        value.scan().unwrap();

        fs::rename(&earlier, root.path().join("saved")).unwrap();
        for missing in [value.sample().unwrap_err(), value.scan().unwrap_err()] {
            assert_eq!(missing.reason, "monitor_unavailable");
            assert!(missing.detail.starts_with("stat output[1]: "), "{missing}");
            assert!(!missing.detail.contains("private"));
        }
        fs::create_dir(&earlier).unwrap();
        let replaced = value.sample().unwrap_err();
        assert_eq!(replaced.reason, "monitor_unavailable");
        assert_eq!(replaced.detail, "output[1] root changed during execution");
    }

    fn policy(accounting: &Accounting) -> Value {
        let mut pools = vec![json!(accounting.baseline_pool)];
        pools.resize(8, Value::Null);
        json!({"cold_growth_bytes": accounting.budget * 2, "pools": pools})
    }

    fn cache_plan(additional: Option<&Path>) -> Value {
        json!({"name": "rch-cargo-cache-worker", "additional_home": additional, "verified": true})
    }

    fn cache_roots(root: &Path) -> (PathBuf, Value, Vec<PathBuf>, Aliases) {
        let base = root.join("worker cache base");
        fs::create_dir(&base).unwrap();
        let plan = cache_plan(None);
        let (roots, aliases) =
            prepare_cargo_cache_roots(Some(&plan), Some(base.as_os_str())).unwrap();
        (base, plan, roots, aliases)
    }

    fn cold_failure(result: Result<()>, required: u64) {
        let failure = result.unwrap_err();
        assert_eq!(failure.reason, "cold_required");
        assert_eq!(failure.required_growth_bytes, Some(required));
        assert_eq!(failure.growth, 0);
    }

    struct RestorePermissions {
        path: PathBuf,
        permissions: fs::Permissions,
    }

    impl RestorePermissions {
        fn restrict(path: &Path, mode: u32) -> Self {
            let permissions = fs::metadata(path).unwrap().permissions();
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
            Self {
                path: path.to_owned(),
                permissions,
            }
        }
    }

    impl Drop for RestorePermissions {
        fn drop(&mut self) {
            fs::set_permissions(&self.path, self.permissions.clone()).unwrap();
        }
    }

    #[test]
    fn only_descendant_permission_errors_are_skippable() {
        use rustix::io::Errno;
        for error in [Errno::ACCESS, Errno::PERM] {
            assert!(can_skip_entry_error(error, false));
            assert!(!can_skip_entry_error(error, true));
        }
        // An output root that is gone is refused by the check of the roots.
        for error in [Errno::NOENT, Errno::STALE] {
            assert!(can_skip_entry_error(error, false));
            assert!(can_skip_entry_error(error, true));
        }
        for error in [Errno::IO, Errno::BADF, Errno::NOMEM] {
            assert!(!can_skip_entry_error(error, false));
            assert!(!can_skip_entry_error(error, true));
        }
    }

    #[test]
    fn inaccessible_descendants_keep_samples_and_growth_but_never_learn_partial_output() {
        for mode in [0o000, 0o400] {
            let (_root, target) = tree();
            let directory = target.join("permission-fixture");
            fs::create_dir(&directory).unwrap();
            write_output(&directory.join("hidden"), 128 * 1024);
            let value = scanner(&target, &[]);
            let added = write_output(&target.join("visible"), 64 * 1024);
            let restore = RestorePermissions::restrict(&directory, mode);
            let access = if mode == 0 {
                fs::read_dir(&directory).map(|_| ())
            } else {
                fs::symlink_metadata(directory.join("hidden")).map(|_| ())
            };
            let Err(error) = access else {
                eprintln!(
                    "permission regression requires an unprivileged user; mode {mode:o} is accessible"
                );
                return;
            };
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);

            let scan = value.scan().unwrap();
            assert!(!scan.output_complete);
            assert!(scan.records.is_none());
            assert!(scan.pool_state.is_none());
            assert!(scan.added.unwrap() >= added);
            assert!(scan.total >= added);
            let (samples, at) = value.sample().unwrap();
            assert!(samples.values().all(|free| *free > 0));
            let mut accounting = Accounting::new(MIB, 0, &value, None, false).unwrap();
            accounting.admit(
                samples.clone(),
                samples.keys().map(|device| (*device, 0)).collect(),
                at,
            );
            accounting.observe_output(scan).unwrap();
            assert!(accounting.peak_growth >= added);
            assert_eq!(
                accounting.last_free_bytes(),
                samples.values().copied().min()
            );

            // Stale permission fixtures must also permit the next cold job.
            let next = scanner(&target, &[]);
            let mut cold = Accounting::new(MIB, 0, &next, None, false).unwrap();
            cold.admit(samples.clone(), samples.clone(), at);
            assert_eq!(
                cold.observe_free(samples, at + Duration::from_secs(1))
                    .unwrap_err()
                    .reason,
                "free_floor",
                "unknown descendant sizes never disable filesystem floors"
            );

            // Becoming readable again cannot retroactively certify the peak.
            drop(restore);
            let recovered = value.scan().unwrap();
            assert!(recovered.output_complete);
            accounting.observe_output(recovered).unwrap();
            let usage = accounting.usage(true, Some(37));
            assert_eq!(usage["complete"], true);
            assert_eq!(usage["exit_code"], 37);
            assert_eq!(usage["output_complete"], false);
            assert!(usage["incremental"].is_null());
        }
    }

    #[test]
    fn pool_encoding_preserves_ascii_protocol_unicode_and_invalid_name_bytes() {
        let mut encoded = String::new();
        ascii_json_string(
            &path_codepoints(b"a\"\\\n\x7f\xc3\xa9\xf0\x9f\xa6\x80\xff"),
            &mut encoded,
        );
        assert_eq!(
            encoded,
            "\"a\\\"\\\\\\n\\u007f\\u00e9\\ud83e\\udd80\\udcff\""
        );
        let signature = Signature {
            allocated: 4096,
            links: 1,
            mode: 33188,
            size: 17,
            modified_ns: -1,
            changed_ns: 1234567890123456789,
        };
        let entries = vec![
            PoolEntry {
                relative: path_codepoints(b"./\xff"),
                identity: (7, 22),
                signature: signature.clone(),
            },
            PoolEntry {
                relative: path_codepoints("./é🦀".as_bytes()),
                identity: (7, 21),
                signature,
            },
        ];
        let expected = Sha256::digest(b"rch-pool-state-v2\0[\"./\\u00e9\\ud83e\\udd80\",7,21,33188,17,-1,1234567890123456789]\n[\"./\\udcff\",7,22,33188,17,-1,1234567890123456789]\n");
        assert_eq!(pool_fingerprint(entries), <[u8; 32]>::from(expected));
        let target = Path::new("/tmp/a/../é🦀");
        let expected = Sha256::digest(
            b"[\"rch-pool-identity-v1\",\"/tmp/\\u00e9\\ud83e\\udd80\",\"test-boot\",7,21]",
        );
        assert_eq!(
            pool_identity(target, "test-boot", (7, 21)),
            <[u8; 32]>::from(expected)
        );
    }

    #[test]
    fn nested_roots_and_hardlinks_keep_target_first_pool_credit() {
        let (root, target) = tree();
        let nested = target.join("nested");
        let source = root.path().join("source");
        fs::create_dir(&nested).unwrap();
        fs::create_dir(&source).unwrap();
        let bytes = write_output(&nested.join("artifact"), 64 * 1024);
        fs::hard_link(nested.join("artifact"), target.join("alias")).unwrap();
        fs::hard_link(nested.join("artifact"), source.join("alias")).unwrap();
        let target_only =
            measure_outputs(std::slice::from_ref(&target), &target, None, 100, || {}).unwrap();
        let forward = measure_outputs(
            &[source.clone(), nested.clone(), target.clone()],
            &target,
            None,
            100,
            || {},
        )
        .unwrap();
        let reverse = measure_outputs(
            &[target.clone(), nested, source.clone()],
            &target,
            None,
            100,
            || {},
        )
        .unwrap();
        assert_eq!(
            forward.total,
            target_only.total + fs::metadata(&source).unwrap().blocks() * 512
        );
        assert_eq!(forward.pool_bytes, target_only.total);
        assert_eq!(forward.pool_state, target_only.pool_state);
        assert_eq!(forward.pool_state, reverse.pool_state);
        assert!(target_only.total >= bytes);
        assert_eq!(target_only.records.as_ref().unwrap().len(), 3);
    }

    /// bd-5hrwy: a slow walk gets helpers, and they change nothing but the time.
    #[test]
    fn a_walk_with_helpers_counts_what_one_thread_counts() {
        let (root, target) = tree();
        let source = root.path().join("source");
        fs::create_dir(&source).unwrap();
        // More names than one thread looks up at once.
        for file in 0..3 * LOOK_UP_AT_ONCE {
            write_output(&target.join(format!("flat-{file}")), 1024);
        }
        for branch in 0..40 {
            let deep = target.join(format!("branch-{branch}/a/b"));
            fs::create_dir_all(&deep).unwrap();
            write_output(&deep.join("artifact"), 16 * 1024);
            fs::hard_link(deep.join("artifact"), source.join(format!("{branch}"))).unwrap();
        }
        let outputs = [source, target.join("branch-0"), target.clone()];
        let before = scanner(&target, &outputs);
        let added = write_output(&target.join("branch-7/new"), 64 * 1024);

        let walk = |alone| {
            let looked_up = AtomicU64::new(0);
            let mut threads = std::collections::HashSet::new();
            let scan = walk_outputs(
                &outputs,
                &target,
                before.initial.records.as_deref(),
                MAX_INCREMENTAL_ENTRIES,
                alone,
                &looked_up,
                || {
                    threads.insert(thread::current().id());
                    thread::sleep(Duration::from_millis(1));
                },
            )
            .unwrap();
            // Every file of the source directory is a link to one counted in
            // the target, and the two roots are not looked up from a listing.
            let entries = scan.records.as_ref().unwrap().len() + 40 - 2;
            assert_eq!(looked_up.into_inner(), entries as u64);
            (scan, threads.len())
        };
        let (single, threads) = walk(Duration::MAX);
        assert_eq!(threads, 1);
        let (helped, threads) = walk(Duration::ZERO);
        assert!(threads > 1);
        assert!(single.output_complete && helped.output_complete);
        assert!(single.added.unwrap() >= added);
        assert_eq!(helped.added, single.added);
        assert_eq!(helped.total, single.total);
        assert_eq!(helped.pool_bytes, single.pool_bytes);
        assert!(single.pool_state.is_some());
        assert_eq!(helped.pool_state, single.pool_state);
        // The target, 40 branches of three directories and one file each, the
        // flat files, the new file and the source directory.
        let entries = 1 + 40 * 4 + 3 * LOOK_UP_AT_ONCE + 1 + 1;
        assert_eq!(single.records.as_ref().unwrap().len(), entries);
        assert_eq!(helped.records, single.records);
    }

    /// bd-m1nfs: one late answer of a network share ended builds that were
    /// well within their budget.
    #[test]
    fn late_answers_of_a_share_change_neither_a_walk_nor_a_sample() {
        let (root, target) = tree();
        fs::create_dir(target.join("sub")).unwrap();
        write_output(&target.join("flat"), 16 * 1024);
        write_output(&target.join("sub/leaf"), 64 * 1024);
        let outputs = [target.clone()];
        let value = scanner(&target, &outputs);
        let added = write_output(&target.join("sub/new"), 32 * 1024);

        let walk = || {
            walk_outputs(
                &outputs,
                &target,
                value.initial.records.as_deref(),
                MAX_INCREMENTAL_ENTRIES,
                // Only this thread's disk is late.
                Duration::MAX,
                &AtomicU64::new(0),
                || {},
            )
            .unwrap()
        };
        let in_time = walk();
        let (late, looks) = on_a_late_disk(walk);
        // The root for its binding and for the walk, each of two directories
        // to open, bind, list and check again, and four entries.
        assert_eq!(looks, 2 + 2 * 4 + 4);
        assert!(late.output_complete);
        assert!(late.added.unwrap() >= added);
        assert_eq!(late.added, in_time.added);
        assert_eq!(late.total, in_time.total);
        assert_eq!(late.records, in_time.records);
        assert_eq!(late.pool_state, in_time.pool_state);

        let (sample, looks) = on_a_late_disk(|| value.sample());
        // The output before and after the one probe.
        assert_eq!(looks, 3);
        assert!(
            sample
                .unwrap()
                .0
                .keys()
                .eq(value.sample().unwrap().0.keys())
        );

        let (held, looks) = on_a_late_disk(|| hold_outputs(&outputs, &value.bindings));
        assert_eq!((held.unwrap().len(), looks), (1, 2));

        // Every component, and the destination of the redirect.
        let redirect = root.path().join("cache");
        symlink(&target, &redirect).unwrap();
        let (resolved, looks) = on_a_late_disk(|| resolve_cache_path(&redirect));
        assert_eq!(resolved.unwrap(), target);
        let components = redirect.components().count() + target.components().count() - 2;
        assert_eq!(looks, components + 1);
    }

    #[test]
    fn only_a_late_answer_is_asked_for_again() {
        use rustix::io::Errno;
        let mut answers = vec![Ok(7), Err(Errno::TIMEDOUT), Err(Errno::TIMEDOUT)];
        assert_eq!(answered(|| answers.pop().unwrap()), Ok(7));
        for other in [Errno::IO, Errno::ACCESS, Errno::NOENT, Errno::STALE] {
            let mut looks = 0;
            let result = answered(|| {
                looks += 1;
                Err::<(), _>(other)
            });
            assert_eq!((result, looks), (Err(other), 1));
        }

        // Nobody waits with a deadline for the calls of the ledger's probe.
        let (_root, target) = tree();
        let ((), looks) = on_a_late_disk(|| {
            filesystem_sample(&[target]).unwrap();
        });
        assert_eq!(looks, 0, "it must not wait for a late answer");
    }

    /// A build replaces directories while they wait for a free thread.
    #[test]
    fn a_directory_replaced_during_the_walk_is_counted_and_does_not_end_it() {
        let (root, target) = tree();
        let both = ["one", "two"];
        for name in both {
            fs::create_dir(target.join(name)).unwrap();
        }
        let value = scanner(&target, &[]);
        let mut opened = 0;
        let mut added = u64::MAX;
        let scan = measure_outputs(
            &value.outputs,
            &target,
            value.initial.records.as_deref(),
            100,
            || {
                // The target, then one of the two. The other one still waits.
                opened += 1;
                if opened == 2 {
                    for name in both {
                        fs::rename(target.join(name), root.path().join(name)).unwrap();
                        fs::create_dir(target.join(name)).unwrap();
                        added = added.min(write_output(&target.join(name).join("new"), 64 * 1024));
                    }
                }
            },
        )
        .unwrap();
        assert_eq!(opened, 3);
        assert!(scan.output_complete);
        assert!(scan.added.unwrap() >= added);
        assert!(scan.records.is_none());
        assert!(scan.pool_state.is_none());
    }

    /// A build also removes directories that the walk has open. A local disk
    /// still answers for them and a network share does not, so only a worker
    /// with its build folders on a share can fail this test (bd-5hrwy).
    #[test]
    fn a_directory_removed_while_the_walk_has_it_open_does_not_end_it() {
        let (root, target) = tree();
        let parent = target.join("parent");
        fs::create_dir_all(parent.join("child")).unwrap();
        let value = scanner(&target, &[]);
        let mut opened = 0;
        let scan = measure_outputs(
            &value.outputs,
            &target,
            value.initial.records.as_deref(),
            100,
            || {
                // The target, the parent, and the child that keeps it open.
                opened += 1;
                if opened == 3 {
                    fs::rename(parent.join("child"), root.path().join("child")).unwrap();
                    fs::remove_dir(&parent).unwrap();
                }
            },
        )
        .unwrap();
        assert_eq!(opened, 3);
        assert!(scan.output_complete);
        assert!(scan.records.is_none());
        assert!(scan.pool_state.is_none());
    }

    #[test]
    fn scan_never_follows_arbitrary_symlinks_and_accepts_non_utf8_names() {
        let (root, target) = tree();
        let outside = root.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let outside_bytes = write_output(&outside.join("artifact"), 128 * 1024);
        symlink(&outside, target.join("redirect")).unwrap();
        let invalid_name = target.join(OsString::from_vec(b"artifact-\xff".to_vec()));
        let inside_bytes = write_output(&invalid_name, 4096);
        let value = scanner(&target, &[]);
        let scan = value.scan().unwrap();
        assert!(scan.total >= inside_bytes);
        assert!(scan.total < outside_bytes);
        assert!(scan.pool_state.is_some());
        assert_eq!(scan.records.as_ref().unwrap().len(), 3);
    }

    #[test]
    fn output_symlinks_and_replaced_roots_refuse_sampling_and_scanning() {
        let (root, target) = tree();
        let alias = root.path().join("alias");
        symlink(&target, &alias).unwrap();
        let probes = std::slice::from_ref(&alias);
        assert!(Scanner::new(&alias, probes, &[], None, "boot", &AtomicU64::new(0)).is_err());
        let value = scanner(&target, &[]);
        fs::rename(&target, root.path().join("retained-target")).unwrap();
        fs::create_dir(&target).unwrap();
        assert_eq!(value.sample().unwrap_err().reason, "monitor_unavailable");
        assert_eq!(value.scan().unwrap_err().reason, "monitor_unavailable");
    }

    #[test]
    fn nested_output_roots_keep_root_permission_checks_before_deduplication() {
        let (root, target) = tree();
        let source = root.path().join("source");
        let nested = source.join("output");
        fs::create_dir_all(&nested).unwrap();
        let value = scanner(&target, &[source, nested.clone()]);
        let _restore = RestorePermissions::restrict(&nested, 0o000);
        let Err(error) = fs::read_dir(&nested) else {
            eprintln!("permission regression requires an unprivileged user");
            return;
        };
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(value.scan().unwrap_err().reason, "monitor_unavailable");
        assert_eq!(value.sample().unwrap_err().reason, "monitor_unavailable");
    }

    #[test]
    fn reused_inode_and_cleanup_cannot_erase_new_allocation_charge() {
        let (root, target) = tree();
        let retained = target.join("retained");
        write_output(&retained, 128 * 1024);
        let value = scanner(&target, &[]);
        let inode = fs::metadata(&retained).unwrap().ino();
        let rewritten = write_output(&retained, 128 * 1024);
        File::open(&retained)
            .unwrap()
            .set_times(
                fs::FileTimes::new()
                    .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(123)),
            )
            .unwrap();
        assert_eq!(fs::metadata(&retained).unwrap().ino(), inode);
        let rewritten_scan = value.scan().unwrap();
        assert!(rewritten_scan.added.unwrap() >= rewritten);
        assert_ne!(rewritten_scan.pool_state, value.initial.pool_state);

        fs::rename(&retained, root.path().join("retained-outside")).unwrap();
        let added = write_output(&target.join("new"), 64 * 1024);
        let scan = value.scan().unwrap();
        assert!(scan.total < value.initial.total);
        let mut accounting = Accounting::new(MIB, 0, &value, None, false).unwrap();
        accounting.observe_output(scan).unwrap();
        assert!(accounting.peak_growth >= added);
    }

    #[test]
    fn bounded_learning_preserves_streamed_growth_and_hardlink_deduplication() {
        let (root, target) = tree();
        let source = root.path().join("source");
        fs::create_dir(&source).unwrap();
        let retained = target.join("retained");
        write_output(&retained, 128 * 1024);
        let value = scanner(&target, std::slice::from_ref(&source));
        fs::rename(&retained, root.path().join("retained-outside")).unwrap();
        let added = write_output(&target.join("new"), 64 * 1024);
        fs::hard_link(target.join("new"), source.join("new-alias")).unwrap();
        let scan = measure_outputs(
            &value.outputs,
            &target,
            value.initial.records.as_deref(),
            1,
            || {},
        )
        .unwrap();
        assert!(scan.records.is_none());
        assert!(scan.pool_state.is_none());
        assert!(scan.total < value.initial.total);
        assert!(scan.added.unwrap() >= added);
        assert!(scan.added.unwrap() < added * 2);
        let mut accounting = Accounting::new(MIB, 0, &value, None, false).unwrap();
        let warm = policy(&accounting);
        accounting.require_warm_pool(Some(&warm)).unwrap();
        accounting.observe_output(scan).unwrap();
        let usage = accounting.usage(true, Some(0));
        assert_eq!(usage["admitted_pool"], warm["pools"][0]);
        assert_eq!(usage["incremental"], Value::Null);
        assert_eq!(usage["complete"], true);
        assert!(accounting.peak_growth >= added);
    }

    /// Like [`write_output`], with every block already allocated.
    fn write_flushed(path: &Path, bytes: usize) -> u64 {
        write_output(path, bytes);
        File::open(path).unwrap().sync_all().unwrap();
        fs::metadata(path).unwrap().blocks() * 512
    }

    /// `earlier` as it was before the kernel gave `path` its last `late` bytes
    /// of blocks, which changes nothing else about the file.
    fn before_flush(earlier: &OutputScan, path: &Path, late: u64) -> OutputScan {
        let metadata = fs::metadata(path).unwrap();
        let mut records = earlier.records.as_deref().unwrap().clone();
        records
            .get_mut(&(metadata.dev(), metadata.ino()))
            .unwrap()
            .allocated -= late;
        OutputScan {
            total: earlier.total - late,
            pool_bytes: earlier.pool_bytes - late,
            records: Some(Arc::new(records)),
            ..earlier.clone()
        }
    }

    #[test]
    fn blocks_allocated_after_a_build_charge_the_next_one_only_for_themselves() {
        const LATE: u64 = 4096;
        let (_root, target) = tree();
        let retained = target.join("retained");
        let bytes = write_flushed(&retained, 128 * 1024);
        write_flushed(&target.join("other"), 64 * 1024);
        let mut value = scanner(&target, &[]);
        let flushed = value.initial.clone();
        value.initial = before_flush(&flushed, &retained, LATE);
        let growth = |scan: OutputScan| {
            let mut accounting = Accounting::new(MIB, 0, &value, None, false).unwrap();
            accounting.observe_output(scan).unwrap();
            accounting.peak_growth
        };

        // Streamed by the walk, and compared afterwards when it was not.
        let streamed = value.scan().unwrap();
        assert_eq!(streamed.added, Some(LATE));
        assert_eq!(growth(streamed), LATE);
        assert_eq!(flushed.added, None);
        assert_eq!(growth(flushed), LATE);

        // A write of the same size charges the whole file again.
        File::open(&retained)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(SystemTime::UNIX_EPOCH))
            .unwrap();
        assert_eq!(growth(value.scan().unwrap()), bytes);
    }

    #[test]
    fn links_that_other_builds_make_or_remove_charge_nothing() {
        let (root, target) = tree();
        let cache = root.path().join("cache");
        fs::create_dir(&cache).unwrap();
        let pack = cache.join("pack");
        let packed = write_flushed(&pack, 128 * 1024);
        fs::hard_link(&pack, cache.join("checkout")).unwrap();
        let [single, fresh] = ["single", "fresh pack"].map(|name| cache.join(name));
        write_flushed(&single, 128 * 1024);
        write_flushed(&fresh, 128 * 1024);
        let value = scanner(&target, std::slice::from_ref(&cache));
        let changed = || {
            let info = fs::metadata(&pack).unwrap();
            (info.ctime(), info.ctime_nsec())
        };
        let before = changed();
        let growth = || {
            let mut accounting = Accounting::new(MIB, 0, &value, None, false).unwrap();
            accounting.observe_output(value.scan().unwrap()).unwrap();
            accounting.peak_growth
        };

        // The clock behind these times may stand still for some milliseconds.
        std::thread::sleep(Duration::from_millis(20));
        fs::hard_link(&pack, cache.join("another checkout")).unwrap();
        assert_ne!(changed(), before);
        assert!(growth() < packed, "a new link: {}", growth());
        fs::hard_link(&fresh, cache.join("first checkout")).unwrap();
        assert!(growth() < packed, "a second name: {}", growth());
        fs::remove_file(cache.join("another checkout")).unwrap();
        assert!(growth() < packed, "as many links as before: {}", growth());
        fs::remove_file(cache.join("checkout")).unwrap();
        assert!(growth() < packed, "a link less: {}", growth());

        // Links do not explain a new change time on a file with one name.
        let modified = fs::metadata(&single).unwrap().modified().unwrap();
        write_flushed(&single, 128 * 1024);
        let file = File::options().write(true).open(&single).unwrap();
        file.set_modified(modified).unwrap();
        assert!(growth() >= packed, "one name: {}", growth());
        // A write is charged, however many names the file has.
        fs::hard_link(&pack, cache.join("checkout")).unwrap();
        write_flushed(&pack, 128 * 1024);
        assert!(growth() >= 2 * packed, "a write: {}", growth());
    }

    #[test]
    fn a_pool_that_gained_blocks_keeps_its_warm_proof_and_pays_for_them() {
        const LATE: u64 = 4096;
        let (_root, target) = tree();
        let retained = target.join("retained");
        write_flushed(&retained, 128 * 1024);
        let mut value = scanner(&target, &[]);
        let flushed = value.initial.clone();
        let at_exit = before_flush(&flushed, &retained, LATE);

        value.initial = at_exit.clone();
        let unflushed = Accounting::new(MIB, 0, &value, None, false).unwrap();
        let proof = policy(&unflushed);
        value.initial = flushed.clone();
        let accounting = Accounting::new(MIB, 0, &value, Some(&proof), false).unwrap();
        assert_eq!(accounting.unproven_baseline, LATE);
        assert_eq!(accounting.peak_growth, LATE);
        let usage = accounting.usage(true, Some(0));
        // Clients compare both with the proof they sent.
        assert_eq!(usage["admitted_pool"], proof["pools"][0]);
        assert_eq!(usage["incremental"]["baseline_pool"], proof["pools"][0]);
        assert_eq!(usage["incremental"]["baseline_output_bytes"], flushed.total);

        // A pool that holds less than its proof needs a cold reservation.
        let larger = policy(&Accounting::new(MIB, 0, &value, None, false).unwrap());
        value.initial = at_exit;
        cold_failure(
            Accounting::new(MIB, 0, &value, Some(&larger), false).map(drop),
            2 * MIB,
        );
    }

    #[test]
    fn directory_churn_discards_proof_without_discarding_streamed_additions() {
        let (_root, target) = tree();
        write_output(&target.join("retained"), 128 * 1024);
        let value = scanner(&target, &[]);
        let added = write_output(&target.join("new"), 64 * 1024);
        let mut observed = false;
        let scan = measure_outputs(
            &value.outputs,
            &target,
            value.initial.records.as_deref(),
            100,
            || {
                if !observed {
                    observed = true;
                    fs::write(target.join("concurrent"), b"").unwrap();
                    File::open(&target)
                        .unwrap()
                        .set_times(
                            fs::FileTimes::new()
                                .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(123)),
                        )
                        .unwrap();
                }
            },
        )
        .unwrap();
        assert!(scan.records.is_none());
        assert!(scan.pool_state.is_none());
        assert!(scan.added.unwrap() >= added);
    }

    #[test]
    fn strict_source_tracking_refuses_incomplete_baseline_and_caps_do_not_hide_growth() {
        let (root, target) = tree();
        let retained = target.join("retained");
        write_output(&retained, 128 * 1024);
        let incomplete = Scanner::with_limits(
            &target,
            std::slice::from_ref(&target),
            &[],
            None,
            "boot",
            None,
            25_000,
            1,
            &AtomicU64::new(0),
        )
        .unwrap();
        let failure = Accounting::new(MIB, 0, &incomplete, None, true)
            .err()
            .unwrap();
        assert!(failure.detail.contains("initial output tracking"));
        assert!(Accounting::new(MIB, 0, &incomplete, None, false).is_ok());

        let value = scanner(&target, &[]);
        let warm = policy(&Accounting::new(MIB, 0, &value, None, false).unwrap());
        let failure = Accounting::new(MIB, 0, &incomplete, Some(&warm), true)
            .err()
            .unwrap();
        assert_eq!(failure.reason, "cold_required");
        assert_eq!(failure.required_growth_bytes, Some(2 * MIB));
        let mut accounting = Accounting::new(16 * 1024, 0, &value, None, true).unwrap();
        fs::rename(&retained, root.path().join("retained-outside")).unwrap();
        let added = write_output(&target.join("incoming"), 64 * 1024);
        let scan = measure_outputs(
            &value.outputs,
            &target,
            value.initial.records.as_deref(),
            1,
            || {},
        )
        .unwrap();
        assert!(scan.total < value.initial.total);
        let failure = accounting.observe_output(scan).unwrap_err();
        assert_eq!(failure.reason, "growth");
        assert!(failure.growth >= added);
        assert!(accounting.admitted_pool.is_none());
    }

    #[test]
    fn unknown_warm_attribution_charges_total_and_preserves_admission_proof() {
        let (_root, target) = tree();
        write_output(&target.join("retained"), 64 * 1024);
        let value = scanner(&target, &[]);
        let mut accounting = Accounting::new(MIB, 0, &value, None, false).unwrap();
        let warm = policy(&accounting);
        accounting.require_warm_pool(Some(&warm)).unwrap();
        accounting
            .observe_output(OutputScan {
                total: MIB / 2,
                output_complete: true,
                records: None,
                pool_state: None,
                pool_bytes: 0,
                added: None,
            })
            .unwrap();
        assert_eq!(accounting.peak_growth, MIB / 2);
        let usage = accounting.usage(true, Some(9));
        assert_eq!(usage["complete"], true);
        assert_eq!(usage["exit_code"], 9);
        assert_eq!(usage["incremental"], Value::Null);
        assert_eq!(usage["admitted_pool"], warm["pools"][0]);
        let failure = accounting
            .observe_output(OutputScan {
                total: 2 * MIB,
                output_complete: true,
                records: None,
                pool_state: None,
                pool_bytes: 0,
                added: None,
            })
            .unwrap_err();
        assert_eq!(failure.reason, "growth");
        assert_eq!(failure.growth, 2 * MIB);
    }

    /// bd-vc7ab: the walk that finds the build over its budget still counts,
    /// and the receipt names both the budget sent and the one granted.
    #[test]
    fn a_raised_budget_covers_the_overrun_and_the_receipt_names_both_budgets() {
        let (_root, target) = tree();
        let value = scanner(&target, &[]);
        let device = *value.devices.first().unwrap();
        let mut accounting = Accounting::new(8 * GIB, 0, &value, None, false).unwrap();
        accounting.admit(
            BTreeMap::from([(device, 100 * GIB)]),
            BTreeMap::from([(device, 0)]),
            Instant::now(),
        );
        let base = accounting.baseline;
        let walk = |accounting: &mut Accounting, growth: u64| {
            accounting.begin_output_walk();
            accounting.observe_output(OutputScan {
                total: base + growth,
                output_complete: true,
                records: None,
                pool_state: None,
                pool_bytes: 0,
                added: None,
            })
        };
        walk(&mut accounting, 8 * GIB).unwrap();
        assert!(
            accounting
                .usage(true, Some(0))
                .get("granted_growth_bytes")
                .is_none()
        );
        let overrun = walk(&mut accounting, 9 * GIB).unwrap_err();
        assert_eq!((overrun.reason, overrun.growth), ("growth", 9 * GIB));
        assert_eq!(accounting.written().unwrap().0, 8 * GIB);
        assert_eq!(accounting.counted().unwrap().0, 9 * GIB);

        // Half as much again, or a quarter more than a build has that is
        // already past that.
        assert_eq!(accounting.larger_budget(32 * GIB), Some(12 * GIB));
        accounting.raise_budget(12 * GIB, false);
        assert!(!accounting.walk_cover().is_zero());
        walk(&mut accounting, 11 * GIB).unwrap();
        let usage = accounting.usage(true, Some(0));
        assert_eq!(usage["max_growth_bytes"], 8 * GIB);
        assert_eq!(usage["granted_growth_bytes"], 12 * GIB);
        assert_eq!(usage["peak_growth_bytes"], 11 * GIB);
        let overrun = walk(&mut accounting, 20 * GIB).unwrap_err();
        assert!(
            overrun.detail.ends_with("raised to 12884901888 bytes"),
            "{overrun}"
        );
        assert_eq!(accounting.larger_budget(32 * GIB), Some(23 * GIB));

        // The limit cuts the step short, and ends it when it leaves the build
        // no room to write.
        assert_eq!(accounting.larger_budget(21 * GIB), Some(21 * GIB));
        for limit in [20 * GIB + GIB / 4, 20 * GIB, 12 * GIB] {
            assert_eq!(accounting.larger_budget(limit), None, "{limit}");
        }

        // A build that has ended needs no more than it has taken, up to the
        // last byte of its limit.
        assert!(!accounting.settle_finished(20 * GIB - 1));
        assert_eq!(accounting.budget, 12 * GIB);
        assert!(accounting.settle_finished(20 * GIB));
        assert_eq!(
            accounting.usage(true, Some(0))["granted_growth_bytes"],
            20 * GIB
        );
    }

    /// What is left after preparing dependencies can be any size, and a build
    /// can be many times past it before the first walk. Only its limit may
    /// refuse it a request to the ledger.
    #[test]
    fn a_build_far_past_a_small_budget_can_still_ask_for_more() {
        let (_root, target) = tree();
        let value = scanner(&target, &[]);
        for budget in [MIB, 100 * MIB, GIB, 8 * GIB] {
            for times in [1, 2, 4, 5, 40, 1000] {
                let mut accounting = Accounting::new(budget, 0, &value, None, false).unwrap();
                accounting.peak_growth = budget * times + 1;
                let wanted = accounting.larger_budget(u64::MAX).unwrap();
                assert!(
                    wanted > accounting.peak_growth + growth_buffer(wanted),
                    "{budget} {times}: {wanted}"
                );
                assert!(wanted <= budget * 2 * times.max(2), "{budget} {times}");
            }
        }
    }

    #[test]
    fn warm_pool_requires_exact_identity_and_state_and_a_strict_buffer() {
        let (root, target) = tree();
        write_output(&target.join("retained"), 64 * 1024);
        let value = scanner(&target, &[]);
        let mut accounting = Accounting::new(MIB, 0, &value, None, false).unwrap();
        let warm = policy(&accounting);
        let boundary = accounting.budget - growth_buffer(accounting.budget);
        accounting.baseline = accounting.baseline_pool.as_ref().unwrap().retained_bytes + boundary;
        cold_failure(accounting.require_warm_pool(Some(&warm)), 2 * MIB);
        assert!(accounting.admitted_pool.is_none());
        accounting.baseline -= 1;
        accounting.require_warm_pool(Some(&warm)).unwrap();
        assert_eq!(accounting.unproven_baseline, boundary - 1);

        let other = root.path().join("other-target");
        fs::create_dir(&other).unwrap();
        write_output(&other.join("retained"), 64 * 1024);
        let other_scanner = scanner(&other, &[]);
        let mut other_accounting = Accounting::new(MIB, 0, &other_scanner, None, false).unwrap();
        cold_failure(other_accounting.require_warm_pool(Some(&warm)), 2 * MIB);

        write_output(&target.join("new"), 4096);
        let changed = scanner(&target, &[]);
        let mut changed_accounting = Accounting::new(MIB, 0, &changed, None, false).unwrap();
        cold_failure(changed_accounting.require_warm_pool(Some(&warm)), 2 * MIB);
    }

    #[test]
    fn unproven_source_baseline_remains_charged_after_cleanup_and_lost_learning() {
        let (root, target) = tree();
        let source = root.path().join("source");
        fs::create_dir(&source).unwrap();
        let retained = target.join("retained");
        write_output(&retained, 128 * 1024);
        let source_bytes = write_output(&source.join("input"), 64 * 1024);
        fs::hard_link(&retained, source.join("pool-alias")).unwrap();
        let value = scanner(&target, std::slice::from_ref(&source));
        let mut accounting = Accounting::new(MIB, 0, &value, None, false).unwrap();
        let warm = policy(&accounting);
        accounting.require_warm_pool(Some(&warm)).unwrap();
        assert!(accounting.unproven_baseline >= source_bytes);
        assert!(accounting.unproven_baseline < source_bytes * 2);
        fs::rename(source.join("input"), root.path().join("retained-input")).unwrap();
        let added = write_output(&target.join("new"), 32 * 1024);
        let scan = measure_outputs(
            &value.outputs,
            &target,
            value.initial.records.as_deref(),
            1,
            || {},
        )
        .unwrap();
        accounting.observe_output(scan).unwrap();
        assert!(accounting.peak_growth >= accounting.unproven_baseline + added);
        let usage = accounting.usage(true, Some(0));
        assert!(usage["incremental"].is_null());
        assert_eq!(usage["admitted_pool"], warm["pools"][0]);
    }

    /// bd-0xodr: only a folder that the build itself can have made counts.
    #[test]
    fn a_folder_made_elsewhere_is_the_outermost_new_one_of_this_account() {
        let (root, target) = tree();
        let older = root.path().join("older");
        fs::create_dir(&older).unwrap();
        fs::create_dir(target.join("given")).unwrap();
        // A file's birth is taken from a clock that moves every few milliseconds.
        thread::sleep(Duration::from_millis(50));
        let since = SystemTime::now();
        thread::sleep(Duration::from_millis(50));
        let made = root.path().join("made");
        fs::create_dir_all(made.join("repo/src")).unwrap();
        let mut value = scanner(&target, &[]);

        let found = value.made_elsewhere(&made.join("repo/src"), since);
        let identity = output_identity(&made, 0).unwrap();
        assert_eq!(found, Some((made.clone(), identity)));
        assert_eq!(value.made_elsewhere(&older, since), None);
        assert_eq!(value.made_elsewhere(&made.join("gone"), since), None);
        let later = SystemTime::now() + Duration::from_secs(3600);
        assert_eq!(value.made_elsewhere(&made, later), None);
        let ever = SystemTime::UNIX_EPOCH;
        assert_eq!(value.made_elsewhere(&target.join("given"), ever), None);

        // A folder of another account: "/" is one, and root can make one.
        let (foreign, since_then) = if rustix::process::getuid().is_root() {
            std::os::unix::fs::chown(&made, Some(1), None).unwrap();
            (made.clone(), since)
        } else {
            (PathBuf::from("/"), ever)
        };
        value.devices.insert(fs::metadata(&foreign).unwrap().dev());
        assert_eq!(value.made_elsewhere(&foreign, since_then), None);
        let own = made.join("repo");
        assert!(value.made_elsewhere(&own, since).is_some());
        value.devices.clear();
        assert_eq!(value.made_elsewhere(&own, since), None);
    }

    /// bd-0xodr: the others go on until they reach the distance that the disk's
    /// write rate asks for. This build stops 4 GiB earlier.
    #[test]
    fn a_build_that_outgrew_its_budget_elsewhere_stops_before_the_others() {
        let (root, target) = tree();
        let made = root.path().join("made");
        fs::create_dir(&made).unwrap();
        let value = scanner(&target, &[]);
        let device = *value.devices.first().unwrap();
        let (start, mut at) = (Instant::now(), 0);
        let mut accounting = Accounting::new(8 * MIB, 10 * GIB, &value, None, false).unwrap();
        accounting.admit(
            BTreeMap::from([(device, 20 * GIB)]),
            BTreeMap::from([(device, 10 * GIB)]),
            start,
        );
        let mut watch = |accounting: &mut Accounting, seconds, free| {
            at += seconds;
            let free = BTreeMap::from([(device, free)]);
            accounting
                .observe_free(free, start + Duration::from_secs(at))
                .expect("above the distance that every build keeps");
            accounting.make_way()
        };
        let mut folders = Bindings::from([(made.clone(), output_identity(&made, 0).unwrap())]);

        write_output(&made.join("one"), 4 * MIB as usize);
        accounting.elsewhere.count(&mut folders);
        watch(&mut accounting, 3600, 11 * GIB).expect("it fits the budget");

        write_output(&made.join("two"), 8 * MIB as usize);
        accounting.elsewhere.count(&mut folders);
        watch(&mut accounting, 3600, 19 * GIB).expect("there is room");
        // 1 GiB a second makes every build keep 2 GiB.
        let failure = watch(&mut accounting, 3, 16 * GIB).unwrap_err();
        assert_eq!((failure.reason, failure.free), ("free_floor", 16 * GIB));
        watch(&mut accounting, 3600, 15 * GIB).expect("the disk is quiet again");
        let failure = watch(&mut accounting, 3600, 14 * GIB).unwrap_err();
        for named in [made.to_str().unwrap(), "compilation.disk_headroom_gib"] {
            assert!(failure.detail.contains(named), "{failure}");
        }

        // Its script has cleaned up.
        fs::rename(&made, root.path().join("moved")).unwrap();
        accounting.elsewhere.count(&mut folders);
        assert!(folders.is_empty());
        watch(&mut accounting, 3600, 11 * GIB).expect("nothing is left elsewhere");
        let usage = accounting.usage(true, Some(0));
        assert!(usage["elsewhere_bytes"].as_u64().unwrap() >= 12 * MIB);
    }

    /// bd-xpan4.12: the space was promised to others, who may still need it.
    #[test]
    fn a_build_raised_out_of_others_reservations_stops_before_them() {
        let (_root, target) = tree();
        let value = scanner(&target, &[]);
        let device = *value.devices.first().unwrap();
        let mut accounting = Accounting::new(8 * MIB, 10 * GIB, &value, None, false).unwrap();
        let (start, mut at) = (Instant::now(), 0);
        let free = |free| BTreeMap::from([(device, free)]);
        accounting.admit(free(40 * GIB), free(10 * GIB), start);
        let mut watch = |accounting: &mut Accounting, left| {
            at += 3600;
            accounting
                .observe_free(free(left), start + Duration::from_secs(at))
                .expect("above the distance that every build keeps");
            accounting.make_way()
        };

        watch(&mut accounting, 11 * GIB).expect("it has its own budget");
        accounting.raise_budget(12 * MIB, false);
        watch(&mut accounting, 11 * GIB).expect("nobody else had reserved that");
        accounting.raise_budget(18 * MIB, true);
        watch(&mut accounting, 15 * GIB).expect("there is room");
        let failure = watch(&mut accounting, 14 * GIB).unwrap_err();
        // The daemon learns from this reason that the command needs more.
        assert_eq!((failure.reason, failure.free), ("growth", 14 * GIB));
        assert!(failure.detail.contains("raised to 18874368 bytes"));
        // The next raise fits beside everybody again.
        accounting.raise_budget(27 * MIB, false);
        watch(&mut accounting, 11 * GIB).unwrap();
    }

    #[test]
    fn free_space_rate_uses_probe_time_and_preserves_peak_drop() {
        let (_root, target) = tree();
        write_output(&target.join("retained"), 4096);
        let value = scanner(&target, &[]);
        let device = *value.devices.first().unwrap();
        let mut accounting = Accounting::new(40 * GIB, 10 * GIB, &value, None, false).unwrap();
        let start = Instant::now();
        accounting.admit(
            BTreeMap::from([(device, 33 * GIB)]),
            BTreeMap::from([(device, 10 * GIB)]),
            start,
        );
        accounting
            .observe_free(
                BTreeMap::from([(device, 27 * GIB)]),
                start + Duration::from_secs(10),
            )
            .unwrap();
        accounting
            .observe_free(
                BTreeMap::from([(device, 35 * GIB)]),
                start + Duration::from_secs(20),
            )
            .unwrap();
        assert_eq!(
            accounting.usage(true, Some(0))["incremental"]["peak_free_drop_bytes"],
            6 * GIB
        );
        // 1 GiB in 1 ms is one large reservation, by whichever build. With 24 GiB
        // above the floor it stops nobody.
        accounting
            .observe_free(
                BTreeMap::from([(device, 34 * GIB)]),
                start + Duration::from_secs(20) + Duration::from_millis(1),
            )
            .unwrap();
        // At the fastest rate a disk here has, 15 GiB do not last two seconds.
        let failure = accounting
            .observe_free(
                BTreeMap::from([(device, 25 * GIB)]),
                start + Duration::from_secs(20) + Duration::from_millis(2),
            )
            .unwrap_err();
        assert_eq!(failure.reason, "free_floor");
        assert_eq!(failure.free, 25 * GIB);
        let changed = accounting
            .observe_free(
                BTreeMap::from([(device.wrapping_add(1), 34 * GIB)]),
                start + Duration::from_secs(21),
            )
            .unwrap_err();
        assert_eq!(changed.reason, "monitor_unavailable");
    }

    /// bd-q2po3: other builds' writes before a complete walk began are not
    /// charged to this build; everything the disk lost since then is.
    #[test]
    fn complete_walk_bounds_growth_by_the_drop_since_it_began() {
        let (_root, target) = tree();
        let value = scanner(&target, &[]);
        let device = *value.devices.first().unwrap();
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let walk = |complete| OutputScan {
            total: value.initial.total + GIB,
            output_complete: complete,
            records: None,
            pool_state: None,
            pool_bytes: 0,
            added: None,
        };
        let admitted = |accounting: &mut Accounting| {
            accounting.admit(
                BTreeMap::from([(device, 7_400 * GIB)]),
                BTreeMap::from([(device, 10 * GIB)]),
                start,
            );
            // Other builds took 40 GiB, more than this build's 32 GiB budget.
            accounting
                .observe_free(BTreeMap::from([(device, 7_360 * GIB)]), at(10))
                .unwrap();
            assert!(!accounting.free_drop_within_budget());
            assert!(!accounting.growth_since_walk_within_budget());
        };

        let mut accounting = Accounting::new(32 * GIB, 10 * GIB, &value, None, false).unwrap();
        admitted(&mut accounting);
        accounting.begin_output_walk();
        accounting.observe_output(walk(true)).unwrap();
        assert_eq!(accounting.peak_growth, GIB);
        for (seconds, free, within) in [
            (20, 7_358, true),
            (30, 7_330, true),
            (40, 7_329, false),
            (50, 7_320, false),
        ] {
            accounting
                .observe_free(BTreeMap::from([(device, free * GIB)]), at(seconds))
                .unwrap();
            assert!(!accounting.free_drop_within_budget(), "{free} GiB free");
            assert_eq!(
                accounting.growth_since_walk_within_budget(),
                within,
                "{free} GiB free"
            );
        }

        // Inaccessible output proves nothing.
        let mut incomplete = Accounting::new(32 * GIB, 10 * GIB, &value, None, false).unwrap();
        admitted(&mut incomplete);
        incomplete.begin_output_walk();
        incomplete.observe_output(walk(false)).unwrap();
        assert!(!incomplete.growth_since_walk_within_budget());

        // Neither does a walk with no recorded start, nor one that began
        // before admission sampled free space.
        let mut unmarked = Accounting::new(32 * GIB, 10 * GIB, &value, None, false).unwrap();
        unmarked.begin_output_walk();
        admitted(&mut unmarked);
        unmarked.observe_output(walk(true)).unwrap();
        assert!(!unmarked.growth_since_walk_within_budget());
    }

    /// bd-o9wqe: space that someone else frees hides a build's growth from the
    /// free-space probes, so only the room left after the last complete walk
    /// may put off the next one.
    #[test]
    fn walk_cover_follows_the_room_left_not_the_space_others_free() {
        let (_root, target) = tree();
        let value = scanner(&target, &[]);
        let device = *value.devices.first().unwrap();
        let start = Instant::now();
        let walk = |growth| OutputScan {
            total: value.initial.total + growth,
            output_complete: true,
            records: None,
            pool_state: None,
            pool_bytes: 0,
            added: None,
        };
        let mut accounting = Accounting::new(8 * GIB, 10 * GIB, &value, None, false).unwrap();
        accounting.admit(
            BTreeMap::from([(device, 100 * GIB)]),
            BTreeMap::from([(device, 10 * GIB)]),
            start,
        );
        let free = |accounting: &mut Accounting, seconds: u64, gib: u64| {
            accounting
                .observe_free(
                    BTreeMap::from([(device, gib * GIB)]),
                    start + Duration::from_secs(seconds),
                )
                .unwrap();
        };

        // Free space shows no loss, but nothing has been walked yet.
        assert!(accounting.free_drop_within_budget());
        assert_eq!(accounting.walk_cover(), Duration::ZERO);

        // The walks find more and more output while others free more than that.
        // A quarter GiB of the budget is kept as a buffer.
        for (seconds, growth, freed_to, room) in [
            (10, GIB, 120, 27),
            (20, 6 * GIB, 140, 7),
            (30, 8 * GIB, 160, 0),
        ] {
            accounting.begin_output_walk();
            accounting.observe_output(walk(growth)).unwrap();
            free(&mut accounting, seconds, freed_to);
            assert!(accounting.free_drop_within_budget());
            assert!(growth == 8 * GIB || accounting.growth_since_walk_within_budget());
            // At half a GiB per second, `room` quarter GiB last half as long.
            let cover = accounting.walk_cover().as_secs_f64();
            assert!((cover - f64::from(room) / 2.0).abs() < 0.01, "{cover} s");
        }

        // Free space that fell by more than the budget ends the cover at once.
        let mut accounting = Accounting::new(8 * GIB, 10 * GIB, &value, None, false).unwrap();
        accounting.admit(
            BTreeMap::from([(device, 100 * GIB)]),
            BTreeMap::from([(device, 10 * GIB)]),
            start,
        );
        accounting.begin_output_walk();
        accounting.observe_output(walk(GIB)).unwrap();
        free(&mut accounting, 10, 99);
        assert!(accounting.walk_cover() > Duration::from_secs(13));
        free(&mut accounting, 20, 90);
        assert_eq!(accounting.walk_cover(), Duration::ZERO);
    }

    /// bd-xpan4.1: other builds are admitted on these bytes, so they are what
    /// the build still occupies, not what it ever wrote.
    #[test]
    fn written_is_the_smaller_growth_of_the_last_two_complete_walks() {
        let (_root, target) = tree();
        let value = scanner(&target, &[]);
        let device = *value.devices.first().unwrap();
        let mut accounting = Accounting::new(32 * GIB, 10 * GIB, &value, None, false).unwrap();
        assert_eq!(accounting.written(), None);
        let start = Instant::now();
        accounting.admit(
            BTreeMap::from([(device, 7_400 * GIB)]),
            BTreeMap::from([(device, 10 * GIB)]),
            start,
        );
        for (walk, (growth, complete, expected)) in [
            (5, true, None),
            (8, true, Some(5)),
            // Deleted: counts at once. Written again: only from the next walk.
            (2, true, Some(2)),
            (9, true, Some(2)),
            (9, true, Some(9)),
            (9, false, None),
            (9, true, None),
            (9, true, Some(9)),
            (0, true, Some(0)),
        ]
        .into_iter()
        .enumerate()
        {
            let free_before = BTreeMap::from([(device, (7_300 - walk as u64) * GIB)]);
            let at = |minutes| start + Duration::from_secs(60 * (walk as u64 * 60 + minutes));
            accounting
                .observe_free(free_before.clone(), at(20))
                .unwrap();
            accounting.begin_output_walk();
            // Taken while it runs, so it may miss what the walk has counted.
            let during = BTreeMap::from([(device, 7_200 * GIB)]);
            accounting.observe_free(during, at(40)).unwrap();
            accounting
                .observe_output(OutputScan {
                    total: value.initial.total + growth * GIB,
                    output_complete: complete,
                    records: None,
                    pool_state: None,
                    pool_bytes: 0,
                    added: None,
                })
                .unwrap();
            assert_eq!(
                accounting.written(),
                expected.map(|gib| (gib * GIB, free_before)).as_ref(),
                "{growth} GiB, complete: {complete}"
            );
        }
        assert_eq!(accounting.peak_growth, 9 * GIB);
    }

    #[test]
    fn free_sample_cover_shrinks_with_headroom_and_age() {
        let (_root, target) = tree();
        let value = scanner(&target, &[]);
        let device = *value.devices.first().unwrap();
        let mut accounting = Accounting::new(40 * GIB, 10 * GIB, &value, None, false).unwrap();
        let start = Instant::now();
        assert_eq!(accounting.free_sample_cover(start), Duration::ZERO);
        assert!(!accounting.free_drop_within_budget());
        // 40 GiB above the floor and its buffer lasts 5 s at 8 GiB/s.
        let buffer = growth_buffer(40 * GIB);
        accounting.admit(
            BTreeMap::from([(device, 50 * GIB + buffer)]),
            BTreeMap::from([(device, 10 * GIB)]),
            start,
        );
        assert_eq!(
            accounting.free_sample_cover(start).as_millis(),
            5_000,
            "cover at the moment of the sample"
        );
        assert_eq!(
            accounting
                .free_sample_cover(start + Duration::from_secs(3))
                .as_millis(),
            2_000,
            "an ageing sample covers less"
        );
        assert_eq!(
            accounting.free_sample_cover(start + Duration::from_secs(60)),
            Duration::ZERO
        );
        // The other filesystem, not the roomy one, decides.
        let tight = device.wrapping_add(1);
        accounting.admit(
            BTreeMap::from([(device, 900 * GIB), (tight, 10 * GIB)]),
            BTreeMap::from([(device, 10 * GIB), (tight, 10 * GIB)]),
            start,
        );
        assert_eq!(accounting.free_sample_cover(start), Duration::ZERO);
    }

    #[test]
    fn cache_plan_and_warm_policy_have_closed_strict_schemas() {
        let (_root, target) = tree();
        write_output(&target.join("retained"), 4096);
        let value = scanner(&target, &[]);
        let accounting = Accounting::new(MIB, 0, &value, None, false).unwrap();
        let valid = policy(&accounting);
        validate_warm_policy(Some(&valid), MIB).unwrap();
        let mut duplicate = valid.clone();
        duplicate["pools"][1] = duplicate["pools"][0].clone();
        assert!(
            validate_warm_policy(Some(&duplicate), MIB)
                .unwrap_err()
                .detail
                .contains("duplicate")
        );
        for malformed in [
            json!({"cold_growth_bytes": 2 * MIB, "pools": [null, null, null, null, null, null, null, null]}),
            json!({"cold_growth_bytes": 2 * MIB, "pools": valid["pools"], "extra": false}),
            json!({"cold_growth_bytes": true, "pools": valid["pools"]}),
            json!({"cold_growth_bytes": MIB, "pools": valid["pools"]}),
        ] {
            assert!(validate_warm_policy(Some(&malformed), MIB).is_err());
        }
        let mut malformed = valid.clone();
        malformed["pools"][0]["identity"][0] = json!(true);
        assert!(validate_warm_policy(Some(&malformed), MIB).is_err());
        malformed = valid.clone();
        malformed["pools"][0]["retained_bytes"] = json!(1.0);
        assert!(validate_warm_policy(Some(&malformed), MIB).is_err());
        assert!(validate_cargo_cache_plan(None, true).is_err());
        assert!(validate_cargo_cache_plan(Some(&Value::Null), false).is_ok());
        let mut cache = cache_plan(None);
        validate_cargo_cache_plan(Some(&cache), true).unwrap();
        cache["verified"] = json!(false);
        assert!(
            validate_cargo_cache_plan(Some(&cache), true)
                .unwrap_err()
                .detail
                .contains("literal absolute CARGO_HOME")
        );
        for name in [
            "../outside",
            "rch-cargo-cache-a/b",
            "rch-cargo-cache-$(id)",
            "rch-cargo-cache-é",
        ] {
            cache = cache_plan(None);
            cache["name"] = json!(name);
            assert!(validate_cargo_cache_plan(Some(&cache), false).is_err());
        }
        cache = cache_plan(None);
        cache["extra"] = json!(false);
        assert!(validate_cargo_cache_plan(Some(&cache), false).is_err());
    }

    #[test]
    fn cache_redirects_and_explicit_home_are_bound_and_only_missing_leaves_are_created() {
        let (root, _target) = tree();
        let base = root.path().join("base");
        let home = base.join("rch-cargo-cache-worker");
        fs::create_dir(&base).unwrap();
        fs::create_dir(&home).unwrap();
        let registry = root.path().join("registry-store");
        let git = root.path().join("git-store");
        let explicit = root.path().join("explicit-home");
        fs::create_dir(&git).unwrap();
        symlink(&registry, home.join("registry")).unwrap();
        symlink(&git, home.join("git")).unwrap();
        let plan = cache_plan(Some(&explicit));
        let (roots, aliases) =
            prepare_cargo_cache_roots(Some(&plan), Some(base.as_os_str())).unwrap();
        assert!(registry.is_dir());
        assert!(roots.contains(&registry));
        assert!(roots.contains(&git));
        assert!(roots.contains(&explicit));
        verify_cargo_cache_bindings(&aliases).unwrap();
        fs::rename(home.join("registry"), home.join("retained-registry-link")).unwrap();
        symlink(&git, home.join("registry")).unwrap();
        assert_eq!(
            verify_cargo_cache_bindings(&aliases).unwrap_err().reason,
            "monitor_unavailable"
        );

        let absent = root.path().join("absent-parent").join("home");
        let plan = cache_plan(Some(&absent));
        let error = prepare_cargo_cache_roots(Some(&plan), Some(base.as_os_str())).unwrap_err();
        assert!(error.detail.contains("parent must already exist"));
        assert!(!root.path().join("absent-parent").exists());
        let alias = root.path().join("base-alias");
        symlink(&base, &alias).unwrap();
        assert!(
            prepare_cargo_cache_roots(Some(&cache_plan(None)), Some(alias.as_os_str())).is_err()
        );
        for index in 0..48 {
            symlink(
                format!("chain-{}", index + 1),
                root.path().join(format!("chain-{index}")),
            )
            .unwrap();
        }
        assert_eq!(
            resolve_cache_path(&root.path().join("chain-0")).unwrap(),
            root.path().join("chain-48")
        );
        symlink("cycle-b", root.path().join("cycle-a")).unwrap();
        symlink("cycle-a", root.path().join("cycle-b")).unwrap();
        assert!(resolve_cache_path(&root.path().join("cycle-a")).is_err());
    }

    #[test]
    fn cache_walk_bound_counts_nested_entries_once_and_retains_floor_probes() {
        let (root, target) = tree();
        write_output(&target.join("retained"), 4096);
        let (base, plan, roots, _aliases) = cache_roots(root.path());
        let registry = base.join("rch-cargo-cache-worker/registry");
        for index in 0..3 {
            write_output(&registry.join(index.to_string()), 4096);
        }
        assert_eq!(cache_walk_status(&roots, 5).unwrap(), CacheWalk::Bounded);
        assert_eq!(cache_walk_status(&roots, 4).unwrap(), CacheWalk::TooLarge);
        let bounded = Scanner::with_limits(
            &target,
            std::slice::from_ref(&target),
            &[],
            Some(&plan),
            "boot",
            Some(base.as_os_str()),
            4,
            100,
            &AtomicU64::new(0),
        )
        .unwrap();
        assert_eq!(bounded.outputs, std::slice::from_ref(&target));
        assert!(roots.iter().all(|path| bounded.paths.contains(path)));
        // A crate that the build unpacks there is not "elsewhere" (bd-0xodr).
        let ever = SystemTime::UNIX_EPOCH;
        assert_eq!(bounded.made_elsewhere(&registry, ever), None);
        assert!(bounded.made_elsewhere(&base, ever).is_some());
        let walked = Scanner::with_limits(
            &target,
            std::slice::from_ref(&target),
            &[],
            Some(&plan),
            "boot",
            Some(base.as_os_str()),
            5,
            100,
            &AtomicU64::new(0),
        )
        .unwrap();
        assert!(roots.iter().all(|path| walked.outputs.contains(path)));
        assert!(walked.initial.total > bounded.initial.total);
    }

    #[test]
    fn inaccessible_cache_subtree_retains_floor_probes_without_claiming_a_bounded_walk() {
        let (root, target) = tree();
        let (base, plan, roots, _aliases) = cache_roots(root.path());
        let registry = base.join("rch-cargo-cache-worker/registry");
        let directory = registry.join("private");
        fs::create_dir(&directory).unwrap();
        write_output(&directory.join("hidden"), 4096);
        let _restore = RestorePermissions::restrict(&directory, 0o000);
        let Err(error) = fs::read_dir(&directory) else {
            eprintln!("permission regression requires an unprivileged user");
            return;
        };
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            cache_walk_status(&roots, 100).unwrap(),
            CacheWalk::Inaccessible
        );
        let value = Scanner::with_limits(
            &target,
            std::slice::from_ref(&target),
            &[],
            Some(&plan),
            "boot",
            Some(base.as_os_str()),
            100,
            100,
            &AtomicU64::new(0),
        )
        .unwrap();
        assert_eq!(value.outputs.as_slice(), std::slice::from_ref(&target));
        assert!(roots.iter().all(|path| value.paths.contains(path)));
        assert!(value.sample().unwrap().0.values().all(|free| *free > 0));
        let accounting = Accounting::new(MIB, 0, &value, None, false).unwrap();
        let usage = accounting.usage(true, Some(0));
        assert_eq!(usage["output_complete"], false);
        assert!(usage["incremental"].is_null());
        assert!(value.initial.pool_state.is_none());
        assert!(value.initial.records.is_some());

        let _root_restore = RestorePermissions::restrict(&registry, 0o000);
        assert!(
            Scanner::with_limits(
                &target,
                std::slice::from_ref(&target),
                &[],
                Some(&plan),
                "boot",
                Some(base.as_os_str()),
                100,
                100,
                &AtomicU64::new(0),
            )
            .is_err(),
            "managed cache roots still require a real filesystem probe"
        );
    }

    #[test]
    fn cargo_cache_allocations_cannot_borrow_pool_credit_or_hide_behind_cleanup() {
        let (root, target) = tree();
        let retained = target.join("retained");
        write_output(&retained, 128 * 1024);
        let (base, plan, _roots, _aliases) = cache_roots(root.path());
        let registry = base.join("rch-cargo-cache-worker/registry");
        let cache_bytes = write_output(&registry.join("retained"), 64 * 1024);
        let value = Scanner::with_limits(
            &target,
            std::slice::from_ref(&target),
            &[],
            Some(&plan),
            "boot",
            Some(base.as_os_str()),
            100,
            100,
            &AtomicU64::new(0),
        )
        .unwrap();
        let mut too_small = Accounting::new(cache_bytes, 0, &value, None, false).unwrap();
        let warm = policy(&too_small);
        cold_failure(too_small.require_warm_pool(Some(&warm)), cache_bytes * 2);
        let mut accounting = Accounting::new(MIB, 0, &value, None, false).unwrap();
        let warm = policy(&accounting);
        accounting.require_warm_pool(Some(&warm)).unwrap();
        assert!(accounting.unproven_baseline >= cache_bytes);
        fs::rename(&retained, root.path().join("retained-outside")).unwrap();
        let new_bytes = write_output(&registry.join("download"), 32 * 1024);
        let scan = value.scan().unwrap();
        assert!(scan.total < value.initial.total);
        accounting.observe_output(scan).unwrap();
        assert!(accounting.peak_growth >= accounting.unproven_baseline + new_bytes);
    }

    #[test]
    fn output_volume_not_listed_in_probes_is_still_sampled_and_floor_protected() {
        let (root, target) = tree();
        let source = root.path().join("source");
        fs::create_dir(&source).unwrap();
        let value = Scanner::new(
            &target,
            std::slice::from_ref(&target),
            std::slice::from_ref(&source),
            None,
            "boot",
            &AtomicU64::new(0),
        )
        .unwrap();
        assert!(value.paths.contains(&source));
        let (samples, sampled_at) = value.sample().unwrap();
        assert_eq!(value.devices, samples.keys().copied().collect());
        let device = *value.devices.first().unwrap();
        let free = samples[&device];
        let mut accounting = Accounting::new(MIB, 0, &value, None, false).unwrap();
        accounting.admit(
            samples.clone(),
            BTreeMap::from([(device, free)]),
            sampled_at,
        );
        assert_eq!(
            accounting
                .observe_free(samples, sampled_at + Duration::from_secs(1))
                .unwrap_err()
                .reason,
            "free_floor"
        );
    }

    #[test]
    fn reading_retained_artifacts_preserves_the_pool_fingerprint() {
        let (_root, target) = tree();
        let retained = target.join("retained");
        write_output(&retained, 4096);
        let value = scanner(&target, &[]);
        assert!(!fs::read(&retained).unwrap().is_empty());
        assert_eq!(value.scan().unwrap().pool_state, value.initial.pool_state);
    }

    #[cfg(target_os = "linux")]
    fn fake_loop(sysfs: &Path, minor: u32, back_file: &str) -> u64 {
        let folder = sysfs.join(format!("dev/block/7:{minor}/loop"));
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("backing_file"), back_file).unwrap();
        rustix::fs::makedev(7, minor)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_a_loop_image_counted_inside_the_outputs_is_a_mount_boundary() {
        let (root, target) = tree();
        let sysfs = root.path().join("sys");
        let image = target.join(".rch-tmp").join("disk.img");
        fs::create_dir(target.join(".rch-tmp")).unwrap();
        write_output(&image, 4096);
        let outside = root.path().join("elsewhere.img");
        write_output(&outside, 4096);
        let info = fs::metadata(&target).unwrap();
        let outputs = BTreeSet::from([(info.dev(), info.ino())]);
        let devices = BTreeSet::from([info.dev()]);
        let check = |device| loop_back_file_inside_outputs(&sysfs, device, &devices, &outputs);

        let inside = fake_loop(&sysfs, 41, &format!("{}\n", image.display()));
        assert!(check(inside));
        // An unlinked back file is no longer anywhere the walk could count it.
        let deleted = fake_loop(&sysfs, 42, &format!("{} (deleted)\n", image.display()));
        assert!(!check(deleted));
        let elsewhere = fake_loop(&sysfs, 43, &format!("{}\n", outside.display()));
        assert!(!check(elsewhere));
        let folder = fake_loop(
            &sysfs,
            44,
            &format!("{}\n", target.join(".rch-tmp").display()),
        );
        assert!(!check(folder));
        let relative = fake_loop(&sysfs, 45, ".rch-tmp/disk.img\n");
        assert!(!check(relative));
        // A loop device without a back file, and a device that is not a loop.
        assert!(!check(rustix::fs::makedev(7, 46)));
        fake_loop(&sysfs, 47, &format!("{}\n", image.display()));
        assert!(!check(rustix::fs::makedev(8, 47)));
        // The back file must also sit on a filesystem the guardian monitors.
        assert!(!loop_back_file_inside_outputs(
            &sysfs,
            inside,
            &BTreeSet::new(),
            &outputs
        ));
    }

    /// Unmounts on drop, so a failed assertion leaves no mount behind.
    #[cfg(target_os = "linux")]
    struct Mounted(PathBuf);

    #[cfg(target_os = "linux")]
    impl Mounted {
        fn new(options: &[&str], source: &Path, point: &Path) -> Self {
            let status = std::process::Command::new("mount")
                .args(options)
                .arg(source)
                .arg(point)
                .status()
                .unwrap();
            assert!(status.success(), "mount {source:?} on {point:?}");
            Self(point.to_owned())
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for Mounted {
        fn drop(&mut self) {
            let _ = std::process::Command::new("umount").arg(&self.0).status();
        }
    }

    /// Run as root on a Linux worker:
    /// `cargo test -p rch-wkr --bin rch-wkr mounted_loop_image -- --ignored`.
    /// The tree lives in /var/tmp, outside the outputs of the job that runs the
    /// test, so the guardian supervising that job does not meet these mounts.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root, mkfs.ext4 and loop devices"]
    fn mounted_loop_image_inside_the_outputs_is_counted_and_tmpfs_still_fails() {
        let root = tempfile::tempdir_in("/var/tmp").unwrap();
        let target = fs::canonicalize(root.path()).unwrap().join("target");
        fs::create_dir(&target).unwrap();
        let image = target.join("fs.img");
        fs::File::create(&image).unwrap().set_len(64 * MIB).unwrap();
        let formatted = std::process::Command::new("mkfs.ext4")
            .args(["-q", "-F"])
            .arg(&image)
            .status()
            .unwrap();
        assert!(formatted.success());
        let point = target.join("mnt");
        fs::create_dir(&point).unwrap();
        let empty = measure_outputs(std::slice::from_ref(&target), &target, None, 100, || {})
            .unwrap()
            .total;

        let mounted = Mounted::new(&["-o", "loop"], &image, &point);
        fs::write(point.join("written inside"), vec![0x5a; 4 * MIB as usize]).unwrap();
        rustix::fs::sync();
        let scan =
            measure_outputs(std::slice::from_ref(&target), &target, None, 100, || {}).unwrap();
        // The image's own blocks grew with most of what was written inside it
        // (mkfs already allocated a few blocks the new file may land on).
        assert!(scan.total >= empty + 3 * MIB, "{} vs {empty}", scan.total);
        drop(mounted);

        // A tmpfs holds bytes no walk of the outputs can see: still refused.
        let _tmpfs = Mounted::new(
            &["-t", "tmpfs", "-o", "size=8m"],
            Path::new("tmpfs"),
            &point,
        );
        let refused =
            measure_outputs(std::slice::from_ref(&target), &target, None, 100, || {}).unwrap_err();
        assert_eq!(refused.reason, "monitor_unavailable");
        assert!(
            refused.detail.contains("unmonitored filesystem"),
            "{refused}"
        );
    }
}
