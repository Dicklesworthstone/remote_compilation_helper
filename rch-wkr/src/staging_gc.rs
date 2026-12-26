//! Descriptor-bound filesystem operation for local staging-tree collection.
//!
//! The caller holds the source registry transaction and has checked process
//! liveness. This helper does not grant that authority: it binds the claimed
//! physical candidate to the enumerated directory identities, repeats the exact
//! metadata/age check, and removes entries only through retained descriptors.
//! Source-content containers are never staging-GC candidates. The separate
//! force-resync entry point consumes the explicit operator cache-invalidation
//! scope, while sharing descriptor-bound filesystem operations. Neither entry
//! point grants source-claim, retention, or process-liveness authority.

use std::ffi::OsString;
use std::io::{self, Write as _};
#[cfg(unix)]
use std::time::{Duration, Instant};

const REFUSED: i32 = 73;

#[cfg(unix)]
pub(crate) fn prune_scratch(root: &std::path::Path) -> anyhow::Result<()> {
    let mut found = rch_common::stale_target_reap::ScratchFolder::default();
    native::prune_scratch(root, native::Pass::Upload, None, &mut found)
        .map(|_| ())
        .map_err(|_| anyhow::anyhow!("RCH_SCRATCH_PRUNE_REFUSED"))
}

/// What `scratch-gc` was asked to do with the idle temp folders.
#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
pub(crate) enum ScratchGc {
    /// `rch gc --scratch`: list them and change nothing.
    Preview,
    /// `rch gc --scratch --apply`: remove them all.
    Apply,
    /// The daemon's periodic sweep: remove what this much time allows.
    Sweep(Duration),
}

/// One JSON line for every `.rch-tmp` below `bases`, then the closing line.
/// A sweep also lists the folders its time did not reach, as `later`.
#[cfg(unix)]
pub(crate) fn scratch_gc(bases: &[std::path::PathBuf], request: ScratchGc) -> anyhow::Result<()> {
    let (pass, deadline) = match request {
        ScratchGc::Preview => (native::Pass::Preview, None),
        ScratchGc::Apply => (native::Pass::Apply, None),
        ScratchGc::Sweep(limit) => {
            let deadline = Instant::now()
                .checked_add(limit)
                .ok_or_else(|| anyhow::anyhow!("--sweep-secs is too large"))?;
            (native::Pass::Sweep, Some(deadline))
        }
    };
    let mut folders: Vec<_> = native::scratch_folders(bases)?.into_iter().collect();
    if deadline.is_some() {
        folders.sort_by_cached_key(|folder| native::last_pass(folder));
    }
    let mut out = io::stdout().lock();
    for path in folders {
        let mut found = rch_common::stale_target_reap::ScratchFolder {
            path: path.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let status = if native::protected(&path) {
            "protected"
        } else {
            native::prune_scratch(&path, pass, deadline, &mut found).unwrap_or("refused")
        };
        found.status = status.to_string();
        writeln!(out, "{}", serde_json::to_string(&found)?)?;
    }
    writeln!(out, "{}", rch_common::stale_target_reap::SCRATCH_REPORT_END)?;
    Ok(())
}

/// Runs before the worker's async runtime and optional logging are started.
pub(crate) fn main(arguments: &[OsString]) -> i32 {
    #[cfg(unix)]
    let result = native::run(arguments);
    #[cfg(not(unix))]
    let result: Result<&str, ()> = {
        let _ = arguments;
        Err(())
    };
    let (verdict, status) = match result {
        Ok(verdict) => (verdict, 0),
        Err(()) => ("unavailable", REFUSED),
    };
    if writeln!(io::stdout().lock(), "{verdict}").is_err() {
        return REFUSED;
    }
    status
}

/// The force-resync process owns the entire removal and retains the canonical
/// candidate in its argv until completion. A lost SSH/shell supervisor therefore
/// cannot leave an unlabelled removal child invisible to abandoned-claim
/// reconciliation.
pub(crate) fn force_resync_main(arguments: &[OsString]) -> i32 {
    #[cfg(unix)]
    let result = native::force_resync(arguments);
    #[cfg(not(unix))]
    let result: Result<String, ()> = {
        let _ = arguments;
        Err(())
    };
    match result {
        Ok(reply) if writeln!(io::stdout().lock(), "{reply}").is_ok() => 0,
        _ => {
            let _ = writeln!(
                io::stderr().lock(),
                "RCH_SYNC_INVALIDATION_REFUSED native-directory"
            );
            REFUSED
        }
    }
}

#[cfg(unix)]
mod native {
    use super::*;
    use rustix::fd::OwnedFd;
    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat};
    use rustix::io::Errno;
    use serde::{Deserialize, Serialize};
    use sha2::{Digest as _, Sha256};
    use std::ffi::{CStr, CString};
    use std::io::Read as _;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::{Component, Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    const MAX_WITNESS_BYTES: usize = 16 * 1024;
    // Refuse excessive traversal before any mutation. A bounded stack and
    // inventory keep an anomalous staging tree from exhausting the helper.
    const MAX_DEPTH: usize = 256;
    const MAX_ENTRIES: usize = 1_000_000;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct Identity {
        device: u64,
        inode: u64,
    }

    impl Identity {
        fn of(info: &Stat) -> Self {
            Self {
                #[cfg(target_os = "macos")]
                device: info.st_dev as u64,
                #[cfg(not(target_os = "macos"))]
                device: info.st_dev,
                inode: info.st_ino,
            }
        }
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Witness {
        canonical_base: PathBuf,
        base: Identity,
        parent: Identity,
        tree: Identity,
        metadata_digest: String,
    }

    #[derive(Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct ForceResyncWitness {
        canonical_base: PathBuf,
        base: Identity,
        tree: Identity,
    }

    pub(super) enum Error {
        Changed,
        Unavailable,
    }

    impl From<Errno> for Error {
        fn from(error: Errno) -> Self {
            if matches!(error, Errno::NOENT | Errno::NOTDIR | Errno::LOOP) {
                Self::Changed
            } else {
                Self::Unavailable
            }
        }
    }

    impl From<io::Error> for Error {
        fn from(error: io::Error) -> Self {
            error
                .raw_os_error()
                .map(Errno::from_raw_os_error)
                .map(Self::from)
                .unwrap_or(Self::Unavailable)
        }
    }

    type Result<T> = std::result::Result<T, Error>;

    fn require(condition: bool) -> Result<()> {
        if condition {
            Ok(())
        } else {
            Err(Error::Changed)
        }
    }

    fn directory(info: &Stat) -> bool {
        FileType::from_raw_mode(info.st_mode) == FileType::Directory
    }

    // Must match rch::cache_gc::observe_tree byte-for-byte, including bytewise
    // name order, directory prefix order and signed sub-second timestamps.
    fn fields(info: &Stat) -> String {
        format!(
            "{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}\0",
            Identity::of(info).device,
            info.st_ino,
            info.st_mode,
            info.st_uid,
            info.st_gid,
            info.st_nlink,
            info.st_size as u64,
            info.st_mtime,
            info.st_mtime_nsec,
            info.st_ctime,
            info.st_ctime_nsec,
        )
    }

    fn mtime_ns(info: &Stat) -> i128 {
        i128::from(info.st_mtime) * 1_000_000_000 + i128::from(info.st_mtime_nsec)
    }

    fn record(digest: &mut Sha256, name: &[u8], info: &Stat) {
        digest.update((name.len() as u64).to_le_bytes());
        digest.update(name);
        digest.update(fields(info).as_bytes());
    }

    fn names(descriptor: &OwnedFd, remaining: &mut usize) -> Result<Vec<CString>> {
        let mut names = Vec::new();
        for entry in Dir::read_from(descriptor)? {
            let entry = entry?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            *remaining = remaining.checked_sub(1).ok_or(Error::Unavailable)?;
            names.push(name.to_owned());
        }
        names.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        Ok(names)
    }

    /// The last thing that was mounted at or in `path`, a path without links,
    /// written as in the kernel's list (`\040` for a blank). A test can leave
    /// something there, and what is mounted is not part of the tree. A bind
    /// mount, also one of a single file, can have the tree's own device number,
    /// so only the list shows it (bd-igg12). `MOUNT_GUARD_SHELL` is the same for
    /// the shell passes.
    fn mounted_in(path: &Path) -> Result<Option<String>> {
        let root = as_listed(path);
        let points = mount_points()?;
        let point = points.iter().rfind(|point| {
            point
                .strip_prefix(&root[..])
                .is_some_and(|rest| rest.is_empty() || rest[0] == b'/')
        });
        Ok(point.map(|point| String::from_utf8_lossy(point).into_owned()))
    }

    /// Every mount point of this host as the kernel writes it, oldest first.
    #[cfg(target_os = "linux")]
    fn mount_points() -> io::Result<Vec<Vec<u8>>> {
        let list = std::fs::read("/proc/self/mountinfo")?;
        if list.is_empty() {
            return Err(io::Error::other("the list of mounts is empty"));
        }
        Ok(list
            .split(|&byte| byte == b'\n')
            .filter_map(|line| line.split(|&byte| byte == b' ').nth(4))
            .map(<[u8]>::to_vec)
            .collect())
    }

    /// macOS has no such list.
    #[cfg(not(target_os = "linux"))]
    fn mount_points() -> io::Result<Vec<Vec<u8>>> {
        Ok(Vec::new())
    }

    fn as_listed(path: &Path) -> Vec<u8> {
        let mut listed = Vec::new();
        for &byte in path.as_os_str().as_bytes() {
            match byte {
                b' ' | b'\t' | b'\n' | b'\\' => listed.extend(format!("\\{byte:03o}").bytes()),
                _ => listed.push(byte),
            }
        }
        listed
    }

    fn named(descriptor: &OwnedFd, name: &CStr) -> Result<Stat> {
        Ok(rustix::fs::statat(
            descriptor,
            name,
            AtFlags::SYMLINK_NOFOLLOW,
        )?)
    }

    fn open_directory(parent: &OwnedFd, name: &CStr, expected: Identity) -> Result<OwnedFd> {
        let before = named(parent, name)?;
        require(directory(&before) && Identity::of(&before) == expected)?;
        let descriptor = rustix::fs::openat(parent, name, DIRECTORY_FLAGS, Mode::empty())?;
        let opened = rustix::fs::fstat(&descriptor)?;
        require(directory(&opened) && Identity::of(&opened) == expected)?;
        require(Identity::of(&named(parent, name)?) == expected)?;
        Ok(descriptor)
    }

    fn observe(
        descriptor: &OwnedFd,
        relative: &[u8],
        digest: &mut Sha256,
        remaining: &mut usize,
        depth: usize,
    ) -> Result<i128> {
        if depth > MAX_DEPTH {
            return Err(Error::Unavailable);
        }
        let before = rustix::fs::fstat(descriptor)?;
        record(digest, relative, &before);
        let mut newest = mtime_ns(&before);
        for name in names(descriptor, remaining)? {
            let current = named(descriptor, &name)?;
            // A filesystem mounted in the tree (a test's loop image, say)
            // would be emptied before its mount point refused to go. Nothing
            // is removed from a tree that crosses one (bd-lpmnt).
            require(Identity::of(&current).device == Identity::of(&before).device)?;
            let mut nested = relative.to_vec();
            if !nested.is_empty() {
                nested.push(b'/');
            }
            nested.extend_from_slice(name.as_bytes());
            if directory(&current) {
                let child = open_directory(descriptor, &name, Identity::of(&current))?;
                newest = newest.max(observe(&child, &nested, digest, remaining, depth + 1)?);
                require(fields(&named(descriptor, &name)?) == fields(&current))?;
            } else {
                record(digest, &nested, &current);
                newest = newest.max(mtime_ns(&current));
            }
        }
        require(fields(&rustix::fs::fstat(descriptor)?) == fields(&before))?;
        Ok(newest)
    }

    struct Anchor {
        name: CString,
        identity: Identity,
        descriptor: OwnedFd,
    }

    struct Tree<'a> {
        base_path: &'a Path,
        canonical_base: &'a Path,
        base_identity: Identity,
        base: OwnedFd,
        chain: Vec<Anchor>,
    }

    impl Tree<'_> {
        fn descriptor(&self) -> &OwnedFd {
            self.chain
                .last()
                .map_or(&self.base, |anchor| &anchor.descriptor)
        }

        fn push(&mut self, name: CString, expected: Identity) -> Result<()> {
            let descriptor = open_directory(self.descriptor(), &name, expected)?;
            self.chain.push(Anchor {
                name,
                identity: expected,
                descriptor,
            });
            Ok(())
        }

        fn unchanged(&self) -> Result<()> {
            require(self.base_path.canonicalize()?.as_path() == self.canonical_base)?;
            let base = rustix::fs::stat(self.base_path)?;
            require(directory(&base) && Identity::of(&base) == self.base_identity)?;
            let mut parent = &self.base;
            for anchor in &self.chain {
                let current = named(parent, &anchor.name)?;
                require(directory(&current) && Identity::of(&current) == anchor.identity)?;
                parent = &anchor.descriptor;
            }
            Ok(())
        }

        fn remove_contents(&mut self, remaining: &mut usize, depth: usize) -> Result<()> {
            if depth > MAX_DEPTH {
                return Err(Error::Unavailable);
            }
            // `observe` refused mounts already; one made since then is not
            // entered either.
            let here = Identity::of(&rustix::fs::fstat(self.descriptor())?).device;
            for name in names(self.descriptor(), remaining)? {
                self.unchanged()?;
                let info = named(self.descriptor(), &name)?;
                require(Identity::of(&info).device == here)?;
                if directory(&info) {
                    self.push(name.clone(), Identity::of(&info))?;
                    self.remove_contents(remaining, depth + 1)?;
                    self.unchanged()?;
                    let removed = self.chain.pop().ok_or(Error::Unavailable)?;
                    rustix::fs::unlinkat(self.descriptor(), &*removed.name, AtFlags::REMOVEDIR)?;
                } else {
                    rustix::fs::unlinkat(self.descriptor(), &*name, AtFlags::empty())?;
                }
            }
            Ok(())
        }
    }

    fn absolute_clean(path: &Path) -> bool {
        path.is_absolute()
            && !path
                .as_os_str()
                .as_bytes()
                .split(|byte| *byte == b'/')
                .any(|component| matches!(component, b"." | b".."))
    }

    /// Take one checked snapshot per sweep, using the deployed census helper
    /// where the login cannot inspect other users' descriptors. The snapshot
    /// writer owns the producer's deadline and never reads the rsync stream.
    fn busy_scratch_entries(root: &Path) -> Result<std::collections::HashSet<std::ffi::OsString>> {
        use std::ffi::OsStr;
        use std::process::{Command, Stdio};

        let worker = crate::native_worker_executable()?;
        let file = tempfile::NamedTempFile::new()?;
        let mut capture = Command::new(&worker);
        capture
            .args(["control-capture", "snapshot", "10000"])
            .arg(file.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        let helper = Path::new("/usr/local/libexec/rch/gc-proc-references-v1");
        let lsof = if cfg!(target_os = "linux") {
            // A successful unprivileged lsof can include our own descriptor
            // while omitting every root-owned build. Match the GC gate even
            // when the system reader is a dangling symlink (bd-2cdie).
            match helper.symlink_metadata() {
                Ok(_) => capture.arg(helper),
                Err(e) if e.kind() == io::ErrorKind::NotFound => capture
                    .arg(&worker)
                    .args(["control-capture", "proc-references"]),
                Err(e) => return Err(e.into()),
            };
            false
        } else {
            capture.args(["lsof", "-w", "-n", "-P", "-F0n"]);
            true
        };
        require(capture.status()?.success())?;
        const LIMIT: u64 = 64 * 1024 * 1024;
        let mut bytes = Vec::new();
        file.as_file().take(LIMIT + 1).read_to_end(&mut bytes)?;
        require(bytes.len() as u64 <= LIMIT && bytes.ends_with(b"\n"))?;
        let mut busy = std::collections::HashSet::new();
        let mut observed_self = false;
        let separator = if lsof { 0 } else { b'\n' };
        for field in bytes.split(|b| *b == separator) {
            let raw = if lsof {
                let Some(name) = field.strip_prefix(b"n") else {
                    continue;
                };
                name
            } else {
                field
            };
            let path = Path::new(OsStr::from_bytes(raw));
            if path == root {
                // This worker holds an open directory descriptor. Its absence
                // is evidence of an incomplete or misparsed snapshot.
                observed_self = true;
            }
            if let Ok(relative) = path.strip_prefix(root)
                && let Some(Component::Normal(first)) = relative.components().next()
            {
                busy.insert(first.to_owned());
            }
        }
        require(observed_self)?;
        Ok(busy)
    }

    const STAMP: &CStr = c".rch-prune-stamp";
    const HOUR_NS: i128 = 3_600_000_000_000;

    /// Only the scratch subtree is disposable. Each successful first pass
    /// establishes whole-tree idleness before the second pass can unlink
    /// anything. Recheck each name, age and anchored parent on the way out.
    fn scratch_entry(
        tree: &mut Tree<'_>,
        name: &CStr,
        cutoff: i128,
        remaining: &mut usize,
        blocks: &mut u64,
        apply: bool,
    ) -> Result<()> {
        let bytes = name.to_bytes();
        require(!matches!(
            bytes,
            b".sbh-protect"
                | b".rch-retention-v1"
                | b".mount.lock"
                | b".operations.lock"
                | b"rabs-state"
                | b".git"
        ))?;
        require(!bytes.starts_with(b"rch-cargo-cache-"))?;
        if let Ok(text) = name.to_str() {
            require(!rch_common::job_results::is_retention_basename(text))?;
        }
        let info = named(tree.descriptor(), name)?;
        require(
            mtime_ns(&info) < cutoff && Identity::of(&info).device == tree.base_identity.device,
        )?;
        *blocks = blocks.saturating_add(u64::try_from(info.st_blocks).unwrap_or(0));
        let flags = if directory(&info) {
            require(tree.chain.len() < MAX_DEPTH)?;
            tree.push(name.to_owned(), Identity::of(&info))?;
            for child in names(tree.descriptor(), remaining)? {
                scratch_entry(tree, &child, cutoff, remaining, blocks, apply)?;
            }
            tree.unchanged()?;
            tree.chain.pop().ok_or(Error::Changed)?;
            AtFlags::REMOVEDIR
        } else {
            AtFlags::empty()
        };
        if apply {
            tree.unchanged()?;
        }
        let current = named(tree.descriptor(), name)?;
        require(Identity::of(&current) == Identity::of(&info))?;
        if !apply || !directory(&info) {
            require(fields(&current) == fields(&info))?;
        }
        if apply {
            rustix::fs::unlinkat(tree.descriptor(), name, flags)?;
        }
        Ok(())
    }

    /// Record this pass in the stamp file. False when `hourly` is set and the
    /// last pass was less than an hour ago.
    fn stamp_pass(tree: &Tree<'_>, now: i128, hourly: bool) -> Result<bool> {
        use rustix::fs::{fstat, openat};
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let stamp = match named(&tree.base, STAMP) {
            Ok(info) => {
                require(
                    FileType::from_raw_mode(info.st_mode) == FileType::RegularFile
                        && info.st_nlink == 1
                        && info.st_size == 0
                        && info.st_uid == rustix::process::geteuid().as_raw(),
                )?;
                if hourly && mtime_ns(&info) >= now - HOUR_NS {
                    return Ok(false);
                }
                let fd = openat(&tree.base, STAMP, flags, Mode::empty())?;
                require(fields(&fstat(&fd)?) == fields(&info))?;
                fd
            }
            Err(Error::Changed) => openat(
                &tree.base,
                STAMP,
                flags | OFlags::CREATE | OFlags::EXCL,
                Mode::RUSR | Mode::WUSR,
            )?,
            Err(error) => return Err(error),
        };
        tree.unchanged()?;
        let opened = fstat(&stamp)?;
        require(opened.st_nlink == 1 && fields(&named(&tree.base, STAMP)?) == fields(&opened))?;
        std::fs::File::from(stamp).set_modified(SystemTime::now())?;
        Ok(true)
    }

    /// Who asked for a pass over one scratch folder.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum Pass {
        /// An upload to this mirror: removes idle entries, at most hourly.
        Upload,
        /// The daemon's periodic sweep: the same, for every mirror.
        Sweep,
        /// An operator's look: writes nothing, not even the stamp or a lock.
        Preview,
        /// An operator's explicit removal, whenever the last pass was.
        Apply,
    }

    /// When a pass last looked at this folder. `None`, which sorts first, when
    /// none did.
    pub(super) fn last_pass(root: &Path) -> Option<SystemTime> {
        root.join(std::ffi::OsStr::from_bytes(STAMP.to_bytes()))
            .symlink_metadata()
            .and_then(|info| info.modified())
            .ok()
    }

    fn directories(parent: &Path) -> io::Result<Vec<PathBuf>> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(parent)? {
            let entry = entry?;
            // `file_type` does not follow a link, so no link is entered.
            if entry.file_type().is_ok_and(|kind| kind.is_dir())
                && !matches!(entry.file_name().as_bytes(), b".rch-tmp" | b".git")
            {
                found.push(entry.path());
            }
        }
        Ok(found)
    }

    /// The `.rch-tmp` of every mirror below a base: directly, or one folder
    /// deeper as in `/data/projects/.worktrees/<name>`.
    ///
    /// A mount at that deeper place is something a test left in a mirror. When
    /// it is another project, the processes that use that project's temp folder
    /// do not name it by this path (bd-igg12).
    pub(super) fn scratch_folders(
        bases: &[PathBuf],
    ) -> io::Result<std::collections::BTreeSet<PathBuf>> {
        let scratch_of = |mirror: &Path| {
            let path = mirror.join(".rch-tmp");
            path.symlink_metadata()
                .is_ok_and(|info| info.is_dir())
                .then_some(path)
        };
        let mounts = mount_points()?;
        let mut found = std::collections::BTreeSet::new();
        for base in bases {
            let base = match base.canonicalize() {
                Ok(base) => base,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            for mirror in directories(&base)? {
                found.extend(scratch_of(&mirror));
                // A mirror this login cannot list is not its own to prune.
                for nested in directories(&mirror).unwrap_or_default() {
                    if !mounts.contains(&as_listed(&nested)) {
                        found.extend(scratch_of(&nested));
                    }
                }
            }
        }
        Ok(found)
    }

    /// A `.sbh-protect` on the folder or anywhere above it. One that cannot be
    /// ruled out counts as present.
    pub(super) fn protected(root: &Path) -> bool {
        root.ancestors().any(|parent| {
            !matches!(
                parent.join(".sbh-protect").symlink_metadata(),
                Err(error) if error.kind() == io::ErrorKind::NotFound
            )
        })
    }

    /// One pass over one folder, counted in `found`. Returns `ok` when it
    /// looked at every entry, `later` when `deadline` came first, and `recent`
    /// when an hourly pass was not due yet. The deadline is checked between
    /// entries, so an entry is never left half removed because of it.
    pub(super) fn prune_scratch(
        root: &Path,
        pass: Pass,
        deadline: Option<Instant>,
        found: &mut rch_common::stale_target_reap::ScratchFolder,
    ) -> Result<&'static str> {
        use rustix::fs::{FlockOperation, flock, fstat, open};
        let out_of_time = || deadline.is_some_and(|deadline| Instant::now() >= deadline);
        // Before the stamp, so that the next sweep starts with this folder.
        if out_of_time() {
            return Ok("later");
        }
        let requested = root.to_str().ok_or(Error::Unavailable)?;
        require(
            rch_common::stale_target_reap::is_safe_gc_path(requested)
                && !rch_common::job_results::is_retention_path(requested)
                && root.ends_with(".rch-tmp"),
        )?;
        let canonical = root.canonicalize()?;
        require(canonical.ends_with(".rch-tmp"))?;
        require(
            !rch_common::stale_target_reap::is_shared_state_path(root)
                && !rch_common::stale_target_reap::is_shared_state_path(&canonical),
        )?;
        for state in [
            std::env::var_os("RABS_STATE_DIR").map(PathBuf::from),
            dirs::cache_dir().map(|cache| cache.join("rch")),
        ]
        .into_iter()
        .flatten()
        {
            if state.is_absolute() && state.try_exists()? {
                let state = state.canonicalize()?;
                require(!canonical.starts_with(&state) && !state.starts_with(&canonical))?;
            }
        }
        for parent in canonical.ancestors() {
            for marker in [
                ".rch-retention-v1",
                ".mount.lock",
                ".operations.lock",
                "cas/.mount.lock",
                "prepared-operations/.operations.lock",
            ] {
                match parent.join(marker).symlink_metadata() {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    _ => return Err(Error::Changed),
                }
            }
        }
        require(!rch_common::job_results::is_retention_path(
            canonical.to_str().ok_or(Error::Unavailable)?,
        ))?;
        // Then none of the entries is the mirror's.
        let listed = as_listed(&canonical);
        if mount_points()?.contains(&listed) {
            let point = String::from_utf8_lossy(&listed).into_owned();
            found.mounted.push(point);
            return Ok("ok");
        }
        let base = open(root, DIRECTORY_FLAGS, Mode::empty())?;
        let info = fstat(&base)?;
        require(info.st_uid == rustix::process::geteuid().as_raw())?;
        require(matches!(
            rustix::fs::statat(&base, c".sbh-protect", AtFlags::SYMLINK_NOFOLLOW),
            Err(Errno::NOENT)
        ))?;
        if pass != Pass::Preview {
            flock(&base, FlockOperation::NonBlockingLockExclusive)?;
        }
        let mut tree = Tree {
            base_path: root,
            canonical_base: &canonical,
            base_identity: Identity::of(&info),
            base,
            chain: Vec::new(),
        };
        tree.unchanged()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Unavailable)?
            .as_nanos() as i128;
        let hourly = matches!(pass, Pass::Upload | Pass::Sweep);
        if pass != Pass::Preview && !stamp_pass(&tree, now, hourly)? {
            return Ok("recent");
        }
        // Preserve find -mmin +1440's full extra minute at the boundary.
        let cutoff = now - 24 * HOUR_NS - 60_000_000_000;
        let mut remaining = MAX_ENTRIES;
        let mut busy = None;
        for name in names(&tree.base, &mut remaining)? {
            if name.as_c_str() == STAMP || name.as_bytes().starts_with(b"rch-cargo-cache-") {
                continue;
            }
            if out_of_time() {
                return Ok("later");
            }
            found.entries += 1;
            let before = match named(&tree.base, &name) {
                Ok(info) if mtime_ns(&info) >= cutoff => continue,
                // Not even a stat works on a FUSE mount without its process.
                before => before,
            };
            let entry = canonical.join(std::ffi::OsStr::from_bytes(name.as_bytes()));
            if let Some(point) = mounted_in(&entry)? {
                found.mounted.push(point);
                continue;
            }
            let Ok(before) = before else {
                continue;
            };
            if busy.is_none() {
                busy = Some(busy_scratch_entries(&canonical)?);
            }
            if busy
                .as_ref()
                .is_some_and(|held| held.contains(std::ffi::OsStr::from_bytes(name.as_bytes())))
            {
                continue;
            }
            let budget = remaining;
            let mut blocks = 0;
            if scratch_entry(&mut tree, &name, cutoff, &mut remaining, &mut blocks, false).is_ok()
                && fields(&named(&tree.base, &name)?) == fields(&before)
            {
                // st_blocks counts 512-byte units on every platform.
                found.idle += 1;
                found.idle_kb += blocks / 2;
                if pass != Pass::Preview {
                    let mut observed = budget - remaining;
                    scratch_entry(&mut tree, &name, cutoff, &mut observed, &mut 0, true)?;
                    found.removed += 1;
                    found.removed_kb += blocks / 2;
                }
            }
            tree.chain.clear();
        }
        Ok("ok")
    }

    fn collect(
        path: &Path,
        base: &Path,
        apply: bool,
        witness: &Witness,
        minimum: u128,
        claimed: &Path,
    ) -> Result<&'static str> {
        require(absolute_clean(path) && absolute_clean(base))?;
        let relative = path.strip_prefix(base).map_err(|_| Error::Changed)?;
        let components = relative.components().collect::<Vec<_>>();
        let [Component::Normal(project), Component::Normal(hash)] = components.as_slice() else {
            return Err(Error::Changed);
        };
        require(!project.as_bytes().starts_with(b"source-content-"))?;
        require(claimed == witness.canonical_base.join(project).join(hash))?;
        require(!rch_common::stale_target_reap::is_shared_state_path(path))?;
        require(!rch_common::stale_target_reap::is_shared_state_path(
            claimed,
        ))?;
        require(base.canonicalize()? == witness.canonical_base)?;
        let base_descriptor =
            rustix::fs::open(&witness.canonical_base, DIRECTORY_FLAGS, Mode::empty())?;
        require(Identity::of(&rustix::fs::fstat(&base_descriptor)?) == witness.base)?;
        let mut tree = Tree {
            base_path: base,
            canonical_base: &witness.canonical_base,
            base_identity: witness.base,
            base: base_descriptor,
            chain: Vec::new(),
        };
        tree.push(
            CString::new(project.as_bytes()).map_err(|_| Error::Changed)?,
            witness.parent,
        )?;
        tree.push(
            CString::new(hash.as_bytes()).map_err(|_| Error::Changed)?,
            witness.tree,
        )?;
        require(
            rustix::fs::fstat(tree.descriptor())?.st_uid == rustix::process::geteuid().as_raw(),
        )?;
        tree.unchanged()?;
        // The shell around this said why already. This is for a later mount.
        if mounted_in(claimed)?.is_some() {
            return Err(Error::Unavailable);
        }
        if !apply {
            return Ok("ready");
        }
        let mut digest = Sha256::new();
        digest.update(b"rch-staging-metadata-v1\0");
        let mut remaining = MAX_ENTRIES;
        let newest = observe(tree.descriptor(), b"", &mut digest, &mut remaining, 0)?;
        let observed_digest: String = digest
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        require(observed_digest == witness.metadata_digest)?;
        tree.unchanged()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Unavailable)?
            .as_nanos();
        let age = i128::try_from(now)
            .ok()
            .and_then(|now| now.checked_sub(newest))
            .and_then(|age| u128::try_from(age).ok());
        if age.is_none_or(|age| age < minimum) {
            return Ok("recent");
        }
        let mut remaining = MAX_ENTRIES;
        tree.remove_contents(&mut remaining, 0)?;
        tree.unchanged()?;
        let removed = tree.chain.pop().ok_or(Error::Unavailable)?;
        rustix::fs::unlinkat(tree.descriptor(), &*removed.name, AtFlags::REMOVEDIR)?;
        rustix::fs::fsync(tree.descriptor())?;
        Ok("removed")
    }

    fn force_resync_base(path: &Path) -> Result<(&Path, CString)> {
        require(absolute_clean(path))?;
        let base = path.parent().ok_or(Error::Changed)?;
        let text = base.to_str().ok_or(Error::Changed)?;
        let normalized = rch_common::types::validate_worker_remote_base(text, None)
            .map_err(|_| Error::Changed)?;
        require(normalized == text && base.canonicalize()?.as_path() == base)?;
        require(std::env::current_dir()?.as_path() == base)?;
        let name = path.file_name().ok_or(Error::Changed)?;
        require(!name.as_bytes().iter().any(u8::is_ascii_control))?;
        let name = CString::new(name.as_bytes()).map_err(|_| Error::Changed)?;
        Ok((base, name))
    }

    fn inspect_force_resync(path: &Path) -> Result<ForceResyncWitness> {
        let (base, name) = force_resync_base(path)?;
        let descriptor = rustix::fs::open(".", DIRECTORY_FLAGS, Mode::empty())?;
        let base_identity = Identity::of(&rustix::fs::fstat(&descriptor)?);
        require(Identity::of(&rustix::fs::stat(base)?) == base_identity)?;
        let target = named(&descriptor, &name)?;
        require(directory(&target))?;
        let target_identity = Identity::of(&target);
        let opened = open_directory(&descriptor, &name, target_identity)?;
        require(rustix::fs::fstat(&opened)?.st_uid == rustix::process::geteuid().as_raw())?;
        Ok(ForceResyncWitness {
            canonical_base: base.to_path_buf(),
            base: base_identity,
            tree: target_identity,
        })
    }

    /// Bind the trusted shell's inherited transaction to its exact active GC
    /// claim. This is not a second liveness scan or a fresh flock acquisition:
    /// source, retention and liveness admission belong to the supervising shell.
    /// Reopening FD8 inspects identity only and never unlocks the inherited
    /// descriptor; an inspect witness alone cannot authorize deletion.
    fn force_resync_custody(path: &Path, registry: &Path, claim: &Path) -> Result<()> {
        require(absolute_clean(registry) && claim.parent() == Some(registry))?;
        let name = claim
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(Error::Changed)?;
        let parts: Vec<_> = name.split('.').collect();
        let [token, digest, extension] = parts.as_slice() else {
            return Err(Error::Changed);
        };
        require(
            token.starts_with("fc-")
                && token.len() == 39
                && token[3..].bytes().all(|byte| {
                    (byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()) || byte == b'-'
                })
                && digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
                && *extension == "claim",
        )?;
        let directory = rustix::fs::open(registry, DIRECTORY_FLAGS, Mode::empty())?;
        let registry_info = rustix::fs::fstat(&directory)?;
        let uid = rustix::process::geteuid().as_raw();
        require(registry_info.st_uid == uid && registry_info.st_mode & 0o022 == 0)?;
        let lock = named(&directory, c"metadata.lock")?;
        require(
            FileType::from_raw_mode(lock.st_mode) == FileType::RegularFile && lock.st_uid == uid,
        )?;
        // The producer opens FD8 write-only, including on Darwin. Do not
        // replace a missing inherited descriptor by opening the named lock.
        let inherited = rustix::fs::open(
            "/dev/fd/8",
            OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )?;
        require(Identity::of(&rustix::fs::fstat(&inherited)?) == Identity::of(&lock))?;
        let name = CString::new(name).map_err(|_| Error::Changed)?;
        let descriptor = rustix::fs::openat(
            &directory,
            &*name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )?;
        let before = rustix::fs::fstat(&descriptor)?;
        require(
            FileType::from_raw_mode(before.st_mode) == FileType::RegularFile
                && before.st_uid == uid
                && before.st_nlink == 1
                && before.st_mode & 0o022 == 0,
        )?;
        let mut file = std::fs::File::from(descriptor);
        let mut bytes = Vec::new();
        (&mut file)
            .take(u64::try_from(MAX_WITNESS_BYTES + 1).map_err(|_| Error::Unavailable)?)
            .read_to_end(&mut bytes)?;
        let expected = format!("{}\n", path.to_str().ok_or(Error::Changed)?);
        require(bytes == expected.as_bytes())?;
        let actual: String = Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        require(actual == *digest)?;
        require(fields(&rustix::fs::fstat(&file)?) == fields(&before))?;
        require(fields(&named(&directory, &name)?) == fields(&before))?;
        require(Identity::of(&named(&directory, c"metadata.lock")?) == Identity::of(&lock))?;
        Ok(())
    }

    fn apply_force_resync(
        path: &Path,
        witness: &ForceResyncWitness,
        registry: &Path,
        claim: &Path,
    ) -> Result<()> {
        let (base, name) = force_resync_base(path)?;
        require(base == witness.canonical_base.as_path())?;
        force_resync_custody(path, registry, claim)?;
        let descriptor = rustix::fs::open(".", DIRECTORY_FLAGS, Mode::empty())?;
        require(Identity::of(&rustix::fs::fstat(&descriptor)?) == witness.base)?;
        let mut tree = Tree {
            base_path: base,
            canonical_base: &witness.canonical_base,
            base_identity: witness.base,
            base: descriptor,
            chain: Vec::new(),
        };
        tree.push(name, witness.tree)?;
        require(
            rustix::fs::fstat(tree.descriptor())?.st_uid == rustix::process::geteuid().as_raw(),
        )?;
        tree.unchanged()?;
        if mounted_in(path)?.is_some() {
            return Err(Error::Unavailable);
        }
        // Inventory limits and metadata stability are checked before mutation.
        // Explicit force-resync has no age policy.
        let mut digest = Sha256::new();
        let mut remaining = MAX_ENTRIES;
        observe(tree.descriptor(), b"", &mut digest, &mut remaining, 0)?;
        tree.unchanged()?;
        let mut remaining = MAX_ENTRIES;
        tree.remove_contents(&mut remaining, 0)?;
        tree.unchanged()?;
        let removed = tree.chain.pop().ok_or(Error::Unavailable)?;
        rustix::fs::unlinkat(tree.descriptor(), &*removed.name, AtFlags::REMOVEDIR)?;
        rustix::fs::fsync(tree.descriptor())?;
        Ok(())
    }

    pub(super) fn force_resync(arguments: &[OsString]) -> std::result::Result<String, ()> {
        match arguments {
            [operation] if operation == "probe" => Ok("rch-wkr force-resync v1".into()),
            [operation, path] if operation == "inspect" => {
                let witness = inspect_force_resync(Path::new(path)).map_err(|_| ())?;
                serde_json::to_string(&witness).map_err(|_| ())
            }
            [operation, path, encoded, registry, claim] if operation == "apply" => {
                let bytes = encoded.as_os_str().as_bytes();
                if bytes.len() > MAX_WITNESS_BYTES {
                    return Err(());
                }
                let witness: ForceResyncWitness = serde_json::from_slice(bytes).map_err(|_| ())?;
                apply_force_resync(
                    Path::new(path),
                    &witness,
                    Path::new(registry),
                    Path::new(claim),
                )
                .map_err(|_| ())?;
                Ok("removed".into())
            }
            _ => Err(()),
        }
    }

    pub(super) fn run(arguments: &[OsString]) -> std::result::Result<&'static str, ()> {
        let [
            protocol,
            version,
            path,
            base,
            mode,
            encoded,
            minimum,
            claimed,
        ] = arguments
        else {
            return Err(());
        };
        if protocol != "--protocol" || version != "v1" {
            return Err(());
        }
        let apply = match mode.to_str() {
            Some("preview") => false,
            Some("apply") => true,
            _ => return Err(()),
        };
        let encoded = encoded.as_os_str().as_bytes();
        if encoded.len() > MAX_WITNESS_BYTES {
            return Err(());
        }
        let witness: Witness = serde_json::from_slice(encoded).map_err(|_| ())?;
        let minimum = minimum.to_str().ok_or(())?;
        if minimum.is_empty() || !minimum.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(());
        }
        let minimum = minimum.parse::<u128>().map_err(|_| ())?;
        if !absolute_clean(&witness.canonical_base)
            || witness.metadata_digest.len() != 64
            || !witness
                .metadata_digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(());
        }
        Ok(
            match collect(
                Path::new(path),
                Path::new(base),
                apply,
                &witness,
                minimum,
                Path::new(claimed),
            ) {
                Ok(verdict) => verdict,
                Err(Error::Changed) => "changed",
                Err(Error::Unavailable) => "unavailable",
            },
        )
    }
}
