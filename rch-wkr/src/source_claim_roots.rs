//! Discover exact source roots recorded by the worker's ownership protocol.
//!
//! A successful inventory is only a set of scan hints. It grants no collection
//! authority: the existing target-name, source-claim, idle, process and handle
//! checks still decide whether any individual target can be collected. In
//! particular, never infer a parent directory or replace a recorded alias with
//! its current physical destination here.

use anyhow::{Result, bail};
use std::io::Write;

#[cfg(unix)]
const PROBE_REPLY: &str = "rch-wkr source-claim-roots v1";

/// Run without a logging sink or async runtime; inventory itself is read-only.
pub fn main(arguments: &[String]) -> i32 {
    match run(arguments, std::io::stdout().lock()) {
        Ok(()) => 0,
        Err(error) => {
            let _ = writeln!(
                std::io::stderr().lock(),
                "RCH_SOURCE_CLAIM_ROOTS_UNAVAILABLE {error:#}"
            );
            1
        }
    }
}

fn run(arguments: &[String], output: impl Write) -> Result<()> {
    #[cfg(not(unix))]
    {
        let _ = (arguments, output);
        bail!("source-claim root inventory requires a Unix worker");
    }
    #[cfg(unix)]
    {
        let mut output = output;
        let registries = match arguments {
            [operation] if operation == "probe" => {
                writeln!(output, "{PROBE_REPLY}")?;
                return Ok(());
            }
            [operation] if matches!(operation.as_str(), "inventory" | "job-results") => vec![
                rch_common::stale_target_reap::SOURCE_CLAIM_REGISTRY,
                "/tmp/rch-source-authority-locks/claims-v1",
            ],
            [operation, registry] if operation == "inventory" => vec![registry.as_str()],
            _ => bail!("expected probe, job-results or inventory [registry]"),
        };
        // Do not emit any partial roots when a later record or directory fails.
        let bytes = if arguments[0] == "job-results" {
            #[cfg(target_os = "linux")]
            {
                serde_json::to_vec(&unix::retained_jobs(&registries)?)?
            }
            #[cfg(not(target_os = "linux"))]
            bail!("job results require a Linux worker")
        } else {
            serde_json::to_vec(&unix::inventory(&registries)?)?
        };
        anyhow::ensure!(
            bytes.len() < rch_common::gc_roots::SOURCE_CLAIM_ROOTS_MAX_BYTES,
            "source-claim root inventory exceeds its output byte bound"
        );
        output.write_all(&bytes)?;
        output.write_all(b"\n")?;
        Ok(())
    }
}

#[cfg(unix)]
mod unix {
    use super::*;
    use anyhow::{Context as _, ensure};
    use rch_common::gc_roots::{
        SOURCE_CLAIM_ROOTS_EXPANDED_VERSION, SOURCE_CLAIM_ROOTS_MAX_BYTES,
        SOURCE_CLAIM_ROOTS_MAX_ROOTS, SOURCE_CLAIM_ROOTS_SCHEMA_VERSION, SourceClaimRootsInventory,
        is_safe_source_claim_root,
    };
    use rustix::fd::{AsFd as _, OwnedFd};
    use rustix::fs::{AtFlags, Dir, FileType, FlockOperation, Mode, OFlags, Stat};
    use rustix::io::Errno;
    use sha2::{Digest as _, Sha256};
    use std::collections::BTreeSet;
    use std::ffi::CStr;
    use std::fs::File;
    use std::io::Read as _;
    use std::path::Path;
    use std::time::{Duration, Instant};

    const MAX_ENTRIES: usize = 65_536;
    const MAX_ROOT_PROBES: usize = 65_536;
    const MAX_RECORD_BYTES: u64 = 32 * 1024 * 1024;
    const MAX_TOTAL_RECORD_BYTES: u64 = 64 * 1024 * 1024;
    const FILE_FLAGS: OFlags = OFlags::RDONLY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::NONBLOCK)
        .union(OFlags::NOCTTY)
        .union(OFlags::CLOEXEC);
    const DIRECTORY_FLAGS: OFlags = FILE_FLAGS.union(OFlags::DIRECTORY);

    /// How long a complete scan may be repeated while builds keep the registry busy.
    const SETTLE_BUDGET: Duration = Duration::from_secs(10);
    const SETTLE_PAUSE: Duration = Duration::from_millis(250);

    /// Another build changed the claims during the scan or held the lock.
    /// Nothing is wrong with the records, so a later complete scan can succeed.
    #[derive(Debug)]
    struct RegistryBusy(&'static str);

    impl std::fmt::Display for RegistryBusy {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "source-claim inventory {}", self.0)
        }
    }

    impl std::error::Error for RegistryBusy {}

    /// Repeat a complete scan while the registry is only busy. A sweep without
    /// this inventory leaves every recorded project alone for a whole cycle,
    /// and on a worker with 29,000 entries half of the single scans were
    /// refused (bd-lvebw). Any other error is final, and no scan reuses what an
    /// earlier one read.
    fn settled<T>(budget: Duration, mut scan: impl FnMut() -> Result<T>) -> Result<T> {
        let started = Instant::now();
        loop {
            match scan() {
                Err(error)
                    if error.downcast_ref::<RegistryBusy>().is_some()
                        && started.elapsed() < budget =>
                {
                    std::thread::sleep(SETTLE_PAUSE);
                }
                result => return result,
            }
        }
    }

    struct Budget {
        entries: usize,
        record_bytes: u64,
        root_bytes: usize,
        root_probes: usize,
        seen_roots: BTreeSet<String>,
        // Only the read-only job census needs active claim overlap checks.
        job_holds: Option<BTreeSet<String>>,
    }

    impl Default for Budget {
        fn default() -> Self {
            Self {
                entries: MAX_ENTRIES,
                record_bytes: MAX_TOTAL_RECORD_BYTES,
                root_bytes: 0,
                root_probes: MAX_ROOT_PROBES,
                seen_roots: BTreeSet::new(),
                job_holds: None,
            }
        }
    }

    fn same_inode(left: &Stat, right: &Stat) -> bool {
        left.st_dev == right.st_dev && left.st_ino == right.st_ino
    }

    fn same_record(left: &Stat, right: &Stat) -> bool {
        same_inode(left, right)
            && left.st_mode == right.st_mode
            && left.st_uid == right.st_uid
            && left.st_gid == right.st_gid
            && left.st_nlink == right.st_nlink
            && left.st_size == right.st_size
            && left.st_mtime == right.st_mtime
            && left.st_mtime_nsec == right.st_mtime_nsec
            && left.st_ctime == right.st_ctime
            && left.st_ctime_nsec == right.st_ctime_nsec
    }

    fn private(info: &Stat, directory: bool) -> Result<()> {
        let expected = if directory {
            FileType::Directory
        } else {
            FileType::RegularFile
        };
        ensure!(
            FileType::from_raw_mode(info.st_mode) == expected
                && info.st_uid == rustix::process::geteuid().as_raw()
                && info.st_mode & 0o022 == 0,
            "unsafe source-claim inventory ownership, permissions or type"
        );
        Ok(())
    }

    fn optional_directory(parent: &OwnedFd, name: &str) -> Result<Option<OwnedFd>> {
        match rustix::fs::openat(parent, name, DIRECTORY_FLAGS, Mode::empty()) {
            Ok(descriptor) => {
                private(&rustix::fs::fstat(&descriptor)?, true)?;
                Ok(Some(descriptor))
            }
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(error).context("open source-claim inventory directory"),
        }
    }

    fn verify_directory(parent: &OwnedFd, name: &str, directory: &OwnedFd) -> Result<()> {
        let opened = rustix::fs::fstat(directory)?;
        let named = rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
        private(&opened, true)?;
        ensure!(
            same_inode(&opened, &named),
            "source-claim inventory directory changed"
        );
        Ok(())
    }

    fn claim_digest(name: &str) -> Result<&str> {
        let name = name
            .strip_suffix(".claim")
            .context("invalid source-claim name")?;
        let (token, digest) = name.split_once('.').context("invalid source-claim name")?;
        ensure!(
            !token.is_empty()
                && token.len() <= 128
                && token.bytes().all(|byte| byte.is_ascii_digit()
                    || (b'a'..=b'f').contains(&byte)
                    || byte == b'-')
                && digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "invalid source-claim name"
        );
        Ok(digest)
    }

    fn add_roots(
        bytes: &[u8],
        released: bool,
        roots: &mut BTreeSet<String>,
        budget: &mut Budget,
    ) -> Result<()> {
        let text = std::str::from_utf8(bytes).context("source-claim roots are not UTF-8")?;
        ensure!(
            !text.is_empty() && text.ends_with('\n'),
            "incomplete source-claim roots"
        );
        for root in text[..text.len() - 1].split('\n') {
            ensure!(
                is_safe_source_claim_root(root),
                "unsafe source-claim inventory root: {root:?}"
            );
            if let Some(holds) = &mut budget.job_holds {
                if !released {
                    // Treat cancelled records conservatively too. Their
                    // publication alone cannot establish a clean retirement.
                    holds.insert(root.to_owned());
                    ensure!(holds.len() <= MAX_ROOT_PROBES, "too many job census holds");
                    continue;
                }
                // Filter before probing. Ordinary historical source roots can
                // exceed the output cap even on workers with very few jobs.
                if !rch_common::job_results::is_retention_basename(
                    root.rsplit('/').next().unwrap_or(""),
                ) {
                    continue;
                }
            }
            // Historical receipts repeatedly name the same roots. Remember
            // missing paths too, so neither repetition nor retired roots can
            // cause unbounded filesystem probes under the registry lock.
            // The aggregate record-byte limit also bounds retained key bytes.
            if budget.seen_roots.contains(root) {
                continue;
            }
            budget.root_probes = budget
                .root_probes
                .checked_sub(1)
                .context("source-claim inventory exceeds its root probe bound")?;
            budget.seen_roots.insert(root.to_owned());
            // Preserve the authenticated lexical spelling, including legitimate
            // /dp and Darwin /tmp aliases. The ordinary scan resolves it and
            // rechecks current ownership before considering individual targets.
            let metadata = if budget.job_holds.is_some() {
                std::fs::symlink_metadata(root)
            } else {
                std::fs::metadata(root)
            };
            match metadata {
                Ok(metadata) => ensure!(
                    metadata.is_dir() || budget.job_holds.is_some(),
                    "source-claim root is not a directory: {root}"
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(error).with_context(|| format!("inspect source-claim root {root}"));
                }
            }
            if roots.insert(root.to_owned()) {
                let limit = if budget.job_holds.is_some() {
                    SOURCE_CLAIM_ROOTS_MAX_ROOTS
                } else {
                    rch_common::stale_target_reap::MAX_DISCOVERY_ROOTS
                };
                budget.root_bytes = budget
                    .root_bytes
                    .checked_add(root.len() + 3)
                    .context("source-claim inventory size overflow")?;
                ensure!(
                    roots.len() <= limit && budget.root_bytes < SOURCE_CLAIM_ROOTS_MAX_BYTES,
                    "source-claim root inventory exceeds its root or byte bound"
                );
            }
        }
        Ok(())
    }

    fn read_claim(
        directory: &OwnedFd,
        path: &Path,
        name: &CStr,
        roots: &mut BTreeSet<String>,
        budget: &mut Budget,
        after_read: &mut impl FnMut(&Path),
    ) -> Result<()> {
        let digest = claim_digest(name.to_str().context("non-UTF-8 source-claim name")?)?;
        let descriptor = rustix::fs::openat(directory, name, FILE_FLAGS, Mode::empty())
            .context("open source-claim inventory record")?;
        let mut file = File::from(descriptor);
        let before = rustix::fs::fstat(&file)?;
        private(&before, false)?;
        let length = u64::try_from(before.st_size).context("invalid source-claim record size")?;
        ensure!(
            length > 0 && length <= MAX_RECORD_BYTES,
            "source-claim record exceeds its byte bound"
        );
        budget.record_bytes = budget
            .record_bytes
            .checked_sub(length)
            .context("source-claim inventory exceeds its total record byte bound")?;
        let mut bytes = Vec::new();
        (&mut file).take(length + 1).read_to_end(&mut bytes)?;
        after_read(path);
        let after = rustix::fs::fstat(&file)?;
        let named = rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)?;
        ensure!(
            bytes.len() as u64 == length
                && same_record(&before, &after)
                && same_record(&named, &after),
            "source-claim inventory record changed"
        );
        let actual = Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        ensure!(
            actual == digest,
            "source-claim inventory record digest mismatch"
        );
        let released = path
            .parent()
            .is_some_and(|parent| parent.ends_with("released"));
        add_roots(&bytes, released, roots, budget)
    }

    /// Whether a registry entry says who uses a source. Most entries do not:
    /// builds keep their own lock files there and add one every second or two
    /// on a busy worker, without the metadata lock (bd-lvebw). A claim that is
    /// still being written matters only to the job census.
    fn names_a_claim(name: &CStr, census: bool) -> bool {
        let name = name.to_bytes();
        name.ends_with(b".claim") || (census && name.ends_with(b".pending"))
    }

    fn scan_directory(
        directory: &OwnedFd,
        path: &Path,
        roots: &mut BTreeSet<String>,
        budget: &mut Budget,
        after_read: &mut impl FnMut(&Path),
    ) -> Result<()> {
        let before = rustix::fs::fstat(directory)?;
        let census = budget.job_holds.is_some();
        let mut claims = BTreeSet::new();
        for entry in Dir::read_from(directory)? {
            let entry = entry?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            if names_a_claim(name, census) {
                claims.insert((name.to_owned(), entry.ino()));
            }
            budget.entries = budget
                .entries
                .checked_sub(1)
                .context("source-claim inventory exceeds its directory-entry bound")?;
            // A .cancelling fence can remain permanently (including after
            // quarantine). It cannot grant activity. Any still-live owner
            // retains its separate .claim, which we authenticate below.
            if budget.job_holds.is_some() && name.to_bytes().ends_with(b".pending") {
                bail!("job census refused during an unsettled claim");
            }
            if name.to_bytes().ends_with(b".claim") {
                let filename = name.to_str().context("non-UTF-8 source-claim name")?;
                read_claim(
                    directory,
                    &path.join(filename),
                    name,
                    roots,
                    budget,
                    after_read,
                )?;
            }
        }
        if same_record(&before, &rustix::fs::fstat(directory)?) {
            return Ok(());
        }
        // Something came or went during the scan. The result still stands if
        // the folder holds the same claims now.
        let mut now = BTreeSet::new();
        for entry in Dir::read_from(directory)? {
            let entry = entry?;
            if names_a_claim(entry.file_name(), census) {
                now.insert((entry.file_name().to_owned(), entry.ino()));
            }
        }
        if now != claims {
            return Err(RegistryBusy("directory changed during enumeration").into());
        }
        Ok(())
    }

    fn scan_registry(
        path: &str,
        roots: &mut BTreeSet<String>,
        budget: &mut Budget,
        after_read: &mut impl FnMut(&Path),
    ) -> Result<()> {
        ensure!(
            Path::new(path).is_absolute(),
            "source-claim registry must be absolute"
        );
        let (parent_path, name) = path
            .rsplit_once('/')
            .context("invalid source-claim registry")?;
        ensure!(
            !parent_path.is_empty() && !name.is_empty(),
            "invalid source-claim registry"
        );
        // Match the existing cancellation-record contract: earlier OS aliases
        // are permitted, but the immediate parent and registry are no-follow.
        let parent = match rustix::fs::open(parent_path, DIRECTORY_FLAGS, Mode::empty()) {
            Ok(parent) => parent,
            Err(Errno::NOENT) => return Ok(()),
            Err(error) => return Err(error).context("open source-claim inventory parent"),
        };
        private(&rustix::fs::fstat(&parent)?, true)?;
        let Some(registry) = optional_directory(&parent, name)? else {
            return Ok(());
        };
        let lock = match rustix::fs::openat(&registry, "metadata.lock", FILE_FLAGS, Mode::empty()) {
            Ok(lock) => {
                let info = rustix::fs::fstat(&lock)?;
                private(&info, false)?;
                ensure!(info.st_nlink == 1, "source-claim metadata lock has aliases");
                match rustix::fs::flock(&lock, FlockOperation::NonBlockingLockShared) {
                    Ok(()) => Some((lock, info)),
                    Err(Errno::WOULDBLOCK) => {
                        return Err(RegistryBusy("metadata lock is busy").into());
                    }
                    Err(error) => {
                        return Err(error).context("lock source-claim inventory metadata");
                    }
                }
            }
            // The system empties /tmp of files that nobody touched for days and
            // leaves the folders. One old registry there without its lock hid
            // every recorded project of the worker (bd-lvebw).
            Err(Errno::NOENT) => None,
            Err(error) => return Err(error).context("open source-claim inventory metadata lock"),
        };
        verify_directory(&parent, name, &registry)?;
        scan_directory(&registry, Path::new(path), roots, budget, after_read)?;
        for child in ["released", "cancelled"] {
            if let Some(directory) = optional_directory(&registry, child)? {
                scan_directory(
                    &directory,
                    &Path::new(path).join(child),
                    roots,
                    budget,
                    after_read,
                )?;
                verify_directory(&registry, child, &directory)?;
            }
        }
        verify_directory(&parent, name, &registry)?;
        let named_parent = rustix::fs::statat(
            rustix::fs::CWD.as_fd(),
            parent_path,
            AtFlags::SYMLINK_NOFOLLOW,
        )?;
        ensure!(
            same_inode(&named_parent, &rustix::fs::fstat(&parent)?),
            "source-claim inventory parent changed"
        );
        let named_lock = rustix::fs::statat(&registry, "metadata.lock", AtFlags::SYMLINK_NOFOLLOW);
        let Some((_held, lock_before)) = lock else {
            // A build creates the lock before it writes a claim. While there is
            // still none, nothing was written during the scan.
            return match named_lock {
                Err(Errno::NOENT) => Ok(()),
                Ok(_) => Err(RegistryBusy("metadata lock is new").into()),
                Err(error) => Err(error).context("inspect source-claim inventory metadata lock"),
            };
        };
        let named_lock = named_lock?;
        // A build opens the lock for writing before it waits for it, and that
        // moves the file's times. Only another file under this name would mean
        // that our lock keeps nobody out.
        private(&named_lock, false)?;
        ensure!(
            same_inode(&lock_before, &named_lock) && named_lock.st_nlink == 1,
            "source-claim inventory metadata lock changed"
        );
        Ok(())
    }

    pub(super) fn inventory(registries: &[&str]) -> Result<SourceClaimRootsInventory> {
        settled(SETTLE_BUDGET, || {
            inventory_with(registries, Budget::default(), |_| {})
        })
    }

    // A grant can refer to an alias, or to an output that has not been
    // created yet. Resolve its longest existing prefix after releasing the
    // registry lock. A dangling symlink or an unreadable path is ambiguous.
    #[cfg(target_os = "linux")]
    fn resolve_hold(path: &Path) -> Result<std::path::PathBuf> {
        for prefix in path.ancestors() {
            match std::fs::symlink_metadata(prefix) {
                Ok(_) => {
                    let mut resolved = prefix.canonicalize()?;
                    if prefix != path {
                        resolved.push(path.strip_prefix(prefix)?);
                    }
                    return Ok(resolved);
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        bail!("unresolvable job claim")
    }

    #[cfg(target_os = "linux")]
    pub(super) fn retained_jobs(
        registries: &[&str],
    ) -> Result<rch_common::job_results::RetainedJobInventory> {
        use rch_common::job_results::{
            RetainedJobInventory, RetainedJobTree, RetainedJobVerdict, SCHEMA_VERSION,
        };

        let (roots, budget) = settled(SETTLE_BUDGET, || {
            let mut budget = Budget {
                job_holds: Some(BTreeSet::new()),
                ..Budget::default()
            };
            let mut roots = BTreeSet::new();
            for registry in registries {
                scan_registry(registry, &mut roots, &mut budget, &mut |_| {})?;
            }
            Ok((roots, budget))
        })?;
        // Never hold the registry lock while inspecting output or receipts.
        let mut holds = BTreeSet::new();
        if !roots.is_empty() {
            for root in budget.job_holds.context("missing job census holds")? {
                holds.insert(resolve_hold(Path::new(&root))?);
                holds.insert(std::path::PathBuf::from(root));
            }
        }
        let mut trees = Vec::new();
        for path in roots {
            let candidate = Path::new(&path);
            let verdict = if candidate.ancestors().any(|parent| holds.contains(parent))
                || holds
                    .range(candidate.to_owned()..)
                    .next()
                    .is_some_and(|root| root.starts_with(candidate))
            {
                RetainedJobVerdict::KeepClaimed
            } else {
                crate::job_results::inspect_retained(&path)
                    .unwrap_or(RetainedJobVerdict::KeepUnconfirmed)
            };
            trees.push(RetainedJobTree { path, verdict });
        }
        Ok(RetainedJobInventory {
            schema_version: SCHEMA_VERSION,
            trees,
        })
    }

    fn inventory_with(
        registries: &[&str],
        mut budget: Budget,
        mut after_read: impl FnMut(&Path),
    ) -> Result<SourceClaimRootsInventory> {
        let mut roots = BTreeSet::new();
        for registry in registries {
            scan_registry(registry, &mut roots, &mut budget, &mut after_read)
                .with_context(|| format!("inventory registry {registry}"))?;
        }
        Ok(SourceClaimRootsInventory {
            schema_version: if roots.len() > SOURCE_CLAIM_ROOTS_MAX_ROOTS {
                SOURCE_CLAIM_ROOTS_EXPANDED_VERSION
            } else {
                SOURCE_CLAIM_ROOTS_SCHEMA_VERSION
            },
            roots: roots.into_iter().collect(),
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::fs;
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        use std::path::PathBuf;

        struct Fixture {
            _owner: tempfile::TempDir,
            registry: PathBuf,
            source: PathBuf,
        }

        impl Fixture {
            fn new() -> Self {
                let owner = tempfile::tempdir().unwrap();
                fs::set_permissions(owner.path(), fs::Permissions::from_mode(0o700)).unwrap();
                let registry = owner.path().join("claims-v1");
                fs::create_dir(&registry).unwrap();
                fs::set_permissions(&registry, fs::Permissions::from_mode(0o700)).unwrap();
                let lock = registry.join("metadata.lock");
                fs::write(&lock, []).unwrap();
                fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
                let source = owner.path().join("offroot-project");
                fs::create_dir(&source).unwrap();
                Self {
                    _owner: owner,
                    registry,
                    source,
                }
            }

            fn claim(&self, directory: &str, token: &str, roots: &[&Path]) -> PathBuf {
                let directory = self.registry.join(directory);
                fs::create_dir_all(&directory).unwrap();
                fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
                let content = format!(
                    "{}\n",
                    roots
                        .iter()
                        .map(|root| root.to_str().unwrap())
                        .collect::<Vec<_>>()
                        .join("\n")
                );
                let digest = Sha256::digest(content.as_bytes())
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>();
                let record = directory.join(format!("{token}.{digest}.claim"));
                fs::write(&record, content).unwrap();
                fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();
                record
            }

            fn inventory(&self) -> Result<SourceClaimRootsInventory> {
                inventory(&[self.registry.to_str().unwrap()])
            }

            /// One scan, without repeating it while the registry is busy.
            fn scan(&self, after_read: impl FnMut(&Path)) -> Result<SourceClaimRootsInventory> {
                inventory_with(
                    &[self.registry.to_str().unwrap()],
                    Budget::default(),
                    after_read,
                )
            }
        }

        #[test]
        fn a_busy_registry_is_scanned_again_and_a_damaged_record_is_not() {
            let fixture = Fixture::new();
            fixture.claim("", "ab01", &[&fixture.source]);
            // A claim arrives during the scan. The wait keeps it apart from the
            // first claim on a coarse file clock.
            let late = fixture.source.join("late");
            fs::create_dir(&late).unwrap();
            let interrupt = |scan: usize| {
                std::thread::sleep(Duration::from_millis(20));
                fixture.claim("", &format!("c{scan}"), &[&late]);
            };

            let mut scans = 0;
            let settled_inventory = settled(Duration::from_secs(60), || {
                scans += 1;
                let scan = scans;
                fixture.scan(|_| {
                    if scan < 3 {
                        interrupt(scan);
                    }
                })
            })
            .unwrap();
            assert_eq!(scans, 3);
            assert_eq!(
                settled_inventory.roots,
                [fixture.source.to_str().unwrap(), late.to_str().unwrap()]
            );

            // The wait is bounded, and then nothing is returned.
            let error = settled(Duration::ZERO, || fixture.scan(|_| interrupt(9))).unwrap_err();
            assert!(format!("{error:#}").contains("changed during enumeration"));

            // Damage is not contention: the first refusal is final.
            let mut scans = 0;
            let error = settled(Duration::from_secs(60), || {
                scans += 1;
                fixture.scan(|record| fs::write(record, "/changed/record\n").unwrap())
            })
            .unwrap_err();
            assert!(format!("{error:#}").contains("record changed"), "{error:#}");
            assert_eq!(scans, 1);
        }

        #[test]
        fn lock_files_of_starting_builds_do_not_spoil_a_scan() {
            let fixture = Fixture::new();
            fixture.claim("", "ab01", &[&fixture.source]);
            fixture.claim("released", "ab02", &[&fixture.source]);
            let lock = fixture.registry.join("metadata.lock");
            let times = || {
                [&fixture.registry, &fixture.registry.join("released"), &lock]
                    .map(|path| fs::metadata(path).unwrap().modified().unwrap())
            };

            // What a starting build does while the scan holds the lock: it adds
            // its own lock file and opens the metadata lock for writing.
            let before = times();
            let inventory = fixture
                .scan(|record| {
                    std::thread::sleep(Duration::from_millis(20));
                    fs::write(record.with_file_name("0f.activity.lock"), []).unwrap();
                    fs::write(&lock, []).unwrap();
                })
                .unwrap();
            assert_eq!(inventory.roots, [fixture.source.to_str().unwrap()]);
            let after = times();
            assert!((0..3).all(|index| before[index] != after[index]));

            // The job census also has to notice a claim that is being written.
            let mut budget = Budget {
                job_holds: Some(BTreeSet::new()),
                ..Budget::default()
            };
            let error = scan_registry(
                fixture.registry.to_str().unwrap(),
                &mut BTreeSet::new(),
                &mut budget,
                &mut |_| {
                    std::thread::sleep(Duration::from_millis(20));
                    fs::write(fixture.registry.join("0e.pending"), []).unwrap();
                },
            )
            .unwrap_err();
            assert!(format!("{error:#}").contains("changed during enumeration"));

            // Another file in place of the metadata lock is not contention.
            let mut scans = 0;
            let error = settled(Duration::from_secs(60), || {
                scans += 1;
                fixture.scan(|_| {
                    fs::rename(&lock, lock.with_extension("old")).unwrap();
                    fs::write(&lock, []).unwrap();
                    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
                })
            })
            .unwrap_err();
            assert!(format!("{error:#}").contains("metadata lock changed"));
            assert_eq!(scans, 1);
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn retained_job_results_require_released_records_and_respect_live_overlap() {
            use rch_common::job_results::{RetainedJobInventory, RetainedJobVerdict};

            let fixture = Fixture::new();
            let sibling = fixture
                .registry
                .parent()
                .unwrap()
                .join("repo.rch-job-results-0123456789abcdef0123456789abcdef");
            fs::create_dir(&sibling).unwrap();
            let scan = || retained_jobs(&[fixture.registry.to_str().unwrap()]);
            fixture.claim("released", "a", &[&fixture.source]);
            assert!(scan().unwrap().trees.is_empty());
            let record = fixture.claim("released", "b", &[&sibling, &fixture.source]);
            let fence = fixture
                .registry
                .join(record.file_name().unwrap())
                .with_extension("cancelling");
            fs::copy(record, fence).unwrap();
            let report = scan().unwrap();
            let bytes = serde_json::to_vec(&report).unwrap();
            let decoded = RetainedJobInventory::parse(&bytes).unwrap();
            assert_eq!(decoded.trees.len(), 1);
            assert_eq!(decoded.trees[0].path, sibling.to_str().unwrap());
            assert_eq!(
                decoded.trees[0].verdict,
                RetainedJobVerdict::KeepUnconfirmed
            );
            let alias = fixture.source.join("alias");
            symlink(&sibling, &alias).unwrap();
            fixture.claim("", "c", &[&alias.join("old")]);
            assert_eq!(
                scan().unwrap().trees[0].verdict,
                RetainedJobVerdict::KeepClaimed
            );
            fs::write(fixture.registry.join("d.pending"), b"unfinished").unwrap();
            assert!(scan().is_err());
        }

        #[test]
        fn published_records_discover_exact_roots_and_preserve_alias_spellings() {
            let fixture = Fixture::new();
            let alias = fixture.source.with_file_name("alias-project");
            symlink(&fixture.source, &alias).unwrap();
            let missing = fixture.source.with_file_name("retired-project");
            fixture.claim("", "ab01", &[&fixture.source]);
            fixture.claim("released", "ab02", &[&alias, &fixture.source, &missing]);
            fixture.claim("cancelled", "ab03", &[&fixture.source]);
            let pending = fixture.registry.join("unfinished.pending");
            fs::write(pending, "not a published claim").unwrap();
            let result = fixture.inventory().unwrap();
            assert_eq!(result.schema_version, SOURCE_CLAIM_ROOTS_SCHEMA_VERSION);
            let mut expected = vec![
                alias.to_str().unwrap().to_owned(),
                fixture.source.to_str().unwrap().to_owned(),
            ];
            expected.sort();
            assert_eq!(result.roots, expected);
            assert!(
                !result
                    .roots
                    .contains(&fixture.source.parent().unwrap().display().to_string())
            );
        }

        #[test]
        fn expanded_inventory_preserves_v1_then_round_trips_all_existing_roots() {
            use rch_common::gc_roots::parse_source_claim_roots_inventory;
            use rch_common::stale_target_reap::MAX_DISCOVERY_ROOTS;

            let fixture = Fixture::new();
            // Exercise the count bound independently of long worker TMPDIRs
            // that would hit the 256 KiB serialized byte ceiling first.
            let directory = tempfile::tempdir_in("/tmp").unwrap();
            let mut paths = Vec::new();
            for (token, count) in [
                ("a", SOURCE_CLAIM_ROOTS_MAX_ROOTS),
                ("b", SOURCE_CLAIM_ROOTS_MAX_ROOTS + 1),
                ("c", MAX_DISCOVERY_ROOTS),
                ("d", MAX_DISCOVERY_ROOTS + 1),
            ] {
                let start = paths.len();
                for index in start..count {
                    let path = directory.path().join(format!("project-{index:04}"));
                    fs::create_dir(&path).unwrap();
                    paths.push(path);
                }
                fixture.claim(
                    "released",
                    token,
                    &paths[start..]
                        .iter()
                        .map(PathBuf::as_path)
                        .collect::<Vec<_>>(),
                );
                if count > MAX_DISCOVERY_ROOTS {
                    assert!(fixture.inventory().is_err());
                    continue;
                }
                let result = fixture.inventory().unwrap();
                assert_eq!(
                    result.schema_version,
                    if count == SOURCE_CLAIM_ROOTS_MAX_ROOTS {
                        1
                    } else {
                        2
                    }
                );
                let bytes = serde_json::to_string(&result).unwrap();
                let decoded = parse_source_claim_roots_inventory(&bytes).unwrap();
                assert_eq!(
                    decoded.roots,
                    paths
                        .iter()
                        .map(|p| p.to_str().unwrap())
                        .collect::<Vec<_>>()
                );
            }
        }

        #[test]
        fn repeated_existing_and_retired_roots_share_a_bounded_probe_budget() {
            let fixture = Fixture::new();
            let missing = fixture.source.with_file_name("retired-project");
            fixture.claim("", "ab01", &[&fixture.source, &missing, &missing]);
            fixture.claim("released", "ab02", &[&missing, &fixture.source]);
            fixture.claim("cancelled", "ab03", &[&fixture.source, &missing]);
            let result = inventory_with(
                &[fixture.registry.to_str().unwrap()],
                Budget {
                    root_probes: 2,
                    ..Budget::default()
                },
                |_| {},
            )
            .unwrap();
            assert_eq!(result.roots, vec![fixture.source.display().to_string()]);

            // A new missing path must still consume the bound even though it
            // would not increase the successful output's root count.
            let another_missing = fixture.source.with_file_name("another-retired-project");
            fixture.claim("released", "ab04", &[&another_missing]);
            let error = inventory_with(
                &[fixture.registry.to_str().unwrap()],
                Budget {
                    root_probes: 2,
                    ..Budget::default()
                },
                |_| {},
            )
            .unwrap_err();
            assert!(format!("{error:#}").contains("root probe bound"));
        }

        #[test]
        fn corrupt_record_never_emits_a_partial_inventory() {
            let fixture = Fixture::new();
            fixture.claim("", "ab01", &[&fixture.source]);
            let invalid = fixture.claim("released", "ab02", &[&fixture.source]);
            fs::write(invalid, "/a/different/root\n").unwrap();
            let mut output = Vec::new();
            let error = run(
                &["inventory".into(), fixture.registry.display().to_string()],
                &mut output,
            )
            .unwrap_err();
            assert!(format!("{error:#}").contains("digest mismatch"));
            assert!(output.is_empty());
        }

        #[test]
        fn ownership_and_symlink_record_guards_remain_fail_closed() {
            let fixture = Fixture::new();
            let record = fixture.claim("released", "ab01", &[&fixture.source]);
            fs::set_permissions(&record, fs::Permissions::from_mode(0o666)).unwrap();
            assert!(fixture.inventory().is_err());
            fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();
            let retained = record.with_extension("retained");
            fs::rename(&record, &retained).unwrap();
            symlink(&retained, &record).unwrap();
            assert!(fixture.inventory().is_err());
        }

        #[test]
        fn directory_binding_and_busy_registry_do_not_produce_roots() {
            let fixture = Fixture::new();
            fixture.claim("released", "ab01", &[&fixture.source]);
            let lock = fs::File::open(fixture.registry.join("metadata.lock")).unwrap();
            rustix::fs::flock(&lock, FlockOperation::NonBlockingLockExclusive).unwrap();
            let busy = settled(Duration::ZERO, || fixture.scan(|_| {})).unwrap_err();
            assert!(format!("{busy:#}").contains("lock is busy"));
            // Unlock rather than close: a sibling test's fork can keep the lock
            // until its exec, and the next refusal must come from the symlink.
            rustix::fs::flock(&lock, FlockOperation::Unlock).unwrap();
            fixture.inventory().unwrap();
            let old = fixture.registry.join("released-old");
            fs::rename(fixture.registry.join("released"), &old).unwrap();
            symlink(&old, fixture.registry.join("released")).unwrap();
            assert!(fixture.inventory().is_err());
        }

        #[test]
        fn changed_record_and_resource_limits_refuse_the_complete_scan() {
            let fixture = Fixture::new();
            fixture.claim("", "ab01", &[&fixture.source]);
            for budget in [
                Budget {
                    entries: 0,
                    ..Budget::default()
                },
                Budget {
                    record_bytes: 1,
                    ..Budget::default()
                },
                Budget {
                    root_bytes: SOURCE_CLAIM_ROOTS_MAX_BYTES,
                    ..Budget::default()
                },
            ] {
                assert!(
                    inventory_with(&[fixture.registry.to_str().unwrap()], budget, |_| {}).is_err()
                );
            }
            let error = inventory_with(
                &[fixture.registry.to_str().unwrap()],
                Budget::default(),
                |path| {
                    fs::write(path, "/changed/record\n").unwrap();
                },
            )
            .unwrap_err();
            assert!(format!("{error:#}").contains("record changed"));
        }

        #[test]
        fn replaced_registry_cannot_turn_an_old_descriptor_into_new_root_authority() {
            let fixture = Fixture::new();
            fixture.claim("", "ab01", &[&fixture.source]);
            let retained = fixture.registry.with_file_name("retained-registry");
            let error = inventory_with(
                &[fixture.registry.to_str().unwrap()],
                Budget::default(),
                |_| {
                    fs::rename(&fixture.registry, &retained).unwrap();
                    fs::create_dir(&fixture.registry).unwrap();
                    fs::set_permissions(&fixture.registry, fs::Permissions::from_mode(0o700))
                        .unwrap();
                },
            )
            .unwrap_err();
            assert!(format!("{error:#}").contains("directory changed"));
            assert!(retained.join("metadata.lock").is_file());
            assert!(fixture.source.is_dir());
        }

        #[test]
        fn ambiguous_roots_are_not_normalized_into_scan_authority() {
            for path in [
                "/",
                "/tmp/../etc",
                "/tmp/./root",
                "/tmp//root",
                "/tmp/root/",
                "/tmp/tab\troot",
                "/tmp/line\nbreak",
                "relative",
            ] {
                assert!(!is_safe_source_claim_root(path), "{path}");
            }
            let fixture = Fixture::new();
            fixture.claim("released", "ab01", &[Path::new("/")]);
            assert!(
                format!("{:#}", fixture.inventory().unwrap_err())
                    .contains("unsafe source-claim inventory root")
            );
        }

        #[test]
        fn authenticated_literal_roots_retain_their_exact_spelling() {
            let fixture = Fixture::new();
            let components = [
                "Build Disk",
                "it's \"quoted\"",
                "$HOME $(id)",
                r"back\slash",
                "*?[root]",
                "trailing ",
            ];
            let paths: Vec<PathBuf> = components
                .iter()
                .map(|name| fixture.source.join(name))
                .collect();
            for path in &paths {
                fs::create_dir(path).unwrap();
                assert!(is_safe_source_claim_root(path.to_str().unwrap()));
            }
            fixture.claim(
                "released",
                "ab01",
                &paths.iter().map(PathBuf::as_path).collect::<Vec<_>>(),
            );
            let roots = fixture.inventory().unwrap().roots;
            let mut expected: Vec<String> = paths
                .iter()
                .map(|path| path.to_str().unwrap().to_owned())
                .collect();
            expected.sort();
            assert_eq!(roots, expected);
            assert!(paths.iter().all(|path| path.is_dir()));
        }

        /// bd-lvebw: the system's cleaner for /tmp took the lock file of an old
        /// registry and left its folders. The worker then lost every recorded
        /// project, sweep after sweep.
        #[test]
        fn a_registry_without_its_lock_file_is_still_read() {
            let current = Fixture::new();
            current.claim("released", "ab01", &[&current.source]);
            let old = Fixture::new();
            let lock = old.registry.join("metadata.lock");
            fs::remove_file(&lock).unwrap();
            let both = || {
                let registries = [&current, &old].map(|fixture| fixture.registry.to_str().unwrap());
                inventory(&registries).unwrap().roots
            };
            assert_eq!(both(), [current.source.to_str().unwrap()]);
            assert!(!lock.exists(), "a reader creates nothing");

            // Its records count as before, and a damaged one is still refused.
            let record = old.claim("released", "ab02", &[&old.source]);
            let mut expected =
                [&current, &old].map(|fixture| fixture.source.to_str().unwrap().to_owned());
            expected.sort();
            assert_eq!(both(), expected);
            let content = fs::read(&record).unwrap();
            fs::write(&record, "/another/root\n").unwrap();
            let error = old.inventory().unwrap_err();
            assert!(format!("{error:#}").contains("digest mismatch"));
            fs::write(&record, content).unwrap();

            // A build that starts during the scan creates the lock first, and
            // what it writes then could be missing from this scan.
            let mut scans = 0;
            let roots = settled(Duration::from_secs(60), || {
                scans += 1;
                let first = scans == 1;
                old.scan(|_| {
                    if first {
                        fs::write(&lock, []).unwrap();
                        fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
                    }
                })
            })
            .unwrap()
            .roots;
            assert_eq!((scans, roots), (2, vec![old.source.display().to_string()]));

            // Something else under the lock's name is no missing lock.
            fs::rename(&lock, old.registry.join("elsewhere")).unwrap();
            symlink(old.registry.join("elsewhere"), &lock).unwrap();
            assert!(old.inventory().is_err());
        }

        #[test]
        fn missing_registry_is_an_empty_read_only_inventory() {
            let fixture = Fixture::new();
            let missing = fixture.registry.with_file_name("not-created");
            assert!(
                inventory(&[missing.to_str().unwrap()])
                    .unwrap()
                    .roots
                    .is_empty()
            );
            assert!(!missing.exists());
        }
    }
}
