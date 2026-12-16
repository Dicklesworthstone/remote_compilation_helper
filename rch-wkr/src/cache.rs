//! Project cache management.

#![allow(dead_code)] // Scaffold code - functions will be used in future beads

use anyhow::Result;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use tracing::{debug, info, warn};

/// Native cache discovery and observation, before logging or Tokio.
/// Failure leaves an incomplete observation, never a successful empty scan.
pub(crate) fn inventory_main(arguments: &[std::ffi::OsString]) -> i32 {
    match inventory::run(arguments, &mut std::io::stdout().lock()) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("RCH_CACHE_INVENTORY_INCOMPLETE: {error:#}");
            74
        }
    }
}

/// Linux multi-root discovery only. The caller still owns the ordered root
/// reports, temp-root scans, liveness gates, metadata and collection decisions.
/// A registered child gets its own full eight levels, even below an otherwise
/// pruned target. Cutting the parent walk at exactly that path means we list
/// each directory at most once without widening any root's reach.
#[cfg(target_os = "linux")]
mod discovery {
    use anyhow::{Context as _, Result, bail, ensure};
    use rch_common::stale_target_reap::{CARGO_CACHE_GLOB, DEFAULT_TARGET_NAME, is_safe_gc_path};
    use rustix::fs::{self, Access, AtFlags, CWD, Dir, FileType, Mode, OFlags, ResolveFlags};
    use rustix::io::Errno;
    use std::collections::HashMap;
    use std::ffi::{OsStr, OsString};
    use std::io::{Read, Write};
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Path;

    const DIRECTORY: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);

    // Only the literal find expressions sent by the common discovery builder.
    // In particular a job-only pass must descend into pools, and a name can
    // contain both "-pool-" and "-job-". GcClass alone cannot express this.
    fn pattern(value: &OsString) -> Result<(&[u8], &[u8])> {
        let Some(
            glob @ (".rch-target-*-job-*"
            | ".rch-target-*-pid-*"
            | ".rch-target-*-pool-*"
            | DEFAULT_TARGET_NAME
            | CARGO_CACHE_GLOB),
        ) = value.to_str()
        else {
            bail!("unsupported discovery pattern");
        };
        let (prefix, token) = glob.split_once('*').unwrap_or((glob, ""));
        Ok((prefix.as_bytes(), token.trim_end_matches('*').as_bytes()))
    }

    fn matches(path: &Path, patterns: &[(&[u8], &[u8])]) -> bool {
        let name = path.file_name().unwrap_or_default().as_bytes();
        patterns.iter().any(|&(prefix, token)| {
            if prefix == DEFAULT_TARGET_NAME.as_bytes() {
                return name == prefix;
            }
            name.strip_prefix(prefix).is_some_and(|tail| {
                token.is_empty() || tail.windows(token.len()).any(|part| part == token)
            })
        })
    }

    fn open_root(path: &Path) -> Result<(rustix::fd::OwnedFd, (u64, u64))> {
        let fd = fs::openat2(
            CWD,
            path,
            DIRECTORY,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?;
        fs::accessat(
            &fd,
            ".",
            Access::EXEC_OK | Access::READ_OK,
            AtFlags::EACCESS,
        )?;
        let info = fs::fstat(&fd)?;
        Ok((fd, (info.st_dev, info.st_ino)))
    }

    struct Walk<'a> {
        roots: HashMap<&'a OsStr, (u64, u64)>,
        patterns: Vec<(&'a [u8], &'a [u8])>,
        candidates: Vec<u8>,
        directories: usize,
    }

    impl Walk<'_> {
        fn candidate(&mut self, path: &Path) -> Result<bool> {
            // Explicit discovery roots can start inside a retained output.
            if path
                .to_str()
                .is_some_and(rch_common::job_results::is_retention_path)
            {
                return Ok(true);
            }
            if !matches(path, &self.patterns) {
                return Ok(false);
            }
            let bytes = path.as_os_str().as_bytes();
            ensure!(
                !bytes.contains(&b'\n') && !bytes.contains(&b'\r'),
                "invalid discovery path"
            );
            ensure!(
                self.candidates.len() + bytes.len() < 8 * 1024 * 1024,
                "discovery output too large"
            );
            self.candidates.extend_from_slice(bytes);
            self.candidates.push(b'\n');
            Ok(true)
        }

        fn visit(&mut self, parent: &Path, mut dir: Dir, depth: usize) -> Result<()> {
            self.directories += 1;
            while let Some(entry) = dir.next() {
                let entry = entry?;
                let name = entry.file_name();
                if matches!(name.to_bytes(), b"." | b"..") {
                    continue;
                }
                let kind = match entry.file_type() {
                    FileType::Unknown => FileType::from_raw_mode(
                        fs::statat(dir.fd()?, name, AtFlags::SYMLINK_NOFOLLOW)?.st_mode,
                    ),
                    known => known,
                };
                if kind != FileType::Directory {
                    continue;
                }
                let path = parent.join(OsStr::from_bytes(name.to_bytes()));
                if self.roots.contains_key(path.as_os_str()) || self.candidate(&path)? || depth == 1
                {
                    continue;
                }
                // Match GNU find's denied-child pruning. Every other error,
                // including a vanished entry or a link replacement, aborts.
                match fs::accessat(
                    dir.fd()?,
                    name,
                    Access::READ_OK | Access::EXEC_OK,
                    AtFlags::EACCESS | AtFlags::SYMLINK_NOFOLLOW,
                ) {
                    Err(Errno::ACCESS | Errno::PERM) => continue,
                    result => result?,
                }
                let child = fs::openat(dir.fd()?, name, DIRECTORY, Mode::empty())?;
                self.visit(&path, Dir::new(child)?, depth - 1)?;
            }
            Ok(())
        }
    }

    pub(super) fn run(
        args: &[OsString],
        input: impl Read,
        output: &mut impl Write,
    ) -> Result<usize> {
        let [count, globs @ ..] = args else {
            bail!("missing discovery root count")
        };
        let count = count
            .to_str()
            .context("invalid discovery count")?
            .parse::<usize>()?;
        ensure!(
            (1..=2 * rch_common::gc_roots::SOURCE_CLAIM_ROOTS_MAX_ROOTS).contains(&count)
                && (1..=5).contains(&globs.len()),
            "invalid discovery bounds"
        );
        let mut records = String::new();
        input
            .take((count * 4097 + 1) as u64)
            .read_to_string(&mut records)?;
        let records = records
            .strip_suffix('\n')
            .context("incomplete discovery roots")?;
        let mut walk = Walk {
            roots: HashMap::with_capacity(count),
            patterns: globs.iter().map(pattern).collect::<Result<_>>()?,
            candidates: Vec::new(),
            directories: 0,
        };
        for record in records.split('\n') {
            ensure!(is_safe_gc_path(record), "invalid discovery root");
            let path = Path::new(record);
            let (_, identity) = open_root(path)?;
            ensure!(
                walk.roots.insert(path.as_os_str(), identity).is_none(),
                "duplicate discovery root"
            );
        }
        ensure!(walk.roots.len() == count, "incomplete discovery roots");
        for path in records.split('\n').map(Path::new) {
            let fd = reopen(path, walk.roots[path.as_os_str()])?;
            if !walk.candidate(path)? {
                walk.visit(path, Dir::new(fd)?, super::inventory::BASE_DEPTH)?;
            }
        }
        for (path, identity) in walk.roots {
            reopen(Path::new(path), identity)?;
        }
        output.write_all(&walk.candidates)?;
        output.flush()?;
        Ok(walk.directories)
    }

    fn reopen(path: &Path, expected: (u64, u64)) -> Result<rustix::fd::OwnedFd> {
        let (fd, identity) = open_root(path)?;
        ensure!(identity == expected, "discovery root changed");
        Ok(fd)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::fs;
        use std::os::unix::fs::symlink;
        use std::process::Command;

        #[test]
        fn retained_job_results_prune_even_explicit_discovery_roots() {
            let base = tempfile::tempdir().unwrap().keep().canonicalize().unwrap();
            let name = "repo.rch-job-results-0123456789abcdef0123456789abcdef";
            let nested = base.join(name).join("old/reports");
            let target = nested.join(".rch-target-w-job-1");
            let ordinary = base.join(format!("{name}z/.rch-target-w-job-2"));
            for dir in [&target, &ordinary] {
                fs::create_dir_all(dir).unwrap();
            }
            let roots = format!(
                "{}\n{}\n{}\n",
                base.display(),
                nested.display(),
                target.display()
            );
            let mut output = Vec::new();
            run(
                &["3".into(), ".rch-target-*-job-*".into()],
                roots.as_bytes(),
                &mut output,
            )
            .unwrap();
            assert_eq!(output, format!("{}\n", ordinary.display()).as_bytes());
        }

        #[test]
        fn overlapping_discovery_lists_each_directory_once_and_matches_find() {
            let fixture = tempfile::tempdir().unwrap().keep().canonicalize().unwrap();
            let base = fixture.join("base");
            let child = base.join("project");
            let nested = child.join("nested");
            for index in 0..64 {
                fs::create_dir_all(nested.join(format!("dir-{index}/src/lib"))).unwrap();
            }
            let deep = nested.join("a/b/c/d/e/f/g/.rch-target-w-job-deep");
            let both = nested.join(".rch-target-w-pool-key-job-1");
            let below_pool = child.join(".rch-target-w-pool-key/.rch-target-w-job-2");
            for target in [&deep, &both, &below_pool] {
                fs::create_dir_all(target).unwrap();
            }
            let roots = [&base, &child, &nested];
            let records = format!(
                "{}\n{}\n{}\n",
                base.display(),
                child.display(),
                nested.display()
            );
            for names in [
                vec![".rch-target-*-job-*"],
                vec![".rch-target-*-job-*", ".rch-target-*-pool-*"],
            ] {
                let mut args = vec![OsString::from("3")];
                args.extend(names.iter().map(OsString::from));
                let mut native = Vec::new();
                let visits = run(&args, records.as_bytes(), &mut native).unwrap();
                let mut find = Command::new("find");
                find.args(roots).args(["-maxdepth", "8", "-type", "d", "("]);
                find.args(["(", "-name", names[0]]);
                for name in &names[1..] {
                    find.args(["-o", "-name", name]);
                }
                let result = find
                    .args([")", "-prune", "-printf", "target %p\n"])
                    .args(["-o", "-printf", "dir %d %p\n", ")"])
                    .output()
                    .unwrap();
                assert!(result.status.success(), "{result:?}");
                let stdout = String::from_utf8(result.stdout).unwrap();
                let mut expected = std::collections::BTreeSet::new();
                let mut listed = Vec::new();
                for line in stdout.lines() {
                    if let Some(target) = line.strip_prefix("target ") {
                        expected.insert(target);
                    } else if let Some(dir) = line.strip_prefix("dir ")
                        && !dir.starts_with("8 ")
                    {
                        listed.push(dir.split_once(' ').unwrap().1);
                    }
                }
                let actual = String::from_utf8(native).unwrap();
                assert_eq!(actual.lines().count(), expected.len());
                assert_eq!(
                    actual.lines().collect::<std::collections::BTreeSet<_>>(),
                    expected
                );
                assert!(expected.contains(deep.to_str().unwrap()));
                assert!(expected.contains(both.to_str().unwrap()));
                assert_eq!(
                    expected.contains(below_pool.to_str().unwrap()),
                    names.len() == 1
                );
                let total = listed.len();
                listed.sort_unstable();
                listed.dedup();
                assert_eq!(visits, listed.len());
                assert!(visits < total);
                eprintln!("discovery names={names:?} find_dirs={total} native_dirs={visits}");
            }
        }

        #[test]
        fn overlapping_discovery_rejects_replaced_roots_and_partial_records() {
            let fixture = tempfile::tempdir().unwrap().keep().canonicalize().unwrap();
            let base = fixture.join("base");
            let moved = fixture.join("moved");
            let alias = fixture.join("alias");
            fs::create_dir_all(base.join(".rch-target")).unwrap();
            let (_, identity) = open_root(&base).unwrap();
            fs::rename(&base, &moved).unwrap();
            fs::create_dir(&base).unwrap();
            assert!(reopen(&base, identity).is_err());
            symlink(&moved, &alias).unwrap();
            let args = ["2", ".rch-target"].map(OsString::from);
            for other in [&alias, &moved, &fixture.join("absent")] {
                let input = format!("{}\n{}\n", moved.display(), other.display());
                let mut output = Vec::new();
                assert!(run(&args, input.as_bytes(), &mut output).is_err());
                assert!(output.is_empty());
            }
            let data = format!("{}\n{}\n", moved.display(), base.display());
            let mut output = Vec::new();
            assert!(run(&args, data.trim_end().as_bytes(), &mut output).is_err());
            assert!(output.is_empty());
            assert!(run(&args, data.as_bytes(), &mut [0_u8; 1].as_mut_slice()).is_err());
        }
    }
}

/// The former MSYS find/stat pipeline paid Windows POSIX-emulation costs for
/// every file and sent every size through awk. DirEntry metadata uses native
/// directory-enumeration facts on Windows; each candidate is walked only once.
/// These are apparent/logical bytes, matching find `%s` / BSD stat `%z` in the
/// existing inventory protocol, NOT allocated disk usage or collection proof.
mod inventory {
    use anyhow::{Context as _, Result, bail, ensure};
    use rch_common::stale_target_reap::GcClass;
    use std::collections::HashSet;
    use std::ffi::OsString;
    use std::fs::{self, Metadata, ReadDir};
    use std::io::Write;
    use std::path::{Component, Path, PathBuf};
    use std::time::{Duration, Instant, UNIX_EPOCH};

    const PROBE: &str = "rch-wkr cache-inventory v1\n";
    pub(super) const BASE_DEPTH: usize = 8;
    const TEMP_DEPTH: usize = 6;
    const MAX_TREE_DEPTH: usize = 256;
    const MAX_ENTRIES: usize = 5_000_000;
    const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
    const MAX_DURATION: Duration = Duration::from_secs(120);

    struct Budget {
        deadline: Instant,
        entries_left: usize,
        output_left: usize,
    }

    impl Default for Budget {
        fn default() -> Self {
            Self {
                deadline: Instant::now() + MAX_DURATION,
                entries_left: MAX_ENTRIES,
                output_left: MAX_OUTPUT_BYTES,
            }
        }
    }

    impl Budget {
        fn check(&self) -> Result<()> {
            ensure!(Instant::now() < self.deadline, "inventory deadline expired");
            Ok(())
        }

        fn entry(&mut self) -> Result<()> {
            self.check()?;
            self.entries_left = self
                .entries_left
                .checked_sub(1)
                .context("inventory entry bound exceeded")?;
            Ok(())
        }

        fn emit(&mut self, output: &mut impl Write, record: &str) -> Result<()> {
            self.check()?;
            self.output_left = self
                .output_left
                .checked_sub(record.len())
                .context("inventory output bound exceeded")?;
            output.write_all(record.as_bytes())?;
            // Complete per-candidate records are delivered promptly, without
            // an unbounded in-memory inventory or worker scratch files.
            output.flush()?;
            Ok(())
        }
    }

    fn protocol_path(path: &Path) -> Result<String> {
        let text = path.to_str().context("inventory path is not UTF-8")?;
        ensure!(
            !text.is_empty() && text.len() <= 4096 && !text.chars().any(char::is_control),
            "invalid inventory path"
        );
        #[cfg(windows)]
        {
            // canonicalize returns a verbatim disk path. Do not send that
            // spelling to POSIX consumers, nor turn UNC/device paths into a
            // drive path by guessing. The Windows GC contract admits drives.
            let text = text.strip_prefix(r"\\?\").unwrap_or(text);
            let bytes = text.as_bytes();
            ensure!(
                bytes.len() > 3
                    && bytes[0].is_ascii_alphabetic()
                    && bytes[1] == b':'
                    && matches!(bytes[2], b'/' | b'\\'),
                "inventory requires a non-root drive path"
            );
            Ok(text.replace('\\', "/"))
        }
        #[cfg(not(windows))]
        {
            Ok(text.to_owned())
        }
    }

    fn validate_root(path: &Path) -> Result<String> {
        let text = protocol_path(path)?;
        ensure!(
            path.is_absolute()
                && path.file_name().is_some()
                && !path
                    .components()
                    .any(|part| matches!(part, Component::ParentDir)),
            "inventory root must be an absolute non-root directory"
        );
        Ok(text)
    }

    fn is_link(metadata: &Metadata) -> bool {
        if metadata.file_type().is_symlink() {
            return true;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt as _;
            // Includes junctions and other reparse directories which are not
            // necessarily reported as symbolic links by FileType.
            metadata.file_attributes() & 0x400 != 0
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    fn physical_root(path: &Path, missing_ok: bool) -> Result<Option<PathBuf>> {
        validate_root(path)?;
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if missing_ok && error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => return Err(error).context("inspect inventory root"),
        };
        ensure!(
            metadata.is_dir() && !is_link(&metadata),
            "inventory root is not a physical directory"
        );
        let physical = path.canonicalize().context("resolve inventory root")?;
        validate_root(&physical)?;
        let resolved = fs::symlink_metadata(&physical)?;
        ensure!(
            resolved.is_dir() && !is_link(&resolved),
            "resolved inventory root changed"
        );
        Ok(Some(physical))
    }

    /// Keep a bounded number of directory iterators, not a Vec of all names in
    /// a potentially huge cache. Neither discovery nor measurement follows a
    /// descendant symlink/reparse point. I/O failures are never silently skipped.
    struct Frame {
        depth: usize,
        entries: ReadDir,
    }

    impl Frame {
        fn open(directory: &Path, depth: usize) -> Result<Self> {
            ensure!(
                depth <= MAX_TREE_DEPTH,
                "inventory tree depth bound exceeded"
            );
            let metadata = fs::symlink_metadata(directory)?;
            ensure!(
                metadata.is_dir() && !is_link(&metadata),
                "inventory directory changed"
            );
            Ok(Self {
                depth,
                entries: fs::read_dir(directory).context("read inventory directory")?,
            })
        }
    }

    fn add_metadata(metadata: &Metadata, bytes: &mut u64, newest: &mut u64) -> Result<()> {
        *bytes = bytes
            .checked_add(metadata.len())
            .context("inventory size overflow")?;
        let modified = metadata
            .modified()
            .context("read inventory modification time")?
            .duration_since(UNIX_EPOCH)
            .context("inventory modification time predates epoch")?
            .as_secs();
        ensure!(modified > 0, "invalid inventory modification time");
        *newest = (*newest).max(modified);
        Ok(())
    }

    fn measure(root: &Path, metadata: &Metadata, budget: &mut Budget) -> Result<(u64, u64)> {
        let (mut bytes, mut newest) = (0, 0);
        add_metadata(metadata, &mut bytes, &mut newest)?;
        let mut stack = vec![Frame::open(root, 0)?];
        while let Some(frame) = stack.last_mut() {
            budget.check()?;
            let Some(entry) = frame.entries.next() else {
                stack.pop();
                continue;
            };
            budget.entry()?;
            let entry = entry.context("read inventory entry")?;
            let path = entry.path();
            protocol_path(&path)?;
            let metadata = entry.metadata().context("inspect inventory entry")?;
            add_metadata(&metadata, &mut bytes, &mut newest)?;
            if metadata.is_dir() && !is_link(&metadata) {
                let next = Frame::open(&path, frame.depth + 1)?;
                stack.push(next);
            }
        }
        // Measurements are observations of a changing tree, not a frozen
        // snapshot. At least refuse a final link/type substitution of its root.
        let current = fs::symlink_metadata(root)?;
        ensure!(
            current.is_dir() && !is_link(&current),
            "inventory candidate changed"
        );
        Ok((newest, bytes / 1024))
    }

    fn candidate(
        path: &Path,
        metadata: &Metadata,
        seen: &mut HashSet<String>,
        budget: &mut Budget,
        output: &mut impl Write,
    ) -> Result<bool> {
        let text = protocol_path(path)?;
        if rch_common::job_results::is_retention_path(&text) {
            return Ok(true);
        }
        if GcClass::from_path(&text) == GcClass::Unrecognized {
            return Ok(false);
        }
        // Physical roots have already been resolved. Overlapping base/temp
        // walks must not count the same target twice.
        // Do not case-fold names: Windows can enable case-sensitive directory
        // entries, so two different targets must not silently collapse.
        if seen.insert(text.clone()) {
            let (newest, kb) = measure(path, metadata, budget)?;
            budget.emit(
                output,
                &format!("RCH_TARGET_ENTRY {newest} {kb} unknown unknown {text}\n"),
            )?;
        }
        Ok(true)
    }

    fn scan(
        root: &Path,
        max_depth: usize,
        seen: &mut HashSet<String>,
        budget: &mut Budget,
        output: &mut impl Write,
    ) -> Result<()> {
        budget.entry()?;
        let metadata = fs::symlink_metadata(root)?;
        if candidate(root, &metadata, seen, budget, output)? {
            return Ok(());
        }
        let mut stack = vec![Frame::open(root, 0)?];
        while let Some(frame) = stack.last_mut() {
            budget.check()?;
            let Some(entry) = frame.entries.next() else {
                stack.pop();
                continue;
            };
            budget.entry()?;
            let entry = entry.context("read inventory discovery entry")?;
            let path = entry.path();
            protocol_path(&path)?;
            let metadata = entry
                .metadata()
                .context("inspect inventory discovery entry")?;
            if !metadata.is_dir() || is_link(&metadata) {
                continue;
            }
            if candidate(&path, &metadata, seen, budget, output)? {
                continue;
            }
            let depth = frame.depth + 1;
            if depth < max_depth {
                stack.push(Frame::open(&path, depth)?);
            }
        }
        Ok(())
    }

    pub(super) fn run(arguments: &[OsString], output: &mut impl Write) -> Result<()> {
        // Old dispatchers require the exact unextended probe response. A
        // dispatcher requesting discovery negotiates before starting a walk.
        #[cfg(target_os = "linux")]
        if arguments == [OsString::from("probe")]
            && std::env::var_os("RCH_GC_DISCOVERY_PROBE").as_deref() == Some("1".as_ref())
        {
            output.write_all(b"rch-wkr cache-inventory v1 discover v1\n")?;
            output.flush()?;
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        if let [operation, args @ ..] = arguments
            && operation == "discover"
        {
            super::discovery::run(args, std::io::stdin().lock(), output)?;
            return Ok(());
        }
        run_with_budget(arguments, output, &mut Budget::default())
    }

    fn run_with_budget(
        arguments: &[OsString],
        output: &mut impl Write,
        budget: &mut Budget,
    ) -> Result<()> {
        if arguments == [OsString::from("probe")] {
            return budget.emit(output, PROBE);
        }
        let (root, temp) = match arguments {
            [operation, root] if operation == "scan" => (Path::new(root), None),
            [operation, root, temp] if operation == "scan" => {
                (Path::new(root), Some(Path::new(temp)))
            }
            _ => bail!("expected probe or scan <root> [<temp-root>]"),
        };
        // Validate both roots before emitting any records. A missing transfer
        // root is reported explicitly; it does not hide the worker temp caches.
        let requested = validate_root(root)?;
        let root = physical_root(root, true)?;
        let temp = temp
            .map(|path| physical_root(path, false))
            .transpose()?
            .flatten();
        budget.emit(output, &format!("RCH_GC_ROOT base {requested}\n"))?;
        match root.as_ref() {
            Some(root) => budget.emit(
                output,
                &format!("RCH_GC_ROOT resolved {}\n", protocol_path(root)?),
            )?,
            None => budget.emit(
                output,
                &format!("RCH_GC_ROOT_SKIPPED {requested} missing\n"),
            )?,
        }
        if let Some(temp) = temp.as_ref() {
            budget.emit(
                output,
                &format!("RCH_GC_ROOT tmp {}\n", protocol_path(temp)?),
            )?;
        }
        budget.emit(
            output,
            "RCH_GC_GATES handles=0 handles_source=unsupported procs=0\n",
        )?;
        let mut seen = HashSet::new();
        if let Some(root) = root.as_ref() {
            scan(root, BASE_DEPTH, &mut seen, budget, output)?;
        }
        if let Some(temp) = temp.as_ref()
            && root.as_ref() != Some(temp)
        {
            scan(temp, TEMP_DEPTH, &mut seen, budget, output)?;
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use rch_common::stale_target_reap::{
            GateEvidence, evaluate_windows_gc_candidate, parse_gate_availability,
            parse_target_entries,
        };

        fn fixture() -> tempfile::TempDir {
            tempfile::Builder::new()
                .prefix("rch-native-cache-inventory-")
                .disable_cleanup(true)
                .tempdir()
                .unwrap()
        }

        fn arguments(root: &Path, temp: Option<&Path>) -> Vec<OsString> {
            let mut arguments = vec!["scan".into(), root.as_os_str().to_owned()];
            if let Some(temp) = temp {
                arguments.push(temp.as_os_str().to_owned());
            }
            arguments
        }

        fn observe(root: &Path, temp: Option<&Path>) -> String {
            let mut output = Vec::new();
            run(&arguments(root, temp), &mut output).unwrap();
            String::from_utf8(output).unwrap()
        }

        #[test]
        fn native_inventory_reports_logical_bytes_and_keeps_all_target_classes() {
            let fixture = fixture();
            let base = fixture.path().join("base");
            let temp = fixture.path().join("temp");
            fs::create_dir(&base).unwrap();
            fs::create_dir(&temp).unwrap();
            let mut expected = std::collections::BTreeMap::new();
            for (root, name) in [
                (&base, ".rch-target-worker-job-1"),
                (&base, ".rch-target-worker-pid-2"),
                (&base, ".rch-target-worker-pool-key"),
                (&base, ".rch-target"),
                (&temp, "rch-cargo-cache-worker"),
                (&temp, "rch_target_legacy"),
            ] {
                let target = root.join("project/hash").join(name);
                fs::create_dir_all(&target).unwrap();
                let child = target.join("deep");
                fs::create_dir(&child).unwrap();
                let artifact = child.join("artifact");
                let file = fs::File::create_new(&artifact).unwrap();
                // A sparse file distinguishes logical length from allocated
                // blocks. This matches the existing find %s byte contract.
                file.set_len(65_537).unwrap();
                let kb = (target.symlink_metadata().unwrap().len()
                    + child.symlink_metadata().unwrap().len()
                    + artifact.symlink_metadata().unwrap().len())
                    / 1024;
                expected.insert(protocol_path(&target.canonicalize().unwrap()).unwrap(), kb);
            }
            fs::create_dir_all(base.join("project/hash/target")).unwrap();
            let output = observe(&base, Some(&temp));
            let entries = parse_target_entries(&output);
            let actual: std::collections::BTreeMap<_, _> = entries
                .iter()
                .map(|entry| (entry.path.clone(), entry.kb))
                .collect();
            assert_eq!(actual, expected, "{output}");
            assert_eq!(entries.len(), expected.len());
            assert!(!parse_gate_availability(&output).both());
            for entry in entries {
                assert_eq!(entry.open_handles, GateEvidence::Unknown);
                assert_eq!(entry.live_process, GateEvidence::Unknown);
                assert!(!evaluate_windows_gc_candidate(&entry).is_collect());
            }
        }

        #[test]
        fn native_inventory_keeps_temp_with_missing_base_and_deduplicates_overlap() {
            let fixture = fixture();
            let base = fixture.path().join("base");
            let temp = base.join("temp");
            fs::create_dir_all(temp.join("rch-cargo-cache-worker")).unwrap();
            let output = observe(&fixture.path().join("missing"), Some(&temp));
            assert!(output.contains("RCH_GC_ROOT_SKIPPED ") && output.contains(" missing\n"));
            assert_eq!(parse_target_entries(&output).len(), 1);
            assert_eq!(parse_target_entries(&observe(&base, Some(&temp))).len(), 1);
            assert_eq!(parse_target_entries(&observe(&base, Some(&base))).len(), 1);
            assert_eq!(parse_target_entries(&observe(&base, None)).len(), 1);
        }

        #[test]
        fn native_inventory_prunes_candidates_and_preserves_discovery_depths() {
            let fixture = fixture();
            let base = fixture.path().join("base");
            let temp = fixture.path().join("temp");
            let base_target = base.join("1/2/3/4/5/6/7/.rch-target-worker-job-base");
            let too_deep = base.join("1/2/3/4/5/6/7/8/.rch-target-worker-job-hidden");
            let temp_target = temp.join("1/2/3/4/5/rch-cargo-cache-seen");
            let deep_temp = temp.join("1/2/3/4/5/6/rch-cargo-cache-hidden");
            for path in [&base_target, &too_deep, &temp_target, &deep_temp] {
                fs::create_dir_all(path).unwrap();
            }
            let nested = base_target.join(".rch-target-worker-pool-nested");
            fs::create_dir(&nested).unwrap();
            let entries = parse_target_entries(&observe(&base, Some(&temp)));
            assert_eq!(entries.len(), 2, "{entries:?}");
            assert!(
                entries
                    .iter()
                    .any(|entry| entry.path.ends_with("-job-base"))
            );
            assert!(entries.iter().any(|entry| entry.path.ends_with("-seen")));
            // A candidate root itself is depth zero and is measured once.
            assert_eq!(parse_target_entries(&observe(&base_target, None)).len(), 1);
        }

        #[test]
        fn native_inventory_refuses_invalid_roots_and_expired_or_exhausted_budgets() {
            let fixture = fixture();
            let target = fixture.path().join(".rch-target-worker-job-1");
            fs::create_dir(&target).unwrap();
            fs::write(target.join("artifact"), "keep this data").unwrap();
            for root in [
                Path::new("/"),
                Path::new("relative"),
                Path::new("/tmp/../other"),
            ] {
                let mut output = Vec::new();
                assert!(run(&arguments(root, None), &mut output).is_err());
                assert!(output.is_empty());
            }
            for mut budget in [
                Budget {
                    deadline: Instant::now(),
                    ..Default::default()
                },
                Budget {
                    entries_left: 0,
                    ..Default::default()
                },
                Budget {
                    output_left: 1,
                    ..Default::default()
                },
            ] {
                let mut output = Vec::new();
                assert!(
                    run_with_budget(&arguments(&target, None), &mut output, &mut budget).is_err()
                );
                assert!(parse_target_entries(&String::from_utf8(output).unwrap()).is_empty());
            }
            assert_eq!(
                fs::read(target.join("artifact")).unwrap(),
                b"keep this data"
            );
            let file_root = target.join("artifact");
            assert!(run(&arguments(&file_root, None), &mut Vec::new()).is_err());
            assert!(run(&arguments(&target, Some(&file_root)), &mut Vec::new()).is_err());
        }

        #[test]
        fn native_inventory_capability_and_arguments_are_exact() {
            let mut output = Vec::new();
            run(&["probe".into()], &mut output).unwrap();
            assert_eq!(output, PROBE.as_bytes());
            for arguments in [
                vec![],
                vec!["probe".into(), "extra".into()],
                vec!["scan".into()],
            ] {
                let mut output = Vec::new();
                assert!(run(&arguments, &mut output).is_err());
                assert!(output.is_empty());
            }
        }

        #[test]
        fn native_inventory_refuses_incomplete_metadata_and_excessive_depth() {
            let fixture = fixture();
            let target = fixture.path().join(".rch-target-worker-job-1");
            fs::create_dir(&target).unwrap();
            let artifact = target.join("artifact");
            let file = fs::File::create_new(&artifact).unwrap();
            file.set_len(4096).unwrap();
            file.set_times(std::fs::FileTimes::new().set_modified(UNIX_EPOCH))
                .unwrap();
            let mut output = Vec::new();
            assert!(run(&arguments(&target, None), &mut output).is_err());
            assert!(parse_target_entries(&String::from_utf8(output).unwrap()).is_empty());
            assert_eq!(artifact.metadata().unwrap().len(), 4096);
            assert!(Frame::open(&target, MAX_TREE_DEPTH + 1).is_err());
        }

        #[test]
        fn native_inventory_stops_on_output_failure_and_directory_disappearance() {
            struct BrokenOutput;
            impl Write for BrokenOutput {
                fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                    Err(std::io::ErrorKind::BrokenPipe.into())
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }
            assert!(run(&["probe".into()], &mut BrokenOutput).is_err());

            struct MoveRoot {
                root: PathBuf,
                retained: PathBuf,
                output: Vec<u8>,
                moved: bool,
            }
            impl Write for MoveRoot {
                fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                    self.output.extend_from_slice(bytes);
                    if !self.moved && bytes.starts_with(b"RCH_GC_GATES ") {
                        fs::rename(&self.root, &self.retained)?;
                        self.moved = true;
                    }
                    Ok(bytes.len())
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }
            let fixture = fixture();
            let root = fixture.path().join("root");
            let target = root.join(".rch-target-worker-job-1");
            fs::create_dir_all(&target).unwrap();
            fs::write(target.join("artifact"), "retained").unwrap();
            let mut output = MoveRoot {
                root: root.clone(),
                retained: fixture.path().join("retained"),
                output: Vec::new(),
                moved: false,
            };
            assert!(run(&arguments(&root, None), &mut output).is_err());
            assert!(parse_target_entries(&String::from_utf8(output.output).unwrap()).is_empty());
            assert_eq!(
                fs::read(output.retained.join(".rch-target-worker-job-1/artifact")).unwrap(),
                b"retained"
            );
        }

        #[cfg(unix)]
        #[test]
        fn native_inventory_never_follows_links_and_keeps_link_metadata() {
            use std::os::unix::fs::symlink;
            let fixture = fixture();
            let base = fixture.path().join("base");
            let target = base.join(".rch-target-worker-job-real");
            let outside = fixture.path().join("outside");
            fs::create_dir_all(&target).unwrap();
            fs::create_dir(&outside).unwrap();
            fs::write(outside.join("unrelated"), vec![7; 65_536]).unwrap();
            let link = target.join("outside-link");
            symlink(&outside, &link).unwrap();
            symlink(&outside, base.join(".rch-target-worker-job-link")).unwrap();
            let entries = parse_target_entries(&observe(&base, None));
            assert_eq!(entries.len(), 1);
            assert_eq!(
                entries[0].kb,
                (target.symlink_metadata().unwrap().len() + link.symlink_metadata().unwrap().len())
                    / 1024
            );
            assert!(
                run(
                    &arguments(&base.join(".rch-target-worker-job-link"), None),
                    &mut Vec::new()
                )
                .is_err()
            );
            assert_eq!(
                fs::read(outside.join("unrelated")).unwrap(),
                vec![7; 65_536]
            );
        }

        #[cfg(unix)]
        #[test]
        fn native_inventory_refuses_control_paths_and_non_utf8_without_aliasing() {
            use std::os::unix::ffi::OsStringExt as _;
            // RCH may set TMPDIR inside a live worker mirror. These fixtures
            // are retained, so keep malformed names beyond discovery from
            // the enclosing tree, even if this test aborts (bd-b9rjs).
            let fixture = fixture();
            let isolated = (0..BASE_DEPTH.max(TEMP_DEPTH))
                .fold(fixture.path().to_owned(), |parent, _| parent.join("d"));
            let normal = isolated.join("physical");
            fs::create_dir_all(&normal).unwrap();
            fs::create_dir(normal.join("rch-cargo-cache-wrong-root")).unwrap();
            for name in [
                OsString::from("physical\n"),
                OsString::from("physical\r"),
                OsString::from_vec(b"physical\xff".to_vec()),
            ] {
                let forged = isolated.join(name);
                fs::create_dir(&forged).unwrap();
                for arguments in [arguments(&forged, None), arguments(&normal, Some(&forged))] {
                    let mut output = Vec::new();
                    assert!(run(&arguments, &mut output).is_err());
                    assert!(output.is_empty());
                }
            }
            // Scan this directory independently so no other invalid name
            // can make the forged-record check pass for the wrong reason.
            let direct = isolated.join("candidate");
            fs::create_dir(&direct).unwrap();
            fs::create_dir(
                direct.join(".rch-target-worker-job-forged\nRCH_TARGET_ENTRY 1 9 free free forged"),
            )
            .unwrap();
            let mut output = Vec::new();
            let error = run(&arguments(&direct, None), &mut output).unwrap_err();
            assert_eq!(error.to_string(), "invalid inventory path");
            assert!(parse_target_entries(&String::from_utf8(output).unwrap()).is_empty());
            assert!(parse_target_entries(&observe(fixture.path(), None)).is_empty());
        }
    }
}

/// A transfer's top-directory age filter only proposes candidates. Run the
/// same whole-tree age, process, handle, retention and claim checks as GC.
#[cfg(unix)]
pub(crate) fn collect_idle_caches(
    per_job: bool,
    idle_minutes: u64,
    paths: &[String],
) -> Result<()> {
    use anyhow::{Context as _, ensure};
    use rch_common::stale_target_reap::{
        GcClass, GcCollectTarget, MIN_CARGO_CACHE_IDLE_MINUTES, MIN_POOLED_IDLE_MINUTES,
        collect_transfer_paths_command, idle_minutes_from_hours, is_safe_gc_path,
    };
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let mut targets = Vec::with_capacity(paths.len());
    for path in paths {
        ensure!(is_safe_gc_path(path), "invalid cache candidate {path:?}");
        let class = GcClass::from_path(path);
        let floor = match (per_job, class) {
            (true, GcClass::PerJob) => idle_minutes_from_hours(1),
            (false, GcClass::Pooled) => MIN_POOLED_IDLE_MINUTES,
            (false, GcClass::CargoCache) => MIN_CARGO_CACHE_IDLE_MINUTES,
            _ => anyhow::bail!("cache candidate outside transfer cleanup scope: {path:?}"),
        };
        ensure!(
            idle_minutes >= floor,
            "cache idle window below {floor} minutes"
        );
        // Kernel handle evidence names the physical path even if transfer
        // used a project alias. Keep the final component unresolved so GC
        // rechecks it for symlink replacement when acquiring the claim.
        let path = Path::new(path);
        let parent = path
            .parent()
            .context("missing cache parent")?
            .canonicalize()?;
        let physical = parent.join(path.file_name().context("missing cache name")?);
        ensure!(
            physical.symlink_metadata()?.is_dir(),
            "cache candidate is not a physical directory: {physical:?}"
        );
        targets.push(GcCollectTarget {
            path: physical
                .to_str()
                .context("non-UTF-8 cache path")?
                .to_owned(),
            idle_minutes,
            trigger: class.trigger(),
        });
    }

    let script = collect_transfer_paths_command(&targets).map_err(anyhow::Error::msg)?;
    // A large find -exec batch plus the quoted script can exceed a single
    // exec argument. Keep the transfer's stdin private to the rsync server.
    let mut child = Command::new("sh")
        .arg("-s")
        .env("RCH_WKR_BIN", crate::native_worker_executable()?)
        .stdin(Stdio::piped())
        .spawn()?;
    let delivered = child
        .stdin
        .take()
        .context("missing GC script pipe")?
        .write_all(script.as_bytes());
    let status = child.wait()?;
    delivered.context("deliver cache GC script")?;
    ensure!(status.success(), "cache collection exited {status}");
    Ok(())
}

/// Get the base directory for RCH project caches.
/// Uses `dirs::cache_dir()` (e.g. `~/.cache/rch`) to isolate caches per-user
/// and prevent symlink attacks on shared `/tmp` partitions. Falls back to `/tmp/rch-$USER`.
pub fn get_cache_base() -> PathBuf {
    if let Some(mut cache) = dirs::cache_dir() {
        cache.push("rch");
        cache
    } else {
        let user = std::env::var("USER").unwrap_or_else(|_| "unknown".to_string());
        PathBuf::from(format!("/tmp/rch-{}", user))
    }
}

/// Clean up old project caches.
pub async fn cleanup(max_age_hours: u64) -> Result<()> {
    cleanup_in(&get_cache_base(), max_age_hours).await
}

/// Newest modification time of `root` or any descendant (file or subdir),
/// starting from the already-known top-dir mtime `top`.
///
/// Cache eviction must not key on the top-dir mtime alone: a just-`mkdir`'d
/// cache dir, or one rsynced in with preserved-old mtimes (`rsync -t`), can have
/// an old top mtime while a build is actively writing deep files into it.
/// Evicting on the top mtime would let a concurrent cleanup `remove_dir_all` a
/// tree a build is about to use (bd-review-wkr-cache-mtime-toctou). This mirrors
/// the `stale_target_reap` "dir OR any descendant" idle predicate. Symlinks are
/// never followed (`DirEntry::file_type`/`metadata` do not traverse them), so a
/// link to an unrelated tree cannot skew the result.
fn newest_descendant_mtime(root: &Path, top: SystemTime) -> SystemTime {
    let mut newest = top;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            let Ok(meta) = entry.metadata() else { continue };
            if let Ok(m) = meta.modified()
                && m > newest
            {
                newest = m;
            }
            if file_type.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    newest
}

/// Clean up old project caches under a specific base directory.
///
/// This exists primarily for test isolation; production callers should prefer [`cleanup`].
pub async fn cleanup_in(cache_base: &Path, max_age_hours: u64) -> Result<()> {
    let cache_dir = cache_base.to_path_buf();

    if !cache_dir.exists() {
        info!("Cache directory does not exist, nothing to clean");
        return Ok(());
    }

    let max_age = Duration::from_secs(max_age_hours * 3600);
    let now = SystemTime::now();
    let mut cleaned = 0;
    let mut errors = 0;

    // Level 1: Project directories
    let project_entries = match std::fs::read_dir(&cache_dir) {
        Ok(entries) => entries,
        Err(e) => {
            warn!("Failed to read cache directory: {}", e);
            return Ok(());
        }
    };

    for project_entry in project_entries {
        let project_entry = match project_entry {
            Ok(e) => e,
            Err(e) => {
                warn!("Failed to read directory entry: {}", e);
                errors += 1;
                continue;
            }
        };

        let project_path = project_entry.path();
        let project_meta = match std::fs::symlink_metadata(&project_path) {
            Ok(meta) => meta,
            Err(e) => {
                warn!("Failed to get metadata for {:?}: {}", project_path, e);
                errors += 1;
                continue;
            }
        };
        if !project_meta.is_dir() {
            continue;
        }

        // Level 2: Hash directories
        let hash_entries = match std::fs::read_dir(&project_path) {
            Ok(entries) => entries,
            Err(e) => {
                warn!("Failed to read project directory {:?}: {}", project_path, e);
                errors += 1;
                continue;
            }
        };

        let mut active_caches = 0;

        for hash_entry in hash_entries {
            let hash_entry = match hash_entry {
                Ok(e) => e,
                Err(e) => {
                    warn!("Failed to read hash entry: {}", e);
                    errors += 1;
                    continue;
                }
            };

            let hash_path = hash_entry.path();
            let hash_meta = match std::fs::symlink_metadata(&hash_path) {
                Ok(meta) => meta,
                Err(e) => {
                    warn!("Failed to get metadata for {:?}: {}", hash_path, e);
                    errors += 1;
                    continue;
                }
            };
            if !hash_meta.is_dir() {
                continue;
            }

            // Check modification time using the newest mtime across the dir AND
            // its descendants — not just the top-dir mtime, which can be stale
            // while a build writes deep files (or preserved-old after rsync -t),
            // risking eviction of an active tree (bd-review-wkr-cache-mtime-toctou).
            let modified = match hash_meta.modified() {
                Ok(t) => newest_descendant_mtime(&hash_path, t),
                Err(e) => {
                    warn!("Failed to get modified time for {:?}: {}", hash_path, e);
                    errors += 1;
                    continue;
                }
            };

            let age = match now.duration_since(modified) {
                Ok(d) => d,
                Err(_) => continue, // Modified in future, skip
            };

            if age > max_age {
                debug!("Removing old cache: {:?} (age: {:?})", hash_path, age);
                if let Err(e) = std::fs::remove_dir_all(&hash_path) {
                    warn!("Failed to remove {:?}: {}", hash_path, e);
                    errors += 1;
                } else {
                    cleaned += 1;
                }
            } else {
                active_caches += 1;
            }
        }

        // If project dir is empty after cleanup, try to remove it
        if active_caches == 0 {
            // We optimistically try to remove it. If it's not empty (race condition with new build),
            // remove_dir will fail safely. We don't need to lock or strictly check emptiness first.
            debug!(
                "Attempting to remove empty project directory: {:?}",
                project_path
            );
            match std::fs::remove_dir(&project_path) {
                Ok(_) => {
                    cleaned += 1;
                }
                Err(e) => {
                    // Ignore DirectoryNotEmpty error (race condition or not actually empty)
                    if e.kind() != std::io::ErrorKind::DirectoryNotEmpty {
                        warn!("Failed to remove project dir {:?}: {}", project_path, e);
                        errors += 1;
                    } else {
                        debug!(
                            "Project dir {:?} became non-empty, skipping removal",
                            project_path
                        );
                    }
                }
            }
        }
    }

    info!(
        "Cleanup complete: {} directories removed, {} errors",
        cleaned, errors
    );
    Ok(())
}

/// Get the cache path for a project.
pub fn cache_path(project: &str, hash: &str) -> PathBuf {
    cache_path_in(&get_cache_base(), project, hash)
}

/// Get the cache path for a project under a specific cache base directory.
pub fn cache_path_in(cache_base: &Path, project: &str, hash: &str) -> PathBuf {
    cache_base.join(project).join(hash)
}

/// Update the last-used timestamp of a project cache.
///
/// This creates or updates a marker file `.rch_last_used` in the directory,
/// ensuring that the directory's modification time is updated. This prevents
/// the cleanup logic (which checks directory mtime) from deleting actively
/// used caches where source files might not be modified (e.g. re-running builds).
pub fn touch_project(workdir: &std::path::Path) {
    let marker_path = workdir.join(".rch_last_used");
    // Just write an empty file to update the timestamp
    if let Err(e) = std::fs::write(&marker_path, "") {
        tracing::warn!("Failed to touch cache marker {:?}: {}", marker_path, e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Unique test counter for isolation between tests
    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Generate a unique test directory path to avoid conflicts
    fn unique_test_dir(prefix: &str) -> PathBuf {
        let counter = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let pid = std::process::id();
        std::env::temp_dir().join(format!("rch-cache-test-{}-{}-{}", prefix, pid, counter))
    }

    // === Cache Path Generation Tests ===

    #[test]
    fn test_cache_path() {
        println!("TEST START: test_cache_path");
        let path = cache_path("myproject", "abc123");
        assert!(path.to_string_lossy().contains("myproject/abc123"));
        assert!(path.to_string_lossy().contains("rch"));
        println!("TEST PASS: test_cache_path");
    }

    #[test]
    fn test_cache_path_simple() {
        println!("TEST START: test_cache_path_simple");
        let path = cache_path("proj", "hash");
        assert!(path.to_string_lossy().contains("proj/hash"));
        println!("TEST PASS: test_cache_path_simple");
    }

    #[test]
    fn test_cache_path_with_dots() {
        println!("TEST START: test_cache_path_with_dots");
        let path = cache_path("my.project", "abc.123");
        assert!(path.to_string_lossy().contains("my.project/abc.123"));
        println!("TEST PASS: test_cache_path_with_dots");
    }

    #[test]
    fn test_cache_path_with_dashes() {
        println!("TEST START: test_cache_path_with_dashes");
        let path = cache_path("my-project", "abc-123-def");
        assert!(path.to_string_lossy().contains("my-project/abc-123-def"));
        println!("TEST PASS: test_cache_path_with_dashes");
    }

    #[test]
    fn test_cache_path_with_underscores() {
        println!("TEST START: test_cache_path_with_underscores");
        let path = cache_path("my_project", "abc_123");
        assert!(path.to_string_lossy().contains("my_project/abc_123"));
        println!("TEST PASS: test_cache_path_with_underscores");
    }

    #[test]
    fn test_cache_path_hex_hash() {
        println!("TEST START: test_cache_path_hex_hash");
        let path = cache_path("project", "a1b2c3d4e5f6");
        assert!(path.to_string_lossy().contains("project/a1b2c3d4e5f6"));
        println!("TEST PASS: test_cache_path_hex_hash");
    }

    #[test]
    fn test_cache_path_long_hash() {
        println!("TEST START: test_cache_path_long_hash");
        let long_hash = "a".repeat(64);
        let path = cache_path("project", &long_hash);
        assert!(
            path.to_string_lossy()
                .contains(&format!("project/{}", long_hash))
        );
        println!("TEST PASS: test_cache_path_long_hash");
    }

    #[test]
    fn test_cache_path_empty_project() {
        println!("TEST START: test_cache_path_empty_project");
        let path = cache_path("", "hash123");
        assert!(path.to_string_lossy().ends_with("/hash123"));
        println!("TEST PASS: test_cache_path_empty_project");
    }

    #[test]
    fn test_cache_path_empty_hash() {
        println!("TEST START: test_cache_path_empty_hash");
        // Use cache_path_in with a known base to avoid platform-dependent cache dirs.
        let base = PathBuf::from("/tmp/rch-test");
        let path = cache_path_in(&base, "project", "");
        assert!(
            path.to_string_lossy().contains("project"),
            "path should contain project name: {:?}",
            path
        );
        println!("TEST PASS: test_cache_path_empty_hash");
    }

    #[test]
    fn test_cache_base_constant() {
        println!("TEST START: test_cache_base_constant");
        // Verify get_cache_base works
        let base = get_cache_base();
        assert!(base.to_string_lossy().contains("rch"));
        println!("TEST PASS: test_cache_base_constant");
    }

    // === Cache Hit/Miss Tests (file existence) ===

    #[test]
    fn test_cache_miss_nonexistent_path() {
        println!("TEST START: test_cache_miss_nonexistent_path");
        let path = cache_path("nonexistent_project_xyz", "nonexistent_hash");
        assert!(!path.exists(), "cache path should not exist");
        println!("TEST PASS: test_cache_miss_nonexistent_path");
    }

    #[tokio::test]
    async fn test_cache_hit_after_creation() {
        println!("TEST START: test_cache_hit_after_creation");
        let test_base = unique_test_dir("hit");
        let project = "testproj";
        let hash = "testhash";
        let cache_dir = test_base.join(project).join(hash);

        // Create cache directory
        fs::create_dir_all(&cache_dir).unwrap();

        // Verify it exists
        assert!(
            cache_dir.exists(),
            "cache directory should exist after creation"
        );
        assert!(cache_dir.is_dir(), "cache should be a directory");

        // Cleanup
        let _ = fs::remove_dir_all(&test_base);
        println!("TEST PASS: test_cache_hit_after_creation");
    }

    #[tokio::test]
    async fn test_cache_miss_after_removal() {
        println!("TEST START: test_cache_miss_after_removal");
        let test_base = unique_test_dir("miss");
        let project = "testproj";
        let hash = "testhash";
        let cache_dir = test_base.join(project).join(hash);

        // Create then remove
        fs::create_dir_all(&cache_dir).unwrap();
        assert!(cache_dir.exists());

        fs::remove_dir_all(&cache_dir).unwrap();
        assert!(!cache_dir.exists(), "cache should be gone after removal");

        // Cleanup
        let _ = fs::remove_dir_all(&test_base);
        println!("TEST PASS: test_cache_miss_after_removal");
    }

    // === Cache Eviction Tests (age-based cleanup) ===

    #[tokio::test]
    async fn test_cleanup_nonexistent_directory() {
        println!("TEST START: test_cleanup_nonexistent_directory");
        // cleanup_in() should handle nonexistent base directory gracefully
        let cache_base = unique_test_dir("cleanup-nonexistent");
        let result = cleanup_in(&cache_base, 0).await;
        assert!(
            result.is_ok(),
            "cleanup should succeed even if cache is empty"
        );
        println!("TEST PASS: test_cleanup_nonexistent_directory");
    }

    #[tokio::test]
    async fn test_cleanup_removes_old_caches() {
        println!("TEST START: test_cleanup_removes_old_caches");

        let cache_base = unique_test_dir("cleanup-old");
        fs::create_dir_all(&cache_base).unwrap();

        let project_name = format!("test-cleanup-{}", std::process::id());
        let project_dir = cache_base.join(&project_name);
        let hash_dir = project_dir.join("oldhash");

        // Create cache directory
        fs::create_dir_all(&hash_dir).unwrap();
        fs::write(hash_dir.join("data.txt"), "test data").unwrap();

        // Ensure the directory is older than our max_age=0 threshold.
        tokio::time::sleep(Duration::from_secs(2)).await;

        // With max_age=0, all caches should be removed
        let result = cleanup_in(&cache_base, 0).await;
        assert!(result.is_ok(), "cleanup should succeed");

        assert!(!hash_dir.exists(), "old cache should be removed");
        assert!(!project_dir.exists(), "empty project dir should be removed");

        let _ = fs::remove_dir_all(&cache_base);
        println!("TEST PASS: test_cleanup_removes_old_caches");
    }

    #[test]
    fn newest_descendant_mtime_reflects_deep_activity() {
        // Regression (bd-review-wkr-cache-mtime-toctou): a tree whose top-dir
        // mtime is old but which has a recent descendant must report the recent
        // mtime, so eviction keeps an actively-written tree instead of pruning it.
        let dir = unique_test_dir("newest-mtime");
        fs::create_dir_all(&dir).unwrap();
        let nested = dir.join("deep/sub");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("artifact.o"), "x").unwrap();

        let fresh = fs::metadata(nested.join("artifact.o"))
            .unwrap()
            .modified()
            .unwrap();

        // Even with an ancient top-dir baseline, the deep recent file wins.
        let newest = newest_descendant_mtime(&dir, SystemTime::UNIX_EPOCH);
        assert!(
            newest > SystemTime::UNIX_EPOCH,
            "must discover a descendant mtime"
        );
        assert!(newest >= fresh, "must reflect the newest descendant mtime");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_cleanup_keeps_recent_caches() {
        println!("TEST START: test_cleanup_keeps_recent_caches");

        let cache_base = unique_test_dir("cleanup-keep");
        fs::create_dir_all(&cache_base).unwrap();

        let project_name = format!("test-keep-{}", std::process::id());
        let project_dir = cache_base.join(&project_name);
        let hash_dir = project_dir.join("recenthash");

        // Create cache directory
        fs::create_dir_all(&hash_dir).unwrap();
        fs::write(hash_dir.join("data.txt"), "test data").unwrap();

        // Cleanup with 1000 hours max age (very generous, should keep recent)
        let result = cleanup_in(&cache_base, 1000).await;
        assert!(result.is_ok(), "cleanup should succeed");

        // The hash_dir should still exist (it was just created)
        assert!(hash_dir.exists(), "recent cache should not be removed");

        // Cleanup
        let _ = fs::remove_dir_all(&cache_base);
        println!("TEST PASS: test_cleanup_keeps_recent_caches");
    }

    #[tokio::test]
    async fn test_cleanup_removes_empty_project_dirs() {
        println!("TEST START: test_cleanup_removes_empty_project_dirs");

        let cache_base = unique_test_dir("cleanup-empty-project");
        fs::create_dir_all(&cache_base).unwrap();

        let project_name = format!("test-empty-{}", std::process::id());
        let project_dir = cache_base.join(&project_name);

        // Create empty project directory (no hash subdirs)
        fs::create_dir_all(&project_dir).unwrap();

        // With max_age=0, cleanup should try to remove empty project dir
        let result = cleanup_in(&cache_base, 0).await;
        assert!(result.is_ok(), "cleanup should succeed");

        assert!(!project_dir.exists(), "empty project dir should be removed");

        let _ = fs::remove_dir_all(&cache_base);
        println!("TEST PASS: test_cleanup_removes_empty_project_dirs");
    }

    // === Cache Corruption Recovery Tests ===

    #[tokio::test]
    async fn test_cleanup_handles_file_instead_of_dir() {
        println!("TEST START: test_cleanup_handles_file_instead_of_dir");

        let cache_base = unique_test_dir("cleanup-file-instead");
        fs::create_dir_all(&cache_base).unwrap();

        let project_name = format!("test-corrupt-{}", std::process::id());
        let project_path = cache_base.join(&project_name);

        // Create a file where a directory is expected
        fs::write(&project_path, "not a directory").unwrap();

        // Cleanup should not crash
        let result = cleanup_in(&cache_base, 0).await;
        assert!(result.is_ok(), "cleanup should handle file gracefully");

        // Cleanup
        let _ = fs::remove_dir_all(&cache_base);
        println!("TEST PASS: test_cleanup_handles_file_instead_of_dir");
    }

    #[tokio::test]
    async fn test_cleanup_handles_file_in_project_dir() {
        println!("TEST START: test_cleanup_handles_file_in_project_dir");

        let cache_base = unique_test_dir("cleanup-file-in-project");
        fs::create_dir_all(&cache_base).unwrap();

        let project_name = format!("test-file-in-proj-{}", std::process::id());
        let project_dir = cache_base.join(&project_name);

        fs::create_dir_all(&project_dir).unwrap();

        // Create a file where a hash directory is expected
        fs::write(project_dir.join("not_a_hash_dir"), "file content").unwrap();

        // Also create a valid hash dir
        let hash_dir = project_dir.join("validhash");
        fs::create_dir_all(&hash_dir).unwrap();

        // Cleanup should not crash on the file
        let result = cleanup_in(&cache_base, 0).await;
        assert!(result.is_ok(), "cleanup should handle mixed content");

        // Cleanup
        let _ = fs::remove_dir_all(&cache_base);
        println!("TEST PASS: test_cleanup_handles_file_in_project_dir");
    }

    #[tokio::test]
    async fn test_cleanup_handles_symlink() {
        println!("TEST START: test_cleanup_handles_symlink");

        #[cfg(unix)]
        {
            let cache_base = unique_test_dir("cleanup-symlink");
            fs::create_dir_all(&cache_base).unwrap();

            let project_name = format!("test-symlink-{}", std::process::id());
            let project_dir = cache_base.join(&project_name);

            fs::create_dir_all(&project_dir).unwrap();

            // Create a symlink
            let link_path = project_dir.join("link");
            let _ = std::os::unix::fs::symlink("/tmp", &link_path);

            // Cleanup should handle symlinks gracefully
            let result = cleanup_in(&cache_base, 0).await;
            assert!(result.is_ok(), "cleanup should handle symlinks");

            // Cleanup
            let _ = fs::remove_dir_all(&cache_base);
        }

        println!("TEST PASS: test_cleanup_handles_symlink");
    }

    #[tokio::test]
    async fn test_cleanup_handles_permission_errors_gracefully() {
        println!("TEST START: test_cleanup_handles_permission_errors_gracefully");

        // We can't easily create permission-denied scenarios without root
        // But we test that cleanup doesn't panic on general errors
        let cache_base = unique_test_dir("cleanup-permissions");
        let result = cleanup_in(&cache_base, 168).await; // Default 1 week
        assert!(result.is_ok(), "cleanup should succeed");

        println!("TEST PASS: test_cleanup_handles_permission_errors_gracefully");
    }

    // === Concurrent Cache Access Tests ===

    #[tokio::test]
    async fn test_concurrent_cleanup_calls() {
        println!("TEST START: test_concurrent_cleanup_calls");

        let cache_base = unique_test_dir("cleanup-concurrent");
        fs::create_dir_all(&cache_base).unwrap();

        let project_name = format!("test-concurrent-{}", std::process::id());
        let project_dir = cache_base.join(&project_name);

        // Create multiple hash dirs
        for i in 0..5 {
            let hash_dir = project_dir.join(format!("hash{}", i));
            fs::create_dir_all(&hash_dir).unwrap();
            fs::write(hash_dir.join("data.txt"), format!("data{}", i)).unwrap();
        }

        // Run multiple cleanups concurrently
        let cache_base_for_tasks = cache_base.clone();
        let handles: Vec<_> = (0..3)
            .map(|_| {
                let cache_base = cache_base_for_tasks.clone();
                tokio::spawn(async move { cleanup_in(&cache_base, 1000).await })
            })
            .collect();

        for handle in handles {
            let result = handle.await.unwrap();
            assert!(result.is_ok(), "concurrent cleanup should succeed");
        }

        // Cleanup
        let _ = fs::remove_dir_all(&cache_base);
        println!("TEST PASS: test_concurrent_cleanup_calls");
    }

    #[tokio::test]
    async fn test_cleanup_during_cache_creation() {
        println!("TEST START: test_cleanup_during_cache_creation");

        let cache_base = unique_test_dir("cleanup-race-create");
        fs::create_dir_all(&cache_base).unwrap();

        let project_name = format!("test-race-{}", std::process::id());
        let project_dir = cache_base.join(&project_name);

        // Start cleanup in background
        let cache_base_for_task = cache_base.clone();
        let cleanup_handle =
            tokio::spawn(async move { cleanup_in(&cache_base_for_task, 1000).await });

        // Simultaneously create a new cache
        let hash_dir = project_dir.join("newhash");
        fs::create_dir_all(&hash_dir).unwrap();
        fs::write(hash_dir.join("data.txt"), "new data").unwrap();

        // Wait for cleanup
        let result = cleanup_handle.await.unwrap();
        assert!(result.is_ok(), "cleanup should succeed during race");

        // Cleanup
        let _ = fs::remove_dir_all(&cache_base);
        println!("TEST PASS: test_cleanup_during_cache_creation");
    }

    #[tokio::test]
    async fn test_cleanup_empty_hash_then_nonempty_race() {
        println!("TEST START: test_cleanup_empty_hash_then_nonempty_race");

        // This tests the race condition comment in the code about
        // optimistically removing project dirs

        let cache_base = unique_test_dir("cleanup-race-empty");
        fs::create_dir_all(&cache_base).unwrap();

        let project_name = format!("test-race-empty-{}", std::process::id());
        let project_dir = cache_base.join(&project_name);

        // Create project dir only (no hash dirs)
        fs::create_dir_all(&project_dir).unwrap();

        // Cleanup should handle the empty project gracefully
        let result = cleanup_in(&cache_base, 0).await;
        assert!(result.is_ok(), "cleanup should handle empty project");

        // Cleanup
        let _ = fs::remove_dir_all(&cache_base);
        println!("TEST PASS: test_cleanup_empty_hash_then_nonempty_race");
    }

    // === Edge Cases ===

    #[tokio::test]
    async fn test_cleanup_max_age_zero() {
        println!("TEST START: test_cleanup_max_age_zero");
        let cache_base = unique_test_dir("cleanup-max-age-zero");
        let result = cleanup_in(&cache_base, 0).await;
        assert!(result.is_ok(), "max_age=0 should work");
        println!("TEST PASS: test_cleanup_max_age_zero");
    }

    #[tokio::test]
    async fn test_cleanup_max_age_large() {
        println!("TEST START: test_cleanup_max_age_large");
        let cache_base = unique_test_dir("cleanup-max-age-large");
        let result = cleanup_in(&cache_base, u64::MAX / 3600).await;
        assert!(result.is_ok(), "large max_age should work");
        println!("TEST PASS: test_cleanup_max_age_large");
    }

    #[tokio::test]
    async fn test_cleanup_max_age_one_hour() {
        println!("TEST START: test_cleanup_max_age_one_hour");
        let cache_base = unique_test_dir("cleanup-max-age-one-hour");
        let result = cleanup_in(&cache_base, 1).await;
        assert!(result.is_ok(), "1 hour max_age should work");
        println!("TEST PASS: test_cleanup_max_age_one_hour");
    }

    #[tokio::test]
    async fn test_cleanup_max_age_one_week() {
        println!("TEST START: test_cleanup_max_age_one_week");
        let cache_base = unique_test_dir("cleanup-max-age-one-week");
        let result = cleanup_in(&cache_base, 168).await; // 7 * 24 = 168 hours
        assert!(result.is_ok(), "1 week max_age should work");
        println!("TEST PASS: test_cleanup_max_age_one_week");
    }

    #[test]
    fn test_cache_path_unicode() {
        println!("TEST START: test_cache_path_unicode");
        let path = cache_path("проект", "хэш123");
        // Should handle unicode even if not recommended
        assert!(path.to_string_lossy().contains("проект"));
        println!("TEST PASS: test_cache_path_unicode");
    }

    #[test]
    fn test_cache_path_special_chars() {
        println!("TEST START: test_cache_path_special_chars");
        // Project names shouldn't have these, but test path construction.
        // Use cache_path_in with a known base to avoid platform-dependent cache dirs.
        let base = PathBuf::from("/tmp/rch-test");
        let path = cache_path_in(&base, "proj@123", "hash#456");
        assert_eq!(path, PathBuf::from("/tmp/rch-test/proj@123/hash#456"));
        println!("TEST PASS: test_cache_path_special_chars");
    }

    #[tokio::test]
    async fn test_cleanup_handles_nested_directories() {
        println!("TEST START: test_cleanup_handles_nested_directories");

        let cache_base = unique_test_dir("cleanup-nested");
        fs::create_dir_all(&cache_base).unwrap();

        let project_name = format!("test-nested-{}", std::process::id());
        let project_dir = cache_base.join(&project_name);
        let hash_dir = project_dir.join("hash");
        let nested_dir = hash_dir.join("target").join("debug").join("deps");

        // Create deeply nested structure
        fs::create_dir_all(&nested_dir).unwrap();
        fs::write(nested_dir.join("file.o"), "object file").unwrap();

        // Cleanup should handle nested dirs
        let result = cleanup_in(&cache_base, 0).await;
        assert!(result.is_ok(), "cleanup should handle nested directories");

        // Cleanup
        let _ = fs::remove_dir_all(&cache_base);
        println!("TEST PASS: test_cleanup_handles_nested_directories");
    }

    #[tokio::test]
    async fn test_cleanup_multiple_projects() {
        println!("TEST START: test_cleanup_multiple_projects");

        let cache_base = unique_test_dir("cleanup-multi-project");
        fs::create_dir_all(&cache_base).unwrap();

        let base_name = format!("test-multi-{}", std::process::id());

        // Create multiple project directories
        for i in 0..3 {
            let project_dir = cache_base.join(format!("{}-{}", base_name, i));
            let hash_dir = project_dir.join("hash");
            fs::create_dir_all(&hash_dir).unwrap();
            fs::write(hash_dir.join("data.txt"), "data").unwrap();
        }

        // Cleanup should process all projects
        let result = cleanup_in(&cache_base, 1000).await;
        assert!(result.is_ok(), "cleanup should handle multiple projects");

        // Cleanup
        let _ = fs::remove_dir_all(&cache_base);
        println!("TEST PASS: test_cleanup_multiple_projects");
    }

    #[tokio::test]
    async fn test_cleanup_multiple_hashes_per_project() {
        println!("TEST START: test_cleanup_multiple_hashes_per_project");

        let cache_base = unique_test_dir("cleanup-multi-hash");
        fs::create_dir_all(&cache_base).unwrap();

        let project_name = format!("test-multihash-{}", std::process::id());
        let project_dir = cache_base.join(&project_name);

        // Create multiple hash directories
        for i in 0..5 {
            let hash_dir = project_dir.join(format!("hash{:04x}", i));
            fs::create_dir_all(&hash_dir).unwrap();
            fs::write(hash_dir.join("Cargo.lock"), "lockfile").unwrap();
        }

        // Cleanup should handle multiple hashes
        let result = cleanup_in(&cache_base, 1000).await;
        assert!(result.is_ok(), "cleanup should handle multiple hashes");

        // Cleanup
        let _ = fs::remove_dir_all(&cache_base);
        println!("TEST PASS: test_cleanup_multiple_hashes_per_project");
    }
}
