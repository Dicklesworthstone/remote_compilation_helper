//! Project cache management.

#[cfg(unix)]
use anyhow::Result;
use std::path::Path;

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
            (1..=rch_common::stale_target_reap::MAX_DISCOVERY_ROOTS).contains(&count)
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

#[cfg(unix)]
#[derive(Clone, Copy)]
pub(crate) enum CacheScope {
    TransferJobs,
    TransferCaches,
    Explicit,
}

/// Validate the entire batch before starting a collection. In particular,
/// a project name and a directory two levels below a shared user cache
/// never establish ownership of a build target.
#[cfg(unix)]
fn cache_targets(
    scope: CacheScope,
    idle_minutes: u64,
    paths: &[String],
) -> Result<Vec<rch_common::stale_target_reap::GcCollectTarget>> {
    use anyhow::{Context as _, ensure};
    use rch_common::stale_target_reap::{
        GcClass, GcCollectTarget, MIN_CARGO_CACHE_IDLE_MINUTES, MIN_POOLED_IDLE_MINUTES,
        idle_minutes_from_hours, is_safe_gc_path,
    };

    ensure!(
        !paths.is_empty(),
        "provide an absolute path to each managed cache"
    );
    let mut targets = Vec::with_capacity(paths.len());
    for path in paths {
        ensure!(is_safe_gc_path(path), "invalid cache candidate {path:?}");
        let class = GcClass::from_path(path);
        let floor = match (scope, class) {
            (CacheScope::TransferJobs | CacheScope::Explicit, GcClass::PerJob) => {
                idle_minutes_from_hours(1)
            }
            (CacheScope::TransferCaches | CacheScope::Explicit, GcClass::Pooled) => {
                MIN_POOLED_IDLE_MINUTES
            }
            (CacheScope::TransferCaches | CacheScope::Explicit, GcClass::CargoCache) => {
                MIN_CARGO_CACHE_IDLE_MINUTES
            }
            _ => anyhow::bail!("cache candidate outside cleanup scope: {path:?}"),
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
        let name = physical.to_str().context("non-UTF-8 cache path")?;
        ensure!(
            GcClass::from_path(name) == class,
            "protected cache path: {physical:?}"
        );
        targets.push(GcCollectTarget {
            path: name.to_owned(),
            idle_minutes,
            trigger: class.trigger(),
        });
    }

    Ok(targets)
}

/// Run the same whole-tree age, process, handle, retention and claim checks
/// for an operator's explicit targets and a transfer's shallow age filter.
#[cfg(unix)]
pub(crate) fn collect_idle_caches(
    scope: CacheScope,
    idle_minutes: u64,
    paths: &[String],
) -> Result<()> {
    use anyhow::{Context as _, ensure};
    use rch_common::stale_target_reap::collect_transfer_paths_command;
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let targets = cache_targets(scope, idle_minutes, paths)?;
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

/// Refresh the directory itself. A caller can already own any name inside
/// it, including a FIFO, hard link or symlink named .rch_last_used.
pub(crate) fn touch_project(workdir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    let directory = {
        use rustix::fs::{Mode, OFlags, open};
        std::fs::File::from(open(
            workdir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )?)
    };
    #[cfg(windows)]
    let directory = {
        use std::os::windows::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .access_mode(0x180) // FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES
            .custom_flags(0x0200_0000) // FILE_FLAG_BACKUP_SEMANTICS
            .open(workdir)?
    };
    #[cfg(not(any(unix, windows)))]
    let directory = std::fs::File::open(workdir)?;
    if !directory.metadata()?.is_dir() {
        return Err(std::io::ErrorKind::NotADirectory.into());
    }
    directory.set_modified(std::time::SystemTime::now())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn explicit_cleanup_validates_each_class_and_preserves_the_requested_window() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project @ λ");
        let alias = root.path().join("alias");
        fs::create_dir(&project).unwrap();
        std::os::unix::fs::symlink(&project, &alias).unwrap();
        let mut paths = Vec::new();
        for name in [
            ".rch-target-w-job-123",
            ".rch-target-w-pid-4-suffix",
            ".rch-target-w-pool-abc",
            ".rch-target",
            "rch-cargo-cache-w",
        ] {
            fs::create_dir(project.join(name)).unwrap();
            paths.push(alias.join(name).to_str().unwrap().to_owned());
        }

        let batch = cache_targets(CacheScope::Explicit, 10_080, &paths).unwrap();
        assert_eq!(batch.len(), paths.len());
        for (target, supplied) in batch.iter().zip(&paths) {
            assert_eq!(
                Path::new(&target.path),
                Path::new(supplied).canonicalize().unwrap()
            );
            assert_eq!(target.idle_minutes, 10_080);
        }
        assert_eq!(
            batch.iter().map(|t| t.trigger).collect::<Vec<_>>(),
            ["ttl", "ttl", "pooled-ttl", "pooled-ttl", "cache-ttl"]
        );
        for (i, path) in paths.iter().enumerate() {
            let one = std::slice::from_ref(path);
            let floor = if i < 2 { 60 } else { 1440 };
            assert!(cache_targets(CacheScope::Explicit, floor, one).is_ok());
            assert!(cache_targets(CacheScope::Explicit, floor - 1, one).is_err());
            assert_eq!(
                cache_targets(CacheScope::TransferJobs, floor, one).is_ok(),
                i < 2
            );
            assert_eq!(
                cache_targets(CacheScope::TransferCaches, floor, one).is_ok(),
                i >= 2
            );
        }
    }

    #[test]
    fn cleanup_requires_physical_owned_targets_even_through_parent_aliases() {
        let root = tempfile::tempdir().unwrap();
        let base = root.path();
        let state = base.join("rabs-state");
        let alias = base.join("alias");
        fs::create_dir_all(state.join(".rch-target")).unwrap();
        std::os::unix::fs::symlink(&state, &alias).unwrap();
        fs::create_dir(base.join("abc123")).unwrap();
        fs::write(base.join(".rch-target"), b"ordinary file").unwrap();
        std::os::unix::fs::symlink(&state, base.join(".rch-target-w-job-1")).unwrap();
        assert!(cache_targets(CacheScope::Explicit, 1440, &[]).is_err());
        for path in [
            base.join("abc123"),
            base.join(".rch-target"),
            base.join(".rch-target-w-job-1"),
            base.join(".rch-target-w-job-missing"),
            alias.join(".rch-target"),
            state.join(".rch-target"),
            base.join("dir/../.rch-target"),
            Path::new("relative/.rch-target").to_owned(),
        ] {
            let supplied = path.to_str().unwrap().to_owned();
            assert!(
                cache_targets(CacheScope::Explicit, 1440, &[supplied]).is_err(),
                "{path:?}"
            );
        }
        assert_eq!(
            fs::read(base.join(".rch-target")).unwrap(),
            b"ordinary file"
        );
    }
}
