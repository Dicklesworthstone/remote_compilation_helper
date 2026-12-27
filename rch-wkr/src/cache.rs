//! Project cache management.

#[cfg(unix)]
use anyhow::Result;
#[cfg(unix)]
pub(crate) use sizes::{on_network, on_tmpfs};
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

/// Linux discovery for one or more roots. The caller still owns the ordered root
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
    use std::collections::{HashMap, HashSet};
    use std::ffi::{OsStr, OsString};
    use std::io::{Read, Write};
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

    pub(super) const DIRECTORY: OFlags = OFlags::RDONLY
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

    pub(super) fn open_root(path: &Path) -> Result<(rustix::fd::OwnedFd, (u64, u64))> {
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

    // Match the shell walk's denied-child pruning and -ignore_readdir_race.
    // Only a name already returned by readdir can vanish harmlessly. The
    // configured roots are opened and revalidated separately, without this
    // exception. A replacement link or non-directory still aborts the walk.
    // NOTCONN is a FUSE mount whose process is gone. Nobody can look into it
    // until it is unmounted (bd-igg12).
    fn open_child(parent: &Dir, name: &std::ffi::CStr) -> rustix::io::Result<Option<Dir>> {
        let fd = parent.fd()?;
        match fs::accessat(
            fd,
            name,
            Access::READ_OK | Access::EXEC_OK,
            AtFlags::EACCESS | AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Err(Errno::ACCESS | Errno::PERM | Errno::NOENT | Errno::NOTCONN) => return Ok(None),
            result => result?,
        }
        match fs::openat(fd, name, DIRECTORY, Mode::empty()) {
            Err(Errno::NOENT | Errno::NOTCONN) => Ok(None),
            result => Dir::new(result?).map(Some),
        }
    }

    /// Listing a directory that is not in memory costs a read or two, and one
    /// reader waits for each: that took 7 of a sweep's 10 minutes on a busy
    /// worker. Its disk serves several reads at once. Eight finds listed 7 to
    /// 11 times as many directories per second as one on such a worker.
    const READERS: usize = 8;
    const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;

    struct Walk<'a> {
        roots: HashMap<&'a OsStr, (u64, u64)>,
        patterns: Vec<(&'a [u8], &'a [u8])>,
        queue: Mutex<Queue<'a>>,
        changed: Condvar,
    }

    /// Roots not started yet, and subtrees one reader left to the others. It
    /// holds an open directory per subtree, so it never grows past `READERS`.
    #[derive(Default)]
    struct Queue<'a> {
        roots: Vec<&'a Path>,
        subtrees: Vec<(PathBuf, Dir, usize)>,
        reading: usize,
        failed: Option<anyhow::Error>,
    }

    enum Work<'a> {
        Root(&'a Path),
        Subtree(PathBuf, Dir, usize),
    }

    #[derive(Default)]
    struct Found {
        candidates: Vec<u8>,
        directories: usize,
        /// Matching folders left out because their path holds a line break.
        skipped: usize,
        skipped_example: Option<PathBuf>,
    }

    /// Held while a reader works. Its end wakes the others, also after a
    /// panic, or they would wait for this reader forever.
    struct Reading<'w, 'a>(&'w Walk<'a>);

    impl Drop for Reading<'_, '_> {
        fn drop(&mut self) {
            let mut queue = self.0.queue();
            queue.reading -= 1;
            if std::thread::panicking() {
                queue
                    .failed
                    .get_or_insert_with(|| anyhow::anyhow!("discovery reader panicked"));
            }
            drop(queue);
            self.0.changed.notify_all();
        }
    }

    impl<'a> Walk<'a> {
        fn queue(&self) -> MutexGuard<'_, Queue<'a>> {
            self.queue.lock().unwrap_or_else(PoisonError::into_inner)
        }

        /// Read with up to `READERS` threads. One failure ends the walk.
        fn run(&self) -> Result<Found> {
            let mut found = std::thread::scope(|scope| {
                let others: Vec<_> = (1..READERS)
                    .map_while(|_| {
                        std::thread::Builder::new()
                            .spawn_scoped(scope, || self.read())
                            .ok()
                    })
                    .collect();
                let mut all = vec![Ok(self.read())];
                all.extend(others.into_iter().map(std::thread::ScopedJoinHandle::join));
                all
            })
            .into_iter()
            .collect::<std::thread::Result<Vec<Found>>>()
            .map_err(|_| anyhow::anyhow!("discovery reader panicked"))?;
            if let Some(error) = self.queue().failed.take() {
                return Err(error);
            }
            let mut all = found.pop().unwrap_or_default();
            for part in found {
                all.candidates.extend(part.candidates);
                all.directories += part.directories;
                all.skipped += part.skipped;
                all.skipped_example = all.skipped_example.or(part.skipped_example);
            }
            ensure!(
                all.candidates.len() < MAX_OUTPUT_BYTES,
                "discovery output too large"
            );
            Ok(all)
        }

        fn read(&self) -> Found {
            let mut found = Found::default();
            while let Some(work) = self.next() {
                let _reading = Reading(self);
                let result = match work {
                    Work::Root(path) => self.visit_root(path, &mut found),
                    Work::Subtree(path, dir, depth) => self
                        .visit(&path, dir, depth, &mut found)
                        .with_context(|| format!("walking {}", path.display())),
                };
                if let Err(error) = result {
                    self.queue().failed.get_or_insert(error);
                }
            }
            found
        }

        /// `None` once nothing is left and no reader can add anything.
        fn next(&self) -> Option<Work<'a>> {
            let mut queue = self.queue();
            loop {
                if queue.failed.is_some() {
                    return None;
                }
                let work = match queue.subtrees.pop() {
                    Some((path, dir, depth)) => Some(Work::Subtree(path, dir, depth)),
                    None => queue.roots.pop().map(Work::Root),
                };
                if work.is_some() {
                    queue.reading += 1;
                    return work;
                }
                if queue.reading == 0 {
                    return None;
                }
                queue = self
                    .changed
                    .wait(queue)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        }

        fn visit_root(&self, path: &Path, found: &mut Found) -> Result<()> {
            let Some(&identity) = self.roots.get(path.as_os_str()) else {
                return Ok(());
            };
            let Some(fd) = unless_gone(path, reopen(path, identity))? else {
                return Ok(());
            };
            if self.candidate(path, found)? {
                return Ok(());
            }
            self.visit(path, Dir::new(fd)?, super::inventory::BASE_DEPTH, found)
                .with_context(|| format!("walking {}", path.display()))
        }

        /// Leave a subtree to another reader, or give it back if they all
        /// have enough to do.
        fn leave(
            &self,
            path: PathBuf,
            dir: Dir,
            depth: usize,
        ) -> Result<Option<(PathBuf, Dir, usize)>> {
            let mut queue = self.queue();
            ensure!(queue.failed.is_none(), "another discovery reader failed");
            if queue.subtrees.len() >= READERS {
                return Ok(Some((path, dir, depth)));
            }
            queue.subtrees.push((path, dir, depth));
            drop(queue);
            self.changed.notify_one();
            Ok(None)
        }

        fn candidate(&self, path: &Path, found: &mut Found) -> Result<bool> {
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
            // One path per line cannot carry this one, so leave it out: a
            // folder that is not listed is kept. Failing here let one odd
            // folder stop all cleanup on its worker.
            if bytes.contains(&b'\n') || bytes.contains(&b'\r') {
                found.skipped += 1;
                found.skipped_example.get_or_insert_with(|| path.to_owned());
                return Ok(true);
            }
            ensure!(
                found.candidates.len() + bytes.len() < MAX_OUTPUT_BYTES,
                "discovery output too large"
            );
            found.candidates.extend_from_slice(bytes);
            found.candidates.push(b'\n');
            Ok(true)
        }

        fn visit(
            &self,
            parent: &Path,
            mut dir: Dir,
            depth: usize,
            found: &mut Found,
        ) -> Result<()> {
            found.directories += 1;
            while let Some(entry) = dir.next() {
                let entry = match entry {
                    // `open_child` can succeed without asking the process.
                    Err(Errno::NOTCONN) if !self.roots.contains_key(parent.as_os_str()) => break,
                    entry => entry?,
                };
                let name = entry.file_name();
                if matches!(name.to_bytes(), b"." | b"..") {
                    continue;
                }
                let kind = match entry.file_type() {
                    FileType::Unknown => {
                        match fs::statat(dir.fd()?, name, AtFlags::SYMLINK_NOFOLLOW) {
                            Err(Errno::NOENT) => continue,
                            result => FileType::from_raw_mode(result?.st_mode),
                        }
                    }
                    known => known,
                };
                if kind != FileType::Directory {
                    continue;
                }
                let path = parent.join(OsStr::from_bytes(name.to_bytes()));
                if self.roots.contains_key(path.as_os_str())
                    || self.candidate(&path, found)?
                    || depth == 1
                {
                    continue;
                }
                if let Some(child) = open_child(&dir, name)?
                    && let Some((path, child, depth)) = self.leave(path, child, depth - 1)?
                {
                    self.visit(&path, child, depth, found)?;
                }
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
            queue: Mutex::default(),
            changed: Condvar::new(),
        };
        let mut requested = HashSet::with_capacity(count);
        for record in records.split('\n') {
            ensure!(is_safe_gc_path(record), "invalid discovery root");
            ensure!(requested.insert(record), "duplicate discovery root");
            let path = Path::new(record);
            if let Some((_, identity)) = unless_gone(path, open_root(path))? {
                walk.roots.insert(path.as_os_str(), identity);
            }
        }
        ensure!(requested.len() == count, "incomplete discovery roots");
        walk.queue().roots = records.split('\n').map(Path::new).collect();
        let found = walk.run()?;
        report(&walk.roots, &found.candidates, output)?;
        if let Some(example) = &found.skipped_example {
            eprintln!(
                "RCH_GC_DISCOVERY_SKIPPED_PATH {} such as {example:?}",
                found.skipped
            );
        }
        Ok(found.directories)
    }

    /// Check every walked root once more, then write the candidates. Those of
    /// a root that has gone since are left out.
    fn report(
        roots: &HashMap<&OsStr, (u64, u64)>,
        candidates: &[u8],
        output: &mut impl Write,
    ) -> Result<()> {
        let mut gone = Vec::new();
        for (path, identity) in roots {
            let path = Path::new(path);
            if unless_gone(path, reopen(path, *identity))?.is_none() {
                gone.push(path);
            }
        }
        for line in candidates.split_inclusive(|byte| *byte == b'\n') {
            let path = Path::new(OsStr::from_bytes(line.strip_suffix(b"\n").unwrap_or(line)));
            if !gone.iter().any(|root| path.starts_with(root)) {
                output.write_all(line)?;
            }
        }
        output.flush()?;
        Ok(())
    }

    /// `None` when the root no longer exists. Builds delete their own mirrors
    /// while a sweep runs, and one worker's sweep names over 1,400 roots; the
    /// shell already skips a root missing when it resolves the list. A missing
    /// root holds nothing to collect. Every other failure, a root replaced by
    /// another directory or a link included, still ends the walk.
    fn unless_gone<T>(path: &Path, opened: Result<T>) -> Result<Option<T>> {
        match opened {
            Err(error) if error.downcast_ref() == Some(&Errno::NOENT) => Ok(None),
            result => result
                .map(Some)
                .with_context(|| format!("discovery root {}", path.display())),
        }
    }

    pub(super) fn reopen(path: &Path, expected: (u64, u64)) -> Result<rustix::fd::OwnedFd> {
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
        fn vanished_children_do_not_hide_other_entries_or_weaken_root_checks() {
            let base = tempfile::tempdir().unwrap().keep().canonicalize().unwrap();
            let child = base.join("child");
            let moved = base.join("moved");
            fs::create_dir_all(child.join(".rch-target")).unwrap();
            let mut parent = Dir::new(open_root(&base).unwrap().0).unwrap();
            let entry = parent
                .find_map(|entry| {
                    let entry = entry.unwrap();
                    (entry.file_name() == c"child").then_some(entry)
                })
                .unwrap();
            fs::rename(&child, &moved).unwrap();
            assert!(open_child(&parent, entry.file_name()).unwrap().is_none());
            assert!(open_root(&child).is_err());
            assert!(open_child(&parent, c"moved").unwrap().is_some());
            symlink(&moved, &child).unwrap();
            assert!(open_child(&parent, entry.file_name()).is_err());
            assert!(open_root(&child).is_err());
        }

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

        /// A test left such a folder on three workers, and none of them was
        /// cleaned until it was gone. The fixture is removed when this ends:
        /// workers with an older rch-wkr still fail on it.
        #[test]
        fn a_path_with_a_line_break_is_left_out_and_the_rest_is_listed() {
            let fixture = tempfile::tempdir().unwrap();
            let base = fixture.path().canonicalize().unwrap();
            let ordinary = base.join("dir-1/.rch-target-w-job-1");
            for dir in [
                ordinary.clone(),
                base.join("dir-7/a/.rch-target-w-job-\n"),
                base.join("dir-7/b/.rch-target-w-job-\r"),
                // Read line by line, this one names a folder outside the root.
                base.join("dir-8\n/elsewhere/.rch-target-w-job-2"),
            ] {
                fs::create_dir_all(dir).unwrap();
            }
            let args = ["1", ".rch-target-*-job-*"].map(OsString::from);
            let input = format!("{}\n", base.display());
            let mut output = Vec::new();
            run(&args, input.as_bytes(), &mut output).unwrap();
            assert_eq!(
                String::from_utf8(output).unwrap(),
                format!("{}\n", ordinary.display())
            );
        }

        #[test]
        fn one_failed_reader_ends_the_walk_for_all() {
            let fixture = tempfile::tempdir().unwrap();
            let base = fixture.path().canonicalize().unwrap();
            let roots: Vec<_> = (0..64)
                .map(|index| base.join(format!("dir-{index}")))
                .collect();
            for root in &roots {
                fs::create_dir_all(root.join("a/.rch-target-w-job-1")).unwrap();
            }
            let args = [".rch-target-*-job-*"].map(OsString::from);
            let walk = Walk {
                roots: roots
                    .iter()
                    .map(|root| {
                        let identity = open_root(root).unwrap().1;
                        // Root 7 is no longer the folder it was.
                        let identity = if root.ends_with("dir-7") {
                            (identity.0, identity.1 ^ 1)
                        } else {
                            identity
                        };
                        (root.as_os_str(), identity)
                    })
                    .collect(),
                patterns: args.iter().map(pattern).collect::<Result<_>>().unwrap(),
                queue: Mutex::default(),
                changed: Condvar::new(),
            };
            walk.queue().roots = roots.iter().map(PathBuf::as_path).collect();
            let error = walk.run().err().map(|error| format!("{error:#}"));
            assert!(
                error
                    .as_deref()
                    .is_some_and(|error| error.contains("discovery root changed")),
                "{error:?}"
            );

            // A reader that panics while another one waits for its work.
            let walk = Walk {
                roots: HashMap::new(),
                patterns: Vec::new(),
                queue: Mutex::default(),
                changed: Condvar::new(),
            };
            walk.queue().reading = 1;
            std::thread::scope(|scope| {
                let waiting = scope.spawn(|| walk.next().is_none());
                let panicked = scope
                    .spawn(|| {
                        let _reading = Reading(&walk);
                        panic!("planned");
                    })
                    .join();
                assert!(panicked.is_err());
                assert!(waiting.join().unwrap());
            });
            assert!(walk.queue().failed.is_some());
        }

        #[test]
        fn a_root_that_vanished_is_left_out_and_a_replaced_one_ends_the_walk() {
            let fixture = tempfile::tempdir().unwrap().keep().canonicalize().unwrap();
            let kept = fixture.join("kept ");
            let vanished = fixture.join("vanished");
            for root in [&kept, &vanished] {
                fs::create_dir_all(root.join(".rch-target")).unwrap();
            }
            let expected = format!("{}\n", kept.join(".rch-target").display());
            let args = ["2", ".rch-target"].map(OsString::from);
            let input = format!("{}\n{}\n", vanished.display(), kept.display());
            let (_, kept_identity) = open_root(&kept).unwrap();
            let (_, identity) = open_root(&vanished).unwrap();
            let roots = HashMap::from([
                (kept.as_os_str(), kept_identity),
                (vanished.as_os_str(), identity),
            ]);
            let candidates = format!("{}\n{expected}", vanished.join(".rch-target").display());
            let report = |output: &mut Vec<u8>| report(&roots, candidates.as_bytes(), output);

            // Gone before the walk, and gone between the walk and its report.
            fs::rename(&vanished, fixture.join("moved")).unwrap();
            let mut output = Vec::new();
            run(&args, input.as_bytes(), &mut output).unwrap();
            assert_eq!(output, expected.as_bytes());
            output.clear();
            report(&mut output).unwrap();
            assert_eq!(output, expected.as_bytes());

            // Another directory, then a link, at the same path.
            fs::create_dir(&vanished).unwrap();
            output.clear();
            let error = format!("{:#}", report(&mut output).unwrap_err());
            assert!(error.contains(vanished.to_str().unwrap()), "{error}");
            assert!(error.contains("discovery root changed"), "{error}");
            fs::rename(&vanished, fixture.join("replacement")).unwrap();
            symlink(&kept, &vanished).unwrap();
            assert!(report(&mut output).is_err());
            assert!(run(&args, input.as_bytes(), &mut output).is_err());
            assert!(output.is_empty());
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
            for other in [&alias, &moved] {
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

/// What each folder on stdin occupies, for the size limit of the periodic
/// sweep: `<mtime> <KiB> <path>`, the numbers `date -r` and `du -sk` give.
///
/// `du` asks for one entry after another, and on a network share every answer
/// is a round trip. One Mac's share held 1.1 million entries at about 950 a
/// second, so none of its sweeps ended within their 600 s (bd-fh4ww). Several
/// readers share the work here, also within one large folder, and a folder not
/// measured in full by the deadline gets no row, so the sweep leaves it alone.
#[cfg(unix)]
mod sizes {
    use anyhow::{Context as _, Result, ensure};
    use std::cmp::Reverse;
    use std::collections::HashSet;
    use std::ffi::OsString;
    use std::fs;
    use std::io::{BufRead, Write};
    use std::os::unix::fs::MetadataExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
    use std::time::{Duration, Instant};

    /// They mostly wait for the server. A local disk gets one reader: more
    /// would take it from the builds.
    const NETWORK_READERS: usize = 16;
    /// Cargo keeps most of a target's files in one folder.
    const BATCH: usize = 256;

    enum Step {
        List(PathBuf),
        Stat(Arc<Path>, Vec<OsString>),
    }

    struct Folder {
        path: String,
        modified: i64,
        blocks: u64,
        links: HashSet<(u64, u64)>,
        /// Steps still to do. At zero the folder is measured in full.
        open: usize,
    }

    #[derive(Default)]
    struct Work {
        folders: Vec<Folder>,
        /// Taken from the end, so one folder is finished before the next.
        steps: Vec<(usize, Step)>,
        running: usize,
        stopped: bool,
    }

    #[derive(Default)]
    struct Lane {
        work: Mutex<Work>,
        changed: Condvar,
    }

    impl Lane {
        fn work(&self) -> MutexGuard<'_, Work> {
            self.work.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }

    #[derive(Default)]
    struct Found {
        blocks: u64,
        linked: Vec<((u64, u64), u64)>,
        next: Vec<Step>,
    }

    /// What cannot be read is not counted, as with `du 2>/dev/null`. It makes
    /// the total smaller, and for a smaller total the sweep removes less.
    fn perform(step: Step) -> Found {
        let mut found = Found::default();
        match step {
            Step::List(directory) => {
                let directory: Arc<Path> = directory.into();
                let mut names: Vec<_> = fs::read_dir(&directory)
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|entry| entry.file_name())
                    .collect();
                while !names.is_empty() {
                    let batch = names.split_off(names.len().saturating_sub(BATCH));
                    found.next.push(Step::Stat(Arc::clone(&directory), batch));
                }
            }
            Step::Stat(directory, names) => {
                for name in names {
                    let path = directory.join(name);
                    let Ok(metadata) = fs::symlink_metadata(&path) else {
                        continue;
                    };
                    if !metadata.is_dir() && metadata.nlink() > 1 {
                        let file = (metadata.dev(), metadata.ino());
                        found.linked.push((file, metadata.blocks()));
                        continue;
                    }
                    found.blocks += metadata.blocks();
                    if metadata.is_dir() {
                        found.next.push(Step::List(path));
                    }
                }
            }
        }
        found
    }

    fn read(lane: &Lane) {
        let mut work = lane.work();
        loop {
            work = lane
                .changed
                .wait_while(work, |work| {
                    !work.stopped && work.steps.is_empty() && work.running > 0
                })
                .unwrap_or_else(PoisonError::into_inner);
            if work.stopped {
                return;
            }
            let Some((index, step)) = work.steps.pop() else {
                return;
            };
            work.running += 1;
            drop(work);
            let found = perform(step);
            work = lane.work();
            work.running -= 1;
            let folder = &mut work.folders[index];
            folder.open = folder.open + found.next.len() - 1;
            folder.blocks += found.blocks;
            for (file, blocks) in found.linked {
                if folder.links.insert(file) {
                    folder.blocks += blocks;
                }
            }
            let next = found.next.into_iter().map(|step| (index, step));
            work.steps.extend(next);
            lane.changed.notify_all();
        }
    }

    /// Oldest first, the order in which the size limit removes them.
    fn start(mut folders: Vec<Folder>, readers: usize) -> Arc<Lane> {
        folders.sort_by_key(|folder| Reverse(folder.modified));
        let steps = folders
            .iter()
            .enumerate()
            .map(|(index, folder)| (index, Step::List(PathBuf::from(&folder.path))))
            .collect();
        let lane = Arc::new(Lane {
            work: Mutex::new(Work {
                folders,
                steps,
                ..Work::default()
            }),
            changed: Condvar::new(),
        });
        for _ in 0..readers {
            let lane = Arc::clone(&lane);
            std::thread::spawn(move || read(&lane));
        }
        lane
    }

    /// Write a row for each folder measured in full by `deadline`. A reader
    /// that hangs on the share is not waited for: it ends with the process.
    fn finish(lane: &Lane, deadline: Instant, output: &mut impl Write) -> Result<usize> {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut work = lane
            .changed
            .wait_timeout_while(lane.work(), left, |work| {
                !work.steps.is_empty() || work.running > 0
            })
            .unwrap_or_else(PoisonError::into_inner)
            .0;
        work.stopped = true;
        lane.changed.notify_all();
        let mut unfinished = 0;
        for folder in &work.folders {
            if folder.open > 0 {
                unfinished += 1;
                continue;
            }
            let kib = folder.blocks.div_ceil(2);
            writeln!(output, "{} {kib} {}", folder.modified, folder.path)?;
        }
        Ok(unfinished)
    }

    /// Whether the path is known to lie on a share, so another host holds it.
    #[cfg(target_os = "linux")]
    pub(crate) fn on_network(path: &Path) -> bool {
        rustix::fs::statfs(path).is_ok_and(|fs| fs.f_type == rustix::fs::NFS_SUPER_MAGIC)
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn on_network(path: &Path) -> bool {
        const MNT_LOCAL: u32 = 0x1000;
        rustix::fs::statfs(path).is_ok_and(|fs| fs.f_flags & MNT_LOCAL == 0)
    }

    /// Whether the path is known to lie in memory, on a tmpfs.
    #[cfg(target_os = "linux")]
    pub(crate) fn on_tmpfs(path: &Path) -> bool {
        const TMPFS_MAGIC: rustix::fs::FsWord = 0x0102_1994;
        rustix::fs::statfs(path).is_ok_and(|fs| fs.f_type == TMPFS_MAGIC)
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn on_tmpfs(_: &Path) -> bool {
        false
    }

    fn folder(path: String) -> Option<Folder> {
        // Any cache can be gone since the sweep found it.
        let metadata = fs::symlink_metadata(&path).ok()?;
        metadata.is_dir().then(|| Folder {
            path,
            modified: metadata.mtime(),
            blocks: metadata.blocks(),
            links: HashSet::new(),
            open: 1,
        })
    }

    /// Returns how many folders were not measured in full.
    pub(super) fn run(
        limit: Duration,
        paths: impl BufRead,
        output: &mut impl Write,
    ) -> Result<usize> {
        let deadline = Instant::now() + limit;
        let (mut local, mut network) = (Vec::new(), Vec::new());
        for path in paths.lines() {
            let path = path.context("read the folders to measure")?;
            ensure!(
                Path::new(&path).is_absolute(),
                "folder to measure is not an absolute path"
            );
            let lane = if on_network(Path::new(&path)) {
                &mut network
            } else {
                &mut local
            };
            lane.extend(folder(path));
        }
        let lanes = [start(local, 1), start(network, NETWORK_READERS)];
        let mut unfinished = 0;
        for lane in &lanes {
            unfinished += finish(lane, deadline, output)?;
        }
        output.flush()?;
        Ok(unfinished)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::process::Command;

        const LONG: Duration = Duration::from_secs(300);

        #[test]
        fn sizes_equal_du_with_one_reader_and_with_many() {
            let fixture = tempfile::tempdir().unwrap();
            let outside = fixture.path().join("outside");
            fs::write(&outside, vec![1_u8; 900_000]).unwrap();
            let target = fixture.path().join("a target");
            let deps = target.join("debug/deps");
            fs::create_dir_all(&deps).unwrap();
            for index in 0..BATCH * 2 + 3 {
                fs::write(deps.join(format!("{index}.o")), vec![1_u8; index * 40]).unwrap();
            }
            // Counted once, as an executable in debug/ and debug/deps/ is.
            fs::write(deps.join("program"), vec![1_u8; 300_000]).unwrap();
            fs::hard_link(deps.join("program"), target.join("debug/program")).unwrap();
            // Its own size only, never what it points to.
            std::os::unix::fs::symlink(&outside, target.join("link")).unwrap();

            let path = target.to_str().unwrap().to_owned();
            let modified = fs::metadata(&target).unwrap().mtime();
            let du = || -> u64 {
                let du = Command::new("du").arg("-sk").arg(&target).output().unwrap();
                let du = String::from_utf8(du.stdout).unwrap();
                du.split_whitespace().next().unwrap().parse().unwrap()
            };
            // Some file systems settle a new file's blocks only when they
            // write it out, which can happen at any moment here.
            let check = |measure: &dyn Fn(&mut Vec<u8>) -> usize| {
                let (before, mut output) = (du(), Vec::new());
                assert_eq!(measure(&mut output), 0);
                let after = du();
                let output = String::from_utf8(output).unwrap();
                let kib: u64 = output
                    .strip_prefix(&format!("{modified} "))
                    .and_then(|row| row.strip_suffix(&format!(" {path}\n")))
                    .and_then(|kib| kib.parse().ok())
                    .unwrap_or_else(|| panic!("{output}"));
                let du = before.min(after)..=before.max(after);
                assert!(du.contains(&kib), "{kib} is not in {du:?}");
            };
            for readers in [1, NETWORK_READERS] {
                check(&|output| {
                    let lane = start(vec![folder(path.clone()).unwrap()], readers);
                    finish(&lane, Instant::now() + LONG, output).unwrap()
                });
            }
            let gone = fixture.path().join("gone");
            let list = format!("{}\n{path}\n", gone.display());
            check(&|output| run(LONG, list.as_bytes(), output).unwrap());
            assert!(run(LONG, "relative\n".as_bytes(), &mut Vec::new()).is_err());
        }

        #[test]
        fn a_folder_not_measured_in_time_gets_no_row_and_the_oldest_is_first() {
            let entry = |path: &str, modified, open| Folder {
                path: path.to_owned(),
                modified,
                blocks: 7,
                links: HashSet::new(),
                open,
            };
            // Nobody reads this lane, like one whose share stopped answering.
            let folders = vec![entry("/old", 10, 1), entry("/new", 30, 1)];
            let lane = start(folders, 0);
            {
                let mut work = lane.work();
                let (next, _) = work.steps.last().unwrap();
                let next = *next;
                assert_eq!(work.folders[next].path, "/old");
                work.folders[next].open = 0;
            }
            let mut output = Vec::new();
            let unfinished = finish(&lane, Instant::now(), &mut output).unwrap();
            assert_eq!(unfinished, 1);
            assert_eq!(String::from_utf8(output).unwrap(), "10 4 /old\n");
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

    /// Project state is never a GC candidate. Keep these records separate
    /// from the target inventory, even on a worker with no active builds.
    #[cfg(target_os = "linux")]
    mod mirror_state {
        use super::super::discovery::{DIRECTORY, open_root, reopen};
        use super::Budget;
        use anyhow::{Context as _, Result, ensure};
        use rch_common::gc_roots::{
            MIRROR_STATE_MAX_ENTRIES, MIRROR_STATE_NAMES, MIRROR_STATE_VERSION, MirrorStateEntry,
            MirrorStateInventory,
        };
        use rustix::fd::{AsFd as _, BorrowedFd, OwnedFd};
        use rustix::fs::{self, AtFlags, Dir, FileType, Mode, ResolveFlags, Stat};
        use rustix::io::Errno;
        use std::collections::HashSet;
        use std::io::Write;
        use std::path::Path;
        use std::time::{SystemTime, UNIX_EPOCH};

        fn optional(parent: BorrowedFd<'_>, name: &str) -> Result<Option<Stat>> {
            match fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
                Err(Errno::NOENT) => Ok(None),
                result => Ok(Some(result?)),
            }
        }

        fn directory(info: &Stat) -> bool {
            FileType::from_raw_mode(info.st_mode) == FileType::Directory
        }

        fn verify(before: &Stat, after: &Stat) -> Result<()> {
            ensure!(
                (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino),
                "mirror directory changed during inventory"
            );
            Ok(())
        }

        fn child(
            parent: BorrowedFd<'_>,
            name: impl rustix::path::Arg,
            expected: &Stat,
        ) -> Result<OwnedFd> {
            let fd = fs::openat2(
                parent,
                name,
                DIRECTORY,
                Mode::empty(),
                ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
            )?;
            verify(expected, &fs::fstat(&fd)?)?;
            Ok(fd)
        }

        #[derive(Default)]
        struct Usage {
            bytes: u64,
            newest: u64,
            links: HashSet<u64>,
        }

        impl Usage {
            fn count(&mut self, info: &Stat) -> Result<()> {
                if !directory(info) && info.st_nlink > 1 && !self.links.insert(info.st_ino) {
                    return Ok(());
                }
                let bytes = u64::try_from(info.st_blocks)?
                    .checked_mul(512)
                    .context("invalid allocated block count")?;
                self.bytes = self
                    .bytes
                    .checked_add(bytes)
                    .context("mirror size overflow")?;
                self.newest = self
                    .newest
                    .max(u64::try_from(info.st_mtime.max(info.st_ctime)).unwrap_or_default());
                Ok(())
            }

            fn walk(&mut self, fd: OwnedFd, budget: &mut Budget, depth: usize) -> Result<()> {
                ensure!(depth <= 128, "mirror state depth bound exceeded");
                let before = fs::fstat(&fd)?;
                self.count(&before)?;
                let mut dir = Dir::new(fd)?;
                while let Some(entry) = dir.next() {
                    budget.entry()?;
                    let entry = entry?;
                    let name = entry.file_name();
                    if matches!(name.to_bytes(), b"." | b"..") {
                        continue;
                    }
                    let parent = dir.fd()?;
                    let info = fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
                    ensure!(
                        info.st_dev == before.st_dev,
                        "mirror state crosses filesystems"
                    );
                    if directory(&info) {
                        self.walk(child(parent, name, &info)?, budget, depth + 1)?;
                        verify(&info, &fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?)?;
                    } else {
                        self.count(&info)?;
                    }
                }
                let after = fs::fstat(dir.fd()?)?;
                ensure!(
                    (before.st_ctime, before.st_ctime_nsec)
                        == (after.st_ctime, after.st_ctime_nsec),
                    "mirror state contents changed during inventory"
                );
                Ok(())
            }
        }

        pub(super) fn run(root: &Path, output: &mut impl Write, budget: &mut Budget) -> Result<()> {
            let requested = root.to_str().context("mirror root is not UTF-8")?;
            ensure!(
                MirrorStateInventory::valid_root(requested),
                "invalid mirror root"
            );
            budget.check()?;
            let (fd, identity) = open_root(root)?;
            let mut projects = Dir::new(fd)?;
            let protected = optional(projects.fd()?, ".sbh-protect")?.is_some();
            let mut projects_scanned = 0;
            let mut entries = Vec::new();
            while let Some(entry) = projects.next() {
                budget.entry()?;
                let entry = entry?;
                let name = entry.file_name();
                if matches!(name.to_bytes(), b"." | b".." | b".git") {
                    continue;
                }
                let parent = projects.fd()?;
                let info = fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
                if !directory(&info) {
                    continue;
                }
                let project = name.to_str()?;
                if project.starts_with(".rch-")
                    || rch_common::job_results::is_retention_basename(project)
                {
                    continue;
                }
                ensure!(
                    MirrorStateInventory::valid_project(project),
                    "invalid project name"
                );
                let project_fd = child(parent, name, &info)?;
                let base = project_fd.as_fd();
                projects_scanned += 1;
                for state in MIRROR_STATE_NAMES {
                    let Some(tree) = optional(base, state)?.filter(directory) else {
                        continue;
                    };
                    ensure!(
                        entries.len() < MIRROR_STATE_MAX_ENTRIES,
                        "too many mirror state directories"
                    );
                    let state_fd = child(base, state, &tree)?;
                    let sbh_protected = protected
                        || optional(base, ".sbh-protect")?.is_some()
                        || optional(state_fd.as_fd(), ".sbh-protect")?.is_some();
                    let mut usage = Usage::default();
                    usage
                        .walk(state_fd, budget, 0)
                        .with_context(|| format!("measuring {project}/{state}"))?;
                    verify(&tree, &fs::statat(base, state, AtFlags::SYMLINK_NOFOLLOW)?)?;
                    entries.push(MirrorStateEntry {
                        project: project.to_owned(),
                        name: state.to_owned(),
                        allocated_bytes: usage.bytes,
                        newest_change_unix: usage.newest,
                        git_marker: optional(base, ".git")?.is_some(),
                        sbh_protected,
                    });
                }
                verify(&info, &fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?)?;
            }
            reopen(root, identity)?;
            entries.sort_unstable_by(|a, b| {
                b.allocated_bytes
                    .cmp(&a.allocated_bytes)
                    .then(a.project.cmp(&b.project))
                    .then(a.name.cmp(&b.name))
            });
            let inventory = MirrorStateInventory {
                schema_version: MIRROR_STATE_VERSION,
                root: requested.into(),
                projects_scanned,
                observed_at_unix: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
                entries,
            };
            inventory.validate(requested).map_err(anyhow::Error::msg)?;
            let mut record = serde_json::to_string(&inventory)?;
            record.push('\n');
            budget.emit(output, &record)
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
        #[cfg(unix)]
        if let [operation, seconds] = arguments
            && operation == "sizes"
        {
            let seconds: u32 = seconds
                .to_str()
                .and_then(|seconds| seconds.parse().ok())
                .context("sizes needs its limit in seconds")?;
            let limit = Duration::from_secs(seconds.into());
            let unfinished = super::sizes::run(limit, std::io::stdin().lock(), output)?;
            if unfinished > 0 {
                eprintln!("RCH_REAP_UNMEASURED folders={unfinished}");
            }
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
        #[cfg(target_os = "linux")]
        if let [operation, root] = arguments
            && operation == "mirror-state"
        {
            return mirror_state::run(Path::new(root), output, budget);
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

        #[cfg(target_os = "linux")]
        #[test]
        fn mirror_state_counts_physical_blocks_and_stays_inside_named_trees() {
            use rch_common::gc_roots::MirrorStateInventory;
            use std::os::unix::fs::{MetadataExt as _, symlink};
            let fixture = fixture();
            let root = fixture.path().join("projects");
            let project = root.join("my crate");
            let state = project.join(".ntm");
            let nested = state.join("data");
            fs::create_dir_all(&nested).unwrap();
            fs::write(project.join(".git"), "gitdir: elsewhere").unwrap();
            fs::write(state.join(".sbh-protect"), "").unwrap();
            let file = nested.join("artifact");
            fs::write(&file, [1; 8192]).unwrap();
            fs::hard_link(&file, state.join("alias")).unwrap();
            let sparse = nested.join("sparse");
            fs::File::create_new(&sparse)
                .unwrap()
                .set_len(1 << 30)
                .unwrap();
            let outside = fixture.path().join("outside");
            fs::create_dir_all(outside.join(".ntm")).unwrap();
            fs::write(outside.join(".ntm/unrelated"), [9; 16384]).unwrap();
            symlink(&outside, root.join("alias")).unwrap();
            symlink(&outside, project.join(".mtdt")).unwrap();
            symlink(&outside, nested.join("link")).unwrap();
            for decoy in [
                "my crate/.ntm.old",
                "my crate/deep/.ntm",
                ".rch-target/.ntm",
                "p.rch-job-results-0123456789abcdef0123456789abcdef/.ntm",
            ] {
                fs::create_dir_all(root.join(decoy)).unwrap();
            }
            fs::create_dir_all(root.join("other/.beads-recovery")).unwrap();
            let args = ["mirror-state".into(), root.as_os_str().to_owned()];
            let mut output = Vec::new();
            run(&args, &mut output).unwrap();
            let inventory = MirrorStateInventory::parse(
                std::str::from_utf8(&output).unwrap(),
                root.to_str().unwrap(),
            )
            .unwrap();
            assert_eq!(inventory.projects_scanned, 2);
            assert_eq!(inventory.entries.len(), 2);
            let first = &inventory.entries[0];
            assert_eq!(
                (first.project.as_str(), first.name.as_str()),
                ("my crate", ".ntm")
            );
            assert!(first.git_marker && first.sbh_protected);
            let stats = [
                &state,
                &nested,
                &file,
                &sparse,
                &nested.join("link"),
                &state.join(".sbh-protect"),
            ]
            .map(|path| fs::symlink_metadata(path).unwrap());
            assert_eq!(
                first.allocated_bytes,
                stats.iter().map(|m| m.blocks() * 512).sum::<u64>()
            );
            assert_eq!(
                first.newest_change_unix,
                stats
                    .iter()
                    .map(|m| m.ctime().max(m.mtime()) as u64)
                    .max()
                    .unwrap()
            );
            let other = &inventory.entries[1];
            assert_eq!(other.name, ".beads-recovery");
            assert!(!other.git_marker && !other.sbh_protected);
            fs::write(root.join(".sbh-protect"), "").unwrap();
            let mut protected = Vec::new();
            run(&args, &mut protected).unwrap();
            let protected = MirrorStateInventory::parse(
                std::str::from_utf8(&protected).unwrap(),
                root.to_str().unwrap(),
            )
            .unwrap();
            assert_eq!(protected.entries.len(), 2);
            assert!(protected.entries.iter().all(|tree| tree.sbh_protected));
            assert_eq!(fs::read(&file).unwrap(), [1; 8192]);
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn mirror_state_refuses_changed_scope_and_exhausted_scans_without_partial_json() {
            use std::os::unix::fs::symlink;
            let fixture = fixture();
            let root = fixture.path().join("projects");
            let tree = root.join("project/.mtdt");
            fs::create_dir_all(&tree).unwrap();
            let alias = fixture.path().join("alias");
            symlink(&root, &alias).unwrap();
            for invalid in [
                alias,
                root.join("missing"),
                root.join(".."),
                PathBuf::from("/"),
            ] {
                let mut output = Vec::new();
                assert!(
                    run(
                        &["mirror-state".into(), invalid.into_os_string()],
                        &mut output
                    )
                    .is_err()
                );
                assert!(output.is_empty());
            }
            let args = ["mirror-state".into(), root.into_os_string()];
            for mut budget in [
                Budget {
                    deadline: Instant::now(),
                    ..Default::default()
                },
                Budget {
                    entries_left: 1,
                    ..Default::default()
                },
                Budget {
                    output_left: 1,
                    ..Default::default()
                },
            ] {
                let mut output = Vec::new();
                assert!(run_with_budget(&args, &mut output, &mut budget).is_err());
                assert!(output.is_empty());
            }
            assert!(run(&args, &mut &mut [0_u8; 1][..]).is_err());
            fs::create_dir_all(tree.join("d/".repeat(129))).unwrap();
            let mut output = Vec::new();
            assert!(run(&args, &mut output).is_err());
            assert!(output.is_empty());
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
