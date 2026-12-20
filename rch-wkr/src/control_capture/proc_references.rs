//! Produce pathname evidence for the checked GC snapshot writer on Linux.

use rch_common::process_identity::{ProcessObservation, observe_process};
use rch_common::stale_target_reap::GcCensusBlocker;
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(super) fn capture() -> io::Result<i32> {
    if !matches!(
        observe_process(std::process::id()),
        ProcessObservation::Present(_)
    ) {
        return Err(io::Error::other(
            "procfs does not identify the observer's PID namespace",
        ));
    }
    check_proc_mount(&fs::read_to_string("/proc/self/mountinfo")?)?;
    let mut paths = References {
        output: io::BufWriter::new(io::stdout().lock()),
        seen: HashSet::new(),
        read_link: |link| fs::read_link(link),
    };
    let processes = fs::read_dir("/proc")?.filter_map(|entry| match entry {
        Ok(entry) => decimal_id(&entry.file_name()).map(|pid| Ok((entry.path(), pid))),
        Err(error) => Some(Err(error)),
    });
    scan_processes(
        processes,
        &mut paths,
        |pid| observe_process(pid) == ProcessObservation::Absent,
        &mut io::stderr().lock(),
    )?;
    paths.output.flush()?;
    Ok(0)
}

// A procfs which silently removes foreign PIDs cannot certify a complete
// inventory even if every visible read succeeded. A bind over a numeric
// process directory or any of its children can similarly mask references.
fn check_proc_mount(info: &str) -> io::Result<()> {
    let mut found = false;
    for line in info.lines() {
        let (mount, filesystem) = line
            .split_once(" - ")
            .ok_or_else(|| io::Error::other("invalid proc mount inventory"))?;
        let fields: Vec<_> = mount.split_ascii_whitespace().collect();
        let Some(point) = fields.get(4).copied() else {
            return Err(io::Error::other("missing mount point"));
        };
        if point == "/proc" {
            let mut fs = filesystem.split_ascii_whitespace();
            if found || fields.get(3) != Some(&"/") || fs.next() != Some("proc") {
                return Err(io::Error::other("ambiguous procfs mount"));
            }
            let options = fs
                .nth(1)
                .ok_or_else(|| io::Error::other("missing procfs options"))?;
            if options.split(',').any(|opt| {
                opt.starts_with("hidepid=") && !matches!(opt, "hidepid=off" | "hidepid=0")
            }) {
                return Err(io::Error::other("procfs process visibility is restricted"));
            }
            found = true;
        } else if point
            .strip_prefix("/proc/")
            .and_then(|p| p.split('/').next())
            .is_some_and(|name| decimal_id(OsStr::new(name)).is_some())
        {
            return Err(io::Error::other("a process directory has a nested mount"));
        }
    }
    if !found {
        return Err(io::Error::other("procfs mount missing"));
    }
    Ok(())
}

fn decimal_id(value: &OsStr) -> Option<u32> {
    let value = value.to_str()?;
    (!value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
        .then(|| value.parse().ok())
        .flatten()
}

fn disappeared(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(nix::libc::ESRCH)
}

// procfs answers EACCES, not ENOENT, when the kernel releases a task between
// the lookup of its cwd, root or fd entry and the read: the access check then
// finds no task. On a non-root worker, reads of a churning thread failed with
// EACCES 176 times in ~144,000 failures, and its task directory was gone
// after every one.
fn released(error: &io::Error) -> bool {
    disappeared(error) || error.kind() == io::ErrorKind::PermissionDenied
}

// A directory entry returned by readdir can vanish before readlink. Check
// both observations. EACCES for a single entry is never absence by itself.
fn vanished_entry(path: &Path, error: &io::Error) -> bool {
    disappeared(error) && fs::symlink_metadata(path).is_err_and(|e| disappeared(&e))
}

// A task that failed with a release symptom is absent only once its whole
// task directory is gone. A denial for a task that is still listed refuses.
fn vanished_task(task: &Path, error: &io::Error) -> bool {
    released(error) && fs::symlink_metadata(task).is_err_and(|e| disappeared(&e))
}

struct References<W> {
    output: W,
    // Bound memory on large workers. Additional paths are still emitted.
    seen: HashSet<OsString>,
    // Always `fs::read_link` in production. Tests substitute procfs answers
    // that a fixture tree cannot give a privileged reader, such as EACCES.
    read_link: fn(&Path) -> io::Result<PathBuf>,
}

impl<W: Write> References<W> {
    fn link(&mut self, link: &Path) -> io::Result<()> {
        let target = (self.read_link)(link)?;
        if !target.is_absolute() {
            return Ok(()); // sockets, pipes and anonymous inodes
        }
        let target = target.as_os_str();
        if target.as_bytes().contains(&b'\n') {
            return Err(io::Error::other(
                "proc reference cannot be framed as one pathname",
            ));
        }
        if !self.seen.contains(target) {
            self.output.write_all(target.as_bytes())?;
            self.output.write_all(b"\n")?;
            if self.seen.len() < 4096 {
                self.seen.insert(target.to_owned());
            }
        }
        Ok(())
    }

    // A listed descriptor that answers ENOENT was closed, but its number can
    // be reused before the confirming lstat lists it again. cass on csd opens
    // and closes files on many threads, and its 78 tasks share one table, so
    // every rescan of the whole process met another such reuse until the
    // census refused a live process (bd-vajtd). Read that descriptor again:
    // an open one yields its current target (evidence is only added), and
    // only two agreeing absences skip it. One that never settles refuses.
    fn descriptor(&mut self, path: &Path) -> io::Result<()> {
        let mut rereads = DESCRIPTOR_REREADS;
        loop {
            match self.link(path) {
                Err(error) if vanished_entry(path, &error) => return Ok(()),
                Err(error) if disappeared(&error) && rereads > 0 => rereads -= 1,
                result => return result,
            }
        }
    }
}

fn scan_task<W: Write>(task: &Path, paths: &mut References<W>) -> io::Result<()> {
    paths.link(&task.join("cwd"))?;
    paths.link(&task.join("root"))?;
    for fd in fs::read_dir(task.join("fd"))? {
        paths.descriptor(&fd?.path())?;
    }
    Ok(())
}

// An exiting thread loses its cwd, root and descriptors while procfs still
// lists its task, an exiting group leader still reads as running, and a task
// released mid-read answers EACCES. Each gap settles within moments into
// complete evidence or confirmed absence, so rescan before refusing. A gap
// that outlasts this budget, such as a real permission denial, still refuses.
const SETTLE_DELAYS_MS: [u64; 8] = [1, 2, 4, 8, 16, 32, 64, 128];

// Immediate rereads of one listed descriptor whose number was reused.
const DESCRIPTOR_REREADS: u32 = 8;

fn scan_process_once<W: Write>(
    process: &Path,
    pid: u32,
    paths: &mut References<W>,
) -> io::Result<()> {
    let mut saw_leader = false;
    for task in fs::read_dir(process.join("task"))? {
        let task = task?;
        let tid =
            decimal_id(&task.file_name()).ok_or_else(|| io::Error::other("invalid task ID"))?;
        saw_leader |= tid == pid;
        let path = task.path();
        if let Err(error) = scan_task(&path, paths)
            && (tid == pid || !vanished_task(&path, &error))
        {
            return Err(error);
        }
    }
    if !saw_leader {
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok(())
}

/// Retry unresolved PIDs together. Sleeping 255 ms per inaccessible process
/// would exhaust the snapshot deadline on an ordinary multi-user host.
fn scan_processes<W: Write>(
    processes: impl IntoIterator<Item = io::Result<(PathBuf, u32)>>,
    paths: &mut References<W>,
    absent: impl Fn(u32) -> bool,
    diagnostics: &mut impl Write,
) -> io::Result<()> {
    let mut first_failure = None;
    let mut pending = Vec::new();
    let mut visit = |(process, pid): (PathBuf, u32), retry: bool, pending: &mut Vec<_>| {
        let Err(error) = scan_process_once(&process, pid, paths) else {
            return;
        };
        // Only a missing entry plus confirmed group absence can clear a PID.
        // A permission denial, including one for a session process, never can.
        if disappeared(&error) && absent(pid) {
            return;
        }
        if retry && released(&error) {
            pending.push((process, pid));
            return;
        }
        first_failure
            .get_or_insert_with(|| io::Error::new(error.kind(), format!("/proc/{pid}: {error}")));
        let comm = fs::read(process.join("comm")).ok().map(|bytes| {
            String::from_utf8_lossy(bytes.strip_suffix(b"\n").unwrap_or(&bytes)).into_owned()
        });
        let blocker = GcCensusBlocker {
            pid,
            comm,
            error: format!("{:?}", error.kind()),
        };
        // A diagnostic write failure cannot change the census verdict.
        if let Ok(json) = serde_json::to_string(&blocker) {
            let _ = writeln!(diagnostics, "{}{json}", GcCensusBlocker::PREFIX);
        }
    };
    for process in processes {
        visit(process?, true, &mut pending);
    }
    for (round, delay) in SETTLE_DELAYS_MS.into_iter().enumerate() {
        if pending.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(delay));
        for process in std::mem::take(&mut pending) {
            visit(process, round + 1 < SETTLE_DELAYS_MS.len(), &mut pending);
        }
    }
    first_failure.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn scan_process(
        process: &Path,
        pid: u32,
        paths: &mut References<Vec<u8>>,
        absent: impl Fn(u32) -> bool,
    ) -> io::Result<()> {
        scan_processes(
            [Ok((process.to_owned(), pid))],
            paths,
            absent,
            &mut io::sink(),
        )
    }

    fn references() -> References<Vec<u8>> {
        References {
            output: Vec::new(),
            seen: HashSet::new(),
            read_link: |link| fs::read_link(link),
        }
    }

    // For tests that scan the running test binary: sibling tests hold fixtures
    // with newlines in their names. Refusing those is tested on its own, in
    // partial_or_unframeable_observations_are_never_free.
    fn own_references() -> References<Vec<u8>> {
        References {
            read_link: |link| {
                let target = fs::read_link(link)?;
                let framed = !target.as_os_str().as_bytes().contains(&b'\n');
                Ok(if framed { target } else { "/sibling".into() })
            },
            ..references()
        }
    }

    fn task(root: &Path, id: u32) -> std::path::PathBuf {
        let path = root.join("task").join(id.to_string());
        fs::create_dir_all(path.join("fd")).unwrap();
        symlink("/working directory", path.join("cwd")).unwrap();
        symlink("/", path.join("root")).unwrap();
        path
    }

    #[test]
    fn census_names_all_blockers_without_accepting_session_names_or_partial_output() {
        let root = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let mut processes = Vec::new();
        for (pid, comm) in [
            (10, Some("sshd-session")),
            (11, Some("(sd-pam)")),
            (12, Some("sshd")),
            (13, Some("a\n\x1b[2J")),
            (14, None),
            (15, Some("readable")),
        ] {
            let process = root.path().join(pid.to_string());
            task(&process, pid);
            if let Some(name) = comm {
                fs::write(process.join("comm"), format!("{name}\n")).unwrap();
            }
            processes.push(Ok((process, pid)));
        }
        processes.push(Ok((root.path().join("gone"), 16)));
        let mut paths = References {
            read_link: |path| {
                if path.ends_with("15/cwd") || !path.ends_with("cwd") {
                    fs::read_link(path)
                } else {
                    Err(io::ErrorKind::PermissionDenied.into())
                }
            },
            ..references()
        };
        let mut diagnostics = Vec::new();
        let failure =
            scan_processes(processes, &mut paths, |_| true, &mut diagnostics).unwrap_err();
        assert_eq!(failure.kind(), io::ErrorKind::PermissionDenied);
        assert!(failure.to_string().contains("/proc/10"));
        assert_eq!(paths.output, b"/working directory\n/\n");
        let stderr = String::from_utf8(diagnostics).unwrap();
        assert_eq!(stderr.lines().count(), 5);
        assert!(!stderr.contains('\x1b'));
        let blocked = GcCensusBlocker::from_stderr(&stderr).collect::<Vec<_>>();
        assert!(blocked.iter().all(|row| row.error == "PermissionDenied"));
        assert_eq!(
            blocked
                .iter()
                .map(|row| (row.pid, row.comm.as_deref()))
                .collect::<Vec<_>>(),
            [
                (10, Some("sshd-session")),
                (11, Some("(sd-pam)")),
                (12, Some("sshd")),
                (13, Some("a\n\x1b[2J")),
                (14, None),
            ]
        );
    }

    #[test]
    fn scan_records_sibling_descriptors_and_deduplicates_shared_roots() {
        let root = tempfile::tempdir().unwrap();
        task(root.path(), 10);
        let sibling = task(root.path(), 11);
        symlink("/build/.rch-target/out", sibling.join("fd/3")).unwrap();
        symlink("socket:[42]", sibling.join("fd/4")).unwrap();
        let mut paths = references();
        scan_process(root.path(), 10, &mut paths, |_| false).unwrap();
        let mut lines: Vec<_> = std::str::from_utf8(&paths.output)
            .unwrap()
            .lines()
            .collect();
        lines.sort_unstable();
        assert_eq!(lines, ["/", "/build/.rch-target/out", "/working directory"]);
    }

    #[test]
    fn a_closed_descriptor_is_absent_but_a_permission_error_is_unknown() {
        let root = tempfile::tempdir().unwrap();
        let fd = task(root.path(), 10).join("fd/12");
        symlink("/job/held", &fd).unwrap();
        let listed = fs::read_dir(fd.parent().unwrap())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        fs::remove_file(&fd).unwrap();
        let mut paths = references();
        paths.descriptor(&listed).unwrap();
        assert!(paths.output.is_empty());
        assert!(!vanished_entry(
            &listed,
            &io::ErrorKind::PermissionDenied.into()
        ));
    }

    #[test]
    fn missing_process_witness_requires_confirmed_group_absence() {
        let root = tempfile::tempdir().unwrap();
        let leader = task(root.path(), 10);
        task(root.path(), 11);
        fs::remove_file(leader.join("cwd")).unwrap();
        assert!(scan_process(root.path(), 10, &mut references(), |_| false).is_err());
        let vanished = root.path().join("vanished");
        scan_process(&vanished, 12, &mut references(), |pid| pid == 12).unwrap();
        assert!(scan_process(&vanished, 12, &mut references(), |_| false).is_err());
    }

    #[test]
    fn an_exiting_thread_is_rescanned_until_procfs_releases_it() {
        let root = tempfile::tempdir().unwrap();
        task(root.path(), 10);
        let exiting = task(root.path(), 11);
        // procfs still lists an exiting thread after its cwd is released.
        fs::remove_file(exiting.join("cwd")).unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            fs::remove_dir_all(exiting).unwrap();
        });
        let mut paths = references();
        scan_process(root.path(), 10, &mut paths, |_| false).unwrap();
        release.join().unwrap();
        let output = std::str::from_utf8(&paths.output).unwrap();
        assert!(output.lines().any(|line| line == "/working directory"));
    }

    #[test]
    fn a_released_task_answering_eacces_is_skipped_but_a_listed_one_refuses() {
        // The kernel's answer for a task released after its link was looked
        // up: EACCES, and its task directory is gone.
        fn thread_released(link: &Path) -> io::Result<PathBuf> {
            let task = link.parent().unwrap();
            if task.ends_with("11") {
                fs::remove_dir_all(task)?;
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            fs::read_link(link)
        }
        // A real denial: the task is still listed.
        fn thread_denied(link: &Path) -> io::Result<PathBuf> {
            if link.parent().unwrap().ends_with("11") {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            fs::read_link(link)
        }
        fn all_denied(_: &Path) -> io::Result<PathBuf> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
        // The whole process reaped mid-read: EACCES, then no task is listed.
        fn process_reaped(link: &Path) -> io::Result<PathBuf> {
            fs::remove_dir_all(link.parent().unwrap().parent().unwrap())?;
            Err(io::ErrorKind::PermissionDenied.into())
        }
        let scan = |read_link: fn(&Path) -> io::Result<PathBuf>, absent: fn(u32) -> bool| {
            let root = tempfile::tempdir().unwrap();
            task(root.path(), 10);
            task(root.path(), 11);
            let mut paths = References {
                read_link,
                ..references()
            };
            scan_process(root.path(), 10, &mut paths, absent)
                .map(|()| String::from_utf8(paths.output).unwrap())
                .map_err(|error| error.kind())
        };

        let output = scan(thread_released, |_| false).unwrap();
        assert!(output.lines().any(|line| line == "/working directory"));
        // A denial for a task that is still listed refuses, and a denial never
        // becomes absence on the identity witness's word alone.
        assert_eq!(
            scan(thread_denied, |_| false),
            Err(io::ErrorKind::PermissionDenied)
        );
        assert_eq!(
            scan(all_denied, |_| true),
            Err(io::ErrorKind::PermissionDenied)
        );
        // A process reaped mid-read is rescanned, found missing, and only then
        // left to the witness.
        assert!(scan(process_reaped, |pid| pid == 10).is_ok());
        assert_eq!(
            scan(process_reaped, |_| false),
            Err(io::ErrorKind::NotFound)
        );
    }

    #[test]
    fn live_thread_churn_does_not_refuse_the_census() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let stop = Arc::new(AtomicBool::new(false));
        let churn = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    std::thread::spawn(|| {}).join().unwrap();
                }
            })
        };
        let pid = std::process::id();
        let process = Path::new("/proc").join(pid.to_string());
        let result = (0..300)
            .try_for_each(|_| scan_process(&process, pid, &mut own_references(), |_| false));
        stop.store(true, Ordering::Relaxed);
        churn.join().unwrap();
        result.unwrap();
    }

    // A process that keeps opening and closing files (cass on csd: 78 threads
    // sharing one descriptor table) closes a listed descriptor before readlink
    // and reuses its number before the confirming lstat. Model that race in
    // every scan: the first read of fd 12 after each cwd read finds it closed.
    thread_local! {
        static REOPENED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    fn closed_then_reopened(link: &Path) -> io::Result<PathBuf> {
        if link.ends_with("cwd") {
            REOPENED.set(true);
        } else if link.ends_with("fd/12") && REOPENED.replace(false) {
            return Err(io::Error::from_raw_os_error(nix::libc::ENOENT));
        }
        fs::read_link(link)
    }

    #[test]
    fn a_descriptor_number_reused_after_its_close_is_read_again() {
        let root = tempfile::tempdir().unwrap();
        let leader = task(root.path(), 10);
        symlink("/job/reopened", leader.join("fd/12")).unwrap();
        let mut paths = References {
            read_link: closed_then_reopened,
            ..references()
        };
        scan_process(root.path(), 10, &mut paths, |_| false).unwrap();
        let output = String::from_utf8(paths.output).unwrap();
        assert!(
            output.lines().any(|line| line == "/job/reopened"),
            "{output}"
        );
    }

    #[test]
    fn a_descriptor_that_never_settles_still_refuses() {
        // Listed by every lstat, closed at every readlink: never confirmed
        // absent, so never free.
        fn always_closed(link: &Path) -> io::Result<PathBuf> {
            if link.ends_with("fd/12") {
                return Err(io::Error::from_raw_os_error(nix::libc::ENOENT));
            }
            fs::read_link(link)
        }
        let root = tempfile::tempdir().unwrap();
        let leader = task(root.path(), 10);
        symlink("/job/held", leader.join("fd/12")).unwrap();
        let mut paths = References {
            read_link: always_closed,
            ..references()
        };
        assert_eq!(
            scan_process(root.path(), 10, &mut paths, |_| false).map_err(|error| error.kind()),
            Err(io::ErrorKind::NotFound)
        );
    }

    #[test]
    fn live_descriptor_reuse_does_not_refuse_the_census() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Barrier};

        // Like cass on csd: many idle threads share one descriptor table, so
        // every scan reads it once per task, while other threads keep closing
        // descriptors and reopening their numbers.
        let stop = Arc::new(AtomicBool::new(false));
        let idle = 64;
        let release = Arc::new(Barrier::new(idle + 1));
        let mut threads: Vec<_> = (0..idle)
            .map(|_| {
                let release = Arc::clone(&release);
                std::thread::spawn(move || {
                    release.wait();
                })
            })
            .collect();
        threads.extend((0..4).map(|_| {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    drop(fs::File::open("/dev/null").unwrap());
                }
            })
        }));
        let pid = std::process::id();
        let process = Path::new("/proc").join(pid.to_string());
        let result = (0..100)
            .try_for_each(|_| scan_process(&process, pid, &mut own_references(), |_| false));
        stop.store(true, Ordering::Relaxed);
        release.wait();
        for thread in threads {
            thread.join().unwrap();
        }
        result.unwrap();
    }

    #[test]
    fn partial_or_unframeable_observations_are_never_free() {
        let root = tempfile::tempdir().unwrap();
        let path = task(root.path(), 10);
        let fd = path.join("fd/3");
        fs::write(&fd, "not a proc link").unwrap();
        assert!(scan_process(root.path(), 10, &mut references(), |_| true).is_err());
        fs::remove_file(&fd).unwrap();
        symlink("/work/new\nline", &fd).unwrap();
        assert!(scan_process(root.path(), 10, &mut references(), |_| true).is_err());
        fs::remove_file(&fd).unwrap();
        // Privileged callers bypass mode bits. Exercise the real denial
        // whenever this test runs as an unprivileged worker account.
        let descriptor_dir = path.join("fd");
        fs::set_permissions(&descriptor_dir, fs::Permissions::from_mode(0o000)).unwrap();
        let denied = fs::read_dir(&descriptor_dir)
            .is_err()
            .then(|| scan_process(root.path(), 10, &mut references(), |_| true));
        // Restore before asserting. A mode-000 directory left by a failed run
        // stops the worker's output monitor, which kills later jobs (EACCES).
        fs::set_permissions(descriptor_dir, fs::Permissions::from_mode(0o700)).unwrap();
        if let Some(result) = denied {
            assert!(result.is_err());
        }
    }

    #[test]
    fn visibility_rejects_hidden_processes_and_mounts_covering_task_entries() {
        let normal = "15 1 0:5 / /proc rw - proc proc rw,hidepid=off\n";
        assert!(check_proc_mount(normal).is_ok());
        assert!(check_proc_mount(&normal.replace("hidepid=off", "hidepid=2")).is_err());
        assert!(check_proc_mount(&normal.replace(" / /proc ", " /123 /proc ")).is_err());
        assert!(
            check_proc_mount(&format!(
                "{normal}22 15 0:7 / /proc/123/fd rw - tmpfs tmpfs rw\n"
            ))
            .is_err()
        );
        assert!(check_proc_mount("").is_err());
    }
}
