//! Native lifecycle primitives for the shared owned-group launch protocol.
//!
//! A process-absence witness proves only ESRCH for one process. Path absence
//! requires exact ENOENT under a retained, revalidated directory chain. Group
//! signals are limited to this helper's own kernel-confirmed membership, never
//! a historical receipt or a reaped child PID. The timeout monitor owns its
//! private session until exit, so its identity cannot be recycled while armed.

use std::ffi::OsString;

const REFUSED: i32 = 125;

/// Run before the worker creates a runtime, logging sinks, or child reapers.
pub fn main(arguments: &[OsString]) -> i32 {
    #[cfg(unix)]
    {
        match unix::run(arguments) {
            Ok(status) => status,
            Err(error) => {
                unix::diagnostic(&format!("RCH_SCOPED_LAUNCH_UNAVAILABLE: {error}"));
                REFUSED
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = arguments;
        eprintln!("RCH_SCOPED_LAUNCH_UNAVAILABLE: requires Unix process ownership");
        REFUSED
    }
}

#[cfg(unix)]
mod unix {
    use super::REFUSED;
    use std::ffi::{OsStr, OsString};
    use std::io::{self, Write as _};
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use rustix::fd::OwnedFd;
    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;
    use rustix::process::{Pid, Signal};

    fn invalid(message: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, message)
    }

    pub(super) fn diagnostic(message: &str) {
        let stderr = rustix::stdio::stderr();
        if let Ok(flags) = rustix::fs::fcntl_getfl(stderr)
            && rustix::fs::fcntl_setfl(stderr, flags | rustix::fs::OFlags::NONBLOCK).is_ok()
        {
            let mut bytes = message.as_bytes().to_vec();
            bytes.truncate(4095);
            bytes.push(b'\n');
            let _ = rustix::io::write(stderr, &bytes);
            // The descriptor may share its open description with the caller.
            // A best-effort diagnostic must not leave that stream nonblocking.
            let _ = rustix::fs::fcntl_setfl(stderr, flags);
        }
    }

    fn decimal(argument: &OsStr) -> io::Result<u32> {
        argument
            .to_str()
            .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| invalid("invalid unsigned decimal argument"))
    }

    fn process(argument: &OsStr) -> io::Result<Pid> {
        let number = decimal(argument)?;
        if number <= 1 {
            return Err(invalid("process identity must exceed one"));
        }
        i32::try_from(number)
            .ok()
            .and_then(Pid::from_raw)
            .ok_or_else(|| invalid("process identity exceeds the kernel PID domain"))
    }

    /// Retained descriptors bind each observed directory to the named path.
    /// Follow directory aliases (including Darwin's /tmp), but never interpret
    /// a dangling symlink or an unobservable ancestor as a missing component.
    fn verify_path_prefix(directories: &[OwnedFd], names: &[&OsStr]) -> io::Result<()> {
        for (edge, name) in directories.windows(2).zip(names).rev() {
            let named = rustix::fs::statat(&edge[0], *name, AtFlags::empty())?;
            let held = rustix::fs::fstat(&edge[1])?;
            if named.st_dev != held.st_dev || named.st_ino != held.st_ino {
                return Err(invalid("absence observation directory changed"));
            }
        }
        Ok(())
    }

    fn path_absent(argument: &OsStr) -> io::Result<bool> {
        let bytes = argument.as_bytes();
        if !bytes.starts_with(b"/") || bytes.ends_with(b"/") {
            return Err(invalid(
                "absence observation requires an absolute literal path",
            ));
        }
        let components: Vec<&OsStr> = bytes[1..]
            .split(|byte| *byte == b'/')
            .take(257)
            .map(OsStr::from_bytes)
            .collect();
        if components.len() > 256
            || components.iter().any(|name| {
                name.is_empty() || *name == OsStr::new(".") || *name == OsStr::new("..")
            })
        {
            return Err(invalid("invalid absence observation path components"));
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let mut directories = vec![rustix::fs::open("/", flags, Mode::empty())?];
        for (index, name) in components.iter().enumerate() {
            let parent = directories.last().expect("root descriptor retained");
            match rustix::fs::statat(parent, *name, AtFlags::SYMLINK_NOFOLLOW) {
                Err(Errno::NOENT) => {
                    // Only the exact failing lookup grants absence. Validate
                    // its retained ancestry on both sides of a second lookup;
                    // EACCES, ENOTDIR, EIO and aliases that cannot be followed
                    // remain unknown. No temporary file or receipt is needed.
                    verify_path_prefix(&directories, &components[..index])?;
                    match rustix::fs::statat(parent, *name, AtFlags::SYMLINK_NOFOLLOW) {
                        Err(Errno::NOENT) => {}
                        Ok(_) => return Ok(false),
                        Err(error) => return Err(error.into()),
                    }
                    verify_path_prefix(&directories, &components[..index])?;
                    return Ok(true);
                }
                Err(error) => return Err(error.into()),
                Ok(_) if index + 1 == components.len() => return Ok(false),
                Ok(metadata) => {
                    if !matches!(
                        FileType::from_raw_mode(metadata.st_mode),
                        FileType::Directory | FileType::Symlink
                    ) {
                        return Err(Errno::NOTDIR.into());
                    }
                    // A symlink exists even when its target does not. Failed
                    // directory opening is never converted into absent proof.
                    let child = rustix::fs::openat(parent, *name, flags, Mode::empty())?;
                    directories.push(child);
                    verify_path_prefix(&directories, &components[..=index])?;
                }
            }
        }
        Err(invalid("absence observation has no final component"))
    }

    pub(super) fn run(arguments: &[OsString]) -> io::Result<i32> {
        if arguments.len() == 1 && arguments[0] == "probe" {
            io::stdout()
                .lock()
                .write_all(b"rch-wkr scoped-launch v1\n")?;
            return Ok(0);
        }
        match arguments.first().and_then(|argument| argument.to_str()) {
            Some("path-absent") if arguments.len() == 2 => {
                if path_absent(&arguments[1])? {
                    io::stdout().lock().write_all(b"RCH_PATH_ABSENT_V1\n")?;
                    Ok(0)
                } else {
                    Ok(1)
                }
            }
            Some("absent") if arguments.len() == 2 => {
                let pid = process(&arguments[1])?;
                match rustix::process::getpgid(Some(pid)) {
                    Err(Errno::SRCH) => {
                        // Keep the caller's validated decimal spelling: shell
                        // consumers compare the complete marker, not a prefix.
                        writeln!(
                            io::stdout().lock(),
                            "RCH_PROCESS_ABSENT_V1:{}",
                            arguments[1].to_string_lossy()
                        )?;
                        Ok(0)
                    }
                    Ok(_) => Ok(1),
                    Err(error) => Err(error.into()),
                }
            }
            Some("kill-self") if arguments.len() == 2 => {
                let expected = process(&arguments[1])?;
                if rustix::process::getpgrp() != expected {
                    return Err(invalid(
                        "requested group is not this helper's current group",
                    ));
                }
                // This process is a live member of the group it signals. It
                // cannot disappear or change groups between this check and
                // killpg; no child was reaped and no receipt grants authority.
                rustix::process::kill_process_group(expected, Signal::KILL)?;
                Ok(REFUSED)
            }
            Some("timeout") => timeout(&arguments[1..]),
            #[cfg(target_os = "linux")]
            Some("probe-build-reaper") if arguments.len() == 1 => {
                build_reaper::prepare()?;
                io::stdout()
                    .lock()
                    .write_all(b"rch-wkr build-reaper v1\n")?;
                Ok(0)
            }
            #[cfg(target_os = "linux")]
            Some("reap-build") if arguments.len() > 1 => build_reaper::run(&arguments[1..]),
            _ => Err(invalid(
                "unsupported scoped-launch operation or invalid arguments",
            )),
        }
    }

    // The disk guardian, deadline watchdog and external canceller can each
    // kill the entire inner group at once. Stay OUTSIDE it, above the shell
    // supervisor, so even orphaned leaders of other groups come to us.
    #[cfg(target_os = "linux")]
    mod build_reaper {
        use super::{diagnostic, invalid};
        use nix::errno::Errno;
        use nix::sys::signal::{Signal, kill};
        use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
        use nix::unistd::Pid;
        use std::ffi::OsString;
        use std::io;
        use std::process::Command;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};

        const CHILDREN: &str = "/proc/thread-self/children";
        /// How long a cancelled shell supervisor may take before it counts as lost.
        const STOP: Duration = Duration::from_secs(2);
        /// How long killed descendants may take to exit. Linux cannot end a
        /// process while one of its threads waits for the disk, and giving up
        /// here loses the build's result. The shell supervisor waits as long
        /// for its own group; both together must stay inside the 30 seconds
        /// that the client allows after the build's time limit.
        const SETTLE: Duration = Duration::from_secs(10);

        pub(super) fn prepare() -> io::Result<()> {
            if rch_common::process_identity::current_process_identity().is_none()
                || !std::fs::read(CHILDREN)?.is_empty()
            {
                return Err(invalid(
                    "build reaper requires a private child set and local procfs",
                ));
            }
            // A nonzero pid_t here represents the boolean prctl argument.
            rustix::process::set_child_subreaper(Some(rustix::process::Pid::INIT))?;
            // Never inherit SIG_IGN/SA_NOCLDWAIT. The only thread that can
            // release an owned PID is the one doing the explicit waits below.
            signal_hook::flag::register(
                signal_hook::consts::SIGCHLD,
                Arc::new(AtomicBool::new(false)),
            )?;
            Ok(())
        }

        fn wait_flags() -> WaitPidFlag {
            WaitPidFlag::WNOHANG | WaitPidFlag::__WALL
        }

        fn settle() -> io::Result<()> {
            let deadline = Instant::now() + SETTLE;
            loop {
                if Instant::now() >= deadline {
                    return Err(io::Error::other("build descendants did not settle"));
                }
                match waitpid(None, Some(wait_flags())) {
                    Err(Errno::ECHILD) => return Ok(()),
                    Ok(WaitStatus::StillAlive) => {}
                    Ok(_) | Err(Errno::EINTR) => continue,
                    Err(error) => return Err(error.into()),
                }
                // /proc can miss concurrent adoptions. It supplies candidates
                // only. Re-scan after each generation until kernel ECHILD.
                for member in std::fs::read_to_string(CHILDREN)?.split_ascii_whitespace() {
                    if Instant::now() >= deadline {
                        return Err(io::Error::other("build descendant signal deadline"));
                    }
                    let number = member
                        .parse::<i32>()
                        .ok()
                        .filter(|pid| *pid > 1)
                        .ok_or_else(|| invalid("invalid adopted child PID"))?;
                    let pid = Pid::from_raw(number);
                    // A positive waitpid selector proves this is our child.
                    // No intervening wait: even if it exits now its zombie
                    // pins that PID. Never signal by historical PGID or SID.
                    match waitpid(pid, Some(wait_flags())) {
                        Ok(WaitStatus::StillAlive) => match kill(pid, Signal::SIGKILL) {
                            Ok(()) | Err(Errno::ESRCH) => {}
                            Err(error) => return Err(error.into()),
                        },
                        Ok(_) | Err(Errno::ECHILD | Errno::EINTR) => {}
                        Err(error) => return Err(error.into()),
                    }
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        pub(super) fn run(command: &[OsString]) -> io::Result<i32> {
            // Only interpose on the tracked launcher's shell invocation.
            // Don't pick an executable from the job or its PATH.
            if !matches!(command, [sh, option, _, name, ..]
                if sh == "sh" && option == "-c" && name == "rch-build")
            {
                return Err(invalid("expected sh -c SCRIPT rch-build ..."));
            }
            prepare()?;
            let cancelled = Arc::new(AtomicBool::new(false));
            for signal in [Signal::SIGTERM, Signal::SIGINT, Signal::SIGHUP] {
                signal_hook::flag::register(signal as i32, Arc::clone(&cancelled))?;
            }
            let child = Command::new("/bin/sh").args(&command[1..]).spawn()?;
            let supervisor = Pid::from_raw(child.id() as i32);
            let mut stop_by = None;
            let status = loop {
                // Check even during continuous child exits or interruptions.
                // No other waiter can release the supervisor's PID.
                if cancelled.load(Ordering::Acquire) {
                    let deadline = stop_by.get_or_insert_with(|| {
                        let _ = kill(supervisor, Signal::SIGTERM);
                        Instant::now() + STOP
                    });
                    if Instant::now() >= *deadline {
                        break 255;
                    }
                }
                // Reap adopted zombies during long builds too. Live services
                // are allowed to outlast a parent until the supervisor exits.
                match waitpid(None, Some(wait_flags())) {
                    Ok(WaitStatus::Exited(pid, code)) if pid == supervisor => break code,
                    Ok(WaitStatus::Signaled(pid, signal, _)) if pid == supervisor => {
                        break 128 + signal as i32;
                    }
                    Ok(WaitStatus::StillAlive) => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Ok(_) | Err(Errno::EINTR) => {}
                    Err(_) => break 255,
                }
            };
            if let Err(error) = settle() {
                diagnostic(&format!(
                    "RCH_SCOPED_COMPLETION_UNCONFIRMED\nRCH_BUILD_REAPER: {error}"
                ));
                return Ok(255);
            }
            Ok(status)
        }
    }

    /// The monitor itself pins its process group, including during spawn and
    /// after the direct command is reaped. Deadline and cancellation never use
    /// the child's recyclable PID. The command must wait for any pipe holders
    /// before returning; control-capture owns that drain on observation paths.
    struct Watchdog {
        done: Arc<AtomicBool>,
        interrupted: Arc<AtomicUsize>,
        observed: Arc<AtomicU64>,
        deadline: u64,
        thread: Option<JoinHandle<()>>,
        registrations: Vec<signal_hook::SigId>,
    }

    impl Watchdog {
        fn start(seconds: u64) -> io::Result<Self> {
            let start = crate::control_clock::continuous_ns()?;
            let deadline = timeout_deadline(start, seconds)?;
            let done = Arc::new(AtomicBool::new(false));
            let interrupted = Arc::new(AtomicUsize::new(0));
            let observed = Arc::new(AtomicU64::new(start));
            let mut watchdog = Self {
                done: Arc::clone(&done),
                interrupted: Arc::clone(&interrupted),
                observed: Arc::clone(&observed),
                deadline,
                thread: None,
                registrations: Vec::new(),
            };
            for signal in [
                signal_hook::consts::SIGHUP,
                signal_hook::consts::SIGINT,
                signal_hook::consts::SIGTERM,
                signal_hook::consts::SIGALRM,
            ] {
                watchdog
                    .registrations
                    .push(signal_hook::flag::register_usize(
                        signal,
                        Arc::clone(&interrupted),
                        signal as usize,
                    )?);
            }
            // Ignored SIGCHLD (or SA_NOCLDWAIT) would discard the child's
            // status and force every completed command to hit the watchdog.
            // Keep child notification separate from interruption: normal child
            // exit must not revoke the group. exec restores a default handler
            // for the command; synchronous wait also works with a blocked mask.
            watchdog.registrations.push(signal_hook::flag::register(
                signal_hook::consts::SIGCHLD,
                Arc::new(AtomicBool::new(false)),
            )?);
            // Arm independently before spawn: waiting for a command's exec,
            // stopped direct children, and full inherited pipes stay bounded.
            watchdog.thread = Some(
                thread::Builder::new()
                    .name("rch-control-deadline".into())
                    .spawn(move || {
                        while !done.load(Ordering::Acquire) {
                            let previous = observed.load(Ordering::Acquire);
                            let now = crate::control_clock::continuous_ns()
                                .unwrap_or_else(|_| kill_owned_session());
                            if interrupted.load(Ordering::Relaxed) != 0
                                || now < previous
                                || now >= deadline
                            {
                                kill_owned_session();
                            }
                            observed.store(now, Ordering::Release);
                            thread::park_timeout(
                                Duration::from_nanos(deadline - now).min(Duration::from_millis(10)),
                            );
                        }
                    })?,
            );
            Ok(watchdog)
        }

        fn finish(&mut self) {
            self.enforce_deadline();
            self.done.store(true, Ordering::Release);
            if let Some(thread) = self.thread.take() {
                thread.thread().unpark();
                if thread.join().is_err() {
                    kill_owned_session();
                }
            }
            self.enforce_deadline();
        }

        fn enforce_deadline(&self) {
            // Read the previous observation before reading the kernel clock;
            // a newer concurrent watchdog sample cannot look like rollback.
            let previous = self.observed.load(Ordering::Acquire);
            let now =
                crate::control_clock::continuous_ns().unwrap_or_else(|_| kill_owned_session());
            if self.interrupted.load(Ordering::Relaxed) != 0
                || now < previous
                || now >= self.deadline
            {
                kill_owned_session();
            }
        }
    }

    impl Drop for Watchdog {
        fn drop(&mut self) {
            self.done.store(true, Ordering::Release);
            if let Some(thread) = self.thread.take() {
                thread.thread().unpark();
                let _ = thread.join();
            }
            for registration in self.registrations.drain(..) {
                signal_hook::low_level::unregister(registration);
            }
        }
    }

    fn kill_owned_session() -> ! {
        let pid = rustix::process::getpid();
        if pid.as_raw_nonzero().get() > 1 && rustix::process::getpgrp() == pid {
            let _ = rustix::process::kill_process_group(pid, Signal::KILL);
        }
        // A failed signal is an unavailable cleanup proof, never success.
        std::process::exit(REFUSED);
    }

    fn timeout_deadline(now: u64, seconds: u64) -> io::Result<u64> {
        if now > i64::MAX as u64 || !(1..=80).contains(&seconds) {
            return Err(invalid("invalid continuous timeout clock or duration"));
        }
        now.checked_add(seconds * 1_000_000_000)
            .filter(|deadline| *deadline <= i64::MAX as u64)
            .ok_or_else(|| invalid("timeout deadline overflow"))
    }

    fn timeout(arguments: &[OsString]) -> io::Result<i32> {
        if arguments.len() < 5
            || arguments[0] != "--closed-stdio"
            || arguments[2] != "--signal=KILL"
            || arguments[4].is_empty()
        {
            return Err(invalid(
                "expected --closed-stdio MASK --signal=KILL 1s..80s COMMAND",
            ));
        }
        let closed = decimal(&arguments[1])?;
        if closed > 7 {
            return Err(invalid("closed standard descriptor mask exceeds seven"));
        }
        let seconds = arguments[3]
            .to_str()
            .and_then(|value| value.strip_suffix('s'))
            .filter(|value| !value.starts_with('0'))
            .and_then(|value| decimal(OsStr::new(value)).ok())
            .filter(|seconds| (1..=80).contains(seconds))
            .ok_or_else(|| invalid("timeout must be an integer from 1s to 80s"))?;
        rustix::process::setsid()?;
        if rustix::process::getpgrp() != rustix::process::getpid() {
            return Err(invalid(
                "timeout monitor did not acquire its own process group",
            ));
        }
        let mut watchdog = Watchdog::start(u64::from(seconds))?;
        // libstd guarantees open standard descriptors at startup. Restore the
        // original shell's explicit closures before handing them to a command.
        for descriptor in 0..3 {
            if closed & (1 << descriptor) != 0 {
                nix::unistd::close(descriptor)?;
            }
        }
        let mut child = Command::new(&arguments[4]).args(&arguments[5..]).spawn()?;
        let status = loop {
            match child.wait() {
                Ok(status) => break status,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    // The child may still own pipes and authority. Retain the
                    // monitor until its armed watchdog kills the whole group.
                    loop {
                        thread::park_timeout(Duration::from_secs(1));
                    }
                }
            }
        };
        watchdog.finish();
        Ok(status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
    }

    #[cfg(test)]
    mod tests {
        use super::{timeout_deadline, verify_path_prefix};

        #[test]
        fn replaced_parent_cannot_authorize_missing_record() {
            use std::ffi::OsStr;

            use rustix::fs::{Mode, OFlags};

            let owner = tempfile::Builder::new()
                .prefix("rch-absence-parent-race-")
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let parent = owner.path().join("parent");
            let retained = owner.path().join("retained-parent");
            std::fs::create_dir(&parent).unwrap();
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
            let directories = vec![
                rustix::fs::open(owner.path(), flags, Mode::empty()).unwrap(),
                rustix::fs::open(&parent, flags, Mode::empty()).unwrap(),
            ];
            let names = [OsStr::new("parent")];
            verify_path_prefix(&directories, &names).unwrap();
            std::fs::rename(&parent, &retained).unwrap();
            std::fs::create_dir(&parent).unwrap();
            let error = verify_path_prefix(&directories, &names).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert!(retained.is_dir());
            assert!(parent.is_dir());
        }

        #[test]
        fn continuous_deadlines_keep_the_original_bounds_without_overflow() {
            assert_eq!(timeout_deadline(900_000_000, 1).unwrap(), 1_900_000_000);
            assert_eq!(timeout_deadline(10, 80).unwrap(), 80_000_000_010);
            for (now, seconds) in [
                (0, 0),
                (0, 81),
                (i64::MAX as u64, 1),
                (i64::MAX as u64 + 1, 1),
                (u64::MAX, 1),
            ] {
                assert!(timeout_deadline(now, seconds).is_err());
            }
        }
    }
}

/// Emit a best-effort control diagnostic without waiting for pipe capacity.
/// Uses the launcher's existing one-shot write and original-flag restoration.
#[cfg(unix)]
pub(crate) fn diagnostic(message: &str) {
    unix::diagnostic(message);
}
