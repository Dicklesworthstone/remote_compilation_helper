//! Run the production Linux supervisor with an abandoned, full diagnostic pipe.
//!
//! Only policy discovery is redirected; launch, process identity, cancellation,
//! status, one-shot claims, and file-descriptor lifetime are real. No live SSH,
//! systemd, or daemon is used. Fixtures are retained. Never drain stderr to make
//! completion pass: the consumer remains alive and unread through process exit.
#![forbid(unsafe_code)]

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
mod linux_tests {
    use std::fs::{self, OpenOptions, Permissions};
    use std::io::{self, Read as _, Write as _};
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT as PROTOCOL;
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::fs::{FlockOperation, OFlags, fcntl_setfl, flock};
    use rustix::io::{
        Errno, FdFlags, fcntl_dupfd_cloexec, fcntl_setfd, read as fd_read, write as fd_write,
    };
    use rustix::pipe::{PipeFlags, pipe_with};
    use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};

    const CORE: &str = include_str!("../src/remote_process.sh");

    fn quote_protocol_source(source: &str) -> String {
        let mut out = String::with_capacity(source.len());
        for ch in source.chars() {
            match ch {
                '!' => out.push_str("${rch_literal_bang}"),
                '\\' | '"' | '$' | '`' => {
                    out.push('\\');
                    out.push(ch);
                }
                _ => out.push(ch),
            }
        }
        out
    }

    fn replace_protocol_source(protocol: &str, before: &str, after: &str) -> String {
        let encoded = quote_protocol_source(before);
        assert_eq!(
            protocol.matches(&encoded).count(),
            1,
            "expected exactly one quoted production source fragment"
        );
        protocol.replacen(&encoded, &quote_protocol_source(after), 1)
    }

    fn protocol() -> String {
        replace_protocol_source(
            PROTOCOL,
            CORE,
            &format!("{CORE}\nrch_policy_select_file() {{ rch_policy_file=; }}\n"),
        )
    }

    /// Child helper modes invoked via self-reexec (`<test_exe> --helper <mode> ...`).
    fn maybe_run_helper(args: &[String]) -> Option<i32> {
        if args.get(1).map(String::as_str) != Some("--helper") {
            return None;
        }
        let mode = args.get(2).map(String::as_str).expect("helper mode");
        let rest = &args[3..];
        let code = match mode {
            "wait-release" => {
                let root = Path::new(&rest[0]);
                let exit_code: i32 = rest[1].parse().expect("exit code");
                fs::write(root.join("ready"), std::process::id().to_string()).expect("write ready");
                while !root.join("release").exists() {
                    std::thread::sleep(Duration::from_millis(10));
                }
                fs::write(root.join("artifact"), b"completed-output").expect("write artifact");
                exit_code
            }
            "heartbeat" => {
                let beats = Path::new(&rest[0]);
                loop {
                    let mut f = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(beats)
                        .expect("open beats");
                    let _ = f.write_all(b"tick\n");
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            "binary-exit23" => {
                let payload: Vec<u8> = (0..2).flat_map(|_| 0_u8..=255).collect();
                io::stdout().write_all(&payload).expect("write stdout");
                io::stderr()
                    .write_all(b"payload-stderr:\x00\xff\n")
                    .expect("write stderr");
                23
            }
            other => panic!("unknown helper mode: {other}"),
        };
        Some(code)
    }

    struct Launch {
        child_idx: usize,
        read_fd: Option<OwnedFd>,
        filled: usize,
        lock_path: PathBuf,
    }

    struct StartOpts<'a> {
        full: bool,
        code: i32,
        script: Option<String>,
        disconnected: bool,
        helper_mode: &'a str,
        raw_command: Option<Vec<String>>,
        capture_stdout: bool,
    }

    impl<'a> StartOpts<'a> {
        fn defaults() -> Self {
            Self {
                full: true,
                code: 7,
                script: None,
                disconnected: false,
                helper_mode: "wait-release",
                raw_command: None,
                capture_stdout: false,
            }
        }
    }

    struct Fixture {
        root: PathBuf,
        record: PathBuf,
        claim: PathBuf,
        script: String,
        shell: String,
        worker: PathBuf,
        self_exe: PathBuf,
        children: Vec<Child>,
        /// Keep pipe write ends alive until teardown, matching the original fixture.
        retained_fds: Vec<OwnedFd>,
        handles: Vec<OwnedFd>,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::Builder::new()
                .prefix("rch-diagnostic-backpressure-")
                .disable_cleanup(true)
                .tempdir()
                .expect("create backpressure fixture");
            let root = dir.path().to_path_buf();
            let record = root.join("41.pgid");
            let claim = PathBuf::from(format!("{}.supervisor.v1", record.display()));
            let script = protocol();
            let shell = std::env::var("RCH_TEST_SHELL").unwrap_or_else(|_| "/bin/sh".to_owned());
            let worker = rch_common::testing::worker_binary();
            let self_exe = std::env::current_exe().expect("current test exe");
            Self {
                root,
                record,
                claim,
                script,
                shell,
                worker,
                self_exe,
                children: Vec::new(),
                retained_fds: Vec::new(),
                handles: Vec::new(),
            }
        }

        fn full_pipe(&self) -> (OwnedFd, OwnedFd, usize) {
            let (read_fd, write_fd) = pipe_with(PipeFlags::CLOEXEC).expect("pipe_with CLOEXEC");
            fcntl_setfl(&write_fd, OFlags::NONBLOCK).expect("set pipe write nonblocking");
            let chunk = [b'x'; 4096];
            let mut total = 0usize;
            loop {
                match fd_write(&write_fd, &chunk) {
                    Ok(n) => total += n,
                    Err(Errno::AGAIN) => break,
                    Err(err) => panic!("fill pipe: {err}"),
                }
            }
            fcntl_setfl(&write_fd, OFlags::empty()).expect("restore pipe write blocking");
            assert!(total > 0, "pipe must hold data");
            (read_fd, write_fd, total)
        }

        fn start(&mut self, opts: StartOpts<'_>) -> Launch {
            let (read_fd, write_fd, filled) = if opts.full {
                self.full_pipe()
            } else {
                let (r, w) = pipe_with(PipeFlags::CLOEXEC).expect("pipe_with CLOEXEC");
                (r, w, 0)
            };
            let read_fd = if opts.disconnected {
                drop(read_fd);
                None
            } else {
                Some(read_fd)
            };

            // Model the source-holder's inherited open-file-description lock.
            // The parent closes its duplicate immediately after spawn: only this
            // launch may keep it locked. Sequential harness=false execution
            // guarantees no concurrent spawn can inherit the non-CLOEXEC fd.
            let lock_path = self
                .root
                .join(format!("source-{}.lock", self.children.len()));
            let lock_raw = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(&lock_path)
                .expect("open source lock");
            flock(&lock_raw, FlockOperation::LockExclusive).expect("flock source lock");
            // Dup to fd >= 10 and clear FD_CLOEXEC so neither `exec 3>&2`
            // nor the protocol's borrowed fd range (4..=9) can overwrite it.
            let lock = fcntl_dupfd_cloexec(&lock_raw, 10).expect("dup inherited lock to fd >= 10");
            fcntl_setfd(&lock, FdFlags::empty()).expect("clear CLOEXEC on inherited lock");
            drop(lock_raw);

            let stderr_dup = write_fd.try_clone().expect("clone write pipe for stderr");
            let body = format!(
                "exec 3>&2\n{}",
                opts.script.as_deref().unwrap_or(&self.script)
            );
            let stdout_cfg = if opts.capture_stdout {
                Stdio::piped()
            } else {
                Stdio::null()
            };
            let mut cmd = Command::new(&self.worker);
            cmd.args([
                "setsid",
                "--",
                &self.shell,
                "-c",
                &body,
                "rch-build",
                self.record.to_str().expect("utf8 record"),
                "10",
                "RCH_TEST",
                "41",
            ]);
            if let Some(raw_cmd) = opts.raw_command {
                cmd.args(raw_cmd);
            } else {
                cmd.args([
                    self.self_exe.to_str().expect("utf8 exe"),
                    "--helper",
                    opts.helper_mode,
                    self.root.to_str().expect("utf8 root"),
                    &opts.code.to_string(),
                ]);
            }
            // rch exports the dispatcher's timing scale into remote builds
            // (timing::shell_prefix). finish() has a fixed outer deadline, so
            // run the protocol at the unscaled budgets it was written for.
            let child = cmd
                .env("RCH_WKR_BIN", &self.worker)
                .env("RCH_TIMING_SCALE", "1")
                .stdin(Stdio::null())
                .stdout(stdout_cfg)
                .stderr(Stdio::from(stderr_dup))
                .spawn()
                .expect("spawn supervised backpressure launch");
            drop(lock);

            let pid = Pid::from_child(&child);
            self.handles
                .push(pidfd_open(pid, PidfdFlags::empty()).expect("pidfd_open supervisor"));
            self.retained_fds.push(write_fd);
            let child_idx = self.children.len();
            self.children.push(child);
            Launch {
                child_idx,
                read_fd,
                filled,
                lock_path,
            }
        }

        fn finish(&mut self, launch: &mut Launch, expected: i32) -> Vec<u8> {
            let deadline = Instant::now() + Duration::from_secs(4);
            let status = loop {
                if let Some(st) = self.children[launch.child_idx]
                    .try_wait()
                    .expect("poll supervisor")
                {
                    break st;
                }
                if Instant::now() >= deadline {
                    let lock = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&launch.lock_path)
                        .expect("open lock for diagnosis");
                    if flock(&lock, FlockOperation::NonBlockingLockExclusive).is_err() {
                        panic!("terminal diagnostic blocked the supervisor AND its inherited lock");
                    }
                    panic!("supervisor remains blocked on terminal diagnostics");
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            assert_eq!(status.code(), Some(expected), "unexpected exit status");

            let lock = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&launch.lock_path)
                .expect("open lock after exit");
            // `timeout --signal=KILL` kills a blocked diagnostic writer and itself at
            // once. The launch can return before the writer is gone, which took up to
            // 51 ms on a busy host. A writer left running holds the lock for the rest
            // of its 1 s budget and still fails here.
            let released = Instant::now() + Duration::from_millis(500);
            while flock(&lock, FlockOperation::NonBlockingLockExclusive).is_err() {
                assert!(
                    Instant::now() < released,
                    "an exited launch left an inherited ownership descriptor held"
                );
                std::thread::sleep(Duration::from_millis(5));
            }

            // Only inspect diagnostics AFTER exit and release have been asserted.
            let Some(read_fd) = launch.read_fd.as_ref() else {
                return Vec::new();
            };
            fcntl_setfl(read_fd, OFlags::NONBLOCK).expect("set read pipe nonblocking");
            let mut received = Vec::new();
            let mut buf = [0u8; 65536];
            loop {
                match fd_read(read_fd, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => received.extend_from_slice(&buf[..n]),
                    Err(Errno::AGAIN) => break,
                    Err(err) => panic!("drain diagnostic pipe: {err}"),
                }
            }
            assert!(
                received.len() >= launch.filled,
                "received {} < filled {}",
                received.len(),
                launch.filled
            );
            received[launch.filled..].to_vec()
        }

        fn admitted(&mut self, launch: &Launch) -> usize {
            let deadline = Instant::now() + Duration::from_secs(5);
            let ready = self.root.join("ready");
            while Instant::now() < deadline {
                if let Ok(meta) = fs::metadata(&ready)
                    && meta.len() > 0
                {
                    let pid_raw: i32 = fs::read_to_string(&ready)
                        .expect("read ready")
                        .trim()
                        .parse()
                        .expect("parse ready pid");
                    let pid = Pid::from_raw(pid_raw).expect("valid ready pid");
                    let handle = pidfd_open(pid, PidfdFlags::empty()).expect("pidfd_open payload");
                    let idx = self.handles.len();
                    self.handles.push(handle);
                    return idx;
                }
                assert!(
                    self.children[launch.child_idx]
                        .try_wait()
                        .expect("poll launch")
                        .is_none(),
                    "workload did not pass admission"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("workload did not start");
        }

        fn assert_dead(&self, handle_idx: usize) {
            let mut fds = [PollFd::new(&self.handles[handle_idx], PollFlags::IN)];
            let ready = poll(
                &mut fds,
                Some(&Timespec {
                    tv_sec: 1,
                    tv_nsec: 0,
                }),
            )
            .expect("poll payload pidfd");
            assert!(ready > 0, "payload survived terminal return");
        }

        fn read_child_stdout(&mut self, launch: &Launch) -> Vec<u8> {
            let mut out = self.children[launch.child_idx]
                .stdout
                .take()
                .expect("captured stdout");
            let mut buf = Vec::new();
            out.read_to_end(&mut buf).expect("read stdout");
            buf
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            for handle in &self.handles {
                let _ = pidfd_send_signal(handle, Signal::KILL);
            }
            for child in &mut self.children {
                if child.try_wait().ok().flatten().is_none() {
                    let _ = child.kill();
                }
                let _ = child.wait();
            }
        }
    }

    fn test_existing_record_refuses_and_releases_inherited_lock_with_full_stderr() {
        let mut f = Fixture::new();
        fs::write(&f.record, b"retained-execution\n").unwrap();
        let before = fs::read(&f.record).unwrap();
        let mut launch = f.start(StartOpts::defaults());
        f.finish(&mut launch, 255);
        assert_eq!(fs::read(&f.record).unwrap(), before);
        assert!(!f.root.join("ready").exists());
    }

    fn test_existing_claim_refuses_without_blocking_on_mkdir_diagnostic() {
        let mut f = Fixture::new();
        fs::create_dir(&f.claim).unwrap();
        let sentinel = f.claim.join("retained");
        fs::write(&sentinel, b"original owner").unwrap();
        let mut launch = f.start(StartOpts::defaults());
        f.finish(&mut launch, 255);
        assert_eq!(fs::read(&sentinel).unwrap(), b"original owner");
        assert!(!f.record.exists());
        assert!(!f.root.join("ready").exists());
    }

    fn test_missing_receipt_stops_payload_and_returns_unconfirmed_without_a_reader() {
        let mut f = Fixture::new();
        let mut launch = f.start(StartOpts::defaults());
        let handle = f.admitted(&launch);
        let original = fs::read(&f.record).unwrap();
        fs::rename(&f.record, f.root.join("retained-record")).unwrap();
        fs::write(f.root.join("release"), b"").unwrap();
        f.finish(&mut launch, 255);
        f.assert_dead(handle);
        assert_eq!(
            fs::read(f.root.join("artifact")).unwrap(),
            b"completed-output"
        );
        assert_eq!(fs::read(f.root.join("retained-record")).unwrap(), original);
        assert!(f.claim.exists());
    }

    fn test_invalid_result_does_not_turn_into_success_or_hold_source_ownership() {
        let mut f = Fixture::new();
        let mut launch = f.start(StartOpts::defaults());
        let handle = f.admitted(&launch);
        // Publish an invalid report while the payload is still running. The
        // actual supervisor must stop it, then preserve the unknown outcome.
        let result = f.claim.join("result");
        fs::write(&result, "wrong execution identity\n").unwrap();
        fs::set_permissions(&result, Permissions::from_mode(0o600)).unwrap();
        f.finish(&mut launch, 255);
        f.assert_dead(handle);
        assert!(!f.root.join("artifact").exists());
        assert!(f.record.exists());
    }

    fn test_available_reader_still_receives_exact_duplicate_refusal() {
        let mut f = Fixture::new();
        fs::write(&f.record, "retained\n").unwrap();
        let mut launch = f.start(StartOpts {
            full: false,
            ..StartOpts::defaults()
        });
        let diagnostic = f.finish(&mut launch, 255);
        assert_eq!(diagnostic, b"RCH_SCOPED_LAUNCH_ALREADY_OWNED\n");
    }

    fn test_normal_nonzero_workload_status_and_output_are_unchanged() {
        let mut f = Fixture::new();
        let mut launch = f.start(StartOpts {
            code: 23,
            ..StartOpts::defaults()
        });
        let handle = f.admitted(&launch);
        fs::write(f.root.join("release"), b"").unwrap();
        f.finish(&mut launch, 23);
        f.assert_dead(handle);
        assert_eq!(
            fs::read(f.root.join("artifact")).unwrap(),
            b"completed-output"
        );
    }

    fn test_missing_claim_parent_refuses_setup_without_an_output_consumer() {
        let mut f = Fixture::new();
        f.record = f.root.join("missing-parent").join("41.pgid");
        let mut launch = f.start(StartOpts::defaults());
        f.finish(&mut launch, 125);
        assert!(!f.record.exists());
        assert!(!f.root.join("ready").exists());
    }

    fn test_readable_setup_refusal_retains_its_exact_marker() {
        let mut f = Fixture::new();
        f.record = f.root.join("missing-parent").join("41.pgid");
        let mut launch = f.start(StartOpts {
            full: false,
            ..StartOpts::defaults()
        });
        let diagnostic = f.finish(&mut launch, 125);
        assert_eq!(diagnostic, b"\nRCH_TEST_IDENTITY_UNAVAILABLE\n");
        assert!(!f.root.join("ready").exists());
    }

    fn test_disconnected_consumer_cannot_replace_refusal_with_sigpipe() {
        let mut f = Fixture::new();
        fs::write(&f.record, "retained\n").unwrap();
        let mut launch = f.start(StartOpts {
            full: false,
            disconnected: true,
            ..StartOpts::defaults()
        });
        f.finish(&mut launch, 255);
        assert_eq!(fs::read_to_string(&f.record).unwrap(), "retained\n");
        assert!(!f.root.join("ready").exists());
    }

    fn test_concurrent_unrelated_job_keeps_running_through_report_timeout() {
        let mut f = Fixture::new();
        let beats = f.root.join("other-job");
        let other = Command::new(&f.self_exe)
            .args(["--helper", "heartbeat", beats.to_str().expect("utf8 beats")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn unrelated heartbeat");
        let other_pid = Pid::from_child(&other);
        f.handles
            .push(pidfd_open(other_pid, PidfdFlags::empty()).expect("pidfd_open other"));
        let other_idx = f.children.len();
        f.children.push(other);

        let end = Instant::now() + Duration::from_secs(3);
        while !beats.exists() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(beats.exists(), "unrelated job did not start ticking");
        let before = fs::metadata(&beats).unwrap().len();
        fs::write(&f.record, "retained\n").unwrap();
        let mut launch = f.start(StartOpts::defaults());
        f.finish(&mut launch, 255);
        assert!(f.children[other_idx].try_wait().unwrap().is_none());
        assert!(fs::metadata(&beats).unwrap().len() > before);
    }

    fn test_payload_stdout_stderr_and_nonzero_exit_remain_byte_exact() {
        let mut f = Fixture::new();
        let mut launch = f.start(StartOpts {
            full: false,
            helper_mode: "binary-exit23",
            capture_stdout: true,
            ..StartOpts::defaults()
        });
        let diagnostic = f.finish(&mut launch, 23);
        let expected_stdout: Vec<u8> = (0..2).flat_map(|_| 0_u8..=255).collect();
        assert_eq!(f.read_child_stdout(&launch), expected_stdout);
        assert_eq!(diagnostic, b"payload-stderr:\x00\xff\n");
    }

    fn test_closed_stderr_remains_closed_in_the_workload() {
        let mut f = Fixture::new();
        let script = format!("exec 2>&-\n{}", f.script);
        // Use /bin/sh rather than the Rust test binary because Rust's std
        // runtime (sanitize_standard_fds) reopens closed fd 0/1/2 to /dev/null
        // before main() runs, which would mask a real closed stderr.
        let mut launch = f.start(StartOpts {
            script: Some(script),
            raw_command: Some(vec![
                "/bin/sh".into(),
                "-c".into(),
                "if [ -e /proc/self/fd/2 ]; then exit 99; fi; printf closed-stderr; exit 23".into(),
            ]),
            capture_stdout: true,
            ..StartOpts::defaults()
        });
        f.finish(&mut launch, 23);
        assert_eq!(f.read_child_stdout(&launch), b"closed-stderr");
    }

    pub fn run_main() {
        let args: Vec<String> = std::env::args().collect();
        if let Some(code) = maybe_run_helper(&args) {
            std::process::exit(code);
        }

        let tests: &[(&str, fn())] = &[
            (
                "existing_record_refuses_and_releases_inherited_lock_with_full_stderr",
                test_existing_record_refuses_and_releases_inherited_lock_with_full_stderr,
            ),
            (
                "existing_claim_refuses_without_blocking_on_mkdir_diagnostic",
                test_existing_claim_refuses_without_blocking_on_mkdir_diagnostic,
            ),
            (
                "missing_receipt_stops_payload_and_returns_unconfirmed_without_a_reader",
                test_missing_receipt_stops_payload_and_returns_unconfirmed_without_a_reader,
            ),
            (
                "invalid_result_does_not_turn_into_success_or_hold_source_ownership",
                test_invalid_result_does_not_turn_into_success_or_hold_source_ownership,
            ),
            (
                "available_reader_still_receives_exact_duplicate_refusal",
                test_available_reader_still_receives_exact_duplicate_refusal,
            ),
            (
                "normal_nonzero_workload_status_and_output_are_unchanged",
                test_normal_nonzero_workload_status_and_output_are_unchanged,
            ),
            (
                "missing_claim_parent_refuses_setup_without_an_output_consumer",
                test_missing_claim_parent_refuses_setup_without_an_output_consumer,
            ),
            (
                "readable_setup_refusal_retains_its_exact_marker",
                test_readable_setup_refusal_retains_its_exact_marker,
            ),
            (
                "disconnected_consumer_cannot_replace_refusal_with_sigpipe",
                test_disconnected_consumer_cannot_replace_refusal_with_sigpipe,
            ),
            (
                "concurrent_unrelated_job_keeps_running_through_report_timeout",
                test_concurrent_unrelated_job_keeps_running_through_report_timeout,
            ),
            (
                "payload_stdout_stderr_and_nonzero_exit_remain_byte_exact",
                test_payload_stdout_stderr_and_nonzero_exit_remain_byte_exact,
            ),
            (
                "closed_stderr_remains_closed_in_the_workload",
                test_closed_stderr_remains_closed_in_the_workload,
            ),
        ];

        let mut list_only = false;
        let mut exact = false;
        let mut ignored_only = false;
        let mut filters = Vec::new();
        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--list" => list_only = true,
                "--exact" => exact = true,
                "--ignored" => ignored_only = true,
                "--nocapture" | "--show-output" | "--quiet" | "-q" | "--include-ignored" => {}
                "--format" | "--test-threads" | "--color" | "--logfile" | "--skip" => {
                    i += 1;
                }
                s if s.starts_with("--") => {}
                other => filters.push(other.to_owned()),
            }
            i += 1;
        }

        let selected: Vec<&(&str, fn())> = tests
            .iter()
            .filter(|(name, _)| {
                if ignored_only {
                    return false;
                }
                if filters.is_empty() {
                    return true;
                }
                filters.iter().any(|f| {
                    if exact {
                        name == f
                    } else {
                        name.contains(f.as_str())
                    }
                })
            })
            .collect();

        if list_only {
            for (name, _) in &selected {
                println!("{name}: test");
            }
            return;
        }

        println!("\nrunning {} tests", selected.len());
        let mut passed = 0usize;
        let mut failed = Vec::new();
        for (name, func) in selected {
            print!("test {name} ... ");
            let _ = io::stdout().flush();
            match std::panic::catch_unwind(*func) {
                Ok(()) => {
                    println!("ok");
                    passed += 1;
                }
                Err(_) => {
                    println!("FAILED");
                    failed.push(*name);
                }
            }
        }
        println!(
            "\ntest result: {}. {} passed; {} failed; 0 ignored; 0 measured",
            if failed.is_empty() { "ok" } else { "FAILED" },
            passed,
            failed.len()
        );
        if !failed.is_empty() {
            eprintln!("failures: {failed:?}");
            std::process::exit(101);
        }
    }
}

#[cfg(target_os = "linux")]
fn main() {
    linux_tests::run_main();
}
