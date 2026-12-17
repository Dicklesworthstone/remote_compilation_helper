//! Actual worker execution and output-pipe lifecycle regressions.
//!
//! Pure-Rust harness (`harness = false`) so the same compiled binary serves as
//! the zero-noise foreground/descendant pipe-retention fixture without an
//! external interpreter (RULE 0.75 / `bd-ymtg5`).
#![forbid(unsafe_code)]

#[cfg(not(unix))]
fn main() {}

#[cfg(unix)]
fn main() {
    unix_impl::main();
}

#[cfg(unix)]
mod unix_impl {
    use nix::sys::signal::{Signal, raise};
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::process::ExitStatusExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    const OUT: &[u8] = b"foreground-out\x00\xff\n";
    const ERR: &[u8] = b"foreground-err\x00\xfe\n";
    const TAIL: &[u8] = b"tail\x00\xfd\n";
    const PAYLOAD_REPEATS: usize = 4096;

    fn payload() -> Vec<u8> {
        let mut data = Vec::with_capacity(256 * PAYLOAD_REPEATS);
        for _ in 0..PAYLOAD_REPEATS {
            data.extend(0u8..=255u8);
        }
        data
    }

    fn posix_quote(value: &str) -> String {
        let mut quoted = String::with_capacity(value.len() + 2);
        quoted.push('\'');
        for ch in value.chars() {
            if ch == '\'' {
                quoted.push_str("'\\''");
            } else {
                quoted.push(ch);
            }
        }
        quoted.push('\'');
        quoted
    }

    fn bytes_contains(haystack: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() {
            return true;
        }
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    fn wait_until<F>(mut predicate: F, detail: &str, timeout: Duration)
    where
        F: FnMut() -> bool,
    {
        let deadline = Instant::now() + timeout;
        while !predicate() {
            assert!(Instant::now() < deadline, "{detail}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn run_descendant_fixture(root: &Path, mode: &str) -> ! {
        let ready_tmp = root.join("descendant-ready.tmp");
        let ready = root.join("descendant-ready");
        let _ = fs::write(&ready_tmp, b"R");
        let _ = fs::rename(&ready_tmp, &ready);

        let release = root.join("release");
        let deadline = Instant::now() + Duration::from_secs(25);
        while !release.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        if mode == "tail" {
            let mut stdout = std::io::stdout().lock();
            let _ = stdout.write_all(TAIL);
            let _ = stdout.flush();
            let mut stderr = std::io::stderr().lock();
            let _ = stderr.write_all(TAIL);
            let _ = stderr.flush();
        }
        let done_tmp = root.join("descendant-done.tmp");
        let done = root.join("descendant-done");
        let _ = fs::write(&done_tmp, b"done");
        let _ = fs::rename(&done_tmp, &done);
        std::process::exit(0);
    }

    fn run_foreground_fixture(root: &Path, mode: &str, code: i32) -> ! {
        if mode == "bulk" {
            let data = payload();
            let mut stdout = std::io::stdout().lock();
            let mut stderr = std::io::stderr().lock();
            // Alternate streams with payloads larger than an ordinary pipe buffer.
            for chunk in data.chunks(16_384) {
                stdout.write_all(chunk).expect("write bulk stdout");
                stderr.write_all(chunk).expect("write bulk stderr");
            }
            stdout.flush().expect("flush bulk stdout");
            stderr.flush().expect("flush bulk stderr");
            std::process::exit(code);
        }
        if mode == "signal" {
            let _ = raise(Signal::SIGTERM);
            std::process::exit(99);
        }
        if mode != "complete" {
            let exe = std::env::current_exe().expect("current_exe for descendant fixture");
            let stdout_cfg = if mode == "stderr" {
                Stdio::null()
            } else {
                Stdio::inherit()
            };
            let stderr_cfg = if mode == "stdout" {
                Stdio::null()
            } else {
                Stdio::inherit()
            };
            // Intentionally do not wait: the foreground exits while the
            // descendant stays alive holding the inherited pipe(s).
            #[allow(clippy::zombie_processes)]
            let _descendant = Command::new(exe)
                .arg("--fixture-descendant")
                .arg(root)
                .arg(mode)
                .stdin(Stdio::null())
                .stdout(stdout_cfg)
                .stderr(stderr_cfg)
                .spawn()
                .expect("spawn descendant pipe holder");
            let ready = root.join("descendant-ready");
            wait_until(
                || ready.exists(),
                "descendant pipe holder never signaled ready",
                Duration::from_secs(5),
            );
        }

        {
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(OUT).expect("write foreground stdout");
            stdout.flush().expect("flush foreground stdout");
            let mut stderr = std::io::stderr().lock();
            stderr.write_all(ERR).expect("write foreground stderr");
            stderr.flush().expect("flush foreground stderr");
        }
        let exiting_tmp = root.join("foreground-exiting.tmp");
        let exiting = root.join("foreground-exiting");
        fs::write(&exiting_tmp, b"ready").expect("write foreground-exiting");
        fs::rename(&exiting_tmp, &exiting).expect("rename foreground-exiting");
        std::process::exit(code);
    }

    struct RunningProcess {
        child: Child,
        stdout_rx: mpsc::Receiver<Vec<u8>>,
        stderr_rx: mpsc::Receiver<Vec<u8>>,
        cached_out: Option<Vec<u8>>,
        cached_err: Option<Vec<u8>>,
    }

    impl RunningProcess {
        fn spawn(mut command: Command) -> Self {
            let mut child = command
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn output_completion process");
            let mut stdout = child.stdout.take().expect("captured stdout");
            let mut stderr = child.stderr.take().expect("captured stderr");
            let (out_tx, stdout_rx) = mpsc::channel();
            let (err_tx, stderr_rx) = mpsc::channel();
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = stdout.read_to_end(&mut buf);
                let _ = out_tx.send(buf);
            });
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = stderr.read_to_end(&mut buf);
                let _ = err_tx.send(buf);
            });
            Self {
                child,
                stdout_rx,
                stderr_rx,
                cached_out: None,
                cached_err: None,
            }
        }

        fn wait_exit(&mut self, timeout: Duration) -> Result<ExitStatus, String> {
            let deadline = Instant::now() + timeout;
            loop {
                match self.child.try_wait() {
                    Ok(Some(status)) => return Ok(status),
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Ok(None) => return Err(format!("process did not exit within {timeout:?}")),
                    Err(err) => return Err(format!("wait failed: {err}")),
                }
            }
        }

        fn take_outputs(&mut self, timeout: Duration) -> (Vec<u8>, Vec<u8>) {
            let deadline = Instant::now() + timeout;
            let out = match self.cached_out.take() {
                Some(buf) => buf,
                None => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    self.stdout_rx
                        .recv_timeout(remaining.max(Duration::from_millis(50)))
                        .unwrap_or_else(|_| {
                            let _ = self.child.kill();
                            panic!("stdout pipe did not close within {timeout:?}");
                        })
                }
            };
            let err = match self.cached_err.take() {
                Some(buf) => buf,
                None => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    self.stderr_rx
                        .recv_timeout(remaining.max(Duration::from_millis(50)))
                        .unwrap_or_else(|_| {
                            let _ = self.child.kill();
                            panic!("stderr pipe did not close within {timeout:?}");
                        })
                }
            };
            (out, err)
        }

        fn collect(mut self, timeout: Duration) -> (ExitStatus, Vec<u8>, Vec<u8>) {
            let deadline = Instant::now() + timeout;
            let status = match self.wait_exit(timeout) {
                Ok(status) => status,
                Err(reason) => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    panic!("{reason}");
                }
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            let (out, err) = self.take_outputs(remaining.max(Duration::from_millis(50)));
            (status, out, err)
        }

        fn pipes_closed_within(&mut self, wait: Duration) -> bool {
            let deadline = Instant::now() + wait;
            while Instant::now() < deadline {
                if self.cached_out.is_none()
                    && let Ok(buf) = self.stdout_rx.try_recv()
                {
                    self.cached_out = Some(buf);
                }
                if self.cached_err.is_none()
                    && let Ok(buf) = self.stderr_rx.try_recv()
                {
                    self.cached_err = Some(buf);
                }
                if self.cached_out.is_some() && self.cached_err.is_some() {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            self.cached_out.is_some() && self.cached_err.is_some()
        }
    }

    struct Fixture {
        _temp: tempfile::TempDir,
        root: PathBuf,
        running: Option<RunningProcess>,
        descendant: bool,
    }

    impl Fixture {
        fn new() -> Self {
            let temp = tempfile::Builder::new()
                .prefix("rch-output-completion-")
                .tempdir()
                .expect("create output_completion fixture root");
            let root = temp.path().to_path_buf();
            Self {
                _temp: temp,
                root,
                running: None,
                descendant: false,
            }
        }

        fn start(&mut self, mode: &str, code: i32, direct: bool) {
            self.descendant = !matches!(mode, "bulk" | "signal" | "complete");
            let self_exe = std::env::current_exe().expect("current_exe");
            let self_exe_str = self_exe.to_str().expect("UTF-8 test binary path");
            let root_str = self.root.to_str().expect("UTF-8 fixture root");
            let code_str = code.to_string();

            let mut command = if direct {
                #[cfg(target_os = "linux")]
                let mut cmd = {
                    let mut c = Command::new("env");
                    c.args(["--default-signal=TERM", "--"]).arg(&self_exe);
                    c
                };
                #[cfg(not(target_os = "linux"))]
                let mut cmd = Command::new(&self_exe);
                cmd.arg("--fixture-foreground")
                    .arg(&self.root)
                    .arg(mode)
                    .arg(&code_str);
                cmd
            } else {
                #[cfg(target_os = "linux")]
                let argv: [&str; 8] = [
                    "env",
                    "--default-signal=TERM",
                    "--",
                    self_exe_str,
                    "--fixture-foreground",
                    root_str,
                    mode,
                    &code_str,
                ];
                #[cfg(not(target_os = "linux"))]
                let argv: [&str; 5] = [
                    self_exe_str,
                    "--fixture-foreground",
                    root_str,
                    mode,
                    &code_str,
                ];
                let inner = argv
                    .into_iter()
                    .map(posix_quote)
                    .collect::<Vec<_>>()
                    .join(" ");
                let mut cmd = Command::new(env!("CARGO_BIN_EXE_rch-wkr"));
                cmd.args(["execute", "--workdir"])
                    .arg(&self.root)
                    .arg("--command")
                    .arg(format!("exec {inner}"));
                cmd
            };

            command.env_clear();
            for (key, value) in std::env::vars_os() {
                if !key.to_string_lossy().starts_with("RCH_") {
                    command.env(key, value);
                }
            }
            command
                .env("HOME", &self.root)
                .env("XDG_CACHE_HOME", self.root.join("cache"))
                .env("XDG_CONFIG_HOME", self.root.join("config"))
                .env("RUST_LOG", "off")
                .env("TOKIO_WORKER_THREADS", "2");

            self.running = Some(RunningProcess::spawn(command));
        }

        fn release(&self) {
            let tmp = self.root.join("release.tmp");
            let target = self.root.join("release");
            let _ = fs::write(&tmp, b"release");
            let _ = fs::rename(&tmp, &target);
        }

        fn collect(&mut self) -> (ExitStatus, Vec<u8>, Vec<u8>) {
            self.running
                .take()
                .expect("process was started")
                .collect(Duration::from_secs(12))
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.release();
            if let Some(mut running) = self.running.take()
                && running.wait_exit(Duration::from_secs(5)).is_err()
            {
                let _ = running.child.kill();
                let _ = running.child.wait();
            }
            if self.descendant && self.root.join("foreground-exiting").exists() {
                if std::thread::panicking() {
                    let deadline = Instant::now() + Duration::from_secs(8);
                    while !self.root.join("descendant-done").exists() && Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                } else {
                    wait_until(
                        || self.root.join("descendant-done").exists(),
                        "fixture descendant did not acknowledge release",
                        Duration::from_secs(8),
                    );
                }
            }
        }
    }

    fn assert_retained(mode: &str, foreground_exit: i32, expected_exit: i32) {
        let mut fixture = Fixture::new();
        fixture.start(mode, foreground_exit, false);
        wait_until(
            || fixture.root.join("foreground-exiting").exists(),
            "foreground did not reach exit",
            Duration::from_secs(8),
        );
        let (status, out, err) = fixture.collect();
        assert_eq!(
            status.code(),
            Some(expected_exit),
            "mode={mode} status={status:?} stdout={out:?} stderr={}",
            String::from_utf8_lossy(&err)
        );
        assert_eq!(out, OUT, "mode={mode}");
        assert!(
            bytes_contains(&err, ERR),
            "mode={mode} missing foreground stderr: {:?}",
            String::from_utf8_lossy(&err)
        );
        assert!(!fixture.root.join("release").exists());
        assert!(
            !fixture.root.join("descendant-done").exists(),
            "the test did not keep the pipe holder alive"
        );
        if foreground_exit == 0 {
            assert!(
                bytes_contains(&err, b"output stream to the client was truncated"),
                "missing truncation notice in stderr: {}",
                String::from_utf8_lossy(&err)
            );
        }
    }

    fn test_retained_stdout_cannot_hang_a_successful_command() {
        assert_retained("stdout", 0, 122);
    }

    fn test_retained_stderr_cannot_hang_a_successful_command() {
        assert_retained("stderr", 0, 122);
    }

    fn test_retained_both_pipes_cannot_hide_a_compiler_failure() {
        assert_retained("both", 42, 42);
    }

    fn test_tail_within_the_drain_window_is_not_discarded() {
        let mut fixture = Fixture::new();
        fixture.start("tail", 0, false);
        wait_until(
            || fixture.root.join("foreground-exiting").exists(),
            "foreground did not reach exit",
            Duration::from_secs(8),
        );
        fixture.release();
        let (status, out, err) = fixture.collect();
        let mut expected_out = OUT.to_vec();
        expected_out.extend_from_slice(TAIL);
        let mut expected_err = ERR.to_vec();
        expected_err.extend_from_slice(TAIL);
        assert_eq!(status.code(), Some(0));
        assert_eq!(out, expected_out);
        assert_eq!(err, expected_err);
    }

    fn test_large_binary_stdout_and_stderr_are_conserved() {
        let mut fixture = Fixture::new();
        fixture.start("bulk", 0, false);
        let (status, out, err) = fixture.collect();
        let expected = payload();
        assert_eq!(
            status.code(),
            Some(0),
            "bulk stderr prefix: {}",
            String::from_utf8_lossy(&err[..err.len().min(4096)])
        );
        assert_eq!(out, expected);
        assert_eq!(err, expected);
    }

    fn test_execute_keeps_caller_files_intact_and_refreshes_only_the_directory() {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, symlink};
        let home = tempfile::tempdir().unwrap();
        let run = |workdir: &Path| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_rch-wkr"));
            command
                .args(["execute", "--workdir"])
                .arg(workdir)
                .args(["--command", "printf executed"])
                .env("HOME", home.path())
                .env("XDG_CACHE_HOME", home.path().join(".cache"))
                .env("RUST_LOG", "off")
                .env("TOKIO_WORKER_THREADS", "2");
            RunningProcess::spawn(command).collect(Duration::from_secs(5))
        };
        let missing = home.path().join("missing");
        let (status, out, _) = run(&missing);
        assert!(!status.success());
        assert!(out.is_empty() && !missing.exists());
        let outside = home.path().join("caller");
        fs::write(&outside, b"private").unwrap();
        for kind in ["absent", "file", "symlink", "hardlink", "fifo"] {
            let workdir = home.path().join(kind);
            fs::create_dir(&workdir).unwrap();
            let marker = workdir.join(".rch_last_used");
            match kind {
                "absent" => {}
                "file" => fs::write(&marker, b"existing").unwrap(),
                "symlink" => symlink(&outside, &marker).unwrap(),
                "hardlink" => fs::hard_link(&outside, &marker).unwrap(),
                "fifo" => {
                    #[cfg(target_vendor = "apple")]
                    assert!(
                        Command::new("/usr/bin/mkfifo")
                            .arg(&marker)
                            .status()
                            .unwrap()
                            .success()
                    );
                    #[cfg(not(target_vendor = "apple"))]
                    rustix::fs::mkfifoat(
                        rustix::fs::CWD,
                        &marker,
                        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
                    )
                    .unwrap();
                }
                _ => unreachable!(),
            }
            let before = marker
                .symlink_metadata()
                .ok()
                .map(|m| (m.ino(), m.ctime(), m.len()));
            let directory = fs::File::open(&workdir).unwrap();
            directory.set_modified(std::time::UNIX_EPOCH).unwrap();
            let (status, out, err) = run(&workdir);
            assert!(
                status.success(),
                "{kind}: {status} {}",
                String::from_utf8_lossy(&err)
            );
            assert_eq!(out, b"executed");
            assert!(directory.metadata().unwrap().modified().unwrap() > std::time::UNIX_EPOCH);
            assert_eq!(
                marker
                    .symlink_metadata()
                    .ok()
                    .map(|m| (m.ino(), m.ctime(), m.len())),
                before
            );
            assert_eq!(fs::read(&outside).unwrap(), b"private");
            match kind {
                "absent" => assert_eq!(fs::read_dir(&workdir).unwrap().count(), 0),
                "fifo" => assert!(marker.symlink_metadata().unwrap().file_type().is_fifo()),
                "file" => assert_eq!(fs::read(marker).unwrap(), b"existing"),
                "symlink" => assert_eq!(fs::read_link(marker).unwrap(), outside),
                "hardlink" => assert_eq!(fs::read(marker).unwrap(), b"private"),
                _ => unreachable!(),
            }
        }
    }

    fn test_ordinary_exit_is_preserved() {
        let mut fixture = Fixture::new();
        fixture.start("complete", 42, false);
        let (status, out, err) = fixture.collect();
        assert_eq!(status.code(), Some(42));
        assert_eq!(out, OUT);
        assert_eq!(err, ERR);
    }

    fn test_signal_exit_is_preserved() {
        let mut fixture = Fixture::new();
        fixture.start("signal", 0, false);
        let (status, out, err) = fixture.collect();
        assert_eq!(status.code(), Some(128 + Signal::SIGTERM as i32));
        assert!(out.is_empty());
        assert!(err.is_empty());
    }

    fn test_fixture_controls_verify_kernel_pipe_retention() {
        for mode in ["stdout", "stderr", "both", "tail"] {
            let mut fixture = Fixture::new();
            fixture.start(mode, 0, true);
            let running = fixture.running.as_mut().expect("running direct fixture");
            let status = running
                .wait_exit(Duration::from_secs(5))
                .expect("direct foreground exits");
            assert_eq!(status.code(), Some(0));
            assert!(
                !running.pipes_closed_within(Duration::from_millis(100)),
                "fixture mode={mode} did not retain an output pipe"
            );
            fixture.release();
            let mut running = fixture.running.take().expect("running direct fixture");
            let (out, err) = running.take_outputs(Duration::from_secs(5));
            let mut expected_out = OUT.to_vec();
            let mut expected_err = ERR.to_vec();
            if mode == "tail" {
                expected_out.extend_from_slice(TAIL);
                expected_err.extend_from_slice(TAIL);
            }
            assert_eq!(out, expected_out, "direct mode={mode}");
            assert_eq!(err, expected_err, "direct mode={mode}");
        }

        for (mode, code) in [("bulk", 0), ("complete", 42), ("signal", 0)] {
            let mut fixture = Fixture::new();
            fixture.start(mode, code, true);
            let (status, out, err) = fixture.collect();
            match mode {
                "bulk" => {
                    let expected = payload();
                    assert_eq!(status.code(), Some(0));
                    assert_eq!(out, expected);
                    assert_eq!(err, expected);
                }
                "complete" => {
                    assert_eq!(status.code(), Some(42));
                    assert_eq!(out, OUT);
                    assert_eq!(err, ERR);
                }
                "signal" => {
                    assert_eq!(status.signal(), Some(Signal::SIGTERM as i32));
                    assert!(out.is_empty());
                    assert!(err.is_empty());
                }
                _ => unreachable!(),
            }
        }
    }

    fn run_suite(args: &[String], tests: &[(&str, fn())]) {
        let mut list_only = false;
        let mut exact = false;
        let mut ignored_only = false;
        let mut filters = Vec::new();
        let mut skip_next = false;
        for arg in args.iter().skip(1) {
            if skip_next {
                skip_next = false;
                continue;
            }
            match arg.as_str() {
                "--list" => list_only = true,
                "--exact" => exact = true,
                "--ignored" => ignored_only = true,
                "--nocapture" | "--show-output" | "--include-ignored" | "--quiet" | "-q" => {}
                "--format" | "--test-threads" | "--color" => skip_next = true,
                s if s.starts_with("--") => {}
                other => filters.push(other),
            }
        }

        let selected: Vec<(&str, fn())> = if ignored_only {
            Vec::new()
        } else {
            tests
                .iter()
                .copied()
                .filter(|(name, _)| {
                    filters.is_empty()
                        || filters.iter().any(|filter| {
                            if exact {
                                name == filter
                            } else {
                                name.contains(filter)
                            }
                        })
                })
                .collect()
        };

        if list_only {
            for (name, _) in &selected {
                println!("{name}: test");
            }
            return;
        }

        println!("\nrunning {} tests", selected.len());
        let mut passed = 0usize;
        for (name, test_fn) in selected {
            test_fn();
            println!("test {name} ... ok");
            passed += 1;
        }
        println!("\ntest result: ok. {passed} passed; 0 failed; 0 ignored; 0 measured");
    }

    pub(super) fn main() {
        let args: Vec<String> = std::env::args().collect();
        if args.get(1).map(String::as_str) == Some("--fixture-foreground") {
            let root = PathBuf::from(args.get(2).expect("fixture root"));
            let mode = args.get(3).expect("fixture mode");
            let code: i32 = args
                .get(4)
                .expect("fixture exit code")
                .parse()
                .expect("numeric exit code");
            run_foreground_fixture(&root, mode, code);
        }
        if args.get(1).map(String::as_str) == Some("--fixture-descendant") {
            let root = PathBuf::from(args.get(2).expect("fixture root"));
            let mode = args.get(3).expect("fixture mode");
            run_descendant_fixture(&root, mode);
        }

        let tests: &[(&str, fn())] = &[
            (
                "execute_keeps_caller_files_intact_and_refreshes_only_the_directory",
                test_execute_keeps_caller_files_intact_and_refreshes_only_the_directory,
            ),
            (
                "retained_stdout_cannot_hang_a_successful_command",
                test_retained_stdout_cannot_hang_a_successful_command,
            ),
            (
                "retained_stderr_cannot_hang_a_successful_command",
                test_retained_stderr_cannot_hang_a_successful_command,
            ),
            (
                "retained_both_pipes_cannot_hide_a_compiler_failure",
                test_retained_both_pipes_cannot_hide_a_compiler_failure,
            ),
            (
                "tail_within_the_drain_window_is_not_discarded",
                test_tail_within_the_drain_window_is_not_discarded,
            ),
            (
                "large_binary_stdout_and_stderr_are_conserved",
                test_large_binary_stdout_and_stderr_are_conserved,
            ),
            (
                "ordinary_exit_is_preserved",
                test_ordinary_exit_is_preserved,
            ),
            ("signal_exit_is_preserved", test_signal_exit_is_preserved),
            (
                "fixture_controls_verify_kernel_pipe_retention",
                test_fixture_controls_verify_kernel_pipe_retention,
            ),
        ];

        run_suite(&args, tests);
    }
}
