//! Native stdin and cancellation checks against the compiled launch protocol.
//!
//! Only policy-file discovery is redirected to a private fixture. Process
//! identity, record publication, admission, workload execution, output,
//! deadlines, group census, and cancellation all use the production shell.
//! No live SSH, daemon, or systemd is involved. Fixtures are retained; cleanup
//! signals only test-owned processes, never an unbound historical PID.
#![forbid(unsafe_code)]

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
mod linux_tests {
    use std::collections::BTreeMap;
    use std::fs::{self, File, Permissions};
    use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT as PROTOCOL;
    use rustix::event::{PollFd, PollFlags, poll};
    use rustix::process::{
        Pid, PidfdFlags, Signal, getpriority_process, kill_process, kill_process_group, pidfd_open,
        pidfd_send_signal, setpriority_process,
    };

    const CORE: &str = include_str!("../src/remote_process.sh");
    const SELECT: &str = r#"
rch_policy_select_file() {
    rch_policy_file=${RCH_STDIN_POLICY-}
    rch_policy_owner=$(id -u)
}
"#;

    const S_IFMT: u32 = 0o170_000;
    const S_IFREG: u32 = 0o100_000;
    const S_IFSOCK: u32 = 0o140_000;

    fn neutral_scheduling() {
        // Cargo under ananicy can run at nice 19, which starves 1-second
        // deadlines when inherited. Lower back to 0 when the host allows it.
        if let Ok(prio) = getpriority_process(None)
            && prio > 0
        {
            let _ = setpriority_process(None, 0);
        }
    }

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
        replace_protocol_source(PROTOCOL, CORE, &format!("{CORE}{SELECT}"))
    }

    fn quote_transport(value: &str) -> String {
        let is_safe = !value.is_empty()
            && value.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'-' | b'_' | b'=' | b'/' | b',' | b'.' | b'+')
            });
        if is_safe {
            return value.to_owned();
        }
        let mut out = String::with_capacity(value.len() + 2);
        out.push('\'');
        for ch in value.chars() {
            if matches!(ch, '\'' | '!') {
                out.push('\'');
                out.push('\\');
                out.push(ch);
                out.push('\'');
            } else {
                out.push(ch);
            }
        }
        out.push('\'');
        out
    }

    fn posix_quote(value: &str) -> String {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('\'');
        for ch in value.chars() {
            if ch == '\'' {
                out.push_str("'\\''");
            } else {
                out.push(ch);
            }
        }
        out.push('\'');
        out
    }

    fn process_stat(pid: u32) -> Option<(u8, u32, u64)> {
        let raw = fs::read(format!("/proc/{pid}/stat")).ok()?;
        let pos = raw.windows(2).rposition(|w| w == b") ")?;
        let tail = std::str::from_utf8(&raw[pos + 2..]).ok()?;
        let fields: Vec<&str> = tail.split_whitespace().collect();
        if fields.len() <= 19 {
            return None;
        }
        let state = *fields[0].as_bytes().first()?;
        let pgrp: u32 = fields[2].parse().ok()?;
        let birth: u64 = fields[19].parse().ok()?;
        Some((state, pgrp, birth))
    }

    /// Child helper modes invoked via self-reexec (`<test_exe> --helper <mode> ...`).
    pub fn maybe_run_helper(args: &[String]) -> Option<i32> {
        if args.get(1).map(String::as_str) != Some("--helper") {
            return None;
        }
        let mode = args.get(2).map(String::as_str).expect("helper mode");
        let rest = &args[3..];
        let code = match mode {
            "cat" => {
                let mut buf = Vec::new();
                io::stdin().read_to_end(&mut buf).expect("read stdin");
                io::stdout().write_all(&buf).expect("write stdout");
                0
            }
            "cat-diag-exit7" => {
                let mut buf = Vec::new();
                io::stdin().read_to_end(&mut buf).expect("read stdin");
                io::stdout().write_all(&buf).expect("write stdout");
                io::stderr()
                    .write_all(b"diagnostic\n")
                    .expect("write stderr");
                7
            }
            "assert-reg-cat" => {
                let st = rustix::fs::fstat(io::stdin()).expect("fstat stdin");
                assert_eq!(st.st_mode & S_IFMT, S_IFREG, "stdin must remain S_IFREG");
                let mut buf = Vec::new();
                io::stdin().read_to_end(&mut buf).expect("read stdin");
                io::stdout().write_all(&buf).expect("write stdout");
                0
            }
            "dump-argv-cat" => {
                let argv_slice = if rest.first().map(String::as_str) == Some("--") {
                    &rest[1..]
                } else {
                    rest
                };
                let encoded = serde_json::to_string(argv_slice).expect("encode argv json");
                let mut out = io::stdout().lock();
                writeln!(out, "{encoded}").expect("write argv json");
                out.flush().expect("flush argv json");
                let mut buf = Vec::new();
                io::stdin().read_to_end(&mut buf).expect("read stdin");
                out.write_all(&buf).expect("write stdin payload");
                0
            }
            "check-fd4-fd9-cat" => {
                let four = fs::read("/proc/self/fd/4").expect("read fd 4");
                assert_eq!(four, b"four", "fd 4 mismatch");
                let nine = fs::read("/proc/self/fd/9").expect("read fd 9");
                assert_eq!(nine, b"nine", "fd 9 mismatch");
                let mut buf = Vec::new();
                io::stdin().read_to_end(&mut buf).expect("read stdin");
                io::stdout().write_all(&buf).expect("write stdout");
                0
            }
            "check-borrowed-fds" => {
                let available: u32 = rest[0].parse().expect("available fd");
                for fd in 3..=9 {
                    let path = format!("/proc/self/fd/{fd}");
                    if fd == 3 || fd == available {
                        let err =
                            fs::symlink_metadata(&path).expect_err("internal descriptor leaked");
                        assert_eq!(
                            err.kind(),
                            io::ErrorKind::NotFound,
                            "fd {fd} unexpectedly open: {err:?}"
                        );
                    } else {
                        fs::symlink_metadata(&path)
                            .unwrap_or_else(|e| panic!("existing fd {fd} closed: {e}"));
                        let content = fs::read(&path)
                            .unwrap_or_else(|e| panic!("read existing fd {fd}: {e}"));
                        assert!(content.is_empty(), "expected /dev/null on fd {fd}");
                    }
                }
                let mut buf = Vec::new();
                io::stdin().read_to_end(&mut buf).expect("read stdin");
                io::stdout().write_all(&buf).expect("write stdout");
                0
            }
            "write-ran" => {
                let root = std::env::var("RCH_STDIN_ROOT").expect("RCH_STDIN_ROOT");
                fs::write(Path::new(&root).join("ran"), b"ran").expect("write ran");
                0
            }
            "blocked-reader" => {
                let root = std::env::var("RCH_STDIN_ROOT").expect("RCH_STDIN_ROOT");
                fs::write(
                    Path::new(&root).join("ready"),
                    std::process::id().to_string(),
                )
                .expect("write ready pid");
                let mut byte = [0u8; 1];
                let _ = io::stdin().read(&mut byte);
                0
            }
            "assert-nice-cat" => {
                let expected: i32 = rest[0].parse().expect("expected nice");
                let actual = getpriority_process(None).expect("getpriority");
                assert_eq!(actual, expected, "nice mismatch");
                let mut buf = Vec::new();
                io::stdin().read_to_end(&mut buf).expect("read stdin");
                io::stdout().write_all(&buf).expect("write stdout");
                0
            }
            "assert-sock-read5" => {
                let st = rustix::fs::fstat(io::stdin()).expect("fstat stdin");
                assert_eq!(st.st_mode & S_IFMT, S_IFSOCK, "stdin must remain S_IFSOCK");
                let mut buf = [0u8; 5];
                io::stdin().read_exact(&mut buf).expect("read 5 bytes");
                io::stdout().write_all(&buf).expect("write 5 bytes");
                0
            }
            other => panic!("unknown helper mode: {other}"),
        };
        Some(code)
    }

    struct Spawned {
        child: Child,
        stdin: Option<std::process::ChildStdin>,
        out_reader: Option<std::thread::JoinHandle<Vec<u8>>>,
        err_reader: Option<std::thread::JoinHandle<Vec<u8>>>,
        reaped: bool,
    }

    impl Spawned {
        fn wait_without_closing_stdin(&mut self, timeout: Duration) {
            let deadline = Instant::now() + timeout;
            loop {
                if self.child.try_wait().expect("poll child").is_some() {
                    self.reaped = true;
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "child did not terminate within {timeout:?} while stdin stayed open"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        fn communicate(
            mut self,
            data: Option<&[u8]>,
            timeout: Duration,
        ) -> (i32, Vec<u8>, Vec<u8>) {
            let writer = if let Some(mut stdin) = self.stdin.take() {
                data.map(|bytes| {
                    let owned = bytes.to_vec();
                    std::thread::spawn(move || {
                        let _ = stdin.write_all(&owned);
                    })
                })
            } else {
                None
            };
            let deadline = Instant::now() + timeout;
            let status = loop {
                if let Some(status) = self.child.try_wait().expect("poll child") {
                    self.reaped = true;
                    break status;
                }
                if Instant::now() >= deadline {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    self.reaped = true;
                    if let Some(w) = writer {
                        let _ = w.join();
                    }
                    let out = self
                        .out_reader
                        .take()
                        .and_then(|h| h.join().ok())
                        .unwrap_or_default();
                    let err = self
                        .err_reader
                        .take()
                        .and_then(|h| h.join().ok())
                        .unwrap_or_default();
                    panic!(
                        "child timed out after {timeout:?}\nstdout={}\nstderr={}",
                        String::from_utf8_lossy(&out),
                        String::from_utf8_lossy(&err)
                    );
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            if let Some(w) = writer {
                let _ = w.join();
            }
            let stdout = self
                .out_reader
                .take()
                .map(|h| h.join().expect("join stdout"))
                .unwrap_or_default();
            let stderr = self
                .err_reader
                .take()
                .map(|h| h.join().expect("join stderr"))
                .unwrap_or_default();
            (status.code().unwrap_or(-1), stdout, stderr)
        }
    }

    impl Drop for Spawned {
        fn drop(&mut self) {
            self.stdin.take();
            if !self.reaped {
                if self.child.try_wait().ok().flatten().is_none() {
                    let _ = self.child.kill();
                }
                let _ = self.child.wait();
                self.reaped = true;
            }
            if let Some(h) = self.out_reader.take() {
                let _ = h.join();
            }
            if let Some(h) = self.err_reader.take() {
                let _ = h.join();
            }
        }
    }

    struct StartCfg<'a> {
        helper_mode: &'a str,
        helper_args: Vec<String>,
        raw_command: Option<Vec<String>>,
        stdin: Option<Stdio>,
        prefix: String,
        limit: u32,
        layers: usize,
    }

    impl<'a> StartCfg<'a> {
        fn new(helper_mode: &'a str) -> Self {
            Self {
                helper_mode,
                helper_args: Vec::new(),
                raw_command: None,
                stdin: None, // defaults to piped
                prefix: String::new(),
                limit: 8,
                layers: 0,
            }
        }
    }

    struct Fixture {
        root: PathBuf,
        record: PathBuf,
        shell: String,
        env: BTreeMap<String, String>,
        self_exe: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::Builder::new()
                .prefix("rch-workload-stdin-")
                .disable_cleanup(true)
                .tempdir()
                .expect("create workload stdin fixture");
            let root = dir.path().to_path_buf();
            let record = root.join("42.pgid");
            let shell = std::env::var("RCH_TEST_SHELL").unwrap_or_else(|_| "/bin/sh".to_owned());
            let worker = rch_common::testing::worker_binary();
            let mut env: BTreeMap<String, String> = std::env::vars().collect();
            env.insert("RCH_STDIN_POLICY".to_owned(), String::new());
            env.insert(
                "RCH_STDIN_ROOT".to_owned(),
                root.to_string_lossy().into_owned(),
            );
            env.insert(
                "RCH_WKR_BIN".to_owned(),
                worker.to_string_lossy().into_owned(),
            );
            let self_exe = std::env::current_exe().expect("current test exe");
            Self {
                root,
                record,
                shell,
                env,
                self_exe,
            }
        }

        fn start(&self, cfg: StartCfg<'_>) -> Spawned {
            let mut body = format!("{}\nexec 3>&2\n{}", cfg.prefix, protocol());
            for _ in 0..cfg.layers {
                body = format!(
                    "exec {} -c {} rch-build \"$@\"",
                    posix_quote(&self.shell),
                    quote_transport(&body)
                );
            }
            let stdin_cfg = cfg.stdin.unwrap_or_else(Stdio::piped);
            let mut cmd = Command::new(&self.shell);
            cmd.args([
                "-c",
                &body,
                "rch-build",
                self.record.to_str().expect("utf8 record"),
                &cfg.limit.to_string(),
                "RCH_STDIN_DEADLINE",
                "42",
            ]);
            if let Some(raw_cmd) = cfg.raw_command {
                cmd.args(raw_cmd);
            } else {
                cmd.args([
                    self.self_exe.to_str().expect("utf8 exe"),
                    "--helper",
                    cfg.helper_mode,
                ])
                .args(&cfg.helper_args);
            }
            cmd.stdin(stdin_cfg)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .env_clear()
                .envs(&self.env);
            let mut child = cmd.spawn().expect("spawn workload stdin launch");
            let stdin = child.stdin.take();
            let mut stdout = child.stdout.take().expect("stdout pipe");
            let mut stderr = child.stderr.take().expect("stderr pipe");
            let out_reader = std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = stdout.read_to_end(&mut buf);
                buf
            });
            let err_reader = std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = stderr.read_to_end(&mut buf);
                buf
            });
            Spawned {
                child,
                stdin,
                out_reader: Some(out_reader),
                err_reader: Some(err_reader),
                reaped: false,
            }
        }

        fn result(
            &self,
            spawned: Spawned,
            data: Option<&[u8]>,
            expected: i32,
        ) -> (Vec<u8>, Vec<u8>) {
            let (code, stdout, stderr) = spawned.communicate(data, Duration::from_secs(15));
            assert_eq!(
                code,
                expected,
                "stderr={}",
                String::from_utf8_lossy(&stderr)
            );
            assert!(
                !stderr
                    .windows(b"COMPLETION_UNCONFIRMED".len())
                    .any(|w| w == b"COMPLETION_UNCONFIRMED"),
                "unexpected COMPLETION_UNCONFIRMED in stderr={}",
                String::from_utf8_lossy(&stderr)
            );
            (stdout, stderr)
        }

        fn wait_ready(&self, spawned: &mut Spawned) -> OwnedFd {
            let deadline = Instant::now() + Duration::from_secs(5);
            let path = self.root.join("ready");
            while Instant::now() < deadline {
                if let Ok(meta) = fs::metadata(&path)
                    && meta.len() > 0
                {
                    let pid_raw: i32 = fs::read_to_string(&path)
                        .expect("read ready pid")
                        .trim()
                        .parse()
                        .expect("parse ready pid");
                    let pid = Pid::from_raw(pid_raw).expect("valid pid");
                    return pidfd_open(pid, PidfdFlags::empty()).expect("pidfd_open ready");
                }
                assert!(
                    spawned.child.try_wait().expect("poll child").is_none(),
                    "workload exited before blocking on stdin"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("workload did not reach the actual input read");
        }

        fn assert_exited(descriptor: &OwnedFd) {
            let mut fds = [PollFd::new(descriptor, PollFlags::IN)];
            let ready = poll(
                &mut fds,
                Some(&rustix::event::Timespec {
                    tv_sec: 1,
                    tv_nsec: 500_000_000,
                }),
            )
            .expect("poll pidfd");
            assert!(ready > 0, "owned workload survived terminal result");
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            // Bind cleanup to the exact fresh record and still-pinned group.
            if let Ok(text) = fs::read_to_string(&self.record) {
                let fields: Vec<&str> = text.trim().split(':').collect();
                if fields.len() >= 5
                    && fields[1] == "42"
                    && let (Ok(pid_u32), Ok(birth)) =
                        (fields[3].parse::<u32>(), fields[4].parse::<u64>())
                    && let Some((_, pgrp, observed_birth)) = process_stat(pid_u32)
                    && pgrp == pid_u32
                    && observed_birth == birth
                    && let Some(pid) = Pid::from_raw(pid_u32 as i32)
                {
                    let _ = kill_process_group(pid, Signal::KILL);
                }
            }
        }
    }

    struct PidfdGuard(OwnedFd);
    impl Drop for PidfdGuard {
        fn drop(&mut self) {
            let _ = pidfd_send_signal(&self.0, Signal::KILL);
        }
    }

    fn test_binary_pipe_crosses_both_launches_and_preserves_nonzero_status() {
        let f = Fixture::new();
        let mut data: Vec<u8> = (0..2048).flat_map(|_| 0_u8..=255).collect();
        data.extend_from_slice(b"\x00tail\xff");
        let child = f.start(StartCfg::new("cat-diag-exit7"));
        let (stdout, stderr) = f.result(child, Some(&data), 7);
        assert_eq!(stdout, data);
        assert!(
            stderr
                .windows(b"diagnostic\n".len())
                .any(|w| w == b"diagnostic\n")
        );
    }

    fn test_regular_file_keeps_type_and_shared_current_offset() {
        let f = Fixture::new();
        let path = f.root.join("input");
        let mut data = b"already consumed".to_vec();
        data.extend((0..1024).flat_map(|_| 0_u8..=255));
        fs::write(&path, &data).expect("write input file");
        let mut source = File::open(&path).expect("open input file");
        source.seek(SeekFrom::Start(16)).expect("seek 16");
        let mut cfg = StartCfg::new("assert-reg-cat");
        cfg.stdin = Some(Stdio::from(source.try_clone().expect("clone stdin file")));
        let (stdout, _) = f.result(f.start(cfg), None, 0);
        assert_eq!(stdout, data[16..]);
        assert_eq!(source.stream_position().expect("tell"), data.len() as u64);
        assert_eq!(fs::read(&path).expect("read input file"), data);
    }

    fn test_payload_arguments_remain_literal_through_descriptor_eval() {
        let f = Fixture::new();
        let arguments = ["", "quote'!\\", "$(touch INJECTED)", "\nend; false", "é"];
        let mut cfg = StartCfg::new("dump-argv-cat");
        cfg.helper_args.push("--".to_owned());
        cfg.helper_args
            .extend(arguments.iter().map(|s| (*s).to_owned()));
        let (stdout, _) = f.result(f.start(cfg), Some(b"payload"), 0);
        let nl = stdout.iter().position(|&b| b == b'\n').expect("newline");
        let parsed: Vec<String> = serde_json::from_slice(&stdout[..nl]).expect("parse argv json");
        let expected: Vec<String> = arguments.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(parsed, expected);
        assert_eq!(&stdout[nl + 1..], b"payload");
    }

    fn test_existing_control_descriptors_are_not_replaced_or_closed() {
        let f = Fixture::new();
        fs::write(f.root.join("four"), b"four").unwrap();
        fs::write(f.root.join("nine"), b"nine").unwrap();
        let mut cfg = StartCfg::new("check-fd4-fd9-cat");
        cfg.prefix = r#"exec 4<"$RCH_STDIN_ROOT/four" 9<"$RCH_STDIN_ROOT/nine""#.to_owned();
        let (stdout, _) = f.result(f.start(cfg), Some(b"stdin"), 0);
        assert_eq!(stdout, b"stdin");
    }

    fn test_closed_stdin_stays_closed_without_borrowing_a_descriptor() {
        let f = Fixture::new();
        // Use /bin/sh rather than the Rust test binary because Rust's std
        // runtime (sanitize_standard_fds) reopens closed fd 0/1/2 to /dev/null
        // before main() runs, which would mask a real closed stdin.
        let mut cfg = StartCfg::new("");
        cfg.raw_command = Some(vec![
            "/bin/sh".into(),
            "-c".into(),
            "if [ -e /proc/self/fd/0 ]; then printf 'stdin silently reopened\\n' >&2; exit 99; fi; printf closed".into(),
        ]);
        cfg.prefix =
            "exec 0<&- 4</dev/null 5</dev/null 6</dev/null 7</dev/null 8</dev/null 9</dev/null"
                .to_owned();
        let (stdout, _) = f.result(f.start(cfg), None, 0);
        assert_eq!(stdout, b"closed");
    }

    fn test_each_borrowed_descriptor_is_closed_without_touching_existing_ones() {
        let mut f = Fixture::new();
        for available in 4..=9 {
            // Each invocation has its own immutable process record.
            f.record = f.root.join(format!("borrow-{available}.pgid"));
            let redirects: Vec<String> = (4..=9)
                .filter(|&fd| fd != available)
                .map(|fd| format!("{fd}</dev/null"))
                .collect();
            let mut cfg = StartCfg::new("check-borrowed-fds");
            cfg.prefix = format!("exec {}", redirects.join(" "));
            cfg.helper_args.push(available.to_string());
            let (stdout, _) = f.result(f.start(cfg), Some(b"descriptor input"), 0);
            assert_eq!(stdout, b"descriptor input", "available={available}");
        }
    }

    fn test_descriptor_exhaustion_refuses_before_workload_or_record() {
        let f = Fixture::new();
        let mut cfg = StartCfg::new("write-ran");
        cfg.prefix = "exec 4</dev/null 5</dev/null 6</dev/null 7</dev/null 8</dev/null 9</dev/null"
            .to_owned();
        f.result(f.start(cfg), Some(b"input"), 125);
        assert!(!f.root.join("ran").exists());
        assert!(!f.record.exists());
    }

    fn test_deadline_still_terminates_a_workload_blocked_on_open_stdin() {
        let f = Fixture::new();
        let mut cfg = StartCfg::new("blocked-reader");
        cfg.limit = 1;
        let mut child = f.start(cfg);
        let guard = PidfdGuard(f.wait_ready(&mut child));
        child.wait_without_closing_stdin(Duration::from_secs(8));
        f.result(child, None, 137);
        Fixture::assert_exited(&guard.0);
    }

    fn test_cancellation_still_terminates_a_workload_blocked_on_open_stdin() {
        let f = Fixture::new();
        let mut child = f.start(StartCfg::new("blocked-reader"));
        let guard = PidfdGuard(f.wait_ready(&mut child));
        let pid = Pid::from_child(&child.child);
        kill_process(pid, Signal::TERM).expect("SIGTERM supervisor");
        child.wait_without_closing_stdin(Duration::from_secs(8));
        f.result(child, None, 143);
        Fixture::assert_exited(&guard.0);
    }

    fn test_nice_policy_and_input_are_both_enforced() {
        let mut f = Fixture::new();
        let target_nice = getpriority_process(None).unwrap_or(0).max(10);
        let policy = f.root.join("policy");
        fs::write(&policy, format!("version=1\nnice={target_nice}\n")).unwrap();
        fs::set_permissions(&policy, Permissions::from_mode(0o600)).unwrap();
        f.env.insert(
            "RCH_STDIN_POLICY".to_owned(),
            policy.to_string_lossy().into_owned(),
        );
        let mut cfg = StartCfg::new("assert-nice-cat");
        cfg.helper_args.push(target_nice.to_string());
        let (stdout, stderr) = f.result(f.start(cfg), Some(b"configured input"), 0);
        assert_eq!(stdout, b"configured input");
        let marker = format!("RCH_WORKER_EXECUTION_POLICY:nice={target_nice}");
        assert!(
            String::from_utf8_lossy(&stderr).contains(&marker),
            "missing {marker} in stderr={}",
            String::from_utf8_lossy(&stderr)
        );
    }

    fn test_socket_stdin_is_not_replaced_with_a_pipe_or_waited_to_eof() {
        let f = Fixture::new();
        let (source, mut peer) = UnixStream::pair().expect("socketpair");
        let mut cfg = StartCfg::new("assert-sock-read5");
        cfg.stdin = Some(Stdio::from(OwnedFd::from(source)));
        let child = f.start(cfg);
        peer.write_all(b"hello").expect("send hello");
        // Peer stays OPEN throughout completion.
        let (stdout, _) = f.result(child, None, 0);
        assert_eq!(stdout, b"hello");
        drop(peer);
    }

    fn test_four_transport_layers_retain_payload_and_argument_headroom() {
        let mut body = PROTOCOL.to_owned();
        for _ in 0..4 {
            body = format!("exec /bin/sh -c {} rch-transport", quote_transport(&body));
        }
        assert!(body.len() < 110_000, "transport bytes={}", body.len());
        let f = Fixture::new();
        let mut cfg = StartCfg::new("cat");
        cfg.layers = 4;
        let (stdout, _) = f.result(f.start(cfg), Some(b"nested input\0"), 0);
        assert_eq!(stdout, b"nested input\0");
    }

    pub fn run_main() {
        let args: Vec<String> = std::env::args().collect();
        if let Some(code) = maybe_run_helper(&args) {
            std::process::exit(code);
        }
        neutral_scheduling();

        let tests: &[(&str, fn())] = &[
            (
                "binary_pipe_crosses_both_launches_and_preserves_nonzero_status",
                test_binary_pipe_crosses_both_launches_and_preserves_nonzero_status,
            ),
            (
                "regular_file_keeps_type_and_shared_current_offset",
                test_regular_file_keeps_type_and_shared_current_offset,
            ),
            (
                "payload_arguments_remain_literal_through_descriptor_eval",
                test_payload_arguments_remain_literal_through_descriptor_eval,
            ),
            (
                "existing_control_descriptors_are_not_replaced_or_closed",
                test_existing_control_descriptors_are_not_replaced_or_closed,
            ),
            (
                "closed_stdin_stays_closed_without_borrowing_a_descriptor",
                test_closed_stdin_stays_closed_without_borrowing_a_descriptor,
            ),
            (
                "each_borrowed_descriptor_is_closed_without_touching_existing_ones",
                test_each_borrowed_descriptor_is_closed_without_touching_existing_ones,
            ),
            (
                "descriptor_exhaustion_refuses_before_workload_or_record",
                test_descriptor_exhaustion_refuses_before_workload_or_record,
            ),
            (
                "deadline_still_terminates_a_workload_blocked_on_open_stdin",
                test_deadline_still_terminates_a_workload_blocked_on_open_stdin,
            ),
            (
                "cancellation_still_terminates_a_workload_blocked_on_open_stdin",
                test_cancellation_still_terminates_a_workload_blocked_on_open_stdin,
            ),
            (
                "nice_policy_and_input_are_both_enforced",
                test_nice_policy_and_input_are_both_enforced,
            ),
            (
                "socket_stdin_is_not_replaced_with_a_pipe_or_waited_to_eof",
                test_socket_stdin_is_not_replaced_with_a_pipe_or_waited_to_eof,
            ),
            (
                "four_transport_layers_retain_payload_and_argument_headroom",
                test_four_transport_layers_retain_payload_and_argument_headroom,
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
