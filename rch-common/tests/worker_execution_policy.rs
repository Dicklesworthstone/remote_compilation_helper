//! Runs the Linux shell contract against real processes, not a reimplementation
//! of the embedded protocol. Both the policy/systemd contract tests and the
//! live cancellation tests execute the production shell directly in pure Rust.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

#[path = "support/owned_protocol.rs"]
mod owned_protocol;

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use rustix::process::{Pid, PidfdFlags, Signal};

const REMOTE_PROCESS_SCRIPT: &str = include_str!("../src/remote_process.sh");

const SELECT_POLICY: &str = r#"
rch_policy_select_file() {
    rch_policy_file=$RCH_TEST_POLICY_FILE
    rch_policy_owner=$(id -u)
}
"#;

// ananicy can place Cargo's test children in SCHED_IDLE, where ps prints NI
// as '-'. Normalize only this owned shell before evaluating the protocol;
// ordinary OTHER/BATCH hosts need no extra executable or scheduler mutation.
const NORMALIZE_SCHEDULER: &str = r#"
rch_test_normalize_scheduler() {
    IFS= read -r rch_test_stat < /proc/self/stat || return 1
    set -- ${rch_test_stat##*) }
    [ "$#" -ge 39 ] || return 1
    shift 38
    case "$1" in 0|3) return 0;; esac
    rch_test_chrt=$(command -v chrt) || {
        printf '%s\n' 'native policy fixture: chrt is required to leave the inherited scheduler class' >&2
        return 1
    }
    "$rch_test_chrt" --other --pid 0 "$$" || {
        printf '%s\n' 'native policy fixture: cannot restore SCHED_OTHER before launch' >&2
        return 1
    }
    IFS= read -r rch_test_stat < /proc/self/stat || return 1
    set -- ${rch_test_stat##*) }
    [ "$#" -ge 39 ] || return 1
    shift 38
    [ "$1" = 0 ]
}
rch_test_normalize_scheduler || exit 125
"#;

use std::os::fd::OwnedFd;

struct ShellPolicyFixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    policy: PathBuf,
    record: PathBuf,
    payload: PathBuf,
    env: BTreeMap<String, String>,
}

impl ShellPolicyFixture {
    fn new() -> Self {
        let temp = tempfile::Builder::new()
            .prefix("rch-worker-policy-test-")
            .tempdir()
            .expect("create worker policy fixture");
        let root = temp.path().to_path_buf();
        let policy = root.join("policy.conf");
        let record = root.join("42.pgid");
        let payload = root.join("payload");
        let mut env: BTreeMap<String, String> = std::env::vars().collect();
        env.insert(
            "RCH_TEST_POLICY_FILE".to_owned(),
            policy.to_string_lossy().into_owned(),
        );
        env.remove("RCH_TEST_SYSTEMD_SLICE");
        Self {
            _temp: temp,
            root,
            policy,
            record,
            payload,
            env,
        }
    }

    fn write_policy(&self, content: &[u8]) {
        fs::write(&self.policy, content).unwrap();
        fs::set_permissions(&self.policy, Permissions::from_mode(0o600)).unwrap();
    }

    fn run_shell(
        &self,
        body: &str,
        args: &[&Path],
        env_override: Option<&BTreeMap<String, String>>,
        timeout: Duration,
    ) -> Output {
        let script =
            format!("{NORMALIZE_SCHEDULER}\n{REMOTE_PROCESS_SCRIPT}\n{SELECT_POLICY}\n{body}");
        let mut cmd = owned_protocol::shell(&script, args);
        cmd.env_clear()
            .envs(env_override.unwrap_or(&self.env))
            .env("RCH_WKR_BIN", rch_common::testing::worker_binary())
            .env("RCH_TIMING_SCALE", "1");
        owned_protocol::run(cmd, timeout)
    }

    fn parse(&self) -> Output {
        self.run_shell(
            "rch_policy_read_file \"$1\" \"$(id -u)\" || exit $?\n\
             printf '%s:%s:%s\\n' \"$rch_policy_nice\" \"$rch_policy_slice\" \"$rch_policy_manager\"\n",
            &[&self.policy],
            None,
            Duration::from_secs(12),
        )
    }

    fn launch(&self, prefix: &str, env_override: Option<&BTreeMap<String, String>>) -> Output {
        let body = format!(
            "{prefix}rch_remote_record \"$1\" 42 || exit $?\n\
             printf 'payload\\n' > \"$2\"\n\
             ps -o ni= -p \"$$\"\n"
        );
        self.run_shell(
            &body,
            &[&self.record, &self.payload],
            env_override,
            Duration::from_secs(12),
        )
    }

    fn fake(&mut self, name: &str, body: &str) {
        let directory = self.root.join("bin");
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
        self.env.insert(
            "PATH".to_owned(),
            format!("{}:/usr/bin:/bin", directory.display()),
        );
    }

    fn mock_active_slice(&mut self) {
        self.fake(
            "systemctl",
            r#"case " $* " in
    *--property=ActiveState*) echo active;;
    *--property=ControlGroup*) echo /user.slice/jobs.slice;;
    *) exit 1;;
esac"#,
        );
    }

    fn control_tempfiles(&self) -> Vec<PathBuf> {
        fs::read_dir(&self.root)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| name.starts_with("rch-control-output."))
            })
            .collect()
    }
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if let Ok(meta) = fs::metadata(&candidate)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            return Some(candidate);
        }
    }
    None
}

#[test]
fn nice_grammar_boundaries() {
    let f = ShellPolicyFixture::new();
    for nice in ["-20", "-19", "-1", "0", "1", "10", "19"] {
        f.write_policy(format!("version=1\nnice={nice}\n").as_bytes());
        let result = f.parse();
        assert_eq!(
            result.status.code(),
            Some(0),
            "nice={nice} stderr={}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&result.stdout),
            format!("{nice}::user\n")
        );
    }
    for nice in [
        "-21", "20", "100", "+1", "01", "-0", "1.0", " 1", "1 ", "$(id)", "1;id", "",
    ] {
        f.write_policy(format!("version=1\nnice={nice}\n").as_bytes());
        assert_eq!(f.parse().status.code(), Some(125), "nice={nice:?}");
    }
}

#[test]
fn slice_and_manager_grammar() {
    let f = ShellPolicyFixture::new();
    for slice_name in ["jobs.slice", "jobs-low.slice", "build_2.slice"] {
        f.write_policy(
            format!("version=1\nsystemd_slice={slice_name}\nsystemd_manager=system\n").as_bytes(),
        );
        let result = f.parse();
        assert_eq!(
            result.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&result.stdout),
            format!(":{slice_name}:system\n")
        );
    }
    let oversized = format!("{}.slice", "x".repeat(201));
    for slice_name in [
        "-.slice",
        "jobs.service",
        "../jobs.slice",
        "foo--bar.slice",
        "jobs.slice --scope",
        ".slice",
        oversized.as_str(),
        "$(id).slice",
    ] {
        f.write_policy(format!("version=1\nsystemd_slice={slice_name}\n").as_bytes());
        assert_eq!(f.parse().status.code(), Some(125), "slice={slice_name:?}");
    }
    f.write_policy(b"version=1\nsystemd_slice=jobs.slice\nsystemd_manager=auto\n");
    assert_eq!(f.parse().status.code(), Some(125));
}

#[test]
fn invalid_config_never_launches() {
    let f = ShellPolicyFixture::new();
    for content in [
        "nice=10\n",
        "version=2\nnice=10\n",
        "version=1\n",
        "version=1\nnice=10\nnice=19\n",
        "version=1\nnice=10\nrequired=false\n",
        "version=1\nnice=10\nsystemd_manager=user\n",
        "version=1\nnice=10\nsystemd_slice=jobs.slice\nexec=echo unsafe\n",
        "version=1\n nice = 10\n",
        "# comment only\n",
        "version=1\nnice=10\nversion=1\n",
    ] {
        f.write_policy(content.as_bytes());
        let result = f.launch("", None);
        assert_eq!(
            result.status.code(),
            Some(125),
            "content={content:?} stderr={}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(!f.payload.exists());
        assert!(!f.record.exists());
    }
}

#[test]
fn binary_and_oversized_policy_refused() {
    let f = ShellPolicyFixture::new();
    let oversized = vec![b'#'; 8193];
    for content in [
        b"version=1\nnice=1\x000\n".as_slice(),
        b"version=1\nnice=10\r\n",
        b"version=1\n#\xff\nnice=10\n",
        &oversized,
    ] {
        f.write_policy(content);
        assert_eq!(f.parse().status.code(), Some(125));
    }
}

#[test]
fn comments_and_final_line_without_newline() {
    let f = ShellPolicyFixture::new();
    f.write_policy(b"# receiver configuration\n\nversion=1\nnice=10");
    assert_eq!(f.parse().status.code(), Some(0));
}

#[test]
fn writable_file_refused() {
    let f = ShellPolicyFixture::new();
    f.write_policy(b"version=1\nnice=10\n");
    for mode in [0o620, 0o602, 0o666] {
        fs::set_permissions(&f.policy, Permissions::from_mode(mode)).unwrap();
        assert_eq!(f.parse().status.code(), Some(125), "mode={mode:o}");
    }
}

#[test]
fn symlink_and_hardlink_refused() {
    let f = ShellPolicyFixture::new();
    f.write_policy(b"version=1\nnice=10\n");
    let original = f.root.join("original");
    fs::rename(&f.policy, &original).unwrap();
    symlink(&original, &f.policy).unwrap();
    assert_eq!(f.parse().status.code(), Some(125));
    fs::remove_file(&f.policy).unwrap();
    fs::hard_link(&original, &f.policy).unwrap();
    assert_eq!(f.parse().status.code(), Some(125));
}

#[test]
fn missing_or_directory_policy_refused_when_selected() {
    let f = ShellPolicyFixture::new();
    assert_eq!(f.parse().status.code(), Some(125));
    fs::create_dir(&f.policy).unwrap();
    assert_eq!(f.parse().status.code(), Some(125));
}

#[test]
fn no_policy_preserves_legacy_launch() {
    let f = ShellPolicyFixture::new();
    let mut env = f.env.clone();
    env.insert("RCH_TEST_POLICY_FILE".to_owned(), String::new());
    let result = f.launch("", Some(&env));
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let observed_nice: i32 = String::from_utf8_lossy(&result.stdout)
        .trim()
        .parse()
        .expect("numeric observed niceness");
    assert_eq!(
        observed_nice,
        rustix::process::getpriority_process(None).unwrap()
    );
    assert!(f.payload.exists());
    assert!(
        fs::read_to_string(&f.record)
            .unwrap()
            .starts_with("RCH_REMOTE_PROCESS_V1:42:")
    );
    assert!(!String::from_utf8_lossy(&result.stderr).contains("RCH_WORKER_EXECUTION_POLICY"));
}

#[test]
fn real_priority_applied_before_record_and_payload() {
    let f = ShellPolicyFixture::new();
    let nice = rustix::process::getpriority_process(None).unwrap().max(10);
    f.write_policy(format!("version=1\nnice={nice}\n").as_bytes());
    let result = f.launch("", None);
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let observed: i32 = String::from_utf8_lossy(&result.stdout)
        .trim()
        .parse()
        .unwrap();
    assert_eq!(observed, nice);
    assert!(f.record.exists());
    assert!(f.payload.exists());
    assert!(
        String::from_utf8_lossy(&result.stderr)
            .contains(&format!("RCH_WORKER_EXECUTION_POLICY:nice={nice}"))
    );
}

#[test]
fn posixly_correct_cannot_turn_priority_into_increment() {
    if rustix::process::getpriority_process(None).unwrap() > 4 {
        return;
    }
    let f = ShellPolicyFixture::new();
    f.write_policy(b"version=1\nnice=10\n");
    let mut env = f.env.clone();
    env.insert("POSIXLY_CORRECT".to_owned(), "1".to_owned());
    let result = f.launch(
        "(unset POSIXLY_CORRECT; renice -n 4 -p \"$$\") >/dev/null || exit 120\n",
        Some(&env),
    );
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let observed: i32 = String::from_utf8_lossy(&result.stdout)
        .trim()
        .parse()
        .unwrap();
    assert_eq!(observed, 10);
}

#[test]
fn renice_failure_does_not_launch() {
    let mut f = ShellPolicyFixture::new();
    f.write_policy(b"version=1\nnice=10\n");
    f.fake("renice", "exit 1");
    let result = f.launch("", None);
    assert_eq!(result.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&result.stderr).contains("priority_change"));
    assert!(!f.payload.exists());
    assert!(!f.record.exists());
}

#[test]
fn successful_renice_without_effect_does_not_launch() {
    let mut f = ShellPolicyFixture::new();
    let current = rustix::process::getpriority_process(None).unwrap();
    let nice = if current != 19 { 19 } else { 18 };
    f.write_policy(format!("version=1\nnice={nice}\n").as_bytes());
    f.fake("renice", "exit 0");
    let result = f.launch("", None);
    assert_eq!(result.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&result.stderr).contains("priority_not_enforced"));
    assert!(!f.payload.exists());
    assert!(!f.record.exists());
}

#[test]
fn priority_observation_failure_does_not_launch() {
    let mut f = ShellPolicyFixture::new();
    let nice = rustix::process::getpriority_process(None).unwrap().max(10);
    f.write_policy(format!("version=1\nnice={nice}\n").as_bytes());
    f.fake("ps", "exit 1");
    let result = f.launch("", None);
    assert_eq!(result.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&result.stderr).contains("priority_observation"));
    assert!(!f.payload.exists());
}

#[test]
fn missing_systemd_tool_does_not_launch() {
    let f = ShellPolicyFixture::new();
    f.write_policy(b"version=1\nsystemd_slice=jobs.slice\n");
    let directory = f.root.join("minimal-bin");
    fs::create_dir(&directory).unwrap();
    for name in [
        "id",
        "stat",
        "tr",
        "cmp",
        "cat",
        "uname",
        "timeout",
        "systemctl",
        "chrt",
    ] {
        if let Some(found) = find_in_path(name) {
            symlink(found, directory.join(name)).unwrap();
        }
    }
    let mut env = f.env.clone();
    env.insert("PATH".to_owned(), directory.to_string_lossy().into_owned());
    let result = f.launch("", Some(&env));
    assert_eq!(result.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&result.stderr).contains("systemd_tools"));
    assert!(!f.payload.exists());
}

#[test]
fn missing_user_manager_or_inactive_slice_does_not_launch() {
    let mut f = ShellPolicyFixture::new();
    f.write_policy(b"version=1\nsystemd_slice=jobs.slice\n");
    for body in ["exit 1", "echo inactive", "echo failed"] {
        f.fake("systemctl", body);
        let result = f.launch("", None);
        assert_eq!(result.status.code(), Some(125), "body={body}");
        assert!(String::from_utf8_lossy(&result.stderr).contains("slice_not_active"));
        assert!(!f.payload.exists());
        assert!(!f.record.exists());
    }
}

#[test]
fn control_capture_rejects_binary_and_oversized_success() {
    let mut f = ShellPolicyFixture::new();
    f.env
        .insert("TMPDIR".to_owned(), f.root.to_string_lossy().into_owned());
    for body in [
        r"printf 'active\000junk\n'",
        r#"i=0; while [ "$i" -lt 7000 ]; do printf 0123456789; i=$((i + 1)); done"#,
    ] {
        f.fake("systemctl", body);
        let result = f.run_shell(
            "rch_control_capture 1s systemctl probe",
            &[],
            None,
            Duration::from_secs(12),
        );
        assert_eq!(
            result.status.code(),
            Some(125),
            "body={body} stderr={}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(result.stdout.is_empty());
        assert!(f.control_tempfiles().is_empty());
    }
}

#[test]
fn control_capture_preserves_failure_status_and_cleans_timeout() {
    let mut f = ShellPolicyFixture::new();
    f.env
        .insert("TMPDIR".to_owned(), f.root.to_string_lossy().into_owned());
    f.fake("systemctl", r"printf 'inactive\n' >&2; exit 7");
    let failed = f.run_shell(
        "rch_control_capture 1s systemctl probe",
        &[],
        None,
        Duration::from_secs(12),
    );
    assert_eq!(failed.status.code(), Some(7));
    assert!(failed.stdout.is_empty());
    assert_eq!(failed.stderr, b"inactive\n");
    assert!(f.control_tempfiles().is_empty());

    f.fake("systemctl", "printf prefix; sleep 5");
    let started = Instant::now();
    let timed = f.run_shell(
        "rch_control_capture 1s systemctl probe",
        &[],
        None,
        Duration::from_secs(6),
    );
    assert!(started.elapsed() < Duration::from_secs(4));
    assert_ne!(timed.status.code(), Some(0));
    assert!(timed.stdout.is_empty());
    assert!(f.control_tempfiles().is_empty());
}

#[test]
fn scope_permission_failure_does_not_launch() {
    let mut f = ShellPolicyFixture::new();
    f.write_policy(b"version=1\nsystemd_slice=jobs.slice\n");
    f.mock_active_slice();
    f.fake("busctl", "exit 1");
    let result = f.launch("", None);
    assert_eq!(result.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&result.stderr).contains("scope_creation"));
    assert!(!f.payload.exists());
}

#[test]
fn queued_scope_without_actual_cgroup_move_does_not_launch() {
    let mut f = ShellPolicyFixture::new();
    f.write_policy(b"version=1\nsystemd_slice=jobs.slice\n");
    f.mock_active_slice();
    f.fake("busctl", "exit 0");
    f.fake("sleep", "exit 0");
    let result = f.launch("", None);
    assert_eq!(result.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&result.stderr).contains("scope_not_enforced"));
    assert!(!f.payload.exists());
    assert!(!f.record.exists());
}

#[test]
fn real_systemd_placement() {
    let Ok(slice) = std::env::var("RCH_TEST_SYSTEMD_SLICE") else {
        return;
    };
    if slice.is_empty() {
        return;
    }
    let f = ShellPolicyFixture::new();
    f.write_policy(format!("version=1\nsystemd_manager=user\nsystemd_slice={slice}\n").as_bytes());
    let result = f.launch("", None);
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stderr).contains("scope=rch-"));
    assert!(f.payload.exists());
}

struct PolicyFixture {
    directory: tempfile::TempDir,
    nice: i32,
}

impl PolicyFixture {
    fn new() -> Self {
        let directory = owned_protocol::retained("rch-native-policy-");
        let nice = rustix::process::getpriority_process(None).unwrap().max(10);
        let policy = directory.path().join("policy.conf");
        std::fs::write(&policy, format!("version=1\nnice={nice}\n")).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        Self { directory, nice }
    }

    fn command(&self, body: &str, arguments: &[&Path]) -> std::process::Command {
        let script = format!(
            "{NORMALIZE_SCHEDULER}\n{}\n{SELECT_POLICY}\n{body}",
            rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT
        );
        let mut command = owned_protocol::shell(&script, arguments);
        command.env(
            "RCH_TEST_POLICY_FILE",
            self.directory.path().join("policy.conf"),
        );
        command
    }

    fn run(&self, body: &str, arguments: &[&Path]) -> Output {
        owned_protocol::run(self.command(body, arguments), Duration::from_secs(12))
    }

    fn start(&self, build: &str) -> LiveBuild {
        let record = self.directory.path().join(format!("{build}.pgid"));
        let ready = self.directory.path().join(format!("{build}.ready"));
        let body = r#"
rch_remote_record "$1" "$2" || exit $?
/bin/sh -c 'trap "" TERM; printf "%s\n" "$$" > "$1"; exec /bin/sleep 60' rch-policy-survivor "$3" &
wait
"#;
        let child = self
            .command(body, &[&record, Path::new(build), &ready])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut live = LiveBuild {
            child,
            record,
            descendant: None,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(text) = std::fs::read_to_string(&ready)
                && let Ok(pid) = text.trim().parse::<i32>()
            {
                let pid = Pid::from_raw(pid).unwrap();
                live.descendant = Some((
                    pid,
                    rustix::process::pidfd_open(pid, PidfdFlags::empty()).unwrap(),
                ));
                return live;
            }
            assert!(!owned_protocol::exited(&live.child), "policy launch failed");
            assert!(
                Instant::now() < deadline,
                "policy build did not become ready"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn cancel(&self, record: &Path, build: &str, mode: &str) -> Output {
        self.run(
            "rch_remote_cancel \"$1\" \"$2\" \"$3\"",
            &[record, Path::new(build), Path::new(mode)],
        )
    }
}

struct LiveBuild {
    child: Child,
    record: PathBuf,
    descendant: Option<(Pid, OwnedFd)>,
}

impl LiveBuild {
    fn wait(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !owned_protocol::exited(&self.child) {
            assert!(Instant::now() < deadline, "cancelled leader remains alive");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for LiveBuild {
    fn drop(&mut self) {
        // No observation reaps this leader; even early exit keeps the group
        // number pinned until teardown, including before descendant readiness.
        let pid = Pid::from_child(&self.child);
        if rustix::process::getpgid(Some(pid)).ok() == Some(pid) {
            let _ = rustix::process::kill_process_group(pid, Signal::KILL);
        }
        let _ = self.child.kill();
        if let Some((_, descriptor)) = &self.descendant {
            let _ = rustix::process::pidfd_send_signal(descriptor, Signal::KILL);
        }
        let _ = self.child.wait();
    }
}

#[test]
fn native_real_term_escalation_reaps_priority_bound_descendant() {
    let fixture = PolicyFixture::new();
    let mut live = fixture.start("42");
    for pid in [
        Pid::from_child(&live.child),
        live.descendant.as_ref().unwrap().0,
    ] {
        assert_eq!(
            rustix::process::getpriority_process(Some(pid)).unwrap(),
            fixture.nice
        );
    }
    let output = fixture.cancel(&live.record, "42", "term");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    live.wait();
    let output = fixture.run(
        "rch_read_record \"$1\" 42 && rch_group_state",
        &[&live.record],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
}

#[test]
fn native_fresh_channel_kill_mode_after_original_pipes_close() {
    let fixture = PolicyFixture::new();
    let mut live = fixture.start("42");
    drop(live.child.stdout.take());
    drop(live.child.stderr.take());
    assert!(!owned_protocol::exited(&live.child));
    let output = fixture.cancel(&live.record, "42", "kill");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    live.wait();
    let repeated = fixture.cancel(&live.record, "42", "kill");
    assert_eq!(repeated.status.code(), Some(0), "{repeated:?}");
}

#[test]
fn native_recovery_rejects_mismatched_identity_without_signalling() {
    let fixture = PolicyFixture::new();
    let mut live = fixture.start("42");
    let refused = fixture.cancel(&live.record, "43", "term");
    assert_eq!(refused.status.code(), Some(43), "{refused:?}");
    assert!(!owned_protocol::exited(&live.child));
    let stopped = fixture.cancel(&live.record, "42", "term");
    assert_eq!(stopped.status.code(), Some(0), "{stopped:?}");
    live.wait();
}

#[test]
fn native_concurrent_builds_keep_independent_process_authority() {
    let fixture = PolicyFixture::new();
    let mut first = fixture.start("42");
    let mut second = fixture.start("43");
    assert_ne!(first.child.id(), second.child.id());
    let evidence = std::fs::read(&second.record).unwrap();
    let stopped = fixture.cancel(&first.record, "42", "term");
    assert_eq!(stopped.status.code(), Some(0), "{stopped:?}");
    first.wait();
    assert!(!owned_protocol::exited(&second.child));
    assert_eq!(std::fs::read(&second.record).unwrap(), evidence);
    let stopped = fixture.cancel(&second.record, "43", "term");
    assert_eq!(stopped.status.code(), Some(0), "{stopped:?}");
    second.wait();
}
