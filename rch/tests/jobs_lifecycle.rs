//! Exercise the real jobs CLI against an isolated Unix-socket peer and durable
//! lease files. No SSH, compiler execution, shared daemon, or process-global
//! environment changes are involved.
#![cfg(target_os = "linux")]
// The flat recovery-lease json! literals nest deeper than the default 128.
#![recursion_limit = "256"]

use rch_common::job_identity::journal::JobJournalGate;
use rch_common::job_identity::{
    DURABLE_JOB_LEASE_SCHEMA_VERSION, DurableJobLease, JobIdentity, JobLifecycleState,
    PRE_ADMISSION_SETTLEMENT_MIN_AGE_MS,
};
use rch_common::job_recovery::AUTOMATIC_RECOVERY_DEFERRED_EXIT_CODE;
use rch_common::process_identity::{ProcessObservation, observe_process};
use rch_common::{CompilationKind, TransferConfig, WorkerConfig, WorkerId};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tempfile::TempDir;

struct Fixture {
    root: TempDir,
    lease: DurableJobLease,
    lease_path: PathBuf,
    socket: PathBuf,
}

impl Fixture {
    fn new(admitted: bool) -> Self {
        // The fixture daemon binds `root/daemon.sock`.
        let root = rch_common::testing::short_socket_dir();
        let state = root.path().join("state");
        fs::create_dir_all(state.join("job-leases")).unwrap();
        fs::create_dir_all(root.path().join("home")).unwrap();
        fs::create_dir_all(root.path().join("config")).unwrap();
        let pid = std::process::id();
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
        let mut lease = DurableJobLease::new(
            JobIdentity::new_local(),
            pid,
            Some(process_start_ticks(pid)),
            Some(boot.trim().to_owned()),
            0,
            true,
            false,
            "test-only-command-fingerprint".into(),
        );
        if admitted {
            lease.admit(42, "worker-a".into(), 1);
        }
        let lease_path = state
            .join("job-leases")
            .join(format!("{}.json", lease.identity.local_wrapper_id));
        write_lease(&lease_path, &lease);
        let socket = root.path().join("daemon.sock");
        Self {
            root,
            lease,
            lease_path,
            socket,
        }
    }

    fn jobs_command(&self) -> Command {
        self.jobs_command_with_format("--json")
    }

    fn jobs_command_with_format(&self, format: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rch"));
        command
            .env_clear()
            .env("HOME", self.root.path().join("home"))
            .env("XDG_CONFIG_HOME", self.root.path().join("config"))
            .env("RCH_STATE_HOME", self.root.path().join("state"))
            .env("RCH_SOCKET_PATH", &self.socket)
            .env("RCH_LOG_LEVEL", "error")
            .env("NO_COLOR", "1")
            .current_dir(self.root.path())
            .args([format, "jobs"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn command(&self, action: &str, timeout_secs: Option<u64>) -> Command {
        let mut command = self.jobs_command();
        command.args([action, &self.lease.identity.local_wrapper_id]);
        if let Some(timeout_secs) = timeout_secs {
            command.args(["--timeout-secs", &timeout_secs.to_string()]);
        }
        command
    }

    fn spawn(&self, action: &str, timeout_secs: Option<u64>) -> OwnedChild {
        OwnedChild(Some(self.command(action, timeout_secs).spawn().unwrap()))
    }

    fn prune_command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rch"));
        command
            .env_clear()
            .env("HOME", self.root.path().join("home"))
            .env("XDG_CONFIG_HOME", self.root.path().join("config"))
            .env("RCH_STATE_HOME", self.root.path().join("state"))
            .env("RCH_SOCKET_PATH", &self.socket)
            .env("RCH_LOG_LEVEL", "error")
            .env("NO_COLOR", "1")
            .current_dir(self.root.path())
            .args(["--json", "jobs", "prune"])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn prune(&self, args: &[&str]) -> Output {
        OwnedChild(Some(self.prune_command(args).spawn().unwrap())).finish()
    }

    fn spawn_local_settlement(&self, transport_bin: &Path, sentinel: &Path) -> OwnedChild {
        let mut command = self.command("recover", Some(5));
        command
            .args(["--daemon-managed", "false", "--daemon-local-only"])
            .env("PATH", transport_bin)
            .env("RCH_TEST_TRANSPORT_SENTINEL", sentinel)
            .process_group(0)
            // OwnedChild keeps this parent permission pipe open until exit.
            .stdin(Stdio::piped());
        OwnedChild(Some(command.spawn().unwrap()))
    }

    fn spawn_pre_admission(&self, transport_bin: &Path, sentinel: &Path) -> OwnedChild {
        let mut command = self.command("recover", Some(5));
        command
            .args([
                "--daemon-managed",
                "false",
                "--daemon-local-only",
                "--daemon-pre-admission",
            ])
            .env("PATH", transport_bin)
            .env("RCH_TEST_TRANSPORT_SENTINEL", sentinel)
            .process_group(0)
            .stdin(Stdio::piped());
        OwnedChild(Some(command.spawn().unwrap()))
    }

    fn cancel_receipt(&self) -> PathBuf {
        self.lease_path
            .with_file_name(format!("{}.cancel", self.lease.identity.local_wrapper_id))
    }

    /// Record the start of this job as its client does (bd-xpan4.7).
    fn count_start(&self, client: u32) {
        let row = json!({
            "id": self.lease.identity.local_wrapper_id,
            "project": "fixture",
            "started_unix_ms": 1,
            "event": "started",
            "pid": client,
        });
        fs::write(self.command_rows(), format!("{row}\n")).unwrap();
    }

    fn command_rows(&self) -> PathBuf {
        self.root.path().join("state/commands.jsonl")
    }

    /// What `rch status` counts this job as; `None` while it has no end.
    fn counted_as(&self) -> Option<String> {
        let rows = fs::read_to_string(self.command_rows()).unwrap();
        let last: Value = serde_json::from_str(rows.lines().last().unwrap()).unwrap();
        assert_eq!(last["id"], self.lease.identity.local_wrapper_id, "{rows}");
        last["result"].as_str().map(str::to_owned)
    }

    fn active(&self) -> Value {
        json!({
            "status": "active",
            "active": {
                "id": 42,
                "local_wrapper_id": self.lease.identity.local_wrapper_id,
                "worker_id": "worker-a",
            },
        })
    }

    fn completed(&self, code: i32) -> Value {
        json!({
            "status": "completed",
            "local_wrapper_id": self.lease.identity.local_wrapper_id,
            "record": {"id": 42, "worker_id": "worker-a", "exit_code": code},
        })
    }
}

fn process_start_ticks(pid: u32) -> u64 {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    stat.rsplit_once(") ")
        .unwrap()
        .1
        .split_whitespace()
        .nth(19)
        .unwrap()
        .parse()
        .unwrap()
}

fn write_lease(path: &Path, lease: &DurableJobLease) {
    let staged = path.with_extension("pending");
    fs::write(&staged, serde_json::to_vec(lease).unwrap()).unwrap();
    // The product writes journals 0600 and history reaping refuses a group-
    // or world-writable one. Under the fleet's umask 002 a bare fs::write
    // leaves 0664, so pin the product's mode (bd-t19ig).
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(staged, path).unwrap();
}

/// Reap only the child this test created, including on assertion failure.
struct OwnedChild(Option<Child>);

impl OwnedChild {
    fn finish(mut self) -> Output {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if self.0.as_mut().unwrap().try_wait().unwrap().is_some() {
                return self.0.take().unwrap().wait_with_output().unwrap();
            }
            assert!(Instant::now() < deadline, "jobs CLI did not terminate");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn peer(
    socket: &Path,
    replies: Vec<Value>,
    after_request: impl Fn(usize) + Send + 'static,
) -> JoinHandle<Vec<String>> {
    let listener = UnixListener::bind(socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut requests = Vec::new();
        for (index, reply) in replies.into_iter().enumerate() {
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "expected daemon request missing");
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("accept failed: {error}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = String::new();
            // The production helper half-closes its request before reading.
            Read::by_ref(&mut stream)
                .take(8192)
                .read_to_string(&mut request)
                .unwrap();
            requests.push(request);
            after_request(index);
            write!(
                stream,
                "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{reply}\n"
            )
            .unwrap();
        }
        requests
    })
}

/// A second daemon really answers requests, so a regression can observe its
/// misleading `not_found` reply rather than merely timing out on a socket trap.
/// Dropping the returned closure also stops its thread on assertion failure.
fn observing_peer(socket: &Path, reply: Value) -> impl FnOnce() -> Vec<String> {
    let listener = UnixListener::bind(socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let (stop, stopped) = mpsc::channel::<()>();
    let daemon = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut requests = Vec::new();
        while matches!(stopped.try_recv(), Err(mpsc::TryRecvError::Empty)) {
            assert!(Instant::now() < deadline, "daemon observer was not stopped");
            let mut stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(error) => panic!("accept failed: {error}"),
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = String::new();
            Read::by_ref(&mut stream)
                .take(8192)
                .read_to_string(&mut request)
                .unwrap();
            requests.push(request);
            write!(
                stream,
                "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{reply}\n"
            )
            .unwrap();
        }
        requests
    });
    move || {
        drop(stop);
        daemon.join().unwrap()
    }
}

fn output_json(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    value.get("data").cloned().unwrap_or(value)
}

fn output_text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn make_pre_admission_owner_absent(lease: &mut DurableJobLease) {
    let mut owner = OwnedChild(Some(
        Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    ));
    let pid = owner.0.as_ref().unwrap().id();
    let ProcessObservation::Present(birth) = observe_process(pid) else {
        panic!("owned wrapper must expose its actual process birth identity");
    };
    lease.wrapper_pid = pid;
    lease.process_start_ticks = Some(process_start_ticks(pid));
    lease.process_birth = Some(birth);
    drop(owner.0.as_mut().unwrap().stdin.take());
    assert!(owner.finish().status.success());
}

fn old_pre_admission_fixture() -> Fixture {
    let mut fixture = Fixture::new(false);
    fixture.lease.heartbeat_unix_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
        - PRE_ADMISSION_SETTLEMENT_MIN_AGE_MS
        - 60_000;
    fixture.lease.phase = "selection_unconfirmed".into();
    make_pre_admission_owner_absent(&mut fixture.lease);
    write_lease(&fixture.lease_path, &fixture.lease);
    fixture
}

fn pre_admission_traps(fixture: &Fixture) -> (UnixListener, PathBuf, PathBuf) {
    let listener = UnixListener::bind(&fixture.socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let transport_bin = fixture.root.path().join("transport-bin");
    let sentinel = fixture.root.path().join("transport-attempted");
    fs::create_dir(&transport_bin).unwrap();
    for name in ["ssh", "rsync"] {
        let executable = transport_bin.join(name);
        fs::write(
            &executable,
            "#!/bin/sh\nprintf '%s\\n' \"$0\" >> \"$RCH_TEST_TRANSPORT_SENTINEL\"\nexit 97\n",
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    }
    (listener, transport_bin, sentinel)
}

fn assert_pre_admission_stayed_local(listener: &UnixListener, sentinel: &Path) {
    match listener.accept() {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok(_) => panic!("pre-admission settlement contacted the daemon"),
        Err(error) => panic!("inspect daemon IPC trap: {error}"),
    }
    assert!(!sentinel.exists(), "worker transport was invoked");
}

#[test]
fn pre_admission_cli_settles_old_dead_wrappers_without_daemon_or_worker_transport() {
    for phase in [
        "admission",
        "queued",
        "selection_pending",
        "selection_unconfirmed",
        "restart_admission_wait",
    ] {
        let mut fixture = old_pre_admission_fixture();
        fixture.lease.phase = phase.into();
        write_lease(&fixture.lease_path, &fixture.lease);
        let (listener, transport_bin, sentinel) = pre_admission_traps(&fixture);
        let output = fixture
            .spawn_pre_admission(&transport_bin, &sentinel)
            .finish();
        assert_pre_admission_stayed_local(&listener, &sentinel);
        let result = output_json(&output);
        assert_eq!(result["status"], "failed_before_admission", "{phase}");
        assert_eq!(result["identity"], json!(fixture.lease.identity));
        assert_eq!(result["terminal_acknowledged"], true);
        assert!(result["exit_code"].is_null());
        assert!(result["admission"].is_null());

        let settled: DurableJobLease =
            serde_json::from_slice(&fs::read(&fixture.lease_path).unwrap()).unwrap();
        assert!(settled.heartbeat_unix_ms > fixture.lease.heartbeat_unix_ms);
        let mut expected = fixture.lease.clone();
        expected.state = JobLifecycleState::FailedBeforeAdmission;
        expected.phase = "failed_before_admission".into();
        expected.terminal_acknowledged = true;
        expected.heartbeat_unix_ms = settled.heartbeat_unix_ms;
        assert_eq!(settled, expected);
        assert!(!fixture.cancel_receipt().exists());
    }
}

#[test]
fn pre_admission_cli_retains_live_unknown_recent_partial_and_unmodeled_journals() {
    for case in [
        "live",
        "unknown-owner",
        "recent",
        "future-heartbeat",
        "build-only",
        "worker-only",
        "empty-worker",
        "recovery",
        "exit-code",
        "unknown-field",
        "unknown-identity-field",
    ] {
        let mut fixture = old_pre_admission_fixture();
        match case {
            "live" | "unknown-owner" => {
                fixture.lease.wrapper_pid = std::process::id();
                fixture.lease.process_start_ticks = Some(process_start_ticks(std::process::id()));
                fixture.lease.process_birth = None;
                if case == "unknown-owner" {
                    fixture.lease.process_start_ticks = None;
                    fixture.lease.boot_id = None;
                }
            }
            "recent" | "future-heartbeat" => {
                fixture.lease.heartbeat_unix_ms =
                    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
                if case == "future-heartbeat" {
                    fixture.lease.heartbeat_unix_ms += PRE_ADMISSION_SETTLEMENT_MIN_AGE_MS;
                }
            }
            "build-only" => fixture.lease.identity.remote_build_id = Some(42),
            "worker-only" => fixture.lease.worker_id = Some("worker-a".into()),
            "empty-worker" => fixture.lease.worker_id = Some(String::new()),
            "recovery" => fixture.lease.recovery = Some(json!({"retired": false})),
            "exit-code" => fixture.lease.exit_code = Some(0),
            "unknown-field" | "unknown-identity-field" => {}
            _ => unreachable!(),
        }
        let mut document = serde_json::to_value(&fixture.lease).unwrap();
        if case == "unknown-field" {
            document["future_custody"] = json!({"retained": ["original evidence"]});
        } else if case == "unknown-identity-field" {
            document["identity"]["future_admission"] = json!({"retained": true});
        }
        let before = serde_json::to_vec(&document).unwrap();
        fs::write(&fixture.lease_path, &before).unwrap();
        let (listener, transport_bin, sentinel) = pre_admission_traps(&fixture);
        let output = fixture
            .spawn_pre_admission(&transport_bin, &sentinel)
            .finish();
        assert_eq!(
            output.status.code(),
            Some(1),
            "{case}: {}",
            output_text(&output)
        );
        assert_eq!(fs::read(&fixture.lease_path).unwrap(), before, "{case}");
        assert_pre_admission_stayed_local(&listener, &sentinel);
        assert!(!fixture.cancel_receipt().exists(), "{case}");
    }
}

#[test]
fn pre_admission_cli_retries_gate_contention_without_following_new_admission() {
    for rewrite in ["unchanged", "admitted", "refreshed"] {
        let mut fixture = old_pre_admission_fixture();
        let (listener, transport_bin, sentinel) = pre_admission_traps(&fixture);
        let gate = JobJournalGate::try_acquire(&fixture.lease_path)
            .unwrap()
            .unwrap();
        let before = fs::read(&fixture.lease_path).unwrap();
        let deferred = fixture
            .spawn_pre_admission(&transport_bin, &sentinel)
            .finish();
        assert_eq!(
            deferred.status.code(),
            Some(AUTOMATIC_RECOVERY_DEFERRED_EXIT_CODE),
            "{}",
            output_text(&deferred)
        );
        assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
        assert_pre_admission_stayed_local(&listener, &sentinel);

        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        match rewrite {
            "admitted" => fixture.lease.admit(42, "new-worker".into(), now),
            "refreshed" => fixture.lease.heartbeat_unix_ms = now,
            "unchanged" => {}
            _ => unreachable!(),
        }
        write_lease(&fixture.lease_path, &fixture.lease);
        let rewritten = fs::read(&fixture.lease_path).unwrap();
        drop(gate);
        let retried = fixture
            .spawn_pre_admission(&transport_bin, &sentinel)
            .finish();
        assert_pre_admission_stayed_local(&listener, &sentinel);
        if rewrite == "unchanged" {
            assert_eq!(output_json(&retried)["status"], "failed_before_admission");
        } else {
            assert_eq!(retried.status.code(), Some(1), "{}", output_text(&retried));
            assert_eq!(
                fs::read(&fixture.lease_path).unwrap(),
                rewritten,
                "{rewrite}"
            );
        }
    }
}

#[test]
fn pre_admission_cli_requires_its_local_managed_flags_before_reading_history() {
    for options in [
        vec!["--daemon-pre-admission"],
        vec!["--daemon-pre-admission", "--daemon-local-only"],
        vec![
            "--daemon-pre-admission",
            "--daemon-local-only",
            "--daemon-managed",
            "false",
            "--cargo-json",
        ],
    ] {
        let fixture = old_pre_admission_fixture();
        let before = fs::read(&fixture.lease_path).unwrap();
        let (listener, transport_bin, sentinel) = pre_admission_traps(&fixture);
        let mut command = fixture.command("recover", Some(5));
        command
            .args(&options)
            .env("PATH", &transport_bin)
            .env("RCH_TEST_TRANSPORT_SENTINEL", &sentinel)
            .stdin(Stdio::piped());
        let output = OwnedChild(Some(command.spawn().unwrap())).finish();
        assert_eq!(
            output.status.code(),
            Some(2),
            "{options:?}: {}",
            output_text(&output)
        );
        assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
        assert_pre_admission_stayed_local(&listener, &sentinel);
    }
}

#[test]
fn prune_previews_without_mutation_and_applies_only_when_requested() {
    let mut fixture = Fixture::new(true);
    fixture.lease.exit_code = Some(0);
    fixture.lease.acknowledge_terminal(1);
    write_lease(&fixture.lease_path, &fixture.lease);
    let before = fs::read(&fixture.lease_path).unwrap();
    let lock = fixture.lease_path.with_extension("recovery.lock");
    let wrapper = &fixture.lease.identity.local_wrapper_id;

    let preview = output_json(&fixture.prune(&[]));
    assert_eq!(preview["apply"], false);
    assert_eq!(preview["older_than_secs"], 86_400);
    assert_eq!(preview["complete"], true);
    assert_eq!(preview["report"]["entries_scanned"], 1);
    assert_eq!(preview["report"]["leases_scanned"], 1);
    assert_eq!(preview["report"]["candidates"], json!([wrapper]));
    assert_eq!(preview["report"]["reclaimed"], json!([]));
    assert_eq!(preview["report"]["retained_by_reason"], json!({}));
    assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
    assert!(!lock.exists(), "preview created a persistent lock");
    assert_eq!(
        fs::read_dir(fixture.lease_path.parent().unwrap())
            .unwrap()
            .count(),
        1
    );

    let applied = output_json(&fixture.prune(&["--older-than", "1h", "--apply"]));
    assert_eq!(applied["apply"], true);
    assert_eq!(applied["older_than_secs"], 3600);
    assert_eq!(applied["complete"], true);
    assert_eq!(applied["report"]["reclaimed"], json!([wrapper]));
    assert!(!fixture.lease_path.exists());
    assert!(
        lock.is_file(),
        "pruning must retain the ownership lock inode"
    );
    assert!(!fixture.socket.exists(), "local pruning contacted a daemon");

    let repeated = output_json(&fixture.prune(&["--older-than", "1h", "--apply"]));
    assert_eq!(repeated["report"]["candidates"], json!([]));
    assert_eq!(repeated["report"]["reclaimed"], json!([]));
    assert!(lock.is_file());
}

#[test]
fn prune_retains_active_unacknowledged_unreleased_and_recent_jobs() {
    for (case, reason) in [
        ("active", "nonterminal"),
        ("unacknowledged", "unacknowledged"),
        ("unreleased", "retirement_unconfirmed"),
        ("recent", "within_retention"),
    ] {
        let mut fixture = Fixture::new(true);
        if case != "active" {
            fixture.lease.exit_code = Some(0);
            fixture.lease.acknowledge_terminal(1);
        }
        match case {
            "unacknowledged" => fixture.lease.terminal_acknowledged = false,
            "unreleased" => fixture.lease.recovery = Some(json!({"retired": true})),
            "recent" => {
                fixture.lease.heartbeat_unix_ms =
                    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
            }
            _ => {}
        }
        write_lease(&fixture.lease_path, &fixture.lease);
        let before = fs::read(&fixture.lease_path).unwrap();
        let result = output_json(&fixture.prune(&["--older-than", "1h", "--apply"]));
        assert_eq!(result["complete"], true, "{case}");
        assert_eq!(result["report"]["reclaimed"], json!([]), "{case}");
        assert_eq!(result["report"]["retained_by_reason"], json!({(reason): 1}));
        assert_eq!(fs::read(&fixture.lease_path).unwrap(), before, "{case}");
        assert!(!fixture.cancel_receipt().exists(), "{case}");
    }
}

#[test]
fn prune_explains_unreleased_history_without_inventing_a_refusal_or_a_release() {
    let fixture = Fixture::new(true);
    let directory = fixture.lease_path.parent().unwrap();
    let mut inputs = Vec::new();
    let complete = json!({"source_roots": [], "retired": true, "phases": []});
    for (phase, exit, recipe) in [
        ("disk_admission_refused", 120, complete.clone()),
        ("disk_admission_refused", 120, complete.clone()),
        ("cpu_admission_refused", 120, complete.clone()),
        ("finished", 120, complete.clone()),
        ("disk_admission_refused", 101, complete.clone()),
        ("finished", 0, complete),
        ("finished", 0, json!({"caller_json_policy": "/never-read"})),
        (
            "finished",
            0,
            json!({"retired": true, "source_roots": ["/held"]}),
        ),
        (
            "finished",
            0,
            json!({"retired": true, "source_roots": [], "phases": [{"complete": false}]}),
        ),
        (
            "finished",
            0,
            json!({
                "retired": true, "source_roots": [],
                "phases": [{"complete": true}], "staging_ownership": {}
            }),
        ),
    ] {
        let mut lease = fixture.lease.clone();
        lease.identity.local_wrapper_id = JobIdentity::new_local().local_wrapper_id;
        lease.acknowledge_terminal(1);
        lease.phase = phase.into();
        lease.exit_code = Some(exit);
        lease.recovery = Some(recipe);
        let path = directory.join(format!("{}.json", lease.identity.local_wrapper_id));
        write_lease(&path, &lease);
        inputs.push((path, serde_json::to_vec(&lease).unwrap()));
    }
    // The fixture's original live journal is a separate, nonterminal entry.
    for args in [&[][..], &["--apply"][..]] {
        let output = output_json(&fixture.prune(args));
        let report = &output["report"];
        assert_eq!(report["candidates"], json!([]));
        assert_eq!(report["reclaimed"], json!([]));
        assert_eq!(report["retained"], inputs.len() + 1);
        assert_eq!(
            report["retained_by_reason"],
            json!({
                "nonterminal": 1,
                "disk_admission_refused": 2,
                "cpu_admission_refused": 1,
                "nonzero_exit": 2,
                "missing_custody_release": 1,
                "caller_json_replay": 1,
                "retirement_unconfirmed": 1,
                "publication_incomplete": 1,
                "staging_unreleased": 1
            })
        );
        for (path, bytes) in &inputs {
            assert_eq!(fs::read(path).unwrap().as_slice(), bytes.as_slice());
            assert!(!path.with_extension("recovery.lock").exists());
        }
    }
}

#[test]
fn prune_defers_to_a_held_journal_owner() {
    let mut fixture = Fixture::new(true);
    fixture.lease.exit_code = Some(0);
    fixture.lease.acknowledge_terminal(1);
    write_lease(&fixture.lease_path, &fixture.lease);
    let before = fs::read(&fixture.lease_path).unwrap();
    let gate = JobJournalGate::try_acquire(&fixture.lease_path)
        .unwrap()
        .unwrap();

    let result = output_json(&fixture.prune(&["--older-than", "1h", "--apply"]));
    assert_eq!(result["report"]["busy"], 1);
    assert_eq!(result["report"]["retained_by_reason"], json!({"busy": 1}));
    assert_eq!(result["report"]["reclaimed"], json!([]));
    assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);

    drop(gate);
    let retry = output_json(&fixture.prune(&["--older-than", "1h", "--apply"]));
    assert_eq!(
        retry["report"]["reclaimed"],
        json!([fixture.lease.identity.local_wrapper_id])
    );
}

#[test]
fn prune_reports_errors_once_and_preserves_unknown_or_unsafe_evidence() {
    let mut fixture = Fixture::new(true);
    fixture.lease.exit_code = Some(0);
    fixture.lease.acknowledge_terminal(1);
    write_lease(&fixture.lease_path, &fixture.lease);
    let directory = fixture.lease_path.parent().unwrap();
    let malformed = directory.join(format!(
        "{}.json",
        JobIdentity::new_local().local_wrapper_id
    ));
    fs::write(&malformed, b"{unfinished journal").unwrap();

    let mut unknown = serde_json::to_value(&fixture.lease).unwrap();
    let unknown_id = JobIdentity::new_local().local_wrapper_id;
    unknown["identity"]["local_wrapper_id"] = json!(unknown_id);
    unknown["future_custody_evidence"] = json!({"keep": true});
    let unknown_path = directory.join(format!("{unknown_id}.json"));
    let unknown_bytes = serde_json::to_vec(&unknown).unwrap();
    fs::write(&unknown_path, &unknown_bytes).unwrap();

    let outside = fixture.root.path().join("outside-journal");
    fs::write(&outside, b"outside evidence").unwrap();
    let alias = directory.join(format!(
        "{}.json",
        JobIdentity::new_local().local_wrapper_id
    ));
    std::os::unix::fs::symlink(&outside, &alias).unwrap();

    let output = fixture.prune(&["--older-than", "1h", "--apply"]);
    assert_eq!(output.status.code(), Some(1));
    // from_slice rejects trailing content, including a second error envelope.
    let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["success"], false);
    assert_eq!(envelope["error"]["code"], "RCH-E336");
    let result = &envelope["data"];
    assert_eq!(result["complete"], false);
    let error_count = result["report"]["errors"].as_array().unwrap().len();
    assert!(error_count >= 2);
    assert_eq!(
        envelope["error"]["context"]["error_count"],
        error_count.to_string()
    );
    assert_eq!(result["report"]["retained_by_reason"]["error"], error_count);
    assert_eq!(
        result["report"]["reclaimed"],
        json!([fixture.lease.identity.local_wrapper_id])
    );
    assert!(!fixture.lease_path.exists());
    assert_eq!(fs::read(&malformed).unwrap(), b"{unfinished journal");
    assert_eq!(fs::read(&unknown_path).unwrap(), unknown_bytes);
    assert_eq!(fs::read(&outside).unwrap(), b"outside evidence");
    assert!(
        fs::symlink_metadata(&alias)
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn prune_rejects_invalid_options_before_mutating_history() {
    let mut fixture = Fixture::new(true);
    fixture.lease.exit_code = Some(0);
    fixture.lease.acknowledge_terminal(1);
    write_lease(&fixture.lease_path, &fixture.lease);
    let before = fs::read(&fixture.lease_path).unwrap();
    for args in [
        vec!["--older-than", "0s", "--apply"],
        vec!["--older-than", "10", "--apply"],
        vec!["--older-than", "18446744073709551615d", "--apply"],
        vec!["--force"],
        vec!["--apply=true"],
    ] {
        assert!(!fixture.prune(&args).status.success(), "{args:?}");
        assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
        assert!(!fixture.lease_path.with_extension("recovery.lock").exists());
    }
}

#[test]
fn prune_missing_directory_is_empty_without_creating_it() {
    let fixture = Fixture::new(false);
    let missing = fixture.root.path().join("missing-state");
    for args in [vec![], vec!["--apply"]] {
        let output = OwnedChild(Some(
            fixture
                .prune_command(&args)
                .env("RCH_STATE_HOME", &missing)
                .spawn()
                .unwrap(),
        ))
        .finish();
        let result = output_json(&output);
        assert_eq!(result["complete"], true);
        assert_eq!(result["report"]["entries_scanned"], 0);
        assert_eq!(result["report"]["candidates"], json!([]));
        assert_eq!(result["report"]["reclaimed"], json!([]));
        assert!(!missing.exists());
    }
}

#[test]
fn queued_attach_waits_for_its_budget_without_querying_a_nonexistent_build() {
    let fixture = Fixture::new(false);
    let before = fs::read(&fixture.lease_path).unwrap();
    let started = Instant::now();
    let output = fixture.spawn("attach", Some(1)).finish();
    assert!(!output.status.success());
    assert!(output_text(&output).contains("same-id job is still pending"));
    assert!(started.elapsed() >= Duration::from_millis(900));
    assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
    assert!(!fixture.cancel_receipt().exists());
}

#[test]
fn admitted_jobs_recover_and_attach_through_their_recorded_daemon() {
    // Cover the erroneous 24h settlement boundary as well as the younger lease
    // that previously refused recovery. Both daemons are live Unix peers.
    for action in ["recover", "attach"] {
        for heartbeat_age_ms in [60_000, 25 * 60 * 60 * 1000] {
            let mut fixture = Fixture::new(true);
            make_pre_admission_owner_absent(&mut fixture.lease);
            fixture.lease.heartbeat_unix_ms =
                u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap() - heartbeat_age_ms;
            let owner_socket = fixture.root.path().join("owner.sock");
            let owner = peer(&owner_socket, vec![fixture.completed(0)], |_| {});
            let foreign = observing_peer(&fixture.socket, json!({"status": "not_found"}));
            fixture.lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
            fixture.lease.daemon_socket_path = Some(fs::canonicalize(&owner_socket).unwrap());
            write_lease(&fixture.lease_path, &fixture.lease);

            let output = fixture.spawn(action, Some(5)).finish();
            let foreign_requests = foreign();
            assert!(
                foreign_requests.is_empty(),
                "{action}, age {heartbeat_age_ms}: contacted foreign daemon: {foreign_requests:?}"
            );
            let result = output_json(&output);
            let requests = owner.join().unwrap();
            assert_eq!(requests.len(), 1);
            assert_eq!(
                requests[0],
                format!(
                    "GET /builds/42?local_wrapper_id={}\n",
                    fixture.lease.identity.local_wrapper_id
                )
            );
            assert_eq!(result["status"], "completed");
            assert_eq!(result["exit_code"], 0);
            assert_eq!(result["terminal_acknowledged"], true);
            let after: DurableJobLease =
                serde_json::from_slice(&fs::read(&fixture.lease_path).unwrap()).unwrap();
            assert_eq!(after.exit_code, Some(0));
            assert!(after.terminal_acknowledged);
            assert_eq!(after.daemon_socket_path, fixture.lease.daemon_socket_path);
            assert!(!fixture.cancel_receipt().exists());
        }
    }
}

#[test]
fn recovery_rechecks_daemon_ownership_before_acknowledging_a_completion() {
    let mut fixture = Fixture::new(true);
    make_pre_admission_owner_absent(&mut fixture.lease);
    fixture.lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
    fixture.lease.daemon_socket_path = Some(fixture.socket.clone());
    write_lease(&fixture.lease_path, &fixture.lease);
    let new_socket = fixture.root.path().join("new-owner.sock");
    let new_daemon = peer(&new_socket, vec![fixture.completed(0)], |_| {});
    let mut latest = fixture.lease.clone();
    latest.daemon_socket_path = Some(fs::canonicalize(&new_socket).unwrap());
    let expected_owner = latest.daemon_socket_path.clone();
    let path = fixture.lease_path.clone();
    let old_daemon = peer(&fixture.socket, vec![fixture.completed(101)], move |_| {
        // Change only custody while the original GET is in flight. Its reply
        // must not be used to settle the newly owned lease under the gate.
        write_lease(&path, &latest);
    });

    let result = output_json(&fixture.spawn("recover", Some(5)).finish());
    assert_eq!(old_daemon.join().unwrap().len(), 1);
    assert_eq!(new_daemon.join().unwrap().len(), 1);
    assert_eq!(result["status"], "completed");
    assert_eq!(result["exit_code"], 0);
    let after: DurableJobLease =
        serde_json::from_slice(&fs::read(&fixture.lease_path).unwrap()).unwrap();
    assert_eq!(after.daemon_socket_path, expected_owner);
    assert_eq!(after.exit_code, Some(0));
    assert!(after.terminal_acknowledged);
}

#[test]
fn old_jobs_do_not_fall_back_when_their_recorded_daemon_is_unavailable() {
    for action in ["recover", "attach", "cancel"] {
        let mut fixture = Fixture::new(true);
        make_pre_admission_owner_absent(&mut fixture.lease);
        fixture.lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
        fixture.lease.daemon_socket_path = Some(fixture.root.path().join("missing-owner.sock"));
        fixture.lease.heartbeat_unix_ms = 1;
        write_lease(&fixture.lease_path, &fixture.lease);
        let before = fs::read(&fixture.lease_path).unwrap();
        let foreign = observing_peer(&fixture.socket, json!({"status": "not_found"}));

        let output = fixture.spawn(action, Some(1)).finish();
        let foreign_requests = foreign();
        assert!(
            foreign_requests.is_empty(),
            "{action}: {foreign_requests:?}"
        );
        assert!(
            !output.status.success(),
            "{action}: {}",
            output_text(&output)
        );
        assert!(
            output_text(&output).contains("missing-owner.sock"),
            "{action} must identify the unavailable owner: {}",
            output_text(&output)
        );
        assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
        assert!(!fixture.cancel_receipt().exists());
    }
}

#[test]
fn automatic_recovery_never_follows_another_daemons_lease() {
    for admitted in [false, true] {
        let mut fixture = Fixture::new(admitted);
        make_pre_admission_owner_absent(&mut fixture.lease);
        fixture.lease.heartbeat_unix_ms = 1;
        fixture.lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
        let owner_socket = fixture.root.path().join("owner.sock");
        fixture.lease.daemon_socket_path = Some(owner_socket.clone());
        write_lease(&fixture.lease_path, &fixture.lease);
        let before = fs::read(&fixture.lease_path).unwrap();
        let owner = observing_peer(&owner_socket, fixture.completed(0));
        let (listener, transport_bin, sentinel) = pre_admission_traps(&fixture);

        let child = if admitted {
            fixture.spawn_local_settlement(&transport_bin, &sentinel)
        } else {
            fixture.spawn_pre_admission(&transport_bin, &sentinel)
        };
        let output = child.finish();
        assert!(owner().is_empty(), "admitted={admitted}");
        assert_pre_admission_stayed_local(&listener, &sentinel);
        assert!(
            !output.status.success(),
            "admitted={admitted}: {}",
            output_text(&output)
        );
        assert!(
            output_text(&output).contains("owner.sock"),
            "foreign owner must be named: {}",
            output_text(&output)
        );
        assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
        assert!(!fixture.cancel_receipt().exists());
    }
}

#[test]
fn cancellation_queries_and_cancels_only_the_recorded_daemon() {
    let mut fixture = Fixture::new(true);
    let owner_socket = fixture.root.path().join("owner.sock");
    let owner = peer(
        &owner_socket,
        vec![
            fixture.active(),
            json!({"status": "cancelled", "build_id": 42, "worker_id": "worker-a"}),
        ],
        |_| {},
    );
    let foreign = observing_peer(&fixture.socket, json!({"status": "not_found"}));
    fixture.lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
    fixture.lease.daemon_socket_path = Some(fs::canonicalize(&owner_socket).unwrap());
    write_lease(&fixture.lease_path, &fixture.lease);
    let before = fs::read(&fixture.lease_path).unwrap();
    fixture.count_start(1);

    let output = fixture.spawn("cancel", Some(5)).finish();
    assert_eq!(fixture.counted_as().as_deref(), Some("cancelled"));
    assert!(foreign().is_empty());
    let result = output_json(&output);
    let requests = owner.join().unwrap();
    assert_eq!(requests.len(), 2);
    let wrapper_id = &fixture.lease.identity.local_wrapper_id;
    assert_eq!(
        requests[0],
        format!("GET /builds/42?local_wrapper_id={wrapper_id}\n")
    );
    assert_eq!(
        requests[1],
        format!("POST /builds/42/cancel?local_wrapper_id={wrapper_id}\n")
    );
    assert_eq!(result["status"], "cancelled");
    assert_eq!(result["wrapper_stop_requested"], true);
    let receipt: JobIdentity =
        serde_json::from_slice(&fs::read(fixture.cancel_receipt()).unwrap()).unwrap();
    assert_eq!(receipt, fixture.lease.identity);
    assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
}

#[test]
fn queued_cancellation_uses_the_daemon_that_received_selection() {
    let mut fixture = Fixture::new(false);
    make_pre_admission_owner_absent(&mut fixture.lease);
    fixture.lease.phase = "selection_pending".into();
    let owner_socket = fixture.root.path().join("owner.sock");
    let owner = peer(
        &owner_socket,
        vec![json!({
            "status": "cancelled_before_start",
            "local_wrapper_id": fixture.lease.identity.local_wrapper_id,
            "exit_code": 130,
        })],
        |_| {},
    );
    fixture.lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
    fixture.lease.daemon_socket_path = Some(fs::canonicalize(&owner_socket).unwrap());
    write_lease(&fixture.lease_path, &fixture.lease);
    let foreign = observing_peer(&fixture.socket, json!({"status": "not_found"}));
    fixture.count_start(1);

    let output = fixture.spawn("cancel", Some(5)).finish();
    assert_eq!(fixture.counted_as().as_deref(), Some("cancelled"));
    assert!(foreign().is_empty());
    let result = output_json(&output);
    assert_eq!(result["status"], "cancelled_before_start");
    assert_eq!(result["journal_acknowledged"], true);
    assert_eq!(
        owner.join().unwrap(),
        vec![format!(
            "POST /jobs/{}/cancel\n",
            fixture.lease.identity.local_wrapper_id
        )]
    );
    let after: DurableJobLease =
        serde_json::from_slice(&fs::read(&fixture.lease_path).unwrap()).unwrap();
    assert_eq!(after.daemon_socket_path, fixture.lease.daemon_socket_path);
    assert_eq!(after.exit_code, Some(130));
    assert!(after.terminal_acknowledged);
    assert!(!fixture.cancel_receipt().exists());
}

#[test]
fn queued_cancellation_cannot_stop_a_job_rebound_to_another_daemon() {
    for status in ["cancelled_before_start", "cancelled"] {
        let mut fixture = Fixture::new(false);
        fixture.lease.phase = "queued".into();
        fixture.lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
        fixture.lease.daemon_socket_path = Some(fixture.socket.clone());
        write_lease(&fixture.lease_path, &fixture.lease);

        let new_socket = fixture.root.path().join("new-owner.sock");
        let new_daemon = observing_peer(&new_socket, fixture.active());
        let mut latest = fixture.lease.clone();
        latest.daemon_socket_path = Some(fs::canonicalize(&new_socket).unwrap());
        latest.admit(42, "worker-a".into(), 2);
        let retained = serde_json::to_vec(&latest).unwrap();
        let path = fixture.lease_path.clone();
        let mut reply = json!({
            "status": status,
            "local_wrapper_id": fixture.lease.identity.local_wrapper_id,
            "exit_code": 130,
        });
        if status == "cancelled" {
            // The old and new daemons can both allocate build 42. A receipt
            // keyed only by wrapper/build would accidentally stop the new job.
            reply["build_id"] = json!(42);
        }
        let old_daemon = peer(&fixture.socket, vec![reply], move |_| {
            write_lease(&path, &latest);
        });
        fixture.count_start(1);

        let output = fixture.spawn("cancel", Some(5)).finish();
        assert_eq!(fixture.counted_as(), None, "{status}: it still runs");
        assert!(
            !output.status.success(),
            "{status}: {}",
            output_text(&output)
        );
        assert!(output_text(&output).contains("RCH-E323"), "{status}");
        assert_eq!(
            old_daemon.join().unwrap(),
            vec![format!(
                "POST /jobs/{}/cancel\n",
                fixture.lease.identity.local_wrapper_id
            )]
        );
        assert!(new_daemon().is_empty(), "{status}");
        assert_eq!(fs::read(&fixture.lease_path).unwrap(), retained, "{status}");
        assert!(!fixture.cancel_receipt().exists(), "{status}");
    }
}

#[test]
fn legacy_jobs_without_a_recorded_daemon_use_the_configured_socket() {
    let mut fixture = Fixture::new(true);
    fixture.lease.schema_version = 1;
    make_pre_admission_owner_absent(&mut fixture.lease);
    let mut document = serde_json::to_value(&fixture.lease).unwrap();
    document
        .as_object_mut()
        .unwrap()
        .remove("daemon_socket_path");
    fs::write(&fixture.lease_path, serde_json::to_vec(&document).unwrap()).unwrap();
    let daemon = peer(&fixture.socket, vec![fixture.completed(101)], |_| {});

    let result = output_json(&fixture.spawn("recover", Some(5)).finish());
    assert_eq!(daemon.join().unwrap().len(), 1);
    assert_eq!(result["exit_code"], 101);
    assert_eq!(result["terminal_acknowledged"], true);
    let after: DurableJobLease =
        serde_json::from_slice(&fs::read(&fixture.lease_path).unwrap()).unwrap();
    assert!(after.daemon_socket_path.is_none());
}

#[test]
fn jobs_show_reads_only_the_requested_wrapper_without_contacting_either_daemon() {
    let mut fixture = Fixture::new(false);
    let owner_socket = fixture.root.path().join("owner.sock");
    let owner = observing_peer(&owner_socket, json!({"status": "not_found"}));
    let foreign = observing_peer(&fixture.socket, json!({"status": "not_found"}));
    fixture.lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
    fixture.lease.daemon_socket_path = Some(owner_socket.clone());
    // An unrelated corrupt journal makes a complete listing fail.
    let other = fixture.lease_path.with_file_name("other.json");
    fs::write(&other, b"broken").unwrap();
    for phase in ["admission", "sync_up", "finished"] {
        if phase == "sync_up" {
            fixture
                .lease
                .admit(9_007_199_254_740_993, "worker-a".into(), 1);
        } else if phase == "finished" {
            fixture.lease.exit_code = Some(101);
            fixture.lease.acknowledge_terminal(2);
        }
        write_lease(&fixture.lease_path, &fixture.lease);
        let before = fs::read(&fixture.lease_path).unwrap();
        let result = output_json(&fixture.spawn("show", None).finish());
        assert_eq!(
            result["local_wrapper_id"],
            fixture.lease.identity.local_wrapper_id
        );
        assert_eq!(result["phase"], phase);
        assert_eq!(result["owner_presence"], "live");
        assert_eq!(result["daemon_socket_path"], json!(owner_socket));
        assert_eq!(result["terminal_acknowledged"], phase == "finished");
        assert_eq!(result["exit_code"], json!(fixture.lease.exit_code));
        assert_eq!(result.get("job_result"), Some(&Value::Null));
        assert!(result.get("recovery").is_none());
        assert!(result.get("jobs").is_none());
        if phase == "admission" {
            assert_eq!(result.get("remote_build_id"), Some(&Value::Null));
            assert_eq!(result.get("worker_id"), Some(&Value::Null));
        } else {
            assert_eq!(result["remote_build_id"], "9007199254740993");
            assert_eq!(result["worker_id"], "worker-a");
        }
        assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
    }
    assert_eq!(fs::read(&other).unwrap(), b"broken");
    assert!(owner().is_empty());
    assert!(foreign().is_empty());
}

#[test]
fn terminal_job_readers_distinguish_payload_102_from_a_lost_delivery() {
    let identity = "0123456789abcdef0123456789abcdef";
    let transfer = TransferConfig::default();
    let worker = WorkerConfig {
        id: WorkerId::new("worker-a"),
        host: "unavailable.invalid".into(),
        user: "fixture".into(),
        identity_file: "/unused/worker-key".into(),
        ..WorkerConfig::default()
    };
    for (payload, delivered, pending, abandoned) in [
        (102, true, false, None),
        (0, false, true, None),
        (17, false, true, None),
        (102, false, true, None),
        (17, true, true, None),
        (0, false, true, Some("missing")),
        (102, false, true, Some("device_changed")),
    ] {
        let mut fixture = Fixture::new(true);
        make_pre_admission_owner_absent(&mut fixture.lease);
        fixture.lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
        fixture.lease.daemon_socket_path = Some(fixture.socket.clone());
        let wrapper = fixture.lease.identity.local_wrapper_id.clone();
        let daemon = observing_peer(&fixture.socket, json!({"status":"not_found"}));
        let exit = if delivered { payload } else { 102 };
        // No remote source grant in this fixture. A historical nonzero
        // completion with a grant requires explicit cancellation discovery.
        fixture.lease.recovery = Some(json!({
            "version":2, "wrapper_id":wrapper, "build_id":42, "worker":worker,
            "identity":identity,
            "completion":format!("{}/recovery-42-{identity}.done", transfer.remote_base.trim_end_matches('/')),
            "source_roots":[], "source_authority_namespace":"current",
            "pair":null, "retire_root":null, "transfer":transfer, "project_root":fixture.root.path(),
            "kind":CompilationKind::Job, "expected_triple":"x86_64-unknown-linux-gnu",
            "pinned_triple":null, "allow_foreign":false, "package_archive":false,
            "phases":[{
                "name":"result:private-output", "result_dir":"private-output",
                "local":fixture.root.path(), "remote":"/private/fixture-source",
                "patterns":[], "custom_target":false, "output_gate":false,
                "baseline":{}, "published":{}, "complete":delivered
            }],
            "exit_code":payload, "returned":exit, "daemon_exit_code":102,
            "prepared":true, "execution_started":true, "preparation_cancelled":false,
            "sources_released":true, "pair_released":true, "tree_retired":true, "retired":true,
            "initial_job_delivery":{
                "version":1,"attempt_id":identity,"payload_exit_code":payload,
                "result_count":1,"collection_failed":pending,"terminal":!pending
            }
        }));
        if let Some(reason) = abandoned {
            // Terminal readers use the sealed decision even if the original
            // result directory is offline. No filesystem observation can
            // recreate that decision for an ordinary failed collection.
            let recipe = fixture.lease.recovery.as_mut().unwrap();
            let root = fixture.root.path().with_extension("offline");
            recipe["result_destination"] = json!({
                "root":root, "device":1, "inode":2, "owner":3
            });
            recipe["phases"][0]["local"] = json!(root);
            recipe["abandoned_result_destination_v1"] = json!(reason);
        }
        fixture.lease.exit_code = Some(exit);
        fixture.lease.acknowledge_terminal(2);
        write_lease(&fixture.lease_path, &fixture.lease);
        let before = fs::read(&fixture.lease_path).unwrap();
        let expected = json!({
            "version":1, "payload_exit_code":payload, "initial_exit_code":102,
            "initial_delivery":if pending { "pending" } else { "delivered" },
            "delivery":if delivered { "delivered" } else { "collection_error" },
            "daemon_exit_code":102
        });
        for action in ["show", "attach", "recover"] {
            for format in ["--json", "--format=toon"] {
                let output = Command::new(env!("CARGO_BIN_EXE_rch"))
                    .env_clear()
                    .env("HOME", fixture.root.path().join("home"))
                    .env("XDG_CONFIG_HOME", fixture.root.path().join("config"))
                    .env("RCH_STATE_HOME", fixture.root.path().join("state"))
                    .env("RCH_SOCKET_PATH", &fixture.socket)
                    .env("RCH_NO_UPDATE_CHECK", "1")
                    .current_dir(fixture.root.path())
                    .args([format, "jobs", action, &wrapper])
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{action} {format}: {output:?}");
                let raw = std::str::from_utf8(&output.stdout).unwrap();
                assert!(!raw.contains("private-output") && !raw.contains("fixture-source"));
                assert!(!raw.contains(identity));
                let data = if format == "--json" {
                    if action == "show" || abandoned.is_some() {
                        let mut report: Value = serde_json::from_slice(&output.stdout).unwrap();
                        let validator = jobs_validator(&fixture, Some(action));
                        validator.validate(&report).unwrap();
                        let mut unknown = report.clone();
                        unknown["data"]["abandoned_result_destination"] = json!("unknown");
                        assert!(!validator.is_valid(&unknown));
                        report["data"]["job_result"]["delivery"] = json!("unknown-state");
                        assert!(!validator.is_valid(&report));
                    }
                    output_json(&output)
                } else {
                    let json = toon_rust::toon_to_json(raw).unwrap();
                    let mut envelope: Value = serde_json::from_str(&json).unwrap();
                    rch_common::testing::normalize_toon_integral_floats(&mut envelope);
                    envelope["data"].clone()
                };
                assert_eq!(data["exit_code"], exit);
                assert_eq!(data["job_result"], expected, "{action} {format}");
                assert_eq!(
                    data.get("abandoned_result_destination"),
                    abandoned.map(Value::from).as_ref(),
                    "{action} {format}"
                );
                assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
            }
        }
        if delivered && payload == 102 {
            // Repeat the same acknowledged failure with a retired source grant.
            // Recovery must check for cancellation on the worker, even though
            // the recorded program exit remains readable without SSH.
            fixture.lease.recovery.as_mut().unwrap()["source_roots"] =
                json!(["/private/fixture-source"]);
            write_lease(&fixture.lease_path, &fixture.lease);
            assert_offline_recovery_diagnostic(&fixture);
        }
        assert!(daemon().is_empty());
    }
}

fn assert_offline_recovery_diagnostic(fixture: &Fixture) {
    let before = fs::read(&fixture.lease_path).unwrap();
    let bin = fixture.root.path().join("bin");
    fs::create_dir(&bin).unwrap();
    for reason in ["not_found", "permission_denied"] {
        if reason == "permission_denied" {
            fs::write(bin.join("ssh"), b"not executable").unwrap();
        }
        for format in ["--json", "--format=toon"] {
            for action in ["show", "attach", "recover"] {
                let output = fixture
                    .jobs_command_with_format(format)
                    .env("PATH", &bin)
                    .args([action, &fixture.lease.identity.local_wrapper_id])
                    .output()
                    .unwrap();
                let raw = std::str::from_utf8(&output.stdout).unwrap();
                let mut report: Value = if format == "--json" {
                    serde_json::from_str(raw).unwrap()
                } else {
                    serde_json::from_str(&toon_rust::toon_to_json(raw).unwrap()).unwrap()
                };
                rch_common::testing::normalize_toon_integral_floats(&mut report);
                if action == "recover" {
                    assert_eq!(output.status.code(), Some(1), "{report}");
                    let error = &report["error"];
                    assert_eq!(error["code"], "RCH-E100", "{report}");
                    assert_eq!(error["context"]["program"], "ssh");
                    assert_eq!(error["context"]["reason"], reason);
                    assert_eq!(error["context"]["worker_id"], "worker-a");
                    let advice = error["remediation"].to_string();
                    assert!(advice.contains("command -v ssh") && advice.contains("jobs show"));
                    assert!(!raw.contains("fixture-source") && !raw.contains("worker-key"));
                } else {
                    assert!(output.status.success(), "{report}");
                    assert_eq!(report["data"]["exit_code"], 102);
                    assert_eq!(report["data"]["terminal_acknowledged"], true);
                }
                assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
            }
        }
    }
}

fn jobs_validator(fixture: &Fixture, action: Option<&str>) -> jsonschema::Validator {
    let schema = Command::new(env!("CARGO_BIN_EXE_rch"))
        .env_clear()
        .env("HOME", fixture.root.path())
        .args(["--schema", "jobs"])
        .args(action)
        .output()
        .unwrap();
    assert!(schema.status.success(), "{schema:?}");
    let schema: Value = serde_json::from_slice(&schema.stdout).unwrap();
    jsonschema::validator_for(&schema).unwrap()
}

/// Independent v1 wire fixture for the actual CLI reader. Use the original
/// field order for the binding and pin both checkpoints over the exact bytes.
fn published_report_fixture() -> Fixture {
    let mut fixture = Fixture::new(true);
    publish_report(
        &mut fixture,
        30_154_070_756_951_249,
        "0123456789abcdef0123456789abcdef",
    );
    fixture
}

fn publish_report(fixture: &mut Fixture, build: u64, identity: &str) {
    use std::os::unix::fs::MetadataExt;
    let checkout = fixture.root.path().join("checkout");
    let relative = "reports/test.json";
    let contents = b"private report contents";
    fs::create_dir_all(checkout.join("reports")).unwrap();
    fs::write(checkout.join(relative), contents).unwrap();
    let dir = fixture.lease_path.parent().unwrap();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    let _gate = JobJournalGate::try_acquire(&fixture.lease_path)
        .unwrap()
        .unwrap();
    let worker = WorkerConfig {
        id: WorkerId::new("worker-a"),
        host: "unavailable.invalid".into(),
        user: "fixture".into(),
        identity_file: "/unused/worker-key".into(),
        ..WorkerConfig::default()
    };
    let wrapper = &fixture.lease.identity.local_wrapper_id;
    let triple = "x86_64-unknown-linux-gnu";
    let authority = json!({
        "version":1,"wrapper_id":wrapper,"build_id":build,"worker":worker,"identity":identity,
        "phase_index":0,"name":"result:reports","local":checkout,"remote":"/private/worker",
        "result_dir":"reports","custom_target":false,"output_gate":false,"patterns":[],
        "cargo_outputs":null,"native_outputs":null,"kind":CompilationKind::Job,
        "expected_triple":triple,"pinned_triple":null,"allow_foreign":false,
        "package_archive":false,"result_destination":null,"caller_json_policy":null
    });
    let binding = blake3::hash(&serde_json::to_vec(&authority).unwrap())
        .to_hex()
        .to_string();
    let name = format!(".rch-publication-{identity}.journal");
    let log = dir.join(&name);
    let mut bytes = Vec::new();
    let mut head = [0_u8; 32];
    let mut checkpoint = |sequence: u64, event: Value| {
        let frame = serde_json::to_vec(&json!({"sequence":sequence,"event":event})).unwrap();
        let length = u32::try_from(frame.len()).unwrap().to_be_bytes();
        let mut hash = blake3::Hasher::new();
        hash.update(b"rch-publication-journal-v1\0");
        hash.update(&head).update(&length).update(&frame);
        head = *hash.finalize().as_bytes();
        bytes.extend_from_slice(&length);
        bytes.extend_from_slice(&frame);
        bytes.extend_from_slice(&head);
        json!({"offset":bytes.len(),"sequence":sequence+1,"head":head,"count":1})
    };
    checkpoint(0, json!({"kind":"header","version":1,"binding":binding}));
    checkpoint(
        1,
        json!({
            "kind":"seed_published","relative":relative,
            "hash":blake3::hash(contents).to_hex().to_string()
        }),
    );
    let initial = checkpoint(2, json!({"kind":"start"}));
    let terminal = checkpoint(3, json!({"kind":"seal"}));
    fs::write(&log, bytes).unwrap();
    fs::set_permissions(&log, fs::Permissions::from_mode(0o600)).unwrap();
    let parent = dir.metadata().unwrap();
    let file = log.metadata().unwrap();
    fixture.lease.recovery = Some(json!({
        "version":2,"wrapper_id":wrapper,"build_id":build,"worker":worker,"identity":identity,
        "completion":"/private/fixture.done","source_roots":[],"pair":null,"retire_root":null,
        "transfer":TransferConfig::default(),"project_root":checkout,"kind":CompilationKind::Job,
        "expected_triple":triple,"pinned_triple":null,"allow_foreign":false,"package_archive":false,
        "cargo_output_capture":null,"phases":[{
            "name":"result:reports","local":checkout,"remote":"/private/worker","patterns":[],
            "result_dir":"reports","custom_target":false,"output_gate":false,"cargo_outputs":null,
            "native_outputs":null,"complete":true,"missing_result":null,
            "publication_journal":{
                "version":1,"name":name,"directory_device":parent.dev(),"directory_inode":parent.ino(),
                "device":file.dev(),"inode":file.ino(),"owner":file.uid(),"binding":binding,
                "initial":initial,"terminal":terminal
            }
        }],
        "exit_code":17,"returned":17,"prepared":true,"execution_started":true,
        "preparation_cancelled":false,"sources_released":true,"tree_retired":true,
        "pair_released":true,"retired":true
    }));
    fixture.lease.identity.remote_build_id = Some(build);
    fixture.lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
    fixture.lease.daemon_socket_path = Some(fixture.socket.clone());
    fixture.lease.command_fingerprint = format!("blake3:{}", blake3::hash(b"payload"));
    fixture.lease.exit_code = Some(17);
    fixture.lease.acknowledge_terminal(2);
    write_lease(&fixture.lease_path, &fixture.lease);
}

#[test]
fn result_digest_lookup_reads_legacy_and_explicit_upload_reserves_only() {
    let fixture = published_report_fixture();
    let wrapper = &fixture.lease.identity.local_wrapper_id;
    for (field, accepted) in [
        (None, true),
        (Some(("upload_min_free_bytes", json!(0))), true),
        (Some(("upload_min_free_bytes", json!(4096))), true),
        (Some(("upload_min_free_bytes", Value::Null)), false),
        (Some(("upload_min_free_bytes", json!("0"))), false),
        (Some(("unknown_upload_setting", json!(0))), false),
    ] {
        let mut lease = fixture.lease.clone();
        let transfer = lease.recovery.as_mut().unwrap()["transfer"]
            .as_object_mut()
            .unwrap();
        transfer.remove("upload_min_free_bytes");
        if let Some((key, value)) = field {
            transfer.insert(key.to_owned(), value);
        }
        write_lease(&fixture.lease_path, &lease);
        let before = fs::read(&fixture.lease_path).unwrap();
        for digest in [false, true] {
            let mut cmd = fixture.jobs_command_with_format("--json");
            cmd.args(["show", wrapper]);
            if digest {
                cmd.args([
                    "--result-digest=reports/test.json",
                    "--expect-build-id=30154070756951249",
                    "--expect-worker=worker-a",
                ]);
            } else {
                cmd.arg("--verify-result=reports/test.json");
            }
            let output = cmd.output().unwrap();
            let doc: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(output.status.code(), Some(i32::from(!accepted)), "{doc}");
            assert_eq!(doc["success"], accepted);
            let data = &doc["data"];
            if accepted {
                let file = if digest {
                    &data["result_digests"]["files"][0]
                } else {
                    data
                };
                assert_eq!(file["historical"], "published");
                assert_eq!(
                    file["blake3"],
                    blake3::hash(b"private report contents")
                        .to_hex()
                        .to_string()
                );
            } else {
                assert_eq!(data["reason"], "invalid_history", "{doc}");
                assert!(data.get("result_digests").is_none());
                assert!(data["blake3"].is_null());
            }
            assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
        }
    }
}

#[test]
fn result_digest_lookup_preserves_decimal_admission_and_never_uses_current_bytes() {
    let fixture = published_report_fixture();
    let validator = jobs_validator(&fixture, Some("show"));
    let daemon = observing_peer(&fixture.socket, json!({"status":"not_found"}));
    let wrapper = &fixture.lease.identity.local_wrapper_id;
    let expected_hash = blake3::hash(b"private report contents")
        .to_hex()
        .to_string();
    let fingerprint = format!("blake3:{}", blake3::hash(b"payload"));
    let known = [
        "--expect-build-id=30154070756951249",
        "--expect-worker=worker-a",
    ];
    let command = |format: &str| {
        let mut cmd = fixture.jobs_command_with_format(format);
        cmd.args([
            "show",
            wrapper,
            "--result-digest=reports/test.json",
            "--result-digest=reports/no",
        ]);
        cmd
    };
    let check = |format: &str, expected: &[&str], reason: &str| {
        let output = command(format).args(expected).output().unwrap();
        let text = std::str::from_utf8(&output.stdout).unwrap();
        let mut doc: Value = if format == "--format=toon" {
            serde_json::from_str(&toon_rust::toon_to_json(text).unwrap()).unwrap()
        } else {
            serde_json::from_str(text).unwrap()
        };
        rch_common::testing::normalize_toon_integral_floats(&mut doc);
        let matched = reason == "matched";
        assert_eq!(output.status.code(), Some(i32::from(!matched)), "{doc}");
        assert_eq!(doc["success"], matched, "{doc}");
        assert_eq!(doc["data"]["reason"], reason, "{doc}");
        assert!(!text.contains("private") && !text.contains("checkout"));
        assert!(!text.contains(".journal") && !text.contains("current_blake3"));
        validator.validate(&doc).unwrap();
        let mut mixed = doc.clone();
        mixed["data"]["current_blake3"] = Value::Null;
        assert!(!validator.is_valid(&mixed));
        if matched {
            let files = &doc["data"]["result_digests"]["files"];
            assert_eq!(files.as_array().unwrap().len(), 2);
            assert_eq!(files[0]["historical"], "absent");
            assert_eq!(files[1]["relative_path"], "reports/test.json");
            assert_eq!(files[1]["blake3"], expected_hash);
            assert_eq!(
                doc["data"]["result_digests"]["remote_build_id"],
                "30154070756951249"
            );
            let mut wrong = doc.clone();
            wrong["data"]["observed_admission"]["terminal_acknowledged"] = json!(false);
            assert!(!validator.is_valid(&wrong));
        } else {
            assert_eq!(doc["error"]["code"], "RCH-E335");
            assert_eq!(doc["error"]["context"]["reason"], reason);
            assert!(doc["data"].get("result_digests").is_none());
            assert!(!text.contains(&expected_hash) && !text.contains("reports/test.json"));
        }
        doc["data"].clone()
    };
    let before = fs::read(&fixture.lease_path).unwrap();
    let original = check("--json", &known, "matched");
    let output = fixture.root.path().join("checkout/reports/test.json");
    fs::write(&output, b"edited").unwrap();
    // A legacy numeric TOON value can reach consumers as either the
    // represented integer or the shortest round-tripping decimal. Both
    // describe the same float and neither identifies this admission.
    let legacy: Value = serde_json::from_str(
        &toon_rust::toon_to_json("remote_build_id: 30154070756951249\n").unwrap(),
    )
    .unwrap();
    let number = legacy["remote_build_id"].as_f64().unwrap();
    let rounded = format!("{number:.0}");
    let shortest = number.to_string();
    assert_eq!(rounded, "30154070756951248");
    assert_eq!(shortest, "30154070756951250");
    for format in ["--json", "--format=toon"] {
        let full = fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap();
        let broken = command(format).args(known).stdout(full).output().unwrap();
        assert_eq!(broken.status.code(), Some(1), "{broken:?}");
        let saved = [
            known[0],
            known[1],
            "--expect-command-fingerprint",
            &fingerprint,
        ];
        assert_eq!(check(format, &saved, "matched"), original);
        for incomplete in [&known[..0], &known[..1], &known[1..]] {
            let seen = check(format, incomplete, "identity_required");
            assert_eq!(seen["observed_admission"], original["observed_admission"]);
        }
        let wrong_fp = format!("blake3:{}", "0".repeat(64));
        for mismatch in [
            &["--expect-build-id", &rounded, known[1]][..],
            &["--expect-build-id", &shortest, known[1]],
            &["--expect-build-id=030154070756951249", known[1]],
            &[known[0], "--expect-worker=worker-b"],
            &[
                known[0],
                known[1],
                "--expect-command-fingerprint",
                &wrong_fp,
            ],
        ] {
            check(format, mismatch, "identity_mismatch");
        }
    }
    assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
    assert_eq!(fs::read(output).unwrap(), b"edited");
    let gate = JobJournalGate::try_acquire(&fixture.lease_path)
        .unwrap()
        .unwrap();
    check("--json", &known, "history_busy");
    drop(gate);
    let mut pending = fixture.lease.clone();
    pending.terminal_acknowledged = false;
    write_lease(&fixture.lease_path, &pending);
    check("--json", &known, "unacknowledged");
    let mut wrong_owner = fixture.lease.clone();
    wrong_owner.identity.local_wrapper_id = JobIdentity::new_local().local_wrapper_id;
    write_lease(&fixture.lease_path, &wrong_owner);
    check("--json", &known, "invalid_history");
    let mut unbound = fixture.lease.clone();
    unbound.strict_remote = false;
    write_lease(&fixture.lease_path, &unbound);
    check("--json", &known, "unbound_history");
    let mut unsupported = fixture.lease.clone();
    unsupported.schema_version += 1;
    write_lease(&fixture.lease_path, &unsupported);
    check("--json", &known, "invalid_history");
    let mut corrupt = fixture.lease.clone();
    corrupt.recovery.as_mut().unwrap()["phases"][0]["remote"] = json!("/mismatch");
    write_lease(&fixture.lease_path, &corrupt);
    check("--json", &known, "invalid_history");
    write_lease(&fixture.lease_path, &fixture.lease);
    let journal = &fixture.lease.recovery.as_ref().unwrap()["phases"][0]["publication_journal"];
    let sidecar = fixture
        .lease_path
        .parent()
        .unwrap()
        .join(journal["name"].as_str().unwrap());
    let held = sidecar.with_extension("held");
    fs::rename(&sidecar, &held).unwrap();
    check("--json", &known, "history_missing");
    assert!(!sidecar.exists());
    fs::rename(held, &sidecar).unwrap();
    check("--json", &known, "matched");
    // A valid sealed prefix cannot authenticate an extra, incomplete frame.
    fs::OpenOptions::new()
        .append(true)
        .open(&sidecar)
        .unwrap()
        .write_all(&[0, 0])
        .unwrap();
    let damaged = fs::read(&sidecar).unwrap();
    check("--json", &known, "invalid_history");
    assert_eq!(fs::read(&sidecar).unwrap(), damaged);
    let lock = fixture.lease_path.with_extension("recovery.lock");
    fs::rename(&lock, lock.with_extension("retained")).unwrap();
    check("--json", &known, "history_missing");
    assert!(!lock.exists());
    assert!(daemon().is_empty());
}

#[test]
fn result_digest_lookup_cannot_discover_a_job_from_a_path_or_a_similar_command() {
    let mut fixture = published_report_fixture();
    let original = fixture.lease.clone();
    let old = &original.identity.local_wrapper_id;
    fixture.lease.identity = JobIdentity::new_local();
    fixture.lease_path = fixture
        .lease_path
        .with_file_name(format!("{}.json", fixture.lease.identity.local_wrapper_id));
    publish_report(
        &mut fixture,
        30_154_070_756_951_250,
        "fedcba9876543210fedcba9876543210",
    );
    let newer = &fixture.lease.identity.local_wrapper_id;
    assert_eq!(
        original.command_fingerprint,
        fixture.lease.command_fingerprint
    );
    assert_ne!(old, newer);
    let daemon = observing_peer(&fixture.socket, json!({"status":"not_found"}));
    // A disconnected consumer has only the path. Do not feed either
    // oracle ID to this invocation, even though both are known to the test.
    let selector = "--result-digest=reports/test.json";
    let lost = fixture
        .jobs_command()
        .args(["show", selector])
        .output()
        .unwrap();
    assert!(!lost.status.success());
    let text = output_text(&lost);
    assert!(!text.contains(old) && !text.contains(newer));
    assert!(text.contains("WRAPPER") || text.contains("wrapper"));
    let only_wrapper = fixture
        .jobs_command()
        .args(["show", old, selector])
        .output()
        .unwrap();
    let doc: Value = serde_json::from_slice(&only_wrapper.stdout).unwrap();
    assert_eq!(doc["data"]["reason"], "identity_required");
    assert_eq!(doc["data"]["observed_admission"]["local_wrapper_id"], *old);
    assert!(!output_text(&only_wrapper).contains(newer));
    assert!(doc["data"].get("result_digests").is_none());
    for args in [
        &[selector, "--verify-result=reports/test.json"][..],
        &["--expect-worker=worker-a"],
        &["--expect-build-id=30154070756951249"],
        &["--expect-command-fingerprint=unknown"],
    ] {
        let output = fixture.command("show", None).args(args).output().unwrap();
        assert!(!output.status.success(), "{args:?}");
        assert!(!output_text(&output).contains("result_digests"));
    }
    let missing = JobIdentity::new_local().local_wrapper_id;
    let unknown = fixture
        .jobs_command()
        .args(["show", &missing, selector])
        .output()
        .unwrap();
    let doc: Value = serde_json::from_slice(&unknown.stdout).unwrap();
    assert_eq!(doc["data"]["reason"], "history_missing");
    assert!(doc["data"]["observed_admission"].is_null());
    assert!(!output_text(&unknown).contains(old));
    assert!(!output_text(&unknown).contains(newer));
    assert!(daemon().is_empty());
}

#[test]
fn verify_result_only_succeeds_for_the_exact_published_file_across_formats() {
    use std::os::unix::fs::symlink;
    let fixture = published_report_fixture();
    let wrapper = &fixture.lease.identity.local_wrapper_id;
    let validator = jobs_validator(&fixture, Some("show"));
    let help = Command::new(env!("CARGO_BIN_EXE_rch"))
        .env_clear()
        .env("HOME", fixture.root.path())
        .args(["--help-json", "jobs/show"])
        .output()
        .unwrap();
    assert!(
        output_json(&help)["arguments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|arg| arg["long"] == "verify-result" && arg["required"] == false)
    );
    let daemon = observing_peer(&fixture.socket, json!({"status":"not_found"}));
    let reports = fixture.root.path().join("checkout/reports");
    let file = reports.join("test.json");
    let relative = "reports/test.json";
    let check = |path: &str, reason: &str| {
        let mut first = None;
        for format in ["", "--json", "--format=toon"] {
            let output = Command::new(env!("CARGO_BIN_EXE_rch"))
                .env_clear()
                .env("HOME", fixture.root.path().join("home"))
                .env("XDG_CONFIG_HOME", fixture.root.path().join("config"))
                .env("RCH_STATE_HOME", fixture.root.path().join("state"))
                .env("RCH_SOCKET_PATH", &fixture.socket)
                .env("RCH_NO_UPDATE_CHECK", "1")
                .current_dir(fixture.root.path())
                .args((!format.is_empty()).then_some(format))
                .args(["jobs", "show", wrapper, "--verify-result", path])
                .output()
                .unwrap();
            let success = reason == "match";
            assert_eq!(
                output.status.code(),
                Some(i32::from(!success)),
                "{output:?}"
            );
            let text = std::str::from_utf8(&output.stdout).unwrap();
            assert!(!text.contains("private") && !text.contains("journal-v1"));
            assert!(!String::from_utf8_lossy(&output.stderr).contains("current_blake3"));
            let mut envelope: Value = if format == "--format=toon" {
                serde_json::from_str(&toon_rust::toon_to_json(text).unwrap()).unwrap()
            } else {
                serde_json::from_str(text).unwrap()
            };
            rch_common::testing::normalize_toon_integral_floats(&mut envelope);
            assert_eq!(envelope["success"], success);
            assert_eq!(envelope["data"]["reason"], reason, "{envelope}");
            if success {
                assert_eq!(envelope["data"]["remote_build_id"], "30154070756951249");
                assert_eq!(envelope["data"]["payload_exit_code"], 17);
                assert_eq!(envelope["data"]["current"], "unchanged");
            } else {
                assert_eq!(envelope["error"]["code"], "RCH-E335");
                assert_eq!(envelope["error"]["context"]["reason"], reason);
            }
            validator.validate(&envelope).unwrap();
            // Start with the actual CLI document. Changing only one field
            // must not turn an omitted path into evidence of publication.
            let reject = |key: &str, value: Value| {
                let mut invalid = envelope.clone();
                invalid["data"][key] = value;
                assert!(!validator.is_valid(&invalid), "{invalid}");
            };
            for key in ["blake3", "current_blake3"] {
                let wrong = if envelope["data"][key].is_null() {
                    json!("a".repeat(64))
                } else {
                    Value::Null
                };
                reject(key, wrong);
            }
            reject("observed_admission", Value::Null);
            if success || reason == "not_published" {
                let key = if success {
                    "historical"
                } else {
                    "remote_build_id"
                };
                let mut invalid = envelope.clone();
                invalid["data"].as_object_mut().unwrap().remove(key);
                assert!(!validator.is_valid(&invalid));
            }
            if success {
                reject("current", json!("changed"));
            } else if reason == "not_published" {
                reject("historical", json!("published"));
                reject("reason", json!("history_busy"));
            } else if reason == "file_missing" {
                reject("current", json!("unverifiable"));
                reject("reason", json!("digest_mismatch"));
            }
            assert_eq!(
                first.get_or_insert_with(|| envelope["data"].clone()),
                &envelope["data"]
            );
        }
    };
    check(relative, "match");
    let full = fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let failed = fixture
        .command("show", None)
        .args(["--verify-result", relative])
        .stdout(full)
        .output()
        .unwrap();
    assert!(!failed.status.success());
    for path in [
        "/reports/test.json",
        "reports/../test.json",
        "reports//test.json",
    ] {
        check(path, "invalid_request");
    }
    check("reports2/test.json", "undeclared_path");
    fs::write(reports.join("old"), b"private report contents").unwrap();
    check("reports/old", "not_published");
    fs::rename(&file, reports.join("original")).unwrap();
    check(relative, "file_missing");
    fs::write(&file, b"stale").unwrap();
    check(relative, "digest_mismatch");
    fs::rename(&file, reports.join("stale")).unwrap();
    symlink("original", &file).unwrap();
    check(relative, "unsafe_or_unstable");
    fs::rename(&file, reports.join("link")).unwrap();
    rustix::fs::mkfifoat(rustix::fs::CWD, &file, rustix::fs::Mode::RUSR).unwrap();
    check(relative, "unsafe_or_unstable");
    let gate = JobJournalGate::try_acquire(&fixture.lease_path)
        .unwrap()
        .unwrap();
    check(relative, "history_busy");
    let ordinary = fixture.command("show", None).output().unwrap();
    assert_eq!(output_json(&ordinary)["exit_code"], 17);
    drop(gate);
    let mut pending = fixture.lease.clone();
    pending.terminal_acknowledged = false;
    write_lease(&fixture.lease_path, &pending);
    check(relative, "unacknowledged");
    let mut legacy = fixture.lease.clone();
    legacy.schema_version = 1;
    legacy.daemon_socket_path = None;
    write_lease(&fixture.lease_path, &legacy);
    check(relative, "unbound_history");
    let mut corrupt = fixture.lease.clone();
    corrupt.recovery.as_mut().unwrap()["phases"][0]["remote"] = json!("/mismatch");
    write_lease(&fixture.lease_path, &corrupt);
    check(relative, "invalid_history");
    let ordinary = fixture.command("show", None).output().unwrap();
    assert_eq!(output_json(&ordinary)["exit_code"], 17);
    assert!(daemon().is_empty());
}

#[test]
fn missing_job_history_is_an_observation_on_the_original_dispatcher_only() {
    let fixture = Fixture::new(true);
    let before = fs::read(&fixture.lease_path).unwrap();
    let daemon = observing_peer(&fixture.socket, json!({"status":"not_found"}));
    let absent = JobIdentity::new_local().local_wrapper_id;
    let validator = jobs_validator(&fixture, Some("show"));
    for action in ["show", "attach", "recover", "cancel", "forget"] {
        let output = fixture
            .jobs_command()
            .args([action, &absent])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{action}: {output:?}");
        let mut report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["command"], format!("jobs {action}"));
        assert_eq!(report["success"], false);
        assert!(report.get("data").is_none());
        assert_eq!(report["error"]["code"], "RCH-E332", "{report}");
        assert_eq!(report["error"]["context"]["reason"], "journal_not_found");
        assert!(
            !report
                .to_string()
                .contains(fixture.root.path().to_str().unwrap())
        );
        assert!(!report.to_string().contains("expired"));
        if action == "show" {
            validator.validate(&report).unwrap();
            report["error"]["context"]["reason"] = json!("identity_mismatch");
            assert!(!validator.is_valid(&report));
        }
    }

    // The same lookup in an empty state home must not initialize a directory.
    let state = fixture.root.path().join("private-other-dispatcher");
    fs::create_dir(&state).unwrap();
    for format in ["--format=toon", "--quiet"] {
        let output = Command::new(env!("CARGO_BIN_EXE_rch"))
            .env_clear()
            .env("HOME", fixture.root.path())
            .env("NO_COLOR", "1")
            .env("RCH_STATE_HOME", &state)
            .env("RCH_SOCKET_PATH", &fixture.socket)
            .env("RCH_NO_UPDATE_CHECK", "1")
            .args([format, "jobs", "show", &absent])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let text = output_text(&output);
        assert!(
            text.contains("RCH-E332") && text.contains("RCH_STATE_HOME"),
            "{text}"
        );
        assert!(!text.contains("private-other-dispatcher"));
        if format == "--quiet" {
            assert!(output.stdout.is_empty());
        } else {
            let toon = std::str::from_utf8(&output.stdout).unwrap();
            let json = toon_rust::toon_to_json(toon).unwrap();
            let report: Value = serde_json::from_str(&json).unwrap();
            assert_eq!(report["error"]["context"]["reason"], "directory_not_found");
            validator.validate(&report).unwrap();
        }
    }
    assert!(!state.join("job-leases").exists());
    // Even an alias to the correct ledger is unsafe as the final directory.
    // Use a real record behind it so following the link would produce success.
    std::os::unix::fs::symlink(
        fixture.lease_path.parent().unwrap(),
        state.join("job-leases"),
    )
    .unwrap();
    let output = fixture
        .command("show", None)
        .env("RCH_STATE_HOME", &state)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["error"]["code"], "RCH-E333");
    assert_eq!(report["error"]["context"]["reason"], "unsafe_directory");
    validator.validate(&report).unwrap();
    assert!(daemon().is_empty());
    assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
}

#[test]
fn job_lookup_rejects_noncanonical_names_and_distinguishes_unsafe_or_invalid_records() {
    let fixture = Fixture::new(true);
    let check = |selector: &str, code: &str, reason: &str| {
        let output = fixture
            .jobs_command()
            .args(["show", selector])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["error"]["code"], code, "{report}");
        assert_eq!(report["error"]["context"]["reason"], reason, "{report}");
        assert!(!report.to_string().contains("private-record"));
    };
    for selector in [
        "../private-record",
        "rchw-12345678123412341234123456789abc",
        "rchw-12345678-1234-1234-1234-123456789ABC",
        "rchw-{12345678-1234-1234-1234-123456789abc}",
    ] {
        check(selector, "RCH-E004", "invalid_wrapper");
    }
    let alternate = || {
        let id = JobIdentity::new_local().local_wrapper_id;
        let path = fixture.lease_path.with_file_name(format!("{id}.json"));
        (id, path)
    };
    let (id, path) = alternate();
    fs::write(&path, br#"{"private-record":"truncated"#).unwrap();
    check(&id, "RCH-E334", "malformed_journal");
    let (id, path) = alternate();
    let mut future = fixture.lease.clone();
    future.identity.local_wrapper_id = id.clone();
    future.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION + 1;
    write_lease(&path, &future);
    check(&id, "RCH-E334", "unsupported_journal");
    let (id, path) = alternate();
    write_lease(&path, &fixture.lease);
    check(&id, "RCH-E334", "identity_mismatch");
    let (id, path) = alternate();
    fs::create_dir(&path).unwrap();
    check(&id, "RCH-E333", "non_regular");
    let (id, path) = alternate();
    std::os::unix::fs::symlink(&fixture.lease_path, &path).unwrap();
    check(&id, "RCH-E333", "unsafe_journal");
    let (id, path) = alternate();
    fs::write(&path, b"private-record").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    // A privileged reader can bypass mode bits. Check the actual denial
    // separately from the unconditional errno mapping test.
    if let Err(error) = fs::File::open(&path) {
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        check(&id, "RCH-E333", "journal_access_denied");
    }
    let valid = output_json(&fixture.spawn("show", None).finish());
    assert_eq!(
        valid["local_wrapper_id"],
        fixture.lease.identity.local_wrapper_id
    );
}

#[test]
fn jobs_show_rejects_missing_mismatched_and_oversized_journals() {
    let fixture = Fixture::new(true);
    let other = JobIdentity::new_local();
    for selector in ["42", "../other", &other.local_wrapper_id] {
        let output = fixture
            .jobs_command()
            .args(["show", selector])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{selector}");
    }
    let mut wrong = fixture.lease.clone();
    wrong.identity.local_wrapper_id = other.local_wrapper_id;
    write_lease(&fixture.lease_path, &wrong);
    let output = fixture.spawn("show", None).finish();
    assert!(!output.status.success());
    assert!(output_text(&output).contains("identity or schema mismatch"));

    let size = rch_common::job_identity::MAX_JOB_LEASE_JOURNAL_BYTES + 1;
    fs::OpenOptions::new()
        .write(true)
        .open(&fixture.lease_path)
        .unwrap()
        .set_len(size)
        .unwrap();
    let output = fixture.spawn("show", None).finish();
    assert!(!output.status.success());
    assert!(output_text(&output).contains("exceeding"), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["error"]["code"], "RCH-E334");
    assert_eq!(report["error"]["context"]["reason"], "oversized_journal");
    let listing = fixture.jobs_command().output().unwrap();
    assert!(!listing.status.success());
    let document: Value = serde_json::from_slice(&listing.stdout).unwrap();
    let data = document.get("data").unwrap_or(&document);
    assert_eq!(data["complete"], false);
    assert!(
        data["journal_errors"][0]["error"]
            .as_str()
            .unwrap()
            .contains("exceeding")
    );
    assert_eq!(fs::metadata(&fixture.lease_path).unwrap().len(), size);
}

#[test]
fn jobs_json_reports_the_recorded_daemon_without_contacting_it() {
    let mut fixture = Fixture::new(true);
    let owner_socket = fixture.root.path().join("owner.sock");
    fixture.lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
    fixture.lease.daemon_socket_path = Some(owner_socket.clone());
    write_lease(&fixture.lease_path, &fixture.lease);
    let before = fs::read(&fixture.lease_path).unwrap();
    let owner = observing_peer(&owner_socket, json!({"status": "not_found"}));
    let foreign = observing_peer(&fixture.socket, json!({"status": "not_found"}));

    let output = OwnedChild(Some(fixture.jobs_command().spawn().unwrap())).finish();
    assert!(owner().is_empty());
    assert!(foreign().is_empty());
    let result = output_json(&output);
    assert_eq!(result["jobs"].as_array().unwrap().len(), 1);
    assert_eq!(
        result["jobs"][0]["lease"]["daemon_socket_path"],
        json!(owner_socket)
    );
    assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
}

#[test]
fn jobs_pending_requires_both_terminal_state_and_acknowledgement_to_hide_a_lease() {
    let mut fixture = Fixture::new(false);
    let daemon = observing_peer(&fixture.socket, json!({"status": "not_found"}));
    fixture.lease.recovery = Some(json!({"private": "retained-stage-path"}));
    write_lease(&fixture.lease_path, &fixture.lease);
    // `jobs show` adds the delivery decision and rchd's recorded exit with
    // what it means for a 120 (bd-f2wt5); pending rows carry only the
    // recorded observation and point back to show for it (47b90e96).
    let observation = |mut row: Value| {
        for key in ["job_result", "daemon_exit_code", "cancelled"] {
            let shown = row.as_object_mut().unwrap().remove(key);
            assert!(shown.is_some(), "jobs show lacks {key}: {row}");
        }
        row
    };
    let mut expected = vec![observation(output_json(
        &fixture.spawn("show", None).finish(),
    ))];
    let mut originals = vec![(
        fixture.lease_path.clone(),
        fs::read(&fixture.lease_path).unwrap(),
    )];
    for (state, acknowledged, visible) in [
        (JobLifecycleState::Running, false, true),
        (JobLifecycleState::Running, true, true),
        (JobLifecycleState::Finished, false, true),
        (JobLifecycleState::Abandoned, false, true),
        (JobLifecycleState::Finished, true, false),
        (JobLifecycleState::FailedBeforeAdmission, true, false),
        (JobLifecycleState::Abandoned, true, false),
    ] {
        let mut lease = fixture.lease.clone();
        lease.identity = JobIdentity::new_local();
        if state != JobLifecycleState::FailedBeforeAdmission {
            lease.admit(u64::MAX, "worker-a".into(), 5);
        }
        lease.state = state;
        lease.terminal_acknowledged = acknowledged;
        lease.exit_code = state.is_terminal().then_some(101);
        let id = &lease.identity.local_wrapper_id;
        let path = fixture.lease_path.with_file_name(format!("{id}.json"));
        write_lease(&path, &lease);
        originals.push((path.clone(), fs::read(&path).unwrap()));
        if visible {
            let shown = fixture.jobs_command().args(["show", id]).output().unwrap();
            let row = output_json(&shown);
            assert_eq!(row["remote_build_id"], u64::MAX.to_string());
            expected.push(observation(row));
        }
    }

    let output = fixture.jobs_command().arg("pending").output().unwrap();
    assert!(daemon().is_empty());
    let report = output_json(&output);
    let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["command"], "jobs pending");
    assert_eq!(report["complete"], true);
    assert_eq!(report["journal_errors"], json!([]));
    assert_eq!(report["acknowledged_terminal_count"], 3);
    assert_eq!(report["retained_evidence_count"], 0);
    assert!(!output_text(&output).contains("retained-stage-path"));
    let rows = report["jobs"].as_array().unwrap();
    assert_eq!(rows.len(), expected.len());
    assert!(
        rows.iter().all(|row| row.get("job_result").is_none()),
        "{report}"
    );
    for row in expected {
        assert!(rows.contains(&row), "missing {row} in {report}");
    }
    for (path, bytes) in originals {
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
}

#[test]
fn history_reports_agree_with_exit_status_in_both_machine_formats() {
    let fixture = Fixture::new(false);
    let empty = fixture.root.path().join("no-state");
    let partial = fixture.root.path().join("partial");
    let journals = partial.join("job-leases");
    fs::create_dir_all(&journals).unwrap();
    let malformed = journals.join("rchw-broken.json");
    fs::write(&malformed, b"{").unwrap();
    let invalid = fixture.root.path().join("invalid");
    fs::create_dir(&invalid).unwrap();
    fs::write(invalid.join("job-leases"), b"not a directory").unwrap();

    for action in [None, Some("pending"), Some("prune")] {
        let validator = jobs_validator(&fixture, action);
        // Failure to open the directory supplies no census, even partial.
        let failed = fixture
            .jobs_command()
            .args(action)
            .env("RCH_STATE_HOME", &invalid)
            .output()
            .unwrap();
        assert_eq!(failed.status.code(), Some(1));
        let envelope: Value = serde_json::from_slice(&failed.stdout).unwrap();
        validator.validate(&envelope).unwrap();
        assert_eq!(envelope["success"], false);
        assert_eq!(envelope["error"]["code"], "RCH-E333");
        assert_eq!(envelope["error"]["context"]["reason"], "unsafe_directory");
        assert!(envelope.get("data").is_none());

        let errors = if action == Some("prune") {
            "/data/report/errors"
        } else {
            "/data/journal_errors"
        };
        for format in ["--json", "--format=toon"] {
            for (root, complete) in [(&empty, true), (&partial, false)] {
                let output = fixture
                    .jobs_command_with_format(format)
                    .args(action)
                    .env("RCH_STATE_HOME", root)
                    .output()
                    .unwrap();
                assert_eq!(
                    output.status.code(),
                    Some(i32::from(!complete)),
                    "{output:?}"
                );
                let text = std::str::from_utf8(&output.stdout).unwrap();
                let mut envelope: Value = if format == "--format=toon" {
                    serde_json::from_str(&toon_rust::toon_to_json(text).unwrap()).unwrap()
                } else {
                    serde_json::from_str(text).unwrap()
                };
                rch_common::testing::normalize_toon_integral_floats(&mut envelope);
                validator.validate(&envelope).unwrap();
                assert_eq!(envelope["success"], complete);
                assert_eq!(envelope["data"]["complete"], complete);
                let entries = envelope.pointer(errors).unwrap().as_array().unwrap();
                if complete {
                    assert!(entries.is_empty());
                    assert!(envelope["error"].is_null());
                } else {
                    assert_eq!(entries.len(), 1);
                    assert_eq!(entries[0]["path"], json!(malformed));
                    assert_eq!(envelope["error"]["code"], "RCH-E336");
                    assert_eq!(envelope["error"]["context"]["error_count"], "1");
                    assert!(String::from_utf8_lossy(&output.stderr).contains("RCH-E336"));
                    // The former success envelope must fail validation.
                    envelope["success"] = json!(true);
                    envelope.as_object_mut().unwrap().remove("error");
                    assert!(!validator.is_valid(&envelope));
                }
            }
        }
    }
    assert!(!empty.exists());
    assert_eq!(fs::read(malformed).unwrap(), b"{");
    assert_eq!(fs::read_dir(journals).unwrap().count(), 1);
}

#[test]
fn jobs_pending_and_numeric_forget_preserve_incomplete_census_evidence() {
    for case in ["schema", "identity", "retained", "corrupt"] {
        let fixture = Fixture::new(true);
        let daemon = observing_peer(&fixture.socket, json!({"status": "forgotten"}));
        let mut other = fixture.lease.clone();
        other.identity = JobIdentity::new_local();
        let other_id = &other.identity.local_wrapper_id;
        let name = if case == "retained" {
            format!("{other_id}.recovery-{}.before", "0".repeat(64))
        } else {
            format!("{other_id}.json")
        };
        let path = fixture.lease_path.with_file_name(name);
        match case {
            "schema" => other.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION + 1,
            "identity" => other.identity = JobIdentity::new_local(),
            _ => {}
        }
        if case == "corrupt" {
            fs::write(&path, b"{").unwrap();
        } else {
            write_lease(&path, &other);
        }
        let original = fs::read(&fixture.lease_path).unwrap();
        let evidence = fs::read(&path).unwrap();
        for action in [None, Some("pending")] {
            let output = fixture.jobs_command().args(action).output().unwrap();
            assert_eq!(output.status.code(), Some(1), "{case}");
            let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(envelope["success"], false);
            assert_eq!(envelope["error"]["code"], "RCH-E336");
            let report = &envelope["data"];
            assert_eq!(report["complete"], false);
            assert_eq!(report["journal_errors"].as_array().unwrap().len(), 1);
            assert_eq!(report["journal_errors"][0]["path"], json!(path));
            assert_eq!(report["jobs"].as_array().unwrap().len(), 1);
            if action.is_some() {
                assert_eq!(
                    report["jobs"][0]["local_wrapper_id"],
                    fixture.lease.identity.local_wrapper_id
                );
            }
        }
        // Neither the unique observed owner nor a missing ID permits a
        // daemon request when the census cannot rule out other owners.
        for build in ["42", "43"] {
            let output = fixture
                .jobs_command()
                .args(["forget", build])
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(1), "{case}");
            assert!(output_text(&output).contains("job listing is incomplete"));
        }
        assert!(daemon().is_empty());
        assert_eq!(fs::read(&fixture.lease_path).unwrap(), original);
        assert_eq!(fs::read(path).unwrap(), evidence);
    }
}

#[test]
fn forget_routes_wrapper_and_unique_build_ids_to_the_recorded_daemon() {
    for numeric in [false, true] {
        let mut fixture = Fixture::new(true);
        let owner_socket = fixture.root.path().join("owner.sock");
        let owner = peer(
            &owner_socket,
            vec![
                fixture.active(),
                json!({"status": "forgotten", "build_id": 42}),
            ],
            |_| {},
        );
        let foreign = observing_peer(&fixture.socket, json!({"status": "not_found"}));
        fixture.lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
        fixture.lease.daemon_socket_path = Some(fs::canonicalize(&owner_socket).unwrap());
        write_lease(&fixture.lease_path, &fixture.lease);
        let before = fs::read(&fixture.lease_path).unwrap();
        let selector = if numeric {
            "42"
        } else {
            &fixture.lease.identity.local_wrapper_id
        };
        let output = OwnedChild(Some(
            fixture
                .jobs_command()
                .args(["forget", selector])
                .spawn()
                .unwrap(),
        ))
        .finish();

        assert!(foreign().is_empty());
        assert_eq!(output_json(&output)["status"], "forgotten");
        let requests = owner.join().unwrap();
        assert_eq!(
            requests,
            vec![
                format!(
                    "GET /builds/42?local_wrapper_id={}\n",
                    fixture.lease.identity.local_wrapper_id
                ),
                format!(
                    "POST /builds/42/forget?local_wrapper_id={}\n",
                    fixture.lease.identity.local_wrapper_id
                ),
            ]
        );
        assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
    }
}

#[test]
fn forget_without_a_matching_lease_keeps_the_configured_daemon_behavior() {
    let fixture = Fixture::new(false);
    let daemon = peer(
        &fixture.socket,
        vec![json!({"status": "forgotten", "build_id": 42})],
        |_| {},
    );
    let before = fs::read(&fixture.lease_path).unwrap();
    let output = OwnedChild(Some(
        fixture
            .jobs_command()
            .args(["forget", "42"])
            .spawn()
            .unwrap(),
    ))
    .finish();

    assert_eq!(output_json(&output)["status"], "forgotten");
    assert_eq!(daemon.join().unwrap(), vec!["POST /builds/42/forget\n"]);
    assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
}

#[test]
fn forget_refuses_build_ids_shared_by_different_daemons_before_any_request() {
    let mut fixture = Fixture::new(true);
    let owner_socket = fixture.root.path().join("owner.sock");
    fixture.lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
    fixture.lease.daemon_socket_path = Some(owner_socket.clone());
    write_lease(&fixture.lease_path, &fixture.lease);
    let mut other_lease = fixture.lease.clone();
    other_lease.identity = JobIdentity::new_local();
    other_lease.admit(42, "other-worker".into(), 1);
    other_lease.daemon_socket_path = Some(fixture.socket.clone());
    let other_path = fixture
        .lease_path
        .with_file_name(format!("{}.json", other_lease.identity.local_wrapper_id));
    write_lease(&other_path, &other_lease);
    let before = fs::read(&fixture.lease_path).unwrap();
    let other_before = fs::read(&other_path).unwrap();
    let owner = observing_peer(&owner_socket, json!({"status": "forgotten"}));
    let foreign = observing_peer(&fixture.socket, json!({"status": "forgotten"}));

    let output = OwnedChild(Some(
        fixture
            .jobs_command()
            .args(["forget", "42"])
            .spawn()
            .unwrap(),
    ))
    .finish();
    assert!(owner().is_empty());
    assert!(foreign().is_empty());
    assert!(!output.status.success());
    let text = output_text(&output);
    let error = &serde_json::from_slice::<Value>(&output.stdout).unwrap()["error"];
    assert_eq!(error["code"], "RCH-E004");
    assert!(error["remediation"].to_string().contains("jobs show"));
    assert!(!text.contains("lock files"));
    assert!(text.contains(&fixture.lease.identity.local_wrapper_id));
    assert!(text.contains(&other_lease.identity.local_wrapper_id));
    assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
    assert_eq!(fs::read(&other_path).unwrap(), other_before);
}

#[test]
fn invalid_recorded_daemon_paths_never_fall_back_to_the_callers_socket() {
    for socket in [None, Some(""), Some("relative-owner.sock")] {
        for action in ["recover", "attach", "cancel", "forget"] {
            let mut fixture = Fixture::new(true);
            make_pre_admission_owner_absent(&mut fixture.lease);
            fixture.lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
            fixture.lease.daemon_socket_path = socket.map(PathBuf::from);
            fixture.lease.heartbeat_unix_ms = 1;
            write_lease(&fixture.lease_path, &fixture.lease);
            let before = fs::read(&fixture.lease_path).unwrap();
            let foreign = observing_peer(&fixture.socket, json!({"status": "not_found"}));
            let timeout = (action != "forget").then_some(1);

            let output = fixture.spawn(action, timeout).finish();
            assert!(foreign().is_empty(), "{action}, {socket:?}");
            assert!(!output.status.success(), "{action}, {socket:?}");
            assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
            assert!(!fixture.cancel_receipt().exists());
        }
    }
}

#[test]
fn attach_follows_admission_and_the_original_terminal_acknowledgement() {
    let fixture = Fixture::new(false);
    let path = fixture.lease_path.clone();
    let mut terminal = fixture.lease.clone();
    terminal.admit(42, "worker-a".into(), 1);
    terminal.exit_code = Some(101);
    terminal.acknowledge_terminal(2);
    let daemon = peer(&fixture.socket, vec![fixture.active()], move |_| {
        write_lease(&path, &terminal);
    });
    let child = fixture.spawn("attach", Some(5));
    thread::sleep(Duration::from_millis(150));
    let mut admitted = fixture.lease.clone();
    admitted.admit(42, "worker-a".into(), 1);
    write_lease(&fixture.lease_path, &admitted);
    let result = output_json(&child.finish());
    let requests = daemon.join().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("GET /builds/42?local_wrapper_id="));
    assert_eq!(
        result["identity"]["local_wrapper_id"],
        fixture.lease.identity.local_wrapper_id
    );
    assert_eq!(result["exit_code"], 101);
    assert_eq!(result["terminal_acknowledged"], true);
    assert!(!fixture.cancel_receipt().exists());
}

#[test]
fn cancellation_losing_to_completion_preserves_the_owner_journal() {
    let mut fixture = Fixture::new(true);
    fixture.lease.recovery = Some(json!({"retired": false}));
    write_lease(&fixture.lease_path, &fixture.lease);
    let before = fs::read(&fixture.lease_path).unwrap();
    let daemon = peer(
        &fixture.socket,
        vec![fixture.active(), fixture.completed(101)],
        |_| {},
    );
    let result = output_json(&fixture.spawn("cancel", None).finish());
    let requests = daemon.join().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests[1].starts_with("POST /builds/42/cancel?local_wrapper_id="));
    assert_eq!(result["status"], "completed");
    assert_eq!(result["exit_code"], 101);
    assert_eq!(result["terminal_acknowledged"], false);
    assert_eq!(result["has_recovery_journal"], true);
    assert_eq!(result["wrapper_stop_requested"], false);
    assert!(!fixture.cancel_receipt().exists());
    assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
}

#[test]
fn cancelling_an_already_completed_job_is_a_non_mutating_noop() {
    let fixture = Fixture::new(true);
    let before = fs::read(&fixture.lease_path).unwrap();
    let daemon = peer(&fixture.socket, vec![fixture.completed(0)], |_| {});
    let result = output_json(&fixture.spawn("cancel", None).finish());
    let requests = daemon.join().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("GET /builds/42?local_wrapper_id="));
    assert_eq!(result["status"], "completed");
    assert_eq!(result["wrapper_stop_requested"], false);
    assert_eq!(result["terminal_acknowledged"], false);
    assert!(!fixture.cancel_receipt().exists());
    assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
}

#[test]
fn foreign_cancellation_receipt_never_requests_a_wrapper_stop() {
    let fixture = Fixture::new(true);
    let before = fs::read(&fixture.lease_path).unwrap();
    let daemon = peer(
        &fixture.socket,
        vec![
            fixture.active(),
            json!({"status": "cancelled", "build_id": 43, "worker_id": "worker-a"}),
        ],
        |_| {},
    );
    fixture.count_start(1);
    let output = fixture.spawn("cancel", None).finish();
    daemon.join().unwrap();
    assert_eq!(fixture.counted_as(), None);
    assert!(!output.status.success());
    assert!(output_text(&output).contains("cancellation build/worker mismatch"));
    assert!(!fixture.cancel_receipt().exists());
    assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
}

#[test]
fn a_client_stopped_by_an_unconfirmed_cancellation_counts_as_cancelled() {
    let fixture = Fixture::new(true);
    let client = Command::new("sleep").arg("30").spawn().unwrap();
    fixture.count_start(client.id());
    let client = std::sync::Mutex::new(client);
    let daemon = peer(
        &fixture.socket,
        vec![
            fixture.active(),
            json!({"status": "failed", "build_id": 42, "worker_id": "worker-a"}),
        ],
        move |request| {
            // The daemon stops the client before it tries the remote program.
            if request == 1 {
                let mut client = client.lock().unwrap();
                client.kill().unwrap();
                client.wait().unwrap();
            }
        },
    );
    let output = fixture.spawn("cancel", None).finish();
    daemon.join().unwrap();
    assert!(!output.status.success(), "{}", output_text(&output));
    assert_eq!(fixture.counted_as().as_deref(), Some("cancelled"));
}

#[test]
fn observing_completion_cannot_overwrite_a_live_owners_newer_recovery_journal() {
    let fixture = Fixture::new(true);
    let path = fixture.lease_path.clone();
    let mut collecting = fixture.lease.clone();
    collecting.recovery = Some(json!({"retired": false, "phase": "sync_down"}));
    let daemon = peer(
        &fixture.socket,
        vec![fixture.completed(0), fixture.completed(0)],
        move |index| {
            if index == 0 {
                // Publish a newer journal after attach took its no-recovery
                // snapshot, but before it consumes the completion response.
                write_lease(&path, &collecting);
            } else {
                let retained: DurableJobLease =
                    serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                assert_eq!(retained.recovery, collecting.recovery);
                assert!(!retained.terminal_acknowledged);
                let mut terminal = collecting.clone();
                terminal.exit_code = Some(0);
                terminal.acknowledge_terminal(3);
                write_lease(&path, &terminal);
            }
        },
    );
    let result = output_json(&fixture.spawn("attach", Some(5)).finish());
    let requests = daemon.join().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(
        requests
            .iter()
            .all(|request| request.starts_with("GET /builds/42?"))
    );
    assert_eq!(result["terminal_acknowledged"], true);
    assert!(!fixture.cancel_receipt().exists());
}

#[test]
fn matching_cancellation_requests_only_the_original_wrapper() {
    let fixture = Fixture::new(true);
    let before = fs::read(&fixture.lease_path).unwrap();
    let daemon = peer(
        &fixture.socket,
        vec![
            fixture.active(),
            json!({"status": "cancelled", "build_id": 42, "worker_id": "worker-a"}),
        ],
        |_| {},
    );
    let result = output_json(&fixture.spawn("cancel", None).finish());
    daemon.join().unwrap();
    assert_eq!(result["wrapper_stop_requested"], true);
    let receipt: JobIdentity =
        serde_json::from_slice(&fs::read(fixture.cancel_receipt()).unwrap()).unwrap();
    assert_eq!(receipt, fixture.lease.identity);
    assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
}

#[test]
fn owner_exit_during_status_does_not_erase_a_new_recovery_intent() {
    let mut fixture = Fixture::new(true);
    // Positive absence of this synthetic process, without ever signalling it. Since
    // 3c3df8c6 a pid outside i32 (e.g. u32::MAX) is Unknown, not Absent, which skips
    // the completed-and-absent race this test exists for; i32::MAX is a valid pid
    // that is far above any kernel's pid_max, so it is positively absent.
    fixture.lease.wrapper_pid = i32::MAX as u32;
    write_lease(&fixture.lease_path, &fixture.lease);
    let path = fixture.lease_path.clone();
    let mut latest = fixture.lease.clone();
    latest.recovery = Some(json!({"retired": false, "phase": "sync_down"}));
    let retained = serde_json::to_vec(&latest).unwrap();
    let daemon = peer(
        &fixture.socket,
        vec![fixture.completed(0), fixture.completed(0)],
        move |index| {
            if index == 0 {
                write_lease(&path, &latest);
            }
        },
    );
    let output = fixture.spawn("attach", Some(5)).finish();
    daemon.join().unwrap();
    assert!(!output.status.success());
    assert!(output_text(&output).contains("use jobs recover"));
    assert_eq!(fs::read(&fixture.lease_path).unwrap(), retained);
    assert!(!fixture.cancel_receipt().exists());
}

/// The CLI and journal gate are real; the Unix-socket peer supplies only the
/// daemon protocol. Worker settlement is injected explicitly, so this test
/// does not stand in for worker cleanup or actual daemon admission tests.
#[test]
fn managed_journal_contention_defers_without_acknowledging_or_weakening_recovery() {
    let mut fixture = Fixture::new(true);
    fs::set_permissions(
        fixture.lease_path.parent().unwrap(),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let mut owner = OwnedChild(Some(
        Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    ));
    let pid = owner.0.as_ref().unwrap().id();
    let ProcessObservation::Present(birth) = observe_process(pid) else {
        panic!("owned wrapper must have a native process birth identity");
    };
    fixture.lease.wrapper_pid = pid;
    fixture.lease.process_start_ticks = Some(process_start_ticks(pid));
    fixture.lease.process_birth = Some(birth);
    fixture.lease.phase = "execute".into();

    let project = fixture.root.path().join("project");
    fs::create_dir_all(project.join("build")).unwrap();
    let source = project.join("source.c");
    let artifact = project.join("build/app");
    fs::write(&source, b"original source").unwrap();
    fs::write(&artifact, b"original artifact").unwrap();
    let worker = WorkerConfig {
        id: WorkerId::new("worker-a"),
        host: "unavailable.invalid".into(),
        user: "fixture".into(),
        identity_file: "/unused/worker-key".into(),
        ..WorkerConfig::default()
    };
    let transfer = TransferConfig::default();
    let identity = "0123456789abcdef0123456789abcdef";
    fixture.lease.recovery = Some(json!({
        "version": 2, "wrapper_id": fixture.lease.identity.local_wrapper_id,
        "build_id": 42, "worker": worker, "identity": identity,
        "completion": format!(
            "{}/recovery-42-{identity}.done", transfer.remote_base.trim_end_matches('/'),
        ),
        "source_roots": ["/owned/project"], "source_authority_namespace": "current",
        "pair": null, "retire_root": null, "transfer": transfer,
        "project_root": project, "kind": CompilationKind::Make,
        "expected_triple": "x86_64-unknown-linux-gnu", "pinned_triple": null,
        "allow_foreign": false, "package_archive": false, "phases": [],
        "exit_code": null, "returned": null, "prepared": true,
        "execution_started": true, "preparation_cancelled": false,
        "sources_released": false, "pair_released": true, "tree_retired": true,
        "source_cancellation_settled": false, "retired": false,
        "custody_note": {"original_path": "/original//evidence/", "keep": [9, "exact"]},
    }));
    write_lease(&fixture.lease_path, &fixture.lease);
    fs::set_permissions(&fixture.lease_path, fs::Permissions::from_mode(0o600)).unwrap();
    let before = fs::read(&fixture.lease_path).unwrap();
    owner.0.as_mut().unwrap().kill().unwrap();
    assert_eq!(owner.finish().status.signal(), Some(9));

    let transport_bin = fixture.root.path().join("transport-bin");
    let sentinel = fixture.root.path().join("transport-attempted");
    fs::create_dir(&transport_bin).unwrap();
    for name in ["ssh", "rsync"] {
        let executable = transport_bin.join(name);
        fs::write(
            &executable,
            "#!/bin/sh\nprintf '%s\\n' \"$0\" >> \"$RCH_TEST_TRANSPORT_SENTINEL\"\nexit 97\n",
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    }

    // A free local gate proves nothing about the worker. The enforced local
    // settlement path must still reject its unfinished source obligations.
    // These local refusals run before the peer's bounded request window.
    let unsettled = fixture
        .spawn_local_settlement(&transport_bin, &sentinel)
        .finish();
    assert_eq!(unsettled.status.code(), Some(1));
    assert!(output_text(&unsettled).contains("settled worker obligations"));
    assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);

    // Only actual lock contention is a deferral. An unsafe gate remains a
    // validation failure even for a daemon-managed child.
    let gate_path = fixture.lease_path.with_extension("recovery.lock");
    fs::set_permissions(&gate_path, fs::Permissions::from_mode(0o644)).unwrap();
    let unsafe_gate = fixture
        .spawn_local_settlement(&transport_bin, &sentinel)
        .finish();
    assert_eq!(unsafe_gate.status.code(), Some(1));
    assert!(output_text(&unsafe_gate).contains("unsafe recovery lock file"));
    assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
    fs::set_permissions(&gate_path, fs::Permissions::from_mode(0o600)).unwrap();

    let gate = JobJournalGate::try_acquire(&fixture.lease_path)
        .unwrap()
        .unwrap();
    let mut active = fixture.active();
    active["active"]["slots"] = json!(3);
    let daemon = peer(
        &fixture.socket,
        vec![
            fixture.active(),
            fixture.active(),
            active,
            json!({}),
            fixture.completed(143),
        ],
        |_| {},
    );

    let mut managed = fixture.command("recover", Some(5));
    managed
        .args(["--daemon-managed", "false"])
        .env("PATH", &transport_bin)
        .env("RCH_TEST_TRANSPORT_SENTINEL", &sentinel)
        .process_group(0)
        .stdin(Stdio::piped());
    let deferred = OwnedChild(Some(managed.spawn().unwrap())).finish();
    assert_eq!(
        deferred.status.code(),
        Some(AUTOMATIC_RECOVERY_DEFERRED_EXIT_CODE),
        "{}",
        output_text(&deferred)
    );
    assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
    gate.verify().unwrap();

    let mut manual_command = fixture.command("recover", Some(5));
    manual_command
        .env("PATH", &transport_bin)
        .env("RCH_TEST_TRANSPORT_SENTINEL", &sentinel);
    let manual = OwnedChild(Some(manual_command.spawn().unwrap())).finish();
    assert_eq!(manual.status.code(), Some(1), "{}", output_text(&manual));
    assert!(output_text(&manual).contains("journal is held by another handle"));
    assert_eq!(fs::read(&fixture.lease_path).unwrap(), before);
    gate.verify().unwrap();
    let mut settled = fixture.lease.clone();
    let recipe = settled.recovery.as_mut().unwrap();
    for field in ["sources_released", "source_cancellation_settled", "retired"] {
        recipe[field] = json!(true);
    }
    recipe["exit_code"] = json!(143);
    recipe["returned"] = json!(143);
    write_lease(&fixture.lease_path, &settled);
    fs::set_permissions(&fixture.lease_path, fs::Permissions::from_mode(0o600)).unwrap();
    drop(gate);

    let recovered = output_json(
        &fixture
            .spawn_local_settlement(&transport_bin, &sentinel)
            .finish(),
    );
    assert_eq!(recovered["status"], "recovered");
    assert_eq!(recovered["exit_code"], 143);
    assert_eq!(recovered["terminal_acknowledged"], true);
    let wrapper = &fixture.lease.identity.local_wrapper_id;
    let query = format!("GET /builds/42?local_wrapper_id={wrapper}\n");
    assert_eq!(
        daemon.join().unwrap(),
        vec![
            query.clone(),
            query.clone(),
            query.clone(),
            format!(
                "POST /release-worker?worker=worker-a&slots=3&build_id=42&local_wrapper_id={wrapper}&exit_code=143\n"
            ),
            query,
        ]
    );
    let after: DurableJobLease =
        serde_json::from_slice(&fs::read(&fixture.lease_path).unwrap()).unwrap();
    assert!(after.terminal_acknowledged);
    assert_eq!(after.identity, fixture.lease.identity);
    assert_eq!(after.worker_id, fixture.lease.worker_id);
    assert_eq!(after.exit_code, Some(143));
    assert_eq!(after.wrapper_pid, pid);
    assert_eq!(after.process_start_ticks, fixture.lease.process_start_ticks);
    assert_eq!(after.boot_id, fixture.lease.boot_id);
    assert_eq!(after.process_birth, fixture.lease.process_birth);
    assert_eq!(after.command_fingerprint, fixture.lease.command_fingerprint);
    let mut expected_recipe = settled.recovery.unwrap();
    expected_recipe["daemon_exit_code"] = json!(143);
    assert_eq!(after.recovery, Some(expected_recipe));

    // With the peer gone, an acknowledged retry is local and byte preserving.
    let acknowledged = fs::read(&fixture.lease_path).unwrap();
    let repeated = output_json(
        &fixture
            .spawn_local_settlement(&transport_bin, &sentinel)
            .finish(),
    );
    assert_eq!(repeated, recovered);
    assert_eq!(fs::read(&fixture.lease_path).unwrap(), acknowledged);
    assert!(!sentinel.exists(), "worker transport was invoked");
    assert!(!fixture.cancel_receipt().exists());
    assert_eq!(fs::read(source).unwrap(), b"original source");
    assert_eq!(fs::read(artifact).unwrap(), b"original artifact");
}

/// A project and a daemon for `rch exec --detach` (bd-883fd). As long as
/// `restarting` is set, the daemon admits nothing and a client waits. After
/// that it has no worker, so the client ends with a refusal.
struct DetachFixture {
    fixture: Fixture,
    project: PathBuf,
    restarting: Arc<AtomicBool>,
}

impl DetachFixture {
    fn new(restarting: bool) -> Self {
        let fixture = Fixture::new(false);
        let root = fixture.root.path().canonicalize().unwrap();
        let project = root.join("projects/demo");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(root.join("config/rch")).unwrap();
        fs::write(
            root.join("config/rch/config.toml"),
            format!(
                "[path_topology]\ncanonical_root = {:?}\nalias_root = {:?}\n",
                root.join("projects"),
                root.join("alias")
            ),
        )
        .unwrap();
        let restarting = Arc::new(AtomicBool::new(restarting));
        let closed = Arc::clone(&restarting);
        let listener = UnixListener::bind(&fixture.socket).unwrap();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let _ = BufReader::new(&stream).read_line(&mut String::new());
                let reply = json!({
                    "admission_closed": closed.load(Ordering::SeqCst),
                    "worker": null,
                    "reason": "no_workers_configured",
                });
                let _ = write!(
                    stream,
                    "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{reply}\n"
                );
            }
        });
        Self {
            fixture,
            project,
            restarting,
        }
    }

    fn configure<'a>(&self, command: &'a mut Command) -> &'a mut Command {
        let root = self.fixture.root.path();
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", root.join("home"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("RCH_STATE_HOME", root.join("state"))
            .env("RCH_SOCKET_PATH", &self.fixture.socket)
            .env("RCH_RESTART_ADMISSION_WAIT_SECS", "600")
            .env("RCH_QUEUE_WHEN_BUSY", "0")
            .env("RCH_NO_UPDATE_CHECK", "1")
            .env("RCH_LOG_LEVEL", "error")
            .env("NO_COLOR", "1")
            .current_dir(&self.project)
            .stdin(Stdio::null())
    }

    fn rch(&self, args: &[&str]) -> Output {
        self.configure(Command::new(env!("CARGO_BIN_EXE_rch")).args(args))
            .output()
            .unwrap()
    }
}

#[test]
fn a_detached_build_survives_its_caller_and_answers_everybody_who_attaches() {
    let setup = DetachFixture::new(true);
    let mut caller = Command::new("sh");
    caller.args([
        "-c",
        r#""$@"; echo returned; exec sleep 60"#,
        "sh",
        env!("CARGO_BIN_EXE_rch"),
        "exec",
        "--detach",
        "--job",
        "--",
        "true",
    ]);
    let mut caller = setup
        .configure(&mut caller)
        .process_group(0)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(caller.stdout.take().unwrap()).lines();
    let id = lines.next().unwrap().unwrap();
    assert!(rch_common::job_identity::canonical_wrapper(&id), "{id}");
    assert_eq!(lines.next().unwrap().unwrap(), "returned");
    // What stops an agent's background command kills its whole process group.
    let group = rustix::process::Pid::from_child(&caller);
    rustix::process::kill_process_group(group, rustix::process::Signal::KILL).unwrap();
    caller.wait().unwrap();

    let early = setup.rch(&["jobs", "attach", &id, "--timeout-secs", "1"]);
    assert!(!early.status.success());
    assert!(
        output_text(&early).contains("still pending"),
        "{}",
        output_text(&early)
    );

    setup.restarting.store(false, Ordering::SeqCst);
    let attach = || setup.rch(&["jobs", "attach", &id, "--timeout-secs", "120"]);
    let answers = thread::scope(|scope| {
        let other = scope.spawn(attach);
        [attach(), other.join().unwrap()]
    });
    for answer in &answers {
        assert_eq!(answer.status.code(), Some(103), "{}", output_text(answer));
        assert!(
            output_text(answer).contains("no workers configured"),
            "{}",
            output_text(answer)
        );
    }

    let report = || output_json(&setup.rch(&["--json", "jobs", "attach", &id]));
    assert_eq!(report()["status"], "failed_before_admission");
    // Job history is removed much earlier than the output of a detached build.
    let leases = setup.fixture.root.path().join("state/job-leases");
    fs::rename(
        leases.join(format!("{id}.json")),
        setup.fixture.root.path().join("removed-journal"),
    )
    .unwrap();
    assert_eq!(report()["exit_code"], 103);
    assert_eq!(attach().status.code(), Some(103));
}

#[test]
fn detaching_keeps_the_receipts_of_exec() {
    let setup = DetachFixture::new(false);
    let schema = setup.rch(&["--schema", "exec"]);
    let validator =
        jsonschema::validator_for(&serde_json::from_slice(&schema.stdout).unwrap()).unwrap();

    // Refused before it becomes a job: the answer is the usual one, and
    // nothing runs here.
    let refused = ["--", "touch", "sentinel"];
    let usual = setup.rch(&[&["--json", "exec", "--require-remote"], &refused[..]].concat());
    let detached = setup.rch(&[&["--json", "exec", "--detach"], &refused[..]].concat());
    assert_eq!(usual.status.code(), Some(1), "{}", output_text(&usual));
    assert_eq!(detached.status.code(), Some(1));
    assert_eq!(output_text(&detached), output_text(&usual));
    assert!(!setup.project.join("sentinel").exists());

    let started = setup.rch(&["--json", "exec", "--detach", "--job", "--", "true"]);
    let receipt = output_json(&started);
    validator.validate(&receipt).unwrap();
    assert_eq!(receipt["outcome"], "detached");
    assert_eq!(receipt["command"], "true");
    let id = receipt["local_wrapper_id"].as_str().unwrap();
    let ended = setup.rch(&["jobs", "attach", id, "--timeout-secs", "120"]);
    assert_eq!(ended.status.code(), Some(103), "{}", output_text(&ended));
    let result: Value = serde_json::from_slice(&ended.stdout).unwrap();
    validator.validate(&result).unwrap();
    assert_eq!(result["outcome"], "refused");
}

#[test]
fn daemon_local_settlement_requires_exact_receipts_without_worker_transport() {
    for case in [
        "exact-receipt",
        "missing-slots",
        "foreign-readback",
        "manual-recorded-owner",
    ] {
        let manual = case == "manual-recorded-owner";
        let mut fixture = Fixture::new(true);
        // Capture a real owner identity while it is alive, then reap only that
        // child. Local settlement must still prove the original wrapper exited.
        let mut owner = OwnedChild(Some(
            Command::new("/bin/cat")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        ));
        let pid = owner.0.as_ref().unwrap().id();
        fixture.lease.wrapper_pid = pid;
        fixture.lease.process_start_ticks = Some(process_start_ticks(pid));
        drop(owner.0.as_mut().unwrap().stdin.take());
        assert!(owner.finish().status.success());

        let project = fixture.root.path().join("project");
        fs::create_dir_all(project.join("build")).unwrap();
        let source = project.join("source.c");
        let artifact = project.join("build/app");
        let artifact_bytes = b"original published output";
        fs::write(&source, b"original source").unwrap();
        fs::write(&artifact, artifact_bytes).unwrap();
        let worker = WorkerConfig {
            id: WorkerId::new("worker-a"),
            host: "unavailable.invalid".into(),
            user: "fixture".into(),
            identity_file: "/unused/worker-key".into(),
            ..WorkerConfig::default()
        };
        let transfer = TransferConfig::default();
        let identity = "0123456789abcdef0123456789abcdef";
        let original = json!({
            "version": 2,
            "wrapper_id": fixture.lease.identity.local_wrapper_id,
            "build_id": 42,
            "worker": worker,
            "identity": identity,
            "completion": format!(
                "{}/recovery-42-{identity}.done",
                transfer.remote_base.trim_end_matches('/'),
            ),
            "source_roots": ["/owned/project"],
            "source_authority_namespace": "current",
            "pair": null,
            "retire_root": null,
            "transfer": transfer,
            "project_root": project,
            "kind": CompilationKind::Make,
            "expected_triple": "x86_64-unknown-linux-gnu",
            "pinned_triple": null,
            "allow_foreign": false,
            "package_archive": false,
            "phases": [{
                "name": "project",
                "local": project,
                "remote": "/owned/project",
                "patterns": ["build/**"],
                "result_dir": null,
                "custom_target": false,
                "output_gate": false,
                "baseline": {},
                "published": {"build/app": blake3::hash(artifact_bytes).to_hex().to_string()},
                "complete": true,
            }],
            "exit_code": 0,
            "returned": 0,
            "prepared": true,
            "execution_started": true,
            "preparation_cancelled": false,
            "sources_released": true,
            "pair_released": true,
            "tree_retired": true,
            "retired": true,
            "custody_note": {"original_path": "/original//evidence/", "keep": [9, "exact"]},
        });
        fixture.lease.recovery = Some(original.clone());
        // Successful detached delivery may supersede the wrapper's original
        // retrieval failure, but only an exact daemon receipt permits ack.
        fixture.lease.exit_code = Some(102);
        fixture.lease.phase = "finalize".into();
        write_lease(&fixture.lease_path, &fixture.lease);

        let transport_bin = fixture.root.path().join("transport-bin");
        let sentinel = fixture.root.path().join("transport-attempted");
        fs::create_dir(&transport_bin).unwrap();
        for name in ["ssh", "rsync"] {
            let executable = transport_bin.join(name);
            fs::write(
                &executable,
                "#!/bin/sh\nprintf '%s\\n' \"$0\" >> \"$RCH_TEST_TRANSPORT_SENTINEL\"\nexit 97\n",
            )
            .unwrap();
            fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        }

        let mut active = fixture.active();
        let mut terminal = fixture.completed(0);
        let replies = if case == "missing-slots" {
            vec![active]
        } else {
            active["active"]["slots"] = json!(3);
            if case == "foreign-readback" {
                terminal["record"]["worker_id"] = json!("other-worker");
            }
            let mut replies = vec![active.clone(), json!({}), terminal];
            if manual {
                // Ordinary recovery observes status before claiming the
                // retained recipe, then reconciles its reservation under the
                // gate. Both GETs and the release/readback use one owner.
                replies.insert(0, active);
            }
            replies
        };
        let daemon_socket = if manual {
            fixture.root.path().join("recipe-owner.sock")
        } else {
            fixture.socket.clone()
        };
        let foreign =
            manual.then(|| observing_peer(&fixture.socket, json!({"status": "not_found"})));
        let path = fixture.lease_path.clone();
        let daemon = peer(&daemon_socket, replies, move |_| {
            let lease: DurableJobLease = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            // Even after the release response, acknowledgement must wait for
            // the exact terminal readback that this peer has not yet sent.
            assert!(!lease.terminal_acknowledged, "{case}");
            assert!(
                lease
                    .recovery
                    .as_ref()
                    .unwrap()
                    .get("daemon_exit_code")
                    .is_none()
            );
        });
        if manual {
            fixture.lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
            fixture.lease.daemon_socket_path = Some(fs::canonicalize(&daemon_socket).unwrap());
            write_lease(&fixture.lease_path, &fixture.lease);
        }
        let run_recovery = || {
            if manual {
                let mut command = fixture.command("recover", Some(5));
                command
                    .env("PATH", &transport_bin)
                    .env("RCH_TEST_TRANSPORT_SENTINEL", &sentinel);
                OwnedChild(Some(command.spawn().unwrap())).finish()
            } else {
                fixture
                    .spawn_local_settlement(&transport_bin, &sentinel)
                    .finish()
            }
        };
        let output = run_recovery();
        let requests = daemon.join().unwrap();
        let wrapper = &fixture.lease.identity.local_wrapper_id;
        let query = format!("GET /builds/42?local_wrapper_id={wrapper}\n");
        if case == "missing-slots" {
            assert_eq!(requests, vec![query]);
        } else {
            let mut expected = vec![
                query.clone(),
                format!(
                    "POST /release-worker?worker=worker-a&slots=3&build_id=42&local_wrapper_id={wrapper}&exit_code=0\n"
                ),
                query.clone(),
            ];
            if manual {
                expected.insert(0, query);
            }
            assert_eq!(requests, expected);
        }

        let after: DurableJobLease =
            serde_json::from_slice(&fs::read(&fixture.lease_path).unwrap()).unwrap();
        assert_eq!(after.identity, fixture.lease.identity);
        assert_eq!(after.daemon_socket_path, fixture.lease.daemon_socket_path);
        assert_eq!(after.wrapper_pid, pid);
        assert_eq!(after.owner_identity(), fixture.lease.owner_identity());
        assert_eq!(after.exit_code, Some(0));
        if case == "exact-receipt" || manual {
            let result = output_json(&output);
            assert_eq!(result["status"], "recovered");
            assert_eq!(result["exit_code"], 0);
            assert_eq!(result["terminal_acknowledged"], true);
            assert!(after.terminal_acknowledged);
            let mut expected = original;
            expected["daemon_exit_code"] = json!(0);
            assert_eq!(after.recovery, Some(expected));

            // The peer has exited and its socket has no listener. An already
            // acknowledged retry must succeed without any IPC or release.
            let acknowledged = fs::read(&fixture.lease_path).unwrap();
            let retry = output_json(&run_recovery());
            assert_eq!(retry, result);
            assert_eq!(fs::read(&fixture.lease_path).unwrap(), acknowledged);
        } else {
            assert!(!output.status.success(), "{case}");
            assert!(!after.terminal_acknowledged, "{case}");
            assert_eq!(after.recovery, Some(original));
            let expected = if case == "missing-slots" {
                "slot count"
            } else {
                "exact terminal receipt"
            };
            assert!(
                output_text(&output).contains(expected),
                "{case}: {}",
                output_text(&output)
            );
        }
        assert!(!sentinel.exists(), "{case}: worker transport was invoked");
        assert_eq!(fs::read(&artifact).unwrap(), artifact_bytes);
        assert_eq!(fs::read(&source).unwrap(), b"original source");
        assert!(!fixture.cancel_receipt().exists());
        if let Some(foreign) = foreign {
            assert!(
                foreign().is_empty(),
                "recipe settlement used the wrong daemon"
            );
        }
    }
}
