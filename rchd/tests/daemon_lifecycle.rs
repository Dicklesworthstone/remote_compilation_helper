#![cfg(unix)]
//! E2E Tests for Daemon Lifecycle and API
//!
//! Tests the daemon's lifecycle management including:
//! - Startup with custom socket path
//! - Health and readiness endpoints
//! - Status endpoint
//! - Graceful shutdown via /shutdown endpoint
//!
//! These tests use the rch-common e2e test infrastructure.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rch_common::e2e::{
    fixtures::DaemonConfigFixture,
    harness::{HarnessResult, TestHarnessBuilder},
};

/// Drive the actual daemon, API, persistent state, and owned SSH subprocesses
/// through outage/recovery/disable races. The transport executable supplies a
/// deterministic worker protocol; the same fixture also supports real local
/// OpenSSH handshakes for before/after measurements (`--openssh --before`).
#[cfg(target_os = "linux")]
#[test]
fn offline_worker_process_recovery() {
    let script = project_root().join("scripts/test_offline_worker_recovery.py");
    // The fixture's daemons bind `<output>/<case>/daemon.sock`; its default
    // output root under TMPDIR is too deep for sun_path on an RCH worker.
    let fixture_root = rch_common::testing::short_socket_dir();
    let output = std::process::Command::new("python3")
        .arg(script)
        .arg("--binary")
        .arg(env!("CARGO_BIN_EXE_rchd"))
        .arg("--output")
        .arg(fixture_root.path())
        .output()
        .expect("run offline-worker daemon process fixture with python3");
    if !output.status.success() {
        // Keep the fixture's logs and measurements for diagnosis.
        let _ = fixture_root.keep();
    }
    assert!(
        output.status.success(),
        "offline-worker process fixture failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

/// Get the absolute path to the project root directory
fn project_root() -> PathBuf {
    // The test runs from the crate directory, so we need to go up to workspace root
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir.parent().unwrap().to_path_buf()
}

/// Get the resolved Cargo target directory for this test run
fn cargo_target_dir() -> PathBuf {
    if let Ok(target_dir) = std::env::var("CARGO_TARGET_DIR") {
        let path = PathBuf::from(target_dir);
        if path.is_absolute() {
            return path;
        }
        return project_root().join(path);
    }
    let compiled = PathBuf::from(env!("CARGO_BIN_EXE_rchd"));
    for ancestor in compiled.ancestors() {
        if ancestor.file_name().and_then(|n| n.to_str()) == Some("debug")
            && let Some(target_dir) = ancestor.parent()
        {
            return target_dir.to_path_buf();
        }
    }
    project_root().join("target")
}

/// Get the path to the rchd binary
fn rchd_binary_path() -> PathBuf {
    let compiled = PathBuf::from(env!("CARGO_BIN_EXE_rchd"));
    if compiled.is_file() {
        return compiled;
    }
    cargo_target_dir().join("debug").join("rchd")
}

// Exercise the production guardian dispatch through ordinary daemon startup.
// Only the SSH executable is replaced; the daemon, health monitor, connection
// pool, process groups and parent-death pipe are real.
#[cfg(target_os = "linux")]
mod ssh_guardian_integration {
    use super::*;
    use nix::sys::signal::{Signal, killpg};
    use nix::unistd::Pid;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;

    struct Daemon {
        child: Child,
        root: tempfile::TempDir,
    }

    struct Master {
        pid: u32,
        proxy: u32,
        guardian: u32,
        socket: PathBuf,
    }

    impl Master {
        fn processes_exist(&self) -> bool {
            [self.pid, self.proxy, self.guardian].iter().all(|pid| {
                std::fs::read_to_string(format!("/proc/{pid}/stat"))
                    .ok()
                    .and_then(|stat| {
                        stat.rsplit_once(')')
                            .and_then(|(_, fields)| fields.split_whitespace().next())
                            .map(|state| !matches!(state, "Z" | "X"))
                    })
                    .unwrap_or(false)
            })
        }

        fn reaped(&self) -> bool {
            // Zombies still have /proc entries: merely delivering SIGKILL is
            // insufficient. The independent guardian must also wait for them.
            [self.pid, self.proxy]
                .iter()
                .all(|pid| !Path::new("/proc").join(pid.to_string()).exists())
        }
    }

    impl Daemon {
        fn start() -> Self {
            let root = tempfile::Builder::new()
                .prefix("rch-ssh-owner-")
                .tempdir_in("/tmp")
                .unwrap();
            for directory in ["bin", "config", "run"] {
                std::fs::create_dir(root.path().join(directory)).unwrap();
            }
            std::fs::write(
                root.path().join("config/workers.toml"),
                "[[workers]]\nid = \"guardian-fixture\"\nhost = \"guardian.invalid\"\n\
                 user = \"fixture\"\nidentity_file = \"/nonexistent/rch-guardian-key\"\n\
                 total_slots = 1\n",
            )
            .unwrap();
            // Since 7f375ef7 a monitored worker's first health probe runs on a
            // one-shot connection; pooled probes start one interval later. At
            // the 30 s default no pooled session existed within this fixture's
            // 20 s deadline, so probe every second.
            std::fs::write(
                root.path().join("config/daemon.toml"),
                "health_check_interval_secs = 1\n",
            )
            .unwrap();
            let ssh = root.path().join("bin/ssh");
            std::fs::write(
                &ssh,
                r#"#!/bin/sh
set -eu
root=$RCH_SSH_FIXTURE_ROOT
request=$*
operation=command
socket=
while [ "$#" -gt 0 ]; do
    case "$1" in
        -G) operation=config; shift ;;
        -M) operation=master; shift ;;
        -S) socket=$2; shift 2 ;;
        -O) operation=$2; shift 2 ;;
        *) shift ;;
    esac
done
case "$operation" in
    config) printf 'hostname none\nforkafterauthentication no\n'; exit 0 ;;
    check) [ -f "$socket" ]; exit ;;
    master)
        sleep 60 </dev/null >/dev/null 2>&1 &
        proxy=$!
        printf '%s\t%s\t%s\t%s\n' "$$" "$proxy" "$socket" "$PPID" > "$root/master-$$"
        : > "$socket"
        wait "$proxy"
        ;;
    command)
        case "$request" in
            *rch_source_registry_health*)
                printf '%s\n' "$socket" >> "$root/connected"
                printf 'health_check\n'
                ;;
            # The pool's liveness probe before every reuse. Answer it as a
            # worker shell does, or each reuse replaces the master that just
            # ran the health command.
            *"echo ok"*) printf 'ok\n' ;;
            *) printf '{}\n' ;;
        esac
        ;;
esac
"#,
            )
            .unwrap();
            std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
            let log = std::fs::File::create(root.path().join("daemon.log")).unwrap();
            let child = Command::new(env!("CARGO_BIN_EXE_rchd"))
                .env_clear()
                .current_dir(root.path())
                .env("HOME", root.path())
                .env(
                    "PATH",
                    format!("{}:/usr/bin:/bin", root.path().join("bin").display()),
                )
                .env("RCH_SSH_FIXTURE_ROOT", root.path())
                .env("RCH_CONFIG_DIR", root.path().join("config"))
                .env("RCH_STATE_HOME", root.path().join("state"))
                .env("XDG_CONFIG_HOME", root.path().join("xdg-config"))
                .env("XDG_DATA_HOME", root.path().join("data"))
                .env("XDG_CACHE_HOME", root.path().join("cache"))
                .env("XDG_STATE_HOME", root.path().join("xdg-state"))
                .env("XDG_RUNTIME_DIR", root.path().join("run"))
                .env("RCH_NO_SELF_HEALING", "1")
                .env("NO_COLOR", "1")
                .args(["--foreground", "--metrics-port", "0", "--no-hot-reload"])
                .arg("--socket")
                .arg(root.path().join("rch.sock"))
                .arg("--history-file")
                .arg(root.path().join("history.jsonl"))
                .arg("--workers-config")
                .arg(root.path().join("config/workers.toml"))
                .process_group(0)
                .stdin(Stdio::null())
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .unwrap();
            Self { child, root }
        }

        fn masters(&self) -> Vec<Master> {
            std::fs::read_dir(self.root.path())
                .unwrap()
                .map(Result::unwrap)
                .filter(|entry| entry.file_name().as_encoded_bytes().starts_with(b"master-"))
                .filter_map(|entry| {
                    let record = std::fs::read_to_string(entry.path()).unwrap();
                    let mut fields = record.trim_end().split('\t');
                    Some(Master {
                        pid: fields.next()?.parse().ok()?,
                        proxy: fields.next()?.parse().ok()?,
                        socket: PathBuf::from(fields.next()?),
                        guardian: fields.next()?.parse().ok()?,
                    })
                })
                .collect()
        }

        fn wait_connected(&mut self) -> Vec<Master> {
            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                let masters = self.masters();
                let connected =
                    std::fs::read_to_string(self.root.path().join("connected")).unwrap_or_default();
                // The first probe's one-shot master closes right after its
                // command (7f375ef7). Only the warm pooled master serves
                // later probes too, and only it must outlive them.
                let established: Vec<_> = masters
                    .into_iter()
                    .filter(|master| {
                        master.processes_exist()
                            && connected
                                .lines()
                                .filter(|path| Path::new(path) == master.socket)
                                .count()
                                >= 2
                    })
                    .collect();
                if !established.is_empty() {
                    for master in &established {
                        assert_eq!(
                            std::fs::read_to_string(format!("/proc/{}/comm", master.guardian))
                                .unwrap()
                                .trim(),
                            "rch-ssh-guard",
                            "a daemon-name kill must not select its guardian",
                        );
                    }
                    return established;
                }
                assert!(
                    self.child.try_wait().unwrap().is_none() && Instant::now() < deadline,
                    "daemon never established its SSH session: {}",
                    std::fs::read_to_string(self.root.path().join("daemon.log")).unwrap(),
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        fn kill_and_assert_reaped(&mut self, whole_group: bool) {
            if whole_group {
                killpg(Pid::from_raw(self.child.id() as i32), Signal::SIGKILL).unwrap();
            } else {
                self.child.kill().unwrap();
            }
            self.child.wait().unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let masters = self.masters();
                assert!(!masters.is_empty(), "fixture must actually launch SSH");
                if masters
                    .iter()
                    .all(|master| master.reaped() && !master.socket.parent().unwrap().exists())
                {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "SSH master/proxy or its private directory survived daemon death: {}",
                    self.root.path().display(),
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    #[test]
    fn ssh_masters_and_proxies_exit_after_daemon_or_owner_group_sigkill() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ssh_guardian_integration::daemon_owner_crash_fixture",
                "--ignored",
                "--nocapture",
            ])
            .env("RCH_TEST_DAEMON_SSH_GUARDIAN", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "daemon SSH lifecycle fixture failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    #[test]
    #[ignore = "isolated subreaper used by the daemon SSH lifecycle regression"]
    fn daemon_owner_crash_fixture() {
        assert_eq!(
            std::env::var("RCH_TEST_DAEMON_SSH_GUARDIAN").as_deref(),
            Ok("1")
        );
        // This dedicated process runs only this fixture. Adopt orphaned
        // guardians ourselves instead of depending on the host's PID 1 to
        // reap them; never change subreaper behavior in the shared test runner.
        rustix::process::set_child_subreaper(Some(rustix::process::Pid::INIT)).unwrap();
        let result = std::panic::catch_unwind(exercise_owner_death);
        let deadline = Instant::now() + Duration::from_secs(5);
        let all_reaped = loop {
            match rustix::process::wait(rustix::process::WaitOptions::NOHANG) {
                Ok(Some(_)) | Err(rustix::io::Errno::INTR) => {}
                Err(rustix::io::Errno::CHILD) => break true,
                _ if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => break false,
            }
        };
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
        assert!(all_reaped, "daemon guardians must finish and be reaped too");
    }

    fn exercise_owner_death() {
        let mut first = Daemon::start();
        first.wait_connected();
        let mut second = Daemon::start();
        let unaffected = second.wait_connected();

        first.kill_and_assert_reaped(false);
        assert!(second.child.try_wait().unwrap().is_none());
        assert!(
            unaffected.iter().all(|master| {
                master.processes_exist() && master.socket.parent().unwrap().is_dir()
            }),
            "another daemon's SSH ownership must remain intact"
        );

        // A caller's process-group cancellation must not kill the guardian
        // alongside its owner and strand the master's separate process group.
        second.kill_and_assert_reaped(true);
    }
}

/// Send a request to the daemon via Unix socket and get the response body
fn send_request(socket_path: &Path, request: &str) -> std::io::Result<String> {
    let mut stream = UnixStream::connect(socket_path)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    // Send request
    writeln!(stream, "{}", request)?;
    stream.flush()?;

    // Read response
    let reader = BufReader::new(&stream);
    let mut response = String::new();
    let mut in_body = false;

    for line in reader.lines() {
        let line = line?;
        if in_body {
            response.push_str(&line);
            response.push('\n');
        } else if line.is_empty() {
            // Empty line marks end of headers
            in_body = true;
        }
    }

    Ok(response.trim().to_string())
}

fn admission_snapshot(socket_path: &Path) -> rch_common::RestartAdmissionResponse {
    serde_json::from_str(&send_request(socket_path, "GET /restart-admission").unwrap()).unwrap()
}

fn acquire_maintenance(socket_path: &Path) -> String {
    let owner_identity = rch_common::process_identity::current_process_identity()
        .and_then(|identity| identity.to_record())
        .expect("test process birth identity");
    let observed = admission_snapshot(socket_path);
    let token = uuid::Uuid::new_v4().to_string();
    let fence = format!(
        "daemon_incarnation={}&token={token}",
        observed.daemon_incarnation
    );
    let response: rch_common::RestartAdmissionResponse = serde_json::from_str(
        &send_request(
            socket_path,
            &format!(
                "POST /restart-admission?{fence}&purpose=test&owner_identity={owner_identity}"
            ),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(
        response.success && response.admission_closed,
        "{response:?}"
    );
    assert_eq!(response.maintenance_owner.unwrap().token, token);
    fence
}

// These tests use real Linux process identities, the actual rch/rchd binaries,
// and isolated sockets/state. No remote worker or shared service is contacted.
#[cfg(target_os = "linux")]
mod maintenance_integration {
    use super::*;
    use rch_common::job_identity::{DurableJobLease, JobIdentity};
    use rch_common::process_identity::{ProcessStart, current_process_identity};
    use serde_json::Value;
    use std::process::{Child, Command, Output, Stdio};
    use std::time::Instant;

    struct OwnedChild(Option<Child>);

    impl OwnedChild {
        fn id(&self) -> u32 {
            self.0.as_ref().unwrap().id()
        }

        fn signal(&self, signal: nix::sys::signal::Signal) {
            nix::sys::signal::kill(nix::unistd::Pid::from_raw(self.id() as i32), signal).unwrap();
        }

        fn finish(mut self) -> Output {
            let deadline = Instant::now() + Duration::from_secs(20);
            let child = self.0.as_mut().unwrap();
            while child.try_wait().unwrap().is_none() {
                assert!(
                    Instant::now() < deadline,
                    "test child exceeded lifecycle deadline"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            self.0.take().unwrap().wait_with_output().unwrap()
        }
    }

    impl Drop for OwnedChild {
        fn drop(&mut self) {
            if let Some(child) = self.0.as_mut() {
                if child.try_wait().ok().flatten().is_none() {
                    let _ = child.kill();
                }
                let _ = child.wait();
            }
        }
    }

    fn ensure_rch_cli() -> &'static Path {
        static RCH_CLI: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        RCH_CLI
            .get_or_init(|| {
                let target_dir = cargo_target_dir();
                let cli = target_dir.join("debug").join("rch");
                if cli.is_file() {
                    return cli;
                }
                // Avoid deadlocking on `<target_dir>/debug/.cargo-lock` held by
                // the parent `cargo test` process when `daemon_lifecycle` is
                // invoked without a prior `cargo build --bin rch`.
                let helper_target = target_dir.join("rch-cli-target");
                let helper_cli = helper_target.join("debug").join("rch");
                if !helper_cli.is_file() {
                    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
                    let _ = Command::new(cargo)
                        .current_dir(project_root())
                        .env("CARGO_TARGET_DIR", &helper_target)
                        .env("CARGO_BUILD_BUILD_DIR", &helper_target)
                        .args(["build", "-p", "rch", "--bin", "rch", "--quiet"])
                        .status();
                }
                assert!(
                    helper_cli.is_file(),
                    "build the rch CLI before Linux lifecycle tests: {}",
                    cli.display()
                );
                helper_cli
            })
            .as_path()
    }

    struct Fixture {
        daemon: OwnedChild,
        root: tempfile::TempDir,
        socket: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            // Short root: the daemon binds `root/rch.sock` (sun_path limit).
            let root = tempfile::Builder::new()
                .prefix("rch-admission-")
                .tempdir_in("/tmp")
                .unwrap();
            let socket = root.path().join("rch.sock");
            std::fs::create_dir_all(root.path().join("config")).unwrap();
            std::fs::create_dir_all(root.path().join("state/job-leases")).unwrap();
            std::fs::write(root.path().join("config/workers.toml"), "workers = []\n").unwrap();
            let daemon = Self::spawn_daemon(root.path(), &socket);
            let mut fixture = Self {
                daemon,
                root,
                socket,
            };
            fixture.wait_ready();
            fixture
        }

        fn command(root: &Path, socket: &Path, binary: &Path) -> Command {
            let mut command = Command::new(binary);
            command
                .env_clear()
                .current_dir(root)
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", root)
                .env("XDG_CONFIG_HOME", root.join("xdg-config"))
                .env("XDG_DATA_HOME", root.join("data"))
                .env("XDG_CACHE_HOME", root.join("cache"))
                .env("XDG_STATE_HOME", root.join("xdg-state"))
                .env("XDG_RUNTIME_DIR", root.join("run"))
                .env("RCH_CONFIG_DIR", root.join("config"))
                .env("RCH_STATE_HOME", root.join("state"))
                .env("RCH_SOCKET_PATH", socket)
                .env("NO_COLOR", "1")
                .stdin(Stdio::null());
            command
        }

        fn spawn_daemon(root: &Path, socket: &Path) -> OwnedChild {
            let log = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(root.join("daemon.log"))
                .unwrap();
            let child = Self::command(root, socket, Path::new(env!("CARGO_BIN_EXE_rchd")))
                .args(["--foreground", "--metrics-port", "0", "--no-hot-reload"])
                .arg("--socket")
                .arg(socket)
                .arg("--history-file")
                .arg(root.join("history.jsonl"))
                .arg("--workers-config")
                .arg(root.join("config/workers.toml"))
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .unwrap();
            OwnedChild(Some(child))
        }

        fn wait_ready(&mut self) {
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                if send_request(&self.socket, "GET /restart-admission")
                    .ok()
                    .is_some_and(|body| {
                        serde_json::from_str::<rch_common::RestartAdmissionResponse>(&body).is_ok()
                    })
                {
                    return;
                }
                assert!(
                    self.daemon
                        .0
                        .as_mut()
                        .unwrap()
                        .try_wait()
                        .unwrap()
                        .is_none()
                        && Instant::now() < deadline,
                    "daemon did not become ready: {}",
                    std::fs::read_to_string(self.root.path().join("daemon.log")).unwrap()
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        fn cli(&self, args: &[&str]) -> OwnedChild {
            let cli = ensure_rch_cli();
            let child = Self::command(self.root.path(), &self.socket, cli)
                .args(["--json", "--no-self-healing"])
                .args(args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            OwnedChild(Some(child))
        }

        fn lease(&self, stale: bool) -> DurableJobLease {
            let now = chrono::Utc::now().timestamp_millis() as u64;
            let mut lease = DurableJobLease::new(
                JobIdentity::new_local(),
                std::process::id(),
                None,
                None,
                if stale { now - 16 * 60 * 1000 } else { now },
                false,
                true,
                "blake3:integration".into(),
            );
            lease.process_birth = Some(current_process_identity().expect("real Linux identity"));
            lease
        }

        fn write_lease(&self, lease: &DurableJobLease) -> PathBuf {
            let path = self
                .root
                .path()
                .join("state/job-leases")
                .join(format!("{}.json", lease.identity.local_wrapper_id));
            std::fs::write(&path, serde_json::to_vec(lease).unwrap()).unwrap();
            path
        }

        fn wait_owner(&self, pid: u32) -> rch_common::RestartAdmissionResponse {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let snapshot = admission_snapshot(&self.socket);
                if snapshot
                    .maintenance_owner
                    .as_ref()
                    .is_some_and(|owner| owner.pid == pid)
                {
                    return snapshot;
                }
                assert!(
                    Instant::now() < deadline,
                    "maintenance owner never acquired: {snapshot:?}"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        fn request(&self, request: &str) -> rch_common::RestartAdmissionResponse {
            serde_json::from_str(&send_request(&self.socket, request).unwrap()).unwrap()
        }
    }

    // This is a protocol operator fixture, not an invocation of the rch CLI.
    // It deliberately exits without releasing, requiring the real daemon to
    // recover from process death after successful acquisition and renewal.
    #[test]
    fn linux_protocol_operator_signals_recover_admission_and_fence_successors() {
        use nix::sys::signal::Signal;
        const OPERATOR: &str = r#"
import json, os, pathlib, signal, socket, sys, uuid
# A detached test run (nohup, `&`) inherits SIGINT ignored, and Python then
# never raises KeyboardInterrupt. Model an interactive operator explicitly.
signal.signal(signal.SIGINT, signal.default_int_handler)
signal.signal(signal.SIGTERM, signal.SIG_DFL)
endpoint, ready_name, lease = sys.argv[1:]
boot = pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
start = int(pathlib.Path('/proc/self/stat').read_text().rpartition(')')[2].split()[19])
identity = f'{boot}:{start}'
def request(line):
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(5)
        stream.connect(endpoint)
        stream.sendall((line + '\n').encode())
        response = bytearray()
        while True:
            chunk = stream.recv(65536)
            if not chunk:
                break
            response.extend(chunk)
            assert len(response) < 1048576
    return json.loads(bytes(response).split(b'\r\n\r\n', 1)[1])
incarnation = request('GET /restart-admission')['daemon_incarnation']
token = str(uuid.uuid4())
fence = f'daemon_incarnation={incarnation}&token={token}'
acquired = request(f'POST /restart-admission?{fence}&purpose=protocol_operator&owner_identity={identity}')
assert acquired['success'] and acquired['admission_closed'], acquired
renewed = request(f'POST /restart-admission/renew?{fence}')
assert renewed['success'] and renewed['admission_closed'], renewed
assert not renewed['restart_permitted'] and lease in renewed['client_lease_ids'], renewed
assert renewed['maintenance_owner']['pid'] == os.getpid(), renewed
assert renewed['maintenance_owner']['token'] == token, renewed
ready = pathlib.Path(ready_name)
pending = ready.with_suffix('.pending')
pending.write_text(json.dumps(renewed))
pending.replace(ready)
signal.pthread_sigmask(signal.SIG_UNBLOCK, [signal.SIGINT, signal.SIGTERM])
signal.signal(signal.SIGINT, signal.default_int_handler)
signal.signal(signal.SIGTERM, signal.SIG_DFL)
while True:
    signal.pause()
"#;
        let fixture = Fixture::new();
        let lease = fixture.lease(false);
        fixture.write_lease(&lease);
        let own_identity = current_process_identity().unwrap().to_record().unwrap();
        let probe = || -> rch_common::SelectionReason {
            let response: rch_common::SelectionResponse = serde_json::from_str(
                &send_request(
                    &fixture.socket,
                    "GET /select-worker?project=unrelated&cores=1",
                )
                .unwrap(),
            )
            .unwrap();
            response.reason
        };
        for (index, signal) in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGKILL]
            .into_iter()
            .enumerate()
        {
            let ready = fixture.root.path().join(format!("operator-{index}.json"));
            let log_path = fixture.root.path().join(format!("operator-{index}.log"));
            let log = std::fs::File::create(&log_path).unwrap();
            let operator = OwnedChild(Some(
                Fixture::command(fixture.root.path(), &fixture.socket, Path::new("python3"))
                    .args(["-c", OPERATOR])
                    .arg(&fixture.socket)
                    .arg(&ready)
                    .arg(&lease.identity.local_wrapper_id)
                    .stdout(log.try_clone().unwrap())
                    .stderr(log)
                    .spawn()
                    .unwrap(),
            ));
            let deadline = Instant::now() + Duration::from_secs(10);
            while !ready.is_file() {
                assert!(
                    Instant::now() < deadline,
                    "protocol operator never renewed: {}",
                    std::fs::read_to_string(&log_path).unwrap()
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            let owned: rch_common::RestartAdmissionResponse =
                serde_json::from_slice(&std::fs::read(&ready).unwrap()).unwrap();
            let owner = owned.maintenance_owner.as_ref().unwrap();
            assert!(owned.admission_closed && !owned.restart_permitted);
            assert_eq!(owner.pid, operator.id());
            assert_eq!(owner.owner_presence, "live");
            assert_eq!(
                rch_common::process_identity::observe_process(operator.id()),
                rch_common::process_identity::ProcessObservation::Present(
                    owner.process_identity.clone()
                )
            );
            assert_eq!(
                owned.client_lease_ids,
                vec![lease.identity.local_wrapper_id.clone()]
            );
            let fence = format!(
                "daemon_incarnation={}&token={}",
                owned.daemon_incarnation, owner.token
            );
            let competing = fixture.request(&format!(
                "POST /restart-admission?daemon_incarnation={}&token={}&purpose=concurrent&owner_identity={own_identity}",
                owned.daemon_incarnation, uuid::Uuid::new_v4()
            ));
            assert!(!competing.success && competing.admission_closed);
            assert_eq!(competing.maintenance_owner.unwrap().token, owner.token);
            for endpoint in ["/restart-admission/release", "/restart-admission/recover"] {
                let refused = fixture.request(&format!("POST {endpoint}?{fence}"));
                assert!(!refused.success && refused.admission_closed, "{refused:?}");
                assert_eq!(refused.maintenance_owner.unwrap().token, owner.token);
            }
            let blocked = rch_common::SelectionReason::SelectionError(
                "restart_admission_barrier_active".into(),
            );
            assert_eq!(probe(), blocked);

            operator.signal(signal);
            assert!(!operator.finish().status.success());
            let deadline = Instant::now() + Duration::from_secs(10);
            let recovered = loop {
                let state = admission_snapshot(&fixture.socket);
                if !state.admission_closed {
                    break state;
                }
                assert!(
                    Instant::now() < deadline,
                    "dead protocol owner blocked admission: {state:?}"
                );
                std::thread::sleep(Duration::from_millis(10));
            };
            assert!(recovered.maintenance_owner.is_none());
            let recovery = recovered.last_recovery.unwrap();
            assert_eq!(recovery.token, owner.token);
            assert_eq!(recovery.reason, "owner_absent");
            assert_eq!(probe(), rch_common::SelectionReason::NoWorkersConfigured);
            let successor = acquire_maintenance(&fixture.socket);
            let successor_token = admission_snapshot(&fixture.socket)
                .maintenance_owner
                .unwrap()
                .token;
            for endpoint in [
                "/restart-admission/release",
                "/restart-admission/renew",
                "/shutdown",
            ] {
                let stale = fixture.request(&format!("POST {endpoint}?{fence}"));
                assert!(
                    !stale.success && stale.admission_closed && !stale.shutdown_committed,
                    "{stale:?}"
                );
                assert_eq!(stale.maintenance_owner.unwrap().token, successor_token);
            }
            assert_eq!(probe(), blocked);
            let released = fixture.request(&format!("POST /restart-admission/release?{successor}"));
            assert!(
                released.success && !released.admission_closed,
                "{released:?}"
            );
            assert!(
                admission_snapshot(&fixture.socket)
                    .maintenance_owner
                    .is_none()
            );
            assert_eq!(probe(), rch_common::SelectionReason::NoWorkersConfigured);
        }
    }

    #[test]
    fn linux_interrupted_drains_reopen_without_releasing_concurrent_maintenance() {
        use nix::sys::signal::Signal;
        let _ = ensure_rch_cli();
        let fixture = Fixture::new();
        fixture.write_lease(&fixture.lease(false));
        for signal in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGKILL] {
            let draining = fixture.cli(&[
                "daemon",
                "restart",
                "--drain",
                "--drain-timeout",
                "60",
                "--yes",
            ]);
            let owned = fixture.wait_owner(draining.id());
            let owner = owned.maintenance_owner.as_ref().unwrap();
            assert!(owned.admission_closed);
            assert_eq!(owner.owner_presence, "live");

            let inspection = fixture.cli(&["daemon", "admission", "status"]).finish();
            assert!(inspection.status.success(), "{inspection:?}");
            let inspection: Value = serde_json::from_slice(&inspection.stdout).unwrap();
            assert_eq!(inspection["data"]["admission_closed"], true);
            assert_eq!(
                inspection["data"]["maintenance_owner"]["pid"],
                draining.id()
            );
            assert_eq!(
                inspection["data"]["maintenance_owner"]["token"],
                owner.token
            );
            assert_eq!(
                inspection["data"]["daemon_incarnation"],
                owned.daemon_incarnation
            );

            let status = fixture.cli(&["status"]).finish();
            assert!(status.status.success(), "{status:?}");
            let status: Value = serde_json::from_slice(&status.stdout).unwrap();
            assert_eq!(status["data"]["posture"], "admission_closed");
            assert_eq!(
                status["data"]["daemon"]["admission"]["maintenance_owner"]["token"],
                owner.token
            );

            let recovery = fixture.cli(&["daemon", "admission", "recover"]).finish();
            assert!(
                !recovery.status.success(),
                "live owner was stolen: {recovery:?}"
            );
            let recovery: Value = serde_json::from_slice(&recovery.stdout).unwrap();
            assert_eq!(recovery["success"], false);
            assert_eq!(
                admission_snapshot(&fixture.socket)
                    .maintenance_owner
                    .unwrap()
                    .token,
                owner.token
            );

            let concurrent = fixture
                .cli(&["daemon", "stop", "--drain", "--yes"])
                .finish();
            assert!(!concurrent.status.success(), "{concurrent:?}");
            let untouched = admission_snapshot(&fixture.socket);
            assert_eq!(
                untouched.maintenance_owner.as_ref().unwrap().token,
                owner.token
            );
            assert!(untouched.admission_closed);
            let fence = format!(
                "daemon_incarnation={}&token={}",
                owned.daemon_incarnation, owner.token
            );
            let wrong_peer = fixture.request(&format!("POST /restart-admission/release?{fence}"));
            assert!(
                !wrong_peer.success && wrong_peer.admission_closed,
                "{wrong_peer:?}"
            );

            draining.signal(signal);
            let output = draining.finish();
            assert!(
                !output.status.success(),
                "interrupted drain reported success: {output:?}"
            );
            let recovered = admission_snapshot(&fixture.socket);
            assert!(!recovered.admission_closed, "{recovered:?}");
            assert!(recovered.maintenance_owner.is_none(), "{recovered:?}");
            let verified = fixture.cli(&["daemon", "admission", "recover"]).finish();
            assert!(verified.status.success(), "{verified:?}");
            let verified: Value = serde_json::from_slice(&verified.stdout).unwrap();
            assert_eq!(verified["success"], true);
            assert_eq!(verified["data"]["admission_closed"], false);
            assert!(verified["data"]["maintenance_owner"].is_null());
            if signal != Signal::SIGKILL {
                let reply: Value =
                    serde_json::from_slice(&output.stdout).expect("one cancellation JSON response");
                assert_eq!(reply["success"], false, "{reply}");
            } else {
                assert_eq!(
                    recovered.last_recovery.as_ref().unwrap().reason,
                    "owner_absent"
                );
            }

            let next_fence = acquire_maintenance(&fixture.socket);
            let stale = fixture.request(&format!("POST /restart-admission/release?{fence}"));
            assert!(!stale.success && stale.admission_closed, "{stale:?}");
            let released =
                fixture.request(&format!("POST /restart-admission/release?{next_fence}"));
            assert!(
                released.success && !released.admission_closed,
                "{released:?}"
            );
            assert!(!admission_snapshot(&fixture.socket).admission_closed);
        }
    }

    #[test]
    fn linux_daemon_crash_starts_open_and_old_incarnation_cannot_release_or_shutdown() {
        let mut fixture = Fixture::new();
        let old_fence = acquire_maintenance(&fixture.socket);
        let old_incarnation = admission_snapshot(&fixture.socket).daemon_incarnation;
        fixture.daemon.0.as_mut().unwrap().kill().unwrap();
        fixture.daemon.0.as_mut().unwrap().wait().unwrap();
        fixture.daemon = Fixture::spawn_daemon(fixture.root.path(), &fixture.socket);
        fixture.wait_ready();
        let restarted = admission_snapshot(&fixture.socket);
        assert!(!restarted.admission_closed, "{restarted:?}");
        assert_ne!(restarted.daemon_incarnation, old_incarnation);
        let new_fence = acquire_maintenance(&fixture.socket);
        for endpoint in [
            "/restart-admission/release",
            "/restart-admission/renew",
            "/shutdown",
        ] {
            let stale = fixture.request(&format!("POST {endpoint}?{old_fence}"));
            assert!(!stale.success && stale.admission_closed, "{stale:?}");
            assert!(!stale.shutdown_committed);
        }
        let released = fixture.request(&format!("POST /restart-admission/release?{new_fence}"));
        assert!(released.success && !released.admission_closed);
    }

    #[test]
    fn linux_restart_scan_distinguishes_live_recycled_old_boot_and_uncertain_owners() {
        let fixture = Fixture::new();
        let live = fixture.lease(true);
        fixture.write_lease(&live);
        let mut recycled = fixture.lease(true);
        let ProcessStart::Linux { ticks } = &mut recycled.process_birth.as_mut().unwrap().start
        else {
            panic!("Linux birth marker required");
        };
        *ticks += 1;
        fixture.write_lease(&recycled);
        let mut rebooted = fixture.lease(true);
        rebooted.wrapper_pid = 1;
        rebooted.process_birth.as_mut().unwrap().boot_id =
            "00000000-0000-0000-0000-000000000001".into();
        fixture.write_lease(&rebooted);
        let mut unknown = fixture.lease(true);
        unknown.process_birth = None;
        fixture.write_lease(&unknown);
        let mut expected = vec![
            live.identity.local_wrapper_id,
            unknown.identity.local_wrapper_id,
        ];
        expected.sort();
        assert_eq!(
            admission_snapshot(&fixture.socket).client_lease_ids,
            expected
        );
    }

    #[test]
    fn linux_waiting_wrapper_does_not_deadlock_drain_or_lose_its_live_lease() {
        let mut fixture = Fixture::new();
        let mut waiting = fixture.lease(true);
        waiting.phase = "restart_admission_wait".into();
        waiting.heartbeat_unix_ms -= 2 * 60 * 60 * 1000;
        let path = fixture.write_lease(&waiting);
        let fence = acquire_maintenance(&fixture.socket);
        let admitted = admission_snapshot(&fixture.socket);
        assert!(admitted.client_lease_ids.is_empty(), "{admitted:?}");
        assert!(path.exists(), "a live waiting lease must not be reaped");
        let shutdown = fixture.request(&format!("POST /shutdown?{fence}"));
        assert!(
            shutdown.success && shutdown.shutdown_committed,
            "{shutdown:?}"
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = fixture.daemon.0.as_mut().unwrap().try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "committed shutdown did not exit");
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(status.success(), "graceful daemon exit failed: {status}");
        assert!(
            !fixture.socket.exists(),
            "retired daemon retained its endpoint"
        );
        assert!(
            path.exists(),
            "shutdown lost the live waiting wrapper's journal"
        );
    }

    #[test]
    fn linux_unrenewed_live_maintenance_expires_and_cannot_reopen_its_successor() {
        let fixture = Fixture::new();
        let old_fence = acquire_maintenance(&fixture.socket);
        let deadline = Instant::now() + Duration::from_secs(35);
        loop {
            let state = admission_snapshot(&fixture.socket);
            if !state.admission_closed {
                assert_eq!(
                    state.last_recovery.as_ref().unwrap().reason,
                    "deadline_expired"
                );
                break;
            }
            assert!(
                Instant::now() < deadline,
                "live abandoned maintenance never expired: {state:?}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        let current = acquire_maintenance(&fixture.socket);
        for endpoint in [
            "/restart-admission/renew",
            "/restart-admission/release",
            "/shutdown",
        ] {
            let stale = fixture.request(&format!("POST {endpoint}?{old_fence}"));
            assert!(!stale.success && stale.admission_closed, "{stale:?}");
        }
        assert!(
            fixture
                .request(&format!("POST /restart-admission/release?{current}"))
                .success
        );
    }

    mod automatic_recovery {
        use super::*;
        use nix::sys::signal::Signal;
        use rch_common::job_identity::journal::{JobJournalGate, prune_job_leases};
        use rch_common::job_identity::{JobLifecycleState, PRE_ADMISSION_SETTLEMENT_MIN_AGE_MS};
        use rch_common::process_identity::{ProcessObservation, observe_process};
        use rch_common::{
            CompilationKind, SelectionResponse, TransferConfig, WorkerConfig, WorkerId,
        };
        use serde_json::json;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        use std::os::unix::process::ExitStatusExt;

        const PROJECT: &str = "interrupted-project";
        const WORKER: &str = "worker-a";

        fn spawn_mock_worker_daemon(root: &Path, socket: &Path) -> OwnedChild {
            let log = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(root.join("daemon.log"))
                .unwrap();
            let child = Fixture::command(root, socket, Path::new(env!("CARGO_BIN_EXE_rchd")))
                // This supplies health/capacity only. No live remote worker is
                // part of this test; worker settlement is injected below.
                .env("RCH_MOCK_SSH", "1")
                .env("RCH_MOCK_SSH_STDOUT", "health_check")
                .env("RUST_LOG", "rchd::lease_recovery=debug")
                .env(
                    "PATH",
                    format!("{}:/usr/bin:/bin", root.join("transport-bin").display()),
                )
                .args(["--foreground", "--metrics-port", "0", "--no-hot-reload"])
                .arg("--socket")
                .arg(socket)
                .arg("--history-file")
                .arg(root.join("history.jsonl"))
                .arg("--workers-config")
                .arg(root.join("config/workers.toml"))
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .unwrap();
            OwnedChild(Some(child))
        }

        fn wait_mock_worker_ready(fixture: &Fixture) {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                // Socket readiness precedes the first asynchronous health
                // publication. Inspect an unrelated project without reserving
                // slots so refusal assertions test ownership, not startup.
                let response: SelectionResponse = serde_json::from_str(
                    &send_request(
                        &fixture.socket,
                        "GET /select-worker?project=health-readiness&command=make&runtime=none&cores=1&dry_run=1",
                    )
                    .unwrap(),
                )
                .unwrap();
                if response.worker.is_some() {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "mock worker did not become ready: {response:?}\n{}",
                    std::fs::read_to_string(fixture.root.path().join("daemon.log")).unwrap()
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        fn fixture() -> (Fixture, WorkerConfig) {
            // Automatic recovery resolves the CLI beside the actual daemon,
            // so a helper built in a separate target directory is insufficient.
            let sibling_cli = rchd_binary_path().with_file_name("rch");
            assert!(
                sibling_cli.is_file(),
                "build both binaries before automatic recovery integration tests: cargo build -p rch -p rchd --bins"
            );
            // Short root: the daemon binds `root/rch.sock` (sun_path limit).
            let root = tempfile::Builder::new()
                .prefix("rch-automatic-recovery-")
                .tempdir_in("/tmp")
                .unwrap();
            let socket = root.path().join("rch.sock");
            for directory in [
                "config",
                "state/job-leases",
                "transport-bin",
                "project/build",
            ] {
                std::fs::create_dir_all(root.path().join(directory)).unwrap();
            }
            // An unexpected real transport attempt must fail locally instead
            // of contacting any configured SSH host.
            for name in ["ssh", "rsync"] {
                let executable = root.path().join("transport-bin").join(name);
                std::fs::write(&executable, "#!/bin/sh\nexit 97\n").unwrap();
                std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
            }
            let worker = WorkerConfig {
                id: WorkerId::new(WORKER),
                host: "unavailable.invalid".into(),
                user: "fixture".into(),
                identity_file: "/unused/worker-key".into(),
                total_slots: 8,
                ..WorkerConfig::default()
            };
            std::fs::write(
                root.path().join("config/workers.toml"),
                toml::to_string(&json!({"workers": [&worker]})).unwrap(),
            )
            .unwrap();
            let daemon = spawn_mock_worker_daemon(root.path(), &socket);
            let mut fixture = Fixture {
                daemon,
                root,
                socket,
            };
            fixture.wait_ready();
            wait_mock_worker_ready(&fixture);
            (fixture, worker)
        }

        fn stop_daemon(fixture: &mut Fixture) {
            let child = fixture.daemon.0.as_mut().unwrap();
            child.kill().unwrap();
            child.wait().unwrap();
        }

        fn restart_daemon(fixture: &mut Fixture) {
            stop_daemon(fixture);
            fixture.daemon = spawn_mock_worker_daemon(fixture.root.path(), &fixture.socket);
            fixture.wait_ready();
            wait_mock_worker_ready(fixture);
        }

        fn selection(
            fixture: &Fixture,
            project: &str,
            wrapper: &str,
            pid: u32,
        ) -> SelectionResponse {
            let request = format!(
                "GET /select-worker?project={project}&command=make&runtime=none&cores=2&hook_pid={pid}&local_wrapper_id={wrapper}"
            );
            serde_json::from_str(&send_request(&fixture.socket, &request).unwrap()).unwrap()
        }

        fn assert_fenced(fixture: &Fixture, available_slots: u32) {
            let denied = selection(
                fixture,
                PROJECT,
                &JobIdentity::new_local().local_wrapper_id,
                std::process::id(),
            );
            assert!(denied.worker.is_none(), "{denied:?}");
            assert_eq!(
                denied.reason,
                rch_common::SelectionReason::NoAdmissibleWorkers(
                    "active_project_exclusion=1".into()
                ),
                "{denied:?}"
            );
            let diagnostics = denied.diagnostics.unwrap();
            assert_eq!(diagnostics.active_project_exclusion_count, 1);
            assert_eq!(diagnostics.workers[0].available_slots, available_slots);
        }

        fn release(fixture: &Fixture, build: u64, wrapper: &str, code: i32) {
            let reply = send_request(
                &fixture.socket,
                &format!(
                    "POST /release-worker?worker={WORKER}&slots=2&build_id={build}&local_wrapper_id={wrapper}&exit_code={code}"
                ),
            )
            .unwrap();
            let observed: Value = serde_json::from_str(
                &send_request(
                    &fixture.socket,
                    &format!("GET /builds/{build}?local_wrapper_id={wrapper}"),
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(observed["status"], "completed", "{reply}; {observed}");
            assert_eq!(observed["record"]["exit_code"], code);
        }

        fn read_lease(path: &Path) -> DurableJobLease {
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
        }

        fn write_private_lease(path: &Path, lease: &DurableJobLease) {
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(path)
                .unwrap()
                .write_all(&serde_json::to_vec(lease).unwrap())
                .unwrap();
        }

        fn spawn_workerless_pre_admission_daemon(root: &Path, socket: &Path) -> OwnedChild {
            let log = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(root.join("daemon.log"))
                .unwrap();
            let child = Fixture::command(root, socket, Path::new(env!("CARGO_BIN_EXE_rchd")))
                .env("RCH_EXIT_WITH_PARENT_PID", std::process::id().to_string())
                .env("RUST_LOG", "rchd::lease_recovery=debug")
                .env(
                    "RCH_TEST_TRANSPORT_SENTINEL",
                    root.join("transport-attempted"),
                )
                .env(
                    "PATH",
                    format!("{}:/usr/bin:/bin", root.join("transport-bin").display()),
                )
                .args(["--foreground", "--metrics-port", "0", "--no-hot-reload"])
                .arg("--socket")
                .arg(socket)
                .arg("--history-file")
                .arg(root.join("history.jsonl"))
                .arg("--workers-config")
                .arg(root.join("config/workers.toml"))
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .unwrap();
            OwnedChild(Some(child))
        }

        fn old_dead_pre_admission_lease(fixture: &Fixture) -> DurableJobLease {
            let mut owner = OwnedChild(Some(
                Command::new("/bin/cat")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap(),
            ));
            let ProcessObservation::Present(birth) = observe_process(owner.id()) else {
                panic!("owned pre-admission wrapper must expose its birth identity");
            };
            let mut lease = fixture.lease(true);
            lease.wrapper_pid = owner.id();
            lease.process_birth = Some(birth);
            lease.phase = "selection_unconfirmed".into();
            lease.heartbeat_unix_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
                - PRE_ADMISSION_SETTLEMENT_MIN_AGE_MS
                - 60_000;
            drop(owner.0.as_mut().unwrap().stdin.take());
            assert!(owner.finish().status.success());
            lease
        }

        fn wait_pre_admission_settlement(
            fixture: &Fixture,
            path: &Path,
            original: &DurableJobLease,
        ) -> DurableJobLease {
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                let observed = read_lease(path);
                if observed.terminal_acknowledged {
                    let mut expected = original.clone();
                    expected.state = JobLifecycleState::FailedBeforeAdmission;
                    expected.phase = "failed_before_admission".into();
                    expected.terminal_acknowledged = true;
                    expected.heartbeat_unix_ms = observed.heartbeat_unix_ms;
                    assert!(observed.heartbeat_unix_ms > original.heartbeat_unix_ms);
                    assert_eq!(observed, expected);
                    return observed;
                }
                assert!(
                    Instant::now() < deadline,
                    "daemon did not settle the old unadmitted lease: {observed:?}\n{}",
                    std::fs::read_to_string(fixture.root.path().join("daemon.log")).unwrap()
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        /// Run the actual automatic scan, real sibling CLI and exclusive
        /// journal owner without a configured worker or any transport success.
        #[test]
        fn pre_admission_daemon_settles_dead_owners_and_retries_a_held_gate_after_restart() {
            assert!(
                rchd_binary_path().with_file_name("rch").is_file(),
                "build the real rch CLI in the same target directory before this test"
            );
            let mut fixture = Fixture::new();
            stop_daemon(&mut fixture);
            let transport_bin = fixture.root.path().join("transport-bin");
            std::fs::create_dir(&transport_bin).unwrap();
            for name in ["ssh", "rsync"] {
                let executable = transport_bin.join(name);
                std::fs::write(
                    &executable,
                    "#!/bin/sh\nprintf '%s\\n' \"$0\" >> \"$RCH_TEST_TRANSPORT_SENTINEL\"\nexit 97\n",
                )
                .unwrap();
                std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
            }

            let original = old_dead_pre_admission_lease(&fixture);
            let path = fixture.write_lease(&original);
            let busy = old_dead_pre_admission_lease(&fixture);
            let busy_path = fixture.write_lease(&busy);
            let busy_bytes = std::fs::read(&busy_path).unwrap();
            let gate = JobJournalGate::try_acquire(&busy_path).unwrap().unwrap();
            let mut protected = Vec::new();
            for case in [
                "live",
                "unknown-owner",
                "recent",
                "worker-only",
                "unknown-field",
            ] {
                let mut lease = old_dead_pre_admission_lease(&fixture);
                match case {
                    "live" => {
                        lease.wrapper_pid = std::process::id();
                        lease.process_birth = Some(current_process_identity().unwrap());
                    }
                    "unknown-owner" => {
                        lease.wrapper_pid = std::process::id();
                        lease.process_birth = None;
                        lease.process_start_ticks = None;
                        lease.boot_id = None;
                    }
                    "recent" => {
                        lease.heartbeat_unix_ms =
                            u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
                    }
                    "worker-only" => lease.worker_id = Some("unconfirmed-worker".into()),
                    "unknown-field" => {}
                    _ => unreachable!(),
                }
                let protected_path = fixture.write_lease(&lease);
                let mut document = serde_json::to_value(&lease).unwrap();
                if case == "unknown-field" {
                    document["future_custody"] = json!({"retain": ["original evidence"]});
                }
                let bytes = serde_json::to_vec(&document).unwrap();
                std::fs::write(&protected_path, &bytes).unwrap();
                protected.push((case, protected_path, bytes));
            }

            fixture.daemon =
                spawn_workerless_pre_admission_daemon(fixture.root.path(), &fixture.socket);
            fixture.wait_ready();
            let settled = wait_pre_admission_settlement(&fixture, &path, &original);
            let settled_bytes = std::fs::read(&path).unwrap();
            let log_path = fixture.root.path().join("daemon.log");
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let log = std::fs::read_to_string(&log_path).unwrap();
                if log.lines().any(|line| {
                    line.contains(&busy.identity.local_wrapper_id)
                        && line.contains(
                            "Job journal is busy; deferring automatic recovery until the next scan",
                        )
                }) {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "held gate was never observed: {log}"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(std::fs::read(&busy_path).unwrap(), busy_bytes);
            for (case, protected_path, bytes) in &protected {
                assert_eq!(std::fs::read(protected_path).unwrap(), *bytes, "{case}");
            }

            stop_daemon(&mut fixture);
            drop(gate);
            fixture.daemon =
                spawn_workerless_pre_admission_daemon(fixture.root.path(), &fixture.socket);
            fixture.wait_ready();
            wait_pre_admission_settlement(&fixture, &busy_path, &busy);
            // Completion of the formerly contended journal proves the new
            // daemon's immediate scan ran; the settled predecessor is intact.
            assert_eq!(std::fs::read(&path).unwrap(), settled_bytes);
            for (case, protected_path, bytes) in &protected {
                assert_eq!(std::fs::read(protected_path).unwrap(), *bytes, "{case}");
            }
            assert!(!fixture.root.path().join("transport-attempted").exists());

            stop_daemon(&mut fixture);
            let mut aged = settled;
            aged.heartbeat_unix_ms =
                u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap() - 2_000;
            write_private_lease(&path, &aged);
            let aged_bytes = std::fs::read(&path).unwrap();
            let preview =
                prune_job_leases(path.parent().unwrap(), Duration::from_secs(1), false).unwrap();
            assert!(
                preview
                    .candidates
                    .contains(&original.identity.local_wrapper_id)
            );
            assert!(preview.reclaimed.is_empty());
            assert_eq!(std::fs::read(&path).unwrap(), aged_bytes);
            for (case, protected_path, bytes) in &protected {
                let wrapper = protected_path.file_stem().unwrap().to_str().unwrap();
                assert!(
                    !preview
                        .candidates
                        .iter()
                        .any(|candidate| candidate == wrapper),
                    "{case}"
                );
                assert_eq!(std::fs::read(protected_path).unwrap(), *bytes, "{case}");
            }
        }

        /// Real daemon, CLI, admission, durable history and kernel process
        /// identities; deterministic mock worker health and injected worker
        /// settlement. The source/activity-lock proof itself belongs to the
        /// worker protocol tests, not this local process integration fixture.
        #[test]
        fn interrupted_wrappers_automatically_restore_admission_after_worker_settlement() {
            for (phase, signal, daemon_completed) in [
                ("execute", Signal::SIGTERM, true),
                ("execute", Signal::SIGKILL, false),
                ("finalize", Signal::SIGINT, true),
            ] {
                let (mut fixture, worker) = fixture();
                let owner = OwnedChild(Some(
                    // Explicitly reset signals inherited from a detached test
                    // runner. env execs cat, preserving this owned PID/birth.
                    Command::new("/usr/bin/env")
                        .args(["--default-signal=INT,TERM", "/bin/cat"])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                        .unwrap(),
                ));
                let pid = owner.id();
                let ProcessObservation::Present(birth) = observe_process(pid) else {
                    panic!("owned wrapper must have an observable kernel birth identity");
                };
                let now = chrono::Utc::now().timestamp_millis() as u64;
                let mut lease = DurableJobLease::new(
                    JobIdentity::new_local(),
                    pid,
                    None,
                    None,
                    now - 60_000,
                    false,
                    false,
                    "blake3:interrupted-process-integration".into(),
                );
                lease.process_birth = Some(birth);
                let wrapper = lease.identity.local_wrapper_id.clone();
                let admitted = selection(&fixture, PROJECT, &wrapper, pid);
                assert!(admitted.worker.is_some(), "{admitted:?}");
                let build = admitted.build_id.unwrap();
                lease.admit(build, WORKER.into(), now - 60_000);
                lease.phase = phase.into();
                let project = fixture.root.path().join("project");
                let source = project.join("source.c");
                let artifact = project.join("build/app");
                std::fs::write(&source, b"original source").unwrap();
                std::fs::write(&artifact, b"original artifact").unwrap();
                let transfer = TransferConfig::default();
                let identity = "0123456789abcdef0123456789abcdef";
                lease.recovery = Some(json!({
                    "version": 2, "wrapper_id": wrapper, "build_id": build,
                    "worker": worker, "identity": identity,
                    "completion": format!("{}/recovery-{build}-{identity}.done", transfer.remote_base.trim_end_matches('/')),
                    "source_roots": ["/owned/project"], "source_authority_namespace": "current",
                    "pair": null, "retire_root": null, "transfer": transfer,
                    "project_root": project, "kind": CompilationKind::Make,
                    "expected_triple": "x86_64-unknown-linux-gnu", "pinned_triple": null,
                    "allow_foreign": false, "package_archive": false,
                    "phases": [], "exit_code": null, "returned": null,
                    "prepared": true, "execution_started": true, "preparation_cancelled": false,
                    "sources_released": false, "pair_released": true, "tree_retired": true,
                    "source_cancellation_settled": false, "retired": false,
                }));
                let path = fixture
                    .root
                    .path()
                    .join("state/job-leases")
                    .join(format!("{wrapper}.json"));
                write_private_lease(&path, &lease);
                assert_fenced(&fixture, 6);

                // A stale heartbeat is not enough to take over a live owner.
                restart_daemon(&mut fixture);
                assert_eq!(read_lease(&path), lease);
                assert_fenced(&fixture, 6);

                // Own the test's mutation boundary across the unresolved
                // restart; an automatic recovery cannot race the subsequently
                // injected worker receipt or change custody underneath it.
                let gate = JobJournalGate::try_acquire(&path).unwrap().unwrap();
                owner.signal(signal);
                assert_eq!(owner.finish().status.signal(), Some(signal as i32));
                if !daemon_completed {
                    let failed = fixture
                        .cli(&["jobs", "cancel", &wrapper, "--timeout-secs", "1"])
                        .finish();
                    assert!(!failed.status.success(), "{failed:?}");
                    assert_eq!(read_lease(&path), lease);
                    assert_fenced(&fixture, 6);
                }
                restart_daemon(&mut fixture);
                assert_eq!(read_lease(&path), lease);
                assert_fenced(&fixture, 6);
                if daemon_completed {
                    // Reproduce the report's zero-active/eight-free state
                    // after restart. Source fences are a transient scheduling
                    // cache; the durable reservation above is what a restart
                    // must restore until an exact release is acknowledged.
                    release(&fixture, build, &wrapper, 130);
                    assert!(
                        admission_snapshot(&fixture.socket)
                            .active_build_ids
                            .is_empty()
                    );
                }
                let available_slots = if daemon_completed { 8 } else { 6 };
                assert_fenced(&fixture, available_slots);
                let cancellation = fixture
                    .cli(&["jobs", "cancel", &wrapper, "--timeout-secs", "1"])
                    .finish();
                if daemon_completed {
                    assert!(cancellation.status.success(), "{cancellation:?}");
                    let report: Value = serde_json::from_slice(&cancellation.stdout).unwrap();
                    let report = report.get("data").unwrap_or(&report);
                    assert_eq!(report["terminal_acknowledged"], false, "{report}");
                } else {
                    assert!(!cancellation.status.success(), "{cancellation:?}");
                }
                assert_eq!(read_lease(&path), lease);
                assert_fenced(&fixture, available_slots);

                stop_daemon(&mut fixture);
                // Explicit worker-side settlement fixture, not proof inferred
                // from elapsed time, wrapper death, or the daemon's free slots.
                let mut settled = lease.clone();
                let recipe = settled.recovery.as_mut().unwrap();
                for field in ["sources_released", "source_cancellation_settled", "retired"] {
                    recipe[field] = json!(true);
                }
                recipe["exit_code"] = json!(143);
                recipe["returned"] = json!(143);
                write_private_lease(&path, &settled);
                let log_path = fixture.root.path().join("daemon.log");
                let previous_log_len = std::fs::read_to_string(&log_path).unwrap().len();
                fixture.daemon = spawn_mock_worker_daemon(fixture.root.path(), &fixture.socket);
                fixture.wait_ready();
                wait_mock_worker_ready(&fixture);
                let incarnation = admission_snapshot(&fixture.socket).daemon_incarnation;

                // Start with a real contended journal, and observe the actual
                // recovery child being reaped before releasing it. Restarting
                // after this point would erase the ten-minute failure backoff
                // that this regression must distinguish from a normal deferral.
                let deadline = Instant::now() + Duration::from_secs(10);
                loop {
                    let log = std::fs::read_to_string(&log_path).unwrap();
                    if log[previous_log_len..].lines().any(|line| {
                        line.contains(&wrapper)
                            && line.contains(
                                "Job journal is busy; deferring automatic recovery until the next scan",
                            )
                    }) {
                        break;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "automatic recovery never observed the held journal gate: {log}"
                    );
                    std::thread::sleep(Duration::from_millis(20));
                }
                assert_eq!(read_lease(&path), settled);
                if !daemon_completed {
                    assert_fenced(&fixture, 6);
                }
                drop(gate);

                // Keep the production thirty-second scan interval. A real
                // failure's ten-minute backoff cannot satisfy this deadline.
                let deadline = Instant::now() + Duration::from_secs(45);
                let recovered = loop {
                    let observed = read_lease(&path);
                    if observed.terminal_acknowledged {
                        break observed;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "automatic recovery did not retry after journal contention for {phase}/{signal:?}: {observed:?}\n{}",
                        std::fs::read_to_string(&log_path).unwrap()
                    );
                    std::thread::sleep(Duration::from_millis(20));
                };
                assert_eq!(recovered.identity, lease.identity);
                assert_eq!(recovered.owner_identity(), lease.owner_identity());
                assert_eq!(recovered.wrapper_pid, pid);
                assert_eq!(recovered.command_fingerprint, lease.command_fingerprint);
                assert_eq!(
                    admission_snapshot(&fixture.socket).daemon_incarnation,
                    incarnation,
                    "the same daemon must retry contention without a restart"
                );
                assert_eq!(recovered.exit_code, Some(143));
                assert_eq!(
                    recovered.recovery.as_ref().unwrap()["daemon_exit_code"],
                    if daemon_completed { 130 } else { 143 }
                );
                assert!(
                    admission_snapshot(&fixture.socket)
                        .active_build_ids
                        .is_empty()
                );

                // Inspection is insufficient: create a new actual reservation
                // for this exact project, then verify its competitor is fenced.
                let next_wrapper = JobIdentity::new_local().local_wrapper_id;
                let successor = selection(&fixture, PROJECT, &next_wrapper, std::process::id());
                assert!(successor.worker.is_some(), "{successor:?}");
                assert_eq!(successor.worker.as_ref().unwrap().id.as_str(), WORKER);
                assert_fenced(&fixture, 6);
                let next_build = successor.build_id.unwrap();
                release(&fixture, next_build, &next_wrapper, 0);
                release(&fixture, next_build, &next_wrapper, 0);
                let control_wrapper = JobIdentity::new_local().local_wrapper_id;
                let control = selection(
                    &fixture,
                    "other-project",
                    &control_wrapper,
                    std::process::id(),
                );
                assert!(control.worker.is_some(), "{control:?}");
                let selected = control.worker.as_ref().unwrap();
                assert_eq!(selected.reserved_slots, Some(2));
                assert_eq!(selected.slots_available, 6);
                release(&fixture, control.build_id.unwrap(), &control_wrapper, 0);
                assert_eq!(std::fs::read(source).unwrap(), b"original source");
                assert_eq!(std::fs::read(artifact).unwrap(), b"original artifact");
            }
        }
    }
}

/// Parse JSON response and extract a field
fn get_json_field(json: &str, field: &str) -> Option<String> {
    // Simple JSON field extraction without full parsing
    let pattern = format!("\"{}\":", field);
    if let Some(start) = json.find(&pattern) {
        let rest = &json[start + pattern.len()..];
        let rest = rest.trim_start();

        if let Some(rest) = rest.strip_prefix('"') {
            // String value
            if let Some(end) = rest.find('"') {
                return Some(rest[..end].to_string());
            }
        } else {
            // Non-string value (number, boolean, etc.)
            let end = rest.find([',', '}', ']']).unwrap_or(rest.len());
            return Some(rest[..end].trim().to_string());
        }
    }
    None
}

#[test]
fn test_daemon_startup_creates_socket() -> HarnessResult<()> {
    let _guard = rch_common::test_guard!();
    let harness = TestHarnessBuilder::new("daemon_startup_socket")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rchd_binary(rchd_binary_path())
        .build()?;

    // Create minimal workers config
    let workers_config = r#"
[[workers]]
id = "test-worker"
host = "localhost"
user = "test"
total_slots = 4
"#;
    harness.create_workers_config(workers_config)?;

    // Create socket path in test directory
    let socket_path = harness.socket_path("rchd.sock");

    // Start daemon with custom socket
    let socket_arg = socket_path.to_string_lossy().to_string();
    let pid = harness.start_daemon(&["--socket", &socket_arg, "--foreground"])?;

    harness
        .logger
        .info(format!("Daemon started with PID: {}", pid));

    // Wait for socket to be created
    harness.wait_for_socket(&socket_path, Duration::from_secs(10))?;

    harness.assert(socket_path.exists(), "Socket file should exist")?;

    harness.mark_passed();
    Ok(())
}

#[test]
fn test_daemon_health_endpoint() -> HarnessResult<()> {
    let _guard = rch_common::test_guard!();
    let harness = TestHarnessBuilder::new("daemon_health")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rchd_binary(rchd_binary_path())
        .build()?;

    // Create minimal workers config
    let workers_config = r#"
[[workers]]
id = "test-worker"
host = "localhost"
user = "test"
total_slots = 4
"#;
    harness.create_workers_config(workers_config)?;

    // Create socket path
    let socket_path = harness.socket_path("rchd.sock");
    let socket_arg = socket_path.to_string_lossy().to_string();

    // Start daemon
    harness.start_daemon(&["--socket", &socket_arg, "--foreground"])?;

    // Wait for socket
    harness.wait_for_socket(&socket_path, Duration::from_secs(10))?;

    // Send health check request
    let response = send_request(&socket_path, "GET /health")
        .map_err(rch_common::e2e::harness::HarnessError::Io)?;

    harness
        .logger
        .info(format!("Health response: {}", response));

    // Verify health response contains expected fields
    let status = get_json_field(&response, "status");
    harness.assert(
        status == Some("healthy".to_string()),
        &format!("Health status should be 'healthy', got: {:?}", status),
    )?;

    let version = get_json_field(&response, "version");
    harness.assert(version.is_some(), "Health response should include version")?;

    let uptime = get_json_field(&response, "uptime_seconds");
    harness.assert(
        uptime.is_some(),
        "Health response should include uptime_seconds",
    )?;

    harness.mark_passed();
    Ok(())
}

#[test]
fn test_daemon_ready_endpoint() -> HarnessResult<()> {
    let _guard = rch_common::test_guard!();
    let harness = TestHarnessBuilder::new("daemon_ready")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rchd_binary(rchd_binary_path())
        .build()?;

    // Create workers config
    let workers_config = r#"
[[workers]]
id = "test-worker"
host = "localhost"
user = "test"
total_slots = 4
"#;
    harness.create_workers_config(workers_config)?;

    // Create socket path
    let socket_path = harness.socket_path("rchd.sock");
    let socket_arg = socket_path.to_string_lossy().to_string();

    // Start daemon
    harness.start_daemon(&["--socket", &socket_arg, "--foreground"])?;

    // Wait for socket
    harness.wait_for_socket(&socket_path, Duration::from_secs(10))?;

    // Send ready check request
    let response = send_request(&socket_path, "GET /ready")
        .map_err(rch_common::e2e::harness::HarnessError::Io)?;

    harness.logger.info(format!("Ready response: {}", response));

    // Verify ready response structure
    let status = get_json_field(&response, "status");
    harness.assert(
        status.is_some(),
        "Ready response should include status field",
    )?;

    let workers_available = get_json_field(&response, "workers_available");
    harness.assert(
        workers_available.is_some(),
        "Ready response should include workers_available field",
    )?;

    harness.mark_passed();
    Ok(())
}

#[test]
fn test_daemon_status_endpoint() -> HarnessResult<()> {
    let _guard = rch_common::test_guard!();
    let harness = TestHarnessBuilder::new("daemon_status")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rchd_binary(rchd_binary_path())
        .build()?;

    // Create workers config
    let workers_config = r#"
[[workers]]
id = "test-worker-1"
host = "localhost"
user = "test"
total_slots = 4

[[workers]]
id = "test-worker-2"
host = "remote.example.com"
user = "builder"
total_slots = 8
"#;
    harness.create_workers_config(workers_config)?;

    // Create socket path
    let socket_path = harness.socket_path("rchd.sock");
    let socket_arg = socket_path.to_string_lossy().to_string();

    // Start daemon
    harness.start_daemon(&["--socket", &socket_arg, "--foreground"])?;

    // Wait for socket
    harness.wait_for_socket(&socket_path, Duration::from_secs(10))?;

    // Send status request
    let response = send_request(&socket_path, "GET /status")
        .map_err(rch_common::e2e::harness::HarnessError::Io)?;

    harness
        .logger
        .info(format!("Status response: {}", response));

    // Verify status response contains daemon info
    harness.assert(
        response.contains("\"daemon\""),
        "Status should contain daemon section",
    )?;
    harness.assert(
        response.contains("\"workers\""),
        "Status should contain workers section",
    )?;
    harness.assert(
        response.contains("\"pid\""),
        "Status should contain daemon PID",
    )?;
    harness.assert(
        response.contains("\"version\""),
        "Status should contain daemon version",
    )?;

    harness.mark_passed();
    Ok(())
}

#[test]
fn test_daemon_budget_endpoint() -> HarnessResult<()> {
    let _guard = rch_common::test_guard!();
    let harness = TestHarnessBuilder::new("daemon_budget")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rchd_binary(rchd_binary_path())
        .build()?;

    // Create workers config
    let workers_config = r#"
[[workers]]
id = "test-worker"
host = "localhost"
user = "test"
total_slots = 4
"#;
    harness.create_workers_config(workers_config)?;

    // Create socket path
    let socket_path = harness.socket_path("rchd.sock");
    let socket_arg = socket_path.to_string_lossy().to_string();

    // Start daemon
    harness.start_daemon(&["--socket", &socket_arg, "--foreground"])?;

    // Wait for socket
    harness.wait_for_socket(&socket_path, Duration::from_secs(10))?;

    // Send budget request
    let response = send_request(&socket_path, "GET /budget")
        .map_err(rch_common::e2e::harness::HarnessError::Io)?;

    harness
        .logger
        .info(format!("Budget response: {}", response));

    // Budget endpoint should return a valid JSON response
    harness.assert(
        response.starts_with('{') && response.ends_with('}'),
        "Budget response should be valid JSON object",
    )?;

    harness.mark_passed();
    Ok(())
}

#[test]
fn test_daemon_graceful_shutdown() -> HarnessResult<()> {
    let _guard = rch_common::test_guard!();
    let harness = TestHarnessBuilder::new("daemon_shutdown")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rchd_binary(rchd_binary_path())
        .build()?;

    // Create workers config
    let workers_config = r#"
[[workers]]
id = "test-worker"
host = "localhost"
user = "test"
total_slots = 4
"#;
    harness.create_workers_config(workers_config)?;

    // Create socket path
    let socket_path = harness.socket_path("rchd.sock");
    let socket_arg = socket_path.to_string_lossy().to_string();

    // Start daemon
    harness.start_daemon(&["--socket", &socket_arg, "--foreground"])?;

    // Wait for socket
    harness.wait_for_socket(&socket_path, Duration::from_secs(10))?;

    // Verify daemon is healthy first
    let health_response = send_request(&socket_path, "GET /health")
        .map_err(rch_common::e2e::harness::HarnessError::Io)?;
    harness.assert(
        health_response.contains("healthy"),
        "Daemon should be healthy before shutdown",
    )?;

    // The graceful-shutdown CONTRACT: /shutdown refuses while
    // admission is open (shutdown_blocked), and proceeds only after
    // the admission barrier is raised and no builds are active. Pin
    // both halves.
    let premature = send_request(&socket_path, "POST /shutdown")
        .map_err(rch_common::e2e::harness::HarnessError::Io)?;
    harness
        .logger
        .info(format!("Premature shutdown response: {}", premature));
    harness.assert(
        !premature.contains("\"status\":\"shutting_down\""),
        "Shutdown without a maintenance fence must be refused",
    )?;

    // Raise the admission barrier (the restart/shutdown precondition).
    let fence = acquire_maintenance(&socket_path);

    // Send shutdown request (now permitted: admission closed, idle).
    let shutdown_response = send_request(&socket_path, &format!("POST /shutdown?{fence}"))
        .map_err(rch_common::e2e::harness::HarnessError::Io)?;

    harness
        .logger
        .info(format!("Shutdown response: {}", shutdown_response));

    // Verify shutdown response
    harness.assert(
        shutdown_response.contains("shutting_down"),
        "Shutdown response should indicate shutting_down status",
    )?;

    // Wait a bit for the daemon to shut down
    std::thread::sleep(Duration::from_millis(500));

    // Socket should eventually become unavailable
    // Try to connect - it should fail after shutdown
    harness.wait_for(
        "daemon to shut down",
        Duration::from_secs(5),
        Duration::from_millis(200),
        || {
            // Try to send a request - if it fails, daemon has shut down
            send_request(&socket_path, "GET /health").is_err()
        },
    )?;

    harness.mark_passed();
    Ok(())
}

#[test]
fn test_daemon_metrics_endpoint() -> HarnessResult<()> {
    let _guard = rch_common::test_guard!();
    let harness = TestHarnessBuilder::new("daemon_metrics")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rchd_binary(rchd_binary_path())
        .build()?;

    // Create workers config
    let workers_config = r#"
[[workers]]
id = "test-worker"
host = "localhost"
user = "test"
total_slots = 4
"#;
    harness.create_workers_config(workers_config)?;

    // Create socket path
    let socket_path = harness.socket_path("rchd.sock");
    let socket_arg = socket_path.to_string_lossy().to_string();

    // Start daemon
    harness.start_daemon(&["--socket", &socket_arg, "--foreground"])?;

    // Wait for socket
    harness.wait_for_socket(&socket_path, Duration::from_secs(10))?;

    // Send metrics request
    let response = send_request(&socket_path, "GET /metrics")
        .map_err(rch_common::e2e::harness::HarnessError::Io)?;

    harness.logger.info(format!(
        "Metrics response (first 500 chars): {}",
        &response[..response.len().min(500)]
    ));

    // Metrics should be in Prometheus format (text/plain)
    // Should contain standard metric comments or metric lines
    harness.assert(!response.is_empty(), "Metrics response should not be empty")?;

    harness.mark_passed();
    Ok(())
}

#[test]
fn test_daemon_unknown_endpoint_error() -> HarnessResult<()> {
    let _guard = rch_common::test_guard!();
    let harness = TestHarnessBuilder::new("daemon_unknown_endpoint")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rchd_binary(rchd_binary_path())
        .build()?;

    // Create workers config
    let workers_config = r#"
[[workers]]
id = "test-worker"
host = "localhost"
user = "test"
total_slots = 4
"#;
    harness.create_workers_config(workers_config)?;

    // Create socket path
    let socket_path = harness.socket_path("rchd.sock");
    let socket_arg = socket_path.to_string_lossy().to_string();

    // Start daemon
    harness.start_daemon(&["--socket", &socket_arg, "--foreground"])?;

    // Wait for socket
    harness.wait_for_socket(&socket_path, Duration::from_secs(10))?;

    // Send request to unknown endpoint - this may cause connection to close with error
    let result = send_request(&socket_path, "GET /nonexistent");

    // Either an error response or connection drop is acceptable
    harness
        .logger
        .info(format!("Unknown endpoint result: {:?}", result));

    // The test passes as long as the daemon doesn't crash
    // Send a follow-up health check to verify daemon is still running
    let health_result = send_request(&socket_path, "GET /health");
    harness.assert(
        health_result.is_ok(),
        "Daemon should still be running after unknown endpoint request",
    )?;

    harness.mark_passed();
    Ok(())
}

#[test]
fn test_daemon_config_fixture_integration() -> HarnessResult<()> {
    let _guard = rch_common::test_guard!();
    use rch_common::e2e::fixtures::{WorkerFixture, WorkersFixture};

    let harness = TestHarnessBuilder::new("daemon_config_fixture")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rchd_binary(rchd_binary_path())
        .build()?;

    // Use fixtures to generate config
    let socket_path = harness.socket_path("rchd.sock");
    let _daemon_config = DaemonConfigFixture::minimal(&socket_path);

    // Create workers using WorkersFixture
    let fixture_worker = WorkerFixture {
        id: "fixture-worker".to_string(),
        host: "fixture-host".to_string(),
        user: "builder".to_string(),
        identity_file: "~/.ssh/id_rsa".to_string(),
        total_slots: 8,
        priority: 100,
    };
    let workers_fixture = WorkersFixture::empty().add_worker(fixture_worker);

    // Write the workers config using fixture
    let workers_toml = workers_fixture.to_toml();
    harness.create_workers_config(&workers_toml)?;

    // Start daemon with socket from fixture config
    let socket_arg = socket_path.to_string_lossy().to_string();

    harness.start_daemon(&["--socket", &socket_arg, "--foreground"])?;

    // Wait for socket
    harness.wait_for_socket(&socket_path, Duration::from_secs(10))?;

    // Verify daemon is running with our fixture config
    let status = send_request(&socket_path, "GET /status")
        .map_err(rch_common::e2e::harness::HarnessError::Io)?;

    harness.assert(
        status.contains("fixture-worker"),
        "Status should contain the fixture worker ID",
    )?;

    harness.mark_passed();
    Ok(())
}

/// bd-b4hrx: a daemon started by a test harness must not outlive the process
/// that owns it. A stand-in owner (`sleep 3`) is named in
/// RCH_EXIT_WITH_PARENT_PID; once it exits, rchd must stop on its own.
#[test]
fn test_daemon_exits_when_its_owning_process_dies() -> HarnessResult<()> {
    let _guard = rch_common::test_guard!();
    let harness = TestHarnessBuilder::new("daemon_exit_with_owner")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rchd_binary(rchd_binary_path())
        .build()?;
    harness.create_workers_config(
        "[[workers]]\nid = \"test-worker\"\nhost = \"localhost\"\nuser = \"test\"\ntotal_slots = 4\n",
    )?;
    let mut owner = std::process::Command::new("sleep")
        .arg("3")
        .spawn()
        .expect("spawn stand-in owner");
    let socket_path = harness.socket_path("rchd.sock");
    let socket_arg = socket_path.to_string_lossy().to_string();
    let workers = harness.test_dir().join("config").join("workers.toml");
    let workers_arg = workers.to_string_lossy().to_string();
    let env = std::collections::HashMap::from([(
        "RCH_EXIT_WITH_PARENT_PID".to_string(),
        owner.id().to_string(),
    )]);
    let started = harness
        .spawn_process(
            "daemon",
            &rchd_binary_path(),
            [
                "--workers-config",
                workers_arg.as_str(),
                "--socket",
                socket_arg.as_str(),
                "--foreground",
            ],
            Some(&env),
        )
        .and_then(|pid| {
            harness.wait_for_socket(&socket_path, Duration::from_secs(10))?;
            Ok(pid)
        });
    // Reap the owner on every path, so it is truly gone (not a zombie).
    owner.wait().expect("stand-in owner exits");
    let pid = started?;

    // The daemon is this test's child, so once it exits it lingers as a zombie
    // until reaped: treat a missing process or state Z as exited.
    let exited = || {
        std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", &pid.to_string()])
            .output()
            .map(|out| {
                let stat = String::from_utf8_lossy(&out.stdout);
                stat.trim().is_empty() || stat.trim_start().starts_with('Z')
            })
            .unwrap_or(false)
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !exited() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(200));
    }
    harness.assert(
        exited(),
        "rchd kept running after its owning process exited",
    )?;
    harness.mark_passed();
    Ok(())
}
