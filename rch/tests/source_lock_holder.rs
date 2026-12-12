//! Process-level regressions for the exact embedded holder and claim-registry scripts.
//! Uses real kernel advisory locks, SHA-256 digests, and the compiled `rch-wkr` binary;
//! no daemon or SSH fleet is contacted.
#![cfg(unix)]

use std::fmt::Write as _;
use std::fs::File;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use rustix::fs::{FlockOperation, flock};
use sha2::{Digest as _, Sha256};

/// RAII child-process guard so assertion panics never leak background holders or sleep descendants.
struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_mut(&mut self) -> &mut Child {
        self.0.as_mut().expect("child already reaped")
    }

    fn wait(mut self) -> std::io::Result<std::process::ExitStatus> {
        self.0.take().expect("child already reaped").wait()
    }

    fn wait_with_output(mut self) -> std::io::Result<Output> {
        self.0
            .take()
            .expect("child already reaped")
            .wait_with_output()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn worker_binary() -> PathBuf {
    static WORKER: OnceLock<PathBuf> = OnceLock::new();
    WORKER
        .get_or_init(|| {
            if std::env::var_os("RCH_WKR_BIN").is_none() {
                let exe = std::env::current_exe().expect("locate current test executable");
                if let Some(profile_dir) = exe
                    .ancestors()
                    .skip(1)
                    .take(5)
                    .find(|dir| {
                        matches!(
                            dir.file_name().and_then(|n| n.to_str()),
                            Some("deps" | "build")
                        )
                    })
                    .and_then(Path::parent)
                {
                    let expected =
                        profile_dir.join(format!("rch-wkr{}", std::env::consts::EXE_SUFFIX));
                    if !expected.is_file() {
                        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
                            .parent()
                            .expect("workspace root");
                        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
                        let mut cmd = Command::new(cargo);
                        cmd.args(["build", "--locked", "-p", "rch-wkr", "--bin", "rch-wkr"])
                            .current_dir(root);
                        if let Some(profile_name) = profile_dir.file_name().and_then(|n| n.to_str())
                        {
                            match profile_name {
                                "debug" => {}
                                "release" => {
                                    cmd.arg("--release");
                                }
                                other => {
                                    cmd.args(["--profile", other]);
                                }
                            }
                        }
                        if let Some(parent) = profile_dir.parent() {
                            if parent.join("CACHEDIR.TAG").is_file() {
                                cmd.arg("--target-dir").arg(parent);
                            } else if let Some(grandparent) = parent.parent()
                                && grandparent.join("CACHEDIR.TAG").is_file()
                                && let Some(triple) = parent.file_name().and_then(|n| n.to_str())
                            {
                                cmd.arg("--target-dir")
                                    .arg(grandparent)
                                    .args(["--target", triple]);
                            } else {
                                cmd.arg("--target-dir").arg(parent);
                            }
                        }
                        let status = cmd.status().expect("build rch-wkr for holder tests");
                        assert!(status.success(), "cargo build -p rch-wkr failed: {status}");
                    }
                }
            }
            rch_common::testing::worker_binary()
        })
        .clone()
}

fn quote(value: &str) -> String {
    shell_escape::escape(value.into()).into_owned()
}

fn holder_script() -> String {
    format!(
        "{}\n{}",
        rch_common::wkr_locate::WKR_LOCATE_SHELL,
        include_str!("../src/hook/source_lock_holder.sh")
    )
}

fn registry_script() -> String {
    format!(
        "set -eu\n{}\n{}\n{}",
        rch_common::stale_target_reap::SOURCE_CLAIM_RECORD_HELPERS,
        rch_common::wkr_locate::WKR_LOCATE_SHELL,
        include_str!("../src/hook/source_claim_registry.sh")
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(bytes) {
        write!(&mut out, "{b:02x}").unwrap();
    }
    out
}

fn roots_body(roots: &[PathBuf]) -> Vec<u8> {
    let mut out = String::new();
    for root in roots {
        out.push_str(root.to_str().expect("utf-8 root"));
        out.push('\n');
    }
    out.into_bytes()
}

fn is_exclusively_locked_by_other(path: &Path) -> bool {
    let file = File::options()
        .read(true)
        .write(true)
        .open(path)
        .expect("open lock file for probe");
    match flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {
            let _ = flock(&file, FlockOperation::Unlock);
            false
        }
        Err(_) => true,
    }
}

fn assert_locked(path: &Path) {
    assert!(
        is_exclusively_locked_by_other(path),
        "expected advisory kernel lock to be held on {}",
        path.display()
    );
}

fn assert_released(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if !is_exclusively_locked_by_other(path) {
            return;
        }
        thread::sleep(Duration::from_millis(15));
    }
    panic!(
        "expected advisory kernel lock to be released on {}",
        path.display()
    );
}

fn read_until_marker(
    mut reader: impl std::io::Read + Send + 'static,
    buf: &mut Vec<u8>,
    marker: &[u8],
    timeout: Duration,
) {
    let (tx, rx) = mpsc::channel::<std::io::Result<Vec<u8>>>();
    thread::spawn(move || {
        let mut chunk = [0u8; 256];
        let mut receiver_open = true;
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if receiver_open && tx.send(Ok(chunk[..n].to_vec())).is_err() {
                        // Keep draining stdout to EOF so post-marker writes never hit SIGPIPE.
                        receiver_open = false;
                    }
                }
                Err(err) => {
                    if receiver_open {
                        let _ = tx.send(Err(err));
                    }
                    break;
                }
            }
        }
    });

    let deadline = Instant::now() + timeout;
    while !buf.windows(marker.len()).any(|w| w == marker) {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            panic!(
                "timed out waiting for marker {:?}; captured so far: {:?}",
                String::from_utf8_lossy(marker),
                String::from_utf8_lossy(buf)
            );
        };
        match rx.recv_timeout(remaining) {
            Ok(Ok(bytes)) => buf.extend_from_slice(&bytes),
            Ok(Err(err)) => panic!("read error waiting for marker: {err}"),
            Err(mpsc::RecvTimeoutError::Timeout) => panic!(
                "timed out waiting for marker {:?}; captured so far: {:?}",
                String::from_utf8_lossy(marker),
                String::from_utf8_lossy(buf)
            ),
            Err(mpsc::RecvTimeoutError::Disconnected) => panic!(
                "EOF before marker {:?}; captured: {:?}",
                String::from_utf8_lossy(marker),
                String::from_utf8_lossy(buf)
            ),
        }
    }
}

fn flock_cli_available() -> bool {
    Command::new("flock")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[test]
fn holder_missing_or_incompatible_worker_refuses_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let shim = holder_script();

    let expectations = [
        ("1", "RCH_SOURCE_LOCK_UNAVAILABLE"),
        ("--rch-session", "RCH_SOURCE_LOCK_LIVENESS_UNAVAILABLE"),
        (
            "--rch-finite-rpc",
            "RCH_SOURCE_ACTIVITY_LIVENESS_UNAVAILABLE",
        ),
    ];

    for (mode, expected_marker) in expectations {
        // Missing worker binary
        let out = Command::new("sh")
            .args(["-c", &shim, "holder-missing", mode, "1"])
            .env("RCH_WKR_BIN", tmp.path().join("no-such-rch-wkr"))
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(73), "mode={mode}");
        assert!(out.stdout.is_empty(), "mode={mode}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_marker),
            "mode={mode} stderr={stderr}"
        );
        assert!(
            stderr.contains("rch-wkr source-lock v1 is required"),
            "mode={mode} stderr={stderr}"
        );

        // Incompatible older worker stub
        let stub = tmp
            .path()
            .join(format!("old-wkr-{}", mode.replace('-', "")));
        std::fs::write(&stub, "#!/bin/sh\necho 'rch-wkr source-lock v0'\n").unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o700)).unwrap();
        let out_old = Command::new("sh")
            .args(["-c", &shim, "holder-old", mode, "1"])
            .env("RCH_WKR_BIN", &stub)
            .output()
            .unwrap();
        assert_eq!(out_old.status.code(), Some(73), "mode={mode}");
        assert!(out_old.stdout.is_empty(), "mode={mode}");
        assert!(
            String::from_utf8_lossy(&out_old.stderr).contains(expected_marker),
            "mode={mode}"
        );
    }
}

#[test]
fn holder_acquires_real_kernel_locks_preserves_fd4_and_releases_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let lock_path = tmp.path().join("source.lock");
    std::fs::write(&lock_path, b"").unwrap();
    let claim_path = tmp.path().join("fd4.claim");
    std::fs::write(&claim_path, b"/workspace/repo\n").unwrap();

    let worker = worker_binary();
    let shim_file = tmp.path().join("holder.sh");
    std::fs::write(&shim_file, holder_script()).unwrap();

    let terminal = "printf '%s\\n' \"$1\"; cat <&4; read -r _line || true; exit 29";
    let bootstrap = format!(
        "exec 3<<'PLAN'\nx {lock}\nPLAN\n\
         exec 4<{claim}\n\
         exec sh {shim} 1 RCH_READY_MARKER {term}",
        lock = lock_path.display(),
        claim = quote(claim_path.to_str().unwrap()),
        shim = quote(shim_file.to_str().unwrap()),
        term = quote(terminal),
    );

    let mut child = ChildGuard::new(
        Command::new("sh")
            .args(["-c", &bootstrap])
            .env("RCH_WKR_BIN", &worker)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn source_lock_holder"),
    );

    let stdout = child.as_mut().stdout.take().unwrap();
    let mut captured = Vec::new();
    read_until_marker(
        stdout,
        &mut captured,
        b"RCH_READY_MARKER\n/workspace/repo\n",
        Duration::from_secs(5),
    );

    // Kernel lock MUST be held exclusively while terminal workload is alive.
    assert_locked(&lock_path);

    // Unblock terminal command via stdin and verify clean exit + lock release.
    child
        .as_mut()
        .stdin
        .take()
        .unwrap()
        .write_all(b"done\n")
        .unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(29));
    assert_released(&lock_path);
}

#[test]
fn holder_session_heartbeats_and_disconnect_reap_descendant_kernel_locks() {
    let tmp = tempfile::tempdir().unwrap();
    let lock_path = tmp.path().join("session.lock");
    std::fs::write(&lock_path, b"").unwrap();

    let worker = worker_binary();
    let shim_file = tmp.path().join("holder.sh");
    std::fs::write(&shim_file, holder_script()).unwrap();

    // Terminal workload spawns a background descendant inheriting the lock fd, then waits for release.
    let terminal = "sleep 30 & printf '%s\\n' \"$1\"; while IFS= read -r line; do \
                    case \"$line\" in RCH_SOURCE_AUTHORITY_RELEASE:*) exit 27;; esac; done; exit 1";
    let inner_program = format!(
        "exec 3<<'PLAN'\nx {lock}\nPLAN\n\
         exec sh {shim} 1 RCH_LOCK_GRANTED {term}",
        lock = lock_path.display(),
        shim = quote(shim_file.to_str().unwrap()),
        term = quote(terminal),
    );
    // Use a 1-second session idle timeout so 4 heartbeats x 400ms (1.6s > 1.0s)
    // genuinely prove that heartbeats extend liveness past the idle timeout.
    let bootstrap = format!(
        "exec 3<<'SESSION'\n{inner_program}\nSESSION\n\
         exec sh {shim} --rch-session 1",
        shim = quote(shim_file.to_str().unwrap()),
    );

    // Case 1: Heartbeats extend liveness past the 1s idle timeout, explicit release exits 27 and reaps descendant lock.
    let mut child = ChildGuard::new(
        Command::new("sh")
            .args(["-c", &bootstrap])
            .env("RCH_WKR_BIN", &worker)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut stdin = child.as_mut().stdin.take().unwrap();
    let stdout = child.as_mut().stdout.take().unwrap();
    let mut captured = Vec::new();
    read_until_marker(
        stdout,
        &mut captured,
        b"RCH_LOCK_GRANTED\n",
        Duration::from_secs(5),
    );
    assert_locked(&lock_path);

    for _ in 0..4 {
        thread::sleep(Duration::from_millis(400));
        stdin.write_all(b"RCH_SOURCE_LOCK_HEARTBEAT\n").unwrap();
        stdin.flush().unwrap();
    }
    assert!(child.as_mut().try_wait().unwrap().is_none());
    stdin
        .write_all(b"RCH_SOURCE_AUTHORITY_RELEASE:abc-123\n")
        .unwrap();
    stdin.flush().unwrap();
    drop(stdin);
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(27));
    assert_released(&lock_path);

    // Case 2: Abrupt EOF without release frame still reaps descendant kernel locks cleanly.
    let mut child2 = ChildGuard::new(
        Command::new("sh")
            .args(["-c", &bootstrap])
            .env("RCH_WKR_BIN", &worker)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdin2 = child2.as_mut().stdin.take().unwrap();
    let stdout2 = child2.as_mut().stdout.take().unwrap();
    let mut captured2 = Vec::new();
    read_until_marker(
        stdout2,
        &mut captured2,
        b"RCH_LOCK_GRANTED\n",
        Duration::from_secs(5),
    );
    assert_locked(&lock_path);
    drop(stdin2);
    let status2 = child2.wait().unwrap();
    assert_ne!(status2.code(), Some(27));
    assert_released(&lock_path);
}

#[test]
fn holder_finite_rpc_preserves_output_and_nonzero_exit() {
    let tmp = tempfile::tempdir().unwrap();
    let worker = worker_binary();
    let shim_file = tmp.path().join("holder.sh");
    std::fs::write(&shim_file, holder_script()).unwrap();

    let bootstrap = format!(
        "exec 3<<'RPC'\nprintf 'finite-rpc-ok\\n'; exit 42\nRPC\n\
         exec sh {shim} --rch-finite-rpc 5000",
        shim = quote(shim_file.to_str().unwrap()),
    );

    let out = Command::new("sh")
        .args(["-c", &bootstrap])
        .env("RCH_WKR_BIN", &worker)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(42),
        "stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"finite-rpc-ok\n");
}

struct RegistryFixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    registry: PathBuf,
    script: PathBuf,
    worker: PathBuf,
    path_env: String,
}

impl RegistryFixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let registry = root.join("registry");
        for sub in ["", "released", "cancelled", "quarantine"] {
            let dir_path = registry.join(sub);
            std::fs::create_dir_all(&dir_path).unwrap();
            std::fs::set_permissions(&dir_path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let script = root.join("registry.sh");
        std::fs::write(&script, registry_script()).unwrap();
        Self {
            _tmp: tmp,
            root,
            registry,
            script,
            worker: worker_binary(),
            path_env: std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
        }
    }

    fn spawn(&self, shell: &str, token: &str, roots: &[PathBuf], op: &str) -> ChildGuard {
        let data = roots_body(roots);
        let digest = sha256_hex(&data);
        let mut child = ChildGuard::new(
            Command::new("flock")
                .args([
                    "--exclusive",
                    "--",
                    self.registry.join(".lock").to_str().unwrap(),
                    shell,
                    self.script.to_str().unwrap(),
                    self.registry.to_str().unwrap(),
                    token,
                    &digest,
                    op,
                ])
                .env("LC_ALL", "C")
                .env("PATH", &self.path_env)
                .env("RCH_WKR_BIN", &self.worker)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn flock registry transaction"),
        );
        child
            .as_mut()
            .stdin
            .take()
            .unwrap()
            .write_all(&data)
            .unwrap();
        child
    }

    fn run(&self, shell: &str, token: &str, roots: &[PathBuf], op: &str) -> Output {
        self.spawn(shell, token, roots, op)
            .wait_with_output()
            .unwrap()
    }
}

#[test]
fn registry_full_lifecycle_overlap_and_cancellation_fence_protocols() {
    if !flock_cli_available() {
        eprintln!(
            "Skipping registry_full_lifecycle_overlap_and_cancellation_fence_protocols: `flock` CLI not installed"
        );
        return;
    }
    for shell in ["/bin/sh", "/bin/bash"] {
        if !Path::new(shell).exists() {
            continue;
        }
        let f = RegistryFixture::new();
        let real = f.root.join("repo");
        std::fs::create_dir_all(real.join("sub")).unwrap();
        let alias = f.root.join("repo-alias");
        std::os::unix::fs::symlink(&real, &alias).unwrap();

        let owner_roots = vec![real.clone()];
        let out = f.run(shell, "a1", &owner_roots, "acquire");
        assert_eq!(
            out.status.code(),
            Some(0),
            "shell={shell} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );

        // Self-recovery succeeds; duplicate acquire fails closed.
        assert_eq!(
            f.run(shell, "a1", &owner_roots, "recover").status.code(),
            Some(0)
        );
        assert_eq!(
            f.run(shell, "a1", &owner_roots, "acquire").status.code(),
            Some(73)
        );

        // Ancestor, child, root `/`, and symlink alias all conflict (75 on try-acquire, 73 on acquire).
        for overlapping in [
            vec![f.root.clone()],
            vec![real.join("sub")],
            vec![PathBuf::from("/")],
            vec![alias.clone()],
            vec![alias.join("sub")],
        ] {
            assert_eq!(
                f.run(shell, "b1", &overlapping, "try-acquire")
                    .status
                    .code(),
                Some(75),
                "overlapping={overlapping:?}"
            );
            assert_eq!(
                f.run(shell, "b1", &overlapping, "acquire").status.code(),
                Some(73),
                "overlapping={overlapping:?}"
            );
        }

        // Disjoint sibling succeeds concurrently.
        let sibling = vec![f.root.join("other-repo")];
        assert_eq!(
            f.run(shell, "c1", &sibling, "try-acquire").status.code(),
            Some(0)
        );
        assert_eq!(
            f.run(shell, "c1", &sibling, "release").status.code(),
            Some(0)
        );

        // Cancel -> still blocks contenders -> finish-cancel -> cancelled receipt -> contender succeeds.
        let cancel = f.run(shell, "a1", &owner_roots, "cancel");
        assert_eq!(cancel.status.code(), Some(0));
        assert_eq!(cancel.stdout, b"owned");
        assert_eq!(
            f.run(shell, "b1", &owner_roots, "try-acquire")
                .status
                .code(),
            Some(75)
        );
        assert_eq!(
            f.run(shell, "a1", &owner_roots, "finish-cancel")
                .status
                .code(),
            Some(0)
        );
        let cancelled = f.run(shell, "a1", &owner_roots, "cancelled");
        assert_eq!(cancelled.status.code(), Some(0));
        assert_eq!(cancelled.stdout, b"cancelled");

        // After permanent cancellation fence, same identity cannot re-acquire, new identity can.
        assert_eq!(
            f.run(shell, "a1", &owner_roots, "acquire").status.code(),
            Some(73)
        );
        assert_eq!(
            f.run(shell, "b1", &owner_roots, "acquire").status.code(),
            Some(0)
        );
        assert_eq!(
            f.run(shell, "b1", &owner_roots, "release").status.code(),
            Some(0)
        );
        assert_eq!(
            f.run(shell, "b1", &owner_roots, "released").status.code(),
            Some(0)
        );
    }
}

#[test]
fn registry_concurrent_dispatchers_and_durability_failure_are_fail_closed() {
    if !flock_cli_available() {
        eprintln!(
            "Skipping registry_concurrent_dispatchers_and_durability_failure_are_fail_closed: `flock` CLI not installed"
        );
        return;
    }
    let mut f = RegistryFixture::new();
    let roots = vec![f.root.join("shared-target")];

    // 4 concurrent contenders: exactly one wins (0), three get busy (75).
    let children: Vec<ChildGuard> = ["d1", "d2", "d3", "d4"]
        .into_iter()
        .map(|tok| f.spawn("/bin/sh", tok, &roots, "try-acquire"))
        .collect();
    let mut winner: Option<&str> = None;
    let mut codes = Vec::new();
    for (tok, child) in ["d1", "d2", "d3", "d4"].into_iter().zip(children) {
        let out = child.wait_with_output().unwrap();
        let code = out.status.code().unwrap_or(-1);
        if code == 0 {
            winner = Some(tok);
        }
        codes.push(code);
    }
    codes.sort_unstable();
    assert_eq!(codes, vec![0, 75, 75, 75]);
    let winner = winner.expect("one contender must win");
    assert_eq!(
        f.run("/bin/sh", winner, &roots, "release").status.code(),
        Some(0)
    );

    // Corrupting file-sync durability barrier MUST refuse (73) without publishing a claim.
    let tools = f.root.join("fault-tools");
    std::fs::create_dir(&tools).unwrap();
    let failing_wkr = tools.join("rch-wkr");
    std::fs::write(
        &failing_wkr,
        format!(
            "#!/bin/sh\n\
             if [ \"${{1-}}\" = file-sync ] && [ \"${{2-}}\" = sync ]; then exit 91; fi\n\
             exec {} \"$@\"\n",
            quote(f.worker.to_str().unwrap())
        ),
    )
    .unwrap();
    std::fs::set_permissions(&failing_wkr, std::fs::Permissions::from_mode(0o700)).unwrap();
    f.worker = failing_wkr;

    let refused = f.run("/bin/sh", "e1", &roots, "acquire");
    assert_eq!(refused.status.code(), Some(73));
    assert!(refused.stdout.is_empty());
    // Must not leave an acknowledged claim in active registry.
    let has_e1_claim = std::fs::read_dir(&f.registry).unwrap().any(|entry| {
        let path = entry.unwrap().path();
        path.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("e1.") && n.ends_with(".claim"))
    });
    assert!(!has_e1_claim);
}
