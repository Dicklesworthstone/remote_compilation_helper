//! Exercise disk-independent control capture through the actual worker binary.

#![cfg(any(target_os = "linux", target_os = "macos"))]
#![forbid(unsafe_code)]

use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, WaitId, WaitIdOptions};

const WORKER: &str = env!("CARGO_BIN_EXE_rch-wkr");

/// Run both discovery protocols against one frozen tree. Only the probe
/// request changes. Root resolution, liveness observations and every metadata
/// walk go through the production preview script with the same worker.
#[cfg(target_os = "linux")]
#[test]
fn overlapping_discovery_preserves_full_preview_and_refuses_partial_results() {
    use rch_common::stale_target_reap::{
        GateEvidence, enumerate_targets_command_for_roots, parse_scan_root_reports,
        parse_target_entries,
    };
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let fixture = Fixture::new();
    let root = fixture.directory.path().canonicalize().unwrap();
    let temp = root.join("worker temp");
    let base = root.join("projects");
    let child = base.join("repo [a]* ");
    let alias = root.join("alias");
    let pool = child.join(".rch-target-w-pool-key");
    let registered = pool.join("separate-root");
    let deep = child.join("a/b/c/d/e/f/g/.rch-target-w-job-deep");
    let cache = registered.join("rch-cargo-cache-child");
    let direct = base.join(".rch-target");
    let legacy = temp.join("rch_target_old");
    let expected = [&pool, &deep, &cache, &direct, &legacy];
    for path in expected {
        fs::create_dir_all(path).unwrap();
        fs::write(path.join("artifact"), vec![42; 8193]).unwrap();
    }
    fs::create_dir_all(pool.join(".rch-target-w-pool-hidden")).unwrap();
    fs::create_dir_all(child.join("a/b/c/d/e/f/g/h/.rch-target-w-pid-too-deep")).unwrap();
    fs::create_dir_all(root.join("outside/.rch-target-w-job-outside")).unwrap();
    symlink(root.join("outside"), child.join("link")).unwrap();
    symlink(&child, &alias).unwrap();
    let missing = root.join("absent");
    let roots = [&alias, &base, &missing, &child, &registered, &direct]
        .map(|path| path.to_str().unwrap().to_owned());
    let artifact = fs::File::open(deep.join("artifact")).unwrap();
    let newest = artifact.metadata().unwrap().modified().unwrap();
    fs::File::open(&deep)
        .unwrap()
        .set_modified(newest - Duration::from_secs(300))
        .unwrap();
    let newest = newest
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let deep_kb = (fs::metadata(&deep).unwrap().len() + 8193) / 1024;
    let native = enumerate_targets_command_for_roots(&roots).unwrap();
    let original = native.replace("RCH_GC_DISCOVERY_PROBE=1", "RCH_GC_DISCOVERY_PROBE=0");
    assert_ne!(native, original);
    let run = |script: &str| {
        Command::new("/bin/sh")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("RCH_WKR_BIN", WORKER)
            .env("LC_ALL", "C")
            .env("TMPDIR", &temp)
            .env("RCH_GC_SCRATCH", &temp)
            .args(["-c", script])
            .output()
            .unwrap()
    };
    // One configured root must also negotiate native discovery (bd-yirm8).
    // From the alias the job is at depth eight. The cache below the pool
    // has no separate registration here and must stay pruned.
    let single = enumerate_targets_command_for_roots(&roots[..1]).unwrap();
    let legacy_script = single.replace("RCH_GC_DISCOVERY_PROBE=1", "RCH_GC_DISCOVERY_PROBE=0");
    assert_ne!(single, legacy_script);
    let before = run(&legacy_script);
    let after = run(&single);
    assert!(before.status.success(), "{before:?}");
    assert!(after.status.success(), "{after:?}");
    assert_eq!(before.stdout, after.stdout);
    let stdout = String::from_utf8(after.stdout).unwrap();
    assert_eq!(parse_scan_root_reports(&stdout).len(), 1);
    let entries = parse_target_entries(&stdout);
    assert_eq!(entries.len(), 3, "{stdout}");
    for path in [&deep, &pool, &legacy] {
        assert!(
            entries.iter().any(|e| Path::new(&e.path) == path),
            "{stdout}"
        );
    }
    let failed = run(&single.replace("discover \"$__gc_count\"", "discover 2"));
    assert!(!failed.status.success(), "{failed:?}");
    assert!(String::from_utf8_lossy(&failed.stderr).contains("incomplete discovery roots"));
    assert!(parse_target_entries(&String::from_utf8_lossy(&failed.stdout)).is_empty());

    let mut baseline = None;
    for (mode, script) in [
        ("find", &original),
        ("native", &native),
        ("native", &native),
        ("find", &original),
    ] {
        let start = Instant::now();
        let output = run(script);
        let elapsed = start.elapsed();
        assert!(output.status.success(), "{mode}: {output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let reports = parse_scan_root_reports(&stdout);
        assert_eq!(reports.len(), roots.len(), "{stdout}");
        assert_eq!(reports[0].resolved, reports[3].resolved);
        assert!(reports[2].skipped.is_some());
        let entries = parse_target_entries(&stdout);
        assert_eq!(entries.len(), expected.len(), "{stdout}");
        for path in expected {
            assert!(
                entries.iter().any(|e| Path::new(&e.path) == path),
                "{stdout}"
            );
        }
        let entry = entries.iter().find(|e| Path::new(&e.path) == deep).unwrap();
        assert_eq!(entry.newest_mtime_unix, newest);
        assert_eq!(entry.kb, deep_kb);
        assert_ne!(entry.open_handles, GateEvidence::Free, "{stdout}");
        eprintln!(
            "discovery={mode} full_preview_us={} entries={}",
            elapsed.as_micros(),
            entries.len()
        );
        if let Some(first) = &baseline {
            assert_eq!(first, &stdout);
        } else {
            baseline = Some(stdout);
        }
    }
    // Prove the native route ran. Its count mismatch must never retry the
    // legacy walk, authorize a partial list or report an empty success.
    let broken = native.replace("discover \"$__gc_count\"", "discover 99");
    assert_ne!(native, broken);
    let failed = run(&broken);
    assert!(!failed.status.success(), "{failed:?}");
    assert!(String::from_utf8_lossy(&failed.stderr).contains("incomplete discovery roots"));
    assert!(parse_target_entries(&String::from_utf8_lossy(&failed.stdout)).is_empty());
    assert_eq!(artifact.metadata().unwrap().len(), 8193);

    // The test login may have DAC override. Compare the actual access it
    // has with GNU find in both cases and always restore the retained tree.
    let restricted = base.join("restricted");
    fs::create_dir_all(restricted.join(".rch-target-w-pid-1")).unwrap();
    let permissions = fs::metadata(&restricted).unwrap().permissions();
    fs::set_permissions(&restricted, fs::Permissions::from_mode(0o000)).unwrap();
    let readable = fs::read_dir(&restricted).is_ok();
    let legacy = run(&original);
    let current = run(&native);
    fs::set_permissions(&restricted, permissions).unwrap();
    assert!(legacy.status.success(), "{legacy:?}");
    assert!(current.status.success(), "{current:?}");
    assert_eq!(current.stdout, legacy.stdout);
    assert_eq!(
        parse_target_entries(&String::from_utf8_lossy(&current.stdout)).len(),
        expected.len() + usize::from(readable)
    );
    eprintln!("discovery mode_000_readable={readable}");
}

/// A real native worker process measures private filesystem trees with no
/// runtime, shell, or optional logging available. Linux/macOS traversal is
/// evidence for the shared implementation, not native Windows qualification.
#[test]
fn native_cache_inventory_runs_before_runtime_and_never_authorizes_collection() {
    use rch_common::stale_target_reap::{
        GateEvidence, evaluate_windows_gc_candidate, parse_gate_availability, parse_target_entries,
    };

    let fixture = Fixture::new();
    let base = fixture.directory.path().join("base");
    let temp = fixture.directory.path().join("temp");
    let target = base.join("project/.rch-target-worker-job-1");
    let cache = temp.join("rch-cargo-cache-worker");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(target.join("artifact"), vec![42; 8193]).unwrap();
    std::fs::write(cache.join("registry"), vec![7; 4096]).unwrap();

    let mut probe = Command::new(WORKER);
    fixture.configure(&mut probe);
    let output = probe.args(["cache-inventory", "probe"]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"rch-wkr cache-inventory v1\n");
    assert!(output.stderr.is_empty(), "{output:?}");

    let mut command = Command::new(WORKER);
    fixture.configure(&mut command);
    let output = command
        .args(["cache-inventory", "scan"])
        .arg(&base)
        .arg(&temp)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let entries = parse_target_entries(&stdout);
    assert_eq!(entries.len(), 2, "{stdout}");
    assert!(!parse_gate_availability(&stdout).both());
    for entry in entries {
        assert!(entry.kb > 0);
        assert_eq!(entry.open_handles, GateEvidence::Unknown);
        assert_eq!(entry.live_process, GateEvidence::Unknown);
        assert!(!evaluate_windows_gc_candidate(&entry).is_collect());
    }
    assert_eq!(
        std::fs::read(target.join("artifact")).unwrap(),
        vec![42; 8193]
    );
    assert_eq!(
        std::fs::read(cache.join("registry")).unwrap(),
        vec![7; 4096]
    );
}

/// Git-sh dispatch and the compiled worker run together. The explicit adapter
/// maps C:/rch into a private Unix fixture because this test is not running on
/// Windows; the native traversal and wire records are the production code.
#[test]
fn windows_cache_inventory_launcher_reaches_compiled_native_worker() {
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = Fixture::new();
    let base = fixture.directory.path().join("base");
    let temp = fixture.directory.path().join("temp");
    let tools = fixture.directory.path().join("tools");
    std::fs::create_dir_all(base.join(".rch-target-worker-job-1")).unwrap();
    std::fs::create_dir_all(temp.join("rch-cargo-cache-worker")).unwrap();
    std::fs::create_dir(&tools).unwrap();
    let adapter = tools.join("worker-adapter");
    let converter = tools.join("cygpath");
    std::fs::write(
        &adapter,
        r#"#!/bin/sh
set -eu
[ "$MSYS2_ARG_CONV_EXCL" = '*' ] || exit 92
[ "$1" = cache-inventory ] || exit 93
if [ "$2" = probe ]; then exec "$RCH_INVENTORY_TEST_WORKER" "$@"; fi
[ "$2" = scan ] && [ "$3" = C:/rch ] && [ "$#" = 4 ] || exit 94
exec "$RCH_INVENTORY_TEST_WORKER" cache-inventory scan "$RCH_INVENTORY_TEST_BASE" "$4"
"#,
    )
    .unwrap();
    std::fs::write(
        &converter,
        b"#!/bin/sh\n[ \"$1\" = -am ] && [ \"$2\" = -- ] || exit 95\nprintf '%s\\n' \"$3\"\n",
    )
    .unwrap();
    for path in [&adapter, &converter] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let script =
        rch_common::stale_target_reap::enumerate_windows_targets_command("C:/rch").unwrap();
    let mut command = Command::new("/bin/sh");
    fixture.configure(&mut command);
    let output = command
        .args(["-c", &script])
        .env("PATH", &tools)
        .env("TMPDIR", &temp)
        .env("RCH_WKR_BIN", &adapter)
        .env("RCH_INVENTORY_TEST_WORKER", WORKER)
        .env("RCH_INVENTORY_TEST_BASE", &base)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        rch_common::stale_target_reap::parse_target_entries(&stdout).len(),
        2,
        "{stdout}"
    );
    assert!(!rch_common::stale_target_reap::parse_gate_availability(&stdout).both());
}

#[cfg(target_os = "linux")]
fn assert_ignored_child_signal_setup(blocked: bool) {
    // Unlike shells, env changes only the requested disposition and preserves
    // this fixture thread's mask. Prove both states after an actual exec.
    let output = Command::new("/usr/bin/env")
        .args(["--ignore-signal=CHLD", "/bin/cat", "/proc/self/status"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let status = String::from_utf8(output.stdout).unwrap();
    let child_bit = 1_u64 << (Signal::CHILD.as_raw() - 1);
    let mask = |field| {
        let value = status
            .lines()
            .find_map(|line| line.strip_prefix(field))
            .unwrap();
        u64::from_str_radix(value.trim(), 16).unwrap() & child_bit
    };
    assert_eq!(
        mask("SigIgn:"),
        child_bit,
        "inherit explicit SIGCHLD ignore"
    );
    assert_eq!(mask("SigBlk:"), if blocked { child_bit } else { 0 });
}

struct Fixture {
    directory: tempfile::TempDir,
    blocked: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::Builder::new()
            .prefix("control-capture-")
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let blocked = directory.path().join("not-a-directory");
        std::fs::write(&blocked, b"preserve").unwrap();
        Self { directory, blocked }
    }

    fn configure(&self, command: &mut Command) {
        command
            .env_clear()
            .env("PATH", "")
            .env("TMPDIR", &self.blocked)
            .env("TOKIO_WORKER_THREADS", "0")
            .env("RCH_LOG_FILE", self.blocked.join("worker.log"));
    }

    fn command(&self) -> Command {
        let mut command = Command::new(WORKER);
        self.configure(&mut command);
        command.arg("control-capture");
        command
    }

    fn inherited_child_signal_command(&self, ignored: bool) -> Command {
        let mut command = if cfg!(target_os = "linux") {
            let mut command = Command::new("/usr/bin/env");
            if ignored {
                command.arg("--ignore-signal=CHLD");
            }
            command
        } else {
            let mut command = Command::new("/bin/sh");
            command.args([
                "-c",
                if ignored {
                    "trap '' CHLD; exec \"$@\""
                } else {
                    "exec \"$@\""
                },
                "inherited-child-signals",
            ]);
            command
        };
        self.configure(&mut command);
        command.arg(WORKER);
        command
    }

    fn shell(&self, limit: &str, body: &str) -> Output {
        self.command()
            .args([limit, "/bin/sh", "-c", body])
            .output()
            .unwrap()
    }

    fn snapshot(&self, milliseconds: u64) -> (PathBuf, Command) {
        let path = self.directory.path().join("snapshot");
        std::fs::write(&path, b"old snapshot must be replaced").unwrap();
        let mut command = self.command();
        command
            .arg("snapshot")
            .arg(milliseconds.to_string())
            .arg(&path);
        (path, command)
    }
}

#[test]
fn probe_and_invalid_arguments_need_no_runtime_logging_or_scratch() {
    let fixture = Fixture::new();
    let output = fixture.command().arg("probe").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"rch-wkr control-capture v1\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    for arguments in [
        vec![],
        vec!["probe", "extra"],
        vec!["64"],
        vec!["0", "/bin/true"],
        vec!["1048577", "/bin/true"],
        vec!["18446744073709551616", "/bin/true"],
        vec!["+64", "/bin/true"],
        vec![" 64", "/bin/true"],
        vec!["64", ""],
        vec!["64", "/not/a/command"],
    ] {
        let output = fixture.command().args(&arguments).output().unwrap();
        assert_eq!(output.status.code(), Some(125), "{arguments:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(
            output.stderr.starts_with(b"RCH_CONTROL_CAPTURE_REFUSED:"),
            "{output:?}"
        );
    }
    assert_eq!(std::fs::read(&fixture.blocked).unwrap(), b"preserve");
}

#[test]
fn merges_streams_preserves_whitespace_and_routes_child_failures_to_stderr() {
    let fixture = Fixture::new();
    for (body, code, expected) in [
        (
            "printf 'first\\t'; printf 'second\\n' >&2; printf '\\n\\n'",
            0,
            b"first\tsecond\n\n\n".as_slice(),
        ),
        (
            "printf 'before '; printf 'error\\n' >&2; exit 37",
            37,
            b"before error\n",
        ),
        (
            "printf 'terminated\\n'; kill -TERM $$",
            143,
            b"terminated\n",
        ),
        (
            "if read -r input; then exit 1; fi; printf closed",
            0,
            b"closed",
        ),
    ] {
        let output = fixture.shell("64", body);
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        if code == 0 {
            assert_eq!(output.stdout, expected);
            assert!(output.stderr.is_empty(), "{output:?}");
        } else {
            assert_eq!(output.stderr, expected);
            assert!(output.stdout.is_empty(), "{output:?}");
        }
    }
}

#[test]
fn exact_limits_accept_complete_ascii_and_refuse_overflow_or_binary_bytes() {
    let fixture = Fixture::new();
    let input = fixture.directory.path().join("input");
    for limit in [1, 65_536, 1_048_576] {
        for extra in [0, 1] {
            let expected = vec![b'x'; limit + extra];
            std::fs::write(&input, &expected).unwrap();
            let output = fixture
                .command()
                .arg(limit.to_string())
                .arg("/bin/cat")
                .arg(&input)
                .output()
                .unwrap();
            assert!(output.stderr.is_empty(), "{output:?}");
            if extra == 0 {
                assert!(output.status.success(), "{output:?}");
                assert_eq!(output.stdout, expected);
            } else {
                assert_eq!(output.status.code(), Some(125));
                assert!(output.stdout.is_empty());
            }
        }
    }
    for invalid in [0, b'\r', 0x7f, 0x80, 0xff] {
        // A valid prefix and suffix must not make malformed middle bytes safe.
        let mut bytes = vec![b'x'; 8192];
        bytes.extend([invalid, b'\n']);
        std::fs::write(&input, &bytes).unwrap();
        let output = fixture
            .command()
            .args(["65536", "/bin/cat"])
            .arg(&input)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(125), "invalid byte {invalid}");
        assert!(output.stdout.is_empty() && output.stderr.is_empty());
    }
}

#[test]
fn preserves_inherited_witness_descriptors() {
    let fixture = Fixture::new();
    let witness = fixture.directory.path().join("scope witness");
    std::fs::write(&witness, b"pinned-scope\n").unwrap();
    let mut command = Command::new("/bin/sh");
    fixture.configure(&mut command);
    let output = command
        .args([
            "-c",
            "exec 8<\"$1\"; shift; exec \"$@\"",
            "inherited-witness",
        ])
        .arg(&witness)
        .args([
            WORKER,
            "control-capture",
            "64",
            "/bin/sh",
            "-c",
            "IFS= read -r witness <&8 || exit 1; printf '%s\\n' \"$witness\"",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"pinned-scope\n");
    assert!(output.stderr.is_empty(), "{output:?}");
}

/// Keep the group leader unreaped while inspecting it or revoking the group.
/// This pins its numeric identity even if an assertion discovers early exit.
struct OwnedGroup {
    child: Option<Child>,
    pid: Pid,
}

impl OwnedGroup {
    fn spawn(mut command: Command) -> Self {
        let child = command
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = Pid::from_child(&child);
        Self {
            child: Some(child),
            pid,
        }
    }

    fn exited(&self) -> bool {
        rustix::process::waitid(
            WaitId::Pid(self.pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
        )
        .unwrap()
        .is_some()
    }

    fn ready(&self, path: &Path) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !std::fs::metadata(path).is_ok_and(|metadata| metadata.len() > 0) {
            assert!(
                !self.exited(),
                "collector exited before the command started"
            );
            assert!(Instant::now() < deadline, "command never became ready");
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn assert_waiting(&self) {
        let deadline = Instant::now() + Duration::from_millis(200);
        while Instant::now() < deadline {
            assert!(
                !self.exited(),
                "collector abandoned a live command or pipe holder"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn finish(mut self) -> Output {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !self.exited() {
            assert!(Instant::now() < deadline, "collector did not finish");
            thread::sleep(Duration::from_millis(5));
        }
        // Revoke before reaping even on a regression that returned too early.
        let _ = rustix::process::kill_process_group(self.pid, Signal::KILL);
        self.child.take().unwrap().wait_with_output().unwrap()
    }
}

impl Drop for OwnedGroup {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = rustix::process::kill_process_group(self.pid, Signal::KILL);
            let _ = child.wait();
        }
    }
}

#[test]
fn capture_reaps_commands_with_inherited_ignored_child_signals() {
    for blocked in [false, true] {
        for status in [0, 17, 143] {
            let fixture = Fixture::new();
            let mut command = fixture.inherited_child_signal_command(true);
            command
                .args([
                    "control-capture",
                    "64",
                    "/bin/sh",
                    "-c",
                    "printf 'complete\\n\\n'; if [ \"$1\" = 143 ]; then kill -TERM $$; fi; exit \"$1\"",
                    "observed-command",
                ])
                .arg(status.to_string());
            // Only this fixture thread changes its mask. The worker inherits
            // it; other test threads and the outer test harness do not.
            let output = thread::spawn(move || {
                if blocked {
                    let mut signals = nix::sys::signal::SigSet::empty();
                    signals.add(nix::sys::signal::Signal::SIGCHLD);
                    signals.thread_block().unwrap();
                }
                #[cfg(target_os = "linux")]
                assert_ignored_child_signal_setup(blocked);
                OwnedGroup::spawn(command).finish()
            })
            .join()
            .unwrap();
            assert_eq!(
                output.status.code(),
                Some(status),
                "blocked={blocked}: {output:?}"
            );
            if status == 0 {
                assert_eq!(output.stdout, b"complete\n\n");
                assert!(output.stderr.is_empty(), "{output:?}");
            } else {
                assert!(output.stdout.is_empty(), "{output:?}");
                assert_eq!(output.stderr, b"complete\n\n");
            }
            assert_eq!(std::fs::read(&fixture.blocked).unwrap(), b"preserve");
        }
    }
}

#[test]
fn inherited_ignored_child_signal_keeps_pipe_holders_owned_until_eof() {
    let fixture = Fixture::new();
    let ready = fixture.directory.path().join("ready");
    let release = fixture.directory.path().join("release");
    let mut command = fixture.inherited_child_signal_command(true);
    command
        .args([
            "control-capture", "64", "/bin/sh", "-c",
            "printf prefix; (printf ready > \"$1\"; while [ ! -f \"$2\" ]; do /bin/sleep 0.01; done; printf suffix) & exit 0",
            "held-output",
        ])
        .arg(&ready)
        .arg(&release);
    #[cfg(target_os = "linux")]
    assert_ignored_child_signal_setup(false);
    let child = OwnedGroup::spawn(command);
    child.ready(&ready);
    child.assert_waiting();
    std::fs::write(&release, b"release").unwrap();
    let output = child.finish();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"prefixsuffix");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(std::fs::read(&fixture.blocked).unwrap(), b"preserve");
}

#[test]
fn foreground_exit_does_not_finish_before_inherited_output_drains() {
    for invalid in [false, true] {
        let fixture = Fixture::new();
        let ready = fixture.directory.path().join("ready");
        let release = fixture.directory.path().join("release");
        let mut command = fixture.command();
        command.args([
            "64", "/bin/sh", "-c",
            "if [ \"$2\" = invalid ]; then printf '\\000'; else printf prefix; fi; (printf ready > \"$1\"; while [ ! -f \"$3\" ]; do /bin/sleep 0.01; done; printf suffix) & exit 0",
            "held-output",
        ]).arg(&ready).arg(if invalid { "invalid" } else { "valid" }).arg(&release);
        let child = OwnedGroup::spawn(command);
        child.ready(&ready);
        child.assert_waiting();
        std::fs::write(&release, b"release").unwrap();
        let output = child.finish();
        assert_eq!(
            output.status.code(),
            Some(if invalid { 125 } else { 0 }),
            "{output:?}"
        );
        assert!(output.stderr.is_empty(), "{output:?}");
        assert_eq!(
            output.stdout,
            if invalid {
                b"".as_slice()
            } else {
                b"prefixsuffix"
            }
        );
    }
}

#[test]
fn collector_interruptions_keep_the_owner_alive_until_the_command_stops() {
    for signal in [Signal::HUP, Signal::INT, Signal::TERM] {
        let fixture = Fixture::new();
        let ready = fixture.directory.path().join("ready");
        let release = fixture.directory.path().join("release");
        let mut command = fixture.command();
        command
            .args([
                "64",
                "/bin/sh",
                "-c",
                "printf ready > \"$1\"; while [ ! -f \"$2\" ]; do /bin/sleep 0.01; done",
                "interrupted-capture",
            ])
            .arg(&ready)
            .arg(&release);
        let child = OwnedGroup::spawn(command);
        child.ready(&ready);
        rustix::process::kill_process(child.pid, signal).unwrap();
        child.assert_waiting();
        std::fs::write(&release, b"release").unwrap();
        let output = child.finish();
        assert_eq!(
            output.status.code(),
            Some(128 + signal.as_raw()),
            "{output:?}"
        );
        assert!(
            output.stdout.is_empty() && output.stderr.is_empty(),
            "{output:?}"
        );
    }
}

#[test]
fn outer_group_termination_reaches_the_collector_and_observed_command() {
    let fixture = Fixture::new();
    let ready = fixture.directory.path().join("ready");
    let mut command = fixture.command();
    command
        .args([
            "64",
            "/bin/sh",
            "-c",
            "/bin/ps -o pgid= -p $$ > \"$1\"; printf '\\000'; exec /bin/sleep 30",
            "owned-capture",
        ])
        .arg(&ready);
    let child = OwnedGroup::spawn(command);
    child.ready(&ready);
    child.assert_waiting();
    let group = std::fs::read_to_string(&ready).unwrap();
    assert_eq!(group.trim(), child.pid.as_raw_nonzero().get().to_string());
    rustix::process::kill_process_group(child.pid, Signal::KILL).unwrap();
    let output = child.finish();
    assert_eq!(output.status.signal(), Some(9), "{output:?}");
    assert!(
        output.stdout.is_empty() && output.stderr.is_empty(),
        "{output:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn embedded_diskless_capture_owns_timeout_with_unusable_tmpdir() {
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = Fixture::new();
    let bin = fixture.directory.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    std::os::unix::fs::symlink("/usr/bin/uname", bin.join("uname")).unwrap();
    let timeout_selected = fixture.directory.path().join("unsuitable-timeout-selected");
    let unsuitable_timeout = bin.join("timeout");
    std::fs::write(
        &unsuitable_timeout,
        "#!/bin/sh\n: > \"$RCH_TEST_TIMEOUT_SELECTED\"\nexit 91\n",
    )
    .unwrap();
    std::fs::set_permissions(&unsuitable_timeout, std::fs::Permissions::from_mode(0o755)).unwrap();
    let script = format!(
        "{}\nrch_control_diskless=1\nrch_control_capture 2s /bin/sh -c \"$1\"",
        rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT,
    );
    for (body, code, expected_stdout, expected_stderr) in [
        (
            "printf 'witness\\n\\n'",
            0,
            b"witness\n\n".as_slice(),
            b"".as_slice(),
        ),
        (":", 0, b"", b""),
        (
            "printf 'RCH_CONTROL_CAPTURE_STARTED_V1:\\n\\n'",
            0,
            b"RCH_CONTROL_CAPTURE_STARTED_V1:\n\n",
            b"",
        ),
        ("printf 'failed\\n\\n'; exit 37", 37, b"", b"failed\n\n"),
    ] {
        let mut command = Command::new("/bin/sh");
        fixture.configure(&mut command);
        let output = command
            .env("PATH", &bin)
            .env("RCH_WKR_BIN", WORKER)
            .env("RCH_TEST_TIMEOUT_SELECTED", &timeout_selected)
            .args(["-c", &script, "capture-fixture", body])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{body}: {output:?}");
        assert_eq!(output.stdout, expected_stdout, "{body}");
        assert_eq!(output.stderr, expected_stderr, "{body}");
        assert!(!timeout_selected.exists(), "generic timeout was selected");
    }
    assert_eq!(std::fs::read(&fixture.blocked).unwrap(), b"preserve");
}

#[cfg(target_os = "linux")]
#[test]
fn missing_or_incompatible_native_helpers_refuse_before_observation() {
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = Fixture::new();
    let bin = fixture.directory.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    std::os::unix::fs::symlink("/usr/bin/timeout", bin.join("timeout")).unwrap();
    let old = fixture.directory.path().join("old-worker");
    std::fs::write(&old, "#!/bin/sh\nprintf 'unknown worker protocol\\n'\n").unwrap();
    std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o755)).unwrap();
    let old_cli = fixture.directory.path().join("old-worker-cli");
    std::fs::write(
        &old_cli,
        "#!/bin/sh\nprintf '%s\\n' 'error: unrecognized subcommand scoped-launch' >&2\nexit 2\n",
    )
    .unwrap();
    std::fs::set_permissions(&old_cli, std::fs::Permissions::from_mode(0o755)).unwrap();
    let launched = fixture.directory.path().join("observation-started");
    let script = format!(
        "{}\nrch_control_diskless=1\nrch_control_capture 2s /bin/sh -c 'printf started > \"$1\"' observation \"$1\"",
        rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT,
    );
    for worker in [
        fixture.directory.path().join("missing-worker"),
        old,
        old_cli.clone(),
        PathBuf::from("/bin/true"),
    ] {
        let mut command = Command::new("/bin/sh");
        fixture.configure(&mut command);
        let output = command
            .env("PATH", &bin)
            .env("RCH_WKR_BIN", &worker)
            .args(["-c", &script, "capture-fixture"])
            .arg(&launched)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(125), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let expected_prefix = if worker == old_cli {
            "error: unrecognized subcommand scoped-launch\nRCH_CONTROL_CAPTURE_UNAVAILABLE:"
        } else {
            "RCH_CONTROL_CAPTURE_UNAVAILABLE:"
        };
        assert!(
            output.stderr.starts_with(expected_prefix.as_bytes()),
            "{output:?}"
        );
        assert!(!launched.exists());
    }
    assert_eq!(std::fs::read(&fixture.blocked).unwrap(), b"preserve");
}

#[test]
fn snapshot_probe_and_complete_streams_need_no_optional_worker_services() {
    let fixture = Fixture::new();
    let probe = fixture.command().arg("snapshot-probe").output().unwrap();
    assert!(probe.status.success(), "{probe:?}");
    assert_eq!(probe.stdout, b"rch-wkr control-capture snapshot v1\n");
    assert!(probe.stderr.is_empty());
    let input = fixture.directory.path().join("input");
    // Raw filesystem names are not limited to ASCII or single lines, and the
    // inventory is streamed across many reads rather than truncated to 64 KiB.
    for bytes in [
        Vec::new(),
        b"/tree/\xff\0\n\n".to_vec(),
        vec![b'x'; 262_145],
    ] {
        std::fs::write(&input, &bytes).unwrap();
        let (path, mut command) = fixture.snapshot(5000);
        let result = command.arg("/bin/cat").arg(&input).output().unwrap();
        assert!(result.status.success(), "{result:?}");
        assert!(result.stdout.is_empty() && result.stderr.is_empty());
        assert_eq!(std::fs::read(path).unwrap(), bytes);
    }
    assert_eq!(std::fs::read(&fixture.blocked).unwrap(), b"preserve");
}

#[test]
fn snapshot_reaps_producers_with_inherited_ignored_or_blocked_child_signals() {
    for ignored in [false, true] {
        for blocked in [false, true] {
            for status in [0, 17] {
                let fixture = Fixture::new();
                let (path, _) = fixture.snapshot(5000);
                let mut command = fixture.inherited_child_signal_command(ignored);
                command
                    .args(["control-capture", "snapshot", "5000"])
                    .arg(&path)
                    .args(["/bin/sh", "-c", "printf complete; exit \"$1\"", "producer"])
                    .arg(status.to_string());
                // Change only this fixture thread's signal mask. The worker
                // inherits it, while the test harness and other tests do not.
                let output = thread::spawn(move || {
                    if blocked {
                        let mut signals = nix::sys::signal::SigSet::empty();
                        signals.add(nix::sys::signal::Signal::SIGCHLD);
                        signals.thread_block().unwrap();
                    }
                    #[cfg(target_os = "linux")]
                    if ignored {
                        assert_ignored_child_signal_setup(blocked);
                    }
                    command.output().unwrap()
                })
                .join()
                .unwrap();
                assert_eq!(
                    output.status.code(),
                    Some(if status == 0 { 0 } else { 125 }),
                    "ignored={ignored} blocked={blocked} producer={status}: {output:?}"
                );
                assert_eq!(std::fs::read(path).unwrap(), b"complete");
            }
        }
    }
}

#[test]
fn snapshot_rejects_unsafe_files_and_invalid_budgets_before_launch() {
    let fixture = Fixture::new();
    let marker = fixture.directory.path().join("launched");
    let regular = fixture.directory.path().join("regular");
    std::fs::write(&regular, b"preserve original").unwrap();
    let symlink = fixture.directory.path().join("symlink");
    std::os::unix::fs::symlink(&regular, &symlink).unwrap();
    let hardlink = fixture.directory.path().join("hardlink");
    std::fs::hard_link(&regular, &hardlink).unwrap();
    for path in [
        symlink,
        hardlink,
        fixture.directory.path().to_path_buf(),
        fixture.directory.path().join("absent"),
        PathBuf::from("/dev/null"),
    ] {
        let result = fixture
            .command()
            .args(["snapshot", "5000"])
            .arg(&path)
            .args([
                "/bin/sh",
                "-c",
                "printf launched > \"$1\"",
                "unsafe-snapshot",
            ])
            .arg(&marker)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(125), "{path:?}: {result:?}");
        assert!(result.stdout.is_empty());
        assert!(!marker.exists());
    }
    for milliseconds in ["0", "+1", " 1", "3600001", "18446744073709551616"] {
        let result = fixture
            .command()
            .args(["snapshot", milliseconds])
            .arg(&regular)
            .arg("/bin/true")
            .output()
            .unwrap();
        assert_eq!(
            result.status.code(),
            Some(125),
            "{milliseconds}: {result:?}"
        );
    }
    assert_eq!(std::fs::read(regular).unwrap(), b"preserve original");
}

#[test]
fn snapshot_partial_data_and_forged_completion_cannot_mask_producer_failure() {
    let fixture = Fixture::new();
    for body in [
        "printf '/unrelated\\n'; exit 1",
        "printf 'RCH_GC_SNAPSHOT_STATUS 0\\n'; exit 1",
        "printf 'RCH_GC_SNAPSHOT_STATUS 0\\n'; kill -KILL $$",
    ] {
        let (path, mut command) = fixture.snapshot(5000);
        let result = command.args(["/bin/sh", "-c", body]).output().unwrap();
        assert_eq!(result.status.code(), Some(125), "{body}: {result:?}");
        assert!(result.stdout.is_empty());
        assert!(
            !std::fs::read(path).unwrap().is_empty(),
            "real prefix was written"
        );
    }
}

fn assert_snapshot_producers_stopped(path: &Path) {
    let pids = std::fs::read_to_string(path).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    for pid in pids.split_whitespace() {
        loop {
            let status = Command::new("/bin/ps")
                .args(["-o", "stat=", "-p", pid])
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&status.stdout);
            if text.trim().is_empty() || text.trim_start().starts_with(['Z', 'X']) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "owned producer {pid} is still live: {text}"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
}

#[test]
fn snapshot_deadline_stops_live_leaders_and_orphaned_pipe_holders() {
    for leader_exits in [false, true] {
        let fixture = Fixture::new();
        let pids = fixture.directory.path().join("pids");
        let (_path, mut command) = fixture.snapshot(1000);
        command
            .args([
                "/bin/sh", "-c",
                "trap '' TERM; /bin/sleep 30 & printf '%s %s\\n' $$ $! > \"$1\"; printf prefix; if [ \"$2\" = exit ]; then exit 0; fi; wait",
                "snapshot-timeout",
            ])
            .arg(&pids)
            .arg(if leader_exits { "exit" } else { "wait" });
        let child = OwnedGroup::spawn(command);
        child.ready(&pids);
        let output = child.finish();
        assert_eq!(output.status.code(), Some(125), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("timed out"),
            "{output:?}"
        );
        assert_snapshot_producers_stopped(&pids);
    }
}

#[test]
fn snapshot_collector_interruptions_settle_its_separate_producer_group() {
    for signal in [Signal::HUP, Signal::INT, Signal::TERM] {
        let fixture = Fixture::new();
        let pids = fixture.directory.path().join("pids");
        let (_path, mut command) = fixture.snapshot(5000);
        command
            .args([
                "/bin/sh",
                "-c",
                "trap '' TERM; /bin/sleep 30 & printf '%s %s\\n' $$ $! > \"$1\"; wait",
                "snapshot-interrupted",
            ])
            .arg(&pids);
        let child = OwnedGroup::spawn(command);
        child.ready(&pids);
        rustix::process::kill_process(child.pid, signal).unwrap();
        let output = child.finish();
        assert_eq!(output.status.code(), Some(125), "{output:?}");
        assert_snapshot_producers_stopped(&pids);
    }
}

#[test]
fn snapshot_observer_death_revokes_the_writer_lifetime_pipe() {
    let fixture = Fixture::new();
    let pids = fixture.directory.path().join("pids");
    let (_path, mut command) = fixture.snapshot(30_000);
    command
        .args([
            "/bin/sh",
            "-c",
            "trap '' TERM; /bin/sleep 30 & printf '%s %s %s\\n' \"$PPID\" $$ $! > \"$1\"; wait",
            "snapshot-orphaned-observer",
        ])
        .arg(&pids);
    let child = OwnedGroup::spawn(command);
    child.ready(&pids);
    // Only kill the observer. The writer and producer have their own group,
    // so the private pipe must revoke them without a signal handler or Drop.
    rustix::process::kill_process(child.pid, Signal::KILL).unwrap();
    let output = child.finish();
    assert_eq!(
        output.status.signal(),
        Some(Signal::KILL.as_raw()),
        "{output:?}"
    );
    assert_snapshot_producers_stopped(&pids);
}

#[test]
fn snapshot_writer_failure_preserves_error_and_stops_every_owned_writer() {
    let fixture = Fixture::new();
    let (snapshot, _) = fixture.snapshot(5000);
    let pids = fixture.directory.path().join("pids");
    let input = fixture.directory.path().join("input");
    std::fs::write(&input, vec![b'x'; 16_384]).unwrap();
    let mut command = Command::new("/bin/sh");
    fixture.configure(&mut command);
    command
        .args(["-c", "ulimit -f 1; exec \"$@\"", "limited-snapshot"])
        .args([WORKER, "control-capture", "snapshot", "5000"])
        .arg(&snapshot)
        .args([
            "/bin/sh", "-c",
            "trap '' TERM PIPE; /bin/sleep 30 & printf '%s %s\\n' $$ $! > \"$1\"; /bin/cat \"$2\"; wait",
            "snapshot-writer",
        ])
        .arg(&pids)
        .arg(&input);
    let child = OwnedGroup::spawn(command);
    child.ready(&pids);
    let output = child.finish();
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    let written = std::fs::metadata(snapshot).unwrap().len();
    assert!(
        (1..=1024).contains(&written),
        "real partial write: {written}"
    );
    assert_snapshot_producers_stopped(&pids);
}

#[test]
fn snapshot_replacement_during_capture_is_never_successful_evidence() {
    let fixture = Fixture::new();
    let ready = fixture.directory.path().join("ready");
    let release = fixture.directory.path().join("release");
    let (snapshot, mut command) = fixture.snapshot(5000);
    command
        .args([
            "/bin/sh", "-c",
            "printf prefix; printf ready > \"$1\"; while [ ! -f \"$2\" ]; do /bin/sleep 0.01; done; printf suffix",
            "snapshot-replaced",
        ])
        .arg(&ready)
        .arg(&release);
    let child = OwnedGroup::spawn(command);
    child.ready(&ready);
    let retained = fixture.directory.path().join("retained-original");
    std::fs::rename(&snapshot, &retained).unwrap();
    std::fs::write(&snapshot, b"replacement is not the observed inventory").unwrap();
    std::fs::write(release, b"release").unwrap();
    let output = child.finish();
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("replaced"));
    assert_eq!(std::fs::read(retained).unwrap(), b"prefixsuffix");
    assert_eq!(
        std::fs::read(snapshot).unwrap(),
        b"replacement is not the observed inventory"
    );
}

/// Feed real GC shell fragments through the native collector. Only the OS
/// inventory producers are fixtures; snapshot writing and gate decisions use
/// the product implementation. Forward the probes and the snapshot writer
/// to the real binary. Only the proc-references payload is a fixture.
fn gc_shell(fixture: &Fixture, producers: &str) -> Command {
    use std::os::unix::fs::PermissionsExt as _;

    let bin = fixture.directory.path().join("producers");
    std::fs::create_dir(&bin).unwrap();
    let worker = bin.join("rch-wkr");
    std::fs::write(
        &worker,
        b"#!/bin/sh\n\
          if [ \"$*\" = 'control-capture proc-references' ]; then exec references \"$@\"; fi\n\
          exec \"$RCH_TEST_REAL_WORKER\" \"$@\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o755)).unwrap();
    for name in ["find", "references", "lsof", "ps"] {
        let executable = bin.join(name);
        std::fs::write(
            &executable,
            format!(
                "#!/bin/sh\n\
                 find() {{ printf '/unrelated/file\\n'; }}\n\
                 references() {{ printf '/unrelated/file\\n'; }}\n\
                 lsof() {{ printf 'p999999\\nn/unrelated/file\\n'; }}\n\
                 ps() {{ if [ \"$1\" = -o ]; then printf '1\\n'; else printf '999999 unrelated\\n'; fi; }}\n\
                 {producers}\n{name} \"$@\"\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let mut command = Command::new("/bin/sh");
    command
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .env("RCH_WKR_BIN", worker)
        .env("RCH_TEST_REAL_WORKER", WORKER)
        .env("TMPDIR", fixture.directory.path())
        .env("RCH_GC_SCRATCH", fixture.directory.path())
        .env("TOKIO_WORKER_THREADS", "0");
    command
}

/// Operator-installed setcap census reader. It is the gate's only handle
/// source on a host that has it, ahead of every fixture producer.
const SYSTEM_READER: &str = "/usr/local/libexec/rch/gc-proc-references-v1";

/// The reader path becomes `$TMPDIR/census-reader`, so the host's own reader
/// never bypasses the fixture producers (bd-2cdie). It is absent unless
/// `setup` writes it.
fn gc_gate_script(setup: &str, after_capture: &str) -> String {
    let (gates, _) = rch_common::stale_target_reap::gc_liveness_guard_fragments();
    assert!(gates.contains(SYSTEM_READER), "reader path moved");
    let gates = gates.replace(SYSTEM_READER, "\"$TMPDIR/census-reader\"");
    format!(
        "__tmpbase=$TMPDIR; __candidate=${{RCH_TEST_CANDIDATE:-/candidate/pool}}; \
         {setup}\n{gates}\n{after_capture}\n\
         printf 'handles=%s\\n' \"$(__gc_handles \"$__candidate\")\"; \
         printf 'processes=%s\\n' \"$(__gc_procs \"$__candidate\")\"; \
         if __gc_gates_ok \"$__candidate\"; then printf 'collect=yes\\n'; \
         else printf 'collect=no\\n'; fi"
    )
}

fn run_gc_gates(producers: &str, setup: &str, after_capture: &str, worker: &str) -> Output {
    let fixture = Fixture::new();
    let mut command = gc_shell(&fixture, producers);
    if worker != WORKER {
        command.env("RCH_WKR_BIN", worker);
    }
    command
        .args(["-c", &gc_gate_script(setup, after_capture)])
        .output()
        .unwrap()
}

#[test]
fn gc_shell_requires_complete_native_snapshots_before_collection() {
    for (producers, after_capture, expected) in [
        ("", "", "handles=free\nprocesses=free\ncollect=yes\n"),
        (
            "references() { printf '/unrelated/file\\n'; return 1; }; lsof() { return 1; };",
            "",
            "handles=unknown\nprocesses=free\ncollect=no\n",
        ),
        (
            "ps() { if [ \"$1\" = -o ]; then printf '1\\n'; else printf '999999 unrelated\\n'; return 1; fi; };",
            "",
            "handles=free\nprocesses=unknown\ncollect=no\n",
        ),
        (
            "ps() { case \"$1\" in -o) printf '1\\n';; -ww) printf '999998 /candidate/pool\\n'; return 1;; *) printf '999999 unrelated\\n';; esac; };",
            "",
            "handles=free\nprocesses=unknown\ncollect=no\n",
        ),
        (
            "references() { return 0; }; lsof() { return 1; }; ps() { return 0; };",
            "",
            "handles=unknown\nprocesses=unknown\ncollect=no\n",
        ),
        (
            "references() { printf '/candidate/pool/artifact.o\\n'; }; lsof() { printf 'n/candidate/pool/artifact.o\\n'; };",
            "",
            "handles=held\nprocesses=free\ncollect=no\n",
        ),
        (
            "ps() { if [ \"$1\" = -o ]; then printf '1\\n'; else printf '999999 build /candidate/pool\\n'; fi; };",
            "",
            "handles=free\nprocesses=held\ncollect=no\n",
        ),
        (
            "",
            "awk() { printf free; return 2; };",
            "handles=unknown\nprocesses=unknown\ncollect=no\n",
        ),
        (
            "",
            "mv \"$__held\" \"$__held.retained\";",
            "handles=unknown\nprocesses=free\ncollect=no\n",
        ),
        (
            "",
            "mv \"$__proc\" \"$__proc.retained\";",
            "handles=free\nprocesses=unknown\ncollect=no\n",
        ),
    ] {
        let output = run_gc_gates(producers, "", after_capture, WORKER);
        assert!(output.status.success(), "{producers}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).ends_with(expected),
            "{producers}, {after_capture}: {output:?}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn gc_shell_keeps_census_refusals_off_the_pathname_and_gate_streams() {
    let output = run_gc_gates(
        r#"references() {
            printf '/unrelated/file\n'
            echo 'RCH_GC_CENSUS_BLOCKER {"pid":42,"comm":"sshd-session","error":"PermissionDenied"}' >&2
            return 125
        }"#,
        "",
        "",
        WORKER,
    );
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("sshd-session"));
    assert!(stdout.contains("handles=0 handles_source=none"));
    assert!(stdout.ends_with("handles=unknown\nprocesses=free\ncollect=no\n"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    let mut blockers = rch_common::stale_target_reap::GcCensusBlocker::from_stderr(&stderr);
    let blocked = blockers
        .next()
        .expect("native snapshot forwarded the refusal");
    assert_eq!(blocked.pid, 42);
    assert_eq!(blocked.comm.as_deref(), Some("sshd-session"));
    assert!(blockers.next().is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn gc_shell_never_certifies_an_incomplete_linux_census_with_a_partial_listing() {
    for (references, setup) in [
        ("printf '/unrelated/file\\n'; return 125", ""),
        ("return 0", ""),
        (
            "printf '/unrelated/file\\n'",
            "ln -s missing \"$TMPDIR/census-reader\"",
        ),
    ] {
        // Both old fallbacks would report success without the other user's
        // descriptor. Even trying them after a failure is a regression.
        let producers = format!(
            "references() {{ {references}; }}; \
             find() {{ echo fallback >> \"$TMPDIR/attempts\"; printf '/unrelated/file\\n'; }}; \
             lsof() {{ echo fallback >> \"$TMPDIR/attempts\"; printf 'p1\\nn/unrelated/file\\n'; }};"
        );
        let output = run_gc_gates(
            &producers,
            setup,
            "[ ! -e \"$TMPDIR/attempts\" ] || exit 31;",
            WORKER,
        );
        assert!(output.status.success(), "{references}: {output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("handles=0 handles_source=none"),
            "{output:?}"
        );
        assert!(
            stdout.ends_with("handles=unknown\nprocesses=free\ncollect=no\n"),
            "{output:?}"
        );
    }
}

#[test]
fn gc_shell_only_uses_lsof_on_a_confirmed_mac_without_procfs() {
    for (uname, expected) in [
        ("printf Darwin", "held"),
        ("printf Linux", "unknown"),
        ("printf Darwin; return 1", "unknown"),
        ("return 1", "unknown"),
    ] {
        let fixture = Fixture::new();
        let script = gc_gate_script(&format!("uname() {{ {uname}; }}"), "")
            .replace("[ -d /proc/self/fd ]", "false");
        let output = gc_shell(
            &fixture,
            "lsof() { printf 'p999999\\nn/candidate/pool/artifact.o\\n'; };",
        )
        .args(["-c", &script])
        .output()
        .unwrap();
        assert!(output.status.success(), "{uname}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .ends_with(&format!("handles={expected}\nprocesses=free\ncollect=no\n")),
            "{uname}: {output:?}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn gc_shell_requires_a_successful_exact_census_probe_even_with_a_working_writer() {
    use std::os::unix::fs::PermissionsExt as _;

    for probe in [
        "exit 125",
        "echo 'rch-wkr proc-references v2'; exit 0",
        "echo 'rch-wkr proc-references v1'; exit 17",
    ] {
        let fixture = Fixture::new();
        let worker = fixture.directory.path().join("old-worker");
        std::fs::write(
            &worker,
            format!(
                "#!/bin/sh\ncase \"$*\" in\n\
                 'control-capture proc-references-probe') {probe} ;;\n\
                 'control-capture proc-references') echo /unrelated/file ;;\n\
                 *) exec \"$RCH_TEST_REAL_WORKER\" \"$@\" ;;\nesac\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o755)).unwrap();
        let output = run_gc_gates("", "", "", worker.to_str().unwrap());
        assert!(output.status.success(), "{probe}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .ends_with("handles=unknown\nprocesses=free\ncollect=no\n"),
            "{probe}: {output:?}"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("RCH_GC_CENSUS_UNAVAILABLE"),
            "{probe}: {output:?}"
        );
    }
}

/// bd-2cdie: an installed census reader decides alone. Both fixture producers
/// report the candidate as free, so a reader that fails or prints nothing must
/// leave the gate unknown rather than fall back to them.
#[cfg(target_os = "linux")]
#[test]
fn gc_shell_never_downgrades_a_failed_census_reader() {
    for (reader, expected) in [
        (
            "printf '/unrelated/file\\n'",
            "handles=free\nprocesses=free\ncollect=yes\n",
        ),
        (
            "printf '/candidate/pool/artifact.o\\n'",
            "handles=held\nprocesses=free\ncollect=no\n",
        ),
        (
            "printf '/unrelated/file\\n'; exit 1",
            "handles=unknown\nprocesses=free\ncollect=no\n",
        ),
        ("exit 0", "handles=unknown\nprocesses=free\ncollect=no\n"),
    ] {
        let setup = format!(
            "cat > \"$TMPDIR/census-reader\" <<'READER'\n#!/bin/sh\n{reader}\nREADER\n\
             chmod 755 \"$TMPDIR/census-reader\";"
        );
        let output = run_gc_gates("", &setup, "", WORKER);
        assert!(output.status.success(), "{reader}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).ends_with(expected),
            "{reader}: {output:?}"
        );
    }
}

#[test]
fn gc_shell_refuses_unsupported_native_snapshot_workers() {
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = Fixture::new();
    let failed_probe = fixture.directory.path().join("failed-probe");
    std::fs::write(
        &failed_probe,
        b"#!/bin/sh\nprintf 'rch-wkr control-capture snapshot v1\\n'\nexit 17\n",
    )
    .unwrap();
    std::fs::set_permissions(&failed_probe, std::fs::Permissions::from_mode(0o755)).unwrap();
    for worker in [
        "/bin/true",
        "/absent/rch-wkr",
        failed_probe.to_str().unwrap(),
    ] {
        let output = run_gc_gates("", "", "", worker);
        assert!(output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .ends_with("handles=unknown\nprocesses=unknown\ncollect=no\n"),
            "{output:?}"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("RCH_GC_SNAPSHOT_UNAVAILABLE"),
            "{output:?}"
        );
    }
}

#[test]
fn gc_shell_keeps_its_witness_but_inventory_producers_do_not_inherit_it() {
    let output = run_gc_gates(
        "if [ \"$1\" != -o ] && ( : <&8 ) 2>/dev/null; then exit 19; fi;",
        "printf 'metadata witness\\n' > \"$TMPDIR/witness\"; exec 8<\"$TMPDIR/witness\";",
        "IFS= read -r witness <&8 || exit 20; [ \"$witness\" = 'metadata witness' ] || exit 21;",
        WORKER,
    );
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .ends_with("handles=free\nprocesses=free\ncollect=yes\n"),
        "{output:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn gc_shell_protects_a_real_open_artifact() {
    use std::os::fd::AsRawFd as _;

    let fixture = Fixture::new();
    let candidate = fixture.directory.path().join("live-pool");
    std::fs::create_dir(&candidate).unwrap();
    let artifact = candidate.join("artifact.o");
    std::fs::write(&artifact, b"retained build output").unwrap();
    let held = std::fs::File::open(&artifact).unwrap();
    // Read an actual stable kernel descriptor, avoiding unrelated /proc races
    // caused by parallel test processes starting and exiting during find.
    let producers = format!(
        "references() {{ /usr/bin/find /proc/{}/fd/{} -maxdepth 0 -printf '%l\\n'; }};",
        std::process::id(),
        held.as_raw_fd(),
    );
    let output = gc_shell(&fixture, &producers)
        .env("RCH_TEST_CANDIDATE", &candidate)
        .args(["-c", &gc_gate_script("", "")])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .ends_with("handles=held\nprocesses=free\ncollect=no\n"),
        "{output:?}"
    );
    assert_eq!(std::fs::read(artifact).unwrap(), b"retained build output");
}

fn live_long_command(fixture: &Fixture, candidate: &Path) -> OwnedGroup {
    let ready = fixture.directory.path().join("live-process-ready");
    let mut command = Command::new("/bin/sh");
    command
        .args([
            "-c",
            "printf ready > \"$3\"; /bin/sleep 30 & wait",
            "live-gc-candidate",
        ])
        .arg("x".repeat(16_384))
        .arg(candidate)
        .arg(&ready);
    let child = OwnedGroup::spawn(command);
    child.ready(&ready);
    child
}

#[test]
fn gc_shell_protects_long_live_arguments_without_matching_its_own_observer() {
    let fixture = Fixture::new();
    let candidate = fixture.directory.path().join("live-pool");
    let child = live_long_command(&fixture, &candidate);
    let mut command = gc_shell(&fixture, "ps() { /bin/ps \"$@\"; };");
    // Put the candidate into the GC shell's own argv as real apply scripts do.
    // Its ancestor chain must be excluded, while the unrelated live child is
    // still visible beyond a normal ps display width.
    command
        .env("COLUMNS", "80")
        .env("RCH_TEST_CANDIDATE", &candidate)
        .args([
            "-c",
            &gc_gate_script("", &format!("# {}", candidate.display())),
        ]);
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .ends_with("handles=free\nprocesses=held\ncollect=no\n"),
        "{output:?}"
    );
    rustix::process::kill_process_group(child.pid, Signal::KILL).unwrap();
    child.finish();
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .ends_with("handles=free\nprocesses=free\ncollect=yes\n"),
        "{output:?}"
    );
}

#[cfg(target_os = "linux")]
fn gc_claim_fixture(fixture: &Fixture) -> (PathBuf, PathBuf, PathBuf, Vec<u8>) {
    use sha2::{Digest as _, Sha256};

    let registry = fixture.directory.path().join("claims");
    std::fs::create_dir(&registry).unwrap();
    let candidate = fixture.directory.path().join("claim-pool");
    let payload = format!("{}\n", candidate.display()).into_bytes();
    let digest: String = Sha256::digest(&payload)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let name = format!("fc-00000000-0000-4000-8000-000000000001.{digest}.claim");
    let claim = registry.join(name);
    std::fs::write(&claim, &payload).unwrap();
    (registry, candidate, claim, payload)
}

#[cfg(target_os = "linux")]
#[test]
fn gc_abandoned_claims_keep_ownership_after_incomplete_or_unreadable_snapshots() {
    use std::os::unix::fs::PermissionsExt as _;

    // A worker without the native census still runs the checked `find`.
    const LEGACY: &str = "[ \"$*\" = 'control-capture proc-references-probe' ] && exit 1";
    const NATIVE_PARTIAL: &str = "if [ \"$*\" = 'control-capture proc-references' ]; then \
                                  printf '/partial\\n'; exit 1; fi";
    for (worker, producers, setup, expected) in [
        (
            LEGACY,
            "find() { printf '/partial\\n'; return 1; };",
            "",
            "RCH_GC_CLAIMS incomplete-handles",
        ),
        (NATIVE_PARTIAL, "", "", "RCH_GC_CLAIMS incomplete-handles"),
        (
            "",
            "ps() { printf '999999 partial\\n'; return 1; };",
            "",
            "RCH_GC_CLAIMS incomplete-processes",
        ),
        (
            "",
            "",
            "awk() { printf free; return 2; };",
            "keep unreadable-handles",
        ),
    ] {
        let fixture = Fixture::new();
        let (registry, _, claim, payload) = gc_claim_fixture(&fixture);
        let wrapper = fixture.directory.path().join("rch-wkr");
        std::fs::write(
            &wrapper,
            format!("#!/bin/sh\n{worker}\nexec '{WORKER}' \"$@\"\n"),
        )
        .unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let script = rch_common::stale_target_reap::abandoned_gc_claims_command_with_registry(
            true,
            registry.to_str().unwrap(),
            0,
        );
        assert!(script.contains(SYSTEM_READER), "reader path moved");
        // The two handle cases inject their failure into the branches of a
        // worker WITHOUT the operator-installed setcap census reader. On a
        // host that has it, the fixed reader path would complete the census
        // before the injected failure is reached (bd-nzpp2), so point it at a
        // path that cannot exist. The process and awk cases keep the host's
        // real handle census (a non-root host needs the reader to get past
        // it). The reader branch itself is covered by rch-common's
        // abandoned_claims_require_complete_census_from_the_selected_reader.
        let script = if expected == "RCH_GC_CLAIMS incomplete-handles" {
            let absent_reader = fixture.directory.path().join("no-system-reader");
            script.replace(SYSTEM_READER, absent_reader.to_str().unwrap())
        } else {
            script
        };
        let output = gc_shell(&fixture, producers)
            .env("RCH_WKR_BIN", &wrapper)
            .args(["-c", &format!("{setup}\n{script}")])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains(expected),
            "{output:?}"
        );
        assert_eq!(std::fs::read(&claim).unwrap(), payload);
        assert!(
            !registry
                .join("released")
                .join(claim.file_name().unwrap())
                .exists()
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn gc_abandoned_claims_keep_long_live_processes_and_release_the_metadata_witness() {
    let fixture = Fixture::new();
    let (registry, candidate, claim, payload) = gc_claim_fixture(&fixture);
    let child = live_long_command(&fixture, &candidate);
    let mut command = gc_shell(
        &fixture,
        "if ( : <&8 ) 2>/dev/null; then exit 19; fi; ps() { /bin/ps \"$@\"; };",
    );
    let script = rch_common::stale_target_reap::abandoned_gc_claims_command_with_registry(
        false,
        registry.to_str().unwrap(),
        0,
    );
    command
        .env("RCH_WKR_BIN", WORKER)
        .env("COLUMNS", "80")
        .args(["-c", &script]);
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("keep live-process"),
        "{output:?}"
    );
    assert_eq!(std::fs::read(&claim).unwrap(), payload);
    rustix::process::kill_process_group(child.pid, Signal::KILL).unwrap();
    child.finish();
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("would-release abandoned"),
        "{output:?}"
    );
    assert_eq!(std::fs::read(&claim).unwrap(), payload);
    // No inventory producer may retain the registry lock after the GC shell.
    let output = Command::new("flock")
        .args(["-n", "-E", "73"])
        .arg(registry.join("metadata.lock"))
        .arg("/bin/true")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

#[cfg(target_os = "linux")]
#[test]
fn gc_shell_rejects_real_enospc_even_if_the_producer_succeeds() {
    use std::io::Write as _;

    if let Ok(mode) = std::env::var("RCH_TEST_GC_ENOSPC_MODE") {
        let mount = PathBuf::from(std::env::var_os("RCH_TEST_GC_ENOSPC_MOUNT").unwrap());
        let output = Command::new("mount")
            .args(["-t", "tmpfs", "-o", "size=8m,nr_inodes=256", "tmpfs"])
            .arg(&mount)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let allowance = match mode.as_str() {
            "full" => 0,
            "partial-handles" => 4096,
            "partial-processes" => 8192,
            _ => panic!("unexpected ENOSPC fixture mode: {mode}"),
        };
        let filler = std::fs::File::create(mount.join("filler")).unwrap();
        rustix::fs::fallocate(
            &filler,
            rustix::fs::FallocateFlags::empty(),
            0,
            8 * 1024 * 1024 - allowance,
        )
        .unwrap();
        let fixture = Fixture::new();
        // Ignore a broken producer pipe deliberately: successful lsof versions
        // can do this after a disk fills. Only the native writer can reject it.
        let bulk = "dd if=/dev/zero bs=65536 count=4 2>/dev/null; return 0;";
        let producers = if mode == "partial-processes" {
            format!("ps() {{ if [ \"$1\" = -o ]; then printf '1\\n'; else {bulk} fi; }};")
        } else {
            format!("references() {{ {bulk} }}; lsof() {{ {bulk} }};")
        };
        let script = gc_gate_script(
            "",
            "printf 'handle_bytes=%s\\nprocess_bytes=%s\\n' \
             \"$(wc -c < \"$__held\")\" \"$(wc -c < \"$__proc\")\";",
        );
        let output = gc_shell(&fixture, &producers)
            .env("TMPDIR", &mount)
            .env("RCH_GC_SCRATCH", &mount)
            .args(["-c", &script])
            .output()
            .unwrap();
        assert!(output.status.success(), "{mode}: {output:?}");
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.ends_with("collect=no\n"), "{mode}: {output:?}");
        let (evidence, bytes) = if mode == "partial-processes" {
            assert!(text.contains("handles=free\n"), "{output:?}");
            ("processes=unknown\n", "process_bytes=")
        } else {
            ("handles=unknown\n", "handle_bytes=")
        };
        assert!(text.contains(evidence), "{mode}: {output:?}");
        if mode != "full" {
            let count: u64 = text
                .lines()
                .find_map(|line| line.strip_prefix(bytes))
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            assert!(count > 0, "a real prefix must precede ENOSPC: {output:?}");
        }
        let mut probe = std::fs::File::create(mount.join("enospc-probe")).unwrap();
        let error = probe.write_all(b"x").unwrap_err();
        assert_eq!(
            error.raw_os_error(),
            Some(rustix::io::Errno::NOSPC.raw_os_error())
        );
        return;
    }
    // As with the previous fixture, kernel namespace policy may prevent an
    // isolated tmpfs. Report that restriction; the unprivileged real short-
    // write regression above still runs on every Linux/macOS test host.
    let probe = Command::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--fork",
            "/bin/true",
        ])
        .output();
    if !probe.as_ref().is_ok_and(|output| output.status.success()) {
        eprintln!("isolated ENOSPC fixture unavailable: {probe:?}");
        return;
    }
    let fixture = Fixture::new();
    for mode in ["full", "partial-handles", "partial-processes"] {
        let mount = fixture.directory.path().join(mode);
        std::fs::create_dir(&mount).unwrap();
        let output = Command::new("unshare")
            .args(["--user", "--map-root-user", "--mount", "--fork"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "gc_shell_rejects_real_enospc_even_if_the_producer_succeeds",
                "--nocapture",
            ])
            .env("RCH_TEST_GC_ENOSPC_MODE", mode)
            .env("RCH_TEST_GC_ENOSPC_MOUNT", &mount)
            .output()
            .unwrap();
        assert!(output.status.success(), "{mode}: {output:?}");
    }
}

#[test]
fn refused_operations_do_not_wait_for_inherited_diagnostic_pipe_capacity() {
    use std::io::Read as _;

    for cause in ["invalid", "deadline", "cancel", "producer"] {
        let fixture = Fixture::new();
        let pids = fixture.directory.path().join("pids");
        let release = fixture.directory.path().join("release");
        let mut command = if cause == "invalid" {
            let mut command = fixture.command();
            command.args(["0", "/bin/true"]);
            command
        } else {
            let (_path, mut command) =
                fixture.snapshot(if cause == "deadline" { 1000 } else { 5000 });
            command
                .args([
                    "/bin/sh",
                    "-c",
                    "if [ \"$2\" = producer ]; then printf '%s\\n' $$ > \"$1\"; while [ ! -f \"$3\" ]; do /bin/sleep 0.01; done; exit 37; fi; trap '' TERM; /bin/sleep 30 & printf '%s %s\\n' $$ $! > \"$1\"; wait",
                    "snapshot-diagnostic-backpressure",
                ])
                .arg(&pids)
                .arg(cause)
                .arg(&release);
            command
        };
        let (mut reader, writer) = std::io::pipe().unwrap();
        let original_flags = rustix::fs::fcntl_getfl(&writer).unwrap();
        rustix::fs::fcntl_setfl(&writer, original_flags | rustix::fs::OFlags::NONBLOCK).unwrap();
        let mut filled = 0;
        // Fill to the last byte so even a short diagnostic has no capacity.
        for bytes in [vec![b'x'; 4096], vec![b'x']] {
            loop {
                match rustix::io::write(&writer, &bytes) {
                    Ok(count) => {
                        assert!(count > 0);
                        filled += count;
                    }
                    Err(rustix::io::Errno::AGAIN) => break,
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(error) => panic!("could not fill diagnostic pipe: {error}"),
                }
            }
        }
        assert!(filled > 0);
        rustix::fs::fcntl_setfl(&writer, original_flags).unwrap();
        let process = command
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(writer.try_clone().unwrap()))
            .spawn()
            .unwrap();
        let child = OwnedGroup {
            pid: Pid::from_child(&process),
            child: Some(process),
        };
        // Command can retain its configured stderr descriptor for another
        // spawn. Close it now so it cannot hold the pipe open during readback.
        drop(command);
        if cause != "invalid" {
            child.ready(&pids);
        }
        if cause == "cancel" {
            rustix::process::kill_process(child.pid, Signal::TERM).unwrap();
        } else if cause == "producer" {
            // Keep the producer alive until readiness has been observed.
            std::fs::write(&release, b"release").unwrap();
        }
        // Retain the unread pipe until the actual worker exits. The old
        // blocking diagnostic hangs here after deadline/producer settlement.
        let output = child.finish();
        assert_eq!(output.status.code(), Some(125), "{cause}: {output:?}");
        assert!(output.stdout.is_empty());
        if cause != "invalid" {
            assert_snapshot_producers_stopped(&pids);
        }
        assert_eq!(
            rustix::fs::fcntl_getfl(&writer).unwrap(),
            original_flags,
            "{cause}: the caller's stderr flags were not restored"
        );
        drop(writer);
        let mut preserved = Vec::new();
        reader.read_to_end(&mut preserved).unwrap();
        assert_eq!(preserved, vec![b'x'; filled]);
    }
}
