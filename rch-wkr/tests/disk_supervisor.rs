//! Native disk supervision with real worker processes and allocated output.
//! These local Unix checks do not qualify remote fleet behavior.

#![cfg(unix)]

use std::cell::Cell;
#[cfg(target_os = "linux")]
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, WaitId, WaitIdOptions};
use serde_json::{Value, json};

const WORKER: &str = env!("CARGO_BIN_EXE_rch-wkr");
const MARKER: &str = "RCH_NATIVE_TEST_DISK_BUDGET:";
const USAGE: &str = "RCH_NATIVE_TEST_DISK_USAGE:";
const MIB: u64 = 1 << 20;
/// Every fixture's cache dir; its presence marks a temp tree as this suite's.
const TARGET_NAME: &str = "target ' $literal cache";
/// Older than any live run of this suite, so healing never touches a concurrent fixture.
const STALE_FIXTURE: Duration = Duration::from_secs(3600);

use rch_common::testing::injection::RCH_DISK_SUPERVISOR_INJECT_REGISTRY as REGISTRY_ENV;

struct Fixture {
    _dir: tempfile::TempDir,
    root: PathBuf,
    target: PathBuf,
    /// This fixture's own build-disk/CPU registry, shared by every worker it
    /// spawns. On a fleet worker the UID-wide ledger also holds the user's
    /// live builds (the gate job running these tests among them) and the
    /// other tests' workers, which refused or timed out these budgets before
    /// they started (exit 120, bd-7pfvo). Release workers ignore it.
    registry: PathBuf,
    next: Cell<usize>,
}

impl Fixture {
    fn new() -> Self {
        Self::within(&std::env::temp_dir())
    }

    fn within(parent: &Path) -> Self {
        heal_stale_fixtures();
        let dir = tempfile::tempdir_in(parent).unwrap();
        let root = dir.path().canonicalize().unwrap();
        let target = root.join(TARGET_NAME);
        fs::create_dir(&target).unwrap();
        Self {
            _dir: dir,
            // A fresh path: the worker creates it 0700, whatever the umask.
            registry: root.join("registry"),
            root,
            target,
            next: Cell::new(0),
        }
    }

    fn invocation(&self, budget: u64, floor: u64) -> (PathBuf, Value, Command) {
        let index = self.next.get();
        self.next.set(index + 1);
        let receipt = self.root.join(format!("receipt-{index}"));
        let plan = json!({
            "probe": [&self.target], "output": [&self.target], "receipt": &receipt,
            "receipt_initialized": false, "timeout_seconds": 0,
            "warm_policy": null, "require_incremental_tracking": false,
        });
        let mut command = Command::new(WORKER);
        command
            .args([
                "disk-supervise",
                &budget.to_string(),
                &floor.to_string(),
                MARKER,
            ])
            .arg(&self.target)
            .env("RCH_TIMING_SCALE", "1")
            .env("TOKIO_WORKER_THREADS", "0")
            // The login that runs this test may lend fewer slots than it has.
            .env("HOME", &self.root)
            .current_dir(&self.target)
            .env(REGISTRY_ENV, &self.registry);
        (receipt, plan, command)
    }

    fn shell(&self, budget: u64, floor: u64, body: &str) -> (PathBuf, OwnedGroup) {
        let (receipt, plan, mut command) = self.invocation(budget, floor);
        command
            .arg(plan.to_string())
            .args(["tracked", "/bin/sh", "-c", body]);
        (receipt, OwnedGroup::spawn(command, None))
    }

    /// A command that says `ready` and then brings a new file of 4 MiB into the
    /// build folder in one step. The supervisor may look while a file is still
    /// being written, and then it rightly stops the build with less than that.
    fn bring_in_four_mebibytes(&self, name: &str) -> String {
        let outside = self.root.join(name);
        let mut random = fs::File::open("/dev/urandom").unwrap().take(4 * MIB);
        std::io::copy(&mut random, &mut fs::File::create(outside).unwrap()).unwrap();
        format!("printf ready > ready; mv ../{name} {name}; sleep 30")
    }

    fn descriptor_script(&self, body: &str, input: Option<&[u8]>) -> (PathBuf, OwnedGroup) {
        let (receipt, plan, mut worker) = self.invocation(8 * MIB, 0);
        worker.arg(plan.to_string()).arg("tracked-script-v1");
        (receipt, self.descriptor_command(&worker, body, input))
    }

    fn descriptor_command(&self, worker: &Command, body: &str, input: Option<&[u8]>) -> OwnedGroup {
        let script = self.root.join(format!("command-{}", self.next.get()));
        fs::write(&script, body).unwrap();
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                "script=$1; shift; exec \"$@\" 4<\"$script\"",
                "rch-disk-script-test",
            ])
            .arg(script)
            .arg(worker.get_program())
            .args(worker.get_args())
            .env("RCH_TIMING_SCALE", "1")
            .env("TOKIO_WORKER_THREADS", "0")
            .current_dir(&self.target)
            .env(REGISTRY_ENV, &self.registry);
        OwnedGroup::spawn(command, input)
    }
}

/// The leader stays unreaped until every observation and cleanup signal ends.
/// A failed assertion therefore cannot turn a remembered PID into authority.
struct OwnedGroup {
    child: Option<Child>,
    pid: Pid,
}

impl OwnedGroup {
    fn spawn(mut command: Command, input: Option<&[u8]>) -> Self {
        let mut child = command
            .process_group(0)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(input) = input {
            child.stdin.take().unwrap().write_all(input).unwrap();
        }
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
        let deadline = Instant::now() + Duration::from_secs(10);
        while !fs::metadata(path).is_ok_and(|info| info.len() > 0) {
            if self.exited() {
                let _ = rustix::process::kill_process_group(self.pid, Signal::KILL);
                let stderr = self.child.as_ref().unwrap().stderr.as_ref().unwrap();
                let stderr = fs::File::from(stderr.as_fd().try_clone_to_owned().unwrap());
                let why = std::io::read_to_string(stderr);
                panic!("supervisor exited before payload became ready: {why:?}");
            }
            assert!(Instant::now() < deadline, "payload did not become ready");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn wait_for_exit(&self) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while !self.exited() {
            assert!(Instant::now() < deadline, "disk supervisor did not finish");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn finish(mut self) -> Output {
        self.wait_for_exit();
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

fn receipt(path: &Path, prefix: &str) -> Value {
    let text = fs::read_to_string(path).unwrap();
    let value = text
        .lines()
        .find_map(|line| line.strip_prefix(prefix))
        .unwrap_or_else(|| panic!("missing {prefix} in {text:?}"));
    serde_json::from_str(value).unwrap()
}

/// Restore only this test's permission fixtures, including after a failed
/// assertion. Leaving mode-000 descendants behind can poison a surrounding
/// remote test job's own temporary directory.
struct RestorePermissions(Vec<(PathBuf, u32)>);

impl Drop for RestorePermissions {
    fn drop(&mut self) {
        for (path, mode) in &self.0 {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(*mode));
        }
    }
}

/// A killed run (job timeout or cancel) skips every Drop guard and leaves its
/// mode-000 fixture in the job TMPDIR. On a worker that is the project mirror,
/// where the unreadable tree refuses every later job (bd-5h6fk). Restore owner
/// modes on such leftovers from earlier runs. Nothing is deleted: a readable
/// tree no longer fences the mirror, and removal stays an operator decision.
fn heal_stale_fixtures() {
    let Ok(entries) = fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    for entry in entries.flatten() {
        let root = entry.path();
        let stale = entry.file_name().to_string_lossy().starts_with(".tmp")
            && entry.file_type().is_ok_and(|kind| kind.is_dir())
            && fs::symlink_metadata(root.join(TARGET_NAME)).is_ok_and(|meta| meta.is_dir())
            && entry
                .metadata()
                .and_then(|meta| meta.modified())
                .ok()
                .and_then(|modified| modified.elapsed().ok())
                .is_some_and(|age| age > STALE_FIXTURE);
        if stale {
            restore_owner_modes(&root);
        }
    }
}

fn restore_owner_modes(directory: &Path) {
    let _ = fs::set_permissions(directory, fs::Permissions::from_mode(0o700));
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            restore_owner_modes(&entry.path());
        }
    }
}

fn permission_checks_apply(fixture: &Fixture) -> bool {
    let directory = fixture.root.join("permission-probe");
    fs::create_dir(&directory).unwrap();
    let _restore = RestorePermissions(vec![(directory.clone(), 0o700)]);
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o000)).unwrap();
    match fs::read_dir(&directory) {
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => true,
        Ok(_) => {
            eprintln!(
                "skipping permission regression: mode-000 directories are readable; run as an unprivileged user"
            );
            false
        }
        Err(error) => panic!("probe directory permissions: {error}"),
    }
}

#[test]
fn stale_fixture_left_by_a_killed_run_is_made_readable_again() {
    let mode = |path: &Path| fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777;
    // What a SIGKILLed run leaves: unreadable dirs, no Drop guard run.
    let stale = tempfile::tempdir().unwrap();
    let target = stale.path().join(TARGET_NAME);
    let locked = target.join(".rch-tmp/unreadable");
    fs::create_dir_all(&locked).unwrap();
    let _restore_stale = RestorePermissions(vec![(target.clone(), 0o700), (locked.clone(), 0o700)]);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o000)).unwrap();
    let old = std::time::SystemTime::now() - 2 * STALE_FIXTURE;
    fs::File::open(stale.path())
        .unwrap()
        .set_modified(old)
        .unwrap();
    // A concurrent run's fixture is fresh, so its deliberate mode 000 must stay.
    let live = Fixture::new();
    let _restore_live = RestorePermissions(vec![(live.target.clone(), 0o700)]);
    fs::set_permissions(&live.target, fs::Permissions::from_mode(0o000)).unwrap();

    heal_stale_fixtures();

    assert_eq!(mode(&target), 0o700);
    assert_eq!(mode(&locked), 0o700);
    assert_eq!(mode(&live.target), 0o000);
}

// Registry isolation is deliberately debug-only. Never use a release
// worker's real account-wide registry for the assertions below.
#[cfg(debug_assertions)]
#[test]
fn capabilities_report_live_reservations_once_without_pruning_the_ledger() {
    let fixture = Fixture::new();
    let probe_with = |tmpdir: &Path| {
        let caps = timely_report(|| {
            let output = Command::new(WORKER)
                .args(["capabilities", "--staging-root"])
                .arg(fixture.root.join("future-staging"))
                .env("RCH_WKR_CANONICAL_ROOT", &fixture.root)
                .env("RCH_WKR_ALIAS_ROOT", &fixture.root)
                .env(REGISTRY_ENV, &fixture.registry)
                // The shared Cargo cache lies in the worker's own `$TMPDIR`.
                .env("TMPDIR", tmpdir)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            serde_json::from_slice(&output.stdout).unwrap()
        });
        assert!(caps.measured_build_disk_gb().is_some(), "{caps:?}");
        assert!(
            !caps
                .probe_warnings
                .iter()
                .any(|w| w.contains("disk reservations unavailable")),
            "{caps:?}"
        );
        let cpu = caps.build_cpu_reservation_v1.expect("CPU report");
        assert!(cpu.capacity_slots > 0);
        (
            caps.build_disk_reservations_v1,
            cpu.reserved_slots,
            caps.cargo_cache_disk_v1,
        )
    };
    let probe = || {
        let (rows, cpu_slots, cache) = probe_with(&fixture.root);
        assert_eq!(cache, None, "it is on the projects disk");
        (rows, cpu_slots)
    };
    let (_, mut plan, mut command) = fixture.invocation(8 * MIB, 3 * MIB);
    plan["cpu_slots"] = json!(1);
    command.arg(plan.to_string()).args([
        "tracked",
        "/bin/sh",
        "-c",
        "echo ready >ready; while [ ! -f done ]; do sleep 0.1; done",
    ]);
    let owner = OwnedGroup::spawn(command, None);
    owner.ready(&fixture.target.join("ready"));
    let ledger = fixture.registry.join("ledger.json");
    let before = fs::read(&ledger).unwrap();
    let (rows, cpu_slots) = probe();
    assert_eq!(cpu_slots, 1);
    assert_eq!(rows.len(), 1, "{rows:?}");
    // `ready` may already count as written.
    assert_eq!(rows[0].reserved_bytes + rows[0].written_bytes, 8 * MIB);
    assert_eq!(rows[0].floor_bytes, 3 * MIB);
    assert!(rows[0].free_bytes > 0);
    assert_eq!(fs::read(&ledger).unwrap(), before);
    // The build doesn't use a cache on another filesystem.
    let (rows, _, cache) = probe_with(Path::new("/dev"));
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(cache.expect("the cache's own row").reserved_bytes, 0);
    fs::write(fixture.target.join("done"), b"done").unwrap();
    let result = owner.finish();
    assert!(result.status.success(), "{result:?}");
    let (rows, cpu_slots) = probe();
    assert!(rows.is_empty());
    assert_eq!(cpu_slots, 0);
    assert_eq!(fs::read(&ledger).unwrap(), before);
}

/// bd-xpan4.1: a running build publishes what it has written, and the report
/// charges that part of its budget no longer. The ledger stays as it was.
#[cfg(debug_assertions)]
#[test]
fn written_output_moves_from_the_reserved_to_the_written_part_of_the_budget() {
    const BUDGET: u64 = 256 * MIB;
    const OUTPUT: u64 = 64 * MIB;
    let fixture = Fixture::new();
    let (_, build) = fixture.shell(
        BUDGET,
        0,
        "head -c 67108864 /dev/urandom >output; echo ready >ready; \
         while [ ! -f done ]; do sleep 0.1; done",
    );
    build.ready(&fixture.target.join("ready"));
    let ledger = fixture.registry.join("ledger.json");
    let before = fs::read(&ledger).unwrap();
    let entries: Value = serde_json::from_slice(&before).unwrap();
    let count = fixture
        .registry
        .join(format!("written-{}", entries["entries"][0]["group"]));
    // It takes two walks, and they may start while the output still grows.
    let deadline = Instant::now() + Duration::from_secs(60);
    let written = loop {
        let written = (fs::read(&count).ok())
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .filter(|written| written["bytes"].as_u64().unwrap() >= OUTPUT);
        if let Some(written) = written {
            break written;
        }
        assert!(!build.exited(), "the build ended");
        assert!(Instant::now() < deadline, "no count of the output");
        thread::sleep(Duration::from_millis(50));
    };

    let free_at_admission = written["free_at_admission"].as_u64().unwrap();
    loop {
        let output = Command::new(WORKER)
            .args(["capabilities", "--staging-root"])
            .arg(fixture.root.join("future-staging"))
            .env("RCH_WKR_CANONICAL_ROOT", &fixture.root)
            .env("RCH_WKR_ALIAS_ROOT", &fixture.root)
            .env(REGISTRY_ENV, &fixture.registry)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let caps: rch_common::WorkerCapabilities = serde_json::from_slice(&output.stdout).unwrap();
        let [row] = caps.build_disk_reservations_v1[..] else {
            panic!("{caps:?}");
        };
        assert_eq!(row.reserved_bytes + row.written_bytes, BUDGET, "{row:?}");
        assert_eq!(fs::read(&ledger).unwrap(), before);
        // Other programs use this disk too. What they free counts against the
        // written bytes, for good if it is more than this build has taken, and
        // until the next walk otherwise.
        let taken = free_at_admission.saturating_sub(row.free_bytes);
        assert!(row.written_bytes <= taken, "{written} {row:?}");
        if row.written_bytes >= OUTPUT.min(taken) {
            break;
        }
        assert!(Instant::now() < deadline, "{written} {row:?}");
    }

    fs::write(fixture.target.join("done"), b"done").unwrap();
    let result = build.finish();
    assert!(result.status.success(), "{result:?}");
}

#[test]
fn supervised_wait_preserves_direct_exits_signals_and_nested_shell_status() {
    let fixture = Fixture::new();
    for (command, code, wait) in [
        ("exit 132", 132, json!({"exited":132})),
        ("exit 137", 137, json!({"exited":137})),
        ("exit 255", 255, json!({"exited":255})),
        ("kill -9 $$", 137, json!({"signaled":9})),
        (
            "/bin/sh -c 'kill -9 $$'; exit $?",
            137,
            json!({"exited":137}),
        ),
    ] {
        let (path, child) = fixture.shell(8 * MIB, 0, command);
        let output = child.finish();
        assert_eq!(output.status.code(), Some(code), "{command}: {output:?}");
        let observed = receipt(&path, USAGE);
        assert_eq!(observed["complete"], true);
        assert_eq!(observed["exit_code"], code);
        assert_eq!(observed["wait_v1"], wait);
    }
}

#[test]
fn native_probe_and_invalid_input_never_launch_a_payload() {
    let output = Command::new(WORKER)
        .args(["disk-supervise", "probe"])
        .env("TOKIO_WORKER_THREADS", "0")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"rch-wkr disk-supervise v1\n");
    assert!(output.stderr.is_empty());
    let output = Command::new(WORKER)
        .args(["disk-supervise", "probe-script"])
        .env("TOKIO_WORKER_THREADS", "0")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"rch-wkr disk-supervise script-fd-v1\n");
    assert!(output.stderr.is_empty());
    for budget in [0, u64::MAX] {
        let fixture = Fixture::new();
        let (_, child) = fixture.shell(budget, 0, "printf started > payload-started");
        let output = child.finish();
        assert!(!output.status.success(), "{output:?}");
        assert!(!fixture.target.join("payload-started").exists());
    }
    for scale in ["0", "NaN", "11", "1 trailing"] {
        let fixture = Fixture::new();
        let (_, plan, mut command) = fixture.invocation(8 * MIB, 0);
        command
            .arg(plan.to_string())
            .args(["tracked", "/bin/sh", "-c", "touch payload-started"])
            .env("RCH_TIMING_SCALE", scale);
        let output = OwnedGroup::spawn(command, None).finish();
        assert!(!output.status.success(), "{scale}: {output:?}");
        assert!(!fixture.target.join("payload-started").exists());
    }
}

/// Individual exec arguments remain below MAX_ARG_STRLEN, while their shell
/// program crosses it. The worker must carry the program outside argv all the
/// way through its guardian and supervisor without consuming workload stdin.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn descriptor_script_preserves_large_literal_argv_stdin_and_exit_once() {
    let fixture = Fixture::new();
    let executable = fixture.root.join("payload");
    fs::write(
        &executable,
        "#!/bin/sh\n[ ! -e /proc/self/fd/4 ] || exit 98\nIFS= read -r input || exit 99\nprintf '%s' \"$input\"\nprintf '%s\\0' \"$@\" > arguments\nprintf 'once\\n' >> invocations\nexit 37\n",
    )
    .unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
    let opaque = "$(printf expanded) `printf expanded` $HOME 'quoted'\n".repeat(1536);
    assert!(opaque.len() < 128 * 1024);
    let quote = |value: &str| format!("'{}'", value.replace('\'', "'\\''"));
    let body = format!(
        "exec {} {} {}\n\n",
        quote(&executable.to_string_lossy()),
        quote(&opaque),
        quote(&opaque),
    );
    assert!(body.len() > 128 * 1024);
    let error = Command::new("/bin/sh")
        .args(["-lc", &body])
        .spawn()
        .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(7), "{error}");
    let input = b"stdin $HOME `literal` \\ untouched\n";
    let (path, child) = fixture.descriptor_script(&body, Some(input));
    let output = child.finish();
    assert_eq!(output.status.code(), Some(37), "{output:?}");
    assert_eq!(output.stdout, &input[..input.len() - 1]);
    assert_eq!(
        fs::read(fixture.target.join("arguments")).unwrap(),
        format!("{opaque}\0{opaque}\0").as_bytes()
    );
    assert_eq!(
        fs::read(fixture.target.join("invocations")).unwrap(),
        b"once\n"
    );
    let usage = receipt(&path, USAGE);
    assert_eq!(usage["complete"], true);
    assert_eq!(usage["exit_code"], 37);
}

#[test]
fn descriptor_script_rejects_absent_descriptor_and_oversized_input() {
    let fixture = Fixture::new();
    let (_, plan, mut worker) = fixture.invocation(8 * MIB, 0);
    worker.arg(plan.to_string()).arg("tracked-script-v1");
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", "exec 4<&-; exec \"$@\"", "rch-no-script-test"])
        .arg(worker.get_program())
        .args(worker.get_args())
        .env(REGISTRY_ENV, &fixture.registry);
    let output = OwnedGroup::spawn(command, None).finish();
    assert_eq!(output.status.code(), Some(120), "{output:?}");

    let (_, plan, mut worker) = fixture.invocation(8 * MIB, 0);
    worker.arg(plan.to_string()).args([
        "tracked-script-v1",
        "/bin/sh",
        "-c",
        "printf started > payload-started",
    ]);
    let output = fixture.descriptor_command(&worker, "exit 0", None).finish();
    assert_eq!(output.status.code(), Some(120), "{output:?}");

    for (byte, count) in [("x", 8 << 20), ("\0", 1), ("\0", 8 << 20)] {
        let body = format!(
            "# {}\nprintf started > payload-started\n",
            byte.repeat(count)
        );
        let (_, child) = fixture.descriptor_script(&body, None);
        let output = child.finish();
        assert_eq!(output.status.code(), Some(125), "{output:?}");
        assert!(!fixture.target.join("payload-started").exists());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn ordinary_mode_closes_unrelated_script_descriptor() {
    let fixture = Fixture::new();
    let (_, plan, mut worker) = fixture.invocation(8 * MIB, 0);
    worker.arg(plan.to_string()).args([
        "tracked",
        "/bin/sh",
        "-c",
        "[ ! -e /proc/self/fd/4 ] || exit 98; printf isolated",
    ]);
    let output = fixture
        .descriptor_command(&worker, "printf leaked", None)
        .finish();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"isolated");
}

#[cfg(target_os = "linux")]
#[test]
fn descriptor_script_deadline_stops_a_stalled_producer_before_eval() {
    let fixture = Fixture::new();
    let (path, mut plan, mut worker) = fixture.invocation(8 * MIB, 0);
    plan["timeout_seconds"] = 1.into();
    worker.arg(plan.to_string()).arg("tracked-script-v1");
    let pipe = fixture.root.join("script-pipe");
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        &pipe,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )
    .unwrap();
    let mut command = Command::new("/bin/sh");
    command
        .args([
            "-c",
            "pipe=$1; shift; (printf 'printf started > payload-started\\n'; sleep 30) >\"$pipe\" & exec \"$@\" 4<\"$pipe\"",
            "rch-stalled-script-test",
        ])
        .arg(pipe)
        .arg(worker.get_program())
        .args(worker.get_args())
        .env("RCH_TIMING_SCALE", "1")
        .env("TOKIO_WORKER_THREADS", "0")
        .current_dir(&fixture.target)
        .env(REGISTRY_ENV, &fixture.registry);
    let output = OwnedGroup::spawn(command, None).finish();
    assert!(!output.status.success(), "{output:?}");
    assert!(!fixture.target.join("payload-started").exists());
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.lines().any(|line| line == "RCH_NATIVE_TEST"), "{text}");
    assert_eq!(receipt(&path, USAGE)["complete"], false);
}

#[test]
fn completed_commands_preserve_bytes_status_and_bound_receipts() {
    for status in [0, 37] {
        let fixture = Fixture::new();
        let body = format!(
            "printf 'compiler-output\\n'; printf unterminated-error >&2; printf small > artifact; exit {status}"
        );
        let (path, child) = fixture.shell(8 * MIB, 0, &body);
        let output = child.finish();
        assert_eq!(output.status.code(), Some(status), "{output:?}");
        assert_eq!(output.stdout, b"compiler-output\n");
        assert!(output.stderr.starts_with(b"unterminated-error"));
        let usage = receipt(&path, USAGE);
        assert_eq!(usage["complete"], true);
        assert_eq!(usage["output_complete"], true);
        assert_eq!(usage["exit_code"], status);
        assert!(usage["peak_output_bytes"].as_u64().unwrap() >= 4096);
        assert_eq!(fs::read(fixture.target.join("artifact")).unwrap(), b"small");
        assert!(fs::metadata(path).unwrap().len() <= 8192);
    }
}

#[test]
fn stale_unreadable_descendants_allow_later_jobs_without_learning_a_partial_pool() {
    let fixture = Fixture::new();
    if !permission_checks_apply(&fixture) {
        return;
    }
    let temporary = fixture.target.join(".rch-tmp");
    let unreadable = temporary.join("unreadable");
    let unsearchable = temporary.join("unsearchable");
    let file = temporary.join("mode-000.txt");
    fs::create_dir_all(&unreadable).unwrap();
    fs::create_dir(&unsearchable).unwrap();
    fs::write(unreadable.join("hidden"), b"retained output").unwrap();
    fs::write(unsearchable.join("hidden"), b"retained output").unwrap();
    fs::write(&file, b"unreadable file").unwrap();
    let _restore = RestorePermissions(vec![
        (unreadable.clone(), 0o700),
        (unsearchable.clone(), 0o700),
        (file.clone(), 0o600),
    ]);
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
    fs::set_permissions(&unsearchable, fs::Permissions::from_mode(0o400)).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
    assert_eq!(
        fs::read_dir(&unreadable).unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        fs::symlink_metadata(unsearchable.join("hidden"))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        fs::read(&file).unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );

    // Repeat against the same stale tree: one successful job must not merely
    // defer the refusal to the next admission or final scan.
    for status in [0, 37] {
        let (path, child) = fixture.shell(
            8 * MIB,
            0,
            &format!("printf ran; printf visible > artifact; exit {status}"),
        );
        let output = child.finish();
        assert_eq!(output.status.code(), Some(status), "{output:?}");
        assert_eq!(output.stdout, b"ran");
        let usage = receipt(&path, USAGE);
        assert_eq!(usage["complete"], true);
        assert_eq!(usage["output_complete"], false);
        assert_eq!(usage["exit_code"], status);
        assert!(usage["incremental"].is_null());
        assert!(!fs::read_to_string(&path).unwrap().contains(MARKER));
    }
}

#[test]
fn runtime_unreadable_descendants_preserve_test_status_through_periodic_and_final_scans() {
    for status in [0, 37] {
        let fixture = Fixture::new();
        if !permission_checks_apply(&fixture) {
            return;
        }
        let temporary = fixture.target.join(".rch-tmp");
        let _restore = RestorePermissions(vec![
            (temporary.join("unreadable"), 0o700),
            (temporary.join("unsearchable"), 0o700),
            (temporary.join("mode-000.txt"), 0o600),
        ]);
        let body = format!(
            "set -e; mkdir -p .rch-tmp/unreadable .rch-tmp/unsearchable; \
             printf hidden > .rch-tmp/unreadable/hidden; \
             printf hidden > .rch-tmp/unsearchable/hidden; \
             printf unreadable > .rch-tmp/mode-000.txt; \
             chmod 000 .rch-tmp/unreadable .rch-tmp/mode-000.txt; \
             chmod 400 .rch-tmp/unsearchable; printf ready > ready; \
             sleep 3; printf survived; exit {status}"
        );
        let (path, child) = fixture.shell(8 * MIB, 0, &body);
        child.ready(&fixture.target.join("ready"));
        assert_eq!(
            fs::read_dir(temporary.join("unreadable"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        let output = child.finish();
        assert_eq!(output.status.code(), Some(status), "{output:?}");
        assert_eq!(output.stdout, b"survived");
        let usage = receipt(&path, USAGE);
        assert_eq!(usage["complete"], true);
        assert_eq!(usage["output_complete"], false);
        assert_eq!(usage["exit_code"], status);
        assert!(usage["incremental"].is_null());
        assert!(!fs::read_to_string(&path).unwrap().contains(MARKER));
        assert_eq!(
            fs::metadata(temporary.join("unreadable"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0,
            "the monitor must not change workload permissions"
        );
    }
}

#[test]
fn unreadable_descendants_do_not_hide_excess_visible_growth() {
    let fixture = Fixture::new();
    if !permission_checks_apply(&fixture) {
        return;
    }
    let unreadable = fixture.target.join(".rch-tmp/unreadable");
    fs::create_dir_all(&unreadable).unwrap();
    let _restore = RestorePermissions(vec![(unreadable.clone(), 0o700)]);
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
    let grow = fixture.bring_in_four_mebibytes("large-output");
    let (path, child) = fixture.shell(MIB, 0, &grow);
    child.ready(&fixture.target.join("ready"));
    let output = child.finish();
    assert!(!output.status.success(), "{output:?}");
    let failure = receipt(&path, MARKER);
    assert_eq!(failure["reason"], "growth");
    assert_eq!(failure["started"], true);
    assert!(failure["growth_bytes"].as_u64().unwrap() >= 4 * MIB);
    assert!(failure["free_bytes"].as_u64().unwrap() > 0);
}

#[test]
fn unreadable_output_root_still_refuses_before_launch() {
    let fixture = Fixture::new();
    if !permission_checks_apply(&fixture) {
        return;
    }
    let _restore = RestorePermissions(vec![(fixture.target.clone(), 0o700)]);
    fs::set_permissions(&fixture.target, fs::Permissions::from_mode(0o000)).unwrap();
    let (path, plan, mut command) = fixture.invocation(8 * MIB, 0);
    command
        .current_dir(&fixture.root)
        .arg(plan.to_string())
        .args(["tracked", "/bin/sh", "-c", "touch payload-started"]);
    let output = OwnedGroup::spawn(command, None).finish();
    assert_eq!(output.status.code(), Some(120), "{output:?}");
    let failure = receipt(&path, MARKER);
    assert_eq!(failure["reason"], "monitor_unavailable");
    assert_eq!(failure["started"], false);
    assert!(!fixture.root.join("payload-started").exists());
}

#[test]
fn missing_disk_root_receipts_identify_the_check_before_and_after_launch() {
    for (field, operation, started) in [
        ("output", "stat output[1]", false),
        ("probe", "open probe[1]", false),
        ("probe", "open probe[1]", true),
    ] {
        let fixture = Fixture::new();
        let extra = fixture.root.join("a private name");
        if started {
            fs::create_dir(&extra).unwrap();
        }
        let (path, mut plan, mut command) = fixture.invocation(8 * MIB, 0);
        plan[field] = json!([fixture.target, extra]);
        command.arg(plan.to_string()).args([
            "tracked",
            "/bin/sh",
            "-c",
            "printf ready > ready; exec sleep 30",
        ]);
        let child = OwnedGroup::spawn(command, None);
        let ready = fixture.target.join("ready");
        if started {
            child.ready(&ready);
            fs::rename(&extra, fixture.root.join("saved")).unwrap();
        }
        let output = child.finish();
        assert!(!output.status.success(), "{output:?}");
        assert_eq!(ready.exists(), started);
        let failure = receipt(&path, MARKER);
        assert_eq!(failure["reason"], "monitor_unavailable");
        assert_eq!(failure["started"], started);
        let cause = std::io::Error::from_raw_os_error(rustix::io::Errno::NOENT.raw_os_error());
        assert_eq!(failure["detail"], format!("{operation}: {cause}"));
        if started {
            assert!(failure["free_bytes"].as_u64().unwrap() > 0);
            assert_eq!(receipt(&path, USAGE)["complete"], false);
        } else {
            assert_eq!(output.status.code(), Some(120));
        }
    }
}

#[test]
fn runtime_unreadable_output_root_stays_fatal_with_last_known_free_space() {
    let fixture = Fixture::new();
    if !permission_checks_apply(&fixture) {
        return;
    }
    let _restore = RestorePermissions(vec![(fixture.target.clone(), 0o700)]);
    let (path, child) = fixture.shell(8 * MIB, 0, "printf started; chmod 000 .; sleep 30");
    let output = child.finish();
    assert!(!output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"started");
    let failure = receipt(&path, MARKER);
    assert_eq!(failure["reason"], "monitor_unavailable");
    assert_eq!(failure["started"], true);
    assert!(failure["free_bytes"].as_u64().unwrap() > 0);
    assert_eq!(receipt(&path, USAGE)["complete"], false);
}

#[test]
fn unreadable_regular_file_is_fully_counted_without_reading_contents() {
    let fixture = Fixture::new();
    if !permission_checks_apply(&fixture) {
        return;
    }
    let file = fixture.target.join(".rch-tmp/mode-000.txt");
    let _restore = RestorePermissions(vec![(file.clone(), 0o600)]);
    let (path, child) = fixture.shell(
        8 * MIB,
        0,
        "set -e; mkdir .rch-tmp; head -c 1048576 /dev/urandom > .rch-tmp/mode-000.txt; chmod 000 .rch-tmp/mode-000.txt",
    );
    let output = child.finish();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        fs::read(&file).unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    let usage = receipt(&path, USAGE);
    assert_eq!(usage["complete"], true);
    assert_eq!(usage["output_complete"], true);
    assert_eq!(usage["exit_code"], 0);
    assert!(usage["peak_output_bytes"].as_u64().unwrap() >= MIB);
    assert!(!fs::read_to_string(&path).unwrap().contains(MARKER));
}

#[test]
fn binary_stdin_and_literal_arguments_survive_supervision() {
    let fixture = Fixture::new();
    let (path, plan, mut command) = fixture.invocation(8 * MIB, 0);
    let argument = "space ' dollar $value ; literal";
    command.arg(plan.to_string()).args([
        "tracked",
        "/bin/sh",
        "-c",
        "printf '%s\\0' \"$1\"; cat",
        "payload",
        argument,
    ]);
    let input = b"\0rsync-input\xff\n\0";
    let output = OwnedGroup::spawn(command, Some(input)).finish();
    assert!(output.status.success(), "{output:?}");
    let mut expected = argument.as_bytes().to_vec();
    expected.push(0);
    expected.extend_from_slice(input);
    assert_eq!(output.stdout, expected);
    assert_eq!(receipt(&path, USAGE)["complete"], true);
}

#[test]
fn admission_refuses_before_start_and_receipt_ownership_cannot_be_reused() {
    let fixture = Fixture::new();
    let (path, child) = fixture.shell(MIB, 1 << 62, "touch payload-started");
    let output = child.finish();
    assert_eq!(output.status.code(), Some(120), "{output:?}");
    let refusal = receipt(&path, MARKER);
    assert_eq!(refusal["reason"], "admission");
    assert_eq!(refusal["started"], false);
    assert!(!fixture.target.join("payload-started").exists());

    let (path, mut plan, mut command) = fixture.invocation(8 * MIB, 0);
    let original = format!("{MARKER}{{\"reason\":\"growth\",\"started\":true}}\n");
    fs::write(&path, &original).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    plan["receipt_initialized"] = true.into();
    command
        .arg(plan.to_string())
        .args(["tracked", "/bin/sh", "-c", "touch payload-started"]);
    let output = OwnedGroup::spawn(command, None).finish();
    assert_eq!(output.status.code(), Some(120), "{output:?}");
    assert_eq!(fs::read_to_string(path).unwrap(), original);
    assert!(!fixture.target.join("payload-started").exists());
}

#[test]
fn excess_growth_stops_the_writer_and_retains_artifacts() {
    let fixture = Fixture::new();
    // A large retained pool neither consumes the new allocation allowance nor
    // hides a new writer exceeding it after footprint estimates are corrected.
    let retained = fixture.target.join("retained-output");
    fs::write(&retained, vec![0x5a_u8; 8 * MIB as usize]).unwrap();
    let grow = fixture.bring_in_four_mebibytes("large-output");
    let (path, child) = fixture.shell(MIB, 0, &grow);
    child.ready(&fixture.target.join("ready"));
    let output = child.finish();
    assert!(!output.status.success(), "{output:?}");
    let failure = receipt(&path, MARKER);
    assert_eq!(failure["reason"], "growth");
    assert_eq!(failure["started"], true);
    assert_eq!(failure["max_growth_bytes"], MIB);
    assert!(failure["growth_bytes"].as_u64().unwrap() >= 4 * MIB);
    assert_eq!(fs::metadata(retained).unwrap().len(), 8 * MIB);
    assert_eq!(
        fs::metadata(fixture.target.join("large-output"))
            .unwrap()
            .len(),
        4 * MIB
    );
}

/// A build that writes four times its budget, but in a folder that it was not
/// given. It then works on there until a file `done` appears. It writes in small
/// steps, because some workers have only 256 MiB of memory disk: all at once
/// between two samples would be a write rate that soon fills that.
#[cfg(target_os = "linux")]
fn writes_elsewhere(fixture: &Fixture, floor: u64) -> (PathBuf, OwnedGroup) {
    let (path, build) = fixture.shell(
        MIB,
        floor,
        "mkdir -p ../elsewhere && cd ../elsewhere || exit 1; n=0; \
         while [ $n -lt 64 ]; do head -c 65536 /dev/urandom; sleep 0.01; n=$((n+1)); done >output; \
         echo ready >../ready; while [ ! -f ../done ]; do sleep 0.1; done; exit 7",
    );
    build.ready(&fixture.root.join("ready"));
    (path, build)
}

/// Lets such a build work on until its folder must have been counted, and then
/// end by itself with its own exit code.
#[cfg(target_os = "linux")]
fn usage_after_a_count(fixture: &Fixture, path: &Path, build: OwnedGroup) -> Value {
    thread::sleep(Duration::from_secs(10));
    assert!(!build.exited(), "{:?}", fs::read_to_string(path));
    fs::write(fixture.root.join("done"), b"done").unwrap();
    let output = build.finish();
    assert_eq!(output.status.code(), Some(7), "{output:?}");
    receipt(path, USAGE)
}

/// A disk with at most 2 GiB above the returned floor. It is the memory's own,
/// because other builds would soon take that from a real one.
#[cfg(target_os = "linux")]
fn nearly_full() -> (Fixture, u64) {
    let fixture = Fixture::within(Path::new("/dev/shm"));
    let disk = rustix::fs::statvfs(&fixture.root).unwrap();
    let free = disk.f_bavail * disk.f_frsize;
    (fixture, free.saturating_sub(2 << 30))
}

/// bd-0xodr: such a build used to go on until every build on its disk was
/// stopped, although its own receipt said that it had written nothing.
#[cfg(target_os = "linux")]
#[test]
fn a_build_that_outgrows_its_budget_elsewhere_stops_when_the_disk_fills_up() {
    let (fixture, floor) = nearly_full();
    let (path, build) = writes_elsewhere(&fixture, floor);
    let output = build.finish();
    assert!(!output.status.success(), "{output:?}");
    let failure = receipt(&path, MARKER);
    assert_eq!(failure["reason"], "free_floor");
    assert_eq!(failure["started"], true);
    let folder = fixture.root.join("elsewhere");
    let detail = failure["detail"].as_str().unwrap();
    assert!(detail.contains(folder.to_str().unwrap()), "{detail}");
    assert!(failure["growth_bytes"].as_u64().unwrap() < MIB);
    let usage = receipt(&path, USAGE);
    assert!(usage["elsewhere_bytes"].as_u64().unwrap() >= 4 * MIB);
}

#[cfg(target_os = "linux")]
#[test]
fn a_build_that_outgrows_its_budget_elsewhere_finishes_while_there_is_room() {
    let fixture = Fixture::new();
    let (path, build) = writes_elsewhere(&fixture, 0);
    let usage = usage_after_a_count(&fixture, &path, build);
    assert_eq!(usage["complete"], true);
    assert!(usage["elsewhere_bytes"].as_u64().unwrap() >= 4 * MIB);
    assert!(usage["peak_growth_bytes"].as_u64().unwrap() < MIB);
}

#[cfg(target_os = "linux")]
#[test]
fn a_build_in_a_folder_that_was_there_before_it_finishes_on_a_nearly_full_disk() {
    let (fixture, floor) = nearly_full();
    fs::create_dir(fixture.root.join("elsewhere")).unwrap();
    let (path, build) = writes_elsewhere(&fixture, floor);
    let usage = usage_after_a_count(&fixture, &path, build);
    assert_eq!(usage["elsewhere_bytes"], Value::Null);
}

/// bd-4uo9p: two processes hold 40 MiB each at the same time, and have freed
/// them again when the build ends with its own error.
#[cfg(target_os = "linux")]
#[test]
fn the_receipt_names_the_memory_of_a_build_and_of_its_largest_process() {
    let fixture = Fixture::new();
    let (path, build) = fixture.shell(
        8 * MIB,
        0,
        "hold() { { head -c 41943040 /dev/zero; sleep 8; } | tail -c 41943040 >/dev/null; }; \
         hold & hold; wait; exit 7",
    );
    let output = build.finish();
    assert_eq!(output.status.code(), Some(7), "{output:?}");
    let usage = receipt(&path, USAGE);
    let held = |field| usage[field].as_u64().expect("it was measured");
    let largest = held("largest_process_bytes");
    assert!((40 * MIB..80 * MIB).contains(&largest), "{usage}");
    let together = held("build_memory_bytes");
    assert!((80 * MIB..160 * MIB).contains(&together), "{usage}");
}

/// A build with a 1 MiB budget that its ledger may raise up to `limit`.
#[cfg(debug_assertions)]
fn extendable(fixture: &Fixture, limit: u64, body: &str) -> (PathBuf, OwnedGroup) {
    let (path, mut plan, mut command) = fixture.invocation(MIB, 0);
    plan["growth_limit_bytes"] = json!(limit);
    command
        .arg(plan.to_string())
        .args(["tracked", "/bin/sh", "-c", body]);
    (path, OwnedGroup::spawn(command, None))
}

/// One number of every entry in this fixture's ledger, in admission order.
#[cfg(debug_assertions)]
fn recorded(fixture: &Fixture, field: &str) -> Vec<Option<u64>> {
    let ledger: Value =
        serde_json::from_slice(&fs::read(fixture.registry.join("ledger.json")).unwrap()).unwrap();
    (ledger["entries"].as_array().unwrap().iter())
        .map(|entry| entry[field].as_u64())
        .collect()
}

#[cfg(debug_assertions)]
fn budgets(fixture: &Fixture) -> Vec<u64> {
    recorded(fixture, "budget")
        .into_iter()
        .map(Option::unwrap)
        .collect()
}

/// bd-vc7ab: the disk has room, so the build goes on under a larger budget
/// that the ledger holds for it, and returns its own exit code.
#[cfg(debug_assertions)]
#[test]
fn a_build_that_outgrows_its_budget_gets_more_from_the_ledger_and_finishes() {
    let fixture = Fixture::new();
    let (path, build) = extendable(
        &fixture,
        1 << 30,
        "head -c 4194304 /dev/urandom >output; echo ready >ready; \
         while [ ! -f done ]; do sleep 0.1; done; exit 7",
    );
    build.ready(&fixture.target.join("ready"));
    let deadline = Instant::now() + Duration::from_secs(60);
    let granted = loop {
        assert!(!build.exited(), "the build was stopped");
        let [budget] = budgets(&fixture)[..] else {
            panic!("one build is running");
        };
        // A walk of half the output asks for less first.
        if budget > 4 * MIB {
            break budget;
        }
        assert!(Instant::now() < deadline, "the budget stayed at {budget}");
        thread::sleep(Duration::from_millis(50));
    };
    assert!(granted < 8 * MIB, "{granted}");
    fs::write(fixture.target.join("done"), b"done").unwrap();
    let output = build.finish();
    assert_eq!(output.status.code(), Some(7), "{output:?}");
    let usage = receipt(&path, USAGE);
    assert_eq!(usage["complete"], true);
    assert_eq!(usage["exit_code"], 7);
    assert_eq!(usage["max_growth_bytes"], MIB);
    let peak = usage["peak_growth_bytes"].as_u64().unwrap();
    assert!(peak >= 4 * MIB, "{usage}");
    // The build may end before its supervisor has read the ledger's answer.
    // The receipt then names what the finished build took, not what it got.
    let reported = usage["granted_growth_bytes"].as_u64().unwrap();
    assert!(reported == granted || reported == peak, "{usage} {granted}");

    // A build can end before any walk has seen it outgrow its budget. Its
    // result counts all the same.
    let (path, build) = extendable(
        &fixture,
        1 << 30,
        "head -c 4194304 /dev/urandom >second-output",
    );
    let output = build.finish();
    assert!(output.status.success(), "{output:?}");
    assert!(
        receipt(&path, USAGE)["granted_growth_bytes"]
            .as_u64()
            .unwrap()
            >= 4 * MIB
    );
}

/// The build asks, the ledger cannot answer, and the build ends meanwhile. It
/// writes nothing more, so its result counts without an answer.
#[cfg(debug_assertions)]
#[test]
fn a_build_that_ends_while_the_ledger_is_locked_keeps_its_result() {
    let fixture = Fixture::new();
    let (path, build) = extendable(
        &fixture,
        1 << 30,
        "echo ready >ready; while [ ! -f go ]; do sleep 0.1; done; \
         head -c 4194304 /dev/urandom >output; \
         while [ ! -f done ]; do sleep 0.1; done; exit 7",
    );
    build.ready(&fixture.target.join("ready"));
    let lock = fs::File::open(fixture.registry.join("lock")).unwrap();
    lock.lock().unwrap();
    fs::write(fixture.target.join("go"), b"go").unwrap();
    // The next output walk is about two seconds away.
    thread::sleep(Duration::from_secs(4));
    assert!(!build.exited(), "the build was stopped");
    fs::write(fixture.target.join("done"), b"done").unwrap();
    let ended = Instant::now();
    let output = build.finish();
    assert_eq!(output.status.code(), Some(7), "{output:?}");
    assert!(ended.elapsed() < Duration::from_secs(20));
    let usage = receipt(&path, USAGE);
    assert_eq!(usage["max_growth_bytes"], MIB);
    assert_eq!(usage["granted_growth_bytes"], usage["peak_growth_bytes"]);
}

#[cfg(debug_assertions)]
#[test]
fn a_larger_budget_is_refused_at_the_limit_and_when_another_build_holds_the_space() {
    let fixture = Fixture::new();
    let body = "echo ready >ready; while [ ! -f go ]; do sleep 0.1; done; \
                head -c 4194304 /dev/urandom >output; sleep 60";
    let go = fixture.target.join("go");
    fs::write(&go, b"go").unwrap();
    let (path, build) = extendable(&fixture, 2 * MIB, body);
    let output = build.finish();
    assert!(!output.status.success(), "{output:?}");
    let failure = receipt(&path, MARKER);
    assert_eq!(failure["reason"], "growth");
    assert_eq!(failure["started"], true);
    assert_eq!(failure["max_growth_bytes"], MIB);
    let detail = failure["detail"].as_str().unwrap();
    assert!(detail.ends_with("its limit is 2097152 bytes"), "{detail}");

    let fixture = Fixture::new();
    // Both write to the same folder, so this one needs room for the output too.
    let (_, other) = fixture.shell(
        64 * MIB,
        0,
        "echo ready >other; while [ ! -f done ]; do sleep 0.1; done",
    );
    other.ready(&fixture.target.join("other"));
    let (path, build) = extendable(&fixture, 1 << 30, body);
    build.ready(&fixture.target.join("ready"));
    // The other build now holds more than any disk has. Its own supervisor
    // does not read its entry again.
    let ledger = fixture.registry.join("ledger.json");
    let mut held: Value = serde_json::from_slice(&fs::read(&ledger).unwrap()).unwrap();
    held["entries"][0]["budget"] = json!(1_u64 << 60);
    fs::write(&ledger, held.to_string()).unwrap();
    fs::write(fixture.target.join("go"), b"go").unwrap();
    let output = build.finish();
    assert!(!output.status.success(), "{output:?}");
    let failure = receipt(&path, MARKER);
    assert_eq!(failure["reason"], "growth");
    let detail = failure["detail"].as_str().unwrap();
    assert!(detail.contains("no larger budget: admission: "), "{detail}");
    assert_eq!(budgets(&fixture), [1 << 60, MIB]);

    fs::write(fixture.target.join("done"), b"done").unwrap();
    let output = other.finish();
    assert!(output.status.success(), "{output:?}");
}

/// bd-xpan4.12: few builds write half of what they reserve, so a raise may use
/// the other half. If the disk then fills up, the raised build stops first.
#[cfg(all(target_os = "linux", debug_assertions))]
#[test]
fn a_build_raised_out_of_what_another_reserved_finishes_or_stops_before_it() {
    for fills_up in [false, true] {
        let (fixture, floor) = if fills_up {
            nearly_full()
        } else {
            (Fixture::new(), 0)
        };
        let done = "while [ ! -f done ]; do sleep 0.1; done";
        let (_, other) = fixture.shell(64 * MIB, floor, &format!("echo ready >other; {done}"));
        other.ready(&fixture.target.join("other"));
        let (path, mut plan, mut command) = fixture.invocation(MIB, floor);
        plan["growth_limit_bytes"] = json!(1 << 30);
        let body = format!(
            "echo ready >ready; while [ ! -f go ]; do sleep 0.1; done; \
             head -c 4194304 /dev/urandom >output; {done}; exit 7"
        );
        command
            .arg(plan.to_string())
            .args(["tracked", "/bin/sh", "-c", &body]);
        let build = OwnedGroup::spawn(command, None);
        build.ready(&fixture.target.join("ready"));
        // The other build now holds one and a half times the room there is.
        // Its own supervisor does not read its entry again.
        let disk = rustix::fs::statvfs(&fixture.root).unwrap();
        let room = disk.f_bavail * disk.f_frsize - floor;
        let ledger = fixture.registry.join("ledger.json");
        let mut held: Value = serde_json::from_slice(&fs::read(&ledger).unwrap()).unwrap();
        held["entries"][0]["budget"] = json!(room / 2 * 3);
        fs::write(&ledger, held.to_string()).unwrap();
        fs::write(fixture.target.join("go"), b"go").unwrap();

        if fills_up {
            let output = build.finish();
            assert!(!output.status.success(), "{output:?}");
            let failure = receipt(&path, MARKER);
            assert_eq!(failure["reason"], "growth", "{failure}");
            let detail = failure["detail"].as_str().unwrap();
            assert!(detail.contains("space that other builds have reserved"));
            assert!(receipt(&path, USAGE)["granted_growth_bytes"].as_u64() > Some(MIB));
            assert!(!other.exited(), "only the raised build stops");
            fs::write(fixture.target.join("done"), b"done").unwrap();
        } else {
            let deadline = Instant::now() + Duration::from_secs(40);
            while budgets(&fixture)[1] == MIB {
                assert!(!build.exited(), "{:?}", fs::read_to_string(&path));
                assert!(Instant::now() < deadline, "no answer from the ledger");
                thread::sleep(Duration::from_millis(100));
            }
            // Several free-space samples.
            thread::sleep(Duration::from_secs(3));
            fs::write(fixture.target.join("done"), b"done").unwrap();
            let output = build.finish();
            assert_eq!(output.status.code(), Some(7), "{output:?}");
            assert!(receipt(&path, USAGE)["granted_growth_bytes"].as_u64() > Some(MIB));
        }
        let output = other.finish();
        assert!(output.status.success(), "{output:?}");
    }
}

#[test]
fn stale_warm_pool_proof_requires_cold_readmission_before_payload() {
    let fixture = Fixture::new();
    // The retained output exists before the run. The supervisor's first
    // walk starts as the payload starts, and a walk whose directory changes
    // under it voids the run's incremental proof, so a payload that created
    // the file could lose the proof under load (2.1.46 gate, vmi1152480).
    fs::write(
        fixture.target.join("retained"),
        vec![1_u8; 2 * MIB as usize],
    )
    .unwrap();
    let (path, child) = fixture.shell(8 * MIB, 0, "exit 0");
    let output = child.finish();
    assert!(output.status.success(), "{output:?}");
    let usage = receipt(&path, USAGE);
    let pool = usage["incremental"]["final_pool"].clone();
    assert!(pool.is_object(), "{usage}");
    let policy = json!({"cold_growth_bytes": 8 * MIB, "pools": [pool, null, null, null, null, null, null, null]});
    let (path, mut plan, mut command) = fixture.invocation(MIB / 2, 0);
    plan["warm_policy"] = policy.clone();
    command
        .arg(plan.to_string())
        .args(["tracked", "/bin/sh", "-c", "exit 0"]);
    let output = OwnedGroup::spawn(command, None).finish();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(receipt(&path, USAGE)["admitted_pool"], policy["pools"][0]);

    fs::write(
        fixture.target.join("retained"),
        vec![7_u8; 2 * MIB as usize],
    )
    .unwrap();
    let (path, mut plan, mut command) = fixture.invocation(MIB / 2, 0);
    plan["warm_policy"] = policy;
    command
        .arg(plan.to_string())
        .args(["tracked", "/bin/sh", "-c", "touch payload-started"]);
    let output = OwnedGroup::spawn(command, None).finish();
    assert_eq!(output.status.code(), Some(120), "{output:?}");
    let failure = receipt(&path, MARKER);
    assert_eq!(failure["reason"], "cold_required");
    assert_eq!(failure["required_growth_bytes"], 8 * MIB);
    assert_eq!(failure["started"], false);
    assert!(!fixture.target.join("payload-started").exists());
}

#[test]
fn execution_deadline_keeps_an_incomplete_usage_receipt() {
    let fixture = Fixture::new();
    let (path, mut plan, mut command) = fixture.invocation(8 * MIB, 0);
    plan["timeout_seconds"] = 1.into();
    command.arg(plan.to_string()).args([
        "tracked",
        "/bin/sh",
        "-c",
        "printf ready > ready; sleep 30",
    ]);
    let child = OwnedGroup::spawn(command, None);
    child.ready(&fixture.target.join("ready"));
    let output = child.finish();
    assert!(!output.status.success(), "{output:?}");
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.lines().any(|line| line == "RCH_NATIVE_TEST"), "{text}");
    assert_eq!(receipt(&path, USAGE)["complete"], false);
}

/// bd-qs0yy: the kernel can hold up whoever creates a thread. The supervisor
/// did that for every sample and walk, and 3 s of silence end a build. So all
/// threads that watch a build must be there before it starts.
#[cfg(target_os = "linux")]
#[test]
fn a_running_build_is_watched_by_the_threads_it_started_with() {
    // In memory, because a walk that a disk holds up gets more threads.
    let fixture = Fixture::within(Path::new("/dev/shm"));
    let (path, child) = fixture.shell(
        8 * MIB,
        0,
        "echo $PPID > supervisor; while [ ! -e finish ]; do sleep 0.05; done",
    );
    let supervisor = fixture.target.join("supervisor");
    child.ready(&supervisor);
    let supervisor = fs::read_to_string(supervisor).unwrap();
    let tasks = PathBuf::from(format!("/proc/{}/task", supervisor.trim()));
    let threads = || -> BTreeSet<_> {
        let tasks = fs::read_dir(&tasks).unwrap();
        tasks.map(|task| task.unwrap().file_name()).collect()
    };
    let first = threads();
    // Without a pause, because a sample takes less than a millisecond, and for
    // longer than the time between two walks.
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let now = threads();
        assert!(
            now.is_subset(&first),
            "new threads: {first:?}, then {now:?}"
        );
    }
    fs::write(fixture.target.join("finish"), b"").unwrap();
    let output = child.finish();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(receipt(&path, USAGE)["complete"], true);
}

/// Command lines of the processes in `group` that have `path` open.
#[cfg(target_os = "linux")]
fn holders(path: &Path, group: Pid) -> Vec<String> {
    let mut found = Vec::new();
    for process in fs::read_dir("/proc").unwrap().flatten() {
        // Unrelated scans on a busy worker may open the cache as well. Read
        // the group from stat: getpgid asserts on a kernel thread's group 0.
        let member = fs::read_to_string(process.path().join("stat"))
            .ok()
            .and_then(|record| {
                let (_, tail) = record.rsplit_once(") ")?;
                tail.split_ascii_whitespace().nth(2)?.parse::<i32>().ok()
            })
            .is_some_and(|pgrp| pgrp == group.as_raw_nonzero().get());
        // A member may exit during the walk.
        let Some(descriptors) = member
            .then(|| fs::read_dir(process.path().join("fd")).ok())
            .flatten()
        else {
            continue;
        };
        if descriptors
            .flatten()
            .any(|descriptor| fs::read_link(descriptor.path()).is_ok_and(|link| link == path))
        {
            let command = fs::read(process.path().join("cmdline")).unwrap_or_default();
            found.push(String::from_utf8_lossy(&command).replace('\0', " "));
        }
    }
    found
}

/// A worker's cleaner removed a build's empty cache while the build was
/// starting, because no live process had it open (bd-4vup3).
#[cfg(target_os = "linux")]
#[test]
fn an_empty_cache_stays_open_in_the_supervisor_until_the_job_ends() {
    let fixture = Fixture::new();
    let (_, plan, mut command) = fixture.invocation(8 * MIB, 0);
    // Work outside the cache, as a build does, so no process is in it.
    command
        .current_dir(&fixture.root)
        .arg(plan.to_string())
        .args([
            "tracked",
            "/bin/sh",
            "-c",
            "printf ready > ready; while [ ! -e finish ]; do sleep 0.05; done",
        ]);
    let child = OwnedGroup::spawn(command, None);
    child.ready(&fixture.root.join("ready"));
    // Longer than one periodic scan, which opens the cache only briefly.
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let holders = holders(&fixture.target, child.pid);
        assert!(!holders.is_empty(), "no live process has the cache open");
        assert!(
            holders.iter().all(|line| line.contains("disk-supervise")),
            "the job inherited the supervisor's descriptor: {holders:?}"
        );
        thread::sleep(Duration::from_millis(50));
    }
    fs::write(fixture.root.join("finish"), b"").unwrap();
    let output = child.finish();
    assert!(output.status.success(), "{output:?}");
}

/// The same cleaner can also remove the empty cache before the supervisor has
/// opened it. hz3 lost a build that way after a 15 minute upload (bd-7hqpw).
#[test]
fn an_empty_cache_removed_before_the_start_is_put_back() {
    let fixture = Fixture::new();
    let (path, plan, mut command) = fixture.invocation(8 * MIB, 0);
    fs::remove_dir(&fixture.target).unwrap();
    command
        .current_dir(&fixture.root)
        .arg(plan.to_string())
        .args(["tracked", "/bin/sh", "-c", "printf built > \"$0/artifact\""])
        .arg(&fixture.target);
    let output = OwnedGroup::spawn(command, None).finish();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        fs::read(fixture.target.join("artifact")).unwrap(),
        b"built",
        "the job did not write into its own cache"
    );
    assert_eq!(receipt(&path, USAGE)["complete"], true);
}

#[test]
fn only_the_removed_cache_itself_is_put_back() {
    // Its parent is gone as well, so this is not a cleaned cache.
    let mut fixture = Fixture::new();
    let parent = fixture.root.join("gone");
    fixture.target = parent.join(TARGET_NAME);
    let (path, plan, mut command) = fixture.invocation(8 * MIB, 0);
    command
        .current_dir(&fixture.root)
        .arg(plan.to_string())
        .args(["tracked", "/bin/sh", "-c", "touch payload-started"]);
    let output = OwnedGroup::spawn(command, None).finish();
    assert_eq!(output.status.code(), Some(120), "{output:?}");
    let failure = receipt(&path, MARKER);
    assert_eq!(failure["started"], false);
    let cause = std::io::Error::from_raw_os_error(rustix::io::Errno::NOENT.raw_os_error());
    assert_eq!(failure["detail"], format!("stat output[0]: {cause}"));
    assert!(!parent.exists());
    assert!(!fixture.root.join("payload-started").exists());

    // A link in its place is never followed, even when it leads nowhere.
    let fixture = Fixture::new();
    let elsewhere = fixture.root.join("elsewhere");
    let (path, plan, mut command) = fixture.invocation(8 * MIB, 0);
    fs::remove_dir(&fixture.target).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &fixture.target).unwrap();
    command
        .current_dir(&fixture.root)
        .arg(plan.to_string())
        .args(["tracked", "/bin/sh", "-c", "touch payload-started"]);
    let output = OwnedGroup::spawn(command, None).finish();
    assert_eq!(output.status.code(), Some(120), "{output:?}");
    assert_eq!(receipt(&path, MARKER)["started"], false);
    assert!(!elsewhere.exists());
    assert!(!fixture.root.join("payload-started").exists());
}

/// A warm budget covers only what a build adds to the output its pool retained.
/// Once that output is gone, the build must ask again for the cold budget.
#[test]
fn a_removed_warm_cache_is_not_admitted_on_its_warm_budget() {
    let fixture = Fixture::new();
    fs::write(
        fixture.target.join("retained"),
        vec![1_u8; 2 * MIB as usize],
    )
    .unwrap();
    let (path, child) = fixture.shell(8 * MIB, 0, "exit 0");
    let output = child.finish();
    assert!(output.status.success(), "{output:?}");
    let usage = receipt(&path, USAGE);
    let pool = usage["incremental"]["final_pool"].clone();
    assert!(pool.is_object(), "{usage}");

    let (path, mut plan, mut command) = fixture.invocation(MIB / 2, 0);
    plan["warm_policy"] = json!({"cold_growth_bytes": 8 * MIB, "pools": [pool, null, null, null, null, null, null, null]});
    fs::remove_dir_all(&fixture.target).unwrap();
    command
        .current_dir(&fixture.root)
        .arg(plan.to_string())
        .args(["tracked", "/bin/sh", "-c", "touch payload-started"]);
    let output = OwnedGroup::spawn(command, None).finish();
    assert_eq!(output.status.code(), Some(120), "{output:?}");
    let failure = receipt(&path, MARKER);
    assert_eq!(failure["reason"], "cold_required");
    assert_eq!(failure["required_growth_bytes"], 8 * MIB);
    assert_eq!(failure["started"], false);
    assert!(!fixture.root.join("payload-started").exists());
}

#[cfg(target_os = "macos")]
fn assert_writer_stopped(path: &Path, group: Pid) {
    let pid = fs::read_to_string(path).unwrap();
    let output = Command::new("/bin/ps")
        .args(["-o", "pgid=,stat=", "-p", pid.trim()])
        .output()
        .unwrap();
    let record = String::from_utf8(output.stdout).unwrap();
    let fields: Vec<_> = record.split_ascii_whitespace().collect();
    // ps prints nothing for a PID that is gone. A recycled PID in another
    // group is no longer this test's writer.
    if fields.first() == Some(&group.as_raw_nonzero().to_string().as_str()) {
        assert!(
            fields[1].starts_with('Z'),
            "writer still alive before test cleanup: {record}"
        );
    }
}

#[cfg(target_os = "linux")]
fn assert_writer_stopped(path: &Path, group: Pid) {
    let pid: u32 = fs::read_to_string(path).unwrap().trim().parse().unwrap();
    let record = match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(record) => record,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => panic!("inspect owned writer: {error}"),
    };
    let (_, tail) = record.rsplit_once(") ").unwrap();
    let fields: Vec<_> = tail.split_ascii_whitespace().collect();
    // A recycled PID in another group is no longer this test's writer.
    if fields[2].parse::<i32>().unwrap() == group.as_raw_nonzero().get() {
        assert!(
            matches!(fields[0], "Z" | "X"),
            "writer still alive before test cleanup: {record}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn guardian_death_and_supervisor_death_revoke_live_writers() {
    for kill_guardian in [false, true] {
        let fixture = Fixture::new();
        let body = if kill_guardian {
            "printf '%s\\n' $$ > writer; printf ready > ready; while :; do printf x >> artifact; sleep 0.05; done"
        } else {
            "printf '%s\\n' $$ > writer; printf ready > ready; kill -KILL \"$PPID\"; while :; do printf x >> artifact; sleep 0.05; done"
        };
        let (_, child) = fixture.shell(8 * MIB, 0, body);
        child.ready(&fixture.target.join("ready"));
        if kill_guardian {
            rustix::process::kill_process(child.pid, Signal::KILL).unwrap();
        }
        child.wait_for_exit();
        let deadline = Instant::now() + Duration::from_secs(4);
        // An abruptly killed guardian exits before the lifetime watcher gets
        // scheduled. Observe the writer before the test's own group cleanup.
        loop {
            let pid = fs::read_to_string(fixture.target.join("writer")).unwrap();
            let state = fs::read_to_string(format!("/proc/{}/stat", pid.trim())).ok();
            if state.as_deref().is_none_or(|record| {
                record
                    .rsplit_once(") ")
                    .is_some_and(|(_, tail)| tail.starts_with("Z ") || tail.starts_with("X "))
            }) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "writer survived loss of supervision"
            );
            thread::sleep(Duration::from_millis(10));
        }
        assert_writer_stopped(&fixture.target.join("writer"), child.pid);
        assert!(!child.finish().status.success());
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn foreground_success_stops_background_writers_before_confirmation() {
    let fixture = Fixture::new();
    let (path, child) = fixture.shell(8 * MIB, 0,
        "sh -c 'printf \"%s\\n\" $$ > writer; while :; do printf x >> artifact; sleep 0.05; done' & while [ ! -s writer ]; do sleep 0.01; done; exit 0");
    child.ready(&fixture.target.join("writer"));
    child.wait_for_exit();
    assert_writer_stopped(&fixture.target.join("writer"), child.pid);
    let output = child.finish();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(receipt(&path, USAGE)["complete"], true);
}

/// A client's `hold` session (bd-xehux.3) and the worker's first answer.
#[cfg(debug_assertions)]
struct Holder {
    child: Child,
    answer: String,
}

#[cfg(debug_assertions)]
impl Holder {
    fn start(fixture: &Fixture, floor: u64, slots: usize) -> Self {
        Self::start_with(fixture, floor, json!({ "cpu_slots": slots }))
    }

    fn start_with(fixture: &Fixture, floor: u64, extra: Value) -> Self {
        use std::io::BufRead as _;
        let (_, mut plan, mut command) = fixture.invocation(8 * MIB, floor);
        // Before a project's first upload its folders do not exist.
        plan["probe"] = json!([fixture.target.join("project/target")]);
        for (key, value) in extra.as_object().unwrap() {
            plan[key] = value.clone();
        }
        let mut child = command
            .arg(plan.to_string())
            .arg("hold")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut answer = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut answer)
            .unwrap();
        Self { child, answer }
    }

    fn answered(&self, suffix: &str) -> Value {
        let prefix = MARKER.replace("_DISK_BUDGET:", suffix);
        let value = self.answer.strip_prefix(&prefix);
        serde_json::from_str(value.unwrap_or_else(|| panic!("{:?}", self.answer))).unwrap()
    }

    /// The exit code, which must come without the client's doing.
    fn exit_code(&mut self) -> Option<i32> {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code();
            }
            assert!(Instant::now() < deadline, "the holder did not end");
            thread::sleep(Duration::from_millis(20));
        }
    }
}

#[cfg(debug_assertions)]
impl Drop for Holder {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(debug_assertions)]
#[test]
fn held_room_keeps_other_builds_out_until_its_own_build_takes_it() {
    let fixture = Fixture::new();
    let all = thread::available_parallelism().unwrap().get();
    let build = |hold: Option<&Value>, body: &str| {
        let (path, mut plan, mut command) = fixture.invocation(8 * MIB, 0);
        plan["cpu_slots"] = json!(all);
        if let Some(hold) = hold {
            plan["hold"] = hold.clone();
        }
        command
            .arg(plan.to_string())
            .args(["tracked", "/bin/sh", "-c", body]);
        (path, OwnedGroup::spawn(command, None))
    };
    let mut holder = Holder::start(&fixture, 0, all);
    let hold = holder.answered("_HOLD:");
    assert_eq!(hold["group"], holder.child.id());

    let (path, other) = build(None, "echo ran >other");
    assert_eq!(other.finish().status.code(), Some(120));
    assert!(!fixture.target.join("other").exists());
    let refusal = receipt(&path, &MARKER.replace("_DISK_", "_CPU_"));
    assert_eq!(refusal["reason"], "capacity_busy");
    assert_eq!(refusal["reserved_slots"], all);

    // The upload of a warm budget has an entry of its own. It is no build: it
    // runs although every slot is held, and takes one and not eight.
    let (_, mut plan, mut upload) = fixture.invocation(8 * MIB, 0);
    plan["source_upload"] = json!(true);
    upload.arg(plan.to_string()).args([
        "tracked",
        "/bin/sh",
        "-c",
        "echo ready >receiving; while [ ! -f received ]; do sleep 0.1; done",
    ]);
    let upload = OwnedGroup::spawn(upload, None);
    upload.ready(&fixture.target.join("receiving"));
    assert_eq!(recorded(&fixture, "cpu_slots"), [Some(all as u64), Some(1)]);
    fs::write(fixture.target.join("received"), b"done").unwrap();
    assert_eq!(upload.finish().status.code(), Some(0));

    let (_, own) = build(
        Some(&hold),
        "echo ready >ready; while [ ! -f done ]; do sleep 0.1; done; exit 7",
    );
    own.ready(&fixture.target.join("ready"));
    assert_eq!(budgets(&fixture), [8 * MIB], "one build, counted once");
    assert_eq!(holder.exit_code(), Some(0), "the build has the room now");
    let (_, other) = build(None, "echo ran >other");
    assert_eq!(other.finish().status.code(), Some(120));
    fs::write(fixture.target.join("done"), b"done").unwrap();
    assert_eq!(own.finish().status.code(), Some(7));
}

#[cfg(debug_assertions)]
#[test]
fn held_room_is_refused_like_a_build_and_ends_with_its_client() {
    let fixture = Fixture::new();
    let all = thread::available_parallelism().unwrap().get();
    let mut full_disk = Holder::start(&fixture, i64::MAX as u64 / 2, all);
    let refusal = full_disk.answered("_DISK_BUDGET:");
    assert_eq!(refusal["reason"], "admission");
    assert_eq!(refusal["started"], false);
    assert_eq!(full_disk.exit_code(), Some(120));

    let mut first = Holder::start(&fixture, 0, all);
    first.answered("_HOLD:");
    let mut second = Holder::start(&fixture, 0, 1);
    assert_eq!(second.answered("_CPU_BUDGET:")["reason"], "capacity_busy");
    assert_eq!(second.exit_code(), Some(120));
    // A sign of life keeps it, the end of the session does not.
    let mut client = first.child.stdin.take().unwrap();
    client.write_all(b"alive\n").unwrap();
    thread::sleep(Duration::from_secs(3));
    assert!(first.child.try_wait().unwrap().is_none());
    drop(client);
    assert_eq!(first.exit_code(), Some(0));
    Holder::start(&fixture, 0, all).answered("_HOLD:");
}

/// Asks for a report again, up to ten times, while it says that the worker did
/// not get through its ledger in time. A busy machine misses that limit now
/// and then (bd-w6prb). The caller still judges every other gap in a report.
#[cfg(debug_assertions)]
fn timely_report(
    mut ask: impl FnMut() -> rch_common::WorkerCapabilities,
) -> rch_common::WorkerCapabilities {
    for _ in 1..10 {
        let caps = ask();
        if !caps
            .probe_warnings
            .iter()
            .any(|w| w.contains("worker disk ledger probe deadline"))
        {
            return caps;
        }
        eprintln!("the worker read its ledger too slowly, asking again");
    }
    ask()
}

#[cfg(debug_assertions)]
#[test]
fn only_a_late_ledger_read_is_asked_for_again() {
    let report = |warning: &str| -> rch_common::WorkerCapabilities {
        serde_json::from_value(json!({ "probe_warnings": [warning] })).unwrap()
    };
    let late = "build disk reservations unavailable: monitor_unavailable: \
                worker disk ledger probe deadline";
    let broken = "build disk reservations unavailable: monitor_unavailable: damaged ledger";
    for (first, asked) in [(late, 2), (broken, 1)] {
        let mut answers = [first, broken].into_iter();
        let mut count = 0;
        let caps = timely_report(|| {
            count += 1;
            report(answers.next().unwrap())
        });
        assert_eq!(caps.probe_warnings, [broken]);
        assert_eq!(count, asked, "{first}");
    }
    let mut count = 0;
    let caps = timely_report(|| {
        count += 1;
        report(late)
    });
    assert_eq!(caps.probe_warnings, [late], "a worker that is always late");
    assert_eq!(count, 10);
}

/// The worker's report, with the fixture's folder as its home.
#[cfg(debug_assertions)]
fn capabilities(fixture: &Fixture) -> rch_common::WorkerCapabilities {
    timely_report(|| {
        let output = Command::new(WORKER)
            .arg("capabilities")
            .env("RCH_WKR_CANONICAL_ROOT", &fixture.root)
            .env("RCH_WKR_ALIAS_ROOT", &fixture.root)
            .env(REGISTRY_ENV, &fixture.registry)
            // Out of reach of rustup, which would fill this empty home.
            .env("HOME", &fixture.root)
            .env("PATH", "/usr/bin:/bin")
            .current_dir(&fixture.root)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    })
}

/// bd-xehux.2. Each letter advances that dispatcher by one barrier: probe,
/// upload, launch. These are possible orderings, not a frequency estimate.
/// Release binaries ignore the private registry override.
#[cfg(debug_assertions)]
mod two_dispatchers {
    use super::*;
    use rch_common::types::BuildDiskReservation;
    use std::os::unix::fs::MetadataExt as _;

    const GIB: u64 = 1 << 30;
    const BUDGET: [u64; 2] = [22, 25];
    const FLOOR: [u64; 2] = [8, 5];

    fn schedules() -> impl Iterator<Item = [usize; 6]> {
        (0u8..64)
            .filter(|bits| bits.count_ones() == 3)
            .map(|bits| std::array::from_fn(|i| usize::from((bits >> i) & 1)))
    }

    fn fits(free: u64, floor: u64, held: u64, request: u64) -> bool {
        free.checked_sub(floor)
            .and_then(|room| room.checked_sub(held))
            .is_some_and(|room| room >= request)
    }

    #[derive(Debug, Default, PartialEq, Eq)]
    struct Decisions {
        upload: [bool; 2],
        launch: [bool; 2],
    }

    // At most one other request can be outstanding. Spend the free bytes
    // directly, independently of the worker's ledger and its admission code.
    fn model(order: [usize; 6], free: u64, charge_at_probe: bool) -> Decisions {
        let mut result = Decisions::default();
        let mut phase = [0; 2];
        let mut room = free;
        let mut floor = 0;
        let charge_phase = if charge_at_probe { 0 } else { 2 };
        for i in order {
            let required_floor = floor.max(FLOOR[i] * GIB);
            let budget = BUDGET[i] * GIB;
            let enough = fits(room, required_floor, 0, budget);
            if phase[i] == 0 {
                result.upload[i] = enough;
            }
            if phase[i] == charge_phase && result.upload[i] && enough {
                result.launch[i] = true;
                room = room.checked_sub(budget).unwrap();
                floor = required_floor;
            }
            phase[i] += 1;
        }
        result
    }

    #[test]
    fn all_probe_upload_launch_orders() {
        assert_eq!(schedules().count(), 20);
        for free in [54 * GIB, 55 * GIB - 1, 55 * GIB, 55 * GIB + 1] {
            let mut late = 0;
            let mut changed = 0;
            for order in schedules() {
                let observed = model(order, free, false);
                let provisional = model(order, free, true);
                assert_eq!(provisional.upload, provisional.launch);
                if free >= 55 * GIB {
                    assert_eq!(observed.launch, [true; 2]);
                    assert_eq!(observed, provisional);
                } else {
                    let serial = order[..3] == [order[0]; 3];
                    assert_eq!(observed.launch, [order[5] == 1, order[5] == 0]);
                    assert_eq!(provisional.launch, [order[0] == 0, order[0] == 1]);
                    assert_eq!(observed.upload != observed.launch, !serial);
                }
                late += usize::from(observed.upload != observed.launch);
                changed += usize::from(observed.launch != provisional.launch);
            }
            let expected = if free < 55 * GIB { (18, 8) } else { (0, 0) };
            assert_eq!((late, changed), expected);
            eprintln!("model free={free} orders=20 late={late} changed_winners={changed}");
        }
        assert!(!fits(u64::MAX, 1, u64::MAX, 1));
    }

    #[test]
    fn stalled_upload_costs_the_waiter_even_when_half_staged() {
        // Virtual seconds only. A hypothetical expiry is not a worker TTL.
        // Staged bytes lower free space and the outstanding charge together.
        // They still occupy disk after cancellation.
        let wake = |arrival: u64, release: u64, staged: u64, same_user: bool| {
            (arrival..=20).find(|&now| {
                let held = same_user && now < release && now < 15;
                let remaining = if held { 22 * GIB - staged } else { 0 };
                let floor = if held { 8 * GIB } else { 5 * GIB };
                fits(54 * GIB - staged, floor, remaining, 25 * GIB)
            })
        };
        for staged in [0, 11 * GIB] {
            assert_eq!(wake(1, 20, staged, true).unwrap() - 1, 14);
            assert_eq!(wake(1, 6, staged, true), Some(6));
            assert_eq!(wake(16, 20, staged, true), Some(16));
            // Different worker UIDs have independent ledgers. Their early
            // grants cannot be counted as safe shared-device admission.
            assert_eq!(wake(1, 20, staged, false), Some(1));
        }
    }

    fn probe(dispatcher: &Fixture) -> BuildDiskReservation {
        let caps = capabilities(dispatcher);
        assert!(caps.build_cpu_reservation_v1.is_some(), "{caps:?}");
        assert!(
            !caps
                .probe_warnings
                .iter()
                .any(|w| w.contains("disk reservations unavailable")),
            "{caps:?}"
        );
        let free = caps.build_disk_free_gb.unwrap();
        assert!(free.is_finite() && free > 0.0);
        match caps.build_disk_reservations_v1.as_slice() {
            [] => BuildDiskReservation {
                free_bytes: (free * GIB as f64) as u64,
                floor_bytes: 0,
                reserved_bytes: 0,
                written_bytes: 0,
            },
            [row] => *row,
            rows => panic!("expected one device, got {rows:?}"),
        }
    }

    // The local copy measures source bytes only. Transport statistics and
    // retries belong to the separate strict_remote_delivery experiment.
    fn upload(dispatcher: &Fixture, name: &str) -> u64 {
        let src = dispatcher.root.join("source");
        fs::write(&src, name).unwrap();
        let bytes = fs::copy(src, dispatcher.target.join("input")).unwrap();
        assert_eq!(bytes, name.len() as u64);
        bytes
    }

    // Only the payload can publish the launch barrier. A rejected supervisor
    // must supply an admission receipt and leave the barrier untouched.
    fn launch(dispatcher: &Fixture, budget: u64, floor: u64) -> Result<OwnedGroup, u64> {
        let (path, child) = dispatcher.shell(
            budget,
            floor,
            "cat input >>../started || exit 1; while [ ! -f ../release ]; do sleep 0.05; done",
        );
        let marker = dispatcher.root.join("started");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !fs::metadata(&marker).is_ok_and(|info| info.len() > 0) {
            if child.exited() {
                let output = child.finish();
                assert_eq!(output.status.code(), Some(120), "{output:?}");
                let refusal = receipt(&path, MARKER);
                assert_eq!(refusal["reason"], "admission");
                assert_eq!(refusal["started"], false);
                assert!(!marker.exists());
                return Err(refusal["free_bytes"].as_u64().unwrap());
            }
            assert!(Instant::now() < deadline, "no refusal or launch marker");
            thread::sleep(Duration::from_millis(10));
        }
        Ok(child)
    }

    fn release(dispatcher: &Fixture, child: OwnedGroup) {
        fs::write(dispatcher.root.join("release"), b"go").unwrap();
        let result = child.finish();
        assert!(result.status.success(), "{result:?}");
    }

    fn check_progress(
        expected: &Decisions,
        observed: &Decisions,
        completed: [bool; 2],
    ) -> Result<(), &'static str> {
        if observed.launch == [true; 2] && expected.launch != observed.launch {
            return Err("overgrant");
        }
        if observed != expected {
            return Err("unexpected probe or admission");
        }
        if completed != [true; 2] {
            return Err("waiter did not progress");
        }
        Ok(())
    }

    #[test]
    fn reject_overgrant_and_stranded_waiter() {
        let order = [0, 1, 0, 1, 0, 1];
        let observed = model(order, 54 * GIB, false);
        let overgrant = model(order, 55 * GIB, false);
        assert_eq!(
            check_progress(&observed, &overgrant, [true; 2]),
            Err("overgrant")
        );
        assert_eq!(
            check_progress(&observed, &observed, [true, false]),
            Err("waiter did not progress")
        );
    }

    /// Whether the disk's free space left the range in which `model` decides
    /// like this experiment: one request fits from 30 units, both from 55.
    fn left_margin(tight: bool, unit: u64, seen: impl IntoIterator<Item = u64>) -> bool {
        let margin = if tight {
            30 * unit..55 * unit
        } else {
            55 * unit..u64::MAX
        };
        seen.into_iter().any(|free| !margin.contains(&free))
    }

    #[test]
    fn the_margin_is_where_the_decisions_stay_the_same() {
        for (tight, usual) in [(true, 54), (false, 55)] {
            for free in 20..80 {
                let same = schedules().all(|order| {
                    model(order, free * GIB, false) == model(order, usual * GIB, false)
                });
                assert_eq!(
                    left_margin(tight, GIB, [free * GIB]),
                    !same,
                    "{free} {tight}"
                );
            }
        }
        // One look outside is enough, wherever it falls in the run.
        assert!(!left_margin(true, GIB, [44 * GIB, 44 * GIB, 45 * GIB]));
        assert!(left_margin(true, GIB, [44 * GIB, 56 * GIB, 44 * GIB]));
    }

    /// Runs one order. Other work on this disk, such as a cleanup, can move the
    /// free space so far that the other decision is the right one (bd-w6prb).
    fn run_order(order: [usize; 6], tight: bool) {
        assert!(
            (0..4).any(|_| decides_as_expected(order, tight)),
            "other work moved this disk's free space in every try"
        );
    }

    /// Panics on a wrong decision, unless the free space left the margin: then
    /// the budgets no longer fit the disk and the answer is `false`.
    fn decides_as_expected(order: [usize; 6], tight: bool) -> bool {
        let schedule: String = order.map(|i| ['A', 'B'][i]).into_iter().collect();
        let mut clients = [Fixture::new(), Fixture::new()];
        clients[1].registry = clients[0].registry.clone();
        let devices = clients
            .each_ref()
            .map(|c| fs::metadata(&c.target).unwrap().dev());
        assert_eq!(devices[0], devices[1]);
        let names = ["dispatcher-A", "dispatcher-B"];
        let started = Instant::now();
        let initial = probe(&clients[0]);
        assert_eq!(initial.reserved_bytes, 0);
        // Keep a wide margin on either side of the 55-unit boundary so
        // unrelated writes do not decide the experiment. No space is filled.
        let unit = initial.free_bytes / if tight { 44 } else { 70 };
        assert!(unit > 0);
        let budgets = BUDGET.map(|n| n * unit);
        let floors = FLOOR.map(|n| n * unit);
        let expected = model(order, if tight { 54 * GIB } else { 55 * GIB }, false);
        let mut actual = Decisions::default();
        let mut phase = [0; 2];
        let mut bytes = [0; 2];
        let mut snapshots = [initial; 2];
        let mut refused_at = [None; 2];
        let mut running = [None, None];
        let mut waiting = None;
        for i in order {
            let client = &clients[i];
            match phase[i] {
                0 => {
                    let row = probe(client);
                    snapshots[i] = row;
                    actual.upload[i] = fits(
                        row.free_bytes,
                        row.floor_bytes.max(floors[i]),
                        row.reserved_bytes,
                        budgets[i],
                    );
                    if !actual.upload[i] {
                        waiting = Some(Instant::now());
                    }
                }
                1 if actual.upload[i] => bytes[i] = upload(client, names[i]),
                2 if actual.upload[i] => match launch(client, budgets[i], floors[i]) {
                    Ok(child) => {
                        actual.launch[i] = true;
                        running[i] = Some(child);
                    }
                    Err(free) => {
                        refused_at[i] = Some(free);
                        waiting = Some(Instant::now());
                    }
                },
                _ => {}
            }
            phase[i] += 1;
        }
        let live = probe(&clients[0]);
        let held: u64 = (0..2)
            .filter(|&i| actual.launch[i])
            .map(|i| budgets[i])
            .sum();
        let floor = (0..2)
            .filter(|&i| actual.launch[i])
            .map(|i| floors[i])
            .max()
            .unwrap_or(0);
        assert_eq!(live.reserved_bytes + live.written_bytes, held);
        assert_eq!(live.floor_bytes, floor);
        eprintln!(
            "{}",
            json!({"schedule":schedule, "tight":tight, "device":devices[0],
                "initial_free":initial.free_bytes, "budgets":budgets, "floors":floors,
                "probes":snapshots, "upload_bytes":bytes, "launch":actual.launch,
                "admission_refused_free":refused_at, "live":live})
        );
        let seen = snapshots
            .iter()
            .map(|row| row.free_bytes)
            .chain(refused_at.into_iter().flatten())
            .chain([live.free_bytes]);
        let moved = actual != expected && left_margin(tight, unit, seen);
        if !moved {
            assert_eq!(actual, expected, "{schedule} live={live:?}");
        }
        for (i, child) in running.into_iter().enumerate() {
            if let Some(child) = child {
                release(&clients[i], child);
            }
        }
        if moved {
            eprintln!("{schedule}: other work moved the free space, deciding again");
            return false;
        }
        let released = probe(&clients[0]);
        assert_eq!(released.reserved_bytes + released.written_bytes, 0);
        let mut retry_bytes = 0;
        let mut wait_ms = None;
        for (i, client) in clients.iter().enumerate() {
            if !actual.launch[i] {
                let row = probe(client);
                assert!(fits(
                    row.free_bytes,
                    floors[i],
                    row.reserved_bytes,
                    budgets[i]
                ));
                if !actual.upload[i] {
                    retry_bytes = upload(client, names[i]);
                }
                let child = launch(client, budgets[i], floors[i]).expect("waiter admission");
                wait_ms = Some(waiting.unwrap().elapsed().as_millis());
                release(client, child);
            }
        }
        let completed = [0, 1].map(|i| {
            fs::read_to_string(clients[i].root.join("started")).is_ok_and(|s| s == names[i])
        });
        eprintln!(
            "{}",
            json!({"schedule":schedule, "tight":tight, "release":released, "completed":completed,
                "retry_bytes":retry_bytes, "wait_ms":wait_ms, "elapsed_ms":started.elapsed().as_millis()})
        );
        check_progress(&expected, &actual, completed).unwrap();
        true
    }

    #[test]
    fn real_probes_locked_admission_and_waiter_progress() {
        let mut worker = blake3::Hasher::new();
        worker
            .update_reader(fs::File::open(WORKER).unwrap())
            .unwrap();
        eprintln!("probe and supervisor rch-wkr blake3={}", worker.finalize());
        for tight in [true, false] {
            for order in schedules() {
                run_order(order, tight);
            }
        }
    }
}

/// bd-ljbuy: every daemon learns which target pools are in use, from the
/// moment the worker holds room for the upload until the build has ended.
#[cfg(debug_assertions)]
#[test]
fn the_report_names_the_target_pools_of_live_builds() {
    let fixture = Fixture::new();
    let pools = || capabilities(&fixture).build_overlay_pools_v1;
    let none: [&str; 0] = [];
    assert_eq!(pools(), none);

    let pool = json!({ "overlay_pool": "bbbbbbbb" });
    let mut holder = Holder::start_with(&fixture, 0, pool.clone());
    let hold = holder.answered("_HOLD:");
    assert_eq!(pools(), ["bbbbbbbb"], "during the upload");

    let build = |name: &str, extra: Value| {
        let (_, mut plan, mut command) = fixture.invocation(8 * MIB, 0);
        for (key, value) in extra.as_object().unwrap() {
            plan[key] = value.clone();
        }
        command.arg(plan.to_string()).args([
            "tracked",
            "/bin/sh",
            "-c",
            "echo ready >\"ready-$0\"; while [ ! -f \"done-$0\" ]; do sleep 0.1; done",
            name,
        ]);
        let build = OwnedGroup::spawn(command, None);
        build.ready(&fixture.target.join(format!("ready-{name}")));
        build
    };
    let end = |name: &str, build: OwnedGroup| {
        fs::write(fixture.target.join(format!("done-{name}")), b"done").unwrap();
        assert_eq!(build.finish().status.code(), Some(0), "{name}");
    };
    let mut own = pool.clone();
    own["hold"] = hold;
    let first = build("first", own);
    assert_eq!(holder.exit_code(), Some(0), "the build has the room now");
    assert_eq!(pools(), ["bbbbbbbb"], "while it runs");

    // A build of an older client has no name to report. Two of one pool, which
    // the source lock normally prevents, are still one pool.
    let old = build("old", json!({}));
    let same = build("same", pool);
    let other = build("other", json!({ "overlay_pool": "aaaaaaaa" }));
    assert_eq!(pools(), ["aaaaaaaa", "bbbbbbbb"]);
    end("first", first);
    assert_eq!(pools(), ["aaaaaaaa", "bbbbbbbb"]);
    end("same", same);
    assert_eq!(pools(), ["aaaaaaaa"]);
    end("other", other);
    assert_eq!(pools(), none);
    end("old", old);
}

/// bd-4uo9p: where builds together need more RAM than there is, the kernel
/// kills compilers.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn a_worker_refuses_a_build_that_its_ram_cannot_hold_beside_the_others() {
    let fixture = Fixture::new();
    let ram = || {
        let caps = capabilities(&fixture);
        let ram = caps.build_memory_reservation_v1.expect("RAM report");
        (ram.capacity_bytes, ram.reserved_bytes)
    };
    let (capacity, reserved) = ram();
    assert!(capacity > 0);
    assert_eq!(reserved, 0);

    let needs =
        |bytes: u64| json!({ "cpu_slots": 1, "memory": { "bytes": bytes, "required": true } });
    let first = Holder::start_with(&fixture, 0, needs(capacity - 1));
    first.answered("_HOLD:");
    assert_eq!(ram(), (capacity, capacity - 1));
    let missing = json!({
        "requested_bytes": 2, "capacity_bytes": capacity, "reserved_bytes": capacity - 1,
    });
    let refusal = Holder::start_with(&fixture, 0, needs(2)).answered("_CPU_BUDGET:");
    assert_eq!(refusal["reason"], "capacity_busy");
    assert_eq!(refusal["memory"], missing);

    let launch = || {
        let (path, mut plan, mut command) = fixture.invocation(8 * MIB, 0);
        for (key, value) in needs(2).as_object().unwrap() {
            plan[key] = value.clone();
        }
        command
            .arg(plan.to_string())
            .args(["tracked", "/bin/sh", "-c", "echo ran >ran"]);
        let output = OwnedGroup::spawn(command, None).finish();
        (path, output.status.code())
    };
    let (path, code) = launch();
    assert_eq!(code, Some(120));
    assert!(!fixture.target.join("ran").exists());
    let refusal = receipt(&path, &MARKER.replace("_DISK_", "_CPU_"));
    assert_eq!(refusal["memory"], missing);

    drop(first);
    assert_eq!(launch().1, Some(0));
    assert!(fixture.target.join("ran").exists());
}

#[cfg(debug_assertions)]
#[test]
fn the_owner_of_a_worker_limits_the_slots_it_lends() {
    let fixture = Fixture::new();
    let config = fixture.root.join(".config/rch");
    fs::create_dir_all(&config).unwrap();
    let file = config.join("worker.toml");
    let report = || {
        let caps = capabilities(&fixture);
        let cpu = caps.build_cpu_reservation_v1.expect("CPU report");
        let warned = (caps.probe_warnings.iter()).any(|w| w.contains(file.to_str().unwrap()));
        (cpu.capacity_slots, warned)
    };
    let cpus = u32::try_from(thread::available_parallelism().unwrap().get()).unwrap();
    assert_eq!(report(), (cpus, false), "no file");
    for (text, slots, warned) in [
        ("", cpus, false),
        ("build_slots = 1", 1, false),
        ("build_slots = 4294967295", cpus, false),
        // Not what the owner meant: say so, and keep the worker.
        ("build_slots = 0", cpus, true),
        ("build_slots = \"1\"", cpus, true),
        ("build_slot = 1", cpus, true),
        ("build_slots 1", cpus, true),
    ] {
        fs::write(&file, text).unwrap();
        assert_eq!(report(), (slots, warned), "{text:?}");
    }

    // The worker itself keeps to it, whatever a dispatcher asks for.
    fs::write(&file, "build_slots = 1").unwrap();
    let first = Holder::start(&fixture, 0, 1);
    first.answered("_HOLD:");
    let refusal = Holder::start(&fixture, 0, 1).answered("_CPU_BUDGET:");
    assert_eq!(refusal["reason"], "capacity_busy");
    assert_eq!(refusal["capacity_slots"], 1);
    let (path, mut plan, mut command) = fixture.invocation(8 * MIB, 0);
    plan["cpu_slots"] = json!(1);
    command
        .arg(plan.to_string())
        .args(["tracked", "/bin/sh", "-c", "echo ran >other"]);
    let build = OwnedGroup::spawn(command, None);
    assert_eq!(build.finish().status.code(), Some(120));
    assert!(!fixture.target.join("other").exists());
    let refusal = receipt(&path, &MARKER.replace("_DISK_", "_CPU_"));
    assert_eq!(refusal["reason"], "capacity_busy");
    assert_eq!(refusal["capacity_slots"], 1);
}
