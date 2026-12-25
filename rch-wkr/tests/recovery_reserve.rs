//! End-to-end checks of the recovery-reserve wrappers that rch, rchd and the
//! hook send to workers, run against this build's `rch-wkr` exactly as a
//! worker shell runs them.
#![cfg(unix)]

use rch_common::recovery_reserve::{
    PROBE_REPLY, admission_command, readiness_command, recovery_command,
};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const CAPACITY: u64 = 64 * 1024 * 1024;

fn run(command: &str, stdin: &[u8]) -> Output {
    use std::io::Write as _;
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(command)
        .env("RCH_WKR_BIN", env!("CARGO_BIN_EXE_rch-wkr"))
        .env_remove("RCH_RECOVERY_RESERVE_FD")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start worker shell");
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().expect("worker shell output")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

struct Fixture {
    _root: tempfile::TempDir,
    registry: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let registry = root.path().join("authority/claims");
        Self {
            _root: root,
            registry,
        }
    }

    fn registry(&self) -> &str {
        self.registry.to_str().unwrap()
    }

    fn reserve(&self) -> PathBuf {
        self.registry.join(".recovery-v1/reserve.v1")
    }

    fn marker(&self) -> PathBuf {
        self.registry.parent().unwrap().join("payload-ran")
    }

    fn touch_marker(&self) -> String {
        format!("touch {}", self.marker().display())
    }
}

#[test]
fn probe_names_this_protocol() {
    let output = Command::new(env!("CARGO_BIN_EXE_rch-wkr"))
        .args(["recovery-reserve", "probe"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim_end(),
        PROBE_REPLY
    );
}

#[test]
fn readiness_provisions_a_physically_allocated_reserve_once() {
    let fixture = Fixture::new();
    let first = run(&readiness_command(fixture.registry()), b"");
    assert!(first.status.success(), "{}", stderr(&first));
    let reserve = std::fs::metadata(fixture.reserve()).unwrap();
    assert_eq!(reserve.len(), CAPACITY);
    assert!(reserve.blocks() * 512 >= CAPACITY, "reserve is sparse");
    assert_eq!(reserve.mode() & 0o777, 0o600);
    let second = run(&readiness_command(fixture.registry()), b"");
    assert!(second.status.success(), "{}", stderr(&second));
    assert_eq!(
        std::fs::metadata(fixture.reserve()).unwrap().ino(),
        reserve.ino()
    );
}

#[tokio::test]
async fn large_gc_root_inventory_stays_out_of_reserve_and_shell_arguments() {
    use rch_common::stale_target_reap::{
        MIN_POOLED_IDLE_MINUTES, enumerate_targets_command_for_roots_with_reserve,
        parse_scan_root_reports, parse_target_entries, parse_worker_reap_metrics,
        worker_sweep_command_for_roots_under_pressure_with_registry,
    };
    use std::time::Duration;

    let fixture = Fixture::new();
    let temporary = fixture._root.path().join("worker-temp");
    std::fs::create_dir_all(&temporary).unwrap();
    // High-entropy paths defeat compression, unlike repeated padding. This
    // exceeds both a single Linux argv string and Darwin's total argv budget.
    // Each component and complete path remains within the real path limits.
    let roots: Vec<String> = (0..549)
        .map(|index| {
            let components = (0..8)
                .map(|part| {
                    blake3::hash(format!("gc-root-{index}-{part}").as_bytes())
                        .to_hex()
                        .to_string()
                })
                .collect::<Vec<_>>()
                .join("/");
            format!("{}/offroot/{components}", fixture._root.path().display())
        })
        .collect();
    assert!(roots.iter().map(String::len).sum::<usize>() > 256 * 1024);
    let mut targets = Vec::new();
    for index in [0, 274, 548] {
        let target = Path::new(&roots[index]).join(".rch-target");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("sentinel"), b"recent build outputs").unwrap();
        targets.push(target);
    }
    let sweep = worker_sweep_command_for_roots_under_pressure_with_registry(
        &roots,
        60,
        Some(MIN_POOLED_IDLE_MINUTES),
        None,
        0,
        None,
        fixture.registry(),
    )
    .unwrap();
    let inventory =
        enumerate_targets_command_for_roots_with_reserve(&roots, fixture.registry()).unwrap();
    for (operation, command) in [("sweep", sweep), ("inventory", inventory)] {
        let prepared =
            rch_common::ssh::remote_shell_command(&rch_common::WorkerConfig::default(), &command);
        assert_eq!(prepared.command, "sh -s");
        let script = prepared.stdin_script.unwrap();
        let mut child = tokio::process::Command::new("sh")
            .arg("-s")
            .env("RCH_WKR_BIN", env!("CARGO_BIN_EXE_rch-wkr"))
            .env_remove("RCH_RECOVERY_RESERVE_FD")
            .env("TMPDIR", &temporary)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let (written, output) = tokio::time::timeout(Duration::from_secs(90), async {
            tokio::join!(
                rch_common::ssh::write_ssh_command_stdin(stdin, &script),
                child.wait_with_output(),
            )
        })
        .await
        .expect("complete reserve-backed root command must finish");
        written.unwrap();
        let output = output.unwrap();
        assert!(output.status.success(), "{operation}: {}", stderr(&output));
        let stdout = String::from_utf8(output.stdout).unwrap();
        let reports = parse_scan_root_reports(&stdout);
        assert_eq!(
            reports.len(),
            roots.len(),
            "{operation}: no off-root mirror may be lost"
        );
        assert_eq!(
            reports
                .iter()
                .map(|report| report.requested.as_deref().unwrap())
                .collect::<Vec<_>>(),
            roots.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        if operation == "sweep" {
            assert_eq!(parse_worker_reap_metrics(&stdout), Some((0, 0)));
        } else {
            let entries = parse_target_entries(&stdout);
            assert_eq!(entries.len(), targets.len());
            let observed: std::collections::BTreeSet<_> =
                entries.into_iter().map(|entry| entry.path).collect();
            let expected: std::collections::BTreeSet<_> = targets
                .iter()
                .map(|target| target.canonicalize().unwrap().to_str().unwrap().to_owned())
                .collect();
            assert_eq!(observed, expected);
        }
        assert_eq!(
            std::fs::metadata(fixture.reserve()).unwrap().len(),
            CAPACITY
        );
        for target in &targets {
            assert_eq!(
                std::fs::read(target.join("sentinel")).unwrap(),
                b"recent build outputs"
            );
        }
    }
}

#[test]
fn admission_wrapper_preserves_piped_roots_and_shared_lease() {
    let fixture = Fixture::new();
    let payload = "test -n \"$RCH_RECOVERY_RESERVE_FD\" && \
                   test \"$RCH_RECOVERY_RESERVE_MODE\" = shared && \
                   test -z \"${MSYS_NO_PATHCONV-}\" && cat";
    let output = run(
        &admission_command(fixture.registry(), payload),
        b"/data/project\n/data/dependency\n",
    );
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(output.stdout, b"/data/project\n/data/dependency\n");
    assert_eq!(
        std::fs::metadata(fixture.reserve()).unwrap().len(),
        CAPACITY
    );
}

#[test]
fn shared_lease_callbacks_are_no_ops() {
    let fixture = Fixture::new();
    let payload = format!(
        "__gc_source_registry={}; rch_gc_reserve_claim bind fc-x.claim && echo ok",
        fixture.registry()
    );
    let output = run(&admission_command(fixture.registry(), &payload), b"");
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(output.stdout, b"ok\n");
}

#[test]
fn recovery_without_a_reserve_preserves_stdin_and_creates_no_reserve() {
    let fixture = Fixture::new();
    std::fs::create_dir_all(&fixture.registry).unwrap();
    // Owner-only, as production's `umask 077` creates it; a group-writable
    // registry (the fleet's umask 002) is refused before any reserve lookup.
    for directory in [fixture.registry.parent().unwrap(), &fixture.registry] {
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let output = run(
        &recovery_command(fixture.registry(), "cat"),
        b"cancel-token\n",
    );
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(output.stdout, b"cancel-token\n");
    assert!(!fixture.registry.join(".recovery-v1").exists());
}

#[test]
fn expanded_recovery_scripts_preserve_literal_bytes_stdin_and_exit_status() {
    let fixture = Fixture::new();
    // The packed wrapper fits exec, but the expanded program exceeds the
    // Linux per-argument limit. Its value crosses chunk boundaries inside
    // quoted text; none of its metacharacters may be evaluated as shell code.
    let literal = "é ' \" $HOME $(exit 91) `exit 92` \\ * ?\n".repeat(4200);
    let script = format!(
        "set -eu\n[ \"$#\" -eq 0 ] && [ \"$0\" = sh ] || exit 93\n\
         [ -z \"${{rch_reserve_program+x}}${{rch_reserve_chunk+x}}\" ] || exit 94\n\
         printf '%s' '{}'\ncat\nexit 37\n",
        literal.replace('\'', "'\\''"),
    );
    assert!(script.len() > 128 * 1024);
    let output = run(
        &recovery_command(fixture.registry(), &script),
        b"original stdin\n",
    );
    assert_eq!(output.status.code(), Some(37), "{}", stderr(&output));
    assert_eq!(
        output.stdout,
        format!("{literal}original stdin\n").as_bytes()
    );
    assert!(output.stderr.is_empty(), "{}", stderr(&output));
    assert!(
        !fixture.registry.exists(),
        "ordinary recovery created a reserve"
    );
}

#[test]
fn expanded_reserved_payload_runs_without_spooling_or_losing_its_lease() {
    let fixture = Fixture::new();
    let ready = run(&readiness_command(fixture.registry()), b"");
    assert!(ready.status.success(), "{}", stderr(&ready));
    let identity = std::fs::metadata(fixture.reserve()).unwrap();
    let script = format!(
        "{}\nset -eu\n\
         [ \"$RCH_RECOVERY_RESERVE_MODE\" = shared ] || exit 95\n\
         [ -n \"$RCH_RECOVERY_RESERVE_FD\" ] || exit 96\n\
         [ -z \"${{MSYS_NO_PATHCONV-}}${{MSYS2_ARG_CONV_EXCL-}}\" ] || exit 97\n\
         cat\n",
        "# source-authority and observer protocol\n".repeat(5000),
    );
    assert!(script.len() > 128 * 1024);
    // The reserve is already funded, so this finite recovery must need no
    // regular-file writes. Both the shell and worker inherit RLIMIT_FSIZE=0.
    let wrapper = format!(
        "ulimit -f 0; {}",
        recovery_command(fixture.registry(), &script),
    );
    let output = run(&wrapper, b"leased recovery\n");
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(output.stdout, b"leased recovery\n");
    assert!(output.stderr.is_empty(), "{}", stderr(&output));
    let after = std::fs::metadata(fixture.reserve()).unwrap();
    assert_eq!(after.ino(), identity.ino());
    assert_eq!(after.len(), CAPACITY);
}

#[test]
fn recovery_refuses_a_partial_reserve_without_running_its_payload() {
    let fixture = Fixture::new();
    let private = fixture.registry.join(".recovery-v1");
    std::fs::create_dir_all(&private).unwrap();
    for directory in [
        fixture.registry.parent().unwrap(),
        &fixture.registry,
        &private,
    ] {
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let output = run(
        &recovery_command(fixture.registry(), &fixture.touch_marker()),
        b"",
    );
    assert_eq!(output.status.code(), Some(74), "{}", stderr(&output));
    assert!(stderr(&output).starts_with("RCH_RECOVERY_RESERVE_UNSAFE "));
    assert!(!stderr(&output).contains("directory ownership"));
    assert!(!fixture.marker().exists());
}

#[test]
fn an_exclusive_owner_blocks_admission_payloads() {
    let fixture = Fixture::new();
    assert!(
        run(&readiness_command(fixture.registry()), b"")
            .status
            .success()
    );
    let held = std::fs::File::open(fixture.reserve()).unwrap();
    rustix::fs::flock(&held, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let output = run(
        &admission_command(fixture.registry(), &fixture.touch_marker()),
        b"",
    );
    assert_eq!(output.status.code(), Some(74), "{}", stderr(&output));
    assert!(stderr(&output).contains("recovery lease busy"));
    assert!(!fixture.marker().exists());
    // Unlock, not only close: a child that a parallel test has forked and not
    // yet exec'd still shares this open file, and would keep the lock alive.
    rustix::fs::flock(&held, rustix::fs::FlockOperation::Unlock).unwrap();
    let admitted = run(
        &admission_command(fixture.registry(), &fixture.touch_marker()),
        b"",
    );
    assert!(admitted.status.success(), "{}", stderr(&admitted));
    assert!(fixture.marker().exists());
}

fn spawn(command: &str) -> std::process::Child {
    Command::new("sh")
        .arg("-c")
        .arg(command)
        .env("RCH_WKR_BIN", env!("CARGO_BIN_EXE_rch-wkr"))
        .env_remove("RCH_RECOVERY_RESERVE_FD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start worker shell")
}

fn private_directory(fixture: &Fixture) -> std::fs::File {
    std::fs::File::open(fixture.registry.join(".recovery-v1")).unwrap()
}

/// bd-ntjj7: every admission, readiness probe and GC opener of a ready
/// reserve joins it while another opener is loading its header. Only a
/// creator mid-initialization excludes them.
#[test]
fn ready_reserve_admits_while_another_opener_loads_its_header() {
    use rustix::fs::FlockOperation;
    let fixture = Fixture::new();
    let ready = run(&readiness_command(fixture.registry()), b"");
    assert!(ready.status.success(), "{}", stderr(&ready));
    let joiner = private_directory(&fixture);
    rustix::fs::flock(&joiner, FlockOperation::NonBlockingLockShared).unwrap();
    let admitted = run(
        &admission_command(fixture.registry(), &fixture.touch_marker()),
        b"",
    );
    assert!(admitted.status.success(), "{}", stderr(&admitted));
    assert!(fixture.marker().exists());
    let probe = run(&readiness_command(fixture.registry()), b"");
    assert!(probe.status.success(), "{}", stderr(&probe));
    drop(joiner);
    let creator = private_directory(&fixture);
    // A sibling test's fork can hold the dropped joiner's descriptor until it
    // execs, so the shared lock may outlive `drop` for a moment.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while let Err(error) = rustix::fs::flock(&creator, FlockOperation::NonBlockingLockExclusive) {
        assert!(
            error == rustix::io::Errno::WOULDBLOCK && std::time::Instant::now() < deadline,
            "lock the reserve as its creator: {error}"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let blocked = fixture
        .registry
        .parent()
        .unwrap()
        .join("blocked-payload-ran");
    let refused = run(
        &admission_command(fixture.registry(), &format!("touch {}", blocked.display())),
        b"",
    );
    assert_eq!(refused.status.code(), Some(74), "{}", stderr(&refused));
    assert!(stderr(&refused).contains("reserve initialization busy"));
    assert!(!blocked.exists());
}

/// bd-ntjj7's measurement as a test: on a ready reserve, 15 of 80 concurrent
/// admissions (8 at a time) refused each other with "reserve initialization
/// busy". Bursts of admissions and readiness probes must all join it.
#[test]
fn concurrent_admission_and_probe_bursts_on_a_ready_reserve_never_refuse() {
    let fixture = Fixture::new();
    let ready = run(&readiness_command(fixture.registry()), b"");
    assert!(ready.status.success(), "{}", stderr(&ready));
    for round in 0..5 {
        let children: Vec<_> = (0..18)
            .map(|index| {
                spawn(&if index % 9 == 0 {
                    readiness_command(fixture.registry())
                } else {
                    admission_command(fixture.registry(), "true")
                })
            })
            .collect();
        for child in children {
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "round {round}: {:?} {}",
                output.status,
                stderr(&output)
            );
        }
    }
}

/// An interrupted first setup (the file-size limit stops readiness after it
/// created the reserve file, before its header: an EFBIG error, or SIGXFSZ
/// killing it outright) used to leave a length-0 reserve that refused every
/// later opener. The next create-mode opener repairs it in place under the
/// exclusive creation lock; recovery still refuses without its payload.
#[test]
fn interrupted_first_setup_is_repaired_by_the_next_opener() {
    for (signal, next) in [("trap '' XFSZ; ", "admission"), ("", "readiness")] {
        let fixture = Fixture::new();
        let interrupted = run(
            &format!(
                "{signal}ulimit -f 0; {}",
                readiness_command(fixture.registry())
            ),
            b"",
        );
        assert!(!interrupted.status.success(), "{}", stderr(&interrupted));
        let left = std::fs::metadata(fixture.reserve()).unwrap();
        assert_eq!(left.len(), 0, "{next}: {}", stderr(&interrupted));
        let recovery = run(
            &recovery_command(fixture.registry(), &fixture.touch_marker()),
            b"",
        );
        assert_eq!(recovery.status.code(), Some(74), "{}", stderr(&recovery));
        assert!(!fixture.marker().exists());
        let command = if next == "admission" {
            admission_command(fixture.registry(), &fixture.touch_marker())
        } else {
            readiness_command(fixture.registry())
        };
        let repaired = run(&command, b"");
        assert!(repaired.status.success(), "{next}: {}", stderr(&repaired));
        assert!(
            stderr(&repaired).contains("RCH_RECOVERY_RESERVE_REPAIRED"),
            "{}",
            stderr(&repaired)
        );
        assert_eq!(fixture.marker().exists(), next == "admission");
        let reserve = std::fs::metadata(fixture.reserve()).unwrap();
        assert_eq!(reserve.ino(), left.ino());
        assert_eq!(reserve.len(), CAPACITY);
        assert!(reserve.blocks() * 512 >= CAPACITY, "reserve is sparse");
    }
}

#[test]
fn corrupt_headers_refuse_admission() {
    use std::os::unix::fs::FileExt as _;
    let fixture = Fixture::new();
    assert!(
        run(&readiness_command(fixture.registry()), b"")
            .status
            .success()
    );
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(fixture.reserve())
        .unwrap();
    file.write_at(b"{\"torn\":", 0).unwrap();
    let output = run(
        &admission_command(fixture.registry(), &fixture.touch_marker()),
        b"",
    );
    assert_eq!(output.status.code(), Some(74), "{}", stderr(&output));
    assert!(!fixture.marker().exists());
}

/// Rewrite both header slots of `reserve` with the device number in each of
/// the named identities replaced, and a valid checksum. Headers are canonical
/// JSON, so a device number appears exactly as `"<name>":[<device>,`.
fn renumber(reserve: &Path, names: &[&str], from: u64, to: u64) {
    use sha2::Digest as _;
    use std::os::unix::fs::FileExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(reserve)
        .unwrap();
    for offset in [0, 2048] {
        let mut slot = vec![0u8; 2048];
        file.read_exact_at(&mut slot, offset).unwrap();
        let length = slot.iter().rposition(|byte| *byte != 0).unwrap() + 1;
        let envelope = std::str::from_utf8(&slot[..length]).unwrap();
        let (body, _) = envelope
            .strip_prefix("{\"body\":")
            .and_then(|rest| rest.rsplit_once(",\"sha256\":"))
            .unwrap();
        let mut body = body.to_owned();
        for name in names {
            let (old, new) = (format!("\"{name}\":[{from},"), format!("\"{name}\":[{to},"));
            assert_eq!(body.matches(&old).count(), 1, "{name} in {body}");
            body = body.replace(&old, &new);
        }
        let digest: String = sha2::Sha256::digest(body.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let mut data = format!("{{\"body\":{body},\"sha256\":\"{digest}\"}}").into_bytes();
        data.resize(2048, 0);
        file.write_all_at(&data, offset).unwrap();
    }
}

/// bd-pz6t4: a reboot renumbered mminiold's APFS Data volume (16777234 to
/// 16777233) under an unchanged reserve. Its header still named the old
/// number, so every readiness probe refused it with "reserve header identity
/// mismatch" and every 2.1.38+ dispatcher excluded the worker. Linux btrfs
/// subvolumes get their device numbers at mount time too.
#[test]
fn a_reserve_renumbered_by_a_reboot_still_probes_admits_and_recovers() {
    let fixture = Fixture::new();
    let ready = run(&readiness_command(fixture.registry()), b"");
    assert!(ready.status.success(), "{}", stderr(&ready));
    let live = std::fs::metadata(fixture.reserve()).unwrap().dev();
    let all = ["file", "private", "registry", "scratch"];
    renumber(&fixture.reserve(), &all, live, live + 1);
    let header = std::fs::read(fixture.reserve()).unwrap();
    let probe = run(&readiness_command(fixture.registry()), b"");
    assert!(probe.status.success(), "{}", stderr(&probe));
    let admitted = run(
        &admission_command(fixture.registry(), &fixture.touch_marker()),
        b"",
    );
    assert!(admitted.status.success(), "{}", stderr(&admitted));
    assert!(fixture.marker().exists());
    let recovered = run(
        &recovery_command(
            fixture.registry(),
            "test \"$RCH_RECOVERY_RESERVE_MODE\" = shared && printf recovered",
        ),
        b"",
    );
    assert!(recovered.status.success(), "{}", stderr(&recovered));
    assert_eq!(recovered.stdout, b"recovered");
    // None of them needed to write: a full disk's recovery can use it as is.
    assert_eq!(std::fs::read(fixture.reserve()).unwrap(), header);

    // A header that names two filesystems is still foreign, and recovery
    // refuses it without running its payload.
    renumber(&fixture.reserve(), &["registry"], live + 1, live);
    let probe = run(&readiness_command(fixture.registry()), b"");
    assert_eq!(probe.status.code(), Some(74), "{}", stderr(&probe));
    assert!(
        stderr(&probe).contains("reserve header identity mismatch"),
        "{}",
        stderr(&probe)
    );
    let blocked = fixture.registry.parent().unwrap().join("blocked");
    let refused = run(
        &recovery_command(fixture.registry(), &format!("touch {}", blocked.display())),
        b"",
    );
    assert_eq!(refused.status.code(), Some(74), "{}", stderr(&refused));
    assert!(!blocked.exists());
}

fn write_claim(directory: &Path, content: &[u8]) -> String {
    use sha2::Digest as _;
    let digest: String = sha2::Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let name = format!("fc-01234567-89ab-cdef-0123-456789abcdef.{digest}.claim");
    std::fs::write(directory.join(&name), content).unwrap();
    std::fs::set_permissions(
        directory.join(&name),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    name
}

fn private_file(path: &Path) {
    std::fs::write(path, b"").unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// Release the payload bytes (same inode), as a full disk's recovery would.
fn spend(fixture: &Fixture) {
    std::fs::OpenOptions::new()
        .write(true)
        .open(fixture.reserve())
        .unwrap()
        .set_len(4096)
        .unwrap();
}

/// One candidate of a sweep, sent as rch and rchd send it. It prints the
/// reserve's mode and whether the registry lock was free while the candidate
/// was claimed.
#[cfg(target_os = "linux")]
fn claimed_candidate_sweep(fixture: &Fixture, before: &str) -> String {
    use rch_common::stale_target_reap::{
        source_claim_gc_guard_fragment_with_registry, with_gc_recovery_reserve,
    };

    let candidate = fixture._root.path().join("project/.rch-target-idle");
    std::fs::create_dir_all(&candidate).unwrap();
    let payload = format!(
        "{}\nset -eu\n{before}\n\
         __gc_source_begin {}\n\
         claim=$__gc_reservation\n\
         __gc_source_yield\n\
         [ -f \"$claim\" ]\n\
         if flock -n -E 73 \"$__gc_source_registry/metadata.lock\" true; then lock=free;\n\
         else [ \"$?\" -eq 73 ]; lock=held; fi\n\
         __gc_source_end\n\
         [ ! -e \"$claim\" ] && [ -f \"$__gc_source_registry/released/${{claim##*/}}\" ]\n\
         flock -n \"$__gc_source_registry/metadata.lock\" true\n\
         printf '%s %s' \"$RCH_RECOVERY_RESERVE_MODE\" \"$lock\"\n",
        source_claim_gc_guard_fragment_with_registry(fixture.registry()),
        candidate.display(),
    );
    with_gc_recovery_reserve(fixture.registry(), &payload)
}

/// rch and rchd send every sweep through this wrapper, so every sweep has a
/// reserve descriptor. Only one that has spent the reserve must keep the
/// registry lock while it works under its claim; the others made each new
/// build on the worker wait for the whole check and removal (bd-g5rxk).
#[cfg(target_os = "linux")]
#[test]
fn a_sweep_keeps_the_registry_lock_only_after_spending_the_reserve() {
    let fixture = Fixture::new();
    let ready = run(&readiness_command(fixture.registry()), b"");
    assert!(ready.status.success(), "{}", stderr(&ready));
    let sweep = claimed_candidate_sweep(&fixture, "");
    for expected in ["shared free", "exclusive held"] {
        if expected.starts_with("exclusive") {
            spend(&fixture);
        }
        let output = run(&sweep, b"");
        assert!(output.status.success(), "{expected}: {}", stderr(&output));
        assert_eq!(String::from_utf8_lossy(&output.stdout), expected);
    }
}

/// A sweep publishes and retires its claim under the registry lock. It may
/// flush only its own records there: `sync` waits for the output of every
/// other build on the file system (bd-g5rxk).
#[cfg(target_os = "linux")]
#[test]
fn a_sweep_never_flushes_the_whole_file_system_under_the_registry_lock() {
    let fixture = Fixture::new();
    let bin = fixture._root.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let sync = bin.join("sync");
    let called = fixture._root.path().join("sync-called");
    std::fs::write(
        &sync,
        format!("#!/bin/sh\necho \"$*\" >> {}\n", called.display()),
    )
    .unwrap();
    std::fs::set_permissions(&sync, std::fs::Permissions::from_mode(0o755)).unwrap();
    let first_on_path = format!("PATH={}:$PATH", bin.display());
    let output = run(&claimed_candidate_sweep(&fixture, &first_on_path), b"");
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(output.stdout, b"shared free");
    assert!(
        !called.exists(),
        "{}",
        std::fs::read_to_string(&called).unwrap_or_default()
    );
}

fn bind_payload(fixture: &Fixture, descriptor: &Path, name: &str) -> String {
    format!(
        "__gc_source_registry={registry}; test \"$RCH_RECOVERY_RESERVE_MODE\" = exclusive || exit 9; \
         exec 8<{descriptor}; rch_gc_reserve_claim bind {name}",
        registry = fixture.registry(),
        descriptor = descriptor.display(),
    )
}

/// A spent (exclusive) lease binds a GC claim through the shell callback;
/// refill then waits for that exact record's same-inode retirement receipt.
#[test]
fn exclusive_bind_gates_refill_until_retirement() {
    let fixture = Fixture::new();
    assert!(
        run(&readiness_command(fixture.registry()), b"")
            .status
            .success()
    );
    spend(&fixture);
    let metadata = fixture.registry.join("metadata.lock");
    private_file(&metadata);
    let name = write_claim(&fixture.registry, b"gc owner record\n");

    // fd 8 must be the registry's own metadata lock: nothing is bound, and
    // readiness refills the unbound spent reserve.
    let other = fixture
        .registry
        .parent()
        .unwrap()
        .join("other-metadata.lock");
    private_file(&other);
    let wrong = run(
        &recovery_command(fixture.registry(), &bind_payload(&fixture, &other, &name)),
        b"",
    );
    assert!(!wrong.status.success());
    assert!(stderr(&wrong).contains("GC metadata descriptor changed"));
    let unbound = run(&readiness_command(fixture.registry()), b"");
    assert!(unbound.status.success(), "{}", stderr(&unbound));
    assert_eq!(
        std::fs::metadata(fixture.reserve()).unwrap().len(),
        CAPACITY
    );

    spend(&fixture);
    let bound = run(
        &recovery_command(
            fixture.registry(),
            &bind_payload(&fixture, &metadata, &name),
        ),
        b"",
    );
    assert!(bound.status.success(), "{}", stderr(&bound));
    let second = write_claim(&fixture.registry, b"another gc owner\n");
    let rebind = run(
        &recovery_command(
            fixture.registry(),
            &bind_payload(&fixture, &metadata, &second),
        ),
        b"",
    );
    assert!(!rebind.status.success());
    assert!(stderr(&rebind).contains("previous emergency GC claim still bound"));

    let pending = run(&readiness_command(fixture.registry()), b"");
    assert_eq!(pending.status.code(), Some(75), "{}", stderr(&pending));
    assert!(stderr(&pending).contains("recovery-pending"));

    // Recovery borrows the spent lease but never reconciles GC's claim or
    // refills its generation, before or after the claim's retirement.
    let header = std::fs::read(fixture.reserve()).unwrap();
    let released = fixture.registry.join("released");
    std::fs::create_dir(&released).unwrap();
    std::fs::set_permissions(&released, std::fs::Permissions::from_mode(0o700)).unwrap();
    for retired in [false, true] {
        if retired {
            std::fs::rename(fixture.registry.join(&name), released.join(&name)).unwrap();
        }
        let recovered = run(
            &recovery_command(
                fixture.registry(),
                "test \"$RCH_RECOVERY_RESERVE_MODE\" = exclusive && printf recovered",
            ),
            b"",
        );
        assert!(recovered.status.success(), "{}", stderr(&recovered));
        assert_eq!(recovered.stdout, b"recovered");
        assert_eq!(std::fs::read(fixture.reserve()).unwrap(), header);
    }
    let refilled = run(&readiness_command(fixture.registry()), b"");
    assert!(refilled.status.success(), "{}", stderr(&refilled));
    assert_eq!(
        std::fs::metadata(fixture.reserve()).unwrap().len(),
        CAPACITY
    );
}
