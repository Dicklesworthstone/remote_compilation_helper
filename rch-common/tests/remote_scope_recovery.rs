//! Scope receipt/cleanup contract plus an opt-in real systemd lifecycle test.
//! The fast fixture doubles systemd/cgroupfs, not the production protocol.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

#[path = "support/owned_protocol.rs"]
mod owned_protocol;

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const INVOCATION: &str = "1234567890abcdef1234567890abcdef";

#[test]
fn live_systemd_slice_gate_when_selected() {
    // Keep the existing environment-driven live gate when the suite runs.
    // Native-only validation can also select the ignored case directly.
    if std::env::var_os("RCH_TEST_SYSTEMD_SLICE").is_some_and(|value| !value.is_empty()) {
        native_setsid_descendant_is_reaped_after_leader_disconnect();
    }
}

// These cancellation cases replace the corresponding legacy methods above.
// The manager and filesystem-type doubles are unchanged; files, descriptors,
// process census, native collector, timeout and production protocol are real.
struct ScopeFixture {
    _sentinel: GroupSentinel,
    directory: tempfile::TempDir,
    scope: PathBuf,
    snapshot: PathBuf,
    record: PathBuf,
    fields: Vec<String>,
    env: BTreeMap<String, String>,
}

// Keep the exited session leader as an unreaped direct child. Its PID cannot
// be recycled into a foreign process while fixture receipts still name it.
struct GroupSentinel(Child);

impl Drop for GroupSentinel {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn identity(path: &Path) -> String {
    let metadata = path.metadata().unwrap();
    format!("{}.{}", metadata.dev(), metadata.ino())
}

fn read(path: impl AsRef<Path>) -> String {
    std::fs::read_to_string(path).unwrap()
}

fn write(path: impl AsRef<Path>, bytes: impl AsRef<[u8]>) {
    std::fs::write(path, bytes).unwrap();
}

fn status(output: &Output, expected: i32) {
    assert_eq!(output.status.code(), Some(expected), "{output:?}");
}

impl ScopeFixture {
    fn new() -> Self {
        let directory = owned_protocol::retained("rch-native-scope-recovery-");
        let root = directory.path();
        for path in ["cgroups/jobs.slice", "manager", "bin"] {
            std::fs::create_dir_all(root.join(path)).unwrap();
        }
        let sentinel = GroupSentinel(
            Command::new(rch_common::testing::worker_binary())
                .args(["setsid", "--", "/bin/sh", "-c", "exit 0"])
                .spawn()
                .unwrap(),
        );
        let pgid = sentinel.0.id();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !owned_protocol::exited(&sentinel.0) {
            assert!(Instant::now() < deadline, "scope sentinel did not exit");
            std::thread::sleep(Duration::from_millis(10));
        }
        let pid = rustix::process::Pid::from_child(&sentinel.0);
        assert_eq!(rustix::process::getpgid(Some(pid)).unwrap(), pid);
        let boot = read("/proc/sys/kernel/random/boot_id").trim().to_owned();
        let unit = format!("rch-{boot}-{pgid}-1.scope");
        let cgroup = format!("/jobs.slice/{unit}");
        let scope = root.join("cgroups").join(cgroup.trim_start_matches('/'));
        std::fs::create_dir(&scope).unwrap();
        write(scope.join("cgroup.events"), "populated 1\nfrozen 0\n");
        write(scope.join("cgroup.type"), "domain\n");
        write(scope.join("cgroup.kill"), "");
        let snapshot = root.join("manager").join(unit);
        write(
            &snapshot,
            format!(
                "LoadState=loaded\nActiveState=active\nInvocationID={INVOCATION}\nControlGroup={cgroup}\n"
            ),
        );
        let fields = vec![
            "RCH_REMOTE_PROCESS_V2".into(),
            "42".into(),
            boot,
            pgid.to_string(),
            "1".into(),
            rustix::process::getuid().as_raw().to_string(),
            "user".into(),
            INVOCATION.into(),
            Path::new("/proc/self/ns/cgroup")
                .metadata()
                .unwrap()
                .ino()
                .to_string(),
            identity(&root.join("cgroups")),
            identity(&scope),
            cgroup,
        ];
        let record = root.join(format!("{pgid}-1.pgid"));
        write(&record, format!("{}\n", fields.join(":")));
        std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o600)).unwrap();
        let env = BTreeMap::from([
            ("RCH_SCOPE_TEST_ROOT".into(), root.to_str().unwrap().into()),
            (
                "PATH".into(),
                format!("{}/bin:/usr/bin:/bin", root.display()),
            ),
        ]);
        let fixture = Self {
            _sentinel: sentinel,
            directory,
            scope,
            snapshot,
            record,
            fields,
            env,
        };
        fixture.executable(
            "stat",
            r#"
case "$1" in -fc|-fLc) printf '%s\n' cgroup2fs;; *) exec /usr/bin/stat "$@";; esac
"#,
        );
        fixture.executable("systemctl", SYSTEMCTL);
        fixture
    }

    fn root(&self) -> &Path {
        self.directory.path()
    }

    fn executable(&self, name: &str, body: &str) {
        let path = self.root().join("bin").join(name);
        write(&path, format!("#!/bin/sh\n{body}"));
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn run_with(&self, shell: &str, body: &str, arguments: &[&Path], timeout: Duration) -> Output {
        let script = format!(
            "{}\nrch_scope_root() {{ printf '%s\\n' \"$RCH_SCOPE_TEST_ROOT/cgroups\"; }}\n{body}",
            rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT
        );
        let worker = rch_common::testing::worker_binary();
        let mut command = Command::new(&worker);
        command
            .args(["setsid", "--", shell, "-c", &script, "rch-native-protocol"])
            .args(arguments)
            .env("RCH_WKR_BIN", worker)
            .env("RCH_TIMING_SCALE", "1")
            .envs(&self.env);
        owned_protocol::run(command, timeout)
    }

    fn run(&self, body: &str, arguments: &[&Path]) -> Output {
        self.run_with("/bin/sh", body, arguments, Duration::from_secs(12))
    }

    fn make_scope(&self, start: &str) -> (PathBuf, PathBuf, Vec<String>, PathBuf) {
        let boot = &self.fields[2];
        let pgid = &self.fields[3];
        let unit = format!("rch-{boot}-{pgid}-{start}.scope");
        let cgroup = format!("/jobs.slice/{unit}");
        let scope = self
            .root()
            .join("cgroups")
            .join(cgroup.trim_start_matches('/'));
        std::fs::create_dir(&scope).unwrap();
        write(scope.join("cgroup.events"), "populated 1\nfrozen 0\n");
        write(scope.join("cgroup.type"), "domain\n");
        write(scope.join("cgroup.kill"), "");
        let snapshot = self.root().join("manager").join(&unit);
        write(
            &snapshot,
            format!(
                "LoadState=loaded\nActiveState=active\nInvocationID={INVOCATION}\nControlGroup={cgroup}\n"
            ),
        );
        let fields = vec![
            "RCH_REMOTE_PROCESS_V2".into(),
            "42".into(),
            boot.clone(),
            pgid.clone(),
            start.into(),
            rustix::process::getuid().as_raw().to_string(),
            "user".into(),
            INVOCATION.into(),
            Path::new("/proc/self/ns/cgroup")
                .metadata()
                .unwrap()
                .ino()
                .to_string(),
            identity(&self.root().join("cgroups")),
            identity(&scope),
            cgroup,
        ];
        let record = self.root().join(format!("{pgid}-{start}.pgid"));
        write(&record, format!("{}\n", fields.join(":")));
        std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o600)).unwrap();
        (scope, snapshot, fields, record)
    }

    fn launch_with_scope_fixture(
        &self,
        omit_kill: bool,
        timeout: Duration,
        clock_step: Option<u64>,
    ) -> Output {
        if clock_step.is_some() {
            write(self.root().join("clock"), "100\n");
        }
        let step_str = clock_step.map(|s| s.to_string()).unwrap_or_default();
        let omit_str = if omit_kill { "yes" } else { "no" };
        // Model ONLY systemd's creation/move. The binding, cleanup admission,
        // atomic receipt publication, and payload gate are production functions.
        let body = r#"
rch_apply_configured_worker_policy() {
    rch_policy_manager=user
    rch_policy_scope="rch-$rch_boot-$rch_pgid-$rch_start.scope"
    rch_policy_expected_cgroup="/jobs.slice/$rch_policy_scope"
    directory="$RCH_SCOPE_TEST_ROOT/cgroups$rch_policy_expected_cgroup"
    mkdir "$directory" || return 1
    printf 'populated 1\nfrozen 0\n' > "$directory/cgroup.events"
    printf 'domain\n' > "$directory/cgroup.type"
    if [ "$omit" = no ]; then : > "$directory/cgroup.kill"; fi
    printf 'LoadState=loaded\nActiveState=active\nInvocationID=1234567890abcdef1234567890abcdef\nControlGroup=%s\n' \
        "$rch_policy_expected_cgroup" > "$RCH_SCOPE_TEST_ROOT/manager/$rch_policy_scope"
    printf '%s\n' "${rch_observation_deadline-}" > "$RCH_SCOPE_TEST_ROOT/binding-inherited-deadline" || return 1
    rch_scope_bind_created
}
if [ -n "$4" ]; then
    rch_test_clock_step=$4
    rch_observation_clock() {
        read -r rch_observation_now < "$RCH_SCOPE_TEST_ROOT/clock"
    }
    sleep() {
        [ "$1" = 0.1 ] || return 125
        read -r rch_test_tick < "$RCH_SCOPE_TEST_ROOT/clock" || return 1
        printf '%s\n' "$((rch_test_tick + rch_test_clock_step))" > "$RCH_SCOPE_TEST_ROOT/clock"
    }
fi
omit=$3
rch_remote_record "$1" 42 || exit $?
printf 'payload\n' > "$2"
rch_read_record "$1" 42 || exit $?
[ "$rch_scope_bound" = 1 ] && [ "$rch_identified" = 1 ]
"#;
        let launched = self.root().join("launched.pgid");
        let payload = self.root().join("payload");
        self.run_with(
            "/bin/sh",
            body,
            &[
                &launched,
                &payload,
                Path::new(omit_str),
                Path::new(&step_str),
            ],
            timeout,
        )
    }

    fn launched_partials(&self) -> Vec<PathBuf> {
        std::fs::read_dir(self.root())
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("launched.pgid."))
            })
            .collect()
    }

    fn operation(&self, operation: &str) -> Output {
        self.run(
            "rch_read_record \"$1\" 42 || exit $?\nrch_scope_operation \"$2\"",
            &[&self.record, Path::new(operation)],
        )
    }

    fn cancel(&self, mode: &str) -> Output {
        self.run(
            "rch_remote_cancel \"$1\" 42 \"$2\"",
            &[&self.record, Path::new(mode)],
        )
    }

    fn receipt(&self) -> (u64, Vec<u8>) {
        (
            self.record.metadata().unwrap().ino(),
            std::fs::read(&self.record).unwrap(),
        )
    }

    fn unchanged(&self, receipt: &(u64, Vec<u8>)) {
        assert_eq!(&self.receipt(), receipt);
        assert!(
            !self.root().join("payload").exists(),
            "recovery must never replay payload"
        );
    }

    fn kill(&self) -> String {
        read(self.scope.join("cgroup.kill"))
    }
    fn reset_kill(&self) {
        write(self.scope.join("cgroup.kill"), "");
    }
    fn reset_clock(&self) {
        write(self.root().join("clock"), "100\n");
    }
    fn reset_snapshots(&self) {
        write(self.root().join("snapshot-started"), "");
        write(self.root().join("snapshot-completed"), "");
    }
}

const SYSTEMCTL: &str = r#"
[ ! -e "$RCH_SCOPE_TEST_ROOT/manager-down" ] || exit 1
for unit do :; done
file="$RCH_SCOPE_TEST_ROOT/manager/$unit"
[ -f "$file" ] || exit 1
case " $* " in
    *' --all '* )
        phase=before_pin
        if [ -e /proc/self/fd/8/cgroup.events ]; then phase=pinned; fi
        printf '%s\n' "$phase" >> "$RCH_SCOPE_TEST_ROOT/snapshot-started"
        if [ "$phase" = before_pin ] &&
            [ -s "$RCH_SCOPE_TEST_ROOT/cgroups/jobs.slice/$unit/cgroup.kill" ]; then
            if [ -n "${RCH_SCOPE_TEST_SETTLE_STEP:-}" ]; then
                read -r settle_clock < "$RCH_SCOPE_TEST_ROOT/clock" || exit 1
                printf '%s\n' "$((settle_clock + RCH_SCOPE_TEST_SETTLE_STEP))" > "$RCH_SCOPE_TEST_ROOT/clock"
            fi
            if [ -n "${RCH_SCOPE_TEST_CLOCK_AFTER_KILL:-}" ]; then
                printf '%s\n' "$RCH_SCOPE_TEST_CLOCK_AFTER_KILL" > "$RCH_SCOPE_TEST_ROOT/clock"
                printf 'populated 0\nfrozen 0\n' > "$RCH_SCOPE_TEST_ROOT/cgroups/jobs.slice/$unit/cgroup.events"
            fi
        fi
        if [ "$phase" = before_pin ] && [ -n "${RCH_SCOPE_TEST_BIND_FAILURES:-}" ]; then
            bind_attempt=0
            if [ -f "$RCH_SCOPE_TEST_ROOT/bind-attempts" ]; then
                read -r bind_attempt < "$RCH_SCOPE_TEST_ROOT/bind-attempts" || exit 1
            fi
            bind_attempt=$((bind_attempt + 1))
            printf '%s\n' "$bind_attempt" > "$RCH_SCOPE_TEST_ROOT/bind-attempts"
            if [ -e "$RCH_SCOPE_TEST_ROOT/launched.pgid" ] || [ -e "$RCH_SCOPE_TEST_ROOT/payload" ]; then
                printf 'published before binding proof\n' > "$RCH_SCOPE_TEST_ROOT/unsafe-binding"
            fi
            [ "$bind_attempt" -gt "$RCH_SCOPE_TEST_BIND_FAILURES" ] || exit 19
        fi
        [ ! -e "$RCH_SCOPE_TEST_ROOT/snapshots-down" ] || exit 19
        delay=${RCH_SCOPE_TEST_SNAPSHOT_DELAY:-0}
        if [ "$phase" = pinned ]; then
            delay=${RCH_SCOPE_TEST_PINNED_DELAY:-$delay}
        elif [ -n "${RCH_SCOPE_TEST_CLOCK_AFTER_SNAPSHOT:-}" ]; then
            printf '%s\n' "$RCH_SCOPE_TEST_CLOCK_AFTER_SNAPSHOT" > "$RCH_SCOPE_TEST_ROOT/clock"
        fi
        sleep "$delay" || exit 1
        if [ "$phase" = pinned ] && [ -e "$RCH_SCOPE_TEST_ROOT/change-generation-when-pinned" ]; then
            sed 's/^InvocationID=.*/InvocationID=ffffffffffffffffffffffffffffffff/' "$file" > "$file.changed" || exit 1
            mv "$file.changed" "$file" || exit 1
        fi
        printf '%s\n' "$phase" >> "$RCH_SCOPE_TEST_ROOT/snapshot-completed";;
esac
if [ -e "$RCH_SCOPE_TEST_ROOT/swap-when-pinned" ] && [ -e /proc/self/fd/8/cgroup.events ]; then
    old="$RCH_SCOPE_TEST_ROOT/cgroups/jobs.slice/$unit"
    mv "$old" "$old.retired" || exit 1
    mkdir "$old" || exit 1
    printf 'populated 1\nfrozen 0\n' > "$old/cgroup.events"
    printf 'domain\n' > "$old/cgroup.type"
    : > "$old/cgroup.kill"
    mv "$RCH_SCOPE_TEST_ROOT/swap-when-pinned" "$RCH_SCOPE_TEST_ROOT/swapped"
fi
case " $* " in
    *' --value '* )
        for arg do
            case "$arg" in --property=*) key=${arg#--property=};; esac
        done
        sed -n "s/^$key=//p" "$file";;
    *) cat "$file";;
esac
"#;

const TEST_CLOCK: &str = r#"
rch_observation_clock() { read -r rch_observation_now < "$RCH_SCOPE_TEST_ROOT/clock"; }
rch_remote_cancel "$1" 42 kill
"#;

#[test]
fn native_missing_scope_requires_physical_absence_and_a_terminal_manager() {
    let fixture = ScopeFixture::new();
    let receipt = fixture.receipt();
    let retained = fixture.root().join("retained-scope");
    std::fs::rename(&fixture.scope, &retained).unwrap();

    // Physical absence alone cannot override a manager that still says active.
    status(&fixture.operation("state"), 2);
    write(
        &fixture.snapshot,
        "LoadState=not-found\nActiveState=inactive\nInvocationID=\nControlGroup=\n",
    );
    status(&fixture.operation("state"), 0);
    status(&fixture.operation("kill"), 0);
    status(&fixture.operation("probe"), 2);
    fixture.unchanged(&receipt);
    assert_eq!(read(retained.join("cgroup.kill")), "");
}

#[test]
fn native_scope_lookup_errors_and_unavailable_helpers_never_prove_absence() {
    let mut fixture = ScopeFixture::new();
    let receipt = fixture.receipt();

    // ENAMETOOLONG makes both shell existence tests fail, just like ENOENT.
    // Drive the production path observer with that real kernel error.
    let invalid = format!("/jobs.slice/{}", "x".repeat(256));
    let output = fixture.run(
        "rch_scope_mount=\"$RCH_SCOPE_TEST_ROOT/cgroups\"\n\
         rch_scope_cgroup=$1\nrch_scope_path_state",
        &[Path::new(&invalid)],
    );
    status(&output, 2);
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(fixture.kill(), "");

    let retained = fixture.root().join("retained-scope");
    std::fs::rename(&fixture.scope, &retained).unwrap();
    write(
        &fixture.snapshot,
        "LoadState=not-found\nActiveState=inactive\nInvocationID=\nControlGroup=\n",
    );
    // These helpers are deliberately unavailable/incompatible. The manager's
    // terminal state cannot replace the missing native filesystem witness.
    fixture.executable("old-worker", "exit 0");
    for worker in [
        fixture.root().join("missing-worker"),
        fixture.root().join("bin/old-worker"),
    ] {
        let worker = worker.to_str().unwrap().to_owned();
        fixture.env.insert("RCH_WKR_BIN".into(), worker);
        let output = fixture.operation("state");
        status(&output, 2);
        assert!(output.stdout.is_empty(), "{output:?}");
        fixture.unchanged(&receipt);
        assert_eq!(read(retained.join("cgroup.kill")), "");
    }
}

#[test]
fn native_unavailable_post_exit_observation_retains_record_until_recovery() {
    let mut fixture = ScopeFixture::new();
    status(&fixture.operation("kill"), 0);
    write(fixture.scope.join("cgroup.events"), "populated 0\n");
    let unavailable = fixture.root().join("snapshots-down");
    write(&unavailable, "");
    let receipt = fixture.receipt();
    status(&fixture.cancel("kill"), 44);
    fixture.unchanged(&receipt);
    std::fs::rename(unavailable, fixture.root().join("snapshots-restored")).unwrap();
    fixture
        .env
        .insert("RCH_SCOPE_TEST_SNAPSHOT_DELAY".into(), "1.25".into());
    status(&fixture.cancel("kill"), 0);
    fixture.unchanged(&receipt);
    assert_eq!(fixture.kill(), "1\n");
}

#[test]
fn native_shared_budget_bounds_the_pinned_snapshot_without_granting_kill() {
    let mut fixture = ScopeFixture::new();
    let receipt = fixture.receipt();
    fixture
        .env
        .insert("RCH_SCOPE_TEST_PINNED_DELAY".into(), "1.25".into());
    for clock in ["3000", "3050"] {
        fixture.reset_clock();
        fixture.reset_snapshots();
        fixture
            .env
            .insert("RCH_SCOPE_TEST_CLOCK_AFTER_SNAPSHOT".into(), clock.into());
        status(&fixture.run(TEST_CLOCK, &[&fixture.record]), 44);
        assert_eq!(fixture.kill(), "");
        fixture.unchanged(&receipt);
        let started = read(fixture.root().join("snapshot-started"));
        let completed = read(fixture.root().join("snapshot-completed"));
        assert!(started.lines().any(|line| line == "before_pin"));
        assert!(!completed.lines().any(|line| line == "pinned"));
        assert_eq!(
            started.lines().any(|line| line == "pinned"),
            clock == "3000"
        );
    }
}

#[test]
fn native_initial_and_post_term_empty_census_must_finish_before_deadline() {
    let fixture = ScopeFixture::new();
    let receipt = fixture.receipt();
    for mode in ["kill", "term"] {
        for (clock, expected) in [("3099", 0), ("3100", 44), ("3101", 44)] {
            fixture.reset_kill();
            fixture.reset_clock();
            let output = fixture.run(
                r#"
rch_test_mode=$2
rch_test_finished=$3
rch_test_states=0
rch_observation_clock() { read -r rch_observation_now < "$RCH_SCOPE_TEST_ROOT/clock"; }
rch_group_state() {
    rch_test_states=$((rch_test_states + 1))
    if [ "$rch_test_mode" = term ] && [ "$rch_test_states" = 1 ]; then return 1; fi
    printf '%s\n' "$rch_test_finished" > "$RCH_SCOPE_TEST_ROOT/clock"
    return 0
}
rch_remote_cancel "$1" 42 "$rch_test_mode"
"#,
                &[&fixture.record, Path::new(mode), Path::new(clock)],
            );
            status(&output, expected);
            assert_eq!(read(fixture.root().join("clock")), format!("{clock}\n"));
            fixture.unchanged(&receipt);
            assert_eq!(fixture.kill(), "");
        }
    }
}

#[test]
fn native_settling_census_keeps_shared_deadline_after_retry_window() {
    let mut fixture = ScopeFixture::new();
    let receipt = fixture.receipt();
    for (clock, expected) in [("2900", 0), ("3100", 44)] {
        fixture.reset_kill();
        fixture.reset_clock();
        fixture.reset_snapshots();
        write(
            fixture.scope.join("cgroup.events"),
            "populated 1\nfrozen 0\n",
        );
        fixture
            .env
            .insert("RCH_SCOPE_TEST_CLOCK_AFTER_KILL".into(), clock.into());
        status(&fixture.run(TEST_CLOCK, &[&fixture.record]), expected);
        assert_eq!(fixture.kill(), "1\n");
        assert_eq!(read(fixture.root().join("clock")), format!("{clock}\n"));
        fixture.unchanged(&receipt);
        let completed = read(fixture.root().join("snapshot-completed"));
        assert_eq!(
            completed,
            if expected == 0 {
                "before_pin\npinned\nbefore_pin\npinned\nbefore_pin\npinned\n"
            } else {
                "before_pin\npinned\nbefore_pin\npinned\nbefore_pin\n"
            }
        );
    }
}

#[test]
fn native_settlement_retries_use_elapsed_time_and_keep_shared_budget() {
    let mut fixture = ScopeFixture::new();
    let receipt = fixture.receipt();
    fixture
        .env
        .insert("RCH_SCOPE_TEST_SETTLE_STEP".into(), "150".into());
    for (scale, clock) in [("1", "420\n"), ("2", "580\n"), ("10", "2180\n")] {
        fixture.env.insert("RCH_TIMING_SCALE".into(), scale.into());
        fixture.reset_kill();
        fixture.reset_clock();
        write(
            fixture.scope.join("cgroup.events"),
            "populated 1\nfrozen 0\n",
        );
        let output = fixture.run(
            r#"
rch_observation_clock() {
    read -r rch_observation_now < "$RCH_SCOPE_TEST_ROOT/clock" || return 1
    rch_timing_scaled=5
}
sleep() {
    [ "$1" = 0.1 ] || return 125
    read -r rch_test_tick < "$RCH_SCOPE_TEST_ROOT/clock" || return 1
    printf '%s\n' "$((rch_test_tick + 10))" > "$RCH_SCOPE_TEST_ROOT/clock"
}
rch_remote_cancel "$1" 42 kill
"#,
            &[&fixture.record],
        );
        status(&output, 45);
        assert_eq!(read(fixture.root().join("clock")), clock);
        assert_eq!(fixture.kill(), "1\n");
        fixture.unchanged(&receipt);
    }
}

#[test]
fn native_frozen_settlement_clock_cannot_wait_indefinitely_or_confirm_cleanup() {
    let mut fixture = ScopeFixture::new();
    let receipt = fixture.receipt();
    for scale in ["1", "10"] {
        fixture.env.insert("RCH_TIMING_SCALE".into(), scale.into());
        fixture.reset_kill();
        let started = std::time::Instant::now();
        status(&fixture.run("rch_observation_clock() { rch_observation_now=100; }\nrch_remote_cancel \"$1\" 42 kill", &[&fixture.record]), 44);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(fixture.kill(), "1\n");
        fixture.unchanged(&receipt);
    }
}

#[test]
fn native_invalid_snapshot_clock_cannot_confirm_an_empty_scope() {
    let mut fixture = ScopeFixture::new();
    write(fixture.scope.join("cgroup.events"), "populated 0\n");
    let receipt = fixture.receipt();
    for clock in ["99", "3100"] {
        fixture.reset_clock();
        fixture.reset_snapshots();
        fixture
            .env
            .insert("RCH_SCOPE_TEST_CLOCK_AFTER_SNAPSHOT".into(), clock.into());
        status(&fixture.run(TEST_CLOCK, &[&fixture.record]), 44);
        fixture.unchanged(&receipt);
        assert_eq!(fixture.kill(), "");
        assert_eq!(
            read(fixture.root().join("snapshot-started")),
            "before_pin\n"
        );
        assert_eq!(
            read(fixture.root().join("snapshot-completed")),
            "before_pin\n"
        );
    }
    fixture.env.remove("RCH_SCOPE_TEST_CLOCK_AFTER_SNAPSHOT");
    status(&fixture.cancel("kill"), 0);
    fixture.unchanged(&receipt);
}

#[test]
fn native_kill_targets_the_bound_subtree_not_a_pid_or_unit_name() {
    let fixture = ScopeFixture::new();
    status(&fixture.operation("kill"), 0);
    assert_eq!(fixture.kill(), "1\n");
    // Accepting the kill request alone cannot authorize cleanup success.
    status(&fixture.cancel("kill"), 45);
}

#[test]
fn native_missing_manager_cannot_downgrade_to_posix_cleanup() {
    let fixture = ScopeFixture::new();
    write(fixture.root().join("manager-down"), "");
    status(&fixture.cancel("kill"), 44);
    assert_eq!(fixture.kill(), "");
}

#[test]
fn native_failed_census_still_stops_authenticated_scope_then_rechecks_both_views() {
    let mut fixture = ScopeFixture::new();
    fixture.env.insert(
        "RCH_SCOPE_TEST_KILL".into(),
        fixture.scope.join("cgroup.kill").to_str().unwrap().into(),
    );
    fixture.env.insert(
        "RCH_SCOPE_TEST_EVENTS".into(),
        fixture.scope.join("cgroup.events").to_str().unwrap().into(),
    );
    fixture.executable(
        "ps",
        r#"
if [ ! -s "$RCH_SCOPE_TEST_KILL" ]; then
    case "$RCH_SCOPE_TEST_CENSUS_FAULT" in
        failed) exit 1;;
        malformed) printf 'incomplete census\n'; exit 0;;
    esac
fi
printf 'populated 0\nfrozen 0\n' > "$RCH_SCOPE_TEST_EVENTS"
exec /usr/bin/ps "$@"
"#,
    );
    let receipt = fixture.receipt();
    for fault in ["failed", "malformed"] {
        fixture
            .env
            .insert("RCH_SCOPE_TEST_CENSUS_FAULT".into(), fault.into());
        for mode in ["kill", "term"] {
            fixture.reset_kill();
            write(
                fixture.scope.join("cgroup.events"),
                "populated 1\nfrozen 0\n",
            );
            status(&fixture.cancel(mode), 0);
            assert_eq!(fixture.kill(), "1\n");
            fixture.unchanged(&receipt);
        }
    }
}

#[test]
fn native_persistent_failed_census_stops_scope_without_claiming_completion() {
    let fixture = ScopeFixture::new();
    fixture.executable("ps", "exit 1\n");
    for populated in [0, 1] {
        write(
            fixture.scope.join("cgroup.events"),
            format!("populated {populated}\n"),
        );
        for mode in ["kill", "term"] {
            fixture.reset_kill();
            status(&fixture.cancel(mode), 44);
            assert_eq!(
                fixture.kill(),
                "1\n",
                "unknown census must not suppress scoped stop"
            );
        }
    }
}

#[test]
fn native_failed_census_does_not_borrow_foreign_or_unavailable_scope_authority() {
    let fixture = ScopeFixture::new();
    fixture.executable("ps", "exit 1\n");
    let snapshot = read(&fixture.snapshot);
    write(
        &fixture.snapshot,
        snapshot.replace(INVOCATION, &"f".repeat(32)),
    );
    status(&fixture.cancel("kill"), 43);
    assert_eq!(fixture.kill(), "");
    write(&fixture.snapshot, snapshot);
    let original = read(&fixture.record);
    for (index, value, expected) in [
        (2, "00000000-0000-0000-0000-000000000000", 42),
        (8, "1", 43),
        (9, "1.1", 43),
        (10, "1.1", 43),
    ] {
        let mut fields = fixture.fields.clone();
        fields[index] = value.into();
        write(&fixture.record, format!("{}\n", fields.join(":")));
        status(&fixture.cancel("kill"), expected);
        assert_eq!(fixture.kill(), "");
    }
    write(&fixture.record, original);
    write(fixture.root().join("manager-down"), "");
    status(&fixture.cancel("kill"), 44);
    assert_eq!(fixture.kill(), "");
}

#[test]
fn native_failed_census_never_authorizes_legacy_group_signals() {
    let fixture = ScopeFixture::new();
    fixture.executable("ps", "exit 1\n");
    let legacy = fixture.root().join("legacy.pgid");
    write(
        &legacy,
        format!(
            "RCH_REMOTE_PROCESS_V1:42:{}:{}:1\n",
            fixture.fields[2], fixture.fields[3]
        ),
    );
    for mode in ["kill", "term"] {
        let output = fixture.run(
            r#"
kill() { printf '%s\n' "$*" >> "$RCH_SCOPE_TEST_ROOT/unexpected-signal"; return 0; }
rch_remote_cancel "$1" 42 "$2"
"#,
            &[&legacy, Path::new(mode)],
        );
        status(&output, 44);
        assert!(!fixture.root().join("unexpected-signal").exists());
        assert_eq!(fixture.kill(), "");
    }
}

#[test]
fn native_census_failure_after_graceful_term_cannot_prevent_scoped_escalation() {
    let mut fixture = ScopeFixture::new();
    fixture.env.insert(
        "RCH_SCOPE_TEST_KILL".into(),
        fixture.scope.join("cgroup.kill").to_str().unwrap().into(),
    );
    fixture.env.insert(
        "RCH_SCOPE_TEST_EVENTS".into(),
        fixture.scope.join("cgroup.events").to_str().unwrap().into(),
    );
    fixture.executable(
        "ps",
        r#"
count_file="$RCH_SCOPE_TEST_ROOT/census-count"
count=0
if [ -f "$count_file" ]; then read -r count < "$count_file"; fi
count=$((count + 1))
printf '%s\n' "$count" > "$count_file"
[ "$count" != 2 ] || exit 1
if [ -s "$RCH_SCOPE_TEST_KILL" ]; then
    printf 'populated 0\nfrozen 0\n' > "$RCH_SCOPE_TEST_EVENTS"
fi
exec /usr/bin/ps "$@"
"#,
    );
    status(&fixture.cancel("term"), 0);
    assert_eq!(fixture.kill(), "1\n");
    assert!(
        read(fixture.root().join("census-count"))
            .trim()
            .parse::<u32>()
            .unwrap()
            >= 3
    );
}

#[test]
fn native_new_channel_observes_terminal_evidence_without_policy_file() {
    let fixture = ScopeFixture::new();
    status(&fixture.operation("kill"), 0);
    write(fixture.scope.join("cgroup.events"), "populated 0\n");
    let output = fixture.run(
        r#"
rch_policy_select_file() { echo should-not-load-policy >&2; return 125; }
rch_remote_cancel "$1" 42 kill
"#,
        &[&fixture.record],
    );
    status(&output, 0);
    assert!(!String::from_utf8_lossy(&output.stderr).contains("should-not-load-policy"));
}

#[test]
fn receipt_roundtrip_and_empty_original_group_does_not_mean_empty_scope() {
    let fixture = ScopeFixture::new();
    for shell in ["/bin/sh", "/bin/bash"] {
        let output = fixture.run_with(
            shell,
            "rch_read_record \"$1\" 42 || exit $?\nrch_group_state",
            &[&fixture.record],
            Duration::from_secs(12),
        );
        status(&output, 1);
    }
    write(
        fixture.scope.join("cgroup.events"),
        "populated 0\nfrozen 0\n",
    );
    let output = fixture.run(
        "rch_read_record \"$1\" 42 || exit $?\nrch_group_state",
        &[&fixture.record],
    );
    status(&output, 0);
}

#[test]
fn probe_opens_but_does_not_fire_kill() {
    let fixture = ScopeFixture::new();
    status(&fixture.operation("probe"), 0);
    assert_eq!(fixture.kill(), "");
}

#[test]
fn publisher_binds_scope_in_one_atomic_required_record() {
    let fixture = ScopeFixture::new();
    let output = fixture.launch_with_scope_fixture(false, Duration::from_secs(12), None);
    status(&output, 0);
    let record = fixture.root().join("launched.pgid");
    assert!(read(&record).starts_with("RCH_REMOTE_PROCESS_V2:42:"));
    assert_eq!(record.metadata().unwrap().mode() & 0o777, 0o600);
    assert_eq!(read(fixture.root().join("payload")), "payload\n");
    assert!(
        fixture.launched_partials().is_empty(),
        "no partial publication"
    );
}

#[test]
fn scope_without_cleanup_capability_starts_no_payload() {
    let mut fixture = ScopeFixture::new();
    fixture.env.insert("RCH_TIMING_SCALE".into(), "1".into());
    let output = fixture.launch_with_scope_fixture(true, Duration::from_secs(12), Some(750));
    status(&output, 125);
    assert!(!fixture.root().join("launched.pgid").exists());
    assert!(!fixture.root().join("payload").exists());
    assert_eq!(read(fixture.root().join("clock")), "3100\n");
}

#[test]
fn slow_scope_snapshots_admit_only_after_both_generation_checks() {
    let mut fixture = ScopeFixture::new();
    fixture
        .env
        .insert("RCH_SCOPE_TEST_SNAPSHOT_DELAY".into(), "1.25".into());
    let output = fixture.launch_with_scope_fixture(false, Duration::from_secs(12), None);
    status(&output, 0);
    let record = fixture.root().join("launched.pgid");
    assert!(read(&record).starts_with("RCH_REMOTE_PROCESS_V2:42:"));
    assert_eq!(record.metadata().unwrap().mode() & 0o777, 0o600);
    assert_eq!(read(fixture.root().join("payload")), "payload\n");
    assert!(fixture.launched_partials().is_empty());
    assert_eq!(
        read(fixture.root().join("snapshot-completed"))
            .lines()
            .collect::<Vec<_>>(),
        vec!["before_pin", "pinned"]
    );
}

#[test]
fn unavailable_scope_snapshots_never_publish_or_start_payload() {
    let mut fixture = ScopeFixture::new();
    fixture.env.insert("RCH_TIMING_SCALE".into(), "1".into());
    let unavailable = fixture.root().join("snapshots-down");
    write(&unavailable, "");
    for fault in ["failure", "timeout"] {
        write(fixture.root().join("snapshot-started"), "");
        if fault == "timeout" {
            std::fs::rename(&unavailable, fixture.root().join("snapshots-down-resolved")).unwrap();
            fixture
                .env
                .insert("RCH_SCOPE_TEST_SNAPSHOT_DELAY".into(), "20".into());
        }
        let output = fixture.launch_with_scope_fixture(false, Duration::from_secs(35), Some(750));
        status(&output, 125);
        assert!(!fixture.root().join("launched.pgid").exists());
        assert!(!fixture.root().join("payload").exists());
        assert!(fixture.launched_partials().is_empty());
        let started: Vec<String> = read(fixture.root().join("snapshot-started"))
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        assert!(!started.is_empty(), "fault={fault}");
        assert_eq!(read(fixture.root().join("clock")), "3100\n");
        assert!(started.iter().all(|s| s == "before_pin"), "{started:?}");
        assert!(!fixture.root().join("snapshot-completed").exists());
    }
}

#[test]
fn binding_ready_after_four_unknown_observations_publishes_once() {
    let mut fixture = ScopeFixture::new();
    fixture.env.insert("RCH_TIMING_SCALE".into(), "1".into());
    fixture
        .env
        .insert("RCH_SCOPE_TEST_BIND_FAILURES".into(), "4".into());
    let output = fixture.launch_with_scope_fixture(false, Duration::from_secs(12), None);
    status(&output, 0);
    assert!(!fixture.root().join("unsafe-binding").exists());
    let record = fixture.root().join("launched.pgid");
    assert!(read(&record).starts_with("RCH_REMOTE_PROCESS_V2:42:"));
    assert_eq!(record.metadata().unwrap().mode() & 0o777, 0o600);
    assert_eq!(read(fixture.root().join("payload")), "payload\n");
    assert!(fixture.launched_partials().is_empty());
    assert_eq!(
        read(fixture.root().join("snapshot-completed"))
            .lines()
            .collect::<Vec<_>>(),
        vec!["before_pin", "pinned"]
    );
}

#[test]
fn binding_failure_expires_at_scaled_or_inherited_deadline() {
    let mut fixture = ScopeFixture::new();
    write(fixture.root().join("snapshots-down"), "");
    for (scale, step, expected_clock, inherited) in [
        ("1", 750_u64, 3100_u64, None),
        ("2", 1500, 6100, None),
        ("10", 7500, 30100, None),
        ("10", 750, 1600, Some("1600")),
    ] {
        fixture.env.insert("RCH_TIMING_SCALE".into(), scale.into());
        fixture.env.remove("rch_observation_deadline");
        if let Some(deadline) = inherited {
            fixture
                .env
                .insert("rch_observation_deadline".into(), deadline.into());
        }
        write(fixture.root().join("snapshot-started"), "");
        let output = fixture.launch_with_scope_fixture(false, Duration::from_secs(12), Some(step));
        status(&output, 125);
        assert_eq!(
            read(fixture.root().join("binding-inherited-deadline")),
            format!("{}\n", inherited.unwrap_or(""))
        );
        assert_eq!(
            read(fixture.root().join("clock")),
            format!("{expected_clock}\n")
        );
        assert!(!fixture.root().join("launched.pgid").exists());
        assert!(!fixture.root().join("payload").exists());
        assert!(fixture.launched_partials().is_empty());
        let started: Vec<String> = read(fixture.root().join("snapshot-started"))
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        assert!(!started.is_empty());
        assert!(started.iter().all(|s| s == "before_pin"), "{started:?}");
        assert!(!fixture.root().join("snapshot-completed").exists());
    }
}

#[test]
fn frozen_binding_clock_refuses_without_publication() {
    let mut fixture = ScopeFixture::new();
    fixture.env.insert("RCH_TIMING_SCALE".into(), "10".into());
    write(fixture.root().join("snapshots-down"), "");
    let output = fixture.launch_with_scope_fixture(false, Duration::from_secs(12), Some(0));
    status(&output, 125);
    assert_eq!(read(fixture.root().join("clock")), "100\n");
    assert_eq!(
        read(fixture.root().join("snapshot-started"))
            .lines()
            .collect::<Vec<_>>(),
        vec!["before_pin"]
    );
    assert!(!fixture.root().join("launched.pgid").exists());
    assert!(!fixture.root().join("payload").exists());
    assert!(fixture.launched_partials().is_empty());
}

#[test]
fn slow_scope_state_and_kill_preserve_pinned_generation_authority() {
    let mut fixture = ScopeFixture::new();
    fixture
        .env
        .insert("RCH_SCOPE_TEST_SNAPSHOT_DELAY".into(), "1.25".into());
    let receipt = fixture.receipt();
    status(&fixture.operation("state"), 1);
    status(&fixture.operation("kill"), 0);
    assert_eq!(fixture.kill(), "1\n");
    fixture.unchanged(&receipt);
    assert_eq!(
        read(fixture.root().join("snapshot-completed"))
            .lines()
            .collect::<Vec<_>>(),
        vec!["before_pin", "pinned", "before_pin", "pinned"]
    );
}

#[test]
fn generation_change_during_slow_pinned_snapshot_never_authorizes_kill() {
    let mut fixture = ScopeFixture::new();
    fixture
        .env
        .insert("RCH_SCOPE_TEST_SNAPSHOT_DELAY".into(), "1.25".into());
    write(fixture.root().join("change-generation-when-pinned"), "");
    let receipt = fixture.receipt();
    status(&fixture.operation("kill"), 3);
    assert_eq!(fixture.kill(), "");
    fixture.unchanged(&receipt);
    assert!(read(&fixture.snapshot).contains(&format!("InvocationID={}", "f".repeat(32))));
    assert_eq!(
        read(fixture.root().join("snapshot-completed"))
            .lines()
            .collect::<Vec<_>>(),
        vec!["before_pin", "pinned"]
    );
}

#[test]
fn descriptor_pin_survives_path_replacement() {
    let fixture = ScopeFixture::new();
    write(fixture.root().join("swap-when-pinned"), "");
    status(&fixture.operation("kill"), 0);
    let original = PathBuf::from(format!("{}.retired", fixture.scope.display()));
    assert_eq!(read(original.join("cgroup.kill")), "1\n");
    assert_eq!(fixture.kill(), "");
    // A later channel must not adopt the replacement at the old name.
    status(&fixture.operation("kill"), 3);
}

#[test]
fn reused_systemd_generation_is_never_signalled() {
    let fixture = ScopeFixture::new();
    let text = read(&fixture.snapshot).replace(INVOCATION, &"f".repeat(32));
    write(&fixture.snapshot, text);
    status(&fixture.operation("kill"), 3);
    assert_eq!(fixture.kill(), "");
}

#[test]
fn changed_boot_uid_namespace_mount_and_inode_refuse() {
    let fixture = ScopeFixture::new();
    let next_uid = (rustix::process::getuid().as_raw() + 1).to_string();
    for (index, value) in [
        (2, "00000000-0000-0000-0000-000000000000"),
        (5, next_uid.as_str()),
        (8, "1"),
        (9, "1.1"),
        (10, "1.1"),
    ] {
        let mut fields = fixture.fields.clone();
        fields[index] = value.into();
        write(&fixture.record, format!("{}\n", fields.join(":")));
        assert_ne!(
            fixture.operation("kill").status.code(),
            Some(0),
            "field={index}"
        );
        assert_eq!(fixture.kill(), "");
    }
    write(&fixture.record, format!("{}\n", fixture.fields.join(":")));
}

#[test]
fn invalid_or_incomplete_binding_is_not_a_legacy_record() {
    let fixture = ScopeFixture::new();
    let zeros = "0".repeat(32);
    let bad_hex = "g".repeat(32);
    for (index, value) in [
        (6, "auto"),
        (7, zeros.as_str()),
        (7, bad_hex.as_str()),
        (8, "01"),
        (9, "1.2.3"),
        (11, "/"),
        (11, "/jobs.slice/../other"),
        (11, "/jobs.slice/not-the-recorded-unit.scope"),
        (11, "/jobs.slice/$(touch nope)"),
    ] {
        let mut fields = fixture.fields.clone();
        fields[index] = value.into();
        write(&fixture.record, format!("{}\n", fields.join(":")));
        status(&fixture.operation("kill"), 42);
    }
    let joined = fixture.fields.join(":");
    let truncated = fixture.fields[..fixture.fields.len() - 1].join(":");
    for raw in [
        format!("{truncated}\n"),
        joined.clone(),
        format!("{joined}\n\n"),
        format!("{joined}\0\n"),
    ] {
        write(&fixture.record, raw.as_bytes());
        status(&fixture.operation("kill"), 42);
    }
}

#[test]
fn wrong_build_and_unsafe_record_are_refused() {
    let fixture = ScopeFixture::new();
    status(
        &fixture.run("rch_read_record \"$1\" 43", &[&fixture.record]),
        43,
    );
    std::fs::set_permissions(&fixture.record, std::fs::Permissions::from_mode(0o666)).unwrap();
    status(&fixture.operation("kill"), 42);
    std::fs::set_permissions(&fixture.record, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::hard_link(&fixture.record, fixture.root().join("alias.pgid")).unwrap();
    status(&fixture.operation("kill"), 42);
}

#[test]
fn failed_or_legacy_read_clears_scope_authority() {
    let fixture = ScopeFixture::new();
    let legacy = fixture.root().join("legacy.pgid");
    write(
        &legacy,
        format!(
            "RCH_REMOTE_PROCESS_V1:42:{}:{}:1\n",
            fixture.fields[2], fixture.fields[3]
        ),
    );
    let absent = fixture.root().join("absent.pgid");
    let output = fixture.run(
        r#"
rch_read_record "$1" 42 || exit 80
rch_read_record "$2" 42 || exit 81
[ "$rch_scope_bound" = 0 ] || exit 82
rch_read_record "$1" 42 || exit 83
rch_read_record "$3" 42
[ "$?" = 42 ] && [ "$rch_identified" = 0 ] && [ "$rch_scope_bound" = 0 ] || exit 84
rch_signal_group KILL
[ "$?" = 43 ]
"#,
        &[&fixture.record, &legacy, &absent],
    );
    status(&output, 0);
}

#[test]
fn no_kill_primitive_or_wrong_cgroup_type_refuses_admission() {
    let fixture = ScopeFixture::new();
    let kill = fixture.scope.join("cgroup.kill");
    let retained = fixture.scope.join("retained.kill");
    std::fs::rename(&kill, &retained).unwrap();
    status(&fixture.operation("probe"), 2);
    std::fs::rename(&retained, &kill).unwrap();
    write(fixture.scope.join("cgroup.type"), "threaded\n");
    status(&fixture.operation("probe"), 2);
    status(&fixture.operation("kill"), 2);
    assert_eq!(fixture.kill(), "");
}

#[test]
fn incomplete_populated_evidence_is_unknown() {
    let fixture = ScopeFixture::new();
    let events = fixture.scope.join("cgroup.events");
    for text in [
        "",
        "frozen 0\n",
        "populated 2\n",
        "populated 0 junk\n",
        "populated 0\npopulated 0\n",
    ] {
        write(&events, text);
        status(&fixture.operation("state"), 2);
    }
}

#[test]
fn incomplete_or_contradictory_manager_snapshot_is_unknown() {
    let fixture = ScopeFixture::new();
    let original = read(&fixture.snapshot);
    for text in [
        String::new(),
        original.replace("LoadState=loaded\n", ""),
        format!("{original}ActiveState=active\n"),
        original.replace("active", "activating"),
        original.replace("LoadState=loaded", "LoadState=not-found"),
    ] {
        write(&fixture.snapshot, text);
        assert_ne!(fixture.operation("state").status.code(), Some(0));
    }
    write(&fixture.snapshot, original);
}

#[test]
fn gc_requires_terminal_manager_and_physical_absence() {
    let fixture = ScopeFixture::new();
    write(fixture.scope.join("cgroup.events"), "populated 0\n");
    let retained = PathBuf::from(format!("{}.retained", fixture.scope.display()));
    std::fs::rename(&fixture.scope, &retained).unwrap();
    status(&fixture.operation("state"), 2);
    write(
        &fixture.snapshot,
        "LoadState=not-found\nActiveState=inactive\nInvocationID=\nControlGroup=\n",
    );
    status(&fixture.operation("state"), 0);
    status(&fixture.operation("kill"), 0);
    status(&fixture.operation("probe"), 2);
}

#[test]
fn symlinked_scope_does_not_authorize_kill_or_absence() {
    let fixture = ScopeFixture::new();
    let original = PathBuf::from(format!("{}.retained", fixture.scope.display()));
    std::fs::rename(&fixture.scope, &original).unwrap();
    symlink(&original, &fixture.scope).unwrap();
    status(&fixture.operation("kill"), 2);
    assert_eq!(read(original.join("cgroup.kill")), "");
}

#[test]
fn concurrent_scopes_keep_distinct_cleanup_authority() {
    let fixture = ScopeFixture::new();
    let (other_scope, _other_snap, other_fields, other_record) = fixture.make_scope("2");
    let script = format!(
        "{}\nrch_scope_root() {{ printf '%s\\n' \"$RCH_SCOPE_TEST_ROOT/cgroups\"; }}\n\
         rch_read_record \"$1\" 42 || exit $?\nrch_scope_operation kill",
        rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT
    );
    let worker = rch_common::testing::worker_binary();
    let mut children = Vec::new();
    for rec in [&fixture.record, &other_record] {
        let child = Command::new(&worker)
            .args([
                "setsid",
                "--",
                "/bin/sh",
                "-c",
                &script,
                "scope-test",
                rec.to_str().unwrap(),
            ])
            .env("RCH_WKR_BIN", &worker)
            .env("RCH_TIMING_SCALE", "1")
            .envs(&fixture.env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        children.push(child);
    }
    for child in children {
        let output = child.wait_with_output().unwrap();
        status(&output, 0);
    }
    assert_eq!(fixture.kill(), "1\n");
    assert_eq!(read(other_scope.join("cgroup.kill")), "1\n");
    let original = read(&fixture.record);
    let swapped = original.replace(fixture.fields.last().unwrap(), other_fields.last().unwrap());
    write(&fixture.record, swapped);
    status(&fixture.operation("kill"), 42);
}

#[test]
#[ignore = "requires RCH_TEST_SYSTEMD_SLICE naming an active disposable systemd user slice"]
fn native_setsid_descendant_is_reaped_after_leader_disconnect() {
    use rustix::process::{Pid, PidfdFlags, Signal};
    use std::os::fd::OwnedFd;
    use std::process::{Child, Stdio};
    use std::thread;
    use std::time::Instant;

    struct LiveScope {
        leader: Child,
        descendant: Option<OwnedFd>,
    }
    impl Drop for LiveScope {
        fn drop(&mut self) {
            if self.leader.try_wait().ok().flatten().is_none() {
                let _ = self.leader.kill();
            }
            if let Some(descriptor) = &self.descendant {
                let _ = rustix::process::pidfd_send_signal(descriptor, Signal::KILL);
            }
            let _ = self.leader.wait();
        }
    }

    let slice = std::env::var("RCH_TEST_SYSTEMD_SLICE")
        .expect("explicitly select an active disposable systemd user slice");
    let directory = owned_protocol::retained("rch-native-live-scope-");
    let policy = directory.path().join("policy");
    let record = directory.path().join("42.pgid");
    let ready = directory.path().join("child");
    write(&policy, format!("version=1\nsystemd_slice={slice}\n"));
    std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
    let script = format!(
        "{}\n{}",
        rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT,
        r#"
rch_policy_select_file() { rch_policy_file=$RCH_LIVE_POLICY; rch_policy_owner=$(id -u); }
rch_remote_record "$1" 42 || exit $?
"$RCH_WKR_BIN" setsid -- /bin/sh -c 'trap "" TERM; printf "%s\n" "$$" > "$1"; exec /bin/sleep 60' rch-detached-scope "$2" >/dev/null 2>&1 &
wait
"#
    );
    let child = owned_protocol::shell(&script, &[&record, &ready])
        .env("RCH_LIVE_POLICY", &policy)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut live = LiveScope {
        leader: child,
        descendant: None,
    };
    let deadline = Instant::now() + Duration::from_secs(12);
    let descendant = loop {
        if let Ok(text) = std::fs::read_to_string(&ready)
            && let Ok(pid) = text.trim().parse::<i32>()
        {
            break Pid::from_raw(pid).unwrap();
        }
        assert!(
            live.leader.try_wait().unwrap().is_none(),
            "live scope admission failed"
        );
        assert!(Instant::now() < deadline, "live scope did not become ready");
        thread::sleep(Duration::from_millis(20));
    };
    live.descendant = Some(rustix::process::pidfd_open(descendant, PidfdFlags::empty()).unwrap());
    assert_ne!(
        rustix::process::getpgid(Some(descendant)).unwrap(),
        Pid::from_child(&live.leader)
    );
    let receipt = read(&record);
    assert!(receipt.starts_with("RCH_REMOTE_PROCESS_V2:42:"));
    let cgroup = receipt.trim().split(':').next_back().unwrap();
    assert!(
        read(format!("/proc/{}/cgroup", descendant.as_raw_nonzero()))
            .lines()
            .any(|line| line == format!("0::{cgroup}"))
    );
    live.leader.kill().unwrap();
    live.leader.wait().unwrap();
    std::fs::rename(&policy, directory.path().join("policy.retained")).unwrap();
    let recover = format!(
        "{}\nrch_remote_cancel \"$1\" 42 kill",
        rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT
    );
    status(
        &owned_protocol::run(
            owned_protocol::shell(&recover, &[&record]),
            Duration::from_secs(40),
        ),
        0,
    );
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        if rch_common::process_identity::observe_process(descendant.as_raw_nonzero().get() as u32)
            == rch_common::process_identity::ProcessObservation::Absent
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "detached descendant is still alive"
        );
        thread::sleep(Duration::from_millis(10));
    }
}
