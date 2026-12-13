//! Native Linux thread-liveness and TERM-to-KILL ownership regressions.
//! Compiles a small C pthread program, then sources the exact embedded
//! production protocol under both `sh` and `bash`. Requires `cc` with pthread
//! support and procps thread enumeration; never silently skips.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, kill_process_group};

const C_SOURCE: &str = r#"
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static void *survivor(void *arg) {
    const char *root = arg;
    char name[4096];
    if (snprintf(name, sizeof name, "%s/ready", root) >= (int)sizeof name) _exit(91);
    FILE *ready = fopen(name, "w");
    if (!ready) _exit(92);
    fprintf(ready, "%ld %ld\n", (long)getpid(), (long)syscall(SYS_gettid));
    if (fclose(ready)) _exit(93);
    if (snprintf(name, sizeof name, "%s/writes", root) >= (int)sizeof name) _exit(94);
    FILE *writes = fopen(name, "a");
    if (!writes) _exit(95);
    for (int i = 0; i < 2000; ++i) {
        fputc('x', writes);
        fflush(writes);
        struct timespec delay = {0, 10000000};
        nanosleep(&delay, NULL);
    }
    fclose(writes);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 2) return 90;
    if (signal(SIGTERM, SIG_IGN) == SIG_ERR) return 96;
    pthread_t thread;
    if (pthread_create(&thread, NULL, survivor, argv[1])) return 97;
    pthread_exit(NULL);
}
"#;

const LAUNCH: &str = r#"
. "$1"
# This test covers process ownership, not host-specific execution policy.
rch_apply_configured_worker_policy() { return 0; }
rch_remote_record "$2/record" regression || exit 77
"$3" "$2" &
wait "$!"
"#;

const CANCEL: &str = r#"
. "$1"
rch_remote_cancel "$2/record" regression "$3"
code=$?
printf '%s\n' "$code"
"#;

const STATE: &str = r#"
. "$1"
rch_read_record "$2/record" regression || exit 77
rch_group_state
code=$?
printf '%s\n' "$code"
"#;

// The census runs `ps` in a separate bounded shell (14aea498), so a shell
// function cannot stand in for it: SNAPSHOT_PS is a real executable on PATH.
const SNAPSHOT: &str = r#"
. "$1"
rch_pgid=6000000
RCH_TEST_SNAPSHOT=$2
RCH_TEST_LEADERS=${5-$2}
RCH_TEST_OBSERVER_LINE=$3
RCH_TEST_OBSERVER=$$
PATH="$4:$PATH"
export RCH_TEST_SNAPSHOT RCH_TEST_LEADERS RCH_TEST_OBSERVER_LINE RCH_TEST_OBSERVER PATH
rch_group_state
"#;

const SNAPSHOT_PS: &str = r#"#!/bin/sh
case "$*" in
    '-e -o pid= -o lwp= -o pgid= -o s= -o nlwp=')
        if [ "$RCH_TEST_OBSERVER_LINE" = yes ]; then
            printf '%s %s %s S 1\n' "$RCH_TEST_OBSERVER" "$RCH_TEST_OBSERVER" "$RCH_TEST_OBSERVER"
        fi
        # The first exchange sees leaders; the second remains the exact LWP
        # fixture, including malformed, duplicate and missing thread records.
        if [ -n "$RCH_TEST_LEADERS" ]; then
            printf '%s\n' "$RCH_TEST_LEADERS" | awk '!seen[$1]++ { $2=$1; print }'
        fi
        exit 0;;
    '-L -q '* ) ;;
    *) exit 99;;
esac
if [ "$RCH_TEST_OBSERVER_LINE" = yes ]; then
    printf '%s %s %s S 1\n' "$RCH_TEST_OBSERVER" "$RCH_TEST_OBSERVER" "$RCH_TEST_OBSERVER"
fi
if [ -n "$RCH_TEST_SNAPSHOT" ]; then printf '%s\n' "$RCH_TEST_SNAPSHOT"; fi
"#;

fn assert_sigchld_not_ignored() {
    let status = fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    let sigign_hex = status
        .lines()
        .find_map(|line| line.strip_prefix("SigIgn:"))
        .expect("SigIgn line in /proc/self/status")
        .trim();
    let mask = u64::from_str_radix(sigign_hex, 16).expect("hex SigIgn mask");
    let sigchld_bit = 1u64 << (17 - 1);
    assert_eq!(
        mask & sigchld_bit,
        0,
        "test needs unreaped child fencing (SIGCHLD is ignored)"
    );
}

fn process_state(pid: u32) -> Option<u8> {
    let bytes = fs::read(format!("/proc/{pid}/stat")).ok()?;
    let pos = bytes.windows(2).rposition(|w| w == b") ")?;
    let rest = &bytes[pos + 2..];
    rest.first().copied()
}

fn running(pid: u32) -> bool {
    !matches!(process_state(pid), None | Some(b'Z' | b'X' | b'x'))
}

fn until(mut predicate: impl FnMut() -> bool, detail: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !predicate() {
        assert!(Instant::now() < deadline, "{detail}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn run_bounded(mut cmd: Command, timeout: Duration, label: &str) -> Output {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .unwrap_or_else(|err| panic!("spawn {label}: {err}"));
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let out_handle = std::thread::spawn(move || {
        use std::io::Read as _;
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let err_handle = std::thread::spawn(move || {
        use std::io::Read as _;
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child
            .try_wait()
            .unwrap_or_else(|err| panic!("wait {label}: {err}"))
        {
            Some(status) => break status,
            None if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            None => {
                let _ = child.kill();
                let _ = child.wait();
                let out = out_handle.join().unwrap_or_default();
                let err = err_handle.join().unwrap_or_default();
                panic!(
                    "{label} timed out after {timeout:?}\nstdout={}\nstderr={}",
                    String::from_utf8_lossy(&out),
                    String::from_utf8_lossy(&err)
                );
            }
        }
    };
    Output {
        status,
        stdout: out_handle.join().expect("stdout reader"),
        stderr: err_handle.join().expect("stderr reader"),
    }
}

fn invoke_code(shell: &str, body: &str, protocol: &Path, root: &Path, extra: &[&str]) -> i32 {
    let mut cmd = Command::new(shell);
    cmd.args(["-c", body, "rch-thread-test"])
        .arg(protocol)
        .arg(root)
        .args(extra)
        .env("RCH_WKR_BIN", rch_common::testing::worker_binary());
    let output = run_bounded(
        cmd,
        Duration::from_secs(20),
        &format!("invoke_code ({shell})"),
    );
    assert!(
        output.status.success(),
        "shell={shell} status={:?}\nstdout={}\nstderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .unwrap_or_else(|err| {
            panic!(
                "parse numeric stdout ({err}): {:?}",
                String::from_utf8_lossy(&output.stdout)
            )
        })
}

struct OwnedSessionGroup(Child);

impl Drop for OwnedSessionGroup {
    fn drop(&mut self) {
        // This group belongs to our unreaped child, never a guessed PID.
        let pid = Pid::from_child(&self.0);
        let _ = kill_process_group(pid, Signal::KILL);
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn build_fixture(directory: &Path) -> PathBuf {
    let source = directory.join("zombie_threads.c");
    let binary = directory.join("zombie_threads");
    fs::write(&source, C_SOURCE).expect("write zombie_threads.c");
    let output = Command::new("cc")
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread"])
        .arg(&source)
        .arg("-o")
        .arg(&binary)
        .stdin(Stdio::null())
        .output()
        .expect("compile zombie_threads fixture (requires cc)");
    assert!(
        output.status.success(),
        "cc failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    binary
}

struct CaseRow {
    state_before: i32,
    cancel_code: i32,
    thread_alive: bool,
    late_write_bytes: u64,
}

fn native_case(protocol: &Path, binary: &Path, shell: &str, mode: &str) -> CaseRow {
    let temp = tempfile::Builder::new()
        .prefix("rch-thread-case-")
        .tempdir()
        .expect("create thread case dir");
    let root = temp.path();
    let worker = rch_common::testing::worker_binary();

    let mut launcher = OwnedSessionGroup(
        Command::new(&worker)
            .args(["setsid", "--", shell, "-c", LAUNCH, "rch-thread-launch"])
            .arg(protocol)
            .arg(root)
            .arg(binary)
            .env("RCH_WKR_BIN", &worker)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn session-isolated launcher"),
    );
    let mut unrelated = OwnedSessionGroup(
        Command::new(&worker)
            .args(["setsid", "--", "sleep", "20"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn unrelated sleep group"),
    );

    let ready = root.join("ready");
    let mut ids = (0u32, 0u32);
    until(
        || {
            let Ok(text) = fs::read_to_string(&ready) else {
                return false;
            };
            let parsed: Vec<u32> = text
                .split_whitespace()
                .filter_map(|v| v.parse().ok())
                .collect();
            if parsed.len() == 2 {
                ids = (parsed[0], parsed[1]);
                true
            } else {
                false
            }
        },
        "native pthread fixture did not publish ready pid/tid",
    );
    let (pid, tid) = ids;
    until(
        || process_state(pid) == Some(b'Z') && running(tid),
        "main pthread never became Z while survivor thread stayed running",
    );
    let writes = root.join("writes");
    until(|| writes.exists(), "surviving thread did not create writes");

    if mode == "orphan" {
        // Retain the unreaped launcher as a PID/PGID reuse fence. Do not reap
        // until all group cleanup is complete.
        launcher.0.kill().expect("kill launcher for orphan mode");
        let launcher_pid = launcher.0.id();
        until(
            || process_state(launcher_pid) == Some(b'Z'),
            "killed launcher never entered Z state",
        );
    }

    let state_before = invoke_code(shell, STATE, protocol, root, &[]);
    let cancel_code = invoke_code(shell, CANCEL, protocol, root, &["term"]);
    let thread_alive = running(tid);
    let size = fs::metadata(&writes).expect("stat writes before").len();
    std::thread::sleep(Duration::from_millis(80));
    let growth = fs::metadata(&writes)
        .expect("stat writes after")
        .len()
        .saturating_sub(size);
    assert!(
        unrelated.0.try_wait().expect("poll unrelated").is_none(),
        "unrelated job was signalled"
    );

    CaseRow {
        state_before,
        cancel_code,
        thread_alive,
        late_write_bytes: growth,
    }
}

#[test]
fn live_threads_behind_zombie_leaders_never_authorize_cleanup_success() {
    assert_sigchld_not_ignored();
    let directory = tempfile::Builder::new()
        .prefix("rch-thread-native-")
        .tempdir()
        .expect("create protocol fixture directory");
    let protocol = directory.path().join("protocol.sh");
    fs::write(&protocol, rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT)
        .expect("write exact embedded protocol");
    let protocol = fs::canonicalize(&protocol).expect("canonicalize protocol");
    let binary = build_fixture(directory.path());

    let mut count = 0usize;
    for shell in ["sh", "bash"] {
        let term = native_case(&protocol, &binary, shell, "term");
        assert_eq!(term.state_before, 1, "shell={shell} mode=term");
        assert_eq!(term.cancel_code, 0, "shell={shell} mode=term");
        assert!(
            !term.thread_alive && term.late_write_bytes == 0,
            "shell={shell} mode=term alive={} growth={}",
            term.thread_alive,
            term.late_write_bytes
        );
        count += 1;

        let orphan = native_case(&protocol, &binary, shell, "orphan");
        assert_eq!(orphan.state_before, 1, "shell={shell} mode=orphan");
        assert_eq!(orphan.cancel_code, 43, "shell={shell} mode=orphan");
        assert!(orphan.thread_alive, "shell={shell} mode=orphan");
        count += 1;

        let fake_bin = tempfile::Builder::new()
            .prefix("rch-snapshot-ps-")
            .tempdir()
            .expect("create fake ps dir");
        let ps_path = fake_bin.path().join("ps");
        fs::write(&ps_path, SNAPSHOT_PS).unwrap();
        fs::set_permissions(&ps_path, Permissions::from_mode(0o700)).unwrap();

        let samples: &[(&str, &str, &str, i32)] = &[
            ("absent", "", "yes", 0),
            ("one-zombie", "6000001 6000001 6000000 Z 1", "yes", 0),
            (
                "terminal-threads",
                "6000001 6000001 6000000 Z 2\n6000001 6000002 6000000 Z 2",
                "yes",
                2,
            ),
            (
                "live-thread",
                "6000001 6000001 6000000 Z 2\n6000001 6000002 6000000 S 2",
                "yes",
                1,
            ),
            ("missing-thread", "6000001 6000001 6000000 Z 2", "yes", 2),
            (
                "changing-terminal-count",
                "6000001 6000001 6000000 Z 2\n6000001 6000002 6000000 Z 1",
                "yes",
                2,
            ),
            (
                "changing-live-count",
                "6000001 6000001 6000000 Z 2\n6000001 6000002 6000000 S 3",
                "yes",
                1,
            ),
            (
                "duplicate-tid",
                "6000001 6000001 6000000 Z 2\n6000001 6000001 6000000 Z 2",
                "yes",
                2,
            ),
            ("zero-thread-count", "6000001 6000001 6000000 Z 0", "yes", 2),
            ("unknown-state", "6000001 6000001 6000000 Q 1", "yes", 2),
            ("missing-observer", "6000001 6000001 6000000 Z 1", "no", 2),
            ("truncated-record", "6000001 6000001 6000000", "yes", 2),
        ];

        for &(name, snapshot, observer, expected) in samples {
            let mut cmd = Command::new(shell);
            cmd.args(["-c", SNAPSHOT, "rch-snapshot-test"])
                .arg(&protocol)
                .arg(snapshot)
                .arg(observer)
                .arg(fake_bin.path())
                .env("RCH_WKR_BIN", rch_common::testing::worker_binary());
            let result = run_bounded(
                cmd,
                Duration::from_secs(15),
                &format!("snapshot ({shell}, {name})"),
            );
            assert_eq!(
                result.status.code(),
                Some(expected),
                "shell={shell} sample={name} stderr={}",
                String::from_utf8_lossy(&result.stderr)
            );
            count += 1;
        }

        // Multithreaded groups need the second pass. A parent can fork an
        // unselected child and exit between those passes; terminal selected
        // threads still cannot establish absence.
        let transitions: &[(&str, &str, &str)] = &[
            ("exited-parent", "6000001 6000001 6000000 S 2", ""),
            ("exited-sibling", "6000001 6000001 6000000 Z 2", ""),
            (
                "became-terminal",
                "6000001 6000001 6000000 S 2",
                "6000001 6000001 6000000 Z 1",
            ),
        ];

        for &(name, leaders, snapshot) in transitions {
            let mut cmd = Command::new(shell);
            cmd.args(["-c", SNAPSHOT, "rch-snapshot-test"])
                .arg(&protocol)
                .arg(snapshot)
                .arg("yes")
                .arg(fake_bin.path())
                .arg(leaders)
                .env("RCH_WKR_BIN", rch_common::testing::worker_binary());
            let result = run_bounded(
                cmd,
                Duration::from_secs(15),
                &format!("transition ({shell}, {name})"),
            );
            assert_eq!(
                result.status.code(),
                Some(2),
                "shell={shell} transition={name} stderr={}",
                String::from_utf8_lossy(&result.stderr)
            );
            count += 1;
        }
    }

    assert_eq!(count, 34, "native suite did not complete every case");
}
