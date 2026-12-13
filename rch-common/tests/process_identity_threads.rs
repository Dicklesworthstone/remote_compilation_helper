//! Native regression for the Rust ownership observer, not the shell protocol.
//! Compiles the bounded pthread fixture directly with `cc`: its leader exits
//! while a second thread continues writing. Requires Linux and a C compiler.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use rch_common::process_identity::{
    OwnerPresence, ProcessIdentity, ProcessObservation, ProcessStart, current_process_identity,
    observe_process, owner_presence,
};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const ZOMBIE_THREADS_C: &str = r#"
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

struct OwnedChild(Child);

impl Drop for OwnedChild {
    fn drop(&mut self) {
        // Never signal a guessed or previously reaped PID. Child owns the
        // unreaped process; the C fixture has no child processes of its own.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn until(mut condition: impl FnMut() -> bool, detail: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(Instant::now() < deadline, "{detail}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn stat_fields(pid: u32) -> Option<Vec<String>> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    Some(
        stat.rsplit_once(") ")?
            .1
            .split_whitespace()
            .map(str::to_owned)
            .collect(),
    )
}

#[test]
fn dead_main_thread_does_not_release_a_live_process_lease() {
    let directory = tempfile::tempdir().expect("native process fixture");
    let source = directory.path().join("zombie_threads.c");
    let binary = directory.path().join("zombie_threads");
    std::fs::write(&source, ZOMBIE_THREADS_C).expect("write pthread fixture source");
    let compiled = Command::new("cc")
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread"])
        .arg(&source)
        .arg("-o")
        .arg(&binary)
        .stdin(Stdio::null())
        .output()
        .expect("compile pthread fixture (requires cc)");
    assert!(
        compiled.status.success(),
        "cc failed: {}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let mut child = OwnedChild(
        Command::new(&binary)
            .arg(directory.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start owned pthread fixture"),
    );
    let pid = child.0.id();
    until(
        || {
            stat_fields(pid).is_some_and(|fields| {
                fields.first().is_some_and(|state| state == "Z")
                    && fields.get(17).is_some_and(|threads| threads == "2")
            })
        },
        "main pthread never reached Z with a surviving thread",
    );
    let fields = stat_fields(pid).expect("retained group leader");
    let expected = ProcessIdentity {
        boot_id: current_process_identity()
            .expect("observer identity")
            .boot_id,
        start: ProcessStart::Linux {
            ticks: fields[19].parse().expect("kernel birth ticks"),
        },
    };
    let writes = directory.path().join("writes");
    until(|| writes.exists(), "surviving thread did not write");
    let before = std::fs::metadata(&writes).unwrap().len();
    assert_eq!(
        observe_process(pid),
        ProcessObservation::Present(expected.clone()),
        "the zombie main thread does not describe the whole process"
    );
    assert_eq!(owner_presence(pid, Some(&expected)), OwnerPresence::Live);
    until(
        || std::fs::metadata(&writes).unwrap().len() > before,
        "no thread was executing while ownership was observed",
    );
    // Actual process death must still release ownership. Do not reap before
    // killing: retaining the Child prevents PID reuse throughout the fixture.
    child.0.kill().expect("terminate owned fixture");
    child.0.wait().expect("reap owned fixture");
    assert_eq!(observe_process(pid), ProcessObservation::Absent);
    assert_eq!(owner_presence(pid, Some(&expected)), OwnerPresence::Absent);
}
