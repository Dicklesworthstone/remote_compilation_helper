//! Execute the production control protocol, including its compiled composition.
//!
//! Manager clients and selected `ps` failures are test executables. GNU
//! `timeout`, pipes, process groups, signals, the policy gate, and snapshot
//! parsers are real. This suite does not claim a live systemd, cgroup, or SSH
//! fleet qualification.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod worker_control_deadlines {
    use std::collections::BTreeMap;
    use std::fs::{self, OpenOptions, Permissions};
    use std::io::{Read as _, Write as _};
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::os::unix::process::ExitStatusExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Output, Stdio};
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    use rch_common::REMOTE_PROCESS_IDENTITY_SCRIPT as PROTOCOL;
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::fs::{FlockOperation, flock};
    use rustix::process::{Pid, PidfdFlags, Signal, kill_process, pidfd_open, pidfd_send_signal};

    const SNAPSHOT: &str = "LoadState=loaded\nActiveState=active\nInvocationID=1234567890abcdef1234567890abcdef\nControlGroup=/jobs.slice/test.scope\n";
    const SNAPSHOT_CALL: &str =
        "rch_scope_manager=user; rch_scope_unit=test.scope; rch_scope_snapshot";

    const MULTI_THREAD_WORKER_C: &str = r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <time.h>
#include <unistd.h>

static void *sleeper(void *arg) {
    (void)arg;
    struct timespec ts = {60, 0};
    nanosleep(&ts, NULL);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    const char *root = argv[1];
    signal(SIGTERM, SIG_IGN);
    pthread_t th;
    if (pthread_create(&th, NULL, sleeper, NULL) != 0) return 3;
    pthread_detach(th);
    char path[4096];
    snprintf(path, sizeof(path), "%s/held.lock", root);
    int lock_fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (lock_fd < 0 || flock(lock_fd, LOCK_EX) != 0) return 4;
    snprintf(path, sizeof(path), "%s/worker", root);
    FILE *wf = fopen(path, "w");
    if (!wf) return 5;
    fprintf(wf, "%ld", (long)getpid());
    fclose(wf);
    char beats[4096];
    snprintf(beats, sizeof(beats), "%s/beats", root);
    struct timespec tick = {0, 20000000};
    for (;;) {
        int bf = open(beats, O_WRONLY | O_CREAT | O_APPEND, 0600);
        if (bf >= 0) {
            ssize_t r = write(bf, "tick\n", 5);
            (void)r;
            close(bf);
        }
        nanosleep(&tick, NULL);
    }
}
"#;

    fn compiled_worker_helper() -> &'static Path {
        static BIN: OnceLock<PathBuf> = OnceLock::new();
        BIN.get_or_init(|| {
            let dir = tempfile::Builder::new()
                .prefix("rch-census-worker-bin-")
                .disable_cleanup(true)
                .tempdir()
                .expect("create worker helper build dir");
            let src = dir.path().join("worker.c");
            let bin = dir.path().join("worker");
            fs::write(&src, MULTI_THREAD_WORKER_C).expect("write worker.c");
            let out = Command::new("cc")
                .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", "-o"])
                .arg(&bin)
                .arg(&src)
                .output()
                .expect("compile census worker helper with cc");
            assert!(
                out.status.success(),
                "cc failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            bin
        })
    }

    fn posix_quote(value: &str) -> String {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('\'');
        for ch in value.chars() {
            if ch == '\'' {
                out.push_str("'\\''");
            } else {
                out.push(ch);
            }
        }
        out.push('\'');
        out
    }

    fn pidfd_exited(fd: &OwnedFd, wait_ms: i64) -> bool {
        let mut fds = [PollFd::new(fd, PollFlags::IN)];
        let ts = Timespec {
            tv_sec: wait_ms / 1000,
            tv_nsec: (wait_ms % 1000) * 1_000_000,
        };
        poll(&mut fds, Some(&ts)).expect("poll pidfd") > 0
    }

    struct ControlFixture {
        _temp: tempfile::TempDir,
        root: PathBuf,
        env: BTreeMap<String, String>,
        shell: String,
        worker: PathBuf,
    }

    impl ControlFixture {
        fn new() -> Self {
            let temp = tempfile::Builder::new()
                .prefix("rch-control-deadlines-")
                .tempdir()
                .expect("create control deadlines fixture");
            let root = temp.path().to_path_buf();
            let worker = rch_common::testing::worker_binary();
            let shell =
                std::env::var("RCH_CONTROL_TEST_SHELL").unwrap_or_else(|_| "/bin/sh".to_owned());
            let mut env: BTreeMap<String, String> = std::env::vars().collect();
            env.insert(
                "PATH".to_owned(),
                format!("{}:/usr/bin:/bin", root.display()),
            );
            // rch exports the dispatcher's timing scale into remote builds
            // (timing::shell_prefix). The outer test deadlines are fixed, so
            // run the protocol at the unscaled budgets they were written for.
            env.insert("RCH_TIMING_SCALE".to_owned(), "1".to_owned());
            env.insert(
                "RCH_CONTROL_TEST_ROOT".to_owned(),
                root.to_string_lossy().into_owned(),
            );
            env.insert("TMPDIR".to_owned(), root.to_string_lossy().into_owned());
            env.insert(
                "RCH_WKR_BIN".to_owned(),
                worker.to_string_lossy().into_owned(),
            );
            Self {
                _temp: temp,
                root,
                env,
                shell,
                worker,
            }
        }

        fn helper(&self, name: &str, body: &str) {
            let path = self.root.join(name);
            fs::write(&path, format!("#!/bin/sh\n{body}")).expect("write helper");
            fs::set_permissions(&path, Permissions::from_mode(0o700)).expect("chmod helper");
        }

        fn stalled_helper(&self, name: &str, kind: &str) {
            let q_snap = posix_quote(SNAPSHOT);
            let body = match kind {
                "client" => format!(
                    r#"
trap '' TERM
pgid=$(awk '{{i=index($0,") "); s=substr($0,i+2); split(s,b," "); print b[3]}}' "/proc/$$/stat")
printf '[%s,%s]\n' "$$" "$pgid" > "$RCH_CONTROL_TEST_ROOT/ready.tmp"
mv "$RCH_CONTROL_TEST_ROOT/ready.tmp" "$RCH_CONTROL_TEST_ROOT/ready.json"
printf '%s' {q_snap}
exec sleep 20
"#
                ),
                "stdout" | "stderr" => {
                    let redir = if kind == "stderr" {
                        "exec >/dev/null\n"
                    } else {
                        ""
                    };
                    format!(
                        r#"
(
    trap '' TERM
    {redir}pid=$(sh -c 'echo $PPID')
    pgid=$(awk '{{i=index($0,") "); s=substr($0,i+2); split(s,b," "); print b[3]}}' "/proc/$pid/stat")
    printf '[%s,%s]\n' "$pid" "$pgid" > "$RCH_CONTROL_TEST_ROOT/ready.tmp"
    mv "$RCH_CONTROL_TEST_ROOT/ready.tmp" "$RCH_CONTROL_TEST_ROOT/ready.json"
    exec sleep 20
) &
printf '%s' {q_snap}
exit 0
"#
                    )
                }
                other => panic!("unknown stalled helper kind: {other}"),
            };
            self.helper(name, &body);
        }

        fn run_shell(
            &self,
            body: &str,
            args: &[&str],
            stdin_bytes: &[u8],
            stalled: bool,
            budget_secs: u64,
        ) -> Output {
            // Fix the adaptive leaf budget to the documented 3s minimum so busy
            // CI hosts do not unpredictably pick the 8s tier.
            let fixed_budget = "\nrch_observation_budget() { rch_observation_seconds=3; }\n";
            let script = format!("{PROTOCOL}{fixed_budget}{body}");
            let mut cmd = Command::new(&self.worker);
            cmd.args([
                "setsid",
                "--",
                &self.shell,
                "-c",
                &script,
                "rch-control-test",
            ])
            .args(args)
            .env_clear()
            .envs(&self.env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

            let mut child = cmd.spawn().expect("spawn control test shell");
            let mut child_stdin = child.stdin.take().expect("stdin");
            let stdin_owned = stdin_bytes.to_vec();
            let in_thread = std::thread::spawn(move || {
                let _ = child_stdin.write_all(&stdin_owned);
            });
            let mut child_out = child.stdout.take().expect("stdout");
            let out_thread = std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = child_out.read_to_end(&mut buf);
                buf
            });
            let mut child_err = child.stderr.take().expect("stderr");
            let err_thread = std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = child_err.read_to_end(&mut buf);
                buf
            });

            struct HandlesGuard(Vec<OwnedFd>);
            impl Drop for HandlesGuard {
                fn drop(&mut self) {
                    for fd in &self.0 {
                        let _ = pidfd_send_signal(fd, Signal::KILL);
                    }
                }
            }
            struct ChildGuard<'a>(&'a mut Child, bool);
            impl Drop for ChildGuard<'_> {
                fn drop(&mut self) {
                    if !self.1 {
                        if self.0.try_wait().ok().flatten().is_none() {
                            let _ = self.0.kill();
                        }
                        let _ = self.0.wait();
                    }
                }
            }

            let mut child_guard = ChildGuard(&mut child, false);
            let mut handles = HandlesGuard(Vec::new());

            if stalled {
                let ready = self.root.join("ready.json");
                let deadline = Instant::now() + Duration::from_secs(3);
                while !ready.exists()
                    && child_guard.0.try_wait().expect("poll shell").is_none()
                    && Instant::now() < deadline
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                assert!(
                    ready.exists(),
                    "test helper did not reach the intended wait"
                );
                let identities: Vec<i32> =
                    serde_json::from_str(&fs::read_to_string(&ready).expect("read ready.json"))
                        .expect("parse ready.json");
                let mut seen = Vec::new();
                for raw in identities {
                    if seen.contains(&raw) {
                        continue;
                    }
                    seen.push(raw);
                    if let Some(pid) = Pid::from_raw(raw)
                        && let Ok(fd) = pidfd_open(pid, PidfdFlags::empty())
                    {
                        handles.0.push(fd);
                    }
                }
                assert!(!handles.0.is_empty(), "no live test-owned wait witness");
            }

            let deadline = Instant::now() + Duration::from_secs(budget_secs);
            let status = loop {
                if let Some(st) = child_guard.0.try_wait().expect("poll shell") {
                    child_guard.1 = true;
                    break st;
                }
                if Instant::now() >= deadline {
                    panic!("control exchange exceeded outer {budget_secs}s test deadline");
                }
                std::thread::sleep(Duration::from_millis(10));
            };

            let _ = in_thread.join();
            let stdout = out_thread.join().expect("join stdout");
            let stderr = err_thread.join().expect("join stderr");

            if stalled {
                let wait_deadline = Instant::now() + Duration::from_secs(2);
                let mut alive: Vec<bool> = vec![true; handles.0.len()];
                while alive.iter().any(|&a| a) && Instant::now() < wait_deadline {
                    for (idx, fd) in handles.0.iter().enumerate() {
                        if alive[idx] && pidfd_exited(fd, 50) {
                            alive[idx] = false;
                        }
                    }
                }
                assert!(
                    alive.iter().all(|&a| !a),
                    "timed-out helper or pipe holder is still alive"
                );
            }

            Output {
                status,
                stdout,
                stderr,
            }
        }

        fn control_output_temps(&self) -> Vec<PathBuf> {
            fs::read_dir(&self.root)
                .unwrap()
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("rch-control-output."))
                })
                .collect()
        }
    }

    #[test]
    fn snapshot_deadline_stops_a_term_resistant_client() {
        let f = ControlFixture::new();
        f.stalled_helper("systemctl", "client");
        let res = f.run_shell(SNAPSHOT_CALL, &[], b"", true, 6);
        assert_eq!(res.status.code(), Some(2), "{res:?}");
        assert!(res.stdout.is_empty());
    }

    #[test]
    fn snapshot_deadline_includes_inherited_stdout_after_client_exit() {
        let f = ControlFixture::new();
        f.stalled_helper("systemctl", "stdout");
        let res = f.run_shell(SNAPSHOT_CALL, &[], b"", true, 6);
        assert_eq!(res.status.code(), Some(2), "{res:?}");
        assert!(res.stdout.is_empty());
    }

    #[test]
    fn snapshot_deadline_includes_inherited_stderr_after_client_exit() {
        let f = ControlFixture::new();
        f.stalled_helper("systemctl", "stderr");
        let res = f.run_shell(SNAPSHOT_CALL, &[], b"", true, 6);
        assert_eq!(res.status.code(), Some(2), "{res:?}");
        assert!(res.stdout.is_empty());
    }

    #[test]
    fn slow_complete_manager_snapshot_remains_usable() {
        let f = ControlFixture::new();
        f.helper(
            "systemctl",
            &format!("sleep 1.25\nprintf '%s' {}\n", posix_quote(SNAPSHOT)),
        );
        let body = format!(
            "{SNAPSHOT_CALL} || exit $?\n\
             [ \"$rch_scope_load:$rch_scope_active\" = loaded:active ] || exit 91\n\
             printf '%s\\n' \"$rch_scope_observed_invocation\" \"$rch_scope_observed_cgroup\"\n"
        );
        let res = f.run_shell(&body, &[], b"", false, 6);
        assert_eq!(res.status.code(), Some(0), "{res:?}");
        assert_eq!(
            res.stdout,
            b"1234567890abcdef1234567890abcdef\n/jobs.slice/test.scope\n"
        );
    }

    #[test]
    fn shared_budget_stops_a_pipe_holder_before_the_exchange_limit() {
        let f = ControlFixture::new();
        f.stalled_helper("systemctl", "stdout");
        let res = f.run_shell(
            r#"
rch_observation_clock() { rch_observation_now=100; }
rch_observation_last_clock=100; rch_observation_deadline=300
rch_control_capture 8s systemctl
"#,
            &[],
            b"",
            true,
            4,
        );
        assert_ne!(res.status.code(), Some(0));
        assert!(res.stdout.is_empty());
        assert!(f.control_output_temps().is_empty());
    }

    #[test]
    fn invalid_or_exhausted_budget_cannot_start_an_observer() {
        let f = ControlFixture::new();
        f.helper(
            "systemctl",
            ": > \"$RCH_CONTROL_TEST_ROOT/started\"\nprintf 'unexpected\\n'\n",
        );
        for clock in [
            "return 1",
            "rch_observation_now=99",
            "rch_observation_now=300",
            "rch_observation_now=250",
        ] {
            let body = format!(
                "rch_observation_clock() {{ {clock}; }}\n\
                 rch_observation_last_clock=100; rch_observation_deadline=300\n\
                 rch_control_capture 8s systemctl\n"
            );
            let res = f.run_shell(&body, &[], b"", false, 6);
            assert_eq!(res.status.code(), Some(125), "clock={clock}: {res:?}");
            assert!(res.stdout.is_empty());
            assert!(!f.root.join("started").exists());
            assert!(f.control_output_temps().is_empty());
        }
    }

    #[test]
    fn elapsed_temporary_setup_cannot_launch_an_unbounded_observer() {
        let f = ControlFixture::new();
        f.helper(
            "systemctl",
            ": > \"$RCH_CONTROL_TEST_ROOT/started\"\nprintf 'unexpected\\n'\n",
        );
        let res = f.run_shell(
            r#"
rch_observation_clock() {
    if [ -f "$RCH_CONTROL_TEST_ROOT/setup-finished" ]; then
        rch_observation_now=300
    else
        rch_observation_now=100
    fi
}
mkfifo() {
    command mkfifo "$@" || return $?
    : > "$RCH_CONTROL_TEST_ROOT/setup-finished"
}
rch_observation_last_clock=100; rch_observation_deadline=300
rch_control_capture 8s systemctl
"#,
            &[],
            b"",
            false,
            6,
        );
        assert_eq!(res.status.code(), Some(125), "{res:?}");
        assert!(res.stdout.is_empty());
        assert!(f.root.join("setup-finished").exists());
        assert!(!f.root.join("started").exists());
        assert!(f.control_output_temps().is_empty());
    }

    #[test]
    fn response_after_shared_deadline_cannot_publish_authority() {
        let f = ControlFixture::new();
        f.helper(
            "systemctl",
            &format!(
                ": > \"$RCH_CONTROL_TEST_ROOT/response-ready\"\nprintf '%s' {}\n",
                posix_quote(SNAPSHOT)
            ),
        );
        let body = format!(
            r#"
rch_observation_clock() {{
    if [ -f "$RCH_CONTROL_TEST_ROOT/response-ready" ]; then
        rch_observation_now=300
    else
        rch_observation_now=100
    fi
}}
rch_observation_last_clock=100; rch_observation_deadline=300
{SNAPSHOT_CALL}
"#
        );
        let res = f.run_shell(&body, &[], b"", false, 6);
        assert_eq!(res.status.code(), Some(2), "{res:?}");
        assert!(res.stdout.is_empty());
        assert!(f.root.join("response-ready").exists());
        assert!(f.control_output_temps().is_empty());
    }

    #[test]
    fn clock_reversal_within_an_exchange_cannot_publish_authority() {
        let f = ControlFixture::new();
        f.helper(
            "systemctl",
            &format!(
                ": > \"$RCH_CONTROL_TEST_ROOT/response-ready\"\nprintf '%s' {}\n",
                posix_quote(SNAPSHOT)
            ),
        );
        let body = format!(
            r#"
rch_test_clock_reads=0
rch_observation_clock() {{
    rch_test_clock_reads=$((rch_test_clock_reads + 1))
    case "$rch_test_clock_reads" in
        1) rch_observation_now=150;;
        2) rch_observation_now=200;;
        *) rch_observation_now=175;;
    esac
    printf '%s\n' "$rch_observation_now" >> "$RCH_CONTROL_TEST_ROOT/clock-reads"
}}
rch_observation_last_clock=100; rch_observation_deadline=300
{SNAPSHOT_CALL}
"#
        );
        let res = f.run_shell(&body, &[], b"", false, 6);
        assert_eq!(res.status.code(), Some(2), "{res:?}");
        assert!(res.stdout.is_empty());
        assert!(f.root.join("response-ready").exists());
        assert_eq!(
            fs::read_to_string(f.root.join("clock-reads")).unwrap(),
            "150\n200\n175\n"
        );
        assert!(f.control_output_temps().is_empty());
    }

    #[test]
    fn policy_slice_requires_success_after_publishing_active() {
        let f = ControlFixture::new();
        f.helper("systemctl", "printf 'active\\n'\n");
        f.helper("busctl", ": > \"$RCH_CONTROL_TEST_ROOT/scope-created\"\n");
        let res = f.run_shell(
            r#"
rch_observation_clock() {
    if [ -f "$RCH_CONTROL_TEST_ROOT/publication-finished" ]; then
        rch_observation_now=300
    else
        rch_observation_now=100
    fi
}
cat() {
    command cat "$@" || return $?
    case "$1:${2:-}" in
        --:*/rch-control-output.*/output)
            : > "$RCH_CONTROL_TEST_ROOT/publication-finished";;
    esac
}
rch_observation_last_clock=100; rch_observation_deadline=300
rch_policy_manager=user; rch_policy_slice=jobs.slice
rch_boot=12345678-1234-1234-1234-123456789abc; rch_pgid=$$; rch_start=1
rch_policy_enter_scope || exit $?
printf payload-admitted
"#,
            &[],
            b"",
            false,
            6,
        );
        assert_eq!(res.status.code(), Some(125), "{res:?}");
        assert!(
            String::from_utf8_lossy(&res.stderr)
                .contains("RCH_WORKER_POLICY_REFUSED:slice_not_active")
        );
        assert!(res.stdout.is_empty());
        assert!(f.root.join("publication-finished").exists());
        assert!(!f.root.join("scope-created").exists());
        assert!(f.control_output_temps().is_empty());
    }

    #[test]
    fn process_census_deadline_stops_a_term_resistant_ps() {
        let f = ControlFixture::new();
        f.stalled_helper("ps", "client");
        let res = f.run_shell(
            "rch_pgid=424242; rch_scope_bound=0; rch_group_state",
            &[],
            b"",
            true,
            8,
        );
        assert_eq!(res.status.code(), Some(2), "{res:?}");
        assert!(res.stdout.is_empty());
    }

    #[test]
    fn process_census_deadline_includes_inherited_stdout_after_ps_exit() {
        let f = ControlFixture::new();
        f.stalled_helper("ps", "stdout");
        let res = f.run_shell(
            "rch_pgid=424242; rch_scope_bound=0; rch_group_state",
            &[],
            b"",
            true,
            8,
        );
        assert_eq!(res.status.code(), Some(2), "{res:?}");
        assert!(res.stdout.is_empty());
    }

    #[test]
    fn scope_creation_has_an_external_hard_deadline_and_no_admission() {
        let f = ControlFixture::new();
        f.helper(
            "systemctl",
            r#"
case " $* " in
    *" --property=ActiveState "*) printf 'active\n' ;;
    *" --property=ControlGroup "*) printf '/jobs.slice\n' ;;
    *) exit 19 ;;
esac
"#,
        );
        f.stalled_helper("busctl", "client");
        let res = f.run_shell(
            r#"
rch_policy_manager=user; rch_policy_slice=jobs.slice
rch_boot=12345678-1234-1234-1234-123456789abc; rch_pgid=$$; rch_start=1
rch_policy_enter_scope || exit $?
printf payload-admitted
"#,
            &[],
            b"",
            true,
            8,
        );
        assert_eq!(res.status.code(), Some(125), "{res:?}");
        assert!(
            String::from_utf8_lossy(&res.stderr)
                .contains("RCH_WORKER_POLICY_REFUSED:scope_creation")
        );
        assert!(res.stdout.is_empty());
    }

    #[test]
    fn failed_response_is_not_published_as_a_successful_value() {
        let f = ControlFixture::new();
        f.helper(
            "systemctl",
            "printf 'active\\n'\nprintf 'manager failed\\n' >&2\nexit 17\n",
        );
        let res = f.run_shell(
            "rch_policy_manager=user; rch_policy_systemctl show",
            &[],
            b"",
            false,
            6,
        );
        assert_eq!(res.status.code(), Some(17));
        assert!(res.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(stderr.contains("active"), "{stderr}");
        assert!(stderr.contains("manager failed"), "{stderr}");
        let gate = f.run_shell(
            "rch_policy_manager=user; [ \"$(rch_policy_systemctl show)\" = active ]",
            &[],
            b"",
            false,
            6,
        );
        assert_ne!(gate.status.code(), Some(0));
    }

    #[test]
    fn control_exchange_does_not_consume_the_callers_stdin() {
        let f = ControlFixture::new();
        f.helper(
            "systemctl",
            "cat > \"$RCH_CONTROL_TEST_ROOT/stdin\"\nprintf 'active\\n'\n",
        );
        let res = f.run_shell(
            r#"
rch_policy_manager=user
rch_policy_systemctl show >/dev/null || exit $?
IFS= read -r pending || exit 81
printf '%s\n' "$pending"
"#,
            &[],
            b"next-bootstrap-command\n",
            false,
            6,
        );
        assert_eq!(res.status.code(), Some(0), "{res:?}");
        assert_eq!(res.stdout, b"next-bootstrap-command\n");
        assert!(fs::read(f.root.join("stdin")).unwrap().is_empty());
    }

    #[test]
    fn success_keeps_argv_literal_and_does_not_change_caller_authority() {
        let f = ControlFixture::new();
        f.helper(
            "systemctl",
            "printf '%s\\0' \"$@\" > \"$RCH_CONTROL_TEST_ROOT/args.nul\"\nprintf 'active\\n'\n",
        );
        let literal = "a b:'$(touch not-a-command)'*[x]";
        let res = f.run_shell(
            r#"
rch_policy_manager=system; rch_pgid=123; rch_start=456; rch_scope_bound=1
value=$(rch_policy_systemctl show --value --property=ActiveState -- "$1") || exit $?
[ "$rch_pgid:$rch_start:$rch_scope_bound:$rch_policy_manager" = 123:456:1:system ] || exit 82
printf '%s\n' "$value"
"#,
            &[literal],
            b"",
            false,
            6,
        );
        assert_eq!(res.status.code(), Some(0), "{res:?}");
        assert_eq!(res.stdout, b"active\n");
        let raw_args = fs::read(f.root.join("args.nul")).unwrap();
        let parsed: Vec<String> = raw_args
            .split(|&b| b == 0)
            .take_while(|_| true)
            .collect::<Vec<_>>()
            .split_last()
            .expect("trailing nul")
            .1
            .iter()
            .map(|s| String::from_utf8(s.to_vec()).unwrap())
            .collect();
        assert_eq!(
            parsed,
            vec![
                "--system",
                "--no-pager",
                "--no-ask-password",
                "show",
                "--value",
                "--property=ActiveState",
                "--",
                literal
            ]
        );
    }

    #[test]
    fn complete_snapshot_required_and_warnings_do_not_authorize_state() {
        let f = ControlFixture::new();
        f.helper(
            "systemctl",
            &format!("printf '%s' {}\n", posix_quote(SNAPSHOT)),
        );
        assert_eq!(
            f.run_shell(SNAPSHOT_CALL, &[], b"", false, 6).status.code(),
            Some(0)
        );
        let cases = [
            String::new(),
            format!("{SNAPSHOT}ActiveState=inactive\n"),
            SNAPSHOT.replace("LoadState=loaded\n", ""),
            SNAPSHOT.replace("ActiveState=active", "ActiveState=activating"),
        ];
        for value in cases {
            f.helper(
                "systemctl",
                &format!("printf '%s' {}\n", posix_quote(&value)),
            );
            assert_eq!(
                f.run_shell(SNAPSHOT_CALL, &[], b"", false, 6).status.code(),
                Some(2),
                "value={value:?}"
            );
        }
        f.helper(
            "systemctl",
            &format!(
                "printf '%s' {}\nprintf 'unverified warning\\n' >&2\n",
                posix_quote(SNAPSHOT)
            ),
        );
        assert_eq!(
            f.run_shell(SNAPSHOT_CALL, &[], b"", false, 6).status.code(),
            Some(2)
        );
    }

    struct GroupHandle {
        child_idx: usize,
        record: PathBuf,
        leader_handle: usize,
        worker_handle: usize,
    }

    struct CensusFixture {
        root: PathBuf,
        env: BTreeMap<String, String>,
        shell: String,
        worker_bin: PathBuf,
        count: PathBuf,
        trace: PathBuf,
        children: Vec<Child>,
        handles: Vec<OwnedFd>,
        other: Option<GroupHandle>,
    }

    impl CensusFixture {
        fn new() -> Self {
            let dir = tempfile::Builder::new()
                .prefix("rch-census-recovery-")
                .disable_cleanup(true)
                .tempdir()
                .expect("create census recovery fixture");
            let root = dir.path().to_path_buf();
            let worker_bin = rch_common::testing::worker_binary();
            let shell =
                std::env::var("RCH_CONTROL_TEST_SHELL").unwrap_or_else(|_| "/bin/sh".to_owned());
            let mut env: BTreeMap<String, String> = std::env::vars().collect();
            env.insert(
                "PATH".to_owned(),
                format!("{}:/usr/bin:/bin", root.display()),
            );
            // The recovery budget and the fake clocks below assume the
            // unscaled budget; see ControlFixture::new.
            env.insert("RCH_TIMING_SCALE".to_owned(), "1".to_owned());
            env.insert(
                "RCH_CENSUS_ROOT".to_owned(),
                root.to_string_lossy().into_owned(),
            );
            env.insert("LC_ALL".to_owned(), "C".to_owned());
            env.insert(
                "RCH_WKR_BIN".to_owned(),
                worker_bin.to_string_lossy().into_owned(),
            );
            let count = root.join("count");
            let trace = root.join("signals");
            fs::write(&count, "0").unwrap();
            let ps_path = root.join("ps");
            fs::write(
                &ps_path,
                r#"#!/bin/sh
root=$RCH_CENSUS_ROOT
counter="$root/count"
number=$(cat "$counter")
has_e=0
has_q=0
for arg in "$@"; do
    case "$arg" in
        -e) has_e=1 ;;
        -q) has_q=1 ;;
    esac
done
number=$((number + has_e))
printf '%s' "$number" > "$counter"
fault=${RCH_CENSUS_FAULT:-none}
if [ "$fault" = slow ] && [ "$has_e" = 1 ]; then
    sleep 1.25
fi
bad=0
case "$fault" in
    failed|malformed) [ "$number" = 1 ] && bad=1 ;;
    persistent) bad=1 ;;
    thread-pass)
        if [ "$has_q" = 1 ] || [ -e "$root/thread-pass-failed" ]; then
            bad=1
        fi
        ;;
    after-term) [ "$number" = 2 ] && bad=1 ;;
    persistent-after-term) [ "$number" -ge 2 ] && bad=1 ;;
esac
if [ "$bad" = 1 ]; then
    if [ "$fault" = thread-pass ]; then
        : > "$root/thread-pass-failed"
    fi
    if [ "$fault" = malformed ]; then
        printf 'not a process census\n'
        exit 0
    fi
    exit 19
fi
exec /usr/bin/ps "$@"
"#,
            )
            .unwrap();
            fs::set_permissions(&ps_path, Permissions::from_mode(0o700)).unwrap();

            let mut f = Self {
                root,
                env,
                shell,
                worker_bin,
                count,
                trace,
                children: Vec::new(),
                handles: Vec::new(),
                other: None,
            };
            let other = f.group();
            f.other = Some(other);
            f
        }

        fn group(&mut self) -> GroupHandle {
            let group_root = self.root.join(format!("group-{}", self.children.len()));
            fs::create_dir(&group_root).unwrap();
            let record = group_root.join("record");
            let helper = compiled_worker_helper();
            let leader_sh = format!(
                r#"
{} "$1" &
wpid=$!
while [ ! -e "$1/beats" ]; do sleep 0.01; done
printf '%s' "$wpid" > "$1/ready.tmp"
mv "$1/ready.tmp" "$1/ready"
exec sleep 60
"#,
                posix_quote(helper.to_str().expect("utf8 worker helper"))
            );
            let body = format!(
                "{PROTOCOL}\n\
                 rch_apply_configured_worker_policy() {{ return 0; }}\n\
                 rch_remote_record \"$1\" 41 || exit 90\n\
                 shift\n\
                 exec \"$@\"\n"
            );
            let child = Command::new(&self.worker_bin)
                .args([
                    "setsid",
                    "--",
                    &self.shell,
                    "-c",
                    &body,
                    "rch-census-fixture",
                    record.to_str().unwrap(),
                    "/bin/sh",
                    "-c",
                    &leader_sh,
                    "rch-census-leader",
                    group_root.to_str().unwrap(),
                ])
                .env("RCH_WKR_BIN", &self.worker_bin)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn census group fixture");
            let leader_pid = Pid::from_child(&child);
            let leader_fd = pidfd_open(leader_pid, PidfdFlags::empty()).expect("pidfd_open leader");
            let child_idx = self.children.len();
            self.children.push(child);
            let leader_handle = self.handles.len();
            self.handles.push(leader_fd);

            let ready = group_root.join("ready");
            let deadline = Instant::now() + Duration::from_secs(5);
            while !ready.exists() && Instant::now() < deadline {
                assert!(
                    self.children[child_idx].try_wait().unwrap().is_none(),
                    "recorded fixture did not start"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(ready.exists(), "fixture did not acquire its lock");
            let worker_raw: i32 = fs::read_to_string(&ready).unwrap().trim().parse().unwrap();
            let worker_pid = Pid::from_raw(worker_raw).unwrap();
            let worker_fd = pidfd_open(worker_pid, PidfdFlags::empty()).expect("pidfd_open worker");
            let worker_handle = self.handles.len();
            self.handles.push(worker_fd);

            GroupHandle {
                child_idx,
                record,
                leader_handle,
                worker_handle,
            }
        }

        fn recover(
            &self,
            group: &GroupHandle,
            fault: &str,
            mode: &str,
            extra: &str,
            body: Option<&str>,
            enclosing_seconds: Option<u64>,
        ) -> Output {
            let mut full_extra = extra.to_owned();
            if let Some(secs) = enclosing_seconds {
                full_extra.push_str(&format!(
                    "\nrch_observation_clock_checked || exit 99\n\
                     rch_observation_deadline=$((rch_observation_now + {}))\n",
                    secs * 100
                ));
            }
            let before = (
                fs::symlink_metadata(&group.record).unwrap().ino(),
                fs::read(&group.record).unwrap(),
            );
            let observe = r#"
kill() { printf '%s\n' "$*" >> "$RCH_CENSUS_ROOT/signals"; command kill "$@"; }
"#;
            let command = body.unwrap_or("rch_remote_cancel \"$1\" 41 \"$2\"");
            let script = format!("{PROTOCOL}\n{observe}{full_extra}\n{command}");
            let mut cmd = Command::new(&self.worker_bin);
            cmd.args([
                "setsid",
                "--",
                &self.shell,
                "-c",
                &script,
                "rch-census-test",
                group.record.to_str().unwrap(),
                mode,
            ])
            .env_clear()
            .envs(&self.env)
            .env("RCH_CENSUS_FAULT", fault)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

            let mut child = cmd.spawn().expect("spawn recover");
            let mut out_pipe = child.stdout.take().unwrap();
            let mut err_pipe = child.stderr.take().unwrap();
            let out_t = std::thread::spawn(move || {
                let mut b = Vec::new();
                let _ = out_pipe.read_to_end(&mut b);
                b
            });
            let err_t = std::thread::spawn(move || {
                let mut b = Vec::new();
                let _ = err_pipe.read_to_end(&mut b);
                b
            });
            let deadline = Instant::now() + Duration::from_secs(8);
            let status = loop {
                if let Some(st) = child.try_wait().unwrap() {
                    break st;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("recover timed out after 8s");
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            let output = Output {
                status,
                stdout: out_t.join().unwrap(),
                stderr: err_t.join().unwrap(),
            };
            assert_eq!(
                (
                    fs::symlink_metadata(&group.record).unwrap().ino(),
                    fs::read(&group.record).unwrap()
                ),
                before
            );
            if let Some(other) = &self.other {
                self.assert_alive(other);
            }
            output
        }

        fn assert_alive(&self, group: &GroupHandle) {
            assert!(
                !pidfd_exited(&self.handles[group.leader_handle], 0),
                "unrelated leader was stopped"
            );
            assert!(
                !pidfd_exited(&self.handles[group.worker_handle], 0),
                "unrelated worker was stopped"
            );
            let beats = group.record.parent().unwrap().join("beats");
            let before = fs::metadata(&beats).unwrap().len();
            // The job appends every 20 ms and the loop ends at its first beat.
            // On an IO-saturated worker one append stalled past 1 s (2.1.46
            // gate, hz4); a stopped job never beats, whatever the window.
            let deadline = Instant::now() + Duration::from_secs(10);
            while fs::metadata(&beats).unwrap().len() == before && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(
                fs::metadata(&beats).unwrap().len() > before,
                "live job stopped making progress"
            );
        }

        fn assert_stopped(&self, group: &GroupHandle) {
            assert!(
                pidfd_exited(&self.handles[group.leader_handle], 1500),
                "recorded leader survived cancellation"
            );
            assert!(
                pidfd_exited(&self.handles[group.worker_handle], 1500),
                "TERM-resistant descendant survived"
            );
            let lock = OpenOptions::new()
                .create(true)
                .append(true)
                .open(group.record.parent().unwrap().join("held.lock"))
                .unwrap();
            flock(&lock, FlockOperation::NonBlockingLockExclusive)
                .expect("stopped group still holds file lock");
        }

        fn signals(&self) -> Vec<String> {
            fs::read_to_string(&self.trace)
                .map(|s| s.lines().map(ToOwned::to_owned).collect())
                .unwrap_or_default()
        }

        fn leader_pid(&self, group: &GroupHandle) -> u32 {
            self.children[group.child_idx].id()
        }
    }

    impl Drop for CensusFixture {
        fn drop(&mut self) {
            for handle in &self.handles {
                let _ = pidfd_send_signal(handle, Signal::KILL);
            }
            for child in &mut self.children {
                if child.try_wait().ok().flatten().is_none() {
                    let _ = child.kill();
                }
                let _ = child.wait();
            }
        }
    }

    #[test]
    fn failed_initial_census_stops_the_authenticated_group() {
        let mut f = CensusFixture::new();
        for mode in ["kill", "term"] {
            fs::write(&f.count, "0").unwrap();
            let group = f.group();
            let res = f.recover(&group, "failed", mode, "", None, None);
            assert_eq!(res.status.code(), Some(0), "{res:?}");
            f.assert_stopped(&group);
            assert_eq!(
                f.signals().last().map(String::as_str),
                Some(format!("-KILL -{}", f.leader_pid(&group)).as_str())
            );
        }
    }

    #[test]
    fn slow_real_census_observes_live_work_and_confirms_owned_cleanup() {
        let mut f = CensusFixture::new();
        let group = f.group();
        let live = f.recover(
            &group,
            "slow",
            "kill",
            "",
            Some("rch_read_record \"$1\" 41 || exit $?\nrch_group_state"),
            None,
        );
        assert_eq!(live.status.code(), Some(1), "{live:?}");
        f.assert_alive(&group);
        assert!(f.signals().is_empty());
        fs::write(&f.count, "0").unwrap();
        let stopped = f.recover(&group, "slow", "kill", "", None, None);
        assert_eq!(stopped.status.code(), Some(0), "{stopped:?}");
        f.assert_stopped(&group);
        assert!(
            fs::read_to_string(&f.count)
                .unwrap()
                .trim()
                .parse::<u32>()
                .unwrap()
                >= 2
        );
        assert_eq!(
            f.signals(),
            vec![format!("-KILL -{}", f.leader_pid(&group))]
        );
    }

    #[test]
    fn elapsed_recovery_budget_stops_retries_without_claiming_absence() {
        let mut f = CensusFixture::new();
        let group = f.group();
        let clock = r#"
rch_observation_clock() {
    if [ -f "$RCH_CENSUS_ROOT/signals" ]; then
        rch_observation_now=3100
    else
        rch_observation_now=100
    fi
}
"#;
        let res = f.recover(&group, "persistent", "kill", clock, None, None);
        assert_eq!(res.status.code(), Some(44), "{res:?}");
        assert_eq!(fs::read_to_string(&f.count).unwrap().trim(), "0");
        assert_eq!(
            f.signals(),
            vec![format!("-KILL -{}", f.leader_pid(&group))]
        );
        f.assert_stopped(&group);
        assert_eq!(
            f.recover(&group, "none", "kill", "", None, None)
                .status
                .code(),
            Some(0)
        );
    }

    #[test]
    fn recovery_budget_cannot_leak_into_a_later_control_exchange() {
        let mut f = CensusFixture::new();
        let group = f.group();
        let res = f.recover(
            &group,
            "none",
            "kill",
            "rch_observation_clock() { rch_observation_now=100; }\n",
            Some(
                r#"
rch_remote_cancel "$1" 41 "$2" || exit $?
rch_observation_clock() { return 1; }
rch_control_capture 8s /bin/sh -c 'sleep 1.25; printf recovered'
"#,
            ),
            None,
        );
        assert_eq!(res.status.code(), Some(0), "{res:?}");
        assert_eq!(res.stdout, b"recovered");
        f.assert_stopped(&group);
        assert_eq!(
            f.recover(&group, "none", "kill", "", None, None)
                .status
                .code(),
            Some(0)
        );
    }

    #[test]
    fn missing_or_backwards_recovery_clock_cannot_confirm_cleanup() {
        let mut f = CensusFixture::new();
        for clock_failure in ["return 1", "rch_observation_now=99"] {
            let group = f.group();
            fs::write(&f.count, "0").unwrap();
            fs::write(&f.trace, "").unwrap();
            let clock = format!(
                r#"
rch_observation_clock() {{
    if [ -s "$RCH_CENSUS_ROOT/signals" ]; then
        {clock_failure}
    else
        rch_observation_now=100
    fi
}}
"#
            );
            let res = f.recover(&group, "persistent", "kill", &clock, None, None);
            assert_eq!(res.status.code(), Some(44), "{res:?}");
            assert_eq!(fs::read_to_string(&f.count).unwrap().trim(), "0");
            assert_eq!(
                f.signals(),
                vec![format!("-KILL -{}", f.leader_pid(&group))]
            );
            f.assert_stopped(&group);
            assert_eq!(
                f.recover(&group, "none", "kill", "", None, None)
                    .status
                    .code(),
                Some(0)
            );
        }
    }

    #[test]
    fn malformed_successful_census_does_not_strand_an_owned_group() {
        let mut f = CensusFixture::new();
        let group = f.group();
        let res = f.recover(&group, "malformed", "kill", "", None, None);
        assert_eq!(res.status.code(), Some(0), "{res:?}");
        f.assert_stopped(&group);
    }

    #[test]
    fn persistent_census_failure_stops_work_but_cannot_confirm_cleanup() {
        let mut f = CensusFixture::new();
        let group = f.group();
        let res = f.recover(&group, "persistent", "kill", "", None, Some(5));
        assert_eq!(res.status.code(), Some(44), "{res:?}");
        f.assert_stopped(&group);
        assert_eq!(
            f.recover(&group, "none", "kill", "", None, None)
                .status
                .code(),
            Some(0)
        );
    }

    #[test]
    fn failed_selected_thread_pass_cannot_confirm_cleanup() {
        let mut f = CensusFixture::new();
        let late_kill = r#"
kill() {
    printf '%s\n' "$*" >> "$RCH_CENSUS_ROOT/signals"
    (sleep 0.5; command kill "$@") >/dev/null 2>&1 &
}
"#;
        for (mode, extra) in [("kill", late_kill), ("term", "")] {
            let group = f.group();
            let marker = f.root.join("thread-pass-failed");
            let _ = fs::remove_file(&marker);
            let res = f.recover(&group, "thread-pass", mode, extra, None, Some(5));
            assert!(
                marker.exists(),
                "fixture must reach the selected live-thread census (mode={mode})"
            );
            assert_eq!(res.status.code(), Some(44), "{res:?}");
            f.assert_stopped(&group);
            assert_eq!(
                f.recover(&group, "none", "kill", "", None, None)
                    .status
                    .code(),
                Some(0)
            );
        }
    }

    #[test]
    fn census_failure_after_term_keeps_this_calls_live_escalation_witness() {
        let mut f = CensusFixture::new();
        let group = f.group();
        let leader_pid = f.leader_pid(&group);
        let res = f.recover(&group, "after-term", "term", "", None, None);
        assert_eq!(res.status.code(), Some(0), "{res:?}");
        let deadline = Instant::now() + Duration::from_secs(3);
        let status = loop {
            if let Some(st) = f.children[group.child_idx].try_wait().unwrap() {
                break st;
            }
            assert!(Instant::now() < deadline, "leader did not exit");
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(status.signal(), Some(15));
        f.assert_stopped(&group);
        assert_eq!(
            f.signals(),
            vec![
                format!("-TERM -{leader_pid}"),
                format!("-KILL -{leader_pid}")
            ]
        );
    }

    #[test]
    fn persistent_failure_after_term_still_escalates_without_claiming_completion() {
        let mut f = CensusFixture::new();
        let group = f.group();
        let res = f.recover(&group, "persistent-after-term", "term", "", None, Some(5));
        assert_eq!(res.status.code(), Some(44), "{res:?}");
        f.assert_stopped(&group);
        assert_eq!(
            f.recover(&group, "none", "kill", "", None, None)
                .status
                .code(),
            Some(0)
        );
    }

    #[test]
    fn wrong_leader_birth_never_authorizes_a_signal() {
        let mut f = CensusFixture::new();
        let group = f.group();
        let text = fs::read_to_string(&group.record).unwrap();
        let mut fields: Vec<String> = text.trim().split(':').map(ToOwned::to_owned).collect();
        let birth: u64 = fields[4].parse().unwrap();
        fields[4] = (birth + 1).to_string();
        fs::write(&group.record, format!("{}\n", fields.join(":"))).unwrap();
        let res = f.recover(&group, "failed", "kill", "", None, None);
        assert_ne!(res.status.code(), Some(0));
        f.assert_alive(&group);
        assert!(f.signals().is_empty());
    }

    #[test]
    fn legacy_pid_never_borrows_an_authenticated_identity() {
        let mut f = CensusFixture::new();
        let group = f.group();
        fs::write(&group.record, format!("{}\n", f.leader_pid(&group))).unwrap();
        let res = f.recover(
            &group,
            "failed",
            "kill",
            "rch_identified=1\nrch_term_sent=1\n",
            None,
            None,
        );
        assert_ne!(res.status.code(), Some(0));
        f.assert_alive(&group);
        assert!(f.signals().is_empty());
    }

    #[test]
    fn preexisting_orphan_is_not_adopted_as_a_new_escalation_witness() {
        let mut f = CensusFixture::new();
        let group = f.group();
        let leader = Pid::from_child(&f.children[group.child_idx]);
        kill_process(leader, Signal::TERM).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while f.children[group.child_idx].try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "leader did not exit on SIGTERM");
            std::thread::sleep(Duration::from_millis(10));
        }
        let res = f.recover(&group, "failed", "term", "", None, None);
        assert_ne!(res.status.code(), Some(0));
        assert!(!pidfd_exited(&f.handles[group.worker_handle], 0));
        assert!(f.signals().is_empty());
    }

    #[test]
    fn unknown_namespace_cannot_authorize_cleanup() {
        let mut f = CensusFixture::new();
        let group = f.group();
        let res = f.recover(
            &group,
            "failed",
            "kill",
            "rch_check_procfs_namespace() { return 1; }\n",
            None,
            None,
        );
        assert_eq!(res.status.code(), Some(44), "{res:?}");
        f.assert_alive(&group);
        assert!(f.signals().is_empty());
    }

    #[test]
    fn signal_path_independently_refuses_the_observers_own_group() {
        let f = CensusFixture::new();
        let observe = r#"
kill() { printf '%s\n' "$*" >> "$RCH_CENSUS_ROOT/signals"; command kill "$@"; }
"#;
        for invocation in ["rch_signal_group KILL", "(rch_signal_group KILL)"] {
            let body = format!(
                r#"
rch_apply_configured_worker_policy() {{ return 0; }}
rch_remote_record "$1" 41 || exit 90
rch_read_record "$1" 41 || exit 91
{invocation}
status=$?
[ "$status" -ne 0 ] || exit 92
printf survived
"#
            );
            let script = format!("{PROTOCOL}\n{observe}{body}");
            let self_record = f.root.join("self-record");
            let out = Command::new(&f.worker_bin)
                .args([
                    "setsid",
                    "--",
                    &f.shell,
                    "-c",
                    &script,
                    "rch-census-self",
                    self_record.to_str().unwrap(),
                ])
                .env_clear()
                .envs(&f.env)
                .stdin(Stdio::null())
                .output()
                .expect("run self-group signal guard");
            assert_eq!(out.status.code(), Some(0), "{out:?}");
            assert_eq!(out.stdout, b"survived");
            assert!(f.signals().is_empty());
        }
    }
}

/// Exercise the real public capture APIs with native processes. These tests
/// intentionally have their own filter so they do not invoke the legacy suite.
#[cfg(unix)]
mod control_capture_native {
    use std::io;
    use std::process::Output;
    use std::time::Duration;

    use rch_common::ssh::{capture_control_output, capture_supervised_output_inherited_group};
    use tokio::process::Command;
    use tokio::time::Instant;

    const INPUT_SIZE: usize = 8 * 1024 * 1024;

    async fn capture(
        command: &mut Command,
        input: &[u8],
        stdout_limit: usize,
        stderr_limit: usize,
        deadline: Instant,
        inherited: bool,
    ) -> io::Result<Output> {
        if inherited {
            capture_supervised_output_inherited_group(
                command,
                Some(input),
                stdout_limit,
                stderr_limit,
                deadline,
            )
            .await
        } else {
            capture_control_output(command, Some(input), stdout_limit, stderr_limit, deadline).await
        }
    }

    #[tokio::test]
    async fn early_nonzero_refusal_preserves_status_and_complete_diagnostics() {
        for inherited in [false, true] {
            // Close input before producing more diagnostics than fit in an
            // ordinary pipe. Upload failure must not cancel either reader.
            let mut command = Command::new("sh");
            command.args(["-c", "exec 0<&-; head -c 131072 /dev/zero >&2; printf 'refused\\n'; printf 'invalid scale\\n' >&2; exit 73"]);
            let input = vec![b'x'; INPUT_SIZE];
            let output = capture(
                &mut command,
                &input,
                128,
                256 * 1024,
                Instant::now() + Duration::from_secs(10),
                inherited,
            )
            .await
            .expect("a complete nonzero refusal must survive BrokenPipe during upload");
            assert_eq!(output.status.code(), Some(73));
            assert_eq!(output.stdout, b"refused\n");
            let mut expected = vec![0; 131_072];
            expected.extend_from_slice(b"invalid scale\n");
            assert_eq!(output.stderr, expected);
        }
    }

    #[tokio::test]
    async fn incomplete_upload_never_accepts_a_successful_receipt() {
        for inherited in [false, true] {
            let mut command = Command::new("sh");
            command.args(["-c", "exec 0<&-; printf 'receipt\\n'; exit 0"]);
            let input = vec![b'x'; INPUT_SIZE];
            let error = capture(
                &mut command,
                &input,
                128,
                128,
                Instant::now() + Duration::from_secs(10),
                inherited,
            )
            .await
            .expect_err("successful output cannot repair an incomplete upload");
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        }
    }

    #[tokio::test]
    async fn early_refusal_does_not_bypass_either_output_bound() {
        for inherited in [false, true] {
            for script in [
                "exec 0<&-; head -c 65 /dev/zero; exit 73",
                "exec 0<&-; head -c 65 /dev/zero >&2; exit 73",
            ] {
                let mut command = Command::new("sh");
                command.args(["-c", script]);
                let input = vec![b'x'; INPUT_SIZE];
                let error = capture(
                    &mut command,
                    &input,
                    64,
                    64,
                    Instant::now() + Duration::from_secs(10),
                    inherited,
                )
                .await
                .expect_err("a failed upload cannot excuse truncated diagnostic evidence");
                assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn early_closed_input_retains_deadline_and_owned_child_cleanup() {
        use rustix::process::{Pid, PidfdFlags, Signal};
        use std::os::fd::{AsFd, OwnedFd};

        struct ExactChild(OwnedFd);
        impl Drop for ExactChild {
            fn drop(&mut self) {
                let _ = rustix::process::pidfd_send_signal(&self.0, Signal::KILL);
            }
        }

        for inherited in [false, true] {
            let directory = tempfile::tempdir().unwrap().keep();
            let ready = directory.join("ready");
            let child_ready = ready.clone();
            let task = tokio::spawn(async move {
                let mut command = Command::new("sh");
                command.args(["-c", "exec 0<&-; printf '%s\\n' \"$$\" > \"$1\"; printf 'refusal pending\\n' >&2; exec 1>&- 2>&-; exec sleep 60", "rch-refusal-deadline"])
                    .arg(child_ready);
                let input = vec![b'x'; INPUT_SIZE];
                capture(
                    &mut command,
                    &input,
                    128,
                    128,
                    Instant::now() + Duration::from_secs(3),
                    inherited,
                )
                .await
            });
            let pid = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if let Ok(contents) = std::fs::read_to_string(&ready)
                        && let Ok(pid) = contents.trim().parse::<i32>()
                    {
                        break Pid::from_raw(pid).unwrap();
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the real child must close stdin and start before its deadline");
            let child = ExactChild(rustix::process::pidfd_open(pid, PidfdFlags::empty()).unwrap());
            let error = task
                .await
                .unwrap()
                .expect_err("an unfinished refusal cannot outlive the capture budget");
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            let event = tokio::io::unix::AsyncFd::new(child.0.as_fd()).unwrap();
            let _ready = tokio::time::timeout(Duration::from_secs(3), event.readable())
                .await
                .expect("deadline expiry must still terminate the exact owned child")
                .unwrap();
        }
    }
}
