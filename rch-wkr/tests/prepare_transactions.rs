//! Real-worker preparation transactions, workspace invalidation, pnpm
//! workspaces, and output provenance tests on Linux; no network or actual npm
//! (unless opt-in `RCH_TEST_REAL_NPM=1` / `RCH_TEST_REAL_PNPM=1` is set).
//!
//! Test-owned managers record actual argv and enforce the command independently
//! specified by each scenario. Cargo lifecycle tests use a recording executable,
//! not a real Cargo installation or the production shim. Fixtures are retained;
//! teardown only stops worker processes created here and releases the bounded
//! test installers it launched.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, FileTimes, OpenOptions, Permissions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use rch_common::prepared_dependencies::PreparedDependencyAttestation;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{FlockOperation, flock};
use rustix::process::{Pid, PidfdFlags, Signal, getpgid, getppid, pidfd_open, pidfd_send_signal};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const WORKER: &str = env!("CARGO_BIN_EXE_rch-wkr");
const IDLE: &[u8] = b"RCH_PREPARE_V1:idle\n";
const RUNNING: &[u8] = b"RCH_PREPARE_V1:running\n";

const NPM: &str = r#"#!/bin/sh
set -eu
manager=${0##*/}
if [ "${1-}" = test ]; then
    if [ "${RCH_PREPARE_TEST_EXEC_TSC-}" = 1 ]; then
        exec tsc --noEmit
    fi
    if [ "${RCH_PREPARE_TEST_CARGO_LIFECYCLE-}" = 1 ]; then
        [ -f "$RCH_PREPARE_TEST_STATE/finished" ] || exit 95
        printf 'job\n' >> "$RCH_PREPARE_TEST_STATE/events"
    fi
    printf ran > "$RCH_PREPARE_TEST_STATE/user-command"
    exit 0
fi
# The worker pins npm's actual install root; validate that binding before
# recording the frozen/bootstrap plan shared by these transaction scenarios.
if [ "$manager" = npm ]; then
    [ "$#" -ge 3 ] && [ "$1" = --prefix ] && [ "$2" = "$PWD" ] || exit 97
    printf '%s' "$2" > "$RCH_PREPARE_TEST_STATE/npm-preparation-root"
    shift 2
fi
if [ "$manager" = pnpm ] && [ ! -e pnpm-workspace.yaml ]; then
    [ "$#" = 3 ] && [ "$3" = --ignore-workspace ] || exit 98
    printf '%s' "$PWD" > "$RCH_PREPARE_TEST_STATE/pnpm-preparation-root"
    set -- "$1" "$2"
fi
printf '%s\n' "$manager" "$#" "$@" >> "$RCH_PREPARE_TEST_STATE/argv"
printf '%s\n' "${PNPM_CONFIG_OPTIMISTIC_REPEAT_INSTALL-unset}" \
    "${pnpm_config_optimistic_repeat_install-unset}" "${PNPM_CONFIG_IGNORE_SCRIPTS-unset}" \
    > "$RCH_PREPARE_TEST_STATE/pnpm-environment"
[ "$manager" = "$RCH_PREPARE_EXPECT_MANAGER" ] || exit 93
case "$RCH_PREPARE_EXPECT_PLAN" in
    ci) [ "$#" = 1 ] && [ "$1" = ci ] || exit 90 ;;
    bootstrap) [ "$#" = 1 ] && [ "$1" = install ] || exit 90 ;;
    frozen) [ "$#" = 2 ] && [ "$1" = install ] && [ "$2" = --frozen-lockfile ] || exit 90 ;;
    *) exit 94 ;;
esac
printf 'install\n' >> "$RCH_PREPARE_TEST_STATE/events"
printf '%s\n' "$$" > "$RCH_PREPARE_TEST_STATE/started"
if [ "${RCH_PREPARE_TEST_CARGO_LIFECYCLE-}" = 1 ]; then
    printf '%s|%s\n' "${RCH_CARGO_WRAPPER_BYPASS-unset}" "${RCH_CARGO_WRAPPER_ORIGIN-unset}" > "$RCH_PREPARE_TEST_STATE/installer-env"
    cargo --version
    sh -c 'cargo build --features "native feature" --release'
fi
case "$RCH_PREPARE_TEST_MODE" in
    descendants)
        mkdir -p node_modules
        printf 'leader output\n' > node_modules/fixture-dependency
        # Even receipt-shaped installer output belongs only in the log.
        printf '{"version":1,"exit_code":0,"signal":null}\n'
        printf 'installer stderr before descendant completion\n' >&2
        printf '%s\n' "$PPID" > "$RCH_PREPARE_TEST_STATE/supervisor-pid"
        (
            printf ready > "$RCH_PREPARE_TEST_STATE/descendant-ready"
            n=0
            while [ ! -f "$RCH_PREPARE_TEST_STATE/release" ]; do
                n=$((n + 1))
                [ "$n" -lt 2000 ] || exit 91
                sleep 0.01
            done
            printf 'descendant output\n' > node_modules/fixture-dependency
            printf finished > "$RCH_PREPARE_TEST_STATE/descendant-finished"
        ) &
        printf '%s\n' "$!" > "$RCH_PREPARE_TEST_STATE/descendant-pid"
        n=0
        while [ ! -f "$RCH_PREPARE_TEST_STATE/release-leader" ]; do
            n=$((n + 1))
            [ "$n" -lt 2000 ] || exit 91
            sleep 0.01
        done
        exit "${RCH_PREPARE_TEST_LEADER_EXIT:-19}"
        ;;
    blocked)
        n=0
        while [ ! -f "$RCH_PREPARE_TEST_STATE/release" ]; do
            n=$((n + 1))
            [ "$n" -lt 2000 ] || exit 91
            sleep 0.01
        done
        ;;
    failure) exit 19 ;;
    timeout) exec sleep 30 ;;
    immediate) ;;
    *) exit 92 ;;
esac
mkdir -p node_modules
printf 'complete\n' > node_modules/fixture-dependency
if [ -n "${RCH_PREPARE_TEST_NEW_LOCK-}" ]; then
    printf 'generated by fixture\n' > "$RCH_PREPARE_TEST_NEW_LOCK"
fi
printf 'finished\n' > "$RCH_PREPARE_TEST_STATE/finished"
"#;

const CARGO: &str = r#"#!/bin/sh
set -eu
printf '%s\0' "${RCH_CARGO_WRAPPER_BYPASS-unset}" "${RCH_CARGO_WRAPPER_ORIGIN-unset}" "$#" "$@" >> "$RCH_PREPARE_TEST_STATE/cargo"
if [ "${RCH_CARGO_WRAPPER_BYPASS-}" != 1 ] || [ "${RCH_CARGO_WRAPPER_ORIGIN-}" != rch ]; then
    printf 'fixture Cargo: missing managed environment\n' >&2
    exit 96
fi
case "${1-}" in
    --version) printf 'cargo 1.99.0 (fixture)\n' ;;
    build)
        printf 'fixture native build stdout\n'
        printf 'fixture native build stderr\n' >&2
        exit "${RCH_PREPARE_TEST_CARGO_EXIT:-0}"
        ;;
    *) exit 97 ;;
esac
"#;

const EXTRA_OUTPUTS: &str = r#"
pwd > "$RCH_PREPARE_TEST_STATE/install-cwd"
mkdir -p node_modules/pkg/empty node_modules/.bin
printf 'module.exports = 1;\n' > node_modules/pkg/index.js
ln -s ../pkg/index.js node_modules/.bin/fixture-tool
if [ "${RCH_PROOF_WORKSPACE-}" = 1 ]; then
    mkdir -p packages/a/node_modules/member
    printf 'workspace dependency\n' > packages/a/node_modules/member/index.js
fi
if [ "${RCH_PROOF_MUTATE_SELECTED-}" = 1 ]; then
    printf 'changed selected bytes\n' > node_modules/pinned.txt
fi
if [ "${RCH_PROOF_ESCAPE-}" = 1 ]; then
    ln -s "$RCH_PROOF_OUTSIDE" node_modules/escaped
fi
"#;

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if let Ok(meta) = fs::metadata(&candidate)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            return Some(candidate);
        }
    }
    None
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

fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn eventually(mut predicate: impl FnMut() -> bool, message: &str) {
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        if predicate() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("{message}");
}

fn pidfd_exited(fd: &std::os::fd::OwnedFd, wait_ms: i64) -> bool {
    let mut fds = [PollFd::new(fd, PollFlags::IN)];
    let ts = Timespec {
        tv_sec: wait_ms / 1000,
        tv_nsec: (wait_ms % 1000) * 1_000_000,
    };
    poll(&mut fds, Some(&ts)).expect("poll pidfd") > 0
}

fn copy_tree_symlinks(src: &Path, dst: &Path) {
    let meta = fs::symlink_metadata(src).expect("lstat src");
    if meta.is_symlink() {
        let target = fs::read_link(src).expect("readlink");
        symlink(target, dst).expect("copy symlink");
    } else if meta.is_dir() {
        fs::create_dir(dst).expect("mkdir dst");
        for entry in fs::read_dir(src).expect("readdir src") {
            let entry = entry.expect("dir entry");
            copy_tree_symlinks(&entry.path(), &dst.join(entry.file_name()));
        }
    } else {
        fs::copy(src, dst).expect("copy file");
        let _ = fs::set_permissions(dst, meta.permissions());
    }
}

struct SpawnedWorker {
    child: Child,
    out_thread: Option<std::thread::JoinHandle<Vec<u8>>>,
    err_thread: Option<std::thread::JoinHandle<Vec<u8>>>,
    reaped: bool,
}

impl SpawnedWorker {
    fn from_child(mut child: Child) -> Self {
        let mut stdout = child.stdout.take().expect("stdout pipe");
        let mut stderr = child.stderr.take().expect("stderr pipe");
        let out_thread = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout.read_to_end(&mut buf);
            buf
        });
        let err_thread = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stderr.read_to_end(&mut buf);
            buf
        });
        Self {
            child,
            out_thread: Some(out_thread),
            err_thread: Some(err_thread),
            reaped: false,
        }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn is_running(&mut self) -> bool {
        self.child.try_wait().expect("poll worker").is_none()
    }

    fn assert_stays_running(&mut self, dur: Duration, msg: &str) {
        let deadline = Instant::now() + dur;
        while Instant::now() < deadline {
            assert!(self.is_running(), "{msg}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn kill_and_wait(&mut self) {
        if !self.reaped {
            if self.child.try_wait().ok().flatten().is_none() {
                let _ = self.child.kill();
            }
            let _ = self.child.wait();
            self.reaped = true;
        }
    }

    fn wait_output(&mut self, timeout: Duration) -> (i32, Vec<u8>, Vec<u8>) {
        let deadline = Instant::now() + timeout;
        let status = loop {
            if let Some(st) = self.child.try_wait().expect("poll worker") {
                self.reaped = true;
                break st;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                self.reaped = true;
                let out = self
                    .out_thread
                    .take()
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                let err = self
                    .err_thread
                    .take()
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                panic!(
                    "worker timed out after {timeout:?}\nstdout={}\nstderr={}",
                    String::from_utf8_lossy(&out),
                    String::from_utf8_lossy(&err),
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let out = self
            .out_thread
            .take()
            .map(|h| h.join().expect("join stdout"))
            .unwrap_or_default();
        let err = self
            .err_thread
            .take()
            .map(|h| h.join().expect("join stderr"))
            .unwrap_or_default();
        (status.code().unwrap_or(-1), out, err)
    }
}

impl Drop for SpawnedWorker {
    fn drop(&mut self) {
        self.kill_and_wait();
        if let Some(h) = self.out_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.err_thread.take() {
            let _ = h.join();
        }
    }
}

struct StartOpts<'a> {
    mode: &'a str,
    execute: bool,
    runtime: &'a str,
    manager: &'a str,
    plan: &'a str,
    new_lock: &'a str,
    guarded: bool,
    command: Option<&'a str>,
    extra_env: Vec<(&'a str, String)>,
    prepare_options: Vec<String>,
}

impl<'a> StartOpts<'a> {
    fn defaults() -> Self {
        Self {
            mode: "immediate",
            execute: false,
            runtime: "node",
            manager: "npm",
            plan: "ci",
            new_lock: "",
            guarded: true,
            command: None,
            extra_env: Vec::new(),
            prepare_options: Vec::new(),
        }
    }
}

struct PrepareFixture {
    root: PathBuf,
    bin: PathBuf,
    home: PathBuf,
    states: Vec<PathBuf>,
}

impl PrepareFixture {
    fn new(with_extra_outputs: bool) -> Self {
        let dir = tempfile::Builder::new()
            .prefix("rch-prepare-transactions-")
            .disable_cleanup(true)
            .tempdir()
            .expect("create prepare fixture");
        let root = dir.path().to_path_buf();
        let bin = root.join("bin");
        let home = root.join("home");
        fs::create_dir(&bin).unwrap();
        fs::create_dir(&home).unwrap();
        // Never fall through to a machine's real manager, registry, or user config.
        let tools: &[&str] = if with_extra_outputs {
            &["sh", "mkdir", "sleep", "head", "od", "ln"]
        } else {
            &["sh", "mkdir", "sleep", "head", "od"]
        };
        for name in tools {
            let executable = find_in_path(name)
                .unwrap_or_else(|| panic!("required fixture tool {name} not on PATH"));
            symlink(executable, bin.join(name)).expect("symlink tool");
        }
        let manager_body = if with_extra_outputs {
            format!("{NPM}{EXTRA_OUTPUTS}")
        } else {
            NPM.to_owned()
        };
        for name in ["npm", "bun", "pnpm", "yarn"] {
            let manager = bin.join(name);
            fs::write(&manager, &manager_body).unwrap();
            fs::set_permissions(&manager, Permissions::from_mode(0o700)).unwrap();
        }
        let cargo = bin.join("cargo");
        fs::write(&cargo, CARGO).unwrap();
        fs::set_permissions(&cargo, Permissions::from_mode(0o700)).unwrap();
        let tsc = bin.join("tsc");
        fs::write(
            &tsc,
            "#!/bin/sh\nprintf ran > \"$RCH_PREPARE_TEST_STATE/user-command\"\n",
        )
        .unwrap();
        fs::set_permissions(&tsc, Permissions::from_mode(0o700)).unwrap();
        Self {
            root,
            bin,
            home,
            states: Vec::new(),
        }
    }

    fn project(&mut self, name: &str, lock: Option<&str>) -> (PathBuf, PathBuf) {
        let project = self.root.join(name);
        let state = self.root.join(format!("{name}-state"));
        fs::create_dir(&project).unwrap();
        fs::create_dir(&state).unwrap();
        fs::write(
            project.join("package.json"),
            "{\"name\":\"fixture\",\"version\":\"1.0.0\"}\n",
        )
        .unwrap();
        if let Some(lock_name) = lock {
            fs::write(project.join(lock_name), "{\"lockfileVersion\":3}\n").unwrap();
        }
        self.states.push(state.clone());
        (project, state)
    }

    fn start(&self, project: &Path, state: &Path, opts: StartOpts<'_>) -> SpawnedWorker {
        let user_command = opts.command.unwrap_or(if opts.runtime == "bun" {
            "bun test"
        } else {
            "tsc --noEmit"
        });
        let mut args: Vec<String> = if opts.execute {
            vec![
                "execute".into(),
                "--workdir".into(),
                project.to_string_lossy().into_owned(),
                "--command".into(),
                user_command.into(),
            ]
        } else {
            vec![
                "prepare".into(),
                "--project".into(),
                project.to_string_lossy().into_owned(),
                "--runtime".into(),
                opts.runtime.into(),
            ]
        };
        if !opts.execute {
            args.extend(opts.prepare_options);
        }
        if opts.execute && opts.guarded {
            args.extend([
                "--disk-budget-bytes".into(),
                (8_u64 << 20).to_string(),
                "--disk-min-free-bytes".into(),
                (1_u64 << 20).to_string(),
            ]);
        }
        let mut env: BTreeMap<String, String> = BTreeMap::from([
            ("PATH".into(), self.bin.to_string_lossy().into_owned()),
            ("HOME".into(), self.home.to_string_lossy().into_owned()),
            ("LC_ALL".into(), "C".into()),
            (
                "XDG_CACHE_HOME".into(),
                self.home.join(".cache").to_string_lossy().into_owned(),
            ),
            (
                "XDG_CONFIG_HOME".into(),
                self.home.join(".config").to_string_lossy().into_owned(),
            ),
            (
                "XDG_STATE_HOME".into(),
                self.home
                    .join(".local/state")
                    .to_string_lossy()
                    .into_owned(),
            ),
            ("TOKIO_WORKER_THREADS".into(), "2".into()),
            (
                "RCH_PREPARE_INSTALL_TIMEOUT_SECS".into(),
                if opts.mode == "timeout" { "1" } else { "20" }.into(),
            ),
            (
                "RCH_PREPARE_TEST_STATE".into(),
                state.to_string_lossy().into_owned(),
            ),
            ("RCH_PREPARE_TEST_MODE".into(), opts.mode.into()),
            ("RCH_PREPARE_EXPECT_MANAGER".into(), opts.manager.into()),
            ("RCH_PREPARE_EXPECT_PLAN".into(), opts.plan.into()),
            ("RCH_PREPARE_TEST_NEW_LOCK".into(), opts.new_lock.into()),
            // A private disk and CPU ledger (honoured by debug builds). The
            // UID-wide one holds a shared worker's real build reservations;
            // on hz3 they refused this fixture's 8 MiB execute at admission
            // with 47.5 GB free.
            (
                rch_common::testing::injection::RCH_DISK_SUPERVISOR_INJECT_REGISTRY.into(),
                self.root
                    .join("disk-registry")
                    .to_string_lossy()
                    .into_owned(),
            ),
        ]);
        for (k, v) in opts.extra_env {
            env.insert(k.to_owned(), v);
        }
        let child = Command::new(WORKER)
            .args(&args)
            .env_clear()
            .envs(&env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn rch-wkr");
        SpawnedWorker::from_child(child)
    }

    fn report(&self, mut worker: SpawnedWorker, expected_code: i32) -> Value {
        let (code, stdout, stderr) = worker.wait_output(Duration::from_secs(8));
        assert_eq!(
            code,
            expected_code,
            "stdout={}\nstderr={}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr),
        );
        serde_json::from_slice(&stdout).expect("parse prepare report json")
    }

    fn journals(&self) -> Vec<PathBuf> {
        let dir = self.home.join(".cache/rch/prepare-transactions");
        let Ok(entries) = fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut out: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("lock"))
            .collect();
        out.sort();
        out
    }

    fn completed_records(&self) -> Vec<PathBuf> {
        let dir = self.home.join(".cache/rch/prepare-transactions");
        let Ok(entries) = fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut out: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".outputs-v1.json"))
            })
            .collect();
        out.sort();
        out
    }

    fn events(&self, state: &Path) -> Vec<String> {
        fs::read_to_string(state.join("events"))
            .map(|s| s.lines().map(ToOwned::to_owned).collect())
            .unwrap_or_default()
    }

    fn invocations(&self, state: &Path) -> Vec<String> {
        fs::read_to_string(state.join("argv"))
            .map(|s| s.lines().map(ToOwned::to_owned).collect())
            .unwrap_or_default()
    }

    fn release_installer_leader(&self, worker: &SpawnedWorker, state: &Path) {
        eventually(
            || state.join("descendant-pid").exists() && state.join("descendant-ready").exists(),
            "installer descendant did not start",
        );
        let leader: i32 = fs::read_to_string(state.join("started"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let supervisor: i32 = fs::read_to_string(state.join("supervisor-pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let descendant: i32 = fs::read_to_string(state.join("descendant-pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let group = getpgid(Some(Pid::from_raw(worker.pid() as i32).unwrap())).unwrap();
        assert_eq!(
            getpgid(Some(Pid::from_raw(supervisor).unwrap())).unwrap(),
            group,
            "helper must remain inside the outer job group"
        );
        assert_eq!(
            getpgid(Some(Pid::from_raw(leader).unwrap())).unwrap(),
            group,
            "installer must remain inside the outer job group"
        );
        assert_eq!(
            getpgid(Some(Pid::from_raw(descendant).unwrap())).unwrap(),
            group,
            "lifecycle writer must remain inside the outer job group"
        );
        let descriptor = pidfd_open(Pid::from_raw(leader).unwrap(), PidfdFlags::empty()).unwrap();
        fs::write(state.join("release-leader"), "release\n").unwrap();
        assert!(
            pidfd_exited(&descriptor, 3000),
            "installer leader did not exit"
        );
    }

    fn assert_cargo_lifecycle(&self, project: &Path, state: &Path) {
        assert_eq!(
            fs::read_to_string(state.join("installer-env")).unwrap(),
            "1|rch\n"
        );
        let cargo_raw = fs::read(state.join("cargo")).unwrap();
        let fields: Vec<&[u8]> = cargo_raw.split(|&b| b == 0).collect();
        assert_eq!(
            fields,
            vec![
                b"1".as_slice(),
                b"rch",
                b"1",
                b"--version",
                b"1",
                b"rch",
                b"4",
                b"build",
                b"--features",
                b"native feature",
                b"--release",
                b"",
            ]
        );
        let logs: Vec<PathBuf> = fs::read_dir(project.join(".rch_prepare_logs"))
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("prepare_") && n.ends_with(".log"))
            })
            .collect();
        assert_eq!(logs.len(), 1);
        assert_eq!(
            fs::read_to_string(&logs[0]).unwrap(),
            "cargo 1.99.0 (fixture)\nfixture native build stdout\nfixture native build stderr\n"
        );
    }

    fn proof_environment(
        &self,
        state: &Path,
        manager: &str,
        install_mode: &str,
        extra_env: &[(&str, String)],
    ) -> BTreeMap<String, String> {
        let mut env = BTreeMap::from([
            ("PATH".into(), self.bin.to_string_lossy().into_owned()),
            ("HOME".into(), self.home.to_string_lossy().into_owned()),
            ("LC_ALL".into(), "C".into()),
            (
                "XDG_CACHE_HOME".into(),
                self.home.join(".cache").to_string_lossy().into_owned(),
            ),
            (
                "XDG_CONFIG_HOME".into(),
                self.home.join(".config").to_string_lossy().into_owned(),
            ),
            (
                "XDG_STATE_HOME".into(),
                self.home
                    .join(".local/state")
                    .to_string_lossy()
                    .into_owned(),
            ),
            ("TOKIO_WORKER_THREADS".into(), "2".into()),
            ("RCH_PREPARE_INSTALL_TIMEOUT_SECS".into(), "20".into()),
            (
                "RCH_PREPARE_TEST_STATE".into(),
                state.to_string_lossy().into_owned(),
            ),
            ("RCH_PREPARE_TEST_MODE".into(), install_mode.into()),
            ("RCH_PREPARE_EXPECT_MANAGER".into(), manager.into()),
            (
                "RCH_PREPARE_EXPECT_PLAN".into(),
                if manager == "npm" { "ci" } else { "frozen" }.into(),
            ),
            ("RCH_PREPARE_TEST_NEW_LOCK".into(), String::new()),
        ]);
        for (k, v) in extra_env {
            env.insert((*k).to_owned(), v.clone());
        }
        env
    }

    fn request(
        &self,
        project: &Path,
        paths: &[&str],
        source: Option<&Path>,
        preparation: Option<&Path>,
        attempt: &str,
    ) -> Value {
        let inputs = preparation.unwrap_or(project);
        let source = source.unwrap_or(inputs);
        let mut files: Vec<Value> = Vec::new();
        let mut directories: BTreeSet<String> = BTreeSet::new();
        let rel_prefix = project.strip_prefix(source).expect("project under source");
        let prefix = if rel_prefix.as_os_str().is_empty() {
            String::new()
        } else {
            rel_prefix.to_string_lossy().into_owned()
        };
        for project_path in paths {
            let path = inputs.join(project_path);
            let relative = path
                .strip_prefix(source)
                .expect("file under source")
                .to_string_lossy()
                .into_owned();
            let meta = fs::symlink_metadata(&path).expect("lstat input");
            let (kind, data, executable, symlink_target) = if meta.is_symlink() {
                let target = fs::read_link(&path)
                    .expect("readlink")
                    .to_string_lossy()
                    .into_owned();
                let bytes = target.as_bytes().to_vec();
                ("symlink", bytes, false, Value::String(target))
            } else {
                let bytes = fs::read(&path).expect("read input");
                ("regular", bytes, (meta.mode() & 0o111) != 0, Value::Null)
            };
            files.push(json!({
                "path": relative,
                "kind": kind,
                "sha256": sha256_hex(&data),
                "byte_count": data.len(),
                "executable": executable,
                "symlink_target": symlink_target,
            }));
            let mut parent = Path::new(&relative).parent();
            while let Some(p) = parent {
                if p.as_os_str().is_empty() {
                    break;
                }
                directories.insert(p.to_string_lossy().into_owned());
                parent = p.parent();
            }
        }
        if !prefix.is_empty() {
            let mut inv = Some(Path::new(prefix.as_str()));
            while let Some(p) = inv {
                if p.as_os_str().is_empty() {
                    break;
                }
                directories.insert(p.to_string_lossy().into_owned());
                inv = p.parent();
            }
        }
        files.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
        let mut req = json!({
            "schema_version": 1,
            "attempt_id": attempt,
            "source_owner": "12345678-1234-1234-1234-123456789abc",
            "build_id": "12345",
            "command_sha256": "a".repeat(64),
            "source_content_root": "b".repeat(64),
            "source_root": source.to_string_lossy(),
            "project_relative": prefix,
            "files": files,
            "directories": directories.into_iter().collect::<Vec<_>>(),
        });
        if let Some(prep) = preparation {
            let rel = prep
                .strip_prefix(source)
                .expect("prep under source")
                .to_string_lossy()
                .into_owned();
            req["preparation_relative"] = Value::String(rel);
        }
        req
    }

    #[allow(clippy::too_many_arguments)]
    fn proof(
        &self,
        project: &Path,
        state: &Path,
        request: &Value,
        mode: &str,
        manager: &str,
        runtime: &str,
        install_mode: &str,
        extra_env: &[(&str, String)],
    ) -> SpawnedWorker {
        let env = self.proof_environment(state, manager, install_mode, extra_env);
        let mut child = Command::new(WORKER)
            .args([
                "prepare-proof",
                "--mode",
                mode,
                "--project",
                project.to_str().unwrap(),
                "--runtime",
                runtime,
            ])
            .env_clear()
            .envs(&env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn prepare-proof");
        {
            let mut stdin = child.stdin.take().expect("stdin");
            stdin
                .write_all(serde_json::to_string(request).unwrap().as_bytes())
                .expect("write proof request");
        }
        SpawnedWorker::from_child(child)
    }

    #[allow(clippy::too_many_arguments)]
    fn verify(
        &self,
        project: &Path,
        state: &Path,
        attestation_raw: &[u8],
        attestation: &Value,
        invocation: Option<&str>,
        cwd: Option<&Path>,
        runtime: &str,
        extra_env: &[(&str, String)],
    ) -> SpawnedWorker {
        let digest = blake3::hash(attestation_raw).to_hex().to_string();
        let mut args = vec![
            "prepare-proof".to_owned(),
            "--mode".to_owned(),
            "verify".to_owned(),
            "--project".to_owned(),
            project.to_string_lossy().into_owned(),
            "--runtime".to_owned(),
            runtime.to_owned(),
            "--expected-request-digest".to_owned(),
            attestation["request_digest"].as_str().unwrap().to_owned(),
            "--expected-attestation-digest".to_owned(),
            digest,
        ];
        if let Some(inv) = invocation {
            args.push("--invocation-project".to_owned());
            args.push(inv.to_owned());
        }
        let env = self.proof_environment(state, "npm", "immediate", extra_env);
        let mut cmd = Command::new(WORKER);
        cmd.args(&args)
            .env_clear()
            .envs(&env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        SpawnedWorker::from_child(cmd.spawn().expect("spawn prepare-proof verify"))
    }

    fn assert_verified(&self, mut worker: SpawnedWorker) {
        let (code, stdout, stderr) = worker.wait_output(Duration::from_secs(8));
        assert_eq!(
            code,
            0,
            "stdout={}\nstderr={}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr),
        );
        assert_eq!(stdout, b"RCH_PREPARED_DEPENDENCIES_VERIFIED\n");
    }

    fn accepted_raw(&self, mut worker: SpawnedWorker, check_attestation: bool) -> (Vec<u8>, Value) {
        let (code, stdout, stderr) = worker.wait_output(Duration::from_secs(8));
        assert_eq!(
            code,
            0,
            "stdout={}\nstderr={}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr),
        );
        let raw = stdout
            .strip_suffix(b"\n")
            .expect("accepted proof must end with newline")
            .to_vec();
        if check_attestation {
            let typed: PreparedDependencyAttestation =
                serde_json::from_slice(&raw).expect("parse typed attestation");
            assert_eq!(
                serde_json::to_vec(&typed).unwrap(),
                raw,
                "canonical framing mismatch"
            );
        }
        let val: Value = serde_json::from_slice(&raw).expect("parse accepted json");
        (raw, val)
    }

    fn refused(&self, mut worker: SpawnedWorker, reason: Option<&str>) -> Vec<u8> {
        let (code, stdout, stderr) = worker.wait_output(Duration::from_secs(8));
        assert_ne!(
            code,
            0,
            "expected refusal: stdout={}\nstderr={}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr),
        );
        assert!(
            stdout.is_empty(),
            "refusal must not publish partial success JSON: {}",
            String::from_utf8_lossy(&stdout)
        );
        if let Some(expected) = reason {
            let err_str = String::from_utf8_lossy(&stderr);
            assert!(
                err_str.contains(expected),
                "expected {expected:?} in stderr={err_str}"
            );
        }
        stderr
    }
}

impl Drop for PrepareFixture {
    fn drop(&mut self) {
        for state in &self.states {
            let _ = fs::write(state.join("release"), b"release\n");
            let _ = fs::write(state.join("release-leader"), b"release\n");
        }
    }
}

fn run_checked(argv: &[&str], cwd: &Path, env: &BTreeMap<String, String>, expected: i32) -> Output {
    let output = Command::new(argv[0])
        .args(&argv[1..])
        .current_dir(cwd)
        .env_clear()
        .envs(env)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("run {argv:?}: {e}"));
    assert_eq!(
        output.status.code(),
        Some(expected),
        "argv={argv:?}\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    output
}

mod transactions {
    use super::*;

    #[test]
    fn installer_exit_waits_for_descendants_before_success_or_retry() {
        let mut f = PrepareFixture::new(false);
        for code in [0_i32, 19] {
            let (project, state) =
                f.project(&format!("descendant-{code}"), Some("package-lock.json"));
            let previous_journals: BTreeSet<PathBuf> = f.journals().into_iter().collect();
            let mut child = f.start(
                &project,
                &state,
                StartOpts {
                    mode: "descendants",
                    extra_env: vec![("RCH_PREPARE_TEST_LEADER_EXIT", code.to_string())],
                    ..StartOpts::defaults()
                },
            );
            f.release_installer_leader(&child, &state);
            let new_journals: Vec<PathBuf> = f
                .journals()
                .into_iter()
                .filter(|j| !previous_journals.contains(j))
                .collect();
            assert_eq!(new_journals.len(), 1);
            let journal = &new_journals[0];
            child.assert_stays_running(
                Duration::from_millis(200),
                "foreground exit must not release a live dependency writer",
            );
            assert_eq!(fs::read(journal).unwrap(), RUNNING);
            assert!(!project.join(".rch_dep_fingerprint.json").exists());
            fs::write(state.join("release"), "release\n").unwrap();

            let report = f.report(child, if code == 0 { 0 } else { 1 });
            assert_eq!(
                report["action"].as_str(),
                Some(if code == 0 { "Installed" } else { "Failed" })
            );
            assert!(state.join("descendant-finished").is_file());
            let dependency = project.join("node_modules/fixture-dependency");
            assert_eq!(
                fs::read_to_string(&dependency).unwrap(),
                "descendant output\n"
            );
            assert_eq!(fs::read(journal).unwrap(), IDLE);
            let log = fs::read_to_string(report["install_log_path"].as_str().unwrap()).unwrap();
            assert!(log.contains("{\"version\":1,\"exit_code\":0,\"signal\":null}"));
            assert!(log.contains("installer stderr before descendant completion"));
            if code != 0 {
                assert!(!project.join(".rch_dep_fingerprint.json").exists());
                assert_eq!(
                    f.report(f.start(&project, &state, StartOpts::defaults()), 0)["action"],
                    "Installed"
                );
            }
            assert_eq!(
                f.report(f.start(&project, &state, StartOpts::defaults()), 0)["action"],
                "Skipped"
            );
            assert_eq!(
                fs::read_to_string(&dependency).unwrap(),
                if code == 0 {
                    "descendant output\n"
                } else {
                    "complete\n"
                }
            );
        }
    }

    #[test]
    fn manager_rewrite_with_unchanged_path_invalidates_prepared_dependencies() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = f.project("manager-generation", Some("package-lock.json"));
        let first = f.report(f.start(&project, &state, StartOpts::defaults()), 0);
        assert_eq!(first["action"], "Installed");
        assert_eq!(
            f.report(f.start(&project, &state, StartOpts::defaults()), 0)["action"],
            "Skipped"
        );
        let manager = f.bin.join("npm");
        let meta = fs::metadata(&manager).unwrap();
        let times = FileTimes::new()
            .set_accessed(meta.accessed().unwrap())
            .set_modified(meta.modified().unwrap());
        fs::write(
            &manager,
            format!("{NPM}\nprintf upgraded > node_modules/manager-generation\n"),
        )
        .unwrap();
        OpenOptions::new()
            .write(true)
            .open(&manager)
            .unwrap()
            .set_times(times)
            .unwrap();
        let refreshed = f.report(f.start(&project, &state, StartOpts::defaults()), 0);
        assert_eq!(refreshed["action"], "Installed");
        assert_ne!(
            refreshed["fingerprint"]["hash"],
            first["fingerprint"]["hash"]
        );
        assert_eq!(
            refreshed["fingerprint_changed_from"],
            first["fingerprint"]["hash"]
        );
        assert_eq!(
            fs::read_to_string(project.join("node_modules/manager-generation")).unwrap(),
            "upgraded"
        );
        assert_eq!(f.events(&state), vec!["install", "install"]);
        assert_eq!(
            f.report(f.start(&project, &state, StartOpts::defaults()), 0)["action"],
            "Skipped"
        );
    }

    #[test]
    fn supervisor_crash_cannot_certify_a_failed_install() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = f.project("supervisor-crash", Some("package-lock.json"));
        let child = f.start(
            &project,
            &state,
            StartOpts {
                mode: "descendants",
                ..StartOpts::defaults()
            },
        );
        eventually(
            || state.join("descendant-ready").exists(),
            "installer descendant did not start",
        );
        let supervisor: i32 = fs::read_to_string(state.join("supervisor-pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let fd = pidfd_open(Pid::from_raw(supervisor).unwrap(), PidfdFlags::empty()).unwrap();
        pidfd_send_signal(&fd, Signal::KILL).unwrap();
        assert_eq!(f.report(child, 1)["action"], "Failed");
        let journals = f.journals();
        assert_eq!(journals.len(), 1);
        assert_eq!(fs::read(&journals[0]).unwrap(), RUNNING);
        assert!(!project.join(".rch_dep_fingerprint.json").exists());
        assert_eq!(
            f.report(f.start(&project, &state, StartOpts::defaults()), 1)["action"],
            "Failed"
        );
        assert_eq!(f.events(&state), vec!["install"]);
        fs::write(state.join("release-leader"), "release\n").unwrap();
        fs::write(state.join("release"), "release\n").unwrap();
        eventually(
            || state.join("descendant-finished").exists(),
            "released fixture descendant did not finish",
        );
        assert_eq!(fs::read(&journals[0]).unwrap(), RUNNING);
    }

    #[test]
    fn descendant_timeout_retains_the_unconfirmed_transaction() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = f.project("descendant-timeout", Some("package-lock.json"));
        let child = f.start(
            &project,
            &state,
            StartOpts {
                mode: "descendants",
                extra_env: vec![
                    ("RCH_PREPARE_TEST_LEADER_EXIT", "0".into()),
                    ("RCH_PREPARE_INSTALL_TIMEOUT_SECS", "1".into()),
                ],
                ..StartOpts::defaults()
            },
        );
        f.release_installer_leader(&child, &state);
        assert_eq!(f.report(child, 2)["action"], "Timeout");
        let journals = f.journals();
        assert_eq!(journals.len(), 1);
        assert_eq!(fs::read(&journals[0]).unwrap(), RUNNING);
        assert!(!project.join(".rch_dep_fingerprint.json").exists());
        assert_eq!(
            f.report(f.start(&project, &state, StartOpts::defaults()), 1)["action"],
            "Failed"
        );
        assert_eq!(f.events(&state), vec!["install"]);
        fs::write(state.join("release"), "release\n").unwrap();
        eventually(
            || state.join("descendant-finished").exists(),
            "released fixture descendant did not finish",
        );
        assert_eq!(fs::read(&journals[0]).unwrap(), RUNNING);
    }

    #[test]
    fn install_timeout_stops_foreground_manager_and_retains_fence() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = f.project("foreground-timeout", Some("package-lock.json"));
        let child = f.start(
            &project,
            &state,
            StartOpts {
                mode: "blocked",
                extra_env: vec![("RCH_PREPARE_INSTALL_TIMEOUT_SECS", "1".into())],
                ..StartOpts::defaults()
            },
        );
        eventually(|| state.join("started").exists(), "installer did not start");
        let pid: i32 = fs::read_to_string(state.join("started"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let fd = pidfd_open(Pid::from_raw(pid).unwrap(), PidfdFlags::empty()).unwrap();
        assert_eq!(f.report(child, 2)["action"], "Timeout");
        assert!(
            pidfd_exited(&fd, 3000),
            "timed-out foreground manager remained alive"
        );
        let journals = f.journals();
        assert_eq!(journals.len(), 1);
        assert_eq!(fs::read(&journals[0]).unwrap(), RUNNING);
        assert!(!state.join("finished").exists());
        assert!(!project.join(".rch_dep_fingerprint.json").exists());
        assert_eq!(
            f.report(f.start(&project, &state, StartOpts::defaults()), 1)["action"],
            "Failed"
        );
        assert_eq!(f.events(&state), vec!["install"]);
    }

    #[test]
    fn installer_exec_refuses_a_changed_supervisor_before_running_manager() {
        let mut f = PrepareFixture::new(false);
        let (_, state) = f.project("wrong-supervisor", Some("package-lock.json"));
        let manager = f.bin.join("launch-probe");
        fs::write(
            &manager,
            "#!/bin/sh\nprintf ran > \"$RCH_PREPARE_TEST_STATE/launcher-ran\"\n",
        )
        .unwrap();
        fs::set_permissions(&manager, Permissions::from_mode(0o700)).unwrap();
        let ppid = getppid().map(|p| p.as_raw_nonzero().get()).unwrap_or(1);
        let res = Command::new(WORKER)
            .args([
                "prepare-installer",
                "--supervisor-pid",
                &ppid.to_string(),
                "--",
                manager.to_str().unwrap(),
            ])
            .env_clear()
            .env("PATH", &f.bin)
            .env("RCH_PREPARE_TEST_STATE", &state)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_ne!(res.status.code(), Some(0), "{res:?}");
        assert!(
            String::from_utf8_lossy(&res.stderr)
                .contains("installer supervisor is no longer the parent")
        );
        assert!(!state.join("launcher-ran").exists());
    }

    #[test]
    fn bun_cache_miss_reports_install_outcomes_with_logs_and_fingerprints() {
        let mut f = PrepareFixture::new(false);
        for (mode, code, action) in [
            ("immediate", 0, "Installed"),
            ("failure", 1, "Failed"),
            ("blocked", 2, "Timeout"),
        ] {
            let (project, state) = f.project(&format!("bun-cache-miss-{mode}"), Some("bun.lockb"));
            let stamp = project.join(".rch_dep_fingerprint.json");
            assert!(!stamp.exists());
            let report = f.report(
                f.start(
                    &project,
                    &state,
                    StartOpts {
                        mode,
                        runtime: "bun",
                        manager: "bun",
                        plan: "frozen",
                        extra_env: vec![("RCH_PREPARE_INSTALL_TIMEOUT_SECS", "1".into())],
                        ..StartOpts::defaults()
                    },
                ),
                code,
            );
            assert_eq!(report["action"], action);
            assert!(!report["fingerprint"].is_null());
            assert!(Path::new(report["install_log_path"].as_str().unwrap()).is_file());
            assert_eq!(
                f.invocations(&state),
                vec!["bun", "2", "install", "--frozen-lockfile"]
            );
            if action == "Installed" {
                assert!(project.join("node_modules").is_dir());
                let stamp_json: Value =
                    serde_json::from_str(&fs::read_to_string(&stamp).unwrap()).unwrap();
                assert_eq!(stamp_json["hash"], report["fingerprint"]["hash"]);
            } else {
                assert!(!stamp.exists());
            }
        }
    }

    #[test]
    fn prepare_and_unguarded_execute_manage_installer_cargo_descendants() {
        let mut f = PrepareFixture::new(false);
        let marker_cases: [(&str, Vec<(&str, &str)>); 3] = [
            ("absent", vec![]),
            ("unpaired", vec![("RCH_CARGO_WRAPPER_BYPASS", "1")]),
            (
                "conflicting",
                vec![
                    ("RCH_CARGO_WRAPPER_BYPASS", "0"),
                    ("RCH_CARGO_WRAPPER_ORIGIN", "caller"),
                    ("RCH_REQUIRE_REMOTE", "1"),
                ],
            ),
        ];
        for execute in [false, true] {
            for (name, markers) in &marker_cases {
                let (project, state) = f.project(
                    &format!("lifecycle-{execute}-{name}"),
                    Some("package-lock.json"),
                );
                let mut extra_env = vec![("RCH_PREPARE_TEST_CARGO_LIFECYCLE", "1".to_owned())];
                extra_env.extend(markers.iter().map(|&(k, v)| (k, v.to_owned())));
                let mut child = f.start(
                    &project,
                    &state,
                    StartOpts {
                        execute,
                        guarded: false,
                        command: Some("npm test"),
                        extra_env,
                        ..StartOpts::defaults()
                    },
                );
                if execute {
                    let (code, stdout, stderr) = child.wait_output(Duration::from_secs(8));
                    assert_eq!(
                        code,
                        0,
                        "stdout={}\nstderr={}",
                        String::from_utf8_lossy(&stdout),
                        String::from_utf8_lossy(&stderr),
                    );
                    assert!(stdout.is_empty(), "installer output stays in its log");
                    assert_eq!(
                        fs::read_to_string(state.join("user-command")).unwrap(),
                        "ran"
                    );
                } else {
                    assert_eq!(f.report(child, 0)["action"], "Installed");
                    assert!(!state.join("user-command").exists());
                }
                assert!(!project.join(".rch-run").exists());
                assert_eq!(f.invocations(&state), vec!["npm", "1", "ci"]);
                assert_eq!(
                    f.events(&state),
                    if execute {
                        vec!["install", "job"]
                    } else {
                        vec!["install"]
                    }
                );
                f.assert_cargo_lifecycle(&project, &state);
            }
        }
    }

    #[test]
    fn lifecycle_install_failure_never_launches_unguarded_job() {
        let mut f = PrepareFixture::new(false);
        for execute in [false, true] {
            for failure in ["installer", "cargo"] {
                let (project, state) = f.project(
                    &format!("lifecycle-failed-{execute}-{failure}"),
                    Some("package-lock.json"),
                );
                let mut child = f.start(
                    &project,
                    &state,
                    StartOpts {
                        mode: if failure == "installer" {
                            "failure"
                        } else {
                            "immediate"
                        },
                        execute,
                        guarded: false,
                        command: Some("npm test"),
                        extra_env: vec![
                            ("RCH_PREPARE_TEST_CARGO_LIFECYCLE", "1".into()),
                            ("RCH_CARGO_WRAPPER_BYPASS", "1".into()),
                            (
                                "RCH_PREPARE_TEST_CARGO_EXIT",
                                if failure == "cargo" { "101" } else { "0" }.into(),
                            ),
                        ],
                        ..StartOpts::defaults()
                    },
                );
                if execute {
                    let (code, stdout, stderr) = child.wait_output(Duration::from_secs(8));
                    assert_eq!(
                        code,
                        121,
                        "stdout={}\nstderr={}",
                        String::from_utf8_lossy(&stdout),
                        String::from_utf8_lossy(&stderr),
                    );
                    assert!(String::from_utf8_lossy(&stderr).contains("the command was not run"));
                } else {
                    assert_eq!(f.report(child, 1)["action"], "Failed");
                }
                assert!(!state.join("user-command").exists());
                assert!(!state.join("finished").exists());
                assert!(!project.join(".rch_dep_fingerprint.json").exists());
                assert!(!project.join(".rch-run").exists());
                assert_eq!(f.invocations(&state), vec!["npm", "1", "ci"]);
                assert_eq!(f.events(&state), vec!["install"]);
                f.assert_cargo_lifecycle(&project, &state);
            }
        }
    }

    #[test]
    fn npm_bootstrap_creates_a_lock_then_reuses_the_completed_install() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = f.project("npm-bootstrap", None);
        let original = fs::read(project.join("package.json")).unwrap();
        let report = f.report(
            f.start(
                &project,
                &state,
                StartOpts {
                    plan: "bootstrap",
                    new_lock: "package-lock.json",
                    ..StartOpts::defaults()
                },
            ),
            0,
        );
        assert_eq!(report["action"], "Installed");
        let sources: Vec<&str> = report["fingerprint"]["sources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(sources.contains(&"package-lock.json"));
        assert_eq!(fs::read(project.join("package.json")).unwrap(), original);
        assert_eq!(
            f.report(f.start(&project, &state, StartOpts::defaults()), 0)["action"],
            "Skipped"
        );
        assert_eq!(f.invocations(&state), vec!["npm", "1", "install"]);
    }

    #[test]
    fn lock_selected_manager_is_preserved_across_runtime_hints() {
        let mut f = PrepareFixture::new(false);
        let cases = [
            ("package-lock.json", "npm", "ci"),
            ("npm-shrinkwrap.json", "npm", "ci"),
            ("bun.lock", "bun", "frozen"),
            ("bun.lockb", "bun", "frozen"),
            ("pnpm-lock.yaml", "pnpm", "frozen"),
            ("yarn.lock", "yarn", "frozen"),
        ];
        for (index, (lock, manager, plan)) in cases.into_iter().enumerate() {
            for runtime in ["node", "bun"] {
                let (project, state) = f.project(&format!("manager-{index}-{runtime}"), Some(lock));
                let original = fs::read(project.join(lock)).unwrap();
                assert_eq!(
                    f.report(
                        f.start(
                            &project,
                            &state,
                            StartOpts {
                                runtime,
                                manager,
                                plan,
                                ..StartOpts::defaults()
                            }
                        ),
                        0
                    )["action"],
                    "Installed"
                );
                let other = if runtime == "node" { "bun" } else { "node" };
                assert_eq!(
                    f.report(
                        f.start(
                            &project,
                            &state,
                            StartOpts {
                                runtime: other,
                                manager,
                                plan,
                                ..StartOpts::defaults()
                            }
                        ),
                        0
                    )["action"],
                    "Skipped"
                );
                let expected: Vec<&str> = if plan == "ci" {
                    vec![manager, "1", "ci"]
                } else {
                    vec![manager, "2", "install", "--frozen-lockfile"]
                };
                assert_eq!(f.invocations(&state), expected);
                assert_eq!(fs::read(project.join(lock)).unwrap(), original);
                assert_eq!(f.events(&state), vec!["install"]);
            }
        }
    }

    #[test]
    fn locked_install_failure_has_no_permissive_retry_or_user_execution() {
        let mut f = PrepareFixture::new(false);
        for runtime in ["node", "bun"] {
            let (project, state) = f.project(
                &format!("failed-locked-{runtime}"),
                Some("package-lock.json"),
            );
            let original = fs::read(project.join("package-lock.json")).unwrap();
            let mut child = f.start(
                &project,
                &state,
                StartOpts {
                    mode: "failure",
                    execute: true,
                    runtime,
                    ..StartOpts::defaults()
                },
            );
            let (code, stdout, stderr) = child.wait_output(Duration::from_secs(8));
            assert_eq!(
                code,
                121,
                "stdout={}\nstderr={}",
                String::from_utf8_lossy(&stdout),
                String::from_utf8_lossy(&stderr),
            );
            assert_eq!(f.invocations(&state), vec!["npm", "1", "ci"]);
            assert!(!state.join("user-command").exists());
            assert_eq!(
                fs::read(project.join("package-lock.json")).unwrap(),
                original
            );
        }
    }

    #[test]
    fn npm_input_changes_invalidate_the_cached_install() {
        let mut f = PrepareFixture::new(false);
        for (index, name) in ["npm-shrinkwrap.json", ".npmrc"].into_iter().enumerate() {
            let (project, state) =
                f.project(&format!("invalidate-{index}"), Some("package-lock.json"));
            fs::write(project.join(name), "first version\n").unwrap();
            let first = f.report(f.start(&project, &state, StartOpts::defaults()), 0);
            assert_eq!(first["action"], "Installed");
            assert!(
                first["fingerprint"]["sources"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v.as_str() == Some(name))
            );
            assert_eq!(
                f.report(f.start(&project, &state, StartOpts::defaults()), 0)["action"],
                "Skipped"
            );
            fs::write(project.join(name), "other version\n").unwrap();
            let second = f.report(f.start(&project, &state, StartOpts::defaults()), 0);
            assert_eq!(second["action"], "Installed");
            assert_eq!(
                second["fingerprint_changed_from"],
                first["fingerprint"]["hash"]
            );
            assert_ne!(second["fingerprint"]["hash"], first["fingerprint"]["hash"]);
            assert_eq!(
                f.report(f.start(&project, &state, StartOpts::defaults()), 0)["action"],
                "Skipped"
            );
            assert_eq!(
                f.invocations(&state),
                vec!["npm", "1", "ci", "npm", "1", "ci"]
            );
        }
    }

    #[test]
    fn pre_lifecycle_policy_stamp_requires_one_frozen_install() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = f.project("legacy-lifecycle-policy", Some("package-lock.json"));
        let legacy_hash = "7e50f83183a53914625c35e05a28dc9b71d9c802a75ea03340f1d8131f2033fd";
        fs::create_dir(project.join("node_modules")).unwrap();
        let output = project.join("node_modules/fixture-dependency");
        fs::write(&output, "stale lifecycle output\n").unwrap();
        fs::write(
            project.join(".rch_dep_fingerprint.json"),
            json!({"hash": legacy_hash, "sources": ["package.json", "package-lock.json"]})
                .to_string(),
        )
        .unwrap();
        let refreshed = f.report(f.start(&project, &state, StartOpts::defaults()), 0);
        assert_eq!(refreshed["action"], "Installed");
        assert_eq!(refreshed["fingerprint_changed_from"], legacy_hash);
        assert_ne!(refreshed["fingerprint"]["hash"], legacy_hash);
        assert_eq!(fs::read_to_string(&output).unwrap(), "complete\n");
        assert_eq!(
            f.report(f.start(&project, &state, StartOpts::defaults()), 0)["action"],
            "Skipped"
        );
        assert_eq!(f.events(&state), vec!["install"]);
        assert_eq!(f.invocations(&state), vec!["npm", "1", "ci"]);
    }

    #[test]
    fn install_environment_changes_invalidate_ordinary_reuse_without_disclosing_values() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = f.project("install-environment", Some("package-lock.json"));
        let secret = "fixture-registry-credential-must-stay-private";
        let mut previous: Option<String> = None;
        let cases: [Vec<(&str, &str)>; 3] = [
            vec![("NODE_ENV", "production")],
            vec![("NODE_ENV", "development")],
            vec![("NODE_ENV", "development"), ("npm_config_omit", "dev")],
        ];
        for settings in cases {
            let mut env = vec![("npm_config__authToken", secret.to_owned())];
            env.extend(settings.iter().map(|&(k, v)| (k, v.to_owned())));
            let current = f.report(
                f.start(
                    &project,
                    &state,
                    StartOpts {
                        extra_env: env.clone(),
                        ..StartOpts::defaults()
                    },
                ),
                0,
            );
            assert_eq!(current["action"], "Installed");
            if let Some(prev) = &previous {
                assert_ne!(current["fingerprint"]["hash"].as_str(), Some(prev.as_str()));
                assert_eq!(
                    current["fingerprint_changed_from"].as_str(),
                    Some(prev.as_str())
                );
            }
            let mut warm_env = env;
            warm_env.push(("RCH_BUILD_ID", "different-attempt".to_owned()));
            let warm = f.report(
                f.start(
                    &project,
                    &state,
                    StartOpts {
                        extra_env: warm_env,
                        ..StartOpts::defaults()
                    },
                ),
                0,
            );
            assert_eq!(warm["action"], "Skipped");
            assert_eq!(warm["fingerprint"], current["fingerprint"]);
            assert!(!current.to_string().contains(secret));
            assert!(
                !fs::read_to_string(project.join(".rch_dep_fingerprint.json"))
                    .unwrap()
                    .contains(secret)
            );
            assert_eq!(
                current["fingerprint"]["sources"],
                json!(["package.json", "package-lock.json"])
            );
            previous = Some(current["fingerprint"]["hash"].as_str().unwrap().to_owned());
        }
        assert_eq!(f.events(&state), vec!["install", "install", "install"]);
        assert_eq!(
            f.invocations(&state),
            vec!["npm", "1", "ci", "npm", "1", "ci", "npm", "1", "ci"]
        );
    }

    #[test]
    fn pnpm_repeat_shortcut_is_disabled_without_changing_frozen_arguments() {
        let mut f = PrepareFixture::new(false);
        let inherited = vec![
            ("PNPM_CONFIG_OPTIMISTIC_REPEAT_INSTALL", "true".to_owned()),
            ("pnpm_config_optimistic_repeat_install", "true".to_owned()),
            ("PNPM_CONFIG_IGNORE_SCRIPTS", "true".to_owned()),
        ];
        for (manager, lock, plan) in [
            ("pnpm", "pnpm-lock.yaml", "frozen"),
            ("npm", "package-lock.json", "ci"),
        ] {
            let (project, state) = f.project(&format!("repeat-policy-{manager}"), Some(lock));
            assert_eq!(
                f.report(
                    f.start(
                        &project,
                        &state,
                        StartOpts {
                            manager,
                            plan,
                            extra_env: inherited.clone(),
                            ..StartOpts::defaults()
                        }
                    ),
                    0
                )["action"],
                "Installed"
            );
            let values: Vec<String> = fs::read_to_string(state.join("pnpm-environment"))
                .unwrap()
                .lines()
                .map(ToOwned::to_owned)
                .collect();
            assert_eq!(
                values,
                if manager == "pnpm" {
                    vec!["false", "unset", "true"]
                } else {
                    vec!["true", "true", "true"]
                }
            );
            assert_eq!(
                f.report(
                    f.start(
                        &project,
                        &state,
                        StartOpts {
                            manager,
                            plan,
                            extra_env: inherited.clone(),
                            ..StartOpts::defaults()
                        }
                    ),
                    0
                )["action"],
                "Skipped"
            );
            assert_eq!(f.events(&state), vec!["install"]);
            assert_eq!(
                f.invocations(&state),
                if manager == "pnpm" {
                    vec!["pnpm", "2", "install", "--frozen-lockfile"]
                } else {
                    vec!["npm", "1", "ci"]
                }
            );
        }
    }

    #[test]
    fn package_manager_configuration_changes_invalidate_the_cached_install() {
        let mut f = PrepareFixture::new(false);
        let cases = [
            (".yarnrc", "yarn.lock", "yarn"),
            (".yarnrc.yml", "yarn.lock", "yarn"),
            (".pnpmfile.cjs", "pnpm-lock.yaml", "pnpm"),
            (".pnpmfile.mjs", "pnpm-lock.yaml", "pnpm"),
        ];
        for (index, (name, lock, manager)) in cases.into_iter().enumerate() {
            let (project, state) = f.project(&format!("manager-config-{index}"), Some(lock));
            let orig_pkg = fs::read(project.join("package.json")).unwrap();
            let orig_lock = fs::read(project.join(lock)).unwrap();
            let make_opts = || StartOpts {
                manager,
                plan: "frozen",
                ..StartOpts::defaults()
            };
            let mut previous = f.report(f.start(&project, &state, make_opts()), 0);
            assert_eq!(previous["action"], "Installed");
            assert_eq!(
                f.report(f.start(&project, &state, make_opts()), 0)["action"],
                "Skipped"
            );
            for op in ["add", "edit", "remove"] {
                let path = project.join(name);
                if op == "remove" {
                    fs::rename(&path, state.join("retained-configuration")).unwrap();
                } else {
                    fs::write(&path, format!("{op} configuration\n")).unwrap();
                }
                assert_eq!(fs::read(project.join("package.json")).unwrap(), orig_pkg);
                assert_eq!(fs::read(project.join(lock)).unwrap(), orig_lock);
                let current = f.report(f.start(&project, &state, make_opts()), 0);
                assert_eq!(current["action"], "Installed");
                assert_ne!(
                    current["fingerprint"]["hash"],
                    previous["fingerprint"]["hash"]
                );
                assert_eq!(
                    current["fingerprint_changed_from"],
                    previous["fingerprint"]["hash"]
                );
                let has_name = current["fingerprint"]["sources"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v.as_str() == Some(name));
                assert_eq!(has_name, op != "remove");
                assert_eq!(
                    f.report(f.start(&project, &state, make_opts()), 0)["action"],
                    "Skipped"
                );
                previous = current;
            }
            assert_eq!(f.events(&state), vec!["install"; 4]);
            let mut expected = Vec::new();
            for _ in 0..4 {
                expected.extend([manager, "2", "install", "--frozen-lockfile"]);
            }
            assert_eq!(f.invocations(&state), expected);
        }
    }

    #[test]
    fn package_manager_configuration_added_during_install_keeps_the_fence() {
        let mut f = PrepareFixture::new(false);
        let cases = [
            (".yarnrc", "yarn.lock", "yarn"),
            (".yarnrc.yml", "yarn.lock", "yarn"),
            (".pnpmfile.cjs", "pnpm-lock.yaml", "pnpm"),
            (".pnpmfile.mjs", "pnpm-lock.yaml", "pnpm"),
        ];
        for (index, (name, lock, manager)) in cases.into_iter().enumerate() {
            let (project, state) = f.project(&format!("manager-config-race-{index}"), Some(lock));
            let child = f.start(
                &project,
                &state,
                StartOpts {
                    mode: "blocked",
                    manager,
                    plan: "frozen",
                    ..StartOpts::defaults()
                },
            );
            eventually(|| state.join("started").exists(), "installer did not start");
            fs::write(project.join(name), "changed during installation\n").unwrap();
            fs::write(state.join("release"), "release\n").unwrap();
            assert_eq!(f.report(child, 1)["action"], "Failed");
            assert_eq!(
                f.report(
                    f.start(
                        &project,
                        &state,
                        StartOpts {
                            manager,
                            plan: "frozen",
                            ..StartOpts::defaults()
                        }
                    ),
                    1
                )["action"],
                "Failed"
            );
            assert_eq!(f.events(&state), vec!["install"]);
            let running = f
                .journals()
                .into_iter()
                .filter(|p| fs::read(p).unwrap() == RUNNING)
                .count();
            assert_eq!(running, index + 1);
        }
    }

    #[test]
    fn conflicting_locks_are_refused_before_running_and_can_be_corrected() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = f.project("conflicting", Some("package-lock.json"));
        let extra = project.join("bun.lock");
        fs::write(&extra, "different package manager\n").unwrap();
        assert_eq!(
            f.report(f.start(&project, &state, StartOpts::defaults()), 1)["action"],
            "Failed"
        );
        assert!(f.invocations(&state).is_empty());
        assert!(f.journals().iter().all(|p| fs::read(p).unwrap().is_empty()));
        fs::rename(&extra, project.join("bun.lock.retained")).unwrap();
        assert_eq!(
            f.report(f.start(&project, &state, StartOpts::defaults()), 0)["action"],
            "Installed"
        );
        assert_eq!(f.invocations(&state), vec!["npm", "1", "ci"]);
        assert_eq!(
            fs::read_to_string(project.join("bun.lock.retained")).unwrap(),
            "different package manager\n"
        );
    }

    #[test]
    fn unlocked_install_stamp_is_not_reused_by_either_runtime() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = f.project("unlocked", None);
        for (runtime, manager) in [("node", "npm"), ("node", "npm"), ("bun", "bun")] {
            assert_eq!(
                f.report(
                    f.start(
                        &project,
                        &state,
                        StartOpts {
                            runtime,
                            manager,
                            plan: "bootstrap",
                            ..StartOpts::defaults()
                        }
                    ),
                    0
                )["action"],
                "Installed"
            );
        }
        assert_eq!(
            f.invocations(&state),
            vec![
                "npm", "1", "install", "npm", "1", "install", "bun", "1", "install"
            ]
        );
        assert_eq!(f.events(&state), vec!["install", "install", "install"]);
    }

    #[test]
    fn frozen_install_cannot_publish_an_additional_lockfile() {
        let mut f = PrepareFixture::new(false);
        for (index, name) in ["bun.lock", "npm-shrinkwrap.json"].into_iter().enumerate() {
            let (project, state) = f.project(
                &format!("unexpected-lock-{index}"),
                Some("package-lock.json"),
            );
            assert_eq!(
                f.report(
                    f.start(
                        &project,
                        &state,
                        StartOpts {
                            new_lock: name,
                            ..StartOpts::defaults()
                        }
                    ),
                    1
                )["action"],
                "Failed"
            );
            assert!(project.join(name).is_file());
            assert_eq!(
                f.report(f.start(&project, &state, StartOpts::defaults()), 1)["action"],
                "Failed"
            );
            assert_eq!(f.invocations(&state), vec!["npm", "1", "ci"]);
        }
    }

    #[test]
    fn concurrent_processes_install_once_then_reuse() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = f.project("shared", Some("package-lock.json"));
        let first = f.start(
            &project,
            &state,
            StartOpts {
                mode: "blocked",
                ..StartOpts::defaults()
            },
        );
        eventually(
            || state.join("started").exists(),
            "first installer did not start",
        );
        let journals = f.journals();
        assert_eq!(journals.len(), 1);
        let journal = &journals[0];
        assert_eq!(fs::read(journal).unwrap(), RUNNING);
        {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(journal)
                .unwrap();
            assert!(flock(&file, FlockOperation::NonBlockingLockExclusive).is_err());
        }
        let mut second = f.start(&project.join("."), &state, StartOpts::defaults());
        eventually(
            || {
                assert!(
                    second.is_running(),
                    "second worker exited before waiting on the live owner"
                );
                let Ok(entries) = fs::read_dir(format!("/proc/{}/fd", second.pid())) else {
                    return false;
                };
                entries
                    .filter_map(Result::ok)
                    .any(|e| fs::read_link(e.path()).ok().as_deref() == Some(journal.as_path()))
            },
            "second worker never opened the transaction gate",
        );
        assert_eq!(f.events(&state), vec!["install"]);
        fs::write(state.join("release"), b"release\n").unwrap();
        assert_eq!(f.report(first, 0)["action"], "Installed");
        assert_eq!(f.report(second, 0)["action"], "Skipped");
        assert_eq!(f.events(&state), vec!["install"]);
        assert_eq!(fs::read(journal).unwrap(), IDLE);
    }

    #[test]
    fn disjoint_projects_progress_in_the_same_cache() {
        let mut f = PrepareFixture::new(false);
        let (a, sa) = f.project("a", Some("package-lock.json"));
        let (b, sb) = f.project("b", Some("package-lock.json"));
        let mut first = f.start(
            &a,
            &sa,
            StartOpts {
                mode: "blocked",
                ..StartOpts::defaults()
            },
        );
        eventually(
            || sa.join("started").exists(),
            "first installer did not start",
        );
        assert_eq!(
            f.report(f.start(&b, &sb, StartOpts::defaults()), 0)["action"],
            "Installed"
        );
        assert!(
            first.is_running(),
            "unrelated project must finish while the first is still blocked"
        );
        assert_eq!(f.journals().len(), 2);
        fs::write(sa.join("release"), b"release\n").unwrap();
        f.report(first, 0);
    }

    #[test]
    fn worker_crash_preserves_fence_while_installer_can_still_run() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = f.project("crash", Some("package-lock.json"));
        let mut first = f.start(
            &project,
            &state,
            StartOpts {
                mode: "blocked",
                ..StartOpts::defaults()
            },
        );
        eventually(|| state.join("started").exists(), "installer did not start");
        let journals = f.journals();
        assert_eq!(journals.len(), 1);
        let journal = &journals[0];
        first.kill_and_wait();
        assert_eq!(fs::read(journal).unwrap(), RUNNING);
        assert_eq!(
            f.report(f.start(&project, &state, StartOpts::defaults()), 1)["action"],
            "Failed"
        );
        assert_eq!(f.events(&state), vec!["install"]);
        fs::write(state.join("release"), b"release\n").unwrap();
        eventually(
            || state.join("finished").exists(),
            "retained fixture installer did not finish",
        );
        assert_eq!(fs::read(journal).unwrap(), RUNNING);
    }

    #[test]
    fn terminal_install_failure_can_retry_without_reusing_a_stamp() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = f.project("failure", Some("package-lock.json"));
        assert_eq!(
            f.report(
                f.start(
                    &project,
                    &state,
                    StartOpts {
                        mode: "failure",
                        ..StartOpts::defaults()
                    }
                ),
                1
            )["action"],
            "Failed"
        );
        let journals = f.journals();
        assert_eq!(journals.len(), 1);
        assert_eq!(fs::read(&journals[0]).unwrap(), IDLE);
        assert_eq!(
            f.report(f.start(&project, &state, StartOpts::defaults()), 0)["action"],
            "Installed"
        );
        assert_eq!(f.events(&state), vec!["install", "install"]);
    }

    #[test]
    fn timeout_never_authorizes_a_retry_against_unconfirmed_descendants() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = f.project("timeout", Some("package-lock.json"));
        assert_eq!(
            f.report(
                f.start(
                    &project,
                    &state,
                    StartOpts {
                        mode: "timeout",
                        ..StartOpts::defaults()
                    }
                ),
                2
            )["action"],
            "Timeout"
        );
        let journals = f.journals();
        assert_eq!(journals.len(), 1);
        assert_eq!(fs::read(&journals[0]).unwrap(), RUNNING);
        assert_eq!(
            f.report(f.start(&project, &state, StartOpts::defaults()), 1)["action"],
            "Failed"
        );
        assert_eq!(f.events(&state), vec!["install"]);
    }

    #[test]
    fn prepare_io_error_cannot_launch_the_users_command() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = f.project("missing-manager", Some("package-lock.json"));
        fs::rename(f.bin.join("npm"), f.bin.join("npm-retained")).unwrap();
        let mut child = f.start(
            &project,
            &state,
            StartOpts {
                execute: true,
                ..StartOpts::defaults()
            },
        );
        let (code, stdout, stderr) = child.wait_output(Duration::from_secs(8));
        assert_ne!(
            code,
            0,
            "stdout={}\nstderr={}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr),
        );
        assert!(!state.join("user-command").exists());
    }

    #[test]
    fn failed_stamp_publication_is_not_success() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = f.project("stamp-error", Some("package-lock.json"));
        let child = f.start(
            &project,
            &state,
            StartOpts {
                mode: "blocked",
                ..StartOpts::defaults()
            },
        );
        eventually(|| state.join("started").exists(), "installer did not start");
        fs::create_dir(project.join(".rch_dep_fingerprint.json")).unwrap();
        fs::write(state.join("release"), b"release\n").unwrap();
        assert_eq!(f.report(child, 1)["action"], "Failed");
        let journals = f.journals();
        assert_eq!(journals.len(), 1);
        assert_eq!(fs::read(&journals[0]).unwrap(), RUNNING);
        assert_eq!(
            f.report(f.start(&project, &state, StartOpts::defaults()), 1)["action"],
            "Failed"
        );
        assert_eq!(f.events(&state), vec!["install"]);
    }

    #[test]
    fn changed_manifest_or_lock_cannot_be_certified_by_the_install() {
        let mut f = PrepareFixture::new(false);
        for (index, name) in [
            "package.json",
            "package-lock.json",
            "npm-shrinkwrap.json",
            ".npmrc",
            ".yarnrc",
            ".yarnrc.yml",
            ".pnpmfile.cjs",
            ".pnpmfile.mjs",
        ]
        .into_iter()
        .enumerate()
        {
            let (project, state) =
                f.project(&format!("changed-{index}"), Some("package-lock.json"));
            if !project.join(name).exists() {
                fs::write(project.join(name), "initial input\n").unwrap();
            }
            let child = f.start(
                &project,
                &state,
                StartOpts {
                    mode: "blocked",
                    ..StartOpts::defaults()
                },
            );
            eventually(|| state.join("started").exists(), "installer did not start");
            fs::write(
                project.join(name),
                "{\"changed\":\"during installation\"}\n",
            )
            .unwrap();
            fs::write(state.join("release"), b"release\n").unwrap();
            assert_eq!(f.report(child, 1)["action"], "Failed");
            assert!(project.join(".rch_dep_fingerprint.json").is_file());
            assert_eq!(
                f.report(f.start(&project, &state, StartOpts::defaults()), 1)["action"],
                "Failed"
            );
            assert_eq!(f.events(&state), vec!["install"]);
        }
    }

    #[test]
    fn special_input_and_cache_files_fail_before_an_installer_starts() {
        let mut f = PrepareFixture::new(false);
        for (index, name) in [
            "package.json",
            ".rch_dep_fingerprint.json",
            "npm-shrinkwrap.json",
            ".npmrc",
            ".yarnrc",
            ".yarnrc.yml",
            ".pnpmfile.cjs",
            ".pnpmfile.mjs",
        ]
        .into_iter()
        .enumerate()
        {
            let (project, state) =
                f.project(&format!("special-{index}"), Some("package-lock.json"));
            let path = project.join(name);
            if path.exists() {
                fs::rename(&path, project.join(format!("{name}.retained"))).unwrap();
            }
            let st = Command::new("mkfifo").arg(&path).status().unwrap();
            assert!(st.success(), "mkfifo failed");
            assert_eq!(
                f.report(f.start(&project, &state, StartOpts::defaults()), 1)["action"],
                "Failed"
            );
            assert!(f.events(&state).is_empty());
            assert!(f.invocations(&state).is_empty());
        }
    }

    #[test]
    fn fingerprint_temp_symlink_cannot_overwrite_a_retained_file() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = f.project("temp-alias", Some("package-lock.json"));
        let sentinel = f.root.join("retained-fingerprint-target");
        fs::write(&sentinel, b"original retained bytes").unwrap();
        symlink(&sentinel, project.join(".rch_dep_fingerprint.json.tmp")).unwrap();
        assert_eq!(
            f.report(f.start(&project, &state, StartOpts::defaults()), 1)["action"],
            "Failed"
        );
        assert!(f.events(&state).is_empty());
        assert_eq!(fs::read(&sentinel).unwrap(), b"original retained bytes");
    }

    #[test]
    fn journal_symlink_is_refused_without_changing_its_target() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = f.project("journal-type", Some("package-lock.json"));
        f.report(f.start(&project, &state, StartOpts::defaults()), 0);
        let journals = f.journals();
        assert_eq!(journals.len(), 1);
        let journal = &journals[0];
        fs::rename(journal, journal.with_extension("retained")).unwrap();
        let sentinel = f.root.join("sentinel");
        fs::write(&sentinel, b"not a transaction").unwrap();
        symlink(&sentinel, journal).unwrap();
        assert_eq!(
            f.report(f.start(&project, &state, StartOpts::defaults()), 1)["action"],
            "Failed"
        );
        assert_eq!(fs::read(&sentinel).unwrap(), b"not a transaction");
        assert_eq!(f.events(&state), vec!["install"]);
    }
}

mod workspaces {
    use super::*;

    fn member(project: &Path, name: &str, revision: &str) {
        let dir = project.join("packages").join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("package.json"),
            json!({
                "name": format!("rch-workspace-{name}"),
                "version": revision,
                "main": "index.js",
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            dir.join("index.js"),
            format!("module.exports={};\n", serde_json::to_string(name).unwrap()),
        )
        .unwrap();
    }

    fn workspace(
        f: &mut PrepareFixture,
        name: &str,
        lock: Option<&str>,
        declaration: Option<Value>,
    ) -> (PathBuf, PathBuf) {
        let (project, state) = f.project(name, lock);
        fs::write(
            project.join("package.json"),
            json!({
                "name": "rch-workspace-root",
                "version": "1.0.0",
                "private": true,
                "workspaces": declaration.unwrap_or_else(|| json!(["packages/*"])),
            })
            .to_string(),
        )
        .unwrap();
        member(&project, "a", "1.0.0");
        (project, state)
    }

    #[test]
    fn workspace_cold_install_and_warm_hit_preserve_locked_manager() {
        let mut f = PrepareFixture::new(false);
        for (lock, manager, plan) in [
            ("package-lock.json", "npm", "ci"),
            ("bun.lock", "bun", "frozen"),
        ] {
            for runtime in ["node", "bun"] {
                let (project, state) =
                    workspace(&mut f, &format!("{manager}{runtime}"), Some(lock), None);
                let first = f.report(
                    f.start(
                        &project,
                        &state,
                        StartOpts {
                            runtime,
                            manager,
                            plan,
                            ..StartOpts::defaults()
                        },
                    ),
                    0,
                );
                assert_eq!(first["action"], "Installed");
                assert!(
                    first["fingerprint"]["sources"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|v| v.as_str() == Some("packages/a/package.json"))
                );
                let second = f.report(
                    f.start(
                        &project,
                        &state,
                        StartOpts {
                            runtime,
                            manager,
                            plan,
                            ..StartOpts::defaults()
                        },
                    ),
                    0,
                );
                assert_eq!(second["action"], "Skipped");
                assert_eq!(first["fingerprint"], second["fingerprint"]);
                assert_eq!(f.events(&state), vec!["install"]);
                let expected = if plan == "ci" {
                    vec!["npm", "1", "ci"]
                } else {
                    vec!["bun", "2", "install", "--frozen-lockfile"]
                };
                assert_eq!(f.invocations(&state), expected);
            }
        }
    }

    #[test]
    fn member_invocation_prepares_the_root_with_its_frozen_manager() {
        let mut f = PrepareFixture::new(false);
        for (lock, manager, plan) in [
            ("package-lock.json", "npm", "ci"),
            ("bun.lock", "bun", "frozen"),
            ("pnpm-lock.yaml", "pnpm", "frozen"),
        ] {
            for runtime in ["node", "bun"] {
                let (project, state) = workspace(
                    &mut f,
                    &format!("member-{manager}{runtime}"),
                    Some(lock),
                    None,
                );
                if manager == "pnpm" {
                    fs::write(
                        project.join("pnpm-workspace.yaml"),
                        "packages: ['packages/*']\n",
                    )
                    .unwrap();
                }
                let member_dir = project.join("packages/a");
                let first = f.report(
                    f.start(
                        &member_dir,
                        &state,
                        StartOpts {
                            runtime,
                            manager,
                            plan,
                            ..StartOpts::defaults()
                        },
                    ),
                    0,
                );
                assert_eq!(first["action"], "Installed");
                let sources: Vec<&str> = first["fingerprint"]["sources"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap())
                    .collect();
                assert!(sources.contains(&lock));
                assert!(sources.contains(&"packages/a/package.json"));
                assert!(project.join("node_modules/fixture-dependency").is_file());
                assert!(project.join(".rch_dep_fingerprint.json").is_file());
                assert!(!member_dir.join("node_modules").exists());
                assert!(!member_dir.join(".rch_dep_fingerprint.json").exists());
                let second = f.report(
                    f.start(
                        &member_dir,
                        &state,
                        StartOpts {
                            runtime,
                            manager,
                            plan,
                            ..StartOpts::defaults()
                        },
                    ),
                    0,
                );
                assert_eq!(second["action"], "Skipped");
                assert_eq!(first["fingerprint"], second["fingerprint"]);
                assert_eq!(f.events(&state), vec!["install"]);
                let expected = if plan == "ci" {
                    vec!["npm", "1", "ci"]
                } else {
                    vec![manager, "2", "install", "--frozen-lockfile"]
                };
                assert_eq!(f.invocations(&state), expected);
                if manager == "npm" {
                    assert_eq!(
                        fs::read_to_string(state.join("npm-preparation-root")).unwrap(),
                        project.to_string_lossy()
                    );
                }
            }
        }
    }

    #[test]
    fn concurrent_members_share_one_root_transaction_and_cache() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = workspace(
            &mut f,
            "concurrent-members",
            Some("package-lock.json"),
            None,
        );
        member(&project, "b", "1.0.0");
        let first = f.start(
            &project.join("packages/a"),
            &state,
            StartOpts {
                mode: "blocked",
                ..StartOpts::defaults()
            },
        );
        eventually(|| state.join("started").exists(), "installer did not start");
        let mut second = f.start(&project.join("packages/b"), &state, StartOpts::defaults());
        second.assert_stays_running(
            Duration::from_millis(200),
            "second member must wait on root transaction",
        );
        assert_eq!(f.events(&state), vec!["install"]);
        fs::write(state.join("release"), "release\n").unwrap();
        assert_eq!(f.report(first, 0)["action"], "Installed");
        assert_eq!(f.report(second, 0)["action"], "Skipped");
        assert_eq!(f.events(&state), vec!["install"]);
        let journals = f.journals();
        assert_eq!(journals.len(), 1);
        assert_eq!(fs::read(&journals[0]).unwrap(), IDLE);
    }

    #[test]
    fn member_local_lock_remains_independent_and_conflicting_managers_refuse() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = workspace(&mut f, "independent-member", Some("bun.lock"), None);
        let member_dir = project.join("packages/a");
        fs::write(
            member_dir.join("package-lock.json"),
            "{\"lockfileVersion\":3}\n",
        )
        .unwrap();
        let report = f.report(
            f.start(
                &member_dir,
                &state,
                StartOpts {
                    runtime: "bun",
                    ..StartOpts::defaults()
                },
            ),
            0,
        );
        assert_eq!(report["action"], "Installed");
        assert_eq!(f.invocations(&state), vec!["npm", "1", "ci"]);
        assert!(member_dir.join("node_modules/fixture-dependency").is_file());
        assert!(!project.join("node_modules").exists());
        fs::write(member_dir.join("pnpm-lock.yaml"), "conflicting manager\n").unwrap();
        assert_eq!(
            f.report(f.start(&member_dir, &state, StartOpts::defaults()), 1)["action"],
            "Failed"
        );
        assert_eq!(f.events(&state), vec!["install"]);
    }

    #[test]
    fn admission_root_and_source_boundary_mismatch_stop_before_installer() {
        let mut f = PrepareFixture::new(false);
        let (project, state) =
            workspace(&mut f, "wrong-admission", Some("package-lock.json"), None);
        let member_dir = project.join("packages/a");
        for option in ["--expected-preparation-root", "--preparation-boundary"] {
            let report = f.report(
                f.start(
                    &member_dir,
                    &state,
                    StartOpts {
                        prepare_options: vec![
                            option.to_owned(),
                            member_dir.to_string_lossy().into_owned(),
                        ],
                        ..StartOpts::defaults()
                    },
                ),
                1,
            );
            assert_eq!(report["action"], "Failed");
            assert!(f.events(&state).is_empty());
            assert!(f.journals().is_empty());
            assert!(!project.join("node_modules").exists());
            assert!(!member_dir.join("node_modules").exists());
        }
        assert_eq!(
            f.report(
                f.start(
                    &member_dir,
                    &state,
                    StartOpts {
                        prepare_options: vec![
                            "--expected-preparation-root".into(),
                            project.to_string_lossy().into_owned(),
                            "--preparation-boundary".into(),
                            project.to_string_lossy().into_owned(),
                        ],
                        ..StartOpts::defaults()
                    }
                ),
                0
            )["action"],
            "Installed"
        );
    }

    #[test]
    fn root_declaration_change_during_member_install_keeps_uncertainty_fence() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = workspace(&mut f, "changed-owner", Some("package-lock.json"), None);
        let member_dir = project.join("packages/a");
        let manifest = fs::read(project.join("package.json")).unwrap();
        let child = f.start(
            &member_dir,
            &state,
            StartOpts {
                mode: "blocked",
                ..StartOpts::defaults()
            },
        );
        eventually(|| state.join("started").exists(), "installer did not start");
        fs::write(
            project.join("package.json"),
            "{\"workspaces\":[\"other/*\"]}\n",
        )
        .unwrap();
        fs::write(state.join("release"), "release\n").unwrap();
        assert_eq!(f.report(child, 1)["action"], "Failed");
        let journals = f.journals();
        assert_eq!(journals.len(), 1);
        assert_eq!(fs::read(&journals[0]).unwrap(), RUNNING);
        fs::write(project.join("package.json"), manifest).unwrap();
        assert_eq!(
            f.report(f.start(&member_dir, &state, StartOpts::defaults()), 1)["action"],
            "Failed"
        );
        assert_eq!(f.events(&state), vec!["install"]);
    }

    #[test]
    fn bun_and_classic_yarn_cannot_redirect_independent_install_into_ancestor() {
        let mut f = PrepareFixture::new(false);
        for (manager, lock) in [("bun", "bun.lock"), ("yarn", "yarn.lock")] {
            let (project, state) =
                workspace(&mut f, &format!("native-ascent-{manager}"), None, None);
            let member_dir = project.join("packages/a");
            fs::write(member_dir.join(lock), "independent lock\n").unwrap();
            let report = f.report(
                f.start(
                    &member_dir,
                    &state,
                    StartOpts {
                        manager,
                        plan: "frozen",
                        ..StartOpts::defaults()
                    },
                ),
                1,
            );
            assert_eq!(report["action"], "Failed");
            assert!(f.events(&state).is_empty());
            assert!(!project.join("node_modules").exists());
            assert!(!member_dir.join("node_modules").exists());
            assert!(f.journals().iter().all(|p| fs::read(p).unwrap() != RUNNING));
        }
    }

    #[test]
    fn member_execution_uses_hoisted_then_member_tools_in_both_budget_modes() {
        let mut f = PrepareFixture::new(false);
        let (project, state) =
            workspace(&mut f, "execution-tools", Some("package-lock.json"), None);
        let member_dir = project.join("packages/a");
        let nested = member_dir.join("src");
        fs::create_dir(&nested).unwrap();
        assert_eq!(
            f.report(f.start(&member_dir, &state, StartOpts::defaults()), 0)["action"],
            "Installed"
        );
        let write_compiler = |root: &Path, origin: &str| {
            let dir = root.join("node_modules/.bin");
            fs::create_dir_all(&dir).unwrap();
            let path = dir.join("tsc");
            fs::write(
                &path,
                format!(
                    "#!/bin/sh\nprintf \"%s\" \"{origin}\" > \"$RCH_PREPARE_TEST_STATE/user-command\"\n\
                     pwd > \"$RCH_PREPARE_TEST_STATE/workload-cwd\"\nexit 23\n"
                ),
            )
            .unwrap();
            fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
        };
        write_compiler(&project, "root");
        for origin in ["root", "member"] {
            if origin == "member" {
                write_compiler(&member_dir, "member");
            }
            for location in [&member_dir, &nested] {
                for guarded in [false, true] {
                    let mut child = f.start(
                        location,
                        &state,
                        StartOpts {
                            execute: true,
                            guarded,
                            command: if guarded { None } else { Some("npm test") },
                            extra_env: vec![("RCH_PREPARE_TEST_EXEC_TSC", "1".into())],
                            ..StartOpts::defaults()
                        },
                    );
                    let (code, stdout, stderr) = child.wait_output(Duration::from_secs(8));
                    assert_eq!(
                        code,
                        23,
                        "origin={origin} guarded={guarded} stdout={} stderr={}",
                        String::from_utf8_lossy(&stdout),
                        String::from_utf8_lossy(&stderr),
                    );
                    assert_eq!(
                        fs::read_to_string(state.join("user-command")).unwrap(),
                        origin
                    );
                    assert_eq!(
                        fs::read_to_string(state.join("workload-cwd"))
                            .unwrap()
                            .trim(),
                        location.to_string_lossy()
                    );
                }
            }
        }
        assert_eq!(f.events(&state), vec!["install"]);
    }

    #[test]
    fn execution_selector_preserves_legacy_marker_and_reports_member_distance() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = workspace(&mut f, "selector", Some("package-lock.json"), None);
        let member_dir = project.join("packages/a");
        for (options, token) in [
            (
                vec!["--execution-layout".to_owned()],
                b"RCH_PREPARED_NODE_MODULES\n".as_slice(),
            ),
            (
                vec![
                    "--execution-layout".to_owned(),
                    "--workspace-root".to_owned(),
                ],
                b"RCH_PREPARED_NODE_MODULES:2\n".as_slice(),
            ),
        ] {
            let mut child = f.start(
                &member_dir,
                &state,
                StartOpts {
                    prepare_options: options,
                    ..StartOpts::defaults()
                },
            );
            let (code, stdout, stderr) = child.wait_output(Duration::from_secs(8));
            assert_eq!(
                code,
                0,
                "stdout={}\nstderr={}",
                String::from_utf8_lossy(&stdout),
                String::from_utf8_lossy(&stderr),
            );
            assert_eq!(stdout, token);
            let layouts: Vec<String> = String::from_utf8_lossy(&stderr)
                .lines()
                .filter(|l| l.starts_with('{'))
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .filter(|v| v.get("action").is_some())
                .map(|v| v["dependency_layout"].as_str().unwrap().to_owned())
                .collect();
            assert_eq!(layouts, vec!["node_modules"]);
        }
        assert_eq!(f.events(&state), vec!["install"]);
    }

    #[test]
    fn workspace_edit_addition_and_removal_reinstall_with_unchanged_root_inputs() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = workspace(&mut f, "mutations", Some("package-lock.json"), None);
        let orig_pkg = fs::read(project.join("package.json")).unwrap();
        let orig_lock = fs::read(project.join("package-lock.json")).unwrap();
        let mut previous =
            f.report(f.start(&project, &state, StartOpts::defaults()), 0)["fingerprint"].clone();
        for op in ["edit", "add", "remove"] {
            match op {
                "edit" => member(&project, "a", "2.0.0"),
                "add" => member(&project, "b", "1.0.0"),
                "remove" => fs::rename(
                    project.join("packages/b"),
                    f.root.join("retained-workspace-b"),
                )
                .unwrap(),
                _ => unreachable!(),
            }
            assert_eq!(fs::read(project.join("package.json")).unwrap(), orig_pkg);
            assert_eq!(
                fs::read(project.join("package-lock.json")).unwrap(),
                orig_lock
            );
            let current = f.report(f.start(&project, &state, StartOpts::defaults()), 0);
            assert_eq!(current["action"], "Installed");
            assert_ne!(current["fingerprint"]["hash"], previous["hash"]);
            assert_eq!(current["fingerprint_changed_from"], previous["hash"]);
            assert_eq!(
                f.report(f.start(&project, &state, StartOpts::defaults()), 0)["action"],
                "Skipped"
            );
            previous = current["fingerprint"].clone();
        }
        assert_eq!(f.events(&state), vec!["install"; 4]);
        let mut expected = Vec::new();
        for _ in 0..4 {
            expected.extend(["npm", "1", "ci"]);
        }
        assert_eq!(f.invocations(&state), expected);
    }

    #[test]
    fn workspace_generated_dependencies_do_not_force_another_install() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = workspace(
            &mut f,
            "generated",
            Some("package-lock.json"),
            Some(json!({"packages": ["packages/*"]})),
        );
        let first = f.report(f.start(&project, &state, StartOpts::defaults()), 0);
        for rel in [
            "node_modules/pkg",
            "packages/a/node_modules/pkg",
            "unrelated",
        ] {
            let dir = project.join(rel);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("package.json"), "{\"name\":\"generated\"}").unwrap();
        }
        let current = f.report(f.start(&project, &state, StartOpts::defaults()), 0);
        assert_eq!(current["action"], "Skipped");
        assert_eq!(first["fingerprint"], current["fingerprint"]);
        assert_eq!(f.events(&state), vec!["install"]);
    }

    #[test]
    fn workspace_mutation_during_install_keeps_the_uncertainty_fence() {
        let mut f = PrepareFixture::new(false);
        for op in ["edit", "add", "remove"] {
            let (project, state) = workspace(
                &mut f,
                &format!("during-{op}"),
                Some("package-lock.json"),
                None,
            );
            let child = f.start(
                &project,
                &state,
                StartOpts {
                    mode: "blocked",
                    ..StartOpts::defaults()
                },
            );
            eventually(|| state.join("started").exists(), "installer did not start");
            match op {
                "edit" => member(&project, "a", "2.0.0"),
                "add" => member(&project, "b", "1.0.0"),
                "remove" => fs::rename(
                    project.join("packages/a"),
                    f.root.join(format!("retained-during-a-{op}")),
                )
                .unwrap(),
                _ => unreachable!(),
            }
            fs::write(state.join("release"), "release\n").unwrap();
            assert_eq!(f.report(child, 1)["action"], "Failed");
            assert_eq!(
                f.report(f.start(&project, &state, StartOpts::defaults()), 1)["action"],
                "Failed"
            );
            assert_eq!(f.events(&state), vec!["install"]);
            assert!(f.journals().iter().all(|p| fs::read(p).unwrap() == RUNNING));
        }
    }

    #[test]
    fn workspace_stale_cache_cannot_bypass_failed_preparation_and_run_user_code() {
        let mut f = PrepareFixture::new(false);
        for runtime in ["node", "bun"] {
            let (project, state) = workspace(
                &mut f,
                &format!("execute-{runtime}"),
                Some("package-lock.json"),
                None,
            );
            assert_eq!(
                f.report(f.start(&project, &state, StartOpts::defaults()), 0)["action"],
                "Installed"
            );
            member(&project, "b", "1.0.0");
            let mut child = f.start(
                &project,
                &state,
                StartOpts {
                    mode: "failure",
                    execute: true,
                    runtime,
                    ..StartOpts::defaults()
                },
            );
            let (code, stdout, stderr) = child.wait_output(Duration::from_secs(8));
            assert_eq!(
                code,
                121,
                "stdout={}\nstderr={}",
                String::from_utf8_lossy(&stdout),
                String::from_utf8_lossy(&stderr),
            );
            assert_eq!(f.events(&state), vec!["install", "install"]);
            assert!(!state.join("user-command").exists());
        }
    }

    #[test]
    fn workspace_escape_refuses_before_install_and_does_not_poison_repair() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = workspace(
            &mut f,
            "escape",
            Some("package-lock.json"),
            Some(json!(["../retained"])),
        );
        let outside = f.root.join("retained");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("package.json"), "{\"name\":\"outside\"}").unwrap();
        assert_eq!(
            f.report(f.start(&project, &state, StartOpts::defaults()), 1)["action"],
            "Failed"
        );
        assert!(f.events(&state).is_empty());
        let journals = f.journals();
        assert_eq!(journals.len(), 1);
        assert!(fs::read(&journals[0]).unwrap().is_empty());
        fs::write(
            project.join("package.json"),
            "{\"workspaces\":[\"packages/*\"]}",
        )
        .unwrap();
        assert_eq!(
            f.report(f.start(&project, &state, StartOpts::defaults()), 0)["action"],
            "Installed"
        );
        assert_eq!(
            fs::read_to_string(outside.join("package.json")).unwrap(),
            "{\"name\":\"outside\"}"
        );
    }

    fn real_independent_member(manager: &str) {
        let executable = find_in_path(manager)
            .unwrap_or_else(|| panic!("real-manager opt-in requires {manager}"));
        let node = find_in_path("node").expect("real-manager opt-in requires Node");
        let mut f = PrepareFixture::new(false);
        let (root, _) = workspace(&mut f, &format!("real-independent-{manager}"), None, None);
        let invocation = root.join("packages/a");
        let local = invocation.join("vendor/local");
        fs::create_dir_all(&local).unwrap();
        fs::write(
            local.join("package.json"),
            "{\"name\":\"rch-local\",\"version\":\"1.0.0\",\"main\":\"index.js\"}",
        )
        .unwrap();
        fs::write(local.join("index.js"), "module.exports=73;\n").unwrap();
        fs::write(
            invocation.join("package.json"),
            json!({
                "name": "rch-independent",
                "version": "1.0.0",
                "dependencies": {"rch-local": "file:vendor/local"},
            })
            .to_string(),
        )
        .unwrap();
        let lock = if manager == "npm" {
            "package-lock.json"
        } else {
            "pnpm-lock.yaml"
        };
        fs::write(root.join(lock), "invalid ancestor lock\n").unwrap();
        if manager == "pnpm" {
            fs::write(
                root.join("pnpm-workspace.yaml"),
                "packages: ['packages/*']\n",
            )
            .unwrap();
        }
        let env = BTreeMap::from([
            (
                "PATH".into(),
                format!(
                    "{}:{}:/usr/bin:/bin",
                    executable.parent().unwrap().display(),
                    node.parent().unwrap().display()
                ),
            ),
            ("HOME".into(), f.home.to_string_lossy().into_owned()),
            (
                "XDG_CACHE_HOME".into(),
                f.home.join(".cache").to_string_lossy().into_owned(),
            ),
            (
                "XDG_CONFIG_HOME".into(),
                f.home.join(".config").to_string_lossy().into_owned(),
            ),
            ("LC_ALL".into(), "C".into()),
            ("CI".into(), "1".into()),
            (
                "npm_config_cache".into(),
                f.root.join("npm-cache").to_string_lossy().into_owned(),
            ),
            ("npm_config_offline".into(), "true".into()),
            ("npm_config_ignore_scripts".into(), "true".into()),
            ("npm_config_audit".into(), "false".into()),
            ("npm_config_fund".into(), "false".into()),
            ("npm_config_update_notifier".into(), "false".into()),
            (
                "PNPM_CONFIG_STORE_DIR".into(),
                f.root.join("pnpm-store").to_string_lossy().into_owned(),
            ),
            ("PNPM_CONFIG_CHECK_UPDATE".into(), "false".into()),
            ("TOKIO_WORKER_THREADS".into(), "2".into()),
            ("RCH_PREPARE_INSTALL_TIMEOUT_SECS".into(), "25".into()),
        ]);
        let exe_s = executable.to_str().unwrap();
        let inv_s = invocation.to_str().unwrap();
        if manager == "npm" {
            run_checked(
                &[exe_s, "--prefix", inv_s, "install", "--package-lock-only"],
                &invocation,
                &env,
                0,
            );
        } else {
            run_checked(
                &[
                    exe_s,
                    "install",
                    "--lockfile-only",
                    "--offline",
                    "--ignore-scripts",
                    "--ignore-workspace",
                ],
                &invocation,
                &env,
                0,
            );
        }
        assert!(invocation.join(lock).is_file());
        for action in ["Installed", "Skipped"] {
            let out = run_checked(
                &[
                    WORKER,
                    "prepare",
                    "--project",
                    inv_s,
                    "--runtime",
                    "node",
                    "--preparation-boundary",
                    inv_s,
                ],
                &invocation,
                &env,
                0,
            );
            let report: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(report["action"], action);
            assert!(!root.join("node_modules").exists());
            assert_eq!(
                fs::read_to_string(root.join(lock)).unwrap(),
                "invalid ancestor lock\n"
            );
            assert!(invocation.join("node_modules/rch-local").exists());
        }
        run_checked(
            &[
                node.to_str().unwrap(),
                "-e",
                "if(require('rch-local')!==73)process.exit(1)",
            ],
            &invocation,
            &env,
            0,
        );
    }

    #[test]
    fn real_npm_independent_lock_cannot_install_into_ancestor_workspace() {
        if std::env::var("RCH_TEST_REAL_NPM").as_deref() != Ok("1") {
            return;
        }
        real_independent_member("npm");
    }

    #[test]
    fn real_pnpm_independent_lock_cannot_install_into_ancestor_workspace() {
        if std::env::var("RCH_TEST_REAL_PNPM").as_deref() != Ok("1") {
            return;
        }
        real_independent_member("pnpm");
    }

    #[test]
    fn workspace_real_npm_rejects_a_stale_lock_then_serves_the_repaired_workspace() {
        if std::env::var("RCH_TEST_REAL_NPM").as_deref() != Ok("1") {
            return;
        }
        let npm = find_in_path("npm").expect("RCH_TEST_REAL_NPM=1 requires npm");
        let node = find_in_path("node").expect("RCH_TEST_REAL_NPM=1 requires node");
        let mut f = PrepareFixture::new(false);
        let (project, _) = workspace(&mut f, "real-npm", None, None);
        let env = BTreeMap::from([
            (
                "PATH".into(),
                format!(
                    "{}:{}:/usr/bin:/bin",
                    npm.parent().unwrap().display(),
                    node.parent().unwrap().display()
                ),
            ),
            ("HOME".into(), f.home.to_string_lossy().into_owned()),
            (
                "XDG_CACHE_HOME".into(),
                f.home.join(".cache").to_string_lossy().into_owned(),
            ),
            (
                "XDG_CONFIG_HOME".into(),
                f.home.join(".config").to_string_lossy().into_owned(),
            ),
            ("LC_ALL".into(), "C".into()),
            (
                "npm_config_cache".into(),
                f.root.join("npm-cache").to_string_lossy().into_owned(),
            ),
            ("npm_config_offline".into(), "true".into()),
            ("npm_config_ignore_scripts".into(), "true".into()),
            ("npm_config_audit".into(), "false".into()),
            ("npm_config_fund".into(), "false".into()),
            ("npm_config_update_notifier".into(), "false".into()),
            ("TOKIO_WORKER_THREADS".into(), "2".into()),
            ("RCH_PREPARE_INSTALL_TIMEOUT_SECS".into(), "15".into()),
        ]);
        let member_a = project.join("packages/a");
        let prepare = |expected: i32| -> Value {
            let out = run_checked(
                &[
                    WORKER,
                    "prepare",
                    "--project",
                    member_a.to_str().unwrap(),
                    "--runtime",
                    "node",
                ],
                &project,
                &env,
                expected,
            );
            serde_json::from_slice(&out.stdout).unwrap()
        };
        run_checked(
            &[npm.to_str().unwrap(), "install", "--package-lock-only"],
            &project,
            &env,
            0,
        );
        assert_eq!(prepare(0)["action"], "Installed");
        assert!(project.join("node_modules/rch-workspace-a").exists());
        assert!(!member_a.join("node_modules").exists());
        assert_eq!(prepare(0)["action"], "Skipped");
        let orig_pkg = fs::read(project.join("package.json")).unwrap();
        let orig_lock = fs::read(project.join("package-lock.json")).unwrap();
        member(&project, "b", "1.0.0");
        assert_eq!(fs::read(project.join("package.json")).unwrap(), orig_pkg);
        assert_eq!(
            fs::read(project.join("package-lock.json")).unwrap(),
            orig_lock
        );
        assert_eq!(prepare(1)["action"], "Failed");
        run_checked(
            &[npm.to_str().unwrap(), "install", "--package-lock-only"],
            &project,
            &env,
            0,
        );
        assert_eq!(prepare(0)["action"], "Installed");
        assert_eq!(prepare(0)["action"], "Skipped");
        run_checked(
            &[
                node.to_str().unwrap(),
                "-e",
                "if(require('rch-workspace-a')!=='a'||require('rch-workspace-b')!=='b')process.exit(1)",
            ],
            &member_a,
            &env,
            0,
        );
    }
}

mod pnpm_workspaces {
    use super::*;

    fn member(project: &Path, name: &str, revision: &str) -> PathBuf {
        let dir = project.join("packages").join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("package.json"),
            json!({
                "name": format!("rch-pnpm-{name}"),
                "version": revision,
                "main": "index.js",
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            dir.join("index.js"),
            format!("module.exports={};\n", serde_json::to_string(name).unwrap()),
        )
        .unwrap();
        dir
    }

    fn workspace(f: &mut PrepareFixture, name: &str, yaml: &str) -> (PathBuf, PathBuf) {
        let (project, state) = f.project(name, Some("pnpm-lock.yaml"));
        fs::write(
            project.join("package.json"),
            "{\"name\":\"root\",\"private\":true}",
        )
        .unwrap();
        fs::write(project.join("pnpm-workspace.yaml"), yaml).unwrap();
        member(&project, "a", "1.0.0");
        (project, state)
    }

    fn launch(
        f: &PrepareFixture,
        project: &Path,
        state: &Path,
        opts: StartOpts<'_>,
    ) -> SpawnedWorker {
        f.start(
            project,
            state,
            StartOpts {
                manager: "pnpm",
                plan: "frozen",
                ..opts
            },
        )
    }

    #[test]
    fn pnpm_only_cold_and_warm_paths_preserve_the_selected_manager() {
        let mut f = PrepareFixture::new(false);
        for runtime in ["node", "bun"] {
            let (project, state) = workspace(&mut f, runtime, "packages: ['packages/*']\n");
            let pkg: Value =
                serde_json::from_str(&fs::read_to_string(project.join("package.json")).unwrap())
                    .unwrap();
            assert!(pkg.get("workspaces").is_none());
            let first = f.report(
                launch(
                    &f,
                    &project,
                    &state,
                    StartOpts {
                        runtime,
                        ..StartOpts::defaults()
                    },
                ),
                0,
            );
            assert_eq!(first["action"], "Installed");
            let sources: Vec<&str> = first["fingerprint"]["sources"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            assert!(sources.contains(&"pnpm-workspace.yaml"));
            assert!(sources.contains(&"packages/a/package.json"));
            assert_eq!(
                f.report(launch(&f, &project, &state, StartOpts::defaults()), 0)["action"],
                "Skipped"
            );
            assert_eq!(
                f.invocations(&state),
                vec!["pnpm", "2", "install", "--frozen-lockfile"]
            );
            assert_eq!(f.events(&state), vec!["install"]);
        }
    }

    #[test]
    fn member_edit_addition_and_removal_cannot_reuse_root_only_stamps() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = workspace(&mut f, "members", "packages: ['packages/*']\n");
        let roots = [
            (
                "package.json",
                fs::read(project.join("package.json")).unwrap(),
            ),
            (
                "pnpm-workspace.yaml",
                fs::read(project.join("pnpm-workspace.yaml")).unwrap(),
            ),
            (
                "pnpm-lock.yaml",
                fs::read(project.join("pnpm-lock.yaml")).unwrap(),
            ),
        ];
        let mut previous =
            f.report(launch(&f, &project, &state, StartOpts::defaults()), 0)["fingerprint"].clone();
        for op in ["edit", "add", "remove"] {
            match op {
                "edit" => {
                    member(&project, "a", "2.0.0");
                }
                "add" => {
                    member(&project, "b", "1.0.0");
                }
                "remove" => {
                    fs::rename(project.join("packages/b"), f.root.join("retained-b")).unwrap();
                }
                _ => unreachable!(),
            }
            for (name, orig) in &roots {
                assert_eq!(&fs::read(project.join(name)).unwrap(), orig);
            }
            let report = f.report(launch(&f, &project, &state, StartOpts::defaults()), 0);
            assert_eq!(report["action"], "Installed");
            assert_ne!(report["fingerprint"]["hash"], previous["hash"]);
            assert_eq!(report["fingerprint_changed_from"], previous["hash"]);
            assert_eq!(
                f.report(launch(&f, &project, &state, StartOpts::defaults()), 0)["action"],
                "Skipped"
            );
            previous = report["fingerprint"].clone();
        }
        assert_eq!(f.events(&state), vec!["install"; 4]);
    }

    #[test]
    fn yaml_catalogs_and_member_specific_configuration_invalidate() {
        let mut f = PrepareFixture::new(false);
        for name in [
            "pnpm-workspace.yaml",
            "packages/a/pnpm-lock.yaml",
            "packages/a/.npmrc",
        ] {
            let (project, state) = workspace(
                &mut f,
                &format!("config-{}", name.replace('/', "-")),
                "packages: ['packages/*']\n",
            );
            let path = project.join(name);
            if name != "pnpm-workspace.yaml" {
                fs::write(&path, "initial member settings\n").unwrap();
            }
            let first = f.report(launch(&f, &project, &state, StartOpts::defaults()), 0);
            assert_eq!(
                f.report(launch(&f, &project, &state, StartOpts::defaults()), 0)["action"],
                "Skipped"
            );
            fs::write(
                &path,
                if name == "pnpm-workspace.yaml" {
                    "packages: ['packages/*']\ncatalog:\n chalk: '^5.0.0'\n"
                } else {
                    "changed member settings\n"
                },
            )
            .unwrap();
            let second = f.report(launch(&f, &project, &state, StartOpts::defaults()), 0);
            assert_eq!(second["action"], "Installed");
            assert!(
                second["fingerprint"]["sources"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v.as_str() == Some(name))
            );
            assert_ne!(first["fingerprint"]["hash"], second["fingerprint"]["hash"]);
            assert_eq!(f.events(&state), vec!["install", "install"]);
        }
    }

    #[test]
    fn inflight_yaml_or_member_change_keeps_the_uncertainty_fence() {
        let mut f = PrepareFixture::new(false);
        for op in ["yaml", "member", "member-lock", "add", "remove-yaml"] {
            let (project, state) = workspace(
                &mut f,
                &format!("inflight-{op}"),
                "packages: ['packages/*']\n",
            );
            let child = launch(
                &f,
                &project,
                &state,
                StartOpts {
                    mode: "blocked",
                    ..StartOpts::defaults()
                },
            );
            eventually(|| state.join("started").exists(), "installer did not start");
            match op {
                "yaml" => fs::write(
                    project.join("pnpm-workspace.yaml"),
                    "packages: ['packages/*']\nhoist: false\n",
                )
                .unwrap(),
                "member" => {
                    member(&project, "a", "2.0.0");
                }
                "member-lock" => {
                    fs::write(project.join("packages/a/pnpm-lock.yaml"), "changed lock\n").unwrap();
                }
                "add" => {
                    member(&project, "b", "1.0.0");
                }
                "remove-yaml" => {
                    fs::rename(
                        project.join("pnpm-workspace.yaml"),
                        project.join("retained.yaml"),
                    )
                    .unwrap();
                }
                _ => unreachable!(),
            }
            fs::write(state.join("release"), "release\n").unwrap();
            assert_eq!(f.report(child, 1)["action"], "Failed");
            assert_eq!(
                f.report(launch(&f, &project, &state, StartOpts::defaults()), 1)["action"],
                "Failed"
            );
            assert_eq!(f.events(&state), vec!["install"]);
            assert!(f.journals().iter().all(|p| fs::read(p).unwrap() == RUNNING));
        }
    }

    #[test]
    fn stale_workspace_failure_never_runs_the_users_command() {
        let mut f = PrepareFixture::new(false);
        for runtime in ["node", "bun"] {
            let (project, state) = workspace(
                &mut f,
                &format!("execution-{runtime}"),
                "packages: ['packages/*']\n",
            );
            f.report(launch(&f, &project, &state, StartOpts::defaults()), 0);
            member(&project, "b", "1.0.0");
            let mut child = launch(
                &f,
                &project,
                &state,
                StartOpts {
                    mode: "failure",
                    execute: true,
                    runtime,
                    ..StartOpts::defaults()
                },
            );
            let (code, stdout, stderr) = child.wait_output(Duration::from_secs(8));
            assert_eq!(
                code,
                121,
                "stdout={}\nstderr={}",
                String::from_utf8_lossy(&stdout),
                String::from_utf8_lossy(&stderr),
            );
            assert_eq!(f.events(&state), vec!["install", "install"]);
            assert!(!state.join("user-command").exists());
        }
    }

    #[test]
    fn invalid_yaml_refuses_before_install_and_allows_explicit_repair() {
        let mut f = PrepareFixture::new(false);
        let cases = [
            "packages: [false]",
            "packages: []\npackages: ['other/*']",
            "packages: ['../outside']",
            "defaults: &x {packages: ['other/*']}\n<<: *x",
        ];
        for (index, yaml) in cases.into_iter().enumerate() {
            let (project, state) = workspace(&mut f, &format!("invalid-{index}"), yaml);
            let existing: BTreeSet<PathBuf> = f.journals().into_iter().collect();
            assert_eq!(
                f.report(launch(&f, &project, &state, StartOpts::defaults()), 1)["action"],
                "Failed"
            );
            assert!(f.events(&state).is_empty());
            let added: Vec<PathBuf> = f
                .journals()
                .into_iter()
                .filter(|j| !existing.contains(j))
                .collect();
            assert_eq!(added.len(), 1);
            assert!(fs::read(&added[0]).unwrap().is_empty());
            fs::write(
                project.join("pnpm-workspace.yaml"),
                "packages: ['packages/*']\n",
            )
            .unwrap();
            assert_eq!(
                f.report(launch(&f, &project, &state, StartOpts::defaults()), 0)["action"],
                "Installed"
            );
            assert_eq!(f.events(&state), vec!["install"]);
        }
    }

    #[test]
    fn pnpm_without_a_lock_is_not_bootstrapped_by_another_manager() {
        let mut f = PrepareFixture::new(false);
        let (project, state) = workspace(&mut f, "no-lock", "packages: ['packages/*']\n");
        fs::rename(
            project.join("pnpm-lock.yaml"),
            project.join("retained-lock.yaml"),
        )
        .unwrap();
        assert_eq!(
            f.report(launch(&f, &project, &state, StartOpts::defaults()), 1)["action"],
            "Failed"
        );
        assert!(f.invocations(&state).is_empty());
        let journals = f.journals();
        assert_eq!(journals.len(), 1);
        assert!(fs::read(&journals[0]).unwrap().is_empty());
        fs::rename(
            project.join("retained-lock.yaml"),
            project.join("pnpm-lock.yaml"),
        )
        .unwrap();
        assert_eq!(
            f.report(launch(&f, &project, &state, StartOpts::defaults()), 0)["action"],
            "Installed"
        );
        assert_eq!(
            f.invocations(&state),
            vec!["pnpm", "2", "install", "--frozen-lockfile"]
        );
    }

    #[test]
    fn real_offline_pnpm_refuses_stale_workspace_lock_then_installs_repaired_graph() {
        if std::env::var("RCH_TEST_REAL_PNPM").as_deref() != Ok("1") {
            return;
        }
        let pnpm = find_in_path("pnpm").expect("RCH_TEST_REAL_PNPM=1 requires pnpm");
        let node = find_in_path("node").expect("RCH_TEST_REAL_PNPM=1 requires node");
        let mut f = PrepareFixture::new(false);
        let (project, _) = workspace(&mut f, "real", "packages: ['packages/*']\n");
        fs::rename(
            project.join("pnpm-lock.yaml"),
            project.join("retained-synthetic-lock.yaml"),
        )
        .unwrap();
        fs::write(
            project.join("package.json"),
            json!({
                "name": "root",
                "private": true,
                "dependencies": {"rch-pnpm-a": "workspace:*"},
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            project.join("pnpm-workspace.yaml"),
            format!(
                "packages: ['packages/*']\nstoreDir: {}\n",
                serde_json::to_string(&f.root.join("store").to_string_lossy()).unwrap()
            ),
        )
        .unwrap();
        let env = BTreeMap::from([
            (
                "PATH".into(),
                format!(
                    "{}:{}:/usr/bin:/bin",
                    pnpm.parent().unwrap().display(),
                    node.parent().unwrap().display()
                ),
            ),
            ("HOME".into(), f.home.to_string_lossy().into_owned()),
            (
                "XDG_CACHE_HOME".into(),
                f.home.join(".cache").to_string_lossy().into_owned(),
            ),
            (
                "XDG_CONFIG_HOME".into(),
                f.home.join(".config").to_string_lossy().into_owned(),
            ),
            ("LC_ALL".into(), "C".into()),
            ("CI".into(), "true".into()),
            ("COREPACK_ENABLE_NETWORK".into(), "0".into()),
            ("npm_config_offline".into(), "true".into()),
            ("npm_config_ignore_scripts".into(), "true".into()),
            ("npm_config_update_notifier".into(), "false".into()),
            ("TOKIO_WORKER_THREADS".into(), "2".into()),
            ("RCH_PREPARE_INSTALL_TIMEOUT_SECS".into(), "20".into()),
        ]);
        let prepare = |expected: i32| -> Value {
            let out = run_checked(
                &[
                    WORKER,
                    "prepare",
                    "--project",
                    project.to_str().unwrap(),
                    "--runtime",
                    "node",
                ],
                &project,
                &env,
                expected,
            );
            serde_json::from_slice(&out.stdout).unwrap()
        };
        let pnpm_s = pnpm.to_str().unwrap();
        let node_s = node.to_str().unwrap();
        run_checked(
            &[
                pnpm_s,
                "install",
                "--lockfile-only",
                "--offline",
                "--ignore-scripts",
            ],
            &project,
            &env,
            0,
        );
        assert_eq!(prepare(0)["action"], "Installed");
        assert_eq!(prepare(0)["action"], "Skipped");
        run_checked(
            &[
                node_s,
                "-e",
                "if(require('rch-pnpm-a')!=='a')process.exit(1)",
            ],
            &project,
            &env,
            0,
        );
        let roots = [
            (
                "package.json",
                fs::read(project.join("package.json")).unwrap(),
            ),
            (
                "pnpm-workspace.yaml",
                fs::read(project.join("pnpm-workspace.yaml")).unwrap(),
            ),
            (
                "pnpm-lock.yaml",
                fs::read(project.join("pnpm-lock.yaml")).unwrap(),
            ),
        ];
        member(&project, "b", "1.0.0");
        let member_pkg = project.join("packages/a/package.json");
        let mut meta: Value =
            serde_json::from_str(&fs::read_to_string(&member_pkg).unwrap()).unwrap();
        meta["dependencies"] = json!({"rch-pnpm-b": "workspace:*"});
        fs::write(&member_pkg, meta.to_string()).unwrap();
        fs::write(
            project.join("packages/a/index.js"),
            "module.exports='a'+require('rch-pnpm-b');\n",
        )
        .unwrap();
        for (name, orig) in &roots {
            assert_eq!(&fs::read(project.join(name)).unwrap(), orig);
        }
        assert_eq!(prepare(1)["action"], "Failed");
        run_checked(
            &[
                pnpm_s,
                "install",
                "--lockfile-only",
                "--offline",
                "--ignore-scripts",
            ],
            &project,
            &env,
            0,
        );
        assert_eq!(prepare(0)["action"], "Installed");
        assert_eq!(prepare(0)["action"], "Skipped");
        run_checked(
            &[
                node_s,
                "-e",
                "if(require('rch-pnpm-a')!=='ab')process.exit(1)",
            ],
            &project,
            &env,
            0,
        );
    }
}

mod outputs {
    use super::*;

    fn workspace(
        f: &mut PrepareFixture,
        name: &str,
        lock: &str,
        declaration: Option<Value>,
    ) -> (PathBuf, PathBuf, Vec<String>) {
        let (project, state) = f.project(name, Some(lock));
        fs::write(
            project.join("package.json"),
            json!({
                "name": "root",
                "private": true,
                "workspaces": declaration.unwrap_or_else(|| json!(["packages/*"])),
            })
            .to_string(),
        )
        .unwrap();
        let mut paths = vec!["package.json".to_owned(), lock.to_owned()];
        if lock == "pnpm-lock.yaml" {
            fs::write(
                project.join("pnpm-workspace.yaml"),
                "packages:\n  - 'packages/*'\n",
            )
            .unwrap();
            paths.push("pnpm-workspace.yaml".to_owned());
        }
        for member_name in ["a", "b"] {
            let dir = project.join("packages").join(member_name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("package.json"),
                json!({"name": member_name, "version": "1.0.0"}).to_string(),
            )
            .unwrap();
            fs::write(
                dir.join("index.js"),
                format!("selected member {member_name}\n"),
            )
            .unwrap();
            paths.push(format!("packages/{member_name}/package.json"));
            paths.push(format!("packages/{member_name}/index.js"));
        }
        (project, state, paths)
    }

    #[test]
    fn fresh_and_retained_inventory_covers_files_links_and_empty_directories() {
        let mut f = PrepareFixture::new(true);
        let (project, state) = f.project("fresh", Some("package-lock.json"));
        let request = f.request(
            &project,
            &["package.json", "package-lock.json"],
            None,
            None,
            "attempt-1",
        );
        let (_, inspected) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &request,
                "inspect",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            false,
        );
        assert!(inspected.is_null());
        let (_, first) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &request,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            true,
        );
        assert_eq!(first["disposition"], "fresh");
        let inventory = &first["state"]["inventory"];
        assert!(
            inventory["directories"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str() == Some("node_modules/pkg/empty"))
        );
        let links: Vec<&Value> = inventory["files"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["kind"] == "symlink")
            .collect();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0]["path"], "node_modules/.bin/fixture-tool");
        assert_eq!(links[0]["symlink_target"], "../pkg/index.js");
        let (_, after_inspect) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &request,
                "inspect",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            false,
        );
        assert_eq!(after_inspect, first["state"]);
        let mut second_request = request;
        second_request["attempt_id"] = json!("attempt-2");
        let (_, second) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &second_request,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            true,
        );
        assert_eq!(second["disposition"], "retained");
        assert_eq!(first["state"], second["state"]);
        assert_ne!(first["request_digest"], second["request_digest"]);
        assert_eq!(f.events(&state), vec!["install"]);
        assert_eq!(fs::read(&f.journals()[0]).unwrap(), IDLE);
        let completed: Value =
            serde_json::from_slice(&fs::read(&f.completed_records()[0]).unwrap()).unwrap();
        assert_eq!(
            completed,
            json!({"request": second_request, "attestation": second})
        );
    }

    #[test]
    fn fresh_selected_node_modules_are_preserved_and_never_owned_as_outputs() {
        let mut f = PrepareFixture::new(true);
        let (project, state) = f.project("selected", Some("bun.lock"));
        fs::create_dir(project.join("node_modules")).unwrap();
        let selected = project.join("node_modules/pinned.txt");
        fs::write(&selected, "selected archive bytes\n").unwrap();
        let request = f.request(
            &project,
            &["package.json", "bun.lock", "node_modules/pinned.txt"],
            None,
            None,
            "attempt-1",
        );
        let original = fs::read(&selected).unwrap();
        let (_, first) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &request,
                "install",
                "bun",
                "bun",
                "immediate",
                &[],
            ),
            true,
        );
        assert_eq!(fs::read(&selected).unwrap(), original);
        assert!(
            !first["state"]["inventory"]["files"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["path"] == "node_modules/pinned.txt")
        );
        assert!(
            !first["state"]["inventory"]["directories"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d == "node_modules")
        );
        assert_eq!(
            f.invocations(&state),
            vec!["bun", "2", "install", "--frozen-lockfile"]
        );
        fs::write(&selected, "planted archive bytes\n").unwrap();
        f.refused(
            f.proof(
                &project,
                &state,
                &request,
                "inspect",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            Some("selected source changed"),
        );
        assert_eq!(f.events(&state), vec!["install"]);
    }

    #[test]
    fn legacy_fingerprint_and_idle_journal_cannot_adopt_retained_additions() {
        let mut f = PrepareFixture::new(true);
        let (project, state) = f.project("legacy", Some("package-lock.json"));
        let request = f.request(
            &project,
            &["package.json", "package-lock.json"],
            None,
            None,
            "attempt-1",
        );
        assert_eq!(
            f.report(f.start(&project, &state, StartOpts::defaults()), 0)["action"],
            "Installed"
        );
        for mode in ["inspect", "install"] {
            f.refused(
                f.proof(
                    &project,
                    &state,
                    &request,
                    mode,
                    "npm",
                    "node",
                    "immediate",
                    &[],
                ),
                Some("no completed ownership record"),
            );
        }
        assert_eq!(f.events(&state), vec!["install"]);
        assert!(f.completed_records().is_empty());
        assert_eq!(fs::read(&f.journals()[0]).unwrap(), IDLE);
    }

    #[test]
    fn selected_only_baseline_with_legacy_stamp_still_runs_a_fresh_installer() {
        let mut f = PrepareFixture::new(true);
        let (project, state) = f.project("selected-legacy", Some("package-lock.json"));
        assert_eq!(
            f.report(f.start(&project, &state, StartOpts::defaults()), 0)["action"],
            "Installed"
        );
        let mut request = f.request(
            &project,
            &[
                "package.json",
                "package-lock.json",
                "node_modules/fixture-dependency",
                "node_modules/pkg/index.js",
                "node_modules/.bin/fixture-tool",
            ],
            None,
            None,
            "attempt-1",
        );
        let dirs = request["directories"].as_array_mut().unwrap();
        dirs.push(json!("node_modules/pkg/empty"));
        dirs.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
        fs::write(
            f.bin.join("npm"),
            "#!/bin/sh\nset -eu\n[ \"$#\" = 3 ] && [ \"$1\" = --prefix ] && [ \"$2\" = \"$PWD\" ] && [ \"$3\" = ci ]\nprintf 'install\\n' >> \"$RCH_PREPARE_TEST_STATE/events\"\nprintf 'new output\\n' > node_modules/new-output\n",
        )
        .unwrap();
        let (_, accepted) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &request,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            true,
        );
        assert_eq!(accepted["disposition"], "fresh");
        let files: Vec<&str> = accepted["state"]["inventory"]["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["path"].as_str().unwrap())
            .collect();
        assert_eq!(files, vec!["node_modules/new-output"]);
        assert_eq!(f.events(&state), vec!["install", "install"]);
    }

    #[test]
    fn registered_content_mode_missing_entry_and_new_empty_directory_are_checked() {
        let mut f = PrepareFixture::new(true);
        for kind in ["bytes", "mode", "missing", "extra", "empty-directory"] {
            let (project, state) = f.project(&format!("tamper-{kind}"), Some("package-lock.json"));
            let request = f.request(
                &project,
                &["package.json", "package-lock.json"],
                None,
                None,
                "attempt-1",
            );
            f.accepted_raw(
                f.proof(
                    &project,
                    &state,
                    &request,
                    "install",
                    "npm",
                    "node",
                    "immediate",
                    &[],
                ),
                true,
            );
            let path = project.join("node_modules/fixture-dependency");
            match kind {
                "bytes" => fs::write(&path, b"tampered\n").unwrap(),
                "mode" => fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap(),
                "missing" => fs::rename(&path, f.root.join(format!("retained-{kind}"))).unwrap(),
                "extra" => {
                    fs::write(project.join("node_modules/unregistered.js"), "planted\n").unwrap()
                }
                "empty-directory" => {
                    fs::create_dir(project.join("node_modules/unregistered-empty")).unwrap()
                }
                _ => unreachable!(),
            }
            f.refused(
                f.proof(
                    &project,
                    &state,
                    &request,
                    "inspect",
                    "npm",
                    "node",
                    "immediate",
                    &[],
                ),
                Some("inventory changed"),
            );
            f.refused(
                f.proof(
                    &project,
                    &state,
                    &request,
                    "install",
                    "npm",
                    "node",
                    "immediate",
                    &[],
                ),
                Some("inventory changed"),
            );
            assert_eq!(f.events(&state), vec!["install"]);
        }
    }

    #[test]
    fn installer_selected_mutation_and_escape_links_keep_running_fence() {
        let mut f = PrepareFixture::new(true);
        for kind in ["selected", "escape"] {
            let (project, state) = f.project(&format!("unsafe-{kind}"), Some("package-lock.json"));
            let mut paths = vec!["package.json", "package-lock.json"];
            let mut extra = Vec::new();
            if kind == "selected" {
                fs::create_dir(project.join("node_modules")).unwrap();
                fs::write(project.join("node_modules/pinned.txt"), "selected\n").unwrap();
                paths.push("node_modules/pinned.txt");
                extra.push(("RCH_PROOF_MUTATE_SELECTED", "1".to_owned()));
            } else {
                let outside = f.root.join("outside");
                fs::write(&outside, "retain outside bytes\n").unwrap();
                extra.push(("RCH_PROOF_ESCAPE", "1".to_owned()));
                extra.push(("RCH_PROOF_OUTSIDE", outside.to_string_lossy().into_owned()));
            }
            let request = f.request(&project, &paths, None, None, "attempt-1");
            f.refused(
                f.proof(
                    &project,
                    &state,
                    &request,
                    "install",
                    "npm",
                    "node",
                    "immediate",
                    &extra,
                ),
                None,
            );
            f.refused(
                f.proof(
                    &project,
                    &state,
                    &request,
                    "install",
                    "npm",
                    "node",
                    "immediate",
                    &[],
                ),
                Some("interrupted or invalid transaction"),
            );
            assert!(f.completed_records().is_empty());
            assert_eq!(f.events(&state), vec!["install"]);
        }
        assert!(f.journals().iter().all(|p| fs::read(p).unwrap() == RUNNING));
    }

    #[test]
    fn subproject_and_workspace_outputs_use_exact_selected_root_paths() {
        let mut f = PrepareFixture::new(true);
        let source = f.root.join("source");
        let project = source.join("vittles");
        let state = f.root.join("nested-state");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir(&state).unwrap();
        f.states.push(state.clone());
        fs::write(
            project.join("package.json"),
            "{\"workspaces\":[\"packages/*\"]}",
        )
        .unwrap();
        fs::write(project.join("package-lock.json"), "{\"lockfileVersion\":3}").unwrap();
        let member = project.join("packages/a");
        fs::create_dir_all(&member).unwrap();
        fs::write(member.join("package.json"), "{\"name\":\"member\"}").unwrap();
        let request = f.request(
            &member,
            &[
                "package.json",
                "package-lock.json",
                "packages/a/package.json",
            ],
            Some(&source),
            Some(&project),
            "attempt-1",
        );
        let (_, accepted) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &request,
                "install",
                "npm",
                "node",
                "immediate",
                &[("RCH_PROOF_WORKSPACE", "1".into())],
            ),
            true,
        );
        assert_eq!(
            accepted["state"]["project"],
            project.to_string_lossy().as_ref()
        );
        let files: Vec<&str> = accepted["state"]["inventory"]["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["path"].as_str().unwrap())
            .collect();
        assert!(files.contains(&"vittles/packages/a/node_modules/member/index.js"));
        assert!(files.iter().all(|p| p.starts_with("vittles/")));
        let (_, inspected) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &request,
                "inspect",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            false,
        );
        assert_eq!(inspected, accepted["state"]);
    }

    #[test]
    fn workspace_members_share_frozen_root_install_and_retained_outputs() {
        let mut f = PrepareFixture::new(true);
        for (lock, manager) in [
            ("package-lock.json", "npm"),
            ("bun.lock", "bun"),
            ("pnpm-lock.yaml", "pnpm"),
        ] {
            for runtime in ["node", "bun"] {
                let (project, state, paths_owned) =
                    workspace(&mut f, &format!("{manager}-{runtime}"), lock, None);
                let paths: Vec<&str> = paths_owned.iter().map(String::as_str).collect();
                let before_journals: BTreeSet<PathBuf> = f.journals().into_iter().collect();
                let before_records: BTreeSet<PathBuf> = f.completed_records().into_iter().collect();
                let original_lock = fs::read(project.join(lock)).unwrap();
                let member_a = project.join("packages/a");
                let first_request = f.request(&member_a, &paths, None, Some(&project), "attempt-1");
                let (_, insp) = f.accepted_raw(
                    f.proof(
                        &project,
                        &state,
                        &first_request,
                        "inspect",
                        manager,
                        runtime,
                        "immediate",
                        &[],
                    ),
                    false,
                );
                assert!(insp.is_null());
                let (_, first) = f.accepted_raw(
                    f.proof(
                        &project,
                        &state,
                        &first_request,
                        "install",
                        manager,
                        runtime,
                        "immediate",
                        &[("RCH_PROOF_WORKSPACE", "1".into())],
                    ),
                    true,
                );
                assert_eq!(first["disposition"], "fresh");
                assert_eq!(first["state"]["package_manager"], manager);
                assert_eq!(
                    first["state"]["project"],
                    project.to_string_lossy().as_ref()
                );
                assert_eq!(
                    first["state"]["root_inode"],
                    fs::metadata(&project).unwrap().ino().to_string()
                );
                assert_eq!(
                    fs::read_to_string(state.join("install-cwd")).unwrap(),
                    format!("{}\n", project.display())
                );
                let inv: BTreeSet<&str> = first["state"]["inventory"]["files"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|e| e["path"].as_str().unwrap())
                    .collect();
                assert!(inv.contains("node_modules/pkg/index.js"));
                assert!(inv.contains("packages/a/node_modules/member/index.js"));

                let member_b = project.join("packages/b");
                let second_request = f.request(
                    &member_b,
                    &paths,
                    None,
                    Some(&project),
                    "other-member-attempt",
                );
                assert_eq!(first_request["files"], second_request["files"]);
                assert_eq!(first_request["directories"], second_request["directories"]);
                let (second_raw, second) = f.accepted_raw(
                    f.proof(
                        &project,
                        &state,
                        &second_request,
                        "install",
                        manager,
                        runtime,
                        "immediate",
                        &[],
                    ),
                    true,
                );
                assert_eq!(second["disposition"], "retained");
                assert_eq!(second["state"], first["state"]);
                assert_ne!(second["request_digest"], first["request_digest"]);
                assert_eq!(f.events(&state), vec!["install"]);
                let expected = if manager == "npm" {
                    vec![manager, "1", "ci"]
                } else {
                    vec![manager, "2", "install", "--frozen-lockfile"]
                };
                assert_eq!(f.invocations(&state), expected);
                assert_eq!(fs::read(project.join(lock)).unwrap(), original_lock);
                assert!(!member_a.join(lock).exists());
                assert!(!member_b.join(lock).exists());
                assert_eq!(
                    f.journals()
                        .into_iter()
                        .filter(|j| !before_journals.contains(j))
                        .count(),
                    1
                );
                assert_eq!(
                    f.completed_records()
                        .into_iter()
                        .filter(|r| !before_records.contains(r))
                        .count(),
                    1
                );
                f.assert_verified(f.verify(
                    &project,
                    &state,
                    &second_raw,
                    &second,
                    Some("."),
                    Some(&member_b),
                    runtime,
                    &[],
                ));
            }
        }
    }

    #[test]
    fn workspace_verify_binds_actual_member_cwd_and_latest_attempt() {
        let mut f = PrepareFixture::new(true);
        let (project, state, paths_owned) =
            workspace(&mut f, "verify-member", "package-lock.json", None);
        let paths: Vec<&str> = paths_owned.iter().map(String::as_str).collect();
        let member_a = project.join("packages/a");
        let member_b = project.join("packages/b");
        let request = f.request(&member_a, &paths, None, Some(&project), "attempt-1");
        let (first_raw, first) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &request,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            true,
        );
        f.refused(
            f.verify(
                &project,
                &state,
                &first_raw,
                &first,
                None,
                Some(&member_a),
                "node",
                &[],
            ),
            Some("requires --invocation-project"),
        );
        for wrong in [&project, &member_b] {
            f.refused(
                f.verify(
                    &project,
                    &state,
                    &first_raw,
                    &first,
                    Some("."),
                    Some(wrong),
                    "node",
                    &[],
                ),
                Some("invocation directory"),
            );
        }
        f.assert_verified(f.verify(
            &project,
            &state,
            &first_raw,
            &first,
            Some("."),
            Some(&member_a),
            "node",
            &[],
        ));
        let next_request = f.request(&member_b, &paths, None, Some(&project), "next-member");
        let (second_raw, second) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &next_request,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            true,
        );
        assert_eq!(second["disposition"], "retained");
        f.refused(
            f.verify(
                &project,
                &state,
                &first_raw,
                &first,
                Some("."),
                Some(&member_a),
                "node",
                &[],
            ),
            Some("does not match"),
        );
        f.assert_verified(f.verify(
            &project,
            &state,
            &second_raw,
            &second,
            Some("."),
            Some(&member_b),
            "node",
            &[],
        ));
        assert_eq!(f.events(&state), vec!["install"]);
    }

    #[test]
    fn workspace_exclusions_and_unmatched_prefixes_refuse_forged_root() {
        let mut f = PrepareFixture::new(true);
        for (label, decl) in [
            ("excluded", json!(["packages/*", "!packages/a"])),
            ("unmatched", json!(["packages/b*"])),
            ("negative-only", json!(["!packages/b"])),
        ] {
            let (project, state, paths_owned) =
                workspace(&mut f, label, "package-lock.json", Some(decl));
            let paths: Vec<&str> = paths_owned.iter().map(String::as_str).collect();
            let before: BTreeSet<PathBuf> = f.journals().into_iter().collect();
            let request = f.request(
                &project.join("packages/a"),
                &paths,
                None,
                Some(&project),
                "attempt-1",
            );
            f.refused(
                f.proof(
                    &project,
                    &state,
                    &request,
                    "install",
                    "npm",
                    "node",
                    "immediate",
                    &[],
                ),
                None,
            );
            assert!(f.events(&state).is_empty());
            let added: Vec<PathBuf> = f
                .journals()
                .into_iter()
                .filter(|j| !before.contains(j))
                .collect();
            assert_eq!(added.len(), 1);
            assert!(fs::read(&added[0]).unwrap().is_empty());
        }
        assert!(f.completed_records().is_empty());
    }

    #[test]
    fn workspace_install_requires_selected_root_lock_and_declarations() {
        let mut f = PrepareFixture::new(true);
        for omitted in ["package-lock.json", "package.json", "pnpm-workspace.yaml"] {
            let pnpm = omitted == "pnpm-workspace.yaml";
            let (project, state, mut paths_owned) = workspace(
                &mut f,
                &format!("unselected-{omitted}"),
                if pnpm {
                    "pnpm-lock.yaml"
                } else {
                    "package-lock.json"
                },
                None,
            );
            paths_owned.retain(|p| p != omitted);
            let paths: Vec<&str> = paths_owned.iter().map(String::as_str).collect();
            let request = f.request(
                &project.join("packages/a"),
                &paths,
                None,
                Some(&project),
                "attempt-1",
            );
            f.refused(
                f.proof(
                    &project,
                    &state,
                    &request,
                    "install",
                    if pnpm { "pnpm" } else { "npm" },
                    "node",
                    "immediate",
                    &[],
                ),
                None,
            );
            assert!(f.events(&state).is_empty());
        }
        assert!(f.completed_records().is_empty());
        assert!(f.journals().iter().all(|p| fs::read(p).unwrap().is_empty()));
    }

    #[test]
    fn nearer_locked_package_prevents_forged_outer_workspace_root() {
        let mut f = PrepareFixture::new(true);
        for boundary in ["own", "independent", "excluded", "conflicting"] {
            let (project, state, mut paths_owned) = workspace(
                &mut f,
                &format!("boundary-{boundary}"),
                "package-lock.json",
                Some(json!(["packages/**"])),
            );
            let before: BTreeSet<PathBuf> = f.journals().into_iter().collect();
            let member = if matches!(boundary, "own" | "conflicting") {
                let m = project.join("packages/a");
                fs::write(m.join("bun.lock"), "member-owned frozen resolution\n").unwrap();
                paths_owned.push("packages/a/bun.lock".into());
                if boundary == "conflicting" {
                    fs::write(m.join("package-lock.json"), "another manager\n").unwrap();
                    paths_owned.push("packages/a/package-lock.json".into());
                }
                m
            } else {
                let group = project.join("packages/group");
                let m = group.join("app");
                fs::create_dir_all(&m).unwrap();
                let mut decl = json!({"name": "independent-root"});
                if boundary == "excluded" {
                    decl["workspaces"] = json!(["other/*"]);
                }
                fs::write(group.join("package.json"), decl.to_string()).unwrap();
                fs::write(
                    group.join("package-lock.json"),
                    "nearest frozen resolution\n",
                )
                .unwrap();
                fs::write(m.join("package.json"), "{\"name\":\"app\"}").unwrap();
                paths_owned.extend([
                    "packages/group/package.json".into(),
                    "packages/group/package-lock.json".into(),
                    "packages/group/app/package.json".into(),
                ]);
                m
            };
            let paths: Vec<&str> = paths_owned.iter().map(String::as_str).collect();
            let request = f.request(&member, &paths, None, Some(&project), "attempt-1");
            f.refused(
                f.proof(
                    &project,
                    &state,
                    &request,
                    "install",
                    "npm",
                    "node",
                    "immediate",
                    &[],
                ),
                None,
            );
            assert!(f.events(&state).is_empty());
            let added: Vec<PathBuf> = f
                .journals()
                .into_iter()
                .filter(|j| !before.contains(j))
                .collect();
            assert_eq!(added.len(), 1);
            assert!(fs::read(&added[0]).unwrap().is_empty());
        }
        assert!(f.completed_records().is_empty());
    }

    #[test]
    fn pnpm_workspace_ascent_requires_explicit_positive_yaml_membership() {
        let mut f = PrepareFixture::new(true);
        for (label, yaml) in [
            ("omitted", "linkWorkspacePackages: true\n"),
            ("null", "packages: null\n"),
            ("empty", "packages: []\n"),
            (
                "excluded",
                "packages:\n  - 'packages/*'\n  - '!packages/a'\n",
            ),
        ] {
            let (project, state, paths_owned) =
                workspace(&mut f, &format!("pnpm-{label}"), "pnpm-lock.yaml", None);
            fs::write(project.join("pnpm-workspace.yaml"), yaml).unwrap();
            let before: BTreeSet<PathBuf> = f.journals().into_iter().collect();
            let paths: Vec<&str> = paths_owned.iter().map(String::as_str).collect();
            let request = f.request(
                &project.join("packages/a"),
                &paths,
                None,
                Some(&project),
                "attempt-1",
            );
            f.refused(
                f.proof(
                    &project,
                    &state,
                    &request,
                    "install",
                    "pnpm",
                    "node",
                    "immediate",
                    &[],
                ),
                None,
            );
            assert!(f.events(&state).is_empty());
            let added: Vec<PathBuf> = f
                .journals()
                .into_iter()
                .filter(|j| !before.contains(j))
                .collect();
            assert_eq!(added.len(), 1);
            assert!(fs::read(&added[0]).unwrap().is_empty());
        }
        assert!(f.completed_records().is_empty());
    }

    #[test]
    fn workspace_selected_source_change_refreshes_root_lifecycle_outputs() {
        let mut f = PrepareFixture::new(true);
        let (project, state, paths_owned) =
            workspace(&mut f, "member-source-change", "package-lock.json", None);
        fs::write(
            f.bin.join("npm"),
            format!(
                "{NPM}\nIFS= read -r selected < packages/a/index.js\n\
                 printf '%s\\n' \"$selected\" > node_modules/member-source\n"
            ),
        )
        .unwrap();
        let member = project.join("packages/a");
        let paths: Vec<&str> = paths_owned.iter().map(String::as_str).collect();
        let request = f.request(&member, &paths, None, Some(&project), "attempt-1");
        let (first_raw, first) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &request,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            true,
        );
        let lock = fs::read(project.join("package-lock.json")).unwrap();
        fs::write(member.join("index.js"), "new selected member input\n").unwrap();
        f.refused(
            f.verify(
                &project,
                &state,
                &first_raw,
                &first,
                Some("."),
                Some(&member),
                "node",
                &[],
            ),
            Some("selected source changed"),
        );
        let mut current = f.request(
            &member,
            &paths,
            None,
            Some(&project),
            "changed-member-source",
        );
        current["source_content_root"] = json!("c".repeat(64));
        let (_, second) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &current,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            true,
        );
        assert_eq!(second["disposition"], "fresh");
        assert_eq!(
            second["state"]["input_fingerprint"],
            first["state"]["input_fingerprint"]
        );
        assert_ne!(
            second["state"]["inventory_digest"],
            first["state"]["inventory_digest"]
        );
        assert_eq!(
            fs::read_to_string(project.join("node_modules/member-source")).unwrap(),
            "new selected member input\n"
        );
        assert_eq!(fs::read(project.join("package-lock.json")).unwrap(), lock);
        assert_eq!(f.events(&state), vec!["install", "install"]);
    }

    #[test]
    fn workspace_declaration_change_during_install_fences_every_member() {
        let mut f = PrepareFixture::new(true);
        let (project, state, paths_owned) = workspace(
            &mut f,
            "declaration-during-install",
            "package-lock.json",
            None,
        );
        let paths: Vec<&str> = paths_owned.iter().map(String::as_str).collect();
        let first_request = f.request(
            &project.join("packages/a"),
            &paths,
            None,
            Some(&project),
            "attempt-1",
        );
        let child = f.proof(
            &project,
            &state,
            &first_request,
            "install",
            "npm",
            "node",
            "blocked",
            &[],
        );
        eventually(
            || state.join("started").exists(),
            "root installer did not start",
        );
        fs::write(
            project.join("package.json"),
            "{\"workspaces\":[\"packages/b\"]}",
        )
        .unwrap();
        fs::write(state.join("release"), "release\n").unwrap();
        f.refused(child, None);
        let second_request = f.request(
            &project.join("packages/b"),
            &paths,
            None,
            Some(&project),
            "other-member-after-mutation",
        );
        f.refused(
            f.proof(
                &project,
                &state,
                &second_request,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            Some("interrupted or invalid transaction"),
        );
        assert_eq!(f.events(&state), vec!["install"]);
        assert!(f.completed_records().is_empty());
        let journals = f.journals();
        assert_eq!(journals.len(), 1);
        assert_eq!(fs::read(&journals[0]).unwrap(), RUNNING);
    }

    #[test]
    fn real_npm_root_proof_serves_hoisted_member_dependencies_and_reuses_them() {
        if std::env::var("RCH_TEST_REAL_NPM").as_deref() != Ok("1") {
            return;
        }
        let npm = find_in_path("npm").expect("RCH_TEST_REAL_NPM=1 requires npm");
        let node = find_in_path("node").expect("RCH_TEST_REAL_NPM=1 requires node");
        let mut f = PrepareFixture::new(true);
        let (project, state) = f.project("real-npm-proof", None);
        let consumer = project.join("packages/consumer");
        let provider = project.join("packages/provider");
        fs::create_dir_all(&consumer).unwrap();
        fs::create_dir_all(&provider).unwrap();
        fs::write(
            project.join("package.json"),
            json!({"name": "rch-offline-root", "private": true, "workspaces": ["packages/*"]})
                .to_string(),
        )
        .unwrap();
        fs::write(
            consumer.join("package.json"),
            json!({
                "name": "rch-offline-consumer",
                "version": "1.0.0",
                "dependencies": {"rch-offline-provider": "1.0.0"},
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            provider.join("package.json"),
            json!({"name": "rch-offline-provider", "version": "1.0.0", "main": "index.js"})
                .to_string(),
        )
        .unwrap();
        fs::write(provider.join("index.js"), "module.exports = 73;\n").unwrap();
        for name in ["npmrc", "npm-globalrc"] {
            fs::write(f.root.join(name), "").unwrap();
        }
        let manager_bin = f.root.join("real-manager-bin");
        fs::create_dir(&manager_bin).unwrap();
        let manager = manager_bin.join("npm");
        fs::write(
            &manager,
            format!(
                "#!/bin/sh\nset -eu\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
                posix_quote(state.join("real-npm-argv").to_str().unwrap()),
                posix_quote(npm.to_str().unwrap()),
            ),
        )
        .unwrap();
        fs::set_permissions(&manager, Permissions::from_mode(0o700)).unwrap();
        let extra = vec![
            (
                "PATH",
                format!(
                    "{}:{}:{}:/usr/bin:/bin",
                    manager_bin.display(),
                    node.parent().unwrap().display(),
                    npm.parent().unwrap().display()
                ),
            ),
            ("npm_config_offline", "true".into()),
            ("npm_config_audit", "false".into()),
            ("npm_config_fund", "false".into()),
            ("npm_config_update_notifier", "false".into()),
            (
                "npm_config_cache",
                f.root.join("npm-cache").to_string_lossy().into_owned(),
            ),
            (
                "npm_config_userconfig",
                f.root.join("npmrc").to_string_lossy().into_owned(),
            ),
            (
                "npm_config_globalconfig",
                f.root.join("npm-globalrc").to_string_lossy().into_owned(),
            ),
        ];
        let actual_env = f.proof_environment(&state, "npm", "immediate", &extra);
        run_checked(
            &[npm.to_str().unwrap(), "install", "--package-lock-only"],
            &project,
            &actual_env,
            0,
        );
        assert!(!project.join("node_modules").exists());
        let lock = fs::read(project.join("package-lock.json")).unwrap();
        let paths = [
            "package.json",
            "package-lock.json",
            "packages/consumer/package.json",
            "packages/provider/package.json",
            "packages/provider/index.js",
        ];
        let request = f.request(&consumer, &paths, None, Some(&project), "attempt-1");
        let (first_raw, first) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &request,
                "install",
                "npm",
                "node",
                "immediate",
                &extra,
            ),
            true,
        );
        assert_eq!(first["disposition"], "fresh");
        assert_eq!(
            first["state"]["project"],
            project.to_string_lossy().as_ref()
        );
        let provider_link = first["state"]["inventory"]["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["path"] == "node_modules/rch-offline-provider")
            .unwrap();
        assert_eq!(provider_link["symlink_target"], "../packages/provider");
        assert!(!consumer.join("node_modules").exists());
        f.assert_verified(f.verify(
            &project,
            &state,
            &first_raw,
            &first,
            Some("."),
            Some(&consumer),
            "node",
            &extra,
        ));
        run_checked(
            &[
                node.to_str().unwrap(),
                "-e",
                "if(require('rch-offline-provider')!==73)process.exit(1)",
            ],
            &consumer,
            &actual_env,
            0,
        );
        let other = f.request(
            &provider,
            &paths,
            None,
            Some(&project),
            "real-provider-member",
        );
        let (second_raw, second) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &other,
                "install",
                "npm",
                "node",
                "immediate",
                &extra,
            ),
            true,
        );
        assert_eq!(second["disposition"], "retained");
        assert_eq!(second["state"], first["state"]);
        f.assert_verified(f.verify(
            &project,
            &state,
            &second_raw,
            &second,
            Some("."),
            Some(&provider),
            "node",
            &extra,
        ));
        assert_eq!(
            fs::read_to_string(state.join("real-npm-argv")).unwrap(),
            format!("--prefix {} ci\n", project.display())
        );
        assert_eq!(fs::read(project.join("package-lock.json")).unwrap(), lock);
        assert_eq!(f.journals().len(), 1);
        assert_eq!(f.completed_records().len(), 1);
    }

    #[test]
    fn input_change_requires_a_new_frozen_install_but_inspect_preserves_ownership() {
        let mut f = PrepareFixture::new(true);
        let (project, state) = f.project("new-input", Some("package-lock.json"));
        let request = f.request(
            &project,
            &["package.json", "package-lock.json"],
            None,
            None,
            "attempt-1",
        );
        let (_, first) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &request,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            true,
        );
        fs::write(
            project.join("package.json"),
            "{\"name\":\"changed\",\"version\":\"2.0.0\"}",
        )
        .unwrap();
        let current_request = f.request(
            &project,
            &["package.json", "package-lock.json"],
            None,
            None,
            "new-input-attempt",
        );
        let (_, inspected) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &current_request,
                "inspect",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            false,
        );
        assert_eq!(inspected, first["state"]);
        fs::write(f.bin.join("npm"), NPM).unwrap();
        let (_, second) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &current_request,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            true,
        );
        assert_eq!(second["disposition"], "fresh");
        assert_ne!(
            second["state"]["input_fingerprint"],
            first["state"]["input_fingerprint"]
        );
        assert_eq!(f.events(&state), vec!["install", "install"]);
    }

    #[test]
    fn runtime_replacement_invalidates_attestation_and_refreshes_frozen_dependencies() {
        let mut f = PrepareFixture::new(true);
        let (project, state) = f.project("runtime-generation", Some("package-lock.json"));
        fs::write(f.bin.join("npm"), NPM).unwrap();
        let runtime = f.bin.join("node");
        fs::write(&runtime, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&runtime, Permissions::from_mode(0o700)).unwrap();
        let request = f.request(
            &project,
            &["package.json", "package-lock.json"],
            None,
            None,
            "attempt-1",
        );
        let (_, initial) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &request,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            true,
        );
        let retained_req = f.request(
            &project,
            &["package.json", "package-lock.json"],
            None,
            None,
            "same-runtime-generation",
        );
        let (retained_raw, retained) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &retained_req,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            true,
        );
        assert_eq!(retained["disposition"], "retained");
        assert_eq!(f.events(&state), vec!["install"]);
        f.assert_verified(f.verify(
            &project,
            &state,
            &retained_raw,
            &retained,
            None,
            None,
            "node",
            &[],
        ));

        let meta = fs::metadata(&runtime).unwrap();
        let times = FileTimes::new()
            .set_accessed(meta.accessed().unwrap())
            .set_modified(meta.modified().unwrap());
        fs::rename(&runtime, f.bin.join("retained-node")).unwrap();
        fs::write(&runtime, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&runtime, Permissions::from_mode(0o700)).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&runtime)
            .unwrap()
            .set_times(times)
            .unwrap();
        f.refused(
            f.verify(
                &project,
                &state,
                &retained_raw,
                &retained,
                None,
                None,
                "node",
                &[],
            ),
            Some("prepared execution inputs changed"),
        );
        let current = f.request(
            &project,
            &["package.json", "package-lock.json"],
            None,
            None,
            "new-runtime-generation",
        );
        let (_, inspected) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &current,
                "inspect",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            false,
        );
        assert_eq!(inspected, initial["state"]);
        let (refreshed_raw, refreshed) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &current,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            true,
        );
        assert_eq!(refreshed["disposition"], "fresh");
        assert_ne!(
            refreshed["state"]["input_fingerprint"],
            initial["state"]["input_fingerprint"]
        );
        assert_eq!(
            refreshed["state"]["inventory_digest"],
            initial["state"]["inventory_digest"]
        );
        assert_eq!(f.events(&state), vec!["install", "install"]);
        assert_eq!(
            f.invocations(&state),
            vec!["npm", "1", "ci", "npm", "1", "ci"]
        );
        f.assert_verified(f.verify(
            &project,
            &state,
            &refreshed_raw,
            &refreshed,
            None,
            None,
            "node",
            &[],
        ));
        let warm_req = f.request(
            &project,
            &["package.json", "package-lock.json"],
            None,
            None,
            "stable-new-runtime",
        );
        let (_, warm) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &warm_req,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            true,
        );
        assert_eq!(warm["disposition"], "retained");
        assert_eq!(f.events(&state), vec!["install", "install"]);
    }

    #[test]
    fn runtime_mutation_during_install_keeps_the_transaction_fenced() {
        let mut f = PrepareFixture::new(true);
        let (project, state) = f.project("runtime-during-install", Some("package-lock.json"));
        let runtime = f.bin.join("node");
        fs::write(&runtime, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&runtime, Permissions::from_mode(0o700)).unwrap();
        let request = f.request(
            &project,
            &["package.json", "package-lock.json"],
            None,
            None,
            "attempt-1",
        );
        let child = f.proof(
            &project,
            &state,
            &request,
            "install",
            "npm",
            "node",
            "blocked",
            &[],
        );
        eventually(|| state.join("started").exists(), "installer did not start");
        fs::write(&runtime, "#!/bin/sh\nexit 1\n").unwrap();
        fs::write(state.join("release"), "release\n").unwrap();
        f.refused(child, Some("package-manager environment changed"));
        assert!(f.completed_records().is_empty());
        assert_eq!(fs::read(&f.journals()[0]).unwrap(), RUNNING);
        f.refused(
            f.proof(
                &project,
                &state,
                &request,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            Some("interrupted or invalid transaction"),
        );
        assert_eq!(f.events(&state), vec!["install"]);
    }

    #[test]
    fn selected_lifecycle_input_change_reinstalls_before_new_attestation() {
        let mut f = PrepareFixture::new(true);
        let (project, state) = f.project("lifecycle-input", Some("package-lock.json"));
        fs::write(
            project.join("package.json"),
            "{\"name\":\"fixture\",\"scripts\":{\"postinstall\":\"sh prepare-dependency.sh\"}}",
        )
        .unwrap();
        let script = project.join("prepare-dependency.sh");
        fs::write(
            &script,
            "printf 'first generation\\n' > node_modules/lifecycle-output\n",
        )
        .unwrap();
        fs::write(
            f.bin.join("npm"),
            format!("{NPM}\nsh ./prepare-dependency.sh\n"),
        )
        .unwrap();
        let paths = ["package.json", "package-lock.json", "prepare-dependency.sh"];
        let request = f.request(&project, &paths, None, None, "attempt-1");
        let (_, first) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &request,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            true,
        );
        let output = project.join("node_modules/lifecycle-output");
        assert_eq!(fs::read(&output).unwrap(), b"first generation\n");
        assert_eq!(first["disposition"], "fresh");

        let unchanged = f.request(&project, &paths, None, None, "unchanged-input-attempt");
        let (_, retained) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &unchanged,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            true,
        );
        assert_eq!(retained["disposition"], "retained");
        assert_eq!(f.events(&state), vec!["install"]);

        fs::write(
            &script,
            "printf 'second generation\\n' > node_modules/lifecycle-output\n",
        )
        .unwrap();
        let mut current = f.request(&project, &paths, None, None, "changed-script-attempt");
        current["source_content_root"] = json!("c".repeat(64));
        let (_, inspected) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &current,
                "inspect",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            false,
        );
        assert_eq!(inspected, retained["state"]);
        let (_, refreshed) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &current,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            true,
        );
        assert_eq!(refreshed["disposition"], "fresh");
        assert_eq!(fs::read(&output).unwrap(), b"second generation\n");
        assert_eq!(f.events(&state), vec!["install", "install"]);
        assert_eq!(
            refreshed["state"]["input_fingerprint"],
            first["state"]["input_fingerprint"]
        );
        assert_ne!(
            refreshed["state"]["inventory_digest"],
            first["state"]["inventory_digest"]
        );
        let completed: Value =
            serde_json::from_slice(&fs::read(&f.completed_records()[0]).unwrap()).unwrap();
        assert_eq!(completed["request"], current);
        assert_eq!(completed["attestation"], refreshed);
        assert_eq!(fs::read(&f.journals()[0]).unwrap(), IDLE);
    }

    #[test]
    fn selected_directory_change_refreshes_lifecycle_outputs() {
        let mut f = PrepareFixture::new(true);
        let (project, state) = f.project("lifecycle-directory", Some("package-lock.json"));
        fs::write(
            project.join("package.json"),
            "{\"name\":\"fixture\",\"scripts\":{\"postinstall\":\"sh prepare-dependency.sh\"}}",
        )
        .unwrap();
        fs::write(
            project.join("prepare-dependency.sh"),
            "if [ -d optional-input ]; then\n\
                 printf 'directory present\\n' > node_modules/lifecycle-output\n\
             else\n\
                 printf 'directory absent\\n' > node_modules/lifecycle-output\n\
             fi\n",
        )
        .unwrap();
        fs::write(
            f.bin.join("npm"),
            format!("{NPM}\nsh ./prepare-dependency.sh\n"),
        )
        .unwrap();
        let paths = ["package.json", "package-lock.json", "prepare-dependency.sh"];
        let request = f.request(&project, &paths, None, None, "attempt-1");
        let (_, initial) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &request,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            true,
        );
        let output = project.join("node_modules/lifecycle-output");
        assert_eq!(fs::read(&output).unwrap(), b"directory absent\n");

        fs::create_dir(project.join("optional-input")).unwrap();
        let mut current = f.request(&project, &paths, None, None, "changed-directory-attempt");
        current["directories"] = json!(["optional-input"]);
        current["source_content_root"] = json!("d".repeat(64));
        assert_eq!(request["files"], current["files"]);
        let (_, inspected) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &current,
                "inspect",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            false,
        );
        assert_eq!(inspected, initial["state"]);
        let (_, refreshed) = f.accepted_raw(
            f.proof(
                &project,
                &state,
                &current,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            true,
        );
        assert_eq!(refreshed["disposition"], "fresh");
        assert_eq!(fs::read(&output).unwrap(), b"directory present\n");
        assert_eq!(f.events(&state), vec!["install", "install"]);
        assert_eq!(
            refreshed["state"]["input_fingerprint"],
            initial["state"]["input_fingerprint"]
        );
    }

    #[test]
    fn interrupted_install_cannot_publish_or_reuse_completed_state() {
        let mut f = PrepareFixture::new(true);
        let (project, state) = f.project("interrupted", Some("package-lock.json"));
        let request = f.request(
            &project,
            &["package.json", "package-lock.json"],
            None,
            None,
            "attempt-1",
        );
        let mut child = f.proof(
            &project,
            &state,
            &request,
            "install",
            "npm",
            "node",
            "blocked",
            &[],
        );
        eventually(|| state.join("started").exists(), "installer did not start");
        assert_eq!(fs::read(&f.journals()[0]).unwrap(), RUNNING);
        assert!(f.completed_records().is_empty());
        child.kill_and_wait();
        fs::write(state.join("release"), "release\n").unwrap();
        f.refused(
            f.proof(
                &project,
                &state,
                &request,
                "inspect",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            Some("interrupted or invalid transaction"),
        );
        f.refused(
            f.proof(
                &project,
                &state,
                &request,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            Some("interrupted or invalid transaction"),
        );
        assert!(f.completed_records().is_empty());
        assert_eq!(f.events(&state), vec!["install"]);
    }

    #[test]
    fn success_receipt_waits_for_lifecycle_descendant_output() {
        let mut f = PrepareFixture::new(true);
        let (project, state) = f.project("descendant-proof", Some("package-lock.json"));
        let request = f.request(
            &project,
            &["package.json", "package-lock.json"],
            None,
            None,
            "attempt-1",
        );
        let mut child = f.proof(
            &project,
            &state,
            &request,
            "install",
            "npm",
            "node",
            "descendants",
            &[("RCH_PREPARE_TEST_LEADER_EXIT", "0".into())],
        );
        f.release_installer_leader(&child, &state);
        child.assert_stays_running(
            Duration::from_millis(200),
            "success receipt must wait for descendant",
        );
        assert!(f.completed_records().is_empty());
        assert_eq!(fs::read(&f.journals()[0]).unwrap(), RUNNING);
        fs::write(state.join("release"), "release\n").unwrap();
        let (_, accepted) = f.accepted_raw(child, true);
        let files = accepted["state"]["inventory"]["files"].as_array().unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0]["sha256"], sha256_hex(b"descendant output\n"));
        assert!(state.join("descendant-finished").exists());
    }

    #[test]
    fn corrupt_linked_or_public_completed_record_is_not_reconstructed() {
        let mut f = PrepareFixture::new(true);
        for kind in ["corrupt", "linked", "public", "symlink"] {
            let (project, state) = f.project(&format!("record-{kind}"), Some("package-lock.json"));
            let request = f.request(
                &project,
                &["package.json", "package-lock.json"],
                None,
                None,
                "attempt-1",
            );
            let before: BTreeSet<PathBuf> = f.completed_records().into_iter().collect();
            f.accepted_raw(
                f.proof(
                    &project,
                    &state,
                    &request,
                    "install",
                    "npm",
                    "node",
                    "immediate",
                    &[],
                ),
                true,
            );
            let added: Vec<PathBuf> = f
                .completed_records()
                .into_iter()
                .filter(|r| !before.contains(r))
                .collect();
            assert_eq!(added.len(), 1);
            let record = &added[0];
            match kind {
                "corrupt" => fs::write(record, "{\"request\":").unwrap(),
                "linked" => fs::hard_link(record, f.root.join(format!("{kind}-receipt"))).unwrap(),
                "public" => fs::set_permissions(record, Permissions::from_mode(0o644)).unwrap(),
                "symlink" => {
                    let retained = f.root.join(format!("{kind}-receipt"));
                    fs::rename(record, &retained).unwrap();
                    symlink(&retained, record).unwrap();
                }
                _ => unreachable!(),
            }
            f.refused(
                f.proof(
                    &project,
                    &state,
                    &request,
                    "inspect",
                    "npm",
                    "node",
                    "immediate",
                    &[],
                ),
                None,
            );
            f.refused(
                f.proof(
                    &project,
                    &state,
                    &request,
                    "install",
                    "npm",
                    "node",
                    "immediate",
                    &[],
                ),
                None,
            );
            assert_eq!(f.events(&state), vec!["install"]);
        }
    }

    #[test]
    fn replaced_project_inode_cannot_reuse_identical_retained_bytes() {
        let mut f = PrepareFixture::new(true);
        let (project, state) = f.project("replacement", Some("package-lock.json"));
        let request = f.request(
            &project,
            &["package.json", "package-lock.json"],
            None,
            None,
            "attempt-1",
        );
        f.accepted_raw(
            f.proof(
                &project,
                &state,
                &request,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            true,
        );
        let retained = f.root.join("original-project");
        fs::rename(&project, &retained).unwrap();
        copy_tree_symlinks(&retained, &project);
        f.refused(
            f.proof(
                &project,
                &state,
                &request,
                "inspect",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            Some("project inode changed"),
        );
        assert_eq!(f.events(&state), vec!["install"]);
    }

    #[test]
    fn unlocked_proof_request_refuses_before_starting_an_installer() {
        let mut f = PrepareFixture::new(true);
        let (project, state) = f.project("unlocked", None);
        let request = f.request(&project, &["package.json"], None, None, "attempt-1");
        f.refused(
            f.proof(
                &project,
                &state,
                &request,
                "install",
                "npm",
                "node",
                "immediate",
                &[],
            ),
            Some("requires a selected frozen lockfile"),
        );
        assert!(f.events(&state).is_empty());
        assert!(f.completed_records().is_empty());
        assert!(fs::read(&f.journals()[0]).unwrap().is_empty());
    }
}
