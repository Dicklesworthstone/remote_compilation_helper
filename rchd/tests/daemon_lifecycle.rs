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
/// through outage/recovery/disable races using a pure-Rust driver and POSIX sh
/// fake-SSH transport (bd-gjqj0 / RULE 0.75).
#[cfg(target_os = "linux")]
#[test]
fn offline_worker_process_recovery() {
    offline_worker_recovery_integration::run_all();
}

#[cfg(target_os = "linux")]
mod offline_worker_recovery_integration {
    use nix::sys::signal::{Signal, kill, killpg};
    use nix::unistd::Pid;
    use serde_json::Value;
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    const MIN_DIAL_SPACING_NS: u128 = 3_000_000_000;

    /// Pure POSIX sh SSH transport fixture matching the OpenSSH master/check/command
    /// process contract without spawning an external interpreter per invocation.
    const FAKE_SSH_SCRIPT: &str = r#"#!/bin/sh
set -eu
trap 'exit 143' TERM INT
root=$RCH_OFFLINE_FIXTURE_ROOT
owner=$PPID
all_args=$*

now_secs() {
    date +%s.%N
}

self_stat_fields() {
    IFS= read -r _line < /proc/self/stat || return 1
    _rest=${_line##*)}
    set -- $_rest
    _stat_ppid=$2
    shift 19
    _stat_start_ticks=$1
}

owner_alive() {
    self_stat_fields || return 1
    [ "$_stat_ppid" = "$owner" ]
}

mode_for() {
    IFS= read -r _mode < "$root/modes/$1" || return 1
    printf '%s' "$_mode"
}

append_event() {
    _ev_now=$(now_secs)
    self_stat_fields || _stat_start_ticks=0
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$_ev_now" "$$" "$_stat_start_ticks" "$1" "$2" "$3" \
        >> "$root/ssh-events.tsv"
}

worker_reply() {
    _w=$1
    _cmd=$2
    case "$_cmd" in
        *rch_source_registry_health*) _hp=1 ;;
        *) _hp=0 ;;
    esac
    append_event command "$_w" "$_hp"
    case "$_cmd" in
        *rch_source_registry_health*)
            printf 'health_check\n'
            ;;
        *capabilities*)
            printf '{"rustc_version":"rustc 1.100.0","num_cpus":64,"load_avg_1":0.0,"load_avg_5":0.0,"load_avg_15":0.0,"disk_free_gb":900.0,"disk_total_gb":1000.0,"build_disk_free_gb":900.0,"build_disk_total_gb":1000.0,"projects_root_ok":true}\n'
            ;;
        *telemetry*)
            _ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
            printf '{"version":1,"worker_id":"%s","timestamp":"%s","cpu":{"timestamp":"%s","overall_percent":1.0,"per_core_percent":[1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0,1.0],"num_cores":64,"load_average":{"one_min":0.0,"five_min":0.0,"fifteen_min":0.0,"running_processes":1,"total_processes":10}},"memory":{"timestamp":"%s","total_gb":128.0,"available_gb":120.0,"used_percent":6.25,"pressure_score":1.0,"swap_used_gb":0.0,"dirty_mb":0.0},"collection_duration_ms":1}\n' \
                "$_w" "$_ts" "$_ts" "$_ts"
            ;;
        *"echo ok"*)
            printf 'ok\n'
            ;;
        *rch_canary*|*RCH_CANARY*)
            printf 'rch_canary_ok\n'
            ;;
        *)
            printf '{}\n'
            ;;
    esac
}

is_config=0
is_master=0
control=
operation=
error_log=
last_arg=
while [ "$#" -gt 0 ]; do
    last_arg=$1
    case "$1" in
        -G)
            is_config=1
            shift
            ;;
        -M)
            is_master=1
            shift
            ;;
        -S)
            control=${2:-}
            shift 2
            ;;
        -S*)
            control=${1#-S}
            shift
            ;;
        -O)
            operation=${2:-}
            shift 2
            ;;
        -O*)
            operation=${1#-O}
            shift
            ;;
        -E)
            error_log=${2:-}
            shift 2
            ;;
        -E*)
            error_log=${1#-E}
            shift
            ;;
        *)
            shift
            ;;
    esac
done

if [ "$is_config" -eq 1 ]; then
    printf 'hostname none\nforkafterauthentication no\n'
    exit 0
fi

if [ -n "$operation" ]; then
    if [ "$operation" = "check" ] && [ -n "$control" ] && [ -f "$control" ]; then
        exit 0
    fi
    exit 255
fi

if [ "$is_master" -eq 1 ]; then
    worker=${last_arg##*@}
    mode=$(mode_for "$worker")
    append_event dial "$worker" "$mode"
    if [ "$mode" = "refused" ]; then
        if [ -n "$error_log" ]; then
            printf 'Connection refused\n' > "$error_log"
        fi
        exit 255
    fi
    if [ "$mode" = "healthy" ]; then
        _tmp="$control.tmp.$$"
        # The command process reads a full line under set -e.
        printf '%s\n' "$worker" > "$_tmp"
        mv -f "$_tmp" "$control"
    fi
    while owner_alive; do
        sleep 0.1
    done
    exit 255
fi

if [ -n "$control" ]; then
    IFS= read -r worker < "$control"
    if [ "$(mode_for "$worker")" = "blackhole" ]; then
        _i=0
        _recovered=0
        while [ "$_i" -lt 1200 ] && [ -e "$control" ] && owner_alive; do
            if [ "$(mode_for "$worker")" = "healthy" ]; then
                _recovered=1
                break
            fi
            sleep 0.05
            _i=$((_i + 1))
        done
        if [ "$_recovered" -ne 1 ]; then
            exit 255
        fi
    fi
    worker_reply "$worker" "$all_args"
    exit 0
fi

printf 'fixture refused unexpected SSH invocation: %s\n' "$all_args" >&2
exit 255
"#;

    #[derive(Debug, Clone)]
    struct SshEvent {
        time_ns: u128,
        pid: i32,
        start_ticks: u64,
        kind: String,
        worker: String,
        detail: String,
    }

    #[derive(Debug, Clone, Copy)]
    struct ProcStat {
        state: char,
        pgrp: i32,
        session: i32,
        start_ticks: u64,
        rss: i64,
    }

    #[derive(Debug)]
    struct Observation {
        dial_attempts: usize,
        min_dial_spacing_ns: Option<u128>,
        peak_live_transports: usize,
    }

    struct FixtureConfig {
        recovery_secs: u64,
        cooldown_secs: u64,
        health_interval_secs: u64,
        worker_timeout_secs: u64,
        pooling: bool,
        modes: Vec<(&'static str, &'static str)>,
    }

    impl Default for FixtureConfig {
        fn default() -> Self {
            Self {
                recovery_secs: 3,
                cooldown_secs: 0,
                health_interval_secs: 1,
                worker_timeout_secs: 3,
                pooling: true,
                modes: vec![("offline", "refused"), ("healthy", "healthy")],
            }
        }
    }

    fn now_epoch_ns() -> u128 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after UNIX_EPOCH")
            .as_nanos()
    }

    fn parse_epoch_ns(raw: &str) -> Option<u128> {
        let (secs_str, nanos_str) = raw.split_once('.')?;
        let secs: u128 = secs_str.parse().ok()?;
        let mut padded = [b'0'; 9];
        for (dst, src) in padded.iter_mut().zip(nanos_str.as_bytes().iter().copied()) {
            if !src.is_ascii_digit() {
                return None;
            }
            *dst = src;
        }
        let nanos: u128 = std::str::from_utf8(&padded).ok()?.parse().ok()?;
        secs.checked_mul(1_000_000_000)?.checked_add(nanos)
    }

    fn read_proc_stat(pid: i32) -> Option<ProcStat> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let (_, after) = stat.rsplit_once(')')?;
        let mut fields = after.split_whitespace();
        let state = fields.next()?.chars().next()?;
        let _ppid = fields.next()?;
        let pgrp: i32 = fields.next()?.parse().ok()?;
        let session: i32 = fields.next()?.parse().ok()?;
        // Skip fields[4..19] (15 fields: tty_nr..itrealvalue) to reach starttime (fields[19]).
        let start_ticks: u64 = fields.nth(15)?.parse().ok()?;
        let _vsize = fields.next()?;
        let rss: i64 = fields.next()?.parse().ok()?;
        Some(ProcStat {
            state,
            pgrp,
            session,
            start_ticks,
            rss,
        })
    }

    fn transport_live(event: &SshEvent) -> bool {
        read_proc_stat(event.pid).is_some_and(|st| {
            st.state != 'Z' && st.state != 'X' && st.start_ticks == event.start_ticks && st.rss > 0
        })
    }

    fn verify_proc_pid_namespace() {
        let self_stat = std::fs::read_to_string("/proc/self/stat").expect("read /proc/self/stat");
        let proc_pid: u32 = self_stat
            .split_whitespace()
            .next()
            .expect("pid in /proc/self/stat")
            .parse()
            .expect("numeric pid in /proc/self/stat");
        assert_eq!(
            proc_pid,
            std::process::id(),
            "offline-worker fixture requires /proc in the current PID namespace"
        );
    }

    fn setsid_binary() -> &'static str {
        if Path::new("/usr/bin/setsid").is_file() {
            "/usr/bin/setsid"
        } else if Path::new("/bin/setsid").is_file() {
            "/bin/setsid"
        } else {
            "setsid"
        }
    }

    fn wait_until<T, F>(timeout: Duration, message: &str, mut predicate: F) -> T
    where
        F: FnMut() -> Result<Option<T>, String>,
    {
        let deadline = Instant::now() + timeout;
        let mut last_error: Option<String> = None;
        while Instant::now() < deadline {
            match predicate() {
                Ok(Some(value)) => return value,
                Ok(None) => {}
                Err(error) => last_error = Some(error),
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("{message}; last error: {last_error:?}");
    }

    fn unix_http_request(socket_path: &Path, request_line: &str) -> Result<Value, String> {
        let mut stream = UnixStream::connect(socket_path)
            .map_err(|err| format!("connect {}: {err}", socket_path.display()))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|err| format!("set read timeout: {err}"))?;
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|err| format!("set write timeout: {err}"))?;
        stream
            .write_all(format!("{request_line}\n").as_bytes())
            .map_err(|err| format!("write request {request_line}: {err}"))?;
        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .map_err(|err| format!("read response {request_line}: {err}"))?;
        if !raw.starts_with(b"HTTP/1.0 200 OK") {
            return Err(format!(
                "non-200 response for {request_line}: {}",
                String::from_utf8_lossy(&raw)
            ));
        }
        let header_end = raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .ok_or_else(|| format!("missing HTTP header separator for {request_line}"))?;
        serde_json::from_slice(&raw[header_end + 4..])
            .map_err(|err| format!("parse JSON body for {request_line}: {err}"))
    }

    struct DaemonFixture {
        root: PathBuf,
        socket: PathBuf,
        user: String,
        modes: Mutex<BTreeMap<String, String>>,
        mode_seq: AtomicU64,
        selections: AtomicU64,
        process: Mutex<Option<Child>>,
    }

    impl DaemonFixture {
        fn new(root: PathBuf, config: FixtureConfig) -> Self {
            std::fs::create_dir_all(&root).expect("create fixture root");
            for dir in ["bin", "config", "state", "data", "cache", "run", "modes"] {
                std::fs::create_dir(root.join(dir)).expect("create fixture subdir");
            }

            let ssh = root.join("bin/ssh");
            std::fs::write(&ssh, FAKE_SSH_SCRIPT).expect("write fake ssh");
            std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700))
                .expect("chmod fake ssh");

            std::fs::write(
                root.join("config/daemon.toml"),
                format!(
                    "health_check_interval_secs = {}\nworker_timeout_secs = {}\n\
                     connection_pooling = {}\n[cache_cleanup]\nenabled = false\n",
                    config.health_interval_secs, config.worker_timeout_secs, config.pooling
                ),
            )
            .expect("write daemon.toml");
            std::fs::write(
                root.join("config/config.toml"),
                format!(
                    "[circuit]\nfailure_threshold = 2\nsuccess_threshold = 1\n\
                     open_cooldown_secs = {}\nrecovery_probe_interval_secs = {}\n\
                     [self_test]\nenabled = false\n",
                    config.cooldown_secs, config.recovery_secs
                ),
            )
            .expect("write config.toml");

            let user = whoami::username().unwrap_or_else(|_| "fixture".to_owned());
            let worker_ids: Vec<String> = config
                .modes
                .iter()
                .map(|(worker, _)| (*worker).to_owned())
                .collect();
            let fixture = Self {
                socket: root.join("daemon.sock"),
                root,
                user,
                modes: Mutex::new(BTreeMap::new()),
                mode_seq: AtomicU64::new(0),
                selections: AtomicU64::new(0),
                process: Mutex::new(None),
            };
            fixture.set_modes(&config.modes);
            let refs: Vec<&str> = worker_ids.iter().map(String::as_str).collect();
            fixture.write_workers(&refs);
            fixture
        }

        fn set_modes(&self, changes: &[(&str, &str)]) {
            let mut guard = self.modes.lock().unwrap();
            for &(worker, mode) in changes {
                guard.insert(worker.to_owned(), mode.to_owned());
                let seq = self.mode_seq.fetch_add(1, Ordering::Relaxed);
                let tmp = self.root.join("modes").join(format!(".{worker}.tmp.{seq}"));
                let dst = self.root.join("modes").join(worker);
                std::fs::write(&tmp, format!("{mode}\n")).expect("write mode tmp");
                std::fs::rename(&tmp, &dst).expect("rename mode file");
            }
        }

        fn write_workers(&self, worker_ids: &[&str]) {
            let modes = self.modes.lock().unwrap();
            let mut entries = Vec::with_capacity(worker_ids.len());
            for &worker in worker_ids {
                assert!(modes.contains_key(worker), "unknown mode for {worker}");
                entries.push(format!(
                    "[[workers]]\nid = \"{worker}\"\nhost = \"{worker}\"\nuser = \"{}\"\n\
                     identity_file = \"{}\"\ntotal_slots = 64\npriority = 100\n",
                    self.user,
                    self.root.join("client").display()
                ));
            }
            let content = if entries.is_empty() {
                "workers = []\n".to_owned()
            } else {
                entries.join("\n")
            };
            let tmp = self.root.join("config/workers.next");
            let dst = self.root.join("config/workers.toml");
            std::fs::write(&tmp, content).expect("write workers.next");
            std::fs::rename(&tmp, &dst).expect("rename workers.toml");
        }

        fn start(&self) {
            let log = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.root.join("daemon.log"))
                .expect("open daemon.log");
            let log_err = log.try_clone().expect("clone daemon.log fd");
            let child = Command::new(setsid_binary())
                .arg(env!("CARGO_BIN_EXE_rchd"))
                .args([
                    "--foreground",
                    "--metrics-port",
                    "0",
                    "--no-hot-reload",
                    "--socket",
                ])
                .arg(&self.socket)
                .arg("--workers-config")
                .arg(self.root.join("config/workers.toml"))
                .arg("--history-file")
                .arg(self.root.join("history.jsonl"))
                .current_dir(&self.root)
                .env_clear()
                .env(
                    "PATH",
                    format!("{}:/usr/bin:/bin", self.root.join("bin").display()),
                )
                .env("HOME", &self.root)
                .env("RCH_OFFLINE_FIXTURE_ROOT", &self.root)
                .env("RCH_CONFIG_DIR", self.root.join("config"))
                .env("RCH_STATE_HOME", self.root.join("state"))
                .env("XDG_CONFIG_HOME", self.root.join("config"))
                .env("XDG_DATA_HOME", self.root.join("data"))
                .env("XDG_STATE_HOME", self.root.join("state"))
                .env("XDG_CACHE_HOME", self.root.join("cache"))
                .env("XDG_RUNTIME_DIR", self.root.join("run"))
                .env("NO_COLOR", "1")
                .env("RUST_LOG", "info")
                .stdin(Stdio::null())
                .stdout(log)
                .stderr(log_err)
                .spawn()
                .expect("spawn rchd via setsid");
            *self.process.lock().unwrap() = Some(child);
            wait_until(Duration::from_secs(20), "daemon startup", || {
                self.try_request("GET /health").map(Some)
            });
        }

        fn daemon_pid(&self) -> Option<i32> {
            self.process
                .lock()
                .unwrap()
                .as_ref()
                .map(|child| i32::try_from(child.id()).expect("daemon pid fits in i32"))
        }

        fn stop(&self) {
            let maybe_child = self.process.lock().unwrap().take();
            let Some(mut child) = maybe_child else {
                return;
            };
            let daemon_pid = i32::try_from(child.id()).expect("daemon pid fits in i32");
            let mut groups = BTreeSet::new();
            groups.insert(daemon_pid);
            for dial in self.dials(None, 0) {
                if transport_live(&dial)
                    && let Some(stat) = read_proc_stat(dial.pid)
                    && stat.session == daemon_pid
                {
                    groups.insert(stat.pgrp);
                }
            }
            for group in groups {
                let _ = killpg(Pid::from_raw(group), Signal::SIGKILL);
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Ok(None) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                    Err(_) => break,
                }
            }
        }

        fn daemon_log_tail(&self) -> String {
            let text = std::fs::read_to_string(self.root.join("daemon.log")).unwrap_or_default();
            let start = text.len().saturating_sub(8000);
            text[start..].to_owned()
        }

        fn try_request(&self, line: &str) -> Result<Value, String> {
            {
                let mut guard = self.process.lock().unwrap();
                if let Some(child) = guard.as_mut()
                    && let Ok(Some(status)) = child.try_wait()
                {
                    return Err(format!(
                        "daemon exited ({status}):\n{}",
                        self.daemon_log_tail()
                    ));
                }
            }
            unix_http_request(&self.socket, line)
        }

        fn request(&self, line: &str) -> Value {
            self.try_request(line)
                .unwrap_or_else(|err| panic!("request {line} failed: {err}"))
        }

        fn try_status(&self, worker: &str) -> Result<Value, String> {
            let snapshot = self.try_request("GET /status")?;
            snapshot["workers"]
                .as_array()
                .ok_or_else(|| "missing workers array in /status".to_owned())?
                .iter()
                .find(|entry| entry["id"].as_str() == Some(worker))
                .cloned()
                .ok_or_else(|| format!("worker {worker} not found in /status"))
        }

        fn status(&self, worker: &str) -> Value {
            self.try_status(worker)
                .unwrap_or_else(|err| panic!("status({worker}) failed: {err}"))
        }

        fn events(&self) -> Vec<SshEvent> {
            let path = self.root.join("ssh-events.tsv");
            let Ok(content) = std::fs::read_to_string(&path) else {
                return Vec::new();
            };
            content
                .lines()
                .filter_map(|line| {
                    let mut parts = line.split('\t');
                    let time_ns = parse_epoch_ns(parts.next()?)?;
                    let pid: i32 = parts.next()?.parse().ok()?;
                    let start_ticks: u64 = parts.next()?.parse().ok()?;
                    let kind = parts.next()?.to_owned();
                    let worker = parts.next()?.to_owned();
                    let detail = parts.next()?.to_owned();
                    Some(SshEvent {
                        time_ns,
                        pid,
                        start_ticks,
                        kind,
                        worker,
                        detail,
                    })
                })
                .collect()
        }

        fn dials(&self, worker: Option<&str>, since_ns: u128) -> Vec<SshEvent> {
            self.events()
                .into_iter()
                .filter(|event| {
                    event.kind == "dial"
                        && event.time_ns >= since_ns
                        && worker.is_none_or(|name| event.worker == name)
                })
                .collect()
        }

        fn disconnect_worker(&self, worker: &str, mode: &str) {
            self.set_modes(&[(worker, mode)]);
            for dial in self.dials(Some(worker), 0) {
                if transport_live(&dial) {
                    let _ = kill(Pid::from_raw(dial.pid), Signal::SIGKILL);
                }
            }
        }

        fn freeze_worker(&self, worker: &str) -> Vec<SshEvent> {
            let daemon_pid = self.daemon_pid().expect("daemon running");
            let self_pgrp = read_proc_stat(i32::try_from(std::process::id()).unwrap())
                .expect("read own pgrp")
                .pgrp;
            self.set_modes(&[(worker, "blackhole")]);
            let mut frozen = Vec::new();
            for dial in self.dials(Some(worker), 0) {
                if !transport_live(&dial) {
                    continue;
                }
                if let Some(stat) = read_proc_stat(dial.pid) {
                    assert!(
                        stat.pgrp != daemon_pid && stat.pgrp != self_pgrp,
                        "unexpected transport pgrp {} (daemon={}, self={})",
                        stat.pgrp,
                        daemon_pid,
                        self_pgrp
                    );
                    assert_eq!(
                        stat.session, daemon_pid,
                        "transport {:?} not in daemon session {daemon_pid}",
                        dial
                    );
                    if killpg(Pid::from_raw(stat.pgrp), Signal::SIGSTOP).is_ok() {
                        frozen.push(dial);
                    }
                }
            }
            assert!(
                !frozen.is_empty(),
                "the worker must have an established transport to freeze"
            );
            frozen
        }

        fn select(&self, worker: Option<&str>) -> Option<Value> {
            let seq = self.selections.fetch_add(1, Ordering::Relaxed);
            let mut query =
                format!("GET /select-worker?project=offline-fixture-{seq}&cores=1&runtime=none");
            if let Some(name) = worker {
                query.push_str("&worker=");
                query.push_str(name);
            }
            let response = self.request(&query);
            let selected = response.get("worker").filter(|v| !v.is_null()).cloned();
            if let Some(ref picked) = selected {
                let id = picked["id"].as_str().expect("selected worker id");
                let build_id = response
                    .get("build_id")
                    .and_then(Value::as_u64)
                    .or_else(|| picked.get("build_id").and_then(Value::as_u64));
                let mut release = format!("POST /release-worker?worker={id}&slots=1&exit_code=0");
                if let Some(bid) = build_id {
                    release.push_str(&format!("&build_id={bid}"));
                }
                let _ = self.request(&release);
            }
            selected
        }

        fn reserve_with_toolchain(&self, project: &str) -> Value {
            let encoded_toolchain = "%7B%22channel%22%3A%22stable%22%2C%22date%22%3Anull%2C%22full_version%22%3A%22rustc%201.100.0%22%7D";
            let query = format!(
                "GET /select-worker?project={project}&cores=3&runtime=none&worker=offline\
                 &hook_pid={}&toolchain={encoded_toolchain}",
                std::process::id()
            );
            let deadline = Instant::now() + Duration::from_secs(21);
            loop {
                let reservation = self.request(&query);
                let has_worker = reservation.get("worker").is_some_and(|v| !v.is_null());
                let preflight_race = reservation.get("reason").and_then(Value::as_str)
                    == Some("all_workers_failed_preflight");
                if has_worker || Instant::now() >= deadline || !preflight_race {
                    return reservation;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }

        fn observe(&self, duration: Duration, worker: &str) -> Observation {
            let started_ns = now_epoch_ns();
            let started = Instant::now();
            let mut peak_live = 0usize;
            while started.elapsed() < duration {
                let live = self
                    .dials(Some(worker), 0)
                    .iter()
                    .filter(|event| transport_live(event))
                    .count();
                peak_live = peak_live.max(live);
                std::thread::sleep(Duration::from_millis(50));
            }
            let dials = self.dials(Some(worker), started_ns);
            let min_dial_spacing_ns = dials
                .windows(2)
                .map(|pair| pair[1].time_ns.saturating_sub(pair[0].time_ns))
                .min();
            Observation {
                dial_attempts: dials.len(),
                min_dial_spacing_ns,
                peak_live_transports: peak_live,
            }
        }
    }

    impl Drop for DaemonFixture {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn worker_status_is(status: &Value, expected: &str) -> bool {
        status["status"]
            .as_str()
            .is_some_and(|value| value.eq_ignore_ascii_case(expected))
    }

    fn worker_has_slots(status: &Value) -> bool {
        status["total_slots"]
            .as_u64()
            .is_some_and(|slots| slots > 0)
    }

    fn run_recovery_case(root: PathBuf) {
        let fixture = DaemonFixture::new(root, FixtureConfig::default());
        fixture.start();
        wait_until(Duration::from_secs(12), "mark down", || {
            let st = fixture.try_status("offline")?;
            Ok(worker_status_is(&st, "unreachable").then_some(()))
        });
        wait_until(Duration::from_secs(8), "healthy peer capacity", || {
            let st = fixture.try_status("healthy")?;
            Ok(worker_has_slots(&st).then_some(()))
        });
        let settled_ns = now_epoch_ns();
        let baseline = fixture.dials(Some("offline"), 0).len();
        let observed = fixture.observe(Duration::from_millis(9200), "offline");
        assert!(
            (2..=4).contains(&observed.dial_attempts),
            "prolonged outage dials: {observed:?}"
        );
        assert!(
            observed.peak_live_transports <= 1,
            "prolonged outage live transports: {observed:?}"
        );
        assert!(
            observed
                .min_dial_spacing_ns
                .is_some_and(|ns| ns >= MIN_DIAL_SPACING_NS),
            "prolonged outage spacing: {observed:?}"
        );

        let selected: Vec<Option<Value>> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..12)
                .map(|_| {
                    scope.spawn(|| {
                        let first = fixture.select(None);
                        let second = fixture.select(None);
                        [first, second]
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|handle| handle.join().expect("selection thread"))
                .collect()
        });
        assert!(
            selected
                .iter()
                .all(|worker| worker.as_ref().and_then(|w| w["id"].as_str()) == Some("healthy")),
            "mixed fleet selections: {selected:?}"
        );
        let since_settled = fixture.dials(Some("offline"), settled_ns);
        assert!(
            since_settled.len() <= 5,
            "extra dials during mixed fleet burst: {since_settled:?}"
        );

        let refresh_started_ns = now_epoch_ns();
        let refresh_started = Instant::now();
        let refreshed: Vec<Value> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..12)
                .map(|_| scope.spawn(|| fixture.request("GET /workers/capabilities?refresh=true")))
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("refresh thread"))
                .collect()
        });
        let refresh_elapsed = refresh_started.elapsed();
        for response in &refreshed {
            let offline = response["workers"]
                .as_array()
                .expect("workers array")
                .iter()
                .find(|w| w["id"].as_str() == Some("offline"))
                .expect("offline in capabilities refresh");
            assert!(
                !offline["refresh"]["live"].as_bool().unwrap_or(true),
                "offline worker refresh must not be live: {offline:?}"
            );
        }
        let recovery_dials = fixture.dials(Some("offline"), settled_ns);
        for pair in recovery_dials.windows(2) {
            let spacing = pair[1].time_ns.saturating_sub(pair[0].time_ns);
            assert!(
                spacing >= MIN_DIAL_SPACING_NS,
                "capability refresh broke recovery spacing ({spacing}ns): {recovery_dials:?}"
            );
        }
        let refresh_dials = fixture.dials(Some("offline"), refresh_started_ns).len();
        let max_refresh_dials = usize::try_from(refresh_elapsed.as_secs() / 3).unwrap() + 1;
        assert!(
            refresh_dials <= max_refresh_dials,
            "too many dials during capability refresh ({refresh_dials} > {max_refresh_dials}): {recovery_dials:?}"
        );

        fixture.set_modes(&[("offline", "healthy")]);
        wait_until(Duration::from_secs(8), "automatic recovery", || {
            let st = fixture.try_status("offline")?;
            Ok((worker_status_is(&st, "healthy") && worker_has_slots(&st)).then_some(()))
        });
        assert_eq!(
            fixture.select(Some("offline")).expect("select recovered")["id"].as_str(),
            Some("offline")
        );
        assert!(fixture.dials(Some("offline"), 0).len() > baseline);

        let response = fixture.request("POST /workers/offline/disable?reason=fixture");
        assert_eq!(response["status"].as_str(), Some("ok"), "{response:?}");
        let disabled_count = fixture.dials(Some("offline"), 0).len();
        wait_until(
            Duration::from_secs(3),
            "disabled warm SSH sessions close",
            || {
                let any_live = fixture.dials(Some("offline"), 0).iter().any(transport_live);
                Ok((!any_live).then_some(()))
            },
        );
        let disabled = fixture.observe(Duration::from_secs(4), "offline");
        assert_eq!(disabled.dial_attempts, 0, "{disabled:?}");
        assert!(worker_status_is(&fixture.status("offline"), "disabled"));

        fixture.stop();
        fixture.start();
        let restarted = fixture.observe(Duration::from_secs(4), "offline");
        assert_eq!(restarted.dial_attempts, 0, "{restarted:?}");
        assert_eq!(fixture.dials(Some("offline"), 0).len(), disabled_count);
        assert!(worker_status_is(&fixture.status("offline"), "disabled"));
        assert!(fixture.select(Some("offline")).is_none());

        let response = fixture.request("POST /workers/offline/enable");
        assert_eq!(response["status"].as_str(), Some("ok"), "{response:?}");
        wait_until(Duration::from_secs(8), "explicit enable", || {
            let st = fixture.try_status("offline")?;
            Ok((worker_status_is(&st, "healthy") && worker_has_slots(&st)).then_some(()))
        });
        assert_eq!(
            fixture.select(Some("offline")).expect("select enabled")["id"].as_str(),
            Some("offline")
        );

        fixture.disconnect_worker("offline", "refused");
        wait_until(
            Duration::from_secs(10),
            "established connection loss",
            || {
                let st = fixture.try_status("offline")?;
                Ok(worker_status_is(&st, "unreachable").then_some(()))
            },
        );
        assert_eq!(
            fixture.select(None).expect("fallback to healthy")["id"].as_str(),
            Some("healthy")
        );
        assert!(fixture.select(Some("offline")).is_none());
        let loss = fixture.observe(Duration::from_millis(6200), "offline");
        assert!((1..=3).contains(&loss.dial_attempts), "{loss:?}");
        if let Some(spacing) = loss.min_dial_spacing_ns {
            assert!(spacing >= MIN_DIAL_SPACING_NS, "{loss:?}");
        }
    }

    fn run_vpn_case(root: PathBuf) {
        let fixture = DaemonFixture::new(
            root,
            FixtureConfig {
                modes: vec![("offline", "blackhole"), ("healthy", "healthy")],
                ..FixtureConfig::default()
            },
        );
        fixture.start();
        wait_until(Duration::from_secs(6), "VPN peer starvation", || {
            let st = fixture.try_status("healthy")?;
            Ok(worker_has_slots(&st).then_some(()))
        });
        assert_eq!(
            fixture
                .select(None)
                .expect("select healthy during VPN blackhole")["id"]
                .as_str(),
            Some("healthy")
        );
        wait_until(Duration::from_secs(12), "VPN down marking", || {
            let st = fixture.try_status("offline")?;
            Ok(worker_status_is(&st, "unreachable").then_some(()))
        });
        let vpn = fixture.observe(Duration::from_secs(8), "offline");
        assert!((1..=3).contains(&vpn.dial_attempts), "{vpn:?}");
        assert!(vpn.peak_live_transports <= 1, "{vpn:?}");
        if let Some(spacing) = vpn.min_dial_spacing_ns {
            assert!(spacing >= MIN_DIAL_SPACING_NS, "{vpn:?}");
        }

        wait_until(Duration::from_secs(5), "in-flight VPN probe", || {
            let any_live = fixture.dials(Some("offline"), 0).iter().any(transport_live);
            Ok(any_live.then_some(()))
        });
        let response = fixture.request("POST /workers/offline/disable?reason=fixture");
        assert_eq!(response["status"].as_str(), Some("ok"), "{response:?}");
        let count = fixture.dials(Some("offline"), 0).len();
        wait_until(
            Duration::from_secs(3),
            "disabled SSH child cancellation",
            || {
                let any_live = fixture.dials(Some("offline"), 0).iter().any(transport_live);
                Ok((!any_live).then_some(()))
            },
        );
        assert_eq!(
            fixture
                .observe(Duration::from_secs(4), "offline")
                .dial_attempts,
            0
        );
        assert_eq!(fixture.dials(Some("offline"), 0).len(), count);
    }

    fn run_unpooled_case(root: PathBuf) {
        let fixture = DaemonFixture::new(
            root,
            FixtureConfig {
                pooling: false,
                modes: vec![("offline", "refused")],
                ..FixtureConfig::default()
            },
        );
        fixture.start();
        wait_until(Duration::from_secs(10), "unpooled down marking", || {
            let st = fixture.try_status("offline")?;
            Ok(worker_status_is(&st, "unreachable").then_some(()))
        });
        let unpooled = fixture.observe(Duration::from_millis(6200), "offline");
        assert!((1..=3).contains(&unpooled.dial_attempts), "{unpooled:?}");
        assert!(unpooled.peak_live_transports <= 1, "{unpooled:?}");
        if let Some(spacing) = unpooled.min_dial_spacing_ns {
            assert!(spacing >= MIN_DIAL_SPACING_NS, "{unpooled:?}");
        }
        let response = fixture.request("POST /workers/offline/disable?reason=fixture");
        assert_eq!(response["status"].as_str(), Some("ok"), "{response:?}");
        assert_eq!(
            fixture
                .observe(Duration::from_secs(4), "offline")
                .dial_attempts,
            0
        );
    }

    fn run_warm_transport_freeze(root: PathBuf) {
        let fixture = DaemonFixture::new(
            root,
            FixtureConfig {
                modes: vec![("offline", "healthy"), ("healthy", "healthy")],
                ..FixtureConfig::default()
            },
        );
        fixture.start();
        for worker in ["offline", "healthy"] {
            wait_until(Duration::from_secs(8), &format!("warm {worker}"), || {
                let st = fixture.try_status(worker)?;
                Ok((worker_status_is(&st, "healthy") && worker_has_slots(&st)).then_some(()))
            });
        }
        let reservation = fixture.reserve_with_toolchain("warm-freeze-owned-reservation");
        let selected = reservation
            .get("worker")
            .filter(|v| !v.is_null())
            .unwrap_or_else(|| panic!("expected worker reservation: {reservation:?}"));
        assert_eq!(selected["id"].as_str(), Some("offline"), "{reservation:?}");
        let build_id = reservation
            .get("build_id")
            .and_then(Value::as_u64)
            .or_else(|| selected.get("build_id").and_then(Value::as_u64))
            .unwrap_or_else(|| panic!("expected build_id in reservation: {reservation:?}"));

        wait_until(
            Duration::from_secs(8),
            "both authenticated pools warm",
            || {
                let live = fixture
                    .dials(Some("offline"), 0)
                    .iter()
                    .filter(|event| transport_live(event))
                    .count();
                Ok((live >= 2).then_some(()))
            },
        );

        let assert_reservation_owned = || {
            let snapshot = fixture.request("GET /status");
            let active = snapshot["active_builds"]
                .as_array()
                .expect("active_builds")
                .iter()
                .find(|build| build["id"].as_u64() == Some(build_id))
                .unwrap_or_else(|| panic!("active build {build_id} missing: {snapshot:?}"));
            let worker = snapshot["workers"]
                .as_array()
                .expect("workers")
                .iter()
                .find(|w| w["id"].as_str() == Some("offline"))
                .expect("offline worker");
            assert_eq!(active["worker_id"].as_str(), Some("offline"), "{active:?}");
            assert_eq!(active["slots"].as_u64(), Some(3), "{active:?}");
            assert_eq!(worker["used_slots"].as_u64(), Some(3), "{worker:?}");
        };

        assert_reservation_owned();
        let frozen = fixture.freeze_worker("offline");
        wait_until(
            Duration::from_secs(10),
            "authenticated transport deadline and down marking",
            || {
                let st = fixture.try_status("offline")?;
                Ok(worker_status_is(&st, "unreachable").then_some(()))
            },
        );
        wait_until(
            Duration::from_secs(3),
            "frozen authenticated transports reaped",
            || {
                Ok(frozen
                    .iter()
                    .all(|dial| !transport_live(dial))
                    .then_some(()))
            },
        );
        assert_reservation_owned();
        assert!(fixture.select(Some("offline")).is_none());

        let selected: Vec<Option<Value>> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..6)
                .map(|_| {
                    scope.spawn(|| {
                        let first = fixture.select(None);
                        let second = fixture.select(None);
                        [first, second]
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|handle| handle.join().expect("selection thread"))
                .collect()
        });
        assert!(
            selected
                .iter()
                .all(|worker| worker.as_ref().and_then(|w| w["id"].as_str()) == Some("healthy")),
            "{selected:?}"
        );

        let outage = fixture.observe(Duration::from_millis(6200), "offline");
        assert!((1..=3).contains(&outage.dial_attempts), "{outage:?}");
        assert!(outage.peak_live_transports <= 1, "{outage:?}");
        if let Some(spacing) = outage.min_dial_spacing_ns {
            assert!(spacing >= MIN_DIAL_SPACING_NS, "{outage:?}");
        }
        assert_reservation_owned();

        fixture.set_modes(&[("offline", "healthy")]);
        wait_until(
            Duration::from_secs(8),
            "authenticated transport recovery",
            || {
                let st = fixture.try_status("offline")?;
                Ok((worker_status_is(&st, "healthy") && worker_has_slots(&st)).then_some(()))
            },
        );
        assert_reservation_owned();
        assert_eq!(
            fixture.select(Some("offline")).expect("select recovered")["id"].as_str(),
            Some("offline")
        );

        let response = fixture.request("POST /workers/offline/disable?reason=warm-freeze-fixture");
        assert_eq!(response["status"].as_str(), Some("ok"), "{response:?}");
        assert_reservation_owned();
        let disabled_count = fixture.dials(Some("offline"), 0).len();
        let disabled = fixture.observe(Duration::from_millis(3200), "offline");
        assert_eq!(disabled.dial_attempts, 0, "{disabled:?}");
        fixture.stop();
        fixture.start();
        let restarted = fixture.observe(Duration::from_millis(3200), "offline");
        assert_eq!(restarted.dial_attempts, 0, "{restarted:?}");
        assert_eq!(fixture.dials(Some("offline"), 0).len(), disabled_count);
        assert!(worker_status_is(&fixture.status("offline"), "disabled"));
        assert_reservation_owned();

        let response = fixture.request(&format!(
            "POST /release-worker?worker=offline&slots=3&exit_code=0&build_id={build_id}"
        ));
        assert_eq!(response, serde_json::json!({}), "{response:?}");
        assert_eq!(fixture.status("offline")["used_slots"].as_u64(), Some(0));
        assert!(
            fixture.request("GET /status")["active_builds"]
                .as_array()
                .expect("active_builds")
                .iter()
                .all(|build| build["id"].as_u64() != Some(build_id))
        );
    }

    fn run_disabled_worker_reload(root: PathBuf) {
        let fixture = DaemonFixture::new(
            root,
            FixtureConfig {
                modes: vec![("offline", "healthy"), ("healthy", "healthy")],
                ..FixtureConfig::default()
            },
        );
        fixture.start();
        for worker in ["offline", "healthy"] {
            wait_until(Duration::from_secs(8), &format!("warm {worker}"), || {
                let st = fixture.try_status(worker)?;
                Ok((worker_status_is(&st, "healthy") && worker_has_slots(&st)).then_some(()))
            });
        }
        let reservation = fixture.reserve_with_toolchain("disabled-reload-owned-reservation");
        let selected = reservation
            .get("worker")
            .filter(|v| !v.is_null())
            .unwrap_or_else(|| panic!("expected reservation: {reservation:?}"));
        assert_eq!(selected["id"].as_str(), Some("offline"), "{reservation:?}");
        let build_id = reservation
            .get("build_id")
            .and_then(Value::as_u64)
            .or_else(|| selected.get("build_id").and_then(Value::as_u64))
            .unwrap_or_else(|| panic!("expected build_id: {reservation:?}"));

        wait_until(
            Duration::from_secs(8),
            "both authenticated pools warm before inventory retirement",
            || {
                let live = fixture
                    .dials(Some("offline"), 0)
                    .iter()
                    .filter(|event| transport_live(event))
                    .count();
                Ok((live >= 2).then_some(()))
            },
        );

        let owned_state = || -> (Option<Value>, Option<Value>) {
            let snapshot = fixture.request("GET /status");
            let active = snapshot["active_builds"]
                .as_array()
                .expect("active_builds")
                .iter()
                .find(|build| build["id"].as_u64() == Some(build_id))
                .cloned();
            let worker = snapshot["workers"]
                .as_array()
                .expect("workers")
                .iter()
                .find(|w| w["id"].as_str() == Some("offline"))
                .cloned();
            (worker, active)
        };

        let assert_owned = |(worker, active): &(Option<Value>, Option<Value>)| {
            let active = active.as_ref().expect("active_build must remain owned");
            let worker = worker.as_ref().expect("worker entry must exist");
            assert_eq!(active["worker_id"].as_str(), Some("offline"), "{active:?}");
            assert_eq!(active["slots"].as_u64(), Some(3), "{active:?}");
            assert_eq!(worker["used_slots"].as_u64(), Some(3), "{worker:?}");
        };

        assert_owned(&owned_state());
        let response = fixture.request("POST /workers/offline/disable?reason=owned-reload-fixture");
        assert_eq!(response["status"].as_str(), Some("ok"), "{response:?}");
        wait_until(
            Duration::from_secs(3),
            "disabled owned worker closes both SSH pools",
            || {
                let any_live = fixture.dials(Some("offline"), 0).iter().any(transport_live);
                Ok((!any_live).then_some(()))
            },
        );
        let disabled_dials = fixture.dials(Some("offline"), 0).len();

        let assert_disabled_phase = |name: &str| {
            let observation = fixture.observe(Duration::from_millis(3200), "offline");
            let state = owned_state();
            let new_dials = fixture.dials(Some("offline"), 0).len() - disabled_dials;
            assert_eq!(observation.dial_attempts, 0, "{name}: {observation:?}");
            assert_eq!(new_dials, 0, "{name}: new dials since disable");
            assert_eq!(
                observation.peak_live_transports, 0,
                "{name}: {observation:?}"
            );
            assert_owned(&state);
            assert!(
                worker_status_is(state.0.as_ref().unwrap(), "disabled"),
                "{name}: {:?}",
                state.0
            );
            assert!(fixture.select(Some("offline")).is_none(), "{name}");
            assert_eq!(
                fixture
                    .select(Some("healthy"))
                    .expect("select healthy peer")["id"]
                    .as_str(),
                Some("healthy"),
                "{name}"
            );
            assert_owned(&owned_state());
        };

        fixture.write_workers(&["healthy"]);
        let removed = fixture.request("POST /reload");
        assert_eq!(removed["success"].as_bool(), Some(true), "{removed:?}");
        assert_eq!(removed["removed"].as_u64(), Some(0), "{removed:?}");
        assert_disabled_phase("removed_with_owned_build");

        fixture.stop();
        fixture.start();

        let assert_absent_owned_phase = |name: &str| {
            let observation = fixture.observe(Duration::from_millis(3200), "offline");
            let (worker, active) = owned_state();
            let new_dials = fixture.dials(Some("offline"), 0).len() - disabled_dials;
            assert!(
                worker.is_none(),
                "{name}: expected absent worker, got {worker:?}"
            );
            let active = active.unwrap_or_else(|| panic!("{name}: missing owned active build"));
            assert_eq!(
                active["worker_id"].as_str(),
                Some("offline"),
                "{name}: {active:?}"
            );
            assert_eq!(active["slots"].as_u64(), Some(3), "{name}: {active:?}");
            assert_eq!(observation.dial_attempts, 0, "{name}: {observation:?}");
            assert_eq!(new_dials, 0, "{name}: new dials since disable");
            assert_eq!(
                observation.peak_live_transports, 0,
                "{name}: {observation:?}"
            );
            assert!(fixture.select(Some("offline")).is_none(), "{name}");
            assert_eq!(
                fixture
                    .select(Some("healthy"))
                    .expect("select healthy peer")["id"]
                    .as_str(),
                Some("healthy"),
                "{name}"
            );
        };

        assert_absent_owned_phase("removed_restart_absent");
        let response = fixture.request("POST /workers/offline/enable");
        assert_eq!(response["status"].as_str(), Some("ok"), "{response:?}");
        assert_eq!(response["active_slots"].as_u64(), Some(3), "{response:?}");
        assert_absent_owned_phase("absent_enabled_without_inventory");

        let response =
            fixture.request("POST /workers/offline/disable?reason=historical-recovery-fixture");
        assert_eq!(response["status"].as_str(), Some("ok"), "{response:?}");
        assert_eq!(response["active_slots"].as_u64(), Some(3), "{response:?}");
        fixture.stop();
        fixture.start();
        assert_absent_owned_phase("absent_disabled_restart");

        fixture.write_workers(&["offline", "healthy"]);
        let readded = fixture.request("POST /reload");
        assert_eq!(readded["success"].as_bool(), Some(true), "{readded:?}");
        assert_disabled_phase("identical_reintroduction");
        fixture.stop();
        fixture.start();
        assert_disabled_phase("disabled_restart");

        fixture.set_modes(&[("offline", "refused")]);
        let enable_dials = fixture.dials(Some("offline"), 0).len();
        let response = fixture.request("POST /workers/offline/enable");
        assert_eq!(response["status"].as_str(), Some("ok"), "{response:?}");
        assert!(fixture.select(Some("offline")).is_none());
        wait_until(
            Duration::from_secs(8),
            "enabled worker requires fresh connectivity evidence",
            || {
                let dials = fixture.dials(Some("offline"), 0).len();
                let st = fixture.try_status("offline")?;
                Ok((dials > enable_dials && worker_status_is(&st, "unreachable")).then_some(()))
            },
        );
        assert!(fixture.select(Some("offline")).is_none());
        assert_owned(&owned_state());

        fixture.set_modes(&[("offline", "healthy")]);
        wait_until(
            Duration::from_secs(8),
            "explicitly enabled worker recovers through a successful probe",
            || {
                let st = fixture.try_status("offline")?;
                Ok((worker_status_is(&st, "healthy") && worker_has_slots(&st)).then_some(()))
            },
        );
        assert_eq!(
            fixture.select(Some("offline")).expect("select re-enabled")["id"].as_str(),
            Some("offline")
        );
        assert_owned(&owned_state());

        let response = fixture.request(&format!(
            "POST /release-worker?worker=offline&slots=3&exit_code=0&build_id={build_id}"
        ));
        assert_eq!(response, serde_json::json!({}), "{response:?}");
        assert_eq!(fixture.status("offline")["used_slots"].as_u64(), Some(0));
        assert!(
            fixture.request("GET /status")["active_builds"]
                .as_array()
                .expect("active_builds")
                .iter()
                .all(|build| build["id"].as_u64() != Some(build_id))
        );
    }

    fn run_saturated_fleet(root: PathBuf) {
        let blackhole_names: [&'static str; 14] = [
            "blackhole-00",
            "blackhole-01",
            "blackhole-02",
            "blackhole-03",
            "blackhole-04",
            "blackhole-05",
            "blackhole-06",
            "blackhole-07",
            "blackhole-08",
            "blackhole-09",
            "blackhole-10",
            "blackhole-11",
            "blackhole-12",
            "blackhole-13",
        ];
        let blackhole_set: BTreeSet<&'static str> = blackhole_names.into_iter().collect();
        let mut modes: Vec<(&'static str, &'static str)> = blackhole_names
            .into_iter()
            .map(|name| (name, "blackhole"))
            .collect();
        modes.push(("healthy", "healthy"));

        let fixture = DaemonFixture::new(
            root,
            FixtureConfig {
                worker_timeout_secs: 5,
                modes,
                ..FixtureConfig::default()
            },
        );
        fixture.start();

        let live_blackholes = || {
            fixture
                .dials(None, 0)
                .iter()
                .filter(|event| {
                    blackhole_set.contains(event.worker.as_str()) && transport_live(event)
                })
                .count()
        };

        let stop_sampling = AtomicBool::new(false);
        let peak_blackholes = std::thread::scope(|scope| {
            let sampler = scope.spawn(|| {
                let mut peak = 0usize;
                while !stop_sampling.load(Ordering::Relaxed) {
                    let count = fixture
                        .dials(None, 0)
                        .iter()
                        .filter(|event| {
                            blackhole_set.contains(event.worker.as_str()) && transport_live(event)
                        })
                        .count();
                    peak = peak.max(count);
                    std::thread::sleep(Duration::from_millis(10));
                }
                peak
            });

            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                wait_until(
                    Duration::from_secs(8),
                    "healthy worker behind a saturated recovery queue",
                    || {
                        let st = fixture.try_status("healthy")?;
                        Ok(worker_has_slots(&st).then_some(()))
                    },
                );
                wait_until(
                    Duration::from_secs(8),
                    "all 12 recovery permits occupied",
                    || Ok((live_blackholes() == 12).then_some(())),
                );
                let saturated_before = live_blackholes();
                let selected: Vec<Option<Value>> = std::thread::scope(|inner| {
                    let handles: Vec<_> = (0..12)
                        .map(|_| {
                            inner.spawn(|| {
                                let first = fixture.select(None);
                                let second = fixture.select(None);
                                [first, second]
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .flat_map(|handle| handle.join().expect("saturated selection thread"))
                        .collect()
                });
                let saturated_after = live_blackholes();
                assert_eq!(
                    (saturated_before, saturated_after),
                    (12, 12),
                    "all 12 recovery permits must remain occupied across admissions"
                );
                assert!(
                    selected.iter().all(|worker| {
                        worker.as_ref().and_then(|w| w["id"].as_str()) == Some("healthy")
                    }),
                    "saturated fleet selections: {selected:?}"
                );
                let heartbeat_start_ns = now_epoch_ns();
                fixture.observe(Duration::from_millis(2200), "healthy");
                let heartbeats = fixture
                    .events()
                    .iter()
                    .filter(|event| {
                        event.kind == "command"
                            && event.detail == "1"
                            && event.time_ns >= heartbeat_start_ns
                    })
                    .count();
                assert!(
                    heartbeats >= 2,
                    "expected >= 2 healthy heartbeats in 2.2s, got {heartbeats}"
                );
            }));

            stop_sampling.store(true, Ordering::Relaxed);
            let peak = sampler.join().expect("occupancy sampler thread");
            if let Err(payload) = result {
                std::panic::resume_unwind(payload);
            }
            peak
        });
        assert_eq!(
            peak_blackholes, 12,
            "peak blackhole transports must cap at 12 recovery permits"
        );
    }

    pub fn run_all() {
        verify_proc_pid_namespace();
        // Daemons bind `<root>/<case>/daemon.sock`; TMPDIR on an RCH worker can
        // exceed sun_path limits, so use the short socket fixture root.
        let fixture_root = rch_common::testing::short_socket_dir();
        let root = fixture_root.path().to_path_buf();
        let outcome = std::panic::catch_unwind(|| {
            run_recovery_case(root.join("recovery"));
            run_vpn_case(root.join("vpn"));
            run_unpooled_case(root.join("unpooled"));
            run_warm_transport_freeze(root.join("warm-freeze"));
            run_disabled_worker_reload(root.join("disabled-reload"));
            run_saturated_fleet(root.join("saturated"));
        });
        if let Err(payload) = outcome {
            // Keep fixture logs and event traces on failure for diagnosis.
            let kept = fixture_root.keep();
            eprintln!(
                "offline_worker_process_recovery failed; fixture retained at {}",
                kept.display()
            );
            std::panic::resume_unwind(payload);
        }
    }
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
    read_response(&open_request(socket_path, request)?)
}

fn open_request(socket_path: &Path, request: &str) -> std::io::Result<UnixStream> {
    let mut stream = UnixStream::connect(socket_path)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    // Send request
    writeln!(stream, "{}", request)?;
    stream.flush()?;
    Ok(stream)
}

fn read_response(stream: &UnixStream) -> std::io::Result<String> {
    // Read response
    let reader = BufReader::new(stream);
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

    const RCHD: &str = env!("CARGO_BIN_EXE_rchd");

    struct Fixture {
        daemon: OwnedChild,
        root: tempfile::TempDir,
        socket: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            Self::start(|_| RCHD.into())
        }

        /// `prepare` may write into the daemon's private root. It names the program to start.
        fn start(prepare: impl FnOnce(&Path) -> PathBuf) -> Self {
            // Short root: the daemon binds `root/rch.sock` (sun_path limit).
            let root = tempfile::Builder::new()
                .prefix("rch-admission-")
                .tempdir_in("/tmp")
                .unwrap();
            let socket = root.path().join("rch.sock");
            std::fs::create_dir_all(root.path().join("config")).unwrap();
            std::fs::create_dir_all(root.path().join("state/job-leases")).unwrap();
            std::fs::write(root.path().join("config/workers.toml"), "workers = []\n").unwrap();
            let program = prepare(root.path());
            let daemon = Self::spawn_daemon(&program, root.path(), &socket);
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

        /// Lease recovery runs only in a shared pool, so the daemon keeps its
        /// socket in RCH_SOCKET_PATH. On its configured shared socket a root
        /// daemon defers to an enabled root system rchd.service (b4cba712):
        /// it runs `systemctl start rchd` and exits instead of serving the
        /// fixture. Every root worker has that unit (vmi1227854, 2026-12-13).
        /// The daemon's PATH therefore starts with a `systemctl` that reports
        /// no rchd unit, as on a host without one; any other call fails.
        fn daemon_command(
            program: impl AsRef<Path>,
            root: &Path,
            socket: &Path,
            path: &str,
        ) -> Command {
            use std::os::unix::fs::PermissionsExt;
            let bin = root.join("no-rchd-unit-bin");
            let systemctl = bin.join("systemctl");
            if !systemctl.exists() {
                std::fs::create_dir_all(&bin).unwrap();
                std::fs::write(
                    &systemctl,
                    "#!/bin/sh\ncase \" $* \" in\n*\" is-enabled rchd \"*) echo not-found; exit 1;;\n*\" show rchd \"*) echo LoadState=not-found; exit 0;;\nesac\necho \"unexpected systemctl $*\" >&2\nexit 99\n",
                )
                .unwrap();
                std::fs::set_permissions(&systemctl, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
            }
            let mut command = Self::command(root, socket, program.as_ref());
            command.env("PATH", format!("{}:{path}", bin.display()));
            command
        }

        fn spawn_daemon(program: impl AsRef<Path>, root: &Path, socket: &Path) -> OwnedChild {
            let log = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(root.join("daemon.log"))
                .unwrap();
            let child = Self::daemon_command(program, root, socket, "/usr/bin:/bin")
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

    /// bd-eh0nw.33: the daemon's own setup of the Claude Code hook, by an installed copy of the real program. A
    /// daemon that runs from a Cargo build folder leaves the settings alone, so the other tests never reach it.
    #[test]
    fn automatic_hook_setup_follows_its_switch_and_keeps_the_users_settings() {
        use std::os::unix::fs::PermissionsExt;
        // The keys aren't in alphabetical order, and both other hooks have a name close to RCH's.
        const SETTINGS: &str = r#"{"model":"opus","env":{"Z":"1","A":"2"},"hooks":{"Stop":[{"hooks":[{"type":"command","command":"rch"}]}],"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"rch-hook-helper 'two words'","timeout":4}]}],"AfterAll":[]},"alpha":[2,1]}"#;
        let cut = &SETTINGS[..SETTINGS.len() - 1];
        for (case, enabled, before) in [
            ("on", true, Some(SETTINGS)),
            ("on, file cut short", true, Some(cut)),
            ("on, no Claude Code", true, None),
            ("off", false, Some(SETTINGS)),
        ] {
            let mut program = PathBuf::new();
            let mut fixture = Fixture::start(|root| {
                let config = format!("[self_healing]\ndaemon_installs_hooks = {enabled}\n");
                std::fs::write(root.join("config/config.toml"), config).unwrap();
                if let Some(before) = before {
                    std::fs::create_dir(root.join(".claude")).unwrap();
                    let settings = root.join(".claude/settings.json");
                    std::fs::write(&settings, before).unwrap();
                    let mode = std::fs::Permissions::from_mode(0o640);
                    std::fs::set_permissions(settings, mode).unwrap();
                }
                std::fs::create_dir(root.join("my tools")).unwrap();
                program = root.join("my tools/rchd");
                // Another filesystem needs a copy, made by a child process: a sibling test's fork could keep a
                // descriptor that this process writes through, and the copy would then be "Text file busy".
                if std::fs::hard_link(RCHD, &program).is_err() {
                    let copied = Command::new("cp").arg(RCHD).arg(&program).status();
                    assert!(copied.unwrap().success());
                }
                let frontend = root.join("my tools/rch-hook");
                rch_common::testing::write_program(&frontend, "#!/bin/sh\nexit 75\n", 0o755);
                program.clone()
            });
            let root = fixture.root.path().to_path_buf();
            let settings = root.join(".claude/settings.json");
            let log = std::fs::read_to_string(root.join("daemon.log")).unwrap();
            let Some(before) = before else {
                assert!(!root.join(".claude").exists(), "{case}: made a folder");
                continue;
            };
            let after = std::fs::read_to_string(&settings).unwrap();
            let files = || std::fs::read_dir(root.join(".claude")).unwrap().count();
            if case != "on" {
                assert_eq!(after, before, "{case}");
                assert_eq!(files(), 1, "{case}");
                let warned = log.contains("Failed to verify/install Claude Code hook");
                assert_eq!(warned, enabled, "{case}: {log}");
                continue;
            }
            let hook = format!(
                r#","timeout":4}},{{"type":"command","command":"'{}'"}}]"#,
                root.join("my tools/rch-hook").display()
            );
            let document: Value = serde_json::from_str(&after).unwrap();
            assert_eq!(
                document.to_string(),
                before.replace(r#","timeout":4}]"#, &hook),
                "{case}"
            );
            assert_eq!(
                settings.metadata().unwrap().permissions().mode() & 0o777,
                0o640
            );
            assert_eq!(files(), 2, "{case}: the settings and their backup");

            // The next start finds its hook and writes nothing.
            fixture.daemon.0.as_mut().unwrap().kill().unwrap();
            fixture.daemon.0.as_mut().unwrap().wait().unwrap();
            fixture.daemon = Fixture::spawn_daemon(&program, &root, &fixture.socket);
            fixture.wait_ready();
            assert_eq!(std::fs::read_to_string(&settings).unwrap(), after);
            assert_eq!(files(), 2, "{case}: a second start wrote");
        }
    }

    /// bd-60n1u: a real daemon and the real CLI. Only `journalctl` is replaced,
    /// by a program that repeats what the test wrote down for it.
    #[test]
    fn daemon_logs_say_whether_the_running_daemon_wrote_them() {
        let mut fixture = Fixture::new();
        let root = fixture.root.path().to_path_buf();
        let bin = root.join("journal-bin");
        std::fs::create_dir(&bin).unwrap();
        let journalctl = "#!/bin/sh\n/bin/cat \"$HOME/journal.err\" >&2\n/bin/cat \"$HOME/journal.out\"\nexit \"$(/bin/cat \"$HOME/journal.exit\")\"\n";
        rch_common::testing::write_program(&bin.join("journalctl"), journalctl, 0o755);
        let journal = |out: &str, err: &str, exit: &str| {
            std::fs::write(root.join("journal.out"), out).unwrap();
            std::fs::write(root.join("journal.err"), err).unwrap();
            std::fs::write(root.join("journal.exit"), exit).unwrap();
        };
        let run = |socket: &Path, args: &[&str]| {
            let child = Fixture::command(&root, socket, ensure_rch_cli())
                .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
                .arg("--no-self-healing")
                .args(args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            OwnedChild(Some(child)).finish()
        };
        let logs = |case: &str, socket: &Path| -> Value {
            let output = run(socket, &["--json", "daemon", "logs", "-n", "5"]);
            assert!(output.status.success(), "{case}: {output:?}");
            let answer: Value = serde_json::from_slice(&output.stdout).unwrap();
            let data = answer["data"].clone();
            println!(
                "{case}: pid {} started {} newest {} current {} source {}",
                data["daemon_pid"],
                data["daemon_started_at"],
                data["newest_line_at"],
                data["current"],
                data["log_file"]
            );
            data
        };
        let doctor = || -> Value {
            let output = run(&fixture.socket, &["--json", "doctor"]);
            let answer: Value = serde_json::from_slice(&output.stdout)
                .unwrap_or_else(|error| panic!("{error}: {output:?}"));
            let checks = answer["data"]["checks"].as_array().unwrap().iter();
            let named = |check: &&Value| check["name"] == "daemon_log";
            checks.clone().find(named).cloned().unwrap_or(Value::Null)
        };
        let pid = fixture.daemon.0.as_ref().unwrap().id();
        // Newer than any log a host can have in /tmp, older than the daemon.
        let earlier = (chrono::Utc::now() - chrono::TimeDelta::hours(3))
            .format("%Y-%m-%dT%H:%M:%S+00:00")
            .to_string();
        let old_pid = format!("{earlier} host rchd[1]: ERROR from an earlier daemon\n");
        let now = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00");
        let this_pid = format!("{now} host rchd[{pid}]: INFO here\n");
        let hint = "Hint: You are currently not seeing messages from other users and the system.\n";

        journal(&old_pid, hint, "0");
        let stale = logs("journal of an earlier daemon", &fixture.socket);
        assert_eq!(stale["current"], false, "{stale}");
        assert_eq!(stale["daemon_pid"], pid, "{stale}");
        assert_eq!(stale["lines"][0], old_pid.trim_end(), "{stale}");
        let warning = stale["warning"].as_str().unwrap();
        assert!(
            warning.contains(&format!("(pid {pid}, started ")),
            "{warning}"
        );
        assert!(warning.contains("3 hours old"), "{warning}");
        assert!(
            warning.contains(&format!("sudo journalctl _PID={pid}")),
            "{warning}"
        );
        let check = doctor();
        assert_eq!(check["status"], "warning", "{check}");
        assert_eq!(check["details"], warning, "{check}");

        // A reader sees the warning before the lines, and `| grep` keeps it.
        let human = run(&fixture.socket, &["daemon", "logs"]);
        let stderr = String::from_utf8(human.stderr).unwrap();
        assert!(stderr.contains("not from the running daemon"), "{stderr}");
        let stdout = String::from_utf8(human.stdout).unwrap();
        assert!(stdout.contains("ERROR from an earlier daemon"), "{stdout}");

        // The journal has this daemon's lines: an old file does not hide them.
        let file = root.join("config/daemon.log");
        std::fs::write(&file, format!("{earlier} INFO rchd: old file\n")).unwrap();
        journal(&format!("{old_pid}{this_pid}"), "", "0");
        let current = logs("journal of the running daemon", &fixture.socket);
        assert_eq!(current["current"], true, "{current}");
        assert_eq!(current["lines"][1], this_pid.trim_end(), "{current}");
        assert_eq!(current["warning"], Value::Null, "{current}");
        let human = run(&fixture.socket, &["daemon", "logs"]);
        let stderr = String::from_utf8(human.stderr).unwrap();
        assert!(!stderr.contains("running daemon"), "{stderr}");

        // Neither place has a line of the running daemon.
        journal("-- No entries --\n", "", "1");
        let old_file = logs("old file, unreadable journal", &fixture.socket);
        assert_eq!(old_file["current"], false, "{old_file}");
        assert_eq!(old_file["log_file"], file.to_str().unwrap(), "{old_file}");

        // What the daemon itself writes, in the place it is looked for.
        std::fs::create_dir(root.join("config/logs")).unwrap();
        std::os::unix::fs::symlink(root.join("daemon.log"), root.join("config/logs/daemon.log"))
            .unwrap();
        let real = logs("the daemon's own file", &fixture.socket);
        assert_eq!(real["current"], true, "{real}");
        assert_eq!(doctor()["status"], "pass");

        // Without a daemon there is nothing to compare with.
        let nobody = root.join("nobody.sock");
        let stopped = logs("no daemon", &nobody);
        assert_eq!(stopped["found"], true, "{stopped}");
        assert_eq!(stopped["current"], Value::Null, "{stopped}");
        assert_eq!(stopped["warning"], Value::Null, "{stopped}");

        let fence = acquire_maintenance(&fixture.socket);
        let answer = fixture.request(&format!("POST /shutdown?{fence}"));
        assert!(answer.shutdown_committed, "{answer:?}");
        assert!(
            fixture
                .daemon
                .0
                .take()
                .is_some_and(|daemon| OwnedChild(Some(daemon)).finish().status.success())
        );
    }

    #[test]
    #[ignore = "invoked in an isolated child process by linux_protocol_operator_signals_recover_admission_and_fence_successors"]
    fn linux_protocol_operator_child() {
        use nix::sys::signal::{SigSet, SigmaskHow, Signal, sigprocmask};

        let socket = PathBuf::from(std::env::var_os("RCH_TEST_OPERATOR_SOCKET").unwrap());
        let ready = PathBuf::from(std::env::var_os("RCH_TEST_OPERATOR_READY").unwrap());
        let lease = std::env::var("RCH_TEST_OPERATOR_LEASE").unwrap();
        let identity = current_process_identity().unwrap().to_record().unwrap();

        let snapshot: rch_common::RestartAdmissionResponse =
            serde_json::from_str(&send_request(&socket, "GET /restart-admission").unwrap())
                .unwrap();
        let token = uuid::Uuid::new_v4().to_string();
        let fence = format!(
            "daemon_incarnation={}&token={token}",
            snapshot.daemon_incarnation
        );
        let acquired: rch_common::RestartAdmissionResponse = serde_json::from_str(
            &send_request(
                &socket,
                &format!(
                    "POST /restart-admission?{fence}&purpose=protocol_operator&owner_identity={identity}"
                ),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(
            acquired.success && acquired.admission_closed,
            "{acquired:?}"
        );

        let renewed_raw =
            send_request(&socket, &format!("POST /restart-admission/renew?{fence}")).unwrap();
        let renewed: rch_common::RestartAdmissionResponse =
            serde_json::from_str(&renewed_raw).unwrap();
        assert!(renewed.success && renewed.admission_closed, "{renewed:?}");
        assert!(
            !renewed.restart_permitted && renewed.client_lease_ids.contains(&lease),
            "{renewed:?}"
        );
        let owner = renewed.maintenance_owner.as_ref().unwrap();
        assert_eq!(owner.pid, std::process::id(), "{renewed:?}");
        assert_eq!(owner.token, token, "{renewed:?}");

        let pending = ready.with_extension("pending");
        std::fs::write(&pending, &renewed_raw).unwrap();
        std::fs::rename(&pending, &ready).unwrap();

        let mut unblock = SigSet::empty();
        unblock.add(Signal::SIGINT);
        unblock.add(Signal::SIGTERM);
        sigprocmask(SigmaskHow::SIG_UNBLOCK, Some(&unblock), None).unwrap();

        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }

    // This is a protocol operator fixture, not an invocation of the rch CLI.
    // It deliberately exits without releasing, requiring the real daemon to
    // recover from process death after successful acquisition and renewal.
    #[test]
    fn linux_protocol_operator_signals_recover_admission_and_fence_successors() {
        use nix::sys::signal::Signal;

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
        let current_exe = std::env::current_exe().unwrap();
        for (index, signal) in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGKILL]
            .into_iter()
            .enumerate()
        {
            let ready = fixture.root.path().join(format!("operator-{index}.json"));
            let log_path = fixture.root.path().join(format!("operator-{index}.log"));
            let log = std::fs::File::create(&log_path).unwrap();
            // A detached test run (nohup, `&`) can inherit SIGINT ignored; reset
            // SIGINT and SIGTERM to SIG_DFL via `env` before exec so signals stop
            // the interactive operator fixture directly.
            let operator = OwnedChild(Some(
                Fixture::command(fixture.root.path(), &fixture.socket, Path::new("env"))
                    .args(["--default-signal=INT", "--default-signal=TERM", "--"])
                    .arg(&current_exe)
                    .args([
                        "--exact",
                        "maintenance_integration::linux_protocol_operator_child",
                        "--ignored",
                        "--nocapture",
                        "--test-threads=1",
                    ])
                    .env("RCH_TEST_OPERATOR_SOCKET", &fixture.socket)
                    .env("RCH_TEST_OPERATOR_READY", &ready)
                    .env("RCH_TEST_OPERATOR_LEASE", &lease.identity.local_wrapper_id)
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
        fixture.daemon = Fixture::spawn_daemon(RCHD, fixture.root.path(), &fixture.socket);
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
        use std::io::Read;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        use std::os::unix::net::UnixListener;
        use std::os::unix::process::ExitStatusExt;
        use std::sync::{Arc, Mutex, mpsc};

        const PROJECT: &str = "interrupted-project";
        const WORKER: &str = "worker-a";

        fn spawn_mock_worker_daemon(root: &Path, socket: &Path) -> OwnedChild {
            let log = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(root.join("daemon.log"))
                .unwrap();
            let path = format!("{}:/usr/bin:/bin", root.join("transport-bin").display());
            let mut command = Fixture::daemon_command(RCHD, root, socket, &path);
            // In the runtime directory the daemon chooses its own storage.
            if !socket.starts_with(root.join("run")) {
                command
                    .arg("--history-file")
                    .arg(root.join("history.jsonl"));
            }
            let child = command
                // This supplies health/capacity only. No live remote worker is
                // part of this test; worker settlement is injected below.
                .env("RCH_MOCK_SSH", "1")
                .env("RCH_MOCK_SSH_STDOUT", "health_check")
                .env("RUST_LOG", "rchd::lease_recovery=debug")
                .args(["--foreground", "--metrics-port", "0", "--no-hot-reload"])
                .arg("--socket")
                .arg(socket)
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
            fixture_at("rch.sock")
        }

        fn fixture_at(socket: &str) -> (Fixture, WorkerConfig) {
            fixture_with(socket, &[WORKER])
        }

        fn fixture_with(socket: &str, workers: &[&str]) -> (Fixture, WorkerConfig) {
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
            let socket = root.path().join(socket);
            for directory in [
                "config",
                "run",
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
            let workers: Vec<_> = workers
                .iter()
                .map(|id| WorkerConfig {
                    id: WorkerId::new(*id),
                    host: "unavailable.invalid".into(),
                    user: "fixture".into(),
                    identity_file: "/unused/worker-key".into(),
                    total_slots: 8,
                    ..WorkerConfig::default()
                })
                .collect();
            std::fs::write(
                root.path().join("config/workers.toml"),
                toml::to_string(&json!({"workers": &workers})).unwrap(),
            )
            .unwrap();
            let worker = workers[0].clone();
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
            let path = format!("{}:/usr/bin:/bin", root.join("transport-bin").display());
            let child = Fixture::daemon_command(RCHD, root, socket, &path)
                .env("RCH_EXIT_WITH_PARENT_PID", std::process::id().to_string())
                .env("RUST_LOG", "rchd::lease_recovery=debug")
                .env(
                    "RCH_TEST_TRANSPORT_SENTINEL",
                    root.join("transport-attempted"),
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

        /// A reboot empties the runtime directory, where the daemon keeps its
        /// state by default. The remote process of a running build may still
        /// be there, so its slots must stay taken after the next start.
        #[test]
        fn builds_and_history_survive_a_reboot_that_empties_the_runtime_directory() {
            let (mut fixture, _worker) = fixture_at("run/rch.sock");
            let pid = std::process::id();
            let finished = JobIdentity::new_local().local_wrapper_id;
            let admitted = selection(&fixture, "finished-project", &finished, pid);
            let finished_build = admitted.build_id.expect("first build is admitted");
            // Its command ran. A build that ends before that left no cache.
            let beat = json!({
                "build_id": finished_build, "worker_id": WORKER, "phase": "execute",
                "local_wrapper_id": finished, "hook_pid": pid,
            });
            send_request(&fixture.socket, &format!("POST /build-heartbeat\n{beat}")).unwrap();
            release(&fixture, finished_build, &finished, 0);
            let running = JobIdentity::new_local().local_wrapper_id;
            let admitted = selection(&fixture, PROJECT, &running, pid);
            let running_build = admitted.build_id.expect("second build is admitted");
            assert_fenced(&fixture, 6);

            // What systemd does before a reboot.
            fixture.daemon.signal(Signal::SIGTERM);
            let stopped = fixture.daemon.0.take().unwrap().wait().unwrap();
            let log = || std::fs::read_to_string(fixture.root.path().join("daemon.log")).unwrap();
            assert!(stopped.success(), "{stopped}\n{}", log());
            let runtime = fixture.root.path().join("run");
            let lost: Vec<_> = std::fs::read_dir(&runtime)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| path.is_file())
                .collect();
            assert!(
                lost.contains(&runtime.join("rch.history.ownership.json")),
                "the daemon keeps its live state beside the socket: {lost:?}"
            );
            for path in lost {
                std::fs::remove_file(path).unwrap();
            }

            fixture.daemon = spawn_mock_worker_daemon(fixture.root.path(), &fixture.socket);
            fixture.wait_ready();
            wait_mock_worker_ready(&fixture);
            assert_eq!(
                admission_snapshot(&fixture.socket).active_build_ids,
                [running_build]
            );
            assert_fenced(&fixture, 6);
            let build: Value = serde_json::from_str(
                &send_request(
                    &fixture.socket,
                    &format!("GET /builds/{finished_build}?local_wrapper_id={finished}"),
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(build["status"], "completed", "{build}");
            assert_eq!(build["record"]["exit_code"], 0, "{build}");
            // The build ends the ordinary way and gives its slots back.
            release(&fixture, running_build, &running, 0);
            assert!(
                admission_snapshot(&fixture.socket)
                    .active_build_ids
                    .is_empty()
            );
            // The daemon still knows which worker holds the finished project's
            // cache. A project it has never built is placed without that.
            for (project, reason) in [
                (
                    "finished-project",
                    rch_common::SelectionReason::AffinityPinned,
                ),
                ("new-project", rch_common::SelectionReason::Success),
            ] {
                let wrapper = JobIdentity::new_local().local_wrapper_id;
                let admitted = selection(&fixture, project, &wrapper, pid);
                assert_eq!(admitted.reason, reason, "{project}: {admitted:?}");
                release(&fixture, admitted.build_id.unwrap(), &wrapper, 0);
            }
        }

        /// `rch` and `rchd` installed side by side, with a test-owned daemon
        /// and two builds in flight. The CLI starts the installed `rchd`.
        struct Handoff {
            fixture: Fixture,
            bin: PathBuf,
            incarnation: String,
            running: (u64, String),
            finishing: (u64, String),
        }

        impl Handoff {
            fn new() -> Self {
                let (fixture, _worker) = fixture_at("run/rch.sock");
                let bin = fixture.root.path().join("bin");
                std::fs::create_dir(&bin).unwrap();
                Self::install(&rchd_binary_path().with_file_name("rch"), &bin.join("rch"));
                let admit = |project| {
                    let wrapper = JobIdentity::new_local().local_wrapper_id;
                    let admitted = selection(&fixture, project, &wrapper, std::process::id());
                    (admitted.build_id.expect("build is admitted"), wrapper)
                };
                let running = admit(PROJECT);
                let finishing = admit("finishing-project");
                let incarnation = admission_snapshot(&fixture.socket).daemon_incarnation;
                Self {
                    fixture,
                    bin,
                    incarnation,
                    running,
                    finishing,
                }
            }

            /// A child does the copying: this process must not hold a program
            /// open for writing while a sibling test forks.
            fn install(from: &Path, to: &Path) {
                let copied = Command::new("cp").arg(from).arg(to).status().unwrap();
                assert!(copied.success(), "{copied}");
            }

            /// Run the restart while both clients do what real ones do: report
            /// every few moments, and end one build once a new daemon is there.
            /// With `kill_after`, SIGKILL ends the old daemon that long after
            /// admission is closed.
            fn restart(&mut self, kill_after: Option<Duration>) -> (Option<i32>, Value) {
                let root = self.fixture.root.path();
                let path = format!(
                    "{}:{}:/usr/bin:/bin",
                    root.join("no-rchd-unit-bin").display(),
                    root.join("transport-bin").display()
                );
                let mut cli = OwnedChild(Some(
                    Fixture::command(root, &self.fixture.socket, &self.bin.join("rch"))
                        .args(["--json", "--no-self-healing"])
                        .args(["daemon", "restart", "--handoff", "-y"])
                        .env("PATH", path)
                        // The daemon that the CLI starts inherits these.
                        .env("RCH_MOCK_SSH", "1")
                        .env("RCH_MOCK_SSH_STDOUT", "health_check")
                        .env("RCH_EXIT_WITH_PARENT_PID", std::process::id().to_string())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()
                        .unwrap(),
                ));
                let mut old = self.fixture.daemon.0.take().unwrap();
                let old_pid = nix::unistd::Pid::from_raw(i32::try_from(old.id()).unwrap());
                let reaper = std::thread::spawn(move || old.wait());
                let deadline = Instant::now() + Duration::from_secs(60);
                let mut finished = false;
                let mut closed = None;
                let mut killed = false;
                while cli.0.as_mut().unwrap().try_wait().unwrap().is_none() {
                    assert!(Instant::now() < deadline, "the restart did not end");
                    let beat = json!({
                        "build_id": self.running.0, "worker_id": WORKER, "phase": "execute",
                        "local_wrapper_id": self.running.1, "hook_pid": std::process::id(),
                    });
                    // No daemon answers for a moment; a client then tries again.
                    let _ = send_request(
                        &self.fixture.socket,
                        &format!("POST /build-heartbeat\n{beat}"),
                    );
                    let now = send_request(&self.fixture.socket, "GET /restart-admission")
                        .ok()
                        .and_then(|body| {
                            serde_json::from_str::<rch_common::RestartAdmissionResponse>(&body).ok()
                        });
                    let replaced = (now.as_ref())
                        .is_some_and(|now| now.daemon_incarnation != self.incarnation);
                    if let Some(delay) = kill_after
                        && !killed
                        && !replaced
                        && now.is_some_and(|now| now.admission_closed)
                        && closed.get_or_insert_with(Instant::now).elapsed() >= delay
                    {
                        nix::sys::signal::kill(old_pid, Signal::SIGKILL).unwrap();
                        killed = true;
                    }
                    if replaced && !finished {
                        release(&self.fixture, self.finishing.0, &self.finishing.1, 101);
                        finished = true;
                    }
                    let kill_is_due = kill_after.is_some() && !killed;
                    std::thread::sleep(Duration::from_millis(if kill_is_due { 1 } else { 50 }));
                }
                let output = cli.finish();
                while !reaper.is_finished() {
                    assert!(Instant::now() < deadline, "not stopped: {output:?}");
                    std::thread::sleep(Duration::from_millis(50));
                }
                let ended = reaper.join().unwrap().unwrap();
                assert_eq!(ended.success(), kill_after.is_none(), "{ended}: {output:?}");
                assert_eq!(killed, kill_after.is_some(), "{output:?}");
                let answer = serde_json::from_slice(&output.stdout)
                    .unwrap_or_else(|error| panic!("{error}: {output:?}"));
                (output.status.code(), answer)
            }

            fn daemon(&self) -> Value {
                let status = send_request(&self.fixture.socket, "GET /status").unwrap();
                serde_json::from_str::<Value>(&status).unwrap()["daemon"].clone()
            }

            /// Nothing this test started stays behind. The daemon also watches
            /// this process (RCH_EXIT_WITH_PARENT_PID) in case a check fails.
            /// By force: it keeps a waiting request while its client lives,
            /// and that is this process.
            fn stop(self) {
                release(&self.fixture, self.running.0, &self.running.1, 0);
                let fence = acquire_maintenance(&self.fixture.socket);
                let request = format!("POST /shutdown?{fence}&force=true");
                let answer = self.fixture.request(&request);
                assert!(answer.shutdown_committed, "{answer:?}");
                let deadline = Instant::now() + Duration::from_secs(10);
                while self.fixture.socket.exists() {
                    assert!(Instant::now() < deadline, "the new daemon did not stop");
                    std::thread::sleep(Duration::from_millis(20));
                }
            }

            fn leftovers(&self) -> Vec<String> {
                std::fs::read_dir(&self.bin)
                    .unwrap()
                    .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                    .filter(|name| !["rch", "rchd"].contains(&name.as_str()))
                    .collect()
            }
        }

        #[test]
        fn handoff_leaves_running_builds_to_the_new_daemon_and_reports_each() {
            let mut handoff = Handoff::new();
            Handoff::install(&rchd_binary_path(), &handoff.bin.join("rchd"));
            let (code, answer) = handoff.restart(None);
            assert_eq!(code, Some(0), "{answer}");
            let report = &answer["data"]["handoff"];
            assert_eq!(report["to_version"], env!("CARGO_PKG_VERSION"), "{answer}");
            assert!(report["admission_closed_ms"].as_u64().unwrap() > 0);
            let build = |id: u64| {
                let id = id.to_string();
                report["builds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|build| build["id"] == id)
                    .unwrap_or_else(|| panic!("no build {id}: {answer}"))
            };
            assert_eq!(build(handoff.running.0)["result"], "reconnected");
            assert_eq!(build(handoff.running.0)["phase_before"], "execute");
            assert_eq!(build(handoff.finishing.0)["result"], "finished");
            assert_eq!(build(handoff.finishing.0)["exit_code"], 101);
            assert_eq!(
                admission_snapshot(&handoff.fixture.socket).active_build_ids,
                [handoff.running.0]
            );
            assert_eq!(handoff.leftovers(), Vec::<String>::new());
            handoff.stop();
        }

        /// A request that waits for a worker keeps the handoff busy for a
        /// second after closing admission. The old daemon dies in that time,
        /// or as soon as admission is closed: then the command may not even
        /// have heard that it is.
        #[test]
        fn handoff_starts_the_new_daemon_when_the_old_one_is_killed() {
            for delay in [300, 0] {
                old_daemon_is_killed(Duration::from_millis(delay));
            }
        }

        #[track_caller]
        fn old_daemon_is_killed(delay: Duration) {
            let mut handoff = Handoff::new();
            Handoff::install(&rchd_binary_path(), &handoff.bin.join("rchd"));
            let wrapper = JobIdentity::new_local().local_wrapper_id;
            let mut waiting = UnixStream::connect(&handoff.fixture.socket).unwrap();
            writeln!(
                waiting,
                "GET /select-worker?project=waiting-project&command=make&runtime=none&cores=8\
                 &wait=1&hook_pid={}&local_wrapper_id={wrapper}",
                std::process::id()
            )
            .unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            while admission_snapshot(&handoff.fixture.socket)
                .queued_build_ids
                .is_empty()
            {
                assert!(Instant::now() < deadline, "the request does not wait");
                std::thread::sleep(Duration::from_millis(20));
            }
            let (code, answer) = handoff.restart(Some(delay));
            assert_eq!(code, Some(0), "{answer}");
            assert!(
                answer["data"]["message"]
                    .as_str()
                    .is_some_and(|text| text.contains("had ended by itself")),
                "{answer}"
            );
            let report = &answer["data"]["handoff"];
            assert_eq!(report["waiting_builds"], 1, "{answer}");
            let mut results: Vec<_> = (report["builds"].as_array().unwrap().iter())
                .map(|build| {
                    (
                        build["id"].as_str().unwrap(),
                        build["result"].as_str().unwrap(),
                    )
                })
                .collect();
            results.sort_unstable();
            let (running, finishing) = (
                handoff.running.0.to_string(),
                handoff.finishing.0.to_string(),
            );
            assert_eq!(
                results,
                [
                    (running.as_str(), "reconnected"),
                    (finishing.as_str(), "finished")
                ],
                "{answer}"
            );
            assert_eq!(
                admission_snapshot(&handoff.fixture.socket).active_build_ids,
                [handoff.running.0]
            );
            assert_eq!(handoff.leftovers(), Vec::<String>::new());
            handoff.stop();
        }

        #[test]
        fn handoff_puts_the_old_daemon_back_when_the_new_one_does_not_start() {
            let mut handoff = Handoff::new();
            let broken =
                "#!/bin/sh\n[ \"$1\" = --version ] && echo 'rchd 9.9.9' && exit 0\nexit 3\n";
            rch_common::testing::write_program(&handoff.bin.join("rchd"), broken, 0o755);
            let (code, answer) = handoff.restart(None);
            assert_eq!(code, Some(1), "{answer}");
            let error = answer["error"].to_string();
            assert!(error.contains("rchd 9.9.9 did not come up"), "{error}");
            assert!(error.contains("exit status: 3"), "{error}");
            assert!(error.contains("is running again"), "{error}");
            assert_eq!(handoff.leftovers(), ["rchd.failed-9.9.9"]);
            assert_eq!(
                std::fs::read_to_string(handoff.bin.join("rchd.failed-9.9.9")).unwrap(),
                broken
            );
            // The program that ran before runs again, and still knows the build.
            let daemon = handoff.daemon();
            assert_eq!(daemon["version"], env!("CARGO_PKG_VERSION"));
            assert_eq!(
                std::fs::read_link(format!("/proc/{}/exe", daemon["pid"])).unwrap(),
                std::fs::canonicalize(handoff.bin.join("rchd")).unwrap()
            );
            let now = admission_snapshot(&handoff.fixture.socket);
            assert_ne!(now.daemon_incarnation, handoff.incarnation);
            assert_eq!(now.active_build_ids, [handoff.running.0]);
            handoff.stop();
        }

        /// Where a client and the daemon lose each other while the client asks
        /// for a worker. Its claim is in its journal in every case.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Cut {
            /// The daemon never sees the request.
            NeverSent,
            /// The daemon sees the request only after the client is dead.
            SentLate,
            /// The daemon has admitted the build. Its reply is on the way.
            ReplyHeld,
            /// The reply has arrived. The client dies before it reads it.
            ReplyUnread,
        }

        /// Takes the daemon's place at its socket and passes everything on,
        /// except for one request for a worker, which it cuts.
        struct Relay {
            requests: Arc<Mutex<Vec<String>>>,
            /// The cut has come to the point where the test has to act, or is
            /// through with what the test then let it do.
            reached: mpsc::Receiver<()>,
            go_on: mpsc::Sender<()>,
        }

        impl Relay {
            /// `attempt` counts the requests for a worker from one. Zero cuts none.
            fn start(fixture: &mut Fixture, cut: Cut, attempt: usize) -> Self {
                let daemon = fixture.root.path().join("daemon.sock");
                std::fs::rename(&fixture.socket, &daemon).unwrap();
                let listener = UnixListener::bind(&fixture.socket).unwrap();
                // What the test itself asks must not count as a client's request.
                fixture.socket.clone_from(&daemon);
                let requests = Arc::new(Mutex::new(Vec::new()));
                let (reached, at_cut) = mpsc::channel();
                let (go_on, wait) = mpsc::channel();
                let wait = Arc::new(Mutex::new(wait));
                let seen = Arc::clone(&requests);
                std::thread::spawn(move || {
                    for client in listener.incoming() {
                        let (daemon, seen) = (daemon.clone(), Arc::clone(&seen));
                        let (reached, wait) = (reached.clone(), Arc::clone(&wait));
                        std::thread::spawn(move || {
                            let mut client = client.unwrap();
                            let mut rest = BufReader::new(client.try_clone().unwrap());
                            let mut line = String::new();
                            if rest.read_line(&mut line).is_err() {
                                return;
                            }
                            let cut = line.starts_with("GET /select-worker").then(|| {
                                let mut seen = seen.lock().unwrap();
                                seen.push(line.clone());
                                (seen.len() == attempt).then_some(cut)
                            });
                            let exchange = || Self::exchange(&daemon, &line, rest);
                            // The client reads to the end of the reply, and the
                            // thread that reads from it has this socket as well.
                            let mut answer = |reply: Vec<u8>| {
                                client.write_all(&reply)?;
                                client.shutdown(std::net::Shutdown::Both)
                            };
                            // A test that failed is no longer there to answer.
                            let stop = || {
                                let _ = reached.send(());
                                let _ = wait.lock().unwrap().recv();
                            };
                            match cut.flatten() {
                                // The daemon and its clients may be gone when a
                                // test is over.
                                None => {
                                    let _ = answer(exchange());
                                }
                                Some(Cut::NeverSent) => stop(),
                                Some(Cut::SentLate) => {
                                    stop();
                                    exchange();
                                    let _ = reached.send(());
                                }
                                Some(Cut::ReplyHeld) => {
                                    exchange();
                                    stop();
                                }
                                Some(Cut::ReplyUnread) => {
                                    let reply = exchange();
                                    stop();
                                    answer(reply).unwrap();
                                    let _ = reached.send(());
                                }
                            }
                        });
                    }
                });
                Self {
                    requests,
                    reached: at_cut,
                    go_on,
                }
            }

            fn exchange(daemon: &Path, line: &str, mut rest: BufReader<UnixStream>) -> Vec<u8> {
                let mut upstream = UnixStream::connect(daemon).unwrap();
                upstream.write_all(line.as_bytes()).unwrap();
                let mut body = upstream.try_clone().unwrap();
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut rest, &mut body);
                    let _ = body.shutdown(std::net::Shutdown::Write);
                });
                let mut reply = Vec::new();
                let _ = upstream.read_to_end(&mut reply);
                reply
            }

            fn requests(&self) -> Vec<String> {
                self.requests.lock().unwrap().clone()
            }
        }

        /// A client with a real `make` job. Whatever it runs on a worker goes
        /// through its own `ssh` and `rsync`, which write that down and fail as
        /// they do for a host that cannot be reached. Two workers are there, so
        /// the client asks for the second one after the first has failed.
        struct Client {
            root: PathBuf,
        }

        impl Client {
            fn new(fixture: &Fixture) -> Self {
                let root = fixture.root.path().to_owned();
                for directory in ["client-bin", "projects/app"] {
                    std::fs::create_dir_all(root.join(directory)).unwrap();
                }
                for program in ["ssh", "rsync"] {
                    rch_common::testing::write_program(
                        &root.join("client-bin").join(program),
                        format!(
                            "#!/bin/sh\necho \"$*\" >> '{}'\nexit 255\n",
                            root.join("contacts.log").display()
                        ),
                        0o700,
                    );
                }
                std::fs::write(root.join("projects/app/Makefile"), "all:\n\ttrue\n").unwrap();
                Self { root }
            }

            fn run(&self, args: &[&str], log: &str) -> OwnedChild {
                let log = std::fs::File::create(self.root.join(log)).unwrap();
                let cli = rchd_binary_path().with_file_name("rch");
                let path = format!("{}:/usr/bin:/bin", self.root.join("client-bin").display());
                let child = Fixture::command(&self.root, &self.root.join("rch.sock"), &cli)
                    .env("PATH", path)
                    .env("RCH_CANONICAL_PROJECT_ROOT", self.root.join("projects"))
                    .env("RCH_ALIAS_PROJECT_ROOT", self.root.join("alias"))
                    .current_dir(self.root.join("projects/app"))
                    .args(["--json", "--no-self-healing"])
                    .args(args)
                    .stdout(log.try_clone().unwrap())
                    .stderr(log)
                    .spawn()
                    .unwrap();
                OwnedChild(Some(child))
            }

            fn make(&self) -> OwnedChild {
                self.run(&["exec", "--require-remote", "--", "make"], "client.log")
            }

            /// How often a worker was contacted, by the programs that did it.
            fn contacts(&self) -> usize {
                std::fs::read_to_string(self.root.join("contacts.log"))
                    .unwrap_or_default()
                    .matches("fixture@unavailable.invalid")
                    .count()
            }

            fn journal(&self) -> DurableJobLease {
                let journals: Vec<_> = std::fs::read_dir(self.root.join("state/job-leases"))
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .filter(|path| path.extension().is_some_and(|kind| kind == "json"))
                    .collect();
                assert_eq!(journals.len(), 1, "one command, one job: {journals:?}");
                read_lease(&journals[0])
            }

            fn logs(&self) -> String {
                ["client.log", "daemon.log"]
                    .map(|log| std::fs::read_to_string(self.root.join(log)).unwrap_or_default())
                    .join("\n---- daemon ----\n")
            }
        }

        fn lose_the_client(cut: Cut, attempt: usize) {
            let case = format!("{cut:?} at request {attempt}");
            let (mut fixture, _) = fixture_with("rch.sock", &["worker-a", "worker-b"]);
            let relay = Relay::start(&mut fixture, cut, attempt);
            let client = Client::new(&fixture);
            let reached = |what: &str| {
                relay
                    .reached
                    .recv_timeout(Duration::from_secs(60))
                    .unwrap_or_else(|_| panic!("{case}: {what}\n{}", client.logs()));
            };
            let active = || admission_snapshot(&fixture.socket).active_build_ids;

            let wrapper = client.make();
            reached("the client never asked");
            let claim = client.journal();
            assert_eq!(claim.wrapper_pid, wrapper.id(), "{case}");
            assert_eq!(claim.state, JobLifecycleState::Queued, "{case}: {claim:?}");
            assert_eq!(claim.identity.remote_build_id, None, "{case}: {claim:?}");
            assert_eq!(relay.requests().len(), attempt, "{case}");
            assert_eq!(client.contacts(), attempt - 1, "{case}");
            let admitted = matches!(cut, Cut::ReplyHeld | Cut::ReplyUnread);
            assert_eq!(active().len(), usize::from(admitted), "{case}");

            if cut == Cut::ReplyUnread {
                wrapper.signal(Signal::SIGSTOP);
                let stat = format!("/proc/{}/stat", wrapper.id());
                let deadline = Instant::now() + Duration::from_secs(10);
                while !std::fs::read_to_string(&stat).unwrap().contains(") T ") {
                    assert!(Instant::now() < deadline, "{case}: still running");
                    std::thread::sleep(Duration::from_millis(5));
                }
                relay.go_on.send(()).unwrap();
                reached("the reply did not arrive");
            }
            wrapper.signal(Signal::SIGKILL);
            // Reaped, so that its PID names no process any more.
            assert_eq!(wrapper.finish().status.signal(), Some(9), "{case}");
            if cut != Cut::ReplyUnread {
                relay.go_on.send(()).unwrap();
            }
            if cut == Cut::SentLate {
                reached("the daemon did not answer");
            }
            let died = Instant::now();
            let builds = active();
            let holds = usize::from(cut != Cut::NeverSent);
            assert_eq!(builds.len(), holds, "{case}: {}", client.logs());

            // Two people look after the lost job at the same time.
            let job = claim.identity.local_wrapper_id.as_str();
            let recover = ["jobs", "recover", job, "--timeout-secs", "1"];
            let observers =
                ["observer-1.log", "observer-2.log"].map(|log| client.run(&recover, log));
            for (observer, log) in observers
                .into_iter()
                .zip(["observer-1.log", "observer-2.log"])
            {
                let code = observer.finish().status.code();
                let said = std::fs::read_to_string(client.root.join(log)).unwrap();
                assert_eq!(code, Some(1), "{case}: {said}");
                assert!(
                    said.contains("absent before daemon admission"),
                    "{case}: {said}"
                );
            }

            // The daemon looks every five seconds at builds that are at least
            // thirty seconds old. The rest is for a busy machine. Without a
            // proof that nothing was started it waits for fifteen minutes.
            while !active().is_empty() {
                assert!(
                    died.elapsed() < Duration::from_secs(120),
                    "{case}: the slots of a dead client are still held\n{}",
                    client.logs()
                );
                std::thread::sleep(Duration::from_millis(200));
            }
            eprintln!("{case}: free after {:?}", died.elapsed());
            for build in builds {
                let request = format!("GET /builds/{build}?local_wrapper_id={job}");
                let ended: Value =
                    serde_json::from_str(&send_request(&fixture.socket, &request).unwrap())
                        .unwrap();
                assert_eq!(ended["status"], "completed", "{case}: {ended}");
                assert_eq!(ended["record"]["exit_code"], 130, "{case}: {ended}");
            }

            // Nobody made a new job of it, and nothing was started for it.
            assert_eq!(relay.requests().len(), attempt, "{case}");
            assert_eq!(client.contacts(), attempt - 1, "{case}");
            let left = client.journal();
            assert_eq!(left.identity, claim.identity, "{case}: {left:?}");

            // Both workers take the same project again, with all their slots.
            let requests = relay.requests();
            let project = requests[0].split_once("project=").unwrap().1;
            let project = project.split('&').next().unwrap();
            for _ in 0..2 {
                let wrapper = JobIdentity::new_local().local_wrapper_id;
                let next = selection(&fixture, project, &wrapper, std::process::id());
                let worker = next.worker.as_ref();
                assert_eq!(
                    worker.map(|worker| worker.slots_available),
                    Some(6),
                    "{case}: {next:?}"
                );
            }

            // Nor does the client's death count as a fault of the worker.
            let status = send_request(&fixture.socket, "GET /status").unwrap();
            assert!(status.contains("last_error"), "{case}: {status}");
            assert!(!status.contains("build cancelled by"), "{case}: {status}");
        }

        /// bd-eh0nw.36: a client is killed at each point between the claim in
        /// its journal and the reply, at its first request and at a retry. The
        /// real client and daemon run here. No worker does: a client that is
        /// lost this early must never have contacted one for this request.
        #[test]
        fn a_client_lost_while_it_asks_starts_nothing_and_its_slots_come_back() {
            std::thread::scope(|scope| {
                for cut in [
                    Cut::NeverSent,
                    Cut::SentLate,
                    Cut::ReplyHeld,
                    Cut::ReplyUnread,
                ] {
                    for attempt in [1, 2] {
                        scope.spawn(move || lose_the_client(cut, attempt));
                    }
                }
            });
        }

        /// The control for the test above: a client that nobody kills does ask
        /// twice, and both contacts are written down.
        #[test]
        fn a_client_whose_workers_cannot_be_reached_asks_for_each_and_gives_it_back() {
            let (mut fixture, _) = fixture_with("rch.sock", &["worker-a", "worker-b"]);
            let relay = Relay::start(&mut fixture, Cut::NeverSent, 0);
            let client = Client::new(&fixture);
            let ended = client.make().finish();
            assert_eq!(ended.status.code(), Some(103), "{}", client.logs());
            assert_eq!(relay.requests().len(), 2, "{}", client.logs());
            assert_eq!(client.contacts(), 2, "{}", client.logs());
            let journal = client.journal();
            assert!(journal.terminal_acknowledged, "{journal:?}");
            assert_eq!(
                admission_snapshot(&fixture.socket).active_build_ids,
                Vec::<u64>::new()
            );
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

/// A cache cleaner takes the folder with the socket and the state files while
/// one build runs and another one waits (bd-c4chd). The same daemon must go on
/// with both, be reachable again, and have its files back.
#[test]
fn test_daemon_survives_the_removal_of_its_folder() -> HarnessResult<()> {
    let _guard = rch_common::test_guard!();
    let harness = TestHarnessBuilder::new("daemon_folder_removed")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rchd_binary(rchd_binary_path())
        .env("RCH_MOCK_SSH", "1")
        .env("RCH_MOCK_SSH_STDOUT", "health_check")
        .build()?;
    harness.create_workers_config(
        r#"
[[workers]]
id = "test-worker"
host = "localhost"
user = "test"
total_slots = 4
"#,
    )?;
    let folder = harness.socket_path("cache");
    std::fs::create_dir(&folder)?;
    let socket_path = folder.join("rch.sock");
    let socket_arg = socket_path.to_string_lossy().to_string();
    harness.start_daemon(&["--socket", &socket_arg, "--foreground"])?;
    harness.wait_for_socket(&socket_path, Duration::from_secs(10))?;

    let json = |request: &str| -> serde_json::Value {
        serde_json::from_str(&send_request(&socket_path, request).unwrap()).unwrap()
    };
    let long = Duration::from_secs(60);
    let often = Duration::from_millis(50);
    let select = |project: &str, wrapper: &str| {
        format!(
            "GET /select-worker?project={project}&command=make&runtime=none&cores=4\
             &hook_pid={}&local_wrapper_id={wrapper}",
            std::process::id()
        )
    };
    let wrapper = || rch_common::job_identity::JobIdentity::new_local().local_wrapper_id;
    harness.wait_for("the worker to become ready", long, often, || {
        let probe = format!("{}&dry_run=1", select("probe", &wrapper()));
        !json(&probe)["worker"].is_null()
    })?;
    let running_wrapper = wrapper();
    let running = json(&select("running", &running_wrapper));
    let running_id = running["build_id"].as_u64().expect("a running build");
    let waiting_wrapper = wrapper();
    let waiting = open_request(
        &socket_path,
        &format!("{}&wait=1", select("waiting", &waiting_wrapper)),
    )?;
    waiting.set_read_timeout(Some(long))?;
    harness.wait_for("the second build to wait", long, often, || {
        !admission_snapshot(&socket_path).queued_build_ids.is_empty()
    })?;
    let before = admission_snapshot(&socket_path);
    let pid = json("GET /status")["daemon"]["pid"].clone();

    std::fs::rename(&folder, harness.socket_path("removed"))?;

    harness.wait_for("the daemon to be reachable again", long, often, || {
        send_request(&socket_path, "GET /health").is_ok_and(|body| body.contains("healthy"))
    })?;
    assert_eq!(json("GET /status")["daemon"]["pid"], pid);
    let after = admission_snapshot(&socket_path);
    assert_eq!(after.daemon_incarnation, before.daemon_incarnation);
    assert_eq!(after.active_build_ids, [running_id]);
    assert_eq!(after.queued_build_ids, before.queued_build_ids);
    let history = socket_path.with_extension("history.jsonl");
    harness.wait_for("the state files to be back", long, often, || {
        [
            "jsonl",
            "ownership.json",
            "footprints.json",
            "live_checkouts.json",
        ]
        .iter()
        .all(|extension| history.with_extension(extension).is_file())
    })?;
    let ownership = std::fs::read_to_string(history.with_extension("ownership.json"))?;
    for wrapper in [&running_wrapper, &waiting_wrapper] {
        assert!(ownership.contains(wrapper.as_str()), "{ownership}");
    }

    // The build that waited all along gets the worker on its old connection.
    json(&format!(
        "POST /release-worker?worker=test-worker&slots=4&build_id={running_id}\
         &local_wrapper_id={running_wrapper}&exit_code=0"
    ));
    let answer: serde_json::Value = serde_json::from_str(&read_response(&waiting)?).unwrap();
    assert_eq!(answer["worker"]["id"], "test-worker", "{answer}");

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
