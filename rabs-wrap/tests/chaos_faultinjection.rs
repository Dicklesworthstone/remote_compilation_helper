//! S8 chaos slice: seeded, deterministic fault injection against the
//! live spine, asserting the fail-open invariants that the whole design
//! rests on. Each round kills the daemon at a randomized-but-SEEDED
//! point relative to a wrapper consult and asserts:
//!
//!   INV-1  No wrapper ever fails a build because RABS had a fault — the
//!          wrapper always execs the real compiler (fail-open).
//!   INV-2  No wrapper wedges past its bounded budget under any fault.
//!   INV-3  The breaker opens under sustained daemon death and recovers
//!          on the next successful consult (C-epic state machine, live).
//!   INV-4  Every receipt the daemon DID write is well-formed (no torn
//!          JSON), because receipt-before-index ordering holds even
//!          across a mid-write kill.
//!
//! Deterministic: the kill offsets come from a seeded LCG, printed with
//! every failure so a red run is exactly replayable. No wall clock, no
//! `rand`.
#![cfg(unix)]

use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const SEED: u64 = 0x5EED_C0DE_1234_5678;

/// A tiny seeded LCG (Numerical Recipes constants) — replaces `rand`,
/// stays deterministic, and every failure prints the seed.
struct Lcg(u64);
impl Lcg {
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }
    fn in_range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.next_u64() % (hi - lo)
    }
}

#[path = "support/rabsd.rs"]
mod daemon_binary;

fn rabsd() -> PathBuf {
    daemon_binary::binary(env!("CARGO_BIN_EXE_rabs-wrap"))
}

/// Short `/tmp` directory with `0o700` permissions so Unix domain socket paths
/// stay well below `SUN_LEN` even when a worker sets a long `TMPDIR`.
fn socket_test_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir_in("/tmp").expect("create /tmp socket tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

struct DaemonGuard(Option<Child>);

impl DaemonGuard {
    fn id(&self) -> u32 {
        self.0.as_ref().expect("running daemon").id()
    }

    fn stop_gracefully(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = Command::new("kill")
                .args(["-TERM", &child.id().to_string()])
                .status();
            let _ = child.wait();
        }
    }

    fn wait_after_kill(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.wait();
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        self.stop_gracefully();
    }
}

fn spawn_daemon_at(dir: &Path, socket: &Path) -> DaemonGuard {
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let child = Command::new(rabsd())
        .env("RABS_SOCKET_PATH", socket)
        .env("RABS_BOOT_MARKER", dir.join("rabsd.boot"))
        .env("RABS_STATE_DIR", dir.join("state"))
        .env("RABS_CONFIG", "/nonexistent-rabs-config")
        .stdout(Stdio::null())
        // The daemon's diagnostics go to a file, not /dev/null: a red
        // chaos run with no daemon-side evidence is a red run you cannot
        // diagnose. Appended, so every round of a test accumulates.
        .stderr(Stdio::from(
            std::fs::File::options()
                .create(true)
                .append(true)
                .open(dir.join("daemon.err"))
                .expect("daemon log"),
        ))
        .spawn()
        .expect("spawn rabsd");
    DaemonGuard(Some(child))
}

fn spawn_daemon(dir: &Path) -> DaemonGuard {
    spawn_daemon_at(dir, &dir.join("rabsd.sock"))
}

/// The daemon's own diagnostics, for a failure message.
fn daemon_log(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("daemon.err")).unwrap_or_default()
}

fn wait_for_ready(socket: &Path, dir: &Path) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !socket.exists()
        || !Command::new(rabsd())
            .arg("--coord-status")
            .env("RABS_SOCKET_PATH", socket)
            .env("RABS_CONFIG", "/nonexistent-rabs-config")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    {
        assert!(
            Instant::now() < deadline,
            "socket {} did not become ready (seed {SEED:#x})\ndaemon log:\n{}",
            socket.display(),
            daemon_log(dir)
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn fake_rustc(dir: &Path) -> PathBuf {
    let path = dir.join("fake-rustc");
    {
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(b"#!/bin/sh\nexit 0\n").unwrap();
        f.sync_all().unwrap();
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn run_wrapper_with_id(
    dir: &Path,
    socket: &Path,
    fake: &Path,
    consult_id: &str,
) -> (bool, Duration) {
    let start = Instant::now();
    let status = Command::new(env!("CARGO_BIN_EXE_rabs-wrap"))
        .arg(fake)
        .args(["--crate-name", "fx", "src/lib.rs"])
        .env("RABS_BREAKER_FILE", dir.join("breaker"))
        .env("RABS_SOCKET_PATH", socket)
        .env("RABS_CONSULT_ID", consult_id)
        .status()
        .expect("wrapper run");
    (status.success(), start.elapsed())
}

fn read_breaker_state(dir: &Path) -> Option<rabs_protocol::wrapper_breaker::BreakerState> {
    match std::fs::read(dir.join("breaker")) {
        Ok(bytes) => rabs_protocol::wrapper_breaker::decode_state(&bytes),
        // rabs-wrap omits disk churn when every consult succeeds from a fresh state.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Some(rabs_protocol::wrapper_breaker::BreakerState::fresh())
        }
        Err(_) => None,
    }
}

#[derive(Debug, Clone)]
struct ShadowStatus {
    accepted_consults: u64,
    persisted_receipts: u64,
    failed_receipts: u64,
    accepted_ids_truncated: bool,
    accepted_ids: Vec<String>,
}

/// Poll `rabsd --coord-status` until no shadow consults or non-status sessions
/// remain in flight, preventing races between a timed-out wrapper and status capture.
fn query_quiesced_shadow_status(socket: &Path, dir: &Path) -> ShadowStatus {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let out = Command::new(rabsd())
            .arg("--coord-status")
            .env("RABS_SOCKET_PATH", socket)
            .env("RABS_CONFIG", "/nonexistent-rabs-config")
            .output()
            .expect("query rabsd --coord-status");
        assert!(
            out.status.success(),
            "rabsd --coord-status failed: {}\ndaemon log:\n{}",
            String::from_utf8_lossy(&out.stderr),
            daemon_log(dir)
        );
        let parsed: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("parse coord-status JSON");
        let shadow = &parsed["shadow"];
        let in_flight = shadow["in_flight_consults"].as_u64().unwrap_or(0);
        let sessions = shadow["active_sessions"].as_u64().unwrap_or(1);
        if in_flight == 0 && sessions <= 1 {
            return ShadowStatus {
                accepted_consults: shadow["accepted_consults"]
                    .as_u64()
                    .expect("shadow.accepted_consults"),
                persisted_receipts: shadow["persisted_receipts"]
                    .as_u64()
                    .expect("shadow.persisted_receipts"),
                failed_receipts: shadow["failed_receipts"]
                    .as_u64()
                    .expect("shadow.failed_receipts"),
                accepted_ids_truncated: shadow["accepted_ids_truncated"]
                    .as_bool()
                    .expect("shadow.accepted_ids_truncated"),
                accepted_ids: shadow["accepted_ids"]
                    .as_array()
                    .expect("shadow.accepted_ids")
                    .iter()
                    .map(|v| v.as_str().expect("accepted_id string").to_owned())
                    .collect(),
            };
        }
        assert!(
            Instant::now() < deadline,
            "shadow plane did not quiesce before status snapshot: {shadow}\ndaemon log:\n{}",
            daemon_log(dir)
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn run_shadow_report(state_dir: &Path) -> Output {
    Command::new(rabsd())
        .arg("--shadow-report")
        .env("RABS_STATE_DIR", state_dir)
        .env("RABS_CONFIG", "/nonexistent-rabs-config")
        .output()
        .expect("run rabsd --shadow-report")
}

#[derive(Debug, Clone)]
struct ReconciliationReport {
    attempted_ids: Vec<String>,
    accepted_ids: Option<Vec<String>>,
    abandoned_before_accept_ids: Vec<String>,
    persisted_ids: Vec<String>,
    missing_after_accept_ids: Vec<String>,
    unexpected_persisted_ids: Vec<String>,
    unexpected_accepted_ids: Vec<String>,
    duplicate_accepted_ids: Vec<String>,
    unresolved_ids: Vec<String>,
    duplicate_ids: Vec<String>,
    malformed_lines: Vec<usize>,
    wrong_kind_lines: Vec<usize>,
    wrong_grade_lines: Vec<usize>,
    missing_id_lines: Vec<usize>,
    file_missing: bool,
    empty_file: bool,
    read_error: Option<String>,
}

impl ReconciliationReport {
    fn has_zero_stream_faults(&self) -> bool {
        self.read_error.is_none()
            && self.duplicate_ids.is_empty()
            && self.malformed_lines.is_empty()
            && self.wrong_kind_lines.is_empty()
            && self.wrong_grade_lines.is_empty()
            && self.missing_id_lines.is_empty()
    }

    fn is_strictly_reconciled_stable(&self) -> bool {
        self.has_zero_stream_faults()
            && !self.file_missing
            && !self.empty_file
            && self.duplicate_accepted_ids.is_empty()
            && self.unexpected_accepted_ids.is_empty()
            && self
                .accepted_ids
                .as_ref()
                .is_some_and(|ids| !ids.is_empty() && ids.len() == self.persisted_ids.len())
            && self.missing_after_accept_ids.is_empty()
            && self.unexpected_persisted_ids.is_empty()
    }

    fn is_crash_clean(&self) -> bool {
        self.has_zero_stream_faults() && self.unexpected_persisted_ids.is_empty()
    }

    fn log_summary(
        &self,
        scenario: &str,
        breaker: Option<rabs_protocol::wrapper_breaker::BreakerState>,
    ) {
        let accepted_count = self.accepted_ids.as_ref().map(Vec::len);
        eprintln!(
            "scenario={scenario} attempted={} accepted={accepted_count:?} \
             abandoned_before_accept={} persisted={} missing_after_accept={} \
             unexpected_persisted={} unresolved={} duplicates={} malformed={} \
             wrong_kind={} wrong_grade={} missing_id={} read_error={:?} breaker={breaker:?}\n\
             \tattempted_ids={:?}\n\
             \taccepted_ids={:?}\n\
             \tabandoned_before_accept_ids={:?}\n\
             \tpersisted_ids={:?}\n\
             \tunresolved_ids={:?}",
            self.attempted_ids.len(),
            self.abandoned_before_accept_ids.len(),
            self.persisted_ids.len(),
            self.missing_after_accept_ids.len(),
            self.unexpected_persisted_ids.len(),
            self.unresolved_ids.len(),
            self.duplicate_ids.len(),
            self.malformed_lines.len(),
            self.wrong_kind_lines.len(),
            self.wrong_grade_lines.len(),
            self.missing_id_lines.len(),
            self.read_error,
            preview_ids(&self.attempted_ids),
            self.accepted_ids.as_deref().map(preview_ids),
            preview_ids(&self.abandoned_before_accept_ids),
            preview_ids(&self.persisted_ids),
            preview_ids(&self.unresolved_ids),
        );
    }
}

fn preview_ids(ids: &[String]) -> Vec<String> {
    const LIMIT: usize = 16;
    if ids.len() <= LIMIT {
        return ids.to_vec();
    }
    let mut out = ids[..8].to_vec();
    out.push(format!("... ({} total) ...", ids.len()));
    out.extend_from_slice(&ids[ids.len() - 4..]);
    out
}

fn reconcile_receipt_stream(
    attempted_ids: &[String],
    accepted_ids: Option<&[String]>,
    state_dir: &Path,
) -> ReconciliationReport {
    let path = state_dir.join("shadow-receipts.ndjson");
    let (file_missing, empty_file, text) = match std::fs::read_to_string(&path) {
        Ok(text) => {
            let empty = !text.lines().any(|line| !line.trim().is_empty());
            (false, empty, text)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (true, true, String::new()),
        Err(error) => {
            return ReconciliationReport {
                attempted_ids: attempted_ids.to_vec(),
                accepted_ids: accepted_ids.map(<[String]>::to_vec),
                abandoned_before_accept_ids: Vec::new(),
                persisted_ids: Vec::new(),
                missing_after_accept_ids: Vec::new(),
                unexpected_persisted_ids: Vec::new(),
                unexpected_accepted_ids: Vec::new(),
                duplicate_accepted_ids: Vec::new(),
                unresolved_ids: Vec::new(),
                duplicate_ids: Vec::new(),
                malformed_lines: Vec::new(),
                wrong_kind_lines: Vec::new(),
                wrong_grade_lines: Vec::new(),
                missing_id_lines: Vec::new(),
                file_missing: false,
                empty_file: false,
                read_error: Some(error.to_string()),
            };
        }
    };

    let mut persisted_ids = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let mut duplicate_set = BTreeSet::new();
    let mut malformed_lines = Vec::new();
    let mut wrong_kind_lines = Vec::new();
    let mut wrong_grade_lines = Vec::new();
    let mut missing_id_lines = Vec::new();

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        if line.trim().is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            malformed_lines.push(line_no);
            continue;
        };
        if !value.is_object() {
            malformed_lines.push(line_no);
            continue;
        }
        if value.get("kind").and_then(|v| v.as_str()) != Some("shadow-receipt") {
            wrong_kind_lines.push(line_no);
            continue;
        }
        if value.get("grade").and_then(|v| v.as_str()) != Some("shadow-upper-bound") {
            wrong_grade_lines.push(line_no);
            continue;
        }
        let Some(id) = value
            .get("consult_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        else {
            missing_id_lines.push(line_no);
            continue;
        };
        let has_class = value
            .get("class")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty());
        let has_hit = value
            .get("hit_upper_bound")
            .and_then(serde_json::Value::as_bool)
            .is_some();
        if !has_class || !has_hit {
            malformed_lines.push(line_no);
            continue;
        }
        if !seen_ids.insert(id.to_owned()) {
            duplicate_set.insert(id.to_owned());
        }
        persisted_ids.push(id.to_owned());
    }

    let attempted_set: BTreeSet<&str> = attempted_ids.iter().map(String::as_str).collect();
    let persisted_set: BTreeSet<&str> = persisted_ids.iter().map(String::as_str).collect();

    let (
        abandoned_before_accept_ids,
        missing_after_accept_ids,
        unexpected_persisted_ids,
        unexpected_accepted_ids,
        duplicate_accepted_ids,
        unresolved_ids,
    ) = if let Some(accepted) = accepted_ids {
        let mut accepted_set: BTreeSet<&str> = BTreeSet::new();
        let mut duplicate_accepted: BTreeSet<String> = BTreeSet::new();
        for id in accepted {
            if !accepted_set.insert(id.as_str()) {
                duplicate_accepted.insert(id.clone());
            }
        }
        let abandoned = attempted_ids
            .iter()
            .filter(|id| !accepted_set.contains(id.as_str()))
            .cloned()
            .collect();
        let missing_after_accept = accepted
            .iter()
            .filter(|id| !persisted_set.contains(id.as_str()))
            .cloned()
            .collect();
        let unexpected = persisted_ids
            .iter()
            .filter(|id| !accepted_set.contains(id.as_str()))
            .cloned()
            .collect();
        let unexpected_accepted = accepted
            .iter()
            .filter(|id| !attempted_set.contains(id.as_str()))
            .cloned()
            .collect();
        (
            abandoned,
            missing_after_accept,
            unexpected,
            unexpected_accepted,
            duplicate_accepted.into_iter().collect(),
            Vec::new(),
        )
    } else {
        let unexpected = persisted_ids
            .iter()
            .filter(|id| !attempted_set.contains(id.as_str()))
            .cloned()
            .collect();
        let unresolved = attempted_ids
            .iter()
            .filter(|id| !persisted_set.contains(id.as_str()))
            .cloned()
            .collect();
        (
            Vec::new(),
            Vec::new(),
            unexpected,
            Vec::new(),
            Vec::new(),
            unresolved,
        )
    };

    ReconciliationReport {
        attempted_ids: attempted_ids.to_vec(),
        accepted_ids: accepted_ids.map(<[String]>::to_vec),
        abandoned_before_accept_ids,
        persisted_ids,
        missing_after_accept_ids,
        unexpected_persisted_ids,
        unexpected_accepted_ids,
        duplicate_accepted_ids,
        unresolved_ids,
        duplicate_ids: duplicate_set.into_iter().collect(),
        malformed_lines,
        wrong_kind_lines,
        wrong_grade_lines,
        missing_id_lines,
        file_missing,
        empty_file,
        read_error: None,
    }
}

#[derive(Clone)]
enum ProxyAction {
    /// Accept and immediately close before forwarding to any daemon.
    DropImmediately,
    /// Accept and hold the connection open until the wrapper hits its decision budget.
    StallPastBudget,
    /// Transparently forward the consult session to a live `rabsd` socket.
    ForwardTo(PathBuf),
}

/// Deterministic Unix-socket fault-injection proxy used to test real `rabs-wrap`
/// against real `rabsd` under `drop-before-accept` and loaded pre-acceptance
/// abandonment without mutating production wrapper budgets.
struct UdsFaultProxy {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl UdsFaultProxy {
    fn start(socket_path: PathBuf, policy: impl Fn(usize) -> ProxyAction + Send + 'static) -> Self {
        let listener = UnixListener::bind(&socket_path).expect("bind UDS fault proxy");
        let stop = Arc::new(AtomicBool::new(false));
        let workers: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));

        let thread_stop = Arc::clone(&stop);
        let thread_workers = Arc::clone(&workers);
        let accept_thread = std::thread::spawn(move || {
            for (conn_idx, incoming) in listener.incoming().enumerate() {
                if thread_stop.load(Ordering::Acquire) {
                    break;
                }
                let Ok(stream) = incoming else {
                    break;
                };
                if thread_stop.load(Ordering::Acquire) {
                    break;
                }
                let action = policy(conn_idx);
                let worker = std::thread::spawn(move || handle_proxy_connection(stream, action));
                if let Ok(mut list) = thread_workers.lock() {
                    list.push(worker);
                }
            }
        });

        Self {
            socket_path,
            stop,
            accept_thread: Some(accept_thread),
            workers,
        }
    }
}

impl Drop for UdsFaultProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // Unblock `listener.incoming()` cleanly without polling sleeps.
        let _ = UnixStream::connect(&self.socket_path);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        if let Ok(mut list) = self.workers.lock() {
            for handle in list.drain(..) {
                let _ = handle.join();
            }
        }
    }
}

fn handle_proxy_connection(mut client: UnixStream, action: ProxyAction) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(2)));
    match action {
        ProxyAction::DropImmediately => {
            drop(client);
        }
        ProxyAction::StallPastBudget => {
            // Read client hello (if sent) and hold open until the wrapper times out
            // on its 50ms decision budget and closes its end (bounded by 500ms cap).
            let _ = client.set_read_timeout(Some(Duration::from_millis(500)));
            let mut buf = [0u8; 4096];
            while matches!(client.read(&mut buf), Ok(n) if n > 0) {}
        }
        ProxyAction::ForwardTo(real_socket) => {
            let Ok(mut upstream) = UnixStream::connect(&real_socket) else {
                return;
            };
            let _ = upstream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = upstream.set_write_timeout(Some(Duration::from_secs(5)));
            let (Ok(mut client_in), Ok(mut upstream_out)) =
                (client.try_clone(), upstream.try_clone())
            else {
                return;
            };
            let c2s = std::thread::spawn(move || {
                let _ = std::io::copy(&mut client_in, &mut upstream_out);
                let _ = upstream_out.shutdown(Shutdown::Write);
            });
            let _ = std::io::copy(&mut upstream, &mut client);
            let _ = client.shutdown(Shutdown::Write);
            let _ = c2s.join();
        }
    }
}

#[test]
fn kill_daemon_at_seeded_offsets_never_breaks_or_wedges_a_build() {
    let dir = socket_test_dir();
    let fake = fake_rustc(dir.path());
    let socket = dir.path().join("rabsd.sock");
    let state_dir = dir.path().join("state");
    let mut rng = Lcg(SEED);
    let mut attempted_ids = Vec::with_capacity(30);

    // 30 rounds: each starts a daemon, fires a wrapper, and kills the
    // daemon at a seeded delay straddling the consult window.
    for round in 0..30u32 {
        let mut daemon = spawn_daemon(dir.path());
        wait_for_ready(&socket, dir.path());

        let consult_id = format!("kill-round-{round:02}");
        attempted_ids.push(consult_id.clone());

        // Seeded kill offset: 0..8ms — sometimes before the wrapper
        // even connects, sometimes mid-consult, sometimes after.
        let kill_after_us = rng.in_range(0, 8000);
        let daemon_pid = daemon.id();
        let killer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_micros(kill_after_us));
            // SIGKILL: the harshest fault, no cleanup possible.
            kill9(daemon_pid);
        });

        let (build_ok, elapsed) = run_wrapper_with_id(dir.path(), &socket, &fake, &consult_id);
        killer.join().unwrap();
        daemon.wait_after_kill();

        // INV-1: the build ALWAYS succeeds (fail-open).
        assert!(
            build_ok,
            "round {round}: build FAILED under fault (seed {SEED:#x}, kill_after={kill_after_us}us)"
        );
        // INV-2: never wedged past a generous multiple of the budget.
        assert!(
            elapsed < Duration::from_secs(2),
            "round {round}: wrapper wedged {elapsed:?} (seed {SEED:#x}, kill_after={kill_after_us}us)"
        );

        // INV-4: every receipt written so far is complete, correctly graded, and unique.
        let round_report = reconcile_receipt_stream(&attempted_ids, None, &state_dir);
        assert!(
            round_report.is_crash_clean(),
            "round {round}: INV-4 fault after SIGKILL (seed {SEED:#x}): {round_report:?}"
        );

        // SIGKILL leaves the socket file behind (no clean shutdown ran).
        // Remove it so each round starts cleanly.
        let _ = std::fs::remove_file(&socket);
    }

    // Crash reconciliation: report persisted receipts, SIGKILL-unresolved IDs,
    // and explicit stream faults separately.
    let final_report = reconcile_receipt_stream(&attempted_ids, None, &state_dir);
    let breaker = read_breaker_state(dir.path());
    final_report.log_summary("sigkill-seeded-chaos", breaker);
    assert!(
        final_report.is_crash_clean(),
        "crash reconciliation detected explicit stream faults (seed {SEED:#x}): {final_report:?}"
    );
    if !final_report.persisted_ids.is_empty() {
        let report_out = run_shadow_report(&state_dir);
        assert!(
            report_out.status.success(),
            "rabsd --shadow-report failed on crash stream: {}",
            String::from_utf8_lossy(&report_out.stderr)
        );
        let header: serde_json::Value = serde_json::from_str(
            String::from_utf8_lossy(&report_out.stdout)
                .lines()
                .next()
                .expect("shadow-report header"),
        )
        .expect("parse shadow-report header");
        assert_eq!(
            header["total_consults"].as_u64(),
            Some(final_report.persisted_ids.len() as u64)
        );
    }
}

#[test]
fn breaker_opens_under_sustained_death_and_recovers_on_live_daemon() {
    // INV-3: with no daemon, 3 consults open the breaker; then a live
    // daemon's first successful consult resets it (C-epic model, live).
    let dir = socket_test_dir();
    let fake = fake_rustc(dir.path());
    let socket = dir.path().join("rabsd.sock");
    let state_dir = dir.path().join("state");
    let mut attempted_ids = Vec::new();

    for i in 0..3 {
        let id = format!("breaker-dead-{i:02}");
        attempted_ids.push(id.clone());
        let (ok, _) = run_wrapper_with_id(dir.path(), &socket, &fake, &id);
        assert!(ok, "fail-open under dead daemon (seed {SEED:#x})");
    }
    let opened = read_breaker_state(dir.path()).expect("breaker state written");
    assert!(
        matches!(
            opened,
            rabs_protocol::wrapper_breaker::BreakerState::Open { .. }
        ),
        "breaker must open under sustained death (seed {SEED:#x}): {opened:?}"
    );

    // Bring a daemon up; consult until the breaker's cooldown lets a
    // probe through and it recovers.
    let mut daemon = spawn_daemon(dir.path());
    wait_for_ready(&socket, dir.path());
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut attempt = 0u32;
    let recovered = loop {
        let id = format!("breaker-recover-{attempt:03}");
        attempt += 1;
        attempted_ids.push(id.clone());
        let (ok, _) = run_wrapper_with_id(dir.path(), &socket, &fake, &id);
        assert!(ok, "fail-open during recovery (seed {SEED:#x})");
        let state = read_breaker_state(dir.path()).expect("breaker state during recovery");
        if matches!(
            state,
            rabs_protocol::wrapper_breaker::BreakerState::Closed { .. }
        ) {
            break true;
        }
        if Instant::now() > deadline {
            break false;
        }
        std::thread::sleep(Duration::from_millis(100));
    };

    let status = query_quiesced_shadow_status(&socket, dir.path());
    daemon.stop_gracefully();
    assert!(
        recovered,
        "breaker never recovered against a live daemon (seed {SEED:#x})"
    );
    assert_eq!(status.failed_receipts, 0);
    assert!(!status.accepted_ids_truncated);
    assert!(
        !status.accepted_ids.is_empty(),
        "recovery consult must cross the socket and be accepted by rabsd"
    );

    let report = reconcile_receipt_stream(&attempted_ids, Some(&status.accepted_ids), &state_dir);
    report.log_summary("breaker-death-and-recovery", read_breaker_state(dir.path()));
    assert!(
        report.is_strictly_reconciled_stable(),
        "recovery receipts must reconcile 1:1 with accepted consults: {report:?}"
    );
    let report_out = run_shadow_report(&state_dir);
    assert!(
        report_out.status.success(),
        "rabsd --shadow-report failed after recovery: {}",
        String::from_utf8_lossy(&report_out.stderr)
    );
}

#[test]
fn compressed_soak_no_receipt_gaps_or_build_failures() {
    // A COMPRESSED stand-in for the 24h / week-long production soak — this
    // fast test CANNOT clear the real wall-clock soak (tracked in bd-rb754).
    // Here we run 200 consults against a live daemon and enforce exact 1:1
    // identity reconciliation on the daemon-accepted population (INV-4) with
    // genuine nonzero coverage, while legitimately distinguishing any
    // pre-acceptance wrapper abandonment under CPU load.
    let dir = socket_test_dir();
    let fake = fake_rustc(dir.path());
    let socket = dir.path().join("rabsd.sock");
    let state_dir = dir.path().join("state");
    let mut daemon = spawn_daemon(dir.path());
    wait_for_ready(&socket, dir.path());

    let mut attempted_ids = Vec::with_capacity(200);
    for i in 0..200u32 {
        let consult_id = format!("soak-{i:03}");
        attempted_ids.push(consult_id.clone());
        let (ok, elapsed) = run_wrapper_with_id(dir.path(), &socket, &fake, &consult_id);
        assert!(ok, "soak build {i} failed (seed {SEED:#x})");
        assert!(
            elapsed < Duration::from_secs(2),
            "soak wrapper slow on build {i}: {elapsed:?}"
        );
    }

    let status = query_quiesced_shadow_status(&socket, dir.path());
    daemon.stop_gracefully();

    let breaker = read_breaker_state(dir.path());
    let report = reconcile_receipt_stream(&attempted_ids, Some(&status.accepted_ids), &state_dir);
    report.log_summary("compressed-soak-200", breaker);

    assert_eq!(
        status.failed_receipts,
        0,
        "daemon recorded failed shadow receipts (seed {SEED:#x})\ndaemon log:\n{}",
        daemon_log(dir.path())
    );
    assert!(
        !status.accepted_ids_truncated,
        "accepted_ids unexpectedly truncated during 200-consult soak"
    );
    assert_eq!(
        status.accepted_consults as usize,
        status.accepted_ids.len(),
        "accepted_consults counter must match retained accepted_ids"
    );
    assert_eq!(
        status.persisted_receipts, status.accepted_consults,
        "daemon-side persisted_receipts must equal accepted_consults"
    );
    assert!(
        !status.accepted_ids.is_empty(),
        "compressed soak requires genuine nonzero accepted coverage (0 receipts must fail!)\n\
         breaker: {breaker:?}\ndaemon log:\n{}",
        daemon_log(dir.path())
    );
    assert!(
        report.persisted_ids.len() <= attempted_ids.len(),
        "impossible receipt surplus: {} receipts for {} builds (seed {SEED:#x})",
        report.persisted_ids.len(),
        attempted_ids.len()
    );
    assert!(
        report.is_strictly_reconciled_stable(),
        "accepted consults must reconcile 1:1 with persisted receipts (seed {SEED:#x}): \
         {report:?}\nbreaker: {breaker:?}\ndaemon log:\n{}",
        daemon_log(dir.path())
    );

    let shadow_out = run_shadow_report(&state_dir);
    assert!(
        shadow_out.status.success(),
        "rabsd --shadow-report failed on clean soak stream: {}",
        String::from_utf8_lossy(&shadow_out.stderr)
    );
    let report_header: serde_json::Value = serde_json::from_str(
        String::from_utf8_lossy(&shadow_out.stdout)
            .lines()
            .next()
            .expect("shadow-report header line"),
    )
    .expect("parse shadow-report header JSON");
    assert_eq!(
        report_header["total_consults"].as_u64(),
        Some(status.accepted_consults)
    );
    assert_eq!(report_header["grade"].as_str(), Some("shadow-upper-bound"));
    let _ = std::io::stdout().flush();
}

#[test]
fn shadow_consult_reconciliation_enforces_all_fault_controls() {
    // 1. drop-before-accept: socket accepts and closes before daemon acceptance.
    {
        let dir = socket_test_dir();
        let fake = fake_rustc(dir.path());
        let proxy_sock = dir.path().join("drop.sock");
        let _proxy = UdsFaultProxy::start(proxy_sock.clone(), |_| ProxyAction::DropImmediately);
        let attempted = vec!["drop-pre-00".to_owned(), "drop-pre-01".to_owned()];
        for id in &attempted {
            let (ok, elapsed) = run_wrapper_with_id(dir.path(), &proxy_sock, &fake, id);
            assert!(ok, "drop-before-accept must preserve fail-open compilation");
            assert!(elapsed < Duration::from_secs(2));
        }
        let accepted: Vec<String> = Vec::new();
        let report =
            reconcile_receipt_stream(&attempted, Some(&accepted), &dir.path().join("state"));
        let breaker = read_breaker_state(dir.path());
        report.log_summary("control:drop-before-accept", breaker);
        assert_eq!(report.abandoned_before_accept_ids, attempted);
        assert!(report.persisted_ids.is_empty());
        assert!(report.missing_after_accept_ids.is_empty());
        assert!(
            !report.is_strictly_reconciled_stable(),
            "zero accepted consults must never satisfy stable soak gate"
        );
        assert!(matches!(
            breaker,
            Some(rabs_protocol::wrapper_breaker::BreakerState::Closed {
                consecutive_failures: 2
            })
        ));
    }

    // 2. loaded-legitimate-abandonment: proxy stalls 3 non-consecutive consults past
    //    the wrapper's 50ms budget while forwarding the remaining 9 to real rabsd.
    //    All 12 builds succeed fail-open, breaker stays Closed, abandoned == 3,
    //    and daemon-accepted 9 reconcile 1:1 with persisted receipts.
    {
        let dir = socket_test_dir();
        let fake = fake_rustc(dir.path());
        let real_sock = dir.path().join("real.sock");
        let proxy_sock = dir.path().join("proxy.sock");
        let state_dir = dir.path().join("state");
        let mut daemon = spawn_daemon_at(dir.path(), &real_sock);
        wait_for_ready(&real_sock, dir.path());

        let proxy_target = real_sock.clone();
        let proxy = UdsFaultProxy::start(proxy_sock.clone(), move |idx| {
            if matches!(idx, 0 | 3 | 6) {
                ProxyAction::StallPastBudget
            } else {
                ProxyAction::ForwardTo(proxy_target.clone())
            }
        });

        let attempted: Vec<String> = (0..12).map(|i| format!("load-{i:02}")).collect();
        for id in &attempted {
            let (ok, elapsed) = run_wrapper_with_id(dir.path(), &proxy_sock, &fake, id);
            assert!(
                ok,
                "loaded legitimate abandonment must preserve fail-open compilation for {id}"
            );
            assert!(
                elapsed < Duration::from_secs(2),
                "wrapper wedged under loaded stall on {id}: {elapsed:?}"
            );
        }
        drop(proxy);

        let status = query_quiesced_shadow_status(&real_sock, dir.path());
        daemon.stop_gracefully();

        let breaker = read_breaker_state(dir.path());
        let report = reconcile_receipt_stream(&attempted, Some(&status.accepted_ids), &state_dir);
        report.log_summary("control:loaded-legitimate-abandonment", breaker);
        assert_eq!(status.failed_receipts, 0);
        assert!(
            matches!(
                breaker,
                Some(rabs_protocol::wrapper_breaker::BreakerState::Closed { .. })
            ),
            "non-consecutive stalls must keep breaker Closed: {breaker:?}"
        );
        for stalled in ["load-00", "load-03", "load-06"] {
            assert!(
                report
                    .abandoned_before_accept_ids
                    .iter()
                    .any(|id| id == stalled),
                "injected pre-acceptance stall {stalled} must appear in abandoned_before_accept_ids: {:?}",
                report.abandoned_before_accept_ids
            );
            assert!(
                !status.accepted_ids.iter().any(|id| id == stalled),
                "stalled consult {stalled} must never appear in daemon accepted_ids"
            );
        }
        assert!(
            status.accepted_ids.len() >= 6,
            "forwarded consults must cross the live proxy to rabsd (got {}/9 accepted): {:?}",
            status.accepted_ids.len(),
            status.accepted_ids
        );
        assert!(
            report.is_strictly_reconciled_stable(),
            "loaded legitimate abandonment must reconcile every accepted consult 1:1: {report:?}"
        );
        let shadow_out = run_shadow_report(&state_dir);
        assert!(
            shadow_out.status.success(),
            "rabsd --shadow-report failed on loaded-abandonment stream: {}",
            String::from_utf8_lossy(&shadow_out.stderr)
        );
        let header: serde_json::Value = serde_json::from_str(
            String::from_utf8_lossy(&shadow_out.stdout)
                .lines()
                .next()
                .expect("shadow-report header"),
        )
        .expect("parse shadow-report header");
        assert_eq!(
            header["total_consults"].as_u64(),
            Some(status.accepted_ids.len() as u64)
        );
    }

    // 3..13. Generate a clean real wrapper + real rabsd stream (4 consults), then
    //        exercise EVERY receipt-stream control against real `rabsd --shadow-report`
    //        and identity reconciliation:
    //        reordered, drop-after-accept, missing, empty, duplicate, malformed,
    //        torn, wrong-grade, surplus, unreadable.
    let dir = socket_test_dir();
    let fake = fake_rustc(dir.path());
    let socket = dir.path().join("rabsd.sock");
    let state_dir = dir.path().join("state");
    let mut daemon = spawn_daemon_at(dir.path(), &socket);
    wait_for_ready(&socket, dir.path());

    let mut attempted: Vec<String> = Vec::new();
    let mut status;
    let mut seq = 0u32;
    let mut accepted_so_far = 0usize;
    loop {
        let needed = 4usize.saturating_sub(accepted_so_far).max(1);
        for _ in 0..needed {
            let id = format!("ctrl-{seq:02}");
            seq += 1;
            let (ok, _) = run_wrapper_with_id(dir.path(), &socket, &fake, &id);
            assert!(ok, "baseline control build failed for {id}");
            attempted.push(id);
        }
        status = query_quiesced_shadow_status(&socket, dir.path());
        accepted_so_far = status.accepted_ids.len();
        if accepted_so_far >= 4 {
            break;
        }
        assert!(
            seq < 20,
            "could not collect 4 accepted baseline control consults under load (got {}): {:?}\n\
             daemon log:\n{}",
            status.accepted_ids.len(),
            status.accepted_ids,
            daemon_log(dir.path())
        );
    }
    daemon.stop_gracefully();

    let breaker = read_breaker_state(dir.path());
    let expected_count = status.accepted_ids.len();
    assert!(expected_count >= 4);
    let drop_target = status.accepted_ids[2].clone();
    let dup_target = status.accepted_ids[0].clone();
    let receipts_path = state_dir.join("shadow-receipts.ndjson");
    let baseline_text = std::fs::read_to_string(&receipts_path).expect("baseline receipts written");
    let baseline_lines: Vec<String> = baseline_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_owned)
        .collect();
    assert_eq!(baseline_lines.len(), expected_count);

    // Control: reordered valid stream -> MUST PASS both reconciliation and --shadow-report!
    {
        let mut reversed = baseline_lines.clone();
        reversed.reverse();
        std::fs::write(&receipts_path, format!("{}\n", reversed.join("\n"))).unwrap();
        let report = reconcile_receipt_stream(&attempted, Some(&status.accepted_ids), &state_dir);
        report.log_summary("control:reordered", breaker);
        assert!(
            report.is_strictly_reconciled_stable(),
            "reordered valid receipts must still reconcile 1:1: {report:?}"
        );
        let out = run_shadow_report(&state_dir);
        assert!(
            out.status.success(),
            "rabsd --shadow-report must pass on reordered receipts: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let header: serde_json::Value = serde_json::from_str(
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .expect("header"),
        )
        .unwrap();
        assert_eq!(
            header["total_consults"].as_u64(),
            Some(expected_count as u64)
        );
    }

    // Control: drop-after-accept (remove drop_target) -> reconciliation MUST FAIL naming it!
    {
        let target_needle = format!("\"{drop_target}\"");
        let dropped: Vec<String> = baseline_lines
            .iter()
            .filter(|line| !line.contains(&target_needle))
            .cloned()
            .collect();
        assert_eq!(dropped.len(), expected_count - 1);
        std::fs::write(&receipts_path, format!("{}\n", dropped.join("\n"))).unwrap();
        let report = reconcile_receipt_stream(&attempted, Some(&status.accepted_ids), &state_dir);
        report.log_summary("control:drop-after-accept", breaker);
        assert!(!report.is_strictly_reconciled_stable());
        assert_eq!(report.missing_after_accept_ids, vec![drop_target.clone()]);
    }

    // Control: missing receipts file (while shadow-index.ndjson exists) -> BOTH MUST FAIL!
    {
        std::fs::remove_file(&receipts_path).unwrap();
        let report = reconcile_receipt_stream(&attempted, Some(&status.accepted_ids), &state_dir);
        report.log_summary("control:missing", breaker);
        assert!(report.file_missing);
        assert!(!report.is_strictly_reconciled_stable());
        assert_eq!(report.missing_after_accept_ids, status.accepted_ids);
        let out = run_shadow_report(&state_dir);
        assert!(
            !out.status.success(),
            "rabsd --shadow-report must fail nonzero when receipts file is missing despite shadow-index"
        );
    }

    // Control: empty existing file -> BOTH MUST FAIL!
    {
        std::fs::write(&receipts_path, "").unwrap();
        let report = reconcile_receipt_stream(&attempted, Some(&status.accepted_ids), &state_dir);
        report.log_summary("control:empty", breaker);
        assert!(report.empty_file);
        assert!(!report.is_strictly_reconciled_stable());
        assert_eq!(report.missing_after_accept_ids, status.accepted_ids);
        let out = run_shadow_report(&state_dir);
        assert!(
            !out.status.success(),
            "rabsd --shadow-report must fail nonzero on empty existing receipts file"
        );
    }

    // Control: duplicate receipt -> BOTH MUST FAIL naming dup_target!
    {
        std::fs::write(
            &receipts_path,
            format!("{baseline_text}{}\n", baseline_lines[0]),
        )
        .unwrap();
        let report = reconcile_receipt_stream(&attempted, Some(&status.accepted_ids), &state_dir);
        report.log_summary("control:duplicate", breaker);
        assert!(!report.is_strictly_reconciled_stable());
        assert_eq!(report.duplicate_ids, vec![dup_target.clone()]);
        let out = run_shadow_report(&state_dir);
        assert!(
            !out.status.success(),
            "rabsd --shadow-report must fail nonzero on duplicate receipt"
        );
    }

    // Control: malformed (garbage + non-object JSON) -> BOTH MUST FAIL!
    {
        std::fs::write(
            &receipts_path,
            format!("{baseline_text}not-valid-json{{{{\n42\n"),
        )
        .unwrap();
        let report = reconcile_receipt_stream(&attempted, Some(&status.accepted_ids), &state_dir);
        report.log_summary("control:malformed", breaker);
        assert!(!report.is_strictly_reconciled_stable());
        assert_eq!(
            report.malformed_lines,
            vec![expected_count + 1, expected_count + 2]
        );
        let out = run_shadow_report(&state_dir);
        assert!(
            !out.status.success(),
            "rabsd --shadow-report must fail nonzero on malformed rows"
        );
    }

    // Control: torn receipt line (truncated JSON without closing brace/newline) -> BOTH MUST FAIL!
    {
        std::fs::write(
            &receipts_path,
            format!(
                "{baseline_text}{{\"v\":1,\"kind\":\"shadow-receipt\",\"consult_id\":\"ctrl-torn\""
            ),
        )
        .unwrap();
        let report = reconcile_receipt_stream(&attempted, Some(&status.accepted_ids), &state_dir);
        report.log_summary("control:torn", breaker);
        assert!(!report.is_strictly_reconciled_stable());
        assert_eq!(report.malformed_lines, vec![expected_count + 1]);
        let out = run_shadow_report(&state_dir);
        assert!(
            !out.status.success(),
            "rabsd --shadow-report must fail nonzero on torn receipt line"
        );
    }

    // Control: wrong-grade receipt -> BOTH MUST FAIL!
    {
        std::fs::write(
            &receipts_path,
            baseline_text.replace("shadow-upper-bound", "forged-grade"),
        )
        .unwrap();
        let report = reconcile_receipt_stream(&attempted, Some(&status.accepted_ids), &state_dir);
        report.log_summary("control:wrong-grade", breaker);
        assert!(!report.is_strictly_reconciled_stable());
        assert_eq!(
            report.wrong_grade_lines,
            (1..=expected_count).collect::<Vec<_>>()
        );
        let out = run_shadow_report(&state_dir);
        assert!(
            !out.status.success(),
            "rabsd --shadow-report must fail nonzero on wrong-grade receipts"
        );
    }

    // Control: surplus receipt (unaccepted phantom ID) -> reconciliation MUST FAIL!
    {
        let dup_needle = format!("\"{dup_target}\"");
        let phantom = baseline_lines[0].replace(&dup_needle, "\"ctrl-phantom\"");
        std::fs::write(&receipts_path, format!("{baseline_text}{phantom}\n")).unwrap();
        let report = reconcile_receipt_stream(&attempted, Some(&status.accepted_ids), &state_dir);
        report.log_summary("control:surplus", breaker);
        assert!(!report.is_strictly_reconciled_stable());
        assert_eq!(report.unexpected_persisted_ids, vec!["ctrl-phantom"]);
    }

    // Control: unreadable receipts path (directory at path fails identically on root and non-root) -> BOTH MUST FAIL!
    {
        std::fs::remove_file(&receipts_path).unwrap();
        std::fs::create_dir(&receipts_path).unwrap();
        let report = reconcile_receipt_stream(&attempted, Some(&status.accepted_ids), &state_dir);
        report.log_summary("control:unreadable", breaker);
        assert!(report.read_error.is_some());
        assert!(!report.is_strictly_reconciled_stable());
        let out = run_shadow_report(&state_dir);
        assert!(
            !out.status.success(),
            "rabsd --shadow-report must fail nonzero on unreadable receipt stream"
        );
    }
}

/// SIGKILL a pid without a libc dependency (this crate forbids unsafe,
/// so shell out to `kill -9` — the fault we want is the process dying,
/// not how we deliver it).
fn kill9(pid: u32) {
    let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
}
