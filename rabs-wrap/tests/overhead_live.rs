//! S2's re-scoped C010 gate: the REAL `rabs-wrap` binary consulting a
//! LIVE rabsd, measured end-to-end (process spawn + breaker read + UDS
//! connect + hello + consult + state write + exec), p95 < 10ms.
//! Enforcing under the release profile (the shipped artifact); loudly
//! measurement-only in debug — same calibration as the original C010.
#![cfg(unix)]

use rabs_protocol::release_authorization::default_build_identity;
use rabs_protocol::test_log::{CausalAttribution, TeeWriter, TestLogger, TestOutcome};
use std::collections::BTreeSet;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn open_t053_sink(file_stem: &str) -> Box<dyn Write> {
    if let Ok(dir) = std::env::var("RABS_TEST_LOG_DIR")
        && !dir.trim().is_empty()
        && std::fs::create_dir_all(&dir).is_ok()
    {
        let path = std::path::Path::new(&dir).join(format!("{file_stem}.jsonl"));
        if let Ok(file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            return Box::new(TeeWriter::new(std::io::stderr(), file));
        }
    }
    Box::new(std::io::stderr())
}

const SLO_MS: f64 = 10.0;

#[path = "support/rabsd.rs"]
mod daemon_binary;

/// Use a prepared binary pair, or a profile-matched Cargo artifact.
fn rabsd_bin() -> std::path::PathBuf {
    daemon_binary::binary(env!("CARGO_BIN_EXE_rabs-wrap"))
}

struct DaemonGuard(Option<Child>);

impl DaemonGuard {
    fn stop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = Command::new("kill")
                .args(["-TERM", &child.id().to_string()])
                .status();
            let _ = child.wait();
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

#[test]
fn wrapper_end_to_end_p95_under_10ms_against_live_daemon() {
    let build_id = std::env::var("RABS_TEST_BUILD_IDENTITY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(default_build_identity);
    let mut logger = TestLogger::start_with_build(
        open_t053_sink("perf-wrapper-overhead-live"),
        "perf/wrapper",
        "rabs_wrap_end_to_end",
        "perf-wrapper-rabs_wrap_end_to_end-0",
        Some(build_id),
        None,
        CausalAttribution {
            region: Some("edge".into()),
            ..Default::default()
        },
    )
    .expect("start T053 logger");

    let dir = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.path().join("rabsd.sock");
    let marker = dir.path().join("rabsd.boot");
    let state_dir = dir.path().join("state");
    let daemon_err = dir.path().join("daemon.err");
    let mut daemon = DaemonGuard(Some(
        Command::new(rabsd_bin())
            .env("RABS_SOCKET_PATH", &socket)
            .env("RABS_BOOT_MARKER", &marker)
            .env("RABS_STATE_DIR", &state_dir)
            .env("RABS_CONFIG", "/nonexistent-rabs-config")
            .stdout(Stdio::null())
            .stderr(Stdio::from(
                std::fs::File::options()
                    .create(true)
                    .append(true)
                    .open(&daemon_err)
                    .expect("open daemon.err"),
            ))
            .spawn()
            .expect("spawn rabsd"),
    ));
    let deadline = Instant::now() + Duration::from_secs(20);
    while !socket.exists()
        || !Command::new(rabsd_bin())
            .arg("--coord-status")
            .env("RABS_SOCKET_PATH", &socket)
            .env("RABS_CONFIG", "/nonexistent-rabs-config")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    {
        assert!(
            Instant::now() < deadline,
            "daemon never became ready\ndaemon log:\n{}",
            std::fs::read_to_string(&daemon_err).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    let fake = dir.path().join("fake-rustc");
    std::fs::write(&fake, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let breaker = dir.path().join("breaker");

    let query_quiesced_shadow_status = || -> serde_json::Value {
        let wait_deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let out = Command::new(rabsd_bin())
                .arg("--coord-status")
                .env("RABS_SOCKET_PATH", &socket)
                .env("RABS_CONFIG", "/nonexistent-rabs-config")
                .output()
                .expect("query rabsd --coord-status");
            assert!(
                out.status.success(),
                "coord-status failed: {}\ndaemon log:\n{}",
                String::from_utf8_lossy(&out.stderr),
                std::fs::read_to_string(&daemon_err).unwrap_or_default()
            );
            let status: serde_json::Value =
                serde_json::from_slice(&out.stdout).expect("parse coord-status JSON");
            let shadow = status["shadow"].clone();
            let in_flight = shadow["in_flight_consults"].as_u64().unwrap_or(0);
            let sessions = shadow["active_sessions"].as_u64().unwrap_or(1);
            if in_flight == 0 && sessions <= 1 {
                return shadow;
            }
            assert!(
                Instant::now() < wait_deadline,
                "shadow plane never quiesced: {shadow}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    };

    // Warm-up (fs caches, first-connect costs), then measure.
    for i in 0..5 {
        let status = Command::new(env!("CARGO_BIN_EXE_rabs-wrap"))
            .arg(&fake)
            .args(["--crate-name", "fx"])
            .env("RABS_BREAKER_FILE", &breaker)
            .env("RABS_SOCKET_PATH", &socket)
            .env("RABS_CONSULT_ID", format!("warmup-{i:02}"))
            .status()
            .expect("warmup wrapper run");
        assert!(status.success());
    }
    let before_shadow = query_quiesced_shadow_status();
    let accepted_before = before_shadow["accepted_consults"]
        .as_u64()
        .expect("shadow.accepted_consults before measurement");

    let measured_runs = 60usize;
    let measured_ids: Vec<String> = (0..measured_runs)
        .map(|i| format!("overhead-{i:03}"))
        .collect();
    let mut samples: Vec<u128> = measured_ids
        .iter()
        .map(|consult_id| {
            let start = Instant::now();
            let status = Command::new(env!("CARGO_BIN_EXE_rabs-wrap"))
                .arg(&fake)
                .args(["--crate-name", "fx"])
                .env("RABS_BREAKER_FILE", &breaker)
                .env("RABS_SOCKET_PATH", &socket)
                .env("RABS_CONSULT_ID", consult_id)
                .status()
                .expect("wrapper run");
            assert!(status.success());
            start.elapsed().as_micros()
        })
        .collect();
    samples.sort_unstable();
    let p95_us = samples[(samples.len() * 95) / 100];
    let p95_ms = p95_us as f64 / 1_000.0;

    let after_shadow = query_quiesced_shadow_status();
    let accepted_after = after_shadow["accepted_consults"]
        .as_u64()
        .expect("shadow.accepted_consults after measurement");
    let failed_receipts = after_shadow["failed_receipts"]
        .as_u64()
        .expect("shadow.failed_receipts after measurement");
    let accepted_ids_truncated = after_shadow["accepted_ids_truncated"]
        .as_bool()
        .expect("shadow.accepted_ids_truncated after measurement");
    let live_consults = accepted_after.saturating_sub(accepted_before);
    let accepted_measured_ids: BTreeSet<String> = after_shadow["accepted_ids"]
        .as_array()
        .expect("shadow.accepted_ids array")
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .filter(|id| id.starts_with("overhead-"))
        .collect();

    daemon.stop();

    // Confirm measured consultations genuinely crossed the Unix socket so a fast
    // local fallback (or open breaker) can never masquerade as a live sample.
    // Note: rabs-wrap skips writing the breaker file when every consult succeeds
    // on a fresh state, so `NotFound` represents `BreakerState::fresh()`.
    let breaker_state = match std::fs::read(&breaker) {
        Ok(bytes) => rabs_protocol::wrapper_breaker::decode_state(&bytes)
            .expect("breaker file must decode cleanly when present"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            rabs_protocol::wrapper_breaker::BreakerState::fresh()
        }
        Err(error) => panic!("read breaker file: {error}"),
    };
    assert!(
        matches!(
            breaker_state,
            rabs_protocol::wrapper_breaker::BreakerState::Closed { .. }
        ),
        "breaker must remain Closed during live overhead measurement: {breaker_state:?}"
    );
    assert_eq!(failed_receipts, 0, "daemon reported failed shadow receipts");
    assert!(
        !accepted_ids_truncated,
        "accepted_ids unexpectedly truncated during 65-run overhead test"
    );
    let min_live_consults = ((measured_runs * 95) / 100) as u64;
    assert!(
        live_consults >= min_live_consults
            && accepted_measured_ids.len() as u64 >= min_live_consults,
        "measured consultations did not cross the socket (possible local fallback): \
         live_consults={live_consults}/{measured_runs}, accepted_ids={}, breaker={breaker_state:?}\n\
         daemon log:\n{}",
        accepted_measured_ids.len(),
        std::fs::read_to_string(&daemon_err).unwrap_or_default()
    );
    let receipts_text = std::fs::read_to_string(state_dir.join("shadow-receipts.ndjson"))
        .expect("shadow receipts persisted for live overhead measurement");
    let mut all_persisted_ids = BTreeSet::new();
    let mut persisted_measured_ids = BTreeSet::new();
    for (idx, line) in receipts_text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let value: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("malformed receipt at line {}: {e}", idx + 1));
        assert_eq!(value["kind"], "shadow-receipt");
        assert_eq!(value["grade"], "shadow-upper-bound");
        let id = value["consult_id"]
            .as_str()
            .expect("receipt consult_id")
            .to_owned();
        assert!(
            all_persisted_ids.insert(id.clone()),
            "duplicate persisted receipt id {id} at line {}",
            idx + 1
        );
        if id.starts_with("overhead-") {
            persisted_measured_ids.insert(id);
        }
    }
    assert_eq!(
        persisted_measured_ids, accepted_measured_ids,
        "every daemon-accepted overhead consultation must have an exact persisted receipt"
    );

    let report_out = Command::new(rabsd_bin())
        .arg("--shadow-report")
        .env("RABS_STATE_DIR", &state_dir)
        .env("RABS_CONFIG", "/nonexistent-rabs-config")
        .output()
        .expect("run rabsd --shadow-report");
    assert!(
        report_out.status.success(),
        "rabsd --shadow-report failed: {}",
        String::from_utf8_lossy(&report_out.stderr)
    );
    let report_header: serde_json::Value = serde_json::from_str(
        String::from_utf8_lossy(&report_out.stdout)
            .lines()
            .next()
            .expect("shadow-report header line"),
    )
    .expect("parse shadow-report header JSON");
    assert_eq!(
        report_header["total_consults"].as_u64(),
        Some(all_persisted_ids.len() as u64)
    );

    let enforcing = !cfg!(debug_assertions);
    let profile = if enforcing { "release" } else { "debug" };
    let gate = if enforcing {
        "enforcing"
    } else {
        "measurement-only"
    };
    let p95_us_str = p95_us.to_string();
    let slo_ms_str = format!("{SLO_MS}");
    let measured_runs_str = measured_runs.to_string();
    let live_consults_str = live_consults.to_string();
    let persisted_receipts_str = persisted_measured_ids.len().to_string();

    // Emit T053 measurement + terminal verdict strictly AFTER the timed loop so
    // logging I/O introduces zero perturbation into the 60-sample latency budget.
    logger
        .step(
            "measured",
            &[
                ("p95_us", &p95_us_str),
                ("SLO_ms", &slo_ms_str),
                ("measured_runs", &measured_runs_str),
                ("live_consults", &live_consults_str),
                ("persisted_receipts", &persisted_receipts_str),
                ("profile", profile),
                ("gate", gate),
            ],
        )
        .expect("emit T053 measured step");
    let evidence = format!(
        "p95_us={p95_us} SLO_ms={SLO_MS} measured_runs={measured_runs} \
         live_consults={live_consults} persisted_receipts={} profile={profile} gate={gate}",
        persisted_measured_ids.len()
    );
    let within_slo = !enforcing || p95_ms < SLO_MS;
    let outcome = if within_slo {
        TestOutcome::Pass {
            evidence: evidence.clone(),
        }
    } else {
        TestOutcome::Fail {
            evidence: format!("wrapper end-to-end SLO violated: {evidence}"),
        }
    };
    logger.finish(&outcome).expect("emit T053 finish record");
    assert!(within_slo, "wrapper end-to-end SLO violated: {evidence}");
}
