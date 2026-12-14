//! Live end-to-end integration tests for `rch doctor --fleet` (bead R009).
//!
//! Spins up a real private fleet of concurrent TCP and Unix-socket peer
//! responders exercising the compiled `rch` binary end-to-end:
//! - genuine N/N-1 pair (compatible, zero findings),
//! - older-than-N-1 stale peer,
//! - unsupported protocol peer (version handshake refusal),
//! - schema fingerprint drift peer,
//! - legacy peer without compatibility telemetry (Unsupported — never guessed),
//! - missing peer binary/socket,
//! - unresponsive hung worker (bounded deadline timeout -> Unreachable),
//! - plain + JSON outputs, explicit remediation, partial failure (exit 1),
//!   incompatibility (exit 2), healthy fleet (exit 0),
//! - zero service mutations and independent per-peer recovery,
//! - existing `rch rabs doctor` stale-pin command kept completely intact.
#![cfg(unix)]

use rabs_protocol::compat_doctor::CURRENT_WRAPPER_CONTRACT;
use rabs_protocol::schema_registry::registry_fingerprint;
use serde_json::{Value, json};
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[derive(Clone)]
enum MockPeerBehavior {
    CompatInfo {
        transport: (u32, u32),
        application: (u32, u32),
        schema_fingerprint: u64,
        wrapper_contract: u32,
        build_identity: String,
    },
    RefuseVersion {
        coordinator_range: String,
        peer_range: String,
    },
    LegacyNoCompat,
    HangForever,
}

struct PeerServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    mutations: Arc<AtomicUsize>,
    handle: Option<JoinHandle<()>>,
}

impl PeerServer {
    fn start(behavior: MockPeerBehavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral tcp peer");
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let mutations = Arc::new(AtomicUsize::new(0));
        let mutations_bg = Arc::clone(&mutations);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let b = behavior.clone();
                        let s = Arc::clone(&stop_bg);
                        let m = Arc::clone(&mutations_bg);
                        thread::spawn(move || handle_tcp_peer(stream, b, s, m));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            mutations,
            handle: Some(handle),
        }
    }

    fn mutations_observed(&self) -> usize {
        self.mutations.load(Ordering::Relaxed)
    }
}

impl Drop for PeerServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_tcp_peer(
    stream: std::net::TcpStream,
    behavior: MockPeerBehavior,
    stop: Arc<AtomicBool>,
    mutations: Arc<AtomicUsize>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    match behavior {
        MockPeerBehavior::HangForever => {
            // Accept connection and never reply until server shuts down.
            while !stop.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(20));
            }
        }
        MockPeerBehavior::RefuseVersion {
            coordinator_range,
            peer_range,
        } => {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) > 0 {
                let refusal = json!({
                    "kind": "refusal",
                    "reason": "version",
                    "detail": format!("coordinator speaks {coordinator_range}, node speaks {peer_range}"),
                });
                let _ = writeln!(writer, "{refusal}");
                let _ = writer.flush();
            }
        }
        MockPeerBehavior::LegacyNoCompat => {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            let _ = writeln!(
                writer,
                "{{\"kind\":\"hello-ok\",\"transport\":1,\"application\":1}}"
            );
            let _ = writer.flush();
            line.clear();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            if !line.contains("\"compat-info\"") {
                mutations.fetch_add(1, Ordering::Relaxed);
            }
            let _ = writeln!(
                writer,
                "{{\"kind\":\"refusal\",\"reason\":\"unknown-frame\",\"detail\":\"legacy daemon does not implement compat-info\"}}"
            );
            let _ = writer.flush();
        }
        MockPeerBehavior::CompatInfo {
            transport,
            application,
            schema_fingerprint,
            wrapper_contract,
            build_identity,
        } => {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            let _ = writeln!(
                writer,
                "{{\"kind\":\"hello-ok\",\"transport\":{},\"application\":{}}}",
                transport.1, application.1
            );
            let _ = writer.flush();
            line.clear();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            if !line.contains("\"compat-info\"") {
                mutations.fetch_add(1, Ordering::Relaxed);
            }
            let reply = json!({
                "kind": "compat-info",
                "v": 1,
                "tool": "rabs-wkr",
                "version": "2.1.43",
                "build_identity": build_identity,
                "transport": { "minimum_compatible": transport.0, "current": transport.1 },
                "application": { "minimum_compatible": application.0, "current": application.1 },
                "schema_fingerprint": schema_fingerprint,
                "wrapper_contract": wrapper_contract,
            });
            let _ = writeln!(writer, "{reply}");
            let _ = writer.flush();
        }
    }
}

struct UnixCoordServer {
    stop: Arc<AtomicBool>,
    mutations: Arc<AtomicUsize>,
    handle: Option<JoinHandle<()>>,
}

impl UnixCoordServer {
    fn start(sock: &Path, transport: (u32, u32), application: (u32, u32), schema_fp: u64) -> Self {
        let listener = UnixListener::bind(sock).expect("bind unix coord socket");
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let mutations = Arc::new(AtomicUsize::new(0));
        let mutations_bg = Arc::clone(&mutations);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let m = Arc::clone(&mutations_bg);
                        thread::spawn(move || {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let mut reader = BufReader::new(stream.try_clone().unwrap());
                            let mut writer = stream;
                            let mut line = String::new();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                return;
                            }
                            let _ = writeln!(
                                writer,
                                "{{\"kind\":\"hello-ok\",\"transport\":{},\"application\":{}}}",
                                transport.1, application.1
                            );
                            let _ = writer.flush();
                            line.clear();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                return;
                            }
                            if !line.contains("\"compat-info\"") {
                                m.fetch_add(1, Ordering::Relaxed);
                            }
                            let reply = json!({
                                "kind": "compat-info",
                                "v": 1,
                                "tool": "rabsd",
                                "version": "2.1.43",
                                "build_identity": "rabs-2.1.43-coord",
                                "transport": { "minimum_compatible": transport.0, "current": transport.1 },
                                "application": { "minimum_compatible": application.0, "current": application.1 },
                                "schema_fingerprint": schema_fp,
                                "wrapper_contract": CURRENT_WRAPPER_CONTRACT,
                            });
                            let _ = writeln!(writer, "{reply}");
                            let _ = writer.flush();
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            stop,
            mutations,
            handle: Some(handle),
        }
    }

    fn mutations_observed(&self) -> usize {
        self.mutations.load(Ordering::Relaxed)
    }
}

impl Drop for UnixCoordServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn run_rch_fleet_doctor(manifest: &Path, json_mode: bool, timeout_ms: u64) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rch"));
    cmd.args([
        "doctor",
        "--fleet",
        "--fleet-manifest",
        manifest.to_str().unwrap(),
        "--fleet-timeout-ms",
        &timeout_ms.to_string(),
    ]);
    if json_mode {
        cmd.arg("--json");
    }
    cmd.output().expect("execute rch doctor --fleet")
}

fn peer_status<'a>(doc: &'a Value, name: &str) -> &'a str {
    doc["data"]["peers"]
        .as_array()
        .expect("peers array")
        .iter()
        .find(|p| p["name"] == name)
        .and_then(|p| p["status"].as_str())
        .unwrap_or_else(|| panic!("peer '{name}' missing from report: {doc}"))
}

#[test]
fn private_fleet_compatibility_doctor_covers_all_faults_outputs_exits_and_independent_recovery() {
    let tmp = tempfile::tempdir_in("/tmp").expect("create /tmp tempdir");
    let coord_sock = tmp.path().join("coord.sock");
    let schema_fp = registry_fingerprint();

    // Coordinator speaks transport 1..=2, application 3..=5 (so v4 is genuine N-1, v3 is stale!).
    let coord = UnixCoordServer::start(&coord_sock, (1, 2), (3, 5), schema_fp);

    // 1. Genuine N/N-1 worker (application 3..=4 against coordinator 3..=5).
    let worker_n_minus_1 = PeerServer::start(MockPeerBehavior::CompatInfo {
        transport: (1, 2),
        application: (3, 4),
        schema_fingerprint: schema_fp,
        wrapper_contract: CURRENT_WRAPPER_CONTRACT,
        build_identity: "rabs-2.1.42-n-minus-1".to_owned(),
    });
    // 2. Older-than-N-1 stale worker (application 2..=3: negotiates, violates N/N-1 policy).
    let worker_stale = PeerServer::start(MockPeerBehavior::CompatInfo {
        transport: (1, 2),
        application: (2, 3),
        schema_fingerprint: schema_fp,
        wrapper_contract: CURRENT_WRAPPER_CONTRACT,
        build_identity: "rabs-2.1.40-stale".to_owned(),
    });
    // 3. Unsupported protocol worker (refuses handshake with version mismatch).
    let worker_unsupported_proto = PeerServer::start(MockPeerBehavior::RefuseVersion {
        coordinator_range: "1..=2".to_owned(),
        peer_range: "99..=99".to_owned(),
    });
    // 4. Schema-drift worker (matching versions, different schema fingerprint).
    let worker_schema_drift = PeerServer::start(MockPeerBehavior::CompatInfo {
        transport: (1, 2),
        application: (3, 5),
        schema_fingerprint: schema_fp ^ 0xDEAD_BEEF,
        wrapper_contract: CURRENT_WRAPPER_CONTRACT,
        build_identity: "rabs-2.1.43-drift".to_owned(),
    });
    // 5. Legacy peer lacking compat-info telemetry (must classify Unsupported, NEVER guessed).
    let worker_legacy = PeerServer::start(MockPeerBehavior::LegacyNoCompat);
    // 6. Unresponsive worker (accepts TCP connection and never replies).
    let worker_hung = PeerServer::start(MockPeerBehavior::HangForever);

    let missing_bin = tmp.path().join("does-not-exist-rabs-wkr");
    let manifest_path = tmp.path().join("fleet-stage1.json");
    std::fs::write(
        &manifest_path,
        json!({
            "coordinator": {
                "name": "private-coord",
                "role": "coordinator",
                "unix_socket": coord_sock,
                "probe_hello": {
                    "transport_min": 1, "transport_current": 2,
                    "application_min": 3, "application_current": 5
                }
            },
            "peers": [
                { "name": "worker-n-minus-1", "role": "worker", "tcp_addr": worker_n_minus_1.addr.to_string() },
                { "name": "worker-stale", "role": "worker", "tcp_addr": worker_stale.addr.to_string() },
                { "name": "worker-proto-skew", "role": "worker", "tcp_addr": worker_unsupported_proto.addr.to_string() },
                { "name": "worker-schema-drift", "role": "worker", "tcp_addr": worker_schema_drift.addr.to_string() },
                { "name": "worker-legacy", "role": "worker", "tcp_addr": worker_legacy.addr.to_string() },
                { "name": "worker-missing", "role": "worker", "binary_path": missing_bin },
                { "name": "worker-hung", "role": "worker", "tcp_addr": worker_hung.addr.to_string() }
            ]
        })
        .to_string(),
    )
    .unwrap();

    // Stage 1A: Machine JSON output + bounded deadline + exit code 2 (Incompatible).
    let started = Instant::now();
    let json_out = run_rch_fleet_doctor(&manifest_path, true, 300);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "bounded timeout failed: took {elapsed:?}"
    );
    assert_eq!(
        json_out.status.code(),
        Some(2),
        "mixed incompatible fleet must exit 2; stdout={} stderr={}",
        String::from_utf8_lossy(&json_out.stdout),
        String::from_utf8_lossy(&json_out.stderr)
    );
    let doc: Value = serde_json::from_slice(&json_out.stdout).expect("valid JSON envelope");
    assert_eq!(doc["data"]["read_only"], true);
    assert_eq!(doc["data"]["verdict"], "incompatible");
    assert_eq!(doc["data"]["healthy"], false);
    assert_eq!(doc["data"]["exit_code"], 2);
    assert_eq!(peer_status(&doc, "worker-n-minus-1"), "compatible");
    assert_eq!(peer_status(&doc, "worker-stale"), "stale");
    assert_eq!(peer_status(&doc, "worker-proto-skew"), "incompatible");
    assert_eq!(peer_status(&doc, "worker-schema-drift"), "incompatible");
    assert_eq!(peer_status(&doc, "worker-legacy"), "unsupported");
    assert_eq!(peer_status(&doc, "worker-missing"), "missing");
    assert_eq!(peer_status(&doc, "worker-hung"), "unreachable");

    // Verify explicit remediation strings exist for every single problem class.
    let findings = doc["data"]["findings"].as_array().unwrap();
    let codes: Vec<&str> = findings.iter().filter_map(|f| f["code"].as_str()).collect();
    for expected in [
        "OLDER_THAN_N_MINUS_1",
        "PROTOCOL_NEGOTIATION_REFUSED",
        "SCHEMA_FINGERPRINT_MISMATCH",
        "PEER_UNSUPPORTED_TELEMETRY",
        "PEER_MISSING",
        "PEER_UNREACHABLE",
    ] {
        assert!(
            codes.contains(&expected),
            "missing finding code {expected}; got {codes:?}"
        );
    }
    assert!(
        findings
            .iter()
            .all(|f| !f["remediation"].as_str().unwrap_or("").is_empty()),
        "every finding must carry explicit remediation"
    );

    // Stage 1B: Plain human-readable output checks.
    let plain_out = run_rch_fleet_doctor(&manifest_path, false, 300);
    assert_eq!(plain_out.status.code(), Some(2));
    let plain_text = String::from_utf8_lossy(&plain_out.stdout);
    for needle in [
        "RABS Fleet Compatibility Doctor (read-only",
        "[COMPATIBLE] worker-n-minus-1",
        "[STALE] worker-stale",
        "[INCOMPATIBLE] worker-proto-skew",
        "[INCOMPATIBLE] worker-schema-drift",
        "[UNSUPPORTED] worker-legacy",
        "[MISSING] worker-missing",
        "[UNREACHABLE] worker-hung",
        "Findings & Remediation",
        "Verdict: INCOMPATIBLE (exit=2)",
    ] {
        assert!(
            plain_text.contains(needle),
            "plain output missing '{needle}':\n{plain_text}"
        );
    }

    // Stage 2: Independent recovery of protocol/schema/stale peers while one worker remains hung ->
    // PartialFailure (exit 1)!
    let worker_recovered = PeerServer::start(MockPeerBehavior::CompatInfo {
        transport: (1, 2),
        application: (3, 5),
        schema_fingerprint: schema_fp,
        wrapper_contract: CURRENT_WRAPPER_CONTRACT,
        build_identity: "rabs-2.1.43-recovered".to_owned(),
    });
    let stage2_manifest = tmp.path().join("fleet-stage2.json");
    std::fs::write(
        &stage2_manifest,
        json!({
            "coordinator": {
                "name": "private-coord",
                "role": "coordinator",
                "unix_socket": coord_sock,
                "probe_hello": {
                    "transport_min": 1, "transport_current": 2,
                    "application_min": 3, "application_current": 5
                }
            },
            "peers": [
                { "name": "worker-n-minus-1", "role": "worker", "tcp_addr": worker_n_minus_1.addr.to_string() },
                { "name": "worker-recovered", "role": "worker", "tcp_addr": worker_recovered.addr.to_string() },
                { "name": "worker-hung", "role": "worker", "tcp_addr": worker_hung.addr.to_string() }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let stage2_out = run_rch_fleet_doctor(&stage2_manifest, true, 300);
    assert_eq!(
        stage2_out.status.code(),
        Some(1),
        "partial failure must exit 1"
    );
    let stage2_doc: Value = serde_json::from_slice(&stage2_out.stdout).unwrap();
    assert_eq!(stage2_doc["data"]["verdict"], "partial_failure");
    assert_eq!(stage2_doc["data"]["healthy"], false);
    assert_eq!(peer_status(&stage2_doc, "worker-n-minus-1"), "compatible");
    assert_eq!(peer_status(&stage2_doc, "worker-recovered"), "compatible");
    assert_eq!(peer_status(&stage2_doc, "worker-hung"), "unreachable");

    // Stage 3: Final unresponsive worker recovers independently -> Healthy (exit 0)!
    let stage3_manifest = tmp.path().join("fleet-stage3.json");
    std::fs::write(
        &stage3_manifest,
        json!({
            "coordinator": {
                "name": "private-coord",
                "role": "coordinator",
                "unix_socket": coord_sock,
                "probe_hello": {
                    "transport_min": 1, "transport_current": 2,
                    "application_min": 3, "application_current": 5
                }
            },
            "peers": [
                { "name": "worker-n-minus-1", "role": "worker", "tcp_addr": worker_n_minus_1.addr.to_string() },
                { "name": "worker-recovered", "role": "worker", "tcp_addr": worker_recovered.addr.to_string() }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let stage3_out = run_rch_fleet_doctor(&stage3_manifest, true, 300);
    assert_eq!(
        stage3_out.status.code(),
        Some(0),
        "healthy N/N-1 fleet must exit 0"
    );
    let stage3_doc: Value = serde_json::from_slice(&stage3_out.stdout).unwrap();
    assert_eq!(stage3_doc["data"]["verdict"], "healthy");
    assert_eq!(stage3_doc["data"]["healthy"], true);
    assert!(
        stage3_doc["data"]["findings"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Unavailable coordinator MUST NOT guess peer compatibility!
    let no_coord_manifest = tmp.path().join("fleet-no-coord.json");
    std::fs::write(
        &no_coord_manifest,
        json!({
            "coordinator": {
                "name": "missing-coord",
                "role": "coordinator",
                "unix_socket": tmp.path().join("missing-coord.sock")
            },
            "peers": [
                { "name": "worker-n-minus-1", "role": "worker", "tcp_addr": worker_n_minus_1.addr.to_string() }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let no_coord_out = run_rch_fleet_doctor(&no_coord_manifest, true, 300);
    assert_eq!(no_coord_out.status.code(), Some(2));
    let no_coord_doc: Value = serde_json::from_slice(&no_coord_out.stdout).unwrap();
    assert_eq!(no_coord_doc["data"]["counts"]["compatible"], 0);
    assert_eq!(
        peer_status(&no_coord_doc, "worker-n-minus-1"),
        "unsupported"
    );

    // Zero service mutations across all probes!
    assert_eq!(coord.mutations_observed(), 0);
    assert_eq!(worker_n_minus_1.mutations_observed(), 0);
    assert_eq!(worker_schema_drift.mutations_observed(), 0);
    assert_eq!(worker_legacy.mutations_observed(), 0);
    assert_eq!(worker_recovered.mutations_observed(), 0);

    // Existing `rch rabs doctor` stale-pin command remains completely intact!
    let cas_root = tmp.path().join("rabs-cas");
    std::fs::create_dir_all(&cas_root).unwrap();
    let engine = rabs_cas::metadata_store::RusqliteEngine::open(&cas_root.join("meta.sqlite"))
        .expect("initialize rabs-cas meta.sqlite");
    let _store =
        rabs_cas::metadata_store::SqlMetadataStore::open(engine).expect("initialize schema");
    drop(_store);
    let rabs_doctor_out = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args([
            "rabs",
            "doctor",
            "--cas-root",
            cas_root.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run rch rabs doctor --json");
    assert!(
        rabs_doctor_out.status.success(),
        "rch rabs doctor must stay intact: stdout={} stderr={}",
        String::from_utf8_lossy(&rabs_doctor_out.stdout),
        String::from_utf8_lossy(&rabs_doctor_out.stderr)
    );
    let rabs_doctor_doc: Value = serde_json::from_slice(&rabs_doctor_out.stdout).unwrap();
    assert_eq!(rabs_doctor_doc["success"], true);
    assert_eq!(rabs_doctor_doc["command"], "rabs doctor");
}
