//! S3 acceptance against the REAL daemon + REAL socket: handshake +
//! consult round trip, the 64-way storm, malformed-frame fuzz (no
//! panic, typed refusals, daemon stays alive), a hung mid-frame client
//! that must not wedge shutdown, socket permissions, and stale-socket
//! takeover with liveness probing.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

// Keep real Unix sockets below SUN_LEN even under a long worker TMPDIR.
fn socket_test_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap()
}

fn spawn_daemon(socket: &std::path::Path, marker: &std::path::Path) -> Child {
    spawn_daemon_with_live_dependency(socket, marker, false)
}

const LIVE_BUILD: &str = "worker-\"quoted\"-\\candidate";

fn spawn_daemon_with_live_dependency(
    socket: &std::path::Path,
    marker: &std::path::Path,
    live_dependency: bool,
) -> Child {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rabsd"));
    if live_dependency {
        command
            .env("RABS_BUILD_ID", LIVE_BUILD)
            .env("RABS_RELEASE_AUTHORIZATION", "advisory");
    }
    command
        .env("RABS_SOCKET_PATH", socket)
        .env("RABS_BOOT_MARKER", marker)
        .env("RABS_STATE_DIR", marker.with_extension("state"))
        .env("RABS_CONFIG", "/nonexistent-rabs-config")
        .env(
            "RABS_LIVE_DEPENDENCY",
            if live_dependency { "1" } else { "0" },
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rabsd")
}

fn wait_for_socket(socket: &std::path::Path) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "socket never appeared");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn connect(socket: &std::path::Path) -> UnixStream {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match UnixStream::connect(socket) {
            Ok(stream) => {
                stream
                    .set_read_timeout(Some(Duration::from_secs(15)))
                    .unwrap();
                return stream;
            }
            Err(_) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("connect: {error}"),
        }
    }
}

const HELLO: &str = "{\"kind\":\"hello\",\
    \"transport\":{\"minimum_compatible\":1,\"current\":1},\
    \"application\":{\"minimum_compatible\":1,\"current\":1}}";

fn send_line(stream: &mut UnixStream, line: &str) {
    stream.write_all(line.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
}

fn read_line(stream: &mut UnixStream) -> String {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    line.trim_end().to_string()
}

fn handshake(stream: &mut UnixStream) -> String {
    send_line(stream, HELLO);
    read_line(stream)
}

fn terminate(child: &mut Child) -> (i32, Duration) {
    let start = Instant::now();
    Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("SIGTERM");
    let status = child.wait().expect("daemon exit");
    (status.code().unwrap_or(-1), start.elapsed())
}

#[test]
fn handshake_consult_roundtrip_and_socket_permissions() {
    let dir = socket_test_dir();
    let socket = dir.path().join("rabsd.sock");
    let marker = dir.path().join("rabsd.boot");
    let mut daemon = spawn_daemon(&socket, &marker);
    wait_for_socket(&socket);

    let mut stream = connect(&socket);
    let reply = handshake(&mut stream);
    // The path appears at bind, just before the daemon sets its mode. Anything
    // it serves comes after that.
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "socket must be 0600, got {mode:o}");
    assert!(reply.contains("hello-ok"), "{reply}");
    assert!(reply.contains("\"transport\":1"), "{reply}");

    send_line(&mut stream, "{\"kind\":\"consult\",\"argv\":[\"rustc\"]}");
    let decision = read_line(&mut stream);
    assert!(decision.contains("pass-through"), "{decision}");
    assert!(decision.contains("\"mode\":\"shadow\""), "{decision}");
    assert!(
        decision.contains("\"key\":\""),
        "shadow key present: {decision}"
    );
    assert!(decision.contains("hit_upper_bound"), "{decision}");

    let (code, _) = terminate(&mut daemon);
    assert_eq!(code, 0, "clean exit");
    assert!(!socket.exists(), "clean shutdown removes the socket");
}

#[test]
fn shadow_discovery_cycle_live_and_report() {
    // S4 end to end on the real socket: identical consults collide in
    // the shadow index (miss -> upper-bound hit), receipts land 1:1,
    // and --shadow-report aggregates from the receipt stream.
    let dir = socket_test_dir();
    let socket = dir.path().join("rabsd.sock");
    let marker = dir.path().join("rabsd.boot");
    let state = marker.with_extension("state");
    let mut daemon = spawn_daemon(&socket, &marker);
    wait_for_socket(&socket);

    let consult = "{\"kind\":\"consult\",\"argv\":[\"/tc/rustc\",\"--crate-name\",\"fx\"],\
                   \"cwd\":\"/work\",\"env_names\":[\"CARGO_HOME\"]}";
    let mut stream = connect(&socket);
    assert!(handshake(&mut stream).contains("hello-ok"));
    send_line(&mut stream, consult);
    let first = read_line(&mut stream);
    assert!(first.contains("\"hit_upper_bound\":false"), "{first}");
    send_line(&mut stream, consult);
    let second = read_line(&mut stream);
    assert!(second.contains("\"hit_upper_bound\":true"), "{second}");
    // A different invocation must NOT smear into a hit.
    send_line(
        &mut stream,
        "{\"kind\":\"consult\",\"argv\":[\"/tc/rustc\",\"--crate-name\",\"other\"],\
         \"cwd\":\"/work\",\"env_names\":[]}",
    );
    let third = read_line(&mut stream);
    assert!(third.contains("\"hit_upper_bound\":false"), "{third}");

    let (code, _) = terminate(&mut daemon);
    assert_eq!(code, 0);

    // Receipts 1:1 with consults, all shadow-graded.
    let receipts = std::fs::read_to_string(state.join("shadow-receipts.ndjson")).unwrap();
    assert_eq!(receipts.lines().count(), 3, "{receipts}");
    assert!(receipts.lines().all(|l| l.contains("shadow-upper-bound")));

    // The report CLI aggregates from the same stream.
    let report = Command::new(env!("CARGO_BIN_EXE_rabsd"))
        .arg("--shadow-report")
        .env("RABS_STATE_DIR", &state)
        .output()
        .unwrap();
    let report = String::from_utf8_lossy(&report.stdout);
    assert!(report.contains("\"total_consults\":3"), "{report}");
    assert!(
        report.contains("\"consults\":3,\"hit_upper_bound\":1"),
        "{report}"
    );
}

#[test]
fn coord_singleflight_leader_follower_and_status() {
    // S6: two OVERLAPPING consults for one action key — the first-open
    // connection is the leader, the second a follower (the shadow-tier
    // flight window is connection-scoped); receipts carry the roles and
    // --coord-status reports the open flight.
    let dir = socket_test_dir();
    let socket = dir.path().join("rabsd.sock");
    let marker = dir.path().join("rabsd.boot");
    let state = marker.with_extension("state");
    let mut daemon = spawn_daemon(&socket, &marker);
    wait_for_socket(&socket);

    let consult = "{\"kind\":\"consult\",\"argv\":[\"/tc/rustc\",\"--crate-name\",\"sf\"],\
                   \"cwd\":\"/work\",\"env_names\":[]}";
    // Connection 1: consult and HOLD OPEN (flight stays open).
    let mut first = connect(&socket);
    assert!(handshake(&mut first).contains("hello-ok"));
    send_line(&mut first, consult);
    let leader = read_line(&mut first);
    assert!(leader.contains("\"flight\":\"leader\""), "{leader}");

    // Connection 2 overlaps: same key => follower.
    let mut second = connect(&socket);
    assert!(handshake(&mut second).contains("hello-ok"));
    send_line(&mut second, consult);
    let follower = read_line(&mut second);
    assert!(follower.contains("\"flight\":\"follower\""), "{follower}");

    // Status over the live socket shows the open flight + mounts.
    send_line(&mut second, "{\"kind\":\"status\"}");
    let status = read_line(&mut second);
    assert!(status.contains("\"available\":true"), "{status}");
    assert!(status.contains("\"open_flights\":1"), "{status}");
    assert!(status.contains("\"live_dependency\":false"), "{status}");
    assert!(
        status.contains("\"lease_registry_mounted\":true"),
        "{status}"
    );

    // Close both; a NEW consult for the key is a leader again.
    drop(first);
    drop(second);
    std::thread::sleep(Duration::from_millis(100)); // window close
    let mut third = connect(&socket);
    assert!(handshake(&mut third).contains("hello-ok"));
    send_line(&mut third, consult);
    let reopened = read_line(&mut third);
    assert!(reopened.contains("\"flight\":\"leader\""), "{reopened}");
    drop(third);

    // The --coord-status CLI answers over the same socket.
    let cli = Command::new(env!("CARGO_BIN_EXE_rabsd"))
        .arg("--coord-status")
        .env("RABS_CONFIG", "/nonexistent-rabs-config")
        .env("RABS_SOCKET_PATH", &socket)
        .output()
        .unwrap();
    // (--coord-status reads socket_path from config/env)
    let cli_out = String::from_utf8_lossy(&cli.stdout);
    assert!(
        cli_out.contains("coord-status") || !cli.status.success(),
        "{cli_out}"
    );

    let (code, _) = terminate(&mut daemon);
    assert_eq!(code, 0);

    // Receipts carry the flight roles.
    let receipts = std::fs::read_to_string(state.join("shadow-receipts.ndjson")).unwrap();
    assert!(receipts.contains("\"flight\":\"leader\""), "{receipts}");
    assert!(receipts.contains("\"flight\":\"follower\""), "{receipts}");
}

#[test]
fn live_socket_status_advertises_the_actual_dependency_lane() {
    use std::os::unix::fs::MetadataExt as _;

    let dir = socket_test_dir();
    let socket = dir.path().join("rabsd.sock");
    let marker = dir.path().join("rabsd.boot");
    let checked = Command::new(env!("CARGO_BIN_EXE_rabsd"))
        .arg("--check-config")
        .env("RABS_CONFIG", "/nonexistent-rabs-config")
        .env("RABS_SOCKET_PATH", &socket)
        .env("RABS_BUILD_ID", LIVE_BUILD)
        .env("RABS_RELEASE_AUTHORIZATION", "required")
        .output()
        .unwrap();
    assert!(checked.status.success(), "{checked:?}");
    let config: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(config["v"], 1);
    assert_eq!(config["build_identity"], LIVE_BUILD);
    assert_eq!(config["release_authorization"], "required");
    let mut daemon = spawn_daemon_with_live_dependency(&socket, &marker, true);
    wait_for_socket(&socket);

    let mut stream = connect(&socket);
    assert!(handshake(&mut stream).contains("hello-ok"));
    send_line(&mut stream, "{\"kind\":\"status\"}");
    let status = read_line(&mut stream);
    let status: serde_json::Value = serde_json::from_str(&status).unwrap();
    let (code, _) = terminate(&mut daemon);

    assert_eq!(code, 0);
    assert_eq!(status["kind"], "coord-status");
    assert_eq!(status["v"], 1);
    assert_eq!(status["build_identity"], LIVE_BUILD);
    assert_eq!(status["release_mode"], "advisory");
    assert_eq!(status["live_dependency"], true);
    assert_eq!(status["cas_mounted"], true);
    let cas = marker
        .with_extension("state")
        .join("cas")
        .metadata()
        .unwrap();
    assert_eq!(
        status["cas_mount_v1"],
        serde_json::json!({"dev":cas.dev(), "ino":cas.ino()})
    );
}

#[test]
fn coord_down_leaves_edge_alive_in_typed_degraded_mode() {
    // S6 fault arm: the coord region dies at boot (lab injection); edge
    // consults still answer, loudly degraded; the shutdown receipt
    // names the abandoned coord region (exit code 1 = unclean, honest).
    let dir = socket_test_dir();
    let socket = dir.path().join("rabsd.sock");
    let marker = dir.path().join("rabsd.boot");
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_rabsd"))
        .env("RABS_SOCKET_PATH", &socket)
        .env("RABS_BOOT_MARKER", &marker)
        .env("RABS_STATE_DIR", marker.with_extension("state"))
        .env("RABS_CONFIG", "/nonexistent-rabs-config")
        .env("RABS_LAB_COORD_DOWN", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn rabsd");
    wait_for_socket(&socket);

    let mut stream = connect(&socket);
    assert!(handshake(&mut stream).contains("hello-ok"));
    send_line(
        &mut stream,
        "{\"kind\":\"consult\",\"argv\":[\"/tc/rustc\",\"--crate-name\",\"dg\"],\
         \"cwd\":\"/work\",\"env_names\":[]}",
    );
    let decision = read_line(&mut stream);
    assert!(
        decision.contains("pass-through"),
        "fail-open held: {decision}"
    );
    assert!(
        decision.contains("shadow-coord-degraded"),
        "degradation must be TYPED: {decision}"
    );
    assert!(decision.contains("\"flight\":\"degraded\""), "{decision}");
    drop(stream);

    let (code, _) = terminate(&mut daemon);
    assert_eq!(code, 1, "unclean receipt: coord region was abandoned");
    let mut stdout = String::new();
    use std::io::Read as _;
    daemon
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .ok();
    assert!(
        stdout.contains("\"name\":\"coord\",\"obligations_clean\":false"),
        "receipt must name the dead coord region: {stdout}"
    );
}

#[test]
fn sixty_four_way_storm_zero_drops() {
    let dir = socket_test_dir();
    let socket = dir.path().join("rabsd.sock");
    let marker = dir.path().join("rabsd.boot");
    let mut daemon = spawn_daemon(&socket, &marker);
    wait_for_socket(&socket);

    let socket = std::sync::Arc::new(socket);
    let handles: Vec<_> = (0..64)
        .map(|i| {
            let socket = std::sync::Arc::clone(&socket);
            std::thread::spawn(move || {
                let mut stream = connect(&socket);
                let reply = handshake(&mut stream);
                assert!(reply.contains("hello-ok"), "conn {i}: {reply}");
                send_line(&mut stream, "{\"kind\":\"consult\",\"n\":1}");
                let decision = read_line(&mut stream);
                assert!(decision.contains("pass-through"), "conn {i}: {decision}");
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("storm connection failed");
    }
    let (code, _) = terminate(&mut daemon);
    assert_eq!(code, 0);
}

#[test]
fn malformed_frame_fuzz_typed_refusals_daemon_survives() {
    let dir = socket_test_dir();
    let socket = dir.path().join("rabsd.sock");
    let marker = dir.path().join("rabsd.boot");
    let mut daemon = spawn_daemon(&socket, &marker);
    wait_for_socket(&socket);

    // Arm 1: garbage instead of hello -> typed refusal.
    let mut stream = connect(&socket);
    send_line(&mut stream, "not json at all \u{7} \\x00");
    let reply = read_line(&mut stream);
    assert!(reply.contains("refusal"), "{reply}");
    assert!(reply.contains("malformed-hello"), "{reply}");

    // Arm 2: valid JSON, wrong kind -> typed refusal.
    let mut stream = connect(&socket);
    send_line(&mut stream, "{\"kind\":\"exploit\"}");
    let reply = read_line(&mut stream);
    assert!(
        reply.contains("malformed-hello") || reply.contains("refusal"),
        "{reply}"
    );

    // Arm 3: post-handshake malformed frames.
    let mut stream = connect(&socket);
    assert!(handshake(&mut stream).contains("hello-ok"));
    for junk in ["{{{{", "\"just a string\"", "{\"kind\":\"nope\"}"] {
        send_line(&mut stream, junk);
        let reply = read_line(&mut stream);
        assert!(reply.contains("refusal"), "junk {junk:?}: {reply}");
    }

    // Arm 4: oversize frame (> 64KiB, no newline) -> connection closed
    // without a panic.
    let mut stream = connect(&socket);
    let oversize = vec![b'a'; 70 * 1024];
    let _ = stream.write_all(&oversize);
    let mut buffer = [0u8; 1];
    let _ = stream.read(&mut buffer); // EOF or reset both fine

    // The daemon is still alive and serving.
    let mut stream = connect(&socket);
    assert!(handshake(&mut stream).contains("hello-ok"), "daemon died");

    let (code, _) = terminate(&mut daemon);
    assert_eq!(code, 0);
}

#[test]
fn hung_mid_frame_client_cannot_wedge_shutdown() {
    let dir = socket_test_dir();
    let socket = dir.path().join("rabsd.sock");
    let marker = dir.path().join("rabsd.boot");
    let mut daemon = spawn_daemon(&socket, &marker);
    wait_for_socket(&socket);

    // A client that sends HALF a frame and then just... sits there.
    let mut hung = connect(&socket);
    hung.write_all(b"{\"kind\":\"hel").unwrap(); // no newline, ever
    std::thread::sleep(Duration::from_millis(100));

    let (code, elapsed) = terminate(&mut daemon);
    assert_eq!(code, 0, "clean exit despite the hung connection");
    assert!(
        elapsed < Duration::from_millis(500),
        "hung client wedged shutdown: {elapsed:?}"
    );
    drop(hung);
}

#[test]
fn stale_socket_takeover_and_live_daemon_refusal() {
    let dir = socket_test_dir();
    let socket = dir.path().join("rabsd.sock");
    let marker = dir.path().join("rabsd.boot");

    // A stale socket file from a dead incarnation.
    use std::os::unix::fs::PermissionsExt;
    let stale = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    drop(stale);
    assert!(socket.exists());

    let mut daemon = spawn_daemon(&socket, &marker);
    // `socket.exists()` is already true for the stale file; retry connecting until
    // the new daemon unlinks the stale socket and binds its live listener.
    let mut stream = connect(&socket);
    assert!(
        handshake(&mut stream).contains("hello-ok"),
        "takeover must yield a working daemon"
    );

    // A SECOND daemon must refuse while the first is alive.
    let second = Command::new(env!("CARGO_BIN_EXE_rabsd"))
        .args(["--run-for-ms", "2000"])
        .env("RABS_SOCKET_PATH", &socket)
        .env("RABS_BOOT_MARKER", dir.path().join("second.boot"))
        .env("RABS_STATE_DIR", dir.path().join("second.state"))
        .env("RABS_CONFIG", "/nonexistent-rabs-config")
        .output()
        .expect("second daemon");
    let stdout = String::from_utf8_lossy(&second.stdout);
    assert!(
        stdout.contains("\"clean\":false") || !second.status.success(),
        "second daemon must not silently coexist: {stdout}"
    );
    assert!(
        String::from_utf8_lossy(&second.stdout).contains("another rabsd is alive")
            || String::from_utf8_lossy(&second.stderr).contains("another rabsd is alive")
            || stdout.contains("work failed"),
        "refusal must name the live daemon"
    );

    let (code, _) = terminate(&mut daemon);
    assert_eq!(code, 0);
}

#[test]
fn compat_info_is_read_only_and_matches_cli_flag() {
    let dir = socket_test_dir();
    let socket = dir.path().join("rabsd.sock");
    let marker = dir.path().join("rabsd.boot");
    let state_dir = marker.with_extension("state");
    let mut daemon = spawn_daemon(&socket, &marker);
    wait_for_socket(&socket);

    // Snapshot state_dir entries + lengths before probing compat-info.
    let snapshot_dir = |root: &std::path::Path| -> Vec<(String, u64)> {
        let mut entries: Vec<(String, u64)> = std::fs::read_dir(root)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .map(|e| {
                let len = e.metadata().map_or(0, |m| m.len());
                (e.file_name().to_string_lossy().into_owned(), len)
            })
            .collect();
        entries.sort();
        entries
    };
    // The edge listens before the coordinator has opened its store, so wait
    // until startup has stopped writing there.
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut before = snapshot_dir(&state_dir);
    loop {
        std::thread::sleep(Duration::from_millis(500));
        let now = snapshot_dir(&state_dir);
        if now == before {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "daemon state never settled: {now:?}"
        );
        before = now;
    }

    let mut stream = connect(&socket);
    assert!(handshake(&mut stream).contains("\"kind\":\"hello-ok\""));
    send_line(&mut stream, r#"{"kind":"compat-info"}"#);
    let compat_reply = read_line(&mut stream);

    let wire_compat: serde_json::Value = serde_json::from_str(&compat_reply).unwrap();
    assert_eq!(wire_compat["kind"], "compat-info");
    assert_eq!(wire_compat["tool"], "rabsd");
    assert_eq!(
        wire_compat["schema_fingerprint"].as_u64(),
        Some(rabs_protocol::schema_registry::registry_fingerprint())
    );
    assert_eq!(
        wire_compat["wrapper_contract"].as_u64(),
        Some(u64::from(
            rabs_protocol::compat_doctor::CURRENT_WRAPPER_CONTRACT
        ))
    );

    // Read-only guarantee: state_dir is completely unchanged by the compat-info probe.
    let after_compat = snapshot_dir(&state_dir);
    assert_eq!(
        before, after_compat,
        "compat-info probe must not mutate daemon state"
    );

    // status reply also exposes embedded `compat` matching compat-info.
    send_line(&mut stream, r#"{"kind":"status"}"#);
    let status_reply = read_line(&mut stream);
    let status: serde_json::Value = serde_json::from_str(&status_reply).unwrap();
    assert_eq!(status["compat"], wire_compat);

    // Standalone CLI `--compat-info` matches the wire payload with zero daemon/service effects.
    let cli_out = Command::new(env!("CARGO_BIN_EXE_rabsd"))
        .arg("--compat-info")
        .output()
        .expect("run rabsd --compat-info");
    assert!(cli_out.status.success());
    let cli_compat: serde_json::Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    assert_eq!(cli_compat, wire_compat);

    // Neither probe wrote incident-journal or shadow-receipt artifacts.
    assert!(!state_dir.join("incidents.ndjson").exists());
    assert!(!state_dir.join("shadow-receipts.ndjson").exists());

    let (code, _) = terminate(&mut daemon);
    assert_eq!(code, 0);
}
