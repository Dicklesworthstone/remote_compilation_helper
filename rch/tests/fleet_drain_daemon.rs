//! `rch fleet` command outcomes against isolated config and transport.
//!
//! The command used to print success without draining anything. These tests
//! run the real `rch` binary in an isolated environment whose daemon socket is
//! served by this test, and assert what the daemon was actually asked to do
//! and what the command reports: a drained worker, a worker still busy at the
//! timeout, and a refused drain that must exit 1.

#![cfg(unix)]

use serde_json::Value;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

/// Answers drain requests (refusing `refused`) and reports `used_slots` for
/// every worker on GET /status. Returns the request lines it received.
fn serve_daemon(socket: &Path, used_slots: u32, refused: &'static str) -> Arc<Mutex<Vec<String>>> {
    serve_replies(
        socket,
        status_body(used_slots),
        refused,
        r#"{"status":"ok"}"#,
    )
}

fn serve_replies(
    socket: &Path,
    status: String,
    refused: &'static str,
    acknowledgement: &'static str,
) -> Arc<Mutex<Vec<String>>> {
    let listener = UnixListener::bind(socket).expect("bind scripted daemon socket");
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut request = String::new();
            // The client half-closes after its request line.
            let _ = stream.read_to_string(&mut request);
            let line = request.lines().next().unwrap_or_default().to_owned();
            seen.lock().unwrap().push(line.clone());
            let body = if line.starts_with("GET /status") {
                status.clone()
            } else if line.contains(&format!("/workers/{refused}/drain")) {
                r#"{"status":"error","message":"unknown worker"}"#.to_owned()
            } else if line.starts_with("POST /workers/") && line.ends_with("/drain") {
                acknowledgement.to_owned()
            } else {
                r#"{"status":"error","message":"unexpected request"}"#.to_owned()
            };
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{body}"
            );
        }
    });
    requests
}

fn status_body(used_slots: u32) -> String {
    let worker = |id: &str| {
        serde_json::json!({
            "id": id, "host": "127.0.0.1", "user": "u", "status": "draining",
            "circuit_state": "closed", "used_slots": used_slots, "total_slots": 4,
            "speed_score": 1.0, "last_error": null
        })
    };
    serde_json::json!({
        "daemon": {
            "pid": 1, "uptime_secs": 1, "version": "test", "socket_path": "/dev/null",
            "started_at": "2026-01-01T00:00:00Z", "workers_total": 2, "workers_healthy": 2,
            "slots_total": 8, "slots_available": 8
        },
        "workers": [worker("w1"), worker("w2")],
        "active_builds": [],
        "recent_builds": [],
        "issues": [],
        "stats": {
            "total_builds": 0, "success_count": 0, "failure_count": 0,
            "remote_count": 0, "local_count": 0, "avg_duration_ms": 0
        }
    })
    .to_string()
}

const TWO_WORKERS: &str = "[[workers]]\nid = \"w1\"\nhost = \"127.0.0.1\"\nuser = \"u\"\nidentity_file = \"~/.ssh/none\"\ntotal_slots = 4\n\n\
     [[workers]]\nid = \"w2\"\nhost = \"127.0.0.2\"\nuser = \"u\"\nidentity_file = \"~/.ssh/none\"\ntotal_slots = 4\n";

/// Runs `rch --json fleet drain <args>` with config, state and socket confined
/// to `dir`. Returns the exit code and the parsed JSON response.
fn fleet_drain(dir: &Path, socket: &Path, args: &[&str]) -> (Option<i32>, Value) {
    fleet_drain_with(dir, socket, TWO_WORKERS, args)
}

fn fleet_drain_with(
    dir: &Path,
    socket: &Path,
    workers_toml: &str,
    args: &[&str],
) -> (Option<i32>, Value) {
    let config = dir.join("config");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(config.join("workers.toml"), workers_toml).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(["--json", "fleet", "drain"])
        .args(args)
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir.join("xdg"))
        .env("XDG_DATA_HOME", dir.join("data"))
        .env("XDG_STATE_HOME", dir.join("state"))
        // The fleet operation lock lives here; without it every test shares
        // ${TMPDIR:-/tmp}/rch-<user>/fleet_op.lock and they refuse each other.
        .env("XDG_RUNTIME_DIR", dir.join("run"))
        .env("RCH_CONFIG_DIR", &config)
        .env("RCH_SOCKET_PATH", socket)
        .output()
        .expect("run rch fleet drain");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let json = serde_json::from_str(stdout.trim()).unwrap_or_else(|error| {
        panic!(
            "fleet drain printed no JSON ({error}): stdout={stdout} stderr={}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.code(), json)
}

#[test]
fn missing_ssh_fails_verify_deploy_and_canary_in_every_output_mode() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::write(dir.join("workers.toml"), TWO_WORKERS).unwrap();
    // Let local artifact discovery succeed even in a package-only test run.
    // No executable named ssh or scp exists on this private PATH, so no
    // transfer, activation or connection can occur.
    let bin = env!("CARGO_BIN_EXE_rch");
    std::os::unix::fs::symlink(bin, dir.join("rch-wkr")).unwrap();
    for (args, expected) in [
        (&["verify"][..], "verify"),
        (&["deploy", "--yes", "--verify"][..], "Failed"),
        (
            &["deploy", "--yes", "--canary", "50", "--canary-wait", "0"][..],
            "CanaryFailed",
        ),
    ] {
        for format in ["plain", "json", "toon"] {
            let mut command = Command::new(bin);
            command
                .current_dir(dir)
                .env_clear()
                .env("HOME", dir)
                .env("PATH", dir)
                .env("RCH_CONFIG_DIR", dir)
                .env("XDG_RUNTIME_DIR", dir)
                .env("RCH_SOCKET_PATH", dir.join("unavailable.sock"));
            if format != "plain" {
                command.args(["--format", format]);
            }
            let output = command.arg("fleet").args(args).output().unwrap();
            assert_eq!(
                output.status.code(),
                Some(1),
                "{args:?} {format}: {output:?}"
            );
            let stdout = String::from_utf8(output.stdout).unwrap();
            if format == "plain" {
                assert!(stdout.contains("w1"), "{stdout}");
                continue;
            }
            let json = if format == "toon" {
                toon_rust::toon_to_json(&stdout).unwrap()
            } else {
                stdout
            };
            let report: Value = serde_json::from_str(&json).unwrap();
            assert_eq!(report["success"], false);
            assert_eq!(report["error"]["code"], "RCH-E206");
            let data = &report["data"];
            if expected == "verify" {
                assert_eq!(data[0]["worker_id"], "w1");
                assert_eq!(data[0]["ssh_ok"], false);
                assert_eq!(data[0]["issues"][0]["check"], "ssh");
                assert_eq!(data[1]["worker_id"], "w2");
            } else {
                assert_eq!(data["status"], expected);
                if expected == "Failed" {
                    assert_eq!(data["failed_workers"], serde_json::json!(["w1", "w2"]));
                    // toon_rust decodes every number as f64; JSON must stay an integer.
                    let count = |field: &str| match format {
                        "toon" => data[field]
                            .as_f64()
                            .filter(|value| value.fract() == 0.0 && *value >= 0.0)
                            .map(|value| value as u64),
                        _ => data[field].as_u64(),
                    };
                    assert_eq!(count("failed"), Some(2), "{format}");
                    assert_eq!(count("deployed"), Some(0), "{format}");
                } else {
                    assert!(data["reason"].as_str().unwrap().contains("w1"));
                }
            }
        }
    }
}

#[test]
fn drain_asks_the_daemon_and_confirms_the_worker_idle() {
    let dir = rch_common::testing::short_socket_dir();
    let socket = dir.path().join("rchd.sock");
    let requests = serve_daemon(&socket, 0, "none");

    let (code, json) = fleet_drain(dir.path(), &socket, &["w1", "--yes", "--timeout", "5"]);

    assert_eq!(code, Some(0), "{json}");
    assert_eq!(json["success"], true, "{json}");
    assert_eq!(json["data"]["workers_drained"], serde_json::json!(["w1"]));
    assert_eq!(json["data"]["idle_confirmed"], true, "{json}");
    let requests = requests.lock().unwrap();
    assert!(
        requests.iter().any(|line| line == "POST /workers/w1/drain"),
        "the daemon was never asked to drain w1: {requests:?}"
    );
    assert!(
        !requests.iter().any(|line| line.contains("/workers/w2/")),
        "an untargeted worker was touched: {requests:?}"
    );
}

#[test]
fn fleet_drain_checks_the_whole_acknowledgement_before_polling() {
    for (reply, accepted) in [
        (
            r#"{ "status": "ok", "worker_id": "w1", "action": "drain" }"#,
            true,
        ),
        (r#"{"status":"ok","worker_id":"w2"}"#, false),
        (r#"{"status":"ok","action":"enable"}"#, false),
        (r#"{"status":"ok","new_status":"pinned_only"}"#, false),
        (r#"{"status":"ok","new_status":"healthy"}"#, false),
        (r#"{"status":"error","details":{"status":"ok"}}"#, false),
        (r#"{"status":"ok""#, false),
    ] {
        let dir = rch_common::testing::short_socket_dir();
        let socket = dir.path().join("rchd.sock");
        let requests = serve_replies(&socket, status_body(0), "none", reply);
        let (code, json) = fleet_drain(dir.path(), &socket, &["w1", "--yes", "--timeout", "0"]);
        assert_eq!(json["success"], accepted, "{reply} -> {json}");
        assert_eq!(code, Some(i32::from(!accepted)), "{reply} -> {json}");
        let requests = requests.lock().unwrap();
        assert_eq!(requests[0], "POST /workers/w1/drain");
        assert_eq!(requests.iter().any(|r| r == "GET /status"), accepted);
        if !accepted {
            assert_eq!(json["error"]["code"], "RCH-E206");
        }
    }
}

#[test]
fn fleet_drain_needs_a_unique_worker_still_out_of_routing_to_confirm_idle() {
    for state in ["missing", "duplicate", "healthy", "pinned_only"] {
        let dir = rch_common::testing::short_socket_dir();
        let socket = dir.path().join("rchd.sock");
        let mut status: Value = serde_json::from_str(&status_body(0)).unwrap();
        match state {
            "missing" => status["workers"][0]["id"] = "elsewhere".into(),
            "duplicate" => status["workers"][1]["id"] = "w1".into(),
            _ => status["workers"][0]["status"] = state.into(),
        }
        let _requests = serve_replies(&socket, status.to_string(), "none", r#"{"status":"ok"}"#);
        let (code, json) = fleet_drain(dir.path(), &socket, &["w1", "--yes", "--timeout", "0"]);
        // The mutation was acknowledged. The later idle observation was lost.
        assert_eq!(code, Some(0), "{state}: {json}");
        assert_eq!(json["data"]["idle_confirmed"], false, "{state}: {json}");
        assert!(json["data"]["still_busy"].is_null(), "{state}: {json}");
    }
}

#[test]
fn deploy_refuses_a_pinned_target_before_draining_its_neighbors() {
    let temp = rch_common::testing::short_socket_dir();
    let dir = temp.path();
    let socket = dir.join("rchd.sock");
    let mut status: Value = serde_json::from_str(&status_body(0)).unwrap();
    status["workers"][0]["status"] = "healthy".into();
    status["workers"][1]["status"] = "pinned_only".into();
    let requests = serve_replies(&socket, status.to_string(), "none", r#"{"status":"ok"}"#);
    std::fs::write(dir.join("workers.toml"), TWO_WORKERS).unwrap();
    let bin = env!("CARGO_BIN_EXE_rch");
    std::os::unix::fs::symlink(bin, dir.join("rch-wkr")).unwrap();
    let output = Command::new(bin)
        .current_dir(dir)
        .env_clear()
        .env("HOME", dir)
        .env("PATH", dir)
        .env("RCH_CONFIG_DIR", dir)
        .env("XDG_RUNTIME_DIR", dir)
        .env("RCH_SOCKET_PATH", &socket)
        .args(["--json", "fleet", "deploy", "--drain-first", "--yes"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["success"], false, "{json}");
    assert_eq!(json["error"]["code"], "RCH-E206", "{json}");
    assert!(
        json["error"]["details"]
            .as_str()
            .unwrap()
            .contains("drain w2")
    );
    assert_eq!(*requests.lock().unwrap(), ["GET /status"]);
}

/// Agents and scripts run the commands that ask before they act, too. With
/// nobody to answer, such a command changes nothing, exits 1 and names `--yes`.
#[test]
fn a_question_nobody_can_answer_names_the_flag_and_changes_nothing() {
    const HOOK: &str = r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"rch-hook"}]}]}}"#;
    let temp = rch_common::testing::short_socket_dir();
    let dir = temp.path();
    let config = dir.join("config");
    let socket = dir.join("rchd.sock");
    for folder in ["config", ".claude", ".ssh"] {
        std::fs::create_dir_all(dir.join(folder)).unwrap();
    }
    let workers = config.join("workers.toml");
    let settings = dir.join(".claude/settings.json");
    std::fs::write(&workers, TWO_WORKERS).unwrap();
    std::fs::write(&settings, HOOK).unwrap();
    std::fs::write(
        dir.join(".ssh/config"),
        "Host newbox\n  HostName 192.0.2.7\n  User ubuntu\n",
    )
    .unwrap();
    let requests = serve_daemon(&socket, 1, "none");
    let bin = env!("CARGO_BIN_EXE_rch");
    std::os::unix::fs::symlink(bin, dir.join("rch-wkr")).unwrap();

    for args in [
        &["hook", "uninstall"][..],
        &["cancel", "--all"],
        &["daemon", "stop", "--force"],
        &["daemon", "restart", "--force"],
        &["fleet", "deploy"],
        &["fleet", "rollback"],
        &["fleet", "drain", "--all"],
        &["workers", "drain", "w1"],
        &["workers", "disable", "w1"],
        &["workers", "discover", "--add"],
    ] {
        let output = Command::new(bin)
            .current_dir(dir)
            .env_clear()
            .env("HOME", dir)
            .env("PATH", dir)
            .env("RCH_CONFIG_DIR", &config)
            .env("XDG_RUNTIME_DIR", dir)
            .env("RCH_SOCKET_PATH", &socket)
            .arg("--no-self-healing")
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        let message = String::from_utf8_lossy(&output.stderr);
        assert!(message.contains("re-run with --yes"), "{args:?}: {message}");
        let sent = requests.lock().unwrap().clone();
        assert!(
            sent.iter().all(|line| line.starts_with("GET ")),
            "{args:?} asked the daemon for a change: {sent:?}"
        );
        assert_eq!(std::fs::read_to_string(&settings).unwrap(), HOOK);
        assert_eq!(std::fs::read_to_string(&workers).unwrap(), TWO_WORKERS);
    }
}

#[test]
fn drain_reports_a_worker_still_busy_at_the_timeout() {
    let dir = rch_common::testing::short_socket_dir();
    let socket = dir.path().join("rchd.sock");
    let _requests = serve_daemon(&socket, 2, "none");

    let (code, json) = fleet_drain(dir.path(), &socket, &["w1", "--yes", "--timeout", "0"]);

    assert_eq!(code, Some(0), "{json}");
    assert_eq!(json["data"]["idle_confirmed"], false, "{json}");
    assert_eq!(
        json["data"]["still_busy"],
        serde_json::json!([{"worker_id": "w1", "used_slots": 2}]),
        "{json}"
    );
}

#[test]
fn a_refused_drain_fails_the_command() {
    let dir = rch_common::testing::short_socket_dir();
    let socket = dir.path().join("rchd.sock");
    let _requests = serve_daemon(&socket, 0, "w2");

    let (code, json) = fleet_drain(dir.path(), &socket, &["--all", "--yes", "--timeout", "5"]);

    assert_eq!(code, Some(1), "a refused drain must not exit 0: {json}");
    assert_eq!(json["success"], false, "{json}");
    let rendered = json.to_string();
    assert!(
        rendered.contains("w2"),
        "the refused worker is not named: {json}"
    );
}

#[test]
fn drain_all_with_no_workers_configured_succeeds_without_touching_the_daemon() {
    // Formerly an in-process unit test, which read the host's real
    // workers.toml and drained a live fleet; here the config is confined.
    let dir = rch_common::testing::short_socket_dir();
    let socket = dir.path().join("rchd.sock");
    let requests = serve_daemon(&socket, 0, "none");

    let (code, json) = fleet_drain_with(dir.path(), &socket, "", &["--all", "--yes"]);

    assert_eq!(code, Some(0), "{json}");
    assert_eq!(json["success"], true, "{json}");
    let requests = requests.lock().unwrap();
    assert!(
        !requests.iter().any(|line| line.contains("/drain")),
        "no worker is configured, yet a drain was sent: {requests:?}"
    );
}
