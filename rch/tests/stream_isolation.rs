//! E2E: stderr/stdout Stream Isolation Tests
//!
//! Verifies that rich output ONLY goes to stderr, and stdout remains
//! pristine for machine-parseable data.
//!
//! This is critical for:
//! - Agent JSON parsing
//! - Compiler output capture
//! - Pipeline composition (rch compile 2>/dev/null | jq)
//!
//! Implements bead: bd-2ans

mod common;

use common::logging::{TestLogger, TestPhase, init_test_logging};
use std::io::Write;
use std::process::{Command, Stdio};

/// Marker for ANSI escape sequences.
const ANSI_ESC: &str = "\x1b[";

/// Resolve the release override before changing the child's working directory.
fn rch_binary() -> std::path::PathBuf {
    let path = std::env::var_os("RCH_BINARY").unwrap_or_else(|| env!("CARGO_BIN_EXE_rch").into());
    std::path::absolute(path).expect("resolve the test executable before changing directories")
}

/// A bad release override must fail the test, even when Cargo built a fallback.
macro_rules! require_binary {
    () => {
        let binary = rch_binary();
        assert!(
            binary.is_file(),
            "missing rch executable at {binary:?}, check RCH_BINARY"
        );
    };
}

fn isolated_client(root: &std::path::Path) -> Command {
    let rch = rch_binary();
    let mut command = Command::new(&rch);
    command
        .env_clear()
        .current_dir(root)
        .env("HOME", root)
        .env("RCH_CONFIG_DIR", root.join("config"))
        .env("RCH_SOCKET_PATH", root.join("absent.sock"))
        .env("XDG_CONFIG_HOME", root.join("etc"))
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("XDG_STATE_HOME", root.join("state"))
        .env("XDG_RUNTIME_DIR", root.join("runtime"))
        .env("RCH_NO_SELF_HEALING", "1")
        .env("RCH_NO_UPDATE_CHECK", "1");
    command
}

/// Run rch with arguments and return (exit_code, stdout, stderr).
fn run_rch(args: &[&str]) -> (i32, String, String) {
    let home = tempfile::tempdir().unwrap();
    let output = isolated_client(home.path())
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("Failed to run rch");

    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

/// Run rch with environment variable and return (exit_code, stdout, stderr).
fn run_rch_with_env(args: &[&str], env_key: &str, env_val: &str) -> (i32, String, String) {
    let home = tempfile::tempdir().unwrap();
    let output = isolated_client(home.path())
        .args(args)
        .env(env_key, env_val)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("Failed to run rch");

    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

/// Run hook with stdin input and return (exit_code, stdout, stderr).
fn run_hook(input: &str) -> (i32, String, String) {
    let home = tempfile::tempdir().unwrap();
    let mut child = isolated_client(home.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to spawn rch");

    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .expect("send hook request");

    let output = child.wait_with_output().expect("Failed to wait for rch");

    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

// =============================================================================
// TEST 1: --json flag outputs only to stdout
// =============================================================================

#[test]
fn test_rch_json_env_forces_machine_output_like_the_flag() {
    init_test_logging();
    let logger = TestLogger::for_test("test_rch_json_env_forces_machine_output_like_the_flag");

    require_binary!();

    // AGENTS.md and the README both document RCH_JSON=1 as the first thing
    // consulted when choosing an output mode, but the CLI built its context
    // from flags alone — so an agent that followed the documented env-var route
    // got a rich terminal panel where it expected a parseable envelope, and the
    // failure surfaced as malformed JSON rather than as a mode mismatch
    // (bd-e92eh). `admit` is the smallest surface that shows it: it needs no
    // daemon and always prints something.
    logger.log(TestPhase::Execute, "Running admit under RCH_JSON=1");
    let (_exit, stdout, _stderr) = run_rch_with_env(&["admit", "ls -la"], "RCH_JSON", "1");

    logger.log(TestPhase::Verify, "Checking the envelope");
    let parsed: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("RCH_JSON=1 must yield a JSON envelope ({e}); got: {stdout}"));
    assert_eq!(parsed["api_version"], "1.0", "got: {stdout}");
    assert_eq!(parsed["command"], "admit", "got: {stdout}");
    assert!(
        !stdout.contains(ANSI_ESC),
        "machine output must carry no ANSI: {stdout}"
    );

    // ...and the value is honored, not merely the variable's presence: a caller
    // who exported RCH_JSON=0 asked for no JSON.
    logger.log(TestPhase::Execute, "Running admit under RCH_JSON=0");
    let (_exit, stdout_off, _stderr) = run_rch_with_env(&["admit", "ls -la"], "RCH_JSON", "0");
    assert!(
        serde_json::from_str::<serde_json::Value>(&stdout_off).is_err(),
        "RCH_JSON=0 must not force the envelope; got: {stdout_off}"
    );

    logger.pass();
}

#[test]
fn test_status_json_outputs_to_stdout() {
    init_test_logging();
    let logger = TestLogger::for_test("test_status_json_outputs_to_stdout");

    require_binary!();

    logger.log(TestPhase::Execute, "Running status --json");
    let (exit, stdout, stderr) = run_rch(&["status", "--json"]);

    logger.log(TestPhase::Verify, "Checking JSON validity");
    assert_eq!(exit, 1, "status with no daemon: {stdout} {stderr}");
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("status error envelope");
    assert_eq!(parsed["command"], "status");
    assert_eq!(parsed["success"], false);
    assert!(parsed["error"]["code"].is_string());

    // stdout must NOT contain ANSI codes
    assert!(
        !stdout.contains(ANSI_ESC),
        "status --json stdout contains ANSI codes: {}",
        stdout
    );

    logger.pass();
}

#[test]
fn test_workers_list_json_outputs_to_stdout() {
    init_test_logging();
    let logger = TestLogger::for_test("test_workers_list_json_outputs_to_stdout");

    require_binary!();

    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("config");
    std::fs::create_dir(&config).unwrap();
    let workers = config.join("workers.toml");
    let list = |expected_exit| {
        let output = isolated_client(home.path())
            .args(["workers", "list", "--json"])
            .output()
            .expect("list configured workers");
        assert_eq!(output.status.code(), Some(expected_exit), "{output:?}");
        assert!(!output.stdout.contains(&0x1b), "{output:?}");
        let envelope: serde_json::Value =
            serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
                panic!("workers list expected one envelope: {error}: {output:?}")
            });
        assert_eq!(envelope["command"], "workers list");
        assert_eq!(envelope["api_version"], "1.0");
        envelope
    };
    logger.log(TestPhase::Execute, "Read a private workers.toml");
    std::fs::write(
        &workers,
        r#"[[workers]]
id = "atlas-west"
host = "atlas-west.build.internal"
user = "builder"
identity_file = "~/.ssh/build_fleet"
total_slots = 6
priority = 120
tags = ["rust", "linux"]
"#,
    )
    .unwrap();
    let success = list(0);
    assert_eq!(success["success"], true);
    let inventory = success["data"]["workers"].as_array().unwrap();
    assert_eq!(inventory.len(), 1);
    assert_eq!(inventory[0]["id"], "atlas-west");
    assert_eq!(inventory[0]["total_slots"], 6);
    assert_eq!(inventory[0]["tags"], serde_json::json!(["rust", "linux"]));

    logger.log(
        TestPhase::Verify,
        "Reject malformed policy without returning a cached inventory",
    );
    std::fs::write(
        workers,
        "[[workers]]\nid = \"atlas-east\"\ntotal_slots = [\n",
    )
    .unwrap();
    let failure = list(1);
    assert_eq!(failure["success"], false);
    assert_eq!(failure["error"]["code"], "RCH-E003");
    assert!(failure["data"].is_null());

    logger.pass();
}

#[test]
fn test_config_show_json_outputs_to_stdout() {
    require_binary!();

    let (exit, stdout, stderr) = run_rch(&["config", "show", "--json"]);
    assert_eq!(exit, 0, "config show: {stderr}");
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("configuration envelope");
    assert_eq!(parsed["command"], "config show");
    assert_eq!(parsed["success"], true);

    assert!(
        !stdout.contains(ANSI_ESC),
        "config show --json stdout contains ANSI codes: {}",
        stdout
    );
}

// =============================================================================
// TEST 2: Hook output isolation
// =============================================================================

#[test]
fn test_hook_stdout_is_clean() {
    require_binary!();

    let input = r#"{"tool_name":"Bash","tool_input":{"command":"echo hello"}}"#;
    let (exit, stdout, stderr) = run_hook(input);
    assert_eq!(exit, 0, "pass-through hook: {stderr}");

    if !stdout.is_empty() {
        let parsed: Result<serde_json::Value, _> = serde_json::from_str(&stdout);
        assert!(
            parsed.is_ok(),
            "hook stdout must be valid JSON or empty, got: {}",
            stdout
        );
    }

    assert!(
        !stdout.contains(ANSI_ESC),
        "hook stdout contains ANSI codes: {}",
        stdout
    );
}

#[test]
fn test_hook_cargo_stdout_is_clean() {
    require_binary!();

    let input = r#"{"tool_name":"Bash","tool_input":{"command":"cargo build --locked -p rch-common","timeout":60000}}"#;
    let (exit, stdout, stderr) = run_hook(input);
    assert_eq!(exit, 0, "build hook: {stderr}");
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("build hook decision");
    let decision = &parsed["hookSpecificOutput"];
    assert_eq!(decision["hookEventName"], "PreToolUse");
    assert_eq!(
        decision["updatedInput"]["command"],
        "rch exec -- cargo build --locked -p rch-common"
    );
    assert_eq!(decision["updatedInput"]["timeout"], 60000);

    assert!(
        !stdout.contains(ANSI_ESC),
        "hook stdout contains ANSI codes: {}",
        stdout
    );
}

// =============================================================================
// TEST 3: NO_COLOR environment variable
// =============================================================================

#[test]
fn test_no_color_disables_ansi_in_stdout() {
    require_binary!();

    let (_exit, stdout, _stderr) = run_rch_with_env(&["status"], "NO_COLOR", "1");

    assert!(
        !stdout.contains(ANSI_ESC),
        "stdout has ANSI codes with NO_COLOR=1: {}",
        stdout
    );
}

#[test]
fn test_no_color_disables_ansi_in_stderr() {
    require_binary!();

    let (_exit, _stdout, stderr) = run_rch_with_env(&["status"], "NO_COLOR", "1");

    assert!(
        !stderr.contains(ANSI_ESC),
        "stderr has ANSI codes with NO_COLOR=1: {}",
        stderr
    );
}

// =============================================================================
// TEST 4: Error output goes to stderr
// =============================================================================

#[test]
fn test_daemon_status_error_to_stderr() {
    require_binary!();

    let isolated = tempfile::tempdir().expect("isolated daemon status configuration");
    let socket = isolated.path().join("absent.sock");
    let mut command = Command::new(rch_binary()); // ubs:ignore — trusted test binary from Cargo or RCH_BINARY.
    command
        .args(["daemon", "status"])
        .current_dir(isolated.path())
        .env("RCH_CONFIG_DIR", isolated.path().join("config"))
        .env("RCH_SOCKET_PATH", &socket)
        .env("FORCE_COLOR", "1")
        .env_remove("NO_COLOR")
        .env_remove("RCH_JSON")
        .env_remove("RCH_OUTPUT_FORMAT")
        .env_remove("RCH_HOOK_MODE");
    let output = command.output().expect("run colored daemon status");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    // A stopped daemon is a failed status query: `if ! rch daemon status`
    // health checks only fire on a non-zero exit (bd-4zldt).
    assert_eq!(
        output.status.code(),
        Some(1),
        "daemon status must exit 1 when the daemon is down: {stderr}"
    );

    // stdout should be minimal for non-JSON commands
    // Errors (like daemon not running) should go to stderr
    assert!(
        !stdout.contains(ANSI_ESC),
        "daemon status stdout contains ANSI codes: {}",
        stdout
    );
    assert!(
        stdout.is_empty(),
        "human diagnostics belong on stderr: {stdout}"
    );
    assert!(
        stderr.contains(ANSI_ESC),
        "forced color must remain available on stderr: {stderr}"
    );
    assert!(
        stderr.contains("Not running"),
        "missing status diagnostic: {stderr}"
    );
    assert!(
        stderr.contains("rch daemon start"),
        "missing recovery hint: {stderr}"
    );

    let json_output = command
        .arg("--json")
        .output()
        .expect("run daemon status JSON");
    assert_eq!(json_output.status.code(), Some(1), "{json_output:?}");
    let json_stdout = String::from_utf8_lossy(&json_output.stdout);
    assert!(
        !json_stdout.contains(ANSI_ESC),
        "JSON must not contain ANSI: {json_stdout}"
    );
    let response: serde_json::Value = serde_json::from_str(&json_stdout).unwrap_or_else(|error| {
        panic!("daemon status JSON must stay on stdout: {error}: {json_stdout}") // ubs:ignore — malformed test output must fail the assertion.
    });
    let socket = socket.to_str().expect("socket path");
    assert_eq!(response["success"], false, "{response}");
    assert_eq!(response["error"]["code"], "RCH-E502", "{response}");
    assert_eq!(response["error"]["context"]["socket_state"], "missing");
    assert_eq!(response["error"]["context"]["socket_path"], socket);
    assert_eq!(response["data"]["running"], false);
    assert_eq!(response["data"]["socket_path"], socket);
}

/// A socket file nobody answers on is not a running daemon either.
#[cfg(unix)]
#[test]
fn test_daemon_status_stale_socket_exits_nonzero() {
    require_binary!();

    let isolated = rch_common::testing::short_socket_dir();
    let socket = isolated.path().join("stale.sock");
    rch_common::testing::leave_refusing_socket(&socket);
    let output = Command::new(rch_binary()) // ubs:ignore — trusted test binary from Cargo or RCH_BINARY.
        .args(["--json", "daemon", "status"])
        .current_dir(isolated.path())
        .env("RCH_CONFIG_DIR", isolated.path().join("config"))
        .env("RCH_SOCKET_PATH", &socket)
        .env_remove("RCH_OUTPUT_FORMAT")
        .env_remove("RCH_HOOK_MODE")
        .output()
        .expect("run daemon status JSON");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let response: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("one JSON document on stdout: {error}: {stdout}")); // ubs:ignore — malformed test output must fail the assertion.
    assert_eq!(response["success"], false, "{response}");
    assert_eq!(response["error"]["code"], "RCH-E500", "{response}");
    assert_eq!(response["error"]["context"]["socket_state"], "unresponsive");
    assert_eq!(response["data"]["running"], false);
    assert!(
        socket.exists(),
        "status must not remove the socket it probed"
    );
}

#[cfg(unix)]
#[test]
fn test_status_views_diagnose_the_same_socket_as_daemon_status() -> anyhow::Result<()> {
    use anyhow::Context as _;

    require_binary!();
    let isolated = rch_common::testing::short_socket_dir();
    let socket = isolated.path().join("status.sock");
    let path = socket.to_str().context("non-UTF-8 test socket path")?;
    for (state, code) in [("missing", "RCH-E502"), ("unresponsive", "RCH-E500")] {
        if state == "unresponsive" {
            rch_common::testing::leave_refusing_socket(&socket);
        }
        for format in ["json", "toon"] {
            for view in ["--workers", "--jobs", "--fleet", "--remediation"] {
                let output = isolated_client(isolated.path())
                    .env("RCH_SOCKET_PATH", &socket)
                    .args(["--no-self-healing", "--format", format, "status", view])
                    .output()?;
                assert_eq!(output.status.code(), Some(1), "{output:?}");
                let stdout = String::from_utf8(output.stdout)?;
                let doc: serde_json::Value = if format == "toon" {
                    assert_eq!(stdout.matches("api_version:").count(), 1);
                    let json = toon_rust::toon_to_json(&stdout).context("invalid TOON")?;
                    serde_json::from_str(&json)?
                } else {
                    serde_json::from_str(&stdout)?
                };
                assert_eq!(doc["success"], false, "{view} {format}: {stdout}");
                let error = &doc["error"];
                assert_eq!(error["code"], code, "{view} {format}: {stdout}");
                assert_eq!(error["context"]["socket_state"], state);
                assert_eq!(error["context"]["socket_path"], path);
                let steps = error["remediation"].as_array().context("missing advice")?;
                for command in ["rch daemon start", "rch daemon logs"] {
                    let mut lines = steps.iter().filter_map(serde_json::Value::as_str);
                    assert!(lines.any(|line| line.contains(command)), "{stdout}");
                }
                assert_eq!(socket.try_exists()?, state == "unresponsive");
            }
        }
    }
    Ok(())
}

/// `rch daemon reload && echo reloaded` must not report a reload when there is
/// no daemon to reload (bd-evw3j).
#[test]
fn test_daemon_reload_without_daemon_exits_nonzero() {
    require_binary!();

    let isolated = tempfile::tempdir().expect("isolated daemon reload configuration");
    let socket = isolated.path().join("absent.sock");
    let mut command = Command::new(rch_binary()); // ubs:ignore — trusted test binary from Cargo or RCH_BINARY.
    command
        .args(["daemon", "reload"])
        .current_dir(isolated.path())
        .env("RCH_CONFIG_DIR", isolated.path().join("config"))
        .env("RCH_SOCKET_PATH", &socket)
        .env_remove("RCH_JSON")
        .env_remove("RCH_OUTPUT_FORMAT")
        .env_remove("RCH_HOOK_MODE");
    let output = command.output().expect("run daemon reload");
    let human = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output.status.code(),
        Some(1),
        "daemon reload must exit 1 when the daemon is down: {human}"
    );
    assert!(human.contains("Daemon is not running"), "{human}");
    assert!(human.contains("rch daemon start"), "{human}");

    let json_output = command
        .arg("--json")
        .output()
        .expect("run daemon reload JSON");
    assert_eq!(json_output.status.code(), Some(1), "{json_output:?}");
    let json_stdout = String::from_utf8_lossy(&json_output.stdout);
    let response: serde_json::Value = serde_json::from_str(&json_stdout)
        .unwrap_or_else(|error| panic!("one JSON document on stdout: {error}: {json_stdout}")); // ubs:ignore — malformed test output must fail the assertion.
    let socket = socket.to_str().expect("socket path");
    assert_eq!(response["success"], false, "{response}");
    assert_eq!(response["error"]["code"], "RCH-E502", "{response}");
    assert_eq!(response["error"]["context"]["socket_state"], "missing");
    assert_eq!(response["error"]["context"]["socket_path"], socket);
}

/// A socket file nobody answers on cannot take a reload either.
#[cfg(unix)]
#[test]
fn test_daemon_reload_stale_socket_exits_nonzero() {
    require_binary!();

    let isolated = rch_common::testing::short_socket_dir();
    let socket = isolated.path().join("stale.sock");
    rch_common::testing::leave_refusing_socket(&socket);
    let output = Command::new(rch_binary()) // ubs:ignore — trusted test binary from Cargo or RCH_BINARY.
        .args(["--json", "daemon", "reload"])
        .current_dir(isolated.path())
        .env("RCH_CONFIG_DIR", isolated.path().join("config"))
        .env("RCH_SOCKET_PATH", &socket)
        .env_remove("RCH_OUTPUT_FORMAT")
        .env_remove("RCH_HOOK_MODE")
        .output()
        .expect("run daemon reload JSON");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let response: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("one JSON document on stdout: {error}: {stdout}")); // ubs:ignore — malformed test output must fail the assertion.
    assert_eq!(response["success"], false, "{response}");
    assert_eq!(response["error"]["code"], "RCH-E500", "{response}");
    assert_eq!(response["error"]["context"]["socket_state"], "unresponsive");
    assert!(
        socket.exists(),
        "reload must not remove the socket it tried"
    );
}

/// Runs `rch --json daemon reload` against a one-shot scripted daemon that
/// answers `body`. Returns the CLI's output and the request line it sent.
#[cfg(unix)]
fn reload_against_scripted_daemon(body: &'static str) -> (std::process::Output, String) {
    use std::io::Read;

    let isolated = rch_common::testing::short_socket_dir();
    let socket = isolated.path().join("rchd.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind scripted daemon");
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut request = String::new();
        // The client half-closes after its request line.
        let _ = stream.read_to_string(&mut request);
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{body}"
        );
        let _ = sent.send(request);
    });
    let output = Command::new(rch_binary()) // ubs:ignore — trusted test binary from Cargo or RCH_BINARY.
        .args(["--json", "daemon", "reload"])
        .current_dir(isolated.path())
        .env("RCH_CONFIG_DIR", isolated.path().join("config"))
        .env("RCH_SOCKET_PATH", &socket)
        .env_remove("RCH_OUTPUT_FORMAT")
        .env_remove("RCH_HOOK_MODE")
        .output()
        .expect("run daemon reload JSON");
    let request = received
        .recv_timeout(std::time::Duration::from_secs(10))
        .unwrap_or_else(|error| {
            panic!("daemon reload never reached the daemon: {error}: {output:?}") // ubs:ignore — a missing request must fail the test.
        });
    (output, request)
}

#[cfg(unix)]
fn parse_reload_response(output: &std::process::Output) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("one JSON document on stdout: {error}: {stdout}")) // ubs:ignore — malformed test output must fail the assertion.
}

/// A reload the daemon accepted is a success; one it rejected (for example an
/// unparseable workers.toml) or answered with garbage is not (bd-evw3j).
#[cfg(unix)]
#[test]
fn test_daemon_reload_exit_code_follows_the_daemon_verdict() {
    require_binary!();

    let (output, request) = reload_against_scripted_daemon(
        r#"{"success":true,"added":1,"updated":0,"removed":0,"disk_policy_changed":false,"warnings":[]}"#,
    );
    assert!(request.starts_with("POST /reload"), "{request}");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let response = parse_reload_response(&output);
    assert_eq!(response["success"], true, "{response}");
    assert_eq!(response["data"]["added"], 1, "{response}");

    let (output, _) = reload_against_scripted_daemon(
        r#"{"success":false,"error":"workers.toml: expected `=` at line 1"}"#,
    );
    assert_eq!(
        output.status.code(),
        Some(1),
        "a rejected reload must exit 1: {output:?}"
    );
    let response = parse_reload_response(&output);
    assert_eq!(response["success"], false, "{response}");
    let details = response["error"]["details"].as_str().unwrap_or_default();
    assert!(
        details.contains("workers.toml: expected `=` at line 1"),
        "the daemon's reason must reach the caller: {response}"
    );

    let (output, _) = reload_against_scripted_daemon("not json");
    assert_eq!(
        output.status.code(),
        Some(1),
        "an unreadable reload reply must exit 1: {output:?}"
    );
    assert_eq!(parse_reload_response(&output)["success"], false);
}

// =============================================================================
// TEST 5: JSON commands produce parseable output
// =============================================================================

#[test]
fn test_all_json_commands_parseable() {
    require_binary!();

    let json_commands = [
        vec!["status", "--json"],
        vec!["workers", "list", "--json"],
        vec!["config", "show", "--json"],
    ];

    for args in json_commands {
        let (_exit, stdout, _stderr) = run_rch(&args);

        let parsed: serde_json::Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|error| panic!("{} requires JSON: {error}: {stdout}", args.join(" ")));
        assert_eq!(parsed["api_version"], "1.0");

        assert!(
            !stdout.contains(ANSI_ESC),
            "{} stdout contains ANSI codes",
            args.join(" ")
        );
    }
}

// =============================================================================
// TEST 6: Consistency across multiple runs
// =============================================================================

#[test]
fn test_stream_isolation_consistent() {
    require_binary!();

    // Run the same command multiple times, verify consistent isolation
    for _ in 0..3 {
        let (_exit, stdout, _stderr) = run_rch(&["status", "--json"]);

        assert!(
            !stdout.contains(ANSI_ESC),
            "stdout contains ANSI codes on repeated run"
        );
    }
}

// =============================================================================
// Summary Test
// =============================================================================

#[test]
fn test_stream_isolation_summary() {
    require_binary!();

    eprintln!("\n=== Stream Isolation Test Summary ===\n");

    // Test JSON commands
    let json_commands = [
        ("status --json", vec!["status", "--json"]),
        ("workers list --json", vec!["workers", "list", "--json"]),
        ("config show --json", vec!["config", "show", "--json"]),
    ];

    for (name, args) in json_commands {
        let (_exit, stdout, _stderr) = run_rch(&args);

        let is_valid_json = serde_json::from_str::<serde_json::Value>(&stdout).is_ok();
        let has_ansi = stdout.contains(ANSI_ESC);

        eprintln!(
            "{}: valid_json={}, ansi_free={}",
            name, is_valid_json, !has_ansi
        );

        assert!(is_valid_json, "{} must produce valid JSON", name);
        assert!(!has_ansi, "{} must not have ANSI in stdout", name);
    }

    // Test hook
    let input = r#"{"tool_name":"Bash","tool_input":{"command":"echo test"}}"#;
    let (_exit, stdout, _stderr) = run_hook(input);
    let hook_clean = !stdout.contains(ANSI_ESC);
    eprintln!("hook: ansi_free={}", hook_clean);
    assert!(hook_clean, "hook must not have ANSI in stdout");

    // Test NO_COLOR
    let (_exit, stdout, stderr) = run_rch_with_env(&["status"], "NO_COLOR", "1");
    let no_color_works = !stdout.contains(ANSI_ESC) && !stderr.contains(ANSI_ESC);
    eprintln!("NO_COLOR=1: ansi_free={}", no_color_works);
    assert!(no_color_works, "NO_COLOR must disable ANSI everywhere");

    eprintln!("\n=== All Stream Isolation Tests PASSED ===\n");
}
