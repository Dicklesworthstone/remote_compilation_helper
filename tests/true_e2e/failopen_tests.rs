//! True E2E Tests: Fail-Open Local Fallback Behavior
//!
//! Tests that verify RCH's fail-open philosophy: when remote compilation
//! fails for any reason, the system gracefully falls back to local execution
//! without blocking the AI agent, while `--require-remote` strictly refuses
//! local fallback (planted negative control).
//!
//! # Test Categories
//!
//! 1. Daemon Unavailable - daemon not running, socket missing, SIGSTOP timeout
//! 2. Worker Unavailable - all offline, no workers configured, 100% busy slots
//! 3. Network / Transfer Errors - SSH connection refused, transfer sync failure
//! 4. Hook Graceful Degradation & Daemon Recovery
//!
//! # Running These Tests
//!
//! ```bash
//! cargo build --locked -p rch -p rchd -p rch-hook
//! cargo test --locked -p rch --test true_e2e --features true-e2e -- failopen_tests --nocapture
//! ```
//!
//! # Bead Reference
//!
//! Originally bd-ccqy; rewritten with real `rch`/`rch-hook`/`rchd` fault injection in bd-4dwz3.

use rch_common::e2e::{
    HarnessError, HarnessResult, LogLevel, LogSource, TestHarness, TestHarnessBuilder, TestLogger,
    TestLoggerBuilder,
};
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

/// Get the absolute path to the project root directory.
fn project_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| manifest_dir.clone())
}

/// Resolve a sibling binary (`rch`, `rchd`, or `rch-hook`) matching the active test executable's
/// Cargo profile/target-dir (`debug`, `release`, or custom `--profile` / `--target-dir`).
fn sibling_binary_path(name: &str, cargo_bin_exe: Option<&str>) -> PathBuf {
    if let Some(bin) = cargo_bin_exe {
        let path = PathBuf::from(bin);
        if path.exists() {
            return path;
        }
    }
    let bin_name = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    if let Ok(exe) = std::env::current_exe()
        && let Some(profile_dir) = exe
            .ancestors()
            .skip(1)
            .take(5)
            .find(|dir| {
                matches!(
                    dir.file_name().and_then(|n| n.to_str()),
                    Some("deps" | "build")
                )
            })
            .and_then(Path::parent)
    {
        let candidate = profile_dir.join(&bin_name);
        if candidate.is_file() {
            return candidate;
        }
    }
    let target_dir = if let Ok(target_dir) = std::env::var("CARGO_TARGET_DIR") {
        PathBuf::from(target_dir)
    } else {
        project_root().join("target")
    };
    target_dir.join("debug").join(bin_name)
}

/// Get the path to the `rch` binary.
fn rch_binary_path() -> PathBuf {
    sibling_binary_path("rch", option_env!("CARGO_BIN_EXE_rch"))
}

/// Get the path to the `rchd` binary.
fn rchd_binary_path() -> PathBuf {
    sibling_binary_path("rchd", option_env!("CARGO_BIN_EXE_rchd"))
}

/// Get the path to the sibling `rch-hook` binary when built alongside `rch`.
fn rch_hook_binary_path() -> Option<PathBuf> {
    let candidate = sibling_binary_path("rch-hook", option_env!("CARGO_BIN_EXE_rch_hook"));
    candidate.is_file().then_some(candidate)
}

/// Emit a structured JSONL event capturing fail-open verification metrics.
fn emit_failopen_jsonl(
    logger: &TestLogger,
    test: &str,
    fault_mode: &str,
    hook_exit: i32,
    stdout_bytes: usize,
    elapsed_ms: u64,
    daemon_reaped: bool,
) {
    let record = serde_json::json!({
        "test": test,
        "fault_mode": fault_mode,
        "hook_exit": hook_exit,
        "stdout_bytes": stdout_bytes,
        "elapsed_ms": elapsed_ms,
        "daemon_reaped": daemon_reaped,
    });
    logger.log_with_context(
        LogLevel::Info,
        LogSource::Custom("failopen_jsonl".to_string()),
        record.to_string(),
        vec![
            ("test".to_string(), test.to_string()),
            ("fault_mode".to_string(), fault_mode.to_string()),
            ("hook_exit".to_string(), hook_exit.to_string()),
            ("stdout_bytes".to_string(), stdout_bytes.to_string()),
            ("elapsed_ms".to_string(), elapsed_ms.to_string()),
            ("daemon_reaped".to_string(), daemon_reaped.to_string()),
        ],
    );
}

/// Write a tiny zero-dependency Rust library crate so `rch exec -- cargo check --offline`
/// genuinely compiles locally on fail-open without touching the network or workspace target dir.
fn create_minimal_rust_project(project_dir: &Path) -> std::io::Result<()> {
    let src_dir = project_dir.join("src");
    std::fs::create_dir_all(&src_dir)?;
    std::fs::write(
        project_dir.join("Cargo.toml"),
        r#"[package]
name = "failopen_probe"
version = "0.1.0"
edition = "2021"
"#,
    )?;
    std::fs::write(
        src_dir.join("lib.rs"),
        "pub fn failopen_probe_add(a: i32, b: i32) -> i32 { a + b }\n",
    )?;
    Ok(())
}

/// Invoke `binary` (`rch` or `rch-hook`) in Claude Code PreToolUse hook mode with JSON on stdin,
/// pointing at `socket_path` with daemon auto-start disabled and full config/state/cache
/// isolation so operator config or macOS ProjectDirs can never leak into the test.
fn run_hook_binary(
    binary: &Path,
    socket_path: &Path,
    isolated_root: &Path,
    work_dir: &Path,
    stdin_payload: &str,
    extra_env: &[(&str, &str)],
) -> std::io::Result<Output> {
    let config_dir = isolated_root.join("rch");
    let state_dir = isolated_root.join("state");
    let cache_dir = isolated_root.join("cache");
    std::fs::create_dir_all(&config_dir)?;
    std::fs::create_dir_all(&state_dir)?;
    std::fs::create_dir_all(&cache_dir)?;

    let mut cmd = Command::new(binary);
    cmd.current_dir(work_dir)
        .env("RCH_SOCKET_PATH", socket_path)
        .env("RCH_NO_SELF_HEALING", "1")
        .env("RCH_HOOK_STARTS_DAEMON", "0")
        .env("RCH_REQUIRE_REMOTE", "0")
        .env("RCH_DISABLE_CONFIG_CACHE", "1")
        .env("RCH_CONFIG_DIR", &config_dir)
        .env("XDG_CONFIG_HOME", isolated_root)
        .env("XDG_STATE_HOME", &state_dir)
        .env("RCH_STATE_HOME", &state_dir)
        .env("XDG_CACHE_HOME", &cache_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    for (key, val) in extra_env {
        cmd.env(key, val);
    }

    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_payload.as_bytes())?;
    }
    child.wait_with_output()
}

/// Convenience wrapper to invoke `rch` in PreToolUse hook mode.
fn run_rch_hook(
    socket_path: &Path,
    isolated_root: &Path,
    stdin_payload: &str,
) -> std::io::Result<Output> {
    run_hook_binary(
        &rch_binary_path(),
        socket_path,
        isolated_root,
        isolated_root,
        stdin_payload,
        &[],
    )
}

/// Invoke real `rch exec ...` against `socket_path` inside `work_dir` with full isolation
/// and a project-local `CARGO_TARGET_DIR`.
fn run_rch_exec(
    socket_path: &Path,
    isolated_root: &Path,
    work_dir: &Path,
    exec_args: &[&str],
    extra_env: &[(&str, &str)],
) -> std::io::Result<Output> {
    let config_dir = isolated_root.join("rch");
    let state_dir = isolated_root.join("state");
    let cache_dir = isolated_root.join("cache");
    let target_dir = work_dir.join("target");
    std::fs::create_dir_all(&config_dir)?;
    std::fs::create_dir_all(&state_dir)?;
    std::fs::create_dir_all(&cache_dir)?;

    let mut cmd = Command::new(rch_binary_path());
    // Preserve host toolchain locations even when a test overrides HOME for isolated ~/.ssh/config.
    if std::env::var_os("RUSTUP_HOME").is_none()
        && let Ok(real_home) = std::env::var("HOME")
    {
        cmd.env("RUSTUP_HOME", PathBuf::from(&real_home).join(".rustup"));
    }
    if std::env::var_os("CARGO_HOME").is_none()
        && let Ok(real_home) = std::env::var("HOME")
    {
        cmd.env("CARGO_HOME", PathBuf::from(&real_home).join(".cargo"));
    }
    cmd.arg("exec")
        .args(exec_args)
        .current_dir(work_dir)
        .env("RCH_SOCKET_PATH", socket_path)
        .env("RCH_NO_SELF_HEALING", "1")
        .env("RCH_HOOK_STARTS_DAEMON", "0")
        .env("RCH_REQUIRE_REMOTE", "0")
        .env("RCH_DISABLE_CONFIG_CACHE", "1")
        .env("RCH_CONFIG_DIR", &config_dir)
        .env("XDG_CONFIG_HOME", isolated_root)
        .env("XDG_STATE_HOME", &state_dir)
        .env("RCH_STATE_HOME", &state_dir)
        .env("XDG_CACHE_HOME", &cache_dir)
        .env("CARGO_TARGET_DIR", &target_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    for (key, val) in extra_env {
        cmd.env(key, val);
    }

    cmd.output()
}

/// Assert that hook stdout represents a fail-open allow (empty passthrough or non-denying JSON).
fn assert_hook_failed_open(
    harness: &TestHarness,
    output: &Output,
    context: &str,
) -> HarnessResult<()> {
    let exit_code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    harness.assert(
        output.status.success(),
        &format!(
            "{context}: hook must exit 0 on fail-open, got {exit_code}; stdout={stdout:?}; stderr={stderr:?}"
        ),
    )?;

    let trimmed = stdout.trim();
    if !trimmed.is_empty() {
        let parsed: Value = serde_json::from_str(trimmed).unwrap_or_else(|e| {
            panic!("{context}: non-empty hook stdout must be valid JSON ({e}): {trimmed}")
        });
        let decision = parsed
            .pointer("/hookSpecificOutput/permissionDecision")
            .and_then(|v| v.as_str());
        harness.assert(
            decision != Some("deny"),
            &format!("{context}: hook must NOT deny on fail-open; stdout={trimmed}"),
        )?;
        harness.assert(
            parsed.get("decision").and_then(|v| v.as_str()) != Some("block"),
            &format!("{context}: hook must NOT block on fail-open; stdout={trimmed}"),
        )?;
    }
    Ok(())
}

/// Send a request to the daemon via Unix socket with an explicit read/write timeout.
fn send_request_with_timeout(
    socket_path: &Path,
    request: &str,
    timeout: Duration,
) -> std::io::Result<String> {
    let mut stream = UnixStream::connect(socket_path)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    writeln!(stream, "{request}")?;
    stream.flush()?;

    let reader = BufReader::new(&stream);
    let mut response = String::new();
    let mut in_body = false;

    for line in reader.lines() {
        let line = line?;
        if in_body {
            response.push_str(&line);
            response.push('\n');
        } else if line.is_empty() {
            in_body = true;
        }
    }

    Ok(response.trim().to_string())
}

/// Send a request to the daemon via Unix socket with a 5s timeout.
fn send_request(socket_path: &Path, request: &str) -> std::io::Result<String> {
    send_request_with_timeout(socket_path, request, Duration::from_secs(5))
}

/// Fetch and parse a JSON endpoint from the daemon Unix socket.
fn fetch_json(socket_path: &Path, request: &str) -> HarnessResult<Value> {
    let body = send_request(socket_path, request).map_err(HarnessError::Io)?;
    serde_json::from_str(&body).map_err(|e| {
        HarnessError::AssertionFailed(format!("Invalid JSON from `{request}` ({e}): {body}"))
    })
}

/// RAII-managed `rchd` child process that guarantees `SIGCONT` + `SIGKILL` + reap on `Drop`,
/// even when a test panics while the daemon is `SIGSTOP`ped.
struct ManagedDaemon {
    child: Child,
    socket_path: PathBuf,
    paused: bool,
    reaped: bool,
}

impl ManagedDaemon {
    fn spawn(
        workers_config: &Path,
        socket_path: &Path,
        isolated_root: &Path,
        extra_env: &[(&str, &str)],
    ) -> HarnessResult<Self> {
        let config_dir = isolated_root.join("rch");
        let state_dir = isolated_root.join("state");
        let cache_dir = isolated_root.join("cache");
        std::fs::create_dir_all(&config_dir).map_err(HarnessError::Io)?;
        std::fs::create_dir_all(&state_dir).map_err(HarnessError::Io)?;
        std::fs::create_dir_all(&cache_dir).map_err(HarnessError::Io)?;

        // Fast health-check intervals so unreachable/mock workers converge in ~1-2s.
        std::fs::write(
            config_dir.join("daemon.toml"),
            "health_check_interval_secs = 1\nworker_timeout_secs = 2\n",
        )
        .map_err(HarnessError::Io)?;

        let rchd_bin = rchd_binary_path();
        if !rchd_bin.is_file() {
            return Err(HarnessError::SetupFailed(format!(
                "rchd binary not found at {} (run `cargo build --locked -p rch -p rchd` first)",
                rchd_bin.display()
            )));
        }

        let mut cmd = Command::new(&rchd_bin);
        cmd.args([
            "--workers-config",
            &workers_config.to_string_lossy(),
            "--socket",
            &socket_path.to_string_lossy(),
            "--metrics-port",
            "0",
            "--foreground",
        ])
        .env("RCH_CONFIG_DIR", &config_dir)
        .env("XDG_CONFIG_HOME", isolated_root)
        .env("XDG_STATE_HOME", &state_dir)
        .env("RCH_STATE_HOME", &state_dir)
        .env("XDG_CACHE_HOME", &cache_dir)
        .env("RCH_DISABLE_CONFIG_CACHE", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

        for (key, val) in extra_env {
            cmd.env(key, val);
        }

        let child = cmd.spawn().map_err(HarnessError::Io)?;
        Ok(Self {
            child,
            socket_path: socket_path.to_path_buf(),
            paused: false,
            reaped: false,
        })
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn wait_ready(&mut self, timeout: Duration) -> HarnessResult<()> {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if let Ok(Some(status)) = self.child.try_wait() {
                self.reaped = true;
                return Err(HarnessError::SetupFailed(format!(
                    "rchd exited prematurely with {status} before socket became ready"
                )));
            }
            if self.socket_path.exists()
                && send_request_with_timeout(
                    &self.socket_path,
                    "GET /health",
                    Duration::from_millis(500),
                )
                .is_ok()
            {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(HarnessError::Timeout(timeout))
    }

    fn send_signal(&self, sig: &str) -> std::io::Result<()> {
        let status = Command::new("kill")
            .args([sig, &self.pid().to_string()])
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(std::io::Error::other(format!(
                "kill {sig} {} failed with {status}",
                self.pid()
            )))
        }
    }

    fn suspend(&mut self) -> HarnessResult<()> {
        self.send_signal("-STOP").map_err(HarnessError::Io)?;
        self.paused = true;
        Ok(())
    }

    fn resume(&mut self) -> HarnessResult<()> {
        if self.paused {
            self.send_signal("-CONT").map_err(HarnessError::Io)?;
            self.paused = false;
        }
        Ok(())
    }

    fn shutdown_and_reap(&mut self) -> HarnessResult<bool> {
        if self.reaped {
            return Ok(true);
        }
        let _ = self.resume();
        // Send SIGTERM so rchd runs its graceful shutdown handler and unlinks
        // its Unix socket cleanly without requiring a fenced maintenance token.
        let _ = self.send_signal("-TERM");
        let term_deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < term_deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                self.reaped = true;
                return Ok(true);
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        let _ = self.child.kill();
        let _ = self.child.wait();
        self.reaped = true;
        Ok(true)
    }
}

impl Drop for ManagedDaemon {
    fn drop(&mut self) {
        if !self.reaped {
            if self.paused {
                let _ = self.send_signal("-CONT");
                self.paused = false;
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.reaped = true;
        }
    }
}

// =============================================================================
// Daemon Unavailable Tests
// =============================================================================

/// Test 1: Daemon Not Running
///
/// Scenario: No daemon process is running, socket doesn't exist
/// Expected: Hook detects missing daemon and allows local execution
/// Verify: Compilation proceeds locally, no crash or hang
#[test]
fn test_failopen_daemon_not_running() -> HarnessResult<()> {
    let logger = TestLoggerBuilder::new("test_failopen_daemon_not_running")
        .print_realtime(true)
        .build();

    let harness = TestHarnessBuilder::new("failopen_daemon_not_running")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rch_binary(rch_binary_path())
        .rchd_binary(rchd_binary_path())
        .build()?;

    let socket_path = harness.socket_path("nonexistent.sock");
    harness.assert(!socket_path.exists(), "Socket should not exist initially")?;

    let connect_result = UnixStream::connect(&socket_path);
    harness.assert(
        connect_result.is_err(),
        "Connection to non-existent socket should fail",
    )?;
    if let Err(e) = connect_result {
        let expected_errors = [
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::ConnectionRefused,
        ];
        harness.assert(
            expected_errors.contains(&e.kind()),
            &format!(
                "Error should be NotFound or ConnectionRefused, got {:?}",
                e.kind()
            ),
        )?;
    }

    let isolated_root = harness.test_dir().join("isolated_xdg_config");
    std::fs::create_dir_all(&isolated_root).map_err(HarnessError::Io)?;
    let hook_payload = r#"{"tool_name":"Bash","tool_input":{"command":"cargo check"}}"#;
    let start = Instant::now();
    let hook_output =
        run_rch_hook(&socket_path, &isolated_root, hook_payload).map_err(HarnessError::Io)?;
    let elapsed_ms = start.elapsed().as_millis() as u64;

    assert_hook_failed_open(
        &harness,
        &hook_output,
        "compilation command with daemon not running",
    )?;

    emit_failopen_jsonl(
        &logger,
        "test_failopen_daemon_not_running",
        "daemon_not_running",
        hook_output.status.code().unwrap_or(-1),
        hook_output.stdout.len(),
        elapsed_ms,
        true,
    );

    harness.mark_passed();
    Ok(())
}

/// Test 2: Socket File Missing (stale reference with workers configured)
///
/// Scenario: Workers config exists, `RCH_SOCKET_PATH` points to a nonexistent socket.
/// Expected: Real `rch` (and `rch-hook` when present) fails open quickly; `rch exec` falls
/// back locally while `rch exec --require-remote` refuses (negative control).
#[test]
fn test_failopen_socket_missing() -> HarnessResult<()> {
    let logger = TestLoggerBuilder::new("test_failopen_socket_missing")
        .print_realtime(true)
        .build();

    let harness = TestHarnessBuilder::new("failopen_socket_missing")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rch_binary(rch_binary_path())
        .rchd_binary(rchd_binary_path())
        .build()?;

    let isolated_root = harness.test_dir().join("isolated_socket_missing");
    let config_dir = isolated_root.join("rch");
    let work_dir = harness.test_dir().join("probe_crate");
    std::fs::create_dir_all(&config_dir).map_err(HarnessError::Io)?;
    create_minimal_rust_project(&work_dir).map_err(HarnessError::Io)?;

    let workers_config = r#"
[[workers]]
id = "phantom-worker"
host = "192.0.2.200"
user = "builder"
total_slots = 8
"#;
    std::fs::write(config_dir.join("workers.toml"), workers_config).map_err(HarnessError::Io)?;

    let socket_path = harness.socket_path("stale.sock");
    harness.assert(!socket_path.exists(), "Stale socket path must not exist")?;

    let hook_payload = r#"{"tool_name":"Bash","tool_input":{"command":"cargo check"}}"#;
    let start = Instant::now();
    let rch_hook_out = run_hook_binary(
        &rch_binary_path(),
        &socket_path,
        &isolated_root,
        &work_dir,
        hook_payload,
        &[],
    )
    .map_err(HarnessError::Io)?;
    let elapsed_ms = start.elapsed().as_millis() as u64;

    assert_hook_failed_open(&harness, &rch_hook_out, "rch hook with missing socket file")?;
    harness.assert(
        elapsed_ms < 5_000,
        &format!("rch hook should fail open quickly (<5000ms), took {elapsed_ms}ms"),
    )?;

    // Also exercise the lightweight `rch-hook` binary when built alongside `rch`.
    if let Some(hook_bin) = rch_hook_binary_path() {
        let hook_start = Instant::now();
        let hook_out = run_hook_binary(
            &hook_bin,
            &socket_path,
            &isolated_root,
            &work_dir,
            hook_payload,
            &[],
        )
        .map_err(HarnessError::Io)?;
        let hook_ms = hook_start.elapsed().as_millis() as u64;
        assert_hook_failed_open(
            &harness,
            &hook_out,
            "rch-hook binary with missing socket file",
        )?;
        harness.assert(
            hook_ms < 5_000,
            &format!("rch-hook should fail open quickly (<5000ms), took {hook_ms}ms"),
        )?;
    }

    // Positive control: `rch exec` falls back locally and compiles cleanly.
    let exec_failopen = run_rch_exec(
        &socket_path,
        &isolated_root,
        &work_dir,
        &["--", "cargo", "check", "--offline"],
        &[],
    )
    .map_err(HarnessError::Io)?;
    harness.assert(
        exec_failopen.status.success(),
        &format!(
            "rch exec should fall back locally when socket is missing; exit={:?}; stderr={}",
            exec_failopen.status.code(),
            String::from_utf8_lossy(&exec_failopen.stderr)
        ),
    )?;

    // Planted negative control: `--require-remote` MUST refuse local fallback.
    let exec_strict = run_rch_exec(
        &socket_path,
        &isolated_root,
        &work_dir,
        &["--require-remote", "--", "cargo", "check", "--offline"],
        &[],
    )
    .map_err(HarnessError::Io)?;
    harness.assert(
        !exec_strict.status.success(),
        "rch exec --require-remote MUST fail when daemon socket is missing",
    )?;

    emit_failopen_jsonl(
        &logger,
        "test_failopen_socket_missing",
        "socket_missing",
        rch_hook_out.status.code().unwrap_or(-1),
        rch_hook_out.stdout.len(),
        elapsed_ms,
        true,
    );

    harness.mark_passed();
    Ok(())
}

/// Test 3: Daemon Started But Unresponsive (real SIGSTOP timeout)
///
/// Scenario: Daemon socket exists, daemon is paused via SIGSTOP (Drop guard guarantees SIGCONT+reap).
/// Expected: Raw socket request times out; real `rch` hook and `rch exec` time out cleanly and
/// fail open without wedging; after SIGCONT, daemon recovers and shuts down cleanly.
#[test]
fn test_failopen_daemon_timeout() -> HarnessResult<()> {
    let logger = TestLoggerBuilder::new("test_failopen_daemon_timeout")
        .print_realtime(true)
        .build();

    let harness = TestHarnessBuilder::new("failopen_daemon_timeout")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rch_binary(rch_binary_path())
        .rchd_binary(rchd_binary_path())
        .build()?;

    let isolated_root = harness.test_dir().join("isolated_timeout");
    let work_dir = harness.test_dir().join("probe_crate");
    create_minimal_rust_project(&work_dir).map_err(HarnessError::Io)?;

    let workers_path = harness.create_workers_config(
        r#"
[[workers]]
id = "timeout-worker"
host = "192.0.2.10"
user = "builder"
total_slots = 4
"#,
    )?;

    let socket_path = harness.socket_path("rchd.sock");
    let mut daemon = ManagedDaemon::spawn(&workers_path, &socket_path, &isolated_root, &[])?;
    daemon.wait_ready(Duration::from_secs(10))?;

    let health_before = fetch_json(&socket_path, "GET /health")?;
    harness.assert(
        health_before
            .get("status")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()),
        &format!("Healthy daemon must report status JSON, got: {health_before}"),
    )?;

    // Fault injection: freeze rchd with SIGSTOP so its listening socket stops answering.
    daemon.suspend()?;
    std::thread::sleep(Duration::from_millis(50));

    let stalled_probe =
        send_request_with_timeout(&socket_path, "GET /health", Duration::from_millis(250));
    harness.assert(
        stalled_probe.is_err(),
        "GET /health MUST time out while rchd is SIGSTOPped",
    )?;

    let timeout_env = [
        ("RCH_DAEMON_TIMEOUT_MS", "400"),
        ("RCH_DAEMON_RESPONSE_TIMEOUT_SECS", "1"),
        ("RCH_QUEUE_WHEN_BUSY", "0"),
    ];

    // Real `rch` hook must time out and fail open within bounded latency.
    let hook_payload = r#"{"tool_name":"Bash","tool_input":{"command":"cargo build"}}"#;
    let hook_start = Instant::now();
    let hook_out = run_hook_binary(
        &rch_binary_path(),
        &socket_path,
        &isolated_root,
        &work_dir,
        hook_payload,
        &timeout_env,
    )
    .map_err(HarnessError::Io)?;
    let elapsed_ms = hook_start.elapsed().as_millis() as u64;

    assert_hook_failed_open(&harness, &hook_out, "rch hook against SIGSTOPped rchd")?;
    harness.assert(
        elapsed_ms < 15_000,
        &format!("rch hook must not wedge against SIGSTOPped daemon (took {elapsed_ms}ms)"),
    )?;

    // Real `rch exec` must ALSO bound its wait on the hung daemon rather than wedging.
    // Because the Unix socket accepted the connection before `SIGSTOP` stalled the response,
    // `rch exec` intentionally refuses blind local replay ("selection remains unconfirmed")
    // after `RCH_DAEMON_RESPONSE_TIMEOUT_SECS=1` so an in-flight lease cannot double-execute.
    let exec_start = Instant::now();
    let exec_out = run_rch_exec(
        &socket_path,
        &isolated_root,
        &work_dir,
        &["--", "cargo", "check", "--offline"],
        &timeout_env,
    )
    .map_err(HarnessError::Io)?;
    let exec_ms = exec_start.elapsed().as_millis() as u64;
    let exec_stderr = String::from_utf8_lossy(&exec_out.stderr);
    harness.assert(
        !exec_out.status.success()
            && exec_stderr.contains("Daemon response timed out")
            && exec_stderr.contains("selection remains unconfirmed"),
        &format!(
            "rch exec against SIGSTOPped daemon must fail cleanly on unconfirmed selection timeout (took {exec_ms}ms); exit={:?}; stderr={exec_stderr}",
            exec_out.status.code()
        ),
    )?;
    harness.assert(
        exec_ms < 30_000,
        &format!(
            "rch exec against SIGSTOPped daemon must not wedge (<30000ms), took {exec_ms}ms; stderr={exec_stderr}"
        ),
    )?;

    // Resume rchd and verify recovery before clean shutdown + reap.
    daemon.resume()?;
    harness.wait_for(
        "resumed rchd health recovery",
        Duration::from_secs(5),
        Duration::from_millis(100),
        || send_request(&socket_path, "GET /health").is_ok(),
    )?;
    let reaped = daemon.shutdown_and_reap()?;

    emit_failopen_jsonl(
        &logger,
        "test_failopen_daemon_timeout",
        "daemon_sigstop_timeout",
        hook_out.status.code().unwrap_or(-1),
        hook_out.stdout.len(),
        elapsed_ms,
        reaped,
    );

    harness.mark_passed();
    Ok(())
}

// =============================================================================
// Worker Unavailable Tests
// =============================================================================

/// Test 4: All Workers Offline
///
/// Scenario: All configured workers are unreachable (RFC 5737 TEST-NET addresses).
/// Expected: Daemon `/status` parses 2 workers, `/select-worker` returns no worker once
/// probed unreachable, real `rch` hook and `rch exec` fail open while `--require-remote` refuses.
#[test]
fn test_failopen_all_workers_offline() -> HarnessResult<()> {
    let logger = TestLoggerBuilder::new("test_failopen_all_workers_offline")
        .print_realtime(true)
        .build();

    let harness = TestHarnessBuilder::new("failopen_all_workers_offline")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rch_binary(rch_binary_path())
        .rchd_binary(rchd_binary_path())
        .build()?;

    let isolated_root = harness.test_dir().join("isolated_offline");
    let work_dir = harness.test_dir().join("probe_crate");
    create_minimal_rust_project(&work_dir).map_err(HarnessError::Io)?;

    let workers_path = harness.create_workers_config(
        r#"
[[workers]]
id = "unreachable-worker-1"
host = "192.0.2.1"
user = "builder"
total_slots = 8

[[workers]]
id = "unreachable-worker-2"
host = "198.51.100.1"
user = "builder"
total_slots = 8
"#,
    )?;

    let socket_path = harness.socket_path("rchd.sock");
    let mut daemon = ManagedDaemon::spawn(
        &workers_path,
        &socket_path,
        &isolated_root,
        &[("RCH_MOCK_SSH", "0")],
    )?;
    daemon.wait_ready(Duration::from_secs(10))?;

    // Wait for health monitor to mark both RFC 5737 workers non-healthy (timeout=2s in daemon.toml).
    harness.wait_for(
        "both unreachable workers to fail initial health check",
        Duration::from_secs(15),
        Duration::from_millis(200),
        || {
            fetch_json(&socket_path, "GET /status")
                .ok()
                .and_then(|v| v.get("workers").and_then(Value::as_array).cloned())
                .is_some_and(|workers| {
                    workers.len() == 2
                        && workers
                            .iter()
                            .all(|w| w.get("status").and_then(Value::as_str) != Some("healthy"))
                })
        },
    )?;

    let status_json = fetch_json(&socket_path, "GET /status")?;
    let workers = status_json
        .get("workers")
        .and_then(Value::as_array)
        .expect("/status must contain workers array");
    harness.assert(
        workers.len() == 2,
        &format!("Expected 2 configured workers, got {}", workers.len()),
    )?;
    for w in workers {
        let status = w.get("status").and_then(Value::as_str).unwrap_or("");
        harness.assert(
            status != "healthy",
            &format!("Offline worker must not be healthy: {w}"),
        )?;
    }

    let select_json = fetch_json(
        &socket_path,
        "GET /select-worker?project=offline-test&cores=1",
    )?;
    harness.assert(
        select_json.get("worker").is_none_or(Value::is_null),
        &format!("select-worker must return no worker when all offline, got: {select_json}"),
    )?;

    let hook_payload = r#"{"tool_name":"Bash","tool_input":{"command":"cargo check"}}"#;
    let start = Instant::now();
    let hook_out = run_hook_binary(
        &rch_binary_path(),
        &socket_path,
        &isolated_root,
        &work_dir,
        hook_payload,
        &[("RCH_MOCK_SSH", "0"), ("RCH_QUEUE_WHEN_BUSY", "0")],
    )
    .map_err(HarnessError::Io)?;
    let elapsed_ms = start.elapsed().as_millis() as u64;
    assert_hook_failed_open(&harness, &hook_out, "rch hook with all workers offline")?;

    // Positive control: `rch exec` falls back locally.
    let exec_failopen = run_rch_exec(
        &socket_path,
        &isolated_root,
        &work_dir,
        &["--", "cargo", "check", "--offline"],
        &[("RCH_MOCK_SSH", "0"), ("RCH_QUEUE_WHEN_BUSY", "0")],
    )
    .map_err(HarnessError::Io)?;
    harness.assert(
        exec_failopen.status.success(),
        &format!(
            "rch exec should fail open locally when all workers are offline; exit={:?}; stderr={}",
            exec_failopen.status.code(),
            String::from_utf8_lossy(&exec_failopen.stderr)
        ),
    )?;

    // Planted negative control: `--require-remote` refuses local fallback.
    let exec_strict = run_rch_exec(
        &socket_path,
        &isolated_root,
        &work_dir,
        &["--require-remote", "--", "cargo", "check", "--offline"],
        &[("RCH_MOCK_SSH", "0"), ("RCH_QUEUE_WHEN_BUSY", "0")],
    )
    .map_err(HarnessError::Io)?;
    harness.assert(
        !exec_strict.status.success(),
        "rch exec --require-remote MUST refuse when all workers are offline",
    )?;

    let reaped = daemon.shutdown_and_reap()?;
    emit_failopen_jsonl(
        &logger,
        "test_failopen_all_workers_offline",
        "all_workers_offline",
        hook_out.status.code().unwrap_or(-1),
        hook_out.stdout.len(),
        elapsed_ms,
        reaped,
    );

    harness.mark_passed();
    Ok(())
}

/// Test 5: No Workers Configured
///
/// Scenario: Empty `workers.toml`.
/// Expected: Daemon reports 0 workers in `/status`, `/select-worker` returns `worker: null`,
/// real `rch` hook and `rch exec` fail open while `--require-remote` refuses.
#[test]
fn test_failopen_no_workers_configured() -> HarnessResult<()> {
    let logger = TestLoggerBuilder::new("test_failopen_no_workers_configured")
        .print_realtime(true)
        .build();

    let harness = TestHarnessBuilder::new("failopen_no_workers_configured")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rch_binary(rch_binary_path())
        .rchd_binary(rchd_binary_path())
        .build()?;

    let isolated_root = harness.test_dir().join("isolated_empty");
    let work_dir = harness.test_dir().join("probe_crate");
    create_minimal_rust_project(&work_dir).map_err(HarnessError::Io)?;

    let workers_path = harness.create_workers_config(
        "# No workers configured - all builds should fall back to local\n",
    )?;

    let socket_path = harness.socket_path("rchd.sock");
    let mut daemon = ManagedDaemon::spawn(&workers_path, &socket_path, &isolated_root, &[])?;
    daemon.wait_ready(Duration::from_secs(10))?;

    let status_json = fetch_json(&socket_path, "GET /status")?;
    let workers = status_json
        .get("workers")
        .and_then(Value::as_array)
        .expect("/status must contain workers array");
    harness.assert(
        workers.is_empty(),
        &format!("Expected 0 workers in /status, got: {workers:?}"),
    )?;
    let active_builds = status_json
        .get("active_builds")
        .and_then(Value::as_array)
        .expect("/status must contain active_builds array");
    harness.assert(active_builds.is_empty(), "Expected 0 active builds")?;

    let select_json = fetch_json(
        &socket_path,
        "GET /select-worker?project=empty-test&cores=1",
    )?;
    harness.assert(
        select_json.get("worker").is_none_or(Value::is_null),
        &format!("select-worker must return null worker with 0 configured, got: {select_json}"),
    )?;

    let hook_payload = r#"{"tool_name":"Bash","tool_input":{"command":"cargo check"}}"#;
    let start = Instant::now();
    let hook_out = run_hook_binary(
        &rch_binary_path(),
        &socket_path,
        &isolated_root,
        &work_dir,
        hook_payload,
        &[],
    )
    .map_err(HarnessError::Io)?;
    let elapsed_ms = start.elapsed().as_millis() as u64;
    assert_hook_failed_open(&harness, &hook_out, "rch hook with no workers configured")?;

    let exec_failopen = run_rch_exec(
        &socket_path,
        &isolated_root,
        &work_dir,
        &["--", "cargo", "check", "--offline"],
        &[],
    )
    .map_err(HarnessError::Io)?;
    harness.assert(
        exec_failopen.status.success(),
        &format!(
            "rch exec should fall back locally with 0 workers; exit={:?}; stderr={}",
            exec_failopen.status.code(),
            String::from_utf8_lossy(&exec_failopen.stderr)
        ),
    )?;

    let exec_strict = run_rch_exec(
        &socket_path,
        &isolated_root,
        &work_dir,
        &["--require-remote", "--", "cargo", "check", "--offline"],
        &[],
    )
    .map_err(HarnessError::Io)?;
    harness.assert(
        !exec_strict.status.success(),
        "rch exec --require-remote MUST refuse when 0 workers are configured",
    )?;

    let reaped = daemon.shutdown_and_reap()?;
    emit_failopen_jsonl(
        &logger,
        "test_failopen_no_workers_configured",
        "no_workers_configured",
        hook_out.status.code().unwrap_or(-1),
        hook_out.stdout.len(),
        elapsed_ms,
        reaped,
    );

    harness.mark_passed();
    Ok(())
}

/// Test 6: All Workers Busy (100% slot occupancy)
///
/// Scenario: A healthy mock worker with `total_slots = 1` has its single slot reserved via
/// `GET /select-worker?project=occupy&cores=1`.
/// Expected: `/status` reports `used_slots == 1`, a second `/select-worker` returns `worker: null`,
/// real `rch` hook and `rch exec` (with `RCH_QUEUE_WHEN_BUSY=0`) fail open, `--require-remote`
/// refuses, and `POST /release-worker` restores `used_slots == 0`.
#[test]
fn test_failopen_all_workers_busy() -> HarnessResult<()> {
    let logger = TestLoggerBuilder::new("test_failopen_all_workers_busy")
        .print_realtime(true)
        .build();

    let harness = TestHarnessBuilder::new("failopen_all_workers_busy")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rch_binary(rch_binary_path())
        .rchd_binary(rchd_binary_path())
        .build()?;

    let isolated_root = harness.test_dir().join("isolated_busy");
    let work_dir = harness.test_dir().join("probe_crate");
    create_minimal_rust_project(&work_dir).map_err(HarnessError::Io)?;

    let workers_path = harness.create_workers_config(
        r#"
[[workers]]
id = "limited-worker"
host = "mock://limited-worker"
user = "builder"
total_slots = 1
"#,
    )?;

    let mock_env = [
        ("RCH_MOCK_SSH", "1"),
        ("RCH_MOCK_SSH_STDOUT", "health_check"),
        ("RCH_QUEUE_WHEN_BUSY", "0"),
    ];

    let socket_path = harness.socket_path("rchd.sock");
    let mut daemon = ManagedDaemon::spawn(&workers_path, &socket_path, &isolated_root, &mock_env)?;
    daemon.wait_ready(Duration::from_secs(10))?;

    // Wait for mock worker to become healthy with 0 used slots.
    harness.wait_for(
        "limited-worker to become healthy",
        Duration::from_secs(10),
        Duration::from_millis(100),
        || {
            fetch_json(&socket_path, "GET /status")
                .ok()
                .and_then(|v| v.get("workers").and_then(Value::as_array).cloned())
                .is_some_and(|workers| {
                    workers.iter().any(|w| {
                        w.get("id").and_then(Value::as_str) == Some("limited-worker")
                            && w.get("status").and_then(Value::as_str) == Some("healthy")
                            && w.get("used_slots").and_then(Value::as_u64) == Some(0)
                    })
                })
        },
    )?;

    // Actually occupy 100% of the worker's capacity (1 of 1 slot).
    let occupy_resp = fetch_json(&socket_path, "GET /select-worker?project=occupy&cores=1")?;
    let selected_id = occupy_resp
        .pointer("/worker/id")
        .and_then(Value::as_str)
        .unwrap_or("");
    harness.assert(
        selected_id == "limited-worker",
        &format!("First reservation should select limited-worker, got: {occupy_resp}"),
    )?;
    let build_id = occupy_resp
        .get("build_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let busy_status = fetch_json(&socket_path, "GET /status")?;
    let busy_worker = busy_status
        .get("workers")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .expect("limited-worker must exist in /status");
    harness.assert(
        busy_worker.get("used_slots").and_then(Value::as_u64) == Some(1)
            && busy_worker.get("total_slots").and_then(Value::as_u64) == Some(1),
        &format!("Worker must show 1/1 slots occupied, got: {busy_worker}"),
    )?;

    // Second selection must find no available slots.
    let overflow_resp = fetch_json(&socket_path, "GET /select-worker?project=overflow&cores=1")?;
    harness.assert(
        overflow_resp.get("worker").is_none_or(Value::is_null),
        &format!("Second selection must return null worker when 100% busy, got: {overflow_resp}"),
    )?;

    // Real `rch` hook must allow without blocking.
    let hook_payload = r#"{"tool_name":"Bash","tool_input":{"command":"cargo check"}}"#;
    let start = Instant::now();
    let hook_out = run_hook_binary(
        &rch_binary_path(),
        &socket_path,
        &isolated_root,
        &work_dir,
        hook_payload,
        &mock_env,
    )
    .map_err(HarnessError::Io)?;
    let elapsed_ms = start.elapsed().as_millis() as u64;
    assert_hook_failed_open(
        &harness,
        &hook_out,
        "rch hook when all worker slots are busy",
    )?;

    // Positive control: `rch exec` falls back locally while all slots are busy.
    let exec_failopen = run_rch_exec(
        &socket_path,
        &isolated_root,
        &work_dir,
        &["--", "cargo", "check", "--offline"],
        &mock_env,
    )
    .map_err(HarnessError::Io)?;
    harness.assert(
        exec_failopen.status.success(),
        &format!(
            "rch exec should fail open locally when all worker slots are busy; exit={:?}; stderr={}",
            exec_failopen.status.code(),
            String::from_utf8_lossy(&exec_failopen.stderr)
        ),
    )?;

    // Planted negative control: `--require-remote` refuses local fallback when busy and non-queuing.
    let exec_strict = run_rch_exec(
        &socket_path,
        &isolated_root,
        &work_dir,
        &["--require-remote", "--", "cargo", "check", "--offline"],
        &mock_env,
    )
    .map_err(HarnessError::Io)?;
    harness.assert(
        !exec_strict.status.success(),
        "rch exec --require-remote MUST refuse when all worker slots are busy and queue_when_busy=0",
    )?;

    // Release the occupied slot and verify capacity returns cleanly to 0 used.
    let release_req = if build_id > 0 {
        format!(
            "POST /release-worker?worker=limited-worker&slots=1&build_id={build_id}&exit_code=0"
        )
    } else {
        "POST /release-worker?worker=limited-worker&slots=1".to_string()
    };
    send_request(&socket_path, &release_req).map_err(HarnessError::Io)?;
    let after_release = fetch_json(&socket_path, "GET /status")?;
    let released_used = after_release
        .pointer("/workers/0/used_slots")
        .and_then(Value::as_u64);
    harness.assert(
        released_used == Some(0),
        &format!("Slot release must restore used_slots=0, got: {after_release}"),
    )?;

    let reaped = daemon.shutdown_and_reap()?;
    emit_failopen_jsonl(
        &logger,
        "test_failopen_all_workers_busy",
        "all_workers_busy",
        hook_out.status.code().unwrap_or(-1),
        hook_out.stdout.len(),
        elapsed_ms,
        reaped,
    );

    harness.mark_passed();
    Ok(())
}

// =============================================================================
// Network & Transfer Error Tests
// =============================================================================

/// Test 7: SSH Connection Refused
///
/// Scenario: Worker targets `127.0.0.1` on an explicitly closed local TCP port via isolated
/// `HOME/.ssh/config` (never port 22).
/// Expected: Daemon marks worker non-healthy with connection failure, real `rch exec` falls back
/// locally (exit 0), and `rch exec --require-remote` refuses (planted negative control).
#[test]
fn test_failopen_ssh_connection_refused() -> HarnessResult<()> {
    let logger = TestLoggerBuilder::new("test_failopen_ssh_connection_refused")
        .print_realtime(true)
        .build();

    let harness = TestHarnessBuilder::new("failopen_ssh_refused")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rch_binary(rch_binary_path())
        .rchd_binary(rchd_binary_path())
        .build()?;

    let isolated_root = harness.test_dir().join("isolated_ssh_refused");
    let fake_home = harness.test_dir().join("fake_home");
    let ssh_dir = fake_home.join(".ssh");
    let work_dir = harness.test_dir().join("probe_crate");
    std::fs::create_dir_all(&ssh_dir).map_err(HarnessError::Io)?;
    std::fs::set_permissions(&ssh_dir, std::fs::Permissions::from_mode(0o700))
        .map_err(HarnessError::Io)?;
    create_minimal_rust_project(&work_dir).map_err(HarnessError::Io)?;

    // Allocate an ephemeral localhost port and drop the listener immediately so TCP returns ECONNREFUSED.
    let closed_port = {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(HarnessError::Io)?;
        listener.local_addr().map_err(HarnessError::Io)?.port()
    };

    let ssh_config_path = ssh_dir.join("config");
    std::fs::write(
        &ssh_config_path,
        format!(
            "Host ssh-refused-local\n  HostName 127.0.0.1\n  Port {closed_port}\n  BatchMode yes\n  ConnectTimeout 2\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n"
        ),
    )
    .map_err(HarnessError::Io)?;
    std::fs::set_permissions(&ssh_config_path, std::fs::Permissions::from_mode(0o600))
        .map_err(HarnessError::Io)?;

    let workers_path = harness.create_workers_config(
        r#"
[[workers]]
id = "ssh-refused-worker"
host = "ssh-refused-local"
user = "nobody"
total_slots = 4
"#,
    )?;

    let fake_home_str = fake_home.to_string_lossy().to_string();
    let ssh_env = [
        ("HOME", fake_home_str.as_str()),
        ("RCH_MOCK_SSH", "0"),
        ("RCH_QUEUE_WHEN_BUSY", "0"),
    ];

    let socket_path = harness.socket_path("rchd.sock");
    let mut daemon = ManagedDaemon::spawn(&workers_path, &socket_path, &isolated_root, &ssh_env)?;
    daemon.wait_ready(Duration::from_secs(10))?;

    // Wait for real SSH probe to hit ECONNREFUSED and mark worker unreachable / failed.
    harness.wait_for(
        "ssh-refused-worker to fail health probe against closed port",
        Duration::from_secs(15),
        Duration::from_millis(200),
        || {
            fetch_json(&socket_path, "GET /status")
                .ok()
                .and_then(|v| v.pointer("/workers/0").cloned())
                .is_some_and(|w| {
                    w.get("status").and_then(Value::as_str) != Some("healthy")
                        && w.get("consecutive_failures")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                            >= 1
                })
        },
    )?;

    let status_json = fetch_json(&socket_path, "GET /status")?;
    let worker = status_json
        .pointer("/workers/0")
        .expect("ssh-refused-worker must appear in /status");
    harness.assert(
        worker.get("status").and_then(Value::as_str) != Some("healthy"),
        &format!("Worker hitting closed port {closed_port} must not be healthy: {worker}"),
    )?;

    // Positive control: `rch exec` falls back locally and compiles cleanly.
    let start = Instant::now();
    let exec_failopen = run_rch_exec(
        &socket_path,
        &isolated_root,
        &work_dir,
        &["--", "cargo", "check", "--offline"],
        &ssh_env,
    )
    .map_err(HarnessError::Io)?;
    let elapsed_ms = start.elapsed().as_millis() as u64;
    harness.assert(
        exec_failopen.status.success(),
        &format!(
            "rch exec should fail open locally when SSH refuses connection; exit={:?}; stderr={}",
            exec_failopen.status.code(),
            String::from_utf8_lossy(&exec_failopen.stderr)
        ),
    )?;

    // Planted negative control: `rch exec --require-remote` MUST refuse.
    let exec_strict = run_rch_exec(
        &socket_path,
        &isolated_root,
        &work_dir,
        &["--require-remote", "--", "cargo", "check", "--offline"],
        &ssh_env,
    )
    .map_err(HarnessError::Io)?;
    harness.assert(
        !exec_strict.status.success(),
        "rch exec --require-remote MUST fail when worker SSH refuses connection",
    )?;

    let reaped = daemon.shutdown_and_reap()?;
    emit_failopen_jsonl(
        &logger,
        "test_failopen_ssh_connection_refused",
        "ssh_connection_refused",
        exec_failopen.status.code().unwrap_or(-1),
        exec_failopen.stdout.len(),
        elapsed_ms,
        reaped,
    );

    harness.mark_passed();
    Ok(())
}

/// Test 8: Transfer Failure (real pre-launch sync failure via mock rsync)
///
/// Scenario: Daemon has a healthy mock worker (`mock://transfer-fail`), so `rch exec` selects it
/// and enters the transfer pipeline, where `RCH_MOCK_RSYNC_FAIL_SYNC=1` triggers a real upload
/// failure before remote execution starts.
/// Expected: Default `rch exec` releases the reserved slot and falls back locally (exit 0);
/// `rch exec --require-remote` refuses (non-zero exit) and ALSO leaks zero slots.
#[test]
fn test_failopen_transfer_failure() -> HarnessResult<()> {
    let logger = TestLoggerBuilder::new("test_failopen_transfer_failure")
        .print_realtime(true)
        .build();

    let harness = TestHarnessBuilder::new("failopen_transfer_failure")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rch_binary(rch_binary_path())
        .rchd_binary(rchd_binary_path())
        .build()?;

    let isolated_root = harness.test_dir().join("isolated_transfer_fail");
    let work_dir = harness.test_dir().join("probe_crate");
    create_minimal_rust_project(&work_dir).map_err(HarnessError::Io)?;

    let workers_path = harness.create_workers_config(
        r#"
[[workers]]
id = "transfer-fail-worker"
host = "mock://transfer-fail"
user = "builder"
total_slots = 4
"#,
    )?;

    let daemon_env = [
        ("RCH_MOCK_SSH", "1"),
        ("RCH_MOCK_SSH_STDOUT", "health_check"),
    ];

    let socket_path = harness.socket_path("rchd.sock");
    let mut daemon =
        ManagedDaemon::spawn(&workers_path, &socket_path, &isolated_root, &daemon_env)?;
    daemon.wait_ready(Duration::from_secs(10))?;

    // Wait for mock worker to become healthy so `rch exec` actually selects it and enters sync.
    harness.wait_for(
        "transfer-fail-worker to become healthy",
        Duration::from_secs(10),
        Duration::from_millis(100),
        || {
            fetch_json(&socket_path, "GET /status")
                .ok()
                .and_then(|v| {
                    v.pointer("/workers/0/status")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .as_deref()
                == Some("healthy")
        },
    )?;

    let transfer_fail_env = [
        ("RCH_MOCK_SSH", "1"),
        ("RCH_MOCK_SSH_STDOUT", "health_check"),
        ("RCH_MOCK_RSYNC_FAIL_SYNC", "1"),
        ("RCH_QUEUE_WHEN_BUSY", "0"),
    ];

    // Positive control: pre-launch sync failure fails open to local execution and releases slots.
    let start = Instant::now();
    let exec_failopen = run_rch_exec(
        &socket_path,
        &isolated_root,
        &work_dir,
        &["--", "cargo", "check", "--offline"],
        &transfer_fail_env,
    )
    .map_err(HarnessError::Io)?;
    let elapsed_ms = start.elapsed().as_millis() as u64;
    harness.assert(
        exec_failopen.status.success(),
        &format!(
            "rch exec should fall back locally after pre-launch sync failure; exit={:?}; stderr={}",
            exec_failopen.status.code(),
            String::from_utf8_lossy(&exec_failopen.stderr)
        ),
    )?;

    // Verify zero leaked slot reservations or stuck active builds after sync failure.
    let status_after_failopen = fetch_json(&socket_path, "GET /status")?;
    harness.assert(
        status_after_failopen
            .pointer("/workers/0/used_slots")
            .and_then(Value::as_u64)
            == Some(0),
        &format!(
            "Sync failure fail-open must release reserved slots, got: {status_after_failopen}"
        ),
    )?;
    harness.assert(
        status_after_failopen
            .get("active_builds")
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty),
        &format!(
            "Sync failure fail-open must leave no stuck active_builds, got: {status_after_failopen}"
        ),
    )?;

    // Planted negative control: `--require-remote` MUST refuse local fallback on sync failure
    // and still release any reserved slots cleanly.
    let exec_strict = run_rch_exec(
        &socket_path,
        &isolated_root,
        &work_dir,
        &["--require-remote", "--", "cargo", "check", "--offline"],
        &transfer_fail_env,
    )
    .map_err(HarnessError::Io)?;
    harness.assert(
        !exec_strict.status.success(),
        "rch exec --require-remote MUST fail when remote sync fails",
    )?;

    let status_after_strict = fetch_json(&socket_path, "GET /status")?;
    harness.assert(
        status_after_strict
            .pointer("/workers/0/used_slots")
            .and_then(Value::as_u64)
            == Some(0),
        &format!(
            "Strict sync failure refusal must release reserved slots, got: {status_after_strict}"
        ),
    )?;

    let reaped = daemon.shutdown_and_reap()?;
    emit_failopen_jsonl(
        &logger,
        "test_failopen_transfer_failure",
        "transfer_sync_failure",
        exec_failopen.status.code().unwrap_or(-1),
        exec_failopen.stdout.len(),
        elapsed_ms,
        reaped,
    );

    harness.mark_passed();
    Ok(())
}

// =============================================================================
// Integration Tests - Hook Behavior & Recovery
// =============================================================================

/// Test 9: Hook Graceful Degradation
///
/// Scenario: Verify the hook binary degrades gracefully across compilation without daemon,
/// non-compilation passthrough, and malformed JSON stdin.
#[test]
fn test_failopen_hook_graceful_degradation() -> HarnessResult<()> {
    let logger = TestLoggerBuilder::new("test_failopen_hook_graceful_degradation")
        .print_realtime(true)
        .build();

    let harness = TestHarnessBuilder::new("failopen_hook_graceful")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rch_binary(rch_binary_path())
        .rchd_binary(rchd_binary_path())
        .build()?;

    let socket_path = harness.socket_path("missing_degradation.sock");
    let isolated_config_home = harness.test_dir().join("isolated_xdg_config");
    std::fs::create_dir_all(&isolated_config_home).map_err(HarnessError::Io)?;

    let start = Instant::now();
    let compile_out = run_rch_hook(
        &socket_path,
        &isolated_config_home,
        r#"{"tool_name":"Bash","tool_input":{"command":"cargo build --lib"}}"#,
    )
    .map_err(HarnessError::Io)?;
    let elapsed_ms = start.elapsed().as_millis() as u64;
    assert_hook_failed_open(
        &harness,
        &compile_out,
        "compilation command without running daemon",
    )?;

    let non_compile_out = run_rch_hook(
        &socket_path,
        &isolated_config_home,
        r#"{"tool_name":"Bash","tool_input":{"command":"echo hello"}}"#,
    )
    .map_err(HarnessError::Io)?;
    assert_hook_failed_open(&harness, &non_compile_out, "non-compilation passthrough")?;
    harness.assert(
        String::from_utf8_lossy(&non_compile_out.stdout)
            .trim()
            .is_empty(),
        "Non-compilation hook passthrough should emit empty stdout",
    )?;

    let malformed_out = run_rch_hook(&socket_path, &isolated_config_home, "{not-valid-json")
        .map_err(HarnessError::Io)?;
    assert_hook_failed_open(&harness, &malformed_out, "malformed JSON stdin")?;

    emit_failopen_jsonl(
        &logger,
        "test_failopen_hook_graceful_degradation",
        "hook_graceful_degradation",
        compile_out.status.code().unwrap_or(-1),
        compile_out.stdout.len(),
        elapsed_ms,
        true,
    );

    harness.mark_passed();
    Ok(())
}

/// Test 10: Daemon Recovery After Restart
///
/// Scenario: Daemon is stopped via `/shutdown`, verified dead and socket removed,
/// hook fails open while stopped, then daemon is restarted and becomes healthy again.
#[test]
fn test_failopen_daemon_recovery() -> HarnessResult<()> {
    let logger = TestLoggerBuilder::new("test_failopen_daemon_recovery")
        .print_realtime(true)
        .build();

    let harness = TestHarnessBuilder::new("failopen_daemon_recovery")
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .rch_binary(rch_binary_path())
        .rchd_binary(rchd_binary_path())
        .build()?;

    let isolated_root = harness.test_dir().join("isolated_recovery");
    let workers_path = harness.create_workers_config(
        r#"
[[workers]]
id = "recovery-worker"
host = "192.0.2.100"
user = "builder"
total_slots = 4
"#,
    )?;

    let socket_path = harness.socket_path("rchd.sock");

    // Phase 1: Start daemon and verify initial health.
    let mut daemon1 = ManagedDaemon::spawn(&workers_path, &socket_path, &isolated_root, &[])?;
    daemon1.wait_ready(Duration::from_secs(10))?;
    let health1 = fetch_json(&socket_path, "GET /health")?;
    harness.assert(
        health1.get("status").is_some(),
        &format!("Initial health check must return status JSON, got: {health1}"),
    )?;

    // Phase 2: Stop daemon cleanly and confirm socket is removed.
    let reaped1 = daemon1.shutdown_and_reap()?;
    harness.assert(reaped1, "First daemon instance must be reaped")?;
    harness.wait_for(
        "daemon socket cleanup",
        Duration::from_secs(5),
        Duration::from_millis(100),
        || !socket_path.exists(),
    )?;

    // Phase 3: While daemon is stopped, socket fails and real hook fails open.
    harness.assert(
        send_request(&socket_path, "GET /health").is_err(),
        "Health check should fail after daemon stop",
    )?;
    let hook_start = Instant::now();
    let hook_out = run_rch_hook(
        &socket_path,
        &isolated_root,
        r#"{"tool_name":"Bash","tool_input":{"command":"cargo check"}}"#,
    )
    .map_err(HarnessError::Io)?;
    let elapsed_ms = hook_start.elapsed().as_millis() as u64;
    assert_hook_failed_open(&harness, &hook_out, "rch hook while daemon is stopped")?;

    // Phase 4: Restart daemon and verify recovery.
    let mut daemon2 = ManagedDaemon::spawn(&workers_path, &socket_path, &isolated_root, &[])?;
    daemon2.wait_ready(Duration::from_secs(10))?;
    let health2 = fetch_json(&socket_path, "GET /health")?;
    harness.assert(
        health2.get("status").is_some(),
        &format!("Restarted daemon must report healthy status JSON, got: {health2}"),
    )?;

    let reaped2 = daemon2.shutdown_and_reap()?;
    emit_failopen_jsonl(
        &logger,
        "test_failopen_daemon_recovery",
        "daemon_restart_recovery",
        hook_out.status.code().unwrap_or(-1),
        hook_out.stdout.len(),
        elapsed_ms,
        reaped1 && reaped2,
    );

    harness.mark_passed();
    Ok(())
}
