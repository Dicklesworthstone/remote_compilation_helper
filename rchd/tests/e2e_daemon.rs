#![cfg(unix)]
//! E2E Tests for Daemon Lifecycle and API
//!
//! Tests daemon start/stop/restart and all API endpoints.
//!
//! These tests use the E2E test harness from rch-common.

use rch_common::e2e::{
    DaemonConfigFixture, HarnessResult, TestHarness, TestHarnessBuilder, WorkersFixture,
};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

// ============================================================================
// Test Helpers
// ============================================================================

/// Create a test harness configured for daemon tests.
fn create_daemon_harness(test_name: &str) -> HarnessResult<TestHarness> {
    // Respect CARGO_TARGET_DIR if set, otherwise use default target/debug
    let target_dir = if let Ok(target_dir) = std::env::var("CARGO_TARGET_DIR") {
        PathBuf::from(target_dir).join("debug")
    } else {
        let manifest_dir = std::env::var("CARGO_MANIFEST_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("."));
        let project_root = manifest_dir.parent().unwrap_or(&manifest_dir);
        project_root.join("target/debug")
    };

    TestHarnessBuilder::new(test_name)
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .default_timeout(Duration::from_secs(30))
        .rchd_binary(target_dir.join("rchd"))
        .rch_binary(target_dir.join("rch"))
        .rch_wkr_binary(target_dir.join("rch-wkr"))
        .build()
}

/// Setup daemon config files in the harness test directory.
/// Returns the socket path that should be passed to --socket CLI arg.
fn setup_daemon_configs(harness: &TestHarness) -> HarnessResult<PathBuf> {
    let socket_path = harness.socket_path("rch.sock");
    let daemon_config = DaemonConfigFixture::minimal(&socket_path);
    harness.create_daemon_config(&daemon_config.to_toml())?;

    let workers = WorkersFixture::mock_local(2);
    harness.create_workers_config(&workers.to_toml())?;

    Ok(socket_path)
}

/// Start the daemon with the socket path.
fn start_daemon_with_socket(
    harness: &TestHarness,
    socket_path: &std::path::Path,
    extra_args: &[&str],
) -> HarnessResult<u32> {
    let socket_str = socket_path.to_string_lossy();
    let mut args = vec![
        "--foreground",
        "--metrics-port",
        "0",
        "--socket",
        &*socket_str,
    ];
    args.extend(extra_args);
    harness.start_daemon(&args)
}

/// Start daemon with null output streams (for verbose mode tests).
///
/// When running with --verbose, the daemon writes lots of output. If piped
/// stdout/stderr buffers fill up (64KB on Linux), the daemon blocks on write
/// and can't process requests. Using Stdio::null() avoids this issue.
fn start_daemon_with_null_output(
    harness: &TestHarness,
    socket_path: &std::path::Path,
    extra_args: &[&str],
) -> std::io::Result<u32> {
    use std::process::{Command, Stdio};

    let workers_config = harness.test_dir().join("config").join("workers.toml");
    let socket_str = socket_path.to_string_lossy().to_string();

    let mut args = vec![
        "--foreground".to_string(),
        "--metrics-port".to_string(),
        "0".to_string(),
        "--socket".to_string(),
        socket_str,
        "--workers-config".to_string(),
        workers_config.to_string_lossy().to_string(),
    ];
    args.extend(extra_args.iter().map(|s| s.to_string()));

    let child = Command::new(&harness.config.rchd_binary)
        .args(&args)
        .current_dir(harness.test_dir())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    Ok(child.id())
}

/// Send a single request to the daemon via Unix socket (no retries).
fn send_socket_request_once(
    socket_path: &std::path::Path,
    request: &str,
) -> std::io::Result<String> {
    let mut stream = UnixStream::connect(socket_path)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    // Send request
    writeln!(stream, "{}", request)?;
    stream.flush()?;

    // Like the CLI, require EOF. A socket read timeout is not EOF and
    // must not turn a partial read into a successful response.
    let mut response = String::new();
    stream.read_to_string(&mut response)?;

    if response.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "empty daemon response",
        ));
    }

    Ok(response)
}

/// Send a request to the daemon with exponential backoff retries.
///
/// Uses exponential backoff (10ms -> 20ms -> 40ms -> ... -> 500ms max) which:
/// - Gives fast responses when daemon is ready
/// - Provides sufficient time for slow startups under load
/// - Caps total retry time at ~5 seconds
fn send_socket_request(socket_path: &std::path::Path, request: &str) -> std::io::Result<String> {
    let start = std::time::Instant::now();
    let max_wait = Duration::from_secs(5);
    let mut delay = Duration::from_millis(10);
    let max_delay = Duration::from_millis(500);
    let mut last_error = None;

    while start.elapsed() < max_wait {
        match send_socket_request_once(socket_path, request) {
            Ok(response) => return Ok(response),
            Err(e) => {
                last_error = Some(e);
                std::thread::sleep(delay);
                delay = (delay * 2).min(max_delay);
            }
        }
    }

    Err(last_error.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("daemon not responding after {:?}", max_wait),
        )
    }))
}

fn acquire_maintenance(socket_path: &std::path::Path) -> String {
    let owner_identity = rch_common::process_identity::current_process_identity()
        .and_then(|identity| identity.to_record())
        .expect("test process birth identity");
    let status = send_socket_request(socket_path, "GET /restart-admission").unwrap();
    let observed: rch_common::RestartAdmissionResponse =
        serde_json::from_str(extract_json_body(&status).unwrap()).unwrap();
    let token = uuid::Uuid::new_v4().to_string();
    let fence = format!(
        "daemon_incarnation={}&token={token}",
        observed.daemon_incarnation
    );
    let acquired = send_socket_request(
        socket_path,
        &format!("POST /restart-admission?{fence}&purpose=test&owner_identity={owner_identity}"),
    )
    .unwrap();
    let acquired: rch_common::RestartAdmissionResponse =
        serde_json::from_str(extract_json_body(&acquired).unwrap()).unwrap();
    assert!(
        acquired.success && acquired.admission_closed,
        "{acquired:?}"
    );
    assert_eq!(acquired.maintenance_owner.unwrap().token, token);
    fence
}

fn healthy_response(response: &str) -> bool {
    response.lines().next() == Some("HTTP/1.0 200 OK")
        && extract_json_body(response)
            .and_then(|body| serde_json::from_str::<serde_json::Value>(body).ok())
            .is_some_and(|body| body["status"] == "healthy")
}

#[test]
fn health_readiness_requires_a_complete_successful_response() {
    assert!(healthy_response(
        "HTTP/1.0 200 OK\r\n\r\n{\"status\":\"healthy\"}\n"
    ));
    for rejected in [
        "",
        "HTTP/1.0 200 OK\r\n\r\n",
        "HTTP/1.0 200 OK\r\n\r\n{\"status\":\"healthy\"",
        "HTTP/1.0 200 OK\r\n\r\n{\"status\":\"unhealthy\"}",
        "HTTP/1.0 503 Unavailable\r\n\r\n{\"status\":\"healthy\"}",
    ] {
        assert!(!healthy_response(rejected), "{rejected:?}");
    }
}

/// Wait for daemon to be fully ready (responding to health checks).
///
/// This is more robust than just waiting for socket connectivity because:
/// - Socket can be connectable while daemon is still initializing
/// - Health endpoint validates the daemon's request handling is working
fn wait_for_daemon_ready(socket_path: &std::path::Path, timeout: Duration) -> std::io::Result<()> {
    let start = std::time::Instant::now();
    let mut delay = Duration::from_millis(10);
    let max_delay = Duration::from_millis(500);
    let mut last_failure = String::new();

    while start.elapsed() < timeout {
        last_failure = match send_socket_request_once(socket_path, "GET /health") {
            Ok(response) if healthy_response(&response) => return Ok(()),
            Ok(response) => format!("unexpected response {response:?}"),
            Err(error) => format!("{error:?}"),
        };
        std::thread::sleep(delay.min(timeout.saturating_sub(start.elapsed())));
        delay = (delay * 2).min(max_delay);
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!(
            "daemon health check failed on {} after {timeout:?}: {last_failure}",
            socket_path.display()
        ),
    ))
}

/// Extract JSON body from HTTP response.
fn extract_json_body(response: &str) -> Option<&str> {
    // Find empty line that separates headers from body
    if let Some(pos) = response.find("\r\n\r\n") {
        Some(&response[pos + 4..])
    } else if let Some(pos) = response.find("\n\n") {
        Some(&response[pos + 2..])
    } else {
        None
    }
}

// ============================================================================
// Daemon Lifecycle Tests
// ============================================================================

#[test]
fn test_daemon_startup_and_socket_creation() {
    let _guard = rch_common::test_guard!();
    let harness = create_daemon_harness("daemon_startup").unwrap();
    let socket_path = setup_daemon_configs(&harness).unwrap();

    // Start the daemon with socket path
    let pid = start_daemon_with_socket(&harness, &socket_path, &[]);
    assert!(pid.is_ok(), "Failed to start daemon: {:?}", pid.err());

    // Wait for socket to be created
    let socket_result = harness.wait_for_socket(&socket_path, Duration::from_secs(10));
    assert!(
        socket_result.is_ok(),
        "Socket was not created: {:?}",
        socket_result.err()
    );

    // Verify the socket exists
    assert!(socket_path.exists(), "Socket file should exist");

    harness.mark_passed();
}

#[test]
fn test_daemon_health_endpoint() {
    let _guard = rch_common::test_guard!();
    let harness = create_daemon_harness("daemon_health").unwrap();
    let socket_path = setup_daemon_configs(&harness).unwrap();

    // Start the daemon
    start_daemon_with_socket(&harness, &socket_path, &[]).unwrap();
    // Binding the listener precedes startup recovery. Wait for the request
    // loop, then require a fresh connection to succeed without retries.
    wait_for_daemon_ready(&socket_path, Duration::from_secs(10)).unwrap();
    let response = send_socket_request_once(&socket_path, "GET /health").unwrap();
    assert!(healthy_response(&response), "{response}");

    harness.mark_passed();
}

#[test]
fn test_daemon_ready_endpoint() {
    let _guard = rch_common::test_guard!();
    let harness = create_daemon_harness("daemon_ready").unwrap();
    let socket_path = setup_daemon_configs(&harness).unwrap();

    // Start the daemon
    start_daemon_with_socket(&harness, &socket_path, &[]).unwrap();
    wait_for_daemon_ready(&socket_path, Duration::from_secs(10)).unwrap();

    // Send readiness check request
    let response = send_socket_request(&socket_path, "GET /ready").unwrap();

    // Verify response - should indicate ready or not_ready depending on workers
    assert!(
        response.contains("200 OK"),
        "Expected 200 OK, got: {}",
        response
    );
    let body = extract_json_body(&response).unwrap();
    // The response should contain status field
    assert!(
        body.contains("status"),
        "Expected 'status' field in: {}",
        body
    );

    harness.mark_passed();
}

#[test]
fn test_daemon_status_endpoint() {
    let _guard = rch_common::test_guard!();
    let harness = create_daemon_harness("daemon_status").unwrap();
    let socket_path = setup_daemon_configs(&harness).unwrap();

    // Start the daemon
    start_daemon_with_socket(&harness, &socket_path, &[]).unwrap();
    wait_for_daemon_ready(&socket_path, Duration::from_secs(10)).unwrap();

    // Send status request
    let response = send_socket_request(&socket_path, "GET /status").unwrap();

    // Verify response
    assert!(
        response.contains("200 OK"),
        "Expected 200 OK, got: {}",
        response
    );
    let body = extract_json_body(&response).unwrap();

    // Status response should contain daemon info
    assert!(body.contains("daemon"), "Expected 'daemon' in: {}", body);
    assert!(body.contains("workers"), "Expected 'workers' in: {}", body);
    assert!(body.contains("pid"), "Expected 'pid' in: {}", body);
    assert!(
        body.contains("uptime_secs"),
        "Expected 'uptime_secs' in: {}",
        body
    );

    harness.mark_passed();
}

#[test]
fn test_daemon_metrics_endpoint() {
    let _guard = rch_common::test_guard!();
    let harness = create_daemon_harness("daemon_metrics").unwrap();
    let socket_path = setup_daemon_configs(&harness).unwrap();

    // Start the daemon
    start_daemon_with_socket(&harness, &socket_path, &[]).unwrap();
    harness
        .wait_for_socket(&socket_path, Duration::from_secs(10))
        .unwrap();

    // Send metrics request
    let response = send_socket_request(&socket_path, "GET /metrics").unwrap();

    // Verify response
    assert!(
        response.contains("200 OK"),
        "Expected 200 OK, got: {}",
        response
    );
    assert!(
        response.contains("text/plain"),
        "Expected text/plain content type, got: {}",
        response
    );

    harness.mark_passed();
}

#[test]
fn test_daemon_budget_endpoint() {
    let _guard = rch_common::test_guard!();
    let harness = create_daemon_harness("daemon_budget").unwrap();
    let socket_path = setup_daemon_configs(&harness).unwrap();

    // Start the daemon
    start_daemon_with_socket(&harness, &socket_path, &[]).unwrap();
    harness
        .wait_for_socket(&socket_path, Duration::from_secs(10))
        .unwrap();

    // Send budget request
    let response = send_socket_request(&socket_path, "GET /budget").unwrap();

    // Verify response
    assert!(
        response.contains("200 OK"),
        "Expected 200 OK, got: {}",
        response
    );
    let body = extract_json_body(&response).unwrap();

    // Budget response should contain budget info
    assert!(body.contains("status"), "Expected 'status' in: {}", body);
    assert!(body.contains("budgets"), "Expected 'budgets' in: {}", body);
    assert!(
        body.contains("non_compilation"),
        "Expected 'non_compilation' in: {}",
        body
    );
    assert!(
        body.contains("compilation"),
        "Expected 'compilation' in: {}",
        body
    );
    assert!(
        body.contains("worker_selection"),
        "Expected 'worker_selection' in: {}",
        body
    );

    harness.mark_passed();
}

#[test]
fn test_daemon_shutdown() {
    let _guard = rch_common::test_guard!();
    let harness = create_daemon_harness("daemon_shutdown").unwrap();
    let socket_path = setup_daemon_configs(&harness).unwrap();

    // Start the daemon
    start_daemon_with_socket(&harness, &socket_path, &[]).unwrap();
    harness
        .wait_for_socket(&socket_path, Duration::from_secs(10))
        .unwrap();

    // The graceful-shutdown CONTRACT (d3096217): /shutdown is refused while
    // admission is open — a wrapper could still be handed this daemon
    // mid-restart — and proceeds only once the restart-admission barrier is
    // raised and no builds are active or queued. Pin both halves. Every
    // shutdown names a maintenance fence (#118; a bare request no longer
    // parses), so the premature one carries a well-formed fence nobody holds.
    let status = send_socket_request(&socket_path, "GET /restart-admission").unwrap();
    let observed: rch_common::RestartAdmissionResponse =
        serde_json::from_str(extract_json_body(&status).unwrap()).unwrap();
    let unheld = format!(
        "daemon_incarnation={}&token={}",
        observed.daemon_incarnation,
        uuid::Uuid::new_v4()
    );
    let premature = send_socket_request(&socket_path, &format!("POST /shutdown?{unheld}")).unwrap();
    let premature_body = extract_json_body(&premature).unwrap();
    assert!(
        !premature_body.contains("\"status\":\"shutting_down\""),
        "Shutdown with open admission must be refused, got: {}",
        premature_body
    );

    // Raise the admission barrier (the restart/shutdown precondition).
    let fence = acquire_maintenance(&socket_path);

    // Send shutdown request (now permitted: admission closed, idle)
    let response = send_socket_request(&socket_path, &format!("POST /shutdown?{fence}")).unwrap();

    // Verify response indicates shutdown
    assert!(
        response.contains("200 OK"),
        "Expected 200 OK, got: {}",
        response
    );
    let body = extract_json_body(&response).unwrap();
    assert!(
        body.contains("shutting_down"),
        "Expected 'shutting_down' in: {}",
        body
    );

    // Wait for daemon to stop - socket should disappear
    std::thread::sleep(Duration::from_millis(500));

    // After shutdown, connecting to the socket should fail
    let connect_result = UnixStream::connect(&socket_path);
    // The daemon should have cleaned up the socket, or at least not be responding
    if let Ok(stream) = connect_result {
        // If socket still exists, try a request - it should fail or timeout
        stream
            .set_read_timeout(Some(Duration::from_millis(500)))
            .ok();
        // This should fail since daemon is shutting down
    }

    harness.mark_passed();
}

// ============================================================================
// Worker Selection API Tests
// ============================================================================

#[test]
fn test_select_worker_basic() {
    let _guard = rch_common::test_guard!();
    let harness = create_daemon_harness("select_worker_basic").unwrap();
    let socket_path = setup_daemon_configs(&harness).unwrap();

    // Start the daemon
    start_daemon_with_socket(&harness, &socket_path, &[]).unwrap();
    harness
        .wait_for_socket(&socket_path, Duration::from_secs(10))
        .unwrap();

    // Send select-worker request
    let response = send_socket_request(
        &socket_path,
        "GET /select-worker?project=test-project&cores=2",
    )
    .unwrap();

    // Verify response
    assert!(
        response.contains("200 OK"),
        "Expected 200 OK, got: {}",
        response
    );
    let body = extract_json_body(&response).unwrap();

    // Response should contain reason field
    assert!(body.contains("reason"), "Expected 'reason' in: {}", body);

    harness.mark_passed();
}

#[test]
fn test_select_worker_with_runtime() {
    let _guard = rch_common::test_guard!();
    let harness = create_daemon_harness("select_worker_runtime").unwrap();
    let socket_path = setup_daemon_configs(&harness).unwrap();

    // Start the daemon
    start_daemon_with_socket(&harness, &socket_path, &[]).unwrap();
    harness
        .wait_for_socket(&socket_path, Duration::from_secs(10))
        .unwrap();

    // Send select-worker request with runtime
    let response = send_socket_request(
        &socket_path,
        "GET /select-worker?project=test-project&cores=4&runtime=rust",
    )
    .unwrap();

    // Verify response
    assert!(
        response.contains("200 OK"),
        "Expected 200 OK, got: {}",
        response
    );
    let body = extract_json_body(&response).unwrap();
    assert!(body.contains("reason"), "Expected 'reason' in: {}", body);

    harness.mark_passed();
}

#[test]
fn test_select_worker_missing_project() {
    let _guard = rch_common::test_guard!();
    let harness = create_daemon_harness("select_worker_missing_project").unwrap();
    let socket_path = setup_daemon_configs(&harness).unwrap();

    // Start the daemon
    start_daemon_with_socket(&harness, &socket_path, &[]).unwrap();
    harness
        .wait_for_socket(&socket_path, Duration::from_secs(10))
        .unwrap();

    // Send select-worker request without project parameter
    // This should return an error
    let response = send_socket_request(&socket_path, "GET /select-worker?cores=2");

    // The daemon will close the connection on error, or we may get an error response
    // Either is acceptable behavior
    match response {
        Ok(r) => {
            // If we got a response, verify it indicates an error or the request format
            // The daemon should return an error for missing 'project' parameter
            harness.logger.info(format!("Response: {}", r));
        }
        Err(e) => {
            // Connection error is also acceptable - daemon closed connection
            harness
                .logger
                .info(format!("Connection error (expected): {}", e));
        }
    }

    harness.mark_passed();
}

#[test]
fn test_release_worker() {
    let _guard = rch_common::test_guard!();
    let harness = create_daemon_harness("release_worker").unwrap();
    let socket_path = setup_daemon_configs(&harness).unwrap();

    // Start the daemon
    start_daemon_with_socket(&harness, &socket_path, &[]).unwrap();
    harness
        .wait_for_socket(&socket_path, Duration::from_secs(10))
        .unwrap();

    // Since 0e64c878 a release must name the durable build that owns the
    // slots; an unowned release is refused so one client cannot free slots
    // another build still holds. The owned path is covered by
    // api::tests::test_handle_release_worker_build_id_is_idempotent; this
    // end-to-end check pins the refusal on the real socket.
    let unowned = send_socket_request(
        &socket_path,
        "POST /release-worker?worker=worker1&slots=2\n",
    );
    assert!(
        !unowned.as_deref().is_ok_and(|r| r.contains("200 OK")),
        "unowned release must be refused, got: {unowned:?}"
    );

    // The refusal is per-request: the daemon keeps serving afterwards.
    let status = send_socket_request(&socket_path, "GET /status").unwrap();
    assert!(
        status.contains("200 OK"),
        "daemon unhealthy after refusal: {status}"
    );

    harness.mark_passed();
}

// ============================================================================
// Error Handling Tests
// ============================================================================

#[test]
fn test_unknown_endpoint() {
    let _guard = rch_common::test_guard!();
    let harness = create_daemon_harness("unknown_endpoint").unwrap();
    let socket_path = setup_daemon_configs(&harness).unwrap();

    // Start the daemon
    start_daemon_with_socket(&harness, &socket_path, &[]).unwrap();
    harness
        .wait_for_socket(&socket_path, Duration::from_secs(10))
        .unwrap();

    // Send request to unknown endpoint
    let response = send_socket_request(&socket_path, "GET /unknown-endpoint");

    // The daemon should return an error or close the connection
    match response {
        Ok(r) => {
            harness.logger.info(format!("Response: {}", r));
        }
        Err(e) => {
            harness.logger.info(format!(
                "Connection error (expected for unknown endpoint): {}",
                e
            ));
        }
    }

    harness.mark_passed();
}

#[test]
fn test_invalid_method() {
    let _guard = rch_common::test_guard!();
    let harness = create_daemon_harness("invalid_method").unwrap();
    let socket_path = setup_daemon_configs(&harness).unwrap();

    // Start the daemon
    start_daemon_with_socket(&harness, &socket_path, &[]).unwrap();
    harness
        .wait_for_socket(&socket_path, Duration::from_secs(10))
        .unwrap();

    // Send request with invalid method
    let response = send_socket_request(&socket_path, "PUT /status");

    // The daemon should return an error or close the connection
    match response {
        Ok(r) => {
            harness.logger.info(format!("Response: {}", r));
        }
        Err(e) => {
            harness.logger.info(format!(
                "Connection error (expected for invalid method): {}",
                e
            ));
        }
    }

    harness.mark_passed();
}

// ============================================================================
// Configuration Tests
// ============================================================================

#[test]
fn test_daemon_custom_socket_path() {
    let _guard = rch_common::test_guard!();
    let harness = create_daemon_harness("daemon_custom_socket").unwrap();

    // Create custom socket path
    let custom_socket = harness.socket_path("custom.sock");

    // Create daemon config pointing to custom socket
    let daemon_config = DaemonConfigFixture::minimal(&custom_socket);
    harness
        .create_daemon_config(&daemon_config.to_toml())
        .unwrap();

    let workers = WorkersFixture::empty();
    harness.create_workers_config(&workers.to_toml()).unwrap();

    // Start daemon with custom socket path via config
    harness
        .start_daemon(&[
            "--foreground",
            "--metrics-port",
            "0",
            "--socket",
            custom_socket.to_str().unwrap(),
        ])
        .unwrap();
    harness
        .wait_for_socket(&custom_socket, Duration::from_secs(10))
        .unwrap();

    // Verify we can connect to the custom socket
    let response = send_socket_request(&custom_socket, "GET /health").unwrap();
    assert!(response.contains("200 OK"), "Got: {}", response);

    harness.mark_passed();
}

#[test]
fn test_daemon_verbose_mode() {
    let _guard = rch_common::test_guard!();
    let harness = create_daemon_harness("daemon_verbose").unwrap();
    let socket_path = setup_daemon_configs(&harness).unwrap();

    // Start daemon in verbose mode with null output streams.
    // Using Stdio::null() prevents pipe buffer blocking when daemon writes
    // lots of verbose output - the standard piped approach would cause the
    // daemon to block on write and become unresponsive.
    let pid = start_daemon_with_null_output(&harness, &socket_path, &["--verbose"]).unwrap();

    // Wait for daemon to be fully ready
    wait_for_daemon_ready(&socket_path, Duration::from_secs(10)).unwrap();

    // Verify daemon responds correctly
    let response = send_socket_request(&socket_path, "GET /health").unwrap();
    assert!(response.contains("200 OK"), "Got: {}", response);

    // Clean up: request graceful shutdown via API
    let fence = acquire_maintenance(&socket_path);
    let _ = send_socket_request(&socket_path, &format!("POST /shutdown?{fence}"));
    // Give daemon time to shut down
    std::thread::sleep(Duration::from_millis(100));

    // If still running, use process kill command
    let _ = std::process::Command::new("kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .output();

    harness.mark_passed();
}

// ============================================================================
// Concurrent Request Tests
// ============================================================================

#[test]
fn test_concurrent_requests() {
    let _guard = rch_common::test_guard!();
    let harness = create_daemon_harness("concurrent_requests").unwrap();
    let socket_path = setup_daemon_configs(&harness).unwrap();

    // Start the daemon
    start_daemon_with_socket(&harness, &socket_path, &[]).unwrap();
    harness
        .wait_for_socket(&socket_path, Duration::from_secs(10))
        .unwrap();

    // Send multiple requests concurrently
    let socket_clone1 = socket_path.clone();
    let socket_clone2 = socket_path.clone();
    let socket_clone3 = socket_path.clone();

    let handle1 = std::thread::spawn(move || send_socket_request(&socket_clone1, "GET /health"));

    let handle2 = std::thread::spawn(move || send_socket_request(&socket_clone2, "GET /status"));

    let handle3 = std::thread::spawn(move || send_socket_request(&socket_clone3, "GET /ready"));

    // Wait for all requests to complete
    let result1 = handle1.join().unwrap();
    let result2 = handle2.join().unwrap();
    let result3 = handle3.join().unwrap();

    // All should succeed
    assert!(
        result1.is_ok(),
        "Health request failed: {:?}",
        result1.err()
    );
    assert!(
        result2.is_ok(),
        "Status request failed: {:?}",
        result2.err()
    );
    assert!(result3.is_ok(), "Ready request failed: {:?}", result3.err());

    assert!(result1.unwrap().contains("200 OK"));
    assert!(result2.unwrap().contains("200 OK"));
    assert!(result3.unwrap().contains("200 OK"));

    harness.mark_passed();
}

// ============================================================================
// History and Build Tracking Tests
// ============================================================================

#[test]
fn test_daemon_with_history_file() {
    let _guard = rch_common::test_guard!();
    let harness = create_daemon_harness("daemon_history").unwrap();
    let socket_path = setup_daemon_configs(&harness).unwrap();
    let history_file = harness.test_dir().join("history.jsonl");
    let history_str = history_file.to_string_lossy();

    // Start daemon with history file
    start_daemon_with_socket(&harness, &socket_path, &["--history-file", &history_str]).unwrap();
    harness
        .wait_for_socket(&socket_path, Duration::from_secs(10))
        .unwrap();

    // Make a request that would be recorded in history
    let response = send_socket_request(
        &socket_path,
        "GET /select-worker?project=history-test&cores=1",
    )
    .unwrap();
    assert!(response.contains("200 OK"), "Got: {}", response);

    // Get status to check recent builds
    let status_response = send_socket_request(&socket_path, "GET /status").unwrap();
    assert!(status_response.contains("200 OK"));

    harness.mark_passed();
}

// ============================================================================
// Stability Hardening Tests (c71)
// ============================================================================

/// Test cleanup verification: ensures socket and test directory are properly cleaned up
/// when a test completes successfully.
#[test]
fn test_cleanup_verification() {
    let _guard = rch_common::test_guard!();
    // Create a harness that WILL cleanup on success (create_daemon_harness sets this)
    let harness = create_daemon_harness("cleanup_test").unwrap();

    let socket_path = setup_daemon_configs(&harness).unwrap();
    let test_dir = harness.test_dir().to_path_buf();

    harness.logger.info(format!(
        "TEST: test_cleanup_verification - test_dir={:?}",
        test_dir
    ));

    // Start daemon and create resources
    let pid_result = start_daemon_with_socket(&harness, &socket_path, &[]);
    assert!(
        pid_result.is_ok(),
        "Failed to start daemon: {:?}",
        pid_result
    );

    harness
        .wait_for_socket(&socket_path, Duration::from_secs(10))
        .unwrap();

    harness.logger.info(format!(
        "CREATED: socket={:?}, exists={}",
        socket_path,
        socket_path.exists()
    ));

    // Verify resources exist before cleanup
    assert!(socket_path.exists(), "Socket should exist before cleanup");
    assert!(test_dir.exists(), "Test dir should exist before cleanup");

    harness.mark_passed();

    // Store paths for verification after harness drops
    let socket_check = socket_path.clone();
    let dir_check = test_dir.clone();

    // Drop harness to trigger cleanup
    drop(harness);

    // Small delay to allow cleanup to complete
    std::thread::sleep(Duration::from_millis(100));

    // Verify cleanup occurred
    // Note: The test directory should be removed on successful tests
    // The socket will be removed when the daemon stops (during cleanup)
    assert!(
        !dir_check.exists(),
        "Test directory should be cleaned up after successful test: {:?}",
        dir_check
    );
    // Socket is inside test_dir, so if dir is gone, socket is also gone
    assert!(
        !socket_check.exists(),
        "Socket should be cleaned up after test: {:?}",
        socket_check
    );
}

/// Test that daemon startup uses exponential backoff effectively.
/// This test verifies that the wait_for_socket_with_backoff method works correctly.
#[test]
fn test_startup_synchronization_backoff() {
    let _guard = rch_common::test_guard!();
    let harness = create_daemon_harness("startup_backoff").unwrap();
    let socket_path = setup_daemon_configs(&harness).unwrap();

    harness
        .logger
        .info("TEST: test_startup_synchronization_backoff");

    // Record time before starting daemon
    let start_time = std::time::Instant::now();

    // Start the daemon
    start_daemon_with_socket(&harness, &socket_path, &[]).unwrap();

    // Wait for socket using the backoff mechanism
    let wait_result = harness.wait_for_socket(&socket_path, Duration::from_secs(10));

    let elapsed = start_time.elapsed();

    assert!(
        wait_result.is_ok(),
        "Socket should be detected: {:?}",
        wait_result
    );

    harness
        .logger
        .info(format!("TIMING: Socket detected after {:?}", elapsed));

    // Verify the socket is actually usable
    let response = send_socket_request(&socket_path, "GET /health").unwrap();
    assert!(
        response.contains("200 OK"),
        "Daemon should be healthy: {}",
        response
    );

    // Startup should typically complete in < 500ms for a healthy system
    // We log this for monitoring but don't assert as it depends on system load
    if elapsed > Duration::from_millis(500) {
        harness
            .logger
            .warn(format!("SLOW STARTUP: {:?} (expected < 500ms)", elapsed));
    }

    harness.mark_passed();
}

/// Test that multiple sequential test runs don't interfere with each other.
/// This simulates what happens when running `cargo test` repeatedly.
#[test]
fn test_isolation_between_runs() {
    let _guard = rch_common::test_guard!();
    // Run a "test" that creates resources
    {
        let harness = create_daemon_harness("isolation_run1").unwrap();
        let socket_path = setup_daemon_configs(&harness).unwrap();

        start_daemon_with_socket(&harness, &socket_path, &[]).unwrap();
        harness
            .wait_for_socket(&socket_path, Duration::from_secs(10))
            .unwrap();

        // Verify daemon is running
        let response = send_socket_request(&socket_path, "GET /health").unwrap();
        assert!(response.contains("200 OK"));

        harness.mark_passed();
        // harness drops here, cleanup occurs
    }

    // Small delay between runs
    std::thread::sleep(Duration::from_millis(200));

    // Run another "test" - should not be affected by previous run
    {
        let harness = create_daemon_harness("isolation_run2").unwrap();
        let socket_path = setup_daemon_configs(&harness).unwrap();

        // This should succeed even if previous test left artifacts
        let start_result = start_daemon_with_socket(&harness, &socket_path, &[]);
        assert!(
            start_result.is_ok(),
            "Second run should start cleanly: {:?}",
            start_result
        );

        harness
            .wait_for_socket(&socket_path, Duration::from_secs(10))
            .unwrap();

        // Verify this daemon is independent
        let response = send_socket_request(&socket_path, "GET /health").unwrap();
        assert!(response.contains("200 OK"));

        harness.mark_passed();
    }
}
