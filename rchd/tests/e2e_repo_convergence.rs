#![cfg(unix)]
//! End-to-End Tests for Live Repo Convergence Orchestration (`bd-vvmd.3.6`).
//!
//! Drives the real `rchd` daemon binary and real `rch` CLI binary over an
//! isolated Unix socket against two private temp worker fixtures (`worker-a`
//! and `worker-b`), leaving the shared fleet and all user repositories
//! completely untouched.
//!
//! Scenarios covered:
//! 1. Cold start: empty daemon returns explicit `unknown` in `rch convergence status`,
//!    `rch status`, and `rch doctor --reliability --scope=convergence` (never an
//!    unexplained `Healthy` verdict), while worker selection fails open cleanly.
//! 2. Two-worker divergence, scoped selection routing, unrelated-project failure
//!    isolation (`bd-t1jah`), active-build ownership lock contention, read-only
//!    preview (`rch convergence dry-run`), targeted `rch convergence repair`,
//!    and post-repair recovery with zero writes on preview or refusal.
//! 3. Stale/reordered/forged replies, cancellation (`worker_live_checkout_refused`),
//!    zero leaked leases, and daemon restart incarnation invalidation (no stale
//!    `ready` across restart).

use rch_common::e2e::{
    DaemonConfigFixture, HarnessResult, TestHarness, TestHarnessBuilder, WorkerFixture,
    WorkersFixture,
};
use serial_test::serial;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn resolve_target_debug_dir() -> PathBuf {
    if let Some(parent) = Path::new(env!("CARGO_BIN_EXE_rchd")).parent() {
        return parent.to_path_buf();
    }
    if let Ok(target_dir) = std::env::var("CARGO_TARGET_DIR") {
        PathBuf::from(target_dir).join("debug")
    } else {
        workspace_root().join("target/debug")
    }
}

fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map_or(manifest_dir.clone(), Path::to_path_buf)
}

/// Resolve the `rch` CLI binary matching this build, compiling it into an
/// isolated sibling target dir once if `e2e_repo_convergence` was invoked
/// standalone without a prior `cargo build -p rch --bin rch` (mirroring
/// `daemon_lifecycle.rs::ensure_rch_cli` so `.cargo-lock` never deadlocks).
fn ensure_rch_cli() -> &'static Path {
    static RCH_CLI: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    RCH_CLI
        .get_or_init(|| {
            let debug_dir = resolve_target_debug_dir();
            let cli = debug_dir.join("rch");
            if cli.is_file() {
                return cli;
            }
            let target_dir = debug_dir
                .parent()
                .map_or_else(|| debug_dir.clone(), Path::to_path_buf);
            let helper_target = target_dir.join("rch-cli-target");
            let helper_cli = helper_target.join("debug").join("rch");
            let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
            let build_status = std::process::Command::new(cargo)
                .current_dir(workspace_root())
                .env("CARGO_TARGET_DIR", &helper_target)
                .env("CARGO_BUILD_BUILD_DIR", &helper_target)
                .args(["build", "--locked", "-p", "rch", "--bin", "rch", "--quiet"])
                .status()
                .expect("failed to invoke cargo build for rch CLI");
            assert!(
                build_status.success(),
                "cargo build -p rch --bin rch failed with status {build_status}"
            );
            assert!(
                helper_cli.is_file(),
                "expected built rch binary at {} or {} (build -p rch --bin rch alongside rchd E2E tests)",
                cli.display(),
                helper_cli.display()
            );
            helper_cli
        })
        .as_path()
}

fn current_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "ubuntu".to_string())
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn create_worker(id: &str, host: &str, slots: u32, priority: u32) -> WorkerFixture {
    WorkerFixture {
        id: id.to_string(),
        host: host.to_string(),
        user: current_user(),
        identity_file: "~/.ssh/id_rsa".to_string(),
        total_slots: slots,
        priority,
    }
}

struct IsolatedEnv {
    _private_root: tempfile::TempDir,
    harness: TestHarness,
    socket_path: PathBuf,
    projects_root: PathBuf,
    home_root: PathBuf,
    xdg_root: PathBuf,
    xdg_data: PathBuf,
    xdg_cache: PathBuf,
    xdg_state: PathBuf,
}

/// Build an isolated harness with private HOME/XDG dirs, private canonical root,
/// isolated Unix socket, disabled self-healing hook installation, and mock SSH
/// transport so shared fleet workers, user repositories, and host hooks/state
/// are never touched.
fn create_convergence_harness(test_name: &str) -> HarnessResult<IsolatedEnv> {
    // Ensure the matching `rch` CLI binary is compiled BEFORE starting the
    // daemon or seeding observations so a cold build never ages seeded
    // observations past the 300s staleness TTL mid-test.
    let _ = ensure_rch_cli();
    let target_dir = resolve_target_debug_dir();
    // Under a worker's TMPDIR the daemon socket path exceeds sun_path, so the
    // whole fixture lives in a short private directory under /tmp.
    let private_root = rch_common::testing::short_socket_dir();
    let projects_root = private_root.path().join("projects");
    let home_root = private_root.path().join("home");
    let xdg_root = private_root.path().join("xdg");
    let xdg_data = private_root.path().join("data");
    let xdg_cache = private_root.path().join("cache");
    let xdg_state = private_root.path().join("state");
    let xdg_rch = xdg_root.join("rch");
    std::fs::create_dir_all(&projects_root)?;
    std::fs::create_dir_all(&home_root)?;
    std::fs::create_dir_all(&xdg_rch)?;
    std::fs::create_dir_all(&xdg_data)?;
    std::fs::create_dir_all(&xdg_cache)?;
    std::fs::create_dir_all(&xdg_state)?;
    let socket_path = private_root.path().join("rch.sock");

    let canonical_projects = std::fs::canonicalize(&projects_root)?;
    // Keep `--socket` distinct from the default shared socket, disable
    // self-healing hook installation, AND prepend a stub `systemctl` reporting
    // no rchd unit (as in `daemon_lifecycle.rs`), so systemd-managed hosts
    // never hand off to a pre-installed `rchd` service or touch host hooks.
    let config_toml = format!(
        "[path_topology]\ncanonical_root = \"{}\"\nalias_root = \"{}\"\n\n[self_healing]\ndaemon_installs_hooks = false\n",
        canonical_projects.display(),
        canonical_projects.display(),
    );
    std::fs::write(xdg_rch.join("config.toml"), config_toml)?;

    let no_unit_bin = private_root.path().join("no-rchd-unit-bin");
    std::fs::create_dir_all(&no_unit_bin)?;
    let systemctl = no_unit_bin.join("systemctl");
    std::fs::write(
        &systemctl,
        "#!/bin/sh\ncase \" $* \" in\n*\" is-enabled rchd \"*) echo not-found; exit 1;;\n*\" show rchd \"*) exit 0;;\nesac\necho \"unexpected systemctl $*\" >&2\nexit 99\n",
    )?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&systemctl, std::fs::Permissions::from_mode(0o700))?;
    }
    let daemon_path = format!(
        "{}:{}",
        no_unit_bin.display(),
        std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string())
    );

    let harness = TestHarnessBuilder::new(test_name)
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .default_timeout(Duration::from_secs(60))
        .rchd_binary(PathBuf::from(env!("CARGO_BIN_EXE_rchd")))
        .rch_binary(target_dir.join("rch"))
        .rch_wkr_binary(target_dir.join("rch-wkr"))
        .env("HOME", &home_root.to_string_lossy())
        .env("XDG_CONFIG_HOME", &xdg_root.to_string_lossy())
        .env("XDG_DATA_HOME", &xdg_data.to_string_lossy())
        .env("XDG_CACHE_HOME", &xdg_cache.to_string_lossy())
        .env("XDG_STATE_HOME", &xdg_state.to_string_lossy())
        .env("RCH_STATE_HOME", &xdg_state.to_string_lossy())
        // config_dir() prefers RCH_CONFIG_DIR over XDG_CONFIG_HOME. An
        // inherited value would hide this fixture's [path_topology].
        .env("RCH_CONFIG_DIR", &xdg_rch.to_string_lossy())
        .env("RCH_SOCKET_PATH", &socket_path.to_string_lossy())
        .env("RCH_DAEMON_SOCKET", &socket_path.to_string_lossy())
        .env("RCH_MOCK_SSH", "1")
        .env("RCH_MOCK_SSH_STDOUT", "health_check\n")
        .env("PATH", &daemon_path)
        .build()?;

    Ok(IsolatedEnv {
        _private_root: private_root,
        harness,
        socket_path,
        projects_root: canonical_projects,
        home_root,
        xdg_root,
        xdg_data,
        xdg_cache,
        xdg_state,
    })
}

fn setup_workers_and_start_daemon(
    env: &IsolatedEnv,
    workers: &WorkersFixture,
) -> HarnessResult<u32> {
    let daemon_config = DaemonConfigFixture::minimal(&env.socket_path);
    env.harness.create_daemon_config(&daemon_config.to_toml())?;
    env.harness.create_workers_config(&workers.to_toml())?;

    // Mirror workers.toml under isolated XDG config so `rch` CLI commands see
    // the exact same private two-worker inventory.
    std::fs::write(env.xdg_root.join("rch/workers.toml"), workers.to_toml())?;

    let socket_str = env.socket_path.to_string_lossy().to_string();
    let pid = env.harness.start_daemon(&[
        "--foreground",
        "--metrics-port",
        "0",
        "--socket",
        &socket_str,
    ])?;

    env.harness
        .wait_for_socket(&env.socket_path, Duration::from_secs(15))?;
    Ok(pid)
}

/// Run the real `rch` CLI binary against the isolated daemon socket and private HOME/XDG dirs.
fn run_rch_cli(env: &IsolatedEnv, args: &[&str]) -> std::process::Output {
    let rch_bin = ensure_rch_cli();
    std::process::Command::new(rch_bin)
        .args(args)
        .env("HOME", &env.home_root)
        .env("XDG_CONFIG_HOME", &env.xdg_root)
        .env("XDG_DATA_HOME", &env.xdg_data)
        .env("XDG_CACHE_HOME", &env.xdg_cache)
        .env("XDG_STATE_HOME", &env.xdg_state)
        .env("RCH_STATE_HOME", &env.xdg_state)
        .env("RCH_CONFIG_DIR", env.xdg_root.join("rch"))
        .env("RCH_SOCKET_PATH", &env.socket_path)
        .env("RCH_DAEMON_SOCKET", &env.socket_path)
        .env("RCH_MOCK_SSH", "1")
        .env("RCH_MOCK_SSH_STDOUT", "health_check\n")
        .env("NO_COLOR", "1")
        .output()
        .unwrap_or_else(|e| panic!("failed to invoke {}: {e}", rch_bin.display()))
}

/// Send a raw HTTP-over-Unix-socket request to `rchd` with short de-flake retries.
fn send_socket_request(socket_path: &Path, request: &str) -> std::io::Result<String> {
    let mut last_error = None;
    for attempt in 0..5 {
        let result: std::io::Result<String> = (|| {
            let mut stream = UnixStream::connect(socket_path)?;
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            stream.set_write_timeout(Some(Duration::from_secs(5)))?;
            stream.write_all(request.as_bytes())?;
            if !request.ends_with('\n') {
                stream.write_all(b"\n")?;
            }
            stream.flush()?;

            let mut reader = BufReader::new(stream);
            let mut response = String::new();
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => response.push_str(&line),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }
            Ok(response)
        })();

        match result {
            Ok(resp) if !resp.is_empty() => return Ok(resp),
            Ok(_) => {}
            Err(err) => last_error = Some(err),
        }
        if attempt < 4 {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    Err(last_error.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "empty daemon response")
    }))
}

fn extract_json_body(response: &str) -> serde_json::Value {
    let body = response
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .or_else(|| response.split_once("\n\n").map(|(_, b)| b))
        .unwrap_or(response);
    serde_json::from_str(body.trim())
        .unwrap_or_else(|e| panic!("invalid JSON body ({e}): {response}"))
}

fn fetch_daemon_incarnation(socket_path: &Path) -> String {
    let resp = send_socket_request(socket_path, "GET /status\n").expect("GET /status");
    let json = extract_json_body(&resp);
    json["admission"]["daemon_incarnation"]
        .as_str()
        .expect("daemon /status exposes admission.daemon_incarnation")
        .to_string()
}

fn fetch_active_build_count(socket_path: &Path) -> usize {
    let resp = send_socket_request(socket_path, "GET /status\n").expect("GET /status");
    let json = extract_json_body(&resp);
    json["active_builds"]
        .as_array()
        .map_or(0, std::vec::Vec::len)
}

fn hook_project_id_for_path(path: &Path) -> String {
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let dir_name = canonical
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("project");
    let hash = blake3::hash(canonical.to_string_lossy().as_bytes()).to_hex();
    format!("{dir_name}-{}", &hash[..8])
}

fn select_worker_socket(socket_path: &Path, query: &str) -> rch_common::SelectionResponse {
    let req = format!("GET /select-worker?{query}\n");
    let resp = send_socket_request(socket_path, &req).expect("GET /select-worker");
    assert!(
        resp.starts_with("HTTP/1.0 200 OK\r\n"),
        "expected 200 OK for /select-worker, got: {resp}"
    );
    let body = resp.split_once("\r\n\r\n").unwrap().1;
    serde_json::from_str(body).unwrap_or_else(|e| panic!("bad SelectionResponse ({e}): {body}"))
}

fn release_worker_socket(
    socket_path: &Path,
    worker_id: &str,
    slots: u32,
    build_id: u64,
    wrapper_id: &str,
    exit_code: i32,
    extra_params: &str,
) {
    let req = format!(
        "POST /release-worker?worker={worker_id}&slots={slots}&build_id={build_id}&local_wrapper_id={wrapper_id}&exit_code={exit_code}{extra_params}\n"
    );
    let resp = send_socket_request(socket_path, &req).expect("POST /release-worker");
    assert!(
        resp.starts_with("HTTP/1.0 200 OK\r\n"),
        "expected 200 OK for /release-worker, got: {resp}"
    );
}

fn post_observation(
    socket_path: &Path,
    obs: &rch_common::RepoConvergenceObservationRequest,
) -> serde_json::Value {
    let payload = serde_json::to_string(obs).expect("serialize observation");
    let req = format!("POST /repo-convergence/observe\n{payload}\n");
    let resp = send_socket_request(socket_path, &req).expect("POST /repo-convergence/observe");
    extract_json_body(&resp)
}

fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

// ============================================================================
// Scenario 1: Cold Start, Missing Coverage & CLI Truth (never unexplained Healthy)
// ============================================================================

#[test]
#[serial]
fn test_e2e_repo_convergence_cold_start_and_cli_truth() {
    let _guard = rch_common::test_guard!();
    let started = Instant::now();
    let correlation_id = "e2e-conv-cold-start-001";
    let env = create_convergence_harness("repo_conv_cold_start").expect("harness");

    let workers = WorkersFixture::empty()
        .add_worker(create_worker("worker-a", "localhost", 4, 100))
        .add_worker(create_worker("worker-b", "localhost", 4, 100));
    setup_workers_and_start_daemon(&env, &workers).expect("start rchd");

    // 1. Real `rch convergence status --json` must report explicit "unknown" (never "healthy").
    let conv_out = run_rch_cli(&env, &["convergence", "status", "--json"]);
    assert!(
        conv_out.status.success(),
        "rch convergence status failed: stderr={}",
        String::from_utf8_lossy(&conv_out.stderr)
    );
    let conv_json: serde_json::Value =
        serde_json::from_slice(&conv_out.stdout).expect("valid JSON on stdout");
    assert_eq!(conv_json["success"], true);
    assert_eq!(conv_json["data"]["status"], "unknown");
    assert_eq!(conv_json["data"]["summary"]["total_workers"], 0);
    assert_eq!(
        conv_json["data"]["untracked_workers"],
        serde_json::json!(["worker-a", "worker-b"])
    );

    // 2. Real `rch status --json` must surface missing coverage warning, never unexplained ready.
    let status_out = run_rch_cli(&env, &["status", "--json"]);
    assert!(
        status_out.status.success(),
        "rch status failed: stderr={}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_json: serde_json::Value =
        serde_json::from_slice(&status_out.stdout).expect("valid status JSON");
    assert_eq!(status_json["data"]["convergence"]["status"], "unknown");

    // 3. Real `rch doctor --reliability --scope=convergence --json` must NOT claim Healthy for empty set.
    let doctor_out = run_rch_cli(
        &env,
        &["doctor", "--reliability", "--scope=convergence", "--json"],
    );
    let doctor_json: serde_json::Value =
        serde_json::from_slice(&doctor_out.stdout).unwrap_or_else(|e| {
            panic!(
                "invalid doctor JSON ({e}): stdout={} stderr={}",
                String::from_utf8_lossy(&doctor_out.stdout),
                String::from_utf8_lossy(&doctor_out.stderr)
            )
        });
    assert_eq!(
        doctor_json["data"]["summary"]["overall"], "degraded",
        "empty convergence worker set must report Degraded, never Healthy"
    );
    assert_eq!(
        doctor_out.status.code(),
        Some(1),
        "Degraded reliability verdict must exit with code 1"
    );

    // 4. Cold-start worker selection fails open and releases cleanly with 0 leaked leases.
    let sel = select_worker_socket(
        &env.socket_path,
        "project=cold-app-12345678&cores=1&local_wrapper_id=rchw-cold-1",
    );
    let chosen = sel.worker.expect("cold start fails open to a worker");
    let build_id = sel.build_id.expect("build_id assigned");
    release_worker_socket(
        &env.socket_path,
        chosen.id.as_str(),
        1,
        build_id,
        "rchw-cold-1",
        0,
        "",
    );
    assert_eq!(
        fetch_active_build_count(&env.socket_path),
        0,
        "zero leaked leases after release"
    );

    env.harness.logger.info(format!(
        "[e2e::repo_convergence] correlation_id={correlation_id} duration_ms={} verdict=pass",
        started.elapsed().as_millis()
    ));
}

// ============================================================================
// Scenario 2: Two-Worker Divergence, Scoped Hook Selection, Unrelated Failure
// Isolation (bd-t1jah), Active-Build Lock Contention, Read-Only Dry-Run, and
// Targeted Repair + Recovery
// ============================================================================

#[test]
#[serial]
fn test_e2e_repo_convergence_two_worker_diverge_preview_repair_and_unrelated_isolation() {
    let _guard = rch_common::test_guard!();
    let started = Instant::now();
    let correlation_id = "e2e-conv-two-worker-002";
    let env = create_convergence_harness("repo_conv_two_workers").expect("harness");

    // Private fixture repos on disk (leaving all user repositories untouched).
    let app_dir = env.projects_root.join("app");
    let dep_dir = env.projects_root.join("sibling-dep");
    let unrelated_dir = env.projects_root.join("unrelated-proj");
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::create_dir_all(&dep_dir).unwrap();
    std::fs::create_dir_all(&unrelated_dir).unwrap();

    let root_str = env.projects_root.to_string_lossy().to_string();
    let app_str = std::fs::canonicalize(&app_dir)
        .unwrap()
        .to_string_lossy()
        .to_string();
    let dep_str = std::fs::canonicalize(&dep_dir)
        .unwrap()
        .to_string_lossy()
        .to_string();
    let unrelated_str = std::fs::canonicalize(&unrelated_dir)
        .unwrap()
        .to_string_lossy()
        .to_string();
    let namespace = format!("canonical:{root_str}");
    let app_digest =
        rch_common::compute_convergence_closure_version(&[app_str.clone(), dep_str.clone()], None);
    let unrelated_digest =
        rch_common::compute_convergence_closure_version(std::slice::from_ref(&unrelated_str), None);
    let real_hook_project = hook_project_id_for_path(&app_dir);

    // Give worker-b HIGHER priority (120 > 100) so selection only routes to
    // worker-a when convergence preflight actively prefers the converged worker.
    let workers = WorkersFixture::empty()
        .add_worker(create_worker("worker-a", "localhost", 4, 100))
        .add_worker(create_worker("worker-b", "localhost", 4, 120));
    setup_workers_and_start_daemon(&env, &workers).expect("start rchd");
    let incarnation = fetch_daemon_incarnation(&env.socket_path);

    // 1. Seed worker-a as converged (app + sibling-dep present) via real authenticated build.
    let sel_a = select_worker_socket(
        &env.socket_path,
        &format!(
            "project={}&cores=1&preferred_worker=worker-a&strict_worker=1&local_wrapper_id=rchw-seed-a",
            percent_encode(&real_hook_project)
        ),
    );
    let build_a = sel_a.build_id.expect("build_a");
    let obs_a = rch_common::RepoConvergenceObservationRequest {
        schema_version: rch_common::REPO_CONVERGENCE_OBSERVATION_SCHEMA_VERSION,
        worker_id: "worker-a".to_string(),
        build_id: build_a,
        local_wrapper_id: "rchw-seed-a".to_string(),
        daemon_incarnation: Some(incarnation.clone()),
        namespace: namespace.clone(),
        closure_key: app_str.clone(),
        closure_version: app_digest.clone(),
        required_repos: vec![app_str.clone(), dep_str.clone()],
        observed_repos: vec![app_str.clone(), dep_str.clone()],
        missing_repos: vec![],
        synced_count: 2,
        skipped_count: 0,
        failed_count: 0,
        duration_ms: 8,
        observed_at_unix_ms: now_unix_ms(),
        report_seq: 1,
        failure: None,
    };
    let resp_a = post_observation(&env.socket_path, &obs_a);
    assert_eq!(resp_a["accepted"], true);
    assert_eq!(resp_a["drift_state"], "ready");
    release_worker_socket(
        &env.socket_path,
        "worker-a",
        1,
        build_a,
        "rchw-seed-a",
        0,
        "",
    );

    // 2. Seed worker-b missing sibling-dep via real authenticated build -> drifting.
    let sel_b = select_worker_socket(
        &env.socket_path,
        &format!(
            "project={}&cores=1&preferred_worker=worker-b&strict_worker=1&local_wrapper_id=rchw-seed-b",
            percent_encode(&real_hook_project)
        ),
    );
    let build_b = sel_b.build_id.expect("build_b");
    let obs_b = rch_common::RepoConvergenceObservationRequest {
        schema_version: rch_common::REPO_CONVERGENCE_OBSERVATION_SCHEMA_VERSION,
        worker_id: "worker-b".to_string(),
        build_id: build_b,
        local_wrapper_id: "rchw-seed-b".to_string(),
        daemon_incarnation: Some(incarnation.clone()),
        namespace: namespace.clone(),
        closure_key: app_str.clone(),
        closure_version: app_digest.clone(),
        required_repos: vec![app_str.clone(), dep_str.clone()],
        observed_repos: vec![app_str.clone()],
        missing_repos: vec![dep_str.clone()],
        synced_count: 1,
        skipped_count: 0,
        failed_count: 1,
        duration_ms: 11,
        observed_at_unix_ms: now_unix_ms(),
        report_seq: 1,
        failure: Some("sibling-dep missing on worker-b".to_string()),
    };
    let resp_b = post_observation(&env.socket_path, &obs_b);
    assert_eq!(resp_b["accepted"], true);
    assert_eq!(resp_b["drift_state"], "drifting");
    release_worker_socket(
        &env.socket_path,
        "worker-b",
        1,
        build_b,
        "rchw-seed-b",
        0,
        "",
    );

    // 3. Real hook project `<dir>-<hash>` + `cwd` scoped selection MUST route around
    //    higher-priority drifting worker-b and choose converged worker-a.
    let scoped_query = format!(
        "project={}&cores=1&cwd={}&convergence_namespace={}&convergence_closure_key={}&convergence_closure_version={}&local_wrapper_id=rchw-route-1",
        percent_encode(&real_hook_project),
        percent_encode(&app_str),
        percent_encode(&namespace),
        percent_encode(&app_str),
        percent_encode(&app_digest),
    );
    let routed = select_worker_socket(&env.socket_path, &scoped_query);
    let routed_worker = routed.worker.expect("routed worker");
    assert_eq!(
        routed_worker.id.as_str(),
        "worker-a",
        "scoped selection must prefer converged worker-a over higher-priority drifting worker-b"
    );
    release_worker_socket(
        &env.socket_path,
        "worker-a",
        1,
        routed.build_id.unwrap(),
        "rchw-route-1",
        0,
        "",
    );

    // 4. Unrelated project failure isolation (`bd-t1jah` / jemanuel #2828):
    //    5 repeated sync failures for `unrelated-proj` on worker-a MUST NOT poison
    //    worker-a into worker-wide Failed or exclude `app`'s scoped build.
    let unrelated_project = hook_project_id_for_path(&unrelated_dir);
    for attempt in 1..=5_u64 {
        let wid_wrap = format!("rchw-unrel-{attempt}");
        let sel_u = select_worker_socket(
            &env.socket_path,
            &format!(
                "project={}&cores=1&preferred_worker=worker-a&strict_worker=1&local_wrapper_id={wid_wrap}",
                percent_encode(&unrelated_project)
            ),
        );
        let bid = sel_u.build_id.expect("unrelated build_id");
        let obs_u = rch_common::RepoConvergenceObservationRequest {
            schema_version: rch_common::REPO_CONVERGENCE_OBSERVATION_SCHEMA_VERSION,
            worker_id: "worker-a".to_string(),
            build_id: bid,
            local_wrapper_id: wid_wrap.clone(),
            daemon_incarnation: Some(incarnation.clone()),
            namespace: namespace.clone(),
            closure_key: unrelated_str.clone(),
            closure_version: unrelated_digest.clone(),
            required_repos: vec![unrelated_str.clone()],
            observed_repos: vec![],
            missing_repos: vec![unrelated_str.clone()],
            synced_count: 0,
            skipped_count: 0,
            failed_count: 1,
            duration_ms: 4,
            observed_at_unix_ms: now_unix_ms(),
            report_seq: attempt,
            failure: Some("unrelated project sync failure".to_string()),
        };
        let ru = post_observation(&env.socket_path, &obs_u);
        assert_eq!(ru["accepted"], true);
        assert_eq!(
            ru["drift_state"], "drifting",
            "per-build unrelated failures must stay Drifting, never Failed"
        );
        release_worker_socket(&env.socket_path, "worker-a", 1, bid, &wid_wrap, 0, "");
    }

    // Scoped selection for `app` STILL selects worker-a (its `app` closure is Ready).
    let after_unrelated = select_worker_socket(
        &env.socket_path,
        &format!(
            "project={}&cores=1&cwd={}&convergence_namespace={}&convergence_closure_key={}&convergence_closure_version={}&local_wrapper_id=rchw-route-2",
            percent_encode(&real_hook_project),
            percent_encode(&app_str),
            percent_encode(&namespace),
            percent_encode(&app_str),
            percent_encode(&app_digest),
        ),
    );
    let after_worker = after_unrelated
        .worker
        .expect("worker-a still admissible for app after unrelated-proj failures");
    assert_eq!(after_worker.id.as_str(), "worker-a");
    release_worker_socket(
        &env.socket_path,
        "worker-a",
        1,
        after_unrelated.build_id.unwrap(),
        "rchw-route-2",
        0,
        "",
    );

    // 5. Active-build ownership lock contention + read-only CLI preview + refused repair.
    let lock_sel = select_worker_socket(
        &env.socket_path,
        "project=lock-holder-11111111&cores=1&preferred_worker=worker-b&strict_worker=1&local_wrapper_id=rchw-lock-b",
    );
    let lock_bid = lock_sel.build_id.expect("lock_bid");

    let dry_busy = run_rch_cli(&env, &["convergence", "dry-run", "worker-b", "--json"]);
    assert!(dry_busy.status.success());
    let dry_busy_json: serde_json::Value =
        serde_json::from_slice(&dry_busy.stdout).expect("dry-run JSON");
    assert_eq!(dry_busy_json["data"]["preview_only"], true);
    assert_eq!(dry_busy_json["data"]["would_attempt"], false);
    assert!(
        dry_busy_json["data"]["active_build_count"]
            .as_u64()
            .unwrap()
            >= 1
    );

    let rep_busy = run_rch_cli(&env, &["convergence", "repair", "worker-b", "--json"]);
    assert!(
        !rep_busy.status.success(),
        "repair while active build holds ownership must refuse with non-zero exit"
    );
    let rep_busy_json: serde_json::Value =
        serde_json::from_slice(&rep_busy.stdout).expect("refused repair JSON");
    assert_eq!(rep_busy_json["data"]["status"], "refused");
    assert_eq!(
        rep_busy_json["data"]["action"],
        "refused_active_build_ownership"
    );

    // Release active build lock on worker-b -> preview now shows exact scoped candidate repos.
    release_worker_socket(
        &env.socket_path,
        "worker-b",
        1,
        lock_bid,
        "rchw-lock-b",
        0,
        "",
    );

    let dry_ready = run_rch_cli(&env, &["convergence", "dry-run", "worker-b", "--json"]);
    assert!(dry_ready.status.success());
    let dry_ready_json: serde_json::Value =
        serde_json::from_slice(&dry_ready.stdout).expect("dry-run JSON");
    assert_eq!(dry_ready_json["data"]["preview_only"], true);
    assert_eq!(dry_ready_json["data"]["would_attempt"], true);
    let scoped = dry_ready_json["data"]["scoped_candidate_repos"]
        .as_array()
        .expect("scoped_candidate_repos array");
    assert!(scoped.iter().any(|v| v.as_str() == Some(app_str.as_str())));
    assert!(scoped.iter().any(|v| v.as_str() == Some(dep_str.as_str())));

    // Confirm unknown worker dry-run and repair are refused cleanly with zero writes and non-zero exit.
    let dry_unknown = run_rch_cli(&env, &["convergence", "dry-run", "worker-ghost", "--json"]);
    assert!(
        !dry_unknown.status.success(),
        "dry-run refusal must exit non-zero"
    );
    assert!(
        dry_unknown.stderr.is_empty(),
        "JSON refusal must not write to stderr"
    );
    let dry_unknown_json: serde_json::Value =
        serde_json::from_slice(&dry_unknown.stdout).expect("unknown worker dry-run JSON");
    assert_eq!(dry_unknown_json["data"]["status"], "refused");
    assert_eq!(dry_unknown_json["data"]["preview_only"], true);

    let rep_unknown = run_rch_cli(&env, &["convergence", "repair", "worker-ghost", "--json"]);
    assert!(!rep_unknown.status.success());
    assert!(
        rep_unknown.stderr.is_empty(),
        "JSON refusal must not write to stderr"
    );
    let rep_unknown_json: serde_json::Value =
        serde_json::from_slice(&rep_unknown.stdout).expect("unknown worker repair JSON");
    assert_eq!(rep_unknown_json["data"]["status"], "refused");
    assert_eq!(rep_unknown_json["data"]["action"], "refused_unknown_worker");

    // Verify dry-run preview produced zero state mutations on worker-b (still drifting).
    let after_dry = run_rch_cli(
        &env,
        &["convergence", "status", "--worker", "worker-b", "--json"],
    );
    let after_dry_json: serde_json::Value =
        serde_json::from_slice(&after_dry.stdout).expect("status after dry-run JSON");
    assert_eq!(
        after_dry_json["data"]["workers"][0]["drift_state"],
        "drifting"
    );

    // 6. Authorize targeted repair via real `rch convergence repair worker-b --json`.
    //    Under RCH_MOCK_SSH=1, the live read-only observation prober is skipped
    //    (`will_probe = false`), so repair refuses to erase known drift and
    //    honestly reports `status = "degraded"` (`new_state = "drifting"`,
    //    `refreshed_from_observation = false`, non-empty `probe_error`, clean
    //    single-JSON stdout, non-zero exit).
    let rep_out = run_rch_cli(&env, &["convergence", "repair", "worker-b", "--json"]);
    assert_eq!(
        rep_out.status.code(),
        Some(1),
        "degraded mock-SSH repair must exit 1 (never silently return 0)"
    );
    assert!(
        rep_out.stderr.is_empty(),
        "JSON degraded repair must emit single JSON doc with empty stderr, got: {}",
        String::from_utf8_lossy(&rep_out.stderr)
    );
    let rep_json: serde_json::Value = serde_json::from_slice(&rep_out.stdout).expect("repair JSON");
    assert_eq!(rep_json["data"]["status"], "degraded");
    assert_eq!(rep_json["data"]["action"], "reset_without_refresh");
    assert_eq!(rep_json["data"]["new_state"], "drifting");
    assert_eq!(rep_json["data"]["refreshed_from_observation"], false);
    assert!(
        rep_json["data"]["probe_error"]
            .as_str()
            .is_some_and(|e| !e.is_empty()),
        "degraded repair must surface probe_error"
    );
    assert!(
        !rep_json["data"]["audit_id"]
            .as_str()
            .unwrap_or("")
            .is_empty(),
        "repair must emit an audit_id"
    );

    // 7. Healed build observation on worker-b (sibling-dep restored) ->
    //    worker-b returns to Ready and wins priority routing (120 > 100).
    let heal_sel = select_worker_socket(
        &env.socket_path,
        &format!(
            "project={}&cores=1&preferred_worker=worker-b&strict_worker=1&local_wrapper_id=rchw-heal-b",
            percent_encode(&real_hook_project)
        ),
    );
    let heal_bid = heal_sel.build_id.expect("heal_bid");
    let obs_heal = rch_common::RepoConvergenceObservationRequest {
        schema_version: rch_common::REPO_CONVERGENCE_OBSERVATION_SCHEMA_VERSION,
        worker_id: "worker-b".to_string(),
        build_id: heal_bid,
        local_wrapper_id: "rchw-heal-b".to_string(),
        daemon_incarnation: Some(incarnation),
        namespace: namespace.clone(),
        closure_key: app_str.clone(),
        closure_version: app_digest.clone(),
        required_repos: vec![app_str.clone(), dep_str.clone()],
        observed_repos: vec![app_str.clone(), dep_str.clone()],
        missing_repos: vec![],
        synced_count: 2,
        skipped_count: 0,
        failed_count: 0,
        duration_ms: 6,
        observed_at_unix_ms: now_unix_ms(),
        report_seq: 2,
        failure: None,
    };
    let heal_resp = post_observation(&env.socket_path, &obs_heal);
    assert_eq!(heal_resp["accepted"], true);
    assert_eq!(heal_resp["drift_state"], "ready");
    release_worker_socket(
        &env.socket_path,
        "worker-b",
        1,
        heal_bid,
        "rchw-heal-b",
        0,
        "",
    );

    let final_sel = select_worker_socket(
        &env.socket_path,
        &format!(
            "project={}&cores=1&cwd={}&convergence_namespace={}&convergence_closure_key={}&convergence_closure_version={}&local_wrapper_id=rchw-final",
            percent_encode(&real_hook_project),
            percent_encode(&app_str),
            percent_encode(&namespace),
            percent_encode(&app_str),
            percent_encode(&app_digest),
        ),
    );
    let final_worker = final_sel.worker.expect("final routed worker");
    assert_eq!(
        final_worker.id.as_str(),
        "worker-b",
        "once healed to Ready, higher-priority worker-b must win selection again"
    );
    release_worker_socket(
        &env.socket_path,
        "worker-b",
        1,
        final_sel.build_id.unwrap(),
        "rchw-final",
        0,
        "",
    );
    assert_eq!(fetch_active_build_count(&env.socket_path), 0);

    env.harness.logger.info(format!(
        "[e2e::repo_convergence] correlation_id={correlation_id} app_digest={app_digest} duration_ms={} verdict=pass",
        started.elapsed().as_millis()
    ));
}

// ============================================================================
// Scenario 3: Stale/Reordered/Forged Replies, Cancellation Invalidation, and
// Daemon Restart Incarnation Isolation (never stale Ready)
// ============================================================================

#[test]
#[serial]
fn test_e2e_repo_convergence_stale_reply_restart_and_cancellation() {
    let _guard = rch_common::test_guard!();
    let started = Instant::now();
    let correlation_id = "e2e-conv-restart-003";
    let env = create_convergence_harness("repo_conv_restart").expect("harness");

    let app_dir = env.projects_root.join("app");
    std::fs::create_dir_all(&app_dir).unwrap();
    let root_str = env.projects_root.to_string_lossy().to_string();
    let app_str = std::fs::canonicalize(&app_dir)
        .unwrap()
        .to_string_lossy()
        .to_string();
    let namespace = format!("canonical:{root_str}");
    let app_digest =
        rch_common::compute_convergence_closure_version(std::slice::from_ref(&app_str), None);

    let workers = WorkersFixture::empty()
        .add_worker(create_worker("worker-a", "localhost", 4, 100))
        .add_worker(create_worker("worker-b", "localhost", 4, 100));
    setup_workers_and_start_daemon(&env, &workers).expect("start rchd #1");
    let inc1 = fetch_daemon_incarnation(&env.socket_path);

    let sel = select_worker_socket(
        &env.socket_path,
        "project=app-11223344&cores=1&preferred_worker=worker-a&strict_worker=1&local_wrapper_id=rchw-real",
    );
    let build_id = sel.build_id.expect("build_id");

    // 1. Forged owner rejected with zero state mutation.
    let forged = rch_common::RepoConvergenceObservationRequest {
        schema_version: rch_common::REPO_CONVERGENCE_OBSERVATION_SCHEMA_VERSION,
        worker_id: "worker-a".to_string(),
        build_id,
        local_wrapper_id: "rchw-forged".to_string(),
        daemon_incarnation: Some(inc1.clone()),
        namespace: namespace.clone(),
        closure_key: app_str.clone(),
        closure_version: app_digest.clone(),
        required_repos: vec![app_str.clone()],
        observed_repos: vec![app_str.clone()],
        missing_repos: vec![],
        synced_count: 1,
        skipped_count: 0,
        failed_count: 0,
        duration_ms: 2,
        observed_at_unix_ms: now_unix_ms(),
        report_seq: 1,
        failure: None,
    };
    let forged_resp = post_observation(&env.socket_path, &forged);
    assert_eq!(forged_resp["accepted"], false);

    // 2. Valid seq=2 observation transitions worker-a to Ready; reordered seq=1 stale reply ignored.
    let valid_seq2 = rch_common::RepoConvergenceObservationRequest {
        local_wrapper_id: "rchw-real".to_string(),
        report_seq: 2,
        ..forged.clone()
    };
    assert_eq!(
        post_observation(&env.socket_path, &valid_seq2)["accepted"],
        true
    );

    let stale_seq1 = rch_common::RepoConvergenceObservationRequest {
        local_wrapper_id: "rchw-real".to_string(),
        observed_repos: vec![],
        missing_repos: vec![app_str.clone()],
        failed_count: 1,
        report_seq: 1,
        ..forged.clone()
    };
    let stale_resp = post_observation(&env.socket_path, &stale_seq1);
    assert_eq!(stale_resp["accepted"], false);
    assert_eq!(stale_resp["reason"], "stale_reordered_observation");

    // Seed worker-b Ready too so when worker-a invalidates to stale, fleet
    // status MUST report "partial" (mixed ready + stale, never "healthy").
    let sel_b = select_worker_socket(
        &env.socket_path,
        "project=app-11223344&cores=1&preferred_worker=worker-b&strict_worker=1&local_wrapper_id=rchw-real-b",
    );
    let bid_b = sel_b.build_id.expect("bid_b");
    let valid_b = rch_common::RepoConvergenceObservationRequest {
        worker_id: "worker-b".to_string(),
        build_id: bid_b,
        local_wrapper_id: "rchw-real-b".to_string(),
        report_seq: 1,
        ..valid_seq2.clone()
    };
    assert_eq!(
        post_observation(&env.socket_path, &valid_b)["accepted"],
        true
    );
    release_worker_socket(&env.socket_path, "worker-b", 1, bid_b, "rchw-real-b", 0, "");

    // 3. Releasing with `worker_live_checkout_refused=1` invalidates worker-a to stale (never stale ready),
    //    and fleet status with 1 Ready + 1 Stale MUST report "partial" (never "healthy").
    release_worker_socket(
        &env.socket_path,
        "worker-a",
        1,
        build_id,
        "rchw-real",
        1,
        "&worker_live_checkout_refused=1",
    );
    let after_refusal = run_rch_cli(
        &env,
        &["convergence", "status", "--worker", "worker-a", "--json"],
    );
    let after_refusal_json: serde_json::Value =
        serde_json::from_slice(&after_refusal.stdout).expect("status JSON");
    assert_eq!(
        after_refusal_json["data"]["workers"][0]["drift_state"],
        "stale"
    );
    let mixed_fleet = run_rch_cli(&env, &["convergence", "status", "--json"]);
    assert!(mixed_fleet.status.success());
    let mixed_fleet_json: serde_json::Value =
        serde_json::from_slice(&mixed_fleet.stdout).expect("mixed fleet status JSON");
    assert_eq!(
        mixed_fleet_json["data"]["status"], "partial",
        "mixed ready + stale fleet must report partial, never healthy"
    );
    assert_eq!(mixed_fleet_json["data"]["summary"]["ready"], 1);
    assert_eq!(mixed_fleet_json["data"]["summary"]["stale"], 1);

    // 4. Restart daemon cleanly -> new incarnation, empty/unknown convergence (never stale ready),
    //    and replayed pre-restart incarnation observation is rejected cleanly.
    env.harness.stop_all_processes();
    let _ = std::fs::remove_file(&env.socket_path);
    setup_workers_and_start_daemon(&env, &workers).expect("restart rchd #2");
    let inc2 = fetch_daemon_incarnation(&env.socket_path);
    assert_ne!(inc1, inc2, "restarted daemon must mint a new incarnation");

    let post_restart = run_rch_cli(&env, &["convergence", "status", "--json"]);
    assert!(post_restart.status.success());
    let post_restart_json: serde_json::Value =
        serde_json::from_slice(&post_restart.stdout).expect("post-restart status JSON");
    assert_eq!(post_restart_json["data"]["status"], "unknown");
    assert_eq!(post_restart_json["data"]["summary"]["total_workers"], 0);

    // Persisted live-checkout fence (`bd-1tash`) survives daemon restart:
    // selecting `worker-a` for the refused project MUST stay excluded until
    // the fence expires, while an unfenced worker (`worker-b`) remains selectable.
    let sel_fenced = select_worker_socket(
        &env.socket_path,
        "project=app-11223344&cores=1&preferred_worker=worker-a&strict_worker=1&local_wrapper_id=rchw-post-restart-fenced",
    );
    assert!(
        sel_fenced.worker.is_none() && sel_fenced.build_id.is_none(),
        "worker-a live-checkout fence must persist across daemon restart (bd-1tash): {sel_fenced:?}"
    );
    let fenced_diag = sel_fenced
        .diagnostics
        .as_ref()
        .and_then(|d| d.workers.iter().find(|w| w.worker_id.0 == "worker-a"))
        .expect("worker-a diagnostic after restart");
    assert!(
        fenced_diag
            .reason_codes
            .iter()
            .any(|code| code == "project.live_checkout_fenced"),
        "worker-a must report project.live_checkout_fenced after restart: {:?}",
        fenced_diag.reason_codes
    );

    let sel2 = select_worker_socket(
        &env.socket_path,
        "project=app-11223344&cores=1&preferred_worker=worker-b&strict_worker=1&local_wrapper_id=rchw-post-restart",
    );
    let bid2 = sel2.build_id.expect("bid2");
    let old_inc_obs = rch_common::RepoConvergenceObservationRequest {
        worker_id: "worker-b".to_string(),
        build_id: bid2,
        local_wrapper_id: "rchw-post-restart".to_string(),
        daemon_incarnation: Some(inc1),
        report_seq: 1,
        ..valid_seq2
    };
    let old_inc_resp = post_observation(&env.socket_path, &old_inc_obs);
    assert_eq!(old_inc_resp["accepted"], false);
    assert_eq!(old_inc_resp["reason"], "daemon_incarnation_mismatch");

    release_worker_socket(
        &env.socket_path,
        "worker-b",
        1,
        bid2,
        "rchw-post-restart",
        0,
        "",
    );
    assert_eq!(fetch_active_build_count(&env.socket_path), 0);

    env.harness.logger.info(format!(
        "[e2e::repo_convergence] correlation_id={correlation_id} duration_ms={} verdict=pass",
        started.elapsed().as_millis()
    ));
}
