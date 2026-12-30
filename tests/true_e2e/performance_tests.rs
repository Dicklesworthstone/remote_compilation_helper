//! True E2E Tests: Performance & Timing Budget Verification
//!
//! Classifier timing, SSH connection latency and a strict delivery pilot.
//! The selector and overhead targets require separate daemon and paired build
//! measurements. Neither a connection nor a single delivery proves them.
//!
//! # Timing Budgets
//!
//! - Hook decision (non-compilation): <1ms, panic at 5ms
//! - Hook decision (compilation): <5ms, panic at 10ms
//! - Worker selection: <10ms, panic at 50ms
//! - Full pipeline overhead: <15%, panic at 50%
//!
//! # Running These Tests
//!
//! ```bash
//! cargo test --features true-e2e performance_tests -- --nocapture
//! ```
//!
//! # Bead Reference
//!
//! This implements bead bd-1nhd: True E2E Performance & Timing Budget Tests

use rch_common::e2e::{LogLevel, LogSource, TestLoggerBuilder, TestWorkersConfig};
use rch_common::patterns::classify_command;
use rch_common::ssh::{KnownHostsPolicy, SshClient, SshOptions};
use std::time::{Duration, Instant};

#[path = "upload_accounting.rs"]
mod upload_accounting;

// =============================================================================
// Timing Budget Constants
// =============================================================================

/// Budget for non-compilation hook decision (microseconds)
const NON_COMPILE_BUDGET_US: u64 = 1_000; // 1ms
/// Panic threshold for non-compilation hook decision (microseconds)
const NON_COMPILE_PANIC_US: u64 = 5_000; // 5ms

/// Budget for compilation hook decision (microseconds)
const COMPILE_BUDGET_US: u64 = 5_000; // 5ms
/// Panic threshold for compilation hook decision (microseconds)
const COMPILE_PANIC_US: u64 = 10_000; // 10ms

/// Budget for worker selection (microseconds)
const WORKER_SELECTION_BUDGET_US: u64 = 10_000; // 10ms
/// Panic threshold for worker selection (microseconds)
const WORKER_SELECTION_PANIC_US: u64 = 50_000; // 50ms

/// Number of samples for statistical significance
const SAMPLE_COUNT: usize = 100;
/// Minimum mean latency where coefficient-of-variation is meaningful.
const TIMING_CONSISTENCY_CV_MIN_MEAN_US: u64 = 50;
/// Maximum allowed coefficient-of-variation once measurements are above noise floor.
const TIMING_CONSISTENCY_MAX_CV: f64 = 2.0;

// =============================================================================
// Statistical Utilities
// =============================================================================

/// Timing statistics for a set of measurements
#[derive(Debug)]
struct TimingStats {
    mean_us: u64,
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    max_us: u64,
    min_us: u64,
    stddev_us: f64,
    samples: usize,
}

impl TimingStats {
    fn compute(samples: &[Duration]) -> Self {
        if samples.is_empty() {
            return Self {
                mean_us: 0,
                p50_us: 0,
                p95_us: 0,
                p99_us: 0,
                max_us: 0,
                min_us: 0,
                stddev_us: 0.0,
                samples: 0,
            };
        }

        let mut us_values: Vec<u64> = samples.iter().map(|d| d.as_micros() as u64).collect();
        us_values.sort_unstable();

        let n = us_values.len();
        let sum: u64 = us_values.iter().sum();
        let mean = sum / n as u64;

        // Calculate standard deviation
        let variance: f64 = us_values
            .iter()
            .map(|&x| {
                let diff = x as f64 - mean as f64;
                diff * diff
            })
            .sum::<f64>()
            / n as f64;
        let stddev = variance.sqrt();

        Self {
            mean_us: mean,
            p50_us: us_values[n / 2],
            p95_us: us_values[(n * 95) / 100],
            p99_us: us_values[(n * 99) / 100],
            max_us: us_values[n - 1],
            min_us: us_values[0],
            stddev_us: stddev,
            samples: n,
        }
    }
}

// =============================================================================
// Test Infrastructure
// =============================================================================

/// Skip the test if no real workers are available.
fn require_workers() -> Option<TestWorkersConfig> {
    rch_common::e2e::load_workers_or_skip()
}

/// Get a single enabled worker for testing.
fn get_test_worker(config: &TestWorkersConfig) -> Option<&rch_common::e2e::TestWorkerEntry> {
    config.enabled_workers().first().copied()
}

// =============================================================================
// Hook Classification Performance Tests
// =============================================================================

/// Test: Non-compilation command classification must be <1ms
///
/// Verifies that common non-compilation commands are rejected quickly.
#[tokio::test]
async fn test_hook_classification_non_compile() {
    let logger = TestLoggerBuilder::new("test_hook_classification_non_compile")
        .print_realtime(true)
        .build();

    logger.log_with_context(
        LogLevel::Info,
        LogSource::Custom("performance".to_string()),
        "Starting non-compilation classification timing test",
        vec![
            ("phase".to_string(), "setup".to_string()),
            ("budget_us".to_string(), NON_COMPILE_BUDGET_US.to_string()),
            ("panic_us".to_string(), NON_COMPILE_PANIC_US.to_string()),
            ("samples".to_string(), SAMPLE_COUNT.to_string()),
        ],
    );

    // Non-compilation commands to test
    let commands = vec![
        "ls -la",
        "git status",
        "echo hello",
        "cat README.md",
        "pwd",
        "cd /tmp",
        "mkdir -p test",
        "rm -rf temp",
        "cp file1 file2",
        "mv old new",
    ];

    for cmd in &commands {
        let mut samples = Vec::with_capacity(SAMPLE_COUNT);

        for _ in 0..SAMPLE_COUNT {
            let start = Instant::now();
            let classification = classify_command(cmd);
            let elapsed = start.elapsed();
            samples.push(elapsed);

            // Verify it's correctly classified as non-compilation
            assert!(
                !classification.is_compilation,
                "Command '{}' should be classified as non-compilation",
                cmd
            );
        }

        let stats = TimingStats::compute(&samples);

        logger.log_with_context(
            LogLevel::Info,
            LogSource::Custom("performance".to_string()),
            "Classification timing measured",
            vec![
                ("phase".to_string(), "measure".to_string()),
                ("cmd".to_string(), cmd.to_string()),
                ("classification".to_string(), "non_compile".to_string()),
                ("mean_us".to_string(), stats.mean_us.to_string()),
                ("p50_us".to_string(), stats.p50_us.to_string()),
                ("p95_us".to_string(), stats.p95_us.to_string()),
                ("p99_us".to_string(), stats.p99_us.to_string()),
                ("max_us".to_string(), stats.max_us.to_string()),
                ("budget_us".to_string(), NON_COMPILE_BUDGET_US.to_string()),
                (
                    "within_budget".to_string(),
                    (stats.p95_us <= NON_COMPILE_BUDGET_US).to_string(),
                ),
            ],
        );

        // Verify panic threshold not exceeded
        assert!(
            stats.max_us < NON_COMPILE_PANIC_US,
            "Command '{}' exceeded panic threshold: max {}us > {}us",
            cmd,
            stats.max_us,
            NON_COMPILE_PANIC_US
        );

        // Verify p95 is within budget (allow some variance)
        assert!(
            stats.p95_us <= NON_COMPILE_BUDGET_US,
            "Command '{}' p95 exceeded budget: {}us > {}us",
            cmd,
            stats.p95_us,
            NON_COMPILE_BUDGET_US
        );
    }

    logger.info("Non-compilation classification timing test passed");
    logger.print_summary();
}

/// Test: Compilation command classification must be <5ms
///
/// Verifies that compilation commands are classified within budget.
#[tokio::test]
async fn test_hook_classification_compile() {
    let logger = TestLoggerBuilder::new("test_hook_classification_compile")
        .print_realtime(true)
        .build();

    logger.log_with_context(
        LogLevel::Info,
        LogSource::Custom("performance".to_string()),
        "Starting compilation classification timing test",
        vec![
            ("phase".to_string(), "setup".to_string()),
            ("budget_us".to_string(), COMPILE_BUDGET_US.to_string()),
            ("panic_us".to_string(), COMPILE_PANIC_US.to_string()),
            ("samples".to_string(), SAMPLE_COUNT.to_string()),
        ],
    );

    // Compilation commands to test
    let commands = vec![
        "cargo build",
        "cargo build --release",
        "cargo test",
        "cargo check",
        "cargo clippy",
        "cargo build -p mypackage",
        "cargo test --features foo",
        "cargo build --target x86_64-unknown-linux-gnu",
        "rustc src/main.rs",
        "gcc hello.c -o hello",
    ];

    for cmd in &commands {
        let mut samples = Vec::with_capacity(SAMPLE_COUNT);

        for _ in 0..SAMPLE_COUNT {
            let start = Instant::now();
            let classification = classify_command(cmd);
            let elapsed = start.elapsed();
            samples.push(elapsed);

            // Verify it's correctly classified as compilation
            assert!(
                classification.is_compilation,
                "Command '{}' should be classified as compilation",
                cmd
            );
        }

        let stats = TimingStats::compute(&samples);

        logger.log_with_context(
            LogLevel::Info,
            LogSource::Custom("performance".to_string()),
            "Classification timing measured",
            vec![
                ("phase".to_string(), "measure".to_string()),
                ("cmd".to_string(), cmd.to_string()),
                ("classification".to_string(), "compile".to_string()),
                ("mean_us".to_string(), stats.mean_us.to_string()),
                ("p50_us".to_string(), stats.p50_us.to_string()),
                ("p95_us".to_string(), stats.p95_us.to_string()),
                ("p99_us".to_string(), stats.p99_us.to_string()),
                ("max_us".to_string(), stats.max_us.to_string()),
                ("budget_us".to_string(), COMPILE_BUDGET_US.to_string()),
                (
                    "within_budget".to_string(),
                    (stats.p95_us <= COMPILE_BUDGET_US).to_string(),
                ),
            ],
        );

        // Verify panic threshold not exceeded
        assert!(
            stats.max_us < COMPILE_PANIC_US,
            "Command '{}' exceeded panic threshold: max {}us > {}us",
            cmd,
            stats.max_us,
            COMPILE_PANIC_US
        );

        // Verify p95 is within budget
        assert!(
            stats.p95_us <= COMPILE_BUDGET_US,
            "Command '{}' p95 exceeded budget: {}us > {}us",
            cmd,
            stats.p95_us,
            COMPILE_BUDGET_US
        );
    }

    logger.info("Compilation classification timing test passed");
    logger.print_summary();
}

/// Test: Long/complex commands still classified quickly
///
/// Verifies that commands with many arguments don't cause slowdowns.
#[tokio::test]
async fn test_hook_classification_complex_commands() {
    let logger = TestLoggerBuilder::new("test_hook_classification_complex_commands")
        .print_realtime(true)
        .build();

    logger.log_with_context(
        LogLevel::Info,
        LogSource::Custom("performance".to_string()),
        "Starting complex command classification timing test",
        vec![
            ("phase".to_string(), "setup".to_string()),
            ("scenario".to_string(), "complex_commands".to_string()),
        ],
    );

    // Complex commands with many arguments
    let complex_commands = vec![
        // Long cargo command with many features
        "cargo build --release --features feat1,feat2,feat3,feat4,feat5 --target x86_64-unknown-linux-gnu --jobs 4 --message-format json",
        // Long cargo test with filters
        "cargo test --workspace --release --features full -- --test-threads=1 --nocapture test_name_filter",
        // Long gcc command
        "gcc -Wall -Wextra -O2 -march=native -flto -I/usr/include -L/usr/lib src/main.c src/util.c src/network.c -o output -lpthread -lssl -lcrypto",
        // Piped command (should be non-compilation)
        "cargo build 2>&1 | tee build.log | grep -E 'error|warning'",
    ];

    for cmd in &complex_commands {
        let mut samples = Vec::with_capacity(SAMPLE_COUNT);

        for _ in 0..SAMPLE_COUNT {
            let start = Instant::now();
            let _classification = classify_command(cmd);
            let elapsed = start.elapsed();
            samples.push(elapsed);
        }

        let stats = TimingStats::compute(&samples);

        logger.log_with_context(
            LogLevel::Info,
            LogSource::Custom("performance".to_string()),
            "Complex command timing measured",
            vec![
                ("phase".to_string(), "measure".to_string()),
                ("cmd_len".to_string(), cmd.len().to_string()),
                ("mean_us".to_string(), stats.mean_us.to_string()),
                ("p50_us".to_string(), stats.p50_us.to_string()),
                ("p95_us".to_string(), stats.p95_us.to_string()),
                ("max_us".to_string(), stats.max_us.to_string()),
            ],
        );

        // Complex commands should still be within the compile budget
        assert!(
            stats.max_us < COMPILE_PANIC_US,
            "Complex command exceeded panic threshold: max {}us > {}us",
            stats.max_us,
            COMPILE_PANIC_US
        );
    }

    logger.info("Complex command classification timing test passed");
    logger.print_summary();
}

// =============================================================================
// Worker connection performance
// =============================================================================

/// Check the SSH transport against its configured connection timeout.
#[tokio::test]
#[ignore = "requires live workers (set RCH_E2E_REQUIRE_WORKERS=1 and pass --include-ignored)"]
async fn test_worker_ssh_connection_timing() {
    let logger = TestLoggerBuilder::new("test_worker_ssh_connection_timing")
        .print_realtime(true)
        .build();

    logger.log_with_context(
        LogLevel::Info,
        LogSource::Custom("performance".to_string()),
        "Starting SSH connection timing test",
        vec![
            ("phase".to_string(), "setup".to_string()),
            (
                "separate_selector_budget_us".to_string(),
                WORKER_SELECTION_BUDGET_US.to_string(),
            ),
            (
                "separate_selector_panic_us".to_string(),
                WORKER_SELECTION_PANIC_US.to_string(),
            ),
        ],
    );

    let Some(config) = require_workers() else {
        logger.warn("Test skipped: no workers available");
        return;
    };

    let Some(worker_entry) = get_test_worker(&config) else {
        logger.warn("Test skipped: no enabled worker found");
        crate::skip_or_fail_prereq(
            "test_worker_ssh_connection_timing",
            "enabled_worker",
            "no enabled worker found",
        );
        return;
    };

    // This goes directly to an already chosen worker.
    let iterations = 10;
    let mut samples = Vec::with_capacity(iterations);
    let mut failures = Vec::new();

    for i in 0..iterations {
        let worker_config = worker_entry.to_worker_config();
        let options = SshOptions {
            connect_timeout: Duration::from_secs(config.settings.ssh_connection_timeout_secs),
            known_hosts: KnownHostsPolicy::Add,
            ..Default::default()
        };

        let start = Instant::now();
        let mut client = SshClient::new(worker_config, options);
        let result = client.connect().await;
        let elapsed = start.elapsed();

        let succeeded = match result {
            Ok(()) => {
                samples.push(elapsed);
                client.disconnect().await.ok();
                true
            }
            Err(e) => {
                let msg = format!("iteration {i}: {e}");
                logger.error(format!(
                    "SSH connection failed for worker {} on {msg}",
                    worker_entry.id
                ));
                failures.push(msg);
                false
            }
        };

        logger.log_with_context(
            LogLevel::Info,
            LogSource::Custom("performance".to_string()),
            "Connection timing measured",
            vec![
                ("phase".to_string(), "measure".to_string()),
                ("iteration".to_string(), i.to_string()),
                ("elapsed_ms".to_string(), elapsed.as_millis().to_string()),
                ("success".to_string(), succeeded.to_string()),
            ],
        );
    }

    assert!(
        failures.is_empty(),
        "SSH connection failed during connection timing for worker {} ({}/{iterations} failed): {}",
        worker_entry.id,
        failures.len(),
        failures.join("; ")
    );
    assert_eq!(
        samples.len(),
        iterations,
        "All {iterations} SSH connection timing iterations must succeed for worker {}",
        worker_entry.id
    );

    let stats = TimingStats::compute(&samples);
    let timeout_secs = config.settings.ssh_connection_timeout_secs;
    let timeout_budget_us = timeout_secs.saturating_mul(1_000_000);

    logger.log_with_context(
        LogLevel::Info,
        LogSource::Custom("performance".to_string()),
        "Worker connection statistics",
        vec![
            ("phase".to_string(), "stats".to_string()),
            ("samples".to_string(), stats.samples.to_string()),
            ("mean_ms".to_string(), (stats.mean_us / 1000).to_string()),
            ("p95_ms".to_string(), (stats.p95_us / 1000).to_string()),
            ("max_ms".to_string(), (stats.max_us / 1000).to_string()),
            (
                "timeout_budget_us".to_string(),
                timeout_budget_us.to_string(),
            ),
        ],
    );

    assert!(
        stats.p95_us <= timeout_budget_us,
        "Worker {} connection p95 ({}us) exceeded SSH connection timeout budget ({timeout_budget_us}us)",
        worker_entry.id,
        stats.p95_us
    );

    logger.info("SSH connection timing test completed");
    logger.print_summary();
}

/// A prebuilt harness may name a Cargo target directory that exists only on
/// the builder. Keep every command, including preview and attach, on the
/// same dispatcher client and identify the binary in the captured test log.
fn live_probe_client() -> anyhow::Result<std::path::PathBuf> {
    let client: std::path::PathBuf = std::env::var_os("RCH_E2E_RCH_BIN")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_rch").into())
        .into();
    identify_live_client(&client)?;
    Ok(client)
}

fn identify_live_client(cli: &std::path::Path) -> anyhow::Result<()> {
    anyhow::ensure!(cli.is_absolute(), "use an absolute client path");
    let version = std::process::Command::new(cli).arg("--version").output()?;
    let name = std::str::from_utf8(&version.stdout)?.trim();
    anyhow::ensure!(
        version.status.success() && name.starts_with("rch "),
        "{version:?}"
    );
    let digest = blake3::Hasher::new()
        .update_reader(std::fs::File::open(cli)?)?
        .finalize();
    eprintln!("cli={} version={name} blake3={digest}", cli.display());
    Ok(())
}

#[test]
fn live_probe_client_identity() -> anyhow::Result<()> {
    let client = live_probe_client()?;
    assert!(identify_live_client(std::path::Path::new("rch")).is_err());
    assert!(identify_live_client(&client.join("missing")).is_err());
    Ok(())
}

/// The pinned live worker and a fresh copy of the probe project.
fn live_probe_project(
    rch: impl AsRef<std::ffi::OsStr>,
) -> anyhow::Result<(String, tempfile::TempDir)> {
    use anyhow::{Context, ensure};
    use serde_json::Value;
    use std::process::Command;

    let worker = std::env::var("RCH_WORKER").context("select a live RCH_WORKER")?;
    ensure!(
        !worker.is_empty() && !worker.contains(','),
        "pin one worker"
    );
    for key in ["RCH_MOCK_SSH", "RCH_TEST_MODE"] {
        ensure!(std::env::var_os(key).is_none(), "unset {key} for live work");
    }

    // The usual system temp directory is outside most fleets' canonical
    // roots. Exercise the real path policy and keep the reports for inspection.
    let config = Command::new(rch)
        .args(["--json", "config", "get", "path_topology.canonical_root"])
        .output()?;
    ensure!(config.status.success(), "could not query the project root");
    let config: Value = serde_json::from_slice(&config.stdout)?;
    let root = config["data"]["value"]
        .as_str()
        .context("missing project root")?;
    let project = tempfile::Builder::new()
        .prefix("rch-live-fixture-")
        .disable_cleanup(true)
        .tempdir_in(root)?;
    eprintln!("delivery fixture {}", project.path().display());
    // A prebuilt test can have a worker-only CARGO_MANIFEST_DIR. The
    // report runner starts in the dispatcher's matching checkout.
    let fixture = if std::env::var_os("RCH_E2E_RCH_BIN").is_some() {
        std::env::current_dir()?.join("tests/true_e2e/fixtures/hello_world")
    } else {
        crate::fixtures_dir().join("hello_world")
    };
    crate::copy_fixture_tree_skip_target(&fixture, project.path())?;
    Ok((worker, project))
}

fn upload_events(stderr: &str) -> Vec<serde_json::Value> {
    stderr
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|row| row["target"] == "rch::source_upload")
        .map(|row| row["fields"].clone())
        .collect()
}

// For deliveries with exactly one observed start and one admission.
fn delivered_upload(
    events: &[serde_json::Value],
    wrapper: &str,
    worker: &str,
    build: u64,
) -> anyhow::Result<u64> {
    let admission = upload_accounting::Attempt {
        worker,
        build,
        started: Some(true),
    };
    let uploads = upload_accounting::account(events, wrapper, &[admission])?;
    anyhow::ensure!(
        uploads.unknown_attempts == 0
            && uploads.sent.upper == Some(uploads.sent.lower)
            && uploads.unstarted.upper == Some(0),
        "incomplete rsync evidence for {wrapper}: {uploads:?}"
    );
    Ok(uploads.sent.lower)
}

/// Run on a dispatcher with RCH_WORKER set to a dedicated Linux worker.
/// A refused run or missing output fails this pilot. It never falls back to
/// manual SSH, and its intentional failures are not successful build samples.
#[test]
#[ignore = "requires an explicit live RCH_WORKER, daemon and Rust toolchain"]
fn strict_remote_delivery() -> anyhow::Result<()> {
    use anyhow::{Context, ensure};
    use serde_json::Value;
    use std::process::Command;

    let client = live_probe_client()?;
    let (worker, project) = live_probe_project(&client)?;
    let decode = |format: &str, bytes: &[u8]| -> anyhow::Result<Value> {
        let text = std::str::from_utf8(bytes)?;
        if format == "--json" {
            Ok(serde_json::from_str(text)?)
        } else {
            let mut receipt = serde_json::from_str(&toon_rust::toon_to_json(text)?)?;
            rch_common::testing::normalize_toon_integral_floats(&mut receipt);
            Ok(receipt)
        }
    };
    // Two control deliveries then one traced delivery under the same options.
    // Record caller and transfer intervals independently. One such triplet
    // alone says nothing about a fleet tail percentile.
    for (trial, (exit, missing, format)) in [
        (0, false, "--json"),
        (0, false, "--json"),
        (0, false, "--json"),
        (17, false, "--json"),
        (120, false, "--json"),
        (102, false, "--json"),
        (102, false, "--format=toon"),
        (103, false, "--json"),
        (0, true, "--json"),
        (17, true, "--json"),
        (102, true, "--json"),
        (102, true, "--format=toon"),
    ]
    .into_iter()
    .enumerate()
    {
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let directory = format!("report-{nonce}");
        let absent = format!("missing-{nonce}");
        let wrapper_exit = if missing { 102 } else { exit };
        let report = project.path().join(&directory).join("argv");
        ensure!(!report.try_exists()?, "stale output for {nonce}");
        let code = exit.to_string();
        let args = [
            "--rch-probe",
            &nonce,
            &code,
            "--help-json",
            "--capabilities",
            "--format",
            "toon",
            "",
            "two words",
        ];
        let mut command = Command::new(&client);
        if trial < 3 {
            let filter = if trial == 2 {
                "warn,rch::source_upload=debug"
            } else {
                "warn"
            };
            command
                .env("RUST_LOG", filter)
                .env("RCH_LOG_FORMAT", "json");
        }
        command
            .current_dir(project.path())
            .args([format, "exec", "--worker", &worker, "--require-remote"])
            .args(["--job", "--result-dir", &directory]);
        // The payload always writes its nonce-bound argv. A second declared
        // directory is deliberately absent even when the payload exits 102.
        if missing {
            command.args(["--result-dir", &absent]);
        }
        command
            .arg("--")
            .args(["cargo", "run", "--quiet", "--offline", "-j", "1", "--"])
            .args(args);
        let started = Instant::now();
        let output = command.output()?;
        let stdout = std::str::from_utf8(&output.stdout)?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        ensure!(
            output.status.code() == Some(wrapper_exit),
            "{nonce}: {:?} {stdout} {stderr}",
            output.status
        );
        // In machine mode the remote process streams to stderr. Any extra
        // output on stdout would break a consumer reading a single receipt.
        let marker = format!("rch-probe {nonce}");
        ensure!(
            stderr.lines().filter(|line| *line == marker).count() == 1,
            "expected one start for {nonce}: {stdout} {stderr}"
        );
        let receipt = decode(format, &output.stdout)
            .with_context(|| format!("invalid receipt for {nonce}: {stdout}"))?;
        let admission = &receipt["admission"];
        let outcome = if missing {
            ensure!(
                receipt["payload_exit_code"] == exit
                    && receipt["result_dirs"][1]["path"] == absent
                    && receipt["result_dirs"][1]["status"] == "collection_failed",
                "missing collection evidence for {nonce}: {receipt}"
            );
            "collection_error"
        } else {
            "completed"
        };
        ensure!(
            receipt["location"] == "remote"
                && receipt["outcome"] == outcome
                && receipt["remote_exit_code"] == wrapper_exit
                && receipt["worker_id"] == worker
                && receipt["remote_attempts"] == 1
                && admission["worker_id"] == worker
                && admission["strict_remote"] == true
                && admission["terminal_acknowledged"] == !missing,
            "unconfirmed delivery for {nonce}: {receipt}"
        );
        let delivered = std::fs::read(&report)?;
        let elapsed = started.elapsed();
        let expected = format!("{}\0", args.join("\0"));
        ensure!(
            delivered == expected.as_bytes(),
            "stale or changed argv for {nonce}"
        );
        let result = &receipt["result_dirs"][0];
        ensure!(
            result["path"] == directory
                && result["status"] == "ok"
                && result["files"].as_u64().is_some_and(|n| n > 0)
                && result["bytes"].as_u64().is_some_and(|n| n > 0)
                && receipt["transfer"]["download_files"] == result["files"]
                && receipt["transfer"]["download_bytes"] == result["bytes"],
            "inconsistent result transfer for {nonce}: {receipt}"
        );
        let wrapper = admission["local_wrapper_id"]
            .as_str()
            .context("missing wrapper")?
            .to_owned();
        let build = admission["remote_build_id"]
            .as_str()
            .context("missing build")?
            .parse::<u64>()?;
        let build_text = build.to_string();
        ensure!(admission["remote_build_id"].as_str() == Some(build_text.as_str()));
        if trial < 3 {
            let events = upload_events(&stderr);
            if trial == 2 {
                let sent = delivered_upload(&events, &wrapper, &worker, build)?;
                ensure!(Some(sent) == receipt["transfer"]["upload_bytes"].as_u64());
            } else {
                ensure!(events.is_empty(), "unexpected control diagnostics");
            }
            eprintln!(
                "trial={trial} caller_us={} sync_ms={} upload_bytes={} download_bytes={}",
                elapsed.as_micros(),
                receipt["timing"]["sync_up"],
                receipt["transfer"]["upload_bytes"],
                result["bytes"]
            );
        }
        let total = receipt["duration_ms"]
            .as_u64()
            .context("missing duration")?;
        ensure!(receipt["timing"]["total"] == total && u128::from(total) <= elapsed.as_millis());
        eprintln!(
            "nonce={nonce} worker={worker} wrapper={wrapper} build={build} starts=1 exit={exit} wrapper_exit={wrapper_exit} delivered_us={} receipt={receipt}",
            elapsed.as_micros()
        );
        // The caller lost stdout. Inspect by wrapper alone. Only explicit
        // recovery may reconcile the missing directory and settle ownership.
        drop(output);
        drop(receipt);
        let inspect = |action: &str, delivery: &str, ack: bool| -> anyhow::Result<Value> {
            let mut reader = Command::new(&client);
            reader
                .current_dir(project.path())
                .args([format, "jobs", action, &wrapper]);
            if action == "attach" {
                reader.args(["--timeout-secs", "5"]);
            }
            let observed = reader.output()?;
            let stderr = String::from_utf8_lossy(&observed.stderr);
            ensure!(
                observed.status.success() && !stderr.contains(&marker),
                "{action} {wrapper}: {stderr}"
            );
            let envelope = decode(format, &observed.stdout)?;
            let job = &envelope["data"];
            let result = &job["job_result"];
            let initial = if missing { "pending" } else { "delivered" };
            ensure!(
                job["terminal_acknowledged"] == ack
                    && job["exit_code"] == wrapper_exit
                    && result["version"] == 1
                    && result["payload_exit_code"] == exit
                    && result["initial_exit_code"] == wrapper_exit
                    && result["initial_delivery"] == initial
                    && result["delivery"] == delivery,
                "{nonce} {action} lost delivery evidence: {job}"
            );
            let owner = if action == "show" {
                job
            } else {
                &job["admission"]
            };
            ensure!(
                owner["local_wrapper_id"] == wrapper
                    && owner["remote_build_id"].as_str() == Some(build_text.as_str())
                    && owner["worker_id"] == worker,
                "{nonce} {action} changed admission: {job}"
            );
            eprintln!("{nonce} {action} delivery={delivery} ack={ack}");
            Ok(job.clone())
        };
        let terminal = if missing {
            inspect("show", "pending", false)?;
            let recovered = inspect("recover", "collection_error", true)?;
            ensure!(recovered["status"] == "recovered");
            "collection_error"
        } else {
            "delivered"
        };
        let shown = inspect("show", terminal, true)?;
        let job = inspect("attach", terminal, true)?;
        let expected_build = if format == "--format=toon" && build >= (1_u64 << 53) {
            Value::String(build_text)
        } else {
            Value::from(build)
        };
        ensure!(
            build > 0
                && job["identity"]["local_wrapper_id"] == wrapper
                && job["identity"]["remote_build_id"] == expected_build
                && job["terminal_acknowledged"] == true
                && job["status"] == "completed"
                && job["exit_code"] == wrapper_exit
                && job["job_result"] == shown["job_result"]
                && std::fs::read(&report)? == delivered
                && !project.path().join(&absent).try_exists()?,
            "wrong terminal job for {nonce}: {job}"
        );
    }
    Ok(())
}

/// Read both machine views on the original dispatcher. A negative observation
/// must have the expected process status and no usable digest lookup.
#[cfg(unix)]
fn report_query(
    mut cmd: std::process::Command,
    case: &str,
    expected: &str,
) -> anyhow::Result<serde_json::Value> {
    use anyhow::{Context, ensure};
    use serde_json::Value;

    let mut previous = None;
    for format in ["json", "toon"] {
        cmd.env("RCH_OUTPUT_FORMAT", format).env_remove("RCH_JSON");
        let started = Instant::now();
        let output = cmd.output()?;
        let elapsed = started.elapsed();
        let text = std::str::from_utf8(&output.stdout)?;
        let mut doc: Value = if format == "toon" {
            serde_json::from_str(&toon_rust::toon_to_json(text)?)?
        } else {
            serde_json::from_str(text)?
        };
        rch_common::testing::normalize_toon_integral_floats(&mut doc);
        let report = &doc["data"];
        eprintln!(
            "case={case} format={format} expected={expected} query_us={} report={report}",
            elapsed.as_micros()
        );
        let ok = matches!(expected, "match" | "matched");
        ensure!(
            report["reason"] == expected && doc["success"] == ok,
            "{doc}"
        );
        ensure!(output.status.code() == Some(i32::from(!ok)), "{doc}");
        if !ok {
            ensure!(doc["error"]["code"] == "RCH-E335" && report.get("result_digests").is_none());
        }
        ensure!(previous.as_ref().is_none_or(|prior| prior == report));
        previous = Some(report.clone());
    }
    previous.context("missing result inspection")
}

/// Read once so every job in a report run uses the same worker executable.
/// A dispatcher need not be able to execute a Linux binary itself.
#[cfg(unix)]
fn publication_probe() -> anyhow::Result<Option<Vec<u8>>> {
    use std::os::unix::fs::PermissionsExt;

    let Some(path) = std::env::var_os("RCH_E2E_PROBE_BIN").map(std::path::PathBuf::from) else {
        return Ok(None);
    };
    anyhow::ensure!(
        path.is_absolute() && path.is_file() && path.metadata()?.permissions().mode() & 0o111 != 0,
        "RCH_E2E_PROBE_BIN must name an absolute executable file"
    );
    let bytes = std::fs::read(&path)?;
    anyhow::ensure!(!bytes.is_empty(), "empty publication probe");
    let hash = blake3::hash(&bytes).to_hex();
    if let Some(expected) = std::env::var_os("RCH_E2E_PROBE_BLAKE3") {
        anyhow::ensure!(
            expected == std::ffi::OsStr::new(hash.as_str()),
            "publication probe changed since preflight"
        );
    }
    eprintln!("probe={} blake3={hash}", path.display());
    Ok(Some(bytes))
}

#[cfg(unix)]
fn publication_command(
    root: &std::path::Path,
    probe: Option<&[u8]>,
) -> anyhow::Result<&'static [&'static str]> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};

    let Some(bytes) = probe else {
        return Ok(&["cargo", "run", "--quiet", "--offline", "-j", "1", "--"]);
    };
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(root.join("probe"))?
        .write_all(bytes)?;
    Ok(&["./probe"])
}

#[cfg(unix)]
#[test]
fn report_probe_identity() -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    live_probe_client()?;
    // Print the requested executable's fingerprint before any live job.
    // Exercise staging separately with a small file in the private fixture.
    let _ = publication_probe()?;
    let project = tempfile::Builder::new().disable_cleanup(true).tempdir()?;
    let root = project.path();
    assert_eq!(
        publication_command(root, None)?,
        ["cargo", "run", "--quiet", "--offline", "-j", "1", "--"]
    );
    let file = root.join("probe");
    assert!(!file.try_exists()?);
    assert_eq!(publication_command(root, Some(b"first"))?, ["./probe"]);
    assert!(publication_command(root, Some(b"second")).is_err());
    assert_eq!(std::fs::read(&file)?, b"first");
    assert_eq!(file.metadata()?.permissions().mode() & 0o777, 0o700);
    Ok(())
}

/// Separate from the nonempty delivery pilot. The only oracle for historical
/// membership is which bytes the selected fixture case writes or receives.
#[cfg(unix)]
#[test]
#[ignore = "requires an explicit dedicated Linux RCH_WORKER and dispatcher"]
fn strict_remote_report_attribution() -> anyhow::Result<()> {
    use anyhow::{Context, ensure};
    use serde_json::Value;
    use std::{fs, io::Write, os::unix::fs::PermissionsExt, path::PathBuf, process::Command};

    let candidate = live_probe_client()?;
    let probe = publication_probe()?;
    let packaged = std::env::var_os("RCH_E2E_PACKAGED_RCH").map(PathBuf::from);
    if let Some(other) = &packaged {
        identify_live_client(other)?;
        ensure!(
            other.canonicalize()? != candidate.canonicalize()?,
            "select a separate packaged rch"
        );
    }
    let names = ["reports/test.json", "reports/nested/test.json"];
    let first = br#"{"value":"first"}"#.as_slice();
    let retained = br#"{"value":"retained"}"#.as_slice();
    let next = br#"{"value":"next"}"#.as_slice();
    let digest = |bytes: &[u8]| blake3::hash(bytes).to_hex().to_string();
    let cases = [
        ("one", false),
        ("both", false),
        ("empty", false),
        ("partial", false),
        ("one", true),
        ("incremental", false),
    ];
    for (case, separate) in cases
        .into_iter()
        .chain(packaged.as_ref().map(|_| ("packaged", false)))
    {
        let (worker, project) = live_probe_project(&candidate)?;
        let root = project.path();
        ensure!(!root.join(".git").try_exists()?);
        let payload = publication_command(root, probe.as_deref())?;
        let mut add = vec!["add", "--", "Cargo.toml", "src"];
        if probe.is_some() {
            add.push("probe");
        }
        for args in [
            &["init", "--initial-branch=main"][..],
            add.as_slice(),
            &["ls-files", "--error-unmatch", "--", "src/main.rs"],
        ] {
            let git = Command::new("git")
                .env_clear()
                .env("HOME", root)
                .env("PATH", std::env::var_os("PATH").context("missing PATH")?)
                .current_dir(root)
                .args(args)
                .output()?;
            ensure!(git.status.success(), "fixture index {args:?}: {git:?}");
        }
        let private = tempfile::Builder::new()
            .prefix("rch-report-observer-")
            .disable_cleanup(true)
            .tempdir()?;
        let observer = private.path();
        fs::set_permissions(observer, fs::Permissions::from_mode(0o700))?;
        let empty_state = observer.join("empty");
        fs::create_dir(&empty_state)?;
        let shared = observer.join("shared");
        if case == "packaged" {
            fs::create_dir(&shared)?;
            fs::set_permissions(&shared, fs::Permissions::from_mode(0o700))?;
        }
        eprintln!(
            "case={case} separate={separate} evidence={}",
            observer.display()
        );
        let execute = |label: &str, action: &str| -> anyhow::Result<Value> {
            let nonce = uuid::Uuid::new_v4().simple().to_string();
            let old_writer = case == "packaged" && label == "a";
            let mut cmd = Command::new(if old_writer {
                packaged.as_ref().context("missing packaged writer")?
            } else {
                &candidate
            });
            cmd.current_dir(root)
                .args(["--format=json", "exec", "--job", "--worker", &worker])
                .arg("--require-remote")
                .args(["--result-dir", "reports"]);
            if !old_writer {
                for name in names {
                    cmd.args(["--result-digest", name]);
                }
            }
            if action != "incremental" {
                cmd.arg("--fresh-result-dirs");
            }
            if action == "partial" {
                cmd.args(["--result-dir", "unavailable"]);
            }
            if separate {
                let destination = observer.join(label);
                fs::create_dir(&destination)?;
                fs::set_permissions(&destination, fs::Permissions::from_mode(0o700))?;
                cmd.arg("--result-dest").arg(destination);
            } else if case == "packaged" {
                cmd.arg("--result-dest").arg(&shared);
            }
            let log = observer.join(format!("{label}.log"));
            let errors = fs::OpenOptions::new()
                .append(true)
                .create_new(true)
                .open(&log)?;
            let start = Instant::now();
            let output = cmd
                .arg("--")
                .args(payload)
                .args(["--rch-publication-probe", &nonce, action])
                .stderr(errors)
                .output()?;
            let elapsed = start.elapsed();
            fs::File::create_new(observer.join(format!("{label}.json")))?
                .write_all(&output.stdout)?;
            let trace = fs::read_to_string(log)?;
            let count = |marker: &str| trace.lines().filter(|line| *line == marker).count();
            ensure!(
                count(&format!("rch-publication-start {nonce}")) == 1,
                "{trace}"
            );
            ensure!(
                count(&format!("rch-publication-return {nonce} 17")) == 1,
                "{trace}"
            );
            ensure!(
                count(&format!("rch-publication-empty {nonce}"))
                    == usize::from(action != "incremental"),
                "{trace}"
            );
            let receipt: Value = serde_json::from_slice(&output.stdout)?;
            let admission = &receipt["admission"];
            let build = admission["remote_build_id"]
                .as_str()
                .context("missing build ID")?;
            let failed = action == "partial";
            let code = if failed { 102 } else { 17 };
            ensure!(
                build.parse::<u64>()? > 0
                    && receipt["location"] == "remote"
                    && receipt["worker_id"] == worker
                    && admission["worker_id"] == worker
                    && admission["strict_remote"] == true
                    && receipt["remote_attempts"] == 1
                    && receipt["remote_exit_code"] == code
                    && output.status.code() == Some(code)
                    && receipt["result_dirs"][0]["status"] == "ok",
                "{receipt}"
            );
            if failed {
                ensure!(
                    receipt["outcome"] == "collection_error" && receipt["payload_exit_code"] == 17
                );
                ensure!(receipt["result_dirs"][1]["status"] == "collection_failed");
            } else {
                ensure!(
                    receipt["outcome"] == "completed" && admission["terminal_acknowledged"] == true
                );
            }
            eprintln!(
                "case={case} action={action} nonce={nonce} starts=1 elapsed_us={} receipt={receipt}",
                elapsed.as_micros()
            );
            Ok(receipt)
        };
        let a = execute("a", "both")?;
        let destination = |label| {
            if separate {
                observer.join(label)
            } else if case == "packaged" {
                shared.clone()
            } else {
                root.to_owned()
            }
        };
        let a_dir = destination("a");
        ensure!(fs::read(a_dir.join(names[0]))? == first);
        ensure!(fs::read(a_dir.join(names[1]))? == retained);
        let b = execute("b", if case == "packaged" { "one" } else { case })?;
        let b_dir = destination("b");
        ensure!(a["admission"]["local_wrapper_id"] != b["admission"]["local_wrapper_id"]);
        ensure!(a["admission"]["remote_build_id"] != b["admission"]["remote_build_id"]);
        ensure!(fs::read(a_dir.join(names[1]))? == retained);
        if separate {
            ensure!(!b_dir.join(names[1]).try_exists()?);
        }
        let seed = [Some(first), Some(retained)];
        let second = match case {
            "both" | "incremental" => seed,
            "empty" => [None, None],
            _ => [Some(next), None],
        };
        ensure!(fs::read(b_dir.join(names[0]))? == second[0].unwrap_or(first));
        let inspect = |job: &Value, path: &str, reason: &str| -> anyhow::Result<Value> {
            let id = job["admission"]["local_wrapper_id"]
                .as_str()
                .context("missing wrapper")?;
            let query = |cli: &std::path::Path| {
                let mut cmd = Command::new(cli);
                cmd.current_dir(root)
                    .args(["jobs", "show", id, "--verify-result", path]);
                if reason == "history_missing" {
                    cmd.env("RCH_STATE_HOME", &empty_state);
                }
                report_query(cmd, case, reason)
            };
            let report = query(&candidate)?;
            ensure!(
                report["wrapper_id"] == id && report["relative_path"] == path,
                "{report}"
            );
            if case == "packaged" {
                let prior = query(packaged.as_ref().context("missing packaged reader")?)?;
                for key in [
                    "wrapper_id",
                    "relative_path",
                    "remote_build_id",
                    "worker_id",
                    "payload_exit_code",
                    "historical",
                    "blake3",
                    "current",
                    "current_blake3",
                ] {
                    ensure!(
                        prior[key] == report[key],
                        "packaged {key}: {prior} vs {report}"
                    );
                }
            }
            Ok(report)
        };
        let lookup = |job: &Value, expected_job: &Value, reason: &str| -> anyhow::Result<Value> {
            let admission = &job["admission"];
            let mut cmd = Command::new(&candidate);
            cmd.current_dir(root).args([
                "jobs",
                "show",
                admission["local_wrapper_id"]
                    .as_str()
                    .context("missing wrapper")?,
                "--expect-build-id",
                expected_job["admission"]["remote_build_id"]
                    .as_str()
                    .context("missing build")?,
                "--expect-worker",
                &worker,
                "--expect-command-fingerprint",
                admission["caller_command_fingerprint"]
                    .as_str()
                    .context("missing fingerprint")?,
            ]);
            for name in names {
                cmd.args(["--result-digest", name]);
            }
            let report = report_query(cmd, case, reason)?;
            for key in [
                "local_wrapper_id",
                "remote_build_id",
                "worker_id",
                "caller_command_fingerprint",
            ] {
                ensure!(
                    report["observed_admission"][key] == admission[key],
                    "{report}"
                );
            }
            ensure!(
                report["observed_admission"]["terminal_acknowledged"]
                    == (reason != "unacknowledged"),
                "{report}"
            );
            Ok(report["result_digests"].clone())
        };
        lookup(&a, &b, "identity_mismatch")?;
        let original = lookup(&a, &a, "matched")?;
        for (job, expected, dir) in [(&a, seed, &a_dir), (&b, second, &b_dir)] {
            let admission = &job["admission"];
            let pending = admission["terminal_acknowledged"] == false;
            let reason = if pending { "unacknowledged" } else { "matched" };
            let mut selected = lookup(job, job, reason)?;
            if pending {
                ensure!(
                    job["outcome"] == "collection_error"
                        && job["result_digests"]["version"] == 1
                        && job["result_digests"]["reason"] == "unacknowledged"
                );
                for name in names {
                    ensure!(inspect(job, name, reason)?["historical"] == "pending");
                }
                let wrapper = admission["local_wrapper_id"]
                    .as_str()
                    .context("missing wrapper")?;
                for pass in 1..=2 {
                    let output = Command::new(&candidate)
                        .current_dir(root)
                        .args(["--json", "jobs", "recover", wrapper])
                        .output()?;
                    let diagnostics = std::str::from_utf8(&output.stderr)?;
                    ensure!(output.status.success(), "{diagnostics}");
                    ensure!(!diagnostics.contains("rch-publication-start"));
                    let doc: Value = serde_json::from_slice(&output.stdout)?;
                    let recovered = &doc["data"];
                    eprintln!("case={case} recovery={pass} report={recovered}");
                    ensure!(
                        doc["success"] == true
                            && recovered["terminal_acknowledged"] == true
                            && recovered["admission"]["local_wrapper_id"] == wrapper
                            && recovered["admission"]["remote_build_id"]
                                == admission["remote_build_id"]
                            && recovered["admission"]["worker_id"] == worker
                            && recovered["job_result"]["payload_exit_code"] == 17
                            && recovered["job_result"]["delivery"] == "collection_error"
                            && recovered["exit_code"] == 102,
                        "{doc}"
                    );
                    let settled = lookup(job, job, "matched")?;
                    if pass == 2 {
                        ensure!(settled == selected, "second recovery changed publication");
                    }
                    selected = settled;
                }
            } else if case != "packaged" || job == &b {
                ensure!(
                    selected == job["result_digests"],
                    "receipt differs from lookup: {job}"
                );
            }
            let delivery = if job["outcome"] == "collection_error" {
                inspect(job, "unavailable/missing", "delivery_failed")?;
                "collection_error"
            } else {
                "delivered"
            };
            ensure!(
                selected["version"] == 1
                    && selected["status"] == "available"
                    && selected["delivery"] == delivery
                    && selected["wrapper_id"] == admission["local_wrapper_id"]
                    && selected["remote_build_id"] == admission["remote_build_id"]
                    && selected["worker_id"] == worker
                    && selected["payload_exit_code"] == 17
                    && selected["wrapper_exit_code"] == job["remote_exit_code"]
                    && selected["command_fingerprint"] == admission["caller_command_fingerprint"]
            );
            for (name, bytes) in names.into_iter().zip(expected) {
                let (reason, current_hash) = match bytes {
                    None => ("not_published", Value::Null),
                    Some(value) => {
                        let observed = fs::read(dir.join(name))?;
                        let reason = if observed == value {
                            "match"
                        } else {
                            "digest_mismatch"
                        };
                        (reason, Value::String(digest(&observed)))
                    }
                };
                let report = inspect(job, name, reason)?;
                ensure!(
                    report.get("current_blake3") == Some(&current_hash),
                    "{report}"
                );
                ensure!(report["remote_build_id"] == admission["remote_build_id"]);
                ensure!(report["worker_id"] == worker && report["payload_exit_code"] == 17);
                let files = selected["files"]
                    .as_array()
                    .context("missing selected files")?;
                ensure!(files.len() == names.len());
                let row = files
                    .iter()
                    .find(|row| row["relative_path"] == name)
                    .context("missing path")?;
                ensure!(
                    row["historical"] == report["historical"] && row["result_dir"] == "reports"
                );
                if let Some(bytes) = bytes {
                    let hash = digest(bytes);
                    ensure!(report["historical"] == "published" && report["blake3"] == hash);
                    ensure!(row["blake3"] == hash);
                    let current = if reason == "match" {
                        "unchanged"
                    } else {
                        "changed"
                    };
                    ensure!(report["current"] == current);
                } else {
                    ensure!(
                        report["historical"] == "absent"
                            && report.get("blake3") == Some(&Value::Null),
                        "{report}"
                    );
                    ensure!(row.get("blake3").is_none() && report["current"] == "unchecked");
                }
            }
        }
        inspect(&a, "reports2/test.json", "undeclared_path")?;
        inspect(&a, names[1], "history_missing")?;
        let path = a_dir.join(names[1]);
        fs::rename(&path, a_dir.join("retained-copy"))?;
        let missing = inspect(&a, names[1], "file_missing")?;
        ensure!(
            missing["current"] == "missing"
                && missing.get("current_blake3") == Some(&Value::Null)
                && missing["blake3"] == digest(retained),
            "{missing}"
        );
        ensure!(lookup(&a, &a, "matched")? == original);
        fs::File::create_new(path)?.write_all(b"later edit")?;
        let edited = inspect(&a, names[1], "digest_mismatch")?;
        ensure!(
            edited["current"] == "changed"
                && edited["blake3"] == digest(retained)
                && edited["current_blake3"] == digest(b"later edit"),
            "{edited}"
        );
        ensure!(lookup(&a, &a, "matched")? == original);
    }
    Ok(())
}

/// Two jobs that look alike run at the same time, and the receipt of the first
/// is lost. What the caller still has must lead to that job and not to the
/// other one, and neither program may start twice (bd-eh0nw.25).
/// Needs the setup of `strict_remote_delivery`, with two free slots.
#[test]
#[ignore = "requires an explicit live RCH_WORKER, daemon and Rust toolchain"]
fn a_lost_receipt_leads_to_its_own_job() -> anyhow::Result<()> {
    use anyhow::{Context, ensure};
    use serde_json::Value;
    use std::process::{Child, Command, Stdio};

    let client = live_probe_client()?;
    let rch = client.as_path();
    let (worker, project) = live_probe_project(rch)?;
    let start = |nonce: &str, exit: &str, lost: bool| -> anyhow::Result<Child> {
        let mut command = Command::new(rch);
        command
            .env("RUST_LOG", "warn,rch::source_upload=debug")
            .env("RCH_LOG_FORMAT", "json")
            .current_dir(project.path())
            .args(["--json", "exec", "--worker", &worker, "--require-remote"])
            .args(["--job", "--result-dir", &format!("report-{nonce}"), "--"])
            .args(["cargo", "run", "--quiet", "--offline", "-j", "1", "--"])
            .args(["--rch-probe", nonce, exit])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if lost {
            let (reader, writer) = std::io::pipe()?;
            drop(reader);
            command.stdout(writer);
        }
        Ok(command.spawn()?)
    };
    let nonce = || uuid::Uuid::new_v4().simple().to_string();
    let (lost, kept) = (nonce(), nonce());
    // Either job can win the worker. Drain both while they run so a full
    // diagnostic pipe cannot keep the winner from releasing its reservation.
    let (first, second) = std::thread::scope(|scope| {
        let first = start(&lost, "103", true)?;
        let reader = scope.spawn(move || first.wait_with_output());
        let second = start(&kept, "120", false)?.wait_with_output()?;
        let first = reader
            .join()
            .map_err(|_| anyhow::anyhow!("lost-receipt reader panicked"))??;
        Ok::<_, anyhow::Error>((first, second))
    })?;
    for (output, exit, own, other) in [(&first, 103, &lost, &kept), (&second, 120, &kept, &lost)] {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let starts = stderr
            .lines()
            .filter(|line| *line == format!("rch-probe {own}"))
            .count();
        ensure!(
            output.status.code() == Some(exit) && starts == 1 && !stderr.contains(other.as_str()),
            "{own}: {:?}, {starts} starts: {stderr}",
            output.status
        );
        ensure!(
            std::fs::read(project.path().join(format!("report-{own}/argv")))?
                == format!("--rch-probe\0{own}\0{exit}\0").into_bytes(),
            "{own} has another job's report"
        );
    }

    let stderr = String::from_utf8_lossy(&first.stderr);
    let (_, rest) = stderr
        .split_once("`rch jobs show ")
        .with_context(|| format!("no job named: {stderr}"))?;
    let wrapper = rest.split('`').next().context("no job named")?;
    let receipt: Value = serde_json::from_slice(&second.stdout)?;
    let admission = &receipt["admission"];
    ensure!(
        receipt["location"] == "remote"
            && receipt["outcome"] == "completed"
            && receipt["remote_exit_code"] == 120
            && receipt["remote_attempts"] == 1
            && admission["strict_remote"] == true
            && admission["worker_id"] == worker
            && admission["terminal_acknowledged"] == true
            && admission["local_wrapper_id"] != wrapper,
        "expected a separate completed delivery for {kept}: {receipt}"
    );
    let shown = Command::new(rch)
        .args(["--json", "jobs", "show", wrapper])
        .output()?;
    ensure!(shown.status.success(), "{shown:?}");
    let shown: Value = serde_json::from_slice(&shown.stdout)?;
    let job = &shown["data"];
    // The two programs end differently, so this tells their jobs apart.
    ensure!(
        shown["success"] == true
            && job["local_wrapper_id"] == wrapper
            && job["worker_id"] == worker
            && job["remote_build_id"] != admission["remote_build_id"]
            && job["exit_code"] == 103
            && job["terminal_acknowledged"] == true
            && job["job_result"]["payload_exit_code"] == 103
            && job["job_result"]["delivery"] == "delivered",
        "{lost}: {shown}"
    );
    let build = |owner: &Value| -> anyhow::Result<u64> {
        Ok(owner["remote_build_id"]
            .as_str()
            .context("missing remote build")?
            .parse()?)
    };
    let kept_wrapper = admission["local_wrapper_id"]
        .as_str()
        .context("missing second wrapper")?;
    let (lost_build, kept_build) = (build(job)?, build(admission)?);
    let mut events = upload_events(&stderr);
    let kept_events = upload_events(&String::from_utf8_lossy(&second.stderr));
    let lost_sent = delivered_upload(&events, wrapper, &worker, lost_build)?;
    let kept_sent = delivered_upload(&kept_events, kept_wrapper, &worker, kept_build)?;
    ensure!(lost_sent > 0 && Some(kept_sent) == receipt["transfer"]["upload_bytes"].as_u64());
    // Duplicating and reordering the other job's events must preserve both
    // totals, including the one with no stdout receipt to compare against.
    events.extend_from_slice(&kept_events);
    events.reverse();
    events.extend(kept_events);
    ensure!(delivered_upload(&events, wrapper, &worker, lost_build)? == lost_sent);
    ensure!(delivered_upload(&events, kept_wrapper, &worker, kept_build)? == kept_sent);
    eprintln!("lost={lost} wrapper={wrapper} build={lost_build} sent={lost_sent}");
    eprintln!("kept={kept} wrapper={kept_wrapper} build={kept_build} sent={kept_sent}");
    Ok(())
}

/// The same probe through the ways ordinary work reaches RCH: a build that the
/// PreToolUse hook rewrote, alone and inside a shell list; a program that a
/// configured job rule sends; and a plain `cargo` that finds the shim. Before
/// each run, `rch admit` must have announced what then happens.
/// Needs the setup of `strict_remote_delivery`, and `rch-hook` beside `rch`.
#[test]
#[ignore = "requires an explicit live RCH_WORKER, daemon and Rust toolchain"]
fn hook_and_shim_run_a_literal_command_once() -> anyhow::Result<()> {
    use anyhow::{Context, ensure};
    use serde_json::{Value, json};
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::{Command, Stdio};

    let client = live_probe_client()?;
    let rch = client.as_path();
    let programs = rch.parent().context("rch has no folder")?;
    ensure!(
        rch == programs.join("rch") && programs.join("rch-hook").is_file(),
        "put rch and rch-hook together so PATH resolves the selected client"
    );
    let (worker, project) = live_probe_project(rch)?;
    let home = tempfile::tempdir()?;
    let install = Command::new(rch)
        .args(["shim", "install", "--no-toolchains"])
        .env("HOME", home.path())
        .output()?;
    ensure!(install.status.success(), "{install:?}");
    let search_path = |first: &Path| -> anyhow::Result<std::ffi::OsString> {
        let inherited = std::env::var_os("PATH").unwrap_or_default();
        let folders = [first.to_path_buf(), programs.to_path_buf()]
            .into_iter()
            .chain(std::env::split_paths(&inherited));
        Ok(std::env::join_paths(folders)?)
    };
    let hook_path = search_path(programs)?;
    let shim_path = search_path(&home.path().join(".rch/shims"))?;
    let rewrite = |typed: &str| -> anyhow::Result<String> {
        let request = json!({
            "tool_name": "Bash",
            "tool_input": {"command": typed},
            "session_id": "live-probe",
            "hook_event_name": "PreToolUse",
            "cwd": project.path(),
        });
        let mut hook = Command::new(programs.join("rch-hook"))
            .current_dir(project.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("build rch-hook beside rch")?;
        hook.stdin
            .take()
            .context("no hook input")?
            .write_all(request.to_string().as_bytes())?;
        let output = hook.wait_with_output()?;
        let reply: Value = serde_json::from_slice(&output.stdout)
            .with_context(|| format!("the hook let {typed} pass: {output:?}"))?;
        let rewritten = reply["hookSpecificOutput"]["updatedInput"]["command"].as_str();
        Ok(rewritten.with_context(|| reply.to_string())?.to_owned())
    };

    // The job's program leaves a folder behind, so a start on this machine
    // would show even if its output were lost.
    let program = project.path().join("probe.sh");
    std::fs::write(
        &program,
        "#!/bin/sh\nmkdir \"started-$2\" || exit 99\nprintf 'rch-probe %s\\n' \"$2\"\n\
         printf '%s\\n' \"$@\"\nexit \"$3\"\n",
    )?;
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))?;
    std::fs::create_dir(project.path().join(".rch"))?;
    std::fs::write(
        project.path().join(".rch/config.toml"),
        "[jobs]\nintercept_enabled = true\n\n[[jobs.rules]]\nname = \"probe\"\n\
         argv_prefix = [\"./probe.sh\"]\n",
    )?;
    let preview = |typed: &str, worker: &str| -> anyhow::Result<String> {
        let output = Command::new(rch)
            .args(["--json", "admit", "--worker", worker, "--require-remote"])
            .args(["--", typed])
            .current_dir(project.path())
            .output()?;
        let answer: Value = serde_json::from_slice(&output.stdout)
            .with_context(|| format!("no preview of {typed}: {output:?}"))?;
        let recommendation = answer["data"]["recommendation"].as_str();
        Ok(recommendation
            .with_context(|| answer.to_string())?
            .to_owned())
    };
    // A new daemon first has to learn what its worker can do. Until then it
    // announces "queue", even for a worker that does not exist.
    let asked = Instant::now();
    while preview("cargo build -j 1", &worker)? != "offload" {
        ensure!(
            asked.elapsed().as_secs() < 120,
            "{worker} would not take a build"
        );
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    // "queue": the build would wait for its worker first.
    let goes_out = |announced: &str| matches!(announced, "offload" | "queue");

    for (route, path) in [
        ("hook", &hook_path),
        ("list", &hook_path),
        ("job", &hook_path),
        ("shim", &shim_path),
    ] {
        for exit in [0, 17, 120] {
            let nonce = uuid::Uuid::new_v4().simple().to_string();
            let code = exit.to_string();
            let args = [
                "--rch-probe",
                &nonce,
                &code,
                "--help-json",
                "--capabilities",
                "--format",
                "toon",
                "",
                "two words",
            ];
            let words = shell_words::join(args);
            let build = format!("cargo run --quiet --offline -j 1 -- {words}");
            let printed = format!("rch-probe {nonce}\nrch-argv {args:?}\n");
            // What is typed, its exit status, and all of its output.
            let (typed, status, expected) = match route {
                "list" => (
                    format!("echo before; {build}; echo \"after $?\""),
                    0,
                    format!("before\n{printed}after {exit}\n"),
                ),
                "job" => (
                    format!("./probe.sh {words}"),
                    exit,
                    format!("rch-probe {nonce}\n{}\n", args.join("\n")),
                ),
                _ => (build, exit, printed),
            };
            let line = if route == "shim" {
                typed.clone()
            } else {
                rewrite(&typed)?
            };
            let run = |worker: &str| {
                Command::new("sh")
                    .args(["-c", &line])
                    .current_dir(project.path())
                    .env("PATH", path)
                    .env("RCH_WORKER", worker)
                    .env("RCH_REQUIRE_REMOTE", "1")
                    .output()
            };
            // Refused first: had it run anyway, its report folder would make
            // the real run below fail.
            let announced = preview(&typed, "no-such-worker")?;
            let refused = run("no-such-worker")?;
            let shown = String::from_utf8_lossy(&refused.stdout);
            let failed = if route == "list" {
                shown.starts_with("before\nafter ") && shown != "before\nafter 0\n"
            } else {
                !refused.status.success()
            };
            ensure!(
                !goes_out(&announced)
                    && failed
                    && !shown.contains(&nonce)
                    && !project.path().join(format!("started-{nonce}")).exists(),
                "{route} {exit}: announced {announced}, and must not run: {refused:?}"
            );
            let announced = preview(&typed, &worker)?;
            ensure!(goes_out(&announced), "{route} {exit}: {announced}");
            let started = Instant::now();
            let output = run(&worker)?;
            let stdout = std::str::from_utf8(&output.stdout)?;
            ensure!(
                output.status.code() == Some(status) && stdout == expected,
                "{route} {exit}: {line}: {output:?}"
            );
            eprintln!(
                "nonce={nonce} route={route} exit={exit} refused={:?} ms={}",
                refused.status.code(),
                started.elapsed().as_millis()
            );
        }
    }

    // Nothing may stay reserved. A new daemon also measures its worker's speed
    // in one slot for about a minute; a leaked slot never comes back.
    let deadline = Instant::now() + Duration::from_secs(150);
    loop {
        let status = Command::new(rch).args(["--json", "status"]).output()?;
        let status: Value = serde_json::from_slice(&status.stdout)?;
        let used = status["data"]["daemon"]["workers"]
            .as_array()
            .and_then(|workers| workers.iter().find(|entry| entry["id"] == worker.as_str()))
            .and_then(|entry| entry["used_slots"].as_u64())
            .with_context(|| format!("{worker} is not in {status}"))?;
        if used == 0 {
            return Ok(());
        }
        ensure!(Instant::now() < deadline, "{used} slots of {worker} leaked");
        std::thread::sleep(Duration::from_millis(500));
    }
}

// =============================================================================
// Classification Accuracy Tests (complement to timing)
// =============================================================================

/// Test: Classification accuracy for edge cases
///
/// Verifies that edge case commands are classified correctly (not just quickly).
#[tokio::test]
async fn test_classification_accuracy() {
    let logger = TestLoggerBuilder::new("test_classification_accuracy")
        .print_realtime(true)
        .build();

    logger.log_with_context(
        LogLevel::Info,
        LogSource::Custom("performance".to_string()),
        "Starting classification accuracy test",
        vec![("phase".to_string(), "setup".to_string())],
    );

    // (command, expected_is_compilation, description)
    let test_cases: Vec<(&str, bool, &str)> = vec![
        // Clear compilation commands
        ("cargo build", true, "basic cargo build"),
        ("cargo test", true, "cargo test"),
        ("cargo check", true, "cargo check"),
        ("cargo clippy", true, "cargo clippy"),
        ("cargo bench", true, "cargo bench"),
        ("rustc main.rs", true, "rustc"),
        ("gcc hello.c", true, "gcc"),
        ("clang hello.c", true, "clang"),
        ("make", true, "make"),
        ("cmake --build .", true, "cmake build"),
        // Clear non-compilation commands
        ("ls", false, "ls"),
        ("ls -la", false, "ls with flags"),
        ("git status", false, "git status"),
        ("git commit -m 'msg'", false, "git commit"),
        ("echo hello", false, "echo"),
        ("cat file.txt", false, "cat"),
        ("grep pattern file", false, "grep"),
        ("find . -name '*.rs'", false, "find"),
        ("pwd", false, "pwd"),
        ("cd /tmp", false, "cd"),
        // Edge cases
        ("cargo --version", false, "cargo version check"),
        ("cargo fmt", false, "cargo fmt is not compilation"),
        ("cargo doc", true, "cargo doc is compilation"),
        ("cargo clean", false, "cargo clean is not compilation"),
        ("cargo update", false, "cargo update is not compilation"),
    ];

    let mut passed = 0;
    let mut failed = 0;

    for (cmd, expected, desc) in &test_cases {
        let classification = classify_command(cmd);
        let matches = classification.is_compilation == *expected;

        if matches {
            passed += 1;
        } else {
            failed += 1;
        }

        logger.log_with_context(
            LogLevel::Info,
            LogSource::Custom("performance".to_string()),
            "Classification result",
            vec![
                ("phase".to_string(), "verify".to_string()),
                ("cmd".to_string(), cmd.to_string()),
                ("description".to_string(), desc.to_string()),
                (
                    "expected".to_string(),
                    if *expected { "compile" } else { "non_compile" }.to_string(),
                ),
                (
                    "actual".to_string(),
                    if classification.is_compilation {
                        "compile"
                    } else {
                        "non_compile"
                    }
                    .to_string(),
                ),
                ("correct".to_string(), matches.to_string()),
            ],
        );
    }

    logger.log_with_context(
        LogLevel::Info,
        LogSource::Custom("performance".to_string()),
        "Classification accuracy summary",
        vec![
            ("phase".to_string(), "summary".to_string()),
            ("passed".to_string(), passed.to_string()),
            ("failed".to_string(), failed.to_string()),
            ("total".to_string(), test_cases.len().to_string()),
            (
                "accuracy_pct".to_string(),
                format!("{:.1}", (passed as f64 / test_cases.len() as f64) * 100.0),
            ),
        ],
    );

    assert_eq!(
        failed, 0,
        "Classification accuracy test had {} failures",
        failed
    );

    logger.info("Classification accuracy test passed");
    logger.print_summary();
}

// =============================================================================
// Variance and Consistency Tests
// =============================================================================

/// Test: Classification timing is consistent (low variance)
///
/// Verifies that timing is predictable, not just fast.
#[tokio::test]
async fn test_classification_timing_consistency() {
    let logger = TestLoggerBuilder::new("test_classification_timing_consistency")
        .print_realtime(true)
        .build();

    logger.log_with_context(
        LogLevel::Info,
        LogSource::Custom("performance".to_string()),
        "Starting timing consistency test",
        vec![
            ("phase".to_string(), "setup".to_string()),
            ("samples".to_string(), SAMPLE_COUNT.to_string()),
        ],
    );

    let test_commands = vec!["cargo build", "ls -la", "gcc hello.c -o hello"];

    for cmd in &test_commands {
        let mut samples = Vec::with_capacity(SAMPLE_COUNT);

        for _ in 0..SAMPLE_COUNT {
            let start = Instant::now();
            let _classification = classify_command(cmd);
            samples.push(start.elapsed());
        }

        let stats = TimingStats::compute(&samples);
        let classification = classify_command(cmd);
        let (budget_us, panic_us) = if classification.is_compilation {
            (COMPILE_BUDGET_US, COMPILE_PANIC_US)
        } else {
            (NON_COMPILE_BUDGET_US, NON_COMPILE_PANIC_US)
        };

        // Coefficient of variation (CV) should be reasonable
        // CV = stddev / mean - lower is more consistent
        let cv = if stats.mean_us > 0 {
            stats.stddev_us / stats.mean_us as f64
        } else {
            0.0
        };

        logger.log_with_context(
            LogLevel::Info,
            LogSource::Custom("performance".to_string()),
            "Timing consistency measured",
            vec![
                ("phase".to_string(), "stats".to_string()),
                ("cmd".to_string(), cmd.to_string()),
                ("mean_us".to_string(), stats.mean_us.to_string()),
                ("p50_us".to_string(), stats.p50_us.to_string()),
                ("p95_us".to_string(), stats.p95_us.to_string()),
                ("p99_us".to_string(), stats.p99_us.to_string()),
                ("stddev_us".to_string(), format!("{:.1}", stats.stddev_us)),
                ("cv".to_string(), format!("{:.2}", cv)),
                ("min_us".to_string(), stats.min_us.to_string()),
                ("max_us".to_string(), stats.max_us.to_string()),
                ("budget_us".to_string(), budget_us.to_string()),
                ("panic_us".to_string(), panic_us.to_string()),
            ],
        );

        assert!(
            stats.max_us < panic_us,
            "Command '{}' exceeded panic threshold: max {}us > {}us",
            cmd,
            stats.max_us,
            panic_us
        );
        assert!(
            stats.p99_us <= budget_us,
            "Command '{}' p99 exceeded budget: {}us > {}us",
            cmd,
            stats.p99_us,
            budget_us
        );

        // At tiny means, one scheduler hiccup can dominate CV while absolute
        // latency remains far under the documented hook budget.
        if stats.mean_us >= TIMING_CONSISTENCY_CV_MIN_MEAN_US {
            assert!(
                cv < TIMING_CONSISTENCY_MAX_CV,
                "Command '{}' timing too variable: CV={:.2}",
                cmd,
                cv
            );
        }
    }

    logger.info("Timing consistency test passed");
    logger.print_summary();
}
