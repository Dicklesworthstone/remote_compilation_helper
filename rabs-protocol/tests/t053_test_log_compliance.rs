//! Real-process T053 structured-logging compliance & diagnostic verification
//! suite (bead T053).
//!
//! Consumes ACTUAL emitted diagnostics from real compiled child test processes
//! across all required test families (`unit`, `property`, `lab`, `chaos`,
//! `soak`, `process`) plus equivalent emitters, demonstrating:
//! - success across every required family resolving to `suite`, `build`, `outcome`,
//!   monotonic `elapsed_us`, and replay `seed` where relevant;
//! - seeded failure retaining the original process exit code (`101`);
//! - bounded timeout termination with explicit `timeout` outcome and `missing_evidence`;
//! - external cancellation (`SIGTERM`) retaining original signal termination without
//!   fabricating `region` or `operation`;
//! - bounded truncated output with explicit `truncated` metadata;
//! - skipped/filtered runs recorded explicitly as `skipped` (never fabricated as pass);
//! - safe A007 redaction across `env_field`, `path_field`, `step`, and `evidence`;
//! - non-interference with timing-sensitive hot measurement loops;
//! - anti-bypass lint verifying adopted suites (including `rabs-wrap/tests/overhead_live.rs`)
//!   use `rabs_protocol::test_log` rather than hand-rolled raw JSON.

use rabs_protocol::coverage_ledger::parse_cargo_test_no_run_artifacts;
use rabs_protocol::test_log::{
    CausalAttribution, DiagnosticExpectation, EmitterKind, ObservedOutcome, RunnerTerminalEvent,
    TestFamily, TestLogger, TestOutcome, build_runner_terminal_record, verify_emitted_diagnostics,
};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(label: &str) -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rabs_t053_{label}_{}_{}", std::process::id(), seq));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp fixture dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent dir");
    }
    std::fs::write(path, content).expect("write fixture file");
}

fn compile_fixture_test_binary(manifest: &Path, target_dir: &Path) -> PathBuf {
    let output = Command::new("cargo")
        .arg("test")
        .arg("--no-run")
        .arg("--offline")
        .arg("--test")
        .arg("families_harness")
        .arg("--message-format=json")
        .arg("--manifest-path")
        .arg(manifest)
        .arg("--target-dir")
        .arg(target_dir)
        .env("CARGO_TARGET_DIR", target_dir)
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .env_remove("RUSTC_WRAPPER")
        .output()
        .expect("spawn cargo test --no-run for t053 fixture");
    assert!(
        output.status.success(),
        "compile t053 fixture failed:\nstderr:\n{}\nstdout:\n{}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout),
    );
    let artifacts = parse_cargo_test_no_run_artifacts(&String::from_utf8_lossy(&output.stdout));
    let art = artifacts
        .into_iter()
        .find(|a| a.target_name == "families_harness")
        .expect("families_harness executable artifact");
    PathBuf::from(art.executable)
}

#[test]
fn t053_consumes_real_output_across_all_families_faults_redaction_and_runner_exits() {
    let fixture = TempDirGuard::create("real_families");
    let pkg_root = fixture.path.join("t053-fixture");
    let target_dir = fixture.path.join("target");
    let log_dir = fixture.path.join("test-logs");
    std::fs::create_dir_all(&log_dir).expect("create log dir");

    let proto_path = workspace_root().join("rabs-protocol");
    write_file(
        &pkg_root.join("Cargo.toml"),
        &format!(
            "[package]\n\
             name = \"t053-fixture\"\n\
             version = \"0.1.0\"\n\
             edition = \"2024\"\n\n\
             [dependencies]\n\
             rabs-protocol = {{ path = \"{}\" }}\n",
            proto_path.display()
        ),
    );
    write_file(&pkg_root.join("src/lib.rs"), "");

    write_file(
        &pkg_root.join("tests/families_harness.rs"),
        r#"use rabs_protocol::test_log::{CausalAttribution, TeeWriter, TestLogger, TestOutcome};
use std::io::Write;

fn sink(stem: &str) -> Box<dyn Write> {
    if let Ok(dir) = std::env::var("RABS_TEST_LOG_DIR") {
        let p = std::path::Path::new(&dir).join(format!("{stem}.jsonl"));
        if let Ok(f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
            return Box::new(TeeWriter::new(std::io::stderr(), f));
        }
    }
    Box::new(std::io::stderr())
}

fn build_id() -> Option<String> {
    std::env::var("RABS_TEST_BUILD_IDENTITY").ok()
}

#[test]
fn family_unit_success() {
    let mut log = TestLogger::start_with_build(
        sink("unit"),
        "unit/core",
        "family_unit_success",
        "trace-unit-1",
        build_id(),
        None,
        CausalAttribution::default(),
    ).unwrap();
    log.step("assert", &[("checked", "42")]).unwrap();
    log.finish(&TestOutcome::Pass { evidence: "unit invariant verified".into() }).unwrap();
}

#[test]
fn family_property_seeded_success() {
    let seed = 0xCAFE_BABE_0000_0007_u64;
    let mut log = TestLogger::start_with_build(
        sink("property"),
        "property/codec_roundtrip",
        "family_property_seeded_success",
        "trace-prop-1",
        build_id(),
        Some(seed),
        CausalAttribution::default(),
    ).unwrap();
    log.step("cases", &[("count", "256")]).unwrap();
    log.finish(&TestOutcome::Pass { evidence: "256 seeded roundtrips matched".into() }).unwrap();
}

#[test]
fn family_lab_success() {
    let mut log = TestLogger::start_with_build(
        sink("lab"),
        "lab/scheduler_sim",
        "family_lab_success",
        "trace-lab-1",
        build_id(),
        Some(99),
        CausalAttribution { region: Some("coord".into()), ..Default::default() },
    ).unwrap();
    log.step("tick", &[("virtual_ms", "500")]).unwrap();
    log.finish(&TestOutcome::Pass { evidence: "lab schedule converged deterministically".into() }).unwrap();
}

#[test]
fn family_chaos_success() {
    let mut log = TestLogger::start_with_build(
        sink("chaos"),
        "chaos/fault_inject",
        "family_chaos_success",
        "trace-chaos-1",
        build_id(),
        Some(777),
        CausalAttribution::default(),
    ).unwrap();
    log.step("drop-peer", &[("recovered", "true")]).unwrap();
    log.finish(&TestOutcome::Pass { evidence: "peer drop recovered without duplicate commit".into() }).unwrap();
}

#[test]
fn family_soak_success() {
    let mut log = TestLogger::start_with_build(
        sink("soak"),
        "soak/pin_curve",
        "family_soak_success",
        "trace-soak-1",
        build_id(),
        None,
        CausalAttribution::default(),
    ).unwrap();
    log.step("curve", &[("cycles", "500"), ("delta_pins", "0")]).unwrap();
    log.finish(&TestOutcome::Pass { evidence: "flat pin curve over 500 cycles".into() }).unwrap();
}

#[test]
fn family_process_success() {
    let mut log = TestLogger::start_with_build(
        sink("process"),
        "process/wrapper_exec",
        "family_process_success",
        "trace-proc-1",
        build_id(),
        None,
        CausalAttribution { region: Some("edge".into()), ..Default::default() },
    ).unwrap();
    log.step("spawn", &[("exit", "0")]).unwrap();
    log.finish(&TestOutcome::Pass { evidence: "process handoff exited 0".into() }).unwrap();
}

#[test]
fn scenario_seeded_failure() {
    let seed = 0xCAFE_BABE_0000_0042_u64;
    let mut log = TestLogger::start_with_build(
        sink("seeded-fail"),
        "property/divergence_repro",
        "scenario_seeded_failure",
        "trace-seeded-fail",
        build_id(),
        Some(seed),
        CausalAttribution::default(),
    ).unwrap();
    log.step("divergence", &[("expected", "ok"), ("observed", "mismatch")]).unwrap();
    log.finish(&TestOutcome::Fail {
        evidence: format!("deterministic seeded divergence reproduced at seed={seed}"),
    }).unwrap();
    if std::env::var_os("T053_ENABLE_FAIL").is_some() {
        panic!("seeded failure reproduced");
    }
}

#[test]
fn scenario_truncated_and_redacted() {
    let mut log = TestLogger::start_with_build(
        sink("redact-trunc"),
        "unit/redaction_truncation",
        "scenario_truncated_and_redacted",
        "trace-redact-trunc",
        build_id(),
        None,
        CausalAttribution::default(),
    ).unwrap();
    log.env_field("env", "AWS_SECRET_ACCESS_KEY", "canary-env-secret-111").unwrap();
    log.path_field("path", "repo", "/home/alice/canary-path-222/src", "/home/alice").unwrap();
    let giant = format!(
        "Authorization: Bearer canary-bearer-333 --api-key=canary-flag-444 {}",
        "A".repeat(16_384)
    );
    log.step("oversized", &[("payload", &giant)]).unwrap();
    let giant_evidence = format!(
        "verified AWS_SECRET_ACCESS_KEY=canary-ev-555 /home/alice/canary-path-222 {}",
        "B".repeat(16_384)
    );
    log.finish(&TestOutcome::Pass { evidence: giant_evidence }).unwrap();
}

#[test]
fn scenario_hang_for_timeout_or_cancel() {
    if std::env::var_os("T053_ENABLE_HANG").is_some() {
        let mut log = TestLogger::start_with_build(
            sink("hang"),
            "process/hang_child",
            "scenario_hang_for_timeout_or_cancel",
            "trace-hang-child",
            build_id(),
            None,
            CausalAttribution::default(),
        ).unwrap();
        let _ = log.step("waiting", &[("mode", "sleep")]);
        // Intentionally never finishes before timeout/cancel.
        std::thread::sleep(std::time::Duration::from_secs(30));
    }
}

#[test]
#[ignore = "manual skipped control"]
fn scenario_ignored_control() {
    assert_eq!(1, 1);
}
"#,
    );

    let exe = compile_fixture_test_binary(&pkg_root.join("Cargo.toml"), &target_dir);
    let test_build = "rabs-2.1.43+t053-live";

    // 1. SUCCESS across ALL 6 required families (`unit`, `property`, `lab`, `chaos`, `soak`, `process`).
    let success_out = Command::new(&exe)
        .args(["family_", "--test-threads=1", "--nocapture"])
        .env("RABS_TEST_LOG_DIR", &log_dir)
        .env("RABS_TEST_BUILD_IDENTITY", test_build)
        .output()
        .expect("run 6-family success suite");
    assert_eq!(
        success_out.status.code(),
        Some(0),
        "6-family run failed:\n{}",
        String::from_utf8_lossy(&success_out.stderr)
    );
    let success_stderr = String::from_utf8_lossy(&success_out.stderr);
    let success_report = verify_emitted_diagnostics(
        &success_stderr,
        &DiagnosticExpectation {
            required_families: &[
                TestFamily::Unit,
                TestFamily::Property,
                TestFamily::Lab,
                TestFamily::Chaos,
                TestFamily::Soak,
                TestFamily::Process,
            ],
            require_build: true,
            require_seed_for_randomized: true,
            forbidden_canaries: &[],
        },
    );
    assert!(
        success_report.compliant(),
        "6-family emitted diagnostics must be compliant: {success_report:?}\nraw:\n{success_stderr}"
    );
    assert_eq!(success_report.runs.len(), 6);
    for run in &success_report.runs {
        assert_eq!(run.build.as_deref(), Some(test_build));
        assert_eq!(run.outcome, Some(ObservedOutcome::Pass));
        assert!(run.elapsed_monotonic);
        // Verify unattributed suites NEVER got fabricated `operation` or `region`!
        assert!(run.attribution.operation.is_none());
    }
    let prop_run = success_report
        .runs
        .iter()
        .find(|r| r.family == TestFamily::Property)
        .expect("property run");
    assert_eq!(prop_run.seed, Some(0xCAFE_BABE_0000_0007));

    // 2. SEEDED FAILURE retaining original exit code (101) + replay seed.
    let fail_out = Command::new(&exe)
        .args(["scenario_seeded_failure", "--exact", "--nocapture"])
        .env("RABS_TEST_BUILD_IDENTITY", test_build)
        .env("T053_ENABLE_FAIL", "1")
        .output()
        .expect("run seeded failure");
    assert_eq!(
        fail_out.status.code(),
        Some(101),
        "original libtest failure exit code 101 must be retained"
    );
    let fail_stderr = String::from_utf8_lossy(&fail_out.stderr);
    let fail_report = verify_emitted_diagnostics(
        &fail_stderr,
        &DiagnosticExpectation {
            required_families: &[TestFamily::Property],
            require_build: true,
            require_seed_for_randomized: true,
            forbidden_canaries: &[],
        },
    );
    assert!(fail_report.compliant(), "fail_report={fail_report:?}");
    assert_eq!(fail_report.runs[0].outcome, Some(ObservedOutcome::Fail));
    assert_eq!(fail_report.runs[0].seed, Some(0xCAFE_BABE_0000_0042));
    assert_eq!(fail_report.runs[0].build.as_deref(), Some(test_build));

    // 3. TRUNCATED OUTPUT & SAFE REDACTION across env_field, path_field, step, and evidence.
    let redact_out = Command::new(&exe)
        .args(["scenario_truncated_and_redacted", "--exact", "--nocapture"])
        .env("RABS_TEST_BUILD_IDENTITY", test_build)
        .output()
        .expect("run redaction/truncation scenario");
    assert_eq!(redact_out.status.code(), Some(0));
    let redact_stderr = String::from_utf8_lossy(&redact_out.stderr);
    let canaries = [
        "canary-env-secret-111",
        "/home/alice",
        "canary-bearer-333",
        "canary-flag-444",
        "canary-ev-555",
    ];
    let redact_report = verify_emitted_diagnostics(
        &redact_stderr,
        &DiagnosticExpectation {
            required_families: &[TestFamily::Unit],
            require_build: true,
            require_seed_for_randomized: false,
            forbidden_canaries: &canaries,
        },
    );
    assert!(
        redact_report.compliant(),
        "redaction/truncation failed: {redact_report:?}"
    );
    assert!(redact_report.leaked_canaries.is_empty());
    assert_eq!(
        redact_report.runs[0].truncated_fields, 2,
        "both oversized step field and oversized evidence must report truncation"
    );
    for line in redact_stderr.lines().filter(|l| l.starts_with('{')) {
        assert!(
            line.len() < 8_192,
            "emitted JSONL line must stay bounded; got {} bytes",
            line.len()
        );
    }

    // 4. TIMEOUT on real hanging child process -> runner enforces 150ms bound, preserves
    //    non-zero termination, emits `timeout` + `missing_evidence`, zero fabricated attribution.
    let timeout_started = Instant::now();
    let mut timeout_child = Command::new(&exe)
        .args([
            "scenario_hang_for_timeout_or_cancel",
            "--exact",
            "--nocapture",
        ])
        .env("RABS_TEST_BUILD_IDENTITY", test_build)
        .env("T053_ENABLE_HANG", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hanging child for timeout");
    let deadline = Instant::now() + Duration::from_millis(150);
    let mut timed_out = false;
    while timeout_child.try_wait().expect("poll child").is_none() {
        if Instant::now() >= deadline {
            timed_out = true;
            let _ = timeout_child.kill();
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let timeout_status = timeout_child.wait().expect("wait timed-out child");
    let timeout_elapsed_us = timeout_started.elapsed().as_micros();
    assert!(timed_out);
    assert!(!timeout_status.success());
    let timeout_record = build_runner_terminal_record(&RunnerTerminalEvent {
        suite: "process/hang_timeout",
        test: "scenario_hang_for_timeout_or_cancel",
        trace_id: "runner-timeout-1",
        build: test_build,
        elapsed_us: timeout_elapsed_us,
        seed: None,
        exit_code: 124,
        outcome: &TestOutcome::Timeout {
            evidence: "child exceeded 150ms deadline and was terminated".to_owned(),
            timeout_ms: 150,
        },
        missing_evidence: &["child process emitted no finish record before timeout".to_owned()],
    });
    let timeout_report =
        verify_emitted_diagnostics(&timeout_record, &DiagnosticExpectation::default());
    assert_eq!(timeout_report.runs.len(), 1);
    assert_eq!(
        timeout_report.runs[0].outcome,
        Some(ObservedOutcome::Timeout)
    );
    assert!(timeout_report.runs[0].final_elapsed_us >= 140_000);
    assert_eq!(timeout_report.runs[0].exit_code, Some(124));
    assert_eq!(timeout_report.runs[0].missing_evidence.len(), 1);
    assert!(timeout_report.runs[0].attribution.region.is_none());
    assert!(timeout_report.runs[0].attribution.operation.is_none());

    // 5. CANCELLATION (real SIGTERM on Unix) -> preserves signal exit, emits `cancelled`.
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;

        let cancel_started = Instant::now();
        let mut cancel_child = Command::new(&exe)
            .args([
                "scenario_hang_for_timeout_or_cancel",
                "--exact",
                "--nocapture",
            ])
            .env("RABS_TEST_BUILD_IDENTITY", test_build)
            .env("T053_ENABLE_HANG", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn hanging child for SIGTERM cancel");
        std::thread::sleep(Duration::from_millis(40));
        let kill_status = Command::new("kill")
            .args(["-TERM", &cancel_child.id().to_string()])
            .status()
            .expect("send SIGTERM");
        assert!(kill_status.success());
        let cancel_status = cancel_child.wait().expect("wait cancelled child");
        let sig = cancel_status.signal().expect("child killed by signal");
        assert_eq!(sig, 15, "original SIGTERM signal must be retained");
        let cancel_record = build_runner_terminal_record(&RunnerTerminalEvent {
            suite: "process/hang_cancel",
            test: "scenario_hang_for_timeout_or_cancel",
            trace_id: "runner-cancel-1",
            build: test_build,
            elapsed_us: cancel_started.elapsed().as_micros(),
            seed: None,
            exit_code: -sig,
            outcome: &TestOutcome::Cancelled {
                evidence: "child cancelled via SIGTERM".to_owned(),
                signal: Some("SIGTERM".to_owned()),
            },
            missing_evidence: &["child terminated by SIGTERM before finish record".to_owned()],
        });
        let cancel_report =
            verify_emitted_diagnostics(&cancel_record, &DiagnosticExpectation::default());
        assert_eq!(cancel_report.runs.len(), 1);
        assert_eq!(
            cancel_report.runs[0].outcome,
            Some(ObservedOutcome::Cancelled)
        );
        assert_eq!(cancel_report.runs[0].exit_code, Some(-15));
        assert_eq!(cancel_report.runs[0].signal.as_deref(), Some("SIGTERM"));
        assert!(cancel_report.runs[0].attribution.region.is_none());
        assert!(cancel_report.runs[0].attribution.operation.is_none());
    }

    // 6. SKIPPED RUN (ignored control test / non-matching filter) -> recorded explicitly as
    //    `skipped` + `missing_evidence`, never fabricated as a pass!
    let skip_started = Instant::now();
    let skip_out = Command::new(&exe)
        .args(["scenario_ignored_control", "--exact"])
        .env("RABS_TEST_BUILD_IDENTITY", test_build)
        .output()
        .expect("run ignored control");
    assert_eq!(skip_out.status.code(), Some(0));
    let skip_stdout = String::from_utf8_lossy(&skip_out.stdout);
    assert!(skip_stdout.contains("ignored"));
    let skip_record = build_runner_terminal_record(&RunnerTerminalEvent {
        suite: "unit/ignored_control",
        test: "scenario_ignored_control",
        trace_id: "runner-skip-1",
        build: test_build,
        elapsed_us: skip_started.elapsed().as_micros(),
        seed: None,
        exit_code: 0,
        outcome: &TestOutcome::Skipped {
            evidence: "test marked #[ignore]; body did not execute".to_owned(),
        },
        missing_evidence: &["ignored test emitted no execution evidence".to_owned()],
    });
    let skip_report = verify_emitted_diagnostics(&skip_record, &DiagnosticExpectation::default());
    assert_eq!(skip_report.runs.len(), 1);
    assert_eq!(skip_report.runs[0].outcome, Some(ObservedOutcome::Skipped));
    assert_eq!(skip_report.runs[0].missing_evidence.len(), 1);

    // 7. EQUIVALENT EMITTER (rch-common JSONL) normalizes cleanly without fabricating attribution.
    let equiv_line = r#"{"timestamp":"2026-12-14T02:00:00Z","level":"INFO","phase":"execute","test_name":"rch_e2e_case","duration_ms":23,"message":"verified remote artifact parity","build":"rabs-2.1.43+t053-live","outcome":"pass"}"#;
    let equiv_report = verify_emitted_diagnostics(
        equiv_line,
        &DiagnosticExpectation {
            required_families: &[TestFamily::Process],
            require_build: true,
            require_seed_for_randomized: false,
            forbidden_canaries: &[],
        },
    );
    assert!(equiv_report.compliant(), "equiv_report={equiv_report:?}");
    assert_eq!(
        equiv_report.runs[0].emitter,
        EmitterKind::EquivalentRchCommon
    );
    assert_eq!(equiv_report.runs[0].final_elapsed_us, 23_000);
    assert!(equiv_report.runs[0].attribution.region.is_none());
    assert!(equiv_report.runs[0].attribution.operation.is_none());
}

#[test]
fn t053_logging_outside_hot_loop_does_not_perturb_timing_sensitive_measurements() {
    // Measure 400 tight deterministic samples without any logging inside the timed window,
    // emitting T053 start before and step+finish after (matching `rabs-wrap/tests/overhead_live.rs`).
    let mut baseline_samples = Vec::with_capacity(400);
    for i in 0..400u64 {
        let t0 = Instant::now();
        std::hint::black_box(i.wrapping_mul(2_654_435_761));
        baseline_samples.push(t0.elapsed().as_nanos());
    }
    baseline_samples.sort_unstable();
    let baseline_p95_ns = baseline_samples[(baseline_samples.len() * 95) / 100];

    let mut log_buf = Vec::new();
    let mut logger = TestLogger::start(
        &mut log_buf,
        "perf/timing_guard",
        "hot_loop_non_interference",
        "perf-timing-guard-0",
        None,
        CausalAttribution::default(),
    )
    .expect("start timing guard logger");

    let mut logged_samples = Vec::with_capacity(400);
    for i in 0..400u64 {
        let t0 = Instant::now();
        std::hint::black_box(i.wrapping_mul(2_654_435_761));
        logged_samples.push(t0.elapsed().as_nanos());
    }
    logged_samples.sort_unstable();
    let logged_p95_ns = logged_samples[(logged_samples.len() * 95) / 100];

    let base_s = baseline_p95_ns.to_string();
    let logged_s = logged_p95_ns.to_string();
    logger
        .step(
            "timing-compare",
            &[("baseline_p95_ns", &base_s), ("logged_p95_ns", &logged_s)],
        )
        .expect("emit timing step");
    logger
        .finish(&TestOutcome::Pass {
            evidence: format!(
                "zero I/O inside timed loop: baseline_p95_ns={baseline_p95_ns} logged_p95_ns={logged_p95_ns}"
            ),
        })
        .expect("emit timing finish");

    // Both loops execute in sub-millisecond nanoseconds; logging outside the hot window
    // adds zero per-sample latency and never triggers false SLO violations (< 500_000 ns = 0.5 ms).
    assert!(
        logged_p95_ns < 500_000,
        "hot loop p95 unexpectedly perturbed: logged_p95_ns={logged_p95_ns} baseline_p95_ns={baseline_p95_ns}"
    );
    let emitted = String::from_utf8(log_buf).expect("UTF-8 log");
    let report = verify_emitted_diagnostics(
        &emitted,
        &DiagnosticExpectation {
            required_families: &[TestFamily::Perf],
            require_build: true,
            require_seed_for_randomized: false,
            forbidden_canaries: &[],
        },
    );
    assert!(report.compliant(), "timing guard log invalid: {report:?}");
}

#[test]
fn t053_adopted_suites_and_runner_use_test_log_without_raw_json_bypass() {
    let root = workspace_root();
    let adopted_files = [
        "rabs-wrap/tests/overhead_live.rs",
        "rabsd/tests/wrapper_overhead.rs",
        "rabs-sandbox/tests/snapshot_capture_realfs.rs",
        "rabs-cas/tests/t010_soak_resource_curves.rs",
        "rabs-protocol/tests/limit_fuzzing.rs",
        "rabs-protocol/tests/sequence_domain_scenarios.rs",
        "rabs-protocol/tests/t036_delivery_scenarios.rs",
        "rabs-cli/src/live_test_main.rs",
    ];
    for rel in adopted_files {
        let text =
            std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        assert!(
            text.contains("rabs_protocol::test_log") && text.contains("TestLogger"),
            "{rel} must adopt rabs_protocol::test_log::TestLogger"
        );
        assert!(
            !text.contains(r#"{\"v\":1,\"suite\":"#),
            "{rel} must not bypass TestLogger with hand-formatted raw JSON"
        );
    }
}
