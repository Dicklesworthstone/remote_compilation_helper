#![cfg(target_os = "linux")]

//! End-to-end independent test-runner validation for compiled coverage and
//! T053 causal logs (bead remote_compilation_helper-rabs-root-4pidu.51;
//! companion to T001 and T053).
//!
//! Validates:
//! 1. Real RABS workspace & DSR split-profile binary/target selection through
//!    `cargo metadata` and the existing `rabs-live-test` local staging runner,
//!    without modifying or regenerating `docs/rabs-coverage-ledger.md` and
//!    without generating a parallel release report.
//! 2. A real multi-target Cargo fixture compiled and executed by an independent
//!    runner covering disabled `#[cfg]`, `#[ignore]`, nested modules, unbuilt
//!    feature-gated targets, comment/string-only fake `#[test]` markers,
//!    duplicate display names, Unix `SIGTERM` interruption, seeded failure,
//!    missing causal event, sanitized vs leaked canary text, timing suite
//!    direct-JSON bypass, side-by-side old-vs-corrected decisions on the exact
//!    same run, and clean valid-suite acceptance.

use rabs_protocol::coverage_ledger::{
    BinaryIdentity, CargoTargetKind, CargoTargetSpec, ExecutedRequirement,
    IndependentTargetExecution, IndependentValidationRequest, LedgerFloorRow, LegacyCrateScan,
    SuiteBuildStatus, ValidatedCaseOutcome, extract_markers_for_compiled_source, markers_in,
    parse_cargo_metadata_targets, parse_cargo_test_no_run_artifacts, parse_committed_floor,
    parse_libtest_terse_list, validate_independent_runner_run,
};
use rabs_protocol::incident_bundle::EvidenceStanding;
use rabs_protocol::release_authorization::{
    ReleaseVerdict, generate_release_proof_artifact_bundle,
};
use rabs_protocol::serving::ServingValidity;
use rabs_protocol::test_log::TestFamily;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

static FIXTURE_SEQ: AtomicU64 = AtomicU64::new(0);

const CANARY_TOKEN: &str = "RABS_CANARY_TOKEN_98765";
const CANARY_AWS: &str = "RABS_CANARY_AWS_54321";
const CANARY_HOME: &str = "/home/canaryuser";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn sha256_file(path: &Path) -> (String, u64) {
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let digest = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    (digest, bytes.len() as u64)
}

fn host_triple() -> String {
    if let Ok(out) = Command::new("rustc").arg("-vV").output()
        && out.status.success()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if let Some(host) = line.strip_prefix("host:") {
                let host = host.trim();
                if !host.is_empty() {
                    return host.to_owned();
                }
            }
        }
    }
    format!("{}-unknown-linux-gnu", std::env::consts::ARCH)
}

/// Extract the declared binary names from `packaging/rabs/dsr-split-profile.toml`
/// without introducing any extra crate dependency.
fn parse_dsr_declared_binaries(toml_text: &str) -> BTreeSet<String> {
    let mut binaries = BTreeSet::new();
    let mut in_binaries_array = false;
    for raw_line in toml_text.lines() {
        let line = raw_line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if line.starts_with("binaries") && line.contains('[') {
            in_binaries_array = true;
        }
        if in_binaries_array {
            let mut rest = line;
            while let Some(start) = rest.find('"') {
                let after = &rest[start + 1..];
                if let Some(end) = after.find('"') {
                    binaries.insert(after[..end].to_owned());
                    rest = &after[end + 1..];
                } else {
                    break;
                }
            }
            if line.contains(']') {
                in_binaries_array = false;
            }
        }
    }
    binaries
}

fn read_jsonl_dir(dir: &Path) -> String {
    let mut out = String::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "jsonl"))
        .collect();
    paths.sort();
    for path in paths {
        if let Ok(text) = fs::read_to_string(&path) {
            out.push_str(&text);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
    }
    out
}

fn scan_fixture_legacy(pkg_dir: &Path, crate_name: &str) -> LegacyCrateScan {
    let mut text_test_count = 0usize;
    let mut markers = BTreeSet::new();
    for sub in ["src", "tests"] {
        let Ok(entries) = fs::read_dir(pkg_dir.join(sub)) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_none_or(|ext| ext != "rs") {
                continue;
            }
            if let Ok(text) = fs::read_to_string(&path) {
                let hits = text.matches("#[test]").count();
                if hits > 0 {
                    text_test_count += hits;
                    markers.extend(markers_in(&text));
                }
            }
        }
    }
    LegacyCrateScan {
        crate_name: crate_name.to_owned(),
        text_test_count,
        markers,
    }
}

#[test]
fn real_workspace_dsr_and_local_staging_targets_validate_honestly() {
    let root = workspace_root();

    // 1. Existing committed floor must remain untouched (zero regeneration).
    let ledger_path = root.join("docs/rabs-coverage-ledger.md");
    let (ledger_sha_before, _) = sha256_file(&ledger_path);
    let ledger_text = fs::read_to_string(&ledger_path).expect("read committed floor");
    let floor_rows = parse_committed_floor(&ledger_text);
    assert!(
        floor_rows.len() >= 7,
        "committed floor must preserve all baseline crates: {floor_rows:?}"
    );

    // 2. Real DSR split-profile binaries must resolve to actual workspace Cargo bin targets.
    let dsr_text = fs::read_to_string(root.join("packaging/rabs/dsr-split-profile.toml"))
        .expect("read dsr-split-profile.toml");
    let dsr_bins = parse_dsr_declared_binaries(&dsr_text);
    assert!(
        dsr_bins.contains("rabs-wrap")
            && dsr_bins.contains("rabsd")
            && dsr_bins.contains("rabs-wkr")
            && dsr_bins.contains("rabs-install"),
        "expected DSR binaries, got {dsr_bins:?}"
    );

    let meta_out = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .current_dir(&root)
        .output()
        .expect("run cargo metadata");
    assert!(meta_out.status.success(), "cargo metadata failed");
    let targets = parse_cargo_metadata_targets(&String::from_utf8_lossy(&meta_out.stdout), true)
        .expect("parse workspace RABS targets");
    let workspace_bin_names: BTreeSet<&str> = targets
        .iter()
        .filter(|t| t.kind == CargoTargetKind::Bin)
        .map(|t| t.name.as_str())
        .collect();
    for dsr_bin in &dsr_bins {
        assert!(
            workspace_bin_names.contains(dsr_bin.as_str()),
            "DSR binary `{dsr_bin}` missing from Cargo metadata targets"
        );
    }

    // 3. Exercise the existing local staging runner (`rabs-live-test`) with an executable
    //    test binary supporting `--list`, libtest output, T053 JSONL emission, signal
    //    interruption, and direct-JSON timing bypass detection.
    let live_test_bin = Path::new(env!("CARGO_BIN_EXE_rabs-live-test"));
    let (runner_sha, runner_size) = sha256_file(live_test_bin);
    assert_eq!(runner_sha.len(), 64);
    assert!(runner_size > 0);

    let tmp = tempfile::tempdir().expect("tempdir");
    let fake_ws = tmp.path().join("staged-workspace");
    let fake_bins = tmp.path().join("staged-bins");
    fs::create_dir_all(fake_ws.join("rabs-wrap/src")).unwrap();
    fs::create_dir_all(fake_ws.join("rabs-wkr/src/bin")).unwrap();
    fs::create_dir_all(fake_ws.join("rabsd/src")).unwrap();
    fs::create_dir_all(fake_ws.join("rabsd/tests")).unwrap();
    fs::create_dir_all(&fake_bins).unwrap();
    fs::write(fake_ws.join("Cargo.toml"), "[workspace]\n").unwrap();
    for rel in [
        "rabs-wrap/src/main.rs",
        "rabs-wkr/src/main.rs",
        "rabs-wkr/src/bin/rabs-cargo-root.rs",
        "rabsd/src/main.rs",
        "rabsd/tests/canonical_check_local.rs",
    ] {
        fs::write(fake_ws.join(rel), "fn main() {}\n").unwrap();
    }
    for name in ["rabs-wrap", "rabs-wkr", "rabs-cargo-root", "rabsd"] {
        let p = fake_bins.join(name);
        fs::write(&p, format!("#!/bin/sh\necho {name}\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    // Executable test binary stub responding to `--list --format terse` and `--ignored`.
    let test_exe = fake_bins.join("canonical_check_local");
    fs::write(
        &test_exe,
        "#!/bin/sh\n\
         case \"$*\" in\n\
           *\"--ignored\"*) printf 'slow_ignored: test\\n' ;;\n\
           *\"--list\"*) printf 'canonical_smoke: test\\nslow_ignored: test\\n' ;;\n\
         esac\n",
    )
    .unwrap();
    fs::set_permissions(&test_exe, fs::Permissions::from_mode(0o755)).unwrap();

    let fake_cargo = tmp.path().join("staged-cargo");
    fs::write(
        &fake_cargo,
        r#"#!/bin/sh
set -eu
subcmd="$1"
if [ "$subcmd" = "build" ]; then
  printf '{"reason":"compiler-artifact","target":{"name":"rabs-wrap","kind":["bin"],"src_path":"%s/rabs-wrap/src/main.rs"},"profile":{"test":false},"features":["default"],"executable":"%s"}\n' "$FAKE_WS" "$FAKE_BIN_DIR/rabs-wrap"
  printf '{"reason":"compiler-artifact","target":{"name":"rabs-wkr","kind":["bin"],"src_path":"%s/rabs-wkr/src/main.rs"},"profile":{"test":false},"features":["default"],"executable":"%s"}\n' "$FAKE_WS" "$FAKE_BIN_DIR/rabs-wkr"
  printf '{"reason":"compiler-artifact","target":{"name":"rabs-cargo-root","kind":["bin"],"src_path":"%s/rabs-wkr/src/bin/rabs-cargo-root.rs"},"profile":{"test":false},"features":["default"],"executable":"%s"}\n' "$FAKE_WS" "$FAKE_BIN_DIR/rabs-cargo-root"
  printf '{"reason":"build-finished","success":true}\n'
  exit 0
fi
if [ "$subcmd" = "test" ]; then
  case " $* " in
    *" --no-run "*)
      printf '{"reason":"compiler-artifact","target":{"name":"rabsd","kind":["bin"],"src_path":"%s/rabsd/src/main.rs"},"profile":{"test":false},"features":["default"],"executable":"%s"}\n' "$FAKE_WS" "$FAKE_BIN_DIR/rabsd"
      printf '{"reason":"compiler-artifact","target":{"name":"canonical_check_local","kind":["test"],"src_path":"%s/rabsd/tests/canonical_check_local.rs"},"profile":{"test":true},"features":["canonical_gate"],"executable":"%s"}\n' "$FAKE_WS" "$FAKE_BIN_DIR/canonical_check_local"
      printf '{"reason":"build-finished","success":true}\n'
      exit 0
      ;;
  esac
  mode="${STAGED_MODE:-valid}"
  if [ "$mode" = "valid" ]; then
    printf 'running 2 tests\ntest canonical_smoke ... ok\ntest slow_ignored ... ignored\n'
    printf '{"v":1,"suite":"process/canonical_check_local","test":"rabsd::test::canonical_check_local::canonical_smoke","trace":"tr-can-1","build":"%s","step":"start","elapsed_us":10}\n' "$RABS_TEST_BUILD_IDENTITY" > "$RABS_TEST_LOG_DIR/canonical.jsonl"
    printf '{"v":1,"suite":"process/canonical_check_local","test":"rabsd::test::canonical_check_local::canonical_smoke","trace":"tr-can-1","build":"%s","step":"finish","elapsed_us":420,"outcome":"pass","evidence":"real canonical staging ok"}\n' "$RABS_TEST_BUILD_IDENTITY" >> "$RABS_TEST_LOG_DIR/canonical.jsonl"
    exit 0
  fi
  if [ "$mode" = "timing-bypass" ]; then
    printf 'running 2 tests\ntest canonical_smoke ... ok\ntest slow_ignored ... ignored\n'
    printf '{"metric":"overhead_us","p50_us":42,"test":"timing_direct"}\n' >&2
    exit 0
  fi
  if [ "$mode" = "sigterm" ]; then
    kill -15 "$$"
  fi
fi
exit 99
"#,
    )
    .unwrap();
    fs::set_permissions(&fake_cargo, fs::Permissions::from_mode(0o755)).unwrap();

    let canon_ws = fs::canonicalize(&fake_ws).unwrap();

    // 3a. Valid local staging run passes `independent_validation`.
    let out_valid = tmp.path().join("run-valid");
    let valid_res = Command::new(live_test_bin)
        .args(["--suite", "canonical", "--profile", "dev", "--workspace"])
        .arg(&fake_ws)
        .arg("--cargo")
        .arg(&fake_cargo)
        .arg("--output-dir")
        .arg(&out_valid)
        .env("FAKE_WS", &canon_ws)
        .env("FAKE_BIN_DIR", &fake_bins)
        .env("STAGED_MODE", "valid")
        .output()
        .expect("run rabs-live-test valid");
    assert!(
        valid_res.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&valid_res.stderr)
    );
    let run_valid: Value =
        serde_json::from_str(&fs::read_to_string(out_valid.join("run.json")).unwrap()).unwrap();
    let iv = &run_valid["independent_validation"];
    assert_eq!(iv["corrected_accept"], Value::Bool(true), "iv={iv}");
    assert_eq!(iv["original_exit_status"], Value::from(0));
    let target = &iv["targets"][0];
    assert_eq!(target["features"], serde_json::json!(["canonical_gate"]));
    assert!(target["binary_identity"]["sha256"].is_string());
    let cases = target["cases"].as_array().expect("cases array");
    assert_eq!(cases.len(), 2);
    let smoke = cases
        .iter()
        .find(|c| c["test_key"] == "rabsd::test::canonical_check_local::canonical_smoke")
        .expect("canonical_smoke record");
    assert_eq!(smoke["outcome"], "passed");
    assert_eq!(smoke["duration_us"], 420);
    assert_eq!(smoke["trace_id"], "tr-can-1");
    let ign = cases
        .iter()
        .find(|c| c["test_key"] == "rabsd::test::canonical_check_local::slow_ignored")
        .expect("slow_ignored record");
    assert_eq!(ign["outcome"], "ignored");

    // 3b. Direct-JSON timing bypass on stderr is caught and rejected.
    let out_bypass = tmp.path().join("run-bypass");
    let bypass_res = Command::new(live_test_bin)
        .args(["--suite", "canonical", "--profile", "dev", "--workspace"])
        .arg(&fake_ws)
        .arg("--cargo")
        .arg(&fake_cargo)
        .arg("--output-dir")
        .arg(&out_bypass)
        .env("FAKE_WS", &canon_ws)
        .env("FAKE_BIN_DIR", &fake_bins)
        .env("STAGED_MODE", "timing-bypass")
        .output()
        .expect("run rabs-live-test timing-bypass");
    assert!(bypass_res.status.success());
    let run_bypass: Value =
        serde_json::from_str(&fs::read_to_string(out_bypass.join("run.json")).unwrap()).unwrap();
    assert_eq!(
        run_bypass["independent_validation"]["corrected_accept"],
        Value::Bool(false)
    );
    assert!(
        !run_bypass["test_log_diagnostics"]["non_compliant_lines"]
            .as_array()
            .unwrap()
            .is_empty(),
        "direct-JSON timing bypass must be flagged: {run_bypass}"
    );

    // 3c. SIGTERM interruption preserves signal 15 and refuses pass.
    let out_sig = tmp.path().join("run-sigterm");
    let sig_res = Command::new(live_test_bin)
        .args(["--suite", "canonical", "--profile", "dev", "--workspace"])
        .arg(&fake_ws)
        .arg("--cargo")
        .arg(&fake_cargo)
        .arg("--output-dir")
        .arg(&out_sig)
        .env("FAKE_WS", &canon_ws)
        .env("FAKE_BIN_DIR", &fake_bins)
        .env("STAGED_MODE", "sigterm")
        .output()
        .expect("run rabs-live-test sigterm");
    assert_eq!(sig_res.status.signal(), Some(15));
    let run_sig: Value =
        serde_json::from_str(&fs::read_to_string(out_sig.join("run.json")).unwrap()).unwrap();
    assert_eq!(run_sig["test_exit"], -15);
    assert_eq!(
        run_sig["independent_validation"]["original_exit_status"],
        -15
    );
    assert_eq!(
        run_sig["independent_validation"]["corrected_accept"],
        Value::Bool(false)
    );
    assert!(
        !run_sig["independent_validation"]["interrupted_targets"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Confirm docs/rabs-coverage-ledger.md was never altered.
    let (ledger_sha_after, _) = sha256_file(&ledger_path);
    assert_eq!(ledger_sha_before, ledger_sha_after);
}

struct FixtureBuild {
    expected_targets: Vec<CargoTargetSpec>,
    artifacts_by_src: BTreeMap<PathBuf, rabs_protocol::coverage_ledger::CompiledTestArtifact>,
}

fn build_fixture(pkg_dir: &Path, target_dir: &Path, extra_features: &[&str]) -> FixtureBuild {
    let meta_out = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .current_dir(pkg_dir)
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .env_remove("RUSTC_WRAPPER")
        .output()
        .expect("fixture cargo metadata");
    assert!(
        meta_out.status.success(),
        "fixture metadata failed: {}",
        String::from_utf8_lossy(&meta_out.stderr)
    );
    let expected_targets =
        parse_cargo_metadata_targets(&String::from_utf8_lossy(&meta_out.stdout), true)
            .expect("parse fixture metadata targets");

    let mut cmd = Command::new("cargo");
    cmd.args(["test", "--no-run", "--message-format=json", "--target-dir"])
        .arg(target_dir)
        .current_dir(pkg_dir)
        .env("CARGO_TARGET_DIR", target_dir)
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .env_remove("RUSTC_WRAPPER");
    if !extra_features.is_empty() {
        cmd.arg("--features").arg(extra_features.join(","));
    }
    let build_out = cmd.output().expect("fixture cargo test --no-run");
    assert!(
        build_out.status.success(),
        "fixture build failed:\n{}",
        String::from_utf8_lossy(&build_out.stderr)
    );
    let artifacts = parse_cargo_test_no_run_artifacts(&String::from_utf8_lossy(&build_out.stdout));
    let mut artifacts_by_src = BTreeMap::new();
    for art in artifacts {
        let key = fs::canonicalize(&art.src_path).unwrap_or_else(|_| PathBuf::from(&art.src_path));
        artifacts_by_src.insert(key, art);
    }
    FixtureBuild {
        expected_targets,
        artifacts_by_src,
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_fixture_targets(
    build: &FixtureBuild,
    run_dir: &Path,
    build_id: &str,
    extra_env: &[(&str, &str)],
    extra_libtest_args: &[&str],
    skip_target_names: &[&str],
) -> Vec<IndependentTargetExecution> {
    let mut execs = Vec::new();
    for target in &build.expected_targets {
        let src_key =
            fs::canonicalize(&target.src_path).unwrap_or_else(|_| PathBuf::from(&target.src_path));
        let declared_families = match (target.kind, target.name.as_str()) {
            (CargoTargetKind::Lib, _) => {
                vec![TestFamily::Unit, TestFamily::Property, TestFamily::Chaos]
            }
            (CargoTargetKind::Bin, _) => vec![TestFamily::Soak],
            (CargoTargetKind::IntegrationTest, "integ_process") => vec![TestFamily::Process],
            (CargoTargetKind::IntegrationTest, "timing_suite") => vec![TestFamily::Lab],
            _ => vec![TestFamily::Unit],
        };

        let Some(art) = build.artifacts_by_src.get(&src_key) else {
            execs.push(IndependentTargetExecution {
                target: target.clone(),
                build_status: SuiteBuildStatus::Unbuilt,
                binary_identity: None,
                features: Vec::new(),
                listed_all: Vec::new(),
                listed_ignored: Vec::new(),
                runner_stdout: String::new(),
                runner_stderr: String::new(),
                emitted_jsonl: String::new(),
                exit_code: None,
                signal: None,
                duration_us: None,
                markers: BTreeSet::new(),
                declared_families,
            });
            continue;
        };

        let exe_path = Path::new(&art.executable);
        let (sha256, size_bytes) = sha256_file(exe_path);
        let binary_identity = Some(BinaryIdentity {
            path: art.executable.clone(),
            sha256: Some(sha256),
            size_bytes: Some(size_bytes),
            build_identity: Some(build_id.to_owned()),
        });

        let list_all_out = Command::new(exe_path)
            .args(["--list", "--format", "terse"])
            .output()
            .expect("list all");
        let list_ign_out = Command::new(exe_path)
            .args(["--list", "--format", "terse", "--ignored"])
            .output()
            .expect("list ignored");
        let listed_all = parse_libtest_terse_list(&String::from_utf8_lossy(&list_all_out.stdout));
        let listed_ignored =
            parse_libtest_terse_list(&String::from_utf8_lossy(&list_ign_out.stdout));

        let src_text = fs::read_to_string(&target.src_path).unwrap_or_default();
        let compiled_short: BTreeSet<String> = listed_all
            .iter()
            .map(|p| p.rsplit("::").next().unwrap_or(p).to_owned())
            .collect();
        let markers = extract_markers_for_compiled_source(
            &src_text,
            !compiled_short.is_empty(),
            &compiled_short,
        );

        if skip_target_names.contains(&target.name.as_str()) {
            execs.push(IndependentTargetExecution {
                target: target.clone(),
                build_status: SuiteBuildStatus::Built,
                binary_identity,
                features: art.features.clone(),
                listed_all,
                listed_ignored,
                runner_stdout: String::new(),
                runner_stderr: String::new(),
                emitted_jsonl: String::new(),
                exit_code: None,
                signal: None,
                duration_us: None,
                markers,
                declared_families,
            });
            continue;
        }

        let log_dir = run_dir.join(format!("logs-{}-{}", target.kind.as_str(), target.name));
        fs::create_dir_all(&log_dir).expect("create target log dir");

        let started = Instant::now();
        let mut run_cmd = Command::new(exe_path);
        run_cmd
            .arg("--test-threads=1")
            .arg("--nocapture")
            .args(extra_libtest_args)
            .env("RABS_TEST_LOG_DIR", &log_dir)
            .env("RABS_TEST_BUILD_IDENTITY", build_id);
        for &(k, v) in extra_env {
            run_cmd.env(k, v);
        }
        let output = run_cmd.output().expect("execute compiled test binary");
        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let signal = output.status.signal();
        let exit_code = output
            .status
            .code()
            .or_else(|| signal.map(|s| -s))
            .unwrap_or(1);

        execs.push(IndependentTargetExecution {
            target: target.clone(),
            build_status: SuiteBuildStatus::Built,
            binary_identity,
            features: art.features.clone(),
            listed_all,
            listed_ignored,
            runner_stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            runner_stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            emitted_jsonl: read_jsonl_dir(&log_dir),
            exit_code: Some(exit_code),
            signal,
            duration_us: Some(elapsed_us),
            markers,
            declared_families,
        });
    }
    execs
}

fn create_controlled_fixture(root: &Path, seq: u64) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::Builder::new()
        .prefix(&format!("rabs-t051-fixture-{seq}-"))
        .tempdir()
        .expect("create fixture tempdir");
    let pkg_dir = dir.path().join("pkg");
    let target_dir = dir.path().join("target");
    fs::create_dir_all(pkg_dir.join("src")).unwrap();
    fs::create_dir_all(pkg_dir.join("tests")).unwrap();
    fs::create_dir_all(&target_dir).unwrap();

    let proto_path = root.join("rabs-protocol");
    fs::write(
        pkg_dir.join("Cargo.toml"),
        format!(
            r#"[package]
name = "rabs-independent-fixture"
version = "0.1.0"
edition = "2024"

[workspace]

[features]
extra_gate = []
never_enabled = []

[dependencies]
rabs-protocol = {{ path = "{}" }}

[[bin]]
name = "fixture_bin"
path = "src/main.rs"

[[test]]
name = "integ_process"
path = "tests/integ_process.rs"

[[test]]
name = "timing_suite"
path = "tests/timing_suite.rs"

[[test]]
name = "unbuilt_gated"
path = "tests/unbuilt_gated.rs"
required-features = ["never_enabled"]
"#,
            proto_path.display()
        ),
    )
    .unwrap();

    fs::write(
        pkg_dir.join("src/lib.rs"),
        r##"use rabs_protocol::test_log::{CausalAttribution, TestLogger, TestOutcome};
use std::fs::OpenOptions;
use std::path::PathBuf;

pub fn emit_case(
    file: &str,
    suite: &str,
    test_key: &str,
    trace: &str,
    seed: Option<u64>,
    omit_finish: bool,
    outcome: TestOutcome,
) {
    let build = std::env::var("RABS_TEST_BUILD_IDENTITY")
        .unwrap_or_else(|_| "fixture-build".to_owned());
    let Some(dir) = std::env::var_os("RABS_TEST_LOG_DIR") else {
        return;
    };
    let path = PathBuf::from(dir).join(file);
    let mut fh = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open log file");
    let mut logger = TestLogger::start_with_build(
        &mut fh,
        suite,
        test_key,
        trace,
        Some(build),
        seed,
        CausalAttribution::default(),
    )
    .expect("start T053 log");
    logger
        .step(
            "canary-scrubbed",
            &[
                ("auth", "Bearer RABS_CANARY_TOKEN_98765"),
                ("aws", "AWS_SECRET_ACCESS_KEY=RABS_CANARY_AWS_54321"),
                ("path", "/home/canaryuser/secret/work"),
            ],
        )
        .expect("step T053 log");
    if !omit_finish {
        logger.finish(&outcome).expect("finish T053 log");
    }
}

// Comment-only fake test marker that legacy flat text scanning overcounts:
// #[test]
// fn fake_comment_case() { /* F204 */ }

pub const FAKE_STRING_TEST: &str = "#[test]\nfn fake_string_case() { /* F205 */ }";

#[cfg(test)]
mod deep {
    pub mod inner {
        use super::super::emit_case;
        use rabs_protocol::test_log::TestOutcome;

        #[test]
        fn nested_case() {
            // Coverage marker N201
            if std::env::var_os("FIXTURE_LEAK_CANARY").is_some() {
                eprintln!("unsanitized leak RABS_CANARY_TOKEN_98765");
            }
            emit_case(
                "lib-unit.jsonl",
                "unit/rabs_independent_fixture",
                "rabs-independent-fixture::lib::rabs_independent_fixture::deep::inner::nested_case",
                "tr-nested-201",
                None,
                false,
                TestOutcome::Pass {
                    evidence: "N201 nested module verified".to_owned(),
                },
            );
        }
    }
}

#[cfg(test)]
mod alpha {
    use super::emit_case;
    use rabs_protocol::test_log::TestOutcome;

    #[test]
    fn duplicate_name() {
        // Coverage marker D210
        if std::env::var_os("FIXTURE_SIG_INTERRUPT").is_some() {
            let pid = std::process::id().to_string();
            let _ = std::process::Command::new("kill")
                .args(["-TERM", &pid])
                .status();
            std::thread::sleep(std::time::Duration::from_secs(5));
        }
        let omit_finish = std::env::var_os("FIXTURE_MISSING_EVENT").is_some();
        emit_case(
            "lib-property.jsonl",
            "property/rabs_independent_fixture",
            "rabs-independent-fixture::lib::rabs_independent_fixture::alpha::duplicate_name",
            "tr-alpha-dup",
            Some(0x5EED_0001),
            omit_finish,
            TestOutcome::Pass {
                evidence: "D210 alpha duplicate ok".to_owned(),
            },
        );
    }
}

#[cfg(test)]
mod beta {
    use super::emit_case;
    use rabs_protocol::test_log::TestOutcome;

    #[test]
    fn duplicate_name() {
        // Coverage marker D211
        let fail = std::env::var_os("FIXTURE_SEED_FAILURE").is_some();
        if fail {
            emit_case(
                "lib-chaos.jsonl",
                "chaos/rabs_independent_fixture",
                "rabs-independent-fixture::lib::rabs_independent_fixture::beta::duplicate_name",
                "tr-beta-fail",
                Some(0xCAFE_BABE),
                false,
                TestOutcome::Fail {
                    evidence: "seeded chaos divergence at seed 0xCAFE_BABE".to_owned(),
                },
            );
            panic!("seeded chaos divergence failure");
        }
        emit_case(
            "lib-chaos.jsonl",
            "chaos/rabs_independent_fixture",
            "rabs-independent-fixture::lib::rabs_independent_fixture::beta::duplicate_name",
            "tr-beta-ok",
            Some(0x5EED_0002),
            false,
            TestOutcome::Pass {
                evidence: "D211 beta duplicate ok".to_owned(),
            },
        );
    }
}

#[cfg(all(test, feature = "extra_gate"))]
#[test]
fn cfg_disabled_case() {
    // Coverage marker C202
    emit_case(
        "lib-cfg.jsonl",
        "unit/rabs_independent_fixture_extra",
        "rabs-independent-fixture::lib::rabs_independent_fixture::cfg_disabled_case",
        "tr-cfg-202",
        None,
        false,
        TestOutcome::Pass {
            evidence: "C202 feature-gated case verified".to_owned(),
        },
    );
}

#[cfg(test)]
#[test]
#[ignore = "explicitly ignored case"]
fn ignored_case() {
    // Coverage marker I203
    emit_case(
        "lib-ignored.jsonl",
        "unit/rabs_independent_fixture_ignored",
        "rabs-independent-fixture::lib::rabs_independent_fixture::ignored_case",
        "tr-ign-203",
        None,
        false,
        TestOutcome::Pass {
            evidence: "I203 ignored case executed".to_owned(),
        },
    );
}
"##,
    )
    .unwrap();

    fs::write(
        pkg_dir.join("src/main.rs"),
        r##"fn main() {}

#[cfg(test)]
mod tests {
    use rabs_independent_fixture::emit_case;
    use rabs_protocol::test_log::TestOutcome;

    #[test]
    fn bin_soak_case() {
        // Coverage marker B206
        emit_case(
            "bin-soak.jsonl",
            "soak/fixture_bin",
            "rabs-independent-fixture::bin::fixture_bin::tests::bin_soak_case",
            "tr-soak-206",
            None,
            false,
            TestOutcome::Pass {
                evidence: "B206 soak curve steady".to_owned(),
            },
        );
    }
}
"##,
    )
    .unwrap();

    fs::write(
        pkg_dir.join("tests/integ_process.rs"),
        r##"use rabs_independent_fixture::emit_case;
use rabs_protocol::test_log::TestOutcome;

#[test]
fn duplicate_name() {
    // Coverage marker G207
    emit_case(
        "integ-process.jsonl",
        "process/integ_process",
        "rabs-independent-fixture::test::integ_process::duplicate_name",
        "tr-integ-dup-207",
        None,
        false,
        TestOutcome::Pass {
            evidence: "G207 process duplicate ok".to_owned(),
        },
    );
}
"##,
    )
    .unwrap();

    fs::write(
        pkg_dir.join("tests/timing_suite.rs"),
        r##"use rabs_independent_fixture::emit_case;
use rabs_protocol::test_log::TestOutcome;

#[test]
fn timing_measurement() {
    // Coverage marker M208
    let start = std::time::Instant::now();
    let mut acc = 0_u64;
    for i in 0..10_000_u64 {
        acc = acc.wrapping_add(i);
    }
    let elapsed_us = start.elapsed().as_micros();
    std::hint::black_box(acc);

    if std::env::var_os("FIXTURE_TIMING_BYPASS").is_some() {
        // Deliberately bypass the common helper with direct raw JSON.
        eprintln!(
            "{{\"metric\":\"overhead_us\",\"p50_us\":{elapsed_us},\"test\":\"timing_measurement\"}}"
        );
        return;
    }

    emit_case(
        "timing-lab.jsonl",
        "lab/timing_suite",
        "rabs-independent-fixture::test::timing_suite::timing_measurement",
        "tr-timing-208",
        None,
        false,
        TestOutcome::Pass {
            evidence: format!("M208 timing loop measured {elapsed_us}us post-timing"),
        },
    );
}
"##,
    )
    .unwrap();

    fs::write(
        pkg_dir.join("tests/unbuilt_gated.rs"),
        r##"use rabs_independent_fixture::emit_case;
use rabs_protocol::test_log::TestOutcome;

#[test]
fn gated_only_case() {
    // Coverage marker U209
    emit_case(
        "gated-unit.jsonl",
        "unit/unbuilt_gated",
        "rabs-independent-fixture::test::unbuilt_gated::gated_only_case",
        "tr-gated-209",
        None,
        false,
        TestOutcome::Pass {
            evidence: "U209 feature-gated target executed".to_owned(),
        },
    );
}
"##,
    )
    .unwrap();

    (dir, pkg_dir, target_dir)
}

#[test]
fn independent_runner_full_matrix_proves_every_adverse_and_valid_gate() {
    let root = workspace_root();
    let seq = FIXTURE_SEQ.fetch_add(1, Ordering::Relaxed);
    let (_fixture_dir, pkg_dir, target_dir) = create_controlled_fixture(&root, seq);
    let triple = host_triple();
    let build_id = "rabs-2.1.43+independent-fixture";
    let legacy_scans = vec![scan_fixture_legacy(&pkg_dir, "rabs-independent-fixture")];
    let floors = vec![LedgerFloorRow {
        crate_name: "rabs-independent-fixture".to_owned(),
        min_tests: 4,
        markers: BTreeSet::from(["N201".to_owned(), "G207".to_owned()]),
    }];
    let required_families = [
        TestFamily::Unit,
        TestFamily::Property,
        TestFamily::Lab,
        TestFamily::Chaos,
        TestFamily::Soak,
        TestFamily::Process,
    ];
    let canaries = [CANARY_TOKEN, CANARY_AWS, CANARY_HOME];

    // Build A: default features (`extra_gate` disabled -> C202 excluded; `never_enabled` disabled -> unbuilt_gated unbuilt!).
    let default_build = build_fixture(&pkg_dir, &target_dir, &[]);
    let run_root = tempfile::tempdir().expect("run root");

    // -------------------------------------------------------------------------
    // Scenario 1: Unbuilt target + missing terminal event + direct-JSON timing bypass.
    // Legacy flat scanner accepts on floor count; corrected validator rejects all three!
    // -------------------------------------------------------------------------
    let exec_adverse_a = execute_fixture_targets(
        &default_build,
        &run_root.path().join("adverse-a"),
        build_id,
        &[
            ("FIXTURE_MISSING_EVENT", "1"),
            ("FIXTURE_TIMING_BYPASS", "1"),
        ],
        &[],
        &[],
    );
    let report_a = validate_independent_runner_run(&IndependentValidationRequest {
        expected_targets: &default_build.expected_targets,
        executions: &exec_adverse_a,
        floors: &floors,
        required_executed: &[ExecutedRequirement::Marker("N201".to_owned())],
        required_families: &required_families,
        require_build_identity: true,
        require_seed_for_randomized: true,
        forbidden_canaries: &canaries,
        legacy_scans: &legacy_scans,
        target_triple: &triple,
        features_summary: "default",
    });
    assert!(
        report_a.decision.legacy_accept,
        "legacy scanner must accept on inflated text count"
    );
    assert!(
        !report_a.is_valid(),
        "corrected validator must reject unbuilt + missing event + timing bypass"
    );
    assert_eq!(report_a.coverage_ledger.unbuilt_suites, 1);
    assert!(
        report_a.targets.iter().any(|t| {
            t.target_name == "unbuilt_gated"
                && t.build_status == SuiteBuildStatus::Unbuilt
                && t.missing_data_reasons
                    .iter()
                    .any(|r| r.contains("never_enabled"))
        }),
        "unbuilt target must explain required feature: {:?}",
        report_a.targets
    );
    assert!(
        !report_a.diagnostics.non_compliant_lines.is_empty(),
        "timing direct-JSON bypass must be flagged as non-compliant"
    );
    assert!(
        !report_a.diagnostics.missing_evidence.is_empty(),
        "missing terminal finish event must be flagged"
    );
    assert!(
        report_a.missing_family_logs.contains(&TestFamily::Lab),
        "timing_suite bypass leaves declared `lab` family absent"
    );
    assert!(!report_a.coverage_ledger.distinct_markers.contains("F204"));
    assert!(!report_a.coverage_ledger.distinct_markers.contains("F205"));
    assert!(!report_a.coverage_ledger.distinct_markers.contains("C202"));
    assert!(
        report_a
            .decision
            .coverage_split
            .unbuilt_crate_markers
            .contains("rabs-independent-fixture::F204"),
        "while unbuilt_gated is unbuilt, missing legacy markers belong in unbuilt_crate_markers"
    );

    // -------------------------------------------------------------------------
    // Scenario 2: Seeded genuine failure (`seed = 0xCAFE_BABE`, exit 101 preserved).
    // -------------------------------------------------------------------------
    let exec_fail = execute_fixture_targets(
        &default_build,
        &run_root.path().join("seeded-fail"),
        build_id,
        &[("FIXTURE_SEED_FAILURE", "1")],
        &[],
        &[],
    );
    let report_fail = validate_independent_runner_run(&IndependentValidationRequest {
        expected_targets: &default_build.expected_targets,
        executions: &exec_fail,
        floors: &floors,
        required_executed: &[],
        required_families: &required_families,
        require_build_identity: true,
        require_seed_for_randomized: true,
        forbidden_canaries: &canaries,
        legacy_scans: &legacy_scans,
        target_triple: &triple,
        features_summary: "default",
    });
    assert!(!report_fail.is_valid());
    assert_eq!(report_fail.original_exit_status, 101);
    let lib_target = report_fail
        .targets
        .iter()
        .find(|t| t.target_kind == CargoTargetKind::Lib)
        .unwrap();
    let beta_fail = lib_target
        .cases
        .iter()
        .find(|c| {
            c.test_key
                == "rabs-independent-fixture::lib::rabs_independent_fixture::beta::duplicate_name"
        })
        .expect("beta::duplicate_name case");
    assert_eq!(beta_fail.outcome, ValidatedCaseOutcome::Failed);
    assert_eq!(beta_fail.seed, Some(0xCAFE_BABE));
    assert_eq!(beta_fail.trace_id.as_deref(), Some("tr-beta-fail"));

    // -------------------------------------------------------------------------
    // Scenario 3: Real Unix SIGTERM interruption preserves `-15` & `Interrupted` cases.
    // -------------------------------------------------------------------------
    let exec_sig = execute_fixture_targets(
        &default_build,
        &run_root.path().join("sig-interrupt"),
        build_id,
        &[("FIXTURE_SIG_INTERRUPT", "1")],
        &[],
        &[],
    );
    let report_sig = validate_independent_runner_run(&IndependentValidationRequest {
        expected_targets: &default_build.expected_targets,
        executions: &exec_sig,
        floors: &floors,
        required_executed: &[],
        required_families: &required_families,
        require_build_identity: true,
        require_seed_for_randomized: true,
        forbidden_canaries: &canaries,
        legacy_scans: &legacy_scans,
        target_triple: &triple,
        features_summary: "default",
    });
    assert!(!report_sig.is_valid());
    assert_eq!(report_sig.original_exit_status, -15);
    assert!(!report_sig.interrupted_targets.is_empty());
    let lib_sig = report_sig
        .targets
        .iter()
        .find(|t| t.target_kind == CargoTargetKind::Lib)
        .unwrap();
    assert_eq!(lib_sig.signal, Some(15));
    assert!(
        lib_sig
            .cases
            .iter()
            .any(|c| c.outcome == ValidatedCaseOutcome::Interrupted),
        "uncompleted tests after SIGTERM must be marked Interrupted: {:?}",
        lib_sig.cases
    );

    // -------------------------------------------------------------------------
    // Scenario 4: Emitted unsanitized canary text cannot pass.
    // -------------------------------------------------------------------------
    let exec_leak = execute_fixture_targets(
        &default_build,
        &run_root.path().join("canary-leak"),
        build_id,
        &[("FIXTURE_LEAK_CANARY", "1")],
        &[],
        &[],
    );
    let report_leak = validate_independent_runner_run(&IndependentValidationRequest {
        expected_targets: &default_build.expected_targets,
        executions: &exec_leak,
        floors: &floors,
        required_executed: &[],
        required_families: &required_families,
        require_build_identity: true,
        require_seed_for_randomized: true,
        forbidden_canaries: &canaries,
        legacy_scans: &legacy_scans,
        target_triple: &triple,
        features_summary: "default",
    });
    assert!(!report_leak.is_valid());
    assert!(
        report_leak
            .sensitive_content_leaks
            .iter()
            .any(|l| l.contains(CANARY_TOKEN)),
        "leaked canary must be reported: {:?}",
        report_leak.sensitive_content_leaks
    );

    // -------------------------------------------------------------------------
    // Scenario 5: Absent logs / skipped required target & hidden failure cannot pass.
    // -------------------------------------------------------------------------
    let mut exec_missing_work = execute_fixture_targets(
        &default_build,
        &run_root.path().join("missing-work"),
        build_id,
        &[],
        &[],
        &["fixture_bin"],
    );
    // Simulate a broken wrapper hiding a failure (non-zero exit with green stdout).
    if let Some(integ) = exec_missing_work
        .iter_mut()
        .find(|e| e.target.name == "integ_process")
    {
        integ.exit_code = Some(7);
    }
    let report_missing = validate_independent_runner_run(&IndependentValidationRequest {
        expected_targets: &default_build.expected_targets,
        executions: &exec_missing_work,
        floors: &floors,
        required_executed: &[ExecutedRequirement::Marker("B206".to_owned())],
        required_families: &required_families,
        require_build_identity: true,
        require_seed_for_randomized: true,
        forbidden_canaries: &canaries,
        legacy_scans: &legacy_scans,
        target_triple: &triple,
        features_summary: "default",
    });
    assert!(!report_missing.is_valid());
    assert!(
        report_missing
            .missing_family_logs
            .contains(&TestFamily::Soak)
    );
    assert!(!report_missing.hidden_failures.is_empty());
    assert_eq!(report_missing.original_exit_status, 7);

    // -------------------------------------------------------------------------
    // Scenario 6: Valid complete run (all targets built with features
    // `extra_gate,never_enabled`, sanitized canaries scrubbed, all 6 families
    // compliant, 3 duplicate display names distinctly tracked, clean exit 0).
    // -------------------------------------------------------------------------
    let full_build = build_fixture(&pkg_dir, &target_dir, &["extra_gate", "never_enabled"]);
    let exec_valid = execute_fixture_targets(
        &full_build,
        &run_root.path().join("valid-full"),
        build_id,
        &[],
        &[],
        &[],
    );
    let report_valid = validate_independent_runner_run(&IndependentValidationRequest {
        expected_targets: &full_build.expected_targets,
        executions: &exec_valid,
        floors: &floors,
        required_executed: &[
            ExecutedRequirement::Marker("N201".to_owned()),
            ExecutedRequirement::Marker("C202".to_owned()),
            ExecutedRequirement::Marker("B206".to_owned()),
            ExecutedRequirement::Marker("G207".to_owned()),
            ExecutedRequirement::Marker("M208".to_owned()),
            ExecutedRequirement::Marker("U209".to_owned()),
            ExecutedRequirement::TestCase(
                "rabs-independent-fixture::lib::rabs_independent_fixture::alpha::duplicate_name"
                    .to_owned(),
            ),
            ExecutedRequirement::TestCase(
                "rabs-independent-fixture::lib::rabs_independent_fixture::beta::duplicate_name"
                    .to_owned(),
            ),
            ExecutedRequirement::TestCase(
                "rabs-independent-fixture::test::integ_process::duplicate_name".to_owned(),
            ),
        ],
        required_families: &required_families,
        require_build_identity: true,
        require_seed_for_randomized: true,
        forbidden_canaries: &canaries,
        legacy_scans: &legacy_scans,
        target_triple: &triple,
        features_summary: "extra_gate,never_enabled",
    });
    assert!(
        report_valid.is_valid(),
        "clean full suite must pass: {:?}",
        report_valid.decision.corrected_rejection_reasons
    );
    assert_eq!(report_valid.original_exit_status, 0);
    assert!(report_valid.sensitive_content_leaks.is_empty());
    assert!(report_valid.adverse_evidence.is_empty());
    assert_eq!(report_valid.coverage_ledger.unbuilt_suites, 0);
    // With all targets built, comment-only F204 and string-only F205 are proven false positives!
    assert!(
        report_valid
            .decision
            .coverage_split
            .rejected_false_positive_markers
            .contains("rabs-independent-fixture::F204"),
        "comment-only F204 must be rejected as false positive: {:?}",
        report_valid.decision.coverage_split
    );
    assert!(
        report_valid
            .decision
            .coverage_split
            .rejected_false_positive_markers
            .contains("rabs-independent-fixture::F205"),
        "string-literal F205 must be rejected as false positive: {:?}",
        report_valid.decision.coverage_split
    );
    assert!(
        report_valid.targets.iter().all(|t| {
            t.binary_identity
                .as_ref()
                .and_then(|b| b.sha256.as_ref())
                .is_some()
                && t.features == vec!["extra_gate".to_owned(), "never_enabled".to_owned()]
        }),
        "every target must report exact SHA-256 binary identity and active features"
    );

    // All 3 `duplicate_name` cases survive distinctly with their own trace/seed/duration.
    let dup_cases: Vec<_> = report_valid
        .targets
        .iter()
        .flat_map(|t| t.cases.iter())
        .filter(|c| c.display_name == "duplicate_name")
        .collect();
    assert_eq!(dup_cases.len(), 3, "dup_cases={dup_cases:?}");
    let dup_keys: BTreeSet<&str> = dup_cases.iter().map(|c| c.test_key.as_str()).collect();
    assert_eq!(dup_keys.len(), 3);
    assert!(dup_cases.iter().all(|c| {
        c.outcome == ValidatedCaseOutcome::Passed && c.duration_us.is_some() && c.trace_id.is_some()
    }));

    // Ignored case is faithfully reported as Ignored when not passed `--include-ignored`.
    let ign_case = report_valid
        .targets
        .iter()
        .flat_map(|t| t.cases.iter())
        .find(|c| c.display_name == "ignored_case")
        .expect("ignored_case");
    assert_eq!(ign_case.outcome, ValidatedCaseOutcome::Ignored);

    // Executing with `--include-ignored` drives the EXISTING release proof bundle to Verified
    // (no parallel release report!).
    let exec_all_incl_ignored = execute_fixture_targets(
        &full_build,
        &run_root.path().join("valid-include-ignored"),
        build_id,
        &[],
        &["--include-ignored"],
        &[],
    );
    let report_all = validate_independent_runner_run(&IndependentValidationRequest {
        expected_targets: &full_build.expected_targets,
        executions: &exec_all_incl_ignored,
        floors: &floors,
        required_executed: &[ExecutedRequirement::Marker("I203".to_owned())],
        required_families: &required_families,
        require_build_identity: true,
        require_seed_for_randomized: true,
        forbidden_canaries: &canaries,
        legacy_scans: &legacy_scans,
        target_triple: &triple,
        features_summary: "extra_gate,never_enabled",
    });
    assert!(report_all.is_valid());
    let release_verdict = ReleaseVerdict {
        build: build_id.to_owned(),
        corpus: "rabs-independent-fixture".to_owned(),
        replayed: 8,
        explained: 0,
        validity: ServingValidity {
            evaluated_at_unix_micros: 1_000,
            maximum_age_micros: Some(10_000),
            clock_uncertainty_micros: 0,
            coordinator_clock_epoch: 1,
        },
    };
    let bundle = generate_release_proof_artifact_bundle(
        Some(&release_verdict),
        build_id,
        2_000,
        1,
        18,
        24,
        Some(&report_all.coverage_ledger),
        5,
        5,
    );
    assert_eq!(bundle.coverage_ledger.standing, EvidenceStanding::Verified);

    // Adverse report fed into the SAME release proof bundle cannot reach Verified!
    let adverse_bundle = generate_release_proof_artifact_bundle(
        Some(&release_verdict),
        build_id,
        2_000,
        1,
        18,
        24,
        Some(&report_fail.coverage_ledger),
        5,
        5,
    );
    assert_eq!(
        adverse_bundle.coverage_ledger.standing,
        EvidenceStanding::Blocked
    );
}
