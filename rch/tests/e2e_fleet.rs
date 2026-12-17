//! E2E Tests for Fleet Deployment Operations
//!
//! Verifies fleet deploy, rollback, status, and concurrent operations
//! using the shared E2E test harness.
//!
//! Build rch-wkr alongside rch before running with `true-e2e`. A local
//! transport simulates remote staging in independent worker homes and
//! runs the real binary for version, health and capabilities.

// Skip these tests unless true-e2e feature is enabled
#![cfg(feature = "true-e2e")]

use rch_common::e2e::{
    HarnessError, HarnessResult, LogLevel, LogSource, TestHarness, TestHarnessBuilder,
    WorkersFixture,
};
use rch_common::test_guard;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn create_fleet_harness(test_name: &str) -> HarnessResult<TestHarness> {
    let rch = Path::new(env!("CARGO_BIN_EXE_rch"));
    let worker = rch.with_file_name("rch-wkr");
    if !worker.is_file() {
        return Err(HarnessError::SetupFailed(format!(
            "Build rch-wkr alongside rch before running the fleet suite (missing {})",
            worker.display()
        )));
    }

    TestHarnessBuilder::new(test_name)
        .cleanup_on_success(true)
        .cleanup_on_failure(false)
        .default_timeout(Duration::from_secs(30))
        .rch_binary(rch)
        .rch_wkr_binary(worker)
        .build()
}

// Never evaluate commands sent by the CLI. Accept only the fixture hosts,
// staged worker files and operations this suite exercises. Exact remote
// installation scripts have separate coverage in fleet::executor.
const TRANSPORT: &str = r#"#!/bin/sh
set -eu
while [ "$#" -gt 2 ]; do shift; done
case "${0##*/}" in
    ssh) target=$1 ;;
    scp) target=${2%%:*} ;;
    *) exit 91 ;;
esac
case "$target" in fixture@worker[1-9].invalid) ;; *) exit 92 ;; esac
worker=${target#*@}
export HOME="${FLEET_ROOT:?}/${worker%.invalid}"
bin="$HOME/.local/bin/rch-wkr"
cd "$HOME"
if [ "${0##*/}" = ssh ]; then
    case "$2" in
        true) exit 0 ;;
        'uname -s; uname -m') uname -s; uname -m ;;
        "printf %s \"\$HOME\"") printf %s "$HOME" ;;
        'mkdir -p '*.local/bin*) mkdir -p "$HOME/.local/bin" ;;
        'set -e; '*'.rch-wkr.tmp.'*'checksum mismatch:'*)
            [ ! -e "$bin" ]
            set -- "$HOME"/.local/bin/.rch-wkr.tmp.*
            [ "$#" = 1 ] && [ -f "$1" ] && [ ! -L "$1" ] || exit 95
            "$1" --version && cp "$1" "$bin" ;;
        'chmod +x '*) test -x "$bin" ;;
        *'SHADOW_CLEAR:'*) test -x "$bin" && echo "SHADOW_CLEAR:$bin" ;;
        *' health') exec "$bin" health ;;
        *' capabilities') exec "$bin" capabilities ;;
        *'--version'*'RCH_WKR_NOT_INSTALLED'*)
            if [ ! -x "$bin" ]; then echo RCH_WKR_NOT_INSTALLED; exit 0; fi
            exec "$bin" --version ;;
        *'rch-wkr'*'--version'*) exec "$bin" --version ;;
        'df -Pm '*) df -Pm /tmp | tail -1 | awk '{print $4}' ;;
        'command -v rsync') command -v rsync ;;
        'command -v zstd') command -v zstd ;;
        'command -v rustup') command -v rustup ;;
        'rsync --version'*) rsync --version ;;
        'zstd --version'*) zstd --version ;;
        'rustc --version'*) rustc --version ;;
        *) exit 96 ;;
    esac
    exit
fi
dest=${2#*:}
case "${dest%/*}" in "$HOME/.local/bin") ;; *) exit 93 ;; esac
case "${dest##*/}" in .rch-wkr.tmp.*) ;; *) exit 94 ;; esac
[ ! -e "$dest" ]
exec cp "$1" "$dest"
"#;

fn setup_fleet_env(harness: &mut TestHarness, worker_count: usize) -> HarnessResult<()> {
    let config_home = harness.test_dir().join("xdg_config");
    let data_home = harness.test_dir().join("xdg_data");

    std::fs::create_dir_all(&config_home)?;
    std::fs::create_dir_all(&data_home)?;

    harness.config.env_vars.insert(
        "XDG_CONFIG_HOME".to_string(),
        config_home.to_string_lossy().to_string(),
    );
    // `RCH_CONFIG_DIR` outranks `XDG_CONFIG_HOME`; pin both so an
    // operator-exported value cannot pull in the host's real config.
    harness.config.env_vars.insert(
        "RCH_CONFIG_DIR".to_string(),
        config_home.join("rch").to_string_lossy().to_string(),
    );
    harness.config.env_vars.insert(
        "XDG_DATA_HOME".to_string(),
        data_home.to_string_lossy().to_string(),
    );
    let root = harness.test_dir().canonicalize()?;
    let transport = root.join("transport");
    std::fs::create_dir(&transport)?;
    for name in ["ssh", "scp"] {
        let path = transport.join(name);
        std::fs::write(&path, TRANSPORT)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
        }
    }
    let env = &mut harness.config.env_vars;
    env.insert("RCH_MOCK_SSH".into(), "0".into());
    env.insert("FLEET_ROOT".into(), root.display().to_string());
    env.insert("HOME".into(), root.display().to_string());
    env.insert("XDG_RUNTIME_DIR".into(), root.display().to_string());
    env.insert(
        "RCH_SOCKET_PATH".into(),
        root.join("rch.sock").display().to_string(),
    );
    env.insert(
        "PATH".into(),
        format!("{}:{}", transport.display(), std::env::var("PATH").unwrap()),
    );
    harness
        .config
        .env_vars
        .insert("RCH_TEST_MODE".to_string(), "1".to_string());

    let rch_config_dir = config_home.join("rch");
    std::fs::create_dir_all(&rch_config_dir)?;

    let mut workers = WorkersFixture::mock_local(worker_count);
    for worker in &mut workers.workers {
        worker.host = format!("{}.invalid", worker.id);
        worker.user = "fixture".into();
        std::fs::create_dir(root.join(&worker.id))?;
    }
    let workers_path = rch_config_dir.join("workers.toml");
    std::fs::write(&workers_path, workers.to_toml())?;

    harness.logger.log_with_context(
        LogLevel::Info,
        LogSource::Custom("fleet".to_string()),
        format!("SETUP: workers_config={}", workers_path.display()),
        vec![("workers".to_string(), worker_count.to_string())],
    );

    Ok(())
}

fn worker_binary(harness: &TestHarness, id: &str) -> PathBuf {
    harness.test_dir().join(id).join(".local/bin/rch-wkr")
}

fn provision(harness: &TestHarness, id: &str) {
    let path = worker_binary(harness, id);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::copy(&harness.config.rch_wkr_binary, path).unwrap();
}

fn assert_installed(harness: &TestHarness, workers: &[&str]) {
    let digest = |path: &Path| {
        let mut hasher = blake3::Hasher::new();
        hasher
            .update_reader(std::fs::File::open(path).unwrap())
            .unwrap();
        hasher.finalize()
    };
    let expected = digest(&harness.config.rch_wkr_binary);
    for worker in workers {
        assert_eq!(
            digest(&worker_binary(harness, worker)),
            expected,
            "{worker}"
        );
    }
}

fn parse_json(harness: &TestHarness, output: &str, context: &str) -> HarnessResult<Value> {
    serde_json::from_str::<Value>(output).map_err(|e| {
        let msg = format!("Failed to parse JSON for {context}: {e}");
        harness.logger.error(&msg);
        HarnessError::SetupFailed(msg)
    })
}

fn assert_json_success(harness: &TestHarness, json: &Value, context: &str) -> HarnessResult<()> {
    let success = json
        .get("success")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    harness.assert(success, context)
}

#[test]
fn test_fleet_deploy_all_workers() {
    let _guard = test_guard!();
    let mut harness = create_fleet_harness("fleet_deploy_all_workers").unwrap();
    setup_fleet_env(&mut harness, 3).unwrap();

    harness
        .logger
        .info("TEST START: test_fleet_deploy_all_workers");

    let result = harness
        .exec_rch(["fleet", "deploy", "--parallel", "2", "--json"])
        .unwrap();
    harness
        .assert_success(&result, "rch fleet deploy --parallel 2 --json")
        .unwrap();

    let json = parse_json(&harness, &result.stdout, "fleet deploy").unwrap();
    assert_json_success(&harness, &json, "fleet deploy success").unwrap();

    let data = &json["data"];
    harness
        .assert(
            data["status"].as_str() == Some("Success"),
            "fleet deploy status is Success",
        )
        .unwrap();
    harness
        .assert(
            data["deployed"].as_u64() == Some(3),
            "fleet deploy deployed count matches",
        )
        .unwrap();

    assert_installed(&harness, &["worker1", "worker2", "worker3"]);
    harness
        .logger
        .info("TEST PASS: test_fleet_deploy_all_workers");
    harness.mark_passed();
}

#[test]
fn test_fleet_partial_deploy() {
    let _guard = test_guard!();
    let mut harness = create_fleet_harness("fleet_partial_deploy").unwrap();
    setup_fleet_env(&mut harness, 3).unwrap();

    harness.logger.info("TEST START: test_fleet_partial_deploy");

    let result = harness
        .exec_rch(["fleet", "deploy", "--worker", "worker1,worker3", "--json"])
        .unwrap();
    harness
        .assert_success(&result, "rch fleet deploy --worker worker1,worker3 --json")
        .unwrap();

    let json = parse_json(&harness, &result.stdout, "fleet partial deploy").unwrap();
    assert_json_success(&harness, &json, "fleet partial deploy success").unwrap();

    let data = &json["data"];
    harness
        .assert(
            data["deployed"].as_u64() == Some(2),
            "fleet partial deploy deployed count matches",
        )
        .unwrap();

    assert_installed(&harness, &["worker1", "worker3"]);
    assert!(!worker_binary(&harness, "worker2").exists());
    harness.logger.info("TEST PASS: test_fleet_partial_deploy");
    harness.mark_passed();
}

#[test]
fn failed_worker_retains_the_other_deployments_and_canary_stops_promotion() {
    let _guard = test_guard!();
    for (name, broken) in [
        ("fleet_one_failed", "worker2"),
        ("fleet_canary_failed", "worker1"),
    ] {
        let mut harness = create_fleet_harness(name).unwrap();
        setup_fleet_env(&mut harness, 3).unwrap();
        let blocker = harness.test_dir().join(broken).join(".local");
        std::fs::write(&blocker, b"preserve").unwrap();
        let mut args = vec!["fleet", "deploy", "--json"];
        if broken == "worker1" {
            args.extend(["--canary", "25", "--canary-wait", "0"]);
        }
        let result = harness.exec_rch(args).unwrap();
        assert_eq!(result.exit_code, 1, "{result:?}");
        let report = parse_json(&harness, &result.stdout, "fleet deploy").unwrap();
        assert_eq!(report["success"], false);
        assert!(
            report["error"]["details"]
                .as_str()
                .unwrap()
                .contains(broken)
        );
        assert_eq!(std::fs::read(blocker).unwrap(), b"preserve");
        if broken == "worker1" {
            assert_eq!(report["data"]["status"], "CanaryFailed");
            for worker in ["worker2", "worker3"] {
                assert!(!harness.test_dir().join(worker).join(".local").exists());
            }
        } else {
            assert_eq!(report["data"]["status"], "Failed");
            assert_eq!(
                report["data"]["failed_workers"],
                serde_json::json!([broken])
            );
            assert_eq!(report["data"]["deployed"], 2);
            assert_installed(&harness, &["worker1", "worker3"]);
            let verify = harness.exec_rch(["fleet", "verify", "--json"]).unwrap();
            assert_eq!(verify.exit_code, 1, "{verify:?}");
            let verification = parse_json(&harness, &verify.stdout, "fleet verify").unwrap();
            assert_eq!(verification["success"], false);
            assert_eq!(
                verification["data"][0]["current_version"],
                env!("CARGO_PKG_VERSION")
            );
            assert_eq!(verification["data"][1]["worker_id"], broken);
            assert_eq!(verification["data"][1]["issues"][0]["check"], "rch-wkr");
            assert_eq!(
                verification["data"][2]["current_version"],
                env!("CARGO_PKG_VERSION")
            );

            let status = harness.exec_rch(["fleet", "status", "--json"]).unwrap();
            assert_eq!(status.exit_code, 0, "{status:?}");
            let inventory = parse_json(&harness, &status.stdout, "fleet status").unwrap();
            assert_eq!(inventory["data"][1]["worker_id"], broken);
            assert_eq!(inventory["data"][1]["reachable"], true);
            assert_eq!(inventory["data"][1]["healthy"], false);
            assert_eq!(inventory["data"][0]["healthy"], true);
            assert_eq!(inventory["data"][2]["healthy"], true);
        }
        harness.mark_passed();
    }
}

#[test]
fn test_fleet_rollback_no_backup() {
    let _guard = test_guard!();
    let mut harness = create_fleet_harness("fleet_rollback_to_version").unwrap();
    setup_fleet_env(&mut harness, 2).unwrap();

    harness
        .logger
        .info("TEST START: test_fleet_rollback_no_backup");

    let result = harness.exec_rch(["fleet", "rollback", "--json"]).unwrap();
    assert_eq!(result.exit_code, 1, "{result:?}");

    let json = parse_json(&harness, &result.stdout, "fleet rollback").unwrap();
    assert_eq!(json["success"], false);
    assert_eq!(json["error"]["code"], "RCH-E206");

    let data = json
        .get("data")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    harness
        .assert(
            data.len() == 2,
            "fleet rollback returns results for all workers",
        )
        .unwrap();

    // Both worker outcomes must survive the command failure.
    for entry in data {
        harness
            .assert(
                entry.get("success").and_then(|v| v.as_bool()) == Some(false),
                "fleet rollback entry reports no backup",
            )
            .unwrap();
        harness
            .assert(
                entry
                    .get("error")
                    .and_then(|v| v.as_str())
                    .map(|s| s.contains("No backup"))
                    .unwrap_or(false),
                "fleet rollback error mentions no backup",
            )
            .unwrap();
    }

    harness
        .logger
        .info("TEST PASS: test_fleet_rollback_no_backup");
    harness.mark_passed();
}

#[test]
fn test_fleet_status_health() {
    let _guard = test_guard!();
    let mut harness = create_fleet_harness("fleet_status_health").unwrap();
    setup_fleet_env(&mut harness, 2).unwrap();
    provision(&harness, "worker1");
    provision(&harness, "worker2");

    harness.logger.info("TEST START: test_fleet_status_health");

    let result = harness.exec_rch(["fleet", "status", "--json"]).unwrap();
    harness
        .assert_success(&result, "rch fleet status --json")
        .unwrap();

    let json = parse_json(&harness, &result.stdout, "fleet status").unwrap();
    assert_json_success(&harness, &json, "fleet status success").unwrap();

    let data = json
        .get("data")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    harness
        .assert(data.len() == 2, "fleet status returns 2 workers")
        .unwrap();

    for entry in data {
        assert_eq!(entry["version"], env!("CARGO_PKG_VERSION"));
        harness
            .assert(
                entry.get("healthy").and_then(|v| v.as_bool()) == Some(true),
                "fleet status health true",
            )
            .unwrap();
    }

    harness.logger.info("TEST PASS: test_fleet_status_health");
    harness.mark_passed();
}

#[test]
fn test_fleet_concurrent_operations() {
    let _guard = test_guard!();
    let mut harness = create_fleet_harness("fleet_concurrent_ops").unwrap();
    setup_fleet_env(&mut harness, 2).unwrap();
    provision(&harness, "worker1");
    provision(&harness, "worker2");

    harness
        .logger
        .info("TEST START: test_fleet_concurrent_operations");

    let rch_bin = harness.config.rch_binary.clone();
    let work_dir = harness.test_dir().to_path_buf();
    let env_pairs: Vec<(String, String)> = harness
        .config
        .env_vars
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let logger = harness.logger.clone();

    let run_command = move |name: &str, args: Vec<&str>, rch_bin: PathBuf, work_dir: PathBuf| {
        let start = Instant::now();
        let mut cmd = std::process::Command::new(&rch_bin);
        cmd.args(&args)
            .current_dir(&work_dir)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());

        for (k, v) in &env_pairs {
            cmd.env(k, v);
        }

        logger.log_with_context(
            LogLevel::Info,
            LogSource::Custom("fleet".to_string()),
            format!("CONCURRENT START: {name}"),
            vec![],
        );

        let output = cmd.output().expect("failed to run rch command");
        let duration = start.elapsed();

        logger.log_with_context(
            LogLevel::Info,
            LogSource::Custom("fleet".to_string()),
            format!("CONCURRENT END: {name}"),
            vec![("duration_ms".to_string(), duration.as_millis().to_string())],
        );

        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stdout).to_string(),
            String::from_utf8_lossy(&output.stderr).to_string(),
        )
    };

    let status_handle = std::thread::spawn({
        let rch_bin = rch_bin.clone();
        let work_dir = work_dir.clone();
        let run_command = run_command.clone();
        move || {
            run_command(
                "fleet status",
                vec!["fleet", "status", "--json"],
                rch_bin,
                work_dir,
            )
        }
    });
    let verify_handle = std::thread::spawn({
        let rch_bin = rch_bin.clone();
        let work_dir = work_dir.clone();
        let run_command = run_command.clone();
        move || {
            run_command(
                "fleet verify",
                vec!["fleet", "verify", "--json"],
                rch_bin,
                work_dir,
            )
        }
    });

    let status_result = status_handle.join().unwrap();
    let verify_result = verify_handle.join().unwrap();

    harness
        .assert(status_result.0 == 0, "fleet status exit code 0")
        .unwrap();
    harness
        .assert(verify_result.0 == 0, "fleet verify exit code 0")
        .unwrap();

    let status_json = parse_json(&harness, &status_result.1, "fleet status").unwrap();
    let verify_json = parse_json(&harness, &verify_result.1, "fleet verify").unwrap();

    assert_json_success(&harness, &status_json, "fleet status success").unwrap();
    assert_json_success(&harness, &verify_json, "fleet verify success").unwrap();
    let checks = verify_json["data"].as_array().unwrap();
    assert_eq!(checks.len(), 2);
    for row in checks {
        assert_eq!(row["current_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(row["issues"], serde_json::json!([]));
    }

    harness
        .logger
        .info("TEST PASS: test_fleet_concurrent_operations");
    harness.mark_passed();
}
