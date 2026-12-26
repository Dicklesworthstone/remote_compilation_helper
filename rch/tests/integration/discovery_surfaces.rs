//! Agent discovery-surface contract tests (bd-session-history-remediation-ocv9i.13.4).
//!
//! Proves that the machine-readable discovery surfaces an agent is promised in
//! the README — `rch capabilities --json`, `rch robot-docs guide`,
//! `rch --help-json <path>`, and shell completions — actually expose the new
//! remediation workflows, reason-code families, fallback policies, and stable
//! envelope. These run the real built binary; none require a daemon.
//!
//! Coverage asserted here (REQ-DISCOVERY-001 in the reliability coverage matrix):
//!   - capabilities lists reason-code families (RCH-E/R/I) and placement policies
//!   - robot-docs guide carries the 7 remediation workflows with next-action text
//!   - --help-json resolves and is structurally valid for every real nested path
//!   - stdout is pure JSON, diagnostics stay on stderr (stream separation)
//!   - TOON parity for the capability payload
//!   - completions include the new remediation commands/flags

use std::process::Command;

use super::common::init_test_logging;

/// Run the built `rch` binary with a clean, deterministic env and capture
/// (status_success, stdout, stderr).
fn run_rch(args: &[&str]) -> (bool, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args(args)
        .env("NO_COLOR", "1")
        .env_remove("RCH_HOOK_MODE")
        .env_remove("RCH_JSON")
        // Pin the output format to what each test's flags request, so an ambient
        // RCH_OUTPUT_FORMAT/TOON_DEFAULT_FORMAT cannot turn a --json assertion's
        // stdout into TOON and break JSON parsing.
        .env_remove("RCH_OUTPUT_FORMAT")
        .env_remove("TOON_DEFAULT_FORMAT")
        .output()
        .expect("failed to spawn the rch binary");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[cfg(unix)]
fn inventory_command(home: &std::path::Path, format: &str, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rch"));
    command
        .current_dir(home)
        .env_clear()
        .env("HOME", home)
        .env("RCH_CONFIG_DIR", home)
        .env("XDG_RUNTIME_DIR", home)
        .env("PATH", home.join("no-executables"))
        .env("RCH_LOG_LEVEL", "error")
        .args(["--no-self-healing", "--format", format])
        .args(args);
    command
}

#[cfg(unix)]
fn inventory_document(output: &std::process::Output, format: &str) -> serde_json::Value {
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    let document = if format == "toon" {
        assert_eq!(stdout.matches("api_version:").count(), 1, "{stdout}");
        toon_rust::toon_to_json(stdout).unwrap()
    } else {
        stdout.to_owned()
    };
    assert!(!String::from_utf8_lossy(&output.stderr).contains("api_version"));
    serde_json::from_str(&document).unwrap()
}

#[cfg(unix)]
#[test]
fn exec_machine_output_preserves_strict_refusal_and_local_exit() {
    let home = tempfile::tempdir().unwrap().keep();
    for format in ["json", "toon"] {
        let run = |args: &[&str]| {
            let mut command = inventory_command(&home, format, &["exec"]);
            command
                .env("PATH", "/usr/bin:/bin")
                .env(
                    "RCH_OUTPUT_FORMAT",
                    if format == "json" { "toon" } else { "json" },
                )
                .args(args);
            command
        };
        let refusal = run(&["--require-remote", "--", "printf", "ordinary"])
            .output()
            .unwrap();
        assert_eq!(refusal.status.code(), Some(1), "{refusal:?}");
        let doc = inventory_document(&refusal, format);
        assert_eq!(doc["outcome"], "refused");
        assert_eq!(doc["command"], "printf ordinary");
        assert!(doc.get("remote_exit_code").is_none());
        assert!(String::from_utf8_lossy(&refusal.stderr).contains("RCH-E301"));

        let child = ["--", "sh", "-c", "echo child-marker; exit 17"];
        let output = run(&child).output().unwrap();
        assert_eq!(output.status.code(), Some(17), "{output:?}");
        let doc = inventory_document(&output, format);
        assert_eq!(doc["outcome"], "completed");
        assert_eq!(doc["location"], "local");
        if format == "toon" {
            // tru decodes numeric primitives through f64. Also check the
            // bytes so a quoted value or a rounded fraction cannot pass.
            assert_eq!(doc["remote_exit_code"].as_f64(), Some(17.0));
            assert!(
                std::str::from_utf8(&output.stdout)
                    .unwrap()
                    .lines()
                    .any(|line| line == "remote_exit_code: 17")
            );
        } else {
            assert_eq!(doc["remote_exit_code"].as_i64(), Some(17));
        }
        assert_eq!(
            String::from_utf8_lossy(&output.stderr)
                .lines()
                .filter(|line| *line == "child-marker")
                .count(),
            1
        );

        #[cfg(target_os = "linux")]
        {
            let full = std::fs::File::options()
                .write(true)
                .open("/dev/full")
                .unwrap();
            let failed = run(&child).stdout(full).output().unwrap();
            assert_eq!(failed.status.code(), Some(17));
            assert!(
                String::from_utf8_lossy(&failed.stderr).contains("execution result output failed")
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn config_machine_output_preserves_command_format_and_caller_errors() {
    let home = tempfile::tempdir().unwrap().keep();
    let malformed = tempfile::tempdir().unwrap().keep();
    std::fs::write(malformed.join("config.toml"), "[general\nenabled = true\n").unwrap();
    for format in ["json", "toon"] {
        let invalid = inventory_command(&malformed, format, &["config", "get", "general.enabled"])
            .output()
            .unwrap();
        assert_eq!(invalid.status.code(), Some(1));
        let syntax = inventory_document(&invalid, format);
        assert_eq!(syntax["command"], "config get");
        assert_eq!(syntax["error"]["code"], "RCH-E003");
        let run = |args: &[&str]| inventory_command(&home, format, args).output().unwrap();
        let missing = run(&["config", "get"]);
        assert_eq!(missing.status.code(), Some(2), "{missing:?}");
        let usage = inventory_document(&missing, format);
        assert_eq!(usage["command"], "config get");
        assert_eq!(usage["error"]["code"], "RCH-E004");
        assert!(String::from_utf8_lossy(&missing.stderr).contains("Usage:"));
        let good = run(&["config", "get", "general.enabled"]);
        assert!(good.status.success(), "{good:?}");
        let known = inventory_document(&good, format);
        assert_eq!(known["command"], "config get");
        assert_eq!(known["success"], true);
        let bad = run(&["config", "get", "imaginary.unknown"]);
        assert_eq!(bad.status.code(), Some(1));
        let unknown = inventory_document(&bad, format);
        assert_eq!(unknown["command"], "config get");
        assert_eq!(unknown["success"], false);
        assert_eq!(unknown["error"]["code"], "RCH-E004");
        assert!(
            unknown["error"]["message"]
                .as_str()
                .unwrap()
                .contains("imaginary.unknown")
        );
        let export = run(&["config", "export"]);
        assert!(export.status.success(), "{export:?}");
        let doc = inventory_document(&export, format);
        assert_eq!(doc["command"], "config export");
        assert!(doc["data"]["general"]["enabled"].is_boolean());
    }

    let export = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_rch"))
            .env_clear()
            .env("HOME", &home)
            .current_dir(&home)
            .args(args)
            .output()
            .unwrap()
    };
    let machine = export(&["--json", "config", "export"]);
    assert!(machine.status.success());
    assert_eq!(
        inventory_document(&machine, "json")["command"],
        "config export"
    );
    for args in [
        &["config", "export"][..],
        &["config", "export", "--format", "shell"],
    ] {
        let shell = export(args);
        assert!(shell.status.success(), "{shell:?}");
        assert!(shell.stdout.starts_with(b"# RCH configuration export"));
    }
}

#[test]
fn discovery_does_not_interpret_option_values_as_a_command_path() {
    for args in [
        ["--help-json", "--color", "auto", "workers"],
        ["--help-json", "--format", "json", "workers"],
        ["--help-json", "-F", "toon", "workers"],
    ] {
        let (ok, stdout, stderr) = run_rch(&args);
        assert!(ok, "{args:?} {stderr}");
        let doc: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(doc["name"], "workers");
    }
}

#[cfg(unix)]
#[test]
fn worker_inventory_distinguishes_invalid_selection_from_valid_survey() {
    let empty = tempfile::tempdir().unwrap().keep();
    let mixed = tempfile::tempdir().unwrap().keep();
    std::fs::write(
        mixed.join("workers.toml"),
        "[[workers]]\nid='paused'\nenabled=false\n[[workers]]\nid='active'\nhost='active.invalid'\n",
    )
    .unwrap();
    for format in ["json", "toon"] {
        for (root, selectors, code) in [
            (&empty, &["missing"][..], "RCH-E008"),
            (&mixed, &["missing"][..], "RCH-E008"),
            (&mixed, &["paused"][..], "RCH-E008"),
            (&empty, &[][..], "RCH-E004"),
            (&empty, &["missing", "--all"][..], "RCH-E004"),
        ] {
            let output = inventory_command(root, format, &["workers", "probe"])
                .args(selectors)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            let response = inventory_document(&output, format);
            assert_eq!(response["command"], "workers probe");
            assert_eq!(response["success"], false);
            assert_eq!(response["error"]["code"], code);
            assert!(response["data"].is_null());
        }

        let output = inventory_command(&empty, format, &["workers", "probe", "--all"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let response = inventory_document(&output, format);
        assert_eq!(response["success"], true);
        assert_eq!(response["data"]["summary"]["total"].as_f64(), Some(0.0));

        let output = inventory_command(&mixed, format, &["workers", "list"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let response = inventory_document(&output, format);
        assert_eq!(response["success"], true);
        assert_eq!(response["data"]["count"].as_f64(), Some(1.0));
        assert_eq!(response["data"]["workers"][0]["id"], "active");
    }
}

#[cfg(target_os = "linux")]
fn assert_delivery_failure(home: &std::path::Path, format: &str, args: &[&str]) {
    let full = std::fs::File::options()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let output = inventory_command(home, format, args)
        .stdout(full)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{args:?} {output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let failure = "structured output could not be delivered";
    assert_eq!(stderr.matches(failure).count(), 1, "{stderr}");
    assert!(!stderr.contains("panicked"), "{stderr}");
}

#[cfg(unix)]
#[test]
fn raw_discovery_preserves_json_and_reports_delivery_failure() {
    let home = tempfile::tempdir().unwrap().keep();
    for (args, field) in [
        (&["--help-json"][..], "subcommands"),
        (&["doctor", "--help-json"][..], "arguments"),
        (&["--capabilities"][..], "exit_codes"),
        (&["--schema", "workers", "list"][..], "$schema"),
    ] {
        let [json, toon] = ["json", "toon"].map(|format| {
            let output = inventory_command(&home, format, args).output().unwrap();
            assert!(output.status.success(), "{args:?} {output:?}");
            let raw: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert!(raw.get(field).is_some(), "{args:?} missing {field}");
            assert!(raw.get("success").is_none());
            assert_eq!(output.stdout.last(), Some(&b'\n'));
            #[cfg(target_os = "linux")]
            assert_delivery_failure(&home, format, args);
            output.stdout
        });
        assert!(
            json == toon,
            "{args:?} changed raw JSON under --format toon"
        );
    }
}

#[cfg(unix)]
#[test]
fn agent_hook_requests_distinguish_detection_only_and_unknown_agents() {
    let home = tempfile::tempdir().unwrap().keep();
    for format in ["json", "toon"] {
        let run = |args: &[&str], exit: i32| {
            let output = inventory_command(&home, format, args).output().unwrap();
            assert_eq!(output.status.code(), Some(exit), "{args:?} {output:?}");
            let doc = inventory_document(&output, format);
            assert_eq!(doc["command"], args[..2].join(" "));
            assert_eq!(doc["success"], exit == 0);
            if exit != 0 {
                let error = &doc["error"];
                assert_eq!(error["code"], "RCH-E004");
                assert_eq!(error["category"], "config");
                let advice = error["remediation"].as_array().unwrap();
                assert!(
                    advice
                        .iter()
                        .any(|s| s.as_str().unwrap().contains("rch agents list --all"))
                );
                assert!(!advice.iter().any(|s| s.as_str().unwrap().contains("lock")));
            }
            doc
        };
        for id in ["cursor", "windsurf", "aider", "cline"] {
            let status = run(&["agents", "status", id], 0);
            assert_eq!(status["data"]["can_install_hook"], false);
            let name = status["data"]["name"].as_str().unwrap();
            for operation in ["install-hook", "uninstall-hook"] {
                let doc = run(&["agents", operation, id, "--dry-run"], 1);
                let message = doc["error"]["message"].as_str().unwrap();
                assert!(message.contains(name) && message.contains("Detection only"));
                assert!(
                    doc["error"]["remediation"]
                        .to_string()
                        .contains("can_install_hook=true")
                );
            }
        }
        for args in [
            &["agents", "status", "curzor"][..],
            &["agents", "install-hook", "curzor", "--dry-run"],
            &["agents", "uninstall-hook", "curzor", "--dry-run"],
        ] {
            let doc = run(args, 1);
            let message = doc["error"]["message"].as_str().unwrap();
            assert!(message.contains("curzor") && message.contains("cursor"));
        }
        let preview = run(&["agents", "install-hook", "codex", "--dry-run"], 0);
        assert_eq!(preview["data"]["dry_run"], true);
        assert!(!home.join(".codex/hooks.json").exists());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn inventory_delivery_failure_reaches_process_status() {
    let home = tempfile::tempdir().unwrap().keep();
    for format in ["json", "toon"] {
        for args in [
            &["workers", "list"][..],
            &["workers", "probe", "--all"],
            &["agents", "list"],
            &["agents", "status", "claude-code"],
            &["agents", "install-hook", "claude-code", "--dry-run"],
        ] {
            let output = inventory_command(&home, format, args).output().unwrap();
            assert!(output.status.success(), "{output:?}");
            let response = inventory_document(&output, format);
            assert_eq!(response["command"], args[..2].join(" "));
            assert_eq!(response["success"], true);

            assert_delivery_failure(&home, format, args);
        }
    }
}

#[test]
fn workload_flags_cannot_turn_a_strict_refusal_into_successful_discovery() {
    for flag in ["--capabilities", "--help-json"] {
        for separator in [false, true] {
            let mut args = vec!["--json", "exec", "--require-remote"];
            if separator {
                args.push("--");
            }
            args.extend(["printf", "%s", flag]);
            let (ok, stdout, stderr) = run_rch(&args);
            assert!(!ok, "unexpected discovery success for {args:?}");
            assert!(stderr.contains("RCH-E301"), "{args:?} {stderr}");
            let receipt: serde_json::Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(receipt["outcome"], "refused");
            assert_eq!(receipt["command"], format!("printf '%s' {flag}"));
        }
    }
}

#[test]
fn workload_discovery_flags_reach_preview_and_diagnosis_intact() {
    for subcommand in ["admit", "diagnose"] {
        for flag in ["--capabilities", "--help-json"] {
            let args = ["--json", subcommand, "--", "printf", "--", flag];
            let (ok, stdout, stderr) = run_rch(&args);
            assert!(ok, "{args:?} {stderr}");
            assert_eq!(
                envelope_data(&stdout)["command"],
                format!("printf -- {flag}")
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn workload_discovery_flags_preserve_a_real_childs_output_and_failure() {
    // Non-compilation payload. Its output also detects a second execution,
    // a machine envelope, or an accidental reply from RCH discovery.
    let output = Command::new(env!("CARGO_BIN_EXE_rch"))
        .args([
            "--quiet",
            "exec",
            "--",
            "sh",
            "-c",
            r#"printf '%s\n' "$@"; exit 17"#,
            "sentinel",
            "--help-json",
            "--capabilities",
            "--json",
            "-j",
            "--format",
            "toon",
        ])
        .env("RCH_REQUIRE_REMOTE", "0")
        .env_remove("RCH_FORCE_REMOTE")
        .env_remove("RCH_HOOK_MODE")
        .env_remove("RCH_JSON")
        .env_remove("RCH_OUTPUT_FORMAT")
        .env_remove("TOON_DEFAULT_FORMAT")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(17), "{output:?}");
    assert_eq!(
        output.stdout,
        b"--help-json\n--capabilities\n--json\n-j\n--format\ntoon\n"
    );
}

/// Parse stdout as JSON and return the `data` payload from the standard
/// ApiResponse envelope.
fn envelope_data(stdout: &str) -> serde_json::Value {
    let parsed: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("stdout should be a single JSON document");
    assert_eq!(
        parsed.get("success").and_then(|v| v.as_bool()),
        Some(true),
        "envelope should report success=true"
    );
    parsed
        .get("data")
        .cloned()
        .expect("envelope should carry a data payload")
}

/// Collect every example command string a discovery payload emits
/// (`recommended_commands`, `canonical_commands`, and each remediation
/// workflow's `commands`).
fn collect_command_strings(data: &serde_json::Value, out: &mut Vec<String>) {
    for key in ["recommended_commands", "canonical_commands"] {
        if let Some(arr) = data.get(key).and_then(|v| v.as_array()) {
            for c in arr {
                if let Some(s) = c.get("command").and_then(|v| v.as_str()) {
                    out.push(s.to_string());
                }
            }
        }
    }
    if let Some(arr) = data.get("remediation_workflows").and_then(|v| v.as_array()) {
        for w in arr {
            if let Some(cmds) = w.get("commands").and_then(|v| v.as_array()) {
                for c in cmds.iter().filter_map(|c| c.as_str()) {
                    out.push(c.to_string());
                }
            }
        }
    }
}

#[test]
fn test_capabilities_lists_reason_code_families_and_policies() {
    init_test_logging();
    crate::test_log!("TEST START: test_capabilities_lists_reason_code_families_and_policies");

    let (ok, stdout, _stderr) = run_rch(&["capabilities", "--json"]);
    assert!(ok, "rch capabilities --json should succeed");
    let data = envelope_data(&stdout);

    // Additive schema bump signalling the new sections.
    assert_eq!(
        data.get("schema_version").and_then(|v| v.as_str()),
        Some("1.1"),
        "capabilities schema_version should be bumped to 1.1 for the new sections"
    );

    // Reason-code families: all three namespaces present.
    let families = data
        .get("reason_code_families")
        .and_then(|v| v.as_array())
        .expect("reason_code_families must be present");
    let family_ids: Vec<&str> = families
        .iter()
        .filter_map(|f| f.get("family").and_then(|v| v.as_str()))
        .collect();
    for expected in ["RCH-E", "RCH-R", "RCH-I"] {
        assert!(
            family_ids.contains(&expected),
            "reason_code_families must include {expected}; got {family_ids:?}"
        );
    }

    // RCH-I is enumerated in full from the incident registry — the proof-refusal
    // and local-fallback codes must be discoverable here.
    let incident = families
        .iter()
        .find(|f| f.get("family").and_then(|v| v.as_str()) == Some("RCH-I"))
        .expect("RCH-I family present");
    let incident_codes: Vec<&str> = incident
        .get("examples")
        .and_then(|v| v.as_array())
        .expect("RCH-I examples present")
        .iter()
        .filter_map(|e| e.get("code").and_then(|v| v.as_str()))
        .collect();
    for code in ["RCH-I011", "RCH-I012"] {
        assert!(
            incident_codes.contains(&code),
            "RCH-I family must enumerate {code}; got {incident_codes:?}"
        );
    }

    // Policies: proof (require_remote) is fail-closed with RCH-I012; force/fail-open present.
    let policies = data
        .get("policies")
        .and_then(|v| v.as_array())
        .expect("policies must be present");
    let policy_ids: Vec<&str> = policies
        .iter()
        .filter_map(|p| p.get("id").and_then(|v| v.as_str()))
        .collect();
    for expected in [
        "fail_open",
        "force_remote",
        "require_remote",
        "queue_when_busy",
    ] {
        assert!(
            policy_ids.contains(&expected),
            "policies must include {expected}; got {policy_ids:?}"
        );
    }
    let require_remote = policies
        .iter()
        .find(|p| p.get("id").and_then(|v| v.as_str()) == Some("require_remote"))
        .expect("require_remote policy present");
    assert_eq!(
        require_remote.get("reason_code").and_then(|v| v.as_str()),
        Some("RCH-I012"),
        "proof mode (require_remote) refusal must reference RCH-I012"
    );
    assert!(
        require_remote
            .get("next_action")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty()),
        "require_remote must carry useful next-action text"
    );

    // The new remediation commands and the proof env vars are discoverable.
    let command_names: Vec<&str> = data
        .get("commands")
        .and_then(|v| v.as_array())
        .expect("commands present")
        .iter()
        .filter_map(|c| c.get("name").and_then(|v| v.as_str()))
        .collect();
    for cmd in ["admit", "exec", "self-test", "fleet"] {
        assert!(
            command_names.contains(&cmd),
            "capabilities commands must include {cmd}; got {command_names:?}"
        );
    }
    let env_names: Vec<&str> = data
        .get("env_vars")
        .and_then(|v| v.as_array())
        .expect("env_vars present")
        .iter()
        .filter_map(|e| e.get("name").and_then(|v| v.as_str()))
        .collect();
    for env in ["RCH_REQUIRE_REMOTE", "RCH_FORCE_REMOTE"] {
        assert!(
            env_names.contains(&env),
            "capabilities env_vars must include {env}; got {env_names:?}"
        );
    }

    crate::test_log!("TEST PASS: test_capabilities_lists_reason_code_families_and_policies");
}

#[test]
fn test_robot_docs_guide_covers_remediation_workflows() {
    init_test_logging();
    crate::test_log!("TEST START: test_robot_docs_guide_covers_remediation_workflows");

    let (ok, stdout, _stderr) = run_rch(&["robot-docs", "guide", "--json"]);
    assert!(ok, "rch robot-docs guide --json should succeed");
    let data = envelope_data(&stdout);

    let workflows = data
        .get("remediation_workflows")
        .and_then(|v| v.as_array())
        .expect("remediation_workflows must be present");
    let ids: Vec<&str> = workflows
        .iter()
        .filter_map(|w| w.get("id").and_then(|v| v.as_str()))
        .collect();
    for expected in [
        "admit_before_proof",
        "proof_mode",
        "worker_bypass_rejoin",
        "fleet_status",
        "force_resync",
        "queue_attach_cancel",
        "real_fleet_smoke",
        "job_requires_tool",
    ] {
        assert!(
            ids.contains(&expected),
            "remediation_workflows must include {expected}; got {ids:?}"
        );
    }

    // Every workflow carries at least one runnable command and a summary.
    for w in workflows {
        let id = w.get("id").and_then(|v| v.as_str()).unwrap_or("<none>");
        let has_command = w
            .get("commands")
            .and_then(|v| v.as_array())
            .is_some_and(|c| !c.is_empty());
        assert!(has_command, "workflow {id} must list at least one command");
        assert!(
            w.get("summary")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty()),
            "workflow {id} must have a summary"
        );
    }

    // Proof mode must point at the fail-closed env + the RCH-I012 refusal code.
    let proof = workflows
        .iter()
        .find(|w| w.get("id").and_then(|v| v.as_str()) == Some("proof_mode"))
        .expect("proof_mode present");
    let proof_blob = serde_json::to_string(proof).unwrap();
    assert!(
        proof_blob.contains("RCH_REQUIRE_REMOTE"),
        "proof_mode must reference RCH_REQUIRE_REMOTE"
    );
    assert!(
        proof_blob.contains("RCH-I012"),
        "proof_mode must reference the RCH-I012 refusal code"
    );

    // force_resync now points at the real `rch sync` command (bd-apg5l), not the
    // prior "tracked separately" placeholder.
    let force_resync = workflows
        .iter()
        .find(|w| w.get("id").and_then(|v| v.as_str()) == Some("force_resync"))
        .expect("force_resync present");
    let force_resync_blob = serde_json::to_string(force_resync).unwrap();
    assert!(
        force_resync_blob.contains("rch sync"),
        "force_resync workflow must point at the real `rch sync` command; got {force_resync_blob}"
    );

    // The human guide text mentions the real entry points too.
    let guide = data
        .get("guide")
        .and_then(|v| v.as_str())
        .expect("guide text present");
    for needle in [
        "rch admit",
        "RCH_REQUIRE_REMOTE",
        "rch self-test",
        "rch queue",
    ] {
        assert!(
            guide.contains(needle),
            "robot-docs guide text must mention {needle:?}"
        );
    }

    crate::test_log!("TEST PASS: test_robot_docs_guide_covers_remediation_workflows");
}

#[test]
fn test_help_json_schema_checks_all_remediation_paths() {
    init_test_logging();
    crate::test_log!("TEST START: test_help_json_schema_checks_all_remediation_paths");

    // (path-as-args, expected leaf command name). Every entry is a REAL command
    // path on the current CLI surface — aspirational names from the bead that do
    // not exist as commands (proof, jobs) are intentionally excluded. `sync` is
    // now real (bd-apg5l: the force-resync command) and is exercised here.
    let cases: &[(&[&str], &str)] = &[
        (&["admit"], "admit"),
        (&["exec"], "exec"),
        (&["status"], "status"),
        (&["queue"], "queue"),
        (&["cancel"], "cancel"),
        (&["sync"], "sync"),
        (&["self-test"], "self-test"),
        (&["capabilities"], "capabilities"),
        (&["workers", "capabilities"], "capabilities"),
        (&["fleet", "status"], "status"),
        (&["config", "validate"], "validate"),
        (&["robot-docs", "guide"], "guide"),
    ];

    for (path, leaf) in cases {
        let mut args = vec!["--help-json"];
        args.extend_from_slice(path);
        let (ok, stdout, stderr) = run_rch(&args);
        assert!(
            ok,
            "rch --help-json {path:?} should succeed; stderr={stderr}"
        );
        let parsed: Result<serde_json::Value, _> = serde_json::from_str(stdout.trim());
        assert!(
            parsed.is_ok(),
            "--help-json {path:?} should emit valid JSON; got: {stdout}"
        );
        let parsed = parsed.expect("validated as Ok above");
        // Schema check: object with the leaf name and a subcommands array.
        assert!(parsed.is_object(), "--help-json {path:?} must be an object");
        assert_eq!(
            parsed.get("name").and_then(|v| v.as_str()),
            Some(*leaf),
            "--help-json {path:?} should resolve to leaf command {leaf:?}"
        );
        assert!(
            parsed.get("subcommands").is_some(),
            "--help-json {path:?} must carry a subcommands field"
        );
    }

    crate::test_log!("TEST PASS: test_help_json_schema_checks_all_remediation_paths");
}

#[test]
fn test_help_json_rejects_unknown_path() {
    init_test_logging();
    crate::test_log!("TEST START: test_help_json_rejects_unknown_path");

    let (ok, _stdout, stderr) = run_rch(&["--help-json", "proof/replay"]);
    assert!(
        !ok,
        "rch --help-json on a non-existent path must fail (exit non-zero)"
    );
    assert!(
        stderr.contains("Unknown subcommand path"),
        "unknown --help-json path must explain the failure on stderr; got {stderr}"
    );

    crate::test_log!("TEST PASS: test_help_json_rejects_unknown_path");
}

#[test]
fn test_discovery_surfaces_stdout_stderr_separation() {
    init_test_logging();
    crate::test_log!("TEST START: test_discovery_surfaces_stdout_stderr_separation");

    // stdout must be a single parseable JSON document; the payload must not leak
    // onto stderr (diagnostics-only channel).
    let (ok, stdout, stderr) = run_rch(&["robot-docs", "guide", "--json"]);
    assert!(ok, "rch robot-docs guide --json should succeed");
    let _ = envelope_data(&stdout);
    assert!(
        !stderr.contains("remediation_workflows"),
        "data payload must not appear on stderr; stderr={stderr}"
    );

    crate::test_log!("TEST PASS: test_discovery_surfaces_stdout_stderr_separation");
}

#[test]
fn test_capabilities_toon_parity() {
    init_test_logging();
    crate::test_log!("TEST START: test_capabilities_toon_parity");

    // JSON and TOON render the same capability payload; both must succeed and
    // surface the contract identity and the new sections.
    let (json_ok, json_out, _) = run_rch(&["capabilities", "--json"]);
    assert!(json_ok, "capabilities --json should succeed");
    assert!(json_out.contains("rch.capabilities.v1"));

    let (toon_ok, toon_out, toon_err) = run_rch(&["capabilities", "--format", "toon"]);
    assert!(
        toon_ok,
        "capabilities --format toon should succeed; stderr={toon_err}"
    );
    assert!(
        !toon_out.trim().is_empty(),
        "TOON capability output must not be empty"
    );
    for needle in ["reason_code_families", "policies"] {
        assert!(
            toon_out.contains(needle),
            "TOON capability output must carry the {needle:?} section"
        );
    }

    crate::test_log!("TEST PASS: test_capabilities_toon_parity");
}

#[test]
fn test_completions_include_remediation_commands() {
    init_test_logging();
    crate::test_log!("TEST START: test_completions_include_remediation_commands");

    let (ok, stdout, stderr) = run_rch(&["completions", "generate", "bash"]);
    assert!(
        ok,
        "rch completions generate bash should succeed; stderr={stderr}"
    );
    // clap_complete derives from the live command tree, so the new remediation
    // commands and flags must appear automatically. This locks that contract.
    for needle in [
        "admit",
        "exec",
        "self-test",
        "drain",
        "enable",
        "fleet",
        "--remediation",
    ] {
        assert!(
            stdout.contains(needle),
            "bash completions must include {needle:?}"
        );
    }

    crate::test_log!("TEST PASS: test_completions_include_remediation_commands");
}

#[test]
fn test_discovery_examples_put_json_flag_before_trailing_command() {
    init_test_logging();
    crate::test_log!("TEST START: test_discovery_examples_put_json_flag_before_trailing_command");

    // `admit`/`diagnose` use clap `trailing_var_arg`: any `--json` placed AFTER
    // the command positional is swallowed into the command and never enables JSON
    // output. Every example these surfaces emit must therefore put the flag
    // before the (quoted) command. This guards against silently broken examples.
    let mut commands = Vec::new();
    let (_, cap, _) = run_rch(&["capabilities", "--json"]);
    collect_command_strings(&envelope_data(&cap), &mut commands);
    let (_, rd, _) = run_rch(&["robot-docs", "guide", "--json"]);
    collect_command_strings(&envelope_data(&rd), &mut commands);
    assert!(
        !commands.is_empty(),
        "expected some example commands to check"
    );

    for cmd in &commands {
        let trailing_subcmd = cmd.contains("rch admit") || cmd.contains("rch diagnose");
        let has_json_flag = cmd.contains("--json") || cmd.contains(" -j ");
        if trailing_subcmd && has_json_flag {
            let flag = cmd
                .find("--json")
                .or_else(|| cmd.find(" -j "))
                .expect("flag present per the guard above");
            if let Some(quote) = cmd.find('"') {
                assert!(
                    flag < quote,
                    "`--json` is swallowed by trailing_var_arg; place it before the command: {cmd}"
                );
            }
        }
    }

    crate::test_log!("TEST PASS: test_discovery_examples_put_json_flag_before_trailing_command");
}
