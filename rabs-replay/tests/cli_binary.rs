//! End-to-end integration tests for the `rabs-replay` CLI binary (W2/B013).

#![forbid(unsafe_code)]

use std::fs;
use std::process::Command;

fn replay_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rabs-replay")
}

#[test]
fn binary_inspect_stratify_and_pair_emit_valid_json() {
    let base = std::env::temp_dir().join(format!("rabs-replay-bin-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    let corpus = base.join("invocations.ndjsonl");
    let lines = [
        serde_json::json!({
            "schema": "rabs.invocation-record",
            "schema_version": 1,
            "tool": "CargoWholeCommand",
            "argv_correlation": 11_u64,
            "argv_redacted": ["cargo check --workspace"],
            "env_correlation": 1_u64,
            "env_redacted": ["RUSTUP_TOOLCHAIN=nightly-2026-08-31"],
            "cwd_redacted": "/work/proj_alpha",
            "outcome_kind": "exited",
            "outcome_value": 0,
            "duration_ms": 1200_u64,
            "recorded_at_unix_ms": 10_000_u64,
            "ci_env": false,
        })
        .to_string(),
        serde_json::json!({
            "schema": "rabs.invocation-record",
            "schema_version": 1,
            "tool": "Nextest",
            "argv_correlation": 22_u64,
            "argv_redacted": ["cargo nextest run"],
            "env_correlation": 2_u64,
            "env_redacted": [],
            "cwd_redacted": "/work/proj_beta",
            "outcome_kind": "exited",
            "outcome_value": 101,
            "duration_ms": 4500_u64,
            "recorded_at_unix_ms": 10_500_u64,
            "ci_env": true,
        })
        .to_string(),
        "corrupt line".to_owned(),
    ];
    fs::write(&corpus, lines.join("\n")).unwrap();

    let inspect_out = Command::new(replay_bin())
        .args(["inspect", corpus.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        inspect_out.status.success(),
        "inspect failed: {}",
        String::from_utf8_lossy(&inspect_out.stderr)
    );
    let inspect_json: serde_json::Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
    assert_eq!(inspect_json["schema"], "rabs.replay-inspect.v1");
    assert_eq!(inspect_json["parsed_records"], 2);
    assert_eq!(inspect_json["malformed_lines"], 1);
    assert_eq!(inspect_json["concurrency"]["peak_overlap"], 2);

    let stratify_out = Command::new(replay_bin())
        .args([
            "stratify",
            corpus.to_str().unwrap(),
            "--per-stratum",
            "2",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        stratify_out.status.success(),
        "stratify failed: {}",
        String::from_utf8_lossy(&stratify_out.stderr)
    );
    let stratify_json: serde_json::Value = serde_json::from_slice(&stratify_out.stdout).unwrap();
    assert_eq!(stratify_json["schema"], "rabs.replay-stratify.v1");
    assert_eq!(stratify_json["selected_count"], 2);
    assert_eq!(stratify_json["skipped_malformed"], 1);

    let pair_out = Command::new(replay_bin())
        .args([
            "pair",
            "--workdir",
            base.to_str().unwrap(),
            "--iterations",
            "2",
            "--aa-check",
            "--json",
            "--",
            "sh",
            "-c",
            "printf ok",
        ])
        .output()
        .unwrap();
    assert!(
        pair_out.status.success(),
        "pair failed: {}",
        String::from_utf8_lossy(&pair_out.stderr)
    );
    let pair_json: serde_json::Value = serde_json::from_slice(&pair_out.stdout).unwrap();
    assert_eq!(pair_json["schema"], "rabs.replay-pair.v1");
    assert_eq!(pair_json["divergences"], 0);
    assert_eq!(pair_json["aa_mode"], true);

    let bad = Command::new(replay_bin())
        .arg("unknown-cmd")
        .output()
        .unwrap();
    assert!(!bad.status.success());

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn pair_isolates_stock_and_selects_the_candidate_daemon() {
    let output = Command::new(replay_bin())
        .args([
            "pair",
            "--workdir",
            ".",
            "--iterations",
            "2",
            "--rabs-wrap",
            "/candidate/wrap",
            "--rabs-socket",
            "/candidate/socket",
            "--json",
            "--",
            "sh",
            "-c",
            r#"test -z "$RUSTC_WORKSPACE_WRAPPER" || exit 1
               case "$RUSTC_WRAPPER" in
                 "") test -z "${RABS_SOCKET_PATH+x}" ;;
                 /candidate/wrap) test "$RABS_SOCKET_PATH" = /candidate/socket ;;
                 *) exit 1 ;;
               esac || exit 1
               printf '%s' "$RUSTC_WRAPPER""#,
        ])
        .env("RUSTC_WRAPPER", "/inherited/wrap")
        .env("RUSTC_WORKSPACE_WRAPPER", "/inherited/workspace-wrap")
        .env("RABS_SOCKET_PATH", "/inherited/socket")
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["aa_mode"], false);
    for row in report["iterations"].as_array().unwrap() {
        assert_eq!(row["baseline_outcome"], "exited(0)");
        assert_eq!(row["candidate_outcome"], "exited(0)");
        // Different stdout proves the two arms actually took different branches.
        assert_eq!(row["diverged"], true);
    }
}

#[test]
fn pair_requires_the_measurement_command_to_run() {
    let output = Command::new(replay_bin())
        .args([
            "pair",
            "--workdir",
            ".",
            "--aa-check",
            "--json",
            "--",
            "./nonexistent-benchmark-program",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("could not run stock arm"));
}

#[cfg(unix)]
#[test]
fn pair_verifies_named_files_even_when_command_outputs_match() {
    fn pair(script: &str, artifacts: &[&str]) -> std::process::Output {
        let mut cmd = Command::new(replay_bin());
        cmd.args([
            "pair",
            "--workdir",
            ".",
            "--iterations",
            "1",
            "--rabs-wrap",
            "candidate",
            "--json",
        ]);
        for artifact in artifacts {
            cmd.args(["--artifact", artifact]);
        }
        cmd.args(["--", "sh", "-ec", script]).output().unwrap()
    }

    // One empty file and one multi-buffer binary file. The command produces
    // identical stdout, stderr and exit status in every executable case.
    let build = r#"cd "$CARGO_TARGET_DIR"
        mkdir -p debug && : > debug/empty
        dd if=/dev/zero of=debug/bin bs=1024 count=32 2>/dev/null"#;
    let names = ["debug/empty", "debug/bin"];
    let matched = pair(build, &names);
    assert!(matched.status.success(), "{:?}", matched.stderr);
    let report: serde_json::Value = serde_json::from_slice(&matched.stdout).unwrap();
    assert_eq!(report["verified_artifacts"], serde_json::json!(names));
    assert_eq!(report["divergences"], 0);

    for (script, diagnostic) in [
        (
            "printf %s \"$RUSTC_WRAPPER\" >> debug/bin",
            "lengths differ at byte 32768",
        ),
        (
            "if test -n \"$RUSTC_WRAPPER\"; then printf X; else printf Y; fi >> debug/bin",
            "differ at byte 32768",
        ),
        (
            "if test -n \"$RUSTC_WRAPPER\"; then mv debug/bin saved; fi",
            "candidate:",
        ),
        ("mv debug/bin saved", "stock:"),
        (
            "mv debug actual && ln -s actual debug",
            "plain target directory",
        ),
        (
            "mv debug/bin actual && ln -s ../actual debug/bin",
            "regular artifact file",
        ),
    ] {
        let result = pair(&format!("{build}\n{script}"), &["debug/bin"]);
        assert!(!result.status.success(), "{script}");
        assert!(result.stdout.is_empty(), "unverified pair emitted a report");
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(error.contains("iteration 1 artifact debug/bin"), "{error}");
        assert!(error.contains(diagnostic), "{error}");
    }

    for path in ["", "../outside", "/outside", "debug/../outside"] {
        let refused = pair("exit 77", &[path]);
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr).contains("target-relative artifact"));
    }
}
