//! End-to-end integration tests for the `rabs-replay` CLI binary (W2/B013).

#![forbid(unsafe_code)]

use std::fs;
use std::process::Command;

fn replay_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rabs-replay")
}

fn inspect(path: &std::path::Path, json: bool) -> String {
    let mut command = Command::new(replay_bin());
    command.arg("inspect").arg(path);
    if json {
        command.arg("--json");
    }
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn check_retry_stages(path: &std::path::Path, failure: &str, mut retry: serde_json::Value) {
    let unstaged: serde_json::Value = serde_json::from_str(failure).unwrap();
    let mut failed = unstaged.clone();
    let mut unresolved = unstaged.clone();
    unresolved["timing"]["agent"] = 3.into();
    let stages = |execution_ms: u64| {
        serde_json::json!({
            "queueing_ms": 5, "capture_ms": 10, "key_ms": 3, "lookup_ms": 4,
            "transfer_ms": 12, "execution_ms": execution_ms, "materialization_ms": 8,
            "notification_ms": 1, "cancellation_ms": 0, "retries_ms": 0
        })
    };
    failed["stage_timings_ms"] = stages(4200);
    retry["stage_timings_ms"] = stages(1200);
    let run = |first: &serde_json::Value| {
        // The unresolved agent supplies no stages. Its sample must neither
        // suppress the completed report nor count towards its denominator.
        fs::write(path, format!("{retry}\n{unresolved}\n{first}\n")).unwrap();
        let report: serde_json::Value = serde_json::from_str(&inspect(path, true)).unwrap();
        let intent = &report["intent_to_green"];
        assert_eq!(intent["completed_loops"], 1);
        assert_eq!(intent["unresolved_loops"], 1);
        assert_eq!(intent["percentiles"]["p50_ms"], 11000);
        (intent["stage_breakdown"].clone(), inspect(path, false))
    };
    let (measured, text) = run(&failed);
    assert_eq!(measured["measured_invocations"], 2);
    assert_eq!(measured["total_invocations"], 2);
    assert_eq!(
        measured["execution"],
        serde_json::json!({"p50_ms": 1200, "p90_ms": 4200, "p95_ms": 4200, "samples": 2})
    );
    assert!(text.contains("stage_breakdown: 2/2 invocations in completed loops"));
    assert!(text.contains("execution: p50=1200ms p90=4200ms p95=4200ms"));
    for (field, value) in stages(1200).as_object().unwrap() {
        let name = field.strip_suffix("_ms").unwrap();
        assert_eq!(&measured[name]["p50_ms"], value, "{name}");
        assert!(
            text.contains(&format!("    {name}: p50={value}ms")),
            "{text}"
        );
    }

    // Neither a truncated failed attempt nor an absent sample can be
    // silently dropped to report the faster retry on its own.
    failed["events_truncated"] = true.into();
    for incomplete in [&failed, &unstaged] {
        let (unavailable, text) = run(incomplete);
        assert!(unavailable["not_instrumented"].is_string());
        assert!(unavailable.get("execution").is_none());
        assert!(text.contains("stage_breakdown: unavailable"));
        assert!(!text.contains("execution: p50="));
    }
}

fn check_mixed_outcomes(base: &std::path::Path, valid: &serde_json::Value) {
    use serde_json::{Value, json};
    let path = base.join("mixed-waits.ndjsonl");
    let mut legacy = valid.clone();
    legacy["outcome_kind"] = "signaled".into();
    legacy["outcome_value"] = 9.into();
    let observed = |kind: &str, value: i32, status: i32| {
        let mut row = valid.clone();
        row["schema_version"] = 2.into();
        row["wait_scope"] = "supervised_child".into();
        row["outcome_kind"] = kind.into();
        row["outcome_value"] = value.into();
        row["wrapper_exit_code"] = status.into();
        row["delivery"] = "completed".into();
        row["deadline_enforced"] = false.into();
        row
    };
    let mut failed = observed("exited", 0, 102);
    failed["delivery"] = "collection_error".into();
    let mut uncertain = observed("shell_status", 0, 0);
    uncertain["wait_scope"] = "unobserved".into();
    let mut deadline = observed("signaled", 9, 137);
    deadline["deadline_enforced"] = true.into();
    let mut rows = [
        legacy,
        failed,
        uncertain,
        deadline,
        observed("exited", 102, 102),
        observed("exited", 137, 137),
        observed("signaled", 9, 137),
    ];
    for (index, row) in rows.iter_mut().enumerate() {
        row["timing"]["agent"] = (index + 1).into();
    }
    let lines: Vec<_> = rows.iter().map(Value::to_string).collect();
    fs::write(&path, lines.join("\n")).unwrap();
    let report: Value = serde_json::from_str(&inspect(&path, true)).unwrap();
    let outcomes = &report["outcomes"];
    assert_eq!(outcomes["shell_statuses"], json!({"137": 1, "0": 1}));
    assert_eq!(outcomes["signals"], json!({"9": 2}));
    assert_eq!(outcomes["exit_codes"], json!({"0": 1, "102": 1, "137": 1}));
    assert_eq!(outcomes["deadlines"], 1);
    assert_eq!(outcomes["collection_errors"], 1);
    assert_eq!(report["replay_eligibility"]["replayable"], 3);
    assert_eq!(report["replay_eligibility"]["unreconstructable"], 4);
    assert_eq!(report["intent_to_green"]["completed_loops"], 0);
    assert_eq!(report["intent_to_green"]["unresolved_loops"], 7);
    assert_eq!(report["concurrency"]["peak_overlap"], 7);
    for extra in [vec![], vec!["--replayable-only"]] {
        let output = Command::new(replay_bin())
            .arg("stratify")
            .arg(&path)
            .args(["--per-stratum", "7", "--json"])
            .args(&extra)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let selection: Value = serde_json::from_slice(&output.stdout).unwrap();
        if extra.is_empty() {
            assert_eq!(selection["selected_indexes"], json!([0, 1, 2, 3, 4, 5, 6]));
            assert_eq!(selection["selected_incomparable"], 4);
            assert_eq!(selection["excluded_unreplayable"], 0);
        } else {
            assert_eq!(selection["selected_indexes"], json!([4, 5, 6]));
            assert_eq!(selection["selected_incomparable"], 0);
            assert_eq!(selection["excluded_unreplayable"], 4);
        }
        assert_eq!(
            selection["benchmark_report"]["baseline_latency"]["samples"],
            3
        );
        assert_eq!(selection["benchmark_report"]["divergence"]["skipped"], 4);
    }
}

fn check_replay_selection(base: &std::path::Path, original: &str) {
    use serde_json::{Value, json};
    let path = base.join("eligibility.ndjsonl");
    let marker = "do-not-print-this-argument";
    let mut valid: Value = serde_json::from_str(original).unwrap();
    valid["argv_encoding"] = "literal-argv.v1".into();
    valid["argv_redacted"] = json!(["printf", "%s", marker]);
    // Independent FNV-1a over the three words including each terminating NUL.
    valid["argv_correlation"] = 10_442_605_906_462_618_464_u64.into();
    check_mixed_outcomes(base, &valid);
    check_damaged_corpus(base, &valid);
    let mut lines = vec![valid.clone(); 6];
    for (index, row) in lines.iter_mut().enumerate() {
        row["timing"]["agent"] = (index + 1).into();
    }
    lines[0]["argv_redacted"] = json!(["[REDACTED:secret]"]);
    lines[2]["argv_correlation"] = 17.into();
    lines[3]["cwd_redacted"] = "~/sample".into();
    let unmarked = lines[4].as_object_mut().unwrap();
    unmarked.remove("argv_encoding");
    unmarked.remove("timing");
    lines[5]["outcome_value"] = (1_u64 << 32).into();
    let mut records: Vec<_> = lines.iter().map(Value::to_string).collect();
    records.push("corrupt".into());
    fs::write(&path, records.join("\n  \n")).unwrap();
    let output = inspect(&path, true);
    assert!(!output.contains(marker));
    let report: Value = serde_json::from_str(&output).unwrap();
    assert_eq!(report["non_empty_lines"], 7);
    assert_eq!(report["parsed_records"], 5);
    assert_eq!(
        report["replay_eligibility"],
        json!({
            "replayable": 1, "unreconstructable": 4, "malformed": 2
        })
    );
    assert_eq!(report["concurrency"]["peak_overlap"], 4);
    assert!(inspect(&path, false).contains("1 replayable, 4 unreconstructable, 2 malformed"));

    let stratify = |args: &[&str]| {
        let out = Command::new(replay_bin())
            .arg("stratify")
            .arg(&path)
            .args(["--per-stratum", "1"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(!text.contains(marker));
        text
    };
    let historical: Value = serde_json::from_str(&stratify(&["--json"])).unwrap();
    assert_eq!(historical["selected_indexes"], json!([0, 3]));
    assert_eq!(historical["excluded_unreplayable"], 0);
    assert_eq!(historical["replayable_only"], false);
    // The redacted first row must not consume the cap. Its timing and the
    // other valid boundaries still prove four agents overlapped.
    for extra in [vec![], vec!["--min-overlap", "4"]] {
        let mut args = vec!["--json", "--replayable-only"];
        args.extend(extra);
        let selected: Value = serde_json::from_str(&stratify(&args)).unwrap();
        assert_eq!(selected["replayable_only"], true);
        assert_eq!(selected["selected_indexes"], json!([1]));
        assert_eq!(selected["coverage"]["strata"][0]["population"], 1);
        assert_eq!(selected["excluded_unreplayable"], 5);
        assert_eq!(selected["skipped_malformed"], 1);
        assert_eq!(selected["benchmark_report"]["divergence"]["skipped"], 6);
        assert_eq!(
            selected["benchmark_report"]["baseline_latency"]["samples"],
            1
        );
        assert_eq!(selected["concurrency"]["peak_overlap"], 4);
    }
    assert!(stratify(&["--replayable-only"]).contains("5 otherwise stratifiable records excluded"));
    let empty: Value = serde_json::from_str(&stratify(&[
        "--replayable-only",
        "--json",
        "--min-overlap",
        "5",
    ]))
    .unwrap();
    assert_eq!(empty["selected_indexes"], json!([]));
    assert_eq!(
        empty["benchmark_report"].get("baseline_latency"),
        Some(&Value::Null)
    );

    let mut no_duration = valid.clone();
    no_duration.as_object_mut().unwrap().remove("duration_ms");
    valid["outcome_kind"] = "signaled".into(); // signal zero is invalid
    let missing = base.join("invalid-measurements.ndjsonl");
    fs::write(&missing, format!("{no_duration}\n{valid}\n")).unwrap();
    let report: Value = serde_json::from_str(&inspect(&missing, true)).unwrap();
    assert_eq!(report["malformed_lines"], 2);
    assert_eq!(report["replay_eligibility"]["malformed"], 2);
    assert_eq!(report["concurrency"]["peak_overlap"], 0);
    assert_eq!(report["parsed_records"], 0);
    assert_eq!(
        report["durations_ms"].get("percentiles"),
        Some(&Value::Null)
    );
    assert_eq!(report["intent_to_green"]["completed_loops"], 0);
    assert_eq!(report["intent_to_green"]["unresolved_loops"], 0);
    assert_eq!(report["intent_to_green"]["unknown_timing_or_identity"], 2);
}

fn check_damaged_corpus(base: &std::path::Path, valid: &serde_json::Value) {
    use serde_json::{Value, json};
    let mut second = valid.clone();
    second["timing"]["agent"] = 2.into();
    let prefix = format!("{valid}\r\n  \n");
    let suffix = second.to_string();
    let mut damaged = serde_json::to_vec(valid).unwrap();
    let at = damaged.windows(6).position(|w| w == b"printf").unwrap();
    damaged[at] = 0xff;
    for (name, contents, indexes, invalid) in [
        (
            "bad-first",
            [b"\xff\n".as_slice(), prefix.as_bytes(), suffix.as_bytes()].concat(),
            [1, 2],
            0,
        ),
        (
            "bad-middle",
            [prefix.as_bytes(), &damaged, b"\n", suffix.as_bytes()].concat(),
            [0, 2],
            1,
        ),
        (
            "split-last",
            [prefix.as_bytes(), suffix.as_bytes(), b"\n\xe2\x82"].concat(),
            [0, 1],
            2,
        ),
    ] {
        let path = base.join(format!("{name}.ndjsonl"));
        fs::write(&path, &contents).unwrap();
        let text = inspect(&path, true);
        assert!(!text.contains("do-not-print-this-argument"));
        let doc: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["non_empty_lines"], 3);
        assert_eq!(doc["parsed_records"], 2);
        assert_eq!(doc["malformed_lines"], 1);
        assert_eq!(doc["read_errors"]["invalid_utf8_indexes"], json!([invalid]));
        assert_eq!(doc["replay_eligibility"]["replayable"], 2);
        assert_eq!(doc["replay_eligibility"]["malformed"], 1);
        assert_eq!(doc["durations_ms"]["total"], 2400);
        assert_eq!(doc["outcomes"]["exited_zero"], 2);
        assert_eq!(doc["intent_to_green"]["skipped_malformed"], 1);
        assert_eq!(doc["concurrency"]["peak_overlap"], 2);
        assert_eq!(
            doc["b003_coverage"]["satisfies_two_repo_all_contexts"],
            false
        );
        assert!(inspect(&path, false).contains("1 invalid UTF-8"));
        for extra in [vec![], vec!["--replayable-only", "--min-overlap", "2"]] {
            let output = Command::new(replay_bin())
                .arg("stratify")
                .arg(&path)
                .args(["--per-stratum", "3", "--json"])
                .args(extra)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let selection: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(selection["read_errors"], doc["read_errors"]);
            assert_eq!(selection["total_lines"], 3);
            assert_eq!(selection["skipped_malformed"], 1);
            assert_eq!(selection["excluded_unreplayable"], 0);
            assert_eq!(selection["selected_indexes"], json!(indexes));
        }
        assert_eq!(fs::read(path).unwrap(), contents);
    }
}

#[test]
fn binary_inspect_stratify_and_pair_emit_valid_json() {
    // A previous run may have left evidence under a recycled PID. Only use
    // a directory this process created exclusively.
    let started_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "rabs-replay-bin-test-{}-{started_ns}",
        std::process::id()
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new().mode(0o700).create(&base).unwrap();
    }
    #[cfg(not(unix))]
    fs::create_dir(&base).unwrap();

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
            "recorded_at_unix_ms": 20_000_u64,
            "timing": {
                "version": 2, "clock_domain": 1, "session": 1, "agent": 1,
                "ingress_unix_ms": 10000, "completion_unix_ms": 11200,
                "start_ns": 10_000_000_000_u64, "end_ns": 11_200_000_000_u64,
                "elapsed_ns": 1_200_000_000_u64,
            },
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
            "recorded_at_unix_ms": 15_000_u64,
            "timing": {
                "version": 2, "clock_domain": 1, "session": 1, "agent": 2,
                "ingress_unix_ms": 10500, "completion_unix_ms": 15000,
                "start_ns": 10_500_000_000_u64, "end_ns": 15_000_000_000_u64,
                "elapsed_ns": 4_500_000_000_u64,
            },
            "ci_env": true,
        })
        .to_string(),
        "corrupt line".to_owned(),
    ];
    fs::write(&corpus, lines.join("\n")).unwrap();
    check_replay_selection(&base, &lines[0]);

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
    // Two agents in different projects overlap. The successful check cannot
    // resolve the other agent's failed test.
    let intent = &inspect_json["intent_to_green"];
    assert_eq!(intent["completed_loops"], 1);
    assert_eq!(intent["unresolved_loops"], 1);
    assert_eq!(intent["percentiles"]["p50_ms"], 1200);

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
    assert_eq!(stratify_json["concurrency"], inspect_json["concurrency"]);

    // A legacy writer, a different clock, and a delayed write. Offset
    // measurements must come from the separate file supplied by the caller.
    let mixed = base.join("mixed.ndjsonl");
    let mut legacy: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
    legacy["timing"] = serde_json::Value::Null;
    // An untagged success cannot resolve a failed invocation. In particular
    // an empty latency distribution must not hide the unresolved count.
    let pending = base.join("pending.ndjsonl");
    fs::write(&pending, format!("{}\n{legacy}\n", lines[1])).unwrap();
    let report: serde_json::Value = serde_json::from_str(&inspect(&pending, true)).unwrap();
    assert_eq!(
        report["intent_to_green"],
        serde_json::json!({
            "completed_loops": 0, "ambiguous_loops": 0, "unresolved_loops": 1,
            "overlapping_invocations": 0,
            "unknown_timing_or_identity": 1, "skipped_malformed": 0,
            "percentiles": null,
            "stage_breakdown": {"not_instrumented": "at least one completed loop"}
        })
    );
    let human = inspect(&pending, false);
    let summary = human
        .lines()
        .find(|line| line.contains("intent_to_green:"))
        .unwrap_or_else(|| panic!("missing unresolved work in {human}"));
    assert!(summary.contains("0 completed loops"), "{summary}");
    assert!(summary.contains("1 unresolved"), "{summary}");
    assert!(
        summary.contains("unknown timing or identity=1"),
        "{summary}"
    );
    assert!(!summary.contains("p50="), "{summary}");

    // Replay the successful retry before the original failure in file order.
    // The latency includes the idle gap between invocations.
    let mut retry: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
    retry["outcome_value"] = 0.into();
    retry["timing"]["ingress_unix_ms"] = 17000.into();
    retry["timing"]["completion_unix_ms"] = 21500.into();
    retry["timing"]["start_ns"] = 17_000_000_000_u64.into();
    retry["timing"]["end_ns"] = 21_500_000_000_u64.into();
    retry["recorded_at_unix_ms"] = 21500.into();
    fs::write(&pending, format!("{retry}\n\n{}\n{legacy}\n", lines[1])).unwrap();
    let recovered: serde_json::Value = serde_json::from_str(&inspect(&pending, true)).unwrap();
    let intent = &recovered["intent_to_green"];
    assert_eq!(intent["completed_loops"], 1);
    assert_eq!(intent["unresolved_loops"], 0);
    assert_eq!(intent["unknown_timing_or_identity"], 1);
    assert_eq!(intent["percentiles"]["p50_ms"], 11000);
    assert!(inspect(&pending, false).contains("1 completed loops (p50=11000ms"));

    // The same agent's quick success while the failure is still running
    // answers nothing.
    let mut quick = retry.clone();
    let start = serde_json::from_str::<serde_json::Value>(&lines[1]).unwrap()["timing"]["start_ns"]
        .as_u64()
        .unwrap();
    quick["timing"]["start_ns"] = (start + 1_000_000).into();
    quick["timing"]["end_ns"] = (start + 2_000_000).into();
    quick["timing"]["elapsed_ns"] = 1_000_000.into();
    quick["duration_ms"] = 1.into();
    let quick = quick.to_string();
    for (first, second) in [(&quick, &lines[1]), (&lines[1], &quick)] {
        fs::write(&pending, format!("{first}\n{second}\n")).unwrap();
        let report: serde_json::Value = serde_json::from_str(&inspect(&pending, true)).unwrap();
        let intent = &report["intent_to_green"];
        assert_eq!(intent["completed_loops"], 0);
        assert_eq!(intent["unresolved_loops"], 1);
        assert_eq!(intent["overlapping_invocations"], 2);
        assert_eq!(intent["percentiles"], serde_json::Value::Null);
        let text = inspect(&pending, false);
        assert!(
            text.contains(
                "0 completed loops, 0 ambiguous, 1 unresolved, overlapping invocations=2,"
            ),
            "{text}"
        );
    }
    check_retry_stages(&base.join("stages.ndjsonl"), &lines[1], retry);

    let mut second: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
    second["timing"]["clock_domain"] = 2.into();
    fs::write(&mixed, format!("{legacy}\n{}\ncorrupt\n{second}", lines[0])).unwrap();
    let bounds = base.join("bounds.json");
    let offset = |domain| {
        serde_json::json!({
            "clock_domain": domain, "session": 1, "valid_from_ns": 0,
            "valid_through_ns": 16_000_000_000_u64, "min_offset_ns": -10, "max_offset_ns": 10,
        })
    };
    fs::write(
        &bounds,
        serde_json::json!({
            "schema": "rabs.clock-bounds.v1", "bounds": [offset(1), offset(2)]
        })
        .to_string(),
    )
    .unwrap();
    for calibrated in [false, true] {
        let run = |subcommand| {
            let mut command = Command::new(replay_bin());
            command.arg(subcommand).arg(&mixed).arg("--json");
            if calibrated {
                command.arg("--clock-bounds").arg(&bounds);
            }
            if subcommand == "stratify" {
                command.args(["--min-overlap", "2"]);
            }
            let out = command.output().unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
        };
        let inspect = run("inspect");
        let stratify = run("stratify");
        let evidence = &inspect["concurrency"];
        assert_eq!(evidence, &stratify["concurrency"]);
        assert_eq!(evidence["unknown_timing"], 1);
        assert_eq!(evidence["eligible_records"], 2);
        assert_eq!(evidence["possible_peak_overlap"], 2);
        assert_eq!(evidence["peak_overlap"], if calibrated { 2 } else { 1 });
        assert_eq!(stratify["skipped_malformed"], 1);
        if calibrated {
            assert_eq!(stratify["selected_indexes"], serde_json::json!([1, 3]));
        } else {
            assert_eq!(stratify["selected_count"], 0);
        }
    }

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
    #[cfg(unix)]
    check_pair_configuration(&base);

    let bad = Command::new(replay_bin())
        .arg("unknown-cmd")
        .output()
        .unwrap();
    assert!(!bad.status.success());

    check_capture_trial(&base);

    let _ = fs::remove_dir_all(&base);
}

fn check_capture_trial(base: &std::path::Path) {
    use serde_json::{Value, json};
    // One benchmark session per repository, as `RCH_BENCH_SESSION` tags them.
    let mut rows: Vec<Value> =
        rabs_replay::stratified_selection::canonical_b003_multi_repo_corpus()
            .iter()
            .map(|line| {
                let mut row: Value = serde_json::from_str(line).unwrap();
                let session = if row["cwd_redacted"] == "~/work/asupersync" {
                    18
                } else {
                    17
                };
                row["timing"] = json!({
                    "version": 2, "ingress_unix_ms": 1000, "completion_unix_ms": 1001,
                    "start_ns": 10, "end_ns": 20, "elapsed_ns": 10,
                    "clock_domain": 1, "session": session, "agent": 1,
                });
                row
            })
            .collect();
    let corpus = base.join("captured.ndjsonl");
    let trial = base.join("trial.json");
    let captures = json!([
        {"repository": "rch", "session": 17, "root": "~/work/remote_compilation_helper"},
        {"repository": "asupersync", "session": 18, "root": "~/work/asupersync"},
    ]);
    fs::write(
        &trial,
        json!({"schema": "rabs.capture-trial.v1", "captures": captures}).to_string(),
    )
    .unwrap();
    let run = |rows: &[Value], trial: Option<&std::path::Path>, json: bool| {
        let text: String = rows.iter().map(|row| format!("{row}\n")).collect();
        fs::write(&corpus, text).unwrap();
        let mut command = Command::new(replay_bin());
        command.arg("inspect").arg(&corpus);
        if let Some(trial) = trial {
            command.arg("--capture-trial").arg(trial);
        }
        if json {
            command.arg("--json");
        }
        command.output().unwrap()
    };
    let coverage = |rows: &[Value], trial: Option<&std::path::Path>| {
        let out = run(rows, trial, true);
        assert!(out.status.success(), "{out:?}");
        let mut report: Value = serde_json::from_slice(&out.stdout).unwrap();
        report["b003_coverage"].take()
    };

    let complete = coverage(&rows, Some(&trial));
    assert_eq!(complete["satisfies_two_repo_all_contexts"], true);
    assert_eq!(complete["unmet"], json!([]));
    assert_eq!(complete["captured"]["asupersync"]["records"]["Linker"], 1);

    // Without a trial the same records are labels.
    let labels = coverage(&rows, None);
    assert_eq!(labels["satisfies_two_repo_all_contexts"], false);
    assert_eq!(labels["unmet"], json!(["no_capture_trial"]));
    assert_eq!(labels["captured"], Value::Null);
    for key in ["distinct_repos", "tools_present", "missing_tools"] {
        assert_eq!(labels[key], complete[key], "{key}");
    }

    let linker = rows
        .iter()
        .rposition(|row| row["tool"] == "Linker")
        .unwrap();
    rows.remove(linker);
    let partial = coverage(&rows, Some(&trial));
    assert_eq!(partial["satisfies_two_repo_all_contexts"], false);
    assert_eq!(partial["missing_tools"], json!([]));
    assert_eq!(partial["unmet"], json!(["missing_contexts"]));
    assert_eq!(
        partial["captured"]["asupersync"]["missing_tools"],
        json!(["Linker"])
    );
    let text = String::from_utf8(run(&rows, Some(&trial), false).stdout).unwrap();
    assert!(
        text.contains("b003 capture: not shown (missing_contexts)"),
        "{text}"
    );
    assert!(text.contains("asupersync lacks Linker"), "{text}");

    fs::write(&trial, "{}").unwrap();
    let refused = run(&rows, Some(&trial), true);
    assert!(!refused.status.success());
    assert!(refused.stdout.is_empty());
}

#[cfg(unix)]
fn check_pair_configuration(base: &std::path::Path) {
    let launch = base.canonicalize().unwrap();
    let pair = |flags: &[&str], json: bool| {
        Command::new(replay_bin())
            .current_dir(&launch)
            .env("RUSTC_WRAPPER", "/ambient/wrapper")
            .env("RABS_SOCKET_PATH", "/ambient/socket")
            .env(
                "CARGO_BUILD_BUILD_DIR",
                launch.join("ambient-intermediates"),
            )
            .env("CARGO_BUILD_TARGET_DIR", launch.join("ambient-target"))
            .env("CARGO_TARGET_DIR", launch.join("ambient-legacy-target"))
            .env("RCH_TARGET_BASE", "targets")
            .env("LAUNCH_DIR", &launch)
            .args(["pair", "--workdir", "targets", "--iterations", "2"])
            .args(json.then_some("--json"))
            .args(flags)
            .args([
                "--",
                "sh",
                "-ec",
                r#"test -d "$CARGO_TARGET_DIR"
                   test "${CARGO_TARGET_DIR%/*}" = "$LAUNCH_DIR/targets"
                   test "$CARGO_BUILD_BUILD_DIR" = "$CARGO_TARGET_DIR"
                   test "$CARGO_BUILD_TARGET_DIR" = "$CARGO_TARGET_DIR"
                   if test -n "$RUSTC_WRAPPER"; then
                       test "$RABS_SOCKET_PATH" = "$LAUNCH_DIR/peer.sock"
                   else
                       test -z "${RABS_SOCKET_PATH+x}"
                   fi
                   printf '%s' "$RUSTC_WRAPPER""#,
            ])
            .output()
            .unwrap()
    };
    fs::create_dir(launch.join("targets")).unwrap();
    for (kind, aa, heading) in [
        ("aa", true, "A/A stock noise check"),
        ("stock", false, "stock vs rabs-candidate"),
        (
            "incumbent",
            false,
            "caller-supplied RCH incumbent vs rabs-candidate",
        ),
    ] {
        let flags = [
            "--arm-kind",
            kind,
            "--rabs-wrap",
            "/candidate/wrap",
            "--rabs-socket",
            "peer.sock",
        ];
        let out = pair(&flags, true);
        assert!(out.status.success(), "{out:?}");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["aa_mode"], aa);
        assert_eq!(report["self_comparison_not_win"], aa);
        assert_eq!(report["pair_ratio_summary"]["self_comparison_not_win"], aa);
        assert_eq!(report["rabs_wrap"].is_null(), aa);
        assert_eq!(report["rabs_socket"].is_null(), aa);
        if !aa {
            assert_eq!(
                report["rabs_socket"],
                launch.join("peer.sock").to_str().unwrap()
            );
        }
        for row in report["iterations"].as_array().unwrap() {
            assert_eq!(row["baseline_outcome"], "exited(0)");
            assert_eq!(row["candidate_outcome"], "exited(0)");
            // Only a wrapped candidate prints a different stdout.
            assert_eq!(row["diverged"], !aa);
        }
        let plain = pair(&flags, false);
        assert!(plain.status.success(), "{plain:?}");
        let text = String::from_utf8(plain.stdout).unwrap();
        assert!(text.contains(heading), "{text}");
        assert!(text.contains("baseline/candidate="), "{text}");
        assert!(!text.contains("speedup="), "{text}");
        assert_eq!(text.contains("daemon-wide speculation unavailable"), !aa);
        if kind == "incumbent" {
            assert!(text.contains("incumbent-first"), "{text}");
            assert!(!text.contains("stock-first"), "{text}");
            assert_eq!(report["arm_kind"], "live-incumbent-rch");
            assert_eq!(report["iterations"][0]["order"], "stock-first");
        }
    }

    for (flags, reason) in [
        (&["--aa-check", "--arm-kind", "stock"][..], "conflicts"),
        (&["--arm-kind", "incumbent"][..], "nonempty --rabs-wrap"),
        (&["--rabs-wrap", ""][..], "nonempty --rabs-wrap"),
        (
            &["--rabs-wrap", "wrap", "--rabs-socket", ""][..],
            "nonempty path",
        ),
    ] {
        let out = pair(flags, true);
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert!(out.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(reason),
            "{out:?}"
        );
    }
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
#[cfg(unix)]
fn pair_stream_detects_a_last_byte_difference_after_large_binary_output() {
    let output = Command::new(replay_bin())
        .args([
            "pair",
            "--workdir",
            ".",
            "--iterations",
            "2",
            "--rabs-wrap",
            "/candidate/wrap",
            "--json",
            "--",
            "sh",
            "-ec",
            r#"head -c 262144 /dev/zero >&2
               printf '\nwarning: late\n' >&2
               head -c 262144 /dev/zero
               if test -n "$RUSTC_WRAPPER"; then printf C; else printf B; fi"#,
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["divergences"], 2);
    for row in report["iterations"].as_array().unwrap() {
        assert_eq!(row["baseline_outcome"], "exited(0)");
        assert_eq!(row["candidate_outcome"], "exited(0)");
        assert_eq!(row["diverged"], true);
    }
    let metrics = &report["b008_report"];
    let expected = 2 * (2 * 262144 + b"\nwarning: late\n".len() + 1);
    assert_eq!(metrics["transfer"]["baseline_stream_bytes"], expected);
    assert_eq!(metrics["transfer"]["candidate_stream_bytes"], expected);
    assert_eq!(metrics["first_diagnostic_latency"]["samples"], 2);
}

#[test]
fn pair_refuses_explicit_cargo_directory_flags_before_launch() {
    for (flag, args) in [
        ("--target-dir", &["--target-dir", "shared"][..]),
        ("--target-dir", &["--target-dir=shared"][..]),
        ("--build-dir", &["--build-dir", "shared"][..]),
        ("--build-dir", &["--build-dir=shared"][..]),
    ] {
        let output = Command::new(replay_bin())
            .args(["pair", "--workdir", ".", "--aa-check", "--json", "--"])
            .args(["./nonexistent/cargo", "+nightly", "test"])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(&format!("remove {flag}")),
            "{output:?}"
        );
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
