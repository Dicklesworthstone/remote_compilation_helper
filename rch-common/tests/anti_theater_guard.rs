//! Workspace-Wide Anti-Theater E2E Guard (bd-8map6)
//!
//! Enforces two binding anti-ceremony invariants across ALL workspace crates:
//! 1. **Shrink-only `THEATER_QUARANTINE_DEBT` ratchet:** every retired pure-theater
//!    `*_e2e.rs` file awaiting RULE 1 `git rm` approval MUST be listed in
//!    `THEATER_QUARANTINE_DEBT` and carry `#![cfg(feature = "retired-theater-pending-rule1-rm")]`.
//!    Adding new quarantined files fails; removing a file requires shrinking the table
//!    in the same commit (driving debt strictly to 0).
//! 2. **Active `*_e2e.rs` production-linkage & honesty check:** every active (non-quarantined)
//!    `*_e2e.rs` file anywhere in the workspace MUST:
//!    - Import at least one real workspace production item outside `e2e::logging` /
//!      `e2e::harness` OR execute a real built workspace binary via `CARGO_BIN_EXE_`;
//!    - Never certify release/reliability gates solely via `test_file_exists(` or `doc_file_exists(`;
//!    - Never fake remote builds with `echo "cargo build"` / `echo "cargo test"`.
//!
//! Emits structured JSONL audit records `{test_file, status, quarantined_count, real_imports_verified}`
//! and includes planted negative controls verifying every failure mode is rejected.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Shrink-only list of retired pure-theater `*_e2e.rs` files quarantined behind
/// `#![cfg(feature = "retired-theater-pending-rule1-rm")]` pending explicit
/// RULE 1 `git rm` sign-off in `bd-znmuo`.
/// NEVER add entries here; only remove entries in the same commit as `git rm`.
const THEATER_QUARANTINE_DEBT: &[&str] = &[
    "rch-common/tests/ci_test_tiers_e2e.rs",
    "rch-common/tests/cross_worker_parity_e2e.rs",
    "rch-common/tests/deterministic_replay_e2e.rs",
    "rch-common/tests/feature_flags_rollout_e2e.rs",
    "rch-common/tests/release_gate_signoff_e2e.rs",
    "rch-common/tests/reliability_coverage_matrix_e2e.rs",
    "rch-common/tests/slo_guardrails_e2e.rs",
    "rch-common/tests/soak_concurrency_e2e.rs",
];

const QUARANTINE_ATTR: &str = "#![cfg(feature = \"retired-theater-pending-rule1-rm\")]";

const WORKSPACE_CRATE_PREFIXES: &[&str] = &[
    "rch_common::",
    "rch_telemetry::",
    "rch_wkr::",
    "rch_hook::",
    "rabs_protocol::",
    "rabs_action::",
    "rabs_key::",
    "rabs_cas::",
    "rabs_sandbox::",
    "rabs_wrap::",
    "rabs_scheduler::",
    "rabs_replay::",
    "rabs_asupersync::",
    "rabs_cli::",
];

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .expect("CARGO_MANIFEST_DIR should have a parent (workspace root)")
}

fn collect_workspace_e2e_tests(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    collect_recursive(root, &mut out);
    out.sort();
    out
}

fn collect_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(name, "target" | "node_modules" | ".git" | ".rch-tmp")
                || name.starts_with(".rch-target-")
            {
                continue;
            }
            collect_recursive(&path, out);
        } else if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.ends_with("_e2e.rs")
        {
            out.push(path);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TheaterViolation {
    file: String,
    line: usize,
    reason: String,
}

fn has_real_production_linkage(content: &str) -> bool {
    if content.contains("CARGO_BIN_EXE_") {
        return true;
    }

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("use ") {
            let is_workspace_crate = WORKSPACE_CRATE_PREFIXES
                .iter()
                .any(|prefix| rest.starts_with(prefix));
            if !is_workspace_crate {
                continue;
            }
            // Importing ONLY test-support logging/harness scaffolding does not count as
            // testing production code.
            let is_only_scaffold = rest.starts_with("rch_common::e2e::logging")
                || rest.starts_with("rch_common::e2e::harness");
            if !is_only_scaffold {
                return true;
            }
        }
    }

    false
}

fn audit_active_e2e_source(rel_path: &str, content: &str) -> Vec<TheaterViolation> {
    let mut violations = Vec::new();

    if !has_real_production_linkage(content) {
        violations.push(TheaterViolation {
            file: rel_path.to_string(),
            line: 1,
            reason: "no real workspace production import (only e2e::logging/harness or zero crate imports, and no CARGO_BIN_EXE_ binary execution)".to_string(),
        });
    }

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        if trimmed.contains("test_file_exists(") || trimmed.contains("doc_file_exists(") {
            violations.push(TheaterViolation {
                file: rel_path.to_string(),
                line: line_no,
                reason:
                    "certifying gates via test_file_exists()/doc_file_exists() is forbidden theater"
                        .to_string(),
            });
        }
        if trimmed.contains("echo \"cargo build")
            || trimmed.contains("echo \\\"cargo build")
            || trimmed.contains("echo \"cargo test")
            || trimmed.contains("echo \\\"cargo test")
        {
            violations.push(TheaterViolation {
                file: rel_path.to_string(),
                line: line_no,
                reason: "faking compilation with `echo \"cargo ...\"` is forbidden theater"
                    .to_string(),
            });
        }
    }

    violations
}

fn audit_quarantine_debt(quarantined_files: &[String], allowed_debt: &[&str]) -> Vec<String> {
    let actual: BTreeSet<&str> = quarantined_files.iter().map(String::as_str).collect();
    let allowed: BTreeSet<&str> = allowed_debt.iter().copied().collect();
    let mut errors = Vec::new();

    for unexpected in actual.difference(&allowed) {
        errors.push(format!(
            "unlisted quarantined theater file '{unexpected}': never add new theater debt; write real tests instead"
        ));
    }
    for stale in allowed.difference(&actual) {
        errors.push(format!(
            "stale THEATER_QUARANTINE_DEBT entry '{stale}': shrink the debt table in the same commit as removal/rewrite"
        ));
    }

    errors
}

#[test]
fn anti_theater_guard_audits_all_workspace_e2e_files() {
    let root = workspace_root();
    let files = collect_workspace_e2e_tests(&root);
    assert!(
        !files.is_empty(),
        "expected workspace *_e2e.rs files under {}",
        root.display()
    );

    let mut quarantined = Vec::new();
    let mut violations = Vec::new();
    let mut active_count = 0usize;

    for path in &files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let content = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));

        let is_quarantined = content.lines().take(5).any(|l| l.trim() == QUARANTINE_ATTR);
        if is_quarantined {
            quarantined.push(rel.clone());
            let record = serde_json::json!({
                "test_file": rel,
                "status": "quarantined",
                "quarantined_count": THEATER_QUARANTINE_DEBT.len(),
                "real_imports_verified": false,
            });
            eprintln!("{record}");
        } else {
            active_count += 1;
            let file_violations = audit_active_e2e_source(&rel, &content);
            let verified = file_violations.is_empty();
            let record = serde_json::json!({
                "test_file": rel,
                "status": "active",
                "quarantined_count": THEATER_QUARANTINE_DEBT.len(),
                "real_imports_verified": verified,
            });
            eprintln!("{record}");
            violations.extend(file_violations);
        }
    }

    quarantined.sort();
    let debt_errors = audit_quarantine_debt(&quarantined, THEATER_QUARANTINE_DEBT);

    assert!(
        debt_errors.is_empty(),
        "THEATER_QUARANTINE_DEBT ratchet mismatch:\n{}",
        debt_errors.join("\n")
    );
    assert!(
        violations.is_empty(),
        "anti_theater_guard detected forbidden theater in active *_e2e.rs files:\n{:#?}",
        violations
    );
    assert!(
        active_count >= 20,
        "expected at least 20 active verified *_e2e.rs files across workspace, found {active_count}"
    );
}

#[test]
fn anti_theater_guard_rejects_planted_theater_and_debt_expansion() {
    // Planted negative control 1: zero-import *_e2e.rs file.
    let zero_import = "use serde::Serialize;\n#[test]\nfn fake() { assert!(true); }\n";
    let v1 = audit_active_e2e_source("rch-common/tests/planted_zero_e2e.rs", zero_import);
    assert_eq!(v1.len(), 1);
    assert_eq!(v1[0].line, 1);
    assert!(v1[0].reason.contains("no real workspace production import"));

    // Planted negative control 2: e2e::logging-only *_e2e.rs file.
    let logging_only = "use rch_common::e2e::logging::TestLoggerBuilder;\n#[test]\nfn fake() {}\n";
    let v2 = audit_active_e2e_source("rch-common/tests/planted_logging_e2e.rs", logging_only);
    assert_eq!(v2.len(), 1);
    assert!(v2[0].reason.contains("no real workspace production import"));

    // Planted negative control 3: test_file_exists() gate certification even with real import.
    let file_exists = "use rch_common::classify_command;\nfn gate() -> bool {\n    test_file_exists(\"foo_e2e.rs\")\n}\n";
    let v3 = audit_active_e2e_source("rch-common/tests/planted_gate_e2e.rs", file_exists);
    assert_eq!(v3.len(), 1);
    assert_eq!(v3[0].line, 3);
    assert!(v3[0].reason.contains("test_file_exists"));

    // Planted negative control 4: fake `echo "cargo build"` execution.
    let fake_echo = "use rch_common::classify_command;\nfn run() {\n    let cmd = r#\"echo \"cargo build\"\"#;\n}\n";
    let v4 = audit_active_e2e_source("rch-common/tests/planted_echo_e2e.rs", fake_echo);
    assert_eq!(v4.len(), 1);
    assert_eq!(v4[0].line, 3);
    assert!(v4[0].reason.contains("echo \"cargo"));

    // Planted negative control 5: expanding THEATER_QUARANTINE_DEBT fails ratchet.
    let mut expanded: Vec<String> = THEATER_QUARANTINE_DEBT
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    expanded.push("rch-common/tests/planted_new_theater_e2e.rs".to_string());
    let debt_err = audit_quarantine_debt(&expanded, THEATER_QUARANTINE_DEBT);
    assert_eq!(debt_err.len(), 1);
    assert!(debt_err[0].contains("planted_new_theater_e2e.rs"));

    // Positive control: CARGO_BIN_EXE_ binary execution counts as real production linkage.
    let real_bin = "const BIN: &str = env!(\"CARGO_BIN_EXE_rabs-wrap\");\n#[test]\nfn real() {}\n";
    let v_ok = audit_active_e2e_source("rabs-wrap/tests/real_bin_e2e.rs", real_bin);
    assert!(
        v_ok.is_empty(),
        "CARGO_BIN_EXE_ binary test must pass: {v_ok:?}"
    );
}
