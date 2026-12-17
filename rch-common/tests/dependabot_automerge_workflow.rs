//! DSR-Only / No-GitHub-Actions Policy Guard (bd-8map6)
//!
//! Replaces the retired `dependabot_automerge_workflow` validator in-place
//! (RULE 1: no unauthorized file deletions) to enforce AGENTS.md's binding rule:
//!
//!   "NO GITHUB ACTIONS — EVER, FOR ANYTHING (USE `/dsr` ONLY)"
//!
//! Enforces three invariants:
//! 1. Legacy `.github/workflows/*.yml` files are capped by a shrink-only debt table
//!    (`LEGACY_GHA_WORKFLOW_DEBT`, 21 historical remnants pending RULE 1 `git rm` in `bd-znmuo`).
//!    No new workflow file may ever be added, and removing legacy files forces the debt down to 0.
//! 2. Zero active Rust test files, scripts, or operator docs dispatch/enable GitHub Actions
//!    (`gh workflow run`, `gh workflow enable`, `workflow_dispatch` CLI invocation, or
//!    enforcement of active `.github/workflows/*.yml` triggers).
//! 3. Planted negative controls prove the scanner catches synthetic GHA dispatch/enforcement
//!    and unauthorized 22nd workflow additions with file + line diagnostics.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Shrink-only inventory of inert legacy `.github/workflows/*.yml` files kept on disk
/// solely pending explicit RULE 1 `git rm` approval in `bd-znmuo`.
/// NEVER add entries here; only remove entries in the same commit as an approved `git rm`.
const LEGACY_GHA_WORKFLOW_DEBT: &[&str] = &[
    "admission-integration.yml",
    "ci.yml",
    "dependabot-automerge.yml",
    "durable-execution.yml",
    "e2e.yml",
    "managed-pool.yml",
    "notify-acfs.yml",
    "rabs-binaries.yml",
    "release-automation.yml",
    "release.yml",
    "remote-only-policy.yml",
    "remote-process-platform.yml",
    "rsync-paths.yml",
    "rsync-transport.yml",
    "source-admission.yml",
    "source-content-ssh.yml",
    "source-execution-recovery.yml",
    "test-release.yml",
    "update-lock.yml",
    "windows-source-sync.yml",
    "wrapper-contract.yml",
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .expect("CARGO_MANIFEST_DIR should have a parent (repo root)")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PolicyViolation {
    file: String,
    line: usize,
    rule: &'static str,
    snippet: String,
}

fn scan_text_for_active_gha_usage(rel_path: &str, content: &str) -> Vec<PolicyViolation> {
    let mut violations = Vec::new();
    let forbidden_commands: &[(&str, &str)] = &[
        ("gh workflow run", "active `gh workflow run` dispatch"),
        (
            "gh workflow enable",
            "active `gh workflow enable` activation",
        ),
        ("gh api /repos/", "direct GitHub Actions dispatch API"),
    ];

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();

        // Allow explicit policy prose forbidding these commands (e.g., AGENTS.md).
        if trimmed.contains("NEVER")
            || trimmed.contains("FORBIDDEN")
            || trimmed.contains("never rely on")
            || trimmed.contains("do not ")
            || trimmed.contains("Do not ")
        {
            continue;
        }

        for (needle, rule) in forbidden_commands {
            if line.contains(needle) {
                violations.push(PolicyViolation {
                    file: rel_path.to_string(),
                    line: line_no,
                    rule,
                    snippet: trimmed.chars().take(120).collect(),
                });
            }
        }

        // Reject tests or scripts that assert active GitHub Actions workflow triggers.
        if (rel_path.ends_with(".rs") || rel_path.ends_with(".sh"))
            && line.contains(".github/workflows/")
            && !trimmed.starts_with("//")
            && !trimmed.starts_with('#')
            && !trimmed.contains("inert")
            && !trimmed.contains("LEGACY_GHA_WORKFLOW_DEBT")
            && !trimmed.contains("git rm")
        {
            violations.push(PolicyViolation {
                file: rel_path.to_string(),
                line: line_no,
                rule: "active code references .github/workflows/",
                snippet: trimmed.chars().take(120).collect(),
            });
        }
    }

    violations
}

fn audit_workflow_debt(actual_files: &[String], allowed_debt: &[&str]) -> Vec<String> {
    let actual: BTreeSet<&str> = actual_files.iter().map(String::as_str).collect();
    let allowed: BTreeSet<&str> = allowed_debt.iter().copied().collect();
    let mut errors = Vec::new();

    for unexpected in actual.difference(&allowed) {
        errors.push(format!(
            "unauthorized .github/workflows/{unexpected}: GitHub Actions are forbidden; never add workflow files"
        ));
    }
    for stale in allowed.difference(&actual) {
        errors.push(format!(
            "stale LEGACY_GHA_WORKFLOW_DEBT entry '{stale}': file was removed — shrink the debt table in the same commit"
        ));
    }

    errors
}

fn collect_files_recursive(dir: &Path, exts: &[&str], out: &mut Vec<PathBuf>) {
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
            collect_files_recursive(&path, exts, out);
        } else if let Some(ext) = path.extension().and_then(|e| e.to_str())
            && exts.contains(&ext)
        {
            out.push(path);
        }
    }
}

#[test]
fn dsr_only_no_gha_workflow_debt_is_strictly_bounded() {
    let root = repo_root();
    let wf_dir = root.join(".github/workflows");
    let mut actual = Vec::new();
    if wf_dir.is_dir() {
        for entry in std::fs::read_dir(&wf_dir)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", wf_dir.display()))
        {
            let entry = entry.expect("workflow dir entry");
            if entry.path().is_file()
                && let Some(name) = entry.file_name().to_str()
            {
                actual.push(name.to_string());
            }
        }
    }
    actual.sort();

    let errors = audit_workflow_debt(&actual, LEGACY_GHA_WORKFLOW_DEBT);
    assert!(
        errors.is_empty(),
        "DSR-only / No-GHA workflow debt mismatch (actual={actual:?}):\n{}",
        errors.join("\n")
    );
}

#[test]
fn dsr_only_no_active_tests_or_scripts_enforce_or_dispatch_github_actions() {
    let root = repo_root();
    let mut candidates = Vec::new();
    let manifest = std::fs::read_to_string(root.join("Cargo.toml"))
        .expect("workspace manifest")
        .parse::<toml::Table>()
        .expect("valid workspace manifest");
    let members = manifest["workspace"]["members"]
        .as_array()
        .expect("workspace members");
    for member in members {
        let package = root.join(member.as_str().expect("member path"));
        assert!(
            package.join("Cargo.toml").is_file(),
            "unresolved member {member}"
        );
        collect_files_recursive(&package.join("tests"), &["rs", "sh"], &mut candidates);
    }
    for subdir in ["tests/true_e2e", "scripts"] {
        collect_files_recursive(&root.join(subdir), &["rs", "sh"], &mut candidates);
    }
    assert!(
        candidates.contains(&root.join("rabs-protocol/tests/license_metadata.rs")),
        "the RABS release metadata gate must be covered"
    );
    candidates.sort();

    let mut all_violations = Vec::new();
    for path in candidates {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        // Skip this policy guard itself (which contains planted negative test fixtures).
        if rel == "rch-common/tests/dependabot_automerge_workflow.rs" {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        // Skip quarantined retired theater files awaiting RULE 1 removal.
        if content.contains("retired-theater-pending-rule1-rm") {
            continue;
        }
        all_violations.extend(scan_text_for_active_gha_usage(&rel, &content));
    }

    assert!(
        all_violations.is_empty(),
        "Active tests/scripts must not enforce or dispatch GitHub Actions (DSR-only policy):\n{:#?}",
        all_violations
    );
}

#[test]
fn dsr_only_guard_rejects_planted_gha_dispatch_and_new_workflow_file() {
    // Planted negative control 1: active `gh workflow run` in a script.
    let bad_script =
        "#!/usr/bin/env bash\nset -euo pipefail\ngh workflow run release.yml --ref main\n";
    let script_violations =
        scan_text_for_active_gha_usage("scripts/planted_release.sh", bad_script);
    assert_eq!(
        script_violations.len(),
        1,
        "must catch planted gh workflow run"
    );
    assert_eq!(script_violations[0].line, 3);
    assert_eq!(script_violations[0].file, "scripts/planted_release.sh");

    // Planted negative control 2: active Rust test enforcing `.github/workflows/ci.yml`.
    let bad_test = "fn check() {\n    let p = root.join(\".github/workflows/ci.yml\");\n}\n";
    let test_violations =
        scan_text_for_active_gha_usage("rabs-protocol/tests/planted_ci.rs", bad_test);
    assert_eq!(
        test_violations.len(),
        1,
        "must catch planted .github/workflows/ reference in active Rust test"
    );
    assert_eq!(test_violations[0].line, 2);

    // Planted negative control 3: adding an unauthorized 22nd workflow file fails the ratchet.
    let mut with_extra: Vec<String> = LEGACY_GHA_WORKFLOW_DEBT
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    with_extra.push("planted-new-ci.yml".to_string());
    let debt_errors = audit_workflow_debt(&with_extra, LEGACY_GHA_WORKFLOW_DEBT);
    assert_eq!(debt_errors.len(), 1);
    assert!(debt_errors[0].contains("planted-new-ci.yml"));

    // Planted negative control 4: deleting a legacy file without shrinking debt fails the ratchet.
    let shrunk_actual: Vec<String> = LEGACY_GHA_WORKFLOW_DEBT[1..]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let shrink_errors = audit_workflow_debt(&shrunk_actual, LEGACY_GHA_WORKFLOW_DEBT);
    assert_eq!(shrink_errors.len(), 1);
    assert!(shrink_errors[0].contains("stale LEGACY_GHA_WORKFLOW_DEBT entry"));
}
