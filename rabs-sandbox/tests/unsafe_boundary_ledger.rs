//! Unsafe-boundary ledger currency check (bead A011).
//!
//! `docs/rabs-unsafe-boundary-ledger.md` must gain an entry in the SAME
//! change that introduces or modifies a privileged helper. This test makes
//! the ledger's existence and structure non-optional, and fails when a
//! known privileged-helper location appears without the ledger naming it.
//!
//! The helper-location list below is the enforcement seam: beads D003/D013/
//! E005/E017 must extend it as they add real helpers (the ledger doc's
//! "expected entrants" table mirrors it).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn ledger() -> String {
    let path = workspace_root().join("docs/rabs-unsafe-boundary-ledger.md");
    fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("unsafe-boundary ledger missing at {}: {e}", path.display()))
}

/// Directories that, if they ever exist, contain privileged helpers and
/// therefore REQUIRE a ledger entry naming them. Extend in the same change
/// that creates the directory.
const PRIVILEGED_HELPER_DIRS: &[&str] = &[
    "rabs-sandbox/helpers",
    "rabs-sandbox/privileged",
    "rabs-helpers",
];

/// Parse all workspace member directories from root `Cargo.toml`.
fn parse_workspace_members(manifest_text: &str) -> Vec<String> {
    let mut in_workspace = false;
    let mut in_members = false;
    let mut members = Vec::new();

    for raw_line in manifest_text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            in_workspace = line == "[workspace]";
            in_members = false;
            continue;
        }
        if !in_workspace {
            continue;
        }
        if let Some(rest) = line.strip_prefix("members")
            && let Some((_, after_eq)) = rest.split_once('=')
        {
            in_members = true;
            extract_quoted_items(after_eq, &mut members);
            if after_eq.contains(']') {
                in_members = false;
            }
            continue;
        }
        if in_members {
            extract_quoted_items(line, &mut members);
            if line.contains(']') {
                in_members = false;
            }
        }
    }

    members
}

fn extract_quoted_items(segment: &str, out: &mut Vec<String>) {
    let mut rest = segment;
    while let Some((_, after_open)) = rest.split_once('"') {
        let Some((item, after_close)) = after_open.split_once('"') else {
            break;
        };
        out.push(item.to_string());
        rest = after_close;
    }
}

fn discover_rabs_workspace_crates(root: &Path) -> Vec<String> {
    let manifest_text = fs::read_to_string(root.join("Cargo.toml"))
        .unwrap_or_else(|e| panic!("read workspace Cargo.toml: {e}"));
    parse_workspace_members(&manifest_text)
        .into_iter()
        .filter(|member| member == "rabsd" || member.starts_with("rabs-"))
        .collect()
}

fn check_manifests_forbid_unsafe(manifests: &[(&str, &str)]) -> Result<(), Vec<String>> {
    let mut offenders = Vec::new();
    for (krate, manifest) in manifests {
        if !manifest.contains(r#"unsafe_code = "forbid""#) {
            offenders.push((*krate).to_string());
        }
    }
    if offenders.is_empty() {
        Ok(())
    } else {
        Err(offenders)
    }
}

/// Collect all binary target names declared across workspace crates (explicit
/// `[[bin]] name = "..."` entries plus implicit `src/main.rs` package binaries).
fn discover_workspace_binary_targets(root: &Path) -> BTreeSet<String> {
    let manifest_text = fs::read_to_string(root.join("Cargo.toml"))
        .unwrap_or_else(|e| panic!("read workspace Cargo.toml: {e}"));
    let mut bins = BTreeSet::new();

    for member in parse_workspace_members(&manifest_text) {
        let member_dir = root.join(&member);
        let Ok(cargo_toml) = fs::read_to_string(member_dir.join("Cargo.toml")) else {
            continue;
        };
        let mut package_name: Option<String> = None;
        let mut section = "";
        let mut has_explicit_bin = false;

        for raw_line in cargo_toml.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') {
                section = line;
                if section == "[[bin]]" {
                    has_explicit_bin = true;
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("name")
                && let Some((_, value)) = rest.split_once('=')
            {
                let mut extracted = Vec::new();
                extract_quoted_items(value, &mut extracted);
                if let Some(name) = extracted.into_iter().next() {
                    if section == "[package]" {
                        package_name = Some(name);
                    } else if section == "[[bin]]" {
                        bins.insert(name);
                    }
                }
            }
        }

        if !has_explicit_bin
            && member_dir.join("src/main.rs").exists()
            && let Some(pkg) = package_name
        {
            bins.insert(pkg);
        }
    }

    bins
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LedgerEntry {
    binary_name: String,
    status_line: String,
    is_implemented: bool,
}

fn parse_ledger_entries(ledger_text: &str) -> Result<Vec<LedgerEntry>, Vec<String>> {
    let mut entries = Vec::new();
    let mut errors = Vec::new();
    let mut current_binary: Option<String> = None;
    let mut current_status: Option<String> = None;

    let flush = |binary: Option<String>,
                 status: Option<String>,
                 entries: &mut Vec<LedgerEntry>,
                 errors: &mut Vec<String>| {
        if let Some(bin) = binary {
            match status {
                Some(status_line) => {
                    let upper = status_line.to_ascii_uppercase();
                    let is_not_implemented = upper.contains("NOT_IMPLEMENTED")
                        || upper.contains("NOT IMPLEMENTED")
                        || upper.contains("DESIGNED");
                    let claims_implemented =
                        upper.contains("IMPLEMENTED") || upper.contains("SHIPPED");
                    if !claims_implemented && !is_not_implemented {
                        errors.push(format!(
                            "ledger entry `{bin}` has unrecognized Status line: `{status_line}`"
                        ));
                    } else {
                        entries.push(LedgerEntry {
                            binary_name: bin,
                            status_line,
                            is_implemented: claims_implemented && !is_not_implemented,
                        });
                    }
                }
                None => {
                    errors.push(format!(
                        "ledger entry `{bin}` is missing a `- **Status**:` field"
                    ));
                }
            }
        }
    };

    for raw_line in ledger_text.lines() {
        let line = raw_line.trim();
        if let Some(after_h3) = line.strip_prefix("### ") {
            // Numbered entry headings have the form: `### 1. \`binary-name\` (...)`
            let mut chars = after_h3.chars().peekable();
            let mut saw_digit = false;
            while chars.peek().is_some_and(char::is_ascii_digit) {
                saw_digit = true;
                chars.next();
            }
            if saw_digit && chars.next() == Some('.') {
                flush(
                    current_binary.take(),
                    current_status.take(),
                    &mut entries,
                    &mut errors,
                );
                let rest: String = chars.collect();
                if let Some((_, after_tick)) = rest.split_once('`')
                    && let Some((name, _)) = after_tick.split_once('`')
                {
                    current_binary = Some(name.to_string());
                } else {
                    errors.push(format!(
                        "numbered ledger entry heading missing backticked binary name: `{line}`"
                    ));
                }
            } else if current_binary.is_some() {
                flush(
                    current_binary.take(),
                    current_status.take(),
                    &mut entries,
                    &mut errors,
                );
            }
        } else if line.starts_with("## ") && current_binary.is_some() {
            flush(
                current_binary.take(),
                current_status.take(),
                &mut entries,
                &mut errors,
            );
        } else if current_binary.is_some()
            && let Some(status) = line.strip_prefix("- **Status**:")
        {
            current_status = Some(status.trim().to_string());
        }
    }

    flush(current_binary, current_status, &mut entries, &mut errors);

    if errors.is_empty() {
        Ok(entries)
    } else {
        Err(errors)
    }
}

fn verify_implemented_entries_exist(
    ledger_text: &str,
    workspace_bins: &BTreeSet<String>,
) -> Result<Vec<LedgerEntry>, Vec<String>> {
    let entries = parse_ledger_entries(ledger_text)?;
    let mut errors = Vec::new();
    for entry in &entries {
        if entry.is_implemented && !workspace_bins.contains(&entry.binary_name) {
            errors.push(format!(
                "ledger entry `{}` is marked IMPLEMENTED (`{}`) but no matching binary target exists in workspace",
                entry.binary_name, entry.status_line
            ));
        }
    }
    if errors.is_empty() {
        Ok(entries)
    } else {
        Err(errors)
    }
}

#[test]
fn ledger_exists_with_required_structure() {
    let text = ledger();
    for required in [
        "## Entry contract",
        "Status",
        "Protocol bounds",
        "Blast radius",
        "Fuzz status",
        "Deletion condition",
        "## Entries",
        "## Change log",
    ] {
        assert!(
            text.contains(required),
            "ledger is missing required section/field marker: {required}"
        );
    }
}

#[test]
fn ledger_is_current() {
    let text = ledger();
    for dir in PRIVILEGED_HELPER_DIRS {
        let path = workspace_root().join(dir);
        if path.exists() {
            assert!(
                text.contains(dir),
                "privileged helper location `{dir}` exists but the \
                 unsafe-boundary ledger has no entry naming it; add the \
                 six-field entry in the SAME change (bead A011)"
            );
        }
    }
}

#[test]
fn all_rabs_workspace_crates_forbid_unsafe_code() {
    // Dynamically discover EVERY `rabs-*` and `rabsd` member from root
    // Cargo.toml so no new crate (like rabs-wrap, rabs-cli, rabs-replay) can
    // slip outside the unsafe_code = "forbid" guard.
    let root = workspace_root();
    let rabs_crates = discover_rabs_workspace_crates(&root);
    assert!(
        rabs_crates.len() >= 12,
        "expected at least 12 RABS crates in workspace Cargo.toml, found {}: {rabs_crates:?}",
        rabs_crates.len()
    );
    for required in ["rabs-wrap", "rabs-cli", "rabs-replay"] {
        assert!(
            rabs_crates.iter().any(|c| c == required),
            "expected `{required}` to be covered by workspace RABS discovery: {rabs_crates:?}"
        );
    }

    let loaded: Vec<(String, String)> = rabs_crates
        .iter()
        .map(|krate| {
            let manifest = fs::read_to_string(root.join(krate).join("Cargo.toml"))
                .unwrap_or_else(|e| panic!("read {krate}/Cargo.toml: {e}"));
            (krate.clone(), manifest)
        })
        .collect();
    let refs: Vec<(&str, &str)> = loaded
        .iter()
        .map(|(k, m)| (k.as_str(), m.as_str()))
        .collect();

    if let Err(offenders) = check_manifests_forbid_unsafe(&refs) {
        panic!(
            "RABS crates missing `unsafe_code = \"forbid\"`: {offenders:?}; \
             privileged operations must live in ledgered helper binaries, not in libraries"
        );
    }
}

#[test]
fn implemented_ledger_entries_match_real_workspace_binaries() {
    let root = workspace_root();
    let workspace_bins = discover_workspace_binary_targets(&root);
    let text = ledger();

    let entries = verify_implemented_entries_exist(&text, &workspace_bins).unwrap_or_else(|errs| {
        panic!(
            "unsafe-boundary ledger validation failed:\n{}",
            errs.join("\n")
        )
    });

    assert!(
        !entries.is_empty(),
        "expected ledger to contain documented entries"
    );

    // Neither macOS helper binary exists in-tree today, so neither may be
    // marked IMPLEMENTED unless a real workspace binary target is added.
    for phantom in ["rabs-macos-root-helper", "rabs-macos-es-observer"] {
        let entry = entries
            .iter()
            .find(|e| e.binary_name == phantom)
            .unwrap_or_else(|| panic!("expected ledger entry for `{phantom}`"));
        if !workspace_bins.contains(phantom) {
            assert!(
                !entry.is_implemented,
                "`{phantom}` has no workspace binary target and must be marked DESIGNED / NOT_IMPLEMENTED"
            );
        }
    }
}

#[test]
fn planted_missing_forbid_unsafe_crate_is_caught() {
    let synthetic = [
        ("rabs-good", "[lints.rust]\nunsafe_code = \"forbid\"\n"),
        ("rabs-bad", "[lints.rust]\nunsafe_code = \"deny\"\n"),
    ];
    let err = check_manifests_forbid_unsafe(&synthetic)
        .expect_err("guard must fail when a RABS crate omits unsafe_code = \"forbid\"");
    assert_eq!(err, vec!["rabs-bad".to_string()]);
}

#[test]
fn planted_phantom_implemented_helper_is_caught() {
    let synthetic_ledger = "\
## Entries

### 1. `rabs-macos-root-helper` (Bead D013)

- **Status**: `SHIPPED / IMPLEMENTED`
- **What boundary it crosses**: Root privilege.
";
    let empty_bins = BTreeSet::new();
    let err = verify_implemented_entries_exist(synthetic_ledger, &empty_bins)
        .expect_err("guard must reject a phantom helper marked IMPLEMENTED");
    assert!(
        err.iter()
            .any(|msg| msg.contains("rabs-macos-root-helper") && msg.contains("IMPLEMENTED")),
        "expected phantom helper name in error, got: {err:?}"
    );
}
