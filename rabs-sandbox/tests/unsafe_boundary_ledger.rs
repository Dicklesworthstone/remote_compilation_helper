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

fn strip_toml_comment(raw_line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in raw_line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return &raw_line[..idx],
            _ => {}
        }
    }
    raw_line
}

fn manifest_section_forbids_unsafe(manifest: &str, target_section: &str) -> bool {
    let mut section = "";
    for raw_line in manifest.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = line;
            continue;
        }
        if section != target_section {
            continue;
        }
        if let Some((key, val)) = line.split_once('=')
            && key.trim() == "unsafe_code"
        {
            let value = val.trim();
            if value == "\"forbid\"" || value == "'forbid'" {
                return true;
            }
            // Support inline table form: `unsafe_code = { level = "forbid", priority = -1 }`
            if value.starts_with('{') && value.ends_with('}') {
                let inner = &value[1..value.len() - 1];
                for pair in inner.split(',') {
                    if let Some((k, v)) = pair.split_once('=')
                        && k.trim() == "level"
                        && matches!(v.trim(), "\"forbid\"" | "'forbid'")
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn manifest_inherits_workspace_lints(manifest: &str) -> bool {
    let mut section = "";
    for raw_line in manifest.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = line;
            continue;
        }
        if section == "[lints]"
            && let Some((key, val)) = line.split_once('=')
            && key.trim() == "workspace"
            && val.trim() == "true"
        {
            return true;
        }
    }
    false
}

fn check_manifests_forbid_unsafe(
    manifests: &[(&str, &str)],
    workspace_forbids_unsafe: bool,
) -> Result<(), Vec<String>> {
    let mut offenders = Vec::new();
    for (krate, manifest) in manifests {
        let forbids_directly = manifest_section_forbids_unsafe(manifest, "[lints.rust]");
        let forbids_via_workspace =
            workspace_forbids_unsafe && manifest_inherits_workspace_lints(manifest);
        if !forbids_directly && !forbids_via_workspace {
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
/// `[[bin]] name = "..."` entries plus Cargo's implicit `src/main.rs`,
/// `src/bin/*.rs`, and `src/bin/*/main.rs` targets unless `autobins = false`).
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
        let mut autobins = true;

        for raw_line in cargo_toml.lines() {
            let line = strip_toml_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') {
                section = line;
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                let key = key.trim();
                if section == "[package]" && key == "autobins" && value.trim() == "false" {
                    autobins = false;
                } else if key == "name" {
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
        }

        if autobins {
            if member_dir.join("src/main.rs").is_file()
                && let Some(pkg) = package_name
            {
                bins.insert(pkg);
            }
            let src_bin = member_dir.join("src/bin");
            if let Ok(entries) = fs::read_dir(&src_bin) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_file()
                        && path.extension().and_then(|e| e.to_str()) == Some("rs")
                        && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                    {
                        bins.insert(stem.to_string());
                    } else if path.is_dir()
                        && path.join("main.rs").is_file()
                        && let Some(dir_name) = path.file_name().and_then(|s| s.to_str())
                    {
                        bins.insert(dir_name.to_string());
                    }
                }
            }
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

fn classify_ledger_status(status_line: &str) -> Result<bool, String> {
    // Prefer the leading backticked status token (e.g. `` `SHIPPED / IMPLEMENTED` — ... ``)
    // so prose notes like "(originally designed in ...)" can never mask a SHIPPED claim.
    let token = if let Some(after_open) = status_line.trim_start().strip_prefix('`') {
        let Some((inside, _)) = after_open.split_once('`') else {
            return Err(format!("unclosed backtick in Status line: `{status_line}`"));
        };
        inside.trim()
    } else {
        status_line
            .split(['—', '(', ';'])
            .next()
            .unwrap_or(status_line)
            .split("--")
            .next()
            .unwrap_or(status_line)
            .trim()
    };

    let normalized = token.to_ascii_uppercase();
    match normalized.as_str() {
        "SHIPPED / IMPLEMENTED" | "SHIPPED" | "IMPLEMENTED" => Ok(true),
        "DESIGNED / NOT_IMPLEMENTED"
        | "DESIGNED / NOT IMPLEMENTED"
        | "DESIGNED"
        | "NOT_IMPLEMENTED"
        | "NOT IMPLEMENTED" => Ok(false),
        _ => Err(format!(
            "unrecognized or ambiguous Status token `{token}` in `{status_line}`"
        )),
    }
}

fn parse_ledger_entries(ledger_text: &str) -> Result<Vec<LedgerEntry>, Vec<String>> {
    let mut entries = Vec::new();
    let mut errors = Vec::new();
    let mut in_entries_section = false;
    let mut current_binary: Option<String> = None;
    let mut current_status: Option<String> = None;

    let flush = |binary: Option<String>,
                 status: Option<String>,
                 entries: &mut Vec<LedgerEntry>,
                 errors: &mut Vec<String>| {
        if let Some(bin) = binary {
            match status {
                Some(status_line) => match classify_ledger_status(&status_line) {
                    Ok(is_implemented) => {
                        entries.push(LedgerEntry {
                            binary_name: bin,
                            status_line,
                            is_implemented,
                        });
                    }
                    Err(err) => {
                        errors.push(format!("ledger entry `{bin}`: {err}"));
                    }
                },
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
        if line.starts_with("## ") {
            flush(
                current_binary.take(),
                current_status.take(),
                &mut entries,
                &mut errors,
            );
            in_entries_section = line == "## Entries";
            continue;
        }
        if !in_entries_section {
            continue;
        }
        if let Some(after_h3) = line.strip_prefix("### ") {
            // Match either numbered (`### 1. \`binary-name\` ...`) or unnumbered
            // (`### \`binary-name\` ...`) entry headings inside `## Entries`.
            let mut chars = after_h3.chars().peekable();
            let mut saw_digit = false;
            while chars.peek().is_some_and(char::is_ascii_digit) {
                saw_digit = true;
                chars.next();
            }
            let is_numbered = saw_digit && chars.peek() == Some(&'.');
            let is_unnumbered_binary = after_h3.starts_with('`');

            if is_numbered || is_unnumbered_binary {
                flush(
                    current_binary.take(),
                    current_status.take(),
                    &mut entries,
                    &mut errors,
                );
                let rest: String = if is_numbered {
                    chars.next();
                    chars.collect()
                } else {
                    after_h3.to_string()
                };
                if let Some((_, after_tick)) = rest.split_once('`')
                    && let Some((name, _)) = after_tick.split_once('`')
                    && !name.trim().is_empty()
                {
                    current_binary = Some(name.trim().to_string());
                } else {
                    errors.push(format!(
                        "ledger entry heading missing backticked binary name: `{line}`"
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

    let root_manifest = fs::read_to_string(root.join("Cargo.toml"))
        .unwrap_or_else(|e| panic!("read workspace Cargo.toml: {e}"));
    let workspace_forbids_unsafe =
        manifest_section_forbids_unsafe(&root_manifest, "[workspace.lints.rust]");

    if let Err(offenders) = check_manifests_forbid_unsafe(&refs, workspace_forbids_unsafe) {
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
        (
            "rabs-inline",
            "[lints.rust]\nunsafe_code = { level = \"forbid\", priority = -1 }\n",
        ),
        ("rabs-bad-deny", "[lints.rust]\nunsafe_code = \"deny\"\n"),
        (
            "rabs-bad-commented",
            "[lints.rust]\n# unsafe_code = \"forbid\"\n",
        ),
        (
            "rabs-bad-wrong-section",
            "[package]\nunsafe_code = \"forbid\"\n",
        ),
    ];
    let err = check_manifests_forbid_unsafe(&synthetic, false)
        .expect_err("guard must fail when a RABS crate omits active [lints.rust] forbid");
    assert_eq!(
        err,
        vec![
            "rabs-bad-deny".to_string(),
            "rabs-bad-commented".to_string(),
            "rabs-bad-wrong-section".to_string(),
        ]
    );
}

#[test]
fn planted_phantom_implemented_helper_is_caught() {
    let synthetic_ledger = "\
## Entries

### 1. `rabs-macos-root-helper` (Bead D013)

- **Status**: `SHIPPED / IMPLEMENTED` (originally designed in D013)
- **What boundary it crosses**: Root privilege.

### `rabs-unnumbered-phantom` (Extra helper)

- **Status**: `IMPLEMENTED`
";
    let empty_bins = BTreeSet::new();
    let err = verify_implemented_entries_exist(synthetic_ledger, &empty_bins)
        .expect_err("guard must reject phantom helpers marked IMPLEMENTED even with prose");
    assert!(
        err.iter()
            .any(|msg| msg.contains("rabs-macos-root-helper") && msg.contains("IMPLEMENTED")),
        "expected numbered phantom helper in error, got: {err:?}"
    );
    assert!(
        err.iter()
            .any(|msg| msg.contains("rabs-unnumbered-phantom") && msg.contains("IMPLEMENTED")),
        "expected unnumbered phantom helper in error, got: {err:?}"
    );
}
