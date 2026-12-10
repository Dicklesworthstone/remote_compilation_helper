//! Supply-chain / dependency budget gates for the RABS crates (bead A012).
//!
//! Every RABS crate carries an explicit **direct runtime dependency
//! budget**. Growth is cheap to type and expensive to own — each new
//! dependency widens the audit surface, the startup cost (fatal for tiny
//! wrappers, risk R100), and the supply-chain exposure — so exceeding a
//! budget must be a reviewed decision (bump the budget in the same change,
//! with justification), never an accident.
//!
//! Also enforced here: the license posture — every `rabs-*` crate stays
//! `publish = false` until the A016 license-metadata correction ships, so
//! no crate can be published with the workspace's currently misleading
//! plain-MIT metadata (risk R72).
//!
//! Scope note (honest boundary): these are DIRECT-dependency budgets from
//! parsed manifests, including all target-specific declarations. The union
//! counts a dependency name once across platforms, but distinct renamed
//! packages remain separate edges. Dev/build dependencies do not count.
//! The transitive-cone inventory (cargo-tree based,
//! per critical binary) needs CI plumbing and lands when the rabs CI job is
//! wired; until then the A002 direction gate + these budgets bound what a
//! direct edge can pull in.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// (crate, max direct runtime deps, current-baseline rationale)
const BUDGETS: &[(&str, usize, &str)] = &[
    ("rabs-protocol", 0, "schemas only; zero deps by design"),
    ("rabs-action", 1, "rabs-protocol only (pure state machines)"),
    (
        "rabs-key",
        2,
        "rabs-protocol + a reviewed pure digest crate (F034)",
    ),
    ("rabs-scheduler", 1, "rabs-protocol only (pure policy)"),
    (
        "rabs-cas",
        7,
        "protocol + rusqlite/fsqlite differential store pair + sha2 \
         (authoritative digests) + blake3 (H002 LOCAL fingerprints only, \
         workspace-reviewed, structurally excluded from TypedDigest) + \
         rabs-key (H039: publication admission reuses F035's one \
         bundle-root implementation; pure sibling, protocol-only deps) + \
         rustix (H017: safe FICLONE, anonymous probes, and atomic no-clobber \
         output publication on Linux/macOS without unsafe code; K004 mtime \
         preservation uses std::fs::File::set_modified with no filetime crate; \
         fsqlite is optional behind feature = \"fsqlite\")",
    ),
    (
        "rabs-sandbox",
        8,
        "protocol + memchr (bounded output/path scanning) + object (bounded \
         native archive/ELF payload validation) + serde/serde_json (canonical \
         sandbox and request-profile serialization) + sha2 (snapshot and input \
         digests) + tempfile (sandbox staging scratch) + rustix (Unix \
         descriptor-relative ownership and EUID checks without unsafe code)",
    ),
    (
        "rabs-wrap",
        3,
        "protocol + nix (Unix peer credentials, effective-user executable \
         checks, and PGID-0-safe process-group observation) + signal-hook \
         (restore terminal signal defaults including SIGPIPE without unsafe \
         code); no serde or async runtime",
    ),
    (
        "rabs-replay",
        2,
        "protocol + serde_json (B005 harness: reads the B002 NDJSON \
         corpus and emits the divergence corpus; process effects are \
         its purpose)",
    ),
    (
        "rabs-cli",
        9,
        "protocol build identity + serde/serde_json for bounded recovery records \
         + sha2 for exact saved-request identity + rustix for retained descriptors \
         and sealed native handoff + rabs-sandbox for the canonical Cargo command, \
         selection and stdin contract + tempfile for private retained operation \
         profiles + optional flate2/tar for the native installer feature's \
         bounded flat release archives (absent from default launcher builds); \
         no daemon or async runtime dependency",
    ),
    (
        "rabs-asupersync",
        5,
        "asupersync + rabs-protocol + rabs-action (adapter over action state \
         machines) + rustls (explicit ring/std crypto provider selection for \
         mTLS when workspace features unify aws-lc-rs) + rustix (Unix process \
         signaling/identity without unsafe code)",
    ),
    (
        "rabsd",
        17,
        "composes the domain crates (rabs-protocol, rabs-action, rabs-key, \
         rabs-cas, rabs-sandbox, rabs-scheduler) + the asupersync runtime \
         adapter (rabs-asupersync + asupersync) + configuration/wire surfaces \
         (serde, serde_json, toml, sha2) + source/artifact delivery archives \
         (flate2, tar, tempfile) + Unix signal/descriptor handling \
         (signal-hook, rustix)",
    ),
    (
        "rabs-wkr",
        12,
        "composes execution-relevant domain crates (rabs-protocol, rabs-key, \
         rabs-cas, rabs-sandbox) + runtime (rabs-asupersync + asupersync) + \
         wire/config/staging (sha2, serde_json, toml, tempfile) + Linux \
         Cargo-root helper process/cgroup/signal control (rustix, signal-hook); \
         unused rabs-action removed",
    ),
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn manifest_of(krate: &str) -> String {
    let path = workspace_root().join(krate).join("Cargo.toml");
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn runtime_dep_count(manifest: &str, workspace: &toml::Value) -> usize {
    let manifest: toml::Value = toml::from_str(manifest).expect("valid Cargo manifest");
    let mut edges = BTreeSet::new();
    let mut tables = vec![&manifest];
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        tables.extend(targets.values());
    }
    for table in tables {
        if let Some(deps) = table.get("dependencies").and_then(toml::Value::as_table) {
            for (name, specification) in deps {
                let specification = if specification
                    .get("workspace")
                    .and_then(toml::Value::as_bool)
                    == Some(true)
                {
                    workspace
                        .get("workspace")
                        .and_then(|workspace| workspace.get("dependencies"))
                        .and_then(|deps| deps.get(name))
                        .expect("inherited dependency must exist in the workspace")
                } else {
                    specification
                };
                let package = specification
                    .get("package")
                    .and_then(toml::Value::as_str)
                    .unwrap_or(name);
                edges.insert((name.clone(), package.to_owned()));
            }
        }
    }
    edges.len()
}

#[test]
fn direct_dependency_budgets_hold() {
    let workspace: toml::Value = toml::from_str(
        &fs::read_to_string(workspace_root().join("Cargo.toml")).expect("read workspace manifest"),
    )
    .expect("valid workspace manifest");
    let mut violations = Vec::new();
    for (krate, budget, rationale) in BUDGETS {
        let count = runtime_dep_count(&manifest_of(krate), &workspace);
        if count > *budget {
            violations.push(format!(
                "`{krate}`: {count} direct runtime deps > budget {budget} ({rationale})"
            ));
        }
    }
    assert!(
        violations.is_empty(),
        "dependency budgets exceeded (A012; changes require review):\n{}",
        violations.join("\n"),
    );
}

#[test]
fn budgets_include_platform_edges_without_counting_development_or_multiline_fields() {
    let sample = r#"
[dependencies]
shared = { version = "1", features = [
    "one",
    "two",
] }
[target.'cfg(unix)'.dependencies]
shared = { workspace = true }
[target.'cfg(windows)'.dependencies.hidden]
package = "platform-runtime"
version = "1"
[target.'cfg(unix)'.dependencies.hidden]
package = "other-runtime"
version = "1"
[dev-dependencies]
test-only = "1"
[build-dependencies]
build-only = "1"
[target.'cfg(unix)'.dev-dependencies]
platform-test-only = "1"
"#;
    let workspace = toml::from_str("[workspace.dependencies]\nshared = '1'").unwrap();
    assert_eq!(runtime_dep_count(sample, &workspace), 3);
}

#[test]
fn budgets_cover_every_rabs_crate_in_the_workspace() {
    // A new rabs-* crate must get a budget in the same change that adds it.
    let root_manifest =
        fs::read_to_string(workspace_root().join("Cargo.toml")).expect("read workspace Cargo.toml");
    for raw in root_manifest.lines() {
        let line = raw.trim().trim_matches(',').trim_matches('"');
        if (line.starts_with("rabs-") || line == "rabsd")
            && !raw.trim_start().starts_with('#')
            && !BUDGETS.iter().any(|(k, _, _)| *k == line)
        {
            panic!(
                "workspace member `{line}` has no dependency budget; add one \
                 to rabs-protocol/tests/dependency_budget.rs (bead A012)"
            );
        }
    }
}

/// The rabs crates the published `rch` links against. crates.io requires them
/// to be published too (they have been since 2.1.0); every other rabs crate
/// is experimental and stays unpublishable.
const PUBLISHED_RABS_LIBRARIES: &[&str] = &["rabs-protocol", "rabs-key", "rabs-cas"];

#[test]
fn only_rch_library_dependencies_among_rabs_crates_are_publishable() {
    // Risk R72 (plain-MIT metadata contradicting the rider LICENSE) was
    // closed by A016, and tests/license_metadata.rs now enforces it for every
    // crate, including that each publishable crate ships the LICENSE text.
    for (krate, _, _) in BUDGETS {
        let unpublishable = manifest_of(krate).contains("publish = false");
        if PUBLISHED_RABS_LIBRARIES.contains(krate) {
            assert!(
                !unpublishable,
                "`{krate}` is a dependency of the published rch and must stay publishable"
            );
        } else {
            assert!(
                unpublishable,
                "`{krate}` is experimental RABS and must declare publish = false"
            );
        }
    }
}

fn crate_binary_targets(root: &Path, krate: &str) -> BTreeSet<String> {
    let crate_dir = root.join(krate);
    let manifest_path = crate_dir.join("Cargo.toml");
    let manifest: toml::Value = toml::from_str(
        &fs::read_to_string(&manifest_path)
            .unwrap_or_else(|e| panic!("read {}: {e}", manifest_path.display())),
    )
    .expect("valid crate Cargo.toml");

    let mut bins = BTreeSet::new();
    if let Some(entries) = manifest.get("bin").and_then(toml::Value::as_array) {
        for entry in entries {
            if let Some(name) = entry.get("name").and_then(toml::Value::as_str) {
                bins.insert(name.to_owned());
            }
        }
    }
    if crate_dir.join("src/main.rs").is_file() {
        let pkg_name = manifest
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
            .unwrap_or(krate);
        bins.insert(pkg_name.to_owned());
    }
    if let Ok(entries) = fs::read_dir(crate_dir.join("src/bin")) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file()
                && path.extension().and_then(|s| s.to_str()) == Some("rs")
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            {
                bins.insert(stem.to_owned());
            } else if path.is_dir()
                && path.join("main.rs").is_file()
                && let Some(name) = path.file_name().and_then(|s| s.to_str())
            {
                bins.insert(name.to_owned());
            }
        }
    }
    bins
}

fn validate_dsr_profile_build_command(
    root: &Path,
    profile_name: &str,
    declared_binaries: &BTreeSet<String>,
    build_command: &str,
) -> Result<(), String> {
    // Strip line continuations so tokens parse cleanly across multiline commands.
    let collapsed = build_command.replace("\\\n", " ");
    let tokens: Vec<&str> = collapsed.split_whitespace().collect();

    let mut current_pkg: Option<&str> = None;
    let mut built_bins = BTreeSet::new();
    let mut i = 0;
    while i < tokens.len() {
        match tokens[i] {
            "-p" | "--package" => {
                let pkg = tokens
                    .get(i + 1)
                    .ok_or_else(|| format!("{profile_name}: dangling -p flag"))?;
                current_pkg = Some(pkg);
                i += 2;
            }
            "--bin" => {
                let bin = tokens
                    .get(i + 1)
                    .ok_or_else(|| format!("{profile_name}: dangling --bin flag"))?;
                let pkg = current_pkg.ok_or_else(|| {
                    format!("{profile_name}: --bin {bin} appears before any -p <package>")
                })?;
                let actual = crate_binary_targets(root, pkg);
                if !actual.contains(*bin) {
                    return Err(format!(
                        "{profile_name}: --bin `{bin}` is listed under `-p {pkg}`, \
                         which only owns {actual:?}"
                    ));
                }
                built_bins.insert((*bin).to_owned());
                i += 2;
            }
            _ => i += 1,
        }
    }

    if &built_bins != declared_binaries {
        return Err(format!(
            "{profile_name}: build_command binaries {built_bins:?} do not match \
             declared binaries {declared_binaries:?}"
        ));
    }
    Ok(())
}

#[test]
fn dsr_split_profile_recipe_matches_workspace_binary_ownership() {
    let root = workspace_root();
    let recipe_path = root.join("packaging/rabs/dsr-split-profile.toml");
    let recipe: toml::Value = toml::from_str(
        &fs::read_to_string(&recipe_path)
            .unwrap_or_else(|e| panic!("read {}: {e}", recipe_path.display())),
    )
    .expect("valid dsr-split-profile.toml");

    let profiles = recipe
        .get("profiles")
        .and_then(toml::Value::as_table)
        .expect("[profiles] table in dsr-split-profile.toml");
    assert!(
        profiles.contains_key("wrapper_release") && profiles.contains_key("daemon_release"),
        "expected both wrapper_release and daemon_release profiles"
    );

    for (profile_name, table) in profiles {
        let declared: BTreeSet<String> = table
            .get("binaries")
            .and_then(toml::Value::as_array)
            .unwrap_or_else(|| panic!("{profile_name}: missing binaries array"))
            .iter()
            .map(|v| v.as_str().expect("binary string").to_owned())
            .collect();
        let build_command = table
            .get("build_command")
            .and_then(toml::Value::as_str)
            .unwrap_or_else(|| panic!("{profile_name}: missing build_command"));

        validate_dsr_profile_build_command(&root, profile_name, &declared, build_command)
            .unwrap_or_else(|err| panic!("invalid DSR split-profile recipe: {err}"));
    }
}

#[test]
fn dsr_split_profile_validator_rejects_mismatched_package_bin() {
    let root = workspace_root();
    let declared: BTreeSet<String> = ["rabsd", "rabs-wkr", "rabs-cargo-root", "rabs-delivery-cas"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    // Exact regression from bd-5ogau: rabs-cargo-root and rabs-delivery-cas placed under -p rabs-cli.
    let broken = r#"
cargo build --profile daemon-release \
  -p rabsd --bin rabsd \
  -p rabs-wkr --bin rabs-wkr \
  -p rabs-cli --bin rabs-cargo-root --bin rabs-delivery-cas
"#;
    let err = validate_dsr_profile_build_command(&root, "daemon_release", &declared, broken)
        .expect_err("must reject binaries assigned to the wrong crate");
    assert!(
        err.contains("rabs-cargo-root") && err.contains("rabs-cli"),
        "unexpected error message: {err}"
    );
}
