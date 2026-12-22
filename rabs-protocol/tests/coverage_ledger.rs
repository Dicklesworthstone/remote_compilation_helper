//! Live compiled ATP/RABS coverage ledger gate, controlled 6-case Cargo fixture
//! proof, and legacy-vs-compiled decision-split comparator (bead T001; Asupersync
//! blocker 44.7).
//!
//! Replaces flat top-level source scanning across 7 crates with:
//! 1. Authoritative `cargo metadata --format-version 1 --no-deps` target discovery
//!    across ALL 12 RABS workspace crates (`lib`, `bin`, and integration `test`
//!    targets).
//! 2. Real compiled test binary enumeration (`<exe> --list --format terse` and
//!    `<exe> --list --format terse --ignored`) and execution outcome parsing
//!    separating `discovered`, `runnable`, `ignored_listed`, `executed`, `passed`,
//!    `ignored`, `skipped`, and `failed`, while explicitly flagging `unbuilt` suites.
//! 3. Controlled standalone Cargo package verification covering nested modules,
//!    `#[cfg(feature = "...")]`-disabled tests, `#[ignore]` tests, integration and
//!    binary targets, duplicate test names across modules/targets, and comment-only
//!    / string-literal-only fake `#[test]` snippets, publishing the old-vs-new
//!    `CoverageDecisionSplit` over the exact same revision.
//! 4. Preservation of the existing committed floor in `docs/rabs-coverage-ledger.md`
//!    (zero weakening, zero golden regeneration to silence discrepancies) and
//!    honest standing verification through `generate_release_proof_artifact_bundle`.

use rabs_protocol::coverage_ledger::{
    CargoTargetKind, CargoTargetSpec, CompiledTestArtifact, CoverageDecisionSplit,
    CoverageLedgerReport, ExecutedRequirement, LedgerFloorRow, LegacyCrateScan, SuiteBuildStatus,
    SuiteCoverage, SuiteExecutionOutcome, check_crate_floor, compare_legacy_and_compiled,
    count_real_test_attributes_lexical, evaluate_coverage_report,
    extract_markers_for_compiled_source, markers_in, parse_cargo_metadata_targets,
    parse_cargo_test_no_run_artifacts, parse_committed_floor, parse_libtest_execution_output,
    parse_libtest_terse_list, render_ledger_markdown,
};
use rabs_protocol::incident_bundle::EvidenceStanding;
use rabs_protocol::release_authorization::{
    ReleaseVerdict, generate_release_proof_artifact_bundle,
};
use rabs_protocol::serving::ServingValidity;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

/// The 7 crates originally scanned by the legacy top-level source scanner.
const LEGACY_SEVEN_CRATES: [&str; 7] = [
    "rabs-protocol",
    "rabs-key",
    "rabs-action",
    "rabs-cas",
    "rabs-sandbox",
    "rabs-scheduler",
    "rabs-asupersync",
];

/// Every RABS crate in the workspace (all 12 — enforced against `cargo metadata`).
const ALL_RABS_CRATES: [&str; 12] = [
    "rabs-action",
    "rabs-asupersync",
    "rabs-cas",
    "rabs-cli",
    "rabs-key",
    "rabs-protocol",
    "rabs-replay",
    "rabs-sandbox",
    "rabs-scheduler",
    "rabs-wkr",
    "rabs-wrap",
    "rabsd",
];

const LEDGER_PATH: &str = "docs/rabs-coverage-ledger.md";

static FIXTURE_SEQ: AtomicU64 = AtomicU64::new(0);

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn host_target_triple() -> String {
    if let Ok(t) = std::env::var("TARGET")
        && !t.trim().is_empty()
    {
        return t;
    }
    if let Ok(out) = Command::new("rustc").arg("-vV").output()
        && out.status.success()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            if let Some(host) = line.strip_prefix("host:") {
                let host = host.trim();
                if !host.is_empty() {
                    return host.to_owned();
                }
            }
        }
    }
    format!(
        "{}-unknown-{}",
        std::env::consts::ARCH,
        std::env::consts::OS
    )
}

/// Legacy top-level flat scanner retained solely as the reference baseline for
/// publishing old-vs-new `CoverageDecisionSplit` comparisons over the same revision.
fn scan_crate_legacy(crate_dir: &Path, crate_name: &str) -> LegacyCrateScan {
    let mut tests = 0usize;
    let mut markers = BTreeSet::new();
    for sub in ["src", "tests"] {
        let dir = crate_dir.join(sub);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "rs"))
            .collect();
        paths.sort();
        for path in paths {
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let file_tests = text.matches("#[test]").count();
            if file_tests == 0 {
                continue;
            }
            tests += file_tests;
            markers.extend(markers_in(&text));
        }
    }
    LegacyCrateScan {
        crate_name: crate_name.to_owned(),
        text_test_count: tests,
        markers,
    }
}

/// Query authoritative Cargo testable targets via `cargo metadata --format-version 1 --no-deps`.
fn cargo_metadata_targets(manifest_path: &Path, rabs_only: bool) -> Vec<CargoTargetSpec> {
    let mut cmd = Command::new("cargo");
    cmd.arg("metadata")
        .arg("--format-version")
        .arg("1")
        .arg("--no-deps")
        .arg("--offline")
        .arg("--manifest-path")
        .arg(manifest_path);
    let output = cmd.output().expect("spawn cargo metadata");
    let output = if output.status.success() {
        output
    } else {
        Command::new("cargo")
            .arg("metadata")
            .arg("--format-version")
            .arg("1")
            .arg("--no-deps")
            .arg("--manifest-path")
            .arg(manifest_path)
            .output()
            .expect("spawn cargo metadata fallback")
    };
    assert!(
        output.status.success(),
        "cargo metadata failed for {}: {}",
        manifest_path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 cargo metadata");
    parse_cargo_metadata_targets(&stdout, rabs_only).expect("parse cargo metadata JSON")
}

#[derive(Clone, Copy)]
enum FeatureSelection<'a> {
    Default,
    Named(&'a str),
    All,
}

/// Compile test targets in an isolated target dir and return compiled test executable artifacts.
fn compile_test_artifacts(
    manifest_path: &Path,
    target_dir: &Path,
    packages: &[&str],
    features: FeatureSelection<'_>,
) -> Vec<CompiledTestArtifact> {
    let mut cmd = Command::new("cargo");
    cmd.arg("test")
        .arg("--no-run")
        .arg("--lib")
        .arg("--bins")
        .arg("--tests")
        .arg("--message-format=json")
        .arg("--manifest-path")
        .arg(manifest_path)
        .arg("--target-dir")
        .arg(target_dir)
        .env("CARGO_TARGET_DIR", target_dir)
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .env_remove("RUSTC_WRAPPER");
    for pkg in packages {
        cmd.arg("-p").arg(pkg);
    }
    match features {
        FeatureSelection::Default => {}
        FeatureSelection::Named(feat) if !feat.is_empty() => {
            cmd.arg("--features").arg(feat);
        }
        FeatureSelection::Named(_) => {}
        FeatureSelection::All => {
            cmd.arg("--all-features");
        }
    }
    let output = cmd.output().expect("spawn cargo test --no-run");
    assert!(
        output.status.success(),
        "cargo test --no-run failed for {}:\nstderr:\n{}\nstdout:\n{}",
        manifest_path.display(),
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_cargo_test_no_run_artifacts(&stdout)
}

/// Query one compiled test binary via `--list --format terse` and `--list --format terse --ignored`.
fn list_compiled_binary(exe: &Path) -> Result<(Vec<String>, Vec<String>), String> {
    let all_out = Command::new(exe)
        .arg("--list")
        .arg("--format")
        .arg("terse")
        .output()
        .map_err(|e| format!("spawn {} --list: {e}", exe.display()))?;
    if !all_out.status.success() {
        return Err(format!(
            "{} --list exited {}: {}",
            exe.display(),
            all_out.status,
            String::from_utf8_lossy(&all_out.stderr)
        ));
    }
    let ign_out = Command::new(exe)
        .arg("--list")
        .arg("--format")
        .arg("terse")
        .arg("--ignored")
        .output()
        .map_err(|e| format!("spawn {} --list --ignored: {e}", exe.display()))?;
    if !ign_out.status.success() {
        return Err(format!(
            "{} --list --ignored exited {}: {}",
            exe.display(),
            ign_out.status,
            String::from_utf8_lossy(&ign_out.stderr)
        ));
    }
    let all = parse_libtest_terse_list(&String::from_utf8_lossy(&all_out.stdout));
    let ignored = parse_libtest_terse_list(&String::from_utf8_lossy(&ign_out.stdout));
    Ok((all, ignored))
}

/// Execute a compiled test binary and parse real pass/fail/ignored outcomes.
fn execute_compiled_binary(
    exe: &Path,
    extra_args: &[&str],
    extra_envs: &[(&str, &str)],
) -> (i32, SuiteExecutionOutcome) {
    let mut cmd = Command::new(exe);
    cmd.arg("--test-threads=1");
    for arg in extra_args {
        cmd.arg(arg);
    }
    for (k, v) in extra_envs {
        cmd.env(k, v);
    }
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("execute {}: {e}", exe.display()));
    let code = out.status.code().unwrap_or(-1);
    let outcome = parse_libtest_execution_output(&String::from_utf8_lossy(&out.stdout));
    (code, outcome)
}

/// Match compiled test artifacts back to `cargo metadata` target specs.
fn match_artifact_for_target<'a>(
    target: &CargoTargetSpec,
    artifacts: &'a [CompiledTestArtifact],
) -> Option<&'a CompiledTestArtifact> {
    let target_src = canonical_or_raw(Path::new(&target.src_path));
    artifacts.iter().find(|a| {
        a.target_kind == target.kind
            && a.target_name == target.name
            && (canonical_or_raw(Path::new(&a.src_path)) == target_src
                || a.package_name.as_deref() == Some(target.crate_name.as_str()))
    })
}

fn canonical_or_raw(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Map compiled test module paths back to the exact owning `.rs` files in a Cargo target's
/// module tree, extracting markers ONLY from files that actually own compiled tests.
fn markers_for_compiled_target(
    target: &CargoTargetSpec,
    all_compiled_tests: &[String],
) -> BTreeSet<String> {
    if all_compiled_tests.is_empty() {
        return BTreeSet::new();
    }

    let root_file = PathBuf::from(&target.src_path);
    let Some(root_dir) = root_file.parent() else {
        return BTreeSet::new();
    };

    // Map each owning source file -> short test function names compiled in that file.
    let mut file_to_short_names: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();
    for test_path in all_compiled_tests {
        let segments: Vec<&str> = test_path.split("::").collect();
        let Some(short_name) = segments.last() else {
            continue;
        };
        let mod_segments = &segments[..segments.len().saturating_sub(1)];
        let resolved_files = resolve_owning_source_files(&root_file, root_dir, mod_segments);
        for resolved_file in resolved_files {
            file_to_short_names
                .entry(resolved_file)
                .or_default()
                .insert((*short_name).to_owned());
        }
    }

    let mut markers = BTreeSet::new();
    for (file_path, short_names) in &file_to_short_names {
        let Ok(source) = std::fs::read_to_string(file_path) else {
            continue;
        };
        markers.extend(extract_markers_for_compiled_source(
            &source,
            !short_names.is_empty(),
            short_names,
        ));
    }
    markers
}

/// Resolve the owning `.rs` module file(s) for `mod_segments` under a Cargo target root.
///
/// For example, `nested::deep::tests::nested_probe` resolves `src/nested/deep/tests.rs` if present
/// (along with its immediate parent module `src/nested/deep.rs` / `src/nested/deep/mod.rs` when
/// tests are split into a dedicated `tests.rs` or `*_tests.rs` submodule), else `src/nested/deep.rs`
/// or `src/nested/deep/mod.rs`, falling back to `root_file` for inline modules.
fn resolve_owning_source_files(
    root_file: &Path,
    root_dir: &Path,
    mod_segments: &[&str],
) -> Vec<PathBuf> {
    let stem_dir = root_file
        .file_stem()
        .filter(|s| *s != "lib" && *s != "main" && *s != "mod")
        .map(|s| root_dir.join(s));

    let mut out = Vec::new();
    let mut matched_depth = None;

    for depth in (1..=mod_segments.len()).rev() {
        if let Some(found) =
            lookup_module_file(root_dir, stem_dir.as_deref(), &mod_segments[..depth])
        {
            out.push(found);
            matched_depth = Some(depth);
            break;
        }
    }

    if let Some(depth) = matched_depth {
        let leaf = mod_segments[depth - 1];
        let is_split_test_mod = leaf == "tests"
            || leaf.ends_with("_tests")
            || (depth >= 2 && mod_segments[depth - 2] == "tests");
        if is_split_test_mod && depth >= 2 {
            // Walk up past `tests` container to include the immediate module under test.
            let mut parent_depth = depth - 1;
            if parent_depth >= 1 && mod_segments[parent_depth - 1] == "tests" {
                parent_depth = parent_depth.saturating_sub(1);
            }
            if parent_depth >= 1
                && let Some(parent_file) =
                    lookup_module_file(root_dir, stem_dir.as_deref(), &mod_segments[..parent_depth])
                && !out.contains(&parent_file)
            {
                out.push(parent_file);
            }
        }
    }

    if out.is_empty() {
        out.push(root_file.to_path_buf());
    }
    out
}

fn lookup_module_file(
    root_dir: &Path,
    stem_dir: Option<&Path>,
    prefix: &[&str],
) -> Option<PathBuf> {
    let mut bases = vec![root_dir.to_path_buf()];
    if let Some(sd) = stem_dir {
        bases.push(sd.to_path_buf());
    }
    for base in bases {
        let mut dir = base;
        for seg in &prefix[..prefix.len() - 1] {
            dir = dir.join(seg);
        }
        let last = prefix[prefix.len() - 1];
        let direct = dir.join(format!("{last}.rs"));
        if direct.is_file() {
            return Some(direct);
        }
        let mod_rs = dir.join(last).join("mod.rs");
        if mod_rs.is_file() {
            return Some(mod_rs);
        }
    }
    None
}

/// Discover already-compiled test binaries for workspace targets inside the active Cargo build
/// directory (supports both standard `debug/deps/` and RCH's `debug/build/<pkg>/<hash>/out/`).
fn discover_active_build_test_binaries(targets: &[CargoTargetSpec]) -> BTreeMap<String, PathBuf> {
    let mut found: BTreeMap<String, PathBuf> = BTreeMap::new();
    let Ok(exe) = std::env::current_exe() else {
        return found;
    };
    let Some(profile_dir) = find_profile_build_dir(&exe) else {
        return found;
    };

    // Index candidate executables in `deps/` and `build/<crate>/*/out/`.
    let mut candidates: Vec<(String, PathBuf, std::time::SystemTime)> = Vec::new();
    collect_exe_candidates_in_dir(&profile_dir.join("deps"), &mut candidates);
    if let Ok(crates_dir) = std::fs::read_dir(profile_dir.join("build")) {
        for crate_entry in crates_dir.filter_map(Result::ok) {
            let crate_path = crate_entry.path();
            if !crate_path.is_dir() {
                continue;
            }
            if let Ok(hashes) = std::fs::read_dir(&crate_path) {
                for hash_entry in hashes.filter_map(Result::ok) {
                    let out_dir = hash_entry.path().join("out");
                    if out_dir.is_dir() {
                        collect_exe_candidates_in_dir(&out_dir, &mut candidates);
                    }
                }
            }
        }
    }

    // Newest compiled binary wins if multiple hashes exist for the same target prefix.
    // Never assign the same executable path to two different targets (e.g. lib + bin with
    // identical normalized stem): when exact disambiguation is needed, use `--message-format=json`.
    candidates.sort_by_key(|a| std::cmp::Reverse(a.2));
    let mut used_exes: BTreeSet<PathBuf> = BTreeSet::new();

    for target in targets {
        let prefix = format!("{}-", target.name.replace('-', "_"));
        let crate_hint = format!("/{}/", target.crate_name);
        let best = candidates
            .iter()
            .find(|(fname, path, _)| {
                !used_exes.contains(path)
                    && fname.starts_with(&prefix)
                    && path.to_string_lossy().contains(&crate_hint)
                    && is_hex_suffix(&fname[prefix.len()..])
            })
            .or_else(|| {
                candidates.iter().find(|(fname, path, _)| {
                    !used_exes.contains(path)
                        && fname.starts_with(&prefix)
                        && is_hex_suffix(&fname[prefix.len()..])
                })
            });
        if let Some((_, path, _)) = best {
            used_exes.insert(path.clone());
            found.insert(target.target_id(), path.clone());
        }
    }
    found
}

fn find_profile_build_dir(exe: &Path) -> Option<PathBuf> {
    let mut cur = exe.parent()?;
    for _ in 0..8 {
        if cur.join("deps").is_dir() || cur.join("build").is_dir() {
            return Some(cur.to_path_buf());
        }
        cur = cur.parent()?;
    }
    None
}

fn collect_exe_candidates_in_dir(
    dir: &Path,
    out: &mut Vec<(String, PathBuf, std::time::SystemTime)>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if path.extension().is_some() {
            // Skip `.d`, `.rlib`, `.rmeta`, `.so`, `.o`, `.json`, etc. (Unix test binaries have no ext).
            continue;
        }
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o111 == 0 {
                continue;
            }
        }
        let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        out.push((fname.to_owned(), path, mtime));
    }
}

fn is_hex_suffix(s: &str) -> bool {
    !s.is_empty() && s.len() >= 8 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Recursively walk a Cargo target's active module tree (source-only fallback used solely
/// to preserve floor teeth on unbuilt crates during single-crate `-p rabs-protocol` runs;
/// NEVER credited as `Built` in `CoverageLedgerReport`).
fn scan_target_tree_lexical(target: &CargoTargetSpec) -> (usize, BTreeSet<String>) {
    let root_file = PathBuf::from(&target.src_path);
    let mut visited = BTreeSet::new();
    let mut files = Vec::new();
    collect_recursive_mod_files(&root_file, "", None, &mut visited, &mut files);

    let mut test_count = 0usize;
    let mut markers = BTreeSet::new();
    for module in &files {
        let Ok(text) = std::fs::read_to_string(&module.file) else {
            continue;
        };
        let real_tests = count_real_test_attributes_lexical(&text);
        if real_tests == 0 {
            continue;
        }
        test_count += real_tests;
        markers.extend(markers_in(&text));
        if let Some(tested) = module_under_test(&files, module)
            && let Ok(text) = std::fs::read_to_string(&tested.file)
        {
            markers.extend(markers_in(&text));
        }
    }
    (test_count, markers)
}

/// A module file and the index of the module that declares it (`None` for the target root).
struct ModuleFile {
    file: PathBuf,
    name: String,
    declared_in: Option<usize>,
}

/// The module whose tests live in `module`, by the rule `resolve_owning_source_files` applies to
/// compiled tests: a `tests` or `*_tests` module, or one inside `tests`, tests the module that
/// declares it. The target root is never credited this way.
fn module_under_test<'a>(files: &'a [ModuleFile], module: &ModuleFile) -> Option<&'a ModuleFile> {
    let mut tested = &files[module.declared_in?];
    if tested.name == "tests" {
        tested = &files[tested.declared_in?];
    } else if module.name != "tests" && !module.name.ends_with("_tests") {
        return None;
    }
    tested.declared_in.map(|_| tested)
}

/// `#[test]` attributes in each crate's target trees.
fn scan_crate_sources(targets: &[CargoTargetSpec]) -> BTreeMap<String, usize> {
    let mut scans = BTreeMap::new();
    for target in targets {
        *scans.entry(target.crate_name.clone()).or_insert(0) += scan_target_tree_lexical(target).0;
    }
    scans
}

fn render_source_floor(scans: &BTreeMap<String, usize>) -> String {
    let mut out = String::from(
        "\n## Source floor\n\n\
         `#[test]` attributes in each crate's target trees. Tests that macros generate are not\n\
         counted, so these can be lower than the compiled counts. A run that does not build\n\
         every suite of a crate checks this floor instead of the compiled one.\n\n\
         | Crate | Tests in source |\n|---|---|\n",
    );
    for (crate_name, tests) in scans {
        out.push_str(&format!("| {crate_name} | {tests} |\n"));
    }
    out
}

/// The two-column rows of the ledger; `parse_committed_floor` skips them.
fn parse_source_floor(markdown: &str) -> BTreeMap<String, usize> {
    markdown
        .lines()
        .filter(|line| line.starts_with("| "))
        .filter_map(|line| {
            let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
            match cells.as_slice() {
                [name, tests] => Some(((*name).to_owned(), tests.parse().ok()?)),
                _ => None,
            }
        })
        .collect()
}

fn check_source_floor(
    crate_name: &str,
    min_tests: usize,
    scans: &BTreeMap<String, usize>,
) -> Result<(), String> {
    let found = scans.get(crate_name).copied().unwrap_or(0);
    if found < min_tests {
        return Err(format!(
            "{crate_name} lost coverage: the ledger claims {min_tests} tests in its source, \
             which now has {found}"
        ));
    }
    Ok(())
}

fn collect_recursive_mod_files(
    file: &Path,
    name: &str,
    declared_in: Option<usize>,
    visited: &mut BTreeSet<PathBuf>,
    out: &mut Vec<ModuleFile>,
) {
    let canon = canonical_or_raw(file);
    if !visited.insert(canon) || !file.is_file() {
        return;
    }
    let index = out.len();
    out.push(ModuleFile {
        file: file.to_path_buf(),
        name: name.to_owned(),
        declared_in,
    });
    let Ok(text) = std::fs::read_to_string(file) else {
        return;
    };
    let Some(dir) = file.parent() else {
        return;
    };
    let stem_dir = file
        .file_stem()
        .filter(|s| *s != "lib" && *s != "main" && *s != "mod")
        .map(|s| dir.join(s));

    // A target root's modules sit beside it, another file's in the directory named after it.
    // The other place covers the modules of a `#[path]` file.
    let mut bases = vec![dir.to_path_buf()];
    if let Some(sd) = &stem_dir {
        bases.insert(if declared_in.is_some() { 0 } else { 1 }, sd.clone());
    }
    // An inline module's files sit in a directory of its own below that.
    let (declarations, inline) = extract_mod_decls(&text);
    let inline: Vec<PathBuf> = bases
        .iter()
        .flat_map(|base| inline.iter().map(|name| base.join(name)))
        .collect();
    for (mod_name, path) in declarations {
        let declared = path.iter().flat_map(|path| {
            std::iter::once(dir)
                .chain(inline.iter().map(PathBuf::as_path))
                .map(move |base| base.join(path))
        });
        let named = bases.iter().chain(&inline).flat_map(|base| {
            [
                base.join(format!("{mod_name}.rs")),
                base.join(&mod_name).join("mod.rs"),
            ]
        });
        for cand in declared.chain(named) {
            if cand.is_file() {
                collect_recursive_mod_files(&cand, &mod_name, Some(index), visited, out);
                break;
            }
        }
    }
}

/// Every `mod name;` with its `#[path]`, if it has one, and the directory of every
/// `mod name { … }`, which is its name or its `#[path]`.
fn extract_mod_decls(source: &str) -> (Vec<(String, Option<PathBuf>)>, Vec<PathBuf>) {
    let mut mods = Vec::new();
    let mut inline = Vec::new();
    let mut path = None;
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with("/*") {
            continue;
        }
        if let Some(value) = trimmed
            .strip_prefix("#[path = \"")
            .and_then(|rest| rest.strip_suffix("\"]"))
        {
            path = Some(PathBuf::from(value));
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with("#[") {
            continue;
        }
        let path = path.take();
        let rest = trimmed
            .strip_prefix("pub(crate) mod ")
            .or_else(|| trimmed.strip_prefix("pub(super) mod "))
            .or_else(|| trimmed.strip_prefix("pub mod "))
            .or_else(|| trimmed.strip_prefix("mod "));
        let Some(rest) = rest else {
            continue;
        };
        let Some(name) = rest.strip_suffix([';', '{']).map(str::trim) else {
            continue;
        };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            continue;
        }
        if rest.ends_with(';') {
            mods.push((name.to_owned(), path));
        } else {
            inline.push(path.unwrap_or_else(|| name.into()));
        }
    }
    (mods, inline)
}

struct TempFixtureDir {
    path: PathBuf,
}

impl TempFixtureDir {
    fn create(label: &str) -> Self {
        let seq = FIXTURE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("rabs_t001_{label}_{}_{}", std::process::id(), seq));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create fixture temp dir");
        Self { path: dir }
    }
}

impl Drop for TempFixtureDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent dir");
    }
    std::fs::write(path, content).expect("write fixture file");
}

// ============================================================================
// Controlled 6-case real Cargo fixture acceptance proof (T001)
// ============================================================================

#[test]
fn controlled_fixture_proves_nested_cfg_ignored_integration_duplicate_and_comment_cases_with_decision_split()
 {
    let fixture = TempFixtureDir::create("controlled_six_cases");
    let pkg_root = fixture.path.join("rabs-fixture");
    let target_dir = fixture.path.join("target");

    write_file(
        &pkg_root.join("Cargo.toml"),
        r#"[package]
name = "rabs-fixture"
version = "0.1.0"
edition = "2024"

[features]
default = []
extra_gate = []
"#,
    );

    // Root lib.rs with:
    // - nested module (`src/nested/deep/mod.rs`) covering N101
    // - cfg-disabled external module (`src/gated_mod.rs`) covering C103
    // - cfg-disabled inline test covering C102
    // - ignored test covering I104
    // - duplicate-name tests in `mod alpha` and `mod beta` covering D110 / D111
    // - comment-only file (`src/comment_only.rs`) with fake `#[test]` covering F107 / F108
    // - inline commented-out `#[test]` covering F109 and string-literal `#[test]` covering F112
    // - env-controlled failure test (`RABS_T001_FORCE_FAIL=1`) to verify failed case detection
    write_file(
        &pkg_root.join("src/lib.rs"),
        r##"//! Controlled T001 fixture root (bead P100).

pub mod comment_only;
pub mod nested;

#[cfg(feature = "extra_gate")]
pub mod gated_mod;

// #[test] fn commented_inline_fake() { /* F109 */ }
pub const STRING_FAKE_TEST: &str = "#[test] fn string_inline_fake() { /* F112 */ }";

pub mod alpha {
    /// Duplicate-name test in alpha (bead D110).
    #[test]
    fn duplicate_case() {
        assert_eq!(1 + 1, 2);
    }
}

pub mod beta {
    /// Duplicate-name test in beta (bead D111).
    #[test]
    fn duplicate_case() {
        if std::env::var_os("RABS_T001_FORCE_FAIL").is_some() {
            panic!("forced regression failure");
        }
        assert_eq!(2 + 2, 4);
    }
}

/// Ignored manual test (bead I104).
#[test]
#[ignore = "manual soak"]
fn ignored_probe() {
    assert_eq!(1, 1);
}

/// Feature-gated test excluded under default features (bead C102).
#[cfg(feature = "extra_gate")]
#[test]
fn cfg_disabled_probe() {
    let _ = "C102";
}
"##,
    );

    // Nested module (`src/nested/mod.rs` -> `src/nested/deep/mod.rs`): missed by legacy flat scanner!
    write_file(&pkg_root.join("src/nested/mod.rs"), "pub mod deep;\n");
    write_file(
        &pkg_root.join("src/nested/deep/mod.rs"),
        r#"//! Deep nested module covering N101.

#[cfg(test)]
mod tests {
    #[test]
    fn nested_probe() {
        assert_eq!(42, 42);
    }
}
"#,
    );

    // Feature-gated external module (`src/gated_mod.rs`): falsely credited by legacy scanner under default features!
    write_file(
        &pkg_root.join("src/gated_mod.rs"),
        r#"//! Feature-gated module covering C103.

#[test]
fn gated_module_probe() {
    assert_eq!(7, 7);
}
"#,
    );

    // Comment-only & string-literal-only file (`src/comment_only.rs`): falsely credited by legacy scanner!
    write_file(
        &pkg_root.join("src/comment_only.rs"),
        r##"//! Comment-only file with fake test snippets (F107, F108).
// #[test]
// fn fake_comment_test() { let _ = "F107"; }
pub const FAKE_SNIPPET: &str = "#[test] fn fake_str_test() { /* F108 */ }";
"##,
    );

    // Binary target (`src/bin/helper_probe.rs`): missed by legacy flat scanner!
    write_file(
        &pkg_root.join("src/bin/helper_probe.rs"),
        r#"//! Binary target covering B106.
fn main() {}

#[cfg(test)]
mod tests {
    #[test]
    fn bin_target_probe() {
        assert_eq!(9, 9);
    }
}
"#,
    );

    // Integration test target (`tests/integ_probe.rs`) including a third `duplicate_case`!
    write_file(
        &pkg_root.join("tests/integ_probe.rs"),
        r#"//! Integration target covering G105.

#[test]
fn integ_probe_case() {
    assert_eq!(3 * 3, 9);
}

#[test]
fn duplicate_case() {
    assert_eq!(5 + 5, 10);
}
"#,
    );

    let manifest = pkg_root.join("Cargo.toml");
    let triple = host_target_triple();

    // 1. Legacy flat scanner over the fixture revision.
    let legacy_scan = scan_crate_legacy(&pkg_root, "rabs-fixture");
    // Demonstrate the exact legacy bugs: it falsely counted comment_only (F107/F108),
    // gated_mod (C103), cfg_disabled_probe (C102), and inline fake #[test]s (F109/F112),
    // while completely missing nested `src/nested/deep/mod.rs` (N101) and `src/bin/helper_probe.rs` (B106)!
    assert!(legacy_scan.markers.contains("F107"));
    assert!(legacy_scan.markers.contains("F108"));
    assert!(legacy_scan.markers.contains("C102"));
    assert!(legacy_scan.markers.contains("C103"));
    assert!(!legacy_scan.markers.contains("N101"));
    assert!(!legacy_scan.markers.contains("B106"));

    // 2. Authoritative `cargo metadata` target set (lib + bin + integration test = 3 targets).
    let expected_targets = cargo_metadata_targets(&manifest, true);
    assert_eq!(
        expected_targets.len(),
        3,
        "expected lib + bin + integration test targets: {expected_targets:?}"
    );
    assert!(
        expected_targets
            .iter()
            .any(|t| t.kind == CargoTargetKind::Lib)
    );
    assert!(
        expected_targets
            .iter()
            .any(|t| t.kind == CargoTargetKind::Bin)
    );
    assert!(
        expected_targets
            .iter()
            .any(|t| t.kind == CargoTargetKind::IntegrationTest)
    );

    // 3. Compile default features via real `cargo test --no-run --message-format=json`.
    let default_artifacts =
        compile_test_artifacts(&manifest, &target_dir, &[], FeatureSelection::Default);
    assert_eq!(default_artifacts.len(), 3);

    // Build + list + execute default suites.
    let mut default_suites = Vec::new();
    let mut canonical_ids = BTreeSet::new();
    for target in &expected_targets {
        let art = match_artifact_for_target(target, &default_artifacts)
            .expect("artifact must exist for every built target");
        let exe = Path::new(&art.executable);
        let (all_listed, ignored_listed) = list_compiled_binary(exe).expect("list binary");
        let (exit_code, exec_outcome) = execute_compiled_binary(exe, &[], &[]);
        assert_eq!(exit_code, 0, "default fixture suite {} failed", target.name);
        let markers = markers_for_compiled_target(target, &all_listed);
        let suite = SuiteCoverage::from_compiled_listing(
            target.clone(),
            Some(art.executable.clone()),
            &all_listed,
            &ignored_listed,
            Some(&exec_outcome),
            markers,
        );
        assert!(suite.counts.accounting_consistent());
        for c in &suite.runnable_cases {
            canonical_ids.insert(c.canonical_key());
        }
        for c in &suite.ignored_cases {
            canonical_ids.insert(c.canonical_key());
        }
        default_suites.push(suite);
    }

    // Verify ALL THREE duplicate-named tests survive distinctly with full canonical identities!
    assert!(canonical_ids.contains("rabs-fixture::lib::rabs_fixture::alpha::duplicate_case"));
    assert!(canonical_ids.contains("rabs-fixture::lib::rabs_fixture::beta::duplicate_case"));
    assert!(canonical_ids.contains("rabs-fixture::test::integ_probe::duplicate_case"));
    // Verify nested, bin, integration, and ignored tests were all discovered, while cfg-disabled was NOT!
    assert!(
        canonical_ids
            .contains("rabs-fixture::lib::rabs_fixture::nested::deep::tests::nested_probe")
    );
    assert!(canonical_ids.contains("rabs-fixture::bin::helper_probe::tests::bin_target_probe"));
    assert!(canonical_ids.contains("rabs-fixture::test::integ_probe::integ_probe_case"));
    assert!(canonical_ids.contains("rabs-fixture::lib::rabs_fixture::ignored_probe"));
    assert!(!canonical_ids.contains("rabs-fixture::lib::rabs_fixture::cfg_disabled_probe"));
    assert!(
        !canonical_ids.contains("rabs-fixture::lib::rabs_fixture::gated_mod::gated_module_probe")
    );
    assert_eq!(
        canonical_ids.len(),
        7,
        "exact compiled test count under default features"
    );

    let default_report = evaluate_coverage_report(
        &triple,
        "default",
        &expected_targets,
        default_suites.clone(),
        &[],
        &[
            ExecutedRequirement::TestCase(
                "rabs-fixture::lib::rabs_fixture::nested::deep::tests::nested_probe".to_owned(),
            ),
            ExecutedRequirement::Marker("N101".to_owned()),
            ExecutedRequirement::Marker("B106".to_owned()),
            ExecutedRequirement::Marker("G105".to_owned()),
        ],
    );
    assert!(default_report.omitted_targets.is_empty());
    assert!(default_report.missing_executed_requirements.is_empty());
    assert_eq!(default_report.totals.discovered, 7);
    assert_eq!(default_report.totals.runnable, 6);
    assert_eq!(default_report.totals.ignored_listed, 1);
    assert_eq!(default_report.totals.executed, 6);
    assert_eq!(default_report.totals.passed, 6);
    assert_eq!(default_report.totals.ignored, 1);
    assert_eq!(default_report.totals.skipped, 0);
    assert_eq!(default_report.totals.failed, 0);
    // Because 1 compiled test (`ignored_probe`) was ignored and did not execute,
    // honest standing is Partial (NEVER overstated as Verified!).
    assert_eq!(
        default_report.evidence_standing(),
        EvidenceStanding::Partial
    );

    // 4. Publish & assert old-vs-new CoverageDecisionSplit over the exact same revision!
    let split: CoverageDecisionSplit =
        compare_legacy_and_compiled(std::slice::from_ref(&legacy_scan), &default_report);
    println!("{}", split.render_summary());
    assert!(split.preserved_positive_crates.contains("rabs-fixture"));
    // Preserved real positive markers:
    assert!(
        split
            .preserved_positive_markers
            .contains("rabs-fixture::P100")
    );
    assert!(
        split
            .preserved_positive_markers
            .contains("rabs-fixture::D110")
    );
    assert!(
        split
            .preserved_positive_markers
            .contains("rabs-fixture::D111")
    );
    assert!(
        split
            .preserved_positive_markers
            .contains("rabs-fixture::I104")
    );
    assert!(
        split
            .preserved_positive_markers
            .contains("rabs-fixture::G105")
    );
    // Newly gained real nested + binary markers:
    assert!(split.newly_gained_markers.contains("rabs-fixture::N101"));
    assert!(split.newly_gained_markers.contains("rabs-fixture::B106"));
    // Rejected false positives from comment-only, string-only, and cfg-disabled tests:
    assert!(
        split
            .rejected_false_positive_markers
            .contains("rabs-fixture::F107")
    );
    assert!(
        split
            .rejected_false_positive_markers
            .contains("rabs-fixture::F108")
    );
    assert!(
        split
            .rejected_false_positive_markers
            .contains("rabs-fixture::F109")
    );
    assert!(
        split
            .rejected_false_positive_markers
            .contains("rabs-fixture::F112")
    );
    assert!(
        split
            .rejected_false_positive_markers
            .contains("rabs-fixture::C102")
    );
    assert!(
        split
            .rejected_false_positive_markers
            .contains("rabs-fixture::C103")
    );

    // 5. Filtered run proves `skipped > 0` AND missing executed requirement FAILS closed!
    let lib_art =
        match_artifact_for_target(&expected_targets[0], &default_artifacts).expect("lib artifact");
    let lib_exe = Path::new(&lib_art.executable);
    let (lib_all, lib_ign) = list_compiled_binary(lib_exe).expect("list lib");
    let (filter_code, filter_outcome) = execute_compiled_binary(lib_exe, &["alpha::"], &[]);
    assert_eq!(filter_code, 0);
    let filtered_lib = SuiteCoverage::from_compiled_listing(
        expected_targets[0].clone(),
        Some(lib_art.executable.clone()),
        &lib_all,
        &lib_ign,
        Some(&filter_outcome),
        markers_for_compiled_target(&expected_targets[0], &lib_all),
    );
    assert_eq!(filtered_lib.counts.executed, 1);
    assert_eq!(filtered_lib.counts.passed, 1);
    assert_eq!(
        filtered_lib.counts.skipped, 2,
        "beta::duplicate_case + nested_probe skipped"
    );
    assert_eq!(filtered_lib.counts.ignored, 1);

    let missing_exec_report = evaluate_coverage_report(
        &triple,
        "default",
        &expected_targets,
        vec![
            filtered_lib,
            default_suites[1].clone(),
            default_suites[2].clone(),
        ],
        &[],
        &[ExecutedRequirement::TestCase(
            "rabs-fixture::lib::rabs_fixture::nested::deep::tests::nested_probe".to_owned(),
        )],
    );
    assert_eq!(missing_exec_report.missing_executed_requirements.len(), 1);
    assert_eq!(
        missing_exec_report.evidence_standing(),
        EvidenceStanding::Blocked
    );

    // 6. Omitted target FAILS closed!
    let omitted_report = evaluate_coverage_report(
        &triple,
        "default",
        &expected_targets,
        vec![default_suites[0].clone(), default_suites[1].clone()],
        &[],
        &[],
    );
    assert_eq!(omitted_report.omitted_targets.len(), 1);
    assert_eq!(
        omitted_report.evidence_standing(),
        EvidenceStanding::Blocked
    );

    // 7. Real failing test (`RABS_T001_FORCE_FAIL=1`) -> `failed == 1`, standing `Blocked`!
    let (fail_code, fail_outcome) =
        execute_compiled_binary(lib_exe, &[], &[("RABS_T001_FORCE_FAIL", "1")]);
    assert_ne!(fail_code, 0);
    let failed_lib = SuiteCoverage::from_compiled_listing(
        expected_targets[0].clone(),
        Some(lib_art.executable.clone()),
        &lib_all,
        &lib_ign,
        Some(&fail_outcome),
        markers_for_compiled_target(&expected_targets[0], &lib_all),
    );
    assert_eq!(failed_lib.counts.failed, 1);
    assert_eq!(failed_lib.counts.passed, 2);
    let failed_report = evaluate_coverage_report(
        &triple,
        "default",
        &expected_targets,
        vec![
            failed_lib,
            default_suites[1].clone(),
            default_suites[2].clone(),
        ],
        &[],
        &[],
    );
    assert_eq!(failed_report.evidence_standing(), EvidenceStanding::Blocked);

    // 8. Enable `--features extra_gate` AND run `--include-ignored`:
    //    `cfg_disabled_probe` (C102) and `gated_module_probe` (C103) now compile & pass,
    //    AND with 0 unbuilt, 0 omitted, 0 ignored, 0 skipped, 0 failed -> ReleaseProofArtifactBundle is Verified!
    let extra_artifacts = compile_test_artifacts(
        &manifest,
        &target_dir,
        &[],
        FeatureSelection::Named("extra_gate"),
    );
    let mut extra_suites = Vec::new();
    for target in &expected_targets {
        let art = match_artifact_for_target(target, &extra_artifacts).expect("extra artifact");
        let exe = Path::new(&art.executable);
        let (all_listed, ignored_listed) = list_compiled_binary(exe).expect("list extra");
        let (exit_code, exec_outcome) = execute_compiled_binary(exe, &["--include-ignored"], &[]);
        assert_eq!(exit_code, 0);
        let markers = markers_for_compiled_target(target, &all_listed);
        extra_suites.push(SuiteCoverage::from_compiled_listing(
            target.clone(),
            Some(art.executable.clone()),
            &all_listed,
            &ignored_listed,
            Some(&exec_outcome),
            markers,
        ));
    }
    let verified_report = evaluate_coverage_report(
        &triple,
        "extra_gate",
        &expected_targets,
        extra_suites,
        &[],
        &[
            ExecutedRequirement::Marker("C102".to_owned()),
            ExecutedRequirement::Marker("C103".to_owned()),
            ExecutedRequirement::Marker("I104".to_owned()),
        ],
    );
    assert_eq!(verified_report.totals.discovered, 9);
    assert_eq!(verified_report.totals.executed, 9);
    assert_eq!(verified_report.totals.passed, 9);
    assert_eq!(verified_report.totals.ignored, 0);
    assert_eq!(verified_report.totals.skipped, 0);
    assert_eq!(verified_report.totals.failed, 0);
    assert!(verified_report.distinct_markers.contains("C102"));
    assert!(verified_report.distinct_markers.contains("C103"));
    assert_eq!(
        verified_report.evidence_standing(),
        EvidenceStanding::Verified
    );

    // Verify repaired release-proof consumer consumes both Blocked/Partial and Verified honestly!
    let verdict = ReleaseVerdict {
        build: "rabs-2.1.43+t001".to_owned(),
        corpus: "controlled-fixture".to_owned(),
        replayed: 64,
        explained: 0,
        validity: ServingValidity {
            evaluated_at_unix_micros: 1_000,
            maximum_age_micros: Some(60_000_000),
            clock_uncertainty_micros: 0,
            coordinator_clock_epoch: 1,
        },
    };
    let ok_bundle = generate_release_proof_artifact_bundle(
        Some(&verdict),
        "rabs-2.1.43+t001",
        2_000,
        1,
        18,
        24,
        Some(&verified_report),
        11,
        11,
    );
    assert_eq!(
        ok_bundle.coverage_ledger.standing,
        EvidenceStanding::Verified
    );

    let blocked_bundle = generate_release_proof_artifact_bundle(
        Some(&verdict),
        "rabs-2.1.43+t001",
        2_000,
        1,
        18,
        24,
        Some(&failed_report),
        11,
        11,
    );
    assert_eq!(
        blocked_bundle.coverage_ledger.standing,
        EvidenceStanding::Blocked
    );

    let rendered = render_ledger_markdown(&verified_report);
    assert!(!rendered.contains("PLANNED"));
    assert!(rendered.contains("| rabs-fixture | 3/3 | 9 | 8 | 0 | 9 | 9 | 0 | 0 |"));
}

// ============================================================================
// Workspace-wide 12-crate compiled metadata & floor preservation gate
// ============================================================================

/// Collect the live workspace compiled-metadata coverage report across all 12 RABS crates.
fn collect_workspace_compiled_report(
    root: &Path,
    expected_targets: &[CargoTargetSpec],
    floor: &[LedgerFloorRow],
) -> CoverageLedgerReport {
    let mut explicit_artifacts: Vec<CompiledTestArtifact> = Vec::new();
    let mut feature_label = "default";
    if let Ok(path) = std::env::var("RABS_COVERAGE_ARTIFACTS_JSON")
        && !path.trim().is_empty()
    {
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read RABS_COVERAGE_ARTIFACTS_JSON {path}: {e}"));
        explicit_artifacts = parse_cargo_test_no_run_artifacts(&raw);
        if std::env::var_os("RABS_COVERAGE_ALL_FEATURES").is_some() {
            feature_label = "all-features";
        }
    } else if std::env::var_os("RABS_COVERAGE_COMPILE_ALL").is_some() {
        let scratch;
        let compile_target_dir = if let Some(dir) = std::env::var_os("RABS_COVERAGE_TARGET_DIR") {
            PathBuf::from(dir)
        } else if let Some(dir) = std::env::var_os("CARGO_TARGET_DIR") {
            PathBuf::from(dir)
        } else {
            scratch = TempFixtureDir::create("workspace_compile_all");
            scratch.path.join("target")
        };
        explicit_artifacts = compile_test_artifacts(
            &root.join("Cargo.toml"),
            &compile_target_dir,
            &ALL_RABS_CRATES,
            FeatureSelection::All,
        );
        feature_label = "all-features";
    }

    let discovered_bins = discover_active_build_test_binaries(expected_targets);
    let mut suites = Vec::with_capacity(expected_targets.len());

    for target in expected_targets {
        let exe_path: Option<PathBuf> = match_artifact_for_target(target, &explicit_artifacts)
            .map(|a| PathBuf::from(&a.executable))
            .or_else(|| discovered_bins.get(&target.target_id()).cloned());

        if let Some(exe) = exe_path
            && exe.is_file()
        {
            match list_compiled_binary(&exe) {
                Ok((all_listed, ignored_listed)) => {
                    let markers = markers_for_compiled_target(target, &all_listed);
                    suites.push(SuiteCoverage::from_compiled_listing(
                        target.clone(),
                        Some(exe.display().to_string()),
                        &all_listed,
                        &ignored_listed,
                        None,
                        markers,
                    ));
                    continue;
                }
                Err(_) => {
                    suites.push(SuiteCoverage::unbuilt(target.clone()));
                    continue;
                }
            }
        }
        suites.push(SuiteCoverage::unbuilt(target.clone()));
    }

    evaluate_coverage_report(
        &host_target_triple(),
        feature_label,
        expected_targets,
        suites,
        floor,
        &[],
    )
}

#[test]
fn the_ledger_never_overstates_coverage_and_coverage_never_disappears() {
    let root = workspace_root();
    let expected_targets = cargo_metadata_targets(&root.join("Cargo.toml"), true);

    // Every one of the 12 RABS crates MUST appear in `cargo metadata` — zero omitted crates!
    let discovered_crates: BTreeSet<&str> = expected_targets
        .iter()
        .map(|t| t.crate_name.as_str())
        .collect();
    for required_crate in ALL_RABS_CRATES {
        assert!(
            discovered_crates.contains(required_crate),
            "RABS crate {required_crate} missing from cargo metadata target set"
        );
    }

    let path = root.join(LEDGER_PATH);
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    let floor = parse_committed_floor(&committed);
    assert!(
        floor.len() >= LEGACY_SEVEN_CRATES.len(),
        "the committed ledger must carry at least the {} baseline crate rows; saw {}",
        LEGACY_SEVEN_CRATES.len(),
        floor.len()
    );

    // Build compiled-metadata report (listing all built test binaries & flagging unbuilt suites honestly).
    let compiled_report = collect_workspace_compiled_report(&root, &expected_targets, &[]);
    assert!(
        compiled_report.omitted_targets.is_empty(),
        "no Cargo target may be omitted from the compiled report: {:?}",
        compiled_report.omitted_targets
    );

    let compiled_by_crate: BTreeMap<&str, _> = compiled_report
        .crates
        .iter()
        .map(|c| (c.crate_name.as_str(), c))
        .collect();

    // Test attributes in the source, per crate. Unlike the compiled counts, these depend on
    // nothing but the code.
    let source_floor = parse_source_floor(&committed);
    let source_scans = scan_crate_sources(&expected_targets);

    // When explicit workspace artifacts are provided (or RABS_COVERAGE_COMPILE_ALL=1),
    // verify the full compiled ledger directly against the committed floor and allow explicit regeneration.
    let full_compiled = std::env::var_os("RABS_COVERAGE_ARTIFACTS_JSON").is_some()
        || std::env::var_os("RABS_COVERAGE_COMPILE_ALL").is_some();

    if full_compiled && std::env::var_os("RABS_REGENERATE_COVERAGE_LEDGER").is_some() {
        assert_eq!(
            compiled_report.unbuilt_suites, 0,
            "refusing to regenerate ledger with {} unbuilt suites",
            compiled_report.unbuilt_suites
        );
        // Never allow ledger regeneration to weaken any existing committed crate floor.
        for row in &floor {
            let compiled_crate = compiled_by_crate
                .get(row.crate_name.as_str())
                .unwrap_or_else(|| {
                    panic!(
                        "committed floor crate {} absent from metadata during regeneration",
                        row.crate_name
                    )
                });
            if let Err(violation) = check_crate_floor(
                row,
                compiled_crate.counts.discovered,
                &compiled_crate.markers,
            ) {
                panic!("refusing to regenerate weakened floor: {violation}");
            }
        }
        for (crate_name, min_tests) in &source_floor {
            if let Err(violation) = check_source_floor(crate_name, *min_tests, &source_scans) {
                panic!("refusing to regenerate weakened floor: {violation}");
            }
        }
        let rendered = format!(
            "{}{}",
            render_ledger_markdown(&compiled_report),
            render_source_floor(&source_scans)
        );
        std::fs::write(&path, &rendered).expect("write ledger");
        if std::env::var_os("RABS_COVERAGE_PRINT_LEDGER").is_some() {
            println!("---BEGIN_RABS_COVERAGE_LEDGER---\n{rendered}---END_RABS_COVERAGE_LEDGER---");
        }
        return;
    }

    // Committed ledger must cover all 12 RABS crates (including the 5 runtime/binary crates).
    let floor_crates: BTreeSet<&str> = floor.iter().map(|r| r.crate_name.as_str()).collect();
    for required_crate in ALL_RABS_CRATES {
        assert!(
            floor_crates.contains(required_crate),
            "committed ledger {LEDGER_PATH} omits RABS crate {required_crate} (saw {} rows)",
            floor.len()
        );
    }

    // Hold every committed floor row strictly to its floor (zero weakening!):
    // - In a full `--all-features` compiled run (`RABS_COVERAGE_COMPILE_ALL=1` or
    //   `RABS_COVERAGE_ARTIFACTS_JSON`), verify EVERY crate strictly against compiled
    //   `--list` counts and compiled-file markers with zero lexical fallback.
    // - In a default-feature run, experimental feature-gated modules
    //   (`#[cfg(feature = "experimental-...")]`) are intentionally absent from the test
    //   binaries. A crate whose suites are all built is checked with each target's
    //   max(compiled, recursive-tree) count + union of markers against the full
    //   `--all-features` floor.
    // - A crate with an unbuilt suite (a run of only some crates) stays `Unbuilt` in
    //   `compiled_report`, so release proof is `Partial`, never `Verified`. Its compiled
    //   floor includes tests that macros generate, which no source scan can count, so it is
    //   held to its source floor and to every marker instead.
    // - Every crate is held to its source floor in every mode, so deleting any `#[test]`
    //   trips the gate no matter what the target dir holds.
    let all_features_compiled = full_compiled && compiled_report.features == "all-features";
    for row in &floor {
        let min_source_tests = *source_floor.get(&row.crate_name).unwrap_or_else(|| {
            panic!(
                "{LEDGER_PATH} has no source floor for {}; regenerate it",
                row.crate_name
            )
        });
        if let Err(violation) = check_source_floor(&row.crate_name, min_source_tests, &source_scans)
        {
            panic!("source floor violation: {violation}");
        }
        let compiled_crate = compiled_by_crate
            .get(row.crate_name.as_str())
            .unwrap_or_else(|| {
                panic!(
                    "committed floor crate {} absent from metadata",
                    row.crate_name
                )
            });

        if all_features_compiled {
            assert_eq!(
                compiled_crate.unbuilt_suites, 0,
                "full all-features audit must build every suite in {}",
                row.crate_name
            );
            if let Err(violation) = check_crate_floor(
                row,
                compiled_crate.counts.discovered,
                &compiled_crate.markers,
            ) {
                panic!("compiled floor violation: {violation}");
            }
        } else {
            let mut crate_tests = 0usize;
            let mut crate_markers = BTreeSet::new();
            let mut unbuilt = 0usize;
            for suite in &compiled_crate.suites {
                let (lex_tests, lex_markers) = scan_target_tree_lexical(&suite.target);
                crate_markers.extend(lex_markers);
                if suite.build_status == SuiteBuildStatus::Built {
                    crate_tests += suite.counts.discovered.max(lex_tests);
                    crate_markers.extend(suite.markers.iter().cloned());
                } else {
                    unbuilt += 1;
                }
            }
            if unbuilt > 0 {
                // The source floor above already covers the count.
                crate_tests = row.min_tests;
                println!(
                    "{}: compiled floor not checked, {unbuilt} of {} suites unbuilt",
                    row.crate_name,
                    compiled_crate.suites.len()
                );
            }
            if let Err(violation) = check_crate_floor(row, crate_tests, &crate_markers) {
                panic!("workspace floor violation: {violation}");
            }
        }
    }

    // Publish the workspace-level legacy-vs-compiled decision split over this revision.
    let legacy_scans: Vec<LegacyCrateScan> = LEGACY_SEVEN_CRATES
        .iter()
        .map(|name| scan_crate_legacy(&root.join(name), name))
        .collect();
    let workspace_split = compare_legacy_and_compiled(&legacy_scans, &compiled_report);
    println!("workspace_{}", workspace_split.render_summary());
    assert_eq!(
        workspace_split.newly_gained_crates.len(),
        ALL_RABS_CRATES.len() - LEGACY_SEVEN_CRATES.len(),
        "new metadata collector must gain all 5 previously omitted RABS crates: {:?}",
        workspace_split.newly_gained_crates
    );
    assert!(workspace_split.lost_crates.is_empty());

    // Sanity proof: at least this running integration binary (`coverage_ledger`) MUST have been
    // discovered and enumerated via real `--list`!
    let proto_crate = compiled_by_crate
        .get("rabs-protocol")
        .expect("rabs-protocol in compiled report");
    assert!(
        proto_crate.built_suites >= 1 && proto_crate.counts.discovered >= 4,
        "rabs-protocol must have real compiled `--list` suites; saw built={} discovered={}",
        proto_crate.built_suites,
        proto_crate.counts.discovered
    );
}

#[test]
fn the_floor_still_bites_on_deleted_tests_and_lost_markers() {
    let row = LedgerFloorRow {
        crate_name: "rabs-example".to_owned(),
        min_tests: 10,
        markers: ["F010", "R121"].iter().map(|m| (*m).to_owned()).collect(),
    };
    let covered: BTreeSet<String> = ["F010", "R121", "I52"]
        .iter()
        .map(|m| (*m).to_owned())
        .collect();

    assert!(check_crate_floor(&row, 10, &covered).is_ok());
    assert!(check_crate_floor(&row, 10_000, &covered).is_ok());

    let dropped =
        check_crate_floor(&row, 9, &covered).expect_err("a lost test must fail the floor");
    assert!(dropped.contains("lost coverage"), "{dropped}");
    assert!(dropped.contains("claims 10"), "{dropped}");

    let without_marker: BTreeSet<String> = ["F010", "I52", "T999"]
        .iter()
        .map(|m| (*m).to_owned())
        .collect();
    let lost = check_crate_floor(&row, 50, &without_marker)
        .expect_err("a marker that lost its coverage must fail the floor");
    assert!(lost.contains("R121"), "{lost}");
}

#[test]
fn the_source_scan_credits_the_module_that_a_split_test_file_tests() {
    let fixture = TempFixtureDir::create("split_test_files");
    let src = fixture.path.join("src");
    for (file, text) in [
        ("lib.rs", "//! F001\nmod cache;\nmod plain;\nmod tests;\n"),
        ("cache.rs", "//! F002\nmod tests;\nmod drop_tests;\n"),
        (
            "cache/tests.rs",
            "//! F003\nmod deep;\n#[test]\nfn a() {}\n",
        ),
        ("cache/tests/deep.rs", "//! F004\n#[test]\nfn b() {}\n"),
        ("cache/drop_tests.rs", "//! F005\n#[test]\nfn c() {}\n"),
        ("plain.rs", "//! F006\nmod helper;\n"),
        ("plain/helper.rs", "//! F007\n#[test]\nfn d() {}\n"),
        // Has the name of cache's own test module.
        ("tests.rs", "//! F008\n#[test]\nfn e() {}\n"),
    ] {
        write_file(&src.join(file), text);
    }
    let target = CargoTargetSpec {
        crate_name: "rabs-fixture".to_owned(),
        kind: CargoTargetKind::Lib,
        name: "rabs_fixture".to_owned(),
        src_path: src.join("lib.rs").to_string_lossy().into_owned(),
        test_enabled: true,
        required_features: Vec::new(),
    };
    let (tests, markers) = scan_target_tree_lexical(&target);
    assert_eq!(tests, 5);
    // Not credited: the root (F001), and plain.rs (F006), whose helper is no test module.
    let credited: Vec<&str> = markers.iter().map(String::as_str).collect();
    assert_eq!(credited, ["F002", "F003", "F004", "F005", "F007", "F008"]);
}

#[test]
fn the_source_scan_follows_path_attributes_and_inline_modules() {
    let fixture = TempFixtureDir::create("path_attributes");
    let src = fixture.path.join("src");
    let one = "#[test]\nfn a() {}\n";
    let two = "#[test]\nfn a() {}\n#[test]\nfn b() {}\n";
    for (file, text) in [
        (
            "main.rs",
            "mod endpoint;\n#[cfg(test)]\n#[path = \"cases\"]\nmod tests {\n    \
             #[path = \"../main/moved.rs\"]\n    mod moved;\n    #[cfg(unix)]\n    mod beside;\n}\n",
        ),
        // Named like the file next to it, which belongs to nobody.
        (
            "endpoint.rs",
            "#[cfg(test)]\n#[path = \"endpoint_tests.rs\"]\nmod tests;\nmod inner {\n    mod deep;\n}\n",
        ),
        ("endpoint_tests.rs", two),
        ("endpoint/inner/deep.rs", one),
        ("tests.rs", "#[test]\nfn never_declared() {}\n"),
        ("main/moved.rs", two),
        ("cases/beside.rs", one),
    ] {
        write_file(&src.join(file), text);
    }
    let target = CargoTargetSpec {
        crate_name: "rabs-fixture".to_owned(),
        kind: CargoTargetKind::Bin,
        name: "rabs-fixture".to_owned(),
        src_path: src.join("main.rs").to_string_lossy().into_owned(),
        test_enabled: true,
        required_features: Vec::new(),
    };
    assert_eq!(scan_target_tree_lexical(&target).0, 6);
}

#[test]
fn the_source_floor_round_trips_and_bites_on_a_deleted_test() {
    let scans = BTreeMap::from([("rabs-key".to_owned(), 671), ("rabs-cli".to_owned(), 196)]);
    let ledger = format!(
        "| rabs-key | 21/21 | 673 | 669 | 4 | 0 | 0 | 669 | 0 | F010 |\n{}",
        render_source_floor(&scans)
    );
    assert_eq!(parse_source_floor(&ledger), scans);

    // Neither table is read as the other.
    let compiled = parse_committed_floor(&ledger);
    assert_eq!(compiled.len(), 1);
    assert_eq!(compiled[0].min_tests, 673);

    assert!(check_source_floor("rabs-key", 671, &scans).is_ok());
    let dropped = check_source_floor("rabs-key", 672, &scans)
        .expect_err("a deleted test must fail the source floor");
    assert!(
        dropped.contains("claims 672") && dropped.contains("671"),
        "{dropped}"
    );
    assert!(check_source_floor("rabs-gone", 1, &scans).is_err());
}

#[test]
fn a_mangled_ledger_yields_no_floor_rather_than_an_empty_pass() {
    assert!(parse_committed_floor("not a table at all").is_empty());
    assert!(parse_committed_floor("| rabs-protocol | not-a-number | F010 |").is_empty());

    let legacy_good = parse_committed_floor("| rabs-protocol | 12 | F010 R121 |");
    assert_eq!(legacy_good.len(), 1);
    assert_eq!(legacy_good[0].min_tests, 12);
    assert_eq!(legacy_good[0].markers.len(), 2);

    let compiled_good = parse_committed_floor(
        "| rabs-protocol | 4/4 | 550 | 548 | 2 | 548 | 548 | 0 | 0 | F010 R121 |",
    );
    assert_eq!(compiled_good.len(), 1);
    assert_eq!(compiled_good[0].min_tests, 550);
    assert_eq!(compiled_good[0].markers.len(), 2);

    let empty_markers = parse_committed_floor("| rabs-new | 3 |  |");
    assert_eq!(empty_markers.len(), 1);
    assert!(empty_markers[0].markers.is_empty());
}

#[test]
fn the_ledger_carries_no_planned_rows() {
    let committed = std::fs::read_to_string(workspace_root().join(LEDGER_PATH)).unwrap_or_default();
    assert!(
        !committed.contains("PLANNED"),
        "the ledger may only contain compiled/scanned fact, never PLANNED rows"
    );
}

#[test]
fn the_metadata_collector_sees_all_twelve_rabs_crates() {
    let root = workspace_root();
    let targets = cargo_metadata_targets(&root.join("Cargo.toml"), true);
    let crates: BTreeSet<&str> = targets.iter().map(|t| t.crate_name.as_str()).collect();
    for name in ALL_RABS_CRATES {
        assert!(crates.contains(name), "{name} must have Cargo test targets");
    }

    let mut total_lexical = 0usize;
    for target in &targets {
        let (count, _) = scan_target_tree_lexical(target);
        total_lexical += count;
    }
    assert!(
        total_lexical > 1_500,
        "all 12 RABS crates carry >1500 tests; saw {total_lexical}"
    );

    let m = markers_in("bead F010, risk R121, invariant I52, not f10 or ABC1234x");
    assert!(m.contains("F010") && m.contains("R121") && m.contains("I52"));
    assert!(!m.contains("ABC1234"));
}
