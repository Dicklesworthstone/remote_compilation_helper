//! Dependency-closure sync planning and remote dependency preflight for the hook.
//!
//! This submodule owns the planning + verification layer that sits *between*
//! command classification and the remote-build pipeline (`transfer_orchestration`),
//! extracted from `hook.rs` per bead `remote_compilation_helper-zcecy.14`:
//!
//! - **Sync-closure planning** — given the dependency sync roots resolved by the
//!   runtime planner, [`build_sync_closure_plan`] canonicalizes each root against
//!   the worker path-topology policy, filters out-of-topology roots, dedupes
//!   aliases, and orders the plan deterministically; [`build_sync_closure_manifest`]
//!   renders the plan as a serializable [`SyncClosureManifest`]. [`merge_sync_result`]
//!   folds the per-root [`SyncResult`]s that `transfer_orchestration` accumulates.
//! - **Sync-topology predicates** — `effective_sync_topology_roots` /
//!   [`is_within_sync_topology`] / `map_sync_root_to_remote_root` encode the
//!   `/data/projects` + `/dp` canonical-root conventions.
//! - **Dependency preflight** — once the closure is synced,
//!   [`verify_remote_dependency_manifests`] probes each remote root over SSH (via
//!   the sibling `ssh` submodule's stdin-capable executor) to confirm every
//!   required `Cargo.toml` plus source entrypoint exists remotely, producing a
//!   [`DependencyPreflightReport`]; a failed verification surfaces as a
//!   [`DependencyPreflightFailure`] that forces a local fallback. The cargo
//!   manifest/workspace parsers (`cargo_package_source_entrypoints`,
//!   `cargo_workspace_member_source_entrypoints`, …) compute the required-path
//!   set from each package's `Cargo.toml`.
//!
//! It reaches its support layer from the parent via `use super::*` (the
//! path-topology types, `WorkerConfig` / `HookReporter`, and the `rch_common`
//! types/consts) and the offload SSH primitives from the sibling `ssh` submodule.
//! Symbols consumed by the parent (`build_dependency_runtime_fail_open_report` and
//! the error downcasts in `run_hook` / `run_exec`) and by the sibling
//! `transfer_orchestration` are `pub(super)`; the manifest/probe parsers and the
//! status/evidence helpers stay private. The cluster's unit tests remain in
//! `hook::tests` and reach the test-only items through an explicit
//! `use super::dependency_closure::{…}` (matching the sibling-import convention),
//! while the preflight types/consts that `hook` itself re-exports arrive via the
//! test module's `use super::*`.

use super::ssh::{run_offload_preflight_script, should_skip_remote_preflight};
use super::*;

pub(super) fn merge_sync_result(base: &SyncResult, extra: &SyncResult) -> SyncResult {
    SyncResult {
        bytes_transferred: base
            .bytes_transferred
            .saturating_add(extra.bytes_transferred),
        files_transferred: base
            .files_transferred
            .saturating_add(extra.files_transferred),
        duration_ms: base.duration_ms.saturating_add(extra.duration_ms),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SyncClosurePlanEntry {
    pub(super) local_root: PathBuf,
    pub(super) remote_root: String,
    pub(super) project_id: String,
    pub(super) root_hash: String,
    pub(super) is_primary: bool,
    pub(super) mode: SyncClosureMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum SyncClosureMode {
    Full,
    WorkspaceMetadata,
}

/// Stable source and artifact locations for a freshly materialized owned closure.
/// The caller must hold the source-pair lease, require an absent source root,
/// verify the selected bytes, and retain the complete tree before releasing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct OwnedSyncClosureLayout {
    pub(super) source_root: String,
    pub(super) pooled_target_name: String,
    pub(super) plan: Vec<SyncClosurePlanEntry>,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum OwnedSyncClosureLayoutError {
    #[error("invalid owned closure staging base: {0}")]
    InvalidBase(String),
    #[error("owned closure requires a valid pooled Cargo target name")]
    InvalidPoolName,
    #[error("invalid owned closure plan: {0}")]
    InvalidPlan(&'static str),
    #[error("invalid owned closure root {root}: {reason}")]
    InvalidRoot { root: PathBuf, reason: String },
    #[error("owned closure roots have overlapping transfer selections: {first} and {second}")]
    OverlappingRoots { first: PathBuf, second: PathBuf },
}

/// Outcome of syncing a single closure root during multi-root transfer.
///
/// Used to collect per-root results and enable partial failure diagnostics
/// instead of aborting the entire sync on the first dependency root failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SyncRootOutcome {
    /// Root synced successfully.
    Synced,
    /// Dependency root sync was skipped (transfer estimation indicated skip).
    Skipped { reason: String },
    /// Dependency root sync failed (non-fatal for non-primary roots).
    Failed { error: String },
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(super) struct SyncClosureManifest {
    pub(super) schema_version: &'static str,
    pub(super) generated_at_unix_ms: i64,
    pub(super) project_root: String,
    pub(super) entries: Vec<SyncClosureManifestEntry>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(super) struct SyncClosureManifestEntry {
    pub(super) order: usize,
    pub(super) local_root: String,
    pub(super) remote_root: String,
    pub(super) project_id: String,
    pub(super) root_hash: String,
    pub(super) is_primary: bool,
    mode: SyncClosureMode,
}

pub(super) const DEPENDENCY_PREFLIGHT_SCHEMA_VERSION: &str = "rch.dependency_preflight.v1";
const DEPENDENCY_PREFLIGHT_CODE_PRESENT: &str = "RCH-I410";
pub(super) const DEPENDENCY_PREFLIGHT_CODE_MISSING: &str = "RCH-E410";
pub(super) const DEPENDENCY_PREFLIGHT_CODE_STALE: &str = "RCH-E411";
pub(super) const DEPENDENCY_PREFLIGHT_CODE_UNKNOWN: &str = "RCH-E412";
pub(super) const DEPENDENCY_PREFLIGHT_CODE_POLICY: &str = "RCH-E413";
pub(super) const DEPENDENCY_PREFLIGHT_CODE_TIMEOUT: &str = "RCH-E414";
pub(super) const DEPENDENCY_PREFLIGHT_CODE_MATERIALIZATION: &str = "RCH-E415";
pub(super) const DEPENDENCY_PREFLIGHT_REMEDIATION_MISSING: &str = "Ensure every dependency root in the closure is synced and Cargo.toml plus required source entrypoints exist remotely.";
pub(super) const DEPENDENCY_PREFLIGHT_REMEDIATION_STALE: &str = "One or more dependency roots were not refreshed; rerun after successful sync of skipped roots.";
pub(super) const DEPENDENCY_PREFLIGHT_REMEDIATION_UNKNOWN: &str =
    "Dependency verification could not determine remote state; inspect sync/SSH logs and retry.";
pub(super) const DEPENDENCY_PREFLIGHT_REMEDIATION_POLICY: &str = "Path dependency topology policy failed; move dependencies under the canonical project root (path_topology.canonical_root, default /data/projects, alias /dp) and retry.";
pub(super) const DEPENDENCY_PREFLIGHT_REMEDIATION_TIMEOUT: &str = "Dependency planner timed out; rerun after system load decreases or investigate cargo metadata latency.";
pub(super) const DEPENDENCY_PREFLIGHT_REMEDIATION_MATERIALIZATION: &str = "Cargo path materialization is incomplete; repair the reported repository manifest/path dependency before retrying remote Cargo execution.";
const DEPENDENCY_PREFLIGHT_REMEDIATION_SELECTION: &str = "Restore the reported local Cargo input or include it in the transfer by adjusting .rchignore or [transfer].exclude_patterns. If the target is intentionally omitted, remove its declaration or disable its Cargo auto-discovery in Cargo.toml. rch sync --force respects transfer filters and cannot restore excluded inputs.";
const DEPENDENCY_PREFLIGHT_PATHS_PER_TIMEOUT_WINDOW: usize = 128;
const WORKSPACE_METADATA_SYNC_PATTERNS: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain",
    "rust-toolchain.toml",
    ".cargo/",
    ".cargo/**",
];

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum DependencyPreflightStatus {
    Present,
    Missing,
    Stale,
    PolicyViolation,
    Timeout,
    MaterializationUnavailable,
    Unknown,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(super) struct DependencyPreflightEvidence {
    pub(super) root: String,
    pub(super) manifest: String,
    pub(super) required_path: String,
    pub(super) required_kind: &'static str,
    pub(super) status: DependencyPreflightStatus,
    pub(super) reason_code: &'static str,
    pub(super) detail: String,
    pub(super) is_primary: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(super) struct DependencyPreflightReport {
    pub(super) schema_version: &'static str,
    pub(super) worker: String,
    pub(super) verified: bool,
    pub(super) reason_code: Option<&'static str>,
    pub(super) remediation: Option<&'static str>,
    pub(super) evidence: Vec<DependencyPreflightEvidence>,
}

#[derive(Debug, thiserror::Error)]
#[error("dependency preflight verification failed [{reason_code}]")]
pub(super) struct DependencyPreflightFailure {
    pub(super) reason_code: &'static str,
    pub(super) remediation: String,
    report: DependencyPreflightReport,
}

impl DependencyPreflightFailure {
    pub(super) fn from_report(report: DependencyPreflightReport) -> Self {
        let reason_code = report
            .reason_code
            .unwrap_or(DEPENDENCY_PREFLIGHT_CODE_UNKNOWN);
        let remediation = report
            .remediation
            .unwrap_or(DEPENDENCY_PREFLIGHT_REMEDIATION_UNKNOWN);
        Self {
            reason_code,
            remediation: dependency_preflight_remediation(reason_code, remediation, &report.worker),
            report,
        }
    }

    pub(super) fn report_json(&self) -> String {
        serde_json::to_string(&self.report).unwrap_or_else(|err| {
            format!(
                "{{\"schema_version\":\"{}\",\"verified\":false,\"reason_code\":\"{}\",\"serialization_error\":\"{}\"}}",
                DEPENDENCY_PREFLIGHT_SCHEMA_VERSION, self.reason_code, err
            )
        })
    }

    pub(super) fn evidence_summary(&self) -> String {
        dependency_preflight_evidence_summary(&self.report.evidence)
    }
}

fn dependency_preflight_remediation(
    reason_code: &str,
    remediation: &str,
    worker_id: &str,
) -> String {
    if matches!(
        reason_code,
        DEPENDENCY_PREFLIGHT_CODE_MISSING | DEPENDENCY_PREFLIGHT_CODE_STALE
    ) {
        let worker = shell_escape::escape(worker_id.into());
        return format!(
            "{remediation} To explicitly refresh this worker's RCH-managed source cache, run `rch sync --worker {worker} --force`, then rerun the Cargo command."
        );
    }

    remediation.to_string()
}

fn dependency_preflight_status_label(status: DependencyPreflightStatus) -> &'static str {
    match status {
        DependencyPreflightStatus::Present => "present",
        DependencyPreflightStatus::Missing => "missing",
        DependencyPreflightStatus::Stale => "stale",
        DependencyPreflightStatus::PolicyViolation => "policy_violation",
        DependencyPreflightStatus::Timeout => "timeout",
        DependencyPreflightStatus::MaterializationUnavailable => "materialization_unavailable",
        DependencyPreflightStatus::Unknown => "unknown",
    }
}

fn dependency_preflight_evidence_summary(evidence: &[DependencyPreflightEvidence]) -> String {
    let selected = evidence
        .iter()
        .find(|item| item.status != DependencyPreflightStatus::Present)
        .or_else(|| evidence.first());

    match selected {
        Some(item) => format!(
            "{} {} {}: {}",
            dependency_preflight_status_label(item.status),
            item.required_kind,
            item.required_path,
            item.detail
        ),
        None => "no dependency preflight evidence rows".to_string(),
    }
}

pub(super) fn parse_dependency_preflight_probe_output(
    stdout: &str,
) -> (
    std::collections::BTreeSet<String>,
    std::collections::BTreeSet<String>,
) {
    let mut present = std::collections::BTreeSet::new();
    let mut missing = std::collections::BTreeSet::new();

    for line in stdout.lines() {
        if let Some(path) = line.strip_prefix("RCH_DEP_PRESENT:") {
            present.insert(path.trim().to_string());
        } else if let Some(path) = line.strip_prefix("RCH_DEP_MISSING:") {
            missing.insert(path.trim().to_string());
        }
    }

    (present, missing)
}

fn dependency_preflight_failure_reason(
    evidence: &[DependencyPreflightEvidence],
) -> Option<(&'static str, &'static str)> {
    // For Cargo dependency-closure builds, every synchronized root must reflect
    // the current local state. Proceeding when any non-primary dependency root
    // is stale or missing can silently compile against an older sibling checkout
    // on the worker, which is worse than falling back to a local build.
    if evidence
        .iter()
        .any(|item| item.status == DependencyPreflightStatus::Missing)
    {
        return Some((
            DEPENDENCY_PREFLIGHT_CODE_MISSING,
            DEPENDENCY_PREFLIGHT_REMEDIATION_MISSING,
        ));
    }
    if evidence
        .iter()
        .any(|item| item.status == DependencyPreflightStatus::Stale)
    {
        return Some((
            DEPENDENCY_PREFLIGHT_CODE_STALE,
            DEPENDENCY_PREFLIGHT_REMEDIATION_STALE,
        ));
    }
    if evidence
        .iter()
        .any(|item| item.status == DependencyPreflightStatus::MaterializationUnavailable)
    {
        return Some((
            DEPENDENCY_PREFLIGHT_CODE_MATERIALIZATION,
            DEPENDENCY_PREFLIGHT_REMEDIATION_MATERIALIZATION,
        ));
    }
    if evidence
        .iter()
        .any(|item| item.status == DependencyPreflightStatus::Unknown)
    {
        return Some((
            DEPENDENCY_PREFLIGHT_CODE_UNKNOWN,
            DEPENDENCY_PREFLIGHT_REMEDIATION_UNKNOWN,
        ));
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DependencyPreflightCheck {
    pub(super) root: String,
    pub(super) manifest: String,
    pub(super) required_path: String,
    pub(super) required_kind: &'static str,
    pub(super) is_primary: bool,
}

fn clean_relative_cargo_path(raw: &str) -> Option<PathBuf> {
    let path = Path::new(raw);
    if path.is_absolute() {
        return None;
    }
    if path.components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return None;
    }
    Some(path.to_path_buf())
}

fn table_path_value(table: &toml::Table, key: &str) -> Option<PathBuf> {
    table
        .get(key)
        .and_then(toml::Value::as_str)
        .and_then(clean_relative_cargo_path)
}

fn target_array_paths(table: &toml::Table, key: &str) -> Vec<PathBuf> {
    table
        .get(key)
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_table)
        .filter_map(|target| table_path_value(target, "path"))
        .collect()
}

fn table_string_array(table: &toml::Table, key: &str) -> Vec<String> {
    table
        .get(key)
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_str)
        .map(str::to_string)
        .collect()
}

fn package_auto_discovery_enabled(table: &toml::Table, key: &str) -> bool {
    table
        .get("package")
        .and_then(toml::Value::as_table)
        .and_then(|package| package.get(key))
        .and_then(toml::Value::as_bool)
        .unwrap_or(true)
}

fn insert_existing_relative_entrypoint(
    paths: &mut std::collections::BTreeSet<PathBuf>,
    package_root: &Path,
    relative_path: impl Into<PathBuf>,
) {
    let relative_path = relative_path.into();
    if package_root.join(&relative_path).is_file() {
        paths.insert(relative_path);
    }
}

fn insert_auto_discovered_target_entrypoints(
    paths: &mut std::collections::BTreeSet<PathBuf>,
    package_root: &Path,
    relative_dir: &str,
) {
    let Ok(entries) = std::fs::read_dir(package_root.join(relative_dir)) else {
        return;
    };

    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        let file_name = entry.file_name();
        if file_type.is_file() {
            if entry.path().extension().is_some_and(|ext| ext == "rs") {
                paths.insert(PathBuf::from(relative_dir).join(file_name));
            }
        } else if file_type.is_dir() {
            insert_existing_relative_entrypoint(
                paths,
                package_root,
                PathBuf::from(relative_dir).join(file_name).join("main.rs"),
            );
        }
    }
}

pub(super) fn cargo_package_source_entrypoints(package_root: &Path) -> Vec<PathBuf> {
    let manifest_path = package_root.join("Cargo.toml");
    let Ok(contents) = std::fs::read_to_string(&manifest_path) else {
        return Vec::new();
    };
    let Ok(table) = toml::from_str::<toml::Table>(&contents) else {
        return Vec::new();
    };
    if !table.contains_key("package") {
        return Vec::new();
    }

    let mut paths = std::collections::BTreeSet::<PathBuf>::new();

    if let Some(lib_path) = table
        .get("lib")
        .and_then(toml::Value::as_table)
        .and_then(|lib| table_path_value(lib, "path"))
    {
        paths.insert(lib_path);
    } else if package_auto_discovery_enabled(&table, "autolib") || table.contains_key("lib") {
        insert_existing_relative_entrypoint(&mut paths, package_root, "src/lib.rs");
    }

    if package_auto_discovery_enabled(&table, "autobins") {
        insert_existing_relative_entrypoint(&mut paths, package_root, "src/main.rs");
        insert_auto_discovered_target_entrypoints(&mut paths, package_root, "src/bin");
    }
    if package_auto_discovery_enabled(&table, "autoexamples") {
        insert_auto_discovered_target_entrypoints(&mut paths, package_root, "examples");
    }
    if package_auto_discovery_enabled(&table, "autotests") {
        insert_auto_discovered_target_entrypoints(&mut paths, package_root, "tests");
    }
    if package_auto_discovery_enabled(&table, "autobenches") {
        insert_auto_discovered_target_entrypoints(&mut paths, package_root, "benches");
    }

    for key in ["bin", "example", "test", "bench"] {
        paths.extend(target_array_paths(&table, key));
    }

    paths.into_iter().collect()
}

fn cargo_manifest_table(package_root: &Path) -> Option<toml::Table> {
    let manifest_path = package_root.join("Cargo.toml");
    let contents = std::fs::read_to_string(&manifest_path).ok()?;
    toml::from_str::<toml::Table>(&contents).ok()
}

fn has_glob_meta(pattern: &str) -> bool {
    pattern
        .bytes()
        .any(|byte| matches!(byte, b'*' | b'?' | b'['))
}

fn path_slash_string(path: &Path) -> Option<String> {
    Some(
        path.to_str()?
            .trim_start_matches("./")
            .replace(std::path::MAIN_SEPARATOR, "/"),
    )
}

fn workspace_exclude_matches(relative_member: &Path, exclude_patterns: &[String]) -> bool {
    let Some(relative_member) = path_slash_string(relative_member) else {
        return false;
    };

    exclude_patterns.iter().any(|pattern| {
        let Some(pattern_path) = clean_relative_cargo_path(pattern) else {
            return false;
        };
        let Some(pattern_slash) = path_slash_string(&pattern_path) else {
            return false;
        };
        if has_glob_meta(&pattern_slash) {
            glob::Pattern::new(&pattern_slash)
                .map(|compiled| compiled.matches(&relative_member))
                .unwrap_or(false)
        } else {
            relative_member == pattern_slash
                || relative_member
                    .strip_prefix(&pattern_slash)
                    .is_some_and(|suffix| suffix.starts_with('/'))
        }
    })
}

fn workspace_member_manifest_paths(workspace_root: &Path) -> Vec<PathBuf> {
    let Some(table) = cargo_manifest_table(workspace_root) else {
        return Vec::new();
    };
    let Some(workspace) = table.get("workspace").and_then(toml::Value::as_table) else {
        return Vec::new();
    };

    let members = table_string_array(workspace, "members");
    let exclude_patterns = table_string_array(workspace, "exclude");
    let mut manifests = std::collections::BTreeSet::<PathBuf>::new();

    for member in members {
        let Some(member_path) = clean_relative_cargo_path(&member) else {
            continue;
        };
        if has_glob_meta(&member) {
            let glob_path = workspace_root.join(&member_path).join("Cargo.toml");
            let Some(glob_pattern) = glob_path.to_str() else {
                continue;
            };
            let Ok(entries) = glob::glob(glob_pattern) else {
                continue;
            };
            for entry in entries.flatten() {
                if !entry.is_file() {
                    continue;
                }
                let Ok(relative_manifest) = entry.strip_prefix(workspace_root) else {
                    continue;
                };
                let Some(relative_member) = relative_manifest.parent() else {
                    continue;
                };
                if !workspace_exclude_matches(relative_member, &exclude_patterns) {
                    manifests.insert(relative_manifest.to_path_buf());
                }
            }
        } else {
            let relative_manifest = member_path.join("Cargo.toml");
            if workspace_root.join(&relative_manifest).is_file()
                && !workspace_exclude_matches(&member_path, &exclude_patterns)
            {
                manifests.insert(relative_manifest);
            }
        }
    }

    manifests.into_iter().collect()
}

pub(super) fn cargo_workspace_member_source_entrypoints(workspace_root: &Path) -> Vec<PathBuf> {
    let mut paths = std::collections::BTreeSet::<PathBuf>::new();
    for manifest_path in workspace_member_manifest_paths(workspace_root) {
        paths.insert(manifest_path.clone());
        if let Some(member_root) = manifest_path.parent() {
            paths.extend(
                cargo_package_source_entrypoints(&workspace_root.join(member_root))
                    .into_iter()
                    .map(|entrypoint| member_root.join(entrypoint)),
            );
        }
    }

    paths.into_iter().collect()
}

pub(super) fn dependency_preflight_checks_for_entry(
    entry: &SyncClosurePlanEntry,
) -> Vec<DependencyPreflightCheck> {
    let remote_root = PathBuf::from(&entry.remote_root);
    let manifest = remote_root.join("Cargo.toml").to_string_lossy().to_string();
    let mut checks = Vec::new();
    checks.push(DependencyPreflightCheck {
        root: entry.remote_root.clone(),
        manifest: manifest.clone(),
        required_path: manifest.clone(),
        required_kind: "manifest",
        is_primary: entry.is_primary,
    });

    if entry.mode == SyncClosureMode::Full {
        checks.extend(
            cargo_package_source_entrypoints(&entry.local_root)
                .into_iter()
                .map(|relative_path| DependencyPreflightCheck {
                    root: entry.remote_root.clone(),
                    manifest: manifest.clone(),
                    required_path: remote_root
                        .join(relative_path)
                        .to_string_lossy()
                        .to_string(),
                    required_kind: "source_entrypoint",
                    is_primary: entry.is_primary,
                }),
        );
        checks.extend(
            cargo_workspace_member_source_entrypoints(&entry.local_root)
                .into_iter()
                .map(|relative_path| DependencyPreflightCheck {
                    root: entry.remote_root.clone(),
                    manifest: manifest.clone(),
                    required_path: remote_root
                        .join(relative_path)
                        .to_string_lossy()
                        .to_string(),
                    required_kind: "source_entrypoint",
                    is_primary: entry.is_primary,
                }),
        );
    }

    checks.sort_by(|left, right| {
        (&left.required_path, left.required_kind).cmp(&(&right.required_path, right.required_kind))
    });
    checks.dedup_by(|left, right| {
        left.required_path == right.required_path && left.required_kind == right.required_kind
    });
    checks
}

pub(super) fn synced_dependency_preflight_checks(
    root_outcomes: &[(SyncClosurePlanEntry, SyncRootOutcome)],
) -> Vec<DependencyPreflightCheck> {
    root_outcomes
        .iter()
        .filter(|(_, outcome)| matches!(outcome, SyncRootOutcome::Synced))
        .flat_map(|(entry, _)| dependency_preflight_checks_for_entry(entry))
        .collect()
}

/// Prove that the actual transfer can supply its required Cargo inputs before
/// uploading or probing the worker. A retained, excluded worker file must not
/// make an impossible source closure appear healthy (#135).
///
/// `authorities` are package roots projected onto this transfer; a repository
/// basis may have no Cargo.toml of its own. Reuse rsync's real selection instead
/// of interpreting its patterns again, including tracked-input exceptions and
/// the covering root's .rchignore.
pub(super) async fn verify_selected_dependency_inputs(
    worker: &WorkerConfig,
    transfer: &SyncClosurePlanEntry,
    authorities: &[&SyncClosurePlanEntry],
    pipeline: &TransferPipeline,
    captured_selection: Option<Vec<PathBuf>>,
) -> anyhow::Result<()> {
    if authorities.is_empty() {
        return Ok(());
    }
    let selected: std::collections::BTreeSet<_> = match captured_selection {
        Some(paths) => paths,
        None if WorkerPlatform::from_worker(worker).is_windows() => {
            pipeline.enumerate_source_upload_files().await?
        }
        None => pipeline.enumerate_source_content_selection().await?.0,
    }
    .into_iter()
    .collect();
    let mut checks: Vec<_> = authorities
        .iter()
        .flat_map(|entry| dependency_preflight_checks_for_entry(entry))
        .collect();
    checks.sort_by(|left, right| {
        (&left.required_path, left.required_kind).cmp(&(&right.required_path, right.required_kind))
    });
    checks.dedup_by(|left, right| {
        left.required_path == right.required_path && left.required_kind == right.required_kind
    });
    let mut evidence = Vec::new();
    for check in checks {
        let relative = Path::new(&check.required_path)
            .strip_prefix(&transfer.remote_root)
            .context("Cargo preflight input is outside its covering source transfer")?;
        if selected.contains(relative) {
            continue;
        }
        let local = transfer.local_root.join(relative);
        let detail = if local.is_file() {
            format!(
                "required Cargo {} {} is excluded from the source transfer rooted at {}; check {} and [transfer].exclude_patterns; a stale worker copy cannot satisfy this input",
                check.required_kind,
                local.display(),
                transfer.local_root.display(),
                transfer.local_root.join(".rchignore").display(),
            )
        } else {
            format!(
                "required Cargo {} {} is missing from the local source transfer rooted at {}; restore the input or correct its Cargo.toml declaration",
                check.required_kind,
                local.display(),
                transfer.local_root.display(),
            )
        };
        evidence.push(DependencyPreflightEvidence {
            root: check.root,
            manifest: check.manifest,
            required_path: check.required_path,
            required_kind: check.required_kind,
            status: DependencyPreflightStatus::MaterializationUnavailable,
            reason_code: DEPENDENCY_PREFLIGHT_CODE_MATERIALIZATION,
            detail,
            is_primary: check.is_primary,
        });
    }
    if evidence.is_empty() {
        return Ok(());
    }
    Err(
        DependencyPreflightFailure::from_report(DependencyPreflightReport {
            schema_version: DEPENDENCY_PREFLIGHT_SCHEMA_VERSION,
            worker: worker.id.as_str().to_owned(),
            verified: false,
            reason_code: Some(DEPENDENCY_PREFLIGHT_CODE_MATERIALIZATION),
            remediation: Some(DEPENDENCY_PREFLIGHT_REMEDIATION_SELECTION),
            evidence,
        })
        .into(),
    )
}

pub(super) fn build_dependency_preflight_report(
    worker: &WorkerConfig,
    root_outcomes: &[(SyncClosurePlanEntry, SyncRootOutcome)],
    present_paths: &std::collections::BTreeSet<String>,
    missing_paths: &std::collections::BTreeSet<String>,
    probe_failure: Option<&str>,
) -> DependencyPreflightReport {
    let mut evidence = Vec::new();
    let mut unknown_probe_samples = std::collections::BTreeSet::<(String, &'static str)>::new();

    for (entry, outcome) in root_outcomes {
        for check in dependency_preflight_checks_for_entry(entry) {
            let (status, reason_code, detail) = match outcome {
                SyncRootOutcome::Synced => {
                    if missing_paths.contains(&check.required_path) {
                        let detail = match check.required_kind {
                            "manifest" => "required Cargo.toml is missing on remote worker",
                            "source_entrypoint" => {
                                "required package source entrypoint is missing on remote worker"
                            }
                            _ => "required dependency path is missing on remote worker",
                        };
                        (
                            DependencyPreflightStatus::Missing,
                            DEPENDENCY_PREFLIGHT_CODE_MISSING,
                            format!("{detail}: {}", check.required_path),
                        )
                    } else if present_paths.contains(&check.required_path) {
                        (
                            DependencyPreflightStatus::Present,
                            DEPENDENCY_PREFLIGHT_CODE_PRESENT,
                            format!(
                                "required {} present after current sync: {}",
                                check.required_kind, check.required_path
                            ),
                        )
                    } else {
                        let detail = probe_failure
                            .map(|failure| {
                                format!(
                                    "dependency probe unavailable for {} under {}; sample required_path={}; additional unreported paths for this root/kind share this failure; {}",
                                    check.required_kind,
                                    check.root,
                                    check.required_path,
                                    failure
                                )
                            })
                            .unwrap_or_else(|| {
                                format!(
                                    "probe output omitted status for synced required path: {}",
                                    check.required_path
                                )
                            });
                        (
                            DependencyPreflightStatus::Unknown,
                            DEPENDENCY_PREFLIGHT_CODE_UNKNOWN,
                            detail,
                        )
                    }
                }
                SyncRootOutcome::Skipped { reason } => (
                    DependencyPreflightStatus::Stale,
                    DEPENDENCY_PREFLIGHT_CODE_STALE,
                    format!(
                        "dependency root skipped before verification for {}: {}",
                        check.required_path, reason
                    ),
                ),
                SyncRootOutcome::Failed { error } => (
                    DependencyPreflightStatus::Unknown,
                    DEPENDENCY_PREFLIGHT_CODE_UNKNOWN,
                    format!(
                        "dependency root sync failed before verification for {}: {}",
                        check.required_path, error
                    ),
                ),
            };

            if probe_failure.is_some()
                && status == DependencyPreflightStatus::Unknown
                && matches!(outcome, SyncRootOutcome::Synced)
                && !unknown_probe_samples.insert((check.root.clone(), check.required_kind))
            {
                continue;
            }

            evidence.push(DependencyPreflightEvidence {
                root: check.root,
                manifest: check.manifest,
                required_path: check.required_path,
                required_kind: check.required_kind,
                status,
                reason_code,
                detail,
                is_primary: check.is_primary,
            });
        }
    }

    if evidence.is_empty() {
        for (entry, outcome) in root_outcomes {
            let manifest = PathBuf::from(&entry.remote_root)
                .join("Cargo.toml")
                .to_string_lossy()
                .to_string();
            let (status, reason_code, detail) = match outcome {
                SyncRootOutcome::Synced => (
                    DependencyPreflightStatus::Unknown,
                    DEPENDENCY_PREFLIGHT_CODE_UNKNOWN,
                    "dependency preflight had no required paths to verify".to_string(),
                ),
                SyncRootOutcome::Skipped { reason } => (
                    DependencyPreflightStatus::Stale,
                    DEPENDENCY_PREFLIGHT_CODE_STALE,
                    format!("dependency root skipped before verification: {}", reason),
                ),
                SyncRootOutcome::Failed { error } => (
                    DependencyPreflightStatus::Unknown,
                    DEPENDENCY_PREFLIGHT_CODE_UNKNOWN,
                    format!("dependency root sync failed before verification: {}", error),
                ),
            };
            evidence.push(DependencyPreflightEvidence {
                root: entry.remote_root.clone(),
                manifest: manifest.clone(),
                required_path: manifest,
                required_kind: "manifest",
                status,
                reason_code,
                detail,
                is_primary: entry.is_primary,
            });
        }
    }

    let (verified, reason_code, remediation) = match dependency_preflight_failure_reason(&evidence)
    {
        Some((reason_code, remediation)) => (false, Some(reason_code), Some(remediation)),
        None => (true, None, None),
    };

    DependencyPreflightReport {
        schema_version: DEPENDENCY_PREFLIGHT_SCHEMA_VERSION,
        worker: worker.id.as_str().to_string(),
        verified,
        reason_code,
        remediation,
        evidence,
    }
}

pub(super) fn canonicalize_sync_root_for_plan(root: &Path, policy: &PathTopologyPolicy) -> PathBuf {
    normalize_dependency_root_for_runtime(root, policy)
        .or_else(|| std::fs::canonicalize(root).ok())
        .unwrap_or_else(|| root.to_path_buf())
}

/// Native build graphs and relative includes may read siblings of the invocation
/// directory. The nearest repository is their source boundary, while execution
/// and artifact paths remain relative to the original cwd. Never climb outside
/// the configured topology or through a nested repository/worktree boundary.
/// Other command families retain their own source-selection rules.
pub(super) fn native_repository_source_root(
    invocation: &Path,
    kind: Option<CompilationKind>,
    policy: &PathTopologyPolicy,
) -> anyhow::Result<Option<PathBuf>> {
    if !matches!(
        kind,
        Some(
            CompilationKind::Gcc
                | CompilationKind::Gpp
                | CompilationKind::Clang
                | CompilationKind::Clangpp
                | CompilationKind::Make
                | CompilationKind::Ninja
                | CompilationKind::Meson
                | CompilationKind::CmakeBuild
        )
    ) {
        return Ok(None);
    }
    let normalized = normalize_project_path_with_policy(invocation, policy)
        .context("native invocation is outside the configured source topology")?;
    anyhow::ensure!(
        normalized.canonical_path() == invocation && invocation.is_dir(),
        "native invocation changed during source planning"
    );
    for (depth, ancestor) in invocation
        .ancestors()
        .take_while(|ancestor| ancestor.starts_with(normalized.canonical_root()))
        .enumerate()
    {
        anyhow::ensure!(
            depth < 64,
            "native repository ancestry exceeds its depth limit"
        );
        match std::fs::symlink_metadata(ancestor.join(".git")) {
            Ok(metadata) => {
                anyhow::ensure!(
                    !metadata.file_type().is_symlink() && (metadata.is_dir() || metadata.is_file()),
                    "native repository boundary is not an ordinary Git directory or worktree file"
                );
                let root = normalize_project_path_with_policy(ancestor, policy)
                    .context("native repository is outside the configured source topology")?;
                anyhow::ensure!(
                    root.canonical_path() == ancestor && invocation.starts_with(ancestor),
                    "native repository changed during source planning"
                );
                return Ok(Some(ancestor.to_owned()));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("inspect native repository boundary"),
        }
    }
    // Without a repository boundary, preserve the existing cwd-based planner,
    // including workspace metadata used by native wrappers around Cargo.
    Ok(None)
}

/// A native source selection is already complete within its repository. Do not
/// interpret an incidental Cargo.toml or add an enclosing Cargo workspace.
pub(super) fn build_native_sync_closure_plan(
    source_root: &Path,
    project_hash: &str,
    policy: &PathTopologyPolicy,
) -> anyhow::Result<Vec<SyncClosurePlanEntry>> {
    let normalized = normalize_project_path_with_policy(source_root, policy)
        .context("native source root is outside the configured source topology")?;
    anyhow::ensure!(
        normalized.canonical_path() == source_root && source_root.is_dir(),
        "native source root changed before synchronization"
    );
    Ok(vec![SyncClosurePlanEntry {
        local_root: source_root.to_owned(),
        remote_root: map_sync_root_to_remote_root(source_root, policy),
        project_id: project_id_from_path(source_root),
        root_hash: project_hash.to_owned(),
        is_primary: true,
        mode: SyncClosureMode::Full,
    }])
}

fn enclosing_workspace_root_for_sync_root(
    root: &Path,
    policy: &PathTopologyPolicy,
) -> Option<PathBuf> {
    // Inheritance and transfer must agree on the owner, including an explicit
    // package.workspace outside the member's ancestor chain. Otherwise the
    // paths can resolve locally while the worker lacks Cargo.toml/Cargo.lock.
    rch_common::cargo_path_deps::resolve_cargo_workspace_root_with_policy(root, policy)
        .ok()
        .flatten()
        .filter(|workspace| workspace != root)
}

pub(super) fn workspace_metadata_sync_patterns() -> Vec<String> {
    WORKSPACE_METADATA_SYNC_PATTERNS
        .iter()
        .map(|pattern| (*pattern).to_string())
        .collect()
}

fn effective_sync_topology_roots(policy: &PathTopologyPolicy) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    roots.push(policy.canonical_root().to_path_buf());
    roots.push(policy.alias_root().to_path_buf());

    if !policy.canonical_root().exists()
        && let Ok(alias_target) = std::fs::canonicalize(policy.alias_root())
    {
        roots.push(alias_target);
    }

    roots.sort();
    roots.dedup();
    roots
}

/// Returns `true` if `path` is within the allowed topology roots.
pub(super) fn is_within_sync_topology(path: &Path, policy: &PathTopologyPolicy) -> bool {
    effective_sync_topology_roots(policy)
        .into_iter()
        .any(|root| path.starts_with(&root))
}

fn map_sync_root_to_remote_root(path: &Path, policy: &PathTopologyPolicy) -> String {
    // The remote canonical root comes from the same policy the rest of the
    // hook uses, never the compile-time `DEFAULT_CANONICAL_PROJECT_ROOT`,
    // because hosts that don't ship `/data/projects` (which is most of them)
    // configure their own canonical via `~/.config/rch/config.toml` and
    // would otherwise see their `[path_topology]` setting silently ignored
    // for the sync-target translation step. See rch#15.
    let remote_root = policy.canonical_root();

    for root in effective_sync_topology_roots(policy) {
        if let Ok(relative) = path.strip_prefix(&root) {
            // Joining an empty suffix appends a separator. A project at the
            // topology root must retain its exact canonical authority spelling.
            if relative.as_os_str().is_empty() {
                return remote_root.to_string_lossy().to_string();
            }
            return remote_root.join(relative).to_string_lossy().to_string();
        }
    }

    path.to_string_lossy().to_string()
}

/// Relocate an off-root (`RCH_CANONICAL_PROJECT_ROOT`) local closure root under
/// `<remote_base>/offroot/<16-hex-hash>/<relative_or_project_id>` so worker
/// mirrors never land in `/private/tmp/...` or unowned scratch roots (bd-5edh1).
pub(super) fn map_offroot_sync_root_to_remote_root(
    local_root: &Path,
    project_id: &str,
    policy: &PathTopologyPolicy,
    remote_base: &str,
) -> anyhow::Result<String> {
    let offroot_base = policy
        .offroot_worker_canonical_root(remote_base)
        .map_err(|error| anyhow::anyhow!("invalid off-root staging base: {error}"))?;
    for root in effective_sync_topology_roots(policy) {
        if let Ok(relative) = local_root.strip_prefix(&root) {
            if relative.as_os_str().is_empty() {
                let leaf = if project_id.trim().is_empty() {
                    local_root
                        .file_name()
                        .and_then(|n| n.to_str())
                        .filter(|s| !s.is_empty())
                        .unwrap_or("project")
                } else {
                    project_id
                };
                return Ok(offroot_base.join(leaf).to_string_lossy().to_string());
            }
            return Ok(offroot_base.join(relative).to_string_lossy().to_string());
        }
    }
    let leaf = if project_id.trim().is_empty() {
        "project"
    } else {
        project_id
    };
    Ok(offroot_base.join(leaf).to_string_lossy().to_string())
}

pub(super) fn build_sync_closure_plan(
    sync_roots: &[PathBuf],
    normalized_project_root: &Path,
    project_hash: &str,
    topology_policy: &PathTopologyPolicy,
) -> Vec<SyncClosurePlanEntry> {
    let mut ordered_entries = std::collections::BTreeSet::<(PathBuf, SyncClosureMode)>::new();
    // The entry/project root is a `Full` sync root that rsyncs its whole tree,
    // so any dependency root physically inside it is already covered. Compute it
    // up front so intra-primary members can be collapsed instead of re-synced.
    let primary_root = canonicalize_sync_root_for_plan(normalized_project_root, topology_policy);
    for root in sync_roots {
        let canonicalized = canonicalize_sync_root_for_plan(root, topology_policy);
        if !is_within_sync_topology(&canonicalized, topology_policy) {
            warn!(
                "Dependency root {} (canonicalized: {}) is outside allowed topology ({} / {}); skipping from sync closure",
                root.display(),
                canonicalized.display(),
                topology_policy.canonical_root().display(),
                topology_policy.alias_root().display(),
            );
            continue;
        }
        // Discover ownership before collapsing a member's source into the
        // primary tree: its explicit workspace may live outside that tree.
        // Keep metadata entries until the existing source-fidelity coalescing
        // checks prove coverage under the actual transfer filters.
        if let Some(workspace_root) =
            enclosing_workspace_root_for_sync_root(&canonicalized, topology_policy)
        {
            ordered_entries.insert((workspace_root, SyncClosureMode::WorkspaceMetadata));
        }
        // Intra-workspace collapse (rch#33): a member physically inside the
        // primary Full root is already transferred as part of that tree.
        if canonicalized != primary_root && canonicalized.starts_with(&primary_root) {
            continue;
        }
        ordered_entries.insert((canonicalized.clone(), SyncClosureMode::Full));
    }

    ordered_entries.insert((primary_root.clone(), SyncClosureMode::Full));
    let full_roots: Vec<PathBuf> = ordered_entries
        .iter()
        .filter(|(_, mode)| *mode == SyncClosureMode::Full)
        .map(|(root, _)| root.clone())
        .collect();
    for root in full_roots {
        ordered_entries.remove(&(root, SyncClosureMode::WorkspaceMetadata));
    }

    ordered_entries
        .into_iter()
        .map(|(root, mode)| {
            let is_primary = root == primary_root && mode == SyncClosureMode::Full;
            let root_hash = if is_primary {
                project_hash.to_string()
            } else {
                compute_project_hash_with_dependency_roots_and_policy(&root, &[], topology_policy)
            };
            SyncClosurePlanEntry {
                remote_root: map_sync_root_to_remote_root(&root, topology_policy),
                project_id: project_id_from_path(&root),
                root_hash,
                is_primary,
                mode,
                local_root: root,
            }
        })
        .collect()
}

/// Potential redundant roots, subject to exact transfer-selection verification.
/// An ancestor Full root is only a candidate owner: its root-relative filters
/// may select different files. Never absorb the primary execution directory.
pub(super) fn source_content_coalescing_candidates(
    plan: &[SyncClosurePlanEntry],
) -> Vec<(usize, usize)> {
    plan.iter()
        .enumerate()
        .filter(|(_, entry)| !entry.is_primary)
        .filter_map(|(child, entry)| {
            plan.iter()
                .enumerate()
                .filter(|(parent, owner)| {
                    *parent != child
                        && owner.mode == SyncClosureMode::Full
                        && entry.local_root != owner.local_root
                        && entry.local_root.starts_with(&owner.local_root)
                })
                .min_by_key(|(_, owner)| (owner.local_root.components().count(), &owner.local_root))
                .map(|(parent, _)| (parent, child))
        })
        .collect()
}

/// Move a closure below `container`, a worker folder that only this build uses.
/// Every root keeps its place relative to the others. The topology root itself
/// has no name below the container, so a closure that includes it goes below
/// `projects`, as in the owned layout (bd-fg342).
pub(super) fn place_closure_in_build_container(
    plan: &mut [SyncClosurePlanEntry],
    topology_policy: &PathTopologyPolicy,
    container: &str,
    build_id: u64,
) -> anyhow::Result<()> {
    let topology_root = topology_policy.canonical_root();
    let base = if plan.iter().any(|entry| entry.local_root == topology_root) {
        format!("{container}/projects")
    } else {
        container.to_owned()
    };
    for entry in plan {
        let relative = entry
            .local_root
            .strip_prefix(topology_root)
            .with_context(|| {
                format!(
                    "source-content root {} is outside canonical topology {}",
                    entry.local_root.display(),
                    topology_root.display()
                )
            })?;
        let relative = relative.to_str().ok_or_else(|| {
            anyhow::anyhow!(
                "source-content remote relative path is not UTF-8: {}",
                relative.display()
            )
        })?;
        anyhow::ensure!(
            !relative.chars().any(char::is_control),
            "the path of source-content root {:?} contains a control character",
            entry.local_root
        );
        entry.root_hash = blake3::hash(
            format!(
                "rch.source_content_root_hash.v1\0{}\0{build_id}\0{relative}",
                entry.root_hash
            )
            .as_bytes(),
        )
        .to_hex()
        .to_string();
        entry.remote_root = if relative.is_empty() {
            base.clone()
        } else {
            format!("{base}/{relative}")
        };
    }
    Ok(())
}

/// Project an exact closure beneath one owned non-Git source container without
/// flattening sibling dependencies or their enclosing workspace metadata.
///
/// Both paths are stable across source edits. The existing pool name already
/// binds the project, worker, toolchain, target, profile, and features; the new
/// domain additionally binds the worker base and complete transfer layout. This
/// migrates artifacts that embedded a different source path without turning
/// every invocation into a cold build. Content identity belongs to the receipt
/// and freshness ledger, never to this path key.
pub(super) fn build_owned_sync_closure_layout(
    plan: &[SyncClosurePlanEntry],
    topology_policy: &PathTopologyPolicy,
    remote_base: &str,
    legacy_pool_name: &str,
) -> Result<OwnedSyncClosureLayout, OwnedSyncClosureLayoutError> {
    use OwnedSyncClosureLayoutError as Error;

    let base = rch_common::types::validate_remote_base(remote_base).map_err(Error::InvalidBase)?;
    if base.chars().any(char::is_control)
        || base.contains('\\')
        || base.split('/').any(|part| part == "." || part == "..")
    {
        return Err(Error::InvalidBase("invalid path component".into()));
    }
    let base: PathBuf = Path::new(&base).components().collect();
    let base = base
        .to_str()
        .ok_or_else(|| Error::InvalidBase("path is not UTF-8".into()))?;
    let (pool_prefix, _) = legacy_pool_name
        .rsplit_once("-pool-")
        .filter(|(prefix, key)| {
            prefix.starts_with(".rch-target-")
                && prefix.len() > ".rch-target-".len()
                && prefix[".rch-target-".len()..]
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
                && key.len() == 32
                && key.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
        .ok_or(Error::InvalidPoolName)?;
    if plan.iter().filter(|entry| entry.is_primary).count() != 1
        || plan
            .iter()
            .any(|entry| entry.is_primary && entry.mode != SyncClosureMode::Full)
    {
        return Err(Error::InvalidPlan(
            "exactly one full primary root is required",
        ));
    }

    let mut topology_root = None;
    let mut entries = Vec::with_capacity(plan.len());
    for entry in plan {
        let normalized = normalize_project_path_with_policy(&entry.local_root, topology_policy)
            .map_err(|error| Error::InvalidRoot {
                root: entry.local_root.clone(),
                reason: error.to_string(),
            })?;
        if topology_root
            .as_ref()
            .is_some_and(|root| root != normalized.canonical_root())
        {
            return Err(Error::InvalidPlan(
                "canonical topology changed during planning",
            ));
        }
        topology_root = Some(normalized.canonical_root().to_path_buf());
        let relative = normalized
            .canonical_path()
            .strip_prefix(normalized.canonical_root())
            .map_err(|_| Error::InvalidPlan("root escaped its normalized topology"))?;
        let literal = relative.to_str().ok_or_else(|| Error::InvalidRoot {
            root: entry.local_root.clone(),
            reason: "path is not UTF-8".into(),
        })?;
        if !normalized.canonical_path().is_dir()
            || literal.chars().any(char::is_control)
            || literal.contains('\\')
            || relative
                .components()
                .any(|part| !matches!(part, std::path::Component::Normal(_)))
        {
            return Err(Error::InvalidRoot {
                root: entry.local_root.clone(),
                reason: "root must be a directory with literal path components".into(),
            });
        }
        let mut entry = entry.clone();
        entry.local_root = normalized.canonical_path().to_path_buf();
        entries.push((relative.to_path_buf(), entry));
    }
    entries.sort_by(|(left, _), (right, _)| left.cmp(right));
    for (index, (ancestor, entry)) in entries.iter().enumerate() {
        for (descendant, other) in &entries[index + 1..] {
            let Ok(relative) = descendant.strip_prefix(ancestor) else {
                continue;
            };
            // Metadata ancestors intentionally coexist with package roots. Its
            // selected .cargo subtree and direct metadata names must not overlap
            // another root, and a full ancestor already owns every descendant.
            let metadata_overlap = relative.components().next().is_some_and(|part| {
                matches!(
                    part.as_os_str().to_str(),
                    Some(
                        ".cargo"
                            | "Cargo.toml"
                            | "Cargo.lock"
                            | "rust-toolchain"
                            | "rust-toolchain.toml"
                    )
                )
            });
            if relative.as_os_str().is_empty()
                || entry.mode == SyncClosureMode::Full
                || metadata_overlap
            {
                return Err(Error::OverlappingRoots {
                    first: entry.local_root.clone(),
                    second: other.local_root.clone(),
                });
            }
        }
    }

    fn field(hasher: &mut blake3::Hasher, value: &[u8]) {
        hasher.update(&(value.len() as u64).to_le_bytes());
        hasher.update(value);
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"rch-source-content-pair-layout-v1\0");
    field(&mut hasher, base.as_bytes());
    field(&mut hasher, legacy_pool_name.as_bytes());
    for (relative, entry) in &entries {
        field(
            &mut hasher,
            relative.to_str().expect("validated UTF-8 path").as_bytes(),
        );
        field(
            &mut hasher,
            match entry.mode {
                SyncClosureMode::Full => b"full",
                SyncClosureMode::WorkspaceMetadata => b"workspace_metadata",
            },
        );
        field(&mut hasher, &[u8::from(entry.is_primary)]);
    }
    let key = hasher.finalize().to_hex()[..32].to_string();
    let source_root = format!("{base}/source-content-pair-{key}");
    let projected_root = Path::new(&source_root).join("projects");
    let plan = entries
        .into_iter()
        .map(|(relative, mut entry)| {
            let destination = if relative.as_os_str().is_empty() {
                projected_root.clone()
            } else {
                projected_root.join(relative)
            };
            entry.remote_root = destination.to_string_lossy().into_owned();
            entry
        })
        .collect();
    Ok(OwnedSyncClosureLayout {
        source_root,
        pooled_target_name: format!("{pool_prefix}-pool-{key}"),
        plan,
    })
}

pub(super) fn build_sync_closure_manifest(
    plan: &[SyncClosurePlanEntry],
    normalized_project_root: &Path,
) -> SyncClosureManifest {
    let generated_at_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default();
    let entries = plan
        .iter()
        .enumerate()
        .map(|(idx, entry)| SyncClosureManifestEntry {
            order: idx + 1,
            local_root: entry.local_root.to_string_lossy().to_string(),
            remote_root: entry.remote_root.clone(),
            project_id: entry.project_id.clone(),
            root_hash: entry.root_hash.clone(),
            is_primary: entry.is_primary,
            mode: entry.mode,
        })
        .collect();
    SyncClosureManifest {
        schema_version: "rch.sync_closure_manifest.v2",
        generated_at_unix_ms,
        project_root: normalized_project_root.to_string_lossy().to_string(),
        entries,
    }
}

pub(super) async fn verify_remote_dependency_manifests(
    worker: &WorkerConfig,
    root_outcomes: &[(SyncClosurePlanEntry, SyncRootOutcome)],
    reporter: &HookReporter,
    source_identity: Option<&str>,
) -> anyhow::Result<()> {
    if should_skip_remote_preflight(worker) {
        reporter.verbose("[RCH] remote dependency preflight skipped in mock mode");
        return Ok(());
    }
    if root_outcomes.is_empty() {
        return Ok(());
    }

    let synced_checks = synced_dependency_preflight_checks(root_outcomes);

    let mut present_paths = std::collections::BTreeSet::new();
    let mut missing_paths = std::collections::BTreeSet::new();
    let mut probe_failure: Option<String> = None;

    if let Some(verify_cmd) = build_remote_dependency_preflight_command(&synced_checks) {
        let timeout = dependency_preflight_timeout(synced_checks.len());
        let verify_cmd = match source_identity {
            Some(identity) => crate::transfer::source_activity_bounded_script(
                &super::ssh::source_authority_activity_prefix(identity)?,
                &verify_cmd,
                timeout,
            ),
            None => verify_cmd,
        };
        // Stdin transport has no argv-size limit. Probe the entire closure in
        // one SSH session instead of paying a handshake and login-shell startup
        // for every 128 paths. Retain the former batches' total timeout budget.
        match run_offload_preflight_script(worker, &verify_cmd, timeout).await {
            Ok(output) => {
                let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                let (present, missing) = parse_dependency_preflight_probe_output(&stdout);
                // Do not publish positive evidence from a failed SSH session.
                // Even complete stdout can arrive before a transport failure;
                // otherwise the report can say verified despite probe_failure.
                let expected_missing_exit = output.status.code() == Some(43) && !missing.is_empty();
                if output.status.success() || expected_missing_exit {
                    present_paths.extend(present);
                    missing_paths.extend(missing);
                } else {
                    probe_failure = Some(format!(
                        "probe exited with status {:?}; stdout='{}'; stderr='{}'",
                        output.status.code(),
                        stdout,
                        stderr
                    ));
                }
            }
            Err(err) => {
                probe_failure = Some(err.to_string());
            }
        }
    }

    let report = build_dependency_preflight_report(
        worker,
        root_outcomes,
        &present_paths,
        &missing_paths,
        probe_failure.as_deref(),
    );
    let report_json = serde_json::to_string(&report).unwrap_or_else(|err| {
        format!(
            "{{\"schema_version\":\"{}\",\"verified\":false,\"reason_code\":\"{}\",\"serialization_error\":\"{}\"}}",
            DEPENDENCY_PREFLIGHT_SCHEMA_VERSION, DEPENDENCY_PREFLIGHT_CODE_UNKNOWN, err
        )
    });
    reporter.verbose(&format!(
        "[RCH] dependency preflight report: {}",
        report_json
    ));
    if report.verified {
        reporter.verbose(&format!(
            "[RCH] remote dependency preflight verified {} roots on {}",
            report.evidence.len(),
            worker.id
        ));
        return Ok(());
    }

    let failure = DependencyPreflightFailure::from_report(report);
    let evidence_summary = failure.evidence_summary();
    warn!(
        "Remote dependency preflight blocked remote execution on {} [{}] remediation='{}' evidence='{}'",
        worker.id, failure.reason_code, failure.remediation, evidence_summary
    );
    reporter.verbose(&format!(
        "[RCH] dependency preflight remediation [{}]: {}",
        failure.reason_code, failure.remediation
    ));
    Err(failure.into())
}

pub(super) fn build_remote_dependency_preflight_command(
    checks: &[DependencyPreflightCheck],
) -> Option<String> {
    if checks.is_empty() {
        return None;
    }

    let commands = checks
        .iter()
        .map(|check| {
            let escaped = shell_escape::escape(check.required_path.clone().into());
            escaped.to_string()
        })
        .collect::<Vec<_>>()
        .join(" ");

    Some(format!(
        "missing=0; for required in {commands}; do if [ -f \"$required\" ]; then printf 'RCH_DEP_PRESENT:%s\\n' \"$required\"; else printf 'RCH_DEP_MISSING:%s\\n' \"$required\"; missing=1; fi; done; if [ \"$missing\" -ne 0 ]; then exit 43; fi; echo RCH_REMOTE_DEPENDENCIES_OK"
    ))
}

pub(super) fn dependency_preflight_timeout(check_count: usize) -> Duration {
    let windows = check_count
        .div_ceil(DEPENDENCY_PREFLIGHT_PATHS_PER_TIMEOUT_WINDOW)
        .max(1);
    Duration::from_secs(20).saturating_mul(u32::try_from(windows).unwrap_or(u32::MAX))
}

#[cfg(test)]
mod native_source_tests {
    use super::*;

    fn fixture() -> (PathBuf, PathBuf, PathBuf, PathTopologyPolicy) {
        let storage = tempfile::tempdir().unwrap().keep().canonicalize().unwrap();
        let repository = storage.join("native repository");
        let invocation = repository.join("components/app[1]");
        std::fs::create_dir_all(&invocation).unwrap();
        std::fs::create_dir(repository.join(".git")).unwrap();
        let policy = PathTopologyPolicy::new(storage.clone(), storage.join("alias"));
        (storage, repository, invocation, policy)
    }

    #[test]
    fn native_repository_source_selection_is_bounded_and_skips_cargo_planning() {
        let (storage, repository, invocation, policy) = fixture();
        // An incidental, even invalid Cargo manifest must not prevent a native
        // build or admit sources belonging to a different dependency graph.
        std::fs::write(
            storage.join("Cargo.toml"),
            "[workspace]\nmembers=['missing']\n",
        )
        .unwrap();
        std::fs::write(repository.join("Cargo.toml"), "not a Cargo manifest\n").unwrap();
        for kind in [
            CompilationKind::Gcc,
            CompilationKind::Gpp,
            CompilationKind::Clang,
            CompilationKind::Clangpp,
            CompilationKind::Make,
            CompilationKind::Ninja,
            CompilationKind::Meson,
            CompilationKind::CmakeBuild,
        ] {
            let selected = native_repository_source_root(&invocation, Some(kind), &policy)
                .unwrap()
                .unwrap();
            assert_eq!(selected, repository, "{kind:?}");
            let plan = build_native_sync_closure_plan(&selected, "native-hash", &policy).unwrap();
            assert_eq!(plan.len(), 1);
            assert_eq!(plan[0].local_root, repository);
            assert_eq!(Path::new(&plan[0].remote_root), repository);
            assert_eq!(plan[0].project_id, project_id_from_path(&repository));
            assert_eq!(plan[0].root_hash, "native-hash");
            assert!(plan[0].is_primary);
            assert_eq!(plan[0].mode, SyncClosureMode::Full);
        }
        for kind in [
            None,
            Some(CompilationKind::Rustc),
            Some(CompilationKind::CargoBuild),
            Some(CompilationKind::CargoTest),
            Some(CompilationKind::CargoDoc),
            Some(CompilationKind::GoBuild),
            Some(CompilationKind::GoTest),
            Some(CompilationKind::Tsc),
            Some(CompilationKind::BunTest),
            Some(CompilationKind::BunTypecheck),
            Some(CompilationKind::NixBuild),
            Some(CompilationKind::Job),
        ] {
            assert!(
                native_repository_source_root(&invocation, kind, &policy)
                    .unwrap()
                    .is_none()
            );
        }

        // The outer Git root is outside this deliberately narrower policy.
        let ceiling = repository.join("components");
        let limited = PathTopologyPolicy::new(ceiling.clone(), storage.join("limited-alias"));
        assert_eq!(
            native_repository_source_root(&invocation, Some(CompilationKind::Make), &limited)
                .unwrap(),
            None
        );
        let standalone = storage.join("standalone/src");
        std::fs::create_dir_all(&standalone).unwrap();
        assert_eq!(
            native_repository_source_root(&standalone, Some(CompilationKind::Gcc), &policy)
                .unwrap(),
            None
        );
        assert!(build_native_sync_closure_plan(&storage, "native-hash", &limited).is_err());
    }

    #[test]
    fn native_repository_no_marker_preserves_cargo_workspace_metadata_for_wrappers() {
        let storage = tempfile::tempdir().unwrap().keep().canonicalize().unwrap();
        let workspace = storage.join("workspace");
        let invocation = workspace.join("member");
        std::fs::create_dir_all(invocation.join("src")).unwrap();
        std::fs::write(
            workspace.join("Cargo.toml"),
            "[workspace]\nmembers=['member']\nresolver='2'\n",
        )
        .unwrap();
        std::fs::write(
            invocation.join("Cargo.toml"),
            "[package]\nname='native-wrapper-member'\nversion='0.1.0'\nedition='2021'\n",
        )
        .unwrap();
        std::fs::write(invocation.join("src/lib.rs"), "pub fn value() {}\n").unwrap();
        let policy = PathTopologyPolicy::new(storage.clone(), storage.join("alias"));
        for kind in [CompilationKind::Make, CompilationKind::CmakeBuild] {
            assert!(
                native_repository_source_root(&invocation, Some(kind), &policy)
                    .unwrap()
                    .is_none()
            );
            let selected =
                super::super::node_workspace::source_root(&invocation, Some(kind), &policy)
                    .unwrap();
            assert_eq!(selected, invocation);
            let runtime = build_dependency_runtime_plan(
                &selected,
                Some(kind),
                &HookReporter::new(OutputVisibility::None),
                &policy,
            );
            assert!(runtime.fail_open_decision.is_none());
            let plan =
                build_sync_closure_plan(&runtime.sync_roots, &selected, "native-hash", &policy);
            assert_eq!(plan.len(), 2);
            assert!(plan.iter().any(|entry| entry.local_root == workspace
                && entry.mode == SyncClosureMode::WorkspaceMetadata
                && !entry.is_primary));
            assert!(plan.iter().any(|entry| entry.local_root == invocation
                && entry.mode == SyncClosureMode::Full
                && entry.is_primary));
        }
    }

    #[test]
    fn native_repository_source_selection_stops_at_nested_repositories_and_worktrees() {
        let (storage, repository, invocation, policy) = fixture();
        let nested = repository.join("components");
        std::fs::create_dir(nested.join(".git")).unwrap();
        assert_eq!(
            native_repository_source_root(&invocation, Some(CompilationKind::Ninja), &policy)
                .unwrap(),
            Some(nested)
        );
        let worktree = storage.join("linked worktree");
        let worktree_cwd = worktree.join("src/tool");
        std::fs::create_dir_all(&worktree_cwd).unwrap();
        std::fs::write(
            worktree.join(".git"),
            "gitdir: ../native repository/.git/worktrees/linked\n",
        )
        .unwrap();
        assert_eq!(
            native_repository_source_root(&worktree_cwd, Some(CompilationKind::Clang), &policy)
                .unwrap(),
            Some(worktree)
        );
    }

    #[cfg(unix)]
    #[test]
    fn native_repository_source_selection_refuses_ambiguous_boundaries_and_path_drift() {
        let (storage, repository, invocation, policy) = fixture();
        std::os::unix::fs::symlink(repository.join(".git"), invocation.join(".git")).unwrap();
        let error =
            native_repository_source_root(&invocation, Some(CompilationKind::Make), &policy)
                .unwrap_err();
        assert!(error.to_string().contains("repository boundary"));
        let alias = storage.join("unexpected-alias");
        std::os::unix::fs::symlink(&repository, &alias).unwrap();
        assert!(
            native_repository_source_root(&alias, Some(CompilationKind::Gcc), &policy).is_err()
        );
        assert!(build_native_sync_closure_plan(&alias, "native-hash", &policy).is_err());
        assert!(
            native_repository_source_root(
                &storage.join("absent"),
                Some(CompilationKind::Gcc),
                &policy
            )
            .is_err()
        );
    }
}

#[cfg(all(test, unix))]
mod source_selection_tests {
    use super::*;
    use rch_common::test_guard;
    use std::fs;

    fn fixture(extra: &str) -> (tempfile::TempDir, SyncClosurePlanEntry, WorkerConfig) {
        let storage = tempfile::tempdir().unwrap();
        let root = storage.path().join("package with ' quote");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            format!(
                "[package]\nname = \"selection-fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n{extra}"
            ),
        )
        .unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn fixture() {}\n").unwrap();
        fs::write(root.join("tests/ignored.rs"), "#[test] fn fixture() {}\n").unwrap();
        let remote_root = storage.path().join("worker/source");
        let entry = SyncClosurePlanEntry {
            local_root: root,
            remote_root: remote_root.to_str().unwrap().to_owned(),
            project_id: "selection-fixture".into(),
            root_hash: "fixture".into(),
            is_primary: true,
            mode: SyncClosureMode::Full,
        };
        let worker = WorkerConfig {
            id: WorkerId::new("selection-fixture"),
            host: "selection-fixture.invalid".into(),
            ..WorkerConfig::default()
        };
        (storage, entry, worker)
    }

    fn pipeline(entry: &SyncClosurePlanEntry, settings: TransferConfig) -> TransferPipeline {
        TransferPipeline::new(
            entry.local_root.clone(),
            entry.project_id.clone(),
            entry.root_hash.clone(),
            settings,
        )
        .with_remote_path_override(entry.remote_root.clone())
    }

    #[tokio::test]
    async fn dependency_selection_rejects_ignored_entrypoint_despite_stale_worker_copy() {
        let _guard = test_guard!();
        let (_storage, entry, worker) = fixture("");
        fs::write(entry.local_root.join(".rchignore"), "/tests/ignored.rs\n").unwrap();
        for relative in ["Cargo.toml", "src/lib.rs", "tests/ignored.rs"] {
            let remote = Path::new(&entry.remote_root).join(relative);
            fs::create_dir_all(remote.parent().unwrap()).unwrap();
            fs::copy(entry.local_root.join(relative), &remote).unwrap();
        }
        let checks = dependency_preflight_checks_for_entry(&entry);
        let command = build_remote_dependency_preflight_command(&checks).unwrap();
        let old_probe = std::process::Command::new("sh")
            .args(["-c", &command])
            .output()
            .unwrap();
        assert!(old_probe.status.success(), "{old_probe:?}");

        let pipeline = pipeline(&entry, TransferConfig::default());
        let failure =
            verify_selected_dependency_inputs(&worker, &entry, &[&entry], &pipeline, None)
                .await
                .expect_err("a retained worker file cannot repair an excluded Cargo input")
                .downcast::<DependencyPreflightFailure>()
                .unwrap();
        assert_eq!(
            failure.reason_code,
            DEPENDENCY_PREFLIGHT_CODE_MATERIALIZATION
        );
        assert_eq!(failure.report.evidence.len(), 1);
        let evidence = &failure.report.evidence[0];
        assert_eq!(evidence.required_kind, "source_entrypoint");
        assert_eq!(
            Path::new(&evidence.required_path),
            Path::new(&entry.remote_root).join("tests/ignored.rs")
        );
        assert!(
            evidence
                .detail
                .contains("excluded from the source transfer")
        );
        assert!(
            evidence
                .detail
                .contains(entry.local_root.join("tests/ignored.rs").to_str().unwrap())
        );
        assert!(
            evidence
                .detail
                .contains(entry.local_root.join(".rchignore").to_str().unwrap())
        );
        assert!(
            failure
                .remediation
                .contains("cannot restore excluded inputs")
        );
        assert!(!failure.remediation.contains("rch sync --worker"));

        let prepared = super::super::source_fidelity::prepare_source_content_root(
            0,
            &entry,
            &pipeline.clone().with_sync_checksum(true),
        )
        .await
        .unwrap();
        fs::write(
            entry.local_root.join(".rchignore"),
            "# input is now selected\n",
        )
        .unwrap();
        let captured_failure = verify_selected_dependency_inputs(
            &worker,
            &entry,
            &[&entry],
            &pipeline,
            Some(prepared.selected_file_paths()),
        )
        .await
        .expect_err("receipt preflight must reuse its captured selection, not enumerate again")
        .downcast::<DependencyPreflightFailure>()
        .unwrap();
        assert_eq!(captured_failure.report, failure.report);
        verify_selected_dependency_inputs(&worker, &entry, &[&entry], &pipeline, None)
            .await
            .expect("including the required input must repair the source-policy conflict");
    }

    #[tokio::test]
    async fn dependency_selection_preserves_manifest_auto_discovery_and_explicit_targets() {
        let _guard = test_guard!();
        let (_storage, entry, worker) = fixture("autotests = false\n");
        fs::write(
            entry.local_root.join(".rchignore"),
            "/tests/\n/unrelated/\n",
        )
        .unwrap();
        fs::create_dir_all(entry.local_root.join("unrelated")).unwrap();
        fs::write(
            entry.local_root.join("unrelated/note.txt"),
            "not a Cargo input\n",
        )
        .unwrap();
        let pipeline = pipeline(&entry, TransferConfig::default());
        verify_selected_dependency_inputs(&worker, &entry, &[&entry], &pipeline, None)
            .await
            .expect("disabled targets and unrelated excluded files are not required inputs");

        let manifest = fs::read_to_string(entry.local_root.join("Cargo.toml")).unwrap();
        fs::write(
            entry.local_root.join("Cargo.toml"),
            format!("{manifest}\n[[test]]\nname = \"explicit\"\npath = \"tests/ignored.rs\"\n"),
        )
        .unwrap();
        let failure =
            verify_selected_dependency_inputs(&worker, &entry, &[&entry], &pipeline, None)
                .await
                .expect_err("an explicit test remains required when auto-discovery is disabled")
                .downcast::<DependencyPreflightFailure>()
                .unwrap();
        assert_eq!(failure.report.evidence.len(), 1);
        assert!(failure.evidence_summary().contains("tests/ignored.rs"));
    }

    #[tokio::test]
    async fn dependency_selection_checks_config_filters_for_posix_and_windows_uploads() {
        let _guard = test_guard!();
        let (_storage, entry, mut worker) = fixture("");
        let settings = TransferConfig {
            exclude_patterns: vec!["/tests/ignored.rs".into()],
            ..TransferConfig::default()
        };
        for windows in [false, true] {
            worker.tags = if windows {
                vec!["os:windows".into()]
            } else {
                Vec::new()
            };
            let pipeline = pipeline(&entry, settings.clone())
                .with_worker_platform(WorkerPlatform::from_worker(&worker));
            let failure =
                verify_selected_dependency_inputs(&worker, &entry, &[&entry], &pipeline, None)
                    .await
                    .expect_err("the exact source filter must also apply to Windows tar selection")
                    .downcast::<DependencyPreflightFailure>()
                    .unwrap();
            assert_eq!(failure.report.evidence.len(), 1);
            assert!(failure.evidence_summary().contains("tests/ignored.rs"));
            assert!(
                failure
                    .evidence_summary()
                    .contains("[transfer].exclude_patterns")
            );
        }
    }
}

#[cfg(all(test, unix))]
mod owned_layout_tests {
    use super::*;
    use rch_common::cargo_path_deps::{
        SelectedCargoEntry, validate_selected_cargo_path, validate_selected_cargo_tree_at,
    };
    use rch_common::test_guard;
    use std::collections::BTreeMap;
    use std::fs;

    const POOL: &str = ".rch-target-worker-pool-0123456789abcdef0123456789abcdef";

    fn fixture() -> (
        tempfile::TempDir,
        PathTopologyPolicy,
        Vec<SyncClosurePlanEntry>,
    ) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("projects");
        fs::create_dir_all(root.join("app/src")).unwrap();
        fs::create_dir_all(root.join("foreign/crates/member/src")).unwrap();
        let root = fs::canonicalize(root).unwrap();
        let policy = PathTopologyPolicy::new(root.clone(), root.clone());
        fs::write(
            root.join("foreign/Cargo.toml"),
            "[workspace]\nmembers = [\"crates/member\"]\n[workspace.package]\nedition = \"2021\"\n",
        )
        .unwrap();
        let plan = build_sync_closure_plan(
            &[root.join("app"), root.join("foreign/crates/member")],
            &root.join("app"),
            "source-stamp-a",
            &policy,
        );
        (temp, policy, plan)
    }

    #[test]
    fn owned_layout_preserves_siblings_workspace_metadata_and_manifest_provenance() {
        let _guard = test_guard!();
        let (temp, policy, plan) = fixture();
        let root = policy.canonical_root();
        let files = [
            (
                "app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nmember = { path = \"../foreign/crates/member\" }\n",
            ),
            (
                "app/src/lib.rs",
                "pub fn value() -> u32 { member::value() }\n",
            ),
            (
                "foreign/Cargo.toml",
                "[workspace]\nmembers = [\"crates/member\"]\n[workspace.package]\nedition = \"2021\"\n",
            ),
            (
                "foreign/crates/member/Cargo.toml",
                "[package]\nname = \"member\"\nversion = \"0.1.0\"\nedition.workspace = true\n",
            ),
            (
                "foreign/crates/member/src/lib.rs",
                "pub fn value() -> u32 { 7 }\n",
            ),
        ];
        for (relative, contents) in files {
            fs::write(root.join(relative), contents).unwrap();
        }
        fs::create_dir_all(root.join("app/.git")).unwrap();
        fs::write(root.join("app/.git/HEAD"), "canonical-checkout-sentinel\n").unwrap();
        let base = temp.path().join("worker/staging");
        let layout =
            build_owned_sync_closure_layout(&plan, &policy, base.to_str().unwrap(), POOL).unwrap();
        assert_eq!(layout.plan.len(), 3);
        assert!(layout.plan.iter().any(|entry| {
            entry.mode == SyncClosureMode::WorkspaceMetadata
                && entry.remote_root == format!("{}/projects/foreign", layout.source_root)
        }));
        let mut selected = BTreeMap::new();
        for (relative, contents) in files {
            let local = root.join(relative);
            let entry = layout
                .plan
                .iter()
                .filter(|entry| local.starts_with(&entry.local_root))
                .max_by_key(|entry| entry.local_root.components().count())
                .unwrap();
            let destination =
                Path::new(&entry.remote_root).join(local.strip_prefix(&entry.local_root).unwrap());
            fs::create_dir_all(destination.parent().unwrap()).unwrap();
            fs::copy(&local, &destination).unwrap();
            assert_eq!(fs::read_to_string(&destination).unwrap(), contents);
            selected.insert(
                destination
                    .strip_prefix(&layout.source_root)
                    .unwrap()
                    .to_path_buf(),
                SelectedCargoEntry::File(
                    relative
                        .ends_with("Cargo.toml")
                        .then(|| contents.to_owned()),
                ),
            );
        }
        let selected_manifest = Path::new("projects/app/Cargo.toml");
        validate_selected_cargo_tree_at(&selected, selected_manifest).unwrap();
        assert_eq!(
            validate_selected_cargo_path(
                &selected,
                Path::new("projects/app/../foreign/crates/member/Cargo.toml"),
            )
            .unwrap(),
            Path::new("projects/foreign/crates/member/Cargo.toml")
        );
        let manifest = build_sync_closure_manifest(&layout.plan, &root.join("app"));
        for entry in &manifest.entries {
            let original = plan
                .iter()
                .find(|original| original.local_root == Path::new(&entry.local_root))
                .unwrap();
            assert_eq!(entry.root_hash, original.root_hash);
            assert_eq!(entry.project_id, original.project_id);
            assert_eq!(entry.mode, original.mode);
            assert_eq!(entry.is_primary, original.is_primary);
            assert!(entry.remote_root.starts_with(&layout.source_root));
        }
        assert_eq!(
            fs::read_to_string(root.join("app/.git/HEAD")).unwrap(),
            "canonical-checkout-sentinel\n"
        );
        assert!(
            !Path::new(&layout.source_root)
                .join("projects/app/.git")
                .exists()
        );
        selected.insert(
            selected_manifest.to_path_buf(),
            SelectedCargoEntry::File(Some(format!(
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nmember = {{ path = {:?} }}\n",
                root.join("foreign/crates/member").to_str().unwrap()
            ))),
        );
        assert!(validate_selected_cargo_tree_at(&selected, selected_manifest).is_err());
    }

    #[test]
    fn owned_layout_reuses_paths_across_source_edits_and_plan_order() {
        let _guard = test_guard!();
        let (_temp, policy, plan) = fixture();
        let first = build_owned_sync_closure_layout(&plan, &policy, "/tmp/rch", POOL).unwrap();
        let mut changed = plan.clone();
        changed.reverse();
        for entry in &mut changed {
            entry.root_hash = "source-stamp-b".into();
        }
        fs::write(
            policy.canonical_root().join("app/src/lib.rs"),
            "pub fn changed() {}\n",
        )
        .unwrap();
        let next = build_owned_sync_closure_layout(&changed, &policy, "/tmp//rch/", POOL).unwrap();
        assert_eq!(first.source_root, next.source_root);
        assert_eq!(first.pooled_target_name, next.pooled_target_name);
        assert_ne!(first.pooled_target_name, POOL);
        for (before, after) in first.plan.iter().zip(&next.plan) {
            assert_eq!(before.local_root, after.local_root);
            assert_eq!(before.remote_root, after.remote_root);
            assert_eq!(after.root_hash, "source-stamp-b");
        }
    }

    #[test]
    fn owned_layout_key_binds_target_dimensions_worker_base_and_source_projection() {
        let _guard = test_guard!();
        let (_temp, policy, plan) = fixture();
        let first = build_owned_sync_closure_layout(&plan, &policy, "/tmp/rch", POOL).unwrap();
        let other_pool = ".rch-target-worker-pool-fedcba9876543210fedcba9876543210";
        let changed_pool =
            build_owned_sync_closure_layout(&plan, &policy, "/tmp/rch", other_pool).unwrap();
        let changed_base =
            build_owned_sync_closure_layout(&plan, &policy, "/data/tmp/rch", POOL).unwrap();
        let mut selected = plan.clone();
        selected.retain(|entry| entry.is_primary);
        let changed_projection =
            build_owned_sync_closure_layout(&selected, &policy, "/tmp/rch", POOL).unwrap();
        for changed in [changed_pool, changed_base, changed_projection] {
            assert_ne!(first.source_root, changed.source_root);
            assert_ne!(first.pooled_target_name, changed.pooled_target_name);
        }
    }

    #[test]
    fn owned_layout_normalizes_aliases_and_a_symlinked_canonical_root() {
        let _guard = test_guard!();
        let (temp, policy, plan) = fixture();
        let configured = temp.path().join("configured-projects");
        let alias = temp.path().join("alias-projects");
        std::os::unix::fs::symlink(policy.canonical_root(), &configured).unwrap();
        std::os::unix::fs::symlink(policy.canonical_root(), &alias).unwrap();
        let aliased_policy = PathTopologyPolicy::new(configured, alias.clone());
        let canonical =
            build_owned_sync_closure_layout(&plan, &aliased_policy, "/tmp/rch", POOL).unwrap();
        let mut aliased = plan;
        for entry in &mut aliased {
            entry.local_root = alias.join(
                entry
                    .local_root
                    .strip_prefix(policy.canonical_root())
                    .unwrap(),
            );
        }
        let aliases =
            build_owned_sync_closure_layout(&aliased, &aliased_policy, "/tmp/rch", POOL).unwrap();
        assert_eq!(canonical, aliases);
    }

    #[test]
    fn owned_layout_rejects_ambiguous_authority_and_invalid_roots() {
        let _guard = test_guard!();
        let (temp, policy, plan) = fixture();
        for base in [
            "relative",
            "/tmp",
            "/tmp/./rch",
            "/tmp/rch/../other",
            "/tmp/rch\nother",
            "/tmp/rch\\other",
        ] {
            assert!(
                matches!(
                    build_owned_sync_closure_layout(&plan, &policy, base, POOL),
                    Err(OwnedSyncClosureLayoutError::InvalidBase(_))
                ),
                "{base:?}"
            );
        }
        for pool in [
            ".rch-target-worker-job-1",
            "../pool",
            ".rch-target-worker-pool-short",
            ".rch-target-unsafe/name-pool-0123456789abcdef0123456789abcdef",
        ] {
            assert!(
                matches!(
                    build_owned_sync_closure_layout(&plan, &policy, "/tmp/rch", pool),
                    Err(OwnedSyncClosureLayoutError::InvalidPoolName)
                ),
                "{pool:?}"
            );
        }
        assert!(matches!(
            build_owned_sync_closure_layout(&[], &policy, "/tmp/rch", POOL),
            Err(OwnedSyncClosureLayoutError::InvalidPlan(_))
        ));
        let mut invalid = plan.clone();
        invalid
            .iter_mut()
            .find(|entry| entry.is_primary)
            .unwrap()
            .local_root = temp.path().to_path_buf();
        assert!(matches!(
            build_owned_sync_closure_layout(&invalid, &policy, "/tmp/rch", POOL),
            Err(OwnedSyncClosureLayoutError::InvalidRoot { .. })
        ));
        let mut duplicate = plan.clone();
        let mut extra = duplicate[0].clone();
        extra.is_primary = false;
        duplicate.push(extra);
        assert!(matches!(
            build_owned_sync_closure_layout(&duplicate, &policy, "/tmp/rch", POOL),
            Err(OwnedSyncClosureLayoutError::OverlappingRoots { .. })
        ));
        let mut overlapping = plan.clone();
        overlapping
            .iter_mut()
            .find(|entry| entry.mode == SyncClosureMode::WorkspaceMetadata)
            .unwrap()
            .mode = SyncClosureMode::Full;
        assert!(matches!(
            build_owned_sync_closure_layout(&overlapping, &policy, "/tmp/rch", POOL),
            Err(OwnedSyncClosureLayoutError::OverlappingRoots { .. })
        ));
    }

    #[test]
    fn owned_layout_handles_a_primary_at_the_topology_root() {
        let _guard = test_guard!();
        let (_temp, policy, _) = fixture();
        let plan = build_sync_closure_plan(&[], policy.canonical_root(), "topology-root", &policy);
        let layout = build_owned_sync_closure_layout(&plan, &policy, "/tmp/rch", POOL).unwrap();
        assert_eq!(layout.plan.len(), 1);
        assert_eq!(
            layout.plan[0].remote_root,
            format!("{}/projects", layout.source_root)
        );
    }

    /// bd-fg342: a scratch folder that was its own topology root got a worker
    /// and was then refused every time.
    #[test]
    fn build_container_keeps_the_places_of_all_roots() {
        let entry = |root: &str, mode, is_primary| SyncClosurePlanEntry {
            local_root: root.into(),
            remote_root: root.into(),
            project_id: "project".into(),
            root_hash: "stamp".into(),
            is_primary,
            mode,
        };
        let full = |root, is_primary| entry(root, SyncClosureMode::Full, is_primary);
        let metadata = |root| entry(root, SyncClosureMode::WorkspaceMetadata, false);
        let policy = PathTopologyPolicy::new("/work".into(), "/work.rch-alias".into());
        let place = |mut plan: Vec<SyncClosurePlanEntry>, build_id| {
            place_closure_in_build_container(&mut plan, &policy, "/base/proof", build_id)?;
            anyhow::Ok(plan)
        };
        for (plan, expected) in [
            (vec![full("/work", true)], vec!["/base/proof/projects"]),
            (
                // Cargo looks for the workspace above its members.
                vec![metadata("/work"), full("/work/crates/app", true)],
                vec!["/base/proof/projects", "/base/proof/projects/crates/app"],
            ),
            (
                vec![full("/work/app", true), full("/work/lib", false)],
                vec!["/base/proof/app", "/base/proof/lib"],
            ),
        ] {
            let placed = place(plan.clone(), 7).unwrap();
            let remote: Vec<_> = placed.iter().map(|entry| &entry.remote_root).collect();
            assert_eq!(remote, expected);
            let again = place(plan, 8).unwrap();
            for (entry, other) in placed.iter().zip(&again) {
                assert_ne!(entry.root_hash, "stamp");
                assert_ne!(entry.root_hash, other.root_hash);
            }
        }
        for refused in ["/work/new\nline", "/elsewhere"] {
            assert!(place(vec![full(refused, true)], 7).is_err(), "{refused}");
        }
    }
}

#[cfg(all(test, unix))]
mod stdin_tests {
    use super::*;
    use rch_common::test_guard;

    #[tokio::test]
    async fn dependency_preflight_streams_large_batches() {
        use std::os::unix::fs::PermissionsExt as _;

        const DIR_ENV: &str = "RCH_DEPENDENCY_STDIN_TEST_DIR";
        const ROOT_COUNT: usize = 128;
        let _guard = test_guard!();
        if let Some(dir) = std::env::var_os(DIR_ENV) {
            let dir = PathBuf::from(dir);
            let project = dir.join("project with ' quote");
            let worker = WorkerConfig {
                id: WorkerId::new("dependency-stdin-test"),
                host: "dependency-stdin.invalid".into(),
                user: "ubuntu".into(),
                ..WorkerConfig::default()
            };
            assert!(!should_skip_remote_preflight(&worker));
            let outcomes: Vec<_> = (0..ROOT_COUNT)
                .map(|index| {
                    let remote_root = if index == ROOT_COUNT - 1 {
                        project.clone()
                    } else {
                        let mut root = dir.join(format!("absent-{index}"));
                        for _ in 0..20 {
                            root.push("r".repeat(96));
                        }
                        root
                    };
                    (
                        SyncClosurePlanEntry {
                            local_root: project.clone(),
                            remote_root: remote_root.to_string_lossy().into_owned(),
                            project_id: format!("fixture-{index}"),
                            root_hash: "fixture".into(),
                            is_primary: index == ROOT_COUNT - 1,
                            mode: SyncClosureMode::Full,
                        },
                        SyncRootOutcome::Synced,
                    )
                })
                .collect();
            let checks = synced_dependency_preflight_checks(&outcomes);
            assert_eq!(checks.len(), ROOT_COUNT * 2);
            let command = build_remote_dependency_preflight_command(&checks).unwrap();
            assert!(command.len() > 256 * 1024);

            let reporter = HookReporter::new(OutputVisibility::Summary);
            let error = verify_remote_dependency_manifests(&worker, &outcomes, &reporter, None)
                .await
                .expect_err("absent fixture paths must remain missing, not pass preflight");
            let report = error
                .downcast::<DependencyPreflightFailure>()
                .expect("typed dependency failure")
                .report;
            assert!(!report.verified);
            assert_eq!(report.evidence.len(), ROOT_COUNT * 2);
            assert_eq!(
                report
                    .evidence
                    .iter()
                    .filter(|item| item.status == DependencyPreflightStatus::Missing)
                    .count(),
                (ROOT_COUNT - 1) * 2,
                "E2BIG must not turn missing files into unknown transport failures"
            );
            assert_eq!(
                report
                    .evidence
                    .iter()
                    .filter(|item| item.status == DependencyPreflightStatus::Present)
                    .count(),
                2,
                "the final root proves the entire stdin script was processed"
            );
            assert_eq!(
                std::fs::read_to_string(dir.join("ssh-calls")).unwrap(),
                "probe\n",
                "oversized multi-root checks must use exactly one SSH connection"
            );
            verify_remote_dependency_manifests(
                &worker,
                &outcomes[ROOT_COUNT - 1..],
                &reporter,
                None,
            )
            .await
            .expect("healthy paths must still pass preflight");
            // SSH can forward every present line and still exit unsuccessfully.
            // None of those lines may certify a failed batch as verified.
            for code in [1, 42, 43, 255] {
                std::fs::write(dir.join("exit-after-output"), code.to_string()).unwrap();
                let failure = verify_remote_dependency_manifests(
                    &worker,
                    &outcomes[ROOT_COUNT - 1..],
                    &reporter,
                    None,
                )
                .await
                .expect_err("failed transport must not verify complete positive output")
                .downcast::<DependencyPreflightFailure>()
                .expect("typed transport verification failure");
                assert_eq!(failure.reason_code, DEPENDENCY_PREFLIGHT_CODE_UNKNOWN);
                assert!(!failure.report.verified);
                assert_eq!(failure.report.evidence.len(), 2);
                assert!(failure.report.evidence.iter().all(|item| {
                    item.status == DependencyPreflightStatus::Unknown
                        && item.detail.contains(&format!("status Some({code})"))
                }));
            }
            std::fs::write(dir.join("finished"), "ok").unwrap();
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project with ' quote");
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::write(
            project.join("Cargo.toml"),
            "[package]\nname = \"preflight-fixture\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(project.join("src/lib.rs"), "pub fn fixture() {}\n").unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let ssh = bin.join("ssh");
        std::fs::write(
            &ssh,
            r#"#!/bin/sh
set -eu
LC_ALL=C
export LC_ALL
printf 'probe\n' >> "$RCH_DEPENDENCY_STDIN_TEST_DIR/ssh-calls"
remote=''
for arg; do
    [ "${#arg}" -lt 131072 ] || exit 90
    remote=$arg
done
[ "$remote" = "$RCH_TEST_PREFLIGHT_READER" ] || exit 91
if [ -f "$RCH_DEPENDENCY_STDIN_TEST_DIR/exit-after-output" ]; then
    /bin/sh -c "$remote"
    exit "$(cat "$RCH_DEPENDENCY_STDIN_TEST_DIR/exit-after-output")"
fi
exec /bin/sh -c "$remote"
"#,
        )
        .unwrap();
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
        let old_path = std::env::var_os("PATH").unwrap_or_default();
        let path =
            std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(&old_path)))
                .unwrap();
        let name = concat!(
            module_path!(),
            "::dependency_preflight_streams_large_batches"
        );
        let name = name.split_once("::").unwrap().1;
        let output = timeout(
            Duration::from_secs(60),
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name, "--nocapture"])
                .env(DIR_ENV, dir.path())
                .env(
                    "RCH_TEST_PREFLIGHT_READER",
                    crate::hook::ssh::PREFLIGHT_STDIN_READER,
                )
                .env("PATH", path)
                .env("RCH_MOCK_SSH", "0")
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("dependency stdin regression timed out")
        .expect("start isolated dependency stdin regression");
        assert!(
            output.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            dir.path().join("finished").is_file(),
            "child test did not run"
        );
    }

    #[test]
    fn offroot_topology_relocates_worker_mirror_under_remote_base_and_validates_preflight() {
        let scratch = PathBuf::from(
            "/private/tmp/claude-501/-Users-jemanuel-projects-0a/ef8812cb/scratchpad",
        );
        let policy = PathTopologyPolicy::new(
            scratch.clone(),
            PathBuf::from(format!("{}.rch-alias", scratch.display())),
        )
        .with_off_root(true);
        assert!(policy.is_off_root());

        let mapped = map_offroot_sync_root_to_remote_root(
            &scratch.join("fmd-check-split"),
            "fmd-check-split",
            &policy,
            "/data/tmp/rch",
        )
        .expect("offroot mapping");
        let expected_base = policy
            .offroot_worker_canonical_root("/data/tmp/rch")
            .expect("offroot base");
        assert!(mapped.starts_with("/data/tmp/rch/offroot/"), "{mapped}");
        assert_eq!(
            PathBuf::from(&mapped),
            expected_base.join("fmd-check-split")
        );

        let root_itself = map_offroot_sync_root_to_remote_root(
            &scratch,
            "scratchpad-proj",
            &policy,
            "/data/tmp/rch",
        )
        .expect("root-level offroot mapping");
        assert_eq!(
            PathBuf::from(&root_itself),
            expected_base.join("scratchpad-proj")
        );

        let remote_policy = super::super::ssh::remote_preflight_topology_policy(
            &policy,
            false,
            false,
            "/data/tmp/rch",
            &[PathBuf::from(&mapped)],
        )
        .expect("remote preflight policy");
        assert_eq!(
            remote_policy,
            PathTopologyPolicy::new(
                PathBuf::from("/data/tmp/rch"),
                PathBuf::from("/data/tmp/rch")
            )
        );

        let refused = super::super::ssh::remote_preflight_topology_policy(
            &policy,
            false,
            false,
            "/data/tmp/rch",
            &[scratch.join("fmd-check-split")],
        )
        .expect_err("unrelocated /private/tmp destination must be refused");
        assert!(
            refused
                .to_string()
                .contains("is not a strict descendant of staging base"),
            "{refused}"
        );
    }
}
