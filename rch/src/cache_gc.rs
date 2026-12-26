//! Local staging-tree garbage collection for `rch cache clean` (bd-s3433).
//!
//! rch rsyncs each project into a per-project staging tree under the configured
//! `transfer.remote_base` (default `/tmp/rch`, often `/tmp/rch-sync` on a fleet
//! worker): `<remote_base>/<project_id>/<project_hash>`. Nothing pruned these,
//! so on a busy multi-agent host they accumulate to tens of GB — the largest
//! `/tmp` consumer and a disk-full risk mid-swarm.
//!
//! Age proposes candidates; it cannot establish that source or recovery
//! custody ended. Preview observes the shared source registry, retention
//! markers and live process gates. Explicit execution repeats those checks
//! under the same durable GC claim used by worker cleanup, verifies the
//! enumerated directory identities and metadata, and keeps that claim through
//! descriptor-relative removal and checked retirement.
//!
//! Default is **dry-run**: a bare `rch cache clean` never deletes.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rch_common::stale_target_reap::{GcCensusBlocker, is_shared_state_path};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct DirectoryIdentity {
    device: u64,
    inode: u64,
}

/// Metadata only: no source contents are read or hashed. The witness prevents
/// a stale proposal from authorizing a replaced tree or newly changed inputs.
#[derive(Debug, Clone, Serialize)]
struct StagingWitness {
    canonical_base: PathBuf,
    base: DirectoryIdentity,
    parent: DirectoryIdentity,
    tree: DirectoryIdentity,
    metadata_digest: String,
}

/// One enumerated staging tree.
#[derive(Debug, Clone)]
pub struct StagingTree {
    pub path: PathBuf,
    /// Total bytes under the tree.
    pub size_bytes: u64,
    /// Age of the most recently modified file in the tree (`now - newest_mtime`).
    pub age: Duration,
    witness: Option<StagingWitness>,
    /// Why the tree could not be looked through. Size and age are unknown then.
    unread: Option<String>,
}

/// GC policy.
#[derive(Debug, Clone, Copy)]
pub struct StagingGcPolicy {
    /// Only propose trees whose newest entry is older than this. Quiet live
    /// builds and completed recovery inputs additionally require custody and
    /// process checks; old mtimes alone never authorize collection.
    pub min_age: Duration,
}

/// What the planner decided for one tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GcAction {
    /// Old enough and safe — prune.
    Prune,
    /// Modified within `min_age` — kept (possibly in-flight).
    KeepRecent,
    /// Path failed the safe-reap validation — kept, never touched.
    KeepUnsafePath,
    /// Source ownership or a retention marker forbids collection.
    KeepSourceCustody,
    /// A process has an open handle, cwd, or command referring to this tree.
    KeepInUse,
    /// The proposal no longer describes the same directory and metadata.
    KeepChanged,
    /// A required ownership, metadata, or liveness observation was unavailable.
    KeepUnavailable,
}

/// Per-tree plan entry.
#[derive(Debug, Clone, Serialize)]
pub struct StagingGcEntry {
    pub path: String,
    pub size_bytes: u64,
    pub age_secs: u64,
    pub action: GcAction,
    pub reason: String,
    #[serde(skip)]
    witness: Option<StagingWitness>,
    #[serde(skip)]
    min_age: Duration,
}

/// The full GC plan.
#[derive(Debug, Clone, Serialize)]
pub struct StagingGcPlan {
    pub entries: Vec<StagingGcEntry>,
    /// Bytes that would be reclaimed by pruning the `Prune` entries.
    pub prunable_bytes: u64,
    /// Number of trees that would be pruned.
    pub prunable_count: usize,
    /// Total bytes across all enumerated trees.
    pub total_bytes: u64,
}

/// Whether `path` is safe to prune: structurally a safe reap path AND strictly
/// under the staging `base` root. The base-containment check is defense in
/// depth — `is_safe_reap_path` accepts any deep absolute path (e.g.
/// `/etc/passwd`), so on its own it does not prove the path is staging.
fn is_prunable_path(path: &str, base: &Path) -> bool {
    let candidate = Path::new(path);
    candidate.starts_with(base)
        && candidate != base
        && candidate.strip_prefix(base).is_ok_and(|relative| {
            relative.components().count() == 2
                && relative
                    .components()
                    .all(|part| matches!(part, std::path::Component::Normal(_)))
        })
        && rch_common::stale_target_reap::is_safe_reap_path(path)
}

fn is_source_container(path: &Path, base: &Path) -> bool {
    path.strip_prefix(base)
        .ok()
        .and_then(|relative| relative.components().next())
        .is_some_and(|part| {
            part.as_os_str()
                .to_string_lossy()
                .starts_with("source-content-")
        })
}

fn shared_state(path: &Path, base: &Path, witness: Option<&StagingWitness>) -> bool {
    is_shared_state_path(path)
        || witness.is_some_and(|observed| {
            path.strip_prefix(base)
                .is_ok_and(|relative| is_shared_state_path(&observed.canonical_base.join(relative)))
        })
}

/// Decide, per tree, whether to prune — pure, no filesystem access.
///
/// An old legacy staging tree under `base` becomes a proposal. Source-content
/// containers remain in custody; inspection and execution must establish the
/// remaining ownership, liveness, and identity requirements.
#[must_use]
pub fn plan_staging_gc(
    trees: &[StagingTree],
    policy: StagingGcPolicy,
    base: &Path,
) -> StagingGcPlan {
    let mut entries = Vec::with_capacity(trees.len());
    let mut prunable_bytes = 0u64;
    let mut prunable_count = 0usize;
    let mut total_bytes = 0u64;

    for tree in trees {
        total_bytes = total_bytes.saturating_add(tree.size_bytes);
        let path_str = tree.path.to_string_lossy().to_string();
        let (action, reason) = if !is_prunable_path(&path_str, base) {
            (
                GcAction::KeepUnsafePath,
                "path is not a safe reap path under the staging root".to_string(),
            )
        } else if shared_state(&tree.path, base, tree.witness.as_ref()) {
            (
                GcAction::KeepSourceCustody,
                "shared RCH or RABS state is outside staging cleanup".to_string(),
            )
        } else if is_source_container(&tree.path, base) {
            (
                GcAction::KeepSourceCustody,
                "source-content containers are not legacy project/hash staging".to_string(),
            )
        } else if let Some(problem) = &tree.unread {
            (
                GcAction::KeepUnavailable,
                format!("could not be looked through: {problem}"),
            )
        } else if tree.age < policy.min_age {
            (
                GcAction::KeepRecent,
                format!(
                    "modified {}s ago (< {}s min-age); may be in-flight",
                    tree.age.as_secs(),
                    policy.min_age.as_secs()
                ),
            )
        } else {
            prunable_bytes = prunable_bytes.saturating_add(tree.size_bytes);
            prunable_count += 1;
            (
                GcAction::Prune,
                format!("idle {}s (>= min-age)", tree.age.as_secs()),
            )
        };
        entries.push(StagingGcEntry {
            path: path_str,
            size_bytes: tree.size_bytes,
            age_secs: tree.age.as_secs(),
            action,
            reason,
            witness: tree.witness.clone(),
            min_age: policy.min_age,
        });
    }

    StagingGcPlan {
        entries,
        prunable_bytes,
        prunable_count,
        total_bytes,
    }
}

/// Enumerate the staging trees under `remote_base`, optionally restricted to a
/// single `project` (the `<project_id>` directory name). Each
/// `<remote_base>/<project_id>/<project_hash>` directory is one tree.
///
/// `now` is injected so callers (and tests) control the clock; ages are derived
/// from the newest mtime found while sizing the tree.
pub fn enumerate_staging_trees(
    remote_base: &Path,
    project: Option<&str>,
    now: std::time::SystemTime,
) -> std::io::Result<Vec<StagingTree>> {
    let mut trees = Vec::new();
    if !remote_base.is_dir() {
        return Ok(trees);
    }
    for project_entry in std::fs::read_dir(remote_base)? {
        let project_entry = match project_entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        // Use the directory entry's own type, which does NOT follow symlinks.
        // Path::is_dir() follows symlinks (fs::metadata), so a symlinked
        // project/hash entry pointing at an external directory would be treated
        // as a real staging tree and could be remove_dir_all'd.
        if !project_entry
            .file_type()
            .map(|ft| ft.is_dir())
            .unwrap_or(false)
        {
            continue;
        }
        if let Some(filter) = project
            && project_entry.file_name().to_string_lossy() != filter
        {
            continue;
        }
        // Each <project_id>/<project_hash> dir is a tree.
        let hash_dirs = match std::fs::read_dir(project_entry.path()) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for hash_entry in hash_dirs {
            let Ok(hash_entry) = hash_entry else { continue };
            let tree_path = hash_entry.path();
            // Same as above: skip symlinked hash entries (do not follow).
            if !hash_entry
                .file_type()
                .map(|ft| ft.is_dir())
                .unwrap_or(false)
            {
                continue;
            }
            let observation = observe_tree(remote_base, &tree_path);
            // An incomplete traversal never contributes deletion authority.
            // Keep the path visible so preview can explain the refusal.
            let (size_bytes, newest, witness, unread) = match observation {
                Ok((bytes, modified, witness)) => (bytes, Some(modified), Some(witness), None),
                Err(error) => (0, None, None, Some(error.to_string())),
            };
            let age = newest
                .and_then(|m| now.duration_since(m).ok())
                .unwrap_or(Duration::ZERO);
            trees.push(StagingTree {
                path: tree_path,
                size_bytes,
                age,
                witness,
                unread,
            });
        }
    }
    Ok(trees)
}

/// Parse a human duration like `30m`, `24h`, `7d`, `90s` (or a bare number =
/// seconds) into a [`Duration`]. Used for `--older`.
pub fn parse_human_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty duration".to_string());
    }
    let (num, unit_secs): (&str, u64) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('h') => (&s[..s.len() - 1], 3600),
        Some('d') => (&s[..s.len() - 1], 86_400),
        Some(c) if c.is_ascii_digit() => (s, 1),
        _ => return Err(format!("invalid duration unit in '{s}' (use s/m/h/d)")),
    };
    let value: u64 = num
        .trim()
        .parse()
        .map_err(|_| format!("invalid duration number in '{s}'"))?;
    Ok(Duration::from_secs(value.saturating_mul(unit_secs)))
}

/// Format a byte count as a short human string (binary units).
#[must_use]
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Evidence for one tree whose removal the worker confirmed. The size is the
/// same revalidated tree measurement used for the aggregate byte count.
#[derive(Debug, Clone, Serialize)]
pub struct RemovedStagingTree {
    pub path: String,
    pub size_bytes: u64,
}

/// Outcome of executing a GC plan. A preview can go stale before execution,
/// so consumers must never infer removed paths from the proposal.
#[derive(Debug, Clone, Default, Serialize)]
pub struct StagingGcOutcome {
    pub removed_count: usize,
    pub removed_bytes: u64,
    pub failed: Vec<String>,
    pub removed: Vec<RemovedStagingTree>,
}

impl StagingGcOutcome {
    fn record_removal(&mut self, entry: &StagingGcEntry) {
        self.removed.push(RemovedStagingTree {
            path: entry.path.clone(),
            size_bytes: entry.size_bytes,
        });
        self.removed_count = self.removed.len();
        self.removed_bytes = self.removed_bytes.saturating_add(entry.size_bytes);
    }

    /// Preserve evidence when a single invocation visits multiple staging roots.
    pub fn merge(&mut self, other: Self) {
        self.removed.extend(other.removed);
        self.removed_count = self.removed.len();
        self.removed_bytes = self.removed_bytes.saturating_add(other.removed_bytes);
        self.failed.extend(other.failed);
    }
}

/// Enrich the age proposal with read-only custody and liveness observations.
/// This does not create a source registry, repair records, or acquire a claim.
pub fn inspect_staging_gc_plan(plan: StagingGcPlan, base: &Path) -> StagingGcPlan {
    inspect_staging_gc_plan_with_registry(
        plan,
        base,
        rch_common::stale_target_reap::SOURCE_CLAIM_REGISTRY,
    )
}

fn inspect_staging_gc_plan_with_registry(
    mut plan: StagingGcPlan,
    base: &Path,
    registry: &str,
) -> StagingGcPlan {
    for entry in &mut plan.entries {
        if entry.action != GcAction::Prune {
            continue;
        }
        let verdict = inspect_or_collect(entry, base, registry, false);
        if verdict != "ready" {
            entry.action = match verdict.as_str() {
                "source-ownership" | "retention" => GcAction::KeepSourceCustody,
                verdict if verdict.starts_with("in-use") => GcAction::KeepInUse,
                "changed" => GcAction::KeepChanged,
                "recent" => GcAction::KeepRecent,
                _ => GcAction::KeepUnavailable,
            };
            entry.reason = format!("collection refused: {verdict}");
        }
    }
    plan.prunable_count = 0;
    plan.prunable_bytes = 0;
    for entry in &plan.entries {
        if entry.action == GcAction::Prune {
            plan.prunable_count += 1;
            plan.prunable_bytes = plan.prunable_bytes.saturating_add(entry.size_bytes);
        }
    }
    plan
}

/// A plan is a proposal, never deletion authority. Apply reacquires the shared
/// source transaction and all process gates, verifies the exact enumerated
/// metadata and directory identities, and retires its claim only after the
/// removal child has finished. Unknown observations retain the candidate.
pub fn execute_staging_gc(plan: &StagingGcPlan, base: &Path) -> StagingGcOutcome {
    execute_staging_gc_with_registry(
        plan,
        base,
        rch_common::stale_target_reap::SOURCE_CLAIM_REGISTRY,
    )
}

fn execute_staging_gc_with_registry(
    plan: &StagingGcPlan,
    base: &Path,
    registry: &str,
) -> StagingGcOutcome {
    let mut outcome = StagingGcOutcome::default();
    for entry in &plan.entries {
        if entry.action != GcAction::Prune {
            continue;
        }
        let verdict = inspect_or_collect(entry, base, registry, true);
        if verdict == "removed" {
            outcome.record_removal(entry);
        } else {
            tracing::warn!("{} is not confirmed as removed: {verdict}", entry.path);
            outcome.failed.push(entry.path.clone());
        }
    }
    outcome
}

/// Add to an `unavailable` verdict what stopped the check: the processes that
/// blocked the census, or else the last line of the script's diagnostics.
fn with_cause(verdict: &str, diagnostics: &[u8]) -> String {
    let diagnostics = String::from_utf8_lossy(diagnostics);
    let blockers: Vec<_> = GcCensusBlocker::from_stderr(&diagnostics)
        .take(3)
        .map(|blocker| {
            format!(
                "pid={} comm={:?} ({})",
                blocker.pid,
                blocker.comm.as_deref().unwrap_or("<unavailable>"),
                blocker.error
            )
        })
        .collect();
    let cause = if blockers.is_empty() {
        let last = diagnostics.lines().rfind(|line| !line.trim().is_empty());
        last.unwrap_or_default()
            .trim()
            .chars()
            .filter(|character| !character.is_control())
            .take(200)
            .collect()
    } else {
        format!("blocked by {}", blockers.join(", "))
    };
    if cause.is_empty() {
        verdict.to_owned()
    } else {
        format!("{verdict}: {cause}")
    }
}

fn inspect_or_collect(entry: &StagingGcEntry, base: &Path, registry: &str, apply: bool) -> String {
    if !is_prunable_path(&entry.path, base)
        || is_source_container(Path::new(&entry.path), base)
        || shared_state(Path::new(&entry.path), base, entry.witness.as_ref())
    {
        return "source-ownership".into();
    }
    let Some(Ok(witness)) = entry.witness.as_ref().map(serde_json::to_string) else {
        return "unavailable, the folder's identity is not known".into();
    };
    let (gates, cleanup) = rch_common::stale_target_reap::gc_liveness_guard_fragments();
    let script = format!(
        r#"set -u
{worker_locator}
if ! rch_wkr_locate; then
    printf 'RCH_STAGING_GC_V1 unavailable, no rch-wkr found on this host\n'
    exit 0
fi
{source_guard}
unclaimed='unavailable, the claims of builds could not be checked'
held() {{
    verdict=retention
    [ -z "$rch_hold_mount" ] || verdict="in-use, something is mounted at $rch_hold_mount"
}}
mode=$3
if [ "$mode" = apply ]; then
    if __gc_source_begin "$1"; then :; else
        status=$?
        case "$status" in 1) verdict=source-ownership;; 3) held;; 4) verdict=changed;; *) verdict=$unclaimed;; esac
        printf 'RCH_STAGING_GC_V1 %s\n' "$verdict"
        exit 0
    fi
else
    if __gc_source_inspect "$1"; then :; else
        status=$?
        case "$status" in 1) verdict=source-ownership;; 3) held;; *) verdict=$unclaimed;; esac
        printf 'RCH_STAGING_GC_V1 %s\n' "$verdict"
        exit 0
    fi
fi
{gates}
handles=$(__gc_handles "$__gc_candidate")
processes=$(__gc_procs "$__gc_candidate")
if [ "$handles" = held ] || [ "$processes" = held ]; then
    verdict=in-use
elif [ "$handles" != free ]; then
    verdict='unavailable, not all open files could be listed'
elif [ "$processes" != free ]; then
    verdict='unavailable, not all processes could be listed'
elif verdict=$("$RCH_WKR" staging-gc --protocol v1 "$1" "$2" "$3" "$4" "$5" "$__gc_candidate"); then
    case "$verdict" in ready|removed|changed|recent) ;; *) verdict='unavailable, the folder could not be checked';; esac
else
    verdict='unavailable, the folder could not be checked'
fi
{cleanup}
if [ "$mode" = apply ] && ! __gc_source_end; then
    verdict='unavailable, the claim of this cleanup could not be given back'
fi
printf 'RCH_STAGING_GC_V1 %s\n' "$verdict"
"#,
        source_guard =
            rch_common::stale_target_reap::source_claim_gc_guard_fragment_with_registry(registry),
        worker_locator = rch_common::wkr_locate::WKR_LOCATE_SHELL,
    );
    let mut command = std::process::Command::new("sh");
    command
        .args(["-c", &script, "rch-cache-clean"])
        .arg(&entry.path)
        .arg(base)
        .arg(if apply { "apply" } else { "preview" })
        .arg(witness)
        .arg(entry.min_age.as_nanos().to_string())
        .stdin(std::process::Stdio::null());
    // Tests exercise the witness/claim protocol against the freshly built
    // worker, never the host's installed one (see tests::candidate_worker).
    #[cfg(test)]
    command.env("RCH_WKR_BIN", tests::candidate_worker());
    let output = match command.output() {
        Ok(output) => output,
        Err(error) => return format!("unavailable, the check did not start: {error}"),
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut verdicts = stdout
        .lines()
        .filter_map(|line| line.strip_prefix("RCH_STAGING_GC_V1 "));
    match (verdicts.next(), verdicts.next()) {
        (Some(verdict), None) if output.status.success() => {
            if verdict.starts_with("unavailable") {
                with_cause(verdict, &output.stderr)
            } else {
                verdict.to_owned()
            }
        }
        _ => with_cause(
            &format!("unavailable, the check failed with {}", output.status),
            &output.stderr,
        ),
    }
}

#[cfg(unix)]
fn observe_tree(
    base: &Path,
    root: &Path,
) -> std::io::Result<(u64, std::time::SystemTime, StagingWitness)> {
    use sha2::{Digest, Sha256};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    fn identity(metadata: &std::fs::Metadata) -> DirectoryIdentity {
        DirectoryIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }
    fn fields(metadata: &std::fs::Metadata) -> String {
        format!(
            "{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}\0",
            metadata.dev(),
            metadata.ino(),
            metadata.mode(),
            metadata.uid(),
            metadata.gid(),
            metadata.nlink(),
            metadata.len(),
            metadata.mtime(),
            metadata.mtime_nsec(),
            metadata.ctime(),
            metadata.ctime_nsec()
        )
    }
    fn walk(
        path: &Path,
        relative: &Path,
        parent_device: Option<u64>,
        digest: &mut Sha256,
        size: &mut u64,
        newest: &mut std::time::SystemTime,
    ) -> std::io::Result<()> {
        let metadata = std::fs::symlink_metadata(path)?;
        // Removing a tree that holds a mounted filesystem would empty that
        // filesystem before failing on its mount point (bd-lpmnt). The worker
        // refuses such a tree too; no witness is offered for it.
        if parent_device.is_some_and(|device| device != metadata.dev()) {
            return Err(std::io::Error::other(format!(
                "a filesystem is mounted at {} in the staging tree",
                path.display()
            )));
        }
        let name = relative.as_os_str().as_bytes();
        digest.update((name.len() as u64).to_le_bytes());
        digest.update(name);
        digest.update(fields(&metadata).as_bytes());
        *newest = (*newest).max(metadata.modified()?);
        if metadata.is_dir() {
            let before = fields(&metadata);
            let mut entries = std::fs::read_dir(path)?.collect::<Result<Vec<_>, _>>()?;
            entries.sort_by_key(|entry| entry.file_name().as_bytes().to_vec());
            for entry in entries {
                walk(
                    &entry.path(),
                    &relative.join(entry.file_name()),
                    Some(metadata.dev()),
                    digest,
                    size,
                    newest,
                )?;
            }
            if fields(&std::fs::symlink_metadata(path)?) != before {
                return Err(std::io::Error::other(
                    "staging directory changed during enumeration",
                ));
            }
        } else {
            *size = size.saturating_add(metadata.len());
        }
        Ok(())
    }
    let canonical_base = base.canonicalize()?;
    let relative = root.strip_prefix(base).map_err(std::io::Error::other)?;
    let canonical_root = canonical_base.join(relative);
    if root.canonicalize()? != canonical_root {
        return Err(std::io::Error::other("staging tree traverses a symlink"));
    }
    let base_metadata = std::fs::metadata(&canonical_base)?;
    let parent_metadata = std::fs::symlink_metadata(
        canonical_root
            .parent()
            .ok_or_else(|| std::io::Error::other("staging parent missing"))?,
    )?;
    let root_metadata = std::fs::symlink_metadata(&canonical_root)?;
    if !base_metadata.is_dir() || !parent_metadata.is_dir() || !root_metadata.is_dir() {
        return Err(std::io::Error::other(
            "staging ancestors are not real directories",
        ));
    }
    let mut digest = Sha256::new();
    digest.update(b"rch-staging-metadata-v1\0");
    let mut size = 0;
    let mut newest = root_metadata.modified()?;
    walk(
        &canonical_root,
        Path::new(""),
        None,
        &mut digest,
        &mut size,
        &mut newest,
    )?;
    if root.canonicalize()? != canonical_root
        || identity(&std::fs::metadata(base)?) != identity(&base_metadata)
        || identity(&std::fs::symlink_metadata(
            canonical_root.parent().unwrap(),
        )?) != identity(&parent_metadata)
        || fields(&std::fs::symlink_metadata(&canonical_root)?) != fields(&root_metadata)
    {
        return Err(std::io::Error::other(
            "staging ancestry changed during enumeration",
        ));
    }
    Ok((
        size,
        newest,
        StagingWitness {
            canonical_base,
            base: identity(&base_metadata),
            parent: identity(&parent_metadata),
            tree: identity(&root_metadata),
            metadata_digest: digest
                .finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        },
    ))
}

#[cfg(not(unix))]
fn observe_tree(
    _base: &Path,
    _root: &Path,
) -> std::io::Result<(u64, std::time::SystemTime, StagingWitness)> {
    Err(std::io::Error::other(
        "staging collection requires POSIX directory identity",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    /// The rch-wkr these tests drive: Cargo's own build of it when this module
    /// is compiled into rch-wkr's `staging_gc` suite, otherwise the build that
    /// `worker_binary` finds beside this test binary (or an explicit
    /// `RCH_WKR_BIN`). A missing build fails loudly; the generated scripts
    /// would otherwise fall back to the host's installed, older worker.
    pub(super) fn candidate_worker() -> PathBuf {
        STAND_IN_WORKER
            .with_borrow(Clone::clone)
            .unwrap_or_else(|| {
                option_env!("CARGO_BIN_EXE_rch-wkr")
                    .map_or_else(rch_common::testing::worker_binary, PathBuf::from)
            })
    }

    thread_local! {
        /// Runs in place of the real worker program, for this test only.
        static STAND_IN_WORKER: std::cell::RefCell<Option<PathBuf>> =
            const { std::cell::RefCell::new(None) };
    }

    fn tree(path: &str, size_bytes: u64, age_secs: u64) -> StagingTree {
        StagingTree {
            path: PathBuf::from(path),
            size_bytes,
            age: Duration::from_secs(age_secs),
            witness: None,
            unread: None,
        }
    }

    fn policy(min_age_secs: u64) -> StagingGcPolicy {
        StagingGcPolicy {
            min_age: Duration::from_secs(min_age_secs),
        }
    }

    fn base() -> &'static Path {
        Path::new("/tmp/rch")
    }

    #[test]
    fn prunes_old_trees_and_keeps_recent_ones() {
        let trees = vec![
            tree("/tmp/rch/proj/oldhash", 80 * 1024 * 1024 * 1024, 6 * 3600),
            tree("/tmp/rch/proj/freshhash", 1024, 60),
        ];
        let plan = plan_staging_gc(&trees, policy(3600), base());
        assert_eq!(plan.prunable_count, 1);
        assert_eq!(plan.prunable_bytes, 80 * 1024 * 1024 * 1024);
        assert_eq!(plan.total_bytes, 80 * 1024 * 1024 * 1024 + 1024);
        let old = plan
            .entries
            .iter()
            .find(|e| e.path.contains("oldhash"))
            .unwrap();
        assert_eq!(old.action, GcAction::Prune);
        let fresh = plan
            .entries
            .iter()
            .find(|e| e.path.contains("freshhash"))
            .unwrap();
        // The freshness/in-flight guard protects the recent tree.
        assert_eq!(fresh.action, GcAction::KeepRecent);
    }

    #[test]
    fn at_exactly_min_age_is_prunable() {
        let plan = plan_staging_gc(&[tree("/tmp/rch/p/h", 10, 3600)], policy(3600), base());
        assert_eq!(plan.entries[0].action, GcAction::Prune);
    }

    #[test]
    fn refuses_paths_outside_base_or_unsafe() {
        // Outside the staging root (even structurally-safe ones like
        // /etc/passwd), too-shallow, the base itself, and relative paths must
        // never be pruned — regardless of age.
        for bad in ["/", "/tmp", "/etc/passwd", "/tmp/rch", "relative/path"] {
            let plan = plan_staging_gc(&[tree(bad, 999, 999_999)], policy(60), base());
            assert_eq!(
                plan.entries[0].action,
                GcAction::KeepUnsafePath,
                "must refuse non-staging path {bad}"
            );
            assert_eq!(
                plan.prunable_count, 0,
                "non-staging path must not be prunable"
            );
        }
    }

    #[test]
    fn empty_pool_is_a_noop_plan() {
        let plan = plan_staging_gc(&[], policy(60), base());
        assert_eq!(plan.prunable_count, 0);
        assert_eq!(plan.prunable_bytes, 0);
        assert_eq!(plan.total_bytes, 0);
        assert!(plan.entries.is_empty());
    }

    #[test]
    fn enumerate_reads_two_level_layout_and_sizes_trees() {
        let base = tempfile::tempdir().expect("tempdir");
        // <base>/proj-a/hash1/{file}, <base>/proj-a/hash2/{file}, <base>/proj-b/hash3
        let make = |rel: &str, bytes: usize| {
            let dir = base.path().join(rel);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("src.rs"), vec![b'x'; bytes]).unwrap();
        };
        make("proj-a/hash1", 100);
        make("proj-a/hash2", 50);
        make("proj-b/hash3", 10);

        let all = enumerate_staging_trees(base.path(), None, SystemTime::now()).expect("enumerate");
        assert_eq!(all.len(), 3, "three <project>/<hash> trees");
        assert!(all.iter().any(|t| t.size_bytes >= 100));

        // Project filter restricts to one project's trees.
        let only_a =
            enumerate_staging_trees(base.path(), Some("proj-a"), SystemTime::now()).unwrap();
        assert_eq!(only_a.len(), 2);

        // Missing base => empty, no error.
        let missing =
            enumerate_staging_trees(&base.path().join("does-not-exist"), None, SystemTime::now())
                .unwrap();
        assert!(missing.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn enumerate_and_sizing_do_not_follow_symlinks() {
        // Regression (bd-review-cachegc-symlink-walk): the walk must never follow
        // symlinks. A symlinked project/hash entry must not be enumerated as a
        // prunable tree, and a symlink INSIDE a tree must not drag the tree's
        // size/mtime to reflect its (possibly old, quiescent) target — which
        // could get an active build tree judged idle and pruned.
        use std::os::unix::fs::symlink;

        let base = tempfile::tempdir().expect("tempdir");
        // A large file in a directory OUTSIDE any staging tree.
        let external = tempfile::tempdir().expect("external tempdir");
        std::fs::write(external.path().join("big.bin"), vec![b'x'; 10_000]).unwrap();

        // A real staging tree with a small file plus a symlink to the external dir.
        let tree = base.path().join("proj-a/hash1");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join("src.rs"), vec![b'x'; 100]).unwrap();
        symlink(external.path(), tree.join("ext")).unwrap();

        // Symlinked hash and project entries must be skipped during enumeration.
        symlink(external.path(), base.path().join("proj-a/hashsym")).unwrap();
        symlink(external.path(), base.path().join("projsym")).unwrap();

        let trees =
            enumerate_staging_trees(base.path(), None, SystemTime::now()).expect("enumerate");
        assert_eq!(
            trees.len(),
            1,
            "symlinked project/hash entries must not be enumerated"
        );
        assert!(trees[0].path.ends_with("proj-a/hash1"));
        assert!(
            trees[0].size_bytes < 10_000,
            "symlink target bytes ({}) must not be counted via descent",
            trees[0].size_bytes
        );
    }

    #[test]
    fn parse_human_duration_units() {
        assert_eq!(
            parse_human_duration("90s").unwrap(),
            Duration::from_secs(90)
        );
        assert_eq!(
            parse_human_duration("30m").unwrap(),
            Duration::from_secs(1800)
        );
        assert_eq!(
            parse_human_duration("24h").unwrap(),
            Duration::from_secs(86_400)
        );
        assert_eq!(
            parse_human_duration("7d").unwrap(),
            Duration::from_secs(604_800)
        );
        // Bare number = seconds.
        assert_eq!(
            parse_human_duration("120").unwrap(),
            Duration::from_secs(120)
        );
        assert!(parse_human_duration("").is_err());
        assert!(parse_human_duration("12x").is_err());
        assert!(parse_human_duration("abch").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn execute_only_removes_prune_entries_and_revalidates() {
        let (_guard, root) = staging_fixture("staging-gc-positive-");
        let base = root.join("staging");
        let registry = root.join("claims");
        let tree_dir = base.join("proj/hash");
        std::fs::create_dir_all(&tree_dir).unwrap();
        std::fs::write(tree_dir.join("f"), b"data").unwrap();
        // Include directory-prefix ordering and a symlink whose target must
        // survive. Rust enumeration and the actual descriptor-relative helper
        // must agree on the metadata witness without reading file contents.
        std::fs::create_dir(tree_dir.join("a")).unwrap();
        std::fs::write(tree_dir.join("a/child"), b"nested").unwrap();
        std::fs::write(tree_dir.join("a."), b"prefix sibling").unwrap();
        use std::os::unix::ffi::OsStringExt as _;
        std::fs::write(
            tree_dir.join(std::ffi::OsString::from_vec(b"opaque-\xff".to_vec())),
            b"non-UTF8 filename",
        )
        .unwrap();
        let outside = root.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("retained"), b"outside the proposal").unwrap();
        std::os::unix::fs::symlink(&outside, tree_dir.join("link")).unwrap();
        std::os::unix::fs::symlink(
            &outside,
            tree_dir.join(std::ffi::OsString::from_vec(b"opaque-link-\xff".to_vec())),
        )
        .unwrap();
        let mut plan = proposed(&base);
        plan = inspect_staging_gc_plan_with_registry(plan, &base, registry.to_str().unwrap());
        assert_eq!(
            plan.entries[0].action,
            GcAction::Prune,
            "{:?}",
            plan.entries
        );
        assert!(
            !registry.exists(),
            "preview must not create an ownership registry"
        );
        plan.entries.push(StagingGcEntry {
            path: "/".into(),
            size_bytes: 0,
            age_secs: 9999,
            action: GcAction::Prune,
            reason: "adversarial".into(),
            witness: None,
            min_age: Duration::ZERO,
        });
        let outcome = execute_staging_gc_with_registry(&plan, &base, registry.to_str().unwrap());
        assert_eq!(outcome.removed_count, 1, "{outcome:?}");
        let json = serde_json::to_value(&outcome).unwrap();
        assert_eq!(
            json["removed"],
            serde_json::json!([{"path": tree_dir, "size_bytes": plan.entries[0].size_bytes}])
        );
        assert_eq!(json["removed_bytes"], json["removed"][0]["size_bytes"]);
        assert!(!tree_dir.exists());
        assert_eq!(
            std::fs::read(outside.join("retained")).unwrap(),
            b"outside the proposal"
        );
        assert!(outcome.failed.iter().any(|path| path == "/"));
        assert!(std::fs::read_dir(&registry).unwrap().all(|entry| {
            !entry
                .unwrap()
                .path()
                .extension()
                .is_some_and(|extension| extension == "claim")
        }));
        assert_eq!(
            std::fs::read_dir(registry.join("released"))
                .unwrap()
                .count(),
            1
        );
    }

    /// A folder that is gone when the guard is dropped. Kept on a worker, the
    /// markers in it would hold the whole mirror for good (bd-q7vsu).
    #[cfg(target_os = "linux")]
    fn staging_fixture(prefix: &str) -> (tempfile::TempDir, PathBuf) {
        let guard = tempfile::Builder::new().prefix(prefix).tempdir().unwrap();
        let path = guard.path().canonicalize().unwrap();
        (guard, path)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn future_modified_input_is_retained_even_with_zero_minimum_age() {
        let (_guard, root) = staging_fixture("staging-gc-future-");
        let base = root.join("staging");
        let registry = root.join("claims");
        let tree = base.join("project/hash");
        std::fs::create_dir_all(&tree).unwrap();
        let input = tree.join("future");
        std::fs::write(&input, b"not old enough").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&input)
            .unwrap()
            .set_modified(SystemTime::now() + Duration::from_secs(86_400))
            .unwrap();
        let plan = proposed(&base);
        assert_eq!(plan.entries[0].action, GcAction::Prune);
        assert_eq!(
            inspect_or_collect(&plan.entries[0], &base, registry.to_str().unwrap(), true),
            "recent"
        );
        assert_eq!(std::fs::read(&input).unwrap(), b"not old enough");
    }

    #[cfg(target_os = "linux")]
    fn proposed(base: &Path) -> StagingGcPlan {
        let trees = enumerate_staging_trees(base, None, SystemTime::now()).unwrap();
        plan_staging_gc(&trees, policy(0), base)
    }

    #[cfg(target_os = "linux")]
    fn source_claim(registry: &Path, root: &Path) -> PathBuf {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(registry).unwrap();
        std::fs::set_permissions(registry, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(registry.join("metadata.lock"), b"").unwrap();
        let bytes = format!("{}\n", root.display());
        let digest: String = Sha256::digest(bytes.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let path = registry.join(format!("{}.{}.claim", "a".repeat(32), digest));
        std::fs::write(&path, bytes).unwrap();
        path
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn staging_gc_preserves_shared_cache_even_through_a_base_alias() {
        let (_guard, root) = staging_fixture("staging-gc-shared-");
        let shared = root.join(".cache/rch");
        let alias = root.join("staging");
        let registry = root.join("claims");
        for name in [
            "rabs-state/cas",
            "rabs-state/prepared-operations",
            "recovery/receipt",
        ] {
            let dir = shared.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("data"), name).unwrap();
        }
        std::os::unix::fs::symlink(&shared, &alias).unwrap();
        for base in [&shared, &alias] {
            let plan = proposed(base);
            assert_eq!(plan.entries.len(), 3);
            assert_eq!(plan.prunable_count, 0);
            for entry in &plan.entries {
                assert_eq!(entry.action, GcAction::KeepSourceCustody, "{entry:?}");
                assert!(entry.witness.is_some());
                assert_eq!(
                    inspect_or_collect(entry, base, registry.to_str().unwrap(), true),
                    "source-ownership"
                );
                let path = Path::new(&entry.path);
                assert_eq!(
                    std::fs::read_to_string(path.join("data")).unwrap(),
                    path.strip_prefix(base).unwrap().to_str().unwrap()
                );
            }
        }
        assert!(!registry.exists());
        let control = root.join(".cache/rch-other");
        std::fs::create_dir_all(control.join("project/hash")).unwrap();
        assert_eq!(proposed(&control).prunable_count, 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retained_source_containers_and_marked_ancestors_never_authorize_cleanup() {
        for project in ["source-content-pair-key.retained-owner", "legacy-project"] {
            let (_guard, root) = staging_fixture("staging-gc-retention-");
            let base = root.join("staging");
            let registry = root.join("claims");
            let tree = base.join(project).join("projects");
            std::fs::create_dir_all(&tree).unwrap();
            std::fs::write(tree.join("source"), b"retained original source").unwrap();
            std::os::unix::fs::symlink(
                "identity-only-not-a-path",
                tree.parent().unwrap().join(".rch-retention-v1"),
            )
            .unwrap();
            let proposal = proposed(&base);
            let preview = inspect_staging_gc_plan_with_registry(
                proposal.clone(),
                &base,
                registry.to_str().unwrap(),
            );
            assert_eq!(preview.entries[0].action, GcAction::KeepSourceCustody);
            assert_eq!(preview.prunable_count, 0);
            assert!(!registry.exists(), "retention preview must be read-only");
            let outcome =
                execute_staging_gc_with_registry(&proposal, &base, registry.to_str().unwrap());
            assert_eq!(outcome.removed_count, 0);
            assert_eq!(
                std::fs::read(tree.join("source")).unwrap(),
                b"retained original source"
            );
            assert!(!registry.join("released").exists());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn apply_rechecks_new_source_claims_and_retention_after_preview() {
        for hold in ["claim", "marker"] {
            let (_guard, root) = staging_fixture("staging-gc-new-custody-");
            let base = root.join("staging");
            let registry = root.join("claims");
            let tree = base.join("project/hash");
            std::fs::create_dir_all(&tree).unwrap();
            std::fs::write(tree.join("source"), b"protected").unwrap();
            let preview = inspect_staging_gc_plan_with_registry(
                proposed(&base),
                &base,
                registry.to_str().unwrap(),
            );
            assert_eq!(
                preview.entries[0].action,
                GcAction::Prune,
                "{:?}",
                preview.entries
            );
            let claim = if hold == "claim" {
                Some(source_claim(&registry, tree.parent().unwrap()))
            } else {
                std::os::unix::fs::symlink(
                    "held",
                    tree.parent().unwrap().join(".rch-retention-v1"),
                )
                .unwrap();
                None
            };
            let held_preview = inspect_staging_gc_plan_with_registry(
                preview.clone(),
                &base,
                registry.to_str().unwrap(),
            );
            assert_eq!(held_preview.entries[0].action, GcAction::KeepSourceCustody);
            let outcome =
                execute_staging_gc_with_registry(&preview, &base, registry.to_str().unwrap());
            assert_eq!(outcome.removed_count, 0);
            assert!(outcome.removed.is_empty());
            assert_eq!(std::fs::read(tree.join("source")).unwrap(), b"protected");
            if let Some(claim) = claim {
                assert!(claim.is_file(), "active source claim must remain untouched");
            }
            assert!(!registry.join("released").exists());
        }
    }

    /// bd-igg12: a build's test can leave something mounted in the tree.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_tree_with_something_mounted_in_it_is_in_use() {
        use rch_common::testing::{TestMount, in_private_mounts};

        if !in_private_mounts(concat!(
            module_path!(),
            "::a_tree_with_something_mounted_in_it_is_in_use"
        )) {
            return;
        }
        let (_guard, root) = staging_fixture("staging-gc-mounted-");
        let base = root.join("staging");
        let registry = root.join("claims");
        let registry = registry.to_str().unwrap();
        let tree = base.join("project/hash");
        let outside = root.join("outside");
        for folder in [&tree.join("mnt"), &outside] {
            std::fs::create_dir_all(folder).unwrap();
        }
        std::fs::write(outside.join("input"), b"not RCH's").unwrap();
        let before = proposed(&base);
        let mount = TestMount::bind(&outside, &tree.join("mnt"));

        let preview = inspect_staging_gc_plan_with_registry(proposed(&base), &base, registry);
        assert_eq!(preview.entries[0].action, GcAction::KeepInUse);
        assert_eq!(
            preview.entries[0].reason,
            format!(
                "collection refused: in-use, something is mounted at {}/mnt",
                tree.display()
            )
        );
        assert_eq!(preview.prunable_count, 0);
        // Also when it came after the preview.
        for plan in [before, proposed(&base)] {
            let outcome = execute_staging_gc_with_registry(&plan, &base, registry);
            assert_eq!(outcome.removed_count, 0);
            assert!(outside.join("input").is_file() && tree.is_dir());
        }

        drop(mount);
        // Another disk already ends the look through the tree. The preview says
        // so, not that the tree was changed just now.
        let disk = TestMount::tmpfs(&tree.join("mnt"));
        let preview = plan_staging_gc(
            &enumerate_staging_trees(&base, None, SystemTime::now()).unwrap(),
            policy(86_400),
            &base,
        );
        assert_eq!(preview.entries[0].action, GcAction::KeepUnavailable);
        assert_eq!(
            preview.entries[0].reason,
            format!(
                "could not be looked through: a filesystem is mounted at {}/mnt in the staging tree",
                tree.canonicalize().unwrap().display()
            )
        );

        drop(disk);
        let outcome = execute_staging_gc_with_registry(&proposed(&base), &base, registry);
        assert_eq!(outcome.removed_count, 1);
        assert!(!tree.exists() && outside.join("input").is_file());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn changed_inputs_replaced_trees_and_aliased_parents_refuse_the_old_proposal() {
        for change in ["input", "tree", "parent"] {
            let (_guard, root) = staging_fixture("staging-gc-changed-");
            let base = root.join("staging");
            let registry = root.join("claims");
            let tree = base.join("project/hash");
            std::fs::create_dir_all(&tree).unwrap();
            std::fs::write(tree.join("source"), b"old input").unwrap();
            let plan = proposed(&base);
            let saved = root.join("retained-original");
            match change {
                "input" => std::fs::write(tree.join("source"), b"new selected input").unwrap(),
                "tree" => {
                    std::fs::rename(&tree, &saved).unwrap();
                    std::fs::create_dir(&tree).unwrap();
                    std::fs::write(tree.join("source"), b"new selected input").unwrap();
                }
                "parent" => {
                    std::fs::rename(tree.parent().unwrap(), &saved).unwrap();
                    let outside = root.join("outside");
                    std::fs::create_dir_all(outside.join("hash")).unwrap();
                    std::fs::write(outside.join("hash/source"), b"new selected input").unwrap();
                    std::os::unix::fs::symlink(&outside, tree.parent().unwrap()).unwrap();
                }
                _ => unreachable!(),
            }
            assert_eq!(
                inspect_or_collect(&plan.entries[0], &base, registry.to_str().unwrap(), true),
                "changed"
            );
            assert_eq!(
                std::fs::read(tree.join("source")).unwrap(),
                b"new selected input"
            );
            if change != "input" {
                let original = if change == "tree" {
                    saved.join("source")
                } else {
                    saved.join("hash/source")
                };
                assert_eq!(std::fs::read(original).unwrap(), b"old input");
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn removal_requires_the_same_physical_candidate_as_the_acquired_claim() {
        let (_guard, root) = staging_fixture("staging-gc-claim-binding-");
        let base = root.join("staging");
        let tree = base.join("project/hash");
        let other = root.join("other/project/hash");
        for candidate in [&tree, &other] {
            std::fs::create_dir_all(candidate).unwrap();
            std::fs::write(candidate.join("source"), b"separate custody").unwrap();
        }
        let plan = proposed(&base);
        let witness = serde_json::to_string(plan.entries[0].witness.as_ref().unwrap()).unwrap();
        // Model the exact boundary after a configured base alias changed to
        // another tree during source admission, then changed back. Every
        // witnessed inode is still valid, but the acquired claim is foreign.
        let script = format!(
            "{}\nrch_wkr_locate || exit 73\nexec \"$RCH_WKR\" staging-gc --protocol v1 \"$@\"",
            rch_common::wkr_locate::WKR_LOCATE_SHELL,
        );
        let mut command = std::process::Command::new("sh");
        command
            .args(["-c", &script, "rch-staging-operation-test"])
            .arg(&tree)
            .arg(&base)
            .arg("apply")
            .arg(witness)
            .arg("0")
            .arg(&other)
            .env("RCH_WKR_BIN", candidate_worker());
        let result = command.output().unwrap();
        assert!(result.status.success(), "{result:?}");
        assert_eq!(result.stdout, b"changed\n");
        for candidate in [&tree, &other] {
            assert_eq!(
                std::fs::read(candidate.join("source")).unwrap(),
                b"separate custody"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn preview_preserves_unknown_pending_records_and_detects_live_descriptors() {
        let (_guard, root) = staging_fixture("staging-gc-observation-");
        let base = root.join("staging");
        let registry = root.join("claims");
        let tree = base.join("project/hash");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join("source"), b"still open").unwrap();
        let open = std::fs::File::open(tree.join("source")).unwrap();
        let preview = inspect_staging_gc_plan_with_registry(
            proposed(&base),
            &base,
            registry.to_str().unwrap(),
        );
        assert_eq!(
            preview.entries[0].action,
            GcAction::KeepInUse,
            "{:?}",
            preview.entries
        );
        assert!(!registry.exists());
        drop(open);
        std::fs::create_dir(&registry).unwrap();
        std::fs::write(registry.join("metadata.lock"), b"").unwrap();
        let pending = registry.join(format!("{}.{}.pending", "b".repeat(32), "0".repeat(64)));
        std::fs::write(&pending, b"interrupted publication").unwrap();
        let preview = inspect_staging_gc_plan_with_registry(
            proposed(&base),
            &base,
            registry.to_str().unwrap(),
        );
        assert_eq!(preview.entries[0].action, GcAction::KeepUnavailable);
        let reason = &preview.entries[0].reason;
        assert!(
            reason.starts_with(
                "collection refused: unavailable, the claims of builds could not be checked"
            ),
            "{reason}"
        );
        assert_eq!(std::fs::read(pending).unwrap(), b"interrupted publication");
        assert!(!registry.join("quarantine").exists());
        assert!(!registry.join("released").exists());
        assert_eq!(std::fs::read(tree.join("source")).unwrap(), b"still open");
    }

    /// bd-e2loh: a check that cannot be completed keeps the folder and names
    /// the process that was in its way.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_blocked_process_census_keeps_the_folder_and_names_the_process() {
        use std::os::unix::fs::PermissionsExt;

        let (_guard, root) = staging_fixture("staging-gc-blocked-");
        let base = root.join("staging");
        let registry = root.join("claims");
        let tree = base.join("project/hash");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join("source"), b"kept").unwrap();
        let blocker = GcCensusBlocker {
            pid: 4242,
            comm: Some("other build".into()),
            error: "PermissionDenied".into(),
        };
        // The real worker program, except for the census, through whichever
        // reader this host has.
        let stand_in = root.join("rch-wkr");
        std::fs::write(
            &stand_in,
            format!(
                "#!/bin/sh\n\
                 case \"$*\" in 'control-capture snapshot '*proc-references*)\n\
                 echo '{}{}' >&2; exit 1;; esac\n\
                 exec '{}' \"$@\"\n",
                GcCensusBlocker::PREFIX,
                serde_json::to_string(&blocker).unwrap(),
                candidate_worker().display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&stand_in, std::fs::Permissions::from_mode(0o755)).unwrap();

        let plan = proposed(&base);
        let registry = registry.to_str().unwrap();
        STAND_IN_WORKER.set(Some(stand_in));
        let preview = inspect_staging_gc_plan_with_registry(plan.clone(), &base, registry);
        let removal = inspect_or_collect(&plan.entries[0], &base, registry, true);
        STAND_IN_WORKER.set(None);

        let expected = "unavailable, not all open files could be listed: \
                        blocked by pid=4242 comm=\"other build\" (PermissionDenied)";
        assert_eq!(preview.entries[0].action, GcAction::KeepUnavailable);
        assert_eq!(
            preview.entries[0].reason,
            format!("collection refused: {expected}")
        );
        assert_eq!(removal, expected);
        assert_eq!(std::fs::read(tree.join("source")).unwrap(), b"kept");
        // Nothing else was in the way.
        assert_eq!(
            inspect_or_collect(&plan.entries[0], &base, registry, true),
            "removed"
        );
    }

    #[test]
    fn a_refusal_without_a_named_process_quotes_the_last_diagnostic() {
        for (diagnostics, expected) in [
            ("", "unavailable"),
            (" \n\n", "unavailable"),
            ("first\nsecond\u{1b}[2J \n\n", "unavailable: second[2J"),
            // A record that cannot be read is quoted like any other line.
            (
                "RCH_GC_CENSUS_BLOCKER {}",
                "unavailable: RCH_GC_CENSUS_BLOCKER {}",
            ),
        ] {
            assert_eq!(with_cause("unavailable", diagnostics.as_bytes()), expected);
        }
        let long = with_cause("unavailable", "x".repeat(5000).as_bytes());
        assert_eq!(long.len(), "unavailable: ".len() + 200);
    }

    #[test]
    fn execute_evidence_merges_successes_and_failures_across_bases() {
        let mut combined = StagingGcOutcome::default();
        for (root, bytes) in [("/first", 13), ("/second", 21)] {
            let path = format!("{root}/project/a \"quoted\" tree");
            let mut batch = StagingGcOutcome::default();
            batch.record_removal(&StagingGcEntry {
                path,
                size_bytes: bytes,
                age_secs: 300,
                action: GcAction::Prune,
                reason: "test".into(),
                witness: None,
                min_age: Duration::ZERO,
            });
            batch.failed.push(format!("{root}/project/held"));
            combined.merge(batch);
        }
        combined.merge(StagingGcOutcome::default());
        assert_eq!(
            serde_json::to_value(combined).unwrap(),
            serde_json::json!({
                "removed_count": 2,
                "removed_bytes": 34,
                "failed": ["/first/project/held", "/second/project/held"],
                "removed": [
                    {"path": "/first/project/a \"quoted\" tree", "size_bytes": 13},
                    {"path": "/second/project/a \"quoted\" tree", "size_bytes": 21}
                ]
            })
        );
    }

    #[test]
    fn plan_serializes_for_dry_run_output() {
        let plan = plan_staging_gc(&[tree("/tmp/rch/p/h", 2048, 7200)], policy(3600), base());
        let json = serde_json::to_string(&plan).expect("serialize");
        assert!(json.contains("\"action\":\"prune\""));
        assert!(json.contains("prunable_bytes"));
    }

    /// A tmpfs stands for a loop image a test left mounted in its tree
    /// (bd-lpmnt): no witness, so no removal, until it is unmounted.
    #[cfg(target_os = "linux")]
    #[test]
    fn staging_witness_refuses_a_tree_with_a_mounted_filesystem() {
        use rch_common::testing::{TestMount, in_private_mounts};

        if !in_private_mounts(concat!(
            module_path!(),
            "::staging_witness_refuses_a_tree_with_a_mounted_filesystem"
        )) {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let base = root.path().join("base");
        let point = base.join("project/hash/.rch-tmp/mnt");
        std::fs::create_dir_all(&point).unwrap();
        let guard = TestMount::tmpfs(&point);
        std::fs::write(point.join("held"), "inside the mount").unwrap();

        let tree = base.join("project/hash");
        let error = observe_tree(&base, &tree).unwrap_err().to_string();
        assert!(
            error.starts_with("a filesystem is mounted at ")
                && error.ends_with("/.rch-tmp/mnt in the staging tree"),
            "{error}"
        );
        drop(guard);
        assert!(observe_tree(&base, &tree).is_ok());
    }
}
