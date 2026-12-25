//! The single source of truth for the directory roots `rch gc` scans.
//!
//! # Why this module exists
//!
//! rch creates long-lived, multi-GB runtime state on a worker in four
//! places, and every one of them is derived from a value that already lives
//! somewhere else in this crate:
//!
//! 1. **The project mirror** — `[remediation.pooled_target] remote_base`
//!    (default [`crate::remediation_config::DEFAULT_POOLED_REMOTE_BASE`]).
//!    Pooled target stores land at
//!    `<remote_base>/<project>/.rch-target-<worker>-pool-<key>`.
//! 2. **The relocated pooled store** — `[remediation.pooled_target] store_base`
//!    (issue #64), when an operator moves warm pools onto a bigger volume.
//! 3. **The worker temp base** — resolved *on the worker* by
//!    [`remote_cargo_home_base_prelude`] as
//!    `$TMPDIR` → `/data/tmp` → `/tmp`. Both the durable per-worker Cargo
//!    caches ([`RCH_CARGO_CACHE_PREFIX`], issue #42)
//!    and staged `.rch-target-*` dirs live under it.
//! 4. **Historical source roots** — exact paths in the worker source-claim
//!    registry, including session mirrors outside today's configured bases.
//!    These add discovery hints; they never authorize collection by themselves.
//!
//! Before this module the GC scan set was a **second, hardcoded list**: the
//! surface config built `[remote_base, store_base]` by hand and the reap script
//! re-implemented the `$TMPDIR` → `/data/tmp` → `/tmp` ladder inline instead of
//! calling the prelude that creates the dirs. Two lists that must agree but are
//! written twice always drift, and this pair drifted badly: workers whose real
//! runtime roots sat elsewhere (an operator build root on a mounted volume, a
//! `$TMPDIR` that differed between dir-creation time and sweep time) were never
//! scanned, so `rch gc` truthfully reported "0 dirs, 0 MB" on every worker while
//! hundreds of GB of `.rch-target-*-pool-*` and `rch-cargo-cache-*` sat on disk
//! (~700 GB fleet-wide before the 2026-09 sweep).
//!
//! This module constructs the platform-specific root sets. [`derive_gc_roots`]
//! folds the POSIX config-derived roots, any operator-configured extra roots
//! (`[remediation.pooled_target] gc_extra_roots`) and any `--root` flags into
//! one validated, de-duplicated, order-stable list, and it always reports the
//! worker temp base as a first-class root so `rch gc` output names every place
//! it looked.
//!
//! [`derive_windows_gc_roots`] instead starts from the Windows tar transport's
//! drive-letter base. Windows inventory reports native process/handle exclusion
//! as unavailable and cannot authorize collection.

use crate::remediation_config::PooledTargetConfig;
use crate::stale_target_reap::is_safe_gc_base;
use std::path::PathBuf;

/// Historical sources of persistent state in project mirrors (bd-7442e).
/// A name match carries no information about ownership or current excludes.
pub const MIRROR_STATE_NAMES: [&str; 3] = [".beads-recovery", ".mtdt", ".ntm"];
pub const MIRROR_STATE_MAX_ENTRIES: usize = 4096;
pub const MIRROR_STATE_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MirrorStateEntry {
    pub project: String,
    pub name: String,
    pub allocated_bytes: u64,
    pub newest_change_unix: u64,
    pub git_marker: bool,
    pub sbh_protected: bool,
}

/// One complete, read-only measurement. Ages use the clock of the worker
/// that measured the files, including on machines ahead of the dispatcher.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MirrorStateInventory {
    pub schema_version: u32,
    pub root: String,
    pub projects_scanned: u64,
    pub observed_at_unix: u64,
    pub entries: Vec<MirrorStateEntry>,
}

impl MirrorStateInventory {
    #[must_use]
    pub fn valid_project(project: &str) -> bool {
        !matches!(project, "" | "." | ".." | ".git")
            && project.len() <= 255
            && !project.contains('/')
            && !project.chars().any(char::is_control)
            && !project.starts_with(".rch-")
            && !crate::job_results::is_retention_basename(project)
    }

    #[must_use]
    pub fn valid_root(root: &str) -> bool {
        is_safe_gc_base(root) && !crate::job_results::is_retention_path(root)
    }

    pub fn validate(&self, requested_root: &str) -> Result<(), String> {
        if self.schema_version != MIRROR_STATE_VERSION
            || self.root != requested_root
            || !Self::valid_root(&self.root)
            || self.observed_at_unix == 0
            || self.entries.len() > MIRROR_STATE_MAX_ENTRIES
        {
            return Err("invalid mirror state inventory header or entry limit".into());
        }
        use std::collections::{BTreeMap, BTreeSet};
        let mut projects: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
        for entry in &self.entries {
            if !Self::valid_project(&entry.project)
                || !MIRROR_STATE_NAMES.contains(&entry.name.as_str())
                || !projects
                    .entry(&entry.project)
                    .or_default()
                    .insert(&entry.name)
                || !entry.allocated_bytes.is_multiple_of(512)
            {
                return Err("invalid or duplicate mirror state entry".into());
            }
        }
        if projects.len() as u64 > self.projects_scanned {
            return Err("inconsistent mirror state project count".into());
        }
        Ok(())
    }

    pub fn parse(stdout: &str, requested_root: &str) -> Result<Self, String> {
        if stdout.len() > 8 * 1024 * 1024 {
            return Err("mirror state inventory exceeds the byte limit".into());
        }
        let inventory: Self = serde_json::from_str(stdout)
            .map_err(|error| format!("invalid mirror state inventory: {error}"))?;
        inventory.validate(requested_root)?;
        Ok(inventory)
    }

    #[must_use]
    pub fn age_days(&self, entry: &MirrorStateEntry) -> u64 {
        self.observed_at_unix
            .saturating_sub(entry.newest_change_unix)
            / 86_400
    }
}

/// Version of the worker's read-only source-claim root inventory.
pub const SOURCE_CLAIM_ROOTS_SCHEMA_VERSION: u32 = 1;
/// The v1 root count also bounds the independent retained job preview.
pub const SOURCE_CLAIM_ROOTS_MAX_ROOTS: usize = 1024;
/// V2 is only for inventories too large for v1. Older clients reject the
/// entire report and retain their configured-only fallback on those workers.
pub const SOURCE_CLAIM_ROOTS_EXPANDED_VERSION: u32 = 2;
/// Includes JSON framing, not just the sum of path lengths.
pub const SOURCE_CLAIM_ROOTS_MAX_BYTES: usize = 256 * 1024;

/// Exact project roots retained in the worker's authenticated source registry.
///
/// These are discovery hints only. An old claim never proves that a current
/// target is idle or unowned; the ordinary GC gates must still admit it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceClaimRootsInventory {
    pub schema_version: u32,
    pub roots: Vec<String>,
}

/// Accept only exact absolute spellings that the POSIX scanner can safely
/// quote and frame. Do not trim, canonicalize, or infer a broader parent here.
#[must_use]
pub fn is_safe_source_claim_root(path: &str) -> bool {
    is_safe_gc_base(path)
}

impl SourceClaimRootsInventory {
    /// Validate all paths before using any supplemental root. Wire readers
    /// additionally bound the complete JSON framing before decoding it.
    pub fn validate(&self) -> Result<(), String> {
        match self.schema_version {
            SOURCE_CLAIM_ROOTS_SCHEMA_VERSION => {
                if self.roots.len() > SOURCE_CLAIM_ROOTS_MAX_ROOTS {
                    return Err("source-claim roots inventory exceeds the root limit".into());
                }
            }
            SOURCE_CLAIM_ROOTS_EXPANDED_VERSION => {
                // Use the scanner's existing capacity only for a complete,
                // strictly ordered set. The merged scan is independently
                // bounded after deduplicating configured paths.
                if self.roots.len() <= SOURCE_CLAIM_ROOTS_MAX_ROOTS
                    || self.roots.len() > crate::stale_target_reap::MAX_DISCOVERY_ROOTS
                    || !self.roots.windows(2).all(|pair| pair[0] < pair[1])
                {
                    return Err("invalid expanded source-claim roots inventory".into());
                }
            }
            _ => return Err("unsupported source-claim roots inventory version".into()),
        }
        if self
            .roots
            .iter()
            .any(|root| !is_safe_source_claim_root(root))
        {
            return Err(
                "source-claim roots inventory contains an unsafe or non-normalized path".into(),
            );
        }
        if self.roots.iter().map(String::len).sum::<usize>() > SOURCE_CLAIM_ROOTS_MAX_BYTES {
            return Err("source-claim roots inventory exceeds the byte limit".into());
        }
        Ok(())
    }
}

/// Decode one complete worker response. A malformed or oversized response is
/// not an empty inventory and must be reported by the caller.
pub fn parse_source_claim_roots_inventory(
    stdout: &str,
) -> Result<SourceClaimRootsInventory, String> {
    if stdout.len() > SOURCE_CLAIM_ROOTS_MAX_BYTES {
        return Err("source-claim roots inventory exceeds the byte limit".into());
    }
    let inventory: SourceClaimRootsInventory = serde_json::from_str(stdout)
        .map_err(|error| format!("invalid source-claim roots inventory: {error}"))?;
    inventory.validate()?;
    Ok(inventory)
}

/// Locate the deployed worker and request its bounded read-only inventory.
/// Missing/older binaries refuse explicitly; there is no shell implementation
/// of registry ownership or record authentication to drift from the worker.
#[must_use]
pub fn source_claim_roots_command() -> String {
    format!(
        "{}\n\
         rch_wkr_locate || {{ echo RCH_SOURCE_CLAIM_ROOTS_UNAVAILABLE >&2; exit 127; }}\n\
         \"$RCH_WKR\" source-claim-roots inventory",
        crate::wkr_locate::WKR_LOCATE_SHELL
    )
}

/// The build base used by the Windows tar transport. Keep discovery and
/// creation tied to one constant: the dispatcher's POSIX configuration does
/// not describe the Windows worker's drive layout.
pub const WINDOWS_REMOTE_BASE: &str = "C:/rch";

// These pure path constants and shell builders must remain platform-neutral:
// shared GC classification uses them even on a native Windows worker, where
// the SSH-dependent remote_compilation module is not compiled.

/// Shell-snippet name of the variable that [`remote_cargo_home_base_prelude`]
/// assigns the isolated-CARGO_HOME staging base into.
pub const RCH_CARGO_HOME_BASE_VAR: &str = "RCH_CH_BASE";

/// Basename prefix of every isolated CARGO_HOME staging dir. Cleanup/reaper
/// passes (in-tree and external, e.g. sbh) match on this exact prefix, so it
/// must never change.
pub const RCH_CARGO_HOME_PREFIX: &str = "rch-cargo-home-";

/// A POSIX-`sh` statement that resolves the temp base for isolated CARGO_HOME
/// staging dirs **on the worker, at job-execution time**, into the shell
/// variable [`RCH_CARGO_HOME_BASE_VAR`].
///
/// Why resolve remotely rather than bake a path in from the client: these dirs
/// are created and used on the *worker*, and the worker's correct temp location
/// (`$TMPDIR`, fleet-wide `/data/tmp`) is what matters, not the orchestrating
/// client's. Critically, rchd runs under systemd and so does **not** inherit
/// PAM's `/etc/environment` (where `TMPDIR=/data/tmp` lives) — but a build
/// dispatched over SSH may, and either way the explicit `/data/tmp` fallback
/// keeps these (potentially large, long-lived) caches off a tmpfs `/tmp` that
/// would otherwise eat RAM.
///
/// Resolution order: `$TMPDIR` (if set and a real directory) → `/data/tmp`
/// (if it exists) → `/tmp`.
pub fn remote_cargo_home_base_prelude() -> String {
    format!(
        "{var}=\"${{TMPDIR:-}}\"; \
         [ -n \"${{{var}}}\" ] && [ -d \"${{{var}}}\" ] || {var}=/data/tmp; \
         [ -d \"${{{var}}}\" ] || {var}=/tmp",
        var = RCH_CARGO_HOME_BASE_VAR
    )
}

/// The base [`remote_cargo_home_base_prelude`] picks, for a program that runs
/// on the worker in the same login environment as its builds.
#[must_use]
pub fn cargo_home_base(tmpdir: Option<&std::ffi::OsStr>) -> PathBuf {
    tmpdir
        .into_iter()
        .chain([std::ffi::OsStr::new("/data/tmp")])
        .map(PathBuf::from)
        .find(|base| base.is_dir())
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}

/// Whether a build of `command` gets the worker's shared Cargo cache, and so
/// needs room on its filesystem. This includes commands that only name a file
/// such as `cargo_bridge.c`: the worker prepares the cache for them too.
#[must_use]
pub fn uses_cargo_cache(command: &str) -> bool {
    command.contains("cargo")
}

/// The shell expression (referencing the variable set by
/// [`remote_cargo_home_base_prelude`]) for an isolated CARGO_HOME staging dir
/// whose unique `suffix` is already path-safe. Keeps the
/// [`RCH_CARGO_HOME_PREFIX`] basename so cleanup matching still works.
///
/// Returns an unquoted expression that must be embedded in a context where the
/// shell expands `$VAR` (i.e. inside double quotes or bare); both call sites
/// double-quote it.
pub fn remote_cargo_home_expr(suffix: &str) -> String {
    format!(
        "${{{var}}}/{prefix}{suffix}",
        var = RCH_CARGO_HOME_BASE_VAR,
        prefix = RCH_CARGO_HOME_PREFIX
    )
}

/// Basename prefix of the *durable* per-worker Cargo cache dir used as
/// `CARGO_HOME` for offloaded builds (issue #42).
///
/// Deliberately distinct from [`RCH_CARGO_HOME_PREFIX`]: that prefix names
/// throwaway per-job staging dirs which orphan-cleanup passes (in-tree and
/// external, e.g. sbh) are allowed to reap. Dirs with THIS prefix are
/// long-lived caches — registry downloads and git-dependency db/checkout
/// state persist here across jobs so an interrupted/timed-out job's
/// dependency preparation is reusable by the next one. Reapers must not treat
/// them as orphans (worker disk-pressure reclaim may still clear them; the
/// only cost is a cold cache).
pub const RCH_CARGO_CACHE_PREFIX: &str = "rch-cargo-cache-";

/// The shell expression (referencing the variable set by
/// [`remote_cargo_home_base_prelude`]) for the durable per-worker Cargo cache
/// dir whose `worker` token is already path-safe.
///
/// Returns an unquoted expression that must be embedded in a context where the
/// shell expands `$VAR` (i.e. inside double quotes or bare).
pub fn remote_cargo_cache_expr(worker: &str) -> String {
    format!(
        "${{{var}}}/{prefix}{worker}",
        var = RCH_CARGO_HOME_BASE_VAR,
        prefix = RCH_CARGO_CACHE_PREFIX
    )
}

/// Where a scan root came from. Reported per root so an operator reading
/// `rch gc` output can tell a default from something they configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GcRootSource {
    /// The Windows tar transport's native drive-letter build base.
    WindowsRemoteBase,
    /// `[remediation.pooled_target] remote_base` — the project mirror.
    PooledRemoteBase,
    /// `[remediation.pooled_target] store_base` — a relocated pooled store.
    PooledStoreBase,
    /// A worker's isolated/off-root staging base from `workers.toml`.
    WorkerRemoteBase,
    /// `[remediation.pooled_target] gc_extra_roots` — operator-configured.
    ConfiguredExtra,
    /// A `--root` flag on this invocation.
    CommandLine,
    /// An exact historical source root reported by the worker's registry.
    SourceClaimRegistry,
    /// The worker temp base, resolved on the worker at sweep time by
    /// [`remote_cargo_home_base_prelude`].
    WorkerTempBase,
}

impl GcRootSource {
    /// Stable, machine-readable tag used in JSON output and tests.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WindowsRemoteBase => "windows_remote_base",
            Self::PooledRemoteBase => "pooled_remote_base",
            Self::PooledStoreBase => "pooled_store_base",
            Self::WorkerRemoteBase => "worker_remote_base",
            Self::ConfiguredExtra => "configured_extra",
            Self::CommandLine => "command_line",
            Self::SourceClaimRegistry => "source_claim_registry",
            Self::WorkerTempBase => "worker_temp_base",
        }
    }

    /// The config key or flag an operator edits to change this root.
    #[must_use]
    pub const fn origin_hint(self) -> &'static str {
        match self {
            Self::WindowsRemoteBase => "Windows transfer base",
            Self::PooledRemoteBase => "[remediation.pooled_target] remote_base",
            Self::PooledStoreBase => "[remediation.pooled_target] store_base",
            Self::WorkerRemoteBase => "[[workers]] remote_base",
            Self::ConfiguredExtra => "[remediation.pooled_target] gc_extra_roots",
            Self::CommandLine => "--root",
            Self::SourceClaimRegistry => "worker source-claim registry (discovery only)",
            Self::WorkerTempBase => "$TMPDIR → /data/tmp → /tmp (resolved on the worker)",
        }
    }
}

impl std::fmt::Display for GcRootSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Placeholder path reported for [`GcRootSource::WorkerTempBase`]. The real
/// path is only knowable on the worker, so the sweep script resolves it there
/// and echoes the resolved value back (see
/// `stale_target_reap::parse_scan_roots`); this constant is what the client
/// prints before it has that answer.
pub const WORKER_TEMP_BASE_PLACEHOLDER: &str = "<worker temp base>";

/// One root `rch gc` scans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcRoot {
    /// Absolute path on the worker, `/`-trimmed. For
    /// [`GcRootSource::WorkerTempBase`] this is
    /// [`WORKER_TEMP_BASE_PLACEHOLDER`].
    pub path: String,
    /// Where this root came from.
    pub source: GcRootSource,
}

impl GcRoot {
    /// Whether this root is resolved on the worker rather than by the client,
    /// i.e. it carries no usable client-side path.
    #[must_use]
    pub fn is_worker_resolved(&self) -> bool {
        self.source == GcRootSource::WorkerTempBase
    }
}

/// A root that failed validation. Rejected roots are never scanned — the path
/// is passed literally into a generated remote shell command. Traversal,
/// ambiguous components, control characters, and the filesystem root are
/// refused outright rather than sanitized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcRootRejection {
    /// The offending value, verbatim.
    pub path: String,
    /// Where it came from.
    pub source: GcRootSource,
    /// Human-readable reason.
    pub reason: String,
}

impl std::fmt::Display for GcRootRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} root {:?} ({}) is unusable: {}",
            self.source,
            self.path,
            self.source.origin_hint(),
            self.reason
        )
    }
}

/// The validated, de-duplicated root set for one `rch gc` run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcRootSet {
    /// Roots to scan, in a stable order: pooled remote base, pooled store
    /// base, configured extras, `--root` flags, worker staging, then worker temp.
    pub roots: Vec<GcRoot>,
    /// Roots that failed validation and will NOT be scanned.
    pub rejected: Vec<GcRootRejection>,
}

impl GcRootSet {
    /// Include the exact staging base of this worker without replacing shared
    /// mirrors or borrowing another worker's storage. Literal staging paths
    /// use the same quoting and exact records as configured GC roots.
    #[must_use]
    pub fn with_worker_remote_base(mut self, worker: &crate::WorkerConfig) -> Self {
        let Some(raw) = worker.remote_base.as_deref() else {
            return self;
        };
        let os = crate::types::declared_os(&worker.tags);
        let resolved =
            crate::types::validate_worker_remote_base(raw, os.as_deref()).and_then(|path| {
                if is_safe_gc_base(&path) {
                    Ok(path)
                } else {
                    Err(
                        "worker staging path is not a normalized, control-free absolute GC root"
                            .to_string(),
                    )
                }
            });
        match resolved {
            Ok(path) => {
                if !self.roots.iter().any(|root| root.path == path) {
                    let position = self
                        .roots
                        .iter()
                        .position(GcRoot::is_worker_resolved)
                        .unwrap_or(self.roots.len());
                    self.roots.insert(
                        position,
                        GcRoot {
                            path,
                            source: GcRootSource::WorkerRemoteBase,
                        },
                    );
                }
            }
            Err(reason) => {
                let rejection = GcRootRejection {
                    path: raw.to_owned(),
                    source: GcRootSource::WorkerRemoteBase,
                    reason,
                };
                if !self.rejected.contains(&rejection) {
                    self.rejected.push(rejection);
                }
            }
        }
        self
    }

    /// Add authenticated discovery hints without broadening them to ancestors.
    /// Keep nested roots: the normal root walk has a depth limit, so a deeply
    /// nested registered mirror may still be invisible beneath a configured
    /// ancestor. Physical aliases are deduplicated by candidate enumeration.
    pub fn extend_source_claim_roots(
        &mut self,
        inventory: &SourceClaimRootsInventory,
    ) -> Result<(), String> {
        inventory.validate()?;
        let mut seen: std::collections::HashSet<String> =
            self.roots.iter().map(|root| root.path.clone()).collect();
        let mut position = self
            .roots
            .iter()
            .position(GcRoot::is_worker_resolved)
            .unwrap_or(self.roots.len());
        for path in &inventory.roots {
            if seen.insert(path.clone()) {
                self.roots.insert(
                    position,
                    GcRoot {
                        path: path.clone(),
                        source: GcRootSource::SourceClaimRegistry,
                    },
                );
                position += 1;
            }
        }
        Ok(())
    }

    /// The client-resolvable roots, i.e. every root except the worker temp
    /// base. These are the paths handed to the remote enumeration/sweep
    /// scripts as `$base`.
    #[must_use]
    pub fn scan_bases(&self) -> Vec<String> {
        self.roots
            .iter()
            .filter(|r| !r.is_worker_resolved())
            .map(|r| r.path.clone())
            .collect()
    }

    /// Look up which configured root a discovered absolute path belongs to.
    ///
    /// Attribution is longest-prefix so a `store_base` nested inside
    /// `remote_base` still wins, and it is path-segment aware so
    /// `/data/projects-old/x` is never attributed to `/data/projects`.
    /// Returns `None` for a path under no configured root — in practice a dir
    /// found under the worker-resolved temp base.
    ///
    /// NOTE: this matches the CONFIGURED spelling of each root. The remote
    /// scripts canonicalize their root with `pwd -P` and report it back
    /// (`stale_target_reap::parse_scan_roots`), so a caller holding those
    /// resolved paths — `rch gc` does — must match against them with
    /// [`path_is_under`] instead; a symlinked `remote_base` matches nothing
    /// here.
    #[must_use]
    pub fn attribute<'a>(&'a self, path: &str) -> Option<&'a GcRoot> {
        self.roots
            .iter()
            .filter(|root| !root.is_worker_resolved())
            .filter(|root| path_is_under(path, &root.path))
            .max_by_key(|root| root.path.len())
    }
}

/// Whether `path` is `base` itself or lives beneath it, comparing whole path
/// segments (so `/data/projects-old` is not under `/data/projects`).
#[must_use]
pub fn path_is_under(path: &str, base: &str) -> bool {
    let base = base.trim_end_matches('/');
    if base.is_empty() {
        return false;
    }
    if path == base {
        return true;
    }
    path.strip_prefix(base)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn normalize(path: &str) -> String {
    let stripped = path.trim_end_matches('/');
    if stripped.is_empty() {
        path.to_string()
    } else {
        stripped.to_string()
    }
}

/// Build the root set for a `rch gc` run.
///
/// `pooled` supplies the config-derived roots; `cli_roots` are `--root` flags
/// (already in the order the operator gave them). Every candidate is validated
/// with [`is_safe_gc_base`]; failures land in [`GcRootSet::rejected`] rather
/// than aborting, so one bad `--root` cannot stop the sweep of the good ones —
/// but a rejected root is never scanned, and callers surface the rejection.
///
/// The worker temp base is always appended: it is where
/// [`remote_cargo_cache_expr`] puts durable Cargo
/// caches and where staged `.rch-target-*` dirs live, and it is resolved on the
/// worker by the very prelude that creates them.
#[must_use]
pub fn derive_gc_roots(pooled: &PooledTargetConfig, cli_roots: &[String]) -> GcRootSet {
    let mut roots: Vec<GcRoot> = Vec::new();
    let mut rejected: Vec<GcRootRejection> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    let mut push = |raw: &str, source: GcRootSource| {
        let path = normalize(raw);
        if path.is_empty() {
            rejected.push(GcRootRejection {
                path: raw.to_string(),
                source,
                reason: "empty path".to_string(),
            });
            return;
        }
        if !is_safe_gc_base(&path) {
            rejected.push(GcRootRejection {
                path: raw.to_string(),
                source,
                reason: "not a normalized absolute, `..`-free, control-free path of at least one segment"
                    .to_string(),
            });
            return;
        }
        if seen.insert(path.clone()) {
            roots.push(GcRoot { path, source });
        }
    };

    push(&pooled.remote_base, GcRootSource::PooledRemoteBase);
    if let Some(store_base) = pooled.store_base.as_deref() {
        push(store_base, GcRootSource::PooledStoreBase);
    }
    for extra in &pooled.gc_extra_roots {
        push(extra, GcRootSource::ConfiguredExtra);
    }
    for cli in cli_roots {
        push(cli, GcRootSource::CommandLine);
    }
    drop(push);

    roots.push(GcRoot {
        path: WORKER_TEMP_BASE_PLACEHOLDER.to_string(),
        source: GcRootSource::WorkerTempBase,
    });

    GcRootSet { roots, rejected }
}

/// Validate a Windows inventory root before embedding it in a quoted Git-sh
/// command. This is deliberately separate from deletion's POSIX predicates:
/// accepting a drive path for inventory must not grant collection authority.
#[must_use]
pub fn is_safe_windows_gc_base(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1..3] == *b":/"
        && path.len() <= 4096
        && path[3..].split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | ' '))
        })
}

/// Windows builds use the tar transport's drive-letter base, never the
/// dispatcher's `/data/projects`. Explicit additional roots are still
/// platform-checked and reported. The worker temp base is resolved remotely by
/// the same prelude used when creating Cargo caches.
#[must_use]
pub fn derive_windows_gc_roots(pooled: &PooledTargetConfig, cli_roots: &[String]) -> GcRootSet {
    let mut set = GcRootSet {
        roots: vec![GcRoot {
            path: WINDOWS_REMOTE_BASE.to_string(),
            source: GcRootSource::WindowsRemoteBase,
        }],
        rejected: Vec::new(),
    };
    let mut seen = std::collections::HashSet::from([WINDOWS_REMOTE_BASE.to_ascii_lowercase()]);
    for (raw, source) in pooled
        .store_base
        .iter()
        .map(|path| (path, GcRootSource::PooledStoreBase))
        .chain(
            pooled
                .gc_extra_roots
                .iter()
                .map(|path| (path, GcRootSource::ConfiguredExtra)),
        )
        .chain(
            cli_roots
                .iter()
                .map(|path| (path, GcRootSource::CommandLine)),
        )
    {
        let path = normalize(&raw.replace('\\', "/"));
        if !is_safe_windows_gc_base(&path) {
            set.rejected.push(GcRootRejection {
                path: raw.clone(),
                source,
                reason: "Windows inventory requires a drive-letter absolute directory below the drive root, without traversal or shell metacharacters".to_string(),
            });
        } else if seen.insert(path.to_ascii_lowercase()) {
            set.roots.push(GcRoot { path, source });
        }
    }
    set.roots.push(GcRoot {
        path: WORKER_TEMP_BASE_PLACEHOLDER.to_string(),
        source: GcRootSource::WorkerTempBase,
    });
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirror_state_requires_one_complete_inventory_for_the_requested_root() {
        let root = "/data/project mirrors";
        let entry = MirrorStateEntry {
            project: "user's crate".into(),
            name: ".ntm".into(),
            allocated_bytes: 4096,
            newest_change_unix: 1,
            git_marker: true,
            sbh_protected: false,
        };
        let mut report = MirrorStateInventory {
            schema_version: MIRROR_STATE_VERSION,
            root: root.into(),
            projects_scanned: 1,
            observed_at_unix: 86_401,
            entries: vec![entry.clone()],
        };
        let json = serde_json::to_string(&report).unwrap();
        assert_eq!(MirrorStateInventory::parse(&json, root).unwrap(), report);
        assert_eq!(report.age_days(&entry), 1);
        report.observed_at_unix = 86_400;
        assert_eq!(report.age_days(&entry), 0);
        report.entries[0].newest_change_unix = u64::MAX;
        assert_eq!(report.age_days(&report.entries[0]), 0);
        assert!(MirrorStateInventory::parse(&json, "/different").is_err());
        assert!(MirrorStateInventory::parse(&format!("{json}{json}"), root).is_err());
        for (field, invalid) in [
            ("schema_version", serde_json::json!(2)),
            ("projects_scanned", serde_json::json!(0)),
            ("observed_at_unix", serde_json::json!(0)),
            ("unexpected", serde_json::json!(false)),
        ] {
            let mut value = serde_json::to_value(&report).unwrap();
            value[field] = invalid;
            assert!(MirrorStateInventory::parse(&value.to_string(), root).is_err());
        }
        report.entries.push(entry);
        assert!(report.validate(root).is_err());
        report.entries[1].name = ".mtdt".into();
        assert!(report.validate(root).is_ok());
        report.entries[1].name = ".ntm.old".into();
        assert!(report.validate(root).is_err());
        for project in [
            "..",
            ".git",
            "a/b",
            "line\nbreak",
            ".rch-target",
            "p.rch-job-results-0123456789abcdef0123456789abcdef",
        ] {
            assert!(!MirrorStateInventory::valid_project(project));
        }
    }

    fn cfg() -> PooledTargetConfig {
        PooledTargetConfig::default()
    }

    #[test]
    fn worker_staging_roots_preserve_shared_roots_and_worker_boundaries() {
        let config = PooledTargetConfig {
            store_base: Some("/mnt/warm-pools".into()),
            gc_extra_roots: vec!["/srv/old-rch".into()],
            ..cfg()
        };
        let shared = derive_gc_roots(&config, &["/opt/rch".into()]);
        let mut worker = crate::WorkerConfig {
            remote_base: Some("/mnt/worker-one/rch/".into()),
            ..Default::default()
        };
        let roots = shared.clone().with_worker_remote_base(&worker);
        assert_eq!(
            roots.scan_bases(),
            [
                "/data/projects",
                "/mnt/warm-pools",
                "/srv/old-rch",
                "/opt/rch",
                "/mnt/worker-one/rch",
            ]
        );
        assert!(roots.rejected.is_empty());
        assert!(roots.roots.last().unwrap().is_worker_resolved());
        assert_eq!(
            roots
                .attribute("/mnt/worker-one/rch/project/.rch-target-w-pool-x")
                .unwrap()
                .source,
            GcRootSource::WorkerRemoteBase
        );
        assert!(roots.attribute("/mnt/worker-one/unrelated").is_none());
        assert_eq!(roots.clone().with_worker_remote_base(&worker), roots);
        worker.remote_base = Some("/mnt/worker-two/rch".into());
        let other = shared.clone().with_worker_remote_base(&worker);
        assert!(other.scan_bases().contains(&"/mnt/worker-two/rch".into()));
        assert!(!other.scan_bases().contains(&"/mnt/worker-one/rch".into()));
        worker.remote_base = Some("/mnt/warm-pools/".into());
        assert_eq!(shared.clone().with_worker_remote_base(&worker), shared);
        worker.remote_base = None;
        assert_eq!(shared.clone().with_worker_remote_base(&worker), shared);
    }

    #[test]
    fn unsupported_worker_staging_roots_are_reported_without_changing_scan_scope() {
        let shared = derive_gc_roots(&cfg(), &[]);
        for raw in [
            "/",
            "/mnt/../etc",
            "~/rch",
            "/mnt/line\nbreak",
            "/mnt/./rch",
            "/mnt//rch",
        ] {
            let worker = crate::WorkerConfig {
                remote_base: Some(raw.into()),
                ..Default::default()
            };
            let roots = shared.clone().with_worker_remote_base(&worker);
            assert_eq!(roots.roots, shared.roots, "{raw}");
            assert_eq!(roots.rejected.len(), 1, "{raw}");
            assert_eq!(roots.rejected[0].path, raw);
            assert_eq!(roots.rejected[0].source, GcRootSource::WorkerRemoteBase);
            assert_eq!(roots.clone().with_worker_remote_base(&worker), roots);
        }
        let windows = derive_windows_gc_roots(&cfg(), &[]);
        let worker = crate::WorkerConfig {
            tags: vec!["os:WiNdOwS".into()],
            remote_base: Some("/mnt/posix-rch".into()),
            ..Default::default()
        };
        let roots = windows.clone().with_worker_remote_base(&worker);
        assert_eq!(roots.roots, windows.roots);
        assert_eq!(roots.rejected.len(), 1);
        assert!(roots.rejected[0].reason.contains("POSIX worker"));
    }

    #[test]
    fn literal_worker_staging_roots_are_scannable_without_expansion() {
        let shared = derive_gc_roots(&cfg(), &[]);
        for raw in [
            "/mnt/Build Disk/rch",
            "/mnt/$(touch injected)/rch",
            "/mnt/rch'quoted",
            "/mnt/rch*?[glob]",
            "/mnt/trailing ",
        ] {
            let worker = crate::WorkerConfig {
                remote_base: Some(raw.into()),
                ..Default::default()
            };
            let roots = shared.clone().with_worker_remote_base(&worker);
            assert!(roots.rejected.is_empty(), "{raw:?}: {:?}", roots.rejected);
            assert_eq!(roots.scan_bases(), ["/data/projects", raw]);
            assert!(roots.roots.last().unwrap().is_worker_resolved());
        }
    }

    #[test]
    fn registry_discovery_adds_exact_off_root_mirrors_without_broadening() {
        let mut roots = derive_gc_roots(&cfg(), &[]);
        let inventory = parse_source_claim_roots_inventory(
            r#"{"schema_version":1,"roots":["/private/tmp/claude-501/project/session","/data/projects","/private/tmp/claude-501/project/session","/data/projects/repo/deep/member"]}"#,
        )
        .unwrap();
        roots.extend_source_claim_roots(&inventory).unwrap();
        assert_eq!(
            roots.scan_bases(),
            [
                "/data/projects",
                "/private/tmp/claude-501/project/session",
                "/data/projects/repo/deep/member",
            ]
        );
        assert_eq!(roots.roots[0].source, GcRootSource::PooledRemoteBase);
        assert_eq!(roots.roots[1].source, GcRootSource::SourceClaimRegistry);
        assert!(roots.roots.last().unwrap().is_worker_resolved());
        assert!(
            roots
                .attribute("/private/tmp/unrelated/.rch-target-w-pool-x")
                .is_none()
        );
        assert_eq!(
            roots
                .attribute("/private/tmp/claude-501/project/session/.rch-target-w-pool-x")
                .unwrap()
                .source,
            GcRootSource::SourceClaimRegistry
        );
    }

    #[test]
    fn registry_discovery_rejects_the_whole_invalid_inventory_without_mutation() {
        for path in [
            "/",
            "relative",
            "/private/tmp/../etc",
            "/private/./tmp",
            "/private//tmp",
            "/private/tmp/",
            " /private/tmp",
            "/tmp/line\nbreak",
            "/tmp/tab\troot",
            "/tmp/control\u{85}root",
            "C:/rch",
        ] {
            let mut roots = derive_gc_roots(&cfg(), &[]);
            let before = roots.clone();
            let inventory = SourceClaimRootsInventory {
                schema_version: SOURCE_CLAIM_ROOTS_SCHEMA_VERSION,
                roots: vec!["/private/tmp/valid-project".into(), path.into()],
            };
            assert!(
                roots.extend_source_claim_roots(&inventory).is_err(),
                "{path:?}"
            );
            assert_eq!(
                roots, before,
                "valid prefix must not escape a refused inventory"
            );
            assert!(
                parse_source_claim_roots_inventory(&serde_json::to_string(&inventory).unwrap())
                    .is_err()
            );
        }
    }

    #[test]
    fn literal_roots_retain_exact_identity_through_derivation_and_inventory() {
        let literals = [
            "/mnt/Build Disk",
            "/mnt/it's \"quoted\"",
            "/tmp/$HOME/$(id)",
            r"/tmp/back\slash",
            "/tmp/*?[root]",
            "/tmp/trailing ",
            "/tmp/é",
        ];
        let mut config = cfg();
        config.gc_extra_roots = literals.iter().map(|path| (*path).to_owned()).collect();
        let mut set = derive_gc_roots(&config, &[]);
        assert!(set.rejected.is_empty());
        assert_eq!(&set.scan_bases()[1..], literals);
        let inventory = SourceClaimRootsInventory {
            schema_version: SOURCE_CLAIM_ROOTS_SCHEMA_VERSION,
            roots: literals.iter().map(|path| (*path).to_owned()).collect(),
        };
        let decoded =
            parse_source_claim_roots_inventory(&serde_json::to_string(&inventory).unwrap())
                .unwrap();
        set.extend_source_claim_roots(&decoded).unwrap();
        assert_eq!(&set.scan_bases()[1..], literals);
        assert_eq!(
            set.attribute("/tmp/trailing /.rch-target").unwrap().path,
            "/tmp/trailing "
        );
        assert!(set.attribute("/tmp/trailing/.rch-target").is_none());
        assert!(set.attribute("/tmp/back/slash/.rch-target").is_none());
    }

    #[test]
    fn registry_discovery_requires_complete_bounded_versioned_json() {
        for response in [
            "",
            "{}",
            "{\"schema_version\":1,\"roots\":[",
            r#"{"schema_version":2,"roots":[]}"#,
            r#"{"schema_version":1,"roots":[],"truncated":true}"#,
            r#"{"schema_version":1,"schema_version":1,"roots":[]}"#,
            r#"{"schema_version":1,"roots":["/private/tmp/valid"]} trailing"#,
        ] {
            assert!(
                parse_source_claim_roots_inventory(response).is_err(),
                "{response:?}"
            );
        }
        let too_many = SourceClaimRootsInventory {
            schema_version: SOURCE_CLAIM_ROOTS_SCHEMA_VERSION,
            roots: vec!["/private/tmp/project".into(); SOURCE_CLAIM_ROOTS_MAX_ROOTS + 1],
        };
        assert!(too_many.validate().is_err());
        assert!(
            parse_source_claim_roots_inventory(&" ".repeat(SOURCE_CLAIM_ROOTS_MAX_BYTES + 1))
                .is_err()
        );
        let empty =
            parse_source_claim_roots_inventory(r#"{"schema_version":1,"roots":[]}"#).unwrap();
        assert!(
            empty.roots.is_empty(),
            "a successful empty inventory is explicit"
        );
    }

    #[test]
    fn windows_roots_follow_the_transfer_base_and_preserve_explicit_drives() {
        let mut config = cfg();
        config.store_base = Some("D:\\warm pools".into());
        config.gc_extra_roots = vec!["c:/RCH/".into(), "/data/projects".into()];
        let roots = derive_windows_gc_roots(&config, &["E:/build-cache".into()]);
        assert_eq!(
            roots.scan_bases(),
            vec![WINDOWS_REMOTE_BASE, "D:/warm pools", "E:/build-cache"]
        );
        assert_eq!(roots.roots[0].source, GcRootSource::WindowsRemoteBase);
        assert_eq!(roots.rejected.len(), 1);
        assert_eq!(roots.rejected[0].path, "/data/projects");
        assert!(roots.roots.last().unwrap().is_worker_resolved());
        assert_eq!(
            derive_gc_roots(&config, &[]).scan_bases(),
            vec!["/data/projects"]
        );
    }

    #[test]
    fn windows_inventory_does_not_relax_deletion_or_shell_boundaries() {
        for path in [
            "C:/",
            "C:",
            "C:relative",
            "//server/share",
            "C:/../Windows",
            "C:/rch/./target",
            "C:/rch//target",
            "C:/rch/$HOME",
            "C:/rch/`id`",
            "C:/rch/\"bad",
            "C:/rch/line\nbreak",
            "C:/rch/alternate:stream",
        ] {
            assert!(!is_safe_windows_gc_base(path), "{path}");
        }
        assert!(is_safe_windows_gc_base("C:/build cache"));
        assert!(!crate::stale_target_reap::is_safe_reap_base(
            WINDOWS_REMOTE_BASE
        ));
        assert!(!is_safe_gc_base(WINDOWS_REMOTE_BASE));
    }

    #[test]
    fn default_root_set_is_remote_base_plus_worker_temp_base() {
        let set = derive_gc_roots(&cfg(), &[]);
        assert_eq!(
            set.roots,
            vec![
                GcRoot {
                    path: "/data/projects".to_string(),
                    source: GcRootSource::PooledRemoteBase,
                },
                GcRoot {
                    path: WORKER_TEMP_BASE_PLACEHOLDER.to_string(),
                    source: GcRootSource::WorkerTempBase,
                },
            ]
        );
        assert!(set.rejected.is_empty());
        assert_eq!(set.scan_bases(), vec!["/data/projects".to_string()]);
    }

    /// The gap this module closes: a pool root rch itself writes to must be
    /// scannable from configuration alone, with no code change.
    #[test]
    fn configured_extra_roots_and_cli_roots_are_scanned() {
        let mut c = cfg();
        c.store_base = Some("/bigdisk/rch-pools".to_string());
        c.gc_extra_roots = vec!["/Volumes/EE1/rch".to_string(), "/srv/rch".to_string()];
        let set = derive_gc_roots(&c, &["/private/tmp/ee-reality-1".to_string()]);

        assert_eq!(
            set.scan_bases(),
            vec![
                "/data/projects".to_string(),
                "/bigdisk/rch-pools".to_string(),
                "/Volumes/EE1/rch".to_string(),
                "/srv/rch".to_string(),
                "/private/tmp/ee-reality-1".to_string(),
            ]
        );
        assert!(set.rejected.is_empty(), "{:?}", set.rejected);
        assert_eq!(
            set.roots.last().map(|r| r.source),
            Some(GcRootSource::WorkerTempBase),
            "the worker temp base is always scanned last"
        );
    }

    #[test]
    fn duplicate_roots_collapse_and_keep_first_source() {
        let mut c = cfg();
        c.store_base = Some("/data/projects/".to_string());
        c.gc_extra_roots = vec!["/data/projects".to_string()];
        let set = derive_gc_roots(&c, &["/data/projects//".to_string()]);
        assert_eq!(set.scan_bases(), vec!["/data/projects".to_string()]);
        assert_eq!(set.roots[0].source, GcRootSource::PooledRemoteBase);
    }

    #[test]
    fn unsafe_roots_are_rejected_not_sanitized() {
        let c = cfg();
        let bad = [
            "/",
            "relative/path",
            "/tmp/../etc",
            "/tmp/./root",
            "/tmp//root",
            "/tmp/line\nbreak",
            "/tmp/carriage\rreturn",
            "",
            "   ",
        ];
        for candidate in bad {
            let set = derive_gc_roots(&c, &[candidate.to_string()]);
            assert_eq!(
                set.scan_bases(),
                vec!["/data/projects".to_string()],
                "{candidate:?} must never become a scan base"
            );
            assert!(
                set.rejected
                    .iter()
                    .any(|r| r.source == GcRootSource::CommandLine && r.path == candidate),
                "{candidate:?} must be reported as rejected"
            );
        }
    }

    /// One bad `--root` must not disable the sweep of the good roots.
    #[test]
    fn a_rejected_root_does_not_drop_the_valid_ones() {
        let set = derive_gc_roots(&cfg(), &["/".to_string(), "/srv/rch".to_string()]);
        assert_eq!(
            set.scan_bases(),
            vec!["/data/projects".to_string(), "/srv/rch".to_string()]
        );
        assert_eq!(set.rejected.len(), 1);
        assert!(set.rejected[0].to_string().contains("unusable"));
    }

    #[test]
    fn attribution_is_longest_prefix_and_segment_aware() {
        let mut c = cfg();
        c.gc_extra_roots = vec![
            "/data/projects/nested".to_string(),
            "/data/projects-old".to_string(),
        ];
        let set = derive_gc_roots(&c, &[]);

        assert_eq!(
            set.attribute("/data/projects/nested/x/.rch-target-w-pool-a")
                .map(|r| r.path.as_str()),
            Some("/data/projects/nested"),
        );
        assert_eq!(
            set.attribute("/data/projects/x/.rch-target-w-pool-a")
                .map(|r| r.path.as_str()),
            Some("/data/projects"),
        );
        assert_eq!(
            set.attribute("/data/projects-old/x")
                .map(|r| r.path.as_str()),
            Some("/data/projects-old"),
            "a sibling root must not be swallowed by a prefix match",
        );
        assert_eq!(set.attribute("/data/tmp/rch-cargo-cache-hz2"), None);
    }

    #[test]
    fn path_is_under_compares_whole_segments() {
        assert!(path_is_under("/a/b", "/a/b"));
        assert!(path_is_under("/a/b/c", "/a/b"));
        assert!(path_is_under("/a/b/c", "/a/b/"));
        assert!(!path_is_under("/a/bc", "/a/b"));
        assert!(!path_is_under("/a", "/a/b"));
        assert!(!path_is_under("/a/b", ""));
        assert!(!path_is_under("/a/b", "/"));
    }
}
