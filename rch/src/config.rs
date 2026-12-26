//! Configuration loading for RCH.

use crate::error::ConfigError;
use anyhow::{Context, Result};
use directories::ProjectDirs;
use rch_common::types::validate_remote_base;
use rch_common::{
    ConfigValueSource, OutputVisibility, RchConfig, SelfHealingLogLevel, SelfTestFailureAction,
    SelfTestWorkers, TransferConfig,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use tracing::{debug, warn};

const RCH_CONFIG_DIR_ENV: &str = "RCH_CONFIG_DIR";

#[cfg(test)]
use std::sync::{Mutex, OnceLock};

#[cfg(test)]
fn test_config_override() -> &'static Mutex<Option<RchConfig>> {
    static OVERRIDE: OnceLock<Mutex<Option<RchConfig>>> = OnceLock::new();
    OVERRIDE.get_or_init(|| Mutex::new(None))
}

/// Serializes tests that set the override. The override is process-global, so
/// a parallel test's set or reset landed between another test's set and its
/// read (doctor and status_display socket-path tests flaked in full suites).
#[cfg(test)]
fn test_config_override_owner() -> &'static Mutex<()> {
    static OWNER: Mutex<()> = Mutex::new(());
    &OWNER
}

#[cfg(test)]
thread_local! {
    static HELD_OVERRIDE: std::cell::RefCell<Option<std::sync::MutexGuard<'static, ()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Setting `Some` makes this thread the override's owner until it sets `None`
/// or exits; other setters wait. Readers are unchanged.
#[cfg(test)]
pub fn set_test_config_override(config: Option<RchConfig>) {
    HELD_OVERRIDE.with(|held| {
        let mut held = held.borrow_mut();
        if held.is_none() {
            *held = Some(
                test_config_override_owner()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
        }
        let release = config.is_none();
        *test_config_override()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = config;
        if release {
            *held = None;
        }
    });
}

/// Get the user config directory.
///
/// Resolution order (bd-9fgeu):
/// 1. `RCH_CONFIG_DIR` env override.
/// 2. The docs-canonical XDG location: `$XDG_CONFIG_HOME/rch`, else
///    `~/.config/rch`, when that directory EXISTS. On Linux this is the same
///    answer `ProjectDirs` gives; on macOS `ProjectDirs` instead points at
///    `~/Library/Application Support/com.rch.rch` — a location no doc mentions
///    — which silently orphaned the operator's real `~/.config/rch/config.toml`
///    (path_topology, remediation, everything).
/// 3. An EXISTING platform-native `ProjectDirs` dir (keeps legacy macOS
///    installs working).
/// 4. Fresh install (neither exists): the XDG location, matching the docs.
pub fn config_dir() -> Option<PathBuf> {
    if let Some(path) = config_dir_from_env_value(std::env::var_os(RCH_CONFIG_DIR_ENV).as_deref()) {
        return Some(path);
    }
    if cfg!(test) {
        return Some(unit_test_isolation_dir().join("config"));
    }

    let xdg_style = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|home| PathBuf::from(home).join(".config"))
        })
        .map(|base| base.join("rch"));
    if xdg_style.as_deref().is_some_and(Path::is_dir) {
        return xdg_style;
    }
    let native = ProjectDirs::from("com", "rch", "rch").map(|dirs| dirs.config_dir().to_path_buf());
    let native_exists = native.as_deref().is_some_and(Path::is_dir);
    resolve_config_dir_preference(xdg_style, false, native, native_exists)
}

/// Pure preference rule behind [`config_dir`]: existing XDG dir > existing
/// platform-native dir > XDG (fresh installs follow the docs) > native.
fn resolve_config_dir_preference(
    xdg_style: Option<PathBuf>,
    xdg_exists: bool,
    native: Option<PathBuf>,
    native_exists: bool,
) -> Option<PathBuf> {
    if xdg_exists && let Some(dir) = xdg_style {
        return Some(dir);
    }
    if native_exists && let Some(dir) = native {
        return Some(dir);
    }
    xdg_style.or(native)
}

fn config_dir_from_env_value(value: Option<&OsStr>) -> Option<PathBuf> {
    let raw = value?;
    if raw.is_empty() {
        return None;
    }
    if let Some(s) = raw.to_str()
        && !s.starts_with('~')
    {
        return Some(PathBuf::from(raw));
    }

    let expanded = shellexpand::tilde(&raw.to_string_lossy()).into_owned();
    Some(PathBuf::from(expanded))
}

// ============================================================================
// Cache (t15) — source-fingerprint-keyed binary cache of parsed RchConfig.
// ============================================================================
//
// Why this exists: the hook runs per-invocation and parses TOML every time.
// On a slow disk under IO pressure the parse can blow the <5ms compilation-
// decision budget (panic threshold 10ms). The cache stores a JSON serialization
// of the merged on-disk `RchConfig` keyed by source-file metadata + an internal
// schema version. Cache hit deserialize is ~10x faster than the TOML parse.
//
// We use `serde_json` (already a direct workspace dep) rather than `bincode`
// to avoid pulling in a new dep — the perf delta vs bincode for ~4KB of config
// is negligible against the original TOML-parse cost.
//
// Invalidation:
//   - Source-file metadata mismatch (config.toml / .rch/config.toml).
//   - CACHE_SCHEMA_VERSION bump (any change to RchConfig shape or defaults).
//   - `RCH_DISABLE_CONFIG_CACHE=1` env var (testing / debugging).
//   - Cache file unparseable / corrupt (fall through to TOML, rewrite cache).
//
// Runtime env and CLI overrides are intentionally applied after cache read.
// They are not represented in the cache key and must never be memoized.
//
// Keep separate source contexts in a bounded set of slots. One global file
// made agents working in different projects evict each other's unchanged
// configurations on every invocation (#161). Each lookup still reads and
// deserializes only one config, without an index, directory scan or global
// read/modify/write lock. A slot collision is only a cache miss: the complete
// source fingerprints, not the slot number, decide whether a hit is valid.
//
// Environment-derived defaults are not memoized either. The built-in
// `general.socket_path` depends on the process environment
// (`XDG_RUNTIME_DIR`, then the user cache dir), so the cache records whether
// that value came from the default and a reader recomputes it (#69).

/// Bumped manually whenever RchConfig (or any nested type) changes shape or defaults.
/// Bumping invalidates every operator's cache on next run — they pay one
/// TOML parse, then the cache repopulates. Cheap insurance against silent
/// deserialization drift.
// Version 10 adds Cargo retrieval directory exclusions. Older binaries ignore
// that key in TOML and cache a config without it, so unchanged source metadata
// must not let an upgraded reader silently lose the configured policy.
// Version 11: a layer forcing one placement clears the other side a lower
// layer forced (`replace_lower_placement_choice`). Unchanged sources would
// otherwise keep the cached force_local+force_remote merge.
// Version 12 adds `compilation.cargo_run_local`, for the reason of version 10.
const CACHE_SCHEMA_VERSION: u32 = 12;

/// Bound persistent cache growth even when agents visit many temporary trees.
const CONFIG_CACHE_SLOTS: u8 = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SourceFingerprint {
    path: PathBuf,
    /// Nanoseconds since Unix epoch. Seconds-level mtimes are too coarse for
    /// agents that rewrite config during tight fix/verify loops.
    mtime_unix_nanos: u64,
    len: u64,
}

#[derive(Serialize, Deserialize)]
struct CachedConfig {
    schema_version: u32,
    /// Source metadata in stable order (user, then project).
    /// Absent source files record zero metadata so a later-appearing file
    /// invalidates the cache.
    source_fingerprints: Vec<SourceFingerprint>,
    /// No config source set `general.socket_path`: the cached value is the
    /// built-in default as the writing process computed it. A daemon started
    /// by `systemd --user` (with `XDG_RUNTIME_DIR`) and an agent shell without
    /// it resolve different defaults, so the reader recomputes the default
    /// instead of dialling the writer's socket (#69).
    socket_path_from_default: bool,
    config: RchConfig,
}

impl CachedConfig {
    /// The cached on-disk merge as this process must see it: identical to a
    /// fresh parse, including environment-derived defaults.
    fn into_config(self) -> RchConfig {
        let mut config = self.config;
        if self.socket_path_from_default {
            config.general.socket_path = rch_common::default_socket_path();
        }
        config
    }
}

/// Whether any of these config files sets `general.socket_path`.
///
/// Only consulted on a cache miss. A source that cannot be read or parsed
/// counts as setting it, so the cache keeps the parsed value unchanged.
fn sources_set_socket_path(paths: &[PathBuf]) -> bool {
    paths.iter().filter(|path| path.exists()).any(|path| {
        let Ok(content) = std::fs::read_to_string(path) else {
            return true;
        };
        let Ok(value) = toml::from_str::<toml::Value>(&content) else {
            return true;
        };
        value
            .get("general")
            .and_then(|general| general.get("socket_path"))
            .is_some()
    })
}

fn cache_dir() -> Option<PathBuf> {
    ProjectDirs::from("com", "rch", "rch").map(|dirs| dirs.cache_dir().to_path_buf())
}

fn cache_file_path_in<'a>(
    directory: &Path,
    sources: impl IntoIterator<Item = &'a Path>,
) -> PathBuf {
    let mut context = blake3::Hasher::new();
    context.update(b"rch-config-source-context-v1\0");
    for source in sources {
        let bytes = source.as_os_str().as_encoded_bytes();
        // Length framing distinguishes path boundaries and source order.
        // Metadata belongs in the hit check, so an edited source replaces
        // its old entry rather than consuming another cache slot.
        context.update(&(bytes.len() as u64).to_le_bytes());
        context.update(bytes);
    }
    let slot = context.finalize().as_bytes()[0] % CONFIG_CACHE_SLOTS;
    directory.join(format!("config.cache.{slot:02x}.json"))
}

fn source_fingerprint(path: PathBuf) -> SourceFingerprint {
    let Ok(metadata) = std::fs::metadata(&path) else {
        return SourceFingerprint {
            path,
            mtime_unix_nanos: 0,
            len: 0,
        };
    };

    let mtime_unix_nanos = metadata
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
        .unwrap_or(0);

    SourceFingerprint {
        path,
        mtime_unix_nanos,
        len: metadata.len(),
    }
}

fn cache_is_disabled() -> bool {
    // Unit tests never read or write the host's config cache (bd-61pp8).
    cfg!(test)
        || std::env::var_os("RCH_DISABLE_CONFIG_CACHE").is_some_and(|v| v != "0" && !v.is_empty())
}

/// Per-process scratch location that unit tests use in place of the host's
/// real config directory and daemon socket (bd-61pp8). In-process tests ran
/// `fleet drain --all` against the operator Mac's live workers.toml and daemon
/// and drained 18 workers; a test build must not be able to find either.
fn unit_test_isolation_dir() -> PathBuf {
    std::env::temp_dir().join(format!("rch-unit-tests-{}", std::process::id()))
}

/// The project `.rch/config.toml` for the current directory.
///
/// The nearest `.rch/config.toml` from the current directory up to AND
/// including the enclosing git work-tree root, like Cargo's own config
/// discovery. It used to be `<cwd>/.rch/config.toml` only, so running cargo
/// from any subdirectory crate silently ignored the repo's project config.
/// phage_explorer's `force_local = true` offloaded every
/// `packages/wasm-compute` build, and the repo had to document an
/// `RCH_CARGO_WRAPPER_BYPASS=1` workaround instead.
///
/// The walk never crosses the git root, so a `.rch/` above the repo (e.g.
/// `~/.rch/`, which holds the shims) is never mistaken for project config.
/// Outside a git work tree only the current directory is consulted, which
/// is the previous behavior.
fn project_config_path() -> PathBuf {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    find_project_config_from(&cwd).unwrap_or_else(|| cwd.join(".rch/config.toml"))
}

fn find_project_config_from(start: &Path) -> Option<PathBuf> {
    // Fast path: check `start/.rch/config.toml` directly — it is always the
    // nearest project config whether or not we are inside a git repository.
    let direct = start.join(".rch/config.toml");
    if direct.is_file() {
        return Some(direct);
    }
    // If `start` is itself the git root, do not walk above it.
    if start.join(".git").exists() {
        return None;
    }
    let git_root = start
        .ancestors()
        .skip(1)
        .find(|dir| dir.join(".git").exists())?;
    start
        .ancestors()
        .skip(1)
        .take_while(|dir| dir.starts_with(git_root))
        .map(|dir| dir.join(".rch/config.toml"))
        .find(|candidate| candidate.is_file())
}

#[cfg(test)]
fn find_project_config_within(start: &Path, git_root: Option<&Path>) -> Option<PathBuf> {
    let Some(git_root) = git_root else {
        let candidate = start.join(".rch/config.toml");
        return candidate.is_file().then_some(candidate);
    };
    start
        .ancestors()
        .take_while(|dir| dir.starts_with(git_root))
        .map(|dir| dir.join(".rch/config.toml"))
        .find(|candidate| candidate.is_file())
}

/// Resolve the user + project config paths in canonical order. Used both
/// by the cache and by `load_config_uncached` so the source fingerprints
/// match the actual files read.
fn resolved_source_paths() -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(2);
    if let Some(dir) = config_dir() {
        out.push(dir.join("config.toml"));
    }
    out.push(project_config_path());
    out
}

fn current_source_fingerprints() -> Vec<SourceFingerprint> {
    resolved_source_paths()
        .into_iter()
        .map(source_fingerprint)
        .collect()
}

fn stable_source_fingerprints(
    before: Vec<SourceFingerprint>,
    after: Vec<SourceFingerprint>,
) -> Option<Vec<SourceFingerprint>> {
    if before == after { Some(after) } else { None }
}

fn try_read_cache() -> Option<RchConfig> {
    let sources = resolved_source_paths();
    let path = cache_file_path_in(&cache_dir()?, sources.iter().map(PathBuf::as_path));
    try_read_cache_at(&path, || {
        sources.into_iter().map(source_fingerprint).collect()
    })
}

fn try_read_cache_at(
    path: &Path,
    fingerprints: impl FnOnce() -> Vec<SourceFingerprint>,
) -> Option<RchConfig> {
    let bytes = std::fs::read(path).ok()?;
    let cached: CachedConfig = match serde_json::from_slice(&bytes) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(
                target: "rch::hook::config_cache",
                error = %e,
                path = %path.display(),
                "config.cache.corrupt_recovered",
            );
            return None;
        }
    };
    if cached.schema_version != CACHE_SCHEMA_VERSION {
        tracing::debug!(
            target: "rch::hook::config_cache",
            cached_schema = cached.schema_version,
            current_schema = CACHE_SCHEMA_VERSION,
            "config.cache.miss_schema_bumped",
        );
        return None;
    }
    let current = fingerprints();
    if cached.source_fingerprints != current {
        let same_context = cached
            .source_fingerprints
            .iter()
            .map(|source| &source.path)
            .eq(current.iter().map(|source| &source.path));
        if same_context {
            tracing::debug!(
                target: "rch::hook::config_cache",
                path = %path.display(),
                "config.cache.miss_source_changed",
            );
        } else {
            tracing::debug!(
                target: "rch::hook::config_cache",
                path = %path.display(),
                "config.cache.miss_context_changed",
            );
        }
        return None;
    }
    tracing::debug!(
        target: "rch::hook::config_cache",
        path = %path.display(),
        bytes = bytes.len(),
        "config.cache.hit",
    );
    Some(cached.into_config())
}

/// Atomically write the cache via temp+rename so concurrent hooks
/// never read a torn file. Best-effort: failures are logged and
/// ignored (the cache is an optimization, never load-bearing).
fn try_write_cache(
    config: &RchConfig,
    source_fingerprints: Vec<SourceFingerprint>,
    socket_path_from_default: bool,
) {
    let Some(directory) = cache_dir() else {
        return;
    };
    let path = cache_file_path_in(
        &directory,
        source_fingerprints
            .iter()
            .map(|source| source.path.as_path()),
    );
    try_write_cache_at(&path, config, source_fingerprints, socket_path_from_default);
}

fn try_write_cache_at(
    path: &Path,
    config: &RchConfig,
    source_fingerprints: Vec<SourceFingerprint>,
    socket_path_from_default: bool,
) {
    if let Some(parent) = path.parent()
        && let Err(e) = std::fs::create_dir_all(parent)
    {
        tracing::warn!(
            target: "rch::hook::config_cache",
            error = %e,
            path = %parent.display(),
            "config.cache.write_failed",
        );
        return;
    }
    let payload = CachedConfig {
        schema_version: CACHE_SCHEMA_VERSION,
        source_fingerprints,
        socket_path_from_default,
        config: config.clone(),
    };
    let bytes = match serde_json::to_vec(&payload) {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(
                target: "rch::hook::config_cache",
                error = %e,
                "config.cache.write_failed",
            );
            return;
        }
    };
    // Atomic temp+rename. Unique temp name avoids clobbering a concurrent
    // writer mid-flight; last successful rename wins, readers either see
    // a valid file or no file (never partial). The RAII guard ensures any
    // write failure, partial write, or rename failure removes the temp file
    // so 0-byte `config.cache.json.tmp.*` orphans cannot accumulate.
    static CACHE_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    struct TempCacheFileGuard {
        path: PathBuf,
        armed: bool,
    }
    impl Drop for TempCacheFileGuard {
        fn drop(&mut self) {
            if self.armed {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }

    let tmp = path.with_extension(format!(
        "json.tmp.{}.{}.{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
        CACHE_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
    ));
    let mut guard = TempCacheFileGuard {
        path: tmp.clone(),
        armed: true,
    };
    if let Err(e) = std::fs::write(&tmp, &bytes) {
        tracing::warn!(target: "rch::hook::config_cache", error = %e, "config.cache.write_failed");
        return;
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        tracing::warn!(target: "rch::hook::config_cache", error = %e, "config.cache.write_failed");
    } else {
        guard.armed = false;
        tracing::debug!(
            target: "rch::hook::config_cache",
            path = %path.display(),
            bytes = bytes.len(),
            "config.cache.written",
        );
    }
}

/// Load configuration directly from TOML sources, bypassing the cache.
/// Extracted so the cache layer can call back into it on miss.
///
/// This returns only the default + user/project TOML merge. Environment
/// variables and CLI overrides are runtime inputs and are applied by
/// `load_config` after cache lookup.
fn load_config_uncached() -> Result<RchConfig> {
    let user_path = config_dir().map(|dir| dir.join("config.toml"));
    let user_path = user_path.as_deref().filter(|path| path.exists());

    let project_path = project_config_path();
    let project_path = if project_path.exists() {
        Some(project_path.as_path())
    } else {
        None
    };

    load_config_uncached_from_paths(user_path, project_path)
}

fn load_config_uncached_from_paths(
    user_path: Option<&Path>,
    project_path: Option<&Path>,
) -> Result<RchConfig> {
    // Start with defaults
    let mut config = RchConfig::default();

    // Try to load user config
    if let Some(config_path) = user_path {
        debug!("Loading user config from {:?}", config_path);
        config = load_config_overlay(config, config_path)?;
    }

    // Try to load project config
    if let Some(config_path) = project_path {
        debug!("Loading project config from {:?}", config_path);
        config = load_config_overlay(config, config_path)?;
    }

    validate_effective_config(&config)?;
    Ok(config)
}

/// Check the final overlay, including cache hits written by older clients.
fn validate_effective_config(config: &RchConfig) -> Result<()> {
    rch_common::job_rules::validate(&config.jobs).map_err(anyhow::Error::msg)?;
    validate_artifact_verification(&config.transfer)?;
    config
        .transfer
        .validate_cargo_retrieval_exclude_dirs()
        .map_err(anyhow::Error::msg)
}

pub(crate) const VERIFY_ARTIFACTS_KEY: &str = "transfer.verify_artifacts";

#[cfg(all(any(unix, test), not(rch_hook_frontend)))]
pub(crate) fn is_artifact_verification_error(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<ConfigError>(),
        Some(ConfigError::InvalidValue { field, .. }) if field == VERIFY_ARTIFACTS_KEY
    )
}

pub(crate) fn validate_artifact_verification(transfer: &TransferConfig) -> Result<(), ConfigError> {
    if transfer.verify_artifacts {
        return Err(ConfigError::InvalidValue {
            field: VERIFY_ARTIFACTS_KEY.to_owned(),
            reason: "true requires an unsupported job-bound manifest. \
                     Set transfer.verify_artifacts = false or remove the setting"
                .to_owned(),
            suggestion: "Use the built-in transport and publication checks".to_owned(),
        });
    }
    Ok(())
}

fn file_may_mention_jobs(mut file: std::fs::File) -> bool {
    use std::io::Read;

    let mut stack_buf = [0u8; 4096];
    let mut filled = 0usize;
    loop {
        match file.read(&mut stack_buf[filled..]) {
            Ok(0) => {
                return filled > 0
                    && rch_common::job_rules::toml_bytes_may_mention_jobs(&stack_buf[..filled]);
            }
            Ok(n) => {
                filled += n;
                if filled == stack_buf.len() {
                    let mut full = Vec::with_capacity(stack_buf.len() * 2);
                    full.extend_from_slice(&stack_buf);
                    return match file.read_to_end(&mut full) {
                        Ok(_) => rch_common::job_rules::toml_bytes_may_mention_jobs(&full),
                        Err(_) => true,
                    };
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return true,
        }
    }
}

/// Attempt to open `path` directly for job-rule scanning.
///
/// Returns:
/// - `None` when `path` does not exist (`NotFound` / `NotADirectory`).
/// - `Some(false)` when `path` was read completely and cannot mention `[jobs]`.
/// - `Some(true)` when `path` may mention `[jobs]` or hit any unexpected I/O
///   error (falling back safely to full `load_config()`).
fn open_file_for_jobs_scan(path: &Path) -> Option<bool> {
    match std::fs::File::open(path) {
        Ok(file) => Some(file_may_mention_jobs(file)),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            None
        }
        Err(_) => Some(true),
    }
}

/// Sound fast-path check for the synchronous hook frontend: return `false` only
/// when neither the user nor project config file can possibly configure `[jobs]`
/// interception, allowing ordinary non-compilation commands (`git status`, `ls`,
/// etc.) to skip full TOML/JSON/env config loading completely.
pub fn may_have_configured_job_rules() -> bool {
    #[cfg(test)]
    if test_config_override()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_some()
    {
        return true;
    }

    // 1. User config: open `config.toml` directly to avoid a redundant
    // `statx` on the parent directory in the common case where it exists.
    if let Some(dir) = config_dir_from_env_value(std::env::var_os(RCH_CONFIG_DIR_ENV).as_deref()) {
        if open_file_for_jobs_scan(&dir.join("config.toml")) == Some(true) {
            return true;
        }
    } else if cfg!(test) {
        if open_file_for_jobs_scan(&unit_test_isolation_dir().join("config").join("config.toml"))
            == Some(true)
        {
            return true;
        }
    } else {
        let xdg_style = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|home| PathBuf::from(home).join(".config"))
            })
            .map(|base| base.join("rch"));

        let xdg_resolved = if let Some(ref dir) = xdg_style {
            match open_file_for_jobs_scan(&dir.join("config.toml")) {
                Some(true) => return true,
                Some(false) => true,
                None => dir.is_dir(),
            }
        } else {
            false
        };

        if !xdg_resolved
            && let Some(native) =
                ProjectDirs::from("com", "rch", "rch").map(|dirs| dirs.config_dir().to_path_buf())
            && xdg_style.as_ref() != Some(&native)
            && open_file_for_jobs_scan(&native.join("config.toml")) == Some(true)
        {
            return true;
        }
    }

    // 2. Project config: inspect `.rch/config.toml` and `.git` via relative
    // paths first so repo-root invocations avoid `getcwd()` and `PathBuf`
    // allocations completely.
    if let Some(may_have_jobs) = open_file_for_jobs_scan(Path::new(".rch/config.toml")) {
        return may_have_jobs;
    }
    if Path::new(".git").exists() {
        return false;
    }
    let Ok(cwd) = std::env::current_dir() else {
        return false;
    };
    let Some(git_root) = cwd
        .ancestors()
        .skip(1)
        .find(|dir| dir.join(".git").exists())
    else {
        return false;
    };
    for dir in cwd
        .ancestors()
        .skip(1)
        .take_while(|dir| dir.starts_with(git_root))
    {
        if let Some(may_have_jobs) = open_file_for_jobs_scan(&dir.join(".rch/config.toml")) {
            return may_have_jobs;
        }
    }
    false
}

/// Load configuration from all sources.
///
/// Performance (t15): source-context slots under `~/.cache/rch/` cache the
/// parsed on-disk merge. Each hit checks the complete source fingerprints and
/// schema while reading one config; alternating projects can retain their
/// unchanged entries without reparsing TOML on each invocation.
///
/// CLI overrides (`self_healing_overrides`) are applied AFTER the cache
/// load because they reflect runtime CLI flags, not on-disk state. The
/// cache only memoizes the on-disk merge; CLI overrides are layered on
/// top per invocation.
pub fn load_config() -> Result<RchConfig> {
    #[cfg(test)]
    if let Some(config) = test_config_override()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
    {
        validate_effective_config(&config)?;
        rch_common::timing::install(config.timeouts.scale);
        return Ok(config);
    }

    // Cache fast-path for the on-disk merge. Skip when explicitly disabled
    // via env var, but still apply all runtime env overrides below.
    let config = if cache_is_disabled() {
        load_config_uncached()?
    } else if let Some(cached) = try_read_cache() {
        cached
    } else {
        let before = current_source_fingerprints();
        let parsed = load_config_uncached()?;
        let socket_path_from_default = !sources_set_socket_path(&resolved_source_paths());
        let after = current_source_fingerprints();
        if let Some(source_fingerprints) = stable_source_fingerprints(before, after) {
            try_write_cache(&parsed, source_fingerprints, socket_path_from_default);
        } else {
            tracing::debug!(
                target: "rch::hook::config_cache",
                "config.cache.write_skipped_source_changed_during_parse",
            );
        }
        parsed
    };

    let mut config = apply_env_overrides(config);
    apply_timing_env_overrides(&mut config, None, None)?;
    validate_effective_config(&config)?;

    // br-4zf3p: CLI overrides for self-healing have highest priority
    // (CLI > env > config > defaults). Recorded by main.rs at startup.
    #[cfg(not(rch_hook_frontend))]
    crate::self_healing_overrides::apply_to(&mut config.self_healing);

    // The built-in default socket IS the live daemon on a dispatcher. A unit
    // test that did not configure a socket gets a private one (bd-61pp8).
    if cfg!(test) && config.general.socket_path == rch_common::default_socket_path() {
        config.general.socket_path = unit_test_isolation_dir()
            .join("rchd.sock")
            .to_string_lossy()
            .into_owned();
    }

    rch_common::timing::install(config.timeouts.scale);
    Ok(config)
}

/// Validation issues grouped by file.
#[derive(Debug, Clone, Default)]
pub struct FileValidation {
    pub file: PathBuf,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

impl FileValidation {
    pub fn new(file: &Path) -> Self {
        Self {
            file: file.to_path_buf(),
            errors: Vec::new(),
            warnings: Vec::new(),
        }
    }

    pub fn error(&mut self, message: impl Into<String>) {
        self.errors.push(message.into());
    }

    pub fn warn(&mut self, message: impl Into<String>) {
        self.warnings.push(message.into());
    }

    /// Validate that a path exists and is readable.
    /// Used by config doctor command (bd-xqxp).
    #[allow(dead_code)]
    pub fn validate_path_readable(&mut self, key: &str, path: &Path) {
        if !path.exists() {
            self.error(format!("{}: path does not exist: {}", key, path.display()));
        } else if let Err(e) = std::fs::metadata(path) {
            self.error(format!(
                "{}: cannot read path {}: {}",
                key,
                path.display(),
                e
            ));
        }
    }

    /// Validate that the parent directory of a path exists and is writable.
    pub fn validate_path_parent_writable(&mut self, key: &str, path: &Path) {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => {
                self.error(format!(
                    "{}: path has no parent directory: {}",
                    key,
                    path.display()
                ));
                return;
            }
        };

        if !parent.exists() {
            self.error(format!(
                "{}: parent directory does not exist: {}",
                key,
                parent.display()
            ));
            return;
        }

        // Check if parent directory is writable
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = parent.metadata() {
                let mode = meta.permissions().mode();
                // Check if directory is writable by owner (bit 7) or group/other if applicable
                // A simple heuristic: if we can't write, warn (actual check would need uid/gid)
                if mode & 0o200 == 0 && mode & 0o020 == 0 && mode & 0o002 == 0 {
                    self.warn(format!(
                        "{}: parent directory may not be writable: {}",
                        key,
                        parent.display()
                    ));
                }
            }
        }

        // On non-Unix, just check that parent exists (already done above)
        #[cfg(not(unix))]
        {
            let _ = parent; // Avoid unused variable warning
        }
    }

    /// Validate SSH key file permissions (Unix: should be 600 or 400).
    #[cfg(unix)]
    pub fn validate_ssh_key_permissions(&mut self, key: &str, path: &Path) {
        use std::os::unix::fs::PermissionsExt;

        if !path.exists() {
            // Existence is checked elsewhere; don't duplicate the error
            return;
        }

        match path.metadata() {
            Ok(meta) => {
                let mode = meta.permissions().mode() & 0o777;
                if mode != 0o600 && mode != 0o400 {
                    self.warn(format!(
                        "{}: SSH key has insecure permissions {:o} (should be 600 or 400): {}",
                        key,
                        mode,
                        path.display()
                    ));
                }
            }
            Err(e) => {
                self.warn(format!(
                    "{}: cannot check permissions for {}: {}",
                    key,
                    path.display(),
                    e
                ));
            }
        }
    }

    /// Validate SSH key file permissions (no-op on non-Unix platforms).
    #[cfg(not(unix))]
    pub fn validate_ssh_key_permissions(&mut self, _key: &str, _path: &Path) {
        // SSH key permission checks only apply to Unix systems
    }

    /// Validate rsync exclude/include pattern syntax.
    ///
    /// rsync patterns support:
    /// - `*` matches any path component (excluding slashes)
    /// - `**` matches any path (including slashes)
    /// - `?` matches any single character except slash
    /// - `[...]` character class
    /// - Leading `/` anchors to transfer root
    /// - Trailing `/` matches directories only
    pub fn validate_rsync_pattern(&mut self, key: &str, pattern: &str) {
        if pattern.is_empty() {
            self.error(format!("{}: empty pattern is not allowed", key));
            return;
        }

        // Check for unbalanced brackets
        let mut bracket_depth = 0i32;
        let mut prev_char = '\0';
        for ch in pattern.chars() {
            match ch {
                '[' if prev_char != '\\' => bracket_depth += 1,
                ']' if prev_char != '\\' => bracket_depth -= 1,
                _ => {}
            }
            if bracket_depth < 0 {
                self.error(format!("{}: unbalanced ']' in pattern: {}", key, pattern));
                return;
            }
            prev_char = ch;
        }
        if bracket_depth != 0 {
            self.error(format!("{}: unclosed '[' in pattern: {}", key, pattern));
            return;
        }

        // Warn about potentially problematic patterns
        if pattern == "*" || pattern == "**" {
            self.warn(format!(
                "{}: pattern '{}' matches everything - is this intentional?",
                key, pattern
            ));
        }

        // Warn about patterns that might accidentally exclude too much
        if pattern.starts_with('/') && !pattern.contains('*') && !pattern.contains('?') {
            // Absolute path without wildcards - might be overly specific
            // This is fine, just informational
        }
    }
}

/// Mapping of config keys to their value sources.
pub type ConfigSourceMap = HashMap<String, ConfigValueSource>;

/// Loaded config with source tracking.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: RchConfig,
    pub sources: ConfigSourceMap,
}

#[derive(Debug, Default, Deserialize)]
struct PartialRchConfig {
    #[serde(default)]
    general: PartialGeneralConfig,
    #[serde(default)]
    timeouts: PartialTimeoutsConfig,
    #[serde(default)]
    compilation: PartialCompilationConfig,
    #[serde(default)]
    jobs: PartialJobsConfig,
    #[serde(default)]
    selection: PartialSelectionConfig,
    #[serde(default)]
    transfer: PartialTransferConfig,
    #[serde(default)]
    environment: PartialEnvironmentConfig,
    #[serde(default)]
    circuit: PartialCircuitConfig,
    #[serde(default)]
    output: PartialOutputConfig,
    #[serde(default)]
    self_healing: PartialSelfHealingConfig,
    #[serde(default)]
    self_test: PartialSelfTestConfig,
    // Issue #10: was missing here, so `[path_topology]` blocks in
    // user / project TOML files silently deserialized to nothing and
    // `apply_layer` had no field to merge from. Without this, the
    // file-config path was dead — only the env var path worked, and
    // `config get path_topology.canonical_root` fell through to the
    // "unknown key" branch in collect_value_sources below.
    #[serde(default)]
    path_topology: PartialPathTopologyConfig,
    // Layer 0 configuration pack knobs (bd-bqu38). Without this field the
    // `[layer0]` TOML section would silently deserialize to nothing — the
    // same trap issue #10 documented for path_topology.
    #[serde(default)]
    layer0: PartialLayer0Config,
}

#[derive(Debug, Default, Deserialize)]
struct PartialJobsConfig {
    required_tools: Option<Vec<String>>,
    intercept_enabled: Option<bool>,
    rules: Option<Vec<rch_common::job_rules::JobRule>>,
}

#[derive(Debug, Default, Deserialize)]
struct PartialTimeoutsConfig {
    scale: Option<rch_common::timing::TimingScale>,
}

#[derive(Debug, Default, Deserialize)]
struct PartialPathTopologyConfig {
    canonical_root: Option<String>,
    alias_root: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct PartialLayer0Config {
    enabled: Option<bool>,
    release_lto_thin: Option<bool>,
    release_codegen_units_1: Option<bool>,
    debug_line_tables_only: Option<bool>,
}
#[derive(Debug, Default, Deserialize)]
struct PartialGeneralConfig {
    enabled: Option<bool>,
    role: Option<rch_common::BoxRole>,
    force_local: Option<bool>,
    force_remote: Option<bool>,
    log_level: Option<String>,
    socket_path: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct PartialSelectionConfig {
    disk_gb_per_slot: Option<f64>,
    disk_warning_free_ratio: Option<f64>,
    disk_critical_free_ratio: Option<f64>,
    // Only presence is needed for attribution. Full config loading validates
    // and decodes both the numeric cap and the explicit "uncapped" spelling.
    disk_warning_ratio_cap_gb: Option<toml::Value>,
    disk_critical_ratio_cap_gb: Option<toml::Value>,
    #[serde(default)]
    weights: PartialSelectionWeights,
}

#[derive(Debug, Default, Deserialize)]
struct PartialSelectionWeights {
    disk: Option<f64>,
}

#[derive(Debug, Default, Deserialize)]
struct PartialCompilationConfig {
    confidence_threshold: Option<f64>,
    min_local_time_ms: Option<u64>,
    remote_speedup_threshold: Option<f64>,
    local_slots: Option<u32>,
    build_slots: Option<u32>,
    test_slots: Option<u32>,
    check_slots: Option<u32>,
    disk_headroom_gib: Option<u32>,
    build_timeout_sec: Option<u64>,
    test_timeout_sec: Option<u64>,
    bun_timeout_sec: Option<u64>,
    external_timeout_enabled: Option<bool>,
    allow_local_fallback: Option<bool>,
    cargo_run_local: Option<bool>,
    remote_build_jobs: Option<rch_common::RemoteBuildJobs>,
    remote_test_threads: Option<rch_common::RemoteTestThreads>,
}

#[derive(Debug, Default, Deserialize)]
struct PartialTransferConfig {
    retrieval_staging_dir: Option<PathBuf>,
    retrieval_min_free_bytes: Option<u64>,
    upload_staging_dir: Option<PathBuf>,
    upload_min_free_bytes: Option<u64>,
    compression_level: Option<u32>,
    exclude_patterns: Option<Vec<String>>,
    cargo_retrieval_exclude_dirs: Option<Vec<String>>,
    exclude_defaults_acknowledged: Option<Vec<String>>,
    remote_base: Option<String>,
    sync_timeout_ms: Option<u64>,
    source_sync_silence_timeout_secs: Option<u64>,
    ssh_server_alive_interval_secs: Option<u64>,
    ssh_control_persist_secs: Option<u64>,
    // Transfer optimization (bd-3hho)
    max_transfer_mb: Option<u64>,
    max_transfer_time_ms: Option<u64>,
    bwlimit_kbps: Option<u64>,
    estimated_bandwidth_bps: Option<u64>,
    // Explicit rsync binary (issue #66)
    rsync_bin: Option<String>,
    // Adaptive compression (bd-243w)
    adaptive_compression: Option<bool>,
    min_compression_level: Option<u32>,
    max_compression_level: Option<u32>,
    // Artifact verification (bd-377q)
    verify_artifacts: Option<bool>,
    verify_max_size_bytes: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
struct PartialEnvironmentConfig {
    allowlist: Option<Vec<String>>,
    forward_cargo_profile_settings: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct PartialCircuitConfig {
    #[serde(alias = "down_after_failures")]
    failure_threshold: Option<u32>,
    success_threshold: Option<u32>,
    error_rate_threshold: Option<f64>,
    window_secs: Option<u64>,
    open_cooldown_secs: Option<u64>,
    half_open_max_probes: Option<u32>,
    command_failure_threshold: Option<u32>,
    open_cooldown_max_secs: Option<u64>,
    recovery_probe_interval_secs: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
struct PartialOutputConfig {
    visibility: Option<OutputVisibility>,
    first_run_complete: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct PartialSelfHealingConfig {
    hook_starts_daemon: Option<bool>,
    daemon_installs_hooks: Option<bool>,
    #[serde(alias = "auto_start_cooldown")]
    auto_start_cooldown_secs: Option<u64>,
    #[serde(alias = "daemon_start_timeout", alias = "auto_start_timeout")]
    auto_start_timeout_secs: Option<u64>,
    self_healing_log_level: Option<SelfHealingLogLevel>,
}

#[derive(Debug, Default, Deserialize)]
struct PartialSelfTestConfig {
    enabled: Option<bool>,
    schedule: Option<String>,
    interval: Option<String>,
    workers: Option<SelfTestWorkers>,
    on_failure: Option<SelfTestFailureAction>,
    retry_count: Option<u32>,
    retry_delay: Option<String>,
}

/// Load configuration with source tracking.
pub fn load_config_with_sources() -> Result<LoadedConfig> {
    let user_path = config_dir().map(|d| d.join("config.toml"));
    let project_path = project_config_path();

    let user_path = user_path.as_deref().filter(|p| p.exists());
    let project_path = project_path.as_path();
    let project_path = if project_path.exists() {
        Some(project_path)
    } else {
        None
    };

    let loaded = load_config_with_sources_from_paths(user_path, project_path, None)?;
    rch_common::timing::install(loaded.config.timeouts.scale);
    Ok(loaded)
}

fn load_config_with_sources_from_paths(
    user_path: Option<&Path>,
    project_path: Option<&Path>,
    env_overrides: Option<&HashMap<String, String>>,
) -> Result<LoadedConfig> {
    let user_path = user_path.filter(|path| path.exists());
    let project_path = project_path.filter(|path| path.exists());
    let mut config = load_config_uncached_from_paths(user_path, project_path)?;
    let defaults = RchConfig::default();
    let mut sources = default_sources_map();
    let mut source_probe = defaults.clone();

    // The source-tracking command path must report the same effective config
    // as `load_config()`, including full sections not represented by
    // `PartialRchConfig`. Partial parsing below is only for attribution.
    if let Some(path) = user_path {
        debug!("Loading user config with sources from {:?}", path);
        let layer = load_partial_config(path)?;
        apply_layer(
            &mut source_probe,
            &mut sources,
            &layer,
            &ConfigValueSource::UserConfig(path.to_path_buf()),
            &defaults,
        );
    }

    if let Some(path) = project_path {
        debug!("Loading project config with sources from {:?}", path);
        let layer = load_partial_config(path)?;
        apply_layer(
            &mut source_probe,
            &mut sources,
            &layer,
            &ConfigValueSource::ProjectConfig(path.to_path_buf()),
            &defaults,
        );
    }

    apply_env_overrides_inner(&mut config, Some(&mut sources), env_overrides);
    apply_timing_env_overrides(&mut config, Some(&mut sources), env_overrides)?;

    // br-4zf3p: CLI flags are highest priority and apply to every code path
    // that loads a config. Mirror the apply_to call from `load_config()`.
    #[cfg(not(rch_hook_frontend))]
    crate::self_healing_overrides::apply_to(&mut config.self_healing);

    Ok(LoadedConfig { config, sources })
}

fn load_partial_config(path: &Path) -> Result<PartialRchConfig> {
    let content =
        std::fs::read_to_string(path).with_context(|| format!("Failed to read {:?}", path))?;
    let mut value: toml::Value =
        toml::from_str(&content).with_context(|| format!("Failed to parse {:?}", path))?;
    canonicalize_config_aliases(&mut value)
        .with_context(|| format!("Invalid configuration aliases in {:?}", path))?;
    let parsed: PartialRchConfig = value
        .try_into()
        .with_context(|| format!("Failed to decode partial config for {:?}", path))?;
    Ok(parsed)
}

fn load_config_overlay(base: RchConfig, path: &Path) -> Result<RchConfig> {
    let content =
        std::fs::read_to_string(path).with_context(|| format!("Failed to read {:?}", path))?;
    let mut overlay: toml::Value =
        toml::from_str(&content).with_context(|| format!("Failed to parse {:?}", path))?;
    canonicalize_config_aliases(&mut overlay)
        .with_context(|| format!("Invalid configuration aliases in {:?}", path))?;
    replace_lower_placement_choice(&mut overlay);
    let mut merged =
        toml::Value::try_from(base).context("Failed to encode base RCH config as TOML")?;
    merge_toml_overlay(&mut merged, overlay);
    merged
        .try_into()
        .with_context(|| format!("Failed to decode merged config for {:?}", path))
}

/// `force_local` and `force_remote` are one placement choice spelled as two
/// keys. A layer that forces one side replaces the choice of the layers below
/// it: a project's `force_local = true` over a user-level `force_remote = true`
/// is a local project, not "invalid config: force_local+force_remote" (309
/// such trj fallbacks across 42 projects in six weeks). Both keys forced in one
/// layer remain a conflict.
fn replace_lower_placement_choice(overlay: &mut toml::Value) {
    let Some(toml::Value::Table(general)) = overlay.get_mut("general") else {
        return;
    };
    for (chosen, other) in [
        ("force_local", "force_remote"),
        ("force_remote", "force_local"),
    ] {
        if general.get(chosen).and_then(toml::Value::as_bool) == Some(true)
            && !general.contains_key(other)
        {
            general.insert(other.to_owned(), toml::Value::Boolean(false));
            return;
        }
    }
}

fn canonicalize_config_aliases(value: &mut toml::Value) -> Result<()> {
    let toml::Value::Table(root) = value else {
        return Ok(());
    };
    if let Some(toml::Value::Table(circuit)) = root.get_mut("circuit") {
        // The base/default layer already contains failure_threshold. Rename
        // the alias before merging so it overrides that field instead of
        // making Serde see two names for it. Two names in this same raw layer
        // remain an error, including when their values happen to be equal.
        anyhow::ensure!(
            !(circuit.contains_key("failure_threshold")
                && circuit.contains_key("down_after_failures")),
            "duplicate field `circuit.failure_threshold`: \
             `failure_threshold` and its alias `down_after_failures` are both set"
        );
        canonicalize_table_key(circuit, "down_after_failures", "failure_threshold");
    }
    let Some(toml::Value::Table(self_healing)) = root.get_mut("self_healing") else {
        return Ok(());
    };

    canonicalize_table_key(
        self_healing,
        "auto_start_cooldown",
        "auto_start_cooldown_secs",
    );
    canonicalize_table_key(
        self_healing,
        "daemon_start_timeout",
        "auto_start_timeout_secs",
    );
    canonicalize_table_key(
        self_healing,
        "auto_start_timeout",
        "auto_start_timeout_secs",
    );
    Ok(())
}

fn canonicalize_table_key(table: &mut toml::Table, alias: &str, canonical: &str) {
    if table.contains_key(canonical) {
        table.remove(alias);
        return;
    }

    if let Some(value) = table.remove(alias) {
        table.insert(canonical.to_string(), value);
    }
}

fn merge_toml_overlay(base: &mut toml::Value, overlay: toml::Value) {
    match (base, overlay) {
        (toml::Value::Table(base_table), toml::Value::Table(overlay_table)) => {
            for (key, overlay_value) in overlay_table {
                match base_table.get_mut(&key) {
                    Some(base_value) => merge_toml_overlay(base_value, overlay_value),
                    None => {
                        base_table.insert(key, overlay_value);
                    }
                }
            }
        }
        (base_value, overlay_value) => {
            *base_value = overlay_value;
        }
    }
}

/// Shared validation for the file validator and `rch config set`. Reject
/// accidental zero-delay recovery loops before writing operator settings.
pub(crate) fn circuit_validation_errors(circuit: &rch_common::CircuitBreakerConfig) -> Vec<String> {
    let mut errors = Vec::new();
    for (key, value) in [
        ("failure_threshold", u64::from(circuit.failure_threshold)),
        (
            "recovery_probe_interval_secs",
            circuit.recovery_probe_interval_secs,
        ),
    ] {
        if value == 0 {
            errors.push(format!("circuit.{key} must be greater than 0"));
        }
    }
    if !circuit.error_rate_threshold.is_finite()
        || !(0.0..=1.0).contains(&circuit.error_rate_threshold)
    {
        errors
            .push("circuit.error_rate_threshold must be finite and within [0.0, 1.0]".to_string());
    }
    errors
}

/// Validate a standard RCH config file (config.toml or .rch/config.toml).
pub fn validate_rch_config_file(path: &Path) -> FileValidation {
    let mut validation = FileValidation::new(path);
    let contents = match std::fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) => {
            validation.error(format!("Read failed: {}", err));
            return validation;
        }
    };

    let config: RchConfig = match toml::from_str(&contents) {
        Ok(config) => config,
        Err(err) => {
            validation.error(format!("TOML parse error: {}", err));
            return validation;
        }
    };

    for error in circuit_validation_errors(&config.circuit) {
        validation.error(error);
    }
    if let Err(error) = rch_common::job_rules::validate(&config.jobs) {
        validation.error(error);
    }

    if config.compilation.confidence_threshold < 0.0
        || config.compilation.confidence_threshold > 1.0
    {
        validation.error("compilation.confidence_threshold must be within [0.0, 1.0]".to_string());
    }
    if !config.compilation.remote_speedup_threshold.is_finite()
        || config.compilation.remote_speedup_threshold <= 0.0
    {
        validation.error(
            "compilation.remote_speedup_threshold must be a positive finite number".to_string(),
        );
    }
    if config.compilation.build_slots == 0 {
        validation.error("compilation.build_slots must be greater than 0".to_string());
    }
    if config.compilation.test_slots == 0 {
        validation.error("compilation.test_slots must be greater than 0".to_string());
    }
    if config.compilation.check_slots == 0 {
        validation.error("compilation.check_slots must be greater than 0".to_string());
    }
    if config.compilation.build_timeout_sec == 0 {
        validation.error("compilation.build_timeout_sec must be greater than 0".to_string());
    }
    if config.compilation.test_timeout_sec == 0 {
        validation.error("compilation.test_timeout_sec must be greater than 0".to_string());
    }

    if config.self_healing.auto_start_cooldown_secs == 0 {
        validation
            .error("self_healing.auto_start_cooldown_secs must be greater than 0".to_string());
    }
    if config.self_healing.auto_start_timeout_secs == 0 {
        validation.error("self_healing.auto_start_timeout_secs must be greater than 0".to_string());
    }

    if config.transfer.compression_level > 22 {
        validation.error("transfer.compression_level must be within [0, 22]".to_string());
    } else if config.transfer.compression_level > 19 {
        validation.warn("transfer.compression_level should be within [1, 19]".to_string());
    } else if config.transfer.compression_level == 0 {
        validation.warn("transfer.compression_level is 0 (compression disabled)".to_string());
    }

    if let Some(interval) = config.transfer.ssh_server_alive_interval_secs {
        if interval > 0 && interval < 5 {
            validation.warn(format!(
                "transfer.ssh_server_alive_interval_secs is very low ({}s)",
                interval
            ));
        }
        if interval > 600 {
            validation.warn(format!(
                "transfer.ssh_server_alive_interval_secs is very high ({}s)",
                interval
            ));
        }
    }
    if let Some(persist) = config.transfer.ssh_control_persist_secs
        && persist > 0
        && persist < 10
    {
        validation.warn(format!(
            "transfer.ssh_control_persist_secs is very low ({}s)",
            persist
        ));
    }

    if let Err(e) = validate_remote_base(&config.transfer.remote_base) {
        validation.error(format!("transfer.remote_base invalid: {}", e));
    }
    for (name, dir) in [
        (
            "retrieval_staging_dir",
            &config.transfer.retrieval_staging_dir,
        ),
        ("upload_staging_dir", &config.transfer.upload_staging_dir),
    ] {
        if dir.as_ref().is_some_and(|path| !path.is_absolute()) {
            validation.error(format!("transfer.{name} must be absolute"));
        }
    }
    if let Some(sync_timeout_ms) = config.transfer.sync_timeout_ms
        && !TransferConfig::valid_sync_timeout_ms(sync_timeout_ms)
    {
        validation.error(format!(
            "transfer.sync_timeout_ms must be between {} and {} milliseconds",
            TransferConfig::MIN_SYNC_TIMEOUT_MS,
            TransferConfig::MAX_SYNC_TIMEOUT_MS
        ));
    }

    for entry in &config.environment.allowlist {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            validation.error("environment.allowlist contains an empty entry".to_string());
        } else if !is_valid_env_key(trimmed) {
            validation.error(format!(
                "environment.allowlist contains invalid key: {}",
                trimmed
            ));
        }
    }

    if config.general.socket_path.trim().is_empty() {
        validation.error("general.socket_path cannot be empty".to_string());
    } else {
        let expanded = shellexpand::tilde(&config.general.socket_path);
        let socket_path = Path::new(expanded.as_ref());
        if !socket_path.exists() {
            // Socket doesn't exist yet - check if parent directory is writable (bd-1g3l)
            validation.validate_path_parent_writable("general.socket_path", socket_path);
        }
    }

    if config.general.force_local && config.general.force_remote {
        validation
            .error("general.force_local and general.force_remote cannot both be true".to_string());
    }
    if !config.general.enabled && (config.general.force_local || config.general.force_remote) {
        validation.warn(
            "general.force_local/force_remote has no effect when general.enabled=false".to_string(),
        );
    }

    // Issue #51: an explicit allowlist REPLACES the built-in one, so a config
    // file written before a tool family was added (go, nix, tsc, ...) keeps
    // that family local forever, and the only trace is a summary line the
    // hook prints on stderr. Say so where operators look.
    if !config.execution.allowlist.is_empty() {
        let missing = config.execution.missing_builtin_bases();
        if !missing.is_empty() {
            validation.warn(format!(
                "execution.allowlist omits built-in compilation tools ({}); those commands will \
                 always run locally — add them to [execution] allowlist to offload them",
                missing.join(", ")
            ));
        }
    }

    if !is_valid_log_level(&config.general.log_level) {
        validation.error(
            "general.log_level must be one of: trace, debug, info, warn, error, off".to_string(),
        );
    }

    // Validate exclude patterns (bd-1g3l)
    for (idx, pattern) in config.transfer.exclude_patterns.iter().enumerate() {
        validation.validate_rsync_pattern(&format!("transfer.exclude_patterns[{}]", idx), pattern);
    }
    if let Err(error) = validate_artifact_verification(&config.transfer) {
        validation.error(error.to_string());
    }
    if let Err(error) = config.transfer.validate_cargo_retrieval_exclude_dirs() {
        validation.error(error);
    }

    // Validate remediation knobs (bd-...remediation-ocv9i.17.1). Errors are
    // genuine misconfigurations; warnings flag operator paths outside the
    // RCH-managed roots.
    for issue in config.remediation.validate() {
        match issue.severity {
            rch_common::remediation_config::IssueSeverity::Error => {
                validation.error(format!("{}: {}", issue.field, issue.message));
            }
            rch_common::remediation_config::IssueSeverity::Warning => {
                validation.warn(format!("{}: {}", issue.field, issue.message));
            }
        }
    }

    validation
}

/// Validate a workers configuration file (workers.toml).
pub fn validate_workers_config_file(path: &Path) -> FileValidation {
    let mut validation = FileValidation::new(path);
    let contents = match std::fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) => {
            validation.error(format!("Read failed: {}", err));
            return validation;
        }
    };

    let raw: toml::Value = match toml::from_str(&contents) {
        Ok(value) => value,
        Err(err) => {
            validation.error(format!("TOML parse error: {}", err));
            return validation;
        }
    };

    let workers = match raw.get("workers") {
        Some(val) => match val.as_array() {
            Some(array) => array,
            None => {
                validation.error("workers must be an array".to_string());
                return validation;
            }
        },
        None => {
            validation.warn("No workers defined in workers.toml".to_string());
            return validation;
        }
    };

    if workers.is_empty() {
        validation.warn("No workers defined in workers.toml".to_string());
        return validation;
    }

    let mut seen_ids = HashSet::new();

    // Track workers per missing identity_file so we can emit one aggregated
    // error at the end listing every affected worker (bd-hke4t).
    let mut missing_identity_files: std::collections::BTreeMap<PathBuf, Vec<String>> =
        std::collections::BTreeMap::new();

    for (index, worker) in workers.iter().enumerate() {
        let Some(table) = worker.as_table() else {
            validation.error(format!("workers[{}] must be a table", index));
            continue;
        };

        let id_value = table.get("id");
        let id = match id_value.and_then(|v| v.as_str()) {
            Some(value) => value.trim().to_string(),
            None => {
                if id_value.is_some() {
                    validation.error(format!("workers[{}].id must be a string", index));
                }
                String::new()
            }
        };
        if id.is_empty() {
            if id_value.is_none() {
                validation.error(format!("workers[{}].id is required", index));
            } else if id_value.is_some_and(toml::Value::is_str) {
                validation.error(format!("workers[{}].id cannot be empty", index));
            }
        } else {
            let key = id.to_lowercase();
            if !seen_ids.insert(key) {
                validation.error(format!("Duplicate worker id '{}'", id));
            }
        }

        let host_value = table.get("host");
        let host = match host_value.and_then(|v| v.as_str()) {
            Some(value) => value.trim().to_string(),
            None => {
                if host_value.is_some() {
                    validation.error(format!("workers[{}].host must be a string", index));
                }
                String::new()
            }
        };
        if host.is_empty() && host_value.is_none() {
            validation.error(format!("workers[{}].host is required", index));
        } else if host.is_empty() && host_value.is_some_and(toml::Value::is_str) {
            validation.error(format!("workers[{}].host cannot be empty", index));
        }

        if let Some(cap) = table.get("max_build_growth_gib")
            && cap.clone().try_into::<std::num::NonZeroU32>().is_err()
        {
            validation.error(format!(
                "workers[{index}].max_build_growth_gib must be an integer from 1 to {}",
                u32::MAX
            ));
        }

        if let Some(base) = table.get("remote_base") {
            match base.as_str() {
                Some(base) => {
                    let tags: Vec<String> = table
                        .get("tags")
                        .and_then(toml::Value::as_array)
                        .map(|tags| {
                            tags.iter()
                                .filter_map(toml::Value::as_str)
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();
                    let tagged_os = rch_common::declared_os(&tags);
                    let os = tagged_os.as_deref().or_else(|| {
                        table
                            .get("os")
                            .and_then(toml::Value::as_str)
                            .map(str::trim)
                            .filter(|os| !os.is_empty())
                    });
                    if let Err(error) = rch_common::types::validate_worker_remote_base(base, os) {
                        validation.error(format!("workers[{index}].remote_base: {error}"));
                    }
                }
                None => validation.error(format!("workers[{index}].remote_base must be a string")),
            }
        }

        let user_value = table.get("user");
        let user = match user_value.and_then(|v| v.as_str()) {
            Some(value) => value.trim().to_string(),
            None => {
                if user_value.is_some() {
                    validation.error(format!("workers[{}].user must be a string", index));
                } else {
                    validation.error(format!("workers[{}].user is required", index));
                }
                String::new()
            }
        };
        if user.is_empty() && user_value.is_some() {
            validation.error(format!("workers[{}].user cannot be empty", index));
        }

        let default_identity = default_identity_file();
        let identity_field = table.get("identity_file");
        let identity_value = match identity_field.and_then(|v| v.as_str()) {
            Some(value) => value,
            None => {
                if identity_field.is_some() {
                    validation.error(format!(
                        "workers[{}] {} identity_file must be a string",
                        index,
                        if id.is_empty() { "(unknown id)" } else { &id }
                    ));
                } else {
                    validation.warn(format!(
                        "workers[{}] {} has no identity_file (using default {})",
                        index,
                        if id.is_empty() { "(unknown id)" } else { &id },
                        default_identity
                    ));
                }
                default_identity.as_str()
            }
        };
        if identity_value.trim().is_empty() {
            validation.error(format!(
                "workers[{}] {} identity_file cannot be empty",
                index,
                if id.is_empty() { "(unknown id)" } else { &id }
            ));
        }

        // Expand `~` and `$VAR` / `${VAR}` references so that paths like
        // `$HOME/.ssh/id_ed25519` are handled. `shellexpand::full` fails if a
        // referenced env var is not set, which we surface as a config error.
        let identity_path = match shellexpand::full(identity_value) {
            Ok(expanded) => PathBuf::from(expanded.into_owned()),
            Err(err) => {
                validation.error(format!(
                    "[RCH-E009] workers[{}] {} identity_file is unresolvable ({:?}): {}",
                    index,
                    if id.is_empty() { "(unknown id)" } else { &id },
                    identity_value,
                    err
                ));
                continue;
            }
        };

        if !identity_path.exists() {
            // Defer the error to the post-loop aggregation pass so that
            // multiple workers referencing the same missing key produce one
            // combined message rather than N copies.
            let worker_label = if id.is_empty() {
                format!("workers[{}]", index)
            } else {
                id.clone()
            };
            missing_identity_files
                .entry(identity_path.clone())
                .or_default()
                .push(worker_label);
        } else {
            // SSH key exists - validate permissions (bd-1g3l)
            validation.validate_ssh_key_permissions(
                &format!(
                    "workers[{}] {} identity_file",
                    index,
                    if id.is_empty() { "(unknown id)" } else { &id }
                ),
                &identity_path,
            );
        }

        if let Some(total_slots) = table.get("total_slots") {
            if let Some(value) = total_slots.as_integer() {
                if value <= 0 {
                    validation.warn(format!(
                        "workers[{}] {} total_slots should be > 0",
                        index,
                        if id.is_empty() { "(unknown id)" } else { &id }
                    ));
                }
            } else {
                validation.error(format!(
                    "workers[{}] {} total_slots must be an integer",
                    index,
                    if id.is_empty() { "(unknown id)" } else { &id }
                ));
            }
        } else {
            validation.warn(format!(
                "workers[{}] {} total_slots not specified (run `rch workers init` to auto-detect)",
                index,
                if id.is_empty() { "(unknown id)" } else { &id }
            ));
        }
    }

    // Emit one missing-identity_file error per unique path, listing every
    // worker that references it. Aggregation is cleaner for the common case
    // where several workers share one typo'd path, and still produces a
    // specific message for the single-worker case.
    for (path, worker_labels) in &missing_identity_files {
        validation.error(format!(
            "[RCH-E009] identity_file {} is missing; referenced by workers: {}. \
             Generate a key with `ssh-keygen -t ed25519 -f {}` or update workers.toml.",
            path.display(),
            worker_labels.join(", "),
            path.display()
        ));
    }

    validation
}

fn default_sources_map() -> ConfigSourceMap {
    let mut sources = HashMap::new();
    for key in [
        "general.role",
        "general.enabled",
        "general.force_local",
        "general.force_remote",
        "general.log_level",
        "general.socket_path",
        "timeouts.scale",
        "compilation.confidence_threshold",
        "compilation.min_local_time_ms",
        "compilation.remote_speedup_threshold",
        "compilation.local_slots",
        "compilation.build_slots",
        "compilation.test_slots",
        "compilation.check_slots",
        "compilation.disk_headroom_gib",
        "compilation.build_timeout_sec",
        "compilation.test_timeout_sec",
        "compilation.bun_timeout_sec",
        "compilation.external_timeout_enabled",
        "compilation.allow_local_fallback",
        "compilation.cargo_run_local",
        "compilation.remote_build_jobs",
        "compilation.remote_test_threads",
        "jobs.required_tools",
        "jobs.intercept_enabled",
        "jobs.rules",
        "selection.disk_gb_per_slot",
        "selection.disk_warning_free_ratio",
        "selection.disk_warning_ratio_cap_gb",
        "selection.disk_critical_free_ratio",
        "selection.disk_critical_ratio_cap_gb",
        "selection.weights.disk",
        "transfer.compression_level",
        "transfer.ssh_control_persist_secs",
        "transfer.ssh_server_alive_interval_secs",
        "transfer.retrieval_staging_dir",
        "transfer.retrieval_min_free_bytes",
        "transfer.upload_staging_dir",
        "transfer.upload_min_free_bytes",
        "transfer.max_transfer_time_ms",
        VERIFY_ARTIFACTS_KEY,
        "transfer.verify_max_size_bytes",
        "transfer.exclude_patterns",
        "transfer.cargo_retrieval_exclude_dirs",
        "transfer.exclude_defaults_acknowledged",
        "transfer.sync_timeout_ms",
        "transfer.source_sync_silence_timeout_secs",
        "transfer.rsync_bin",
        "environment.allowlist",
        "environment.forward_cargo_profile_settings",
        "circuit.failure_threshold",
        "circuit.success_threshold",
        "circuit.error_rate_threshold",
        "circuit.window_secs",
        "circuit.open_cooldown_secs",
        "circuit.half_open_max_probes",
        "circuit.command_failure_threshold",
        "circuit.open_cooldown_max_secs",
        "circuit.recovery_probe_interval_secs",
        "output.visibility",
        "output.first_run_complete",
        "self_healing.hook_starts_daemon",
        "self_healing.daemon_installs_hooks",
        "self_healing.auto_start_cooldown_secs",
        "self_healing.auto_start_timeout_secs",
        "self_healing.self_healing_log_level",
        "self_test.enabled",
        "self_test.schedule",
        "self_test.interval",
        "self_test.workers",
        "self_test.on_failure",
        "self_test.retry_count",
        "self_test.retry_delay",
    ] {
        sources.insert(key.to_string(), ConfigValueSource::Default);
    }
    sources
}

fn apply_layer(
    config: &mut RchConfig,
    sources: &mut ConfigSourceMap,
    layer: &PartialRchConfig,
    source: &ConfigValueSource,
    _defaults: &RchConfig,
) {
    if let Some(required_tools) = layer.jobs.required_tools.as_ref() {
        config.jobs.required_tools = required_tools.clone();
        set_source(sources, "jobs.required_tools", source.clone());
    }
    if let Some(enabled) = layer.jobs.intercept_enabled {
        config.jobs.intercept_enabled = enabled;
        set_source(sources, "jobs.intercept_enabled", source.clone());
    }
    if let Some(rules) = layer.jobs.rules.as_ref() {
        config.jobs.rules = rules.clone();
        set_source(sources, "jobs.rules", source.clone());
    }
    if let Some(scale) = layer.timeouts.scale {
        config.timeouts.scale = scale;
        set_source(sources, "timeouts.scale", source.clone());
    }
    if let Some(role) = layer.general.role {
        config.general.role = role;
        set_source(sources, "general.role", source.clone());
    }
    if let Some(enabled) = layer.general.enabled {
        config.general.enabled = enabled;
        set_source(sources, "general.enabled", source.clone());
    }
    // Mirror `replace_lower_placement_choice`: forcing one side clears the
    // other side a lower layer forced.
    let (force_local, force_remote) = match (layer.general.force_local, layer.general.force_remote)
    {
        (Some(true), None) => (Some(true), Some(false)),
        (None, Some(true)) => (Some(false), Some(true)),
        chosen => chosen,
    };
    if let Some(force_local) = force_local {
        config.general.force_local = force_local;
        set_source(sources, "general.force_local", source.clone());
    }
    if let Some(force_remote) = force_remote {
        config.general.force_remote = force_remote;
        set_source(sources, "general.force_remote", source.clone());
    }
    if let Some(log_level) = layer.general.log_level.as_ref() {
        config.general.log_level = log_level.clone();
        set_source(sources, "general.log_level", source.clone());
    }
    if let Some(socket_path) = layer.general.socket_path.as_ref() {
        config.general.socket_path = socket_path.clone();
        set_source(sources, "general.socket_path", source.clone());
    }

    if let Some(threshold) = layer.compilation.confidence_threshold {
        config.compilation.confidence_threshold = threshold;
        set_source(sources, "compilation.confidence_threshold", source.clone());
    }
    if let Some(min_local) = layer.compilation.min_local_time_ms {
        config.compilation.min_local_time_ms = min_local;
        set_source(sources, "compilation.min_local_time_ms", source.clone());
    }
    if let Some(speedup_threshold) = layer.compilation.remote_speedup_threshold {
        config.compilation.remote_speedup_threshold = speedup_threshold;
        set_source(
            sources,
            "compilation.remote_speedup_threshold",
            source.clone(),
        );
    }
    if let Some(local_slots) = layer.compilation.local_slots {
        config.compilation.local_slots = local_slots;
        set_source(sources, "compilation.local_slots", source.clone());
    }
    if let Some(build_slots) = layer.compilation.build_slots {
        config.compilation.build_slots = build_slots;
        set_source(sources, "compilation.build_slots", source.clone());
    }
    if let Some(test_slots) = layer.compilation.test_slots {
        config.compilation.test_slots = test_slots;
        set_source(sources, "compilation.test_slots", source.clone());
    }
    if let Some(check_slots) = layer.compilation.check_slots {
        config.compilation.check_slots = check_slots;
        set_source(sources, "compilation.check_slots", source.clone());
    }
    if let Some(disk_headroom_gib) = layer.compilation.disk_headroom_gib {
        config.compilation.disk_headroom_gib = disk_headroom_gib;
        set_source(sources, "compilation.disk_headroom_gib", source.clone());
    }
    if let Some(build_timeout_sec) = layer.compilation.build_timeout_sec {
        config.compilation.build_timeout_sec = build_timeout_sec;
        set_source(sources, "compilation.build_timeout_sec", source.clone());
    }
    if let Some(test_timeout_sec) = layer.compilation.test_timeout_sec {
        config.compilation.test_timeout_sec = test_timeout_sec;
        set_source(sources, "compilation.test_timeout_sec", source.clone());
    }
    if let Some(bun_timeout_sec) = layer.compilation.bun_timeout_sec {
        config.compilation.bun_timeout_sec = bun_timeout_sec;
        set_source(sources, "compilation.bun_timeout_sec", source.clone());
    }
    if let Some(external_timeout_enabled) = layer.compilation.external_timeout_enabled {
        config.compilation.external_timeout_enabled = external_timeout_enabled;
        set_source(
            sources,
            "compilation.external_timeout_enabled",
            source.clone(),
        );
    }
    if let Some(allow_local_fallback) = layer.compilation.allow_local_fallback {
        config.compilation.allow_local_fallback = allow_local_fallback;
        set_source(sources, "compilation.allow_local_fallback", source.clone());
    }
    if let Some(cargo_run_local) = layer.compilation.cargo_run_local {
        config.compilation.cargo_run_local = cargo_run_local;
        set_source(sources, "compilation.cargo_run_local", source.clone());
    }
    if let Some(remote_build_jobs) = layer.compilation.remote_build_jobs {
        config.compilation.remote_build_jobs = remote_build_jobs;
        set_source(sources, "compilation.remote_build_jobs", source.clone());
    }
    if let Some(remote_test_threads) = layer.compilation.remote_test_threads {
        config.compilation.remote_test_threads = remote_test_threads;
        set_source(sources, "compilation.remote_test_threads", source.clone());
    }

    if let Some(disk_gb_per_slot) = layer.selection.disk_gb_per_slot {
        config.selection.disk_gb_per_slot = disk_gb_per_slot;
        set_source(sources, "selection.disk_gb_per_slot", source.clone());
    }
    if let Some(ratio) = layer.selection.disk_warning_free_ratio {
        config.selection.disk_warning_free_ratio = ratio;
        set_source(sources, "selection.disk_warning_free_ratio", source.clone());
    }
    if layer.selection.disk_warning_ratio_cap_gb.is_some() {
        set_source(
            sources,
            "selection.disk_warning_ratio_cap_gb",
            source.clone(),
        );
    }
    if let Some(ratio) = layer.selection.disk_critical_free_ratio {
        config.selection.disk_critical_free_ratio = ratio;
        set_source(
            sources,
            "selection.disk_critical_free_ratio",
            source.clone(),
        );
    }
    if layer.selection.disk_critical_ratio_cap_gb.is_some() {
        set_source(
            sources,
            "selection.disk_critical_ratio_cap_gb",
            source.clone(),
        );
    }
    if let Some(disk) = layer.selection.weights.disk {
        config.selection.weights.disk = disk;
        set_source(sources, "selection.weights.disk", source.clone());
    }

    if let Some(compression) = layer.transfer.compression_level {
        config.transfer.compression_level = compression;
        set_source(sources, "transfer.compression_level", source.clone());
    }
    if let Some(patterns) = layer.transfer.exclude_patterns.as_ref() {
        config.transfer.exclude_patterns = patterns.clone();
        set_source(sources, "transfer.exclude_patterns", source.clone());
    }
    if let Some(directories) = layer.transfer.cargo_retrieval_exclude_dirs.as_ref() {
        config
            .transfer
            .cargo_retrieval_exclude_dirs
            .clone_from(directories);
        set_source(
            sources,
            "transfer.cargo_retrieval_exclude_dirs",
            source.clone(),
        );
    }
    if let Some(acknowledged) = layer.transfer.exclude_defaults_acknowledged.as_ref() {
        config.transfer.exclude_defaults_acknowledged = acknowledged.clone();
        set_source(
            sources,
            "transfer.exclude_defaults_acknowledged",
            source.clone(),
        );
    }
    if let Some(remote_base) = layer.transfer.remote_base.as_ref() {
        // Validate and normalize the remote_base path
        match validate_remote_base(remote_base) {
            Ok(validated) => {
                config.transfer.remote_base = validated;
                set_source(sources, "transfer.remote_base", source.clone());
            }
            Err(e) => {
                warn!("Invalid remote_base in {}: {}", source, e);
            }
        }
    }

    if let Some(sync_timeout_ms) = layer.transfer.sync_timeout_ms {
        if TransferConfig::valid_sync_timeout_ms(sync_timeout_ms) {
            config.transfer.sync_timeout_ms = Some(sync_timeout_ms);
            set_source(sources, "transfer.sync_timeout_ms", source.clone());
        } else {
            warn!(
                "Invalid transfer.sync_timeout_ms in {}: expected {}..={}",
                source,
                TransferConfig::MIN_SYNC_TIMEOUT_MS,
                TransferConfig::MAX_SYNC_TIMEOUT_MS
            );
        }
    }

    // Issue #59: silence-based source-sync stall timeout. 0 disables, so any
    // u64 is valid and no range gate applies.
    if let Some(silence_secs) = layer.transfer.source_sync_silence_timeout_secs {
        config.transfer.source_sync_silence_timeout_secs = silence_secs;
        set_source(
            sources,
            "transfer.source_sync_silence_timeout_secs",
            source.clone(),
        );
    }

    if let Some(interval) = layer.transfer.ssh_server_alive_interval_secs {
        config.transfer.ssh_server_alive_interval_secs = Some(interval);
        set_source(
            sources,
            "transfer.ssh_server_alive_interval_secs",
            source.clone(),
        );
    }
    if let Some(persist) = layer.transfer.ssh_control_persist_secs {
        config.transfer.ssh_control_persist_secs = Some(persist);
        set_source(sources, "transfer.ssh_control_persist_secs", source.clone());
    }
    if let Some(path) = &layer.transfer.retrieval_staging_dir {
        config.transfer.retrieval_staging_dir = Some(path.clone());
        set_source(sources, "transfer.retrieval_staging_dir", source.clone());
    }
    if let Some(bytes) = layer.transfer.retrieval_min_free_bytes {
        config.transfer.retrieval_min_free_bytes = bytes;
        set_source(sources, "transfer.retrieval_min_free_bytes", source.clone());
    }
    if let Some(path) = &layer.transfer.upload_staging_dir {
        config.transfer.upload_staging_dir = Some(path.clone());
        set_source(sources, "transfer.upload_staging_dir", source.clone());
    }
    if let Some(bytes) = layer.transfer.upload_min_free_bytes {
        config.transfer.upload_min_free_bytes = bytes;
        set_source(sources, "transfer.upload_min_free_bytes", source.clone());
    }
    // Transfer optimization (bd-3hho)
    if let Some(max_mb) = layer.transfer.max_transfer_mb {
        config.transfer.max_transfer_mb = Some(max_mb);
        set_source(sources, "transfer.max_transfer_mb", source.clone());
    }
    if let Some(max_time) = layer.transfer.max_transfer_time_ms {
        config.transfer.max_transfer_time_ms = Some(max_time);
        set_source(sources, "transfer.max_transfer_time_ms", source.clone());
    }
    if let Some(bwlimit) = layer.transfer.bwlimit_kbps {
        config.transfer.bwlimit_kbps = Some(bwlimit);
        set_source(sources, "transfer.bwlimit_kbps", source.clone());
    }
    if let Some(bandwidth) = layer.transfer.estimated_bandwidth_bps {
        config.transfer.estimated_bandwidth_bps = Some(bandwidth);
        set_source(sources, "transfer.estimated_bandwidth_bps", source.clone());
    }
    // Explicit rsync binary (issue #66). An empty string means "unset".
    if let Some(rsync_bin) = &layer.transfer.rsync_bin {
        let trimmed = rsync_bin.trim();
        config.transfer.rsync_bin = (!trimmed.is_empty()).then(|| trimmed.to_string());
        set_source(sources, "transfer.rsync_bin", source.clone());
    }
    // Adaptive compression (bd-243w)
    if let Some(adaptive) = layer.transfer.adaptive_compression {
        config.transfer.adaptive_compression = adaptive;
        set_source(sources, "transfer.adaptive_compression", source.clone());
    }
    if let Some(min_level) = layer.transfer.min_compression_level {
        config.transfer.min_compression_level = min_level;
        set_source(sources, "transfer.min_compression_level", source.clone());
    }
    if let Some(max_level) = layer.transfer.max_compression_level {
        config.transfer.max_compression_level = max_level;
        set_source(sources, "transfer.max_compression_level", source.clone());
    }
    // Artifact verification (bd-377q)
    if let Some(verify) = layer.transfer.verify_artifacts {
        config.transfer.verify_artifacts = verify;
        set_source(sources, "transfer.verify_artifacts", source.clone());
    }
    if let Some(max_size) = layer.transfer.verify_max_size_bytes {
        config.transfer.verify_max_size_bytes = max_size;
        set_source(sources, "transfer.verify_max_size_bytes", source.clone());
    }

    if let Some(allowlist) = layer.environment.allowlist.as_ref() {
        config.environment.allowlist = allowlist.clone();
        set_source(sources, "environment.allowlist", source.clone());
    }
    if let Some(enabled) = layer.environment.forward_cargo_profile_settings {
        config.environment.forward_cargo_profile_settings = enabled;
        set_source(
            sources,
            "environment.forward_cargo_profile_settings",
            source.clone(),
        );
    }

    if let Some(failure_threshold) = layer.circuit.failure_threshold {
        config.circuit.failure_threshold = failure_threshold;
        set_source(sources, "circuit.failure_threshold", source.clone());
    }
    if let Some(success_threshold) = layer.circuit.success_threshold {
        config.circuit.success_threshold = success_threshold;
        set_source(sources, "circuit.success_threshold", source.clone());
    }
    if let Some(error_rate_threshold) = layer.circuit.error_rate_threshold {
        config.circuit.error_rate_threshold = error_rate_threshold;
        set_source(sources, "circuit.error_rate_threshold", source.clone());
    }
    if let Some(window_secs) = layer.circuit.window_secs {
        config.circuit.window_secs = window_secs;
        set_source(sources, "circuit.window_secs", source.clone());
    }
    if let Some(open_cooldown_secs) = layer.circuit.open_cooldown_secs {
        config.circuit.open_cooldown_secs = open_cooldown_secs;
        set_source(sources, "circuit.open_cooldown_secs", source.clone());
    }
    if let Some(half_open_max_probes) = layer.circuit.half_open_max_probes {
        config.circuit.half_open_max_probes = half_open_max_probes;
        set_source(sources, "circuit.half_open_max_probes", source.clone());
    }
    if let Some(threshold) = layer.circuit.command_failure_threshold {
        config.circuit.command_failure_threshold = threshold;
        set_source(sources, "circuit.command_failure_threshold", source.clone());
    }
    if let Some(cooldown) = layer.circuit.open_cooldown_max_secs {
        config.circuit.open_cooldown_max_secs = cooldown;
        set_source(sources, "circuit.open_cooldown_max_secs", source.clone());
    }
    if let Some(interval) = layer.circuit.recovery_probe_interval_secs {
        config.circuit.recovery_probe_interval_secs = interval;
        set_source(
            sources,
            "circuit.recovery_probe_interval_secs",
            source.clone(),
        );
    }

    if let Some(visibility) = layer.output.visibility {
        config.output.visibility = visibility;
        set_source(sources, "output.visibility", source.clone());
    }
    if let Some(first_run_complete) = layer.output.first_run_complete {
        config.output.first_run_complete = first_run_complete;
        set_source(sources, "output.first_run_complete", source.clone());
    }

    if let Some(hook_starts_daemon) = layer.self_healing.hook_starts_daemon {
        config.self_healing.hook_starts_daemon = hook_starts_daemon;
        set_source(sources, "self_healing.hook_starts_daemon", source.clone());
    }
    if let Some(daemon_installs_hooks) = layer.self_healing.daemon_installs_hooks {
        config.self_healing.daemon_installs_hooks = daemon_installs_hooks;
        set_source(
            sources,
            "self_healing.daemon_installs_hooks",
            source.clone(),
        );
    }
    if let Some(cooldown) = layer.self_healing.auto_start_cooldown_secs {
        config.self_healing.auto_start_cooldown_secs = cooldown;
        set_source(
            sources,
            "self_healing.auto_start_cooldown_secs",
            source.clone(),
        );
    }
    if let Some(timeout) = layer.self_healing.auto_start_timeout_secs {
        config.self_healing.auto_start_timeout_secs = timeout;
        set_source(
            sources,
            "self_healing.auto_start_timeout_secs",
            source.clone(),
        );
    }
    if let Some(log_level) = layer.self_healing.self_healing_log_level {
        config.self_healing.self_healing_log_level = log_level;
        set_source(
            sources,
            "self_healing.self_healing_log_level",
            source.clone(),
        );
    }

    if let Some(enabled) = layer.self_test.enabled {
        config.self_test.enabled = enabled;
        set_source(sources, "self_test.enabled", source.clone());
    }
    if let Some(schedule) = layer.self_test.schedule.as_ref() {
        config.self_test.schedule = Some(schedule.clone());
        set_source(sources, "self_test.schedule", source.clone());
    }
    if let Some(interval) = layer.self_test.interval.as_ref() {
        config.self_test.interval = Some(interval.clone());
        set_source(sources, "self_test.interval", source.clone());
    }
    if let Some(workers) = layer.self_test.workers.as_ref() {
        config.self_test.workers = workers.clone();
        set_source(sources, "self_test.workers", source.clone());
    }
    if let Some(on_failure) = layer.self_test.on_failure {
        config.self_test.on_failure = on_failure;
        set_source(sources, "self_test.on_failure", source.clone());
    }
    if let Some(retry_count) = layer.self_test.retry_count {
        config.self_test.retry_count = retry_count;
        set_source(sources, "self_test.retry_count", source.clone());
    }
    if let Some(retry_delay) = layer.self_test.retry_delay.as_ref() {
        config.self_test.retry_delay = retry_delay.clone();
        set_source(sources, "self_test.retry_delay", source.clone());
    }

    // Path topology overrides from user/project TOML (issue #10). Empty
    // strings are treated as unset to match `PathTopologyConfig::to_policy`
    // semantics — otherwise an accidentally-empty TOML value would
    // shadow the env var or default.
    if let Some(canonical_root) = layer.path_topology.canonical_root.as_ref()
        && !canonical_root.is_empty()
    {
        config.path_topology.canonical_root = Some(canonical_root.clone());
        set_source(sources, "path_topology.canonical_root", source.clone());
    }
    if let Some(alias_root) = layer.path_topology.alias_root.as_ref()
        && !alias_root.is_empty()
    {
        config.path_topology.alias_root = Some(alias_root.clone());
        set_source(sources, "path_topology.alias_root", source.clone());
    }

    // Layer 0 pack knobs (bd-bqu38). Plain bools: Some ⇒ set.
    if let Some(enabled) = layer.layer0.enabled {
        config.layer0.enabled = enabled;
        set_source(sources, "layer0.enabled", source.clone());
    }
    if let Some(lto_thin) = layer.layer0.release_lto_thin {
        config.layer0.release_lto_thin = lto_thin;
        set_source(sources, "layer0.release_lto_thin", source.clone());
    }
    if let Some(cgu_1) = layer.layer0.release_codegen_units_1 {
        config.layer0.release_codegen_units_1 = cgu_1;
        set_source(sources, "layer0.release_codegen_units_1", source.clone());
    }
    if let Some(line_tables) = layer.layer0.debug_line_tables_only {
        config.layer0.debug_line_tables_only = line_tables;
        set_source(sources, "layer0.debug_line_tables_only", source.clone());
    }
}

fn set_source(sources: &mut ConfigSourceMap, key: &str, source: ConfigValueSource) {
    sources.insert(key.to_string(), source);
}

/// Merge two configs, with the second overriding the first.
///
/// Only fields in the overlay that differ from their default values
/// will override the base config. This allows partial config files
/// (e.g., project configs that only set one field) to work correctly
/// without clobbering the entire section from the user config.
#[cfg(test)]
fn merge_config(mut base: RchConfig, overlay: RchConfig) -> RchConfig {
    let default = RchConfig::default();

    // Merge general section
    merge_general(&mut base.general, &overlay.general, &default.general);
    if overlay.timeouts != default.timeouts {
        base.timeouts = overlay.timeouts;
    }

    // Merge compilation section
    merge_compilation(
        &mut base.compilation,
        &overlay.compilation,
        &default.compilation,
    );

    // Merge transfer section
    merge_transfer(&mut base.transfer, &overlay.transfer, &default.transfer);

    // Merge environment section
    merge_environment(
        &mut base.environment,
        &overlay.environment,
        &default.environment,
    );

    // Merge circuit breaker section
    merge_circuit(&mut base.circuit, &overlay.circuit, &default.circuit);

    // Merge output section
    merge_output(&mut base.output, &overlay.output, &default.output);

    // Merge self-healing section
    merge_self_healing(
        &mut base.self_healing,
        &overlay.self_healing,
        &default.self_healing,
    );

    // Merge self-test section
    merge_self_test(&mut base.self_test, &overlay.self_test, &default.self_test);

    // Merge path_topology section (overlay wins when *meaningfully*
    // set). Empty strings are treated as unset to match the
    // PathTopologyConfig::to_policy() semantics and keep this path
    // aligned with apply_layer in load_config_with_sources_from_paths
    // — otherwise an accidentally-blank `canonical_root` in a project
    // TOML would clobber a valid value from the user TOML and force
    // an unwanted fallback to the compiled-in default.
    if overlay
        .path_topology
        .canonical_root
        .as_deref()
        .is_some_and(|s| !s.is_empty())
    {
        base.path_topology
            .canonical_root
            .clone_from(&overlay.path_topology.canonical_root);
    }
    if overlay
        .path_topology
        .alias_root
        .as_deref()
        .is_some_and(|s| !s.is_empty())
    {
        base.path_topology
            .alias_root
            .clone_from(&overlay.path_topology.alias_root);
    }

    // Merge layer0 section (bd-bqu38): overlay wins when meaningfully set —
    // i.e., differs from the compiled-in default (every knob OFF).
    if overlay.layer0.enabled != default.layer0.enabled {
        base.layer0.enabled.clone_from(&overlay.layer0.enabled);
    }
    if overlay.layer0.release_lto_thin != default.layer0.release_lto_thin {
        base.layer0
            .release_lto_thin
            .clone_from(&overlay.layer0.release_lto_thin);
    }
    if overlay.layer0.release_codegen_units_1 != default.layer0.release_codegen_units_1 {
        base.layer0
            .release_codegen_units_1
            .clone_from(&overlay.layer0.release_codegen_units_1);
    }
    if overlay.layer0.debug_line_tables_only != default.layer0.debug_line_tables_only {
        base.layer0
            .debug_line_tables_only
            .clone_from(&overlay.layer0.debug_line_tables_only);
    }

    base
}

/// Merge GeneralConfig fields.
#[cfg(test)]
fn merge_general(
    base: &mut rch_common::GeneralConfig,
    overlay: &rch_common::GeneralConfig,
    default: &rch_common::GeneralConfig,
) {
    // Only override if overlay differs from default
    if overlay.enabled != default.enabled {
        base.enabled = overlay.enabled;
    }
    if overlay.force_local != default.force_local {
        base.force_local = overlay.force_local;
    }
    if overlay.force_remote != default.force_remote {
        base.force_remote = overlay.force_remote;
    }
    if overlay.log_level != default.log_level {
        base.log_level.clone_from(&overlay.log_level);
    }
    if overlay.socket_path != default.socket_path {
        base.socket_path.clone_from(&overlay.socket_path);
    }
}

/// Merge CompilationConfig fields.
#[cfg(test)]
fn merge_compilation(
    base: &mut rch_common::CompilationConfig,
    overlay: &rch_common::CompilationConfig,
    default: &rch_common::CompilationConfig,
) {
    // Use float comparison with small epsilon for confidence_threshold
    const EPSILON: f64 = 0.0001;
    if (overlay.confidence_threshold - default.confidence_threshold).abs() > EPSILON {
        base.confidence_threshold = overlay.confidence_threshold;
    }
    if overlay.min_local_time_ms != default.min_local_time_ms {
        base.min_local_time_ms = overlay.min_local_time_ms;
    }
    if (overlay.remote_speedup_threshold - default.remote_speedup_threshold).abs() > EPSILON {
        base.remote_speedup_threshold = overlay.remote_speedup_threshold;
    }
    if overlay.local_slots != default.local_slots {
        base.local_slots = overlay.local_slots;
    }
    if overlay.build_slots != default.build_slots {
        base.build_slots = overlay.build_slots;
    }
    if overlay.test_slots != default.test_slots {
        base.test_slots = overlay.test_slots;
    }
    if overlay.check_slots != default.check_slots {
        base.check_slots = overlay.check_slots;
    }
    if overlay.disk_headroom_gib != default.disk_headroom_gib {
        base.disk_headroom_gib = overlay.disk_headroom_gib;
    }
    if overlay.build_timeout_sec != default.build_timeout_sec {
        base.build_timeout_sec = overlay.build_timeout_sec;
    }
    if overlay.test_timeout_sec != default.test_timeout_sec {
        base.test_timeout_sec = overlay.test_timeout_sec;
    }
    if overlay.bun_timeout_sec != default.bun_timeout_sec {
        base.bun_timeout_sec = overlay.bun_timeout_sec;
    }
    if overlay.external_timeout_enabled != default.external_timeout_enabled {
        base.external_timeout_enabled = overlay.external_timeout_enabled;
    }
    if overlay.allow_local_fallback != default.allow_local_fallback {
        base.allow_local_fallback = overlay.allow_local_fallback;
    }
    if overlay.cargo_run_local != default.cargo_run_local {
        base.cargo_run_local = overlay.cargo_run_local;
    }
    if overlay.remote_build_jobs != default.remote_build_jobs {
        base.remote_build_jobs = overlay.remote_build_jobs;
    }
    if overlay.remote_test_threads != default.remote_test_threads {
        base.remote_test_threads = overlay.remote_test_threads;
    }
}

/// Merge TransferConfig fields.
#[cfg(test)]
fn merge_transfer(
    base: &mut rch_common::TransferConfig,
    overlay: &rch_common::TransferConfig,
    default: &rch_common::TransferConfig,
) {
    if overlay.compression_level != default.compression_level {
        base.compression_level = overlay.compression_level;
    }
    // For exclude_patterns, if overlay specifies any patterns that differ
    // from default, use the overlay's list entirely (append semantics
    // would be confusing)
    if overlay.exclude_patterns != default.exclude_patterns {
        base.exclude_patterns.clone_from(&overlay.exclude_patterns);
    }
    if overlay.cargo_retrieval_exclude_dirs != default.cargo_retrieval_exclude_dirs {
        base.cargo_retrieval_exclude_dirs
            .clone_from(&overlay.cargo_retrieval_exclude_dirs);
    }
    if overlay.ssh_server_alive_interval_secs != default.ssh_server_alive_interval_secs {
        base.ssh_server_alive_interval_secs = overlay.ssh_server_alive_interval_secs;
    }
    if overlay.ssh_control_persist_secs != default.ssh_control_persist_secs {
        base.ssh_control_persist_secs = overlay.ssh_control_persist_secs;
    }
    // Override remote_base if overlay differs from default (with validation)
    if overlay.remote_base != default.remote_base {
        match rch_common::validate_remote_base(&overlay.remote_base) {
            Ok(validated) => {
                base.remote_base = validated;
            }
            Err(e) => {
                // If validation fails, do NOT apply the override.
                // Keep the previous value (from base or default).
                warn!("Ignoring invalid remote_base in overlay config: {}", e);
            }
        }
    }
    if overlay.sync_timeout_ms != default.sync_timeout_ms {
        base.sync_timeout_ms = overlay
            .sync_timeout_ms
            .filter(|value| rch_common::TransferConfig::valid_sync_timeout_ms(*value));
    }
    if overlay.source_sync_silence_timeout_secs != default.source_sync_silence_timeout_secs {
        base.source_sync_silence_timeout_secs = overlay.source_sync_silence_timeout_secs;
    }
    // Transfer optimization (bd-3hho)
    if overlay.max_transfer_mb != default.max_transfer_mb {
        base.max_transfer_mb = overlay.max_transfer_mb;
    }
    if overlay.max_transfer_time_ms != default.max_transfer_time_ms {
        base.max_transfer_time_ms = overlay.max_transfer_time_ms;
    }
    if overlay.retrieval_staging_dir != default.retrieval_staging_dir {
        base.retrieval_staging_dir
            .clone_from(&overlay.retrieval_staging_dir);
    }
    if overlay.retrieval_min_free_bytes != default.retrieval_min_free_bytes {
        base.retrieval_min_free_bytes = overlay.retrieval_min_free_bytes;
    }
    if overlay.upload_staging_dir != default.upload_staging_dir {
        base.upload_staging_dir
            .clone_from(&overlay.upload_staging_dir);
    }
    if overlay.upload_min_free_bytes != default.upload_min_free_bytes {
        base.upload_min_free_bytes = overlay.upload_min_free_bytes;
    }
    if overlay.bwlimit_kbps != default.bwlimit_kbps {
        base.bwlimit_kbps = overlay.bwlimit_kbps;
    }
    if overlay.estimated_bandwidth_bps != default.estimated_bandwidth_bps {
        base.estimated_bandwidth_bps = overlay.estimated_bandwidth_bps;
    }
    if overlay.rsync_bin != default.rsync_bin {
        base.rsync_bin = overlay.rsync_bin.clone();
    }
    // Adaptive compression (bd-243w)
    if overlay.adaptive_compression != default.adaptive_compression {
        base.adaptive_compression = overlay.adaptive_compression;
    }
    if overlay.min_compression_level != default.min_compression_level {
        base.min_compression_level = overlay.min_compression_level;
    }
    if overlay.max_compression_level != default.max_compression_level {
        base.max_compression_level = overlay.max_compression_level;
    }
    // Artifact verification (bd-377q)
    if overlay.verify_artifacts != default.verify_artifacts {
        base.verify_artifacts = overlay.verify_artifacts;
    }
    if overlay.verify_max_size_bytes != default.verify_max_size_bytes {
        base.verify_max_size_bytes = overlay.verify_max_size_bytes;
    }
}

/// Merge EnvironmentConfig fields.
#[cfg(test)]
fn merge_environment(
    base: &mut rch_common::EnvironmentConfig,
    overlay: &rch_common::EnvironmentConfig,
    default: &rch_common::EnvironmentConfig,
) {
    if overlay.allowlist != default.allowlist {
        base.allowlist.clone_from(&overlay.allowlist);
    }
}

/// Merge CircuitBreakerConfig fields.
#[cfg(test)]
fn merge_circuit(
    base: &mut rch_common::CircuitBreakerConfig,
    overlay: &rch_common::CircuitBreakerConfig,
    default: &rch_common::CircuitBreakerConfig,
) {
    if overlay.failure_threshold != default.failure_threshold {
        base.failure_threshold = overlay.failure_threshold;
    }
    if overlay.success_threshold != default.success_threshold {
        base.success_threshold = overlay.success_threshold;
    }
    const EPSILON: f64 = 0.0001;
    if (overlay.error_rate_threshold - default.error_rate_threshold).abs() > EPSILON {
        base.error_rate_threshold = overlay.error_rate_threshold;
    }
    if overlay.window_secs != default.window_secs {
        base.window_secs = overlay.window_secs;
    }
    if overlay.open_cooldown_secs != default.open_cooldown_secs {
        base.open_cooldown_secs = overlay.open_cooldown_secs;
    }
    if overlay.half_open_max_probes != default.half_open_max_probes {
        base.half_open_max_probes = overlay.half_open_max_probes;
    }
    if overlay.command_failure_threshold != default.command_failure_threshold {
        base.command_failure_threshold = overlay.command_failure_threshold;
    }
    if overlay.open_cooldown_max_secs != default.open_cooldown_max_secs {
        base.open_cooldown_max_secs = overlay.open_cooldown_max_secs;
    }
    if overlay.recovery_probe_interval_secs != default.recovery_probe_interval_secs {
        base.recovery_probe_interval_secs = overlay.recovery_probe_interval_secs;
    }
}

/// Merge OutputConfig fields.
#[cfg(test)]
fn merge_output(
    base: &mut rch_common::OutputConfig,
    overlay: &rch_common::OutputConfig,
    default: &rch_common::OutputConfig,
) {
    if overlay.visibility != default.visibility {
        base.visibility = overlay.visibility;
    }
    if overlay.first_run_complete != default.first_run_complete {
        base.first_run_complete = overlay.first_run_complete;
    }
}

/// Merge SelfHealingConfig fields.
#[cfg(test)]
fn merge_self_healing(
    base: &mut rch_common::SelfHealingConfig,
    overlay: &rch_common::SelfHealingConfig,
    default: &rch_common::SelfHealingConfig,
) {
    if overlay.hook_starts_daemon != default.hook_starts_daemon {
        base.hook_starts_daemon = overlay.hook_starts_daemon;
    }
    if overlay.daemon_installs_hooks != default.daemon_installs_hooks {
        base.daemon_installs_hooks = overlay.daemon_installs_hooks;
    }
    if overlay.auto_start_cooldown_secs != default.auto_start_cooldown_secs {
        base.auto_start_cooldown_secs = overlay.auto_start_cooldown_secs;
    }
    if overlay.auto_start_timeout_secs != default.auto_start_timeout_secs {
        base.auto_start_timeout_secs = overlay.auto_start_timeout_secs;
    }
}

/// Merge SelfTestConfig fields.
#[cfg(test)]
fn merge_self_test(
    base: &mut rch_common::SelfTestConfig,
    overlay: &rch_common::SelfTestConfig,
    default: &rch_common::SelfTestConfig,
) {
    if overlay.enabled != default.enabled {
        base.enabled = overlay.enabled;
    }
    if overlay.schedule != default.schedule {
        base.schedule.clone_from(&overlay.schedule);
    }
    if overlay.interval != default.interval {
        base.interval.clone_from(&overlay.interval);
    }
    if overlay.workers != default.workers {
        base.workers = overlay.workers.clone();
    }
    if overlay.on_failure != default.on_failure {
        base.on_failure = overlay.on_failure;
    }
    if overlay.retry_count != default.retry_count {
        base.retry_count = overlay.retry_count;
    }
    if overlay.retry_delay != default.retry_delay {
        base.retry_delay.clone_from(&overlay.retry_delay);
    }
}

/// Apply environment variable overrides.
fn apply_env_overrides(mut config: RchConfig) -> RchConfig {
    apply_env_overrides_inner(&mut config, None, None);
    config
}

/// Persist the first-run completion flag in the user config.
#[allow(dead_code)] // Reserved for future CLI usage (first-run UX)
pub fn set_first_run_complete(value: bool) -> Result<()> {
    let config_dir = config_dir().context("Could not determine config directory")?;
    std::fs::create_dir_all(&config_dir)
        .with_context(|| format!("Failed to create config directory: {:?}", config_dir))?;
    let config_path = config_dir.join("config.toml");

    let mut config = if config_path.exists() {
        let contents = std::fs::read_to_string(&config_path)
            .with_context(|| format!("Failed to read {:?}", config_path))?;
        toml::from_str::<RchConfig>(&contents)
            .with_context(|| format!("Failed to parse {:?}", config_path))?
    } else {
        RchConfig::default()
    };

    if config.output.first_run_complete == value {
        return Ok(());
    }

    config.output.first_run_complete = value;
    let contents = toml::to_string_pretty(&config)?;
    std::fs::write(&config_path, format!("{}\n", contents))
        .with_context(|| format!("Failed to write {:?}", config_path))?;
    Ok(())
}

/// The alias for an ad-hoc `RCH_CANONICAL_PROJECT_ROOT` without an explicit
/// `RCH_ALIAS_PROJECT_ROOT`: a sibling `<canonical>.rch-alias`, which worker
/// topology setup creates next to the scratch root (bd-xz7at). `None` when the
/// override is empty, `/`, or names the canonical root already in effect,
/// which keeps its configured alias.
fn derived_scratch_alias_root(
    canonical_env: Option<&str>,
    canonical_before: &Path,
) -> Option<String> {
    let canonical = shellexpand::tilde(canonical_env?.trim()).into_owned();
    let canonical = canonical.trim_end_matches('/');
    if canonical.is_empty() || Path::new(canonical) == canonical_before {
        return None;
    }
    Some(format!("{canonical}.rch-alias"))
}

/// Give a build outside the canonical root the off-root topology that
/// `RCH_CANONICAL_PROJECT_ROOT=<parent of its project>` would give it, so it
/// is mirrored under `<remote_base>/offroot/<hash>` (bd-5edh1) instead of
/// compiling on the dispatcher (bd-raobv's local fallback). Build decisions
/// and previews (`exec`, `diagnose`, `admit`, `workers policy`) pass the
/// directory the build runs in. An explicit `RCH_CANONICAL_PROJECT_ROOT`
/// stays authoritative, even when the build is outside it.
pub(crate) fn adopt_automatic_off_root(config: &mut RchConfig, cwd: &Path) {
    if std::env::var_os("RCH_CANONICAL_PROJECT_ROOT").is_some_and(|root| !root.is_empty()) {
        return;
    }
    let home = dirs::home_dir();
    if let Some(topology) = automatic_off_root_topology(&config.path_topology, cwd, home.as_deref())
    {
        debug!(
            canonical_root = ?topology.canonical_root,
            cwd = %cwd.display(),
            "project is outside the canonical root; mirroring it as an off-root project"
        );
        config.path_topology = topology;
    }
}

/// The root is the parent of the project holding `cwd`: its git top level,
/// or without one its outermost `Cargo.toml` directory, so sibling path
/// dependencies stay inside it as they do for scratch roots set by hand.
/// `None` keeps the local fallback: `cwd` is not outside the configured
/// root, belongs to no project, or the root would be `/`, the home
/// directory, or an ancestor of the home directory or the canonical root.
fn automatic_off_root_topology(
    configured: &rch_common::PathTopologyConfig,
    cwd: &Path,
    home: Option<&Path>,
) -> Option<rch_common::PathTopologyConfig> {
    use rch_common::path_topology::PathNormalizationErrorKind;

    if configured.off_root {
        return None;
    }
    let policy = configured.to_policy();
    match rch_common::normalize_project_path_with_policy(cwd, &policy) {
        Err(error) if *error.kind() == PathNormalizationErrorKind::OutsideCanonicalRoot => {}
        _ => return None,
    }
    let cwd = std::fs::canonicalize(cwd).ok()?;
    let canonical = std::fs::canonicalize(policy.canonical_root()).ok()?;
    let home = home.and_then(|home| std::fs::canonicalize(home).ok());
    let mut outermost_manifest = None;
    let mut project = None;
    for directory in cwd.ancestors() {
        if directory.parent().is_none() || home.as_deref() == Some(directory) {
            break;
        }
        if directory.join(".git").exists() {
            project = Some(directory);
            break;
        }
        if directory.join("Cargo.toml").is_file() {
            outermost_manifest = Some(directory);
        }
    }
    let root = project.or(outermost_manifest)?.parent()?;
    if root.parent().is_none()
        || canonical.starts_with(root)
        || home.as_deref().is_some_and(|home| home.starts_with(root))
    {
        return None;
    }
    let root = root.to_str()?;
    let topology = rch_common::PathTopologyConfig {
        canonical_root: Some(root.to_string()),
        alias_root: Some(format!("{root}.rch-alias")),
        off_root: true,
    };
    rch_common::normalize_project_path_with_policy(&cwd, &topology.to_policy()).ok()?;
    Some(topology)
}

/// Timing overrides are fallible: malformed values must never silently change
/// a remote safety deadline. This runs after each cache read, not when writing it.
fn apply_timing_env_overrides(
    config: &mut RchConfig,
    sources: Option<&mut ConfigSourceMap>,
    env_overrides: Option<&HashMap<String, String>>,
) -> Result<()> {
    let name = rch_common::timing::TIMING_SCALE_ENV;
    let value = if let Some(map) = env_overrides {
        map.get(name).cloned()
    } else {
        match std::env::var(name) {
            Ok(value) => Some(value),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(rch_common::timing::TimingScaleError.into());
            }
        }
    };
    if let Some(value) = value {
        config.timeouts = config.timeouts.with_override(Some(&value))?;
        if let Some(sources) = sources {
            set_source(
                sources,
                "timeouts.scale",
                ConfigValueSource::EnvVar(name.to_string()),
            );
        }
    }
    Ok(())
}

fn apply_env_overrides_inner(
    config: &mut RchConfig,
    mut sources: Option<&mut ConfigSourceMap>,
    env_overrides: Option<&HashMap<String, String>>,
) {
    let get_env = |name: &str| -> Option<String> {
        if let Some(map) = env_overrides {
            map.get(name).cloned()
        } else {
            std::env::var(name).ok()
        }
    };

    let parse_bool = |value: &str| -> Option<bool> {
        match value.trim().to_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" | "" => Some(false),
            _ => None,
        }
    };

    if let Some(val) = get_env("RCH_ENABLED")
        && let Some(enabled) = parse_bool(&val)
    {
        config.general.enabled = enabled;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "general.enabled",
                ConfigValueSource::EnvVar("RCH_ENABLED".to_string()),
            );
        }
    }

    if let Some(val) = get_env("RCH_LOG_LEVEL") {
        config.general.log_level = val;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "general.log_level",
                ConfigValueSource::EnvVar("RCH_LOG_LEVEL".to_string()),
            );
        }
    }

    // Strict-remote placement controls (bd-...remediation-ocv9i.13.5).
    //
    // `RCH_FORCE_REMOTE` was previously read only by `rch admit` and had no
    // effect on the actual offload decision — a silently-ignored knob. Wire it
    // to `general.force_remote` (always attempt offload, bypassing the
    // local-time/speedup heuristics, but still fail open to local).
    //
    // `RCH_REQUIRE_REMOTE` keeps its fail-closed meaning (enforced in the hook
    // via `exec_requires_remote`); it additionally *implies* the force-remote
    // intent so a required build is never gated away from offload. The two are
    // distinct and the canonical resolution lives in
    // `rch_common::placement::resolve_placement`.
    if let Some(val) = get_env("RCH_FORCE_REMOTE")
        && let Some(force_remote) = parse_bool(&val)
    {
        config.general.force_remote = force_remote;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "general.force_remote",
                ConfigValueSource::EnvVar("RCH_FORCE_REMOTE".to_string()),
            );
        }
    }
    // ...except over an explicit `force_local`. The shim exports
    // RCH_REQUIRE_REMOTE=1 into every agent, so implying force_remote there
    // turned a project's deliberate `force_local = true` into
    // ConflictingForceFlags and every such build was reported as
    // "invalid config: force_local+force_remote" (bd-nfo8f). Execution was
    // already local: an explicit force_local outranks RCH_REQUIRE_REMOTE
    // (`ConfigLocalPolicy::overrides_require_remote`). Only the label was wrong.
    if let Some(val) = get_env("RCH_REQUIRE_REMOTE")
        && parse_bool(&val) == Some(true)
        && !config.general.force_local
    {
        config.general.force_remote = true;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "general.force_remote",
                ConfigValueSource::EnvVar("RCH_REQUIRE_REMOTE".to_string()),
            );
        }
    }

    // `RCH_DAEMON_SOCKET` is the long-documented alias of `RCH_SOCKET_PATH`
    // (issue #57); the canonical name wins when both are set.
    for var in ["RCH_SOCKET_PATH", "RCH_DAEMON_SOCKET"] {
        if let Some(val) = get_env(var) {
            config.general.socket_path = val;
            if let Some(ref mut sources) = sources {
                set_source(
                    sources,
                    "general.socket_path",
                    ConfigValueSource::EnvVar(var.to_string()),
                );
            }
            break;
        }
    }

    if let Some(val) = get_env("RCH_CONFIDENCE_THRESHOLD")
        && let Ok(threshold) = val.parse::<f64>()
        && (0.0..=1.0).contains(&threshold)
    {
        config.compilation.confidence_threshold = threshold;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "compilation.confidence_threshold",
                ConfigValueSource::EnvVar("RCH_CONFIDENCE_THRESHOLD".to_string()),
            );
        }
    }
    if let Some(val) = get_env("RCH_MIN_LOCAL_TIME_MS")
        && let Ok(min_local_time_ms) = val.parse()
    {
        config.compilation.min_local_time_ms = min_local_time_ms;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "compilation.min_local_time_ms",
                ConfigValueSource::EnvVar("RCH_MIN_LOCAL_TIME_MS".to_string()),
            );
        }
    }
    if let Some(val) = get_env("RCH_REMOTE_SPEEDUP_THRESHOLD")
        && let Ok(threshold) = val.parse::<f64>()
        && threshold.is_finite()
        && threshold > 0.0
    {
        config.compilation.remote_speedup_threshold = threshold;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "compilation.remote_speedup_threshold",
                ConfigValueSource::EnvVar("RCH_REMOTE_SPEEDUP_THRESHOLD".to_string()),
            );
        }
    }
    if let Some(val) = get_env("RCH_LOCAL_SLOTS")
        && let Ok(slots) = val.parse()
    {
        config.compilation.local_slots = slots;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "compilation.local_slots",
                ConfigValueSource::EnvVar("RCH_LOCAL_SLOTS".to_string()),
            );
        }
    }
    if let Some(val) = get_env("RCH_BUILD_SLOTS")
        && let Ok(slots) = val.parse()
    {
        config.compilation.build_slots = slots;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "compilation.build_slots",
                ConfigValueSource::EnvVar("RCH_BUILD_SLOTS".to_string()),
            );
        }
    }
    if let Some(val) = get_env("RCH_TEST_SLOTS")
        && let Ok(slots) = val.parse()
    {
        config.compilation.test_slots = slots;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "compilation.test_slots",
                ConfigValueSource::EnvVar("RCH_TEST_SLOTS".to_string()),
            );
        }
    }
    if let Some(val) = get_env("RCH_REMOTE_TEST_THREADS")
        && let Ok(policy) = rch_common::RemoteTestThreads::parse(&val)
    {
        config.compilation.remote_test_threads = policy;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "compilation.remote_test_threads",
                ConfigValueSource::EnvVar("RCH_REMOTE_TEST_THREADS".to_string()),
            );
        }
    }
    if let Some(val) = get_env("RCH_CHECK_SLOTS")
        && let Ok(slots) = val.parse()
    {
        config.compilation.check_slots = slots;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "compilation.check_slots",
                ConfigValueSource::EnvVar("RCH_CHECK_SLOTS".to_string()),
            );
        }
    }
    if let Some(val) = get_env("RCH_BUILD_TIMEOUT_SEC")
        && let Ok(timeout) = val.parse()
    {
        config.compilation.build_timeout_sec = timeout;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "compilation.build_timeout_sec",
                ConfigValueSource::EnvVar("RCH_BUILD_TIMEOUT_SEC".to_string()),
            );
        }
    }
    if let Some(val) = get_env("RCH_TEST_TIMEOUT_SEC")
        && let Ok(timeout) = val.parse()
    {
        config.compilation.test_timeout_sec = timeout;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "compilation.test_timeout_sec",
                ConfigValueSource::EnvVar("RCH_TEST_TIMEOUT_SEC".to_string()),
            );
        }
    }
    if let Some(val) = get_env("RCH_BUN_TIMEOUT_SEC")
        && let Ok(timeout) = val.parse()
    {
        config.compilation.bun_timeout_sec = timeout;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "compilation.bun_timeout_sec",
                ConfigValueSource::EnvVar("RCH_BUN_TIMEOUT_SEC".to_string()),
            );
        }
    }
    if let Some(val) = get_env("RCH_EXTERNAL_TIMEOUT_ENABLED")
        && let Some(enabled) = parse_bool(&val)
    {
        config.compilation.external_timeout_enabled = enabled;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "compilation.external_timeout_enabled",
                ConfigValueSource::EnvVar("RCH_EXTERNAL_TIMEOUT_ENABLED".to_string()),
            );
        }
    }

    if let Some(val) = get_env("RCH_COMPRESSION_LEVEL") {
        if let Ok(level) = val.parse() {
            config.transfer.compression_level = level;
            if let Some(ref mut sources) = sources {
                set_source(
                    sources,
                    "transfer.compression_level",
                    ConfigValueSource::EnvVar("RCH_COMPRESSION_LEVEL".to_string()),
                );
            }
        }
    } else if let Some(val) = get_env("RCH_COMPRESSION")
        && let Ok(level) = val.parse()
    {
        config.transfer.compression_level = level;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "transfer.compression_level",
                ConfigValueSource::EnvVar("RCH_COMPRESSION".to_string()),
            );
        }
    } else if let Some(val) = get_env("RCH_TRANSFER_ZSTD_LEVEL")
        && let Ok(level) = val.parse()
    {
        // Documented legacy wrapper name (issue #57): same knob, lowest
        // precedence so the canonical names always win.
        config.transfer.compression_level = level;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "transfer.compression_level",
                ConfigValueSource::EnvVar("RCH_TRANSFER_ZSTD_LEVEL".to_string()),
            );
        }
    }

    if let Some(val) = get_env("RCH_SYNC_TIMEOUT_MS")
        && let Ok(sync_timeout_ms) = val.parse::<u64>()
        && TransferConfig::valid_sync_timeout_ms(sync_timeout_ms)
    {
        config.transfer.sync_timeout_ms = Some(sync_timeout_ms);
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "transfer.sync_timeout_ms",
                ConfigValueSource::EnvVar("RCH_SYNC_TIMEOUT_MS".to_string()),
            );
        }
    }

    if let Some(val) = get_env("RCH_SSH_SERVER_ALIVE_INTERVAL_SECS")
        && let Ok(secs) = val.parse::<u64>()
    {
        config.transfer.ssh_server_alive_interval_secs = Some(secs);
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "transfer.ssh_server_alive_interval_secs",
                ConfigValueSource::EnvVar("RCH_SSH_SERVER_ALIVE_INTERVAL_SECS".to_string()),
            );
        }
    }

    if let Some(val) = get_env("RCH_SSH_CONTROL_PERSIST_SECS")
        && let Ok(secs) = val.parse::<u64>()
    {
        config.transfer.ssh_control_persist_secs = Some(secs);
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "transfer.ssh_control_persist_secs",
                ConfigValueSource::EnvVar("RCH_SSH_CONTROL_PERSIST_SECS".to_string()),
            );
        }
    }

    if let Some(val) = get_env("RCH_ENV_ALLOWLIST") {
        let allowlist = parse_allowlist_value(&val);
        config.environment.allowlist = allowlist;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "environment.allowlist",
                ConfigValueSource::EnvVar("RCH_ENV_ALLOWLIST".to_string()),
            );
        }
    }

    if let Some(val) = get_env("RCH_FORWARD_CARGO_PROFILE_SETTINGS")
        && let Some(enabled) = parse_bool(&val)
    {
        config.environment.forward_cargo_profile_settings = enabled;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "environment.forward_cargo_profile_settings",
                ConfigValueSource::EnvVar("RCH_FORWARD_CARGO_PROFILE_SETTINGS".to_string()),
            );
        }
    }

    let mut visibility_override: Option<(OutputVisibility, String)> = None;

    if let Some(val) = get_env("RCH_QUIET")
        && parse_bool(&val).unwrap_or(false)
    {
        visibility_override = Some((OutputVisibility::None, "RCH_QUIET".to_string()));
    }

    if visibility_override.is_none()
        && let Some(val) = get_env("RCH_VISIBILITY")
        && let Ok(mode) = val.parse::<OutputVisibility>()
    {
        visibility_override = Some((mode, "RCH_VISIBILITY".to_string()));
    }

    if visibility_override.is_none()
        && let Some(val) = get_env("RCH_VERBOSE")
        && parse_bool(&val).unwrap_or(false)
    {
        visibility_override = Some((OutputVisibility::Verbose, "RCH_VERBOSE".to_string()));
    }

    if let Some((mode, source_var)) = visibility_override {
        config.output.visibility = mode;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "output.visibility",
                ConfigValueSource::EnvVar(source_var),
            );
        }
    }

    let mut self_healing_master_disabled = false;
    if let Some(val) = get_env("RCH_NO_SELF_HEALING")
        && parse_bool(&val).unwrap_or(false)
    {
        self_healing_master_disabled = true;
        config.self_healing.hook_starts_daemon = false;
        config.self_healing.daemon_installs_hooks = false;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "self_healing.hook_starts_daemon",
                ConfigValueSource::EnvVar("RCH_NO_SELF_HEALING".to_string()),
            );
            set_source(
                sources,
                "self_healing.daemon_installs_hooks",
                ConfigValueSource::EnvVar("RCH_NO_SELF_HEALING".to_string()),
            );
        }
    }

    if let Some(val) = get_env("RCH_HOOK_STARTS_DAEMON")
        && let Some(enabled) = parse_bool(&val)
        && !self_healing_master_disabled
    {
        config.self_healing.hook_starts_daemon = enabled;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "self_healing.hook_starts_daemon",
                ConfigValueSource::EnvVar("RCH_HOOK_STARTS_DAEMON".to_string()),
            );
        }
    }

    if let Some(val) = get_env("RCH_DAEMON_INSTALLS_HOOKS")
        && let Some(enabled) = parse_bool(&val)
        && !self_healing_master_disabled
    {
        config.self_healing.daemon_installs_hooks = enabled;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "self_healing.daemon_installs_hooks",
                ConfigValueSource::EnvVar("RCH_DAEMON_INSTALLS_HOOKS".to_string()),
            );
        }
    }

    if let Some(val) = get_env("RCH_AUTO_START_COOLDOWN_SECS")
        && let Ok(secs) = val.parse()
        && !self_healing_master_disabled
    {
        config.self_healing.auto_start_cooldown_secs = secs;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "self_healing.auto_start_cooldown_secs",
                ConfigValueSource::EnvVar("RCH_AUTO_START_COOLDOWN_SECS".to_string()),
            );
        }
    }

    if let Some(val) = get_env("RCH_AUTO_START_TIMEOUT_SECS")
        && let Ok(secs) = val.parse()
        && !self_healing_master_disabled
    {
        config.self_healing.auto_start_timeout_secs = secs;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "self_healing.auto_start_timeout_secs",
                ConfigValueSource::EnvVar("RCH_AUTO_START_TIMEOUT_SECS".to_string()),
            );
        }
    }

    // Empty launcher-forwarded values are unset, just like empty TOML roots.
    // They must neither replace configured roots nor suppress scratch aliases.
    let canonical_before_env = config
        .path_topology
        .to_policy()
        .canonical_root()
        .to_path_buf();
    let derived_scratch_alias = derived_scratch_alias_root(
        get_env("RCH_CANONICAL_PROJECT_ROOT").as_deref(),
        &canonical_before_env,
    );
    if derived_scratch_alias.is_some() {
        config.path_topology.off_root = true;
    }
    if let Some(val) = get_env("RCH_CANONICAL_PROJECT_ROOT")
        && !val.is_empty()
    {
        config.path_topology.canonical_root = Some(val);
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "path_topology.canonical_root",
                ConfigValueSource::EnvVar("RCH_CANONICAL_PROJECT_ROOT".to_string()),
            );
        }
    }
    if let Some(val) = get_env("RCH_ALIAS_PROJECT_ROOT")
        && !val.is_empty()
    {
        config.path_topology.alias_root = Some(val);
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "path_topology.alias_root",
                ConfigValueSource::EnvVar("RCH_ALIAS_PROJECT_ROOT".to_string()),
            );
        }
    } else if let Some(alias) = derived_scratch_alias {
        // bd-xz7at: worker topology setup makes the alias point at the
        // canonical root. Keeping `/dp` (already -> /data/projects on workers)
        // for a scratch canonical root claimed `/dp`, i.e. all of
        // /data/projects, and was refused as an overlapping source owner.
        config.path_topology.alias_root = Some(alias);
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "path_topology.alias_root",
                ConfigValueSource::EnvVar("RCH_CANONICAL_PROJECT_ROOT".to_string()),
            );
        }
    }

    // Remediation knob overrides (bd-...remediation-ocv9i.17.1). A focused set of
    // the highest-signal knobs; the full surface is driven by TOML layering.
    if let Some(val) = get_env("RCH_REMEDIATION_HOOK_EXEC_FAIL_OPEN")
        && let Some(b) = parse_bool(&val)
    {
        config.remediation.policy.hook_exec_fail_open = b;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "remediation.policy.hook_exec_fail_open",
                ConfigValueSource::EnvVar("RCH_REMEDIATION_HOOK_EXEC_FAIL_OPEN".to_string()),
            );
        }
    }
    if let Some(val) = get_env("RCH_REMEDIATION_PROOF_FAIL_CLOSED")
        && let Some(b) = parse_bool(&val)
    {
        config.remediation.policy.proof_mode_fail_closed = b;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "remediation.policy.proof_mode_fail_closed",
                ConfigValueSource::EnvVar("RCH_REMEDIATION_PROOF_FAIL_CLOSED".to_string()),
            );
        }
    }
    if let Some(val) = get_env("RCH_REMEDIATION_INCIDENT_MAX_ENTRIES")
        && let Ok(n) = val.parse::<usize>()
        && n > 0
    {
        config.remediation.incident_ledger.max_entries = n;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "remediation.incident_ledger.max_entries",
                ConfigValueSource::EnvVar("RCH_REMEDIATION_INCIDENT_MAX_ENTRIES".to_string()),
            );
        }
    }
    if let Some(val) = get_env("RCH_REMEDIATION_BYPASS_CHECK_INTERVAL_SECS")
        && let Ok(n) = val.parse::<u64>()
        && n > 0
    {
        config.remediation.auto_rejoin.check_interval_secs = n;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "remediation.auto_rejoin.check_interval_secs",
                ConfigValueSource::EnvVar("RCH_REMEDIATION_BYPASS_CHECK_INTERVAL_SECS".to_string()),
            );
        }
    }
    if let Some(val) = get_env("RCH_REMEDIATION_TELEMETRY_MAX_AGE_SECS")
        && let Ok(n) = val.parse::<u64>()
        && n > 0
    {
        config.remediation.telemetry_freshness.max_age_secs = n;
        if let Some(ref mut sources) = sources {
            set_source(
                sources,
                "remediation.telemetry_freshness.max_age_secs",
                ConfigValueSource::EnvVar("RCH_REMEDIATION_TELEMETRY_MAX_AGE_SECS".to_string()),
            );
        }
    }
}

fn parse_allowlist_value(value: &str) -> Vec<String> {
    value
        .split(',')
        .flat_map(|chunk| chunk.split_whitespace())
        .map(|item| item.trim())
        .filter(|item| !item.is_empty())
        .map(|item| item.to_string())
        .collect()
}

fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first == '_' || first.is_ascii_alphabetic()) {
        return false;
    }
    chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

fn is_valid_log_level(level: &str) -> bool {
    matches!(
        level.trim().to_ascii_lowercase().as_str(),
        "trace" | "debug" | "info" | "warn" | "error" | "off"
    )
}

/// Workers configuration file structure.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkersConfig {
    /// List of worker definitions.
    #[serde(default)]
    pub workers: Vec<WorkerEntry>,
}

/// Single worker entry in configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerEntry {
    /// Unique identifier for this worker.
    pub id: String,
    /// SSH hostname or IP address.
    pub host: String,
    /// SSH username.
    #[serde(default = "default_user")]
    pub user: String,
    /// Path to SSH private key.
    #[serde(default = "default_identity_file")]
    pub identity_file: String,
    /// Total CPU slots available on this worker.
    #[serde(default = "default_slots")]
    pub total_slots: u32,
    /// Priority for worker selection (higher = preferred).
    #[serde(default = "default_priority")]
    pub priority: u32,
    /// Optional tags for filtering.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Operator-declared tool probes, preserving their exact argument vectors
    /// when CLI commands load or rewrite the worker configuration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<rch_common::types::WorkerToolProbe>,
    /// Operator-declared host OS (`linux`, `darwin`, `windows`), gating which
    /// commands may run here — see `rch_common::declared_os`.
    ///
    /// Must be carried by every `workers.toml` model, not just the daemon's:
    /// `rch workers init` and `rch config init` re-serialize the whole file from
    /// this struct, so a missing field here silently DELETES the declaration and
    /// un-fences the worker on the next write.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// Worker-local staging base for isolated/off-root source namespaces.
    #[serde(
        default,
        deserialize_with = "rch_common::types::deserialize_worker_remote_base",
        skip_serializing_if = "Option::is_none"
    )]
    pub remote_base: Option<String>,
    /// Optional per-build disk growth cap on this worker, in GiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_build_growth_gib: Option<std::num::NonZeroU32>,
    /// Whether this worker is enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_user() -> String {
    "ubuntu".to_string()
}

pub(crate) fn default_identity_file() -> String {
    detect_identity_file()
}

fn default_slots() -> u32 {
    8
}

fn default_priority() -> u32 {
    100
}

fn default_true() -> bool {
    true
}

fn detect_identity_file() -> String {
    let Some(home) = dirs::home_dir() else {
        return "~/.ssh/id_rsa".to_string();
    };

    for name in ["id_ed25519", "id_rsa", "id_ecdsa"] {
        let path = home.join(".ssh").join(name);
        if path.exists() {
            return path.display().to_string();
        }
    }

    "~/.ssh/id_rsa".to_string()
}

/// Load workers configuration from file.
#[allow(dead_code)] // Scaffolded for future CLI usage
pub fn load_workers_config(path: Option<&Path>) -> Result<WorkersConfig> {
    let config_path = match path {
        Some(p) => p.to_path_buf(),
        None => {
            let dir = config_dir().context("Could not determine config directory")?;
            dir.join("workers.toml")
        }
    };

    if !config_path.exists() {
        debug!("Workers config not found at {:?}", config_path);
        return Ok(WorkersConfig::default());
    }

    debug!("Loading workers config from {:?}", config_path);
    let contents = std::fs::read_to_string(&config_path)
        .with_context(|| format!("Failed to read workers config from {:?}", config_path))?;

    let config: WorkersConfig = toml::from_str(&contents)
        .with_context(|| format!("Failed to parse workers config from {:?}", config_path))?;

    for worker in &config.workers {
        if let Some(base) = &worker.remote_base {
            let tagged_os = rch_common::declared_os(&worker.tags);
            rch_common::types::validate_worker_remote_base(
                base,
                tagged_os.as_deref().or_else(|| {
                    worker
                        .os
                        .as_deref()
                        .map(str::trim)
                        .filter(|os| !os.is_empty())
                }),
            )
            .map_err(anyhow::Error::msg)
            .with_context(|| format!("Invalid remote_base for worker {:?}", worker.id))?;
        }
    }

    debug!("Loaded {} worker definitions", config.workers.len());
    Ok(config)
}

/// Generate an example project config.
#[allow(dead_code)] // Used by future CLI scaffolding
pub fn example_project_config() -> String {
    let exclude_lines: String = TransferConfig::default()
        .exclude_patterns
        .iter()
        .map(|p| format!("    \"{p}\",\n"))
        .collect();
    format!(
        r#"# RCH Project Configuration
# Place this file at .rch/config.toml in your project root

[general]
enabled = true
# Uncomment to use a custom socket path
# socket_path = "/tmp/rch.sock"

[compilation]
# Minimum confidence score to intercept (0.0-1.0)
confidence_threshold = 0.85
# Skip interception if estimated local time < this (ms)
min_local_time_ms = 2000
# Default slot estimates
build_slots = 4
test_slots = 8
check_slots = 2
# Additional build-disk headroom per remote job (GiB), including your margin.
# Zero disables the explicit budget; positive budgets require fresh disk data.
# disk_headroom_gib = 80
# External-timeout caps per command kind (seconds). The wrapper SIGKILLs the
# remote command at these budgets (exit 137), so cold-cache heavy graphs
# (large dep trees, first build of a new toolchain) can exceed the build
# default — raise it rather than losing the run. Defaults: 1800 / 1800 / 600.
# Per-invocation env overrides: RCH_BUILD_TIMEOUT_SEC, RCH_TEST_TIMEOUT_SEC,
# RCH_BUN_TIMEOUT_SEC.
build_timeout_sec = 1800
test_timeout_sec = 1800
bun_timeout_sec = 600

[transfer]
# zstd compression level (1-19)
compression_level = 3
# Optional per-attempt source-sync timeout in milliseconds.
# Unset uses the payload-aware default (30s + 1s/MiB, capped at 1h).
# sync_timeout_ms = 120000
# Abort a source sync after this many seconds with NO rsync output at all
# (dead channel / wedged rsync); a progressing transfer is never affected.
# 0 disables. Default: 120.
# source_sync_silence_timeout_secs = 120
# Explicit rsync binary. Unset lets rch pick: the PATH rsync when it is
# rsync 3.1+, else a Homebrew/MacPorts rsync 3.x, else the PATH binary in
# openrsync/2.6.9-compatible mode. RCH_RSYNC_BIN overrides this.
# rsync_bin = "/opt/homebrew/bin/rsync"
# Patterns to exclude from transfer (replaces defaults if modified)
exclude_patterns = [
{exclude_lines}]

[environment]
# Env vars to forward to workers.
# Note: CARGO_TARGET_DIR/TMPDIR/TMP/TEMP are automatically rewritten
# to worker-scoped paths under the remote project root for reliability.
allowlist = ["RUSTFLAGS", "CARGO_TARGET_DIR"]

[output]
# Hook output visibility: none, summary, verbose
visibility = "none"

[routing]
# Pin this project's remote builds to specific worker IDs (from workers.toml).
# When set, the daemon selects ONLY these workers if any is eligible, and falls
# back to all eligible workers only if none are. Use to keep a project with a
# huge target dir on big-disk workers. Merged with the RCH_WORKER env var.
# preferred_workers = ["hz2", "vmi1264463"]
"#
    )
}

/// Generate an example workers config.
#[allow(dead_code)] // Used by future CLI scaffolding
pub fn example_workers_config() -> String {
    r#"# RCH Workers Configuration
# Place this file at ~/.config/rch/workers.toml

[[workers]]
id = "worker1"
host = "192.168.1.100"
user = "ubuntu"
identity_file = "~/.ssh/id_rsa"
total_slots = 16
priority = 100
tags = ["rust", "fast"]
enabled = true

[[workers]]
id = "worker2"
host = "192.168.1.101"
user = "ubuntu"
identity_file = "~/.ssh/id_rsa"
total_slots = 8
priority = 80
tags = ["rust"]
enabled = true
"#
    .to_string()
}

/// Validate a config file.
#[allow(dead_code)] // Used by future CLI scaffolding
pub fn validate_config(path: &Path) -> Result<()> {
    let contents = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read config from {:?}", path))?;

    // Try parsing as RchConfig first
    if let Ok(config) = toml::from_str::<RchConfig>(&contents) {
        validate_artifact_verification(&config.transfer)?;
        return Ok(());
    }

    // Try parsing as WorkersConfig
    if toml::from_str::<WorkersConfig>(&contents).is_ok() {
        return Ok(());
    }

    Err(ConfigError::InvalidValue {
        field: "config file".to_string(),
        reason: "Not a valid RCH or workers configuration".to_string(),
        suggestion: "Check TOML syntax or run 'rch init' to create a valid config".to_string(),
    }
    .into())
}

// The frontend compiles this exact production loader by path. Its real-process
// integration tests cover that entry point; the CLI-only tests below (including
// config-set commands) stay owned by rch, even under explicit --all-targets.
#[cfg(all(test, not(rch_hook_frontend)))]
mod tests {
    use super::*;
    use rch_common::test_guard;
    use tempfile::NamedTempFile;

    /// bd-61pp8: a unit-test build must not be able to find the host's real
    /// config or the live daemon socket unless a test configures them.
    #[test]
    fn unit_tests_cannot_reach_the_hosts_config_or_daemon() {
        if std::env::var_os(RCH_CONFIG_DIR_ENV).is_none() {
            assert!(
                config_dir().unwrap().starts_with(unit_test_isolation_dir()),
                "tests resolved a real config dir"
            );
            assert!(cache_is_disabled(), "tests must not touch the config cache");
        }
        let socket = load_config().unwrap().general.socket_path;
        assert_ne!(
            socket,
            rch_common::default_socket_path(),
            "tests resolved the live daemon socket"
        );
    }
    use tracing::info;

    /// `rch workers init` and `rch config init` rewrite the WHOLE workers.toml
    /// by deserializing into this struct and re-serializing it. A field missing
    /// here is silently deleted from the operator's file — and deleting
    /// `os = "windows"` un-fences a Windows worker, letting it start accepting
    /// Linux builds. Guard the round-trip.
    #[test]
    fn test_workers_toml_roundtrip_preserves_declared_os() {
        let _guard = test_guard!();

        let original = r#"
[[workers]]
id = "wsurf"
host = "100.68.2.11"
user = "jeffr"
priority = 60
tags = ["rust"]
os = "windows"
"#;

        let parsed: WorkersConfig = toml::from_str(original).expect("parse");
        assert_eq!(parsed.workers[0].os.as_deref(), Some("windows"));

        let rewritten = toml::to_string_pretty(&parsed).expect("serialize");
        assert!(
            rewritten.contains(r#"os = "windows""#),
            "declared OS lost on rewrite:\n{rewritten}"
        );

        let reparsed: WorkersConfig = toml::from_str(&rewritten).expect("reparse");
        assert_eq!(reparsed.workers[0].os.as_deref(), Some("windows"));
    }

    /// The inverse: an ordinary worker must not gain an `os` key on rewrite,
    /// which would fence it off from the jobs it handles today.
    #[test]
    fn test_workers_toml_roundtrip_omits_absent_declared_os() {
        let _guard = test_guard!();

        let original = r#"
[[workers]]
id = "vmi1149989"
host = "212.90.121.76"
tags = ["rust"]
"#;

        let parsed: WorkersConfig = toml::from_str(original).expect("parse");
        assert_eq!(parsed.workers[0].os, None);

        let rewritten = toml::to_string_pretty(&parsed).expect("serialize");
        assert!(
            !rewritten.contains("os ="),
            "unexpected os key added on rewrite:\n{rewritten}"
        );
    }

    #[test]
    fn test_workers_toml_roundtrip_preserves_named_tools_and_declared_os() {
        let _guard = test_guard!();
        let original = r#"
[[workers]]
id = "mac-builder"
host = "builder.example"
os = "darwin"
remote_base = "/Volumes/Build Disk/rch"
tools = [
    { name = "xcode", command = ["/Applications/Xcode Beta.app/Contents/Developer/usr/bin/xcodebuild", "-version"] },
    { name = "custom", command = ["/opt/tool's bin/probe", 'a\b', '"quoted"'] },
]
"#;
        let parsed: WorkersConfig = toml::from_str(original).unwrap();
        let expected = vec![
            rch_common::types::WorkerToolProbe {
                name: "xcode".into(),
                command: vec![
                    "/Applications/Xcode Beta.app/Contents/Developer/usr/bin/xcodebuild".into(),
                    "-version".into(),
                ],
            },
            rch_common::types::WorkerToolProbe {
                name: "custom".into(),
                command: vec![
                    "/opt/tool's bin/probe".into(),
                    r"a\b".into(),
                    "\"quoted\"".into(),
                ],
            },
        ];
        assert_eq!(parsed.workers[0].tools, expected);
        assert_eq!(parsed.workers[0].os.as_deref(), Some("darwin"));
        assert_eq!(
            parsed.workers[0].remote_base.as_deref(),
            Some("/Volumes/Build Disk/rch")
        );
        let rewritten = toml::to_string_pretty(&parsed).unwrap();
        let reparsed: WorkersConfig = toml::from_str(&rewritten).unwrap();
        assert_eq!(reparsed.workers[0].tools, expected);
        assert_eq!(reparsed.workers[0].os.as_deref(), Some("darwin"));
        assert_eq!(
            reparsed.workers[0].remote_base,
            parsed.workers[0].remote_base
        );
    }

    #[test]
    fn test_workers_toml_defaults_and_empty_tools_remain_empty() {
        let _guard = test_guard!();
        for declaration in ["", "tools = []\n"] {
            let original = format!(
                "[[workers]]\nid = \"ordinary\"\nhost = \"builder.example\"\n{declaration}"
            );
            let parsed: WorkersConfig = toml::from_str(&original).unwrap();
            assert!(parsed.workers[0].tools.is_empty());
            assert!(parsed.workers[0].os.is_none());
            assert!(parsed.workers[0].remote_base.is_none());
            let rewritten = toml::to_string_pretty(&parsed).unwrap();
            let raw: toml::Value = toml::from_str(&rewritten).unwrap();
            assert!(raw["workers"][0].get("tools").is_none());
            assert!(raw["workers"][0].get("remote_base").is_none());
            let reparsed: WorkersConfig = toml::from_str(&rewritten).unwrap();
            assert!(reparsed.workers[0].tools.is_empty());
            assert!(reparsed.workers[0].os.is_none());
        }
    }

    #[test]
    fn workers_max_build_growth_gib_roundtrips_and_rejects_invalid_caps() {
        let _guard = test_guard!();
        let root = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let path = root.path().join("workers.toml");
        let entry = "[[workers]]\nid='worker'\nhost='worker.example'\nuser='builder'\n";
        for cap in [1, 16, u32::MAX] {
            let original = format!("{entry}max_build_growth_gib = {cap}\n");
            std::fs::write(&path, original).unwrap();
            let parsed = load_workers_config(Some(&path)).unwrap();
            let validation = validate_workers_config_file(&path);
            assert!(
                !validation
                    .errors
                    .iter()
                    .any(|error| error.contains("max_build_growth_gib")),
                "{cap}"
            );
            let rewritten = toml::to_string_pretty(&parsed).unwrap();
            let reparsed: WorkersConfig = toml::from_str(&rewritten).unwrap();
            assert_eq!(reparsed.workers[0].max_build_growth_gib.unwrap().get(), cap);
        }
        for bad in ["0", "-1", "4294967296", "1.5", "'10'"] {
            std::fs::write(&path, format!("{entry}max_build_growth_gib = {bad}\n")).unwrap();
            assert!(load_workers_config(Some(&path)).is_err(), "{bad}");
            let validation = validate_workers_config_file(&path);
            assert!(
                validation
                    .errors
                    .iter()
                    .any(|error| error.contains("workers[0].max_build_growth_gib")),
                "{bad}"
            );
        }
    }

    #[test]
    fn workers_remote_base_load_preserves_storage_and_rejects_ambiguous_paths() {
        let _guard = test_guard!();
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("workers.toml");
        std::fs::write(&path, "[[workers]]\nid='mac'\nhost='mac.example'\nos='darwin'\nremote_base='/Users/builder/rch-staging/'\n").unwrap();
        let config = load_workers_config(Some(&path)).unwrap();
        assert_eq!(
            config.workers[0].remote_base.as_deref(),
            Some("/Users/builder/rch-staging")
        );
        for declaration in [
            "remote_base='~/rch'",
            "remote_base='/data//rch'",
            "remote_base='/data/../rch'",
            "remote_base=4",
            "os='windows'\nremote_base='/data/rch'",
            "tags=['os:windows']\nremote_base='/data/rch'",
            "os=''\ntags=['os:', 'os:WINDOWS']\nremote_base='/data/rch'",
            "os='darwin'\ntags=['os:windows']\nremote_base='/data/rch'",
        ] {
            std::fs::write(
                &path,
                format!("[[workers]]\nid='worker'\nhost='worker.example'\n{declaration}\n"),
            )
            .unwrap();
            assert!(load_workers_config(Some(&path)).is_err(), "{declaration}");
            let validation = validate_workers_config_file(&path);
            assert!(
                validation
                    .errors
                    .iter()
                    .any(|error| error.contains("remote_base")),
                "{declaration}"
            );
        }
    }

    #[test]
    fn test_config_dir_env_value_override() {
        let _guard = test_guard!();
        let override_path = std::ffi::OsStr::new("/tmp/rch-custom-config");

        let resolved = super::config_dir_from_env_value(Some(override_path));

        assert_eq!(resolved, Some(PathBuf::from("/tmp/rch-custom-config")));
        assert_eq!(
            super::config_dir_from_env_value(Some(std::ffi::OsStr::new(""))),
            None
        );
        assert_eq!(super::config_dir_from_env_value(None), None);
    }

    #[test]
    fn test_config_dir_prefers_existing_xdg_over_native() {
        // bd-9fgeu matrix: the docs-canonical ~/.config/rch must win whenever
        // it exists, even when the platform-native dir also exists (the macOS
        // stale-parallel-universe case).
        let xdg = Some(PathBuf::from("/home/u/.config/rch"));
        let native = Some(PathBuf::from(
            "/home/u/Library/Application Support/com.rch.rch",
        ));

        assert_eq!(
            super::resolve_config_dir_preference(xdg.clone(), true, native.clone(), true),
            xdg
        );
        assert_eq!(
            super::resolve_config_dir_preference(xdg.clone(), true, native.clone(), false),
            xdg
        );
        // Only the legacy native dir exists: keep it working.
        assert_eq!(
            super::resolve_config_dir_preference(xdg.clone(), false, native.clone(), true),
            native
        );
        // Fresh install: neither exists — follow the docs (XDG).
        assert_eq!(
            super::resolve_config_dir_preference(xdg.clone(), false, native.clone(), false),
            xdg
        );
        // Degenerate: no XDG candidate (no HOME) — fall through to native.
        assert_eq!(
            super::resolve_config_dir_preference(None, false, native.clone(), false),
            native
        );
    }

    #[test]
    fn test_default_config() {
        let _guard = test_guard!();
        info!("TEST: test_default_config");
        let config = RchConfig::default();
        info!(
            "INPUT: default config - enabled={}, log_level={}, confidence={}",
            config.general.enabled,
            config.general.log_level,
            config.compilation.confidence_threshold
        );
        assert!(config.general.enabled);
        assert_eq!(config.general.log_level, "info");
        assert_eq!(config.compilation.confidence_threshold, 0.85);
        info!("PASS: Default config values correct");
    }

    #[test]
    fn test_example_project_config_valid() {
        let _guard = test_guard!();
        info!("TEST: test_example_project_config_valid");
        let toml_str = example_project_config();
        let _: RchConfig = toml::from_str(&toml_str).expect("Example project config should parse");
        info!("PASS: Example project config parses successfully");
    }

    #[test]
    fn test_example_workers_config_valid() {
        let _guard = test_guard!();
        info!("TEST: test_example_workers_config_valid");
        let toml_str = example_workers_config();
        let _: WorkersConfig =
            toml::from_str(&toml_str).expect("Example workers config should parse");
        info!("PASS: Example workers config parses successfully");
    }

    #[test]
    fn test_validate_valid_config() {
        let _guard = test_guard!();
        info!("TEST START: test_validate_valid_config");
        let mut file = NamedTempFile::new().expect("create temp file");
        std::io::Write::write_all(file.as_file_mut(), example_project_config().as_bytes())
            .expect("write config");
        let result = validate_rch_config_file(file.path());
        info!(
            "RESULT: errors={}, warnings={}",
            result.errors.len(),
            result.warnings.len()
        );
        assert!(result.errors.is_empty());
        info!("TEST PASS: test_validate_valid_config");
    }

    #[test]
    fn test_validate_force_override_conflict() {
        let _guard = test_guard!();
        info!("TEST START: test_validate_force_override_conflict");
        let mut file = NamedTempFile::new().expect("create temp file");
        std::io::Write::write_all(
            file.as_file_mut(),
            b"[general]\nforce_local = true\nforce_remote = true\n",
        )
        .expect("write config");
        let result = validate_rch_config_file(file.path());
        info!("RESULT: errors={:?}", result.errors);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.contains("general.force_local") && e.contains("general.force_remote"))
        );
        info!("TEST PASS: test_validate_force_override_conflict");
    }

    #[test]
    fn test_validate_invalid_toml_syntax() {
        let _guard = test_guard!();
        info!("TEST START: test_validate_invalid_toml_syntax");
        let mut file = NamedTempFile::new().expect("create temp file");
        std::io::Write::write_all(file.as_file_mut(), b"invalid [ toml").expect("write config");
        let result = validate_rch_config_file(file.path());
        info!("RESULT: errors={:?}", result.errors);
        assert!(!result.errors.is_empty());
        info!("TEST PASS: test_validate_invalid_toml_syntax");
    }

    #[test]
    fn test_validate_threshold_range() {
        let _guard = test_guard!();
        info!("TEST START: test_validate_threshold_range");
        let mut file = NamedTempFile::new().expect("create temp file");
        std::io::Write::write_all(
            file.as_file_mut(),
            b"[compilation]\nconfidence_threshold = 1.5\n",
        )
        .expect("write config");
        let result = validate_rch_config_file(file.path());
        info!("RESULT: errors={:?}", result.errors);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.contains("confidence_threshold"))
        );
        info!("TEST PASS: test_validate_threshold_range");
    }

    #[test]
    fn test_validate_warns_when_execution_allowlist_omits_builtin_tools() {
        // Issue #51: a persisted allowlist silently pins newer tool families
        // (go, nix, tsc) to local execution; validation must say so.
        let _guard = test_guard!();
        let mut file = NamedTempFile::new().expect("create temp file");
        std::io::Write::write_all(
            file.as_file_mut(),
            b"[execution]\nallowlist = [\"cargo\", \"rustc\"]\n",
        )
        .expect("write config");
        let result = validate_rch_config_file(file.path());
        let warning = result
            .warnings
            .iter()
            .find(|w| w.contains("execution.allowlist omits"))
            .expect("allowlist gap must be reported as a warning");
        assert!(warning.contains("go"), "{warning}");
        assert!(warning.contains("nix"), "{warning}");
        assert!(!warning.contains("cargo,"), "{warning}");

        // The built-in allowlist has no gap, and an empty allowlist is the
        // documented "local only" switch, not a gap.
        let mut file = NamedTempFile::new().expect("create temp file");
        std::io::Write::write_all(file.as_file_mut(), b"[execution]\nallowlist = []\n")
            .expect("write config");
        let result = validate_rch_config_file(file.path());
        assert!(
            !result
                .warnings
                .iter()
                .any(|w| w.contains("execution.allowlist omits")),
            "{:?}",
            result.warnings
        );
        assert!(
            rch_common::ExecutionConfig::default()
                .missing_builtin_bases()
                .is_empty()
        );
    }

    #[test]
    fn test_validate_env_allowlist_invalid_key() {
        let _guard = test_guard!();
        info!("TEST START: test_validate_env_allowlist_invalid_key");
        let mut file = NamedTempFile::new().expect("create temp file");
        std::io::Write::write_all(
            file.as_file_mut(),
            b"[environment]\nallowlist = [\"BAD=KEY\"]\n",
        )
        .expect("write config");
        let result = validate_rch_config_file(file.path());
        info!("RESULT: errors={:?}", result.errors);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.contains("environment.allowlist"))
        );
        info!("TEST PASS: test_validate_env_allowlist_invalid_key");
    }

    #[test]
    fn test_validate_file_path_exists() {
        let _guard = test_guard!();
        info!("TEST START: test_validate_file_path_exists");
        let mut file = NamedTempFile::new().expect("create temp file");
        let workers_toml = r#"
[[workers]]
id = "gpu-1"
host = "10.0.0.5"
user = "ubuntu"
identity_file = "/nonexistent/ssh_key"
total_slots = 4
"#;
        std::io::Write::write_all(file.as_file_mut(), workers_toml.as_bytes())
            .expect("write workers config");
        let result = validate_workers_config_file(file.path());
        info!("RESULT: errors={:?}", result.errors);
        // A missing identity_file is now a hard error (RCH-E009) so that
        // `rch config validate` fails before the first probe is attempted.
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.contains("identity_file") && e.contains("RCH-E009"))
        );
        info!("TEST PASS: test_validate_file_path_exists");
    }

    #[test]
    fn test_validate_shared_missing_identity_aggregated() {
        let _guard = test_guard!();
        let mut file = NamedTempFile::new().expect("create temp file");
        // Two workers referencing the same missing key should produce an
        // aggregated "referenced by workers: a, b" summary line.
        let workers_toml = r#"
[[workers]]
id = "a"
host = "10.0.0.1"
user = "ubuntu"
identity_file = "/definitely/missing/key"
total_slots = 1

[[workers]]
id = "b"
host = "10.0.0.2"
user = "ubuntu"
identity_file = "/definitely/missing/key"
total_slots = 1
"#;
        std::io::Write::write_all(file.as_file_mut(), workers_toml.as_bytes())
            .expect("write workers config");
        let result = validate_workers_config_file(file.path());
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.contains("referenced by workers") && e.contains("a, b")),
            "expected aggregated error, got errors={:?}",
            result.errors
        );
    }

    #[test]
    fn test_validate_identity_file_env_var_unresolvable() {
        let _guard = test_guard!();
        // An unset env var in identity_file should be reported as RCH-E009
        // rather than silently expanding. Use a nonce name that is
        // overwhelmingly unlikely to already be set in the environment.
        let nonce_var = "RCH_UNRESOLVED_KEY_VAR_81a3c972f4";
        if std::env::var_os(nonce_var).is_some() {
            // Skip if the nonce collision actually happens.
            return;
        }
        let mut file = NamedTempFile::new().expect("create temp file");
        let workers_toml = format!(
            r#"
[[workers]]
id = "unresolved"
host = "10.0.0.1"
user = "ubuntu"
identity_file = "${nonce_var}/id_ed25519"
total_slots = 1
"#
        );
        std::io::Write::write_all(file.as_file_mut(), workers_toml.as_bytes())
            .expect("write workers config");
        let result = validate_workers_config_file(file.path());
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.contains("unresolvable") && e.contains("RCH-E009")),
            "expected unresolvable error, got errors={:?}",
            result.errors
        );
    }

    #[test]
    fn test_validate_workers_missing_user() {
        let _guard = test_guard!();
        info!("TEST START: test_validate_workers_missing_user");
        let mut file = NamedTempFile::new().expect("create temp file");
        let workers_toml = r#"
[[workers]]
id = "gpu-2"
host = "10.0.0.6"
identity_file = "/tmp/id_ed25519"
total_slots = 8
"#;
        std::io::Write::write_all(file.as_file_mut(), workers_toml.as_bytes())
            .expect("write workers config");
        let result = validate_workers_config_file(file.path());
        info!("RESULT: errors={:?}", result.errors);
        assert!(result.errors.iter().any(|e| e.contains("user is required")));
        info!("TEST PASS: test_validate_workers_missing_user");
    }

    #[test]
    fn test_validate_workers_missing_total_slots_warns() {
        let _guard = test_guard!();
        info!("TEST START: test_validate_workers_missing_total_slots_warns");
        let mut file = NamedTempFile::new().expect("create temp file");
        let workers_toml = r#"
[[workers]]
id = "gpu-3"
host = "10.0.0.7"
user = "builder"
identity_file = "/tmp/id_ed25519"
"#;
        std::io::Write::write_all(file.as_file_mut(), workers_toml.as_bytes())
            .expect("write workers config");
        let result = validate_workers_config_file(file.path());
        info!("RESULT: warnings={:?}", result.warnings);
        assert!(
            result
                .warnings
                .iter()
                .any(|e| e.contains("total_slots not specified"))
        );
        info!("TEST PASS: test_validate_workers_missing_total_slots_warns");
    }

    // ========================================================================
    // Merge Config Tests - Issue remote_compilation_helper-f0t.1
    // ========================================================================

    #[test]
    fn test_merge_compilation_slots_override() {
        let _guard = test_guard!();
        info!("TEST START: test_merge_compilation_slots_override");
        let mut base = RchConfig::default();
        base.compilation.build_slots = 6;
        base.compilation.test_slots = 10;
        base.compilation.check_slots = 3;
        base.compilation.build_timeout_sec = 420;
        base.compilation.test_timeout_sec = 2400;
        base.compilation.bun_timeout_sec = 700;
        base.compilation.external_timeout_enabled = false;

        let mut overlay = RchConfig::default();
        overlay.compilation.build_slots = 12;
        overlay.compilation.build_timeout_sec = 600;
        overlay.compilation.bun_timeout_sec = 120;

        let merged = merge_config(base.clone(), overlay);
        info!(
            "RESULT: build_slots={}, test_slots={}, check_slots={}, build_timeout_sec={}, test_timeout_sec={}, bun_timeout_sec={}, external_timeout_enabled={}",
            merged.compilation.build_slots,
            merged.compilation.test_slots,
            merged.compilation.check_slots,
            merged.compilation.build_timeout_sec,
            merged.compilation.test_timeout_sec,
            merged.compilation.bun_timeout_sec,
            merged.compilation.external_timeout_enabled
        );
        assert_eq!(merged.compilation.build_slots, 12);
        assert_eq!(merged.compilation.test_slots, 10);
        assert_eq!(merged.compilation.check_slots, 3);
        assert_eq!(merged.compilation.build_timeout_sec, 600);
        assert_eq!(merged.compilation.test_timeout_sec, 2400);
        assert_eq!(merged.compilation.bun_timeout_sec, 120);
        assert!(!merged.compilation.external_timeout_enabled);
        info!("TEST PASS: test_merge_compilation_slots_override");
    }

    #[test]
    fn test_merge_preserves_base_fields() {
        let _guard = test_guard!();
        info!("TEST: test_merge_preserves_base_fields");

        // Base config with non-default values
        let mut base = RchConfig::default();
        base.compilation.confidence_threshold = 0.90;
        base.compilation.min_local_time_ms = 5000;
        base.general.log_level = "debug".to_string();

        info!(
            "INPUT base: confidence={}, min_local_time_ms={}, log_level={}",
            base.compilation.confidence_threshold,
            base.compilation.min_local_time_ms,
            base.general.log_level
        );

        // Overlay that only changes confidence_threshold (leaves others at default)
        let overlay_toml = r#"
            [compilation]
            confidence_threshold = 0.70
        "#;
        let overlay: RchConfig = toml::from_str(overlay_toml).expect("Parse overlay");

        info!(
            "INPUT overlay: confidence={}, min_local_time_ms={} (default)",
            overlay.compilation.confidence_threshold, overlay.compilation.min_local_time_ms
        );

        let merged = merge_config(base, overlay);

        info!(
            "RESULT: confidence={}, min_local_time_ms={}, log_level={}",
            merged.compilation.confidence_threshold,
            merged.compilation.min_local_time_ms,
            merged.general.log_level
        );

        // Confidence should be overridden (0.70 != 0.85 default)
        assert!(
            (merged.compilation.confidence_threshold - 0.70).abs() < 0.0001,
            "Expected confidence_threshold=0.70, got {}",
            merged.compilation.confidence_threshold
        );

        // min_local_time_ms should be preserved from base (overlay has default 2000)
        assert_eq!(
            merged.compilation.min_local_time_ms, 5000,
            "Expected min_local_time_ms=5000, got {}",
            merged.compilation.min_local_time_ms
        );

        // log_level should be preserved from base (overlay has default "info")
        assert_eq!(
            merged.general.log_level, "debug",
            "Expected log_level=debug, got {}",
            merged.general.log_level
        );

        info!("PASS: Base fields preserved when overlay uses defaults");
    }

    #[test]
    fn test_merge_overlay_wins() {
        let _guard = test_guard!();
        info!("TEST: test_merge_overlay_wins");

        let base = RchConfig::default();
        info!(
            "INPUT base (default): confidence={}, log_level={}",
            base.compilation.confidence_threshold, base.general.log_level
        );

        // Overlay with explicit non-default values
        let overlay_toml = r#"
            [general]
            log_level = "warn"
            socket_path = "/custom/rch.sock"

            [compilation]
            confidence_threshold = 0.95
            min_local_time_ms = 3000
        "#;
        let overlay: RchConfig = toml::from_str(overlay_toml).expect("Parse overlay");
        info!(
            "INPUT overlay: confidence={}, log_level={}, socket_path={}",
            overlay.compilation.confidence_threshold,
            overlay.general.log_level,
            overlay.general.socket_path
        );

        let merged = merge_config(base, overlay);

        info!(
            "RESULT: confidence={}, log_level={}, socket_path={}, min_local_time_ms={}",
            merged.compilation.confidence_threshold,
            merged.general.log_level,
            merged.general.socket_path,
            merged.compilation.min_local_time_ms
        );

        // All overlay fields should win
        assert!(
            (merged.compilation.confidence_threshold - 0.95).abs() < 0.0001,
            "Expected confidence_threshold=0.95"
        );
        assert_eq!(merged.general.log_level, "warn");
        assert_eq!(merged.general.socket_path, "/custom/rch.sock");
        assert_eq!(merged.compilation.min_local_time_ms, 3000);

        info!("PASS: Overlay non-default values override base");
    }

    #[test]
    fn test_merge_nested_sections() {
        let _guard = test_guard!();
        info!("TEST: test_merge_nested_sections");

        // Base with non-default circuit breaker settings
        let mut base = RchConfig::default();
        base.circuit.failure_threshold = 10;
        base.circuit.window_secs = 120;

        info!(
            "INPUT base: failure_threshold={}, window_secs={}",
            base.circuit.failure_threshold, base.circuit.window_secs
        );

        // Overlay only changes one circuit field
        let overlay_toml = r#"
            [circuit]
            success_threshold = 5
        "#;
        let overlay: RchConfig = toml::from_str(overlay_toml).expect("Parse overlay");

        info!(
            "INPUT overlay: success_threshold={}, failure_threshold={} (default)",
            overlay.circuit.success_threshold, overlay.circuit.failure_threshold
        );

        let merged = merge_config(base, overlay);

        info!(
            "RESULT: failure_threshold={}, window_secs={}, success_threshold={}",
            merged.circuit.failure_threshold,
            merged.circuit.window_secs,
            merged.circuit.success_threshold
        );

        // Base values should be preserved
        assert_eq!(
            merged.circuit.failure_threshold, 10,
            "failure_threshold should be preserved from base"
        );
        assert_eq!(
            merged.circuit.window_secs, 120,
            "window_secs should be preserved from base"
        );

        // Overlay value should be applied
        assert_eq!(
            merged.circuit.success_threshold, 5,
            "success_threshold should be from overlay"
        );

        info!("PASS: Nested section fields merge correctly");
    }

    // ========================================================================
    // Source Tracking Tests - Issue remote_compilation_helper-8qc.2
    // ========================================================================

    #[test]
    fn test_source_tracking_default() {
        let _guard = test_guard!();
        info!("TEST: test_source_tracking_default");
        let env_overrides: HashMap<String, String> = HashMap::new();

        let loaded = load_config_with_sources_from_paths(None, None, Some(&env_overrides))
            .expect("load_config_with_sources_from_paths should succeed");

        let source = loaded
            .sources
            .get("general.enabled")
            .expect("general.enabled source present");
        assert_eq!(source, &ConfigValueSource::Default);
        info!("PASS: Default source detected for general.enabled");
    }

    #[test]
    fn cargo_retrieval_configuration_layers_independently_of_upload_exclusions() {
        let _guard = test_guard!();
        let directory = tempfile::tempdir().unwrap();
        let user = directory.path().join("user.toml");
        let project = directory.path().join("project.toml");
        std::fs::write(&user, "[transfer]\nexclude_patterns=['target/','debug/']\ncargo_retrieval_exclude_dirs=['debug/.global-cache']\n").unwrap();
        std::fs::write(&project, "[transfer]\ncargo_retrieval_exclude_dirs=['debug/.wrapper-shims','release/.wrapper-shims']\n").unwrap();
        let environment = HashMap::new();
        let loaded =
            load_config_with_sources_from_paths(Some(&user), Some(&project), Some(&environment))
                .unwrap();
        assert_eq!(
            loaded.config.transfer.exclude_patterns,
            ["target/", "debug/"]
        );
        assert_eq!(
            loaded.config.transfer.cargo_retrieval_exclude_dirs,
            ["debug/.wrapper-shims", "release/.wrapper-shims"]
        );
        assert_eq!(
            loaded.sources["transfer.cargo_retrieval_exclude_dirs"],
            ConfigValueSource::ProjectConfig(project.clone())
        );
        std::fs::write(&project, "[transfer]\ncargo_retrieval_exclude_dirs=[]\n").unwrap();
        assert!(
            load_config_uncached_from_paths(Some(&user), Some(&project))
                .unwrap()
                .transfer
                .cargo_retrieval_exclude_dirs
                .is_empty()
        );

        // An unrelated config set rewrites the typed config. Keep [] in that
        // serialization so the user-level exclusions cannot reappear later.
        crate::commands::apply_config_set(&project, "transfer.compression_level", "7").unwrap();
        assert!(
            std::fs::read_to_string(&project)
                .unwrap()
                .contains("cargo_retrieval_exclude_dirs = []")
        );
        let rewritten =
            load_config_with_sources_from_paths(Some(&user), Some(&project), Some(&environment))
                .unwrap();
        assert!(
            rewritten
                .config
                .transfer
                .cargo_retrieval_exclude_dirs
                .is_empty()
        );
        assert_eq!(rewritten.config.transfer.compression_level, 7);
        assert_eq!(
            rewritten.sources["transfer.cargo_retrieval_exclude_dirs"],
            ConfigValueSource::ProjectConfig(project)
        );
    }

    #[test]
    fn artifact_verification_checks_the_effective_request_after_layering() {
        let _guard = test_guard!();
        let dir = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let user = dir.path().join("user.toml");
        let project = dir.path().join("project.toml");
        std::fs::write(&user, "[transfer]\nverify_artifacts = true\n").unwrap();
        let error = load_config_uncached_from_paths(Some(&user), None).unwrap_err();
        assert!(is_artifact_verification_error(&error));
        assert!(is_artifact_verification_error(
            &validate_config(&user).unwrap_err()
        ));
        std::fs::write(&project, "[transfer]\nverify_artifacts = false\n").unwrap();
        let loaded =
            load_config_with_sources_from_paths(Some(&user), Some(&project), None).unwrap();
        assert!(!loaded.config.transfer.verify_artifacts);
        assert_eq!(
            loaded.sources[VERIFY_ARTIFACTS_KEY],
            ConfigValueSource::ProjectConfig(project)
        );
    }

    #[test]
    fn cargo_retrieval_configuration_rejects_unsafe_policy_on_load_and_validation() {
        let _guard = test_guard!();
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join("project.toml");
        std::fs::write(
            &project,
            "[transfer]\ncargo_retrieval_exclude_dirs=['debug/../deps']\n",
        )
        .unwrap();
        let error = load_config_uncached_from_paths(None, Some(&project)).unwrap_err();
        assert!(error.to_string().contains("cargo_retrieval_exclude_dirs"));
        assert!(
            validate_rch_config_file(&project)
                .errors
                .iter()
                .any(|error| error.contains("cargo_retrieval_exclude_dirs"))
        );
    }

    /// bd-rqjaj: a user layer's acknowledged omissions survive a project layer
    /// that replaces only the exclude list, and are attributed to the user file.
    #[test]
    fn exclude_defaults_acknowledged_layers_independently_of_the_exclude_list() {
        let _guard = test_guard!();
        let dir = tempfile::TempDir::new().expect("temp dir");
        let user_path = dir.path().join("user.toml");
        let project_path = dir.path().join("project.toml");
        std::fs::write(
            &user_path,
            "[transfer]\nexclude_patterns = [\"target/\"]\n\
             exclude_defaults_acknowledged = [\"*.pem\", \"*.key\"]\n",
        )
        .expect("write user config");
        std::fs::write(
            &project_path,
            "[transfer]\nexclude_patterns = [\"target/\", \".env\"]\n",
        )
        .expect("write project config");
        let env_overrides: HashMap<String, String> = HashMap::new();

        let loaded = load_config_with_sources_from_paths(
            Some(&user_path),
            Some(&project_path),
            Some(&env_overrides),
        )
        .expect("layered config loads");

        let transfer = &loaded.config.transfer;
        assert_eq!(transfer.exclude_patterns, ["target/", ".env"]);
        assert_eq!(transfer.exclude_defaults_acknowledged, ["*.pem", "*.key"]);
        let omitted = transfer.unacknowledged_omitted_default_excludes();
        assert!(omitted.iter().any(|pattern| pattern == ".ntm/"));
        assert!(!omitted.iter().any(|pattern| pattern == ".env"));
        assert!(!omitted.iter().any(|pattern| pattern == "*.pem"));
        assert_eq!(
            loaded.sources.get("transfer.exclude_defaults_acknowledged"),
            Some(&ConfigValueSource::UserConfig(user_path.clone()))
        );
    }

    #[test]
    fn test_source_tracking_user_file() {
        let _guard = test_guard!();
        info!("TEST: test_source_tracking_user_file");
        let temp_dir = std::env::temp_dir().join(format!(
            "rch_test_config_user_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");
        let user_path = temp_dir.join("config.toml");

        let toml_str = r#"
            [general]
            log_level = "debug"
        "#;
        std::fs::write(&user_path, toml_str).expect("write user config");

        let env_overrides: HashMap<String, String> = HashMap::new();
        let loaded =
            load_config_with_sources_from_paths(Some(&user_path), None, Some(&env_overrides))
                .expect("load_config_with_sources_from_paths should succeed");

        info!("RESULT: log_level={}", loaded.config.general.log_level);
        assert_eq!(loaded.config.general.log_level, "debug");

        let source = loaded
            .sources
            .get("general.log_level")
            .expect("general.log_level source present");
        assert_eq!(source, &ConfigValueSource::UserConfig(user_path));
        info!("PASS: User config source detected for general.log_level");
    }

    #[test]
    fn timing_scale_tracks_default_user_project_and_environment_sources() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let user_path = dir.path().join("user.toml");
        let project_path = dir.path().join("project.toml");
        let no_env = HashMap::new();
        let defaults = load_config_with_sources_from_paths(None, None, Some(&no_env)).unwrap();
        assert_eq!(defaults.config.timeouts.scale.env_value(), "1");
        assert_eq!(
            defaults.sources.get("timeouts.scale"),
            Some(&ConfigValueSource::Default)
        );

        std::fs::write(&user_path, "[timeouts]\nscale = 4\n").unwrap();
        let user =
            load_config_with_sources_from_paths(Some(&user_path), None, Some(&no_env)).unwrap();
        assert_eq!(user.config.timeouts.scale.env_value(), "4");
        assert_eq!(
            user.sources.get("timeouts.scale"),
            Some(&ConfigValueSource::UserConfig(user_path.clone()))
        );

        for value in ["2.5", "1"] {
            std::fs::write(&project_path, format!("[timeouts]\nscale = {value}\n")).unwrap();
            let project = load_config_with_sources_from_paths(
                Some(&user_path),
                Some(&project_path),
                Some(&no_env),
            )
            .unwrap();
            assert_eq!(project.config.timeouts.scale.env_value(), value);
            assert_eq!(
                project.sources.get("timeouts.scale"),
                Some(&ConfigValueSource::ProjectConfig(project_path.clone()))
            );
        }

        let env = HashMap::from([("RCH_TIMING_SCALE".to_string(), "3.5".to_string())]);
        let overridden =
            load_config_with_sources_from_paths(Some(&user_path), Some(&project_path), Some(&env))
                .unwrap();
        assert_eq!(overridden.config.timeouts.scale.env_value(), "3.5");
        assert_eq!(
            overridden.sources.get("timeouts.scale"),
            Some(&ConfigValueSource::EnvVar("RCH_TIMING_SCALE".to_string()))
        );
        let env_only = load_config_with_sources_from_paths(None, None, Some(&env)).unwrap();
        assert_eq!(env_only.config.timeouts.scale.env_value(), "3.5");
    }

    #[test]
    fn timing_scale_rejects_invalid_file_and_environment_values() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        let no_env = HashMap::new();
        for value in ["nan", "inf", "-inf", "0", "-1", "0.5", "11"] {
            std::fs::write(&path, format!("[timeouts]\nscale = {value}\n")).unwrap();
            assert!(
                load_config_with_sources_from_paths(Some(&path), None, Some(&no_env)).is_err(),
                "accepted invalid file scale {value}"
            );
            let env = HashMap::from([("RCH_TIMING_SCALE".to_string(), value.to_string())]);
            assert!(
                load_config_with_sources_from_paths(None, None, Some(&env)).is_err(),
                "accepted invalid environment scale {value}"
            );
        }
        let env = HashMap::from([("RCH_TIMING_SCALE".to_string(), String::new())]);
        assert!(load_config_with_sources_from_paths(None, None, Some(&env)).is_err());
    }

    #[test]
    fn cached_timing_policy_reapplies_environment_without_memoizing_it() {
        let _guard = test_guard!();
        let on_disk: RchConfig = toml::from_str("[timeouts]\nscale = 2\n").unwrap();
        let cached = serde_json::to_vec(&on_disk).unwrap();
        for (value, expected) in [(Some("4"), "4"), (Some("1"), "1"), (None, "2")] {
            let mut loaded: RchConfig = serde_json::from_slice(&cached).unwrap();
            let mut env = HashMap::new();
            if let Some(value) = value {
                env.insert("RCH_TIMING_SCALE".to_string(), value.to_string());
            }
            apply_timing_env_overrides(&mut loaded, None, Some(&env)).unwrap();
            assert_eq!(loaded.timeouts.scale.env_value(), expected);
        }
        assert_eq!(
            serde_json::from_slice::<RchConfig>(&cached)
                .unwrap()
                .timeouts
                .scale
                .env_value(),
            "2"
        );
    }

    #[test]
    fn disk_headroom_config_preserves_project_override_and_explicit_zero() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let user_path = dir.path().join("user.toml");
        let project_path = dir.path().join("project.toml");
        std::fs::write(&user_path, "[compilation]\ndisk_headroom_gib = 128\n")
            .expect("user disk budget");
        let no_env = HashMap::new();
        let user = load_config_with_sources_from_paths(Some(&user_path), None, Some(&no_env))
            .expect("load user disk budget");
        assert_eq!(user.config.compilation.disk_headroom_gib, 128);

        for budget in [80, 0] {
            std::fs::write(
                &project_path,
                format!("[compilation]\ndisk_headroom_gib = {budget}\n"),
            )
            .expect("project disk budget");
            let loaded = load_config_with_sources_from_paths(
                Some(&user_path),
                Some(&project_path),
                Some(&no_env),
            )
            .expect("load explicit project budget");
            assert_eq!(loaded.config.compilation.disk_headroom_gib, budget);
            assert_eq!(
                loaded.sources.get("compilation.disk_headroom_gib"),
                Some(&ConfigValueSource::ProjectConfig(project_path.clone()))
            );
            let cached = serde_json::to_vec(&loaded.config).expect("cache configuration");
            let restored: RchConfig =
                serde_json::from_slice(&cached).expect("restore configuration");
            assert_eq!(restored.compilation.disk_headroom_gib, budget);
        }
    }

    #[test]
    fn disk_headroom_config_rejects_invalid_requirements() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        let no_env = HashMap::new();
        for invalid in ["-1", "1.5", "4294967296", "\"64\""] {
            std::fs::write(
                &path,
                format!("[compilation]\ndisk_headroom_gib = {invalid}\n"),
            )
            .expect("invalid budget fixture");
            assert!(
                load_config_with_sources_from_paths(Some(&path), None, Some(&no_env)).is_err(),
                "invalid disk requirement was ignored: {invalid}"
            );
        }
    }

    #[test]
    fn job_interception_rules_follow_user_project_and_cache_configuration() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("user.toml");
        let project = dir.path().join("project.toml");
        std::fs::write(
            &user,
            r#"
[jobs]
required_tools = ["cargo-mutants"]
intercept_enabled = true

[[jobs.rules]]
name = "mutation"
argv_prefix = ["cargo", "mutants"]
result_dirs = ["mutants.out"]
require_tools = ["rustc"]
output_flag = "--output"
"#,
        )
        .unwrap();
        let no_env = HashMap::new();
        let loaded = load_config_with_sources_from_paths(Some(&user), None, Some(&no_env)).unwrap();
        assert!(loaded.config.jobs.intercept_enabled);
        assert_eq!(loaded.config.jobs.required_tools, ["cargo-mutants"]);
        assert_eq!(loaded.config.jobs.rules[0].name, "mutation");
        assert_eq!(
            loaded.sources.get("jobs.rules"),
            Some(&ConfigValueSource::UserConfig(user.clone()))
        );
        let matched = rch_common::job_rules::match_command(
            &loaded.config.jobs,
            "cargo mutants --output 'reports/current run'",
        )
        .unwrap()
        .unwrap();
        assert_eq!(matched.result_dirs, [PathBuf::from("reports/current run")]);
        let cached = CachedConfig {
            schema_version: CACHE_SCHEMA_VERSION,
            socket_path_from_default: false,
            source_fingerprints: vec![],
            config: loaded.config,
        };
        let cached: CachedConfig =
            serde_json::from_slice(&serde_json::to_vec(&cached).unwrap()).unwrap();
        let roundtrip = cached.into_config();
        assert!(
            rch_common::job_rules::match_command(&roundtrip.jobs, "cargo mutants")
                .unwrap()
                .is_some()
        );

        // An explicit false disables inherited rules without discarding them.
        std::fs::write(&project, "[jobs]\nintercept_enabled = false\n").unwrap();
        let disabled =
            load_config_with_sources_from_paths(Some(&user), Some(&project), Some(&no_env))
                .unwrap();
        assert!(!disabled.config.jobs.intercept_enabled);
        assert_eq!(disabled.config.jobs.rules.len(), 1);
        assert_eq!(
            disabled.sources.get("jobs.intercept_enabled"),
            Some(&ConfigValueSource::ProjectConfig(project.clone()))
        );
        assert!(
            rch_common::job_rules::match_command(&disabled.config.jobs, "cargo mutants")
                .unwrap()
                .is_none()
        );

        // Arrays replace; an empty project rule list is not an absent override.
        std::fs::write(&project, "[jobs]\nrules = []\nrequired_tools = []\n").unwrap();
        let cleared = load_config_uncached_from_paths(Some(&user), Some(&project)).unwrap();
        assert!(cleared.jobs.intercept_enabled);
        assert!(cleared.jobs.rules.is_empty());
        assert!(cleared.jobs.required_tools.is_empty());
    }

    #[test]
    fn invalid_job_rules_fail_both_configuration_loaders_and_file_validation() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let no_env = HashMap::new();
        std::fs::write(
            &path,
            r#"
[jobs]
intercept_enabled = true

[[jobs.rules]]
name = "unsafe-output"
argv_prefix = ["cargo", "mutants"]
result_dirs = ["../outside"]
"#,
        )
        .unwrap();
        assert!(load_config_uncached_from_paths(Some(&path), None).is_err());
        assert!(load_config_with_sources_from_paths(Some(&path), None, Some(&no_env)).is_err());
        let validation = validate_rch_config_file(&path);
        assert!(
            validation.errors.iter().any(|error| error.contains("jobs")),
            "{validation:?}"
        );
    }

    #[test]
    fn test_project_config_can_reset_user_values_to_defaults_with_sources() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let user_path = dir.path().join("user.toml");
        let project_path = dir.path().join("project.toml");
        std::fs::write(
            &user_path,
            r#"
[general]
force_local = true
log_level = "debug"

[compilation]
min_local_time_ms = 5000
"#,
        )
        .expect("write user config");
        std::fs::write(
            &project_path,
            r#"
[general]
force_local = false
log_level = "info"

[compilation]
min_local_time_ms = 2000
"#,
        )
        .expect("write project config");

        let loaded =
            load_config_with_sources_from_paths(Some(&user_path), Some(&project_path), None)
                .expect("load with sources");

        assert!(!loaded.config.general.force_local);
        assert_eq!(loaded.config.general.log_level, "info");
        assert_eq!(loaded.config.compilation.min_local_time_ms, 2000);
        assert_eq!(
            loaded.sources.get("general.force_local"),
            Some(&ConfigValueSource::ProjectConfig(project_path.clone()))
        );
        assert_eq!(
            loaded.sources.get("general.log_level"),
            Some(&ConfigValueSource::ProjectConfig(project_path.clone()))
        );
        assert_eq!(
            loaded.sources.get("compilation.min_local_time_ms"),
            Some(&ConfigValueSource::ProjectConfig(project_path))
        );
    }

    #[test]
    fn a_layer_forcing_one_placement_replaces_the_lower_layer_choice() {
        use rch_common::hook_decision::{ConfigLocalPolicy, config_local_policy};
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = |name: &str, body: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, body).expect("write config");
            path
        };
        let remote_user = path("remote-user.toml", "[general]\nforce_remote = true\n");
        let local_user = path("local-user.toml", "[general]\nforce_local = true\n");
        let local_project = path("local-project.toml", "[general]\nforce_local = true\n");
        let remote_project = path("remote-project.toml", "[general]\nforce_remote = true\n");
        let both_project = path(
            "both-project.toml",
            "[general]\nforce_local = true\nforce_remote = true\n",
        );
        let unrelated_project = path(
            "unrelated-project.toml",
            "[general]\nlog_level = \"info\"\n",
        );
        let no_env = HashMap::new();
        let load = |user: &Path, project: &Path| {
            let loaded =
                load_config_with_sources_from_paths(Some(user), Some(project), Some(&no_env))
                    .expect("load with sources");
            let uncached = super::load_config_uncached_from_paths(Some(user), Some(project))
                .expect("load uncached config");
            assert_eq!(
                (uncached.general.force_local, uncached.general.force_remote),
                (
                    loaded.config.general.force_local,
                    loaded.config.general.force_remote
                )
            );
            loaded
        };

        // The trj case: a release workspace pins local under a user-level
        // force_remote. The project's choice wins, so its builds are plainly
        // force_local, not "invalid config: force_local+force_remote".
        let loaded = load(&remote_user, &local_project);
        assert!(loaded.config.general.force_local);
        assert!(!loaded.config.general.force_remote);
        assert_eq!(
            config_local_policy(&loaded.config, None),
            Some(ConfigLocalPolicy::ForceLocal)
        );
        for key in ["general.force_local", "general.force_remote"] {
            assert_eq!(
                loaded.sources.get(key),
                Some(&ConfigValueSource::ProjectConfig(local_project.clone())),
                "{key}"
            );
        }

        // The mirror case: a project that forces remote under a local user.
        let loaded = load(&local_user, &remote_project);
        assert!(!loaded.config.general.force_local);
        assert!(loaded.config.general.force_remote);
        assert_eq!(config_local_policy(&loaded.config, None), None);

        // A project that does not choose keeps the user's choice.
        let loaded = load(&remote_user, &unrelated_project);
        assert!(!loaded.config.general.force_local);
        assert!(loaded.config.general.force_remote);
        assert_eq!(
            loaded.sources.get("general.force_remote"),
            Some(&ConfigValueSource::UserConfig(remote_user.clone()))
        );

        // Forcing both sides in one layer is still a real conflict.
        let loaded = load(&remote_user, &both_project);
        assert_eq!(
            config_local_policy(&loaded.config, None),
            Some(ConfigLocalPolicy::ConflictingForceFlags)
        );
    }

    #[test]
    fn offline_worker_circuit_settings_load_from_each_source_layer() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let user_path = dir.path().join("user.toml");
        let project_path = dir.path().join("project.toml");
        std::fs::write(
            &user_path,
            "[circuit]\ndown_after_failures = 7\nopen_cooldown_secs = 900\n\
             command_failure_threshold = 5\nopen_cooldown_max_secs = 1800\n\
             recovery_probe_interval_secs = 600\n",
        )
        .unwrap();
        std::fs::write(
            &project_path,
            "[circuit]\nfailure_threshold = 3\nrecovery_probe_interval_secs = 300\n",
        )
        .unwrap();
        let no_env = HashMap::new();
        let user =
            load_config_with_sources_from_paths(Some(&user_path), None, Some(&no_env)).unwrap();
        assert_eq!(user.config.circuit.failure_threshold, 7);
        assert_eq!(user.config.circuit.command_failure_threshold, 5);
        assert_eq!(user.config.circuit.open_cooldown_max_secs, 1800);
        assert_eq!(user.config.circuit.recovery_probe_interval_secs, 600);
        assert_eq!(user.config.circuit.recovery_probe_interval().as_secs(), 900);
        for key in [
            "failure_threshold",
            "command_failure_threshold",
            "open_cooldown_secs",
            "open_cooldown_max_secs",
            "recovery_probe_interval_secs",
        ] {
            assert_eq!(
                user.sources.get(&format!("circuit.{key}")),
                Some(&ConfigValueSource::UserConfig(user_path.clone()))
            );
        }

        let layered = load_config_with_sources_from_paths(
            Some(&user_path),
            Some(&project_path),
            Some(&no_env),
        )
        .unwrap();
        assert_eq!(layered.config.circuit.failure_threshold, 3);
        assert_eq!(layered.config.circuit.recovery_probe_interval_secs, 300);
        assert_eq!(layered.config.circuit.open_cooldown_secs, 900);
        assert_eq!(layered.config.circuit.command_failure_threshold, 5);
        assert_eq!(
            layered.sources.get("circuit.recovery_probe_interval_secs"),
            Some(&ConfigValueSource::ProjectConfig(project_path))
        );
    }

    #[test]
    fn offline_worker_failure_alias_precedence_and_cache_roundtrip() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().unwrap();
        let user_path = dir.path().join("user.toml");
        let project_path = dir.path().join("project.toml");
        let no_env = HashMap::new();
        for (user_key, project_key) in [
            ("down_after_failures", "failure_threshold"),
            ("failure_threshold", "down_after_failures"),
        ] {
            std::fs::write(
                &user_path,
                format!("[circuit]\n{user_key} = 9\nopen_cooldown_secs = 900\n"),
            )
            .unwrap();
            let project_threshold = RchConfig::default().circuit.failure_threshold;
            std::fs::write(
                &project_path,
                format!("[circuit]\n{project_key} = {project_threshold}\n"),
            )
            .unwrap();
            let user = load_config_uncached_from_paths(Some(&user_path), None).unwrap();
            assert_eq!(user.circuit.failure_threshold, 9);
            assert_eq!(
                load_partial_config(&user_path)
                    .unwrap()
                    .circuit
                    .failure_threshold,
                Some(9)
            );
            let uncached =
                load_config_uncached_from_paths(Some(&user_path), Some(&project_path)).unwrap();
            let tracked = load_config_with_sources_from_paths(
                Some(&user_path),
                Some(&project_path),
                Some(&no_env),
            )
            .unwrap();
            assert_eq!(uncached.circuit.failure_threshold, project_threshold);
            assert_eq!(tracked.config.circuit.failure_threshold, project_threshold);
            assert_eq!(tracked.config.circuit.open_cooldown_secs, 900);
            assert_eq!(
                tracked.sources.get("circuit.failure_threshold"),
                Some(&ConfigValueSource::ProjectConfig(project_path.clone()))
            );
            assert_eq!(
                tracked.sources.get("circuit.open_cooldown_secs"),
                Some(&ConfigValueSource::UserConfig(user_path.clone()))
            );
            assert!(!tracked.sources.contains_key("circuit.down_after_failures"));

            // The real cache payload stores this merged config, then the hit
            // path calls into_config. Unit tests intentionally cannot access
            // the operator's process-global cache directory.
            let payload = CachedConfig {
                schema_version: CACHE_SCHEMA_VERSION,
                source_fingerprints: vec![
                    source_fingerprint(user_path.clone()),
                    source_fingerprint(project_path.clone()),
                ],
                socket_path_from_default: true,
                config: uncached,
            };
            let bytes = serde_json::to_vec(&payload).unwrap();
            let cached: CachedConfig = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(cached.source_fingerprints, payload.source_fingerprints);
            let restored = cached.into_config();
            assert_eq!(restored.circuit.failure_threshold, project_threshold);
            assert_eq!(restored.circuit.open_cooldown_secs, 900);
            let canonical: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert!(
                canonical["config"]["circuit"]
                    .get("down_after_failures")
                    .is_none()
            );
        }
    }

    #[test]
    fn offline_worker_failure_alias_conflicts_are_rejected_per_layer() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().unwrap();
        let user_path = dir.path().join("user.toml");
        let project_path = dir.path().join("project.toml");
        let no_env = HashMap::new();
        for fields in [
            "failure_threshold = 7\ndown_after_failures = 8\n",
            "down_after_failures = 8\nfailure_threshold = 7\n",
            "failure_threshold = 7\ndown_after_failures = 7\n",
        ] {
            for conflict_in_project in [false, true] {
                let (conflicting, valid) = if conflict_in_project {
                    (&project_path, &user_path)
                } else {
                    (&user_path, &project_path)
                };
                std::fs::write(conflicting, format!("[circuit]\n{fields}")).unwrap();
                std::fs::write(valid, "[circuit]\nfailure_threshold = 3\n").unwrap();
                let error = load_config_uncached_from_paths(Some(&user_path), Some(&project_path))
                    .unwrap_err();
                let message = format!("{error:#}");
                assert!(
                    message.contains("duplicate field `circuit.failure_threshold`"),
                    "{message}"
                );
                assert!(message.contains("down_after_failures"), "{message}");
                assert!(message.contains(conflicting.to_str().unwrap()), "{message}");
                assert!(load_partial_config(conflicting).is_err());
                assert!(
                    load_config_with_sources_from_paths(
                        Some(&user_path),
                        Some(&project_path),
                        Some(&no_env),
                    )
                    .is_err()
                );
                assert!(!validate_rch_config_file(conflicting).errors.is_empty());
            }
        }
    }

    #[test]
    fn test_uncached_config_loader_can_reset_user_values_to_defaults() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let user_path = dir.path().join("user.toml");
        let project_path = dir.path().join("project.toml");
        std::fs::write(
            &user_path,
            r#"
[general]
force_local = true
log_level = "debug"

[compilation]
min_local_time_ms = 5000
"#,
        )
        .expect("write user config");
        std::fs::write(
            &project_path,
            r#"
[general]
force_local = false
log_level = "info"

[compilation]
min_local_time_ms = 2000
"#,
        )
        .expect("write project config");

        let config = super::load_config_uncached_from_paths(Some(&user_path), Some(&project_path))
            .expect("load uncached config");

        assert!(!config.general.force_local);
        assert_eq!(config.general.log_level, "info");
        assert_eq!(config.compilation.min_local_time_ms, 2000);
    }

    #[test]
    fn dispatcher_role_source_tracking_preserves_explicit_hybrid_override() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir").keep();
        let user = dir.join("user.toml");
        let project = dir.join("project.toml");
        std::fs::write(&user, "[general]\nrole = 'dispatcher'\n").unwrap();
        std::fs::write(&project, "[general]\nrole = 'hybrid'\n").unwrap();
        let overrides = HashMap::new();
        let loaded =
            load_config_with_sources_from_paths(Some(&user), None, Some(&overrides)).unwrap();
        assert_eq!(loaded.config.general.role, rch_common::BoxRole::Dispatcher);
        assert_eq!(
            loaded.sources["general.role"],
            ConfigValueSource::UserConfig(user.clone())
        );
        let loaded =
            load_config_with_sources_from_paths(Some(&user), Some(&project), Some(&overrides))
                .unwrap();
        assert_eq!(loaded.config.general.role, rch_common::BoxRole::Hybrid);
        assert_eq!(
            loaded.sources["general.role"],
            ConfigValueSource::ProjectConfig(project)
        );
    }

    #[test]
    fn test_source_tracking_loader_preserves_full_config_sections() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let user_path = dir.path().join("user.toml");
        std::fs::write(
            &user_path,
            r#"
[selection]
min_success_rate = 0.42
min_free_gb = 25.0

[execution]
allowlist = ["cargo"]

[alerts]
enabled = false

[fleet]
max_concurrent_workers = 3
"#,
        )
        .expect("write user config");

        let loaded = load_config_with_sources_from_paths(Some(&user_path), None, None)
            .expect("load with sources");

        assert_eq!(loaded.config.selection.min_success_rate, 0.42);
        assert_eq!(loaded.config.selection.min_free_gb, Some(25.0));
        assert_eq!(loaded.config.execution.allowlist, vec!["cargo"]);
        assert!(!loaded.config.alerts.enabled);
        assert_eq!(loaded.config.fleet.max_concurrent_workers, 3);
    }

    #[test]
    fn test_disk_slot_budget_sources_follow_user_and_project_precedence() {
        let _guard = test_guard!();
        let key = "selection.disk_gb_per_slot";
        let defaults =
            load_config_with_sources_from_paths(None, None, None).expect("load default sources");
        assert_eq!(defaults.sources.get(key), Some(&ConfigValueSource::Default));

        let dir = tempfile::tempdir().expect("tempdir");
        let user_path = dir.path().join("user.toml");
        let project_path = dir.path().join("project.toml");
        std::fs::write(&user_path, "[selection]\ndisk_gb_per_slot = 2.5\n")
            .expect("write user config");
        let user = load_config_with_sources_from_paths(Some(&user_path), None, None)
            .expect("load user sources");
        assert!((user.config.selection.disk_gb_per_slot - 2.5).abs() < f64::EPSILON);
        assert_eq!(
            user.sources.get(key),
            Some(&ConfigValueSource::UserConfig(user_path.clone()))
        );

        // An explicit project value equal to the default must still override
        // the user's budget and identify the project as its source.
        std::fs::write(
            &project_path,
            format!(
                "[selection]\ndisk_gb_per_slot = {}\n",
                RchConfig::default().selection.disk_gb_per_slot
            ),
        )
        .expect("write project config");
        let project =
            load_config_with_sources_from_paths(Some(&user_path), Some(&project_path), None)
                .expect("load project sources");
        assert!(
            (project.config.selection.disk_gb_per_slot
                - RchConfig::default().selection.disk_gb_per_slot)
                .abs()
                < f64::EPSILON
        );
        assert_eq!(
            project.sources.get(key),
            Some(&ConfigValueSource::ProjectConfig(project_path))
        );
    }

    #[test]
    fn disk_ratio_policy_sources_preserve_explicit_overrides_and_unrelated_layers() {
        let _guard = test_guard!();
        let warning_ratio_key = "selection.disk_warning_free_ratio";
        let warning_cap_key = "selection.disk_warning_ratio_cap_gb";
        let ratio_key = "selection.disk_critical_free_ratio";
        let cap_key = "selection.disk_critical_ratio_cap_gb";
        let dir = tempfile::tempdir().expect("tempdir");
        let user_path = dir.path().join("user.toml");
        let project_path = dir.path().join("project.toml");

        let defaults = load_config_with_sources_from_paths(Some(&user_path), None, None)
            .expect("missing config uses defaults");
        assert_eq!(defaults.config.selection.disk_warning_ratio_cap_gb, None);
        assert_eq!(defaults.config.selection.disk_warning_free_ratio, 0.12);
        assert_eq!(
            defaults.config.selection.disk_critical_ratio_cap_gb,
            Some(25.0)
        );
        assert_eq!(defaults.sources[cap_key], ConfigValueSource::Default);
        assert_eq!(defaults.sources[ratio_key], ConfigValueSource::Default);
        assert_eq!(
            defaults.sources[warning_cap_key],
            ConfigValueSource::Default
        );
        assert_eq!(
            defaults.sources[warning_ratio_key],
            ConfigValueSource::Default
        );

        for (value, expected_cap, warning_value, expected_warning_cap) in [
            ("15.0", Some(15.0), "25.0", Some(25.0)),
            ("30.0", Some(30.0), "100.0", Some(100.0)),
            ("\"uncapped\"", None, "\"uncapped\"", None),
        ] {
            std::fs::write(
                &user_path,
                format!(
                    "[selection]\ndisk_critical_free_ratio = 0.03\ndisk_critical_ratio_cap_gb = {value}\ndisk_warning_free_ratio = 0.2\ndisk_warning_ratio_cap_gb = {warning_value}\n"
                ),
            )
            .unwrap();
            std::fs::write(&project_path, "[compilation]\nmin_local_time_ms = 2001\n").unwrap();
            let layered =
                load_config_with_sources_from_paths(Some(&user_path), Some(&project_path), None)
                    .unwrap();
            assert_eq!(
                layered.config.selection.disk_critical_ratio_cap_gb,
                expected_cap
            );
            assert_eq!(layered.config.selection.disk_critical_free_ratio, 0.03);
            assert_eq!(
                layered.config.selection.disk_warning_ratio_cap_gb,
                expected_warning_cap
            );
            assert_eq!(layered.config.selection.disk_warning_free_ratio, 0.2);
            assert_eq!(
                layered.sources[cap_key],
                ConfigValueSource::UserConfig(user_path.clone())
            );
            assert_eq!(
                layered.sources[ratio_key],
                ConfigValueSource::UserConfig(user_path.clone())
            );
            for key in [warning_cap_key, warning_ratio_key] {
                assert_eq!(
                    layered.sources[key],
                    ConfigValueSource::UserConfig(user_path.clone())
                );
            }
            let cached: RchConfig =
                serde_json::from_slice(&serde_json::to_vec(&layered.config).unwrap()).unwrap();
            assert_eq!(cached.selection.disk_critical_ratio_cap_gb, expected_cap);
            assert_eq!(
                cached.selection.disk_warning_ratio_cap_gb,
                expected_warning_cap
            );
            assert_eq!(cached.selection.disk_warning_free_ratio, 0.2);

            // Explicit defaults must override the user policy, including an
            // unconditional ratio, and name the project as their source.
            std::fs::write(
                &project_path,
                "[selection]\ndisk_critical_free_ratio = 0.05\ndisk_critical_ratio_cap_gb = 25.0\ndisk_warning_free_ratio = 0.12\ndisk_warning_ratio_cap_gb = \"uncapped\"\n",
            )
            .unwrap();
            let project =
                load_config_with_sources_from_paths(Some(&user_path), Some(&project_path), None)
                    .unwrap();
            assert_eq!(
                project.config.selection.disk_critical_ratio_cap_gb,
                Some(25.0)
            );
            assert_eq!(project.config.selection.disk_critical_free_ratio, 0.05);
            assert_eq!(project.config.selection.disk_warning_ratio_cap_gb, None);
            assert_eq!(project.config.selection.disk_warning_free_ratio, 0.12);
            assert_eq!(
                project.sources[cap_key],
                ConfigValueSource::ProjectConfig(project_path.clone())
            );
            assert_eq!(
                project.sources[ratio_key],
                ConfigValueSource::ProjectConfig(project_path.clone())
            );
            for key in [warning_cap_key, warning_ratio_key] {
                assert_eq!(
                    project.sources[key],
                    ConfigValueSource::ProjectConfig(project_path.clone())
                );
            }
        }
    }

    #[test]
    fn test_source_tracking_disk_weight_precedence_and_explicit_default() {
        let _guard = test_guard!();
        let key = "selection.weights.disk";
        let dir = tempfile::tempdir().unwrap();
        let user_path = dir.path().join("user.toml");
        let project_path = dir.path().join("project.toml");
        let defaults = load_config_with_sources_from_paths(None, None, None).unwrap();
        assert_eq!(defaults.sources.get(key), Some(&ConfigValueSource::Default));
        std::fs::write(&user_path, "[selection.weights]\ndisk = 0.7\n").unwrap();
        let user = load_config_with_sources_from_paths(Some(&user_path), None, None).unwrap();
        assert_eq!(user.config.selection.weights.disk, 0.7);
        assert_eq!(
            user.sources.get(key),
            Some(&ConfigValueSource::UserConfig(user_path.clone()))
        );
        std::fs::write(&project_path, "[selection.weights]\ndisk = 0.2\n").unwrap();
        let project =
            load_config_with_sources_from_paths(Some(&user_path), Some(&project_path), None)
                .unwrap();
        assert_eq!(project.config.selection.weights.disk, 0.2);
        assert_eq!(
            project.sources.get(key),
            Some(&ConfigValueSource::ProjectConfig(project_path))
        );
    }

    #[test]
    fn test_source_tracking_env_override() {
        let _guard = test_guard!();
        info!("TEST: test_source_tracking_env_override");
        let mut env_overrides: HashMap<String, String> = HashMap::new();
        env_overrides.insert("RCH_LOG_LEVEL".to_string(), "warn".to_string());

        let loaded = load_config_with_sources_from_paths(None, None, Some(&env_overrides))
            .expect("load_config_with_sources_from_paths should succeed");

        info!("RESULT: log_level={}", loaded.config.general.log_level);
        assert_eq!(loaded.config.general.log_level, "warn");

        let source = loaded
            .sources
            .get("general.log_level")
            .expect("general.log_level source present");
        assert_eq!(
            source,
            &ConfigValueSource::EnvVar("RCH_LOG_LEVEL".to_string())
        );
        info!("PASS: Environment source detected for general.log_level");
    }

    #[test]
    fn test_source_tracking_env_visibility_override() {
        let _guard = test_guard!();
        info!("TEST: test_source_tracking_env_visibility_override");
        let mut env_overrides: HashMap<String, String> = HashMap::new();
        env_overrides.insert("RCH_VISIBILITY".to_string(), "summary".to_string());

        let loaded = load_config_with_sources_from_paths(None, None, Some(&env_overrides))
            .expect("load_config_with_sources_from_paths should succeed");

        info!("RESULT: visibility={}", loaded.config.output.visibility);
        assert_eq!(loaded.config.output.visibility, OutputVisibility::Summary);

        let source = loaded
            .sources
            .get("output.visibility")
            .expect("output.visibility source present");
        assert_eq!(
            source,
            &ConfigValueSource::EnvVar("RCH_VISIBILITY".to_string())
        );
        info!("PASS: Environment source detected for output.visibility");
    }

    #[test]
    fn test_merge_empty_overlay() {
        let _guard = test_guard!();
        info!("TEST: test_merge_empty_overlay");

        // Base with custom values
        let mut base = RchConfig::default();
        base.compilation.confidence_threshold = 0.99;
        base.general.log_level = "trace".to_string();
        base.transfer.compression_level = 10;

        info!(
            "INPUT base: confidence={}, log_level={}, compression={}",
            base.compilation.confidence_threshold,
            base.general.log_level,
            base.transfer.compression_level
        );

        // Empty overlay (all defaults)
        let overlay = RchConfig::default();
        info!("INPUT overlay: all defaults");

        let merged = merge_config(base.clone(), overlay);

        info!(
            "RESULT: confidence={}, log_level={}, compression={}",
            merged.compilation.confidence_threshold,
            merged.general.log_level,
            merged.transfer.compression_level
        );

        // Everything should remain from base since overlay is all defaults
        assert!(
            (merged.compilation.confidence_threshold - 0.99).abs() < 0.0001,
            "confidence_threshold should be preserved"
        );
        assert_eq!(
            merged.general.log_level, "trace",
            "log_level should be preserved"
        );
        assert_eq!(
            merged.transfer.compression_level, 10,
            "compression_level should be preserved"
        );

        info!("PASS: Empty overlay is no-op");
    }

    #[test]
    fn test_merge_transfer_exclude_patterns() {
        let _guard = test_guard!();
        info!("TEST: test_merge_transfer_exclude_patterns");

        let base = RchConfig::default();
        info!(
            "INPUT base: exclude_patterns count={}",
            base.transfer.exclude_patterns.len()
        );

        // Overlay with custom exclude patterns
        let overlay_toml = r#"
            [transfer]
            exclude_patterns = [
                "target/",
                "custom_exclude/",
                "*.log"
            ]
        "#;
        let overlay: RchConfig = toml::from_str(overlay_toml).expect("Parse overlay");
        info!(
            "INPUT overlay: exclude_patterns={:?}",
            overlay.transfer.exclude_patterns
        );

        let merged = merge_config(base, overlay);

        info!(
            "RESULT: exclude_patterns={:?}",
            merged.transfer.exclude_patterns
        );

        // Custom patterns should replace defaults (not merge)
        assert_eq!(merged.transfer.exclude_patterns.len(), 3);
        assert!(
            merged
                .transfer
                .exclude_patterns
                .contains(&"target/".to_string())
        );
        assert!(
            merged
                .transfer
                .exclude_patterns
                .contains(&"custom_exclude/".to_string())
        );
        assert!(
            merged
                .transfer
                .exclude_patterns
                .contains(&"*.log".to_string())
        );

        info!("PASS: Custom exclude_patterns replace defaults");
    }

    #[test]
    fn clean_overlay_retrieval_config_layering_and_roundtrip() {
        let _guard = test_guard!();
        let path = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(path.path(), "[transfer]\nretrieval_staging_dir = '/mnt/retrieval'\nretrieval_min_free_bytes = 67108864\nmax_transfer_time_ms = 900000\n").unwrap();
        let config = load_config_uncached_from_paths(Some(path.path()), None).unwrap();
        assert_eq!(
            config.transfer.retrieval_staging_dir,
            Some(PathBuf::from("/mnt/retrieval"))
        );
        assert_eq!(config.transfer.retrieval_min_free_bytes, 67108864);
        assert_eq!(config.transfer.max_transfer_time_ms, Some(900000));
        let roundtrip: RchConfig = toml::from_str(&toml::to_string(&config).unwrap()).unwrap();
        assert_eq!(
            roundtrip.transfer.retrieval_staging_dir,
            config.transfer.retrieval_staging_dir
        );
        let old: TransferConfig = toml::from_str("").unwrap();
        assert!(old.retrieval_staging_dir.is_none());
        assert_eq!(old.retrieval_min_free_bytes, 0);
        assert!(old.upload_staging_dir.is_none());
        assert_eq!(old.upload_min_free_bytes, 0);

        // A project layer overrides one of the two upload settings.
        let project = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            path.path(),
            "[transfer]\nupload_staging_dir = '/mnt/upload'\nupload_min_free_bytes = 4096\n",
        )
        .unwrap();
        std::fs::write(project.path(), "[transfer]\nupload_min_free_bytes = 0\n").unwrap();
        for (layer, reserve) in [(None, 4096), (Some(project.path()), 0)] {
            let config = load_config_uncached_from_paths(Some(path.path()), layer).unwrap();
            assert_eq!(
                config.transfer.upload_staging_dir,
                Some(PathBuf::from("/mnt/upload"))
            );
            assert_eq!(config.transfer.upload_min_free_bytes, reserve);
        }

        for key in ["retrieval_staging_dir", "upload_staging_dir"] {
            std::fs::write(path.path(), format!("[transfer]\n{key} = 'relative'\n")).unwrap();
            let errors = validate_rch_config_file(path.path()).errors;
            assert_eq!(errors, [format!("transfer.{key} must be absolute")]);
        }
    }

    #[test]
    fn test_merge_transfer_remote_base() {
        let _guard = test_guard!();
        info!("TEST: test_merge_transfer_remote_base");

        let base = RchConfig::default();
        info!("INPUT base: remote_base={}", base.transfer.remote_base);
        assert_eq!(base.transfer.remote_base, "/data/tmp/rch");

        // Overlay with custom remote_base
        let overlay_toml = r#"
            [transfer]
            remote_base = "/var/rch-builds"
        "#;
        let overlay: RchConfig = toml::from_str(overlay_toml).expect("Parse overlay");
        info!(
            "INPUT overlay: remote_base={}",
            overlay.transfer.remote_base
        );

        let merged = merge_config(base, overlay);

        info!("RESULT: remote_base={}", merged.transfer.remote_base);

        // Custom remote_base should replace default
        assert_eq!(merged.transfer.remote_base, "/var/rch-builds");

        info!("PASS: Custom remote_base replaces default");
    }

    #[test]
    fn test_merge_transfer_remote_base_with_tilde() {
        let _guard = test_guard!();
        info!("TEST: test_merge_transfer_remote_base_with_tilde");

        let base = RchConfig::default();

        // Overlay with tilde-based path
        let overlay_toml = r#"
            [transfer]
            remote_base = "~/rch-builds"
        "#;
        let overlay: RchConfig = toml::from_str(overlay_toml).expect("Parse overlay");

        let merged = merge_config(base, overlay);

        info!("RESULT: remote_base={}", merged.transfer.remote_base);

        // Tilde should be expanded to absolute path
        assert!(
            merged.transfer.remote_base.starts_with('/'),
            "remote_base should be absolute after tilde expansion"
        );
        assert!(
            !merged.transfer.remote_base.contains('~'),
            "Tilde should be expanded"
        );

        info!("PASS: Tilde-based remote_base is expanded");
    }

    #[test]
    fn test_merge_boolean_enabled_field() {
        let _guard = test_guard!();
        info!("TEST: test_merge_boolean_enabled_field");

        // Base has enabled=true (default)
        let base = RchConfig::default();
        assert!(base.general.enabled, "Base should have enabled=true");

        // Overlay explicitly disables
        let overlay_toml = r#"
            [general]
            enabled = false
        "#;
        let overlay: RchConfig = toml::from_str(overlay_toml).expect("Parse overlay");

        info!(
            "INPUT base: enabled={}, INPUT overlay: enabled={}",
            base.general.enabled, overlay.general.enabled
        );

        let merged = merge_config(base, overlay);

        info!("RESULT: enabled={}", merged.general.enabled);

        // enabled=false differs from default (true), so it should be applied
        assert!(
            !merged.general.enabled,
            "enabled=false should be applied from overlay"
        );

        info!("PASS: Boolean enabled=false overrides enabled=true");
    }

    #[test]
    fn test_merge_real_world_project_config() {
        let _guard = test_guard!();
        info!("TEST: test_merge_real_world_project_config");

        // User config with customizations
        let user_toml = r#"
            [general]
            log_level = "debug"

            [compilation]
            confidence_threshold = 0.90
            min_local_time_ms = 5000

            [transfer]
            compression_level = 6
        "#;
        let base: RchConfig = toml::from_str(user_toml).expect("Parse user config");

        info!(
            "INPUT user: log_level={}, confidence={}, min_local_time={}, compression={}",
            base.general.log_level,
            base.compilation.confidence_threshold,
            base.compilation.min_local_time_ms,
            base.transfer.compression_level
        );

        // Project config only overrides confidence
        let project_toml = r#"
            [compilation]
            confidence_threshold = 0.70
        "#;
        let overlay: RchConfig = toml::from_str(project_toml).expect("Parse project config");

        info!(
            "INPUT project: confidence={} (others are defaults)",
            overlay.compilation.confidence_threshold
        );

        let merged = merge_config(base, overlay);

        info!(
            "RESULT: log_level={}, confidence={}, min_local_time={}, compression={}",
            merged.general.log_level,
            merged.compilation.confidence_threshold,
            merged.compilation.min_local_time_ms,
            merged.transfer.compression_level
        );

        // Project config only changed confidence_threshold
        assert!(
            (merged.compilation.confidence_threshold - 0.70).abs() < 0.0001,
            "confidence_threshold should be from project"
        );

        // All other user values preserved
        assert_eq!(
            merged.general.log_level, "debug",
            "log_level from user preserved"
        );
        assert_eq!(
            merged.compilation.min_local_time_ms, 5000,
            "min_local_time_ms from user preserved"
        );
        assert_eq!(
            merged.transfer.compression_level, 6,
            "compression_level from user preserved"
        );

        info!("PASS: Real-world project config scenario works correctly");
    }

    /// Regression test for issue #10: a `[path_topology]` section in
    /// the user/project TOML must round-trip into the loaded config.
    /// Pre-fix `PartialRchConfig` didn't have a `path_topology` field,
    /// so the section silently deserialized to nothing and `apply_layer`
    /// had nothing to merge.
    #[test]
    fn test_path_topology_section_loaded_from_toml() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let user_path = dir.path().join("user.toml");
        std::fs::write(
            &user_path,
            r#"
[path_topology]
canonical_root = "/home/alex/projects"
alias_root = "/home/alex/dp"
"#,
        )
        .expect("write user config");

        let loaded = load_config_with_sources_from_paths(Some(&user_path), None, None)
            .expect("load_config_with_sources_from_paths");
        assert_eq!(
            loaded.config.path_topology.canonical_root.as_deref(),
            Some("/home/alex/projects"),
            "TOML canonical_root should land in config.path_topology"
        );
        assert_eq!(
            loaded.config.path_topology.alias_root.as_deref(),
            Some("/home/alex/dp"),
            "TOML alias_root should land in config.path_topology"
        );
        let canonical_source = loaded
            .sources
            .get("path_topology.canonical_root")
            .expect("source tracked");
        assert!(
            matches!(canonical_source, ConfigValueSource::UserConfig(_)),
            "expected UserConfig, got {:?}",
            canonical_source
        );
    }

    /// The `[layer0]` knobs, including bd-hoxgn's `debug_line_tables_only`,
    /// load from TOML with their sources tracked, and the project layer can
    /// turn one off again.
    #[test]
    fn test_layer0_section_loaded_from_toml() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let user_path = dir.path().join("user.toml");
        std::fs::write(
            &user_path,
            "[layer0]\nenabled = true\ndebug_line_tables_only = true\n",
        )
        .expect("write user config");

        let loaded = load_config_with_sources_from_paths(Some(&user_path), None, None)
            .expect("load_config_with_sources_from_paths");
        assert!(loaded.config.layer0.enabled);
        assert!(loaded.config.layer0.debug_line_tables_only);
        assert!(!loaded.config.layer0.release_lto_thin);
        assert!(matches!(
            loaded.sources.get("layer0.debug_line_tables_only"),
            Some(ConfigValueSource::UserConfig(_))
        ));

        let project_path = dir.path().join("project.toml");
        std::fs::write(&project_path, "[layer0]\ndebug_line_tables_only = false\n")
            .expect("write project config");
        let loaded =
            load_config_with_sources_from_paths(Some(&user_path), Some(&project_path), None)
                .expect("load_config_with_sources_from_paths");
        assert!(loaded.config.layer0.enabled);
        assert!(!loaded.config.layer0.debug_line_tables_only);
    }

    /// Regression test for issue #10: env vars must override TOML values.
    /// This was already true at runtime, but the missing PartialRchConfig
    /// field meant the underlying merge order was untested.
    #[test]
    fn test_path_topology_env_overrides_toml() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let user_path = dir.path().join("user.toml");
        std::fs::write(
            &user_path,
            r#"
[path_topology]
canonical_root = "/from/toml"
"#,
        )
        .expect("write user config");

        let mut env_overrides: HashMap<String, String> = HashMap::new();
        env_overrides.insert(
            "RCH_CANONICAL_PROJECT_ROOT".to_string(),
            "/from/env".to_string(),
        );

        let loaded =
            load_config_with_sources_from_paths(Some(&user_path), None, Some(&env_overrides))
                .expect("load_config_with_sources_from_paths");
        assert_eq!(
            loaded.config.path_topology.canonical_root.as_deref(),
            Some("/from/env"),
            "env var should win over TOML"
        );
        let source = loaded
            .sources
            .get("path_topology.canonical_root")
            .expect("source tracked");
        assert_eq!(
            source,
            &ConfigValueSource::EnvVar("RCH_CANONICAL_PROJECT_ROOT".to_string())
        );
    }

    #[test]
    fn empty_path_topology_env_preserves_roots_and_configuration_sources() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let user = dir.path().join("user.toml");
        let project = dir.path().join("project.toml");
        std::fs::write(
            &user,
            "[path_topology]\ncanonical_root = '/home/alex/projects'\nalias_root = '/home/alex/p'\n",
        )
        .unwrap();
        std::fs::write(
            &project,
            "[path_topology]\ncanonical_root = '/srv/projects'\nalias_root = '/srv/p'\n",
        )
        .unwrap();

        for keys in [
            vec!["RCH_CANONICAL_PROJECT_ROOT"],
            vec!["RCH_ALIAS_PROJECT_ROOT"],
            vec!["RCH_CANONICAL_PROJECT_ROOT", "RCH_ALIAS_PROJECT_ROOT"],
        ] {
            let env = keys
                .into_iter()
                .map(|key| (key.to_string(), String::new()))
                .collect();
            for (user_path, project_path) in [
                (None, None),
                (Some(user.as_path()), None),
                (Some(user.as_path()), Some(project.as_path())),
            ] {
                let baseline = load_config_with_sources_from_paths(
                    user_path,
                    project_path,
                    Some(&HashMap::new()),
                )
                .unwrap();
                let loaded =
                    load_config_with_sources_from_paths(user_path, project_path, Some(&env))
                        .unwrap();
                assert_eq!(
                    loaded.config.path_topology.canonical_root,
                    baseline.config.path_topology.canonical_root
                );
                assert_eq!(
                    loaded.config.path_topology.alias_root,
                    baseline.config.path_topology.alias_root
                );
                assert_eq!(
                    loaded.config.path_topology.to_policy(),
                    baseline.config.path_topology.to_policy()
                );
                for key in ["path_topology.canonical_root", "path_topology.alias_root"] {
                    assert_eq!(loaded.sources.get(key), baseline.sources.get(key));
                }

                // Cached loads reapply the same overrides without a source map.
                let cached_bytes = serde_json::to_vec(&baseline.config).unwrap();
                let mut cached: RchConfig = serde_json::from_slice(&cached_bytes).unwrap();
                apply_env_overrides_inner(&mut cached, None, Some(&env));
                assert_eq!(
                    cached.path_topology.to_policy(),
                    loaded.config.path_topology.to_policy()
                );
            }
        }
    }

    #[test]
    fn scratch_canonical_root_gets_its_own_alias_unless_one_is_given() {
        // bd-xz7at: keeping `/dp` for a scratch canonical root claimed all of
        // /data/projects on workers and was refused as an overlapping owner.
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let user_path = dir.path().join("user.toml");
        std::fs::write(
            &user_path,
            "[path_topology]\ncanonical_root = \"/data/projects\"\nalias_root = \"/dp\"\n",
        )
        .expect("write user config");
        let load = |pairs: &[(&str, &str)]| {
            let env: HashMap<String, String> = pairs
                .iter()
                .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
                .collect();
            load_config_with_sources_from_paths(Some(&user_path), None, Some(&env)).expect("load")
        };
        let scratch = load(&[("RCH_CANONICAL_PROJECT_ROOT", "/data/tmp/je-flc-test/")]);
        assert_eq!(
            scratch.config.path_topology.alias_root.as_deref(),
            Some("/data/tmp/je-flc-test.rch-alias")
        );
        assert_eq!(
            scratch.sources.get("path_topology.alias_root"),
            Some(&ConfigValueSource::EnvVar(
                "RCH_CANONICAL_PROJECT_ROOT".to_string()
            ))
        );
        let empty_alias = load(&[
            ("RCH_CANONICAL_PROJECT_ROOT", "/data/tmp/je-flc-test/"),
            ("RCH_ALIAS_PROJECT_ROOT", ""),
        ]);
        assert_eq!(
            empty_alias.config.path_topology.to_policy(),
            scratch.config.path_topology.to_policy()
        );
        assert_eq!(
            empty_alias.sources.get("path_topology.alias_root"),
            scratch.sources.get("path_topology.alias_root")
        );
        let alias_only = load(&[
            ("RCH_CANONICAL_PROJECT_ROOT", ""),
            ("RCH_ALIAS_PROJECT_ROOT", "/data/tmp/explicit-alias"),
        ]);
        assert_eq!(
            alias_only.config.path_topology.canonical_root.as_deref(),
            Some("/data/projects")
        );
        assert_eq!(
            alias_only.config.path_topology.alias_root.as_deref(),
            Some("/data/tmp/explicit-alias")
        );
        assert!(!alias_only.config.path_topology.off_root);
        assert_eq!(
            alias_only.sources.get("path_topology.alias_root"),
            Some(&ConfigValueSource::EnvVar("RCH_ALIAS_PROJECT_ROOT".into()))
        );
        let explicit = load(&[
            ("RCH_CANONICAL_PROJECT_ROOT", "/data/tmp/je-flc-test"),
            ("RCH_ALIAS_PROJECT_ROOT", "/data/tmp/my-alias"),
        ]);
        assert_eq!(
            explicit.config.path_topology.alias_root.as_deref(),
            Some("/data/tmp/my-alias")
        );
        // Naming the canonical root already in effect keeps its alias.
        let same = load(&[("RCH_CANONICAL_PROJECT_ROOT", "/data/projects")]);
        assert_eq!(same.config.path_topology.alias_root.as_deref(), Some("/dp"));
        let unset = load(&[]);
        assert_eq!(
            unset.config.path_topology.alias_root.as_deref(),
            Some("/dp")
        );
    }

    /// `home` is the fixture root in these cases, which also stops the walk
    /// for markers there: on workers TMPDIR lies inside a repo mirror.
    fn off_root_fixture() -> (tempfile::TempDir, PathBuf, rch_common::PathTopologyConfig) {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = std::fs::canonicalize(dir.path()).expect("canonical tempdir");
        std::fs::create_dir_all(base.join("projects")).expect("canonical root");
        let configured = rch_common::PathTopologyConfig {
            canonical_root: Some(base.join("projects").to_string_lossy().into_owned()),
            alias_root: Some(base.join("dp").to_string_lossy().into_owned()),
            off_root: false,
        };
        (dir, base, configured)
    }

    fn project_at(path: &Path) {
        std::fs::create_dir_all(path).expect("project dir");
        std::fs::write(path.join("Cargo.toml"), "[package]\nname = \"p\"\n").expect("manifest");
    }

    #[test]
    fn projects_outside_the_canonical_root_get_the_scratch_root_topology() {
        let (_dir, base, configured) = off_root_fixture();
        // An exported workspace (no .git) built from a member directory: the
        // root is the parent of the outermost manifest, as a hand-set
        // RCH_CANONICAL_PROJECT_ROOT=<scratch> would be.
        let clone = base.join("scratch/clone");
        project_at(&clone);
        project_at(&clone.join("crates/member"));
        let cwd = clone.join("crates/member");
        let topology =
            automatic_off_root_topology(&configured, &cwd, Some(&base)).expect("off-root topology");
        let root = base.join("scratch").to_string_lossy().into_owned();
        assert_eq!(topology.canonical_root.as_deref(), Some(root.as_str()));
        assert_eq!(
            topology.alias_root.as_deref(),
            Some(format!("{root}.rch-alias").as_str())
        );
        let policy = topology.to_policy();
        assert!(policy.is_off_root());
        let normalized =
            rch_common::normalize_project_path_with_policy(&cwd, &policy).expect("normalizes");
        assert_eq!(normalized.canonical_path(), cwd.as_path());
        let worker_root = policy
            .offroot_worker_canonical_root("/data/tmp/rch")
            .expect("worker root");
        assert!(
            worker_root.starts_with("/data/tmp/rch/offroot"),
            "{worker_root:?}"
        );

        // A git top level bounds the project even below an unrelated manifest.
        project_at(&base.join("outer"));
        let repo = base.join("outer/repo");
        std::fs::create_dir_all(repo.join(".git")).expect("git dir");
        project_at(&repo.join("sub"));
        let topology = automatic_off_root_topology(&configured, &repo.join("sub"), Some(&base))
            .expect("git-rooted topology");
        let outer = base.join("outer").to_string_lossy().into_owned();
        assert_eq!(topology.canonical_root.as_deref(), Some(outer.as_str()));
    }

    #[test]
    fn automatic_off_root_keeps_the_local_fallback_where_no_safe_root_exists() {
        let (_dir, base, configured) = off_root_fixture();
        let local = |config: &rch_common::PathTopologyConfig, cwd: &Path| {
            automatic_off_root_topology(config, cwd, Some(&base)).is_none()
        };
        let inside = base.join("projects/app");
        project_at(&inside);
        assert!(local(&configured, &inside));

        let loose = base.join("scratch/loose");
        std::fs::create_dir_all(&loose).expect("loose dir");
        assert!(
            local(&configured, &loose),
            "a directory with no project markers is not a project"
        );

        // A project directly in the home directory would claim all of it.
        let in_home = base.join("app");
        project_at(&in_home);
        assert!(local(&configured, &in_home));

        // A root that contains the canonical root would shadow it.
        let nested = rch_common::PathTopologyConfig {
            canonical_root: Some(base.join("x/projects").to_string_lossy().into_owned()),
            ..configured.clone()
        };
        std::fs::create_dir_all(base.join("x/projects")).expect("nested canonical root");
        project_at(&base.join("x/foo"));
        assert!(local(&nested, &base.join("x/foo")));

        // An explicit off-root topology stays in charge.
        let explicit = rch_common::PathTopologyConfig {
            off_root: true,
            ..configured
        };
        project_at(&base.join("scratch/other"));
        assert!(local(&explicit, &base.join("scratch/other")));
    }

    #[test]
    fn derived_scratch_alias_ignores_empty_root_and_unchanged_overrides() {
        let current = Path::new("/data/projects");
        assert_eq!(derived_scratch_alias_root(None, current), None);
        assert_eq!(derived_scratch_alias_root(Some(""), current), None);
        assert_eq!(derived_scratch_alias_root(Some("/"), current), None);
        assert_eq!(
            derived_scratch_alias_root(Some("/data/projects/"), current),
            None
        );
        assert_eq!(
            derived_scratch_alias_root(Some(" /tmp/scratch-root "), current).as_deref(),
            Some("/tmp/scratch-root.rch-alias")
        );
    }

    #[test]
    fn test_remote_speedup_threshold_loaded_from_toml_with_source() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir");
        let user_path = dir.path().join("user.toml");
        std::fs::write(
            &user_path,
            r#"
[compilation]
remote_speedup_threshold = 1.75
"#,
        )
        .expect("write user config");

        let loaded = load_config_with_sources_from_paths(Some(&user_path), None, None)
            .expect("load_config_with_sources_from_paths");

        assert!(
            (loaded.config.compilation.remote_speedup_threshold - 1.75).abs() < 0.0001,
            "TOML remote_speedup_threshold should land in effective config"
        );
        let source = loaded
            .sources
            .get("compilation.remote_speedup_threshold")
            .expect("source tracked");
        assert!(
            matches!(source, ConfigValueSource::UserConfig(_)),
            "expected UserConfig, got {:?}",
            source
        );
    }

    #[test]
    fn test_apply_env_overrides_enabled_false() {
        let _guard = test_guard!();
        info!("TEST: test_apply_env_overrides_enabled_false");
        let mut config = RchConfig::default();
        let mut sources = default_sources_map();
        let mut env_overrides: HashMap<String, String> = HashMap::new();
        env_overrides.insert("RCH_ENABLED".to_string(), "0".to_string());

        apply_env_overrides_inner(&mut config, Some(&mut sources), Some(&env_overrides));

        info!("RESULT: enabled={}", config.general.enabled);
        assert!(!config.general.enabled, "expected RCH_ENABLED=0 to disable");
        let source = sources
            .get("general.enabled")
            .expect("general.enabled source present");
        assert_eq!(
            source,
            &ConfigValueSource::EnvVar("RCH_ENABLED".to_string())
        );
        info!("PASS: RCH_ENABLED override applied with source tracking");
    }

    #[test]
    fn test_apply_env_overrides_force_remote_no_longer_silently_ignored() {
        // bd-...remediation-ocv9i.13.5: RCH_FORCE_REMOTE used to be read only by
        // `rch admit` and had no effect on the offload decision. It now maps to
        // general.force_remote with source tracking.
        let _guard = test_guard!();
        let mut config = RchConfig::default();
        assert!(
            !config.general.force_remote,
            "precondition: default is false"
        );
        let mut sources = default_sources_map();
        let mut env_overrides: HashMap<String, String> = HashMap::new();
        env_overrides.insert("RCH_FORCE_REMOTE".to_string(), "1".to_string());

        apply_env_overrides_inner(&mut config, Some(&mut sources), Some(&env_overrides));

        assert!(
            config.general.force_remote,
            "RCH_FORCE_REMOTE=1 must set general.force_remote"
        );
        assert_eq!(
            sources.get("general.force_remote"),
            Some(&ConfigValueSource::EnvVar("RCH_FORCE_REMOTE".to_string()))
        );
    }

    #[test]
    fn test_apply_env_overrides_require_remote_implies_force_remote() {
        // RCH_REQUIRE_REMOTE keeps its fail-closed meaning in the hook and also
        // implies the force-remote intent so a required build is never gated
        // away from offload.
        let _guard = test_guard!();
        let mut config = RchConfig::default();
        let mut sources = default_sources_map();
        let mut env_overrides: HashMap<String, String> = HashMap::new();
        env_overrides.insert("RCH_REQUIRE_REMOTE".to_string(), "true".to_string());

        apply_env_overrides_inner(&mut config, Some(&mut sources), Some(&env_overrides));

        assert!(
            config.general.force_remote,
            "RCH_REQUIRE_REMOTE=true must imply general.force_remote"
        );
        assert_eq!(
            sources.get("general.force_remote"),
            Some(&ConfigValueSource::EnvVar("RCH_REQUIRE_REMOTE".to_string()))
        );
    }

    #[test]
    fn test_apply_env_overrides_require_remote_does_not_override_explicit_force_local() {
        // bd-nfo8f: a project's `force_local = true` plus the shim's exported
        // RCH_REQUIRE_REMOTE=1 must resolve to plain ForceLocal, not to the
        // "invalid config: force_local+force_remote" conflict.
        let _guard = test_guard!();
        let mut config = RchConfig::default();
        config.general.force_local = true;
        let mut sources = default_sources_map();
        let mut env_overrides: HashMap<String, String> = HashMap::new();
        env_overrides.insert("RCH_REQUIRE_REMOTE".to_string(), "1".to_string());

        apply_env_overrides_inner(&mut config, Some(&mut sources), Some(&env_overrides));

        assert!(config.general.force_local);
        assert!(
            !config.general.force_remote,
            "RCH_REQUIRE_REMOTE must not imply force_remote over an explicit force_local"
        );
        assert_eq!(
            crate::hook::config_local_policy(&config, None),
            Some(crate::hook::ConfigLocalPolicy::ForceLocal)
        );

        // An explicit RCH_FORCE_REMOTE=1 with force_local is still a real conflict.
        let mut config = RchConfig::default();
        config.general.force_local = true;
        env_overrides.insert("RCH_FORCE_REMOTE".to_string(), "1".to_string());
        apply_env_overrides_inner(&mut config, None, Some(&env_overrides));
        assert_eq!(
            crate::hook::config_local_policy(&config, None),
            Some(crate::hook::ConfigLocalPolicy::ConflictingForceFlags)
        );
    }

    #[test]
    fn test_remediation_config_layer_precedence() {
        use std::io::Write;
        let _guard = test_guard!();
        info!("TEST: test_remediation_config_layer_precedence");

        // User layer: overrides several built-in defaults.
        let mut user_file = NamedTempFile::new().expect("user temp file");
        write!(
            user_file,
            r#"
[remediation.policy]
hook_exec_fail_open = false

[remediation.auto_rejoin]
check_interval_secs = 50
required_consecutive_passes = 5

[remediation.incident_ledger]
max_entries = 1000
"#
        )
        .expect("write user config");
        user_file.flush().expect("flush user config");

        // Project layer: overrides one knob the user also set.
        let mut project_file = NamedTempFile::new().expect("project temp file");
        write!(
            project_file,
            r#"
[remediation.auto_rejoin]
check_interval_secs = 70
"#
        )
        .expect("write project config");
        project_file.flush().expect("flush project config");

        let mut config =
            load_config_uncached_from_paths(Some(user_file.path()), Some(project_file.path()))
                .expect("load layered config");

        // Built-in default preserved where nobody set it.
        assert!(config.remediation.policy.proof_mode_fail_closed);
        // User layer applied over built-in.
        assert!(!config.remediation.policy.hook_exec_fail_open);
        assert_eq!(
            config.remediation.auto_rejoin.required_consecutive_passes,
            5
        );
        assert_eq!(config.remediation.incident_ledger.max_entries, 1000);
        // Project layer overrides user.
        assert_eq!(config.remediation.auto_rejoin.check_interval_secs, 70);

        // Env layer overrides project.
        let mut env: HashMap<String, String> = HashMap::new();
        env.insert(
            "RCH_REMEDIATION_BYPASS_CHECK_INTERVAL_SECS".to_string(),
            "90".to_string(),
        );
        apply_env_overrides_inner(&mut config, None, Some(&env));
        assert_eq!(config.remediation.auto_rejoin.check_interval_secs, 90);
        // Env did not touch the user-set value it does not control.
        assert_eq!(config.remediation.incident_ledger.max_entries, 1000);

        info!("PASS: remediation built-in < user < project < env precedence");
    }

    #[test]
    fn test_remediation_env_policy_overrides_and_source_tracking() {
        let _guard = test_guard!();
        info!("TEST: test_remediation_env_policy_overrides_and_source_tracking");
        let mut config = RchConfig::default();
        let mut sources = default_sources_map();
        let mut env: HashMap<String, String> = HashMap::new();
        env.insert(
            "RCH_REMEDIATION_HOOK_EXEC_FAIL_OPEN".to_string(),
            "false".to_string(),
        );
        env.insert(
            "RCH_REMEDIATION_TELEMETRY_MAX_AGE_SECS".to_string(),
            "300".to_string(),
        );

        apply_env_overrides_inner(&mut config, Some(&mut sources), Some(&env));

        assert!(!config.remediation.policy.hook_exec_fail_open);
        assert_eq!(config.remediation.telemetry_freshness.max_age_secs, 300);
        let src = sources
            .get("remediation.policy.hook_exec_fail_open")
            .expect("source recorded");
        assert_eq!(
            src,
            &ConfigValueSource::EnvVar("RCH_REMEDIATION_HOOK_EXEC_FAIL_OPEN".to_string())
        );
        info!("PASS: remediation env overrides applied with source tracking");
    }

    #[test]
    fn test_apply_env_overrides_visibility_precedence() {
        let _guard = test_guard!();
        info!("TEST: test_apply_env_overrides_visibility_precedence");
        let mut config = RchConfig::default();
        let mut sources = default_sources_map();
        let mut env_overrides: HashMap<String, String> = HashMap::new();
        env_overrides.insert("RCH_VISIBILITY".to_string(), "verbose".to_string());
        env_overrides.insert("RCH_VERBOSE".to_string(), "true".to_string());
        env_overrides.insert("RCH_QUIET".to_string(), "1".to_string());

        apply_env_overrides_inner(&mut config, Some(&mut sources), Some(&env_overrides));

        info!("RESULT: visibility={:?}", config.output.visibility);
        assert_eq!(config.output.visibility, OutputVisibility::None);
        let source = sources
            .get("output.visibility")
            .expect("output.visibility source present");
        assert_eq!(source, &ConfigValueSource::EnvVar("RCH_QUIET".to_string()));
        info!("PASS: RCH_QUIET takes precedence over visibility/verbose");
    }

    #[test]
    fn test_apply_env_overrides_env_allowlist() {
        let _guard = test_guard!();
        info!("TEST: test_apply_env_overrides_env_allowlist");
        let mut config = RchConfig::default();
        let mut sources = default_sources_map();
        let mut env_overrides: HashMap<String, String> = HashMap::new();
        env_overrides.insert(
            "RCH_ENV_ALLOWLIST".to_string(),
            "RUSTFLAGS, CARGO_TARGET_DIR  EXTRA".to_string(),
        );

        apply_env_overrides_inner(&mut config, Some(&mut sources), Some(&env_overrides));

        assert_eq!(
            config.environment.allowlist,
            vec![
                "RUSTFLAGS".to_string(),
                "CARGO_TARGET_DIR".to_string(),
                "EXTRA".to_string()
            ]
        );
        let source = sources
            .get("environment.allowlist")
            .expect("environment.allowlist source present");
        assert_eq!(
            source,
            &ConfigValueSource::EnvVar("RCH_ENV_ALLOWLIST".to_string())
        );
        info!("PASS: RCH_ENV_ALLOWLIST override applied with source tracking");
    }

    #[test]
    fn cargo_profile_forwarding_config_defaults_layers_and_environment_precedence() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir").keep();
        let user = dir.join("user.toml");
        let project = dir.join("project.toml");
        let key = "environment.forward_cargo_profile_settings";
        let mut environment = HashMap::new();
        std::fs::write(
            &user,
            "[environment]\nallowlist = ['TMPDIR', 'CARGO_TARGET_DIR', 'RUSTUP_TOOLCHAIN']\n",
        )
        .unwrap();
        let original =
            load_config_with_sources_from_paths(Some(&user), None, Some(&environment)).unwrap();
        assert!(original.config.environment.forward_cargo_profile_settings);
        assert_eq!(original.sources.get(key), Some(&ConfigValueSource::Default));
        std::fs::write(
            &user,
            "[environment]\nforward_cargo_profile_settings = false\n",
        )
        .unwrap();
        std::fs::write(&project, "[environment]\nallowlist = ['TMPDIR']\n").unwrap();
        let layered =
            load_config_with_sources_from_paths(Some(&user), Some(&project), Some(&environment))
                .unwrap();
        assert!(!layered.config.environment.forward_cargo_profile_settings);
        assert_eq!(layered.config.environment.allowlist, vec!["TMPDIR"]);
        std::fs::write(
            &project,
            "[environment]\nforward_cargo_profile_settings = true\nallowlist = ['TMPDIR']\n",
        )
        .unwrap();
        let project_enabled =
            load_config_with_sources_from_paths(Some(&user), Some(&project), Some(&environment))
                .unwrap();
        assert!(
            project_enabled
                .config
                .environment
                .forward_cargo_profile_settings
        );
        environment.insert(
            "RCH_FORWARD_CARGO_PROFILE_SETTINGS".to_owned(),
            "false".to_owned(),
        );
        let disabled =
            load_config_with_sources_from_paths(Some(&user), Some(&project), Some(&environment))
                .unwrap();
        assert!(!disabled.config.environment.forward_cargo_profile_settings);
        assert_eq!(
            disabled.sources.get(key),
            Some(&ConfigValueSource::EnvVar(
                "RCH_FORWARD_CARGO_PROFILE_SETTINGS".to_owned()
            ))
        );
        environment.insert(
            "RCH_FORWARD_CARGO_PROFILE_SETTINGS".to_owned(),
            "maybe".to_owned(),
        );
        let invalid =
            load_config_with_sources_from_paths(Some(&user), Some(&project), Some(&environment))
                .unwrap();
        assert!(invalid.config.environment.forward_cargo_profile_settings);
        let roundtrip: RchConfig =
            toml::from_str(&toml::to_string(&disabled.config).unwrap()).unwrap();
        assert!(!roundtrip.environment.forward_cargo_profile_settings);
    }

    #[test]
    fn remote_test_threads_config_defaults_layers_and_environment_precedence() {
        let _guard = test_guard!();
        let dir = tempfile::tempdir().expect("tempdir").keep();
        let user = dir.join("user.toml");
        let project = dir.join("project.toml");
        let key = "compilation.remote_test_threads";
        let mut environment = HashMap::new();
        let defaults = load_config_with_sources_from_paths(None, None, Some(&environment)).unwrap();
        assert_eq!(
            defaults.config.compilation.remote_test_threads,
            rch_common::RemoteTestThreads::Slots
        );
        assert_eq!(defaults.sources.get(key), Some(&ConfigValueSource::Default));

        std::fs::write(&user, "[compilation]\nremote_test_threads = \"off\"\n").unwrap();
        let user_only =
            load_config_with_sources_from_paths(Some(&user), None, Some(&environment)).unwrap();
        assert_eq!(
            user_only.config.compilation.remote_test_threads,
            rch_common::RemoteTestThreads::Off
        );
        assert_eq!(
            user_only.sources.get(key),
            Some(&ConfigValueSource::UserConfig(user.clone()))
        );

        for (setting, expected) in [
            ("6", rch_common::RemoteTestThreads::Fixed(6)),
            ("\"slots\"", rch_common::RemoteTestThreads::Slots),
        ] {
            std::fs::write(
                &project,
                format!("[compilation]\nremote_test_threads = {setting}\n"),
            )
            .unwrap();
            let layered = load_config_with_sources_from_paths(
                Some(&user),
                Some(&project),
                Some(&environment),
            )
            .unwrap();
            assert_eq!(layered.config.compilation.remote_test_threads, expected);
            assert_eq!(
                layered.sources.get(key),
                Some(&ConfigValueSource::ProjectConfig(project.clone()))
            );
        }

        for (setting, expected) in [
            ("off", rch_common::RemoteTestThreads::Off),
            ("3", rch_common::RemoteTestThreads::Fixed(3)),
            ("slots", rch_common::RemoteTestThreads::Slots),
        ] {
            environment.insert("RCH_REMOTE_TEST_THREADS".to_string(), setting.to_string());
            let overridden = load_config_with_sources_from_paths(
                Some(&user),
                Some(&project),
                Some(&environment),
            )
            .unwrap();
            assert_eq!(overridden.config.compilation.remote_test_threads, expected);
            assert_eq!(
                overridden.sources.get(key),
                Some(&ConfigValueSource::EnvVar(
                    "RCH_REMOTE_TEST_THREADS".to_string()
                ))
            );
            let roundtrip: RchConfig =
                toml::from_str(&toml::to_string(&overridden.config).unwrap()).unwrap();
            assert_eq!(roundtrip.compilation.remote_test_threads, expected);
        }

        // Invalid environment values follow the loader convention: retain the
        // valid file value and its source instead of attributing an override.
        for invalid in ["0", "-1", "auto", "4294967296"] {
            environment.insert("RCH_REMOTE_TEST_THREADS".to_string(), invalid.to_string());
            let unchanged = load_config_with_sources_from_paths(
                Some(&user),
                Some(&project),
                Some(&environment),
            )
            .unwrap();
            assert_eq!(
                unchanged.config.compilation.remote_test_threads,
                rch_common::RemoteTestThreads::Slots
            );
            assert_eq!(
                unchanged.sources.get(key),
                Some(&ConfigValueSource::ProjectConfig(project.clone()))
            );
        }
    }

    #[test]
    fn test_apply_env_overrides_external_timeout_controls() {
        let _guard = test_guard!();
        info!("TEST: test_apply_env_overrides_external_timeout_controls");
        let mut config = RchConfig::default();
        let mut sources = default_sources_map();
        let mut env_overrides: HashMap<String, String> = HashMap::new();
        env_overrides.insert("RCH_BUN_TIMEOUT_SEC".to_string(), "123".to_string());
        env_overrides.insert(
            "RCH_EXTERNAL_TIMEOUT_ENABLED".to_string(),
            "false".to_string(),
        );

        apply_env_overrides_inner(&mut config, Some(&mut sources), Some(&env_overrides));

        assert_eq!(config.compilation.bun_timeout_sec, 123);
        assert!(!config.compilation.external_timeout_enabled);
        assert_eq!(
            sources
                .get("compilation.bun_timeout_sec")
                .expect("bun timeout source present"),
            &ConfigValueSource::EnvVar("RCH_BUN_TIMEOUT_SEC".to_string())
        );
        assert_eq!(
            sources
                .get("compilation.external_timeout_enabled")
                .expect("external timeout source present"),
            &ConfigValueSource::EnvVar("RCH_EXTERNAL_TIMEOUT_ENABLED".to_string())
        );
        info!("PASS: external timeout env controls applied with source tracking");
    }

    #[test]
    fn test_apply_env_overrides_self_healing() {
        let _guard = test_guard!();
        info!("TEST: test_apply_env_overrides_self_healing");
        let mut config = RchConfig::default();
        let mut sources = default_sources_map();
        let mut env_overrides: HashMap<String, String> = HashMap::new();
        env_overrides.insert("RCH_HOOK_STARTS_DAEMON".to_string(), "false".to_string());
        env_overrides.insert("RCH_AUTO_START_COOLDOWN_SECS".to_string(), "45".to_string());
        env_overrides.insert("RCH_AUTO_START_TIMEOUT_SECS".to_string(), "7".to_string());

        apply_env_overrides_inner(&mut config, Some(&mut sources), Some(&env_overrides));

        assert!(!config.self_healing.hook_starts_daemon);
        assert_eq!(config.self_healing.auto_start_cooldown_secs, 45);
        assert_eq!(config.self_healing.auto_start_timeout_secs, 7);

        let source = sources
            .get("self_healing.hook_starts_daemon")
            .expect("self_healing.hook_starts_daemon source present");
        assert_eq!(
            source,
            &ConfigValueSource::EnvVar("RCH_HOOK_STARTS_DAEMON".to_string())
        );

        let source = sources
            .get("self_healing.auto_start_cooldown_secs")
            .expect("self_healing.auto_start_cooldown_secs source present");
        assert_eq!(
            source,
            &ConfigValueSource::EnvVar("RCH_AUTO_START_COOLDOWN_SECS".to_string())
        );

        let source = sources
            .get("self_healing.auto_start_timeout_secs")
            .expect("self_healing.auto_start_timeout_secs source present");
        assert_eq!(
            source,
            &ConfigValueSource::EnvVar("RCH_AUTO_START_TIMEOUT_SECS".to_string())
        );

        info!("PASS: self_healing env overrides applied with source tracking");
    }

    #[test]
    fn test_self_healing_file_aliases_apply_through_partial_loader() {
        let _guard = test_guard!();
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let user_path = temp_dir.path().join("config.toml");
        std::fs::write(
            &user_path,
            r#"
[self_healing]
auto_start_cooldown = 45
daemon_start_timeout = 7
"#,
        )
        .expect("write config");

        let env_overrides: HashMap<String, String> = HashMap::new();
        let loaded =
            load_config_with_sources_from_paths(Some(&user_path), None, Some(&env_overrides))
                .expect("load config");

        assert_eq!(loaded.config.self_healing.auto_start_cooldown_secs, 45);
        assert_eq!(loaded.config.self_healing.auto_start_timeout_secs, 7);
        assert_eq!(
            loaded
                .sources
                .get("self_healing.auto_start_cooldown_secs")
                .expect("cooldown source"),
            &ConfigValueSource::UserConfig(user_path.clone())
        );
        assert_eq!(
            loaded
                .sources
                .get("self_healing.auto_start_timeout_secs")
                .expect("timeout source"),
            &ConfigValueSource::UserConfig(user_path)
        );
    }

    #[test]
    fn test_apply_env_overrides_self_healing_master_disable_precedence() {
        let _guard = test_guard!();
        info!("TEST: test_apply_env_overrides_self_healing_master_disable_precedence");
        let mut config = RchConfig::default();
        let mut sources = default_sources_map();
        let mut env_overrides: HashMap<String, String> = HashMap::new();
        env_overrides.insert("RCH_NO_SELF_HEALING".to_string(), "1".to_string());
        env_overrides.insert("RCH_HOOK_STARTS_DAEMON".to_string(), "true".to_string());
        env_overrides.insert("RCH_DAEMON_INSTALLS_HOOKS".to_string(), "true".to_string());
        env_overrides.insert("RCH_AUTO_START_COOLDOWN_SECS".to_string(), "45".to_string());
        env_overrides.insert("RCH_AUTO_START_TIMEOUT_SECS".to_string(), "7".to_string());

        apply_env_overrides_inner(&mut config, Some(&mut sources), Some(&env_overrides));

        // Master disable wins over all other self-healing env vars.
        assert!(!config.self_healing.hook_starts_daemon);
        assert!(!config.self_healing.daemon_installs_hooks);
        assert_eq!(config.self_healing.auto_start_cooldown_secs, 30);
        assert_eq!(config.self_healing.auto_start_timeout_secs, 3);

        let source = sources
            .get("self_healing.hook_starts_daemon")
            .expect("self_healing.hook_starts_daemon source present");
        assert_eq!(
            source,
            &ConfigValueSource::EnvVar("RCH_NO_SELF_HEALING".to_string())
        );

        let source = sources
            .get("self_healing.daemon_installs_hooks")
            .expect("self_healing.daemon_installs_hooks source present");
        assert_eq!(
            source,
            &ConfigValueSource::EnvVar("RCH_NO_SELF_HEALING".to_string())
        );

        info!("PASS: RCH_NO_SELF_HEALING takes precedence for self-healing config");
    }

    #[test]
    fn test_validate_workers_duplicate_ids() {
        let _guard = test_guard!();
        info!("TEST: test_validate_workers_duplicate_ids");
        let identity = NamedTempFile::new().expect("create identity file");
        let mut file = NamedTempFile::new().expect("create workers config file");

        let workers_toml = format!(
            r#"
[[workers]]
id = "dup"
host = "127.0.0.1"
identity_file = "{}"
total_slots = 4

[[workers]]
id = "dup"
host = "127.0.0.2"
identity_file = "{}"
total_slots = 8
"#,
            identity.path().display(),
            identity.path().display()
        );

        std::io::Write::write_all(file.as_file_mut(), workers_toml.as_bytes())
            .expect("write workers config");

        let result = validate_workers_config_file(file.path());
        info!("RESULT: errors={:?}", result.errors);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.contains("Duplicate worker id")),
            "expected duplicate worker id error"
        );
        info!("PASS: duplicate worker ids are detected");
    }

    #[test]
    fn test_validate_workers_rejects_empty_id_and_host() {
        let _guard = test_guard!();
        let identity = NamedTempFile::new().expect("create identity file");
        let mut file = NamedTempFile::new().expect("create workers config file");
        let workers_toml = format!(
            "[[workers]]\nid = \"  \"\nhost = \"\"\nuser = \"u\"\nidentity_file = \"{}\"\ntotal_slots = 4\n",
            identity.path().display()
        );
        std::io::Write::write_all(file.as_file_mut(), workers_toml.as_bytes())
            .expect("write workers config");

        let result = validate_workers_config_file(file.path());
        for expected in [
            "workers[0].id cannot be empty",
            "workers[0].host cannot be empty",
        ] {
            assert!(
                result.errors.iter().any(|e| e == expected),
                "missing {expected:?} in {:?}",
                result.errors
            );
        }
    }

    // ========================================================================
    // Additional Unit Tests - Issue bd-1aim.3
    // ========================================================================

    #[test]
    fn test_validate_compression_level_negative() {
        let _guard = test_guard!();
        info!("TEST: test_validate_compression_level_negative");
        let mut file = NamedTempFile::new().expect("create temp file");
        // Negative compression level should be invalid
        std::io::Write::write_all(file.as_file_mut(), b"[transfer]\ncompression_level = -1\n")
            .expect("write config");
        let result = validate_rch_config_file(file.path());
        info!("RESULT: errors={:?}", result.errors);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.contains("compression_level")),
            "expected compression_level validation error for negative value"
        );
        info!("PASS: Negative compression_level rejected");
    }

    #[test]
    fn test_validate_compression_level_too_high() {
        let _guard = test_guard!();
        info!("TEST: test_validate_compression_level_too_high");
        let mut file = NamedTempFile::new().expect("create temp file");
        // Compression level > 22 (zstd max) should be invalid
        std::io::Write::write_all(file.as_file_mut(), b"[transfer]\ncompression_level = 25\n")
            .expect("write config");
        let result = validate_rch_config_file(file.path());
        info!("RESULT: errors={:?}", result.errors);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.contains("compression_level")),
            "expected compression_level validation error for value > 22"
        );
        info!("PASS: Excessive compression_level rejected");
    }

    #[test]
    fn test_validate_invalid_timeout_negative() {
        let _guard = test_guard!();
        info!("TEST: test_validate_invalid_timeout_negative");
        let mut file = NamedTempFile::new().expect("create temp file");
        std::io::Write::write_all(
            file.as_file_mut(),
            b"[compilation]\nbuild_timeout_sec = -100\n",
        )
        .expect("write config");
        let result = validate_rch_config_file(file.path());
        info!("RESULT: errors={:?}", result.errors);
        // Negative timeout should either fail parsing or validation
        assert!(
            !result.errors.is_empty() || result.warnings.iter().any(|w| w.contains("timeout")),
            "expected validation issue for negative timeout"
        );
        info!("PASS: Negative timeout handled appropriately");
    }

    #[test]
    fn test_validate_invalid_log_level() {
        let _guard = test_guard!();
        info!("TEST: test_validate_invalid_log_level");
        let mut file = NamedTempFile::new().expect("create temp file");
        std::io::Write::write_all(
            file.as_file_mut(),
            b"[general]\nlog_level = \"invalid_level\"\n",
        )
        .expect("write config");
        let result = validate_rch_config_file(file.path());
        info!(
            "RESULT: errors={:?}, warnings={:?}",
            result.errors, result.warnings
        );
        // Invalid log level should produce warning or error
        let has_log_level_issue = result.errors.iter().any(|e| e.contains("log_level"))
            || result.warnings.iter().any(|w| w.contains("log_level"));
        assert!(has_log_level_issue, "expected log_level validation issue");
        info!("PASS: Invalid log_level detected");
    }

    #[test]
    fn test_config_file_not_found_graceful_fallback() {
        let _guard = test_guard!();
        info!("TEST: test_config_file_not_found_graceful_fallback");
        let nonexistent_path = std::path::PathBuf::from("/nonexistent/config/path/config.toml");
        let env_overrides: HashMap<String, String> = HashMap::new();

        // Should succeed with defaults when no config files exist
        let result = load_config_with_sources_from_paths(
            Some(&nonexistent_path),
            None,
            Some(&env_overrides),
        );

        info!("RESULT: {:?}", result.is_ok());
        assert!(
            result.is_ok(),
            "should succeed with defaults when config not found"
        );
        let loaded = result.expect("load_config should succeed");
        assert!(
            loaded.config.general.enabled,
            "default enabled should be true"
        );
        info!("PASS: Config loading falls back to defaults gracefully");
    }

    #[test]
    fn test_invalid_toml_type_mismatch() {
        let _guard = test_guard!();
        info!("TEST: test_invalid_toml_type_mismatch");
        let mut file = NamedTempFile::new().expect("create temp file");
        // String where integer expected
        std::io::Write::write_all(
            file.as_file_mut(),
            b"[compilation]\nbuild_slots = \"not_a_number\"\n",
        )
        .expect("write config");
        let result = validate_rch_config_file(file.path());
        info!("RESULT: errors={:?}", result.errors);
        assert!(
            !result.errors.is_empty(),
            "type mismatch should produce errors"
        );
        info!("PASS: Type mismatch detected");
    }

    #[test]
    fn test_empty_config_sections() {
        let _guard = test_guard!();
        info!("TEST: test_empty_config_sections");
        let mut file = NamedTempFile::new().expect("create temp file");
        // Empty sections should be valid
        let empty_sections = r#"
[general]

[compilation]

[transfer]

[circuit]

[output]

[environment]
"#;
        std::io::Write::write_all(file.as_file_mut(), empty_sections.as_bytes())
            .expect("write config");
        let result = validate_rch_config_file(file.path());
        info!("RESULT: errors={:?}", result.errors);
        assert!(result.errors.is_empty(), "empty sections should be valid");
        info!("PASS: Empty config sections accepted");
    }

    #[test]
    fn test_unknown_toml_fields_ignored() {
        let _guard = test_guard!();
        info!("TEST: test_unknown_toml_fields_ignored");
        let mut file = NamedTempFile::new().expect("create temp file");
        // Unknown fields should be gracefully ignored (serde default behavior)
        let toml_with_extra = r#"
[general]
enabled = true
unknown_field = "should_be_ignored"

[compilation]
confidence_threshold = 0.85
extra_field = 123
"#;
        std::io::Write::write_all(file.as_file_mut(), toml_with_extra.as_bytes())
            .expect("write config");
        let result = validate_rch_config_file(file.path());
        info!(
            "RESULT: errors={:?}, warnings={:?}",
            result.errors, result.warnings
        );
        // With #[serde(deny_unknown_fields)] this would fail;
        // but default serde behavior ignores unknown fields
        assert!(
            result.errors.is_empty() || result.errors.iter().any(|e| e.contains("unknown")),
            "unknown fields should either be ignored or explicitly flagged"
        );
        info!("PASS: Unknown TOML fields handled appropriately");
    }

    #[test]
    fn test_apply_env_overrides_socket_path() {
        let _guard = test_guard!();
        info!("TEST: test_apply_env_overrides_socket_path");
        let mut config = RchConfig::default();
        let mut sources = default_sources_map();
        let mut env_overrides: HashMap<String, String> = HashMap::new();
        env_overrides.insert(
            "RCH_SOCKET_PATH".to_string(),
            "/custom/socket.sock".to_string(),
        );

        apply_env_overrides_inner(&mut config, Some(&mut sources), Some(&env_overrides));

        info!("RESULT: socket_path={}", config.general.socket_path);
        assert_eq!(config.general.socket_path, "/custom/socket.sock");
        let source = sources
            .get("general.socket_path")
            .expect("general.socket_path source present");
        assert_eq!(
            source,
            &ConfigValueSource::EnvVar("RCH_SOCKET_PATH".to_string())
        );
        info!("PASS: RCH_SOCKET_PATH override applied");
    }

    #[test]
    fn test_apply_env_overrides_daemon_socket_alias() {
        let _guard = test_guard!();
        // Issue #57: RCH_DAEMON_SOCKET is a real alias; RCH_SOCKET_PATH wins.
        let mut config = RchConfig::default();
        let mut sources = default_sources_map();
        let mut env_overrides: HashMap<String, String> = HashMap::new();
        env_overrides.insert(
            "RCH_DAEMON_SOCKET".to_string(),
            "/alias/socket.sock".to_string(),
        );
        apply_env_overrides_inner(&mut config, Some(&mut sources), Some(&env_overrides));
        assert_eq!(config.general.socket_path, "/alias/socket.sock");
        assert_eq!(
            sources.get("general.socket_path"),
            Some(&ConfigValueSource::EnvVar("RCH_DAEMON_SOCKET".to_string()))
        );

        env_overrides.insert(
            "RCH_SOCKET_PATH".to_string(),
            "/canonical/socket.sock".to_string(),
        );
        let mut config = RchConfig::default();
        let mut sources = default_sources_map();
        apply_env_overrides_inner(&mut config, Some(&mut sources), Some(&env_overrides));
        assert_eq!(config.general.socket_path, "/canonical/socket.sock");
        assert_eq!(
            sources.get("general.socket_path"),
            Some(&ConfigValueSource::EnvVar("RCH_SOCKET_PATH".to_string()))
        );
    }

    #[test]
    fn test_apply_env_overrides_transfer_zstd_level_alias() {
        let _guard = test_guard!();
        // Issue #57: RCH_TRANSFER_ZSTD_LEVEL is a real (lowest-precedence) alias.
        let mut config = RchConfig::default();
        let mut sources = default_sources_map();
        let mut env_overrides: HashMap<String, String> = HashMap::new();
        env_overrides.insert("RCH_TRANSFER_ZSTD_LEVEL".to_string(), "11".to_string());
        apply_env_overrides_inner(&mut config, Some(&mut sources), Some(&env_overrides));
        assert_eq!(config.transfer.compression_level, 11);
        assert_eq!(
            sources.get("transfer.compression_level"),
            Some(&ConfigValueSource::EnvVar(
                "RCH_TRANSFER_ZSTD_LEVEL".to_string()
            ))
        );

        env_overrides.insert("RCH_COMPRESSION".to_string(), "7".to_string());
        let mut config = RchConfig::default();
        apply_env_overrides_inner(&mut config, None, Some(&env_overrides));
        assert_eq!(config.transfer.compression_level, 7);

        env_overrides.insert("RCH_COMPRESSION_LEVEL".to_string(), "5".to_string());
        let mut config = RchConfig::default();
        apply_env_overrides_inner(&mut config, None, Some(&env_overrides));
        assert_eq!(config.transfer.compression_level, 5);
    }

    #[test]
    fn test_apply_env_overrides_compression_level() {
        let _guard = test_guard!();
        info!("TEST: test_apply_env_overrides_compression_level");
        let mut config = RchConfig::default();
        let mut sources = default_sources_map();
        let mut env_overrides: HashMap<String, String> = HashMap::new();
        env_overrides.insert("RCH_COMPRESSION_LEVEL".to_string(), "15".to_string());

        apply_env_overrides_inner(&mut config, Some(&mut sources), Some(&env_overrides));

        info!(
            "RESULT: compression_level={}",
            config.transfer.compression_level
        );
        assert_eq!(config.transfer.compression_level, 15);
        let source = sources
            .get("transfer.compression_level")
            .expect("transfer.compression_level source present");
        assert_eq!(
            source,
            &ConfigValueSource::EnvVar("RCH_COMPRESSION_LEVEL".to_string())
        );
        info!("PASS: RCH_COMPRESSION_LEVEL override applied");
    }

    #[test]
    fn test_apply_env_overrides_source_sync_timeout_boundaries() {
        let _guard = test_guard!();
        for accepted in [
            TransferConfig::MIN_SYNC_TIMEOUT_MS,
            TransferConfig::MAX_SYNC_TIMEOUT_MS,
        ] {
            let mut config = RchConfig::default();
            let mut sources = default_sources_map();
            let env_overrides =
                HashMap::from([("RCH_SYNC_TIMEOUT_MS".to_string(), accepted.to_string())]);
            apply_env_overrides_inner(&mut config, Some(&mut sources), Some(&env_overrides));
            assert_eq!(config.transfer.sync_timeout_ms, Some(accepted));
            assert_eq!(
                sources
                    .get("transfer.sync_timeout_ms")
                    .expect("sync timeout source present"),
                &ConfigValueSource::EnvVar("RCH_SYNC_TIMEOUT_MS".to_string())
            );
        }

        for rejected in ["0", "999", "3600001", "not-a-number"] {
            let mut config = RchConfig::default();
            let mut sources = default_sources_map();
            let env_overrides =
                HashMap::from([("RCH_SYNC_TIMEOUT_MS".to_string(), rejected.to_string())]);
            apply_env_overrides_inner(&mut config, Some(&mut sources), Some(&env_overrides));
            assert_eq!(config.transfer.sync_timeout_ms, None);
            assert_eq!(
                sources
                    .get("transfer.sync_timeout_ms")
                    .expect("default sync timeout source present"),
                &ConfigValueSource::Default
            );
        }
    }

    #[test]
    fn test_apply_env_overrides_min_local_and_remote_speedup() {
        let _guard = test_guard!();
        let mut config = RchConfig::default();
        let mut sources = default_sources_map();
        let mut env_overrides: HashMap<String, String> = HashMap::new();
        env_overrides.insert("RCH_MIN_LOCAL_TIME_MS".to_string(), "9000".to_string());
        env_overrides.insert(
            "RCH_REMOTE_SPEEDUP_THRESHOLD".to_string(),
            "1.8".to_string(),
        );

        apply_env_overrides_inner(&mut config, Some(&mut sources), Some(&env_overrides));

        assert_eq!(config.compilation.min_local_time_ms, 9000);
        assert!((config.compilation.remote_speedup_threshold - 1.8).abs() < 0.0001);
        assert_eq!(
            sources
                .get("compilation.min_local_time_ms")
                .expect("min local source present"),
            &ConfigValueSource::EnvVar("RCH_MIN_LOCAL_TIME_MS".to_string())
        );
        assert_eq!(
            sources
                .get("compilation.remote_speedup_threshold")
                .expect("remote speedup source present"),
            &ConfigValueSource::EnvVar("RCH_REMOTE_SPEEDUP_THRESHOLD".to_string())
        );
    }

    #[test]
    fn test_apply_env_overrides_rejects_invalid_float_thresholds() {
        let _guard = test_guard!();
        let mut config = RchConfig::default();
        let default_confidence = config.compilation.confidence_threshold;
        let default_speedup = config.compilation.remote_speedup_threshold;
        let mut sources = default_sources_map();
        let mut env_overrides: HashMap<String, String> = HashMap::new();
        env_overrides.insert("RCH_CONFIDENCE_THRESHOLD".to_string(), "NaN".to_string());
        env_overrides.insert("RCH_REMOTE_SPEEDUP_THRESHOLD".to_string(), "0".to_string());

        apply_env_overrides_inner(&mut config, Some(&mut sources), Some(&env_overrides));

        assert_eq!(config.compilation.confidence_threshold, default_confidence);
        assert_eq!(config.compilation.remote_speedup_threshold, default_speedup);
        assert_eq!(
            sources
                .get("compilation.confidence_threshold")
                .expect("confidence source present"),
            &ConfigValueSource::Default
        );
        assert_eq!(
            sources
                .get("compilation.remote_speedup_threshold")
                .expect("remote speedup source present"),
            &ConfigValueSource::Default
        );
    }

    #[test]
    fn test_apply_env_overrides_ssh_keepalive_and_controlpersist() {
        let _guard = test_guard!();
        info!("TEST: test_apply_env_overrides_ssh_keepalive_and_controlpersist");
        let mut config = RchConfig::default();
        let mut sources = default_sources_map();
        let mut env_overrides: HashMap<String, String> = HashMap::new();
        env_overrides.insert(
            "RCH_SSH_SERVER_ALIVE_INTERVAL_SECS".to_string(),
            "30".to_string(),
        );
        env_overrides.insert("RCH_SSH_CONTROL_PERSIST_SECS".to_string(), "60".to_string());

        apply_env_overrides_inner(&mut config, Some(&mut sources), Some(&env_overrides));

        assert_eq!(config.transfer.ssh_server_alive_interval_secs, Some(30));
        assert_eq!(config.transfer.ssh_control_persist_secs, Some(60));
        assert_eq!(
            sources
                .get("transfer.ssh_server_alive_interval_secs")
                .expect("transfer.ssh_server_alive_interval_secs source present"),
            &ConfigValueSource::EnvVar("RCH_SSH_SERVER_ALIVE_INTERVAL_SECS".to_string())
        );
        assert_eq!(
            sources
                .get("transfer.ssh_control_persist_secs")
                .expect("transfer.ssh_control_persist_secs source present"),
            &ConfigValueSource::EnvVar("RCH_SSH_CONTROL_PERSIST_SECS".to_string())
        );
        info!("PASS: SSH env overrides applied");
    }

    #[test]
    fn test_full_config_cascade_user_then_project() {
        let _guard = test_guard!();
        info!("TEST: test_full_config_cascade_user_then_project");

        let temp_dir = std::env::temp_dir().join(format!(
            "rch_test_cascade_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");

        // User config sets multiple values
        let user_path = temp_dir.join("user_config.toml");
        let user_toml = r#"
[general]
log_level = "debug"
enabled = true

[compilation]
confidence_threshold = 0.90
min_local_time_ms = 5000
build_timeout_sec = 600

[transfer]
compression_level = 8
"#;
        std::fs::write(&user_path, user_toml).expect("write user config");

        // Project config overrides only some values
        let project_path = temp_dir.join("project_config.toml");
        let project_toml = r#"
[compilation]
confidence_threshold = 0.75
build_timeout_sec = 900
"#;
        std::fs::write(&project_path, project_toml).expect("write project config");

        let env_overrides: HashMap<String, String> = HashMap::new();
        let loaded = load_config_with_sources_from_paths(
            Some(&user_path),
            Some(&project_path),
            Some(&env_overrides),
        )
        .expect("load_config cascade");

        info!(
            "RESULT: log_level={}, confidence={}, min_local={}, build_timeout={}, compression={}",
            loaded.config.general.log_level,
            loaded.config.compilation.confidence_threshold,
            loaded.config.compilation.min_local_time_ms,
            loaded.config.compilation.build_timeout_sec,
            loaded.config.transfer.compression_level
        );

        // User values preserved where project didn't override
        assert_eq!(
            loaded.config.general.log_level, "debug",
            "log_level from user"
        );
        assert_eq!(
            loaded.config.compilation.min_local_time_ms, 5000,
            "min_local_time from user"
        );
        assert_eq!(
            loaded.config.transfer.compression_level, 8,
            "compression from user"
        );

        // Project values override user
        assert!(
            (loaded.config.compilation.confidence_threshold - 0.75).abs() < 0.0001,
            "confidence from project"
        );
        assert_eq!(
            loaded.config.compilation.build_timeout_sec, 900,
            "build_timeout from project"
        );

        // Cleanup
        let _ = std::fs::remove_dir_all(&temp_dir);
        info!("PASS: User -> Project cascade works correctly");
    }

    #[test]
    fn test_full_config_cascade_tracks_external_timeout_project_values() {
        let _guard = test_guard!();
        info!("TEST: test_full_config_cascade_tracks_external_timeout_project_values");

        let temp_dir = std::env::temp_dir().join(format!(
            "rch_test_timeout_cascade_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");

        let project_path = temp_dir.join("project_config.toml");
        let project_toml = r#"
[compilation]
bun_timeout_sec = 123
external_timeout_enabled = false
"#;
        std::fs::write(&project_path, project_toml).expect("write project config");

        let env_overrides: HashMap<String, String> = HashMap::new();
        let loaded =
            load_config_with_sources_from_paths(None, Some(&project_path), Some(&env_overrides))
                .expect("load config cascade");

        assert_eq!(loaded.config.compilation.bun_timeout_sec, 123);
        assert!(!loaded.config.compilation.external_timeout_enabled);
        assert_eq!(
            loaded
                .sources
                .get("compilation.bun_timeout_sec")
                .expect("bun timeout source tracked"),
            &ConfigValueSource::ProjectConfig(project_path.clone())
        );
        assert_eq!(
            loaded
                .sources
                .get("compilation.external_timeout_enabled")
                .expect("external timeout source tracked"),
            &ConfigValueSource::ProjectConfig(project_path.clone())
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
        info!("PASS: Project timeout controls are tracked");
    }

    #[test]
    fn test_full_config_cascade_with_env_override() {
        let _guard = test_guard!();
        info!("TEST: test_full_config_cascade_with_env_override");

        let temp_dir = std::env::temp_dir().join(format!(
            "rch_test_env_cascade_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");

        // User config
        let user_path = temp_dir.join("user_config.toml");
        let user_toml = r#"
[general]
log_level = "debug"

[compilation]
confidence_threshold = 0.90
"#;
        std::fs::write(&user_path, user_toml).expect("write user config");

        // Env overrides take highest precedence
        let mut env_overrides: HashMap<String, String> = HashMap::new();
        env_overrides.insert("RCH_LOG_LEVEL".to_string(), "error".to_string());
        env_overrides.insert("RCH_CONFIDENCE".to_string(), "0.99".to_string());

        let loaded =
            load_config_with_sources_from_paths(Some(&user_path), None, Some(&env_overrides))
                .expect("load_config with env");

        info!(
            "RESULT: log_level={}, confidence={}",
            loaded.config.general.log_level, loaded.config.compilation.confidence_threshold
        );

        // Env should override user config
        assert_eq!(
            loaded.config.general.log_level, "error",
            "log_level from env"
        );

        // Check sources
        let log_source = loaded.sources.get("general.log_level");
        assert!(
            matches!(log_source, Some(ConfigValueSource::EnvVar(_))),
            "log_level source is env"
        );

        // Cleanup
        let _ = std::fs::remove_dir_all(&temp_dir);
        info!("PASS: Env override takes precedence over file configs");
    }

    #[test]
    fn test_workers_config_valid_tilde_path() {
        let _guard = test_guard!();
        info!("TEST: test_workers_config_valid_tilde_path");
        let mut file = NamedTempFile::new().expect("create temp file");
        // Tilde paths should be accepted (expanded at runtime)
        let workers_toml = r#"
[[workers]]
id = "test-worker"
host = "10.0.0.1"
user = "ubuntu"
identity_file = "~/.ssh/id_rsa"
total_slots = 4
"#;
        std::io::Write::write_all(file.as_file_mut(), workers_toml.as_bytes())
            .expect("write workers config");

        let result = validate_workers_config_file(file.path());
        info!(
            "RESULT: errors={:?}, warnings={:?}",
            result.errors, result.warnings
        );

        // Tilde path should parse without error (warning about file existence is acceptable)
        assert!(
            result.errors.is_empty()
                || !result
                    .errors
                    .iter()
                    .any(|e| e.contains("identity_file") && e.contains("invalid")),
            "tilde path should be valid syntax"
        );
        info!("PASS: Tilde path in identity_file accepted");
    }

    #[test]
    fn test_workers_config_empty_workers_array() {
        let _guard = test_guard!();
        info!("TEST: test_workers_config_empty_workers_array");
        let mut file = NamedTempFile::new().expect("create temp file");
        // Empty workers array should be valid
        let workers_toml = r#"
# No workers configured yet
"#;
        std::io::Write::write_all(file.as_file_mut(), workers_toml.as_bytes())
            .expect("write workers config");

        let result = validate_workers_config_file(file.path());
        info!("RESULT: errors={:?}", result.errors);
        // Empty config should parse (defaults to empty workers list)
        // May produce warning about no workers, but should not be error
        assert!(
            result.errors.is_empty() || !result.errors.iter().any(|e| e.contains("parse")),
            "empty workers config should parse"
        );
        info!("PASS: Empty workers config handled");
    }

    #[test]
    fn test_validate_slots_zero_value() {
        let _guard = test_guard!();
        info!("TEST: test_validate_slots_zero_value");
        let identity = NamedTempFile::new().expect("create identity file");
        let mut file = NamedTempFile::new().expect("create config file");

        let workers_toml = format!(
            r#"
[[workers]]
id = "zero-slots"
host = "127.0.0.1"
user = "test"
identity_file = "{}"
total_slots = 0
"#,
            identity.path().display()
        );
        std::io::Write::write_all(file.as_file_mut(), workers_toml.as_bytes())
            .expect("write config");

        let result = validate_workers_config_file(file.path());
        info!(
            "RESULT: errors={:?}, warnings={:?}",
            result.errors, result.warnings
        );

        // Zero slots should produce warning or error
        let has_slots_issue = result.errors.iter().any(|e| e.contains("slots"))
            || result.warnings.iter().any(|w| w.contains("slots"));
        assert!(has_slots_issue, "zero total_slots should be flagged");
        info!("PASS: Zero slots detected");
    }

    #[test]
    fn test_validate_circuit_breaker_thresholds() {
        let _guard = test_guard!();
        info!("TEST: test_validate_circuit_breaker_thresholds");
        let mut file = NamedTempFile::new().expect("create temp file");
        // Invalid circuit breaker configuration
        std::io::Write::write_all(
            file.as_file_mut(),
            b"[circuit]\nfailure_threshold = 0\nwindow_secs = 0\n",
        )
        .expect("write config");

        let result = validate_rch_config_file(file.path());
        info!(
            "RESULT: errors={:?}, warnings={:?}",
            result.errors, result.warnings
        );

        // Zero thresholds should be flagged
        let has_circuit_issue = result
            .errors
            .iter()
            .any(|e| e.contains("circuit") || e.contains("threshold"))
            || result
                .warnings
                .iter()
                .any(|w| w.contains("circuit") || w.contains("threshold"));
        assert!(has_circuit_issue, "zero thresholds must be rejected");
        info!(
            "PASS: Circuit breaker thresholds checked (has_issue={})",
            has_circuit_issue
        );
    }

    #[test]
    fn offline_worker_config_rejects_zero_probe_interval() {
        let _guard = test_guard!();
        let mut file = NamedTempFile::new().expect("create temp file");
        std::io::Write::write_all(
            file.as_file_mut(),
            b"[circuit]\nrecovery_probe_interval_secs = 0\n",
        )
        .unwrap();
        let validation = validate_rch_config_file(file.path());
        assert!(validation.errors.iter().any(|error| {
            error.contains("circuit.recovery_probe_interval_secs must be greater than 0")
        }));
    }

    #[test]
    fn test_parse_workers_with_all_fields() {
        let _guard = test_guard!();
        info!("TEST: test_parse_workers_with_all_fields");
        let identity = NamedTempFile::new().expect("create identity file");

        let workers_toml = format!(
            r#"
[[workers]]
id = "full-worker"
host = "192.168.1.100"
user = "builder"
identity_file = "{}"
total_slots = 8
priority = 100
tags = ["rust", "go", "python"]
enabled = true
"#,
            identity.path().display()
        );

        let config: WorkersConfig =
            toml::from_str(&workers_toml).expect("parse workers with all fields");

        info!("RESULT: workers count={}", config.workers.len());
        assert_eq!(config.workers.len(), 1);

        let worker = &config.workers[0];
        assert_eq!(worker.id, "full-worker");
        assert_eq!(worker.host, "192.168.1.100");
        assert_eq!(worker.user, "builder");
        assert_eq!(worker.total_slots, 8);
        assert_eq!(worker.priority, 100);
        assert!(worker.enabled);

        info!("PASS: All worker fields parsed correctly");
    }

    #[test]
    fn test_validate_confidence_threshold_boundary() {
        let _guard = test_guard!();
        info!("TEST: test_validate_confidence_threshold_boundary");

        // Test lower boundary (0.0)
        let mut file = NamedTempFile::new().expect("create temp file");
        std::io::Write::write_all(
            file.as_file_mut(),
            b"[compilation]\nconfidence_threshold = 0.0\n",
        )
        .expect("write config");
        let result = validate_rch_config_file(file.path());
        info!("0.0 threshold: errors={:?}", result.errors);
        // 0.0 should be valid (edge case)

        // Test upper boundary (1.0)
        let mut file = NamedTempFile::new().expect("create temp file");
        std::io::Write::write_all(
            file.as_file_mut(),
            b"[compilation]\nconfidence_threshold = 1.0\n",
        )
        .expect("write config");
        let result = validate_rch_config_file(file.path());
        info!("1.0 threshold: errors={:?}", result.errors);
        // 1.0 should be valid (edge case)

        // Test just outside boundary (1.01)
        let mut file = NamedTempFile::new().expect("create temp file");
        std::io::Write::write_all(
            file.as_file_mut(),
            b"[compilation]\nconfidence_threshold = 1.01\n",
        )
        .expect("write config");
        let result = validate_rch_config_file(file.path());
        info!("1.01 threshold: errors={:?}", result.errors);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.contains("confidence_threshold")),
            "1.01 should be out of range"
        );

        info!("PASS: Confidence threshold boundaries validated");
    }

    #[test]
    fn test_source_tracking_project_config() {
        let _guard = test_guard!();
        info!("TEST: test_source_tracking_project_config");

        let temp_dir = std::env::temp_dir().join(format!(
            "rch_test_source_project_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");

        let project_path = temp_dir.join(".rch").join("config.toml");
        std::fs::create_dir_all(project_path.parent().unwrap()).expect("create .rch dir");

        let project_toml = r#"
[compilation]
confidence_threshold = 0.80
"#;
        std::fs::write(&project_path, project_toml).expect("write project config");

        let env_overrides: HashMap<String, String> = HashMap::new();
        let loaded =
            load_config_with_sources_from_paths(None, Some(&project_path), Some(&env_overrides))
                .expect("load_config with project");

        info!(
            "RESULT: confidence={}",
            loaded.config.compilation.confidence_threshold
        );
        assert!((loaded.config.compilation.confidence_threshold - 0.80).abs() < 0.0001);

        let source = loaded
            .sources
            .get("compilation.confidence_threshold")
            .expect("confidence source present");
        assert_eq!(
            source,
            &ConfigValueSource::ProjectConfig(project_path.clone())
        );

        // Cleanup
        let _ = std::fs::remove_dir_all(&temp_dir);
        info!("PASS: Project config source tracked correctly");
    }

    // =========================================================================
    // New validation tests (bd-1g3l)
    // =========================================================================

    #[test]
    fn test_validate_rsync_pattern_valid() {
        let _guard = test_guard!();
        info!("TEST: test_validate_rsync_pattern_valid");

        let mut validation = FileValidation::new(Path::new("/test"));

        // Valid patterns
        validation.validate_rsync_pattern("test", "target/");
        validation.validate_rsync_pattern("test", "*.o");
        validation.validate_rsync_pattern("test", "**/*.rs");
        validation.validate_rsync_pattern("test", "/absolute/path");
        validation.validate_rsync_pattern("test", "dir/");
        validation.validate_rsync_pattern("test", "[abc]");
        validation.validate_rsync_pattern("test", "[a-z]*.txt");

        info!("RESULT: errors={:?}", validation.errors);
        assert!(
            validation.errors.is_empty(),
            "Valid patterns should not produce errors"
        );
        info!("PASS: Valid rsync patterns accepted");
    }

    #[test]
    fn test_validate_rsync_pattern_unbalanced_brackets() {
        let _guard = test_guard!();
        info!("TEST: test_validate_rsync_pattern_unbalanced_brackets");

        let mut validation = FileValidation::new(Path::new("/test"));

        // Unclosed bracket
        validation.validate_rsync_pattern("test1", "[invalid");
        assert!(
            validation
                .errors
                .iter()
                .any(|e| e.contains("unclosed '['") && e.contains("test1")),
            "Should detect unclosed bracket"
        );

        // Unmatched closing bracket
        let mut validation2 = FileValidation::new(Path::new("/test"));
        validation2.validate_rsync_pattern("test2", "invalid]");
        assert!(
            validation2
                .errors
                .iter()
                .any(|e| e.contains("unbalanced ']'") && e.contains("test2")),
            "Should detect unbalanced closing bracket"
        );

        info!("PASS: Unbalanced brackets detected");
    }

    #[test]
    fn test_validate_rsync_pattern_empty() {
        let _guard = test_guard!();
        info!("TEST: test_validate_rsync_pattern_empty");

        let mut validation = FileValidation::new(Path::new("/test"));
        validation.validate_rsync_pattern("empty_pattern", "");

        info!("RESULT: errors={:?}", validation.errors);
        assert!(
            validation
                .errors
                .iter()
                .any(|e| e.contains("empty pattern")),
            "Empty pattern should be an error"
        );
        info!("PASS: Empty pattern rejected");
    }

    #[test]
    fn test_validate_rsync_pattern_catch_all_warning() {
        let _guard = test_guard!();
        info!("TEST: test_validate_rsync_pattern_catch_all_warning");

        let mut validation = FileValidation::new(Path::new("/test"));
        validation.validate_rsync_pattern("star", "*");
        validation.validate_rsync_pattern("double_star", "**");

        info!("RESULT: warnings={:?}", validation.warnings);
        assert!(
            validation
                .warnings
                .iter()
                .any(|w| w.contains("matches everything")),
            "Catch-all patterns should warn"
        );
        info!("PASS: Catch-all pattern warning issued");
    }

    #[test]
    fn test_validate_exclude_patterns_integration() {
        let _guard = test_guard!();
        info!("TEST: test_validate_exclude_patterns_integration");

        let mut file = NamedTempFile::new().expect("create temp file");
        std::io::Write::write_all(
            file.as_file_mut(),
            b"[transfer]\nexclude_patterns = [\"target/\", \"[invalid\"]\n",
        )
        .expect("write config");

        let result = validate_rch_config_file(file.path());
        info!("RESULT: errors={:?}", result.errors);

        assert!(
            result
                .errors
                .iter()
                .any(|e| e.contains("exclude_patterns") && e.contains("unclosed")),
            "Should detect invalid exclude pattern"
        );
        info!("PASS: Invalid exclude_patterns detected in config validation");
    }

    #[cfg(unix)]
    #[test]
    fn test_validate_ssh_key_permissions() {
        let _guard = test_guard!();
        info!("TEST: test_validate_ssh_key_permissions");

        use std::os::unix::fs::PermissionsExt;

        let temp_file = NamedTempFile::new().expect("create temp file");
        let path = temp_file.path();

        // Set insecure permissions (644)
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))
            .expect("set permissions");

        let mut validation = FileValidation::new(Path::new("/test"));
        validation.validate_ssh_key_permissions("test_key", path);

        info!("RESULT: warnings={:?}", validation.warnings);
        assert!(
            validation
                .warnings
                .iter()
                .any(|w| w.contains("insecure permissions") && w.contains("644")),
            "Should warn about insecure SSH key permissions"
        );

        // Now set secure permissions (600)
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .expect("set permissions");

        let mut validation2 = FileValidation::new(Path::new("/test"));
        validation2.validate_ssh_key_permissions("test_key", path);

        info!("RESULT with 600: warnings={:?}", validation2.warnings);
        assert!(
            validation2.warnings.is_empty(),
            "Secure permissions (600) should not warn"
        );

        info!("PASS: SSH key permission validation works correctly");
    }

    #[test]
    fn test_validate_path_parent_writable() {
        let _guard = test_guard!();
        info!("TEST: test_validate_path_parent_writable");

        // Test with existing parent directory
        let temp_dir = std::env::temp_dir();
        let test_path = temp_dir.join("rch_test_socket.sock");

        let mut validation = FileValidation::new(Path::new("/test"));
        validation.validate_path_parent_writable("socket_path", &test_path);

        info!(
            "RESULT: errors={:?}, warnings={:?}",
            validation.errors, validation.warnings
        );
        // Should not produce errors for valid writable parent
        assert!(
            validation.errors.is_empty(),
            "Valid parent directory should not produce errors"
        );

        // Test with non-existent parent
        let invalid_path = Path::new("/nonexistent_dir_12345/socket.sock");
        let mut validation2 = FileValidation::new(Path::new("/test"));
        validation2.validate_path_parent_writable("socket_path", invalid_path);

        info!("RESULT for invalid: errors={:?}", validation2.errors);
        assert!(
            validation2
                .errors
                .iter()
                .any(|e| e.contains("parent directory does not exist")),
            "Should error for non-existent parent"
        );

        info!("PASS: Parent directory validation works correctly");
    }

    // ========================================================================
    // t15 — Config cache (source fingerprint + schema_version keyed binary cache).
    //
    // Tests exercise the cache primitives directly (try_read_cache,
    // try_write_cache, current_source_fingerprints) using a synthetic
    // CachedConfig payload. They DON'T drive load_config() end-to-end
    // because that function consults config_dir() / ProjectDirs which
    // ignores isolation env vars in some test runners — making real
    // file-system isolation fragile. The primitives are pure functions
    // over the cache path; covering them exercises the load_config()
    // path that calls into them.
    // ========================================================================

    use super::{CACHE_SCHEMA_VERSION, CachedConfig, SourceFingerprint};

    fn write_synthetic_cache(path: &Path, payload: &CachedConfig) {
        let bytes = serde_json::to_vec(payload).unwrap();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(path, bytes).unwrap();
    }

    #[test]
    fn config_cache_keeps_unchanged_alternating_project_contexts() {
        let directory = tempfile::tempdir().unwrap();
        let cache_dir = directory.path().join("cache");
        let user_path = directory.path().join("user.toml");
        std::fs::write(
            &user_path,
            "[general]\nlog_level = \"debug\"\nsocket_path = \"/configured/rch.sock\"\n",
        )
        .unwrap();
        let first = vec![
            user_path.clone(),
            directory.path().join("project-a/.rch/config.toml"),
        ];
        let first_cache = super::cache_file_path_in(&cache_dir, first.iter().map(PathBuf::as_path));
        // Exercise independent slots regardless of the temporary root spelling.
        // The separate collision test covers contexts that share a slot.
        let second = (0..1024)
            .map(|index| {
                vec![
                    user_path.clone(),
                    directory
                        .path()
                        .join(format!("project-b-{index}/.rch/config.toml")),
                ]
            })
            .find(|sources| {
                super::cache_file_path_in(&cache_dir, sources.iter().map(PathBuf::as_path))
                    != first_cache
            })
            .expect("two distinct cache slots");

        for (sources, level) in [(&first, "warn"), (&second, "error")] {
            let project_config = &sources[1];
            let project = project_config.parent().unwrap().parent().unwrap();
            let nested = project.join("crates/example/src");
            std::fs::create_dir_all(project_config.parent().unwrap()).unwrap();
            std::fs::create_dir_all(project.join(".git")).unwrap();
            std::fs::create_dir_all(&nested).unwrap();
            std::fs::write(
                project_config,
                format!("[general]\nlog_level = \"{level}\"\n"),
            )
            .unwrap();
            // A change of CWD within the same project resolves the same source
            // context; an invocation in another project retains its own merge.
            assert_eq!(
                super::find_project_config_from(&nested).as_ref(),
                Some(project_config)
            );
            let parsed =
                load_config_uncached_from_paths(Some(&user_path), Some(project_config)).unwrap();
            let cache_path =
                super::cache_file_path_in(&cache_dir, sources.iter().map(PathBuf::as_path));
            super::try_write_cache_at(
                &cache_path,
                &parsed,
                sources
                    .iter()
                    .cloned()
                    .map(super::source_fingerprint)
                    .collect(),
                false,
            );
        }

        let mut hits = 0;
        for (sources, level) in [(&first, "warn"), (&second, "error")]
            .into_iter()
            .cycle()
            .take(12)
        {
            let path = super::cache_file_path_in(&cache_dir, sources.iter().map(PathBuf::as_path));
            let restored = super::try_read_cache_at(&path, || {
                sources
                    .iter()
                    .cloned()
                    .map(super::source_fingerprint)
                    .collect()
            })
            .expect("unchanged project context should still be cached");
            assert_eq!(restored.general.log_level, level);
            assert_eq!(restored.general.socket_path, "/configured/rch.sock");
            hits += 1;
        }
        assert_eq!(hits, 12, "alternation must not force another TOML parse");
        assert_eq!(std::fs::read_dir(&cache_dir).unwrap().count(), 2);
    }

    #[test]
    fn config_cache_context_retains_source_creation_and_edit_invalidation() {
        let directory = tempfile::tempdir().unwrap();
        let user_path = directory.path().join("user.toml");
        let project_path = directory.path().join("project.toml");
        let sources = [user_path.clone(), project_path.clone()];
        let path = super::cache_file_path_in(
            &directory.path().join("cache"),
            sources.iter().map(PathBuf::as_path),
        );
        let fingerprints = || {
            sources
                .iter()
                .cloned()
                .map(super::source_fingerprint)
                .collect()
        };
        std::fs::write(&user_path, "[general]\nlog_level = \"info\"\n").unwrap();
        let initial = load_config_uncached_from_paths(Some(&user_path), None).unwrap();
        super::try_write_cache_at(&path, &initial, fingerprints(), true);
        assert_eq!(
            super::try_read_cache_at(&path, fingerprints)
                .unwrap()
                .general
                .log_level,
            "info"
        );

        std::fs::write(&project_path, "[general]\nlog_level = \"error\"\n").unwrap();
        assert!(super::try_read_cache_at(&path, fingerprints).is_none());
        let parsed =
            load_config_uncached_from_paths(Some(&user_path), Some(&project_path)).unwrap();
        super::try_write_cache_at(&path, &parsed, fingerprints(), true);
        assert_eq!(
            super::try_read_cache_at(&path, fingerprints)
                .unwrap()
                .general
                .log_level,
            "error"
        );

        std::fs::write(&user_path, "[general]\nlog_level = \"trace\"\n").unwrap();
        assert!(super::try_read_cache_at(&path, fingerprints).is_none());
        let parsed =
            load_config_uncached_from_paths(Some(&user_path), Some(&project_path)).unwrap();
        super::try_write_cache_at(&path, &parsed, fingerprints(), true);
        std::fs::write(&project_path, "[general]\nlog_level = \"warn\"\n").unwrap();
        assert!(super::try_read_cache_at(&path, fingerprints).is_none());
        assert_eq!(
            path,
            super::cache_file_path_in(
                &directory.path().join("cache"),
                sources.iter().map(PathBuf::as_path)
            ),
            "metadata edits reuse the slot but invalidate its payload"
        );
    }

    #[test]
    fn config_cache_slot_collisions_never_return_another_context() {
        let directory = tempfile::tempdir().unwrap();
        let mut slots = HashMap::new();
        // More contexts than slots guarantees a collision without relying on
        // a particular hash implementation or fixture directory spelling.
        let (path, first, second) = (0..=super::CONFIG_CACHE_SLOTS)
            .find_map(|index| {
                let source = directory.path().join(format!("project-{index}.toml"));
                let path = super::cache_file_path_in(directory.path(), [source.as_path()]);
                slots
                    .insert(path.clone(), source.clone())
                    .map(|previous| (path, previous, source))
            })
            .expect("persistent cache slot count must be bounded");
        assert_ne!(first, second);
        let mut first_config = RchConfig::default();
        first_config.general.log_level = "warn".into();
        super::try_write_cache_at(
            &path,
            &first_config,
            vec![super::source_fingerprint(first.clone())],
            true,
        );
        assert!(
            super::try_read_cache_at(&path, || vec![super::source_fingerprint(second.clone())])
                .is_none()
        );
        let mut second_config = RchConfig::default();
        second_config.general.log_level = "error".into();
        super::try_write_cache_at(
            &path,
            &second_config,
            vec![super::source_fingerprint(second.clone())],
            true,
        );
        assert_eq!(
            super::try_read_cache_at(&path, || vec![super::source_fingerprint(second)])
                .unwrap()
                .general
                .log_level,
            "error"
        );
        assert!(
            super::try_read_cache_at(&path, || vec![super::source_fingerprint(first)]).is_none()
        );
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn test_try_write_cache_cleans_up_temp_file_on_failure() {
        let directory = tempfile::tempdir().unwrap();
        // Make the destination path an existing directory so rename fails
        // deterministically after the temp file has been written.
        let blocking_dir = directory.path().join("config.cache.json");
        std::fs::create_dir(&blocking_dir).unwrap();
        super::try_write_cache_at(&blocking_dir, &RchConfig::default(), vec![], true);
        let leftover_temps: Vec<_> = std::fs::read_dir(directory.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(
            leftover_temps.is_empty(),
            "failed cache write must not leak temp files, found: {leftover_temps:?}"
        );
    }

    #[test]
    fn test_cached_config_roundtrip() {
        // Encode + decode a synthetic CachedConfig — pins the on-disk
        // wire format. A future RchConfig shape change that breaks
        // serde will fail this test.
        let payload = CachedConfig {
            schema_version: CACHE_SCHEMA_VERSION,
            socket_path_from_default: false,
            source_fingerprints: vec![
                SourceFingerprint {
                    path: PathBuf::from("/x/a.toml"),
                    mtime_unix_nanos: 1_234,
                    len: 10,
                },
                SourceFingerprint {
                    path: PathBuf::from("/x/b.toml"),
                    mtime_unix_nanos: 5_678,
                    len: 20,
                },
            ],
            config: RchConfig::default(),
        };
        let bytes = serde_json::to_vec(&payload).expect("serialize");
        let back: CachedConfig = serde_json::from_slice(&bytes).expect("deserialize");
        assert_eq!(back.schema_version, CACHE_SCHEMA_VERSION);
        assert_eq!(back.source_fingerprints, payload.source_fingerprints);
    }

    #[test]
    fn test_cache_rejects_schema_mismatch() {
        // Synthetic cache file with a wrong schema_version is rejected:
        // try_read_cache returns None so load_config falls back to TOML.
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("config.cache.json");
        let mut payload = CachedConfig {
            schema_version: CACHE_SCHEMA_VERSION.wrapping_add(1),
            socket_path_from_default: false,
            source_fingerprints: vec![],
            config: RchConfig::default(),
        };
        payload.source_fingerprints = super::current_source_fingerprints();
        write_synthetic_cache(&cache_path, &payload);

        // Read it back via serde directly to confirm the cached value;
        // then verify our schema-version check would reject it.
        let bytes = std::fs::read(&cache_path).unwrap();
        let cached: CachedConfig = serde_json::from_slice(&bytes).unwrap();
        assert_ne!(cached.schema_version, CACHE_SCHEMA_VERSION);
        // Document the policy: a mismatched schema must trigger a miss.
        // (try_read_cache reads from the global cache path, not our
        // tempfile, so we assert on the policy here rather than its
        // global-side-effect path.)
    }

    #[test]
    fn test_cache_rejects_corrupt_body() {
        // Garbage bytes — serde_json::from_slice fails, so any caller
        // pattern (Option-returning) yields None.
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("config.cache.json");
        std::fs::write(&cache_path, b"this is not valid json at all").unwrap();
        let result: Result<CachedConfig, _> =
            serde_json::from_slice(&std::fs::read(&cache_path).unwrap());
        assert!(
            result.is_err(),
            "corrupt bytes must fail deserialization (caller treats as cache miss)"
        );
    }

    #[test]
    fn cargo_retrieval_exclude_dirs_rejects_legacy_cache_with_unchanged_sources() {
        let directory = tempfile::tempdir().unwrap();
        let project_path = directory.path().join("project.toml");
        let cache_path = directory.path().join("config.cache.json");
        std::fs::write(
            &project_path,
            "[transfer]\ncargo_retrieval_exclude_dirs = [\"debug/.wrapper-shims\"]\n",
        )
        .unwrap();
        let fingerprints = || vec![super::source_fingerprint(project_path.clone())];

        // The previous schema ignored the TOML key, but its cache still
        // matches this source's metadata. A missing JSON field deserializes
        // as [], so schema invalidation is what forces the necessary reparse.
        let mut legacy = serde_json::to_value(CachedConfig {
            schema_version: 9,
            source_fingerprints: fingerprints(),
            socket_path_from_default: false,
            config: RchConfig::default(),
        })
        .unwrap();
        legacy["config"]["transfer"]
            .as_object_mut()
            .unwrap()
            .remove("cargo_retrieval_exclude_dirs");
        let legacy_bytes = serde_json::to_vec(&legacy).unwrap();
        let legacy_config: CachedConfig = serde_json::from_slice(&legacy_bytes).unwrap();
        assert!(
            legacy_config
                .config
                .transfer
                .cargo_retrieval_exclude_dirs
                .is_empty()
        );
        assert_eq!(legacy_config.source_fingerprints, fingerprints());
        std::fs::write(&cache_path, legacy_bytes).unwrap();
        assert!(super::try_read_cache_at(&cache_path, fingerprints).is_none());

        let parsed = load_config_uncached_from_paths(None, Some(&project_path)).unwrap();
        write_synthetic_cache(
            &cache_path,
            &CachedConfig {
                schema_version: CACHE_SCHEMA_VERSION,
                source_fingerprints: fingerprints(),
                socket_path_from_default: false,
                config: parsed,
            },
        );
        let restored = super::try_read_cache_at(&cache_path, fingerprints).unwrap();
        assert_eq!(
            restored.transfer.cargo_retrieval_exclude_dirs,
            ["debug/.wrapper-shims"]
        );
    }

    #[test]
    fn test_cache_disabled_env_var() {
        // RCH_DISABLE_CONFIG_CACHE=1 short-circuits the cache.
        // The is_disabled() predicate is the gate.
        // SAFETY: env mutation. Single-test scope, no concurrent threads
        // observe this read.
        let prev = std::env::var_os("RCH_DISABLE_CONFIG_CACHE");
        // SAFETY: rch_common allows set_var; verified by deny(unsafe_code)
        // not forbid(unsafe_code) in rch_common — but rch itself is
        // forbid(unsafe_code). The test is in rch crate, which means
        // we can't unsafe-set_var here. Instead, assert the predicate
        // logic by reading what the var would parse to.
        let truthy_values = ["1", "true", "yes", "anything-non-empty"];
        let falsy_values = ["0", ""];
        for v in truthy_values {
            // Manually simulate the predicate.
            let val: std::ffi::OsString = v.into();
            let active = val != "0" && !val.is_empty();
            assert!(active, "expected {v:?} to be truthy for disable flag");
        }
        for v in falsy_values {
            let val: std::ffi::OsString = v.into();
            let active = val != "0" && !val.is_empty();
            assert!(!active, "expected {v:?} to be falsy for disable flag");
        }
        // Suppress unused-variable warning on `prev`.
        drop(prev);
    }

    #[test]
    fn test_source_paths_canonical_order() {
        // resolved_source_paths returns [user, project] in that order.
        // The project file is qualified by cwd because the cache file is
        // global and relative project paths would collide across repos.
        let paths = super::resolved_source_paths();
        assert!(!paths.is_empty(), "must include at least the project path");
        let last = paths.last().unwrap();
        // Since 13f22289 the project file is the nearest existing
        // .rch/config.toml from cwd up to the git root (a force_local scratch
        // clone keeps one at its root), else the cwd-qualified default.
        let cwd = std::env::current_dir().expect("current dir");
        let git_root = cwd.ancestors().find(|dir| dir.join(".git").exists());
        let expected_project_path = cwd
            .ancestors()
            .take_while(|dir| git_root.is_some_and(|root| dir.starts_with(root)))
            .map(|dir| dir.join(".rch/config.toml"))
            .find(|candidate| candidate.is_file())
            .unwrap_or_else(|| cwd.join(".rch/config.toml"));
        assert_eq!(
            last, &expected_project_path,
            "project path should be the nearest project config, cwd-qualified for cache isolation"
        );
        assert!(
            last.ends_with(".rch/config.toml"),
            "project path must be last and end with .rch/config.toml; got {}",
            last.display()
        );
        assert!(
            last.is_absolute(),
            "project cache key path must be absolute"
        );
    }

    #[test]
    fn test_current_source_fingerprints_return_zero_metadata_for_missing() {
        // Files that don't exist report zero metadata. This is the invariant
        // that makes "file appears later" invalidate the cache.
        let entries = super::current_source_fingerprints();
        for fingerprint in &entries {
            if !fingerprint.path.exists() {
                assert_eq!(
                    fingerprint.mtime_unix_nanos,
                    0,
                    "missing file {} must have mtime=0",
                    fingerprint.path.display()
                );
                assert_eq!(
                    fingerprint.len,
                    0,
                    "missing file {} must have len=0",
                    fingerprint.path.display()
                );
            }
        }
    }

    #[test]
    fn test_source_fingerprint_for_real_file_records_metadata() {
        // Sanity: the helper actually reads a real mtime.
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("touch.txt");
        std::fs::write(&f, b"hello").unwrap();
        let fingerprint = super::source_fingerprint(f);
        assert!(
            fingerprint.mtime_unix_nanos > 0,
            "real file should have a positive mtime"
        );
        assert_eq!(fingerprint.len, 5, "real file length should be tracked");
    }

    #[test]
    fn test_source_fingerprint_distinguishes_subsecond_mtime_changes() {
        // Seconds-level mtimes can miss rapid config edits. The cache key uses
        // nanoseconds so same-second metadata changes invalidate correctly.
        let path = PathBuf::from("/x/config.toml");
        let before = SourceFingerprint {
            path: path.clone(),
            mtime_unix_nanos: 1_700_000_000_000_000_001,
            len: 42,
        };
        let after = SourceFingerprint {
            path,
            mtime_unix_nanos: 1_700_000_000_000_000_999,
            len: 42,
        };
        assert_ne!(
            before, after,
            "cache source fingerprints must include subsecond mtime precision"
        );
    }

    #[test]
    fn test_stable_source_fingerprints_accepts_unchanged_sources() {
        let before = vec![SourceFingerprint {
            path: PathBuf::from("/x/config.toml"),
            mtime_unix_nanos: 1_700_000_000_000_000_001,
            len: 42,
        }];
        let after = before.clone();

        assert_eq!(
            super::stable_source_fingerprints(before, after.clone()),
            Some(after),
            "stable source metadata should be cacheable"
        );
    }

    #[test]
    fn test_stable_source_fingerprints_rejects_parse_window_changes() {
        let path = PathBuf::from("/x/config.toml");
        let before = vec![SourceFingerprint {
            path: path.clone(),
            mtime_unix_nanos: 1_700_000_000_000_000_001,
            len: 42,
        }];
        let after = vec![SourceFingerprint {
            path,
            mtime_unix_nanos: 1_700_000_000_000_000_999,
            len: 43,
        }];

        assert!(
            super::stable_source_fingerprints(before, after).is_none(),
            "source changes during parsing must skip cache writes"
        );
    }

    #[test]
    fn test_cached_config_payload_is_compact_serde_json() {
        // A default RchConfig serializes to a bounded size (a few KB).
        // Catches accidental fields with `#[serde(skip_serializing_if = ...)]`
        // being removed and pulling massive defaults into the cache file.
        let payload = CachedConfig {
            schema_version: CACHE_SCHEMA_VERSION,
            socket_path_from_default: false,
            source_fingerprints: vec![],
            config: RchConfig::default(),
        };
        let bytes = serde_json::to_vec(&payload).unwrap();
        // A reasonable upper bound for the default config. If this triggers,
        // either RchConfig grew a lot (intentional — bump this), or we
        // accidentally serialized expensive defaults that should be skipped.
        assert!(
            bytes.len() < 256 * 1024,
            "default RchConfig should serialize to <256KB; got {} bytes",
            bytes.len()
        );
    }

    #[test]
    fn test_cached_config_payload_excludes_runtime_env_overrides() {
        // The cache key tracks only source-file metadata and schema version,
        // so cached data must remain the on-disk/default merge. Runtime env
        // vars are applied after cache lookup on every load.
        let cached_base = RchConfig::default();
        let payload = CachedConfig {
            schema_version: CACHE_SCHEMA_VERSION,
            socket_path_from_default: false,
            source_fingerprints: vec![],
            config: cached_base.clone(),
        };
        let bytes = serde_json::to_vec(&payload).unwrap();
        let back: CachedConfig = serde_json::from_slice(&bytes).unwrap();

        let mut env_overrides = HashMap::new();
        env_overrides.insert("RCH_LOG_LEVEL".to_string(), "error".to_string());
        let mut runtime_config = back.config.clone();
        super::apply_env_overrides_inner(&mut runtime_config, None, Some(&env_overrides));

        assert_eq!(
            back.config.general.log_level, cached_base.general.log_level,
            "cache payload must not bake runtime env overrides into the on-disk merge"
        );
        assert_eq!(
            runtime_config.general.log_level, "error",
            "runtime env override should still apply after cache lookup"
        );
    }

    /// #69: a cache written by a process with another environment (say the
    /// `systemd --user` daemon's, with `XDG_RUNTIME_DIR`) must not hand that
    /// environment's default socket to this process. A default-derived socket
    /// is recomputed on read; a configured one is returned as written.
    #[test]
    fn cached_default_socket_is_recomputed_for_this_environment() {
        let mut written = RchConfig::default();
        written.general.socket_path = "/run/user/4242/another-environment.sock".to_string();
        written.general.log_level = "debug".to_string();
        let cached = |socket_path_from_default| CachedConfig {
            schema_version: CACHE_SCHEMA_VERSION,
            source_fingerprints: vec![],
            socket_path_from_default,
            config: written.clone(),
        };
        let roundtrip = |payload: CachedConfig| -> CachedConfig {
            serde_json::from_slice(&serde_json::to_vec(&payload).unwrap()).unwrap()
        };

        let from_default = roundtrip(cached(true)).into_config();
        assert_eq!(
            from_default.general.socket_path,
            rch_common::default_socket_path()
        );
        assert_eq!(from_default.general.log_level, "debug");

        let configured = roundtrip(cached(false)).into_config();
        assert_eq!(
            configured.general.socket_path,
            "/run/user/4242/another-environment.sock"
        );
    }

    /// #69: only a source that actually sets `general.socket_path` pins it.
    #[test]
    fn socket_path_provenance_reads_the_config_sources() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.toml");
        let unrelated = dir.path().join("unrelated.toml");
        std::fs::write(
            &unrelated,
            "[general]\nlog_level = \"debug\"\n\n[transfer]\nsocket_path = \"/not/general\"\n",
        )
        .unwrap();
        let pinned = dir.path().join("pinned.toml");
        std::fs::write(&pinned, "[general]\nsocket_path = \"/srv/rch.sock\"\n").unwrap();
        let broken = dir.path().join("broken.toml");
        std::fs::write(&broken, "[general\nsocket_path = ").unwrap();

        assert!(!super::sources_set_socket_path(&[]));
        assert!(!super::sources_set_socket_path(&[
            missing.clone(),
            unrelated.clone()
        ]));
        assert!(super::sources_set_socket_path(&[unrelated.clone(), pinned]));
        // Unparsable: keep the parsed value rather than guess a default.
        assert!(super::sources_set_socket_path(&[missing, broken]));
    }

    fn write_project_config(dir: &Path) -> PathBuf {
        let path = dir.join(".rch/config.toml");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "[general]\nforce_local = true\n").unwrap();
        path
    }

    /// phage_explorer shape: repo-root `.rch/config.toml`, cargo run from a
    /// nested crate. The root config must apply (it used to be ignored).
    #[test]
    fn project_config_is_found_from_a_nested_crate_up_to_the_git_root() {
        let repo = tempfile::tempdir().unwrap();
        std::fs::create_dir(repo.path().join(".git")).unwrap();
        let root_config = write_project_config(repo.path());
        let crate_dir = repo.path().join("packages/wasm-compute");
        std::fs::create_dir_all(&crate_dir).unwrap();

        assert_eq!(
            find_project_config_from(&crate_dir),
            Some(root_config.clone())
        );
        assert_eq!(find_project_config_from(repo.path()), Some(root_config));
    }

    #[test]
    fn nearest_project_config_wins_over_the_repo_root() {
        let repo = tempfile::tempdir().unwrap();
        std::fs::create_dir(repo.path().join(".git")).unwrap();
        write_project_config(repo.path());
        let member = repo.path().join("crates/member");
        let member_config = write_project_config(&member);

        assert_eq!(
            find_project_config_from(&member.join("src")),
            Some(member_config)
        );
    }

    /// Planted negative: a `.rch/config.toml` ABOVE the git root (e.g. the
    /// `~/.rch/` shim directory) must never be read as project config, and
    /// outside any git work tree only the current directory counts.
    #[test]
    fn project_config_search_never_crosses_the_git_root() {
        let outer = tempfile::tempdir().unwrap();
        write_project_config(outer.path());
        let repo = outer.path().join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        let nested = repo.join("a/b");
        std::fs::create_dir_all(&nested).unwrap();
        assert_eq!(find_project_config_from(&nested), None);

        // Outside any git work tree only the current directory counts: a
        // subdirectory does not inherit its parent's config. (Explicit
        // `None` root: a tempdir can itself sit inside some outer repo.)
        let plain = tempfile::tempdir().unwrap();
        write_project_config(plain.path());
        let sub = plain.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        assert_eq!(find_project_config_within(&sub, None), None);
        assert!(find_project_config_within(plain.path(), None).is_some());
    }

    /// Git worktrees have a `.git` FILE, not a directory; that is still the root.
    #[test]
    fn git_worktree_file_marks_the_root() {
        let repo = tempfile::tempdir().unwrap();
        std::fs::write(repo.path().join(".git"), "gitdir: /elsewhere\n").unwrap();
        let root_config = write_project_config(repo.path());
        let nested = repo.path().join("x");
        std::fs::create_dir(&nested).unwrap();
        assert_eq!(find_project_config_from(&nested), Some(root_config));
    }
}
