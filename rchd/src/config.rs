//! Configuration loading for the RCH daemon.
//!
//! Loads worker definitions from workers.toml and daemon settings from config.toml.

use anyhow::{Context, Result};
use rch_common::{RchConfig, SelfTestConfig, WorkerConfig, validate_remote_base};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};

const RCH_CONFIG_DIR_ENV: &str = "RCH_CONFIG_DIR";

/// Default config directory name.
const CONFIG_DIR_NAME: &str = "rch";

/// Default workers config file name.
const WORKERS_FILE_NAME: &str = "workers.toml";

/// Default daemon config file name.
#[allow(dead_code)] // Used when daemon config loading is integrated
const DAEMON_FILE_NAME: &str = "daemon.toml";

/// Daemon configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonConfig {
    /// Parsed for compatibility but not read (bd-bnuko): rchd listens on
    /// `--socket`, else `RCH_SOCKET_PATH` / `RCH_DAEMON_SOCKET`, else
    /// config.toml `[general].socket_path` (`daemon_socket_for_startup`), the
    /// same sources `rch` connects with, so hook and daemon cannot disagree.
    #[serde(default = "default_socket_path")]
    pub socket_path: PathBuf,

    /// Health check interval in seconds.
    ///
    /// Normal cadence. Offline workers use `[circuit].recovery_probe_interval_secs`.
    #[serde(default = "default_health_interval")]
    pub health_check_interval_secs: u64,

    /// Total wall-clock budget for one worker health/recovery probe, including
    /// SSH setup and its command. Consecutive failures govern down-marking.
    #[serde(default = "default_worker_timeout")]
    pub worker_timeout_secs: u64,

    /// Maximum concurrent jobs per worker slot.
    ///
    /// Parsed for compatibility but not read: admission is one reservation
    /// per slot, so setting this changes nothing.
    #[serde(default = "default_max_jobs_per_slot")]
    pub max_jobs_per_slot: u32,

    /// Enable SSH connection pooling.
    #[serde(default = "default_true")]
    pub connection_pooling: bool,

    /// Base log level at startup (trace, debug, info, warn, error, off), below
    /// `RCH_LOG_LEVEL`, `--verbose` and `RUST_LOG`; any other value is ignored
    /// with a warning (bd-bnuko, `daemon_log_level` in main.rs).
    #[serde(default = "default_log_level")]
    pub log_level: String,

    /// Worker cache cleanup settings.
    #[serde(default)]
    pub cache_cleanup: CacheCleanupConfig,

    /// Stale per-job `.rch-target-*` directory reaper settings.
    ///
    /// Ignored since bd-28xs5: the reaper is configured from
    /// `[remediation.pooled_target]` in config.toml (plus env overrides).
    #[serde(default)]
    pub stale_target_reap: StaleTargetReapConfig,

    /// Build queue settings.
    #[serde(default)]
    pub queue: QueueConfig,

    /// Builds of one project a worker may run at once, each in its own mirror
    /// (`<root>.rch-lane-<k>`), keyed by worker id (bd-sgvod). Unlisted
    /// workers keep one lane. Each lane costs a full extra mirror on disk.
    #[serde(default)]
    pub project_lanes: std::collections::HashMap<String, u32>,
}

/// Configuration for build queueing when all workers are busy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueConfig {
    /// Parsed for compatibility but not read: rchd always queues a build when
    /// every worker is busy, up to `max_depth` builds for `timeout_secs` each,
    /// and only then falls back to local (or refuses where remote is required).
    /// Setting it to false does not turn queueing off.
    #[serde(default)]
    pub enabled: bool,

    /// Maximum number of builds that can be queued (0 = unlimited).
    /// A client that may wait asks a full queue again until its wait is used up.
    #[serde(default = "default_max_queue_depth")]
    pub max_depth: usize,

    /// Maximum time a compilation can wait in queue (seconds) before timing
    /// out; a timed-out build falls back to local, or is refused where remote
    /// is required. An `rch exec --job` request never falls back, so its own
    /// longer wait is honoured up to 24 h (bd-decdd).
    #[serde(default = "default_queue_timeout")]
    pub timeout_secs: u64,
}

fn default_max_queue_depth() -> usize {
    100
}

fn default_queue_timeout() -> u64 {
    300 // 5 minutes
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_depth: default_max_queue_depth(),
            timeout_secs: default_queue_timeout(),
        }
    }
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            socket_path: default_socket_path(),
            health_check_interval_secs: 30,
            worker_timeout_secs: 10,
            max_jobs_per_slot: 1,
            connection_pooling: true,
            log_level: "info".to_string(),
            cache_cleanup: CacheCleanupConfig::default(),
            stale_target_reap: StaleTargetReapConfig::default(),
            queue: QueueConfig::default(),
            project_lanes: std::collections::HashMap::new(),
        }
    }
}

/// Configuration for the daemon-side worker sweep that reaps *stale* per-job
/// `.rch-target-*-job-*` / `.rch-target-*-pid-*` directories across **all**
/// project dirs under each worker's `remote_base`.
///
/// This complements the orchestrator-hook reaper (which only reaps the single
/// repo being built): orphaned per-job target dirs in repos nobody is currently
/// rch-building accumulate forever otherwise. Ships **default-OFF** in this
/// release: it is an autonomous periodic deleter pointed at `/data/projects`, the
/// exact class of mechanism behind a prior fleet-wide carnage incident, so it is
/// opt-in until canary-soaked (then the default may flip to ON). Enable with
/// `enabled = true` or env `RCH_WORKER_REAP_ENABLE=1`; conservative thresholds
/// apply once on (120-minute sweep interval, 12h idle floor).
///
/// `remote_base` is the **remote repo sync-root** — the directory rch rsyncs each
/// repo into on the worker (`<sync-root>/<repo>`), with per-job target dirs
/// landing directly inside as `<sync-root>/<repo>/.rch-target-*-job-*`. This is
/// the canonical remote root from `[path_topology]` (the value
/// `rch::hook::map_sync_root_to_remote_root` uses via `policy.canonical_root()`
/// when translating a local repo path to its on-worker destination), NOT the
/// `cache_cleanup`/`transfer` `/tmp/rch` base. It therefore defaults to
/// [`rch_common::DEFAULT_CANONICAL_PROJECT_ROOT`] (`/data/projects`) so the sweep
/// scans exactly where rch actually places per-job dirs and cannot drift.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaleTargetReapConfig {
    /// Enable the periodic worker-side stale-target sweep.
    #[serde(default = "default_worker_reap_enabled")]
    pub enabled: bool,

    /// Sweep interval in minutes.
    #[serde(default = "default_worker_reap_interval_mins")]
    pub interval_mins: u64,

    /// Idle threshold in hours: a per-job dir is reaped only if neither it nor any
    /// descendant has been modified within this window. Floored at 1h.
    #[serde(default = "default_worker_reap_idle_hours")]
    pub idle_hours: u32,

    /// Remote repo sync-root holding `<repo>/.rch-target-*-job-*` (the on-worker
    /// destination rch rsyncs each repo into). Defaults to the canonical project
    /// root (`/data/projects`); override only if your `[path_topology]`
    /// `canonical_root` differs on the workers.
    #[serde(default = "default_reaper_remote_base")]
    pub remote_base: String,

    /// LONG idle window for POOLED (`-pool-`) dirs in hours; 0 disables the
    /// pooled pass (bead 6dj11). Pooled dirs are reused warm caches — default
    /// 168h (7 days), floored at 24h when non-zero.
    #[serde(default = "default_worker_reap_pooled_idle_hours")]
    pub pooled_idle_hours: u32,

    /// Per-worker byte budget (GiB) across all reap-class target dirs; 0
    /// disables (the ship default). Over budget after the TTL passes, the
    /// sweep evicts oldest-idle-first among dirs past the short idle window
    /// until back under (bead 6dj11).
    #[serde(default = "default_worker_reap_max_cache_gb")]
    pub max_cache_gb: u32,

    /// Where pooled target stores are PLACED on the worker (issue #64). When
    /// set, the sweep walks this root in addition to [`Self::remote_base`],
    /// since warm pools then live off the repo mirror tree. Unset keeps
    /// the mirror root as the only configured root unless extra roots are set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_base: Option<String>,

    /// Additional operator-configured roots to scan for the same stale target
    /// classes. Shared with `rch gc`; no extra roots are added by default.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gc_extra_roots: Vec<String>,
}

fn default_worker_reap_pooled_idle_hours() -> u32 {
    rch_common::remediation_config::DEFAULT_POOLED_REAPER_POOLED_IDLE_HOURS
}

fn default_worker_reap_max_cache_gb() -> u32 {
    rch_common::remediation_config::DEFAULT_POOLED_REAPER_MAX_CACHE_GB
}

fn default_worker_reap_enabled() -> bool {
    // Default-OFF: opt-in until canary-soaked. This is an autonomous periodic
    // deleter targeting /data/projects; do not auto-arm it fleet-wide in one
    // release. Flip to `true` (and bump the release) after a soak.
    false
}

fn default_worker_reap_interval_mins() -> u64 {
    120
}

fn default_worker_reap_idle_hours() -> u32 {
    12
}

/// Default scan base for the worker-side reaper: the remote repo sync-root where
/// rch places per-job target dirs (`<sync-root>/<repo>/.rch-target-*-job-*`).
///
/// This is the canonical project root (`/data/projects`), the SAME value
/// `rch::hook::map_sync_root_to_remote_root` resolves via `policy.canonical_root()`
/// when picking the on-worker rsync destination — so the reaper tracks rch's real
/// sync target and cannot drift. It is deliberately NOT the `/tmp/rch`
/// `cache_cleanup`/`transfer` base (no per-job target dirs live there).
fn default_reaper_remote_base() -> String {
    rch_common::DEFAULT_CANONICAL_PROJECT_ROOT.to_string()
}

impl Default for StaleTargetReapConfig {
    fn default() -> Self {
        Self {
            enabled: default_worker_reap_enabled(),
            interval_mins: default_worker_reap_interval_mins(),
            idle_hours: default_worker_reap_idle_hours(),
            remote_base: default_reaper_remote_base(),
            pooled_idle_hours: default_worker_reap_pooled_idle_hours(),
            max_cache_gb: default_worker_reap_max_cache_gb(),
            store_base: None,
            gc_extra_roots: Vec::new(),
        }
    }
}

impl StaleTargetReapConfig {
    /// Apply environment-variable overrides, mirroring the hook's env knobs so
    /// operators can tune the daemon sweep without editing config files.
    ///
    /// - `RCH_WORKER_REAP_DISABLE=1` (or `true`) force-disables the sweep.
    /// - `RCH_WORKER_REAP_INTERVAL_MINS` overrides the sweep interval (min 1).
    /// - `RCH_STALE_TARGET_REAP_HOURS` overrides the idle threshold (shared with
    ///   the orchestrator reaper), floored at 1h.
    pub fn with_env_overrides(mut self) -> Self {
        // Opt-in enable (the feature ships default-OFF). Applied before DISABLE so
        // that an explicit DISABLE always wins as the safety override.
        if let Ok(v) = std::env::var("RCH_WORKER_REAP_ENABLE") {
            let v = v.trim().to_ascii_lowercase();
            if v == "1" || v == "true" || v == "yes" {
                self.enabled = true;
            }
        }
        if let Ok(v) = std::env::var("RCH_WORKER_REAP_DISABLE") {
            let v = v.trim().to_ascii_lowercase();
            if v == "1" || v == "true" || v == "yes" {
                self.enabled = false;
            }
        }
        if let Ok(v) = std::env::var("RCH_WORKER_REAP_INTERVAL_MINS")
            && let Ok(mins) = v.trim().parse::<u64>()
        {
            self.interval_mins = mins.max(1);
        }
        if let Ok(v) = std::env::var("RCH_STALE_TARGET_REAP_HOURS")
            && let Ok(hours) = v.trim().parse::<u32>()
        {
            self.idle_hours = hours.max(rch_common::stale_target_reap::MIN_IDLE_HOURS);
        }
        self
    }

    /// Build the reaper config from the central remediation config
    /// (`remediation.pooled_target`) instead of this module's hardcoded defaults
    /// (bd-28xs5). Env overrides ([`Self::with_env_overrides`]) still apply on
    /// top of the result. The [`Default`] impl mirrors the central defaults; the
    /// `drift_guard_stale_target_reap` test fails if the two ever diverge.
    #[must_use]
    pub fn from_remediation(rem: &rch_common::remediation_config::RemediationConfig) -> Self {
        Self {
            enabled: rem.pooled_target.reaper_enabled,
            interval_mins: rem.pooled_target.reaper_interval_mins,
            idle_hours: rem.pooled_target.reaper_idle_hours,
            remote_base: rem.pooled_target.remote_base.clone(),
            pooled_idle_hours: rem.pooled_target.reaper_pooled_idle_hours,
            max_cache_gb: rem.pooled_target.reaper_max_cache_gb,
            store_base: rem.pooled_target.store_base.clone(),
            gc_extra_roots: rem.pooled_target.gc_extra_roots.clone(),
        }
    }
}

/// Configuration for automatic cache cleanup on workers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheCleanupConfig {
    /// Enable automatic cache cleanup.
    #[serde(default = "default_cleanup_enabled")]
    pub enabled: bool,

    /// Scheduled cleanup interval in seconds. Earlier pressure sweeps check
    /// fresh build-disk pressure at most once per minute, with a five-minute
    /// per-worker retry delay, while retaining the normal idle requirement.
    #[serde(default = "default_cleanup_interval")]
    pub interval_secs: u64,

    /// Maximum cache age in hours before pruning.
    #[serde(default = "default_max_cache_age")]
    pub max_cache_age_hours: u64,

    /// Minimum free disk space in GB to maintain.
    /// Scheduled cleanup is more aggressive below this threshold. Early
    /// cleanup starts at the largest of this value, the scheduler warning
    /// floor (25 GiB) and the free space a large build needs
    /// (`[selection] min_free_gb` plus a 30 GiB budget, 40 GiB by default).
    /// Source caches keep their age threshold. If space is still short,
    /// the daemon evicts staging target stores idle for at least an hour,
    /// oldest first, stopping as soon as free space reaches the trigger.
    #[serde(default = "default_min_free_gb")]
    pub min_free_gb: u64,

    /// Minimum idle time (seconds) for worker before cleanup is allowed.
    /// Prevents cleanup from interfering with active builds.
    #[serde(default = "default_idle_threshold")]
    pub idle_threshold_secs: u64,

    /// Fallback staging root (must match transfer.remote_base).
    /// A worker's remote_base override takes precedence for that worker.
    #[serde(default = "default_remote_base")]
    pub remote_base: String,
}

fn default_cleanup_enabled() -> bool {
    true
}

fn default_cleanup_interval() -> u64 {
    3600 // 1 hour
}

fn default_max_cache_age() -> u64 {
    72 // 3 days
}

fn default_min_free_gb() -> u64 {
    10 // 10 GB minimum free space
}

fn default_idle_threshold() -> u64 {
    60 // 1 minute idle before cleanup
}

fn default_remote_base() -> String {
    // Must agree with rch_common::default_remote_base and reclaim.rs — the
    // managed `/data/tmp` ephemeral-build zone, not RAM-backed /tmp. See
    // rch_common::default_remote_base for the rationale.
    "/data/tmp/rch".to_string()
}

impl Default for CacheCleanupConfig {
    fn default() -> Self {
        Self {
            enabled: default_cleanup_enabled(),
            interval_secs: default_cleanup_interval(),
            max_cache_age_hours: default_max_cache_age(),
            min_free_gb: default_min_free_gb(),
            idle_threshold_secs: default_idle_threshold(),
            remote_base: default_remote_base(),
        }
    }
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

    /// Operator-declared named tool probes:
    /// `tools = [{ name = "clang", command = ["clang", "--version"] }]`.
    ///
    /// Each is run on the worker as the configured user and verified by exit
    /// status, so `--require-tool` gates on evidence rather than on a tag
    /// somebody remembered to write.
    #[serde(default)]
    pub tools: Vec<rch_common::types::WorkerToolProbe>,

    /// Host OS this worker builds on (`linux`, `darwin`, `windows`).
    ///
    /// Unlike [`Self::tags`], which are descriptive, this **gates** admission:
    /// declaring it makes the worker exclusive to commands that require that OS
    /// (a `--target *-pc-windows-msvc` build, say). Omit it for an ordinary
    /// worker that should remain a candidate for any job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,

    /// Maximum additional allocation per job in GiB, including cold retries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_build_growth_gib: Option<std::num::NonZeroU32>,

    /// Worker-local staging base for isolated/off-root source namespaces.
    #[serde(
        default,
        deserialize_with = "rch_common::types::deserialize_worker_remote_base",
        skip_serializing_if = "Option::is_none"
    )]
    pub remote_base: Option<String>,

    /// Whether this worker is enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl From<WorkerEntry> for WorkerConfig {
    fn from(entry: WorkerEntry) -> Self {
        // `os = "windows"` is normalized into the reserved `os:windows` tag so
        // the declaration rides the tag vector every downstream path already
        // carries, instead of a parallel field.
        let mut tags = entry.tags;
        rch_common::types::set_worker_growth_cap(&mut tags, entry.max_build_growth_gib);
        if let Some(os) = entry
            .os
            .as_deref()
            .map(str::trim)
            .filter(|os| !os.is_empty())
        {
            let tag = rch_common::os_tag(os);
            if !tags.contains(&tag) {
                tags.push(tag);
            }
        }
        WorkerConfig {
            id: rch_common::WorkerId::new(entry.id),
            host: entry.host,
            user: entry.user,
            identity_file: entry.identity_file,
            total_slots: entry.total_slots,
            priority: entry.priority,
            tags,
            tools: entry.tools,
            remote_base: entry.remote_base,
        }
    }
}

// Default value functions
pub(crate) fn default_socket_path() -> PathBuf {
    PathBuf::from(rch_common::default_socket_path())
}

fn default_health_interval() -> u64 {
    30
}

fn default_worker_timeout() -> u64 {
    10
}

fn default_max_jobs_per_slot() -> u32 {
    1
}

fn default_true() -> bool {
    true
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_user() -> String {
    "ubuntu".to_string()
}

fn default_identity_file() -> String {
    "~/.ssh/id_rsa".to_string()
}

fn default_slots() -> u32 {
    8
}

fn default_priority() -> u32 {
    100
}

/// Get the configuration directory path.
///
/// Resolution order (bd-9fgeu, kept identical to `rch::config::config_dir`):
/// 1. `RCH_CONFIG_DIR` env override.
/// 2. The docs-canonical XDG location (`$XDG_CONFIG_HOME/rch`, else
///    `~/.config/rch`) when it EXISTS — on macOS `ProjectDirs` diverges to
///    `~/Library/Application Support/com.rch.rch`, silently orphaning the
///    documented config location the Linux fleet uses.
/// 3. An EXISTING platform-native `ProjectDirs` dir (legacy installs).
/// 4. Fresh install: the XDG location, matching the docs.
pub fn config_dir() -> Option<PathBuf> {
    if let Some(path) = config_dir_from_env_value(std::env::var_os(RCH_CONFIG_DIR_ENV).as_deref()) {
        return Some(path);
    }

    let xdg_style = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|home| PathBuf::from(home).join(".config"))
        })
        .map(|base| base.join(CONFIG_DIR_NAME));
    let native = directories::ProjectDirs::from("com", "rch", CONFIG_DIR_NAME)
        .map(|dirs| dirs.config_dir().to_path_buf());
    let xdg_exists = xdg_style.as_deref().is_some_and(Path::is_dir);
    let native_exists = native.as_deref().is_some_and(Path::is_dir);
    resolve_config_dir_preference(xdg_style, xdg_exists, native, native_exists)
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

    let expanded = shellexpand::tilde(&raw.to_string_lossy()).into_owned();
    Some(PathBuf::from(expanded))
}

/// Load daemon configuration from file.
#[allow(dead_code)] // Will be used when daemon config CLI is added
pub fn load_daemon_config(path: Option<&Path>) -> Result<DaemonConfig> {
    let config_path = match path {
        Some(p) => p.to_path_buf(),
        None => {
            let dir = config_dir().context("Could not determine config directory")?;
            dir.join(DAEMON_FILE_NAME)
        }
    };

    if !config_path.exists() {
        debug!(
            "Daemon config not found at {:?}, using defaults",
            config_path
        );
        return Ok(DaemonConfig::default());
    }

    info!("Loading daemon config from {:?}", config_path);
    let contents = std::fs::read_to_string(&config_path)
        .with_context(|| format!("Failed to read daemon config from {:?}", config_path))?;

    let mut config: DaemonConfig = toml::from_str(&contents)
        .with_context(|| format!("Failed to parse daemon config from {:?}", config_path))?;

    // Validate remote_base for cache cleanup safety
    if config.cache_cleanup.enabled {
        let validated = validate_remote_base(&config.cache_cleanup.remote_base)
            .map_err(|e| anyhow::anyhow!("Invalid remote_base in {:?}: {}", config_path, e))?;
        config.cache_cleanup.remote_base = validated;
    }

    Ok(config)
}

/// Load workers configuration from file.
pub fn load_workers_config(path: Option<&Path>) -> Result<WorkersConfig> {
    let config_path = match path {
        Some(p) => p.to_path_buf(),
        None => {
            let dir = config_dir().context("Could not determine config directory")?;
            dir.join(WORKERS_FILE_NAME)
        }
    };

    if !config_path.exists() {
        warn!("Workers config not found at {:?}", config_path);
        return Ok(WorkersConfig::default());
    }

    info!("Loading workers config from {:?}", config_path);
    let contents = std::fs::read_to_string(&config_path)
        .with_context(|| format!("Failed to read workers config from {:?}", config_path))?;

    let config: WorkersConfig = toml::from_str(&contents)
        .with_context(|| format!("Failed to parse workers config from {:?}", config_path))?;

    validate_worker_tool_probes(&config, &config_path)?;
    validate_worker_remote_bases(&config, &config_path)?;

    info!("Loaded {} worker definitions", config.workers.len());
    Ok(config)
}

/// Startup and hot reload must accept the same named-tool declarations.
pub(crate) fn validate_worker_tool_probes(
    config: &WorkersConfig,
    config_path: &Path,
) -> Result<()> {
    // Tool probe declarations are validated HERE, at load, not at probe time: a
    // name that cannot survive the `RCH_FACT tool=<name>` wire format would come
    // back parsed as a different name, so the worker would advertise a
    // capability nobody asked for while silently lacking the one that was
    // declared. A loud config error beats a quiet capability lie.
    for worker in &config.workers {
        for tool in &worker.tools {
            rch_common::capability_probe::NamedToolProbe::try_from(tool).with_context(|| {
                format!(
                    "worker {:?} in {:?} declares an unusable tool probe",
                    worker.id, config_path
                )
            })?;
        }
    }

    Ok(())
}

/// Startup and hot reload must validate the same worker storage contract.
pub(crate) fn validate_worker_remote_bases(config: &WorkersConfig, path: &Path) -> Result<()> {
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
            .with_context(|| {
                format!(
                    "worker {:?} in {path:?} declares an unusable remote_base",
                    worker.id
                )
            })?;
        }
    }
    Ok(())
}

/// Load enabled workers as WorkerConfig instances.
pub fn load_workers(path: Option<&Path>) -> Result<Vec<WorkerConfig>> {
    let config = load_workers_config(path)?;

    let workers: Vec<WorkerConfig> = config
        .workers
        .into_iter()
        .filter(|w| w.enabled)
        .map(WorkerConfig::from)
        .collect();

    debug!("Loaded {} enabled workers", workers.len());
    Ok(workers)
}

/// Load self-test configuration from the main config.toml.
pub fn load_self_test_config() -> Result<SelfTestConfig> {
    let config = load_rch_config()?;
    Ok(config.self_test)
}

/// Load full RCH configuration and install its validated control timing policy.
pub fn load_rch_config() -> Result<RchConfig> {
    load_rch_config_with_source().map(|(config, _)| config)
}

/// Return the exact launch-time path with the config so later reloads cannot
/// switch to another platform config directory or resolve a relative path anew.
pub fn load_rch_config_with_source() -> Result<(RchConfig, Option<PathBuf>)> {
    let path = config_dir()
        .map(|dir| {
            let path = dir.join("config.toml");
            if path.is_absolute() {
                Ok(path)
            } else {
                std::env::current_dir().map(|cwd| cwd.join(path))
            }
        })
        .transpose()
        .context("Could not resolve RCH configuration path")?;
    let timing_override = match std::env::var(rch_common::timing::TIMING_SCALE_ENV) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(rch_common::timing::TimingScaleError.into());
        }
    };
    let config = load_rch_config_from_path(path.as_deref(), timing_override.as_deref())?;
    rch_common::timing::install(config.timeouts.scale);
    Ok((config, path))
}

fn load_rch_config_from_path(
    path: Option<&Path>,
    timing_override: Option<&str>,
) -> Result<RchConfig> {
    let mut config = if let Some(path) = path.filter(|path| path.exists()) {
        let contents = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read config {:?}", path))?;
        toml::from_str::<RchConfig>(&contents)
            .with_context(|| format!("Failed to parse {:?}", path))?
    } else {
        RchConfig::default()
    };
    // Environment-only daemon starts must honor the policy too. Apply it even
    // when config.toml or the platform's config directory does not exist.
    config.timeouts = config.timeouts.with_override(timing_override)?;
    Ok(config)
}

/// Generate an example workers.toml configuration.
#[allow(dead_code)] // Will be used by config init command
pub fn example_workers_config() -> String {
    r#"# RCH Workers Configuration
# Place this file at ~/.config/rch/workers.toml

# Example worker definitions
[[workers]]
id = "server1"
host = "192.168.1.100"
user = "ubuntu"
identity_file = "~/.ssh/id_rsa"
total_slots = 16
priority = 100
tags = ["rust", "fast"]
enabled = true

[[workers]]
id = "server2"
host = "192.168.1.101"
user = "ubuntu"
identity_file = "~/.ssh/id_rsa"
total_slots = 8
priority = 80
tags = ["rust"]
enabled = true

# Disabled worker example
[[workers]]
id = "maintenance"
host = "192.168.1.102"
user = "admin"
identity_file = "~/.ssh/maintenance_key"
total_slots = 4
priority = 50
tags = ["backup"]
enabled = false
"#
    .to_string()
}

/// Generate an example daemon.toml configuration.
#[allow(dead_code)] // Will be used by config init command
pub fn example_daemon_config() -> String {
    r#"# RCH Daemon Configuration
# Place this file at ~/.config/rch/daemon.toml

# The daemon socket is not set here: rchd and rch share config.toml
# [general] socket_path (or RCH_SOCKET_PATH).

# Health check interval in seconds
health_check_interval_secs = 30

# Worker timeout before marking as unreachable (seconds)
worker_timeout_secs = 10

# Enable SSH connection pooling
connection_pooling = true

# Base log level: trace, debug, info, warn, error, off
# (RCH_LOG_LEVEL, rchd --verbose and RUST_LOG override it)
log_level = "info"
"#
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rch_common::test_guard;
    use tempfile::TempDir;

    #[test]
    fn daemon_timing_policy_resolves_file_and_environment_without_installing() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        let defaults = load_rch_config_from_path(None, None).unwrap();
        assert_eq!(defaults.timeouts.scale.env_value(), "1");
        let env_only = load_rch_config_from_path(None, Some("2.5")).unwrap();
        assert_eq!(env_only.timeouts.scale.env_value(), "2.5");
        let missing_file = load_rch_config_from_path(Some(&path), Some("3")).unwrap();
        assert_eq!(missing_file.timeouts.scale.env_value(), "3");

        std::fs::write(&path, "[timeouts]\nscale = 4\n").unwrap();
        let file = load_rch_config_from_path(Some(&path), None).unwrap();
        assert_eq!(file.timeouts.scale.env_value(), "4");
        let reset = load_rch_config_from_path(Some(&path), Some("1")).unwrap();
        assert_eq!(reset.timeouts.scale.env_value(), "1");
        assert_eq!(
            reset.compilation.build_timeout_sec,
            file.compilation.build_timeout_sec
        );
    }

    #[test]
    fn daemon_timing_policy_rejects_invalid_values_before_startup() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        for value in ["nan", "inf", "-inf", "0", "-1", "0.5", "11"] {
            assert!(
                load_rch_config_from_path(None, Some(value)).is_err(),
                "accepted environment scale {value}"
            );
            std::fs::write(&path, format!("[timeouts]\nscale = {value}\n")).unwrap();
            assert!(
                load_rch_config_from_path(Some(&path), None).is_err(),
                "accepted file scale {value}"
            );
        }
        assert!(load_rch_config_from_path(None, Some("")).is_err());
    }

    #[test]
    fn daemon_config_reads_per_worker_project_lanes() {
        // bd-sgvod
        let config: DaemonConfig = toml::from_str("[project_lanes]\nhz3 = 3\nhz4 = 2\n").unwrap();
        assert_eq!(config.project_lanes.get("hz3"), Some(&3));
        assert_eq!(config.project_lanes.get("hz4"), Some(&2));
        let defaults: DaemonConfig = toml::from_str("").unwrap();
        assert!(defaults.project_lanes.is_empty());
    }

    fn init_test_logging() {
        let _ = tracing_subscriber::fmt()
            .with_test_writer()
            .with_max_level(tracing::Level::DEBUG)
            .try_init();
    }

    #[test]
    fn test_default_daemon_config() {
        let _guard = test_guard!();
        let config = DaemonConfig::default();
        let expected_socket = PathBuf::from(rch_common::default_socket_path());
        assert_eq!(config.socket_path, expected_socket);
        assert_eq!(config.health_check_interval_secs, 30);
        assert!(config.connection_pooling);
    }

    /// Drift guard (bd-28xs5): the reaper config built from the central
    /// `RemediationConfig` defaults must reproduce this module's own
    /// `StaleTargetReapConfig::default()`. Fails if the central `pooled_target`
    /// defaults diverge from the rchd reaper defaults.
    #[test]
    fn drift_guard_stale_target_reap() {
        let _guard = test_guard!();
        let from_cfg = StaleTargetReapConfig::from_remediation(
            &rch_common::remediation_config::RemediationConfig::default(),
        );
        let runtime = StaleTargetReapConfig::default();
        assert_eq!(from_cfg.enabled, runtime.enabled);
        assert_eq!(from_cfg.interval_mins, runtime.interval_mins);
        assert_eq!(from_cfg.idle_hours, runtime.idle_hours);
        assert_eq!(from_cfg.remote_base, runtime.remote_base);
        assert_eq!(from_cfg.store_base, runtime.store_base);
        assert_eq!(from_cfg.gc_extra_roots, runtime.gc_extra_roots);
    }

    #[test]
    fn test_config_dir_env_value_override() {
        let _guard = test_guard!();
        let path = config_dir_from_env_value(Some(OsStr::new("~/rch-daemon-config")));
        assert_eq!(
            path,
            Some(PathBuf::from(format!(
                "{}/rch-daemon-config",
                std::env::var("HOME").expect("HOME should be set for tests")
            )))
        );

        assert_eq!(config_dir_from_env_value(Some(OsStr::new(""))), None);
        assert_eq!(config_dir_from_env_value(None), None);
    }

    #[test]
    fn test_parse_workers_config() {
        let _guard = test_guard!();
        let toml = r#"
[[workers]]
id = "test"
host = "localhost"
user = "testuser"
identity_file = "~/.ssh/id_rsa"
total_slots = 4
priority = 100
tags = ["test"]
enabled = true
"#;
        let config: WorkersConfig = toml::from_str(toml).unwrap();
        assert_eq!(config.workers.len(), 1);
        assert_eq!(config.workers[0].id, "test");
        assert_eq!(config.workers[0].total_slots, 4);
    }

    #[test]
    fn test_worker_entry_to_config() {
        let _guard = test_guard!();
        let entry = WorkerEntry {
            id: "worker1".to_string(),
            host: "192.168.1.100".to_string(),
            user: "ubuntu".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 8,
            priority: 100,
            tags: vec!["rust".to_string()],
            tools: Vec::new(),
            os: None,
            max_build_growth_gib: None,
            remote_base: None,
            enabled: true,
        };

        let config: WorkerConfig = entry.into();
        assert_eq!(config.id.as_str(), "worker1");
        assert_eq!(config.host, "192.168.1.100");
        assert_eq!(config.total_slots, 8);
    }

    #[test]
    fn worker_remote_base_loads_as_a_literal_host_path() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("workers.toml");
        std::fs::write(
            &path,
            r#"
[[workers]]
id = "mac-builder"
host = "mac.example"
os = "darwin"
remote_base = "/Volumes/Build Disk/rch///"
[[workers]]
id = "ordinary"
host = "linux.example"
"#,
        )
        .unwrap();
        let loaded = load_workers(Some(&path)).unwrap();
        assert_eq!(
            loaded[0].remote_base.as_deref(),
            Some("/Volumes/Build Disk/rch")
        );
        assert_eq!(
            rch_common::declared_os(&loaded[0].tags).as_deref(),
            Some("darwin")
        );
        assert!(loaded[1].remote_base.is_none());
        let config = load_workers_config(Some(&path)).unwrap();
        // Hot reload consumes the same validation on its immutable snapshot.
        validate_worker_remote_bases(&config, &path).unwrap();
        let rewritten = toml::to_string_pretty(&config).unwrap();
        let restored: WorkersConfig = toml::from_str(&rewritten).unwrap();
        assert_eq!(restored.workers[0].remote_base, loaded[0].remote_base);
    }

    #[test]
    fn worker_remote_base_invalid_paths_and_windows_never_enter_inventory() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("workers.toml");
        for declaration in [
            "remote_base = '~/rch'",
            "remote_base = '/tmp'",
            "remote_base = '/data/../rch'",
            "remote_base = '/data//rch'",
            "remote_base = 9",
            "os = 'windows'\nremote_base = '/data/rch'",
            "tags = ['os:windows']\nremote_base = '/data/rch'",
            "os = ''\ntags = ['os:', 'os:WINDOWS']\nremote_base = '/data/rch'",
            "os = 'darwin'\ntags = ['os:windows']\nremote_base = '/data/rch'",
        ] {
            std::fs::write(
                &path,
                format!("[[workers]]\nid='worker'\nhost='worker.example'\n{declaration}\n"),
            )
            .unwrap();
            assert!(load_workers(Some(&path)).is_err(), "{declaration}");
            if let Ok(config) =
                toml::from_str::<WorkersConfig>(&std::fs::read_to_string(&path).unwrap())
            {
                assert!(
                    validate_worker_remote_bases(&config, &path).is_err(),
                    "{declaration}"
                );
            }
        }
    }

    #[test]
    fn test_example_configs_valid() {
        let _guard = test_guard!();
        let workers_toml = example_workers_config();
        let _: WorkersConfig =
            toml::from_str(&workers_toml).expect("Example workers config should parse");

        let daemon_toml = example_daemon_config();
        let _: DaemonConfig =
            toml::from_str(&daemon_toml).expect("Example daemon config should parse");
    }

    // =========================================================================
    // test_daemon_config_loading - Config file parsing, defaults, validation
    // =========================================================================

    #[test]
    fn test_daemon_config_loading_from_file() {
        let _guard = test_guard!();
        init_test_logging();

        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("daemon.toml");

        let config_content = r#"
socket_path = "/custom/path/rch.sock"
health_check_interval_secs = 60
worker_timeout_secs = 30
max_jobs_per_slot = 2
connection_pooling = false
log_level = "debug"
"#;
        std::fs::write(&config_path, config_content).unwrap();

        let config = load_daemon_config(Some(&config_path)).unwrap();

        assert_eq!(config.socket_path, PathBuf::from("/custom/path/rch.sock"));
        assert_eq!(config.health_check_interval_secs, 60);
        assert_eq!(config.worker_timeout_secs, 30);
        assert_eq!(config.max_jobs_per_slot, 2);
        assert!(!config.connection_pooling);
        assert_eq!(config.log_level, "debug");
    }

    #[test]
    fn test_daemon_config_parses_cache_cleanup_section() {
        let _guard = test_guard!();
        init_test_logging();

        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("daemon.toml");

        let config_content = r#"
[cache_cleanup]
enabled = false
interval_secs = 7200
max_cache_age_hours = 48
min_free_gb = 20
idle_threshold_secs = 300
remote_base = "/var/rch-builds"
"#;
        std::fs::write(&config_path, config_content).unwrap();

        let config = load_daemon_config(Some(&config_path)).unwrap();
        assert!(!config.cache_cleanup.enabled);
        assert_eq!(config.cache_cleanup.interval_secs, 7200);
        assert_eq!(config.cache_cleanup.max_cache_age_hours, 48);
        assert_eq!(config.cache_cleanup.min_free_gb, 20);
        assert_eq!(config.cache_cleanup.idle_threshold_secs, 300);
        assert_eq!(config.cache_cleanup.remote_base, "/var/rch-builds");
    }

    #[test]
    fn test_daemon_config_loading_missing_file_uses_defaults() {
        let _guard = test_guard!();
        init_test_logging();

        let temp_dir = TempDir::new().unwrap();
        let nonexistent_path = temp_dir.path().join("nonexistent.toml");

        let config = load_daemon_config(Some(&nonexistent_path)).unwrap();

        // Should use default values
        let expected_socket = PathBuf::from(rch_common::default_socket_path());
        assert_eq!(config.socket_path, expected_socket);
        assert_eq!(config.health_check_interval_secs, 30);
        assert_eq!(config.worker_timeout_secs, 10);
        assert_eq!(config.max_jobs_per_slot, 1);
        assert!(config.connection_pooling);
        assert_eq!(config.log_level, "info");
    }

    #[test]
    fn test_daemon_config_loading_partial_file() {
        let _guard = test_guard!();
        init_test_logging();

        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("daemon.toml");

        // Only specify some fields - others should use defaults
        let config_content = r#"
socket_path = "/custom/rch.sock"
log_level = "warn"
"#;
        std::fs::write(&config_path, config_content).unwrap();

        let config = load_daemon_config(Some(&config_path)).unwrap();

        // Specified values
        assert_eq!(config.socket_path, PathBuf::from("/custom/rch.sock"));
        assert_eq!(config.log_level, "warn");

        // Default values for unspecified fields
        assert_eq!(config.health_check_interval_secs, 30);
        assert_eq!(config.worker_timeout_secs, 10);
        assert_eq!(config.max_jobs_per_slot, 1);
        assert!(config.connection_pooling);
    }

    #[test]
    fn test_daemon_config_loading_invalid_toml() {
        let _guard = test_guard!();
        init_test_logging();

        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("daemon.toml");

        let config_content = "this is not valid toml {{{";
        std::fs::write(&config_path, config_content).unwrap();

        let result = load_daemon_config(Some(&config_path));
        assert!(result.is_err());
    }

    // =========================================================================
    // test_daemon_worker_loading - Workers.toml parsing, validation
    // =========================================================================

    #[test]
    fn test_worker_loading_from_file() {
        let _guard = test_guard!();
        init_test_logging();

        let temp_dir = TempDir::new().unwrap();
        let workers_path = temp_dir.path().join("workers.toml");

        let config_content = r#"
[[workers]]
id = "server1"
host = "192.168.1.100"
user = "ubuntu"
identity_file = "~/.ssh/id_rsa"
total_slots = 16
priority = 100
tags = ["rust", "fast"]
enabled = true

[[workers]]
id = "server2"
host = "192.168.1.101"
user = "admin"
identity_file = "~/.ssh/admin_key"
total_slots = 8
priority = 80
tags = ["backup"]
enabled = true
"#;
        std::fs::write(&workers_path, config_content).unwrap();

        let workers = load_workers(Some(&workers_path)).unwrap();

        assert_eq!(workers.len(), 2);
        assert_eq!(workers[0].id.as_str(), "server1");
        assert_eq!(workers[0].host, "192.168.1.100");
        assert_eq!(workers[0].total_slots, 16);
        assert_eq!(workers[1].id.as_str(), "server2");
        assert_eq!(workers[1].host, "192.168.1.101");
    }

    #[test]
    fn test_worker_loading_disabled_workers_filtered() {
        let _guard = test_guard!();
        init_test_logging();

        let temp_dir = TempDir::new().unwrap();
        let workers_path = temp_dir.path().join("workers.toml");

        let config_content = r#"
[[workers]]
id = "enabled-worker"
host = "192.168.1.100"
enabled = true

[[workers]]
id = "disabled-worker"
host = "192.168.1.101"
enabled = false
"#;
        std::fs::write(&workers_path, config_content).unwrap();

        let workers = load_workers(Some(&workers_path)).unwrap();

        assert_eq!(workers.len(), 1);
        assert_eq!(workers[0].id.as_str(), "enabled-worker");
    }

    #[test]
    fn test_worker_loading_missing_file_returns_empty() {
        let _guard = test_guard!();
        init_test_logging();

        let temp_dir = TempDir::new().unwrap();
        let nonexistent_path = temp_dir.path().join("nonexistent.toml");

        let workers = load_workers(Some(&nonexistent_path)).unwrap();

        assert!(workers.is_empty());
    }

    #[test]
    fn test_worker_loading_default_values() {
        let _guard = test_guard!();
        init_test_logging();

        let temp_dir = TempDir::new().unwrap();
        let workers_path = temp_dir.path().join("workers.toml");

        // Only specify required fields - others should use defaults
        let config_content = r#"
[[workers]]
id = "minimal"
host = "192.168.1.100"
"#;
        std::fs::write(&workers_path, config_content).unwrap();

        let config = load_workers_config(Some(&workers_path)).unwrap();

        assert_eq!(config.workers.len(), 1);
        let worker = &config.workers[0];

        assert_eq!(worker.id, "minimal");
        assert_eq!(worker.host, "192.168.1.100");
        // Default values
        assert_eq!(worker.user, "ubuntu"); // default_user()
        assert_eq!(worker.identity_file, "~/.ssh/id_rsa"); // default_identity_file()
        assert_eq!(worker.total_slots, 8); // default_slots()
        assert_eq!(worker.priority, 100); // default_priority()
        assert!(worker.tags.is_empty());
        assert!(worker.enabled); // default_true()
    }

    #[test]
    fn test_worker_loading_missing_required_id_fails() {
        let _guard = test_guard!();
        init_test_logging();

        let temp_dir = TempDir::new().unwrap();
        let workers_path = temp_dir.path().join("workers.toml");

        // Missing required 'id' field
        let config_content = r#"
[[workers]]
host = "192.168.1.100"
user = "ubuntu"
"#;
        std::fs::write(&workers_path, config_content).unwrap();

        let result = load_workers_config(Some(&workers_path));
        assert!(result.is_err());
    }

    #[test]
    fn test_worker_loading_missing_required_host_fails() {
        let _guard = test_guard!();
        init_test_logging();

        let temp_dir = TempDir::new().unwrap();
        let workers_path = temp_dir.path().join("workers.toml");

        // Missing required 'host' field
        let config_content = r#"
[[workers]]
id = "worker1"
user = "ubuntu"
"#;
        std::fs::write(&workers_path, config_content).unwrap();

        let result = load_workers_config(Some(&workers_path));
        assert!(result.is_err());
    }

    #[test]
    fn test_worker_loading_invalid_toml_fails() {
        let _guard = test_guard!();
        init_test_logging();

        let temp_dir = TempDir::new().unwrap();
        let workers_path = temp_dir.path().join("workers.toml");

        let config_content = "this is not valid toml {{{";
        std::fs::write(&workers_path, config_content).unwrap();

        let result = load_workers_config(Some(&workers_path));
        assert!(result.is_err());
    }

    #[test]
    fn test_worker_loading_empty_workers_array() {
        let _guard = test_guard!();
        init_test_logging();

        let temp_dir = TempDir::new().unwrap();
        let workers_path = temp_dir.path().join("workers.toml");

        let config_content = "# Empty workers config\n";
        std::fs::write(&workers_path, config_content).unwrap();

        let workers = load_workers(Some(&workers_path)).unwrap();
        assert!(workers.is_empty());
    }

    #[test]
    fn test_worker_loading_multiple_tags() {
        let _guard = test_guard!();
        init_test_logging();

        let temp_dir = TempDir::new().unwrap();
        let workers_path = temp_dir.path().join("workers.toml");

        let config_content = r#"
[[workers]]
id = "multi-tag"
host = "192.168.1.100"
tags = ["rust", "go", "python", "fast", "production"]
"#;
        std::fs::write(&workers_path, config_content).unwrap();

        let config = load_workers_config(Some(&workers_path)).unwrap();

        assert_eq!(config.workers[0].tags.len(), 5);
        assert!(config.workers[0].tags.contains(&"rust".to_string()));
        assert!(config.workers[0].tags.contains(&"production".to_string()));
    }

    #[test]
    fn test_named_tool_probes_load_and_malformed_names_fail_loudly() {
        let _guard = test_guard!();
        init_test_logging();

        let temp_dir = TempDir::new().unwrap();
        let workers_path = temp_dir.path().join("workers.toml");

        std::fs::write(
            &workers_path,
            r#"
[[workers]]
id = "with-tools"
host = "192.168.1.100"
tools = [
  { name = "clang", command = ["clang", "--version"] },
  { name = "ld.lld", command = ["/usr/bin/ld.lld", "--version"] },
]
"#,
        )
        .unwrap();
        let config = load_workers_config(Some(&workers_path)).unwrap();
        assert_eq!(config.workers[0].tools.len(), 2);
        assert_eq!(config.workers[0].tools[0].name, "clang");
        assert_eq!(config.workers[0].tools[1].command[0], "/usr/bin/ld.lld");
        // ...and the declaration rides through to the routing descriptor.
        let workers = load_workers(Some(&workers_path)).unwrap();
        assert_eq!(workers[0].tools.len(), 2);

        // A name that cannot survive the `RCH_FACT tool=<name>` wire format
        // would be parsed back as a DIFFERENT name, so the worker would
        // advertise a capability nobody asked for while silently lacking the
        // declared one. That must fail the load, not degrade quietly.
        for bad in [
            r#"{ name = "cl ang", command = ["true"] }"#,
            r#"{ name = "clang=1", command = ["true"] }"#,
            r#"{ name = "", command = ["true"] }"#,
            r#"{ name = "clang", command = [] }"#,
        ] {
            std::fs::write(
                &workers_path,
                format!("[[workers]]\nid = \"bad\"\nhost = \"h\"\ntools = [{bad}]\n"),
            )
            .unwrap();
            let error = load_workers_config(Some(&workers_path))
                .expect_err(&format!("{bad} must fail the load"));
            let rendered = format!("{error:#}");
            assert!(
                rendered.contains("unusable tool probe"),
                "{bad}: {rendered}"
            );
        }
    }

    #[test]
    fn test_declared_os_becomes_reserved_tag() {
        let _guard = test_guard!();
        init_test_logging();

        let temp_dir = TempDir::new().unwrap();
        let workers_path = temp_dir.path().join("workers.toml");

        std::fs::write(
            &workers_path,
            r#"
[[workers]]
id = "wsurf"
host = "100.68.2.11"
os = "Windows"
tags = ["rust"]
"#,
        )
        .unwrap();

        let workers = load_workers(Some(&workers_path)).unwrap();

        // Normalized to lowercase and carried as the reserved tag, which is what
        // the selection gate reads.
        assert_eq!(
            rch_common::declared_os(&workers[0].tags),
            Some("windows".to_string())
        );
        assert!(workers[0].tags.contains(&"rust".to_string()));
    }

    #[test]
    fn test_worker_without_declared_os_is_unfenced() {
        let _guard = test_guard!();
        init_test_logging();

        let temp_dir = TempDir::new().unwrap();
        let workers_path = temp_dir.path().join("workers.toml");

        // Every worker in the existing fleet looks like this. None may gain an
        // OS constraint, or the whole pool stops accepting ordinary builds.
        std::fs::write(
            &workers_path,
            r#"
[[workers]]
id = "vmi1149989"
host = "212.90.121.76"
tags = ["rust"]
"#,
        )
        .unwrap();

        let workers = load_workers(Some(&workers_path)).unwrap();
        assert_eq!(rch_common::declared_os(&workers[0].tags), None);
    }

    #[test]
    fn test_worker_entry_conversion_preserves_all_fields() {
        let _guard = test_guard!();
        init_test_logging();

        let entry = WorkerEntry {
            id: "test-worker".to_string(),
            host: "10.0.0.1".to_string(),
            user: "admin".to_string(),
            identity_file: "/path/to/key".to_string(),
            total_slots: 32,
            priority: 200,
            tags: vec!["tag1".to_string(), "tag2".to_string()],
            tools: Vec::new(),
            os: None,
            max_build_growth_gib: None,
            remote_base: Some("/srv/worker-staging".into()),
            enabled: true,
        };

        let config: WorkerConfig = entry.into();

        assert_eq!(config.id.as_str(), "test-worker");
        assert_eq!(config.host, "10.0.0.1");
        assert_eq!(config.user, "admin");
        assert_eq!(config.identity_file, "/path/to/key");
        assert_eq!(config.total_slots, 32);
        assert_eq!(config.priority, 200);
        assert_eq!(config.tags.len(), 2);
        assert_eq!(config.tags[0], "tag1");
        assert_eq!(config.tags[1], "tag2");
        assert_eq!(config.remote_base.as_deref(), Some("/srv/worker-staging"));
    }

    #[test]
    fn test_worker_loading_zero_slots() {
        let _guard = test_guard!();
        init_test_logging();

        let temp_dir = TempDir::new().unwrap();
        let workers_path = temp_dir.path().join("workers.toml");

        let config_content = r#"
[[workers]]
id = "zero-slots"
host = "192.168.1.100"
total_slots = 0
"#;
        std::fs::write(&workers_path, config_content).unwrap();

        let config = load_workers_config(Some(&workers_path)).unwrap();
        assert_eq!(config.workers[0].total_slots, 0);
    }

    #[test]
    fn test_worker_loading_high_priority() {
        let _guard = test_guard!();
        init_test_logging();

        let temp_dir = TempDir::new().unwrap();
        let workers_path = temp_dir.path().join("workers.toml");

        let config_content = r#"
[[workers]]
id = "high-priority"
host = "192.168.1.100"
priority = 999999
"#;
        std::fs::write(&workers_path, config_content).unwrap();

        let config = load_workers_config(Some(&workers_path)).unwrap();
        assert_eq!(config.workers[0].priority, 999999);
    }

    #[test]
    fn config_dir_preference_matrix_matches_rch_cli() {
        // bd-9fgeu: identical rule to rch::config — existing XDG wins, legacy
        // native kept when it is the only one, fresh installs follow the docs.
        let xdg = Some(PathBuf::from("/home/u/.config/rch"));
        let native = Some(PathBuf::from(
            "/home/u/Library/Application Support/com.rch.rch",
        ));

        assert_eq!(
            resolve_config_dir_preference(xdg.clone(), true, native.clone(), true),
            xdg
        );
        assert_eq!(
            resolve_config_dir_preference(xdg.clone(), false, native.clone(), true),
            native
        );
        assert_eq!(
            resolve_config_dir_preference(xdg.clone(), false, native.clone(), false),
            xdg
        );
        assert_eq!(
            resolve_config_dir_preference(None, false, native.clone(), false),
            native
        );
    }
}
