//! Remote Compilation Helper - Local Daemon
//!
//! The daemon manages the worker fleet, tracks slot availability,
//! and provides the Unix socket API for the hook CLI.

#![forbid(unsafe_code)]
// Proving the spawned cancellation (cancellation.rs) and toolchain-probe
// (selection.rs) tasks Send walks deeper than the default 128 query depth;
// that depth follows type nesting, not future size. Compile-time bound only.
#![recursion_limit = "256"]

mod admission;
mod alerts;
mod api;
mod benchmark_queue;
mod benchmark_scheduler;
mod build_root_policy;
mod bypass_recovery_service;
mod cache_cleanup;
mod cancellation;
mod cleanup;
mod config;
#[cfg(test)]
mod disk_full_prevention_tests;
mod disk_pressure;
mod events;
mod headroom;
mod health;
mod history;
mod http_api;
mod lease_recovery;
mod metrics;
mod orphan_quarantine;
mod process_triage;
mod reclaim;
mod reliability;
mod reload;
mod repo_convergence;
mod restart_admission;
mod selection;
mod self_test;
mod stale_target_reap;
mod startup_consistency;
mod state_mirror;
mod telemetry;
mod ui;
mod workers;

use anyhow::{Context, Result, bail};
use chrono::{Duration as ChronoDuration, Local};
use clap::{CommandFactory, FromArgMatches, Parser};
use rch_common::{LogConfig, SelfTestConfig, init_logging};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, RwLock, mpsc};
use tokio::time::{interval, timeout};
use tracing::{debug, error, info, warn};

#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};

use benchmark_queue::BenchmarkQueue;
use benchmark_scheduler::{BenchmarkScheduler, BenchmarkTriggerHandle, SchedulerConfig};
use bypass_recovery_service::{BypassRecoveryConfig, BypassRecoveryService, SshRecoveryProber};
use disk_pressure::{DiskPressureMonitor, DiskPressurePolicyConfig};
use events::EventBus;
use history::BuildHistory;
use rch_common::bypass_record::{
    AdminDisableStore, BypassRecordStore, default_admin_disable_path, default_bypass_record_path,
};
use rch_telemetry::storage::TelemetryStorage;
use selection::WorkerSelector;
use self_test::{DEFAULT_RESULT_CAPACITY, DEFAULT_RUN_CAPACITY, SelfTestHistory, SelfTestService};
use telemetry::{TelemetryPoller, TelemetryPollerConfig, TelemetryStore};
use ui::{DaemonBanner, MetricsDashboard, WorkerStatusPanel};

#[derive(Parser)]
#[command(name = "rchd")]
#[command(
    author,
    version = rch_common::build_version_value_static(),
    about = "RCH daemon - worker fleet orchestration"
)]
struct Cli {
    /// Socket pin; otherwise use socket environment overrides and config.toml [general].socket_path
    #[arg(short, long, default_value_os_t = crate::config::default_socket_path())]
    socket: PathBuf,

    /// Path to workers configuration
    #[arg(short, long)]
    workers_config: Option<PathBuf>,

    /// Path to build history file (JSONL format)
    #[arg(long)]
    history_file: Option<PathBuf>,

    /// Maximum build history entries to retain
    #[arg(long, default_value = "100")]
    history_capacity: usize,

    /// Enable verbose output
    #[arg(short, long)]
    verbose: bool,

    /// Run in foreground (don't daemonize)
    #[arg(short, long)]
    foreground: bool,

    /// Port for HTTP metrics/health endpoints (0 to disable)
    #[arg(long, default_value = "9100")]
    metrics_port: u16,

    /// Reset interval for metrics dashboard window, in seconds
    #[arg(long, default_value = "300")]
    metrics_reset_interval: u64,

    /// Emit worker selection routing decisions to stderr
    #[arg(long)]
    debug_routing: bool,

    /// Disable hot-reload of configuration files
    #[arg(long)]
    no_hot_reload: bool,

    /// Serve the status API over TCP for the tailnet: "tailscale",
    /// "tailscale:PORT", or "IP:PORT". Overrides `[api] bind` in config.toml.
    #[arg(long)]
    api_bind: Option<String>,

    /// File holding the bearer token for the status API. Overrides
    /// `[api] token_file` in config.toml.
    #[arg(long)]
    api_token_file: Option<String>,
}

/// Resolve the listener and the client's effective shared endpoint before
/// service-manager delegation or binding (#69). Keep an explicit CLI pin
/// distinct from clap's default, even when their path strings are equal.
fn daemon_socket_for_startup(
    matches: &clap::ArgMatches,
    configured: &str,
    mut lookup: impl FnMut(&str) -> Option<String>,
) -> Result<(PathBuf, String)> {
    // Match rch::config's canonical-over-alias precedence. An explicitly empty
    // value wins too: it must fail validation, not select another daemon.
    let client_socket = ["RCH_SOCKET_PATH", "RCH_DAEMON_SOCKET"]
        .into_iter()
        .find_map(&mut lookup)
        .unwrap_or_else(|| configured.to_owned());
    let socket = if matches.value_source("socket") == Some(clap::parser::ValueSource::CommandLine) {
        matches
            .get_one::<PathBuf>("socket")
            .cloned()
            .context("missing --socket value")?
    } else {
        PathBuf::from(&client_socket)
    };
    anyhow::ensure!(
        socket.is_absolute()
            && socket.file_name().is_some()
            && !socket.to_string_lossy().chars().any(char::is_control),
        "daemon socket must be an absolute file path without control characters: {}; set --socket, RCH_SOCKET_PATH, or config.toml [general].socket_path",
        socket.display()
    );
    Ok((socket, client_socket))
}

/// Capture the listener's directory for one bind attempt. Later changes to a
/// configured directory alias must not redirect this daemon's lease recovery
/// or history to another daemon. Keep the leaf literal so the bind path still
/// refuses a socket symlink instead of following and replacing its target.
fn bound_daemon_socket_path(socket: &Path) -> Result<PathBuf> {
    let socket = std::path::absolute(socket)
        .with_context(|| format!("resolve absolute daemon socket path {}", socket.display()))?;
    let (parent, name) = socket
        .parent()
        .zip(socket.file_name())
        .context("daemon socket has no parent directory or filename")?;
    let parent = std::fs::canonicalize(parent)
        .with_context(|| format!("resolve daemon socket directory {}", parent.display()))?;
    Ok(parent.join(name))
}

/// rchd's base log level (bd-bnuko): `--verbose` (debug), else `RCH_LOG_LEVEL`,
/// else daemon.toml `log_level`, else `info`. `RUST_LOG`, when set, still
/// replaces the whole filter (`LogConfig::env_filter`). A file value that is
/// not a plain level is returned second, for a warning once logging is up,
/// instead of becoming a filter that matches nothing and silences the daemon.
fn daemon_log_level(
    verbose: bool,
    environment: Option<String>,
    file: Option<&str>,
) -> (String, Option<String>) {
    let (file_level, rejected) = match file.map(|level| level.trim().to_ascii_lowercase()) {
        Some(level)
            if matches!(
                level.as_str(),
                "trace" | "debug" | "info" | "warn" | "error" | "off"
            ) =>
        {
            (Some(level), None)
        }
        Some(_) => (None, file.map(str::to_owned)),
        None => (None, None),
    };
    let level = if verbose {
        "debug".to_owned()
    } else {
        environment
            .or(file_level)
            .unwrap_or_else(|| "info".to_owned())
    };
    (level, rejected)
}

/// Build the selector used by daemon startup with disk admission and repo
/// convergence preflight enabled (`bd-vvmd.3.3`).
#[cfg(test)]
fn daemon_worker_selector(
    config: &rch_common::RchConfig,
    history: Arc<BuildHistory>,
    ssh_pool: Option<Arc<rch_common::SshPool>>,
) -> WorkerSelector {
    let repo_convergence = Arc::new(repo_convergence::RepoConvergenceService::new(
        EventBus::new(16),
    ));
    daemon_worker_selector_with_convergence(config, history, ssh_pool, repo_convergence)
}

/// Build the production daemon selector sharing the daemon's live
/// [`repo_convergence::RepoConvergenceService`] (`bd-vvmd.3.3`).
fn daemon_worker_selector_with_convergence(
    config: &rch_common::RchConfig,
    history: Arc<BuildHistory>,
    ssh_pool: Option<Arc<rch_common::SshPool>>,
    repo_convergence: Arc<repo_convergence::RepoConvergenceService>,
) -> WorkerSelector {
    let mut selector =
        WorkerSelector::with_config(config.selection.clone(), config.circuit.clone());
    selector.set_build_history(Arc::clone(&history));
    selector.set_default_source_topology(rch_common::SourceTopology::from_policy(
        &config.path_topology.to_policy(),
    ));
    let headroom = Arc::new(headroom::HeadroomEstimator::new(
        history,
        headroom::HeadroomConfig {
            floor_free_gb: config.selection.min_free_gb.unwrap_or(0.0),
            ..Default::default()
        },
    ));
    selector.set_admission_gate(Arc::new(admission::AdmissionGate::new(
        admission::AdmissionConfig {
            min_free_gb: config.selection.min_free_gb,
            ..Default::default()
        },
        headroom,
    )));
    selector.set_repo_convergence(repo_convergence);
    selector.set_ssh_pool(ssh_pool);
    selector
}

/// An isolated journal root so test contexts never inspect operator state.
#[cfg(test)]
pub(crate) fn test_client_lease_directory() -> std::path::PathBuf {
    tempfile::Builder::new()
        .prefix("rch-test-client-leases-")
        .disable_cleanup(true)
        .tempdir()
        .expect("create isolated client lease directory")
        .path()
        .to_owned()
}

/// Report build disk for a worker, as a probe of it does. A worker without
/// such a report gets no build.
#[cfg(test)]
pub(crate) async fn set_test_build_disk(
    pool: &workers::WorkerPool,
    worker_id: &str,
    free_gib: f64,
) {
    let worker = pool
        .get(&rch_common::WorkerId::new(worker_id))
        .await
        .unwrap();
    let mut capabilities = worker.capabilities().await;
    capabilities.build_disk_free_gb = Some(free_gib);
    capabilities.build_disk_total_gb = Some(200.0);
    // A `remote_base` override is a second required build root. Since
    // 3de1c974 pressure is Critical until a probe measures it, so a healthy
    // probe of such a worker reports both filesystems.
    if let Some(staging) = capabilities.staging_disk.as_mut() {
        staging.free_gb = Some(free_gib);
        staging.total_gb = Some(200.0);
    }
    worker.set_capabilities(capabilities).await;
}

/// A minimal `DaemonContext` for unit tests in other modules (the tailnet API
/// router tests in `http_api`). Mirrors `api::tests::make_test_context`.
#[cfg(test)]
pub(crate) fn test_daemon_context(pool: workers::WorkerPool) -> DaemonContext {
    use chrono::Duration as ChronoDuration;
    let self_test_history = Arc::new(self_test::SelfTestHistory::new(
        self_test::DEFAULT_RUN_CAPACITY,
        self_test::DEFAULT_RESULT_CAPACITY,
    ));
    let self_test_service = Arc::new(SelfTestService::new(
        pool.clone(),
        rch_common::SelfTestConfig::default(),
        self_test_history,
    ));
    let telemetry = Arc::new(TelemetryStore::new(Duration::from_secs(300), None));
    let events = EventBus::new(16);
    let (scheduler, benchmark_trigger) = benchmark_scheduler::BenchmarkScheduler::new(
        benchmark_scheduler::SchedulerConfig::default(),
        pool.clone(),
        telemetry.clone(),
        events.clone(),
    );
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn(Arc::new(scheduler).run());
    }
    let history = Arc::new(BuildHistory::new(100));
    let repo_convergence = Arc::new(repo_convergence::RepoConvergenceService::new(
        events.clone(),
    ));
    DaemonContext {
        pool,
        worker_selector: Arc::new(daemon_worker_selector_with_convergence(
            &rch_common::RchConfig::default(),
            history.clone(),
            None,
            repo_convergence.clone(),
        )),
        history,
        telemetry,
        benchmark_queue: Arc::new(BenchmarkQueue::new(ChronoDuration::minutes(5))),
        benchmark_trigger,
        repo_convergence,
        cancellation: Arc::new(cancellation::CancellationOrchestrator::new(
            cancellation::CancellationConfig::default(),
            events.clone(),
        )),
        events,
        self_test: self_test_service,
        alert_manager: Arc::new(alerts::AlertManager::new(alerts::AlertConfig::default())),
        started_at: Instant::now(),
        socket_path: "/tmp/test.sock".to_string(),
        version: "0.1.0-test",
        pid: 1234,
        queue_timeout_secs: 300,
        bypass_store: None,
        admin_disable_store: None,
        workers_config_path: None,
        client_lease_dir: test_client_lease_directory(),
        client_lease_scans: Arc::new(tokio::sync::Semaphore::new(1)),
        client_lease_census: Default::default(),
        admission_barrier: Arc::new(tokio::sync::RwLock::new(
            restart_admission::RestartAdmissionState::default(),
        )),
    }
}

/// Shared daemon context passed to all API handlers.
#[derive(Clone)]
pub struct DaemonContext {
    /// Worker pool.
    pub pool: workers::WorkerPool,
    /// Worker selector with cache tracking.
    pub worker_selector: Arc<WorkerSelector>,
    /// Build history.
    pub history: Arc<BuildHistory>,
    /// Telemetry store.
    pub telemetry: Arc<TelemetryStore>,
    /// Benchmark trigger queue.
    pub benchmark_queue: Arc<BenchmarkQueue>,
    /// Live benchmark scheduler trigger handle.
    pub benchmark_trigger: BenchmarkTriggerHandle,
    /// Event broadcast bus.
    pub events: EventBus,
    /// Self-test service.
    pub self_test: Arc<SelfTestService>,
    /// Alert manager for worker health alerting.
    pub alert_manager: Arc<alerts::AlertManager>,
    /// Repo convergence service for worker fleet sync tracking.
    pub repo_convergence: Arc<repo_convergence::RepoConvergenceService>,
    /// Cancellation orchestrator for deterministic build cancellation.
    pub cancellation: Arc<cancellation::CancellationOrchestrator>,
    /// Daemon start time.
    pub started_at: Instant,
    /// Socket path (for status reporting).
    pub socket_path: String,
    /// Daemon version.
    pub version: &'static str,
    /// Daemon process ID.
    pub pid: u32,
    /// Maximum time a build can wait in queue (seconds) before timing out.
    pub queue_timeout_secs: u64,
    /// Durable bypass-record store (shared with the bypass recovery service).
    /// `handle_worker_enable` deletes a worker's record here so an operator
    /// re-enable is durable — otherwise `reconcile_on_start` re-quarantines the
    /// worker from the persisted record on the next daemon restart. `None` in
    /// test contexts that don't exercise bypass recovery.
    pub bypass_store: Option<Arc<tokio::sync::Mutex<BypassRecordStore>>>,
    /// Durable admin-disable store (bd-8zxz7). `handle_worker_disable` writes a
    /// record and `handle_worker_enable` removes it, so both operator disables
    /// and the cpu-capability-fault quarantine survive daemon restarts (startup
    /// re-applies surviving records to the pool). `None` in test contexts.
    pub admin_disable_store: Option<Arc<tokio::sync::Mutex<AdminDisableStore>>>,
    /// The `--workers-config` path the daemon was launched with, if any. The
    /// socket `reload` handler must load from here — resolving the config dir
    /// afresh can pick a different file (bd-xqg58: a macOS daemon launched
    /// with the legacy Application Support path reloaded `~/.config/rch`
    /// instead, so edits to the file it was actually running from were
    /// silently ignored). `None` means "resolve the default", exactly as at
    /// startup.
    pub workers_config_path: Option<std::path::PathBuf>,
    /// Client journal root resolved at daemon launch; clones retain this binding.
    pub client_lease_dir: std::path::PathBuf,
    /// One census per daemon; clones share the permit through scan completion.
    pub client_lease_scans: Arc<tokio::sync::Semaphore>,
    /// Settled journal verdicts shared by every census for the daemon's life.
    pub(crate) client_lease_census: Arc<api::ClientLeaseCensus>,
    /// Stops new worker selection while a restart remediator proves quiescence.
    /// This is shared with the socket API so check-and-close admission occurs
    /// in the daemon rather than in a racy CLI preflight.
    pub(crate) admission_barrier: Arc<RwLock<restart_admission::RestartAdmissionState>>,
}

/// Result of one bind attempt — distinguishes "socket is held by another
/// daemon" (a normal state we wait out under systemd) from real errors.
enum BindAttempt {
    Bound {
        listener: UnixListener,
        socket: PathBuf,
    },
    SocketHeld,
}

/// Load durable build history, retaining independently valid topology refusals
/// when contradictory ownership rows must be quarantined (bd-tqmak, #130).
/// Workers' source claims and separate client leases still protect the dropped
/// owners, but cannot reconstruct permanent dispatcher topology exclusions.
/// Malformed/truncated JSON, or an invalid topology set, therefore cannot be
/// replaced by an empty ledger: leave that evidence intact and fail startup.
/// A readable legacy snapshot without active storage authority can still be
/// recovered; discarding a disk reservation or warm condition would free bytes
/// still owned by a build.
fn load_history_quarantining_invalid_ownership(
    history_path: &Path,
    capacity: usize,
) -> Result<BuildHistory> {
    let context = || {
        format!(
            "Cannot recover durable ownership from {}",
            history_path.display()
        )
    };
    let error = match BuildHistory::load_from_file(history_path, capacity) {
        Ok(history) => return Ok(history),
        Err(error) => error,
    };
    if !matches!(
        error.kind(),
        std::io::ErrorKind::InvalidData | std::io::ErrorKind::UnexpectedEof
    ) {
        return Err(error).with_context(context);
    }
    let snapshot = history_path.with_extension("ownership.json");
    let original = std::fs::read(&snapshot).with_context(context)?;
    // Decode these fields directly, ignoring unrelated ownership metadata.
    // A Value round trip would collapse duplicate keys and could accidentally
    // accept a later empty topology set or zero budget over earlier authority.
    #[derive(serde::Deserialize)]
    struct ActiveStorageAuthority {
        #[serde(default)]
        disk_headroom_gib: u32,
        #[serde(default)]
        disk_floor_gib: u64,
        // Any non-null policy, even one too malformed to deserialize as a
        // BuildDiskWarmPolicy, prevents destructive legacy recovery.
        #[serde(default)]
        disk_warm_policy: Option<serde::de::IgnoredAny>,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RecoverableTopology {
        version: u32,
        active: Vec<ActiveStorageAuthority>,
        #[serde(rename = "completed")]
        _completed: serde::de::IgnoredAny,
        #[serde(default, rename = "cancelled_wrappers")]
        _cancelled_wrappers: Option<serde::de::IgnoredAny>,
        #[serde(default, rename = "next_queue_id")]
        _next_queue_id: Option<serde::de::IgnoredAny>,
        #[serde(default, rename = "queued")]
        _queued: Option<serde::de::IgnoredAny>,
        #[serde(default)]
        source_topology_fences: Vec<history::SourceTopologyFence>,
    }
    let retained: RecoverableTopology = serde_json::from_slice(&original).with_context(|| {
        format!(
            "{}; cannot establish the source-topology exclusions and active storage authority. \
             Original snapshot retained at {}. Restore a valid ownership snapshot \
             before restarting; do not discard it to retry an incompatible worker",
            context(),
            snapshot.display()
        )
    })?;
    anyhow::ensure!(
        matches!(retained.version, 1 | 2),
        "{}; unsupported ownership version {}. Original snapshot retained at {}. \
         Use a compatible daemon or restore a valid ownership snapshot before restarting",
        context(),
        retained.version,
        snapshot.display()
    );
    anyhow::ensure!(
        retained.active.iter().all(|state| {
            state.disk_headroom_gib == 0
                && state.disk_floor_gib == 0
                && state.disk_warm_policy.is_none()
        }),
        "{}; active disk reservations or conditional policies cannot be discarded. \
         Original snapshot retained at {}. Restore or reconcile its storage ownership \
         before restarting",
        context(),
        snapshot.display()
    );
    history::validate_source_topology_fences(&retained.source_topology_fences).with_context(
        || {
            format!(
                "{}; source-topology exclusions are invalid. Original snapshot retained at {}. \
             Repair or restore its topology records before restarting; existing worker \
             mappings must be revalidated before an exclusion is removed",
                context(),
                snapshot.display()
            )
        },
    )?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let rejected = snapshot.with_extension(format!("json.rejected-{stamp}"));
    retain_topology_when_quarantining_ownership(
        &snapshot,
        &rejected,
        &original,
        &retained.source_topology_fences,
    )
    .with_context(|| format!("{}; could not safely retain topology exclusions", context()))?;
    error!(
        snapshot = %snapshot.display(),
        rejected = %rejected.display(),
        reason = %error,
        retained_source_topologies = retained.source_topology_fences.len(),
        untracked_builds = %untracked_active_builds(&rejected),
        "Durable ownership rows rejected; source-topology exclusions retained. \
         The builds it recorded as active are no longer tracked by this daemon \
         (worker-side source claims still fence them); recover or cancel them \
         from their clients. Inspect the rejected file."
    );
    BuildHistory::load_from_file(history_path, capacity).with_context(context)
}

/// Keep the original inode in place until a complete replacement is durable.
/// Renaming it away first would leave a crash window where restart saw no
/// snapshot and silently reopened every excluded worker/mapping pair.
fn retain_topology_when_quarantining_ownership(
    snapshot: &Path,
    rejected: &Path,
    original: &[u8],
    fences: &[history::SourceTopologyFence],
) -> std::io::Result<()> {
    use std::io::Write;

    fn create_private(path: &Path) -> std::io::Result<std::fs::File> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Ownership rows may include private command arguments. Copying
            // a 0600 snapshot must not expose its archive under a loose umask.
            options.mode(0o600);
        }
        options.open(path)
    }

    let parent = snapshot
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut archived = create_private(rejected)?;
    archived.write_all(original)?;
    archived.sync_all()?;
    std::fs::File::open(parent)?.sync_all()?;

    // Version 1 represents no durable queue. The normal loader validates the
    // exact fences, derives its ID high-water mark from them, and publishes the
    // current version before serving requests. No rejected owner is replayed.
    let recovered = serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "active": [],
        "completed": [],
        "source_topology_fences": fences,
    }))?;
    let mut temporary_name = rejected.as_os_str().to_os_string();
    temporary_name.push(".recovered.tmp");
    let temporary = PathBuf::from(temporary_name);
    let mut replacement = create_private(&temporary)?;
    replacement.write_all(&recovered)?;
    replacement.sync_all()?;
    std::fs::rename(&temporary, snapshot)?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

/// Best-effort summary of the active builds in a rejected ownership snapshot
/// (`id@worker[wrapper]`, at most 50), so an operator can find them. The file
/// may be malformed, which is why it was rejected; then say so.
fn untracked_active_builds(rejected: &Path) -> String {
    let Some(snapshot) = std::fs::read(rejected)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
    else {
        return "unreadable snapshot".to_owned();
    };
    let active = snapshot
        .get("active")
        .and_then(|value| value.as_array())
        .map(Vec::as_slice)
        .unwrap_or_default();
    if active.is_empty() {
        return "none".to_owned();
    }
    let mut listed: Vec<String> = active
        .iter()
        .take(50)
        .map(|build| {
            format!(
                "{}@{}[{}]",
                build
                    .get("id")
                    .map_or_else(|| "?".to_owned(), ToString::to_string),
                build
                    .get("worker_id")
                    .and_then(|worker| worker.as_str())
                    .unwrap_or("?"),
                build
                    .get("local_wrapper_id")
                    .and_then(|wrapper| wrapper.as_str())
                    .unwrap_or("-"),
            )
        })
        .collect();
    if active.len() > listed.len() {
        listed.push(format!("... {} more", active.len() - listed.len()));
    }
    listed.join(", ")
}

/// The owning process a test harness asked this daemon to follow, from
/// `RCH_EXIT_WITH_PARENT_PID`. Pids 0 and 1 are refused: init never exits, and
/// 0 would address the process group.
#[cfg(unix)]
fn exit_with_parent_pid() -> Option<i32> {
    parse_exit_with_parent_pid(std::env::var("RCH_EXIT_WITH_PARENT_PID").ok().as_deref())
}

#[cfg(unix)]
fn parse_exit_with_parent_pid(value: Option<&str>) -> Option<i32> {
    value?.trim().parse::<i32>().ok().filter(|pid| *pid > 1)
}

/// Send a sd_notify(3) message to systemd if NOTIFY_SOCKET is set. Silently
/// no-op on macOS, on hosts without systemd, and for Type=simple units
/// (which don't set NOTIFY_SOCKET — the current rchd.service config).
///
/// Adding this means the daemon also works under Type=notify without
/// TimeoutStartSec killing it: we send READY=1 once the socket is bound,
/// and STATUS=... updates while we're in the wait-for-socket loop.
///
/// Path-form sockets (the default on Debian/Ubuntu/etc.) are supported.
/// Abstract sockets (env var starts with '@') need a libc::sendto with a
/// sockaddr_un to encode the leading NUL byte — to avoid the new dep we
/// skip them and let the operator know via debug! log. They're rare in
/// practice; the unit can use Type=simple as a workaround.
fn sd_notify(message: &str) {
    #[cfg(target_os = "linux")]
    {
        let Some(raw) = std::env::var("NOTIFY_SOCKET").ok() else {
            return;
        };
        if raw.is_empty() {
            return;
        }
        if raw.starts_with('@') {
            tracing::debug!(
                "sd_notify: abstract NOTIFY_SOCKET not supported (would send {message:?})"
            );
            return;
        }
        if let Ok(sock) = std::os::unix::net::UnixDatagram::unbound() {
            let _ = sock.send_to(message.as_bytes(), raw);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = message;
    }
}

/// True iff `/proc/self/cgroup` content indicates we are the rchd.service unit.
#[allow(dead_code)] // used under cfg(linux) and in tests
fn cgroup_contains_rchd_unit(cgroup: &str) -> bool {
    cgroup.contains("rchd.service")
}

/// `Some(true)`/`Some(false)` once we can read our cgroup and decide whether we
/// are the rchd.service unit's own process; `None` if the cgroup is unreadable
/// (callers treat `None` conservatively to avoid any restart storm).
fn cgroup_says_rchd_unit() -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/self/cgroup")
            .ok()
            .map(|c| cgroup_contains_rchd_unit(&c))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Some(false)
    }
}

/// The user runtime dir `systemctl --user` needs when the caller has none.
///
/// cron, at and session-less ssh run without `XDG_RUNTIME_DIR`, so `systemctl
/// --user` cannot reach the user manager there. `is-enabled rchd` then failed,
/// the unit looked absent, and a hook-spawned duplicate kept the socket while
/// the real unit waited (css, 2026-10-06; bd-hvos9). Returns the standard
/// `/run/user/<uid>` only when the variable is unset and that directory exists.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn missing_user_runtime_dir(
    xdg_runtime_dir: Option<&std::ffi::OsStr>,
    uid: u32,
    is_dir: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    if xdg_runtime_dir.is_some_and(|dir| !dir.is_empty()) {
        return None;
    }
    let dir = PathBuf::from(format!("/run/user/{uid}"));
    is_dir(&dir).then_some(dir)
}

/// `systemctl --user`, reachable from cron/at/session-less contexts too.
#[cfg(target_os = "linux")]
fn systemctl_user() -> std::process::Command {
    let mut command = std::process::Command::new("systemctl");
    command.arg("--user");
    if let Some(dir) = missing_user_runtime_dir(
        std::env::var_os("XDG_RUNTIME_DIR").as_deref(),
        nix::unistd::getuid().as_raw(),
        Path::is_dir,
    ) {
        command.env("XDG_RUNTIME_DIR", dir);
    }
    command
}

/// Which systemd manager owns this account's `rchd.service`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RchdUnitScope {
    /// `systemctl --user` unit of the invoking user.
    User,
    /// System unit (`/etc/systemd/system/rchd.service`) running as root.
    System,
}

/// Decide which `rchd.service` this process must defer to.
///
/// The user unit wins when present. A system unit counts only for root and only
/// when it runs as root (`User=` empty or `root`), because a non-root caller can
/// neither start it nor share its socket. The vmi and hz workers run rchd as a
/// root system unit; before this, an rchd spawned there by `rch update` saw no
/// user unit, kept the socket, and left the real unit waiting (2026-12-13).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn rchd_unit_scope(
    user_unit_enabled: bool,
    is_root: bool,
    system_unit_enabled: bool,
    system_unit_user: &str,
) -> Option<RchdUnitScope> {
    if user_unit_enabled {
        return Some(RchdUnitScope::User);
    }
    let runs_as_root = matches!(system_unit_user.trim(), "" | "root" | "0");
    (is_root && system_unit_enabled && runs_as_root).then_some(RchdUnitScope::System)
}

/// Is an `rchd.service` unit configured (enabled/static) for this account, and in
/// which manager?
#[cfg(target_os = "linux")]
fn rchd_systemd_unit_present() -> Option<RchdUnitScope> {
    let succeeded = |command: &mut std::process::Command| {
        command
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    };
    let user_unit_enabled = succeeded(systemctl_user().args(["is-enabled", "rchd"]));
    let is_root = nix::unistd::getuid().is_root();
    let (system_unit_enabled, system_unit_user) = if !user_unit_enabled && is_root {
        let enabled =
            succeeded(std::process::Command::new("systemctl").args(["is-enabled", "rchd"]));
        let user = std::process::Command::new("systemctl")
            .args(["show", "rchd", "--property=User", "--value"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
        // An unreadable User= must not be mistaken for root.
        match user {
            Some(user) => (enabled, user),
            None => (false, String::new()),
        }
    } else {
        (false, String::new())
    };
    rchd_unit_scope(
        user_unit_enabled,
        is_root,
        system_unit_enabled,
        &system_unit_user,
    )
}

/// On systemd hosts, enforce exactly one rchd. If `rchd.service` manages the
/// daemon here and we are NOT that unit's process (a duplicate spawned by hook
/// auto-start, `rch daemon start/restart`, or `rch update`), make sure the unit
/// is running and exit. systemd (Restart=always) is then the single source of
/// truth, eliminating duplicate/orphan rchd regardless of how it was launched.
/// No-op on macOS and on Linux hosts with no rchd.service (manual management).
/// An explicitly separate socket AND worker configuration designate an isolated
/// pool. Its operator must first drain those workers from any shared daemon.
fn defer_to_systemd_if_managed(socket: &Path, workers_config: Option<&Path>, shared_socket: &Path) {
    #[cfg(target_os = "linux")]
    {
        if isolated_worker_pool(socket, workers_config, shared_socket) {
            return;
        }
        // Only defer when we can CONFIRM we are not the unit's own process.
        // `Some(true)` (we ARE the unit) or `None` (cgroup unreadable) -> proceed,
        // so we never make the real unit exit-loop under systemd Restart=always.
        if cgroup_says_rchd_unit() != Some(false) {
            return;
        }
        let Some(scope) = rchd_systemd_unit_present() else {
            return;
        };
        match scope {
            RchdUnitScope::User => {
                info!(
                    "rchd is managed by the systemd --user rchd.service unit here; starting it and exiting to avoid a duplicate daemon"
                );
                let _ = systemctl_user().args(["start", "rchd"]).status();
            }
            RchdUnitScope::System => {
                info!(
                    "rchd is managed by the system rchd.service unit here; starting it and exiting to avoid a duplicate daemon"
                );
                let _ = std::process::Command::new("systemctl")
                    .args(["start", "rchd"])
                    .status();
            }
        }
        std::process::exit(0);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (socket, workers_config, shared_socket);
}

fn isolated_worker_pool(
    socket: &Path,
    workers_config: Option<&Path>,
    shared_socket: &Path,
) -> bool {
    // A configured shared endpoint is not an isolated pool merely because it
    // differs from the compiled default (#69).
    socket != shared_socket && workers_config.is_some()
}

#[cfg(any(target_os = "macos", test))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod launchd {
    use super::*;
    use std::process::{Output, Stdio};
    use tokio::io::AsyncReadExt;

    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum Ownership {
        Standalone,
        Managed,
        Delegated,
    }

    /// A successful exit alone does not prove enumeration succeeded: launchctl
    /// can emit an error instead of a table with exit zero.
    pub(super) fn listed_pid(table: &str, label: &str) -> Result<Option<Option<u32>>> {
        let mut lines = table.lines().filter(|line| !line.trim().is_empty());
        if lines
            .next()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            != Some(vec!["PID", "Status", "Label"])
        {
            bail!("launchctl list did not return its PID/Status/Label table");
        }
        let mut found = None;
        for line in lines {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() != 3 || fields[1].parse::<i32>().is_err() {
                bail!("malformed launchctl list row");
            }
            let pid = if fields[0] == "-" {
                None
            } else {
                Some(positive_pid(fields[0])?)
            };
            if fields[2] == label {
                if found.is_some() {
                    bail!("ambiguous duplicate launchd label {label}");
                }
                found = Some(pid);
            }
        }
        Ok(found)
    }

    fn positive_pid(value: &str) -> Result<u32> {
        let pid = value.parse::<u32>().context("invalid launchd PID")?;
        anyhow::ensure!(pid > 0, "launchd PID must be positive");
        Ok(pid)
    }

    pub(super) fn kickstart_pid(output: &str, target: &str) -> Result<u32> {
        let output = output.trim();
        let value = output
            .strip_prefix(target)
            .and_then(|value| value.strip_prefix(':'))
            .map_or(output, str::trim);
        positive_pid(value)
    }

    pub(super) fn ownership(pid: u32, self_pid: u32) -> Ownership {
        if pid == self_pid {
            Ownership::Managed
        } else {
            Ownership::Delegated
        }
    }

    /// Attached to an error when the service-manager binary could not be
    /// EXECUTED, as distinct from executing and reporting something unhelpful.
    ///
    /// The distinction is load-bearing. "launchctl answered, but not usefully"
    /// leaves the per-domain probes below worth running. "launchctl could not
    /// be run" does not: every probe would invoke the same unusable program, so
    /// any verdict built on their answers is unsound — and the verdict this
    /// produced was the confident, wrong "registered in multiple launchd
    /// domains" refusal, which sends an operator looking for a duplicate
    /// registration when the real fault was that the binary would not exec
    /// (bd-bd0k6).
    #[derive(Debug, thiserror::Error)]
    #[error("service-manager binary could not be executed")]
    pub(super) struct ManagerUnusable;

    /// One deadline covers all probes and the start request. Read both pipes
    /// concurrently with bounded buffers and retain ownership of the child on
    /// every timeout/error path.
    pub(super) async fn command(
        program: &Path,
        args: &[&str],
        deadline: tokio::time::Instant,
    ) -> Result<Output> {
        anyhow::ensure!(
            tokio::time::Instant::now() < deadline,
            "service-manager startup deadline expired"
        );
        let mut child = tokio::process::Command::new(program) // ubs:ignore — fixed /bin/launchctl in production; only tests inject executables.
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| anyhow::Error::new(error).context(ManagerUnusable))
            .context("spawn service-manager command")?;
        let stdout = child.stdout.take().context("missing manager stdout")?;
        let stderr = child.stderr.take().context("missing manager stderr")?;
        let result = tokio::time::timeout_at(deadline, async {
            let (out, err, status) =
                tokio::try_join!(read_bounded(stdout), read_bounded(stderr), async {
                    child
                        .wait()
                        .await
                        .context("wait for service-manager command")
                })?;
            Ok::<_, anyhow::Error>(Output {
                status,
                stdout: out,
                stderr: err,
            })
        })
        .await
        .map_err(|_| anyhow::anyhow!("service-manager startup deadline expired"))
        .and_then(std::convert::identity);
        if result.is_err() {
            let _ = child.start_kill();
            let _ = timeout(Duration::from_secs(1), child.wait()).await;
        }
        result
    }

    async fn read_bounded(reader: impl tokio::io::AsyncRead + Unpin) -> Result<Vec<u8>> {
        const LIMIT: u64 = 1024 * 1024;
        let mut bytes = Vec::new();
        reader.take(LIMIT + 1).read_to_end(&mut bytes).await?;
        anyhow::ensure!(
            bytes.len() <= LIMIT as usize,
            "service-manager output exceeded limit"
        );
        Ok(bytes)
    }

    async fn list(
        program: &Path,
        label: &str,
        deadline: tokio::time::Instant,
    ) -> Result<Option<Option<u32>>> {
        let output = command(program, &["list"], deadline).await?;
        #[cfg(test)]
        eprintln!(
            "launchd list {}: status={} stdout={:?} stderr={:?}",
            program.display(),
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        anyhow::ensure!(
            output.status.success(),
            "launchctl list failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        listed_pid(std::str::from_utf8(&output.stdout)?, label)
    }

    /// Resolve only the current user's GUI/user domains (plus system for root).
    /// SSH runs in a different bootstrap context from a GUI LaunchAgent, so a
    /// valid empty current-context listing alone does not establish absence.
    pub(super) async fn resolve(
        program: &Path,
        label: &str,
        uid: u32,
        self_pid: u32,
        custom_socket: bool,
        deadline: tokio::time::Instant,
    ) -> Result<Ownership> {
        let (listed, list_error) = match list(program, label, deadline).await {
            Ok(listed) => (listed, None),
            Err(error) => (None, Some(error)),
        };
        #[cfg(test)]
        eprintln!(
            "launchd resolve {}: uid={uid} self_pid={self_pid} custom_socket={custom_socket} listed={listed:?} list_error={list_error:?}",
            program.display()
        );
        // A listing that failed because the manager could not be EXECUTED ends
        // the resolution here. Continuing would probe each domain with the same
        // unusable program and then turn whatever those probes happened to
        // answer into a verdict — which is how a transient exec failure became
        // a confident "registered in multiple launchd domains" refusal, hiding
        // the real fault behind a diagnosis that sent operators looking for a
        // duplicate registration that did not exist (bd-bd0k6).
        if let Some(error) = &list_error
            && error.chain().any(|cause| cause.is::<ManagerUnusable>())
        {
            return Err(list_error.expect("checked Some above").context(
                "cannot resolve launchd ownership: the service manager could not be executed",
            ));
        }
        if listed == Some(Some(self_pid)) {
            return Ok(Ownership::Managed);
        }
        if listed.is_some() && custom_socket {
            bail!(
                "cannot delegate a custom socket to launchd without a separate workers configuration"
            );
        }
        if let Some(Some(_)) = listed {
            // Already running. Never restart or kill it to satisfy an autostart.
            return Ok(Ownership::Delegated);
        }
        if listed == Some(None) {
            let started = command(program, &["start", label], deadline).await?;
            anyhow::ensure!(
                started.status.success(),
                "launchctl start failed: {}",
                String::from_utf8_lossy(&started.stderr)
            );
            loop {
                match list(program, label, deadline).await? {
                    Some(Some(pid)) => return Ok(ownership(pid, self_pid)),
                    Some(None) => tokio::time::sleep(Duration::from_millis(100)).await,
                    None => bail!("launchd service disappeared during startup"),
                }
            }
        }
        let mut targets = vec![format!("gui/{uid}/{label}"), format!("user/{uid}/{label}")];
        if uid == 0 {
            targets.push(format!("system/{label}"));
        }
        let mut registered = Vec::new();
        for target in targets {
            let probe = command(program, &["print", &target], deadline).await?;
            if probe.status.success() {
                registered.push(target);
            } else if probe.status.code() != Some(113) {
                // launchctl's 113 is the explicit absent service/domain result.
                // Permission, transport and syntax errors are not absence.
                bail!(
                    "cannot establish launchd service presence for {target}: {}",
                    String::from_utf8_lossy(&probe.stderr)
                );
            }
        }
        let target = match registered.as_slice() {
            [] => return list_error.map_or(Ok(Ownership::Standalone), Err),
            [target] => target,
            _ => {
                let initial = list_error
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default();
                anyhow::bail!(
                    "RCH is registered in multiple launchd domains; refusing ambiguous startup (initial listing: {initial_listing})",
                    initial_listing = if initial.is_empty() {
                        "succeeded".to_string()
                    } else {
                        initial
                    }
                )
            }
        };
        anyhow::ensure!(
            !custom_socket,
            "cannot delegate a custom socket to launchd without a separate workers configuration"
        );
        // Deliberately no -k: -p returns the existing PID without replacing an
        // active daemon. Do not parse the undocumented `print` output fields.
        let started = command(program, &["kickstart", "-p", target], deadline).await?;
        anyhow::ensure!(
            started.status.success(),
            "launchctl kickstart failed: {}",
            String::from_utf8_lossy(&started.stderr)
        );
        Ok(ownership(
            kickstart_pid(std::str::from_utf8(&started.stdout)?, target)?,
            self_pid,
        ))
    }
}

async fn bind_daemon_socket(
    socket: &Path,
    managed_by_launchd: bool,
) -> Result<(UnixListener, PathBuf)> {
    // "Managed by systemd" only if THIS process is the rchd.service unit's own
    // main process (our cgroup is rchd.service) -- NOT merely because
    // INVOCATION_ID was inherited from a parent scope (e.g. an agent's `rch`
    // auto-spawned us). The genuine unit waits out a transiently-held socket
    // (avoids a restart storm); any other rchd bails. A non-unit rchd on a
    // systemd host has already exited via defer_to_systemd_if_managed().
    let managed = managed_by_launchd || cgroup_says_rchd_unit() == Some(true);
    bind_daemon_socket_with_mode(socket, managed, Duration::from_secs(5)).await
}

/// Inner bind routine taking an explicit `managed` flag and
/// `wait_backoff` (parameterized for tests).
///
/// If the socket is currently held by another rchd (e.g. an agent's `rch
/// exec` auto-spawned a detached one during a momentary daemon outage),
/// exiting with FAILURE causes the service manager to restart-storm — which is what
/// happened on css/ts2 (NRestarts in the tens of thousands). When
/// managed by systemd or launchd, wait for the other process to free the
/// socket instead; this keeps the managed process alive and avoids the
/// storm entirely.
///
/// We also retry on *any* error from the inner attempt when managed
/// (probe timeouts, races on remove/bind, permission glitches): a one-shot
/// failure must never crash-loop the unit. Standalone invocations preserve
/// the original fail-fast behavior.
async fn bind_daemon_socket_with_mode(
    socket: &Path,
    managed: bool,
    wait_backoff: Duration,
) -> Result<(UnixListener, PathBuf)> {
    let mut waited_logged = false;

    loop {
        match try_bind_daemon_socket(socket).await {
            Ok(BindAttempt::Bound { listener, socket }) => return Ok((listener, socket)),
            Ok(BindAttempt::SocketHeld) => {
                if managed {
                    if !waited_logged {
                        warn!(
                            "daemon socket {} already serving; waiting for it to free \
                             (service-managed, will take over when the current owner exits)",
                            socket.display()
                        );
                        // Visible via `systemctl --user status rchd` so
                        // operators can tell *why* the unit looks idle.
                        sd_notify("STATUS=waiting for another rchd to release the socket");
                        waited_logged = true;
                    }
                    tokio::time::sleep(wait_backoff).await;
                    continue;
                }
                bail!(
                    "daemon socket already accepts connections at {}; refusing to start a second rchd",
                    socket.display()
                );
            }
            Err(e) if managed => {
                // Don't restart-storm on transient errors. The most realistic
                // one is the 300ms connect-probe timeout in
                // socket_has_live_listener firing under load on the box that
                // currently holds the socket.
                warn!(
                    "daemon socket bind attempt failed (service-managed, retrying in {}s): {e:#}",
                    wait_backoff.as_secs()
                );
                tokio::time::sleep(wait_backoff).await;
            }
            Err(e) => return Err(e),
        }
    }
}

async fn try_bind_daemon_socket(socket: &Path) -> Result<BindAttempt> {
    use std::os::unix::fs::FileTypeExt;

    // A runtime directory can appear during managed startup, including as a
    // symlink. Resolve it afresh for this attempt, then retain exactly the path
    // we bind instead of resolving a potentially changed alias afterward.
    let bound_socket = bound_daemon_socket_path(socket)?;
    let socket = bound_socket.as_path();
    match std::fs::symlink_metadata(socket) {
        Ok(metadata) => {
            // A typo in a socket pin must never turn stale-socket cleanup into
            // deletion of an operator's regular file, directory, or symlink.
            anyhow::ensure!(
                metadata.file_type().is_socket(),
                "refusing to replace non-socket path {}",
                socket.display()
            );
            if socket_has_live_listener(socket).await? {
                return Ok(BindAttempt::SocketHeld);
            }
            std::fs::remove_file(socket).with_context(|| {
                format!("failed to remove stale daemon socket {}", socket.display())
            })?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to inspect daemon socket {}", socket.display()));
        }
    }

    let listener = UnixListener::bind(socket)
        .with_context(|| format!("failed to bind daemon socket {}", socket.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600)).with_context(
            || {
                format!(
                    "failed to set daemon socket permissions {}",
                    socket.display()
                )
            },
        )?;
    }

    Ok(BindAttempt::Bound {
        listener,
        socket: bound_socket,
    })
}

/// How often the daemon looks whether its socket file is still there. One
/// `lstat`, and often enough that no client starts a second daemon meanwhile.
const SOCKET_CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// Bind the socket again after its file has vanished, for example with the
/// whole cache folder (bd-c4chd). The daemon would otherwise go on, healthy in
/// its own eyes, where no new client can reach it. Open connections do not
/// need the file, so waiting builds keep their place.
///
/// `Ok(None)` while there is a file, whoever it belongs to: a second daemon
/// that has taken the path is not pushed aside.
async fn rebind_vanished_socket(socket: &Path) -> Result<Option<UnixListener>> {
    match std::fs::symlink_metadata(socket) {
        Ok(_) => return Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("look for daemon socket {}", socket.display()));
        }
    }
    if let Some(folder) = socket.parent() {
        std::fs::create_dir_all(folder)
            .with_context(|| format!("create socket folder {}", folder.display()))?;
    }
    match try_bind_daemon_socket(socket).await? {
        BindAttempt::Bound { listener, .. } => Ok(Some(listener)),
        BindAttempt::SocketHeld => Ok(None),
    }
}

async fn socket_has_live_listener(socket: &Path) -> Result<bool> {
    match timeout(Duration::from_millis(300), UnixStream::connect(socket)).await {
        Ok(Ok(_stream)) => Ok(true),
        Ok(Err(error)) if is_stale_socket_connect_error(&error) => Ok(false),
        Ok(Err(error)) => Err(error).with_context(|| {
            format!(
                "daemon socket {} exists but could not be probed safely",
                socket.display()
            )
        }),
        Err(_) => bail!(
            "daemon socket {} exists but the connection probe timed out; refusing to start a second rchd",
            socket.display()
        ),
    }
}

fn is_stale_socket_connect_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
    )
}

/// Finish request observations before shutting down their metric provider.
async fn drain_connections(connections: &mut tokio::task::JoinSet<()>, grace: Duration) {
    let drained = tokio::time::timeout(grace, async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        connections.abort_all();
        // Await cancellation so request guards have run before the final export.
        while connections.join_next().await.is_some() {}
    }
}

/// A committed shutdown can never reopen admission. Enforce process exit even
/// if the runtime stalls before receiving its notification, cleanup hangs, or
/// runtime teardown waits forever on blocking I/O. Normal process exit ends
/// this detached thread; it must not be disarmed when the async body returns.
pub(crate) fn arm_shutdown_watchdog() {
    #[cfg(not(test))]
    {
        static ARMED: std::sync::Once = std::sync::Once::new();
        ARMED.call_once(|| {
            let _watchdog = std::thread::Builder::new()
                .name("rchd-shutdown-deadline".into())
                .spawn(|| {
                    std::thread::sleep(Duration::from_secs(30));
                    // Do not log here: stderr or a tracing sink can itself be
                    // the blocked resource that this watchdog must escape.
                    std::process::exit(1);
                })
                .unwrap_or_else(|_| std::process::exit(1));
        });
    }
}

fn main() -> Result<()> {
    if let Some(code) = rch_common::ssh::run_ssh_master_guardian_if_requested() {
        std::process::exit(code);
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("build the daemon runtime")?
        .block_on(async_main())
}

async fn async_main() -> Result<()> {
    let matches = Cli::command().get_matches();
    let mut cli = Cli::from_arg_matches(&matches)?;
    let startup_started = Instant::now();

    if cli.debug_routing {
        // Avoid env var mutation (unsafe in Rust 2024); use an in-process override.
        crate::ui::workers::set_debug_routing_enabled(true);
    }

    // Initialize logging. daemon.toml is read first because its `log_level` is
    // the base level below RCH_LOG_LEVEL and --verbose (bd-bnuko); a load
    // failure is reported below, once logging is up, and startup continues on
    // defaults as before.
    let daemon_config_load = config::load_daemon_config(None);
    let (log_level, rejected_log_level) = daemon_log_level(
        cli.verbose,
        std::env::var("RCH_LOG_LEVEL").ok(),
        daemon_config_load
            .as_ref()
            .ok()
            .map(|daemon_config| daemon_config.log_level.as_str()),
    );
    let log_config = LogConfig::from_env("info").with_level(log_level);
    let _logging_guards = init_logging(&log_config)?;
    if let Some(rejected) = rejected_log_level {
        warn!(
            "Ignoring daemon.toml log_level {:?}: expected trace, debug, info, warn, error or off",
            rejected
        );
    }

    info!("Starting RCH daemon...");

    // #69: resolve the endpoint before delegation or binding, not after the
    // listener is already live. Invalid configuration must not silently launch
    // a daemon on a different endpoint. Operator-owned files are not rewritten.
    let (mut rch_config, disk_policy_path) = config::load_rch_config_with_source()
        .context("could not resolve RCH configuration before binding the daemon socket")?;
    rch_config.self_healing = rch_config.self_healing.with_env_overrides();
    // Before any worker is evaluated: placement, the monitor and the sweep
    // all read this one disk policy (bd-xxck3).
    let disk_policy = DiskPressurePolicyConfig::from_selection(&rch_config.selection);
    info!(
        warning_free_ratio = disk_policy.warning_free_ratio,
        warning_free_ratio_cap_gb = ?disk_policy.warning_free_ratio_cap_gb,
        critical_free_ratio = disk_policy.critical_free_ratio,
        critical_free_ratio_cap_gb = ?disk_policy.critical_free_ratio_cap_gb,
        critical_free_gb = disk_policy.critical_free_gb,
        min_free_gb = ?rch_config.selection.min_free_gb,
        disk_gb_per_slot = rch_config.selection.disk_gb_per_slot,
        "effective disk pressure policy (GiB); an uncapped ratio has no absolute cap"
    );
    DiskPressurePolicyConfig::install(disk_policy, disk_policy_path);
    let (socket, client_socket) =
        daemon_socket_for_startup(&matches, &rch_config.general.socket_path, |name| {
            std::env::var(name).ok()
        })?;
    cli.socket = socket;
    rch_config.general.socket_path = client_socket;
    let shared_socket = PathBuf::from(&rch_config.general.socket_path);

    // Enforce single-instance on systemd hosts before we touch the socket.
    defer_to_systemd_if_managed(&cli.socket, cli.workers_config.as_deref(), &shared_socket);
    #[cfg(target_os = "macos")]
    let managed_by_launchd = if isolated_worker_pool(
        &cli.socket,
        cli.workers_config.as_deref(),
        &shared_socket,
    ) {
        false
    } else {
        match launchd::resolve(
            Path::new("/bin/launchctl"),
            "com.rch.daemon",
            nix::unistd::Uid::effective().as_raw(),
            std::process::id(),
            cli.socket != shared_socket,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await?
        {
            launchd::Ownership::Standalone => false,
            launchd::Ownership::Managed => true,
            launchd::Ownership::Delegated => {
                info!(
                    "launchd owns rchd; leaving startup and active builds with the registered service"
                );
                return Ok(());
            }
        }
    };
    #[cfg(not(target_os = "macos"))]
    let managed_by_launchd = false;
    let (listener, bound_socket) = bind_daemon_socket(&cli.socket, managed_by_launchd).await?;
    info!("Listening on {:?}", bound_socket);
    // Inform systemd we're ready. No-op for Type=simple (the current unit)
    // and on macOS; essential if anyone ever switches to Type=notify.
    sd_notify("READY=1");

    // Register Prometheus metrics
    if let Err(e) = metrics::register_metrics() {
        warn!("Failed to register some metrics: {}", e);
    }
    metrics::set_daemon_info(env!("CARGO_PKG_VERSION"));

    // Register the 14 daemon-produced remediation collectors (bead 14.5 / bd-vkjgg)
    // into the same served registry and install the process-global handle so daemon
    // decision points can record via `rch_telemetry::remediation::record_*`.
    // Proof-replay families (`rch_remediation_proof_*`) are intentionally excluded
    // because `rchd` does not execute proof replay. Best-effort: a construction or
    // registration failure must never block the daemon.
    match rch_telemetry::remediation::RemediationMetrics::new() {
        Ok(remediation) => {
            if let Err(e) = remediation.register_daemon(&metrics::REGISTRY) {
                warn!("Failed to register remediation metrics: {}", e);
            }
            rch_telemetry::remediation::init_global(remediation);
        }
        Err(e) => warn!("Failed to construct remediation metrics: {}", e),
    }

    // Load worker configuration
    let workers = config::load_workers(cli.workers_config.as_deref())?;
    let worker_count = workers.len();
    let total_slots: u32 = workers.iter().map(|worker| worker.total_slots).sum();
    info!("Loaded {} workers from configuration", workers.len());

    // Install the disk-slot policy before adding workers so later config reloads
    // inherit the same budget as workers present at startup.
    // Workers start with unknown disk; hold them at zero slots until their
    // first capacity probe (normally well under a minute), at most 2 min.
    // Mock transport skips the startup hold and publishes synthetic disk capacity.
    // A corrupt/unreadable disable store cannot safely be treated as empty:
    // that would silently restore workers the operator explicitly took out.
    let admin_disable_store = Arc::new(Mutex::new(AdminDisableStore::try_load(
        default_admin_disable_path(),
    )?));
    let worker_pool = workers::WorkerPool::with_selection_config(&rch_config.selection)
        .with_connection_monitoring()
        .with_admin_disable_store(admin_disable_store.clone());
    let worker_pool = if rch_common::mock::is_mock_enabled() {
        worker_pool
    } else {
        worker_pool.with_unmeasured_capacity_hold(std::time::Duration::from_secs(120))
    };
    for worker_config in workers {
        info!(
            "Adding worker: {} ({}@{}, {} slots)",
            worker_config.id, worker_config.user, worker_config.host, worker_config.total_slots
        );
        worker_pool.add_worker(worker_config).await;
    }

    // Startup self-consistency check (bd-...-3.2): verify the daemon's bound
    // socket, the hook/CLI's configured socket, and the installed Claude Code
    // hook agree, reporting any drift as structured events. Read-only — it
    // never rewrites operator-owned config.
    {
        let hook_config_socket = {
            let configured = rch_config.general.socket_path.trim();
            (!configured.is_empty()).then(|| PathBuf::from(configured))
        };
        let _ = startup_consistency::gather_and_log(cli.socket.clone(), hook_config_socket);
    }

    // Verify and install Claude Code hook if needed (self-healing)
    let hook_install_result = if rch_config.self_healing.daemon_installs_hooks {
        let result = rch_common::verify_and_install_claude_code_hook();
        match &result {
            Ok(rch_common::HookResult::AlreadyInstalled) => {
                tracing::debug!("Claude Code hook already installed");
            }
            Ok(rch_common::HookResult::Installed) => {
                info!("Claude Code hook installed automatically");
            }
            Ok(rch_common::HookResult::NotApplicable) => {
                tracing::debug!("Claude Code not detected, skipping hook installation");
            }
            Ok(rch_common::HookResult::Skipped(reason)) => {
                tracing::debug!("Hook installation skipped: {}", reason);
            }
            Err(e) => {
                warn!("Failed to verify/install Claude Code hook: {}", e);
            }
        }
        Some(result)
    } else {
        tracing::debug!("Hook auto-installation disabled via config");
        None
    };
    rch_telemetry::remediation::record_self_healing(
        rch_telemetry::remediation::SelfHealingAction::DaemonInstallHooks,
        daemon_hook_install_outcome(
            rch_config.self_healing.daemon_installs_hooks,
            hook_install_result.as_ref(),
        ),
    );

    // daemon.toml (read before logging started) for queue + cache cleanup settings
    let daemon_config = match daemon_config_load {
        Ok(cfg) => cfg,
        Err(e) => {
            warn!("Failed to load daemon config: {}, using defaults", e);
            config::DaemonConfig::default()
        }
    };
    // Current and recovered endpoints must use the same effective health
    // timeout. Apply the startup timing policy once; polling and circuit
    // cooldowns keep the operator's original configuration.
    let health_config = health::HealthConfig {
        check_interval: Duration::from_secs(daemon_config.health_check_interval_secs.max(1)),
        check_timeout: Duration::from_secs(daemon_config.worker_timeout_secs.max(1)),
        circuit: rch_config.circuit.clone(),
        ..health::HealthConfig::default()
    }
    .with_timing_scale(rch_config.timeouts.scale);
    let worker_pool = worker_pool.with_recovery_transport_policy(
        health_config.circuit.clone(),
        health_config.check_interval,
        health_config.check_timeout,
    );
    if !daemon_config.project_lanes.is_empty() {
        info!(
            "Project lanes (bd-sgvod): {:?}",
            daemon_config.project_lanes
        );
    }
    worker_pool.set_project_lanes(daemon_config.project_lanes.clone());

    // Shared SSH connection pool for the daemon's per-worker background
    // subsystems (health, telemetry, cache cleanup, stale-target reap, reclaim,
    // toolchain probe). Historically each of these opened a throwaway
    // `SshClient` per poll — a fresh ControlMaster spawned (and, with the
    // openssh default ControlPersist, LEAKED) every ~30s per worker, flooding
    // sshd and eventually tripping workers falsely DOWN. One warm master per
    // worker is reused instead. Gated on the (previously dead) `connection_pooling`
    // flag so it can be turned off if a site hits mux trouble; when `None` each
    // subsystem falls back to its legacy throwaway path.
    //
    // The pool keeps a bounded-idle master (60 seconds unless configured); the
    // openssh crate's Forever default is deliberately avoided (see
    // `control_persist_mode` — that default is exactly what leaked masters).
    // Matching transfer settings also let one admitted foreground dispatch
    // borrow this supervised connection without changing its transport policy.
    let ssh_pool: Option<Arc<rch_common::SshPool>> = if daemon_config.connection_pooling {
        let pool_options = rch_common::SshOptions {
            connect_timeout: rch_common::timing::scale_duration(
                rch_common::SshOptions::default().connect_timeout,
            ),
            control_master: true,
            control_persist_idle: Some(Duration::from_secs(
                rch_config
                    .transfer
                    .ssh_control_persist_secs
                    .filter(|seconds| *seconds > 0)
                    .unwrap_or(60),
            )),
            server_alive_interval: Some(Duration::from_secs(
                rch_config
                    .transfer
                    .ssh_server_alive_interval_secs
                    .unwrap_or(15),
            )),
            ..Default::default()
        };
        info!("SSH connection pooling enabled (warm ControlMaster reuse)");
        Some(Arc::new(rch_common::SshPool::new(pool_options)))
    } else {
        info!("SSH connection pooling disabled (per-call SSH sessions)");
        None
    };
    if let Some(pool) = &ssh_pool {
        worker_pool.attach_ssh_pool(pool.clone()).await;
    }

    // Ownership is mandatory. An isolated socket gets isolated default storage.
    // Default storage in the runtime directory or in the cache folder also gets
    // copies in the state directory.
    let mirror_directory = match &cli.history_file {
        Some(_) => None,
        None => state_mirror::directory(
            &bound_socket,
            std::env::var_os("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .as_deref(),
            // The bound path has its links resolved, so this one needs it too.
            directories::BaseDirs::new()
                .and_then(|user| std::fs::canonicalize(user.cache_dir()).ok())
                .as_deref(),
            &rch_common::job_identity::default_state_root(),
        ),
    };
    let history_path = cli
        .history_file
        .clone()
        .unwrap_or_else(|| bound_socket.with_extension("history.jsonl"));
    if let Some(directory) = &mirror_directory {
        state_mirror::restore_missing(&history_path, directory);
    }
    let history = Arc::new(
        load_history_quarantining_invalid_ownership(&history_path, cli.history_capacity)?
            .with_max_queue_depth(daemon_config.queue.max_depth),
    );
    let state_mirror = mirror_directory
        .and_then(|directory| state_mirror::StateMirror::start(&history_path, &directory));
    worker_pool.set_build_history(Arc::clone(&history));
    for build in history.active_builds() {
        // A durable build can outlive its worker's workers.toml entry (host
        // decommissioned, drained and removed, lapsed). Refusing to START over
        // it turned one stale record into a systemd crash loop and a dispatcher
        // that built everything locally. The build keeps its ownership record
        // (its remote process may still exist, so it is never released without
        // proof). Retain its slots even without a pool entry: a later config
        // reload may reintroduce this worker before its old build completes.
        let configured = worker_pool
            .restore_recovered_slots(&rch_common::WorkerId::new(&build.worker_id), build.slots)
            .await?;
        if !configured {
            warn!(
                "Durable build {} owns worker {}, which is no longer configured; \
                 retaining its ownership and slots until completion or reconfiguration",
                build.id, build.worker_id
            );
        }
    }

    // Initialize self-test config and history
    let self_test_config = match config::load_self_test_config() {
        Ok(cfg) => cfg,
        Err(e) => {
            warn!("Failed to load self-test config: {}", e);
            SelfTestConfig::default()
        }
    };

    let self_test_history = match self_test::default_history_path() {
        Ok(path) => match SelfTestHistory::load_from_file(
            &path,
            DEFAULT_RUN_CAPACITY,
            DEFAULT_RESULT_CAPACITY,
        ) {
            Ok(history) => Arc::new(history),
            Err(e) => {
                warn!("Failed to load self-test history from {:?}: {}", path, e);
                Arc::new(
                    SelfTestHistory::new(DEFAULT_RUN_CAPACITY, DEFAULT_RESULT_CAPACITY)
                        .with_persistence(path),
                )
            }
        },
        Err(e) => {
            warn!("Failed to determine self-test history path: {}", e);
            Arc::new(SelfTestHistory::new(
                DEFAULT_RUN_CAPACITY,
                DEFAULT_RESULT_CAPACITY,
            ))
        }
    };

    let self_test_service = Arc::new(SelfTestService::new(
        worker_pool.clone(),
        self_test_config,
        self_test_history,
    ));
    if let Err(e) = self_test_service.clone().start().await {
        warn!("Failed to start self-test scheduler: {}", e);
    }

    // Start cache cleanup scheduler
    let staging_base = daemon_config.cache_cleanup.remote_base.clone();
    let cache_cleanup_scheduler = Arc::new(
        cache_cleanup::CacheCleanupScheduler::new(worker_pool.clone(), daemon_config.cache_cleanup)
            .with_ssh_pool(ssh_pool.clone()),
    );
    let _cache_cleanup_handle = cache_cleanup_scheduler.start();

    // Start the worker-side stale per-job target dir reaper. The orchestrator hook
    // only reaps the single repo being built; this periodic daemon sweep reclaims
    // abandoned `.rch-target-*-job-*` dirs across ALL repos on each worker using
    // the same idle predicate (shared via rch_common::stale_target_reap).
    // Default-off for canary safety; env-overridable / opt-in via config.
    let stale_target_reaper = Arc::new(
        stale_target_reap::StaleTargetReaper::new(
            worker_pool.clone(),
            // bd-28xs5: source the reaper config from the central remediation config
            // (remediation.pooled_target) rather than rchd-local defaults; env knobs
            // still override on top.
            config::StaleTargetReapConfig::from_remediation(&rch_config.remediation)
                .with_env_overrides(),
        )
        .with_staging_base(staging_base)
        .with_ssh_pool(ssh_pool.clone()),
    );
    let _stale_target_reaper_handle = stale_target_reaper.start();

    // Create daemon context
    let telemetry_storage = match telemetry::default_telemetry_db_path() {
        Ok(path) => match TelemetryStorage::new(&path, 30, 24, 365, 100) {
            Ok(storage) => {
                info!("Telemetry storage initialized at {:?}", path);
                Some(Arc::new(storage))
            }
            Err(e) => {
                warn!(
                    "Failed to initialize telemetry storage at {:?}: {}",
                    path, e
                );
                None
            }
        },
        Err(e) => {
            warn!("Failed to resolve telemetry storage path: {}", e);
            None
        }
    };

    let event_bus = EventBus::new(256);

    let telemetry_store = Arc::new(TelemetryStore::with_event_bus(
        Duration::from_secs(300),
        telemetry_storage.clone(),
        event_bus.clone(),
    ));

    let benchmark_queue = Arc::new(BenchmarkQueue::new(ChronoDuration::minutes(5)));
    let (benchmark_scheduler, benchmark_trigger) = BenchmarkScheduler::new(
        SchedulerConfig::default(),
        worker_pool.clone(),
        telemetry_store.clone(),
        event_bus.clone(),
    );
    let benchmark_scheduler = Arc::new(benchmark_scheduler);
    let _benchmark_scheduler_handle = tokio::spawn(benchmark_scheduler.run());
    info!("Benchmark scheduler started");

    // Initialize alert manager for worker health alerting
    let suppress_secs = rch_config
        .alerts
        .suppress_duplicates_secs
        .min(i64::MAX as u64) as i64;

    // Convert webhook config from rch_common to alerts module format
    let webhook_config = rch_config
        .alerts
        .webhook
        .as_ref()
        .map(|w| alerts::WebhookConfig {
            url: w.url.clone(),
            secret: w.secret.clone(),
            timeout_secs: w.timeout_secs,
            retry_count: w.retry_count,
            events: w.events.clone(),
        });

    let cleared_retention_secs = rch_config
        .alerts
        .cleared_retention_secs
        .min(i64::MAX as u64) as i64;

    let alert_config = alerts::AlertConfig {
        enabled: rch_config.alerts.enabled,
        suppress_duplicates: ChronoDuration::seconds(suppress_secs),
        cleared_retention: ChronoDuration::seconds(cleared_retention_secs),
        webhook: webhook_config,
    };
    let alert_manager = Arc::new(alerts::AlertManager::new(alert_config));

    let admission_barrier_state = restart_admission::RestartAdmissionState::default();
    let daemon_incarnation = admission_barrier_state.incarnation().to_owned();
    let admission_barrier = Arc::new(RwLock::new(admission_barrier_state));

    // bd-28xs5 + bd-vvmd.3.2: source reconciliation windows/bounds from the
    // central remediation config and bind the service to this daemon
    // incarnation so pre-restart observations are rejected cleanly.
    let repo_convergence = Arc::new(
        repo_convergence::RepoConvergenceService::with_reconciliation_and_incarnation(
            event_bus.clone(),
            rch_config.remediation.reconciliation,
            daemon_incarnation,
        ),
    );

    // Admission uses the same persisted build history and repo convergence
    // service as the API. Attach both before sharing the selector so normal
    // startup cannot omit either gate (bd-vvmd.3.3).
    let worker_selector = Arc::new(daemon_worker_selector_with_convergence(
        &rch_config,
        history.clone(),
        ssh_pool.clone(),
        repo_convergence.clone(),
    ));
    // Older caches may be gone: the worker sweep removes them after this time.
    let cache_retention_hours = match rch_config
        .remediation
        .pooled_target
        .reaper_pooled_idle_hours
    {
        0 => rch_common::remediation_config::DEFAULT_POOLED_REAPER_POOLED_IDLE_HOURS,
        hours => hours,
    };
    worker_selector
        .restore_cache_affinity(
            &worker_pool,
            &history.all(),
            std::time::Duration::from_secs(u64::from(cache_retention_hours) * 3600),
        )
        .await;

    let cancellation_orchestrator = Arc::new(cancellation::CancellationOrchestrator::new(
        cancellation::CancellationConfig::default(),
        event_bus.clone(),
    ));

    // The durable bypass-record store is shared between the bypass recovery
    // service (which reads/writes records) and the DaemonContext (so
    // `handle_worker_enable` can delete a record on operator re-enable). Create
    // it here so both hold the same Arc. New and re-armed records take their
    // backoff and rejoin criteria from `[remediation]`.
    let bypass_store = Arc::new(Mutex::new(
        BypassRecordStore::load(default_bypass_record_path())
            .with_policy((&rch_config.remediation).into()),
    ));

    let context = DaemonContext {
        pool: worker_pool.clone(),
        worker_selector: worker_selector.clone(),
        history,
        telemetry: telemetry_store.clone(),
        benchmark_queue: benchmark_queue.clone(),
        benchmark_trigger: benchmark_trigger.clone(),
        events: event_bus.clone(),
        self_test: self_test_service.clone(),
        alert_manager: alert_manager.clone(),
        repo_convergence,
        cancellation: cancellation_orchestrator,
        started_at: Instant::now(),
        socket_path: bound_socket.to_string_lossy().to_string(),
        version: env!("CARGO_PKG_VERSION"),
        pid: std::process::id(),
        queue_timeout_secs: daemon_config.queue.timeout_secs,
        bypass_store: Some(bypass_store.clone()),
        admin_disable_store: Some(admin_disable_store.clone()),
        workers_config_path: cli.workers_config.clone(),
        client_lease_dir: rch_common::job_identity::default_job_lease_directory(),
        client_lease_scans: Arc::new(tokio::sync::Semaphore::new(1)),
        client_lease_census: Default::default(),
        admission_barrier,
    };

    // Replay disk-fault intents saved atomically with terminal ownership
    // before any cleanup/recovery service or API can reopen admission.
    api::replay_pending_disk_faults(&context).await?;

    // Retain the cancellation task separately from the worker-pruning task.
    // Its typed handle must be joined before shutdown stops receiving heartbeats.
    let active_cleanup = cleanup::ActiveBuildCleanup::new(context.clone());
    let mut active_cleanup_handle = Some(active_cleanup.start());

    let worker_status_panel = Arc::new(Mutex::new(
        WorkerStatusPanel::new()
            .with_verbose(cli.verbose)
            .with_debug_routing(cli.debug_routing),
    ));
    let metrics_interval = Duration::from_secs(cli.metrics_reset_interval.max(1));
    let metrics_dashboard = Arc::new(Mutex::new(MetricsDashboard::new(metrics_interval)));

    // Health checks get their OWN dedicated ControlMaster pool, independent of
    // the shared build/telemetry `ssh_pool`. The health probe is what opens the
    // circuit that quarantines a worker out of scheduling; routing it through the
    // shared pool means a single wedged/leaked ControlMaster socket false-fails
    // EVERY health probe and can quarantine the whole fleet at once (a trigger of
    // the 2026-07-16 offload meltdown). A separate pool (separate control sockets)
    // keeps a build/telemetry-pool wedge from cascading into fleet-wide bypass,
    // while still giving health checks warm-connection reuse.
    let health_ssh_pool: Option<Arc<rch_common::SshPool>> = if daemon_config.connection_pooling {
        let pool_options = rch_common::SshOptions {
            // Capability probes share this pool; fast liveness retains its
            // separate enclosing check_timeout.
            connect_timeout: rch_common::timing::scale_duration(
                rch_common::SshOptions::default().connect_timeout,
            ),
            control_master: true,
            control_persist_idle: Some(Duration::from_secs(60)),
            ..Default::default()
        };
        Some(Arc::new(rch_common::SshPool::new(pool_options)))
    } else {
        None
    };
    if let Some(pool) = &health_ssh_pool {
        worker_pool.attach_ssh_pool(pool.clone()).await;
    }

    // Reconcile durable capability/storage quarantine before health can
    // restore transport and release background services or build admission.
    let bypass_config = BypassRecoveryConfig::from_remediation(&rch_config.remediation);
    let bypass_prober = SshRecoveryProber::new(telemetry_store.clone(), bypass_config.clone());
    let bypass_recovery = BypassRecoveryService::new(
        worker_pool.clone(),
        bypass_store.clone(),
        bypass_prober,
        bypass_config,
    )
    .with_history(context.history.clone());
    bypass_recovery.reconcile_on_start().await;

    // Start health monitoring with the same startup timeout snapshot used for
    // recovered transports and the operator's circuit settings used by telemetry.
    let health_monitor = health::HealthMonitor::new(worker_pool.clone(), health_config)
        .with_status_panel(worker_status_panel.clone())
        .with_alert_manager(alert_manager.clone())
        .with_ssh_pool(health_ssh_pool.clone());
    let health_handle = health_monitor.start();
    info!("Health monitor started with alerting enabled");

    // Start telemetry poller
    let telemetry_poller = TelemetryPoller::new(
        worker_pool.clone(),
        telemetry_store.clone(),
        TelemetryPollerConfig {
            circuit: rch_config.circuit.clone(),
            ..TelemetryPollerConfig::default()
        },
    )
    .with_ssh_pool(ssh_pool.clone());
    let _telemetry_handle = telemetry_poller.start();
    info!("Telemetry poller started");

    // Start daemon-side disk pressure monitor + policy evaluator (bd-vvmd.4.2)
    let disk_pressure_monitor = DiskPressureMonitor::new(
        worker_pool.clone(),
        telemetry_store.clone(),
        DiskPressurePolicyConfig::configured(),
    )
    .with_configured_policy()
    .with_build_history(context.history.clone());
    let _disk_pressure_handle = disk_pressure_monitor.start();
    info!("Disk pressure monitor started");

    // Start background periodic repo convergence refresh and drift alerting
    // loop (`bd-vvmd.3.4`). Refreshes ONLY active canonical bound closures on
    // idle workers using strictly read-only POSIX sh probes within the
    // configured canonical_root allowlist, skips busy workers, and emits
    // debounced alerts + recovery clears to EventBus and AlertManager.
    let (convergence_shutdown_tx, convergence_shutdown_rx) = tokio::sync::watch::channel(false);
    let convergence_allowed_root = rch_config
        .path_topology
        .to_policy()
        .canonical_root()
        .to_string_lossy()
        .into_owned();
    let convergence_prober: Arc<dyn repo_convergence::ConvergenceClosureProber> = Arc::new(
        repo_convergence::SshConvergenceClosureProber::new(ssh_pool.clone()),
    );
    context
        .repo_convergence
        .set_prober(Some(convergence_prober.clone()))
        .await;
    context
        .repo_convergence
        .set_allowed_roots(vec![convergence_allowed_root.clone()])
        .await;
    let convergence_loop = repo_convergence::ConvergenceLoop::new(
        context.repo_convergence.clone(),
        worker_pool.clone(),
        event_bus.clone(),
        repo_convergence::ConvergenceLoopConfig::default(),
    )
    .with_alert_manager(alert_manager.clone())
    .with_prober(convergence_prober)
    .with_refresh_config(repo_convergence::ConvergenceRefreshConfig {
        allowed_roots: vec![convergence_allowed_root],
        ..repo_convergence::ConvergenceRefreshConfig::default()
    })
    .with_shutdown(convergence_shutdown_rx);
    let convergence_handle = convergence_loop.start();
    info!("Background repo convergence loop started");

    // Nontransport quarantines retain their richer diagnostic/canary policy;
    // ordinary offline transport is owned by the bounded health probe above.
    let _bypass_recovery_handle = bypass_recovery.start();
    info!("Bypass recovery service started");

    // bd-g8m4g: E104 orphan quarantines carrying probe evidence are cleared
    // once the recorded process group is verified dead, instead of silently
    // withholding the worker until an operator notices.
    let _orphan_quarantine_handle = orphan_quarantine::OrphanQuarantineService::new(
        worker_pool.clone(),
        admin_disable_store.clone(),
        orphan_quarantine::SshOrphanProber,
        orphan_quarantine::ORPHAN_QUARANTINE_CHECK_INTERVAL,
    )
    .with_history(context.history.clone())
    .start();

    let metrics_pool = worker_pool.clone();
    let metrics_history = context.history.clone();
    let metrics_selector = worker_selector.clone();
    let metrics_dashboard_handle = metrics_dashboard.clone();
    let mut metrics_handle: Option<tokio::task::JoinHandle<()>> = Some(tokio::spawn(async move {
        let mut ticker = interval(metrics_interval);
        loop {
            ticker.tick().await;
            let mut dashboard = metrics_dashboard_handle.lock().await;
            dashboard
                .emit_update(&metrics_pool, &metrics_history, &metrics_selector)
                .await;
        }
    }));

    // Start background cleanup for drained workers and periodic history compaction
    let cleanup_pool = worker_pool.clone();
    let cleanup_history = context.history.clone();
    let mut cleanup_handle: Option<tokio::task::JoinHandle<()>> = Some(tokio::spawn(async move {
        // Check every minute
        let mut ticker = interval(Duration::from_secs(60));
        loop {
            ticker.tick().await;
            let pruned = cleanup_pool.prune_drained().await;
            if pruned > 0 {
                info!("Background cleanup: pruned {} drained workers", pruned);
            }
            if cleanup_history.needs_compaction() {
                let history_for_compact = Arc::clone(&cleanup_history);
                match tokio::task::spawn_blocking(move || history_for_compact.compact_if_needed())
                    .await
                {
                    Ok(Ok(true)) => {
                        info!("Background cleanup: compacted build history log");
                    }
                    Ok(Ok(false)) => {}
                    Ok(Err(error)) => {
                        warn!(%error, "Background cleanup: failed to compact build history");
                    }
                    Err(error) => {
                        warn!(%error, "Background cleanup: history compaction task panicked");
                    }
                }
            }
        }
    }));

    if let Some(storage) = telemetry_storage {
        let _maintenance = telemetry::start_storage_maintenance(storage);
        info!("Telemetry storage maintenance started");
    }

    // Start HTTP server for metrics/health endpoints (if enabled)
    let _http_handle = if cli.metrics_port > 0 {
        Some(http_api::start_server(cli.metrics_port, context.clone()).await)
    } else {
        info!("HTTP metrics endpoint disabled (port 0)");
        None
    };

    // Tailnet status API (bd-2f5ms): the socket's /status over TCP for agents
    // and the fleet dashboard on other machines. Off unless configured. A bad
    // [api] section is logged with its fix and the daemon carries on — a
    // dashboard knob must never stop builds.
    let _api_handle = {
        match http_api::start_api_server(
            &rch_config.api,
            cli.api_bind.as_deref(),
            cli.api_token_file.as_deref(),
            context.clone(),
        )
        .await
        {
            Ok(handle) => handle,
            Err(reason) => {
                error!("Tailnet status API not started: {}", reason);
                None
            }
        }
    };

    let commit_hash = rch_common::build_commit().map(|value| value.to_string());

    // Register request metrics after fallible startup, before accepting clients.
    // Exporter construction configures OTLP; it does not verify connectivity.
    let otel_guard = match metrics::tracing::init_otel() {
        Ok(guard) => Some(guard),
        Err(e) => {
            warn!("Failed to initialize OpenTelemetry: {}", e);
            None
        }
    };
    let otel_enabled = otel_guard
        .as_ref()
        .is_some_and(metrics::tracing::OtelGuard::otel_enabled);

    let banner = DaemonBanner::new(
        env!("CARGO_PKG_VERSION"),
        option_env!("PROFILE").map(|value| value.to_string()),
        option_env!("TARGET").map(|value| value.to_string()),
        commit_hash,
        bound_socket.to_string_lossy().to_string(),
        worker_count,
        total_slots,
        cli.metrics_port,
        true,
        otel_enabled,
        context.pid,
        Local::now(),
        startup_started.elapsed(),
    );
    banner.show();

    // Start config hot-reload watcher (unless disabled)
    let reload_tx = if !cli.no_hot_reload {
        match reload::start_config_watcher(worker_pool.clone(), cli.workers_config.clone()).await {
            Ok((handle, tx)) => {
                info!("Configuration hot-reload enabled");
                // Store handle to keep watcher alive
                let _reload_handle = handle;
                Some(tx)
            }
            Err(e) => {
                warn!("Failed to start config watcher: {}", e);
                None
            }
        }
    } else {
        info!("Configuration hot-reload disabled");
        None
    };

    // Set up SIGHUP handler for manual reload (Unix only)
    #[cfg(unix)]
    let mut sighup = signal(SignalKind::hangup()).expect("Failed to register SIGHUP handler");
    #[cfg(unix)]
    let mut sigint = signal(SignalKind::interrupt()).expect("Failed to register SIGINT handler");
    #[cfg(unix)]
    let mut sigterm = signal(SignalKind::terminate()).expect("Failed to register SIGTERM handler");

    // Shutdown channel
    let (shutdown_tx, mut shutdown_rx) = mpsc::channel(1);
    let mut connections = tokio::task::JoinSet::new();

    // Recovery is independent of another CLI request arriving. Abrupt client
    // death, lost responses, task cancellation and failed cleanup cannot leave
    // a maintenance barrier closed beyond its monotonic lease deadline.
    let maintenance_context = context.clone();
    let maintenance_recovery_handle = tokio::spawn(async move {
        let mut ticker = interval(Duration::from_secs(1));
        loop {
            ticker.tick().await;
            api::recover_restart_admission(&maintenance_context).await;
        }
    });

    // A failed durable-ownership write latches admission closed for the life
    // of the process (bd-20zhr): after an ENOSPC blip the daemon refused every
    // build until someone restarted it. A restart reloads the last durable
    // ownership and keeps in-flight builds, so ask the supervisor (systemd
    // Restart=always, launchd KeepAlive) for one once the latch has held for
    // two consecutive checks.
    {
        let history = context.history.clone();
        let shutdown = shutdown_tx.clone();
        tokio::spawn(async move {
            let mut ticker = interval(Duration::from_secs(30));
            let mut latched_checks = 0u32;
            loop {
                ticker.tick().await;
                latched_checks = if history.ownership_failed() {
                    latched_checks + 1
                } else {
                    0
                };
                if latched_checks >= 2 {
                    error!(
                        "Durable build ownership could not be persisted; restarting rchd to reload it"
                    );
                    let _ = shutdown.send(()).await;
                    return;
                }
            }
        });
    }

    // Test harnesses pass their own pid in RCH_EXIT_WITH_PARENT_PID. A harness
    // killed without running Drop (tool timeout, OOM, abort) left its rchd
    // running for hours, which rollout tooling mistook for a dispatcher
    // (bd-b4hrx). Shut down once that process is gone, and exit outright if
    // the graceful shutdown then stalls (the leaked one ignored SIGTERM).
    #[cfg(unix)]
    if let Some(owner) = exit_with_parent_pid() {
        let shutdown = shutdown_tx.clone();
        tokio::spawn(async move {
            let mut ticker = interval(Duration::from_secs(1));
            loop {
                ticker.tick().await;
                if matches!(
                    nix::sys::signal::kill(nix::unistd::Pid::from_raw(owner), None),
                    Err(nix::errno::Errno::ESRCH)
                ) {
                    warn!("Owning process {owner} exited; shutting down");
                    let _ = shutdown.send(()).await;
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    std::process::exit(0);
                }
            }
        });
    }

    // Finish dead client leases that still own worker source (bd-nalyr). Start
    // only once startup is complete: the immediate scan must not race an IPC
    // listener that is bound but not yet serving and back off for ten minutes.
    // An isolated test pool must not reconcile the operator's real leases.
    let lease_maintenance_handle =
        if !isolated_worker_pool(&cli.socket, cli.workers_config.as_deref(), &shared_socket) {
            let _lease_recovery = lease_recovery::start(
                context.events.clone(),
                bound_socket.clone(),
                admin_disable_store.clone(),
                context.pool.clone(),
                context.history.clone(),
            );
            Some(api::start_client_lease_maintenance(context.clone()))
        } else {
            None
        };

    // The guardian prevents new orphaned SSH masters, but upgrading from an
    // older daemon must also drain foreground connections whose owner died.
    // This background scan never holds up admission or worker health probes.
    #[cfg(unix)]
    let ssh_orphan_recovery =
        (!isolated_worker_pool(&cli.socket, cli.workers_config.as_deref(), &shared_socket))
            .then(rch_common::ssh::start_ssh_orphan_recovery);

    // Main accept loop - platform-specific due to SIGHUP handling
    #[cfg(unix)]
    let shutdown_reason = {
        let mut listener = listener;
        let mut socket_check = interval(SOCKET_CHECK_INTERVAL);
        let mut rebind_failing = false;
        loop {
            tokio::select! {
                _ = socket_check.tick() => match rebind_vanished_socket(&bound_socket).await {
                    Ok(None) => {}
                    Ok(Some(bound)) => {
                        listener = bound;
                        rebind_failing = false;
                        warn!(
                            socket = %bound_socket.display(),
                            "The daemon's socket file was removed; bound it again and writing \
                             the state files again. Keep cleanup tools away from this folder"
                        );
                        // They sit beside the socket and went with it.
                        let history = context.history.clone();
                        tokio::task::spawn_blocking(move || history.rewrite_files());
                    }
                    Err(error) => {
                        // Tried again at every check, but said only once.
                        if !std::mem::replace(&mut rebind_failing, true) {
                            error!(
                                "The daemon's socket file is gone and cannot be bound again: {error:#}"
                            );
                        }
                    }
                },
                accept_result = listener.accept() => {
                    match accept_result {
                        Ok((stream, _addr)) => {
                            let ctx = context.clone();
                            let tx = shutdown_tx.clone();
                            connections.spawn(async move {
                                if let Err(e) = api::handle_connection(stream, ctx, tx).await {
                                    if e.downcast_ref::<std::io::Error>()
                                        .is_some_and(|io_err| io_err.kind() == std::io::ErrorKind::BrokenPipe)
                                    {
                                        debug!("Client disconnected (broken pipe)");
                                    } else {
                                        warn!("Connection error: {}", e);
                                    }
                                }
                            });
                        }
                        Err(e) => {
                            warn!("Accept error: {}", e);
                        }
                    }
                }
                _ = shutdown_rx.recv() => {
                    break "shutdown request";
                }
                _ = connections.join_next(), if !connections.is_empty() => {}
                _ = sigint.recv() => {
                    break "SIGINT";
                }
                _ = sigterm.recv() => {
                    break "SIGTERM";
                }
                _ = sighup.recv() => {
                    info!("SIGHUP received, triggering configuration reload");
                    if let Some(ref tx) = reload_tx {
                        if let Err(e) = tx.send(reload::ReloadMessage::ManualReload).await {
                            warn!("Failed to trigger reload: {}", e);
                        }
                    } else {
                        // Hot-reload disabled, perform inline reload
                        match reload::reload_workers(
                            &worker_pool,
                            cli.workers_config.as_deref(),
                            true,
                        ).await {
                            Ok(result) => {
                                if result.has_changes() {
                                    info!("SIGHUP reload: {} added, {} updated, {} removed",
                                        result.added, result.updated, result.removed);
                                } else {
                                    info!("SIGHUP reload: no configuration changes");
                                }
                            }
                            Err(e) => {
                                warn!("SIGHUP reload failed: {}", e);
                            }
                        }
                    }
                }
                // Monitor background tasks for unexpected termination (panics)
                // Use Option to avoid polling completed handles repeatedly
                result = async { metrics_handle.as_mut().unwrap().await }, if metrics_handle.is_some() => {
                    metrics_handle = None; // Don't poll again
                    match result {
                        Ok(_) => error!("Metrics task unexpectedly terminated"),
                        Err(e) => error!("Metrics task panicked: {}", e),
                    }
                    // Task is non-critical, continue running daemon
                }
                result = async { cleanup_handle.as_mut().unwrap().await }, if cleanup_handle.is_some() => {
                    cleanup_handle = None; // Don't poll again
                    match result {
                        Ok(_) => error!("Cleanup task unexpectedly terminated"),
                        Err(e) => error!("Cleanup task panicked: {}", e),
                    }
                    // Task is non-critical, continue running daemon
                }
            }
        }
    };

    #[cfg(not(unix))]
    let shutdown_reason = {
        loop {
            tokio::select! {
                accept_result = listener.accept() => {
                    match accept_result {
                        Ok((stream, _addr)) => {
                            let ctx = context.clone();
                            let tx = shutdown_tx.clone();
                            connections.spawn(async move {
                                if let Err(e) = api::handle_connection(stream, ctx, tx).await {
                                    if e.downcast_ref::<std::io::Error>()
                                        .is_some_and(|io_err| io_err.kind() == std::io::ErrorKind::BrokenPipe)
                                    {
                                        debug!("Client disconnected (broken pipe)");
                                    } else {
                                        warn!("Connection error: {}", e);
                                    }
                                }
                            });
                        }
                        Err(e) => {
                            warn!("Accept error: {}", e);
                        }
                    }
                }
                _ = shutdown_rx.recv() => {
                    break "shutdown request";
                }
                _ = connections.join_next(), if !connections.is_empty() => {}
                _ = tokio::signal::ctrl_c() => {
                    break "Ctrl-C";
                }
                // Monitor background tasks for unexpected termination (panics)
                result = async { metrics_handle.as_mut().unwrap().await }, if metrics_handle.is_some() => {
                    metrics_handle = None; // Don't poll again
                    match result {
                        Ok(_) => error!("Metrics task unexpectedly terminated"),
                        Err(e) => error!("Metrics task panicked: {}", e),
                    }
                    // Task is non-critical, continue running daemon
                }
                result = async { cleanup_handle.as_mut().unwrap().await }, if cleanup_handle.is_some() => {
                    cleanup_handle = None; // Don't poll again
                    match result {
                        Ok(_) => error!("Cleanup task unexpectedly terminated"),
                        Err(e) => error!("Cleanup task panicked: {}", e),
                    }
                    // Task is non-critical, continue running daemon
                }
            }
        }
    };

    arm_shutdown_watchdog();

    // Selection requests already accepted by the daemon must not start work
    // after a signal or internal shutdown has committed process exit.
    context.admission_barrier.write().await.begin_shutdown();
    maintenance_recovery_handle.abort();
    if let Some(handle) = lease_maintenance_handle {
        handle.abort();
        let _ = handle.await;
    }
    #[cfg(unix)]
    if let Some(handle) = ssh_orphan_recovery {
        handle.abort();
        let _ = handle.await;
    }
    info!(
        reason = shutdown_reason,
        deadline_secs = 30,
        "Daemon shutdown begun; failure to exit before the process deadline terminates with status 1"
    );

    // The accept loop has stopped, so clients can no longer refresh heartbeats.
    // Stop cancellation before awaiting health probes: a slow probe must not
    // turn a still-running client's quiet build into a false stuck-job signal.
    cleanup::stop_before_shutdown(&mut active_cleanup_handle, async {
        info!("Stopping background repo convergence loop...");
        let _ = convergence_shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(3), convergence_handle).await;
        info!("Stopping health monitor...");
        health_monitor.stop().await;
        let _ = health_handle.await;
    })
    .await;

    drain_connections(&mut connections, Duration::from_secs(1)).await;

    // Abort background tasks that have no cancellation mechanism
    info!("Stopping background tasks...");
    if let Some(handle) = metrics_handle {
        handle.abort();
    }
    if let Some(handle) = cleanup_handle {
        handle.abort();
    }

    // Fence both pools permanently before teardown. Background tasks and
    // previously borrowed clients must not reconnect while the daemon drains,
    // and the independent health pool owns ControlMasters of its own.
    let shutdown_pool = |pool: Option<Arc<rch_common::SshPool>>, name: &'static str| async move {
        if let Some(pool) = pool {
            info!(pool = name, "Shutting down SSH connection pool...");
            if let Err(error) = pool.shutdown().await {
                warn!(pool = name, %error, "Error shutting down SSH connection pool");
            }
        }
    };
    tokio::join!(
        shutdown_pool(ssh_pool.clone(), "build/telemetry"),
        shutdown_pool(health_ssh_pool.clone(), "health"),
    );

    // Nothing changes the durable state any more. The process must still end
    // when that disk hangs, so this has a limit.
    if let Some(mirror) = state_mirror
        && !mirror.finish(Duration::from_secs(5)).await
    {
        warn!(
            "The last copy of daemon state to disk did not finish; a reboot now would lose the latest changes"
        );
    }

    // Clean up socket
    if std::path::Path::new(&context.socket_path).exists() {
        let _ = std::fs::remove_file(&context.socket_path);
    }

    // Flush the metric provider while its Tokio transport runtime is alive.
    if let Some(guard) = otel_guard {
        guard.shutdown().await;
    }

    info!("Daemon stopped");
    Ok(())
}

// Global test logging initialization - enables JSONL output for all unit tests
#[cfg(test)]
fn init_test_logging() {
    rch_common::testing::init_global_test_logging();
}

fn daemon_hook_install_outcome(
    enabled: bool,
    result: Option<&anyhow::Result<rch_common::HookResult>>,
) -> rch_telemetry::remediation::SelfHealingOutcome {
    use rch_telemetry::remediation::SelfHealingOutcome;
    if !enabled {
        return SelfHealingOutcome::Skipped;
    }
    match result {
        Some(Ok(rch_common::HookResult::Installed)) => SelfHealingOutcome::Success,
        Some(Ok(rch_common::HookResult::AlreadyInstalled)) => SelfHealingOutcome::Noop,
        Some(Ok(rch_common::HookResult::NotApplicable | rch_common::HookResult::Skipped(_)))
        | None => SelfHealingOutcome::Skipped,
        Some(Err(_)) => SelfHealingOutcome::Failure,
    }
}

#[cfg(test)]
fn socket_test_dir() -> PathBuf {
    // Remote jobs can set TMPDIR longer than sockaddr_un can represent.
    // Keep private socket paths short and retain them for failure inspection.
    tempfile::Builder::new()
        .prefix("rch-socket-")
        .tempdir_in("/tmp")
        .unwrap()
        .keep()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_hook_install_outcome_maps_all_self_healing_branches() {
        use rch_telemetry::remediation::{SelfHealingAction, SelfHealingOutcome};

        assert_eq!(
            daemon_hook_install_outcome(false, None),
            SelfHealingOutcome::Skipped
        );
        assert_eq!(
            daemon_hook_install_outcome(true, Some(&Ok(rch_common::HookResult::Installed))),
            SelfHealingOutcome::Success
        );
        assert_eq!(
            daemon_hook_install_outcome(true, Some(&Ok(rch_common::HookResult::AlreadyInstalled))),
            SelfHealingOutcome::Noop
        );
        assert_eq!(
            daemon_hook_install_outcome(true, Some(&Ok(rch_common::HookResult::NotApplicable))),
            SelfHealingOutcome::Skipped
        );
        assert_eq!(
            daemon_hook_install_outcome(
                true,
                Some(&Ok(rch_common::HookResult::Skipped("no home".into()))),
            ),
            SelfHealingOutcome::Skipped
        );
        assert_eq!(
            daemon_hook_install_outcome(true, Some(&Err(anyhow::anyhow!("io error")))),
            SelfHealingOutcome::Failure
        );

        let metrics = rch_telemetry::remediation::init_global(
            rch_telemetry::remediation::RemediationMetrics::new().expect("remediation metrics"),
        );
        let before = metrics.self_healing_count(
            SelfHealingAction::DaemonInstallHooks,
            SelfHealingOutcome::Success,
        );
        rch_telemetry::remediation::record_self_healing(
            SelfHealingAction::DaemonInstallHooks,
            daemon_hook_install_outcome(true, Some(&Ok(rch_common::HookResult::Installed))),
        );
        assert_eq!(
            metrics.self_healing_count(
                SelfHealingAction::DaemonInstallHooks,
                SelfHealingOutcome::Success,
            ),
            before + 1
        );
    }

    #[cfg(unix)]
    #[test]
    fn exit_with_parent_pid_accepts_only_a_real_owner_pid() {
        assert_eq!(parse_exit_with_parent_pid(Some("4242")), Some(4242));
        assert_eq!(parse_exit_with_parent_pid(Some(" 4242\n")), Some(4242));
        for refused in [
            None,
            Some(""),
            Some("0"),
            Some("1"),
            Some("-5"),
            Some("abc"),
        ] {
            assert_eq!(parse_exit_with_parent_pid(refused), None, "{refused:?}");
        }
    }

    /// bd-tqmak: a legacy, budget-free contradictory ownership snapshot (the
    /// duplicate-wrapper case 057bb508 rejects) can be set aside byte-for-byte.
    /// Current conditional storage ownership must never take this fallback.
    #[test]
    fn contradictory_ownership_snapshot_is_set_aside_and_startup_proceeds() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let original = history.start_active_build_with_wrapper(
            "quarantine-project".into(),
            "worker-a".into(),
            "cargo check".into(),
            std::process::id(),
            Some("owner-1".into()),
            2,
            rch_common::BuildLocation::Remote,
        );
        drop(history);
        let snapshot_path = path.with_extension("ownership.json");
        let mut snapshot: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&snapshot_path).unwrap()).unwrap();
        snapshot["version"] = serde_json::json!(2);
        assert_eq!(snapshot["active"][0]["disk_headroom_gib"], 0);
        assert_eq!(snapshot["active"][0]["disk_floor_gib"], 0);
        assert!(snapshot["active"][0]["disk_warm_policy"].is_null());
        let mut duplicate = snapshot["active"][0].clone();
        duplicate["id"] = serde_json::json!(original.id + 1);
        duplicate["worker_id"] = serde_json::json!("worker-b");
        snapshot["active"].as_array_mut().unwrap().push(duplicate);
        let contradictory = serde_json::to_vec(&snapshot).unwrap();
        std::fs::write(&snapshot_path, &contradictory).unwrap();
        // The unwrapped loader still refuses it, as 057bb508 intends.
        assert!(BuildHistory::load_from_file(&path, 10).is_err());

        let history = load_history_quarantining_invalid_ownership(&path, 10)
            .expect("startup proceeds past a contradictory snapshot");
        assert!(history.active_builds().is_empty());
        let rejected: Vec<_> = std::fs::read_dir(root.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|p| p.to_string_lossy().contains(".ownership.json.rejected-"))
            .collect();
        assert_eq!(rejected.len(), 1, "{rejected:?}");
        assert_eq!(std::fs::read(&rejected[0]).unwrap(), contradictory);
        let untracked = untracked_active_builds(&rejected[0]);
        assert!(untracked.contains(&format!("{}@worker-a[owner-1]", original.id)));
        assert!(untracked.contains(&format!("{}@worker-b[owner-1]", original.id + 1)));
    }

    fn assert_startup_retains_invalid_ownership(path: &Path, original: &[u8]) {
        let snapshot = path.with_extension("ownership.json");
        std::fs::write(&snapshot, original).unwrap();
        assert!(BuildHistory::load_from_file(path, 10).is_err());
        let error = load_history_quarantining_invalid_ownership(path, 10)
            .expect_err("invalid storage ownership must stop startup");
        assert!(
            format!("{error:#}").contains("Original snapshot retained"),
            "{error:#}"
        );
        assert_eq!(std::fs::read(&snapshot).unwrap(), original);
        assert!(
            std::fs::read_dir(path.parent().unwrap())
                .unwrap()
                .all(|entry| !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".rejected-")),
            "storage authority must not be replaced with an empty ledger"
        );
    }

    #[tokio::test]
    async fn startup_current_warm_ownership_preserves_budget_and_rejects_corruption() {
        use crate::disk_pressure::{
            DiskCapacityObservation, DiskHeadroomAdmission, DiskHeadroomRejection,
        };

        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("history.jsonl");
        let history = BuildHistory::new(10).with_persistence(path.clone());
        let worker = workers::WorkerState::new(rch_common::WorkerConfig {
            id: rch_common::WorkerId::new("storage-worker"),
            host: "localhost".into(),
            ..Default::default()
        });
        let mut pools = [None; 8];
        pools[0] = Some(rch_common::BuildDiskPool {
            identity: [1; 32],
            state: [2; 32],
            retained_bytes: rch_common::BuildDiskBudget::GIB,
        });
        let warm = rch_common::BuildDiskWarmPolicy {
            cold_growth_bytes: 4 * rch_common::BuildDiskBudget::GIB,
            pools,
        };
        let owner = history
            .try_start_active_build_with_waiter(
                "warm-restart".into(),
                "storage-worker".into(),
                "cargo check".into(),
                0,
                Some("warm-restart-owner".into()),
                1,
                rch_common::BuildLocation::Remote,
                None,
                DiskHeadroomAdmission {
                    requested_gib: 3,
                    floor_gib: 10,
                    capacity: Some(DiskCapacityObservation::fixture(
                        "storage-worker",
                        30.0,
                        Duration::ZERO,
                    )),
                    warm_policy: Some(warm),
                },
                Some(worker.endpoint_snapshot().await),
            )
            .unwrap()
            .unwrap();
        drop(history);
        let original: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path.with_extension("ownership.json")).unwrap())
                .unwrap();
        assert_eq!(original["version"], 3);

        let restored = load_history_quarantining_invalid_ownership(&path, 10).unwrap();
        let recovered = restored.active_build(owner.id).unwrap();
        assert!(recovered.recovered);
        assert_eq!(recovered.slots, 1);
        assert_eq!(recovered.disk_headroom_gib, 3);
        assert_eq!(recovered.disk_floor_gib, 10);
        assert_eq!(recovered.disk_warm_policy, Some(warm));
        assert_eq!(restored.reserved_disk_headroom_gib("storage-worker"), 3);
        assert_eq!(
            restored.check_disk_headroom(
                "storage-worker",
                &DiskHeadroomAdmission {
                    requested_gib: 3,
                    floor_gib: 0,
                    capacity: Some(DiskCapacityObservation::fixture(
                        "storage-worker",
                        15.0,
                        Duration::ZERO,
                    )),
                    warm_policy: None,
                },
            ),
            Err(DiskHeadroomRejection::Insufficient {
                free_gib: 15,
                required_gib: 16,
            }),
            "a new request cannot discard the recovered owner's 10 GiB floor"
        );
        drop(restored);

        let mut malformed = original.clone();
        malformed["active"][0]["disk_warm_policy"]["cold_growth_bytes"] = serde_json::json!(0);
        assert_startup_retains_invalid_ownership(&path, &serde_json::to_vec(&malformed).unwrap());
        let mut contradictory = original.clone();
        let mut duplicate = contradictory["active"][0].clone();
        duplicate["id"] = serde_json::json!(owner.id + 1);
        contradictory["active"]
            .as_array_mut()
            .unwrap()
            .push(duplicate);
        assert_startup_retains_invalid_ownership(
            &path,
            &serde_json::to_vec(&contradictory).unwrap(),
        );

        // The normal loader rejects a warm condition in an older format. Its
        // startup fallback must not turn that refusal into lost disk ownership.
        for version in [1, 2] {
            let mut downgraded = original.clone();
            downgraded["version"] = serde_json::json!(version);
            if version == 1 {
                downgraded.as_object_mut().unwrap().remove("queued");
                downgraded.as_object_mut().unwrap().remove("next_queue_id");
            }
            assert_startup_retains_invalid_ownership(
                &path,
                &serde_json::to_vec(&downgraded).unwrap(),
            );
        }
    }

    #[test]
    fn startup_legacy_quarantine_refuses_storage_authority_and_ambiguous_fields() {
        // Even when unrelated ownership metadata is incomplete, neither an
        // explicit budget nor ambiguous storage fields may be guessed away.
        let active_rows = [
            r#"{"disk_headroom_gib":3}"#,
            r#"{"disk_floor_gib":10}"#,
            r#"{"disk_warm_policy":{}}"#,
            r#"{"disk_warm_policy":false}"#,
            r#"{"disk_headroom_gib":"3"}"#,
            r#"{"disk_headroom_gib":null}"#,
            r#"{"disk_headroom_gib":-1}"#,
            r#"{"disk_headroom_gib":1.5}"#,
            r#"{"disk_headroom_gib":4294967296}"#,
            r#"{"disk_floor_gib":"10"}"#,
            r#"{"disk_floor_gib":null}"#,
            r#"{"disk_floor_gib":18446744073709551616}"#,
            r#"{"disk_headroom_gib":3,"disk_headroom_gib":0}"#,
            r#"{"disk_floor_gib":10,"disk_floor_gib":0}"#,
            r#"{"disk_warm_policy":{},"disk_warm_policy":null}"#,
            r#"{"disk_warm_policy":null,"disk_warm_policy":null}"#,
        ];
        for version in [1, 2] {
            for row in active_rows {
                let root = tempfile::tempdir().unwrap();
                let path = root.path().join("history.jsonl");
                let original =
                    format!(r#"{{"version":{version},"active":[{row}],"completed":[]}}"#);
                assert_startup_retains_invalid_ownership(&path, original.as_bytes());
            }
        }
    }

    fn startup_source_topology_fence() -> history::SourceTopologyFence {
        history::SourceTopologyFence {
            endpoint: workers::WorkerEndpointIdentity {
                id: rch_common::WorkerId::new("layout-worker"),
                host: "layout-worker.example".into(),
                user: "builder".into(),
                identity_file: "/keys/build-worker".into(),
                declared_os: Some("linux".into()),
            },
            mismatch: rch_common::SourceTopologyMismatch {
                topology: rch_common::SourceTopology {
                    canonical_root: "/Users/dispatcher/projects".into(),
                    alias_root: "/dp".into(),
                },
                detail: "conflicting alias base: /dp -> /data/projects".into(),
            },
            // Above the clock-derived sequence, below the queue namespace.
            build_id: (1 << 62) + 7,
        }
    }

    #[test]
    fn startup_quarantine_preserves_source_topology_fences_and_high_water() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("history.jsonl");
        let snapshot_path = path.with_extension("ownership.json");
        let fence = startup_source_topology_fence();
        // This valid topology record is independent of the invalid v2 queue.
        let original = serde_json::to_vec(&serde_json::json!({
            "version": 2,
            "active": [],
            "completed": [],
            "queued": null,
            "source_topology_fences": [&fence],
        }))
        .unwrap();
        std::fs::write(&snapshot_path, &original).unwrap();
        assert!(BuildHistory::load_from_file(&path, 10).is_err());

        let history = load_history_quarantining_invalid_ownership(&path, 10).unwrap();
        assert!(history.active_builds().is_empty());
        assert_eq!(history.source_topology_fences(), vec![fence.clone()]);
        assert!(history.next_id() > fence.build_id);
        drop(history);

        let restored = load_history_quarantining_invalid_ownership(&path, 10).unwrap();
        assert_eq!(restored.source_topology_fences(), vec![fence]);
        let rejected: Vec<_> = std::fs::read_dir(root.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|p| p.to_string_lossy().contains(".ownership.json.rejected-"))
            .collect();
        assert_eq!(
            rejected.len(),
            1,
            "a clean restart must not quarantine again"
        );
        assert_eq!(std::fs::read(&rejected[0]).unwrap(), original);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&rejected[0])
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o077,
                0
            );
        }
    }

    /// A truncated legacy file and a truncated file carrying topology fences
    /// cannot be distinguished. Empty-ledger recovery would erase a permanent
    /// exclusion, so the original bytes must remain the authoritative evidence.
    #[test]
    fn ambiguous_or_invalid_source_topology_snapshot_is_retained() {
        let fence = serde_json::to_value(startup_source_topology_fence()).unwrap();
        let mut invalid_fence = fence.clone();
        invalid_fence["mismatch"]["topology"]["alias_root"] = serde_json::json!("relative");
        let bodies = [
            r#"{"version": 2, "active": ["#.to_owned(),
            "not json".to_owned(),
            r#"{"version": 2, "source_topology_fences": ["#.to_owned(),
            serde_json::json!({"version": 2, "active": [], "completed": [], "source_topology_fences": [invalid_fence]}).to_string(),
            serde_json::json!({"version": 2, "active": [], "completed": [], "source_topology_fences": [&fence, &fence]}).to_string(),
            serde_json::json!({"version": 2, "active": [], "completed": [], "source_topology_fences": null}).to_string(),
            serde_json::json!({"version": 3, "active": [], "completed": [], "source_topology_fences": [&fence]}).to_string(),
            serde_json::json!({"version": 2, "active": [], "completed": [], "source_topology_fences": [&fence], "unknown_authority": []}).to_string(),
            format!(r#"{{"version":2,"active":[],"completed":[],"source_topology_fences":[{fence}],"source_topology_fences":[]}}"#),
        ];
        for body in bodies {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("history.jsonl");
            let snapshot = path.with_extension("ownership.json");
            std::fs::write(&snapshot, &body).unwrap();
            let error = load_history_quarantining_invalid_ownership(&path, 10)
                .expect_err("ambiguous topology obligations must not be erased");
            assert!(format!("{error:#}").contains("Original snapshot retained"));
            assert_eq!(std::fs::read(&snapshot).unwrap(), body.as_bytes());
            assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
        }
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("history.jsonl");
        load_history_quarantining_invalid_ownership(&path, 10)
            .expect("no snapshot is a clean start");
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    }

    #[test]
    fn source_topology_quarantine_publication_failure_keeps_original_snapshot() {
        let root = tempfile::tempdir().unwrap();
        let snapshot = root.path().join("history.ownership.json");
        let rejected = root.path().join("history.ownership.json.rejected-test");
        let temporary = root
            .path()
            .join("history.ownership.json.rejected-test.recovered.tmp");
        let fence = startup_source_topology_fence();
        let original = serde_json::to_vec(&serde_json::json!({
            "version": 2, "active": [], "completed": [], "queued": null,
            "source_topology_fences": [&fence],
        }))
        .unwrap();
        std::fs::write(&snapshot, &original).unwrap();
        // Force failure after the original is archived, before replacement.
        std::fs::write(&temporary, b"occupied temporary path").unwrap();
        let error =
            retain_topology_when_quarantining_ownership(&snapshot, &rejected, &original, &[fence])
                .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&snapshot).unwrap(), original);
        assert_eq!(std::fs::read(&rejected).unwrap(), original);
        assert!(BuildHistory::load_from_file(&root.path().join("history.jsonl"), 10).is_err());
    }

    #[test]
    fn socket_startup_honors_config_and_client_environment_precedence() {
        let matches = Cli::command().try_get_matches_from(["rchd"]).unwrap();
        let (socket, client) =
            daemon_socket_for_startup(&matches, "/configured.sock", |_| None).unwrap();
        assert_eq!(socket, PathBuf::from("/configured.sock"));
        assert_eq!(client, "/configured.sock");
        let (socket, client) = daemon_socket_for_startup(&matches, "/configured.sock", |name| {
            (name == "RCH_DAEMON_SOCKET").then(|| "/alias.sock".to_owned())
        })
        .unwrap();
        assert_eq!(socket, PathBuf::from("/alias.sock"));
        assert_eq!(client, "/alias.sock");
        let (socket, client) = daemon_socket_for_startup(&matches, "/configured.sock", |name| {
            Some(
                if name == "RCH_SOCKET_PATH" {
                    "/canonical.sock"
                } else {
                    "/alias.sock"
                }
                .to_owned(),
            )
        })
        .unwrap();
        assert_eq!(socket, PathBuf::from("/canonical.sock"));
        assert_eq!(client, "/canonical.sock");
    }

    #[test]
    fn daemon_log_level_is_verbose_then_environment_then_daemon_toml() {
        // bd-bnuko: daemon.toml `log_level` is the base level below the env.
        let level = |verbose, environment: Option<&str>, file| {
            daemon_log_level(verbose, environment.map(str::to_owned), file)
        };
        assert_eq!(level(false, None, None), ("info".to_owned(), None));
        assert_eq!(
            level(false, None, Some("debug")),
            ("debug".to_owned(), None)
        );
        assert_eq!(
            level(false, None, Some(" WARN ")),
            ("warn".to_owned(), None)
        );
        assert_eq!(
            level(false, Some("error"), Some("debug")),
            ("error".to_owned(), None)
        );
        assert_eq!(
            level(true, Some("error"), Some("warn")),
            ("debug".to_owned(), None)
        );
    }

    #[test]
    fn daemon_log_level_ignores_a_daemon_toml_value_that_is_not_a_level() {
        for invalid in ["verbose", "", "info,rchd=debug"] {
            assert_eq!(
                daemon_log_level(false, None, Some(invalid)),
                ("info".to_owned(), Some(invalid.to_owned()))
            );
            assert_eq!(
                daemon_log_level(false, Some("warn".to_owned()), Some(invalid)),
                ("warn".to_owned(), Some(invalid.to_owned()))
            );
        }
    }

    #[test]
    fn socket_startup_cli_pin_wins_even_when_equal_to_parser_default() {
        let default = crate::config::default_socket_path();
        for flag in ["--socket", "-s"] {
            let matches = Cli::command()
                .try_get_matches_from([
                    std::ffi::OsStr::new("rchd"),
                    std::ffi::OsStr::new(flag),
                    default.as_os_str(),
                ])
                .unwrap();
            let (socket, client) = daemon_socket_for_startup(&matches, "/configured.sock", |_| {
                Some("/environment.sock".to_owned())
            })
            .unwrap();
            assert_eq!(socket, default);
            assert_eq!(client, "/environment.sock");
        }
    }

    #[test]
    fn socket_startup_invalid_pin_does_not_fall_back_to_another_endpoint() {
        let matches = Cli::command().try_get_matches_from(["rchd"]).unwrap();
        for invalid in ["", "relative.sock", "~/rch.sock", "/", "/tmp/rch\n.sock"] {
            assert!(daemon_socket_for_startup(&matches, invalid, |_| None).is_err());
            assert!(
                daemon_socket_for_startup(&matches, "/configured.sock", |name| {
                    Some(
                        if name == "RCH_SOCKET_PATH" {
                            invalid
                        } else {
                            "/alias.sock"
                        }
                        .to_owned(),
                    )
                })
                .is_err()
            );
        }
    }

    #[tokio::test]
    async fn socket_binding_preserves_non_socket_entries() {
        let root = socket_test_dir();
        let file = root.join("operator-file");
        std::fs::write(&file, "must survive socket misconfiguration").unwrap();
        let link = root.join("socket-link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let dangling = root.join("dangling-link");
        std::os::unix::fs::symlink(root.join("absent"), &dangling).unwrap();
        for path in [&file, &link, &dangling, &root] {
            let bound = bound_daemon_socket_path(path).unwrap();
            assert_eq!(bound.file_name(), path.file_name());
            assert!(try_bind_daemon_socket(&bound).await.is_err());
        }
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "must survive socket misconfiguration"
        );
        assert_eq!(std::fs::read_link(&link).unwrap(), file);
        assert_eq!(std::fs::read_link(&dangling).unwrap(), root.join("absent"));
    }

    #[test]
    fn socket_parent_resolution_retains_not_found_and_relative_leaf() {
        let root = socket_test_dir();
        let error = bound_daemon_socket_path(&root.join("future/rch.sock")).unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::NotFound,
        );
        assert_eq!(
            bound_daemon_socket_path(Path::new("rch.sock")).unwrap(),
            std::fs::canonicalize(std::env::current_dir().unwrap())
                .unwrap()
                .join("rch.sock"),
        );
    }

    #[tokio::test]
    async fn socket_owner_remains_pinned_when_directory_alias_changes() {
        use rch_common::job_identity::{
            DURABLE_JOB_LEASE_SCHEMA_VERSION, DurableJobLease, JobIdentity,
        };

        let root = socket_test_dir();
        let first = root.join("first");
        let second = root.join("second");
        std::fs::create_dir(&first).unwrap();
        std::fs::create_dir(&second).unwrap();
        let alias = root.join("current");
        let configured = alias.join("rch.sock");
        let binding = bind_daemon_socket_with_mode(&configured, true, Duration::from_millis(5));
        tokio::pin!(binding);
        assert!(
            timeout(Duration::from_millis(30), &mut binding)
                .await
                .is_err(),
            "managed startup must wait for the missing runtime directory"
        );
        std::os::unix::fs::symlink(&first, &alias).unwrap();
        let (_first_listener, bound) = timeout(Duration::from_secs(2), binding)
            .await
            .expect("managed startup did not retry after the directory appeared")
            .unwrap();
        let first_socket = std::fs::canonicalize(&first).unwrap().join("rch.sock");
        let second_socket = std::fs::canonicalize(&second).unwrap().join("rch.sock");
        assert_eq!(bound, first_socket);

        std::fs::rename(&alias, root.join("original-alias")).unwrap();
        std::os::unix::fs::symlink(&second, &alias).unwrap();
        let (_second_listener, rebound) =
            bind_daemon_socket_with_mode(&configured, false, Duration::ZERO)
                .await
                .unwrap();
        assert_eq!(rebound, second_socket);
        assert!(UnixStream::connect(&bound).await.is_ok());
        assert!(UnixStream::connect(&configured).await.is_ok());

        for (owner, expected) in [(first_socket, true), (second_socket, false)] {
            let mut lease = DurableJobLease::new(
                JobIdentity::new_local(),
                42,
                None,
                None,
                1,
                false,
                true,
                "blake3:test".into(),
            );
            lease.schema_version = DURABLE_JOB_LEASE_SCHEMA_VERSION;
            lease.daemon_socket_path = Some(owner);
            assert_eq!(lease.is_owned_by_daemon_socket(&bound).unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn a_vanished_socket_is_bound_again_and_nothing_else_is_replaced() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let root = socket_test_dir();
        let folder = root.join("cache");
        std::fs::create_dir(&folder).unwrap();
        let (first, socket) =
            bind_daemon_socket_with_mode(&folder.join("rch.sock"), false, Duration::ZERO)
                .await
                .unwrap();
        let mut waiting = UnixStream::connect(&socket).await.unwrap();
        let (mut served, _) = first.accept().await.unwrap();

        // In place: nothing to do, also when another daemon owns the file.
        assert!(rebind_vanished_socket(&socket).await.unwrap().is_none());

        std::fs::rename(&folder, root.join("removed")).unwrap();
        let second = rebind_vanished_socket(&socket).await.unwrap().unwrap();
        drop(first);
        let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let (client, accepted) = tokio::join!(UnixStream::connect(&socket), second.accept());
        assert!(client.is_ok() && accepted.is_ok());
        // The client that was connected before does not notice any of it.
        served.write_all(b"worker").await.unwrap();
        let mut answer = [0; 6];
        waiting.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"worker");

        std::fs::rename(&socket, folder.join("moved.sock")).unwrap();
        std::fs::write(&socket, "an operator's file").unwrap();
        assert!(rebind_vanished_socket(&socket).await.unwrap().is_none());
        assert_eq!(
            std::fs::read_to_string(&socket).unwrap(),
            "an operator's file"
        );
        // Where no folder can be, an error; a later check tries again.
        let blocked = socket.join("rch.sock");
        assert!(rebind_vanished_socket(&blocked).await.is_err());
    }

    #[tokio::test]
    async fn connection_drain_waits_for_completed_request() {
        let (finished_tx, mut finished_rx) = tokio::sync::oneshot::channel();
        let mut connections = tokio::task::JoinSet::new();
        connections.spawn(async move {
            tokio::task::yield_now().await;
            finished_tx.send(()).unwrap();
        });
        drain_connections(&mut connections, Duration::from_secs(1)).await;
        assert!(connections.is_empty());
        assert_eq!(finished_rx.try_recv(), Ok(()));
    }

    #[tokio::test]
    async fn connection_drain_runs_pending_request_guards_before_returning() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct ObservationOnDrop(Arc<AtomicBool>);
        impl Drop for ObservationOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let observed = Arc::new(AtomicBool::new(false));
        let observation = observed.clone();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let mut connections = tokio::task::JoinSet::new();
        connections.spawn(async move {
            let _observation = ObservationOnDrop(observation);
            started_tx.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        started_rx.await.unwrap();
        drain_connections(&mut connections, Duration::from_millis(5)).await;
        assert!(connections.is_empty());
        assert!(observed.load(Ordering::SeqCst));
    }

    #[test]
    fn isolated_pool_requires_both_a_separate_socket_and_explicit_workers() {
        for shared in [
            crate::config::default_socket_path(),
            PathBuf::from("/configured.sock"),
        ] {
            let isolated = shared.with_extension("isolated-test.sock");
            let workers = Path::new("/tmp/isolated-workers.toml");
            assert!(!isolated_worker_pool(&shared, None, &shared));
            assert!(!isolated_worker_pool(&shared, Some(workers), &shared));
            assert!(!isolated_worker_pool(&isolated, None, &shared));
            assert!(isolated_worker_pool(&isolated, Some(workers), &shared));
        }
    }
    use rch_common::test_guard;

    fn make_test_telemetry() -> Arc<TelemetryStore> {
        Arc::new(TelemetryStore::new(Duration::from_secs(300), None))
    }

    fn make_test_self_test(pool: workers::WorkerPool) -> Arc<SelfTestService> {
        let history = Arc::new(SelfTestHistory::new(
            crate::self_test::DEFAULT_RUN_CAPACITY,
            crate::self_test::DEFAULT_RESULT_CAPACITY,
        ));
        Arc::new(SelfTestService::new(
            pool,
            SelfTestConfig::default(),
            history,
        ))
    }

    fn make_test_alert_manager() -> Arc<crate::alerts::AlertManager> {
        Arc::new(crate::alerts::AlertManager::new(
            crate::alerts::AlertConfig::default(),
        ))
    }

    fn make_test_cancellation() -> Arc<cancellation::CancellationOrchestrator> {
        Arc::new(cancellation::CancellationOrchestrator::new(
            cancellation::CancellationConfig::default(),
            EventBus::new(16),
        ))
    }

    fn make_test_benchmark_trigger(pool: workers::WorkerPool) -> BenchmarkTriggerHandle {
        let (scheduler, trigger) = BenchmarkScheduler::new(
            SchedulerConfig::default(),
            pool,
            make_test_telemetry(),
            EventBus::new(16),
        );
        let scheduler = Arc::new(scheduler);
        tokio::spawn(scheduler.run());
        trigger
    }

    // =========================================================================
    // test_cli_parsing - CLI argument parsing sanity checks
    // =========================================================================

    #[test]
    fn test_cli_parsing_defaults() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from(["rchd"]).unwrap();

        assert_eq!(cli.socket, crate::config::default_socket_path());
        assert_eq!(cli.history_capacity, 100);
        assert_eq!(cli.metrics_port, 9100);
        assert_eq!(cli.metrics_reset_interval, 300);

        assert!(!cli.verbose);
        assert!(!cli.foreground);
        assert!(!cli.debug_routing);
        assert!(!cli.no_hot_reload);
    }

    #[test]
    fn test_cli_parsing_overrides() {
        let _guard = test_guard!();
        let cli = Cli::try_parse_from([
            "rchd",
            "--socket",
            "/tmp/rch-test.sock",
            "--workers-config",
            "/tmp/workers.toml",
            "--history-file",
            "/tmp/history.jsonl",
            "--history-capacity",
            "250",
            "--metrics-port",
            "0",
            "--metrics-reset-interval",
            "60",
            "--debug-routing",
            "--no-hot-reload",
            "--verbose",
            "--foreground",
        ])
        .unwrap();

        assert_eq!(cli.socket, std::path::PathBuf::from("/tmp/rch-test.sock"));
        assert_eq!(
            cli.workers_config,
            Some(std::path::PathBuf::from("/tmp/workers.toml"))
        );
        assert_eq!(
            cli.history_file,
            Some(std::path::PathBuf::from("/tmp/history.jsonl"))
        );
        assert_eq!(cli.history_capacity, 250);
        assert_eq!(cli.metrics_port, 0);
        assert_eq!(cli.metrics_reset_interval, 60);
        assert!(cli.debug_routing);
        assert!(cli.no_hot_reload);
        assert!(cli.verbose);
        assert!(cli.foreground);
    }

    #[tokio::test]
    async fn test_bind_daemon_socket_creates_listener() {
        let _guard = test_guard!();
        let temp_dir = socket_test_dir();
        let socket_path = temp_dir.join("rch.sock");

        let (listener, bound) = bind_daemon_socket(&socket_path, false).await.unwrap();

        assert!(socket_path.exists());
        assert_eq!(bound, bound_daemon_socket_path(&socket_path).unwrap());
        drop(listener);
    }

    #[tokio::test]
    async fn test_bind_daemon_socket_refuses_live_listener() {
        let _guard = test_guard!();
        let temp_dir = socket_test_dir();
        let socket_path = temp_dir.join("rch.sock");
        let _existing = UnixListener::bind(&socket_path).unwrap();

        // Use the explicit-flag inner function (managed_by_systemd = false)
        // so this test is deterministic regardless of whether the test
        // runner itself happens to be inside a systemd unit (which would
        // set INVOCATION_ID and make the public bind_daemon_socket wait
        // forever instead of bailing — i.e. the test would hang).
        let error = bind_daemon_socket_with_mode(&socket_path, false, Duration::from_secs(5))
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("refusing to start a second rchd"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn test_bind_daemon_socket_replaces_stale_socket() {
        let _guard = test_guard!();
        let temp_dir = socket_test_dir();
        let socket_path = temp_dir.join("rch.sock");
        let stale_listener = UnixListener::bind(&socket_path).unwrap();
        drop(stale_listener);

        let (listener, _) = bind_daemon_socket(&socket_path, false).await.unwrap();

        assert!(socket_path.exists());
        drop(listener);
    }

    /// When systemd-managed and the socket is held by another process,
    /// bind_daemon_socket must WAIT (never returning, never erroring), not
    /// bail. This is the regression test for the css/ts2 restart-storm
    /// (NRestarts → tens of thousands). We use the explicit-flag inner
    /// function to avoid the test having to mutate process-global env vars.
    #[tokio::test]
    async fn test_bind_daemon_socket_waits_when_systemd_managed() {
        let _guard = test_guard!();
        let temp_dir = socket_test_dir();
        let socket_path = temp_dir.join("rch.sock");
        let _holder = UnixListener::bind(&socket_path).unwrap();

        // 50 ms backoff (vs the 5 s production value) so the test is quick.
        // We use timeout to assert the function is still waiting after the
        // bail path would have returned. If the function ever returned (Ok
        // or Err) within the timeout, the wait-loop is broken.
        let result = tokio::time::timeout(
            Duration::from_millis(400),
            bind_daemon_socket_with_mode(&socket_path, true, Duration::from_millis(50)),
        )
        .await;

        assert!(
            result.is_err(),
            "bind_daemon_socket_with_mode returned within the timeout instead \
             of waiting; that means systemd-managed mode would crash-loop. \
             Got: {result:?}"
        );
    }

    /// And once the holder releases the socket, the waiting bind should take
    /// over cleanly — proving the "current owner exits → systemd rchd binds"
    /// transition we depend on in production.
    #[tokio::test]
    async fn test_bind_daemon_socket_takes_over_after_holder_exits() {
        let _guard = test_guard!();
        let temp_dir = socket_test_dir();
        let socket_path = temp_dir.join("rch.sock");
        let holder = UnixListener::bind(&socket_path).unwrap();

        let bind_path = socket_path.clone();
        let bind_task = tokio::spawn(async move {
            bind_daemon_socket_with_mode(&bind_path, true, Duration::from_millis(50)).await
        });

        // Give the waiter a couple of iterations on the held socket, then
        // release it. The waiter should bind on its next loop iteration.
        tokio::time::sleep(Duration::from_millis(150)).await;
        drop(holder);
        // The stale-socket file may still be present — that's fine, the
        // waiter's try_bind_daemon_socket will probe (stale) → remove → bind.

        let (listener, _) = tokio::time::timeout(Duration::from_secs(2), bind_task)
            .await
            .expect("timed out waiting for bind takeover")
            .expect("bind_task panicked")
            .expect("bind_daemon_socket_with_mode returned Err");
        drop(listener);
    }

    // =========================================================================
    // test_daemon_context_creation - DaemonContext initialization tests
    // =========================================================================

    #[tokio::test]
    async fn test_daemon_context_creation_basic() {
        init_test_logging();

        let pool = workers::WorkerPool::new();
        let selector = Arc::new(WorkerSelector::new());
        let history = Arc::new(BuildHistory::new(100));
        let started_at = Instant::now();

        let context = DaemonContext {
            pool: pool.clone(),
            worker_selector: selector,
            history: history.clone(),
            telemetry: make_test_telemetry(),
            benchmark_queue: Arc::new(BenchmarkQueue::new(ChronoDuration::minutes(5))),
            benchmark_trigger: make_test_benchmark_trigger(pool.clone()),
            events: EventBus::new(16),
            self_test: make_test_self_test(pool.clone()),
            alert_manager: make_test_alert_manager(),
            repo_convergence: Arc::new(repo_convergence::RepoConvergenceService::new(
                EventBus::new(16),
            )),
            cancellation: make_test_cancellation(),
            started_at,
            socket_path: "/tmp/test.sock".to_string(),
            version: "0.1.0-test",
            pid: std::process::id(),
            queue_timeout_secs: 300,
            bypass_store: None,
            admin_disable_store: None,
            workers_config_path: None,
            client_lease_dir: test_client_lease_directory(),
            client_lease_scans: Arc::new(tokio::sync::Semaphore::new(1)),
            client_lease_census: Default::default(),
            admission_barrier: Arc::new(RwLock::new(
                restart_admission::RestartAdmissionState::default(),
            )),
        };

        assert_eq!(context.socket_path, "/tmp/test.sock");
        assert_eq!(context.version, "0.1.0-test");
        assert!(context.pid > 0);
        assert!(context.pool.is_empty());
        assert!(context.history.is_empty());
    }

    #[tokio::test]
    async fn test_daemon_context_with_workers() {
        init_test_logging();

        let pool = workers::WorkerPool::new();

        // Add a worker
        let worker_config = rch_common::WorkerConfig {
            id: rch_common::WorkerId::new("test-worker"),
            host: "192.168.1.100".to_string(),
            user: "ubuntu".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 8,
            priority: 100,
            tags: vec!["rust".to_string()],
            tools: Vec::new(),
            remote_base: None,
        };
        pool.add_worker(worker_config).await;

        let selector = Arc::new(WorkerSelector::new());
        let history = Arc::new(BuildHistory::new(100));
        let started_at = Instant::now();

        let context = DaemonContext {
            pool: pool.clone(),
            worker_selector: selector,
            history,
            telemetry: make_test_telemetry(),
            benchmark_queue: Arc::new(BenchmarkQueue::new(ChronoDuration::minutes(5))),
            benchmark_trigger: make_test_benchmark_trigger(pool.clone()),
            events: EventBus::new(16),
            self_test: make_test_self_test(pool.clone()),
            alert_manager: make_test_alert_manager(),
            repo_convergence: Arc::new(repo_convergence::RepoConvergenceService::new(
                EventBus::new(16),
            )),
            cancellation: make_test_cancellation(),
            started_at,
            socket_path: rch_common::default_socket_path(),
            version: env!("CARGO_PKG_VERSION"),
            pid: std::process::id(),
            queue_timeout_secs: 300,
            bypass_store: None,
            admin_disable_store: None,
            workers_config_path: None,
            client_lease_dir: test_client_lease_directory(),
            client_lease_scans: Arc::new(tokio::sync::Semaphore::new(1)),
            client_lease_census: Default::default(),
            admission_barrier: Arc::new(RwLock::new(
                restart_admission::RestartAdmissionState::default(),
            )),
        };

        assert_eq!(context.pool.len(), 1);
        let workers = context.pool.all_workers().await;
        assert_eq!(workers.len(), 1);
        assert_eq!(workers[0].config.read().await.id.as_str(), "test-worker");
    }

    #[tokio::test]
    async fn test_daemon_context_with_history() {
        init_test_logging();

        let pool = workers::WorkerPool::new();
        let selector = Arc::new(WorkerSelector::new());
        let history = Arc::new(BuildHistory::new(100));

        // Add a build record
        let record = rch_common::BuildRecord {
            id: 1,
            started_at: "2024-01-01T00:00:00Z".to_string(),
            completed_at: "2024-01-01T00:01:00Z".to_string(),
            project_id: "test-project".to_string(),
            worker_id: Some("worker-1".to_string()),
            command: "cargo build".to_string(),
            exit_code: 0,
            duration_ms: 60000,
            location: rch_common::BuildLocation::Remote,
            bytes_transferred: Some(1024),
            timing: None,
            cancellation: None,
        };
        history.record(record);

        let context = DaemonContext {
            pool: pool.clone(),
            worker_selector: selector,
            history,
            telemetry: make_test_telemetry(),
            benchmark_queue: Arc::new(BenchmarkQueue::new(ChronoDuration::minutes(5))),
            benchmark_trigger: make_test_benchmark_trigger(pool.clone()),
            events: EventBus::new(16),
            self_test: make_test_self_test(pool.clone()),
            alert_manager: make_test_alert_manager(),
            repo_convergence: Arc::new(repo_convergence::RepoConvergenceService::new(
                EventBus::new(16),
            )),
            cancellation: make_test_cancellation(),
            started_at: Instant::now(),
            socket_path: rch_common::default_socket_path(),
            version: "0.1.0",
            pid: 12345,
            queue_timeout_secs: 300,
            bypass_store: None,
            admin_disable_store: None,
            workers_config_path: None,
            client_lease_dir: test_client_lease_directory(),
            client_lease_scans: Arc::new(tokio::sync::Semaphore::new(1)),
            client_lease_census: Default::default(),
            admission_barrier: Arc::new(RwLock::new(
                restart_admission::RestartAdmissionState::default(),
            )),
        };

        assert_eq!(context.history.len(), 1);
        let recent = context.history.recent(10);
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].project_id, "test-project");
    }

    #[tokio::test]
    async fn test_daemon_context_clone() {
        init_test_logging();

        let pool = workers::WorkerPool::new();
        let selector = Arc::new(WorkerSelector::new());
        let history = Arc::new(BuildHistory::new(100));

        let context = DaemonContext {
            pool: pool.clone(),
            worker_selector: selector,
            history: history.clone(),
            telemetry: make_test_telemetry(),
            benchmark_queue: Arc::new(BenchmarkQueue::new(ChronoDuration::minutes(5))),
            benchmark_trigger: make_test_benchmark_trigger(pool.clone()),
            events: EventBus::new(16),
            self_test: make_test_self_test(pool.clone()),
            alert_manager: make_test_alert_manager(),
            repo_convergence: Arc::new(repo_convergence::RepoConvergenceService::new(
                EventBus::new(16),
            )),
            cancellation: make_test_cancellation(),
            started_at: Instant::now(),
            socket_path: rch_common::default_socket_path(),
            version: "0.1.0",
            pid: 1234,
            queue_timeout_secs: 300,
            bypass_store: None,
            admin_disable_store: None,
            workers_config_path: None,
            client_lease_dir: test_client_lease_directory(),
            client_lease_scans: Arc::new(tokio::sync::Semaphore::new(1)),
            client_lease_census: Default::default(),
            admission_barrier: Arc::new(RwLock::new(
                restart_admission::RestartAdmissionState::default(),
            )),
        };

        // Clone the context
        let context_clone = context.clone();

        // Both should share the same underlying data
        assert_eq!(context.socket_path, context_clone.socket_path);
        assert_eq!(context.version, context_clone.version);
        assert_eq!(context.pid, context_clone.pid);

        // Add a worker via original - should be visible in clone
        let worker_config = rch_common::WorkerConfig {
            id: rch_common::WorkerId::new("shared-worker"),
            host: "192.168.1.200".to_string(),
            user: "admin".to_string(),
            identity_file: "~/.ssh/key".to_string(),
            total_slots: 4,
            priority: 50,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        };
        context.pool.add_worker(worker_config).await;

        // Clone should see the worker
        assert_eq!(context_clone.pool.len(), 1);
    }

    #[tokio::test]
    async fn test_daemon_context_uptime() {
        init_test_logging();

        let pool = workers::WorkerPool::new();
        let selector = Arc::new(WorkerSelector::new());
        let history = Arc::new(BuildHistory::new(100));
        let started_at = Instant::now();

        let context = DaemonContext {
            pool: pool.clone(),
            worker_selector: selector,
            history,
            telemetry: make_test_telemetry(),
            benchmark_queue: Arc::new(BenchmarkQueue::new(ChronoDuration::minutes(5))),
            benchmark_trigger: make_test_benchmark_trigger(pool.clone()),
            events: EventBus::new(16),
            self_test: make_test_self_test(pool.clone()),
            alert_manager: make_test_alert_manager(),
            repo_convergence: Arc::new(repo_convergence::RepoConvergenceService::new(
                EventBus::new(16),
            )),
            cancellation: make_test_cancellation(),
            started_at,
            socket_path: rch_common::default_socket_path(),
            version: "0.1.0",
            pid: 1234,
            queue_timeout_secs: 300,
            bypass_store: None,
            admin_disable_store: None,
            workers_config_path: None,
            client_lease_dir: test_client_lease_directory(),
            client_lease_scans: Arc::new(tokio::sync::Semaphore::new(1)),
            client_lease_census: Default::default(),
            admission_barrier: Arc::new(RwLock::new(
                restart_admission::RestartAdmissionState::default(),
            )),
        };

        // Wait a small amount
        std::thread::sleep(std::time::Duration::from_millis(10));

        // Uptime should be measurable
        let uptime = context.started_at.elapsed();
        assert!(uptime.as_millis() >= 10);
    }

    #[tokio::test]
    async fn test_daemon_context_multiple_workers() {
        init_test_logging();

        let pool = workers::WorkerPool::new();

        // Add multiple workers
        for i in 1..=5 {
            let worker_config = rch_common::WorkerConfig {
                id: rch_common::WorkerId::new(format!("worker-{}", i)),
                host: format!("192.168.1.{}", 100 + i),
                user: "ubuntu".to_string(),
                identity_file: "~/.ssh/id_rsa".to_string(),
                total_slots: (i * 4) as u32,
                priority: 100 - i as u32,
                tags: vec![format!("tag-{}", i)],
                tools: Vec::new(),
                remote_base: None,
            };
            pool.add_worker(worker_config).await;
        }

        let selector = Arc::new(WorkerSelector::new());
        let history = Arc::new(BuildHistory::new(100));

        let context = DaemonContext {
            pool: pool.clone(),
            worker_selector: selector,
            history,
            telemetry: make_test_telemetry(),
            benchmark_queue: Arc::new(BenchmarkQueue::new(ChronoDuration::minutes(5))),
            benchmark_trigger: make_test_benchmark_trigger(pool.clone()),
            events: EventBus::new(16),
            self_test: make_test_self_test(pool.clone()),
            alert_manager: make_test_alert_manager(),
            repo_convergence: Arc::new(repo_convergence::RepoConvergenceService::new(
                EventBus::new(16),
            )),
            cancellation: make_test_cancellation(),
            started_at: Instant::now(),
            socket_path: rch_common::default_socket_path(),
            version: "0.1.0",
            pid: 1234,
            queue_timeout_secs: 300,
            bypass_store: None,
            admin_disable_store: None,
            workers_config_path: None,
            client_lease_dir: test_client_lease_directory(),
            client_lease_scans: Arc::new(tokio::sync::Semaphore::new(1)),
            client_lease_census: Default::default(),
            admission_barrier: Arc::new(RwLock::new(
                restart_admission::RestartAdmissionState::default(),
            )),
        };

        assert_eq!(context.pool.len(), 5);
    }

    // =========================================================================
    // test_daemon_build_history - BuildHistory integration tests
    // =========================================================================

    #[test]
    fn test_daemon_build_history_capacity() {
        let _guard = test_guard!();
        init_test_logging();

        // Test that BuildHistory respects capacity limits
        let history = BuildHistory::new(3);

        for i in 1..=5 {
            let record = rch_common::BuildRecord {
                id: i,
                started_at: format!("2024-01-01T00:0{}:00Z", i),
                completed_at: format!("2024-01-01T00:0{}:30Z", i),
                project_id: "test-project".to_string(),
                worker_id: None,
                command: format!("cargo build {}", i),
                exit_code: 0,
                duration_ms: 1000,
                location: rch_common::BuildLocation::Local,
                bytes_transferred: None,
                timing: None,
                cancellation: None,
            };
            history.record(record);
        }

        // Should only retain last 3 entries
        assert_eq!(history.len(), 3);
        let recent = history.recent(10);
        assert_eq!(recent[0].id, 5); // Most recent
        assert_eq!(recent[2].id, 3); // Oldest retained
    }

    #[test]
    fn test_daemon_build_history_stats() {
        let _guard = test_guard!();
        init_test_logging();

        let history = BuildHistory::new(100);

        // Add mixed success/failure, remote/local builds
        let records = vec![
            (1, 0, rch_common::BuildLocation::Remote, 1000),
            (2, 0, rch_common::BuildLocation::Remote, 2000),
            (3, 1, rch_common::BuildLocation::Local, 500),
            (4, 0, rch_common::BuildLocation::Local, 1500),
        ];

        for (id, exit_code, location, duration_ms) in records {
            let record = rch_common::BuildRecord {
                id,
                started_at: "2024-01-01T00:00:00Z".to_string(),
                completed_at: "2024-01-01T00:00:30Z".to_string(),
                project_id: "test".to_string(),
                worker_id: None,
                command: "cargo test".to_string(),
                exit_code,
                duration_ms,
                location,
                bytes_transferred: None,
                timing: None,
                cancellation: None,
            };
            history.record(record);
        }

        let stats = history.stats();
        assert_eq!(stats.total_builds, 4);
        assert_eq!(stats.success_count, 3);
        assert_eq!(stats.failure_count, 1);
        assert_eq!(stats.remote_count, 2);
        assert_eq!(stats.local_count, 2);
        assert_eq!(stats.avg_duration_ms, 1250); // (1000+2000+500+1500)/4
    }

    #[test]
    fn test_daemon_worker_selector_wires_repo_convergence() {
        let events = EventBus::new(16);
        let history = Arc::new(BuildHistory::new(16));
        let convergence = Arc::new(repo_convergence::RepoConvergenceService::new(events));
        let selector = daemon_worker_selector_with_convergence(
            &rch_common::RchConfig::default(),
            history,
            None,
            Arc::clone(&convergence),
        );
        let wired = selector
            .repo_convergence
            .as_ref()
            .expect("daemon_worker_selector must wire repo_convergence");
        assert!(
            Arc::ptr_eq(wired, &convergence),
            "daemon selector must share the exact daemon RepoConvergenceService instance"
        );
    }
}

#[cfg(test)]
mod systemd_singleton_tests {
    use super::*;

    #[test]
    fn cgroup_detects_rchd_service_unit() {
        assert!(cgroup_contains_rchd_unit(
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/rchd.service"
        ));
    }

    #[test]
    fn cgroup_rejects_session_and_agent_scopes() {
        assert!(!cgroup_contains_rchd_unit(
            "0::/user.slice/user-1000.slice/session-18017.scope"
        ));
        assert!(!cgroup_contains_rchd_unit(
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/some-agent.scope"
        ));
    }

    #[test]
    fn cron_context_gets_the_user_runtime_dir_for_systemctl() {
        // bd-hvos9: cron has no XDG_RUNTIME_DIR; without it `systemctl --user`
        // cannot see rchd.service and a duplicate daemon keeps the socket.
        let exists = |p: &Path| p == Path::new("/run/user/1000");
        assert_eq!(
            missing_user_runtime_dir(None, 1000, exists),
            Some(PathBuf::from("/run/user/1000"))
        );
        assert_eq!(
            missing_user_runtime_dir(Some(std::ffi::OsStr::new("")), 1000, exists),
            Some(PathBuf::from("/run/user/1000"))
        );
        // An existing session value is never overridden.
        assert_eq!(
            missing_user_runtime_dir(Some(std::ffi::OsStr::new("/run/user/1000")), 1000, exists),
            None
        );
        // No user manager runtime dir (no lingering/session): leave it unset.
        assert_eq!(missing_user_runtime_dir(None, 1001, exists), None);
    }

    #[test]
    fn user_unit_wins_over_system_unit() {
        assert_eq!(
            rchd_unit_scope(true, true, true, ""),
            Some(RchdUnitScope::User)
        );
        assert_eq!(
            rchd_unit_scope(true, false, false, ""),
            Some(RchdUnitScope::User)
        );
    }

    #[test]
    fn root_defers_to_a_root_system_unit() {
        // vmi/hz workers: `/etc/systemd/system/rchd.service`, no User=, run as
        // root. An rchd spawned by `rch update` must defer to it.
        assert_eq!(
            rchd_unit_scope(false, true, true, ""),
            Some(RchdUnitScope::System)
        );
        assert_eq!(
            rchd_unit_scope(false, true, true, "root\n"),
            Some(RchdUnitScope::System)
        );
        assert_eq!(
            rchd_unit_scope(false, true, true, "0"),
            Some(RchdUnitScope::System)
        );
    }

    #[test]
    fn system_unit_never_claims_other_accounts() {
        // Non-root callers cannot start a system unit or share its socket.
        assert_eq!(rchd_unit_scope(false, false, true, ""), None);
        // A system unit that runs as another user is not root's daemon.
        assert_eq!(rchd_unit_scope(false, true, true, "ubuntu"), None);
        // Disabled or absent unit: manual management, no deferral.
        assert_eq!(rchd_unit_scope(false, true, false, ""), None);
        assert_eq!(rchd_unit_scope(false, false, false, ""), None);
    }
}

#[cfg(test)]
mod launchd_singleton_tests {
    use super::*;

    // Scripted protocol fixtures exercise error/ordering contracts. These are
    // not evidence of live launchd integration; native validation is separate.
    /// The ONE executable every launchd fixture runs, created once per process.
    ///
    /// Writing a fresh executable per fixture and immediately exec'ing it is
    /// racy in a multithreaded test binary: `fs::write` holds a write fd for an
    /// instant, any concurrent `Command::spawn` forks a child that inherits it,
    /// and an exec of that file while the forked child still holds the fd fails
    /// with ETXTBSY ("Text file busy"). That is exactly the suite-only failure
    /// bd-bd0k6 chased — invisible when the test runs alone or serially,
    /// reproducible only against ~1500 concurrently spawning tests.
    ///
    /// So the executable is written ONCE, long before any exec, and never
    /// rewritten. Each fixture hard-links it into its own directory (same
    /// inode, so still no writer) and supplies its behavior as a DATA file the
    /// shim reads — data files are never exec'd, so they cannot be busy. No
    /// retry, no serialization, no ignored error: the mechanism is gone.
    #[cfg(unix)]
    fn shared_manager_shim() -> &'static Path {
        use std::os::unix::fs::PermissionsExt;
        static SHIM: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        SHIM.get_or_init(|| {
            let dir = tempfile::tempdir().unwrap().keep();
            let shim = dir.join("manager-shim");
            // `$0` is the hard link the fixture created, so the body is found
            // next to the LINK rather than next to this file.
            std::fs::write(
                &shim,
                "#!/bin/sh\nexec /bin/sh \"$(dirname \"$0\")/body\" \"$@\"\n",
            )
            .unwrap();
            std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o700)).unwrap();
            shim
        })
        .as_path()
    }

    fn manager_fixture(body: &str) -> (PathBuf, PathBuf) {
        let retained = tempfile::tempdir().unwrap().keep();
        let program = retained.join("manager");
        let calls = retained.join("calls");
        std::fs::write(
            retained.join("body"),
            format!(
                "printf '%s\\n' \"$*\" >> {}\n{body}\n",
                shell_escape::escape(calls.to_string_lossy())
            ),
        )
        .unwrap();
        std::fs::hard_link(shared_manager_shim(), &program).unwrap();
        (program, calls)
    }

    async fn resolve_fixture(program: &Path, custom: bool) -> Result<launchd::Ownership> {
        launchd::resolve(
            program,
            "com.rch.daemon",
            501,
            41,
            custom,
            tokio::time::Instant::now() + Duration::from_secs(3),
        )
        .await
    }

    #[tokio::test]
    async fn launchd_unknown_listing_uses_verified_domain_without_forced_restart() {
        let (program, calls) = manager_fixture(
            "case \"$*\" in\nlist) echo 'Could not enumerate';;\n'print gui/501/com.rch.daemon') exit 0;;\n'print user/501/com.rch.daemon') exit 113;;\n'kickstart -p gui/501/com.rch.daemon') echo 41;;\n*) exit 99;;\nesac",
        );
        assert_eq!(
            resolve_fixture(&program, false).await.unwrap(),
            launchd::Ownership::Managed
        );
        assert_eq!(
            std::fs::read_to_string(calls).unwrap(),
            "list\nprint gui/501/com.rch.daemon\nprint user/501/com.rch.daemon\nkickstart -p gui/501/com.rch.daemon\n"
        );
    }

    #[tokio::test]
    async fn launchd_only_proven_absence_allows_standalone() {
        for (listing, allowed) in [
            ("printf 'PID Status Label\\n'", true),
            ("echo 'enumeration failed'", false),
        ] {
            let (program, calls) = manager_fixture(&format!(
                "case \"$1\" in\nlist) {listing};;\nprint) exit 113;;\n*) exit 99;;\nesac"
            ));
            let result = resolve_fixture(&program, false).await;
            if allowed {
                assert_eq!(result.unwrap(), launchd::Ownership::Standalone);
            } else {
                assert!(result.is_err());
            }
            assert!(
                !std::fs::read_to_string(calls)
                    .unwrap()
                    .contains("kickstart")
            );
        }
    }

    #[tokio::test]
    async fn launchd_ambiguous_domains_and_custom_socket_never_start_a_service() {
        for custom in [false, true] {
            let (program, calls) = manager_fixture(
                "case \"$1\" in\nlist) printf 'PID Status Label\\n';;\nprint) exit 0;;\n*) exit 99;;\nesac",
            );
            assert!(resolve_fixture(&program, custom).await.is_err());
            assert!(
                !std::fs::read_to_string(calls)
                    .unwrap()
                    .contains("kickstart")
            );
        }
        let (program, calls) =
            manager_fixture("printf 'PID Status Label\\n42 0 com.rch.daemon\\n'");
        assert!(resolve_fixture(&program, true).await.is_err());
        assert_eq!(std::fs::read_to_string(calls).unwrap(), "list\n");
    }

    #[tokio::test]
    async fn launchd_unexecutable_manager_is_reported_not_turned_into_a_domain_verdict() {
        use std::os::unix::fs::PermissionsExt;
        // A manager binary that cannot be EXECUTED is not "listing unknown".
        // Resolution used to continue into per-domain probes and build a
        // verdict from whatever they answered — which is how a transient exec
        // failure became a confident "registered in multiple launchd domains"
        // refusal that sent operators looking for a duplicate registration that
        // did not exist (bd-bd0k6).
        let dir = tempfile::tempdir().unwrap().keep();
        let program = dir.join("manager");
        std::fs::write(&program, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o600)).unwrap();

        let error = resolve_fixture(&program, false)
            .await
            .expect_err("an unexecutable service manager must not resolve to an ownership");
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("could not be executed"),
            "the exec failure must be the diagnosis: {rendered}"
        );
        assert!(
            !rendered.contains("multiple launchd domains"),
            "an exec failure must never be reported as a domain ambiguity: {rendered}"
        );
    }

    #[tokio::test]
    async fn launchd_live_owner_is_not_restarted_and_stopped_owner_is_started_once() {
        let (program, calls) =
            manager_fixture("printf 'PID Status Label\\n42 0 com.rch.daemon\\n'");
        assert_eq!(
            resolve_fixture(&program, false)
                .await
                .unwrap_or_else(|error| {
                    panic!(
                        "launchd fixture {} failed: {error:#}; manager calls: {:?}",
                        program.display(),
                        std::fs::read_to_string(&calls)
                    )
                }),
            launchd::Ownership::Delegated
        );
        assert_eq!(std::fs::read_to_string(calls).unwrap(), "list\n");
        let (program, calls) = manager_fixture(
            "case \"$1\" in\nlist) if [ -f \"$0.started\" ]; then printf 'PID Status Label\\n42 0 com.rch.daemon\\n'; else printf 'PID Status Label\\n- 0 com.rch.daemon\\n'; fi;;\nstart) printf started > \"$0.started\";;\n*) exit 99;;\nesac",
        );
        assert_eq!(
            resolve_fixture(&program, false)
                .await
                .unwrap_or_else(|error| {
                    panic!(
                        "launchd fixture {} failed: {error:#}; manager calls: {:?}",
                        program.display(),
                        std::fs::read_to_string(&calls)
                    )
                }),
            launchd::Ownership::Delegated
        );
        assert_eq!(
            std::fs::read_to_string(calls).unwrap(),
            "list\nstart com.rch.daemon\nlist\n"
        );
    }

    #[tokio::test]
    async fn launchd_failed_start_or_invalid_pid_never_authorizes_binding() {
        for action in ["exit 7", "echo 0", "echo 'wrong-target: 41'"] {
            let (program, _) = manager_fixture(&format!(
                "case \"$*\" in\nlist) printf 'PID Status Label\\n';;\n'print gui/501/com.rch.daemon') exit 0;;\n'print user/501/com.rch.daemon') exit 113;;\n'kickstart -p gui/501/com.rch.daemon') {action};;\n*) exit 99;;\nesac"
            ));
            assert!(resolve_fixture(&program, false).await.is_err());
        }
    }

    #[tokio::test]
    async fn launchd_expired_budget_cannot_execute_a_manager_action() {
        let (program, calls) = manager_fixture("exit 0");
        assert!(
            launchd::command(
                &program,
                &["start", "com.rch.daemon"],
                tokio::time::Instant::now()
            )
            .await
            .is_err()
        );
        assert!(!calls.exists());
    }

    #[tokio::test]
    async fn launchd_excess_output_is_refused_before_the_command_deadline() {
        let result = timeout(
            Duration::from_secs(3),
            launchd::command(
                Path::new("/bin/cat"),
                &["/dev/zero"],
                tokio::time::Instant::now() + Duration::from_secs(10),
            ),
        )
        .await
        .expect("oversized output must not wait for the ten-second deadline");
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("output exceeded limit")
        );
    }

    #[test]
    fn launchd_table_distinguishes_absence_stopped_and_live_exact_labels() {
        let table = "PID\tStatus\tLabel\n-\t0\tcom.rch.daemon.extra\n41\t-15\tother\n";
        assert_eq!(launchd::listed_pid(table, "com.rch.daemon").unwrap(), None);
        assert_eq!(launchd::listed_pid(table, "other").unwrap(), Some(Some(41)));
        assert_eq!(
            launchd::listed_pid(table, "com.rch.daemon.extra").unwrap(),
            Some(None)
        );
        assert_eq!(
            launchd::listed_pid("PID Status Label\n", "com.rch.daemon").unwrap(),
            None
        );
        assert_eq!(launchd::ownership(41, 41), launchd::Ownership::Managed);
        assert_eq!(launchd::ownership(42, 41), launchd::Ownership::Delegated);
    }

    #[test]
    fn launchd_table_refuses_failed_or_ambiguous_enumeration() {
        for table in [
            "",
            "Could not connect to launchd",
            "PID Label Status\n",
            "PID Status Label\n0 0 com.rch.daemon\n",
            "PID Status Label\n-1 0 com.rch.daemon\n",
            "PID Status Label\n1 invalid com.rch.daemon\n",
            "PID Status Label\n1 0 com.rch.daemon trailing\n",
            "PID Status Label\n- 0 com.rch.daemon\n1 0 com.rch.daemon\n",
            "PID Status Label\n1 0 com.rch.daemon\nmalformed unrelated row\n",
        ] {
            assert!(
                launchd::listed_pid(table, "com.rch.daemon").is_err(),
                "accepted {table:?}"
            );
        }
    }

    #[test]
    fn launchd_kickstart_accepts_only_a_positive_pid_for_the_requested_target() {
        let target = "gui/501/com.rch.daemon";
        assert_eq!(launchd::kickstart_pid("42\n", target).unwrap(), 42);
        assert_eq!(
            launchd::kickstart_pid("gui/501/com.rch.daemon: 42\n", target).unwrap(),
            42
        );
        for output in [
            "",
            "0",
            "-42",
            "42\n43",
            "other: 42",
            "failed 42",
            "4294967296",
        ] {
            assert!(launchd::kickstart_pid(output, target).is_err());
        }
    }

    #[tokio::test]
    async fn launchd_command_deadline_reaps_its_owned_child() {
        let retained = tempfile::tempdir().unwrap().keep();
        let pid_path = retained.join("manager.pid");
        let command = format!(
            "printf '%s' \"$$\" > {}; exec sleep 60",
            shell_escape::escape(pid_path.to_string_lossy())
        );
        let result = launchd::command(
            Path::new("/bin/sh"),
            &["-c", &command],
            tokio::time::Instant::now() + Duration::from_secs(1),
        )
        .await;
        assert!(result.unwrap_err().to_string().contains("deadline expired"));
        let pid: i32 = std::fs::read_to_string(&pid_path).unwrap().parse().unwrap();
        assert_eq!(
            nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None),
            Err(nix::errno::Errno::ESRCH)
        );
    }

    #[tokio::test]
    async fn launchd_command_preserves_failure_output() {
        let output = launchd::command(
            Path::new("/bin/sh"),
            &["-c", "printf stdout; printf stderr >&2; exit 7"],
            tokio::time::Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(output.status.code(), Some(7));
        assert_eq!(output.stdout, b"stdout");
        assert_eq!(output.stderr, b"stderr");
    }

    #[tokio::test]
    async fn launchd_managed_owner_waits_without_replacing_a_live_socket() {
        let retained = socket_test_dir();
        let socket = retained.join("rch.sock");
        let holder = UnixListener::bind(&socket).unwrap();
        let managed = launchd::ownership(std::process::id(), std::process::id())
            == launchd::Ownership::Managed;
        assert!(
            timeout(
                Duration::from_millis(200),
                bind_daemon_socket(&socket, managed)
            )
            .await
            .is_err()
        );
        let connection = UnixStream::connect(&socket).await.unwrap();
        assert!(
            timeout(Duration::from_secs(1), holder.accept())
                .await
                .is_ok()
        );
        drop(connection);
        assert!(socket.exists());
    }

    /// A real, uniquely named GUI-domain launchd job executes this same test
    /// binary. No shared RCH service is changed; all files and sockets remain
    /// retained, and the parent unloads its job before reporting any failure.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn launchd_native_private_job_preserves_pid_and_waits_for_socket() -> Result<()> {
        async fn wait_for(path: &Path) -> Result<()> {
            timeout(Duration::from_secs(15), async {
                while !path.try_exists()? {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Ok::<_, anyhow::Error>(())
            })
            .await
            .with_context(|| format!("waiting for {}", path.display()))?
        }

        async fn manager(retained: &Path, args: &[&str]) -> Result<std::process::Output> {
            use std::io::Write;
            let output = launchd::command(
                Path::new("/bin/launchctl"),
                args,
                tokio::time::Instant::now() + Duration::from_secs(5),
            )
            .await?;
            let mut log = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(retained.join("manager.log"))?;
            writeln!(log, "launchctl {args:?}: {}", output.status)?;
            log.write_all(&output.stdout)?;
            log.write_all(&output.stderr)?;
            Ok(output)
        }

        fn xml(value: &str) -> String {
            value
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        }

        let uid = nix::unistd::Uid::effective().as_raw();
        if let Ok(label) = std::env::var("RCH_LAUNCHD_NATIVE_LABEL") {
            anyhow::ensure!(
                label.starts_with("com.rch.native-test."),
                "unexpected private label"
            );
            let retained = PathBuf::from(std::env::var("RCH_LAUNCHD_NATIVE_DIR")?);
            let ownership = launchd::resolve(
                Path::new("/bin/launchctl"),
                &label,
                uid,
                std::process::id(),
                false,
                tokio::time::Instant::now() + Duration::from_secs(5),
            )
            .await?;
            anyhow::ensure!(
                ownership == launchd::Ownership::Managed,
                "job did not recognize its actual managed PID"
            );
            std::fs::write(
                retained.join("managed.pending"),
                std::process::id().to_string(),
            )?;
            std::fs::rename(
                retained.join("managed.pending"),
                retained.join("managed.pid"),
            )?;
            let (listener, _) = timeout(
                Duration::from_secs(15),
                bind_daemon_socket(&retained.join("rch.sock"), true),
            )
            .await??;
            std::fs::write(
                retained.join("bound.pending"),
                std::process::id().to_string(),
            )?;
            std::fs::rename(retained.join("bound.pending"), retained.join("bound.pid"))?;
            wait_for(&retained.join("parent-finished")).await?;
            drop(listener);
            return Ok(());
        }

        // /tmp keeps Unix socket names below macOS's sockaddr_un length limit.
        let retained = tempfile::Builder::new()
            .prefix("rch-launchd-")
            .tempdir_in("/tmp")?
            .keep();
        let label = format!("com.rch.native-test.{}", uuid::Uuid::new_v4());
        // A readable user domain does not imply bootstrap permission. The
        // GUI domain is where the installed per-user RCH LaunchAgent runs.
        let domain = format!("gui/{uid}");
        let domain_probe = manager(&retained, &["print", &domain]).await?;
        anyhow::ensure!(
            domain_probe.status.success(),
            "native fixture requires the user's GUI domain: {domain_probe:?}"
        );
        let target = format!("{domain}/{label}");
        let absent = manager(&retained, &["print", &target]).await?;
        anyhow::ensure!(
            absent.status.code() == Some(113),
            "private job must not exist before bootstrap: {absent:?}"
        );
        let socket = retained.join("rch.sock");
        let holder = UnixListener::bind(&socket)?;
        let plist = retained.join("job.plist");
        let executable = std::env::current_exe()?;
        std::fs::write(
            &plist,
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\n\
             <key>Label</key><string>{label}</string>\n\
             <key>ProgramArguments</key><array><string>{executable}</string>\n\
             <string>--exact</string><string>launchd_singleton_tests::launchd_native_private_job_preserves_pid_and_waits_for_socket</string>\n\
             <string>--nocapture</string><string>--test-threads=1</string></array>\n\
             <key>RunAtLoad</key><true/>\n\
             <key>EnvironmentVariables</key><dict>\n\
             <key>RCH_LAUNCHD_NATIVE_LABEL</key><string>{label}</string>\n\
             <key>RCH_LAUNCHD_NATIVE_DIR</key><string>{directory}</string></dict>\n\
             <key>StandardOutPath</key><string>{directory}/child.stdout</string>\n\
             <key>StandardErrorPath</key><string>{directory}/child.stderr</string>\n\
             </dict></plist>\n",
                executable = xml(executable
                    .to_str()
                    .context("test executable is not UTF-8")?),
                directory = xml(retained
                    .to_str()
                    .context("retained directory is not UTF-8")?),
            ),
        )?;
        eprintln!(
            "native launchd fixture retained at {} ({target})",
            retained.display()
        );

        // Every fallible assertion after bootstrap stays inside this Result so
        // even partial bootstrap or child failure reaches the owned bootout.
        let result: Result<()> = async {
            let started = manager(
                &retained,
                &[
                    "bootstrap",
                    &domain,
                    plist.to_str().context("plist path is not UTF-8")?,
                ],
            )
            .await?;
            anyhow::ensure!(started.status.success(), "bootstrap failed: {started:?}");
            wait_for(&retained.join("managed.pid")).await?;
            let pid: u32 = std::fs::read_to_string(retained.join("managed.pid"))?.parse()?;
            tokio::time::sleep(Duration::from_millis(200)).await;
            anyhow::ensure!(
                !retained.join("bound.pid").exists(),
                "managed child replaced the held listener"
            );
            let connection = UnixStream::connect(&socket).await?;
            timeout(Duration::from_secs(1), holder.accept()).await??;
            drop(connection);
            for _ in 0..2 {
                let output = manager(&retained, &["kickstart", "-p", &target]).await?;
                anyhow::ensure!(output.status.success(), "kickstart failed: {output:?}");
                anyhow::ensure!(
                    launchd::kickstart_pid(std::str::from_utf8(&output.stdout)?, &target)? == pid,
                    "non-forced kickstart changed the managed PID"
                );
            }
            anyhow::ensure!(
                launchd::resolve(
                    Path::new("/bin/launchctl"),
                    &label,
                    uid,
                    std::process::id(),
                    false,
                    tokio::time::Instant::now() + Duration::from_secs(5)
                )
                .await?
                    == launchd::Ownership::Delegated,
                "parent must delegate to its live private job"
            );
            // Preserve the old socket inode instead of deleting it. The child
            // sees the active pathname become absent and binds on its retry.
            std::fs::rename(&socket, retained.join("held-socket.retained"))?;
            drop(holder);
            wait_for(&retained.join("bound.pid")).await?;
            anyhow::ensure!(
                std::fs::read_to_string(retained.join("bound.pid"))?.parse::<u32>()? == pid,
                "takeover changed PID"
            );
            let connection = UnixStream::connect(&socket).await?;
            drop(connection);
            std::fs::write(retained.join("parent-finished"), "done")?;
            Ok(())
        }
        .await;
        let cleanup = manager(&retained, &["bootout", &target]).await;
        let absent = manager(&retained, &["print", &target]).await;
        if result.is_err() {
            eprintln!(
                "native fixture failure: {result:?}; bootout: {cleanup:?}; absence: {absent:?}"
            );
        }
        result?;
        let cleanup = cleanup?;
        anyhow::ensure!(
            cleanup.status.success(),
            "private bootout failed: {cleanup:?}"
        );
        let absent = absent?;
        anyhow::ensure!(
            absent.status.code() == Some(113),
            "private job still registered: {absent:?}"
        );
        Ok(())
    }
}
