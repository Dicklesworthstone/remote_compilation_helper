//! Worker health monitoring with heartbeats.
//!
//! Periodically checks worker availability and updates their status.

#![allow(dead_code)] // Scaffold code - methods will be used in future beads

use crate::alerts::AlertManager;
use crate::metrics;
use crate::ui::workers::WorkerStatusPanel;
use crate::workers::{
    RegistryStoragePressure, ToolchainVerdictRevocation, WorkerPool, WorkerState,
};
use rch_common::capability_probe::capability_staging_argument;
use rch_common::mock::{self, MockConfig, MockSshClient};
use rch_common::timing::scale_duration;
use rch_common::{
    CircuitBreakerConfig, CircuitState, CircuitStats, SshClient, SshOptions, WorkerStatus,
    is_retryable_transport_error,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, Notify, RwLock, Semaphore};
use tracing::{debug, info, warn};

mod registry_health;

fn is_mock_transport(_worker: &WorkerState) -> bool {
    // In mock mode, we assume mock config is active
    // We can't easily check worker.config without async lock here,
    // but if mock is enabled globally that's enough
    mock::is_mock_enabled()
}

/// Default health check interval.
const DEFAULT_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// Default timeout for health check SSH connection.
const DEFAULT_CHECK_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout for the background capability probe.
///
/// Separate from [`DEFAULT_CHECK_TIMEOUT`] on purpose: liveness detection must
/// stay tight, while capability work runs separately under a per-worker guard.
/// It runs `rch-wkr capabilities`, which execs rustc/node/npm/go/zig/
/// cargo-zigbuild and stats the disk behind a fresh SSH handshake — measured at
/// 6-16s on loaded 10-core build hosts, versus 2.9s idle. Reusing the 10s
/// liveness budget dropped capability data on precisely the busiest workers,
/// leaving `disk_free_gb` stale so the low-disk admission gate fails open.
const CAPABILITY_PROBE_TIMEOUT: Duration = Duration::from_secs(25);

/// Threshold for degraded status (slow response).
const DEGRADED_THRESHOLD_MS: u64 = 5000;

fn duration_millis_u64(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Derive the health-facing [`WorkerStatus`] from a circuit state and the latest
/// check outcome. This is the single mapping shared by the diagnostic
/// [`WorkerHealth`] panel and the authoritative health-monitor loop, so the two
/// never disagree about what a given circuit state "means":
/// - Open      -> Unreachable (short-circuited out of scheduling)
/// - HalfOpen  -> Degraded (probing recovery)
/// - Closed    -> Degraded if the last check failed or was slow, else Healthy
fn derive_worker_status(
    circuit_state: CircuitState,
    healthy: bool,
    response_time_ms: u64,
    config: &HealthConfig,
) -> WorkerStatus {
    match circuit_state {
        CircuitState::Open => WorkerStatus::Unreachable,
        CircuitState::HalfOpen => WorkerStatus::Degraded,
        CircuitState::Closed => {
            if !healthy {
                // Failed but circuit not open yet -> Degraded
                WorkerStatus::Degraded
            } else if response_time_ms > config.degraded_threshold_ms {
                // Slow response -> Degraded
                WorkerStatus::Degraded
            } else {
                // Healthy and fast
                WorkerStatus::Healthy
            }
        }
    }
}

/// Health monitor configuration.
#[derive(Debug, Clone)]
pub struct HealthConfig {
    /// Interval between health checks.
    pub check_interval: Duration,
    /// Timeout for each health check.
    pub check_timeout: Duration,
    /// Threshold for marking worker as degraded (ms).
    pub degraded_threshold_ms: u64,
    /// Circuit breaker configuration.
    pub circuit: CircuitBreakerConfig,
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            check_interval: DEFAULT_CHECK_INTERVAL,
            check_timeout: DEFAULT_CHECK_TIMEOUT,
            degraded_threshold_ms: DEGRADED_THRESHOLD_MS,
            circuit: CircuitBreakerConfig::default(),
        }
    }
}

impl HealthConfig {
    /// Apply the process timing policy once to the remote operation budget.
    /// Polling cadence, circuit cooldowns and degraded-status thresholds retain
    /// their configured values.
    pub fn with_timing_scale(mut self, scale: rch_common::timing::TimingScale) -> Self {
        self.check_timeout = scale.duration(self.check_timeout);
        self
    }
}

/// Result of a single health check.
#[derive(Debug, Clone)]
pub struct HealthCheckResult {
    /// Whether the check succeeded.
    pub healthy: bool,
    /// Response time in milliseconds.
    pub response_time_ms: u64,
    /// Error message if failed.
    pub error: Option<String>,
    /// Whether an (unhealthy) result was caused by a *transient* transport
    /// error (retryable connect/timeout blip) that survived the in-check
    /// retries. Always `false` for healthy results. Fed to the circuit engine so
    /// a transient failure during half-open recovery does not reopen the circuit
    /// or restart its cooldown. See [`CircuitStats::apply_health_outcome`].
    pub transient: bool,
    /// Whether an (unhealthy) result is *command-class* evidence: the SSH
    /// session reached the worker but the probe command never completed
    /// (timed out, or the child could not be waited on). This is the
    /// fork-exhaustion / swap-thrash signature — the host accepts connections
    /// but cannot run anything — and is fed to the circuit through
    /// [`CircuitStats::apply_command_outcome`], which blocks a half-open close
    /// and trips the breaker on its own threshold. Always `false` for healthy
    /// results and for connect-stage failures.
    pub command_failure: bool,
    /// Exact storage-pressure subtype from the completed registry protocol.
    /// Generic storage errors and diagnostic text never populate this field.
    pub(crate) registry_storage_pressure: Option<RegistryStoragePressure>,
    /// Timestamp of the check.
    #[allow(dead_code)] // May be used for monitoring metrics
    pub checked_at: Instant,
}

impl HealthCheckResult {
    fn success(response_time_ms: u64) -> Self {
        Self {
            healthy: true,
            response_time_ms,
            error: None,
            transient: false,
            command_failure: false,
            registry_storage_pressure: None,
            checked_at: Instant::now(),
        }
    }

    fn failure(error: String) -> Self {
        Self {
            healthy: false,
            response_time_ms: 0,
            error: Some(error),
            transient: false,
            command_failure: false,
            registry_storage_pressure: None,
            checked_at: Instant::now(),
        }
    }

    /// Construct a failure result flagged as caused by a transient transport
    /// error (retried but still failing).
    fn transient_failure(error: String) -> Self {
        Self {
            healthy: false,
            response_time_ms: 0,
            error: Some(error),
            transient: true,
            command_failure: false,
            registry_storage_pressure: None,
            checked_at: Instant::now(),
        }
    }

    /// Construct a failure result for a probe whose session connected but
    /// whose command did not complete (see [`Self::command_failure`]).
    /// `transient` is preserved for diagnostics; the circuit engine ignores it
    /// for command-class evidence.
    fn command_failure(error: String, transient: bool) -> Self {
        Self {
            healthy: false,
            response_time_ms: 0,
            error: Some(error),
            transient,
            command_failure: true,
            registry_storage_pressure: None,
            checked_at: Instant::now(),
        }
    }

    fn from_probe_error(error: HealthProbeError) -> Self {
        if error.stage == ProbeStage::Command {
            let mut result = Self::command_failure(error.message, error.retryable);
            result.registry_storage_pressure = error.registry_storage_pressure;
            result
        } else if error.retryable {
            Self::transient_failure(error.message)
        } else {
            Self::failure(error.message)
        }
    }

    /// Record metrics for this health check result.
    fn record_metrics(&self, worker_id: &str) {
        if self.healthy {
            // Record latency histogram
            metrics::observe_worker_latency(worker_id, self.response_time_ms as f64);
            // Update last seen timestamp
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0);
            metrics::set_worker_last_seen(worker_id, now);
        }
    }
}

/// Worker health state tracking with circuit breaker integration.
#[derive(Debug)]
pub struct WorkerHealth {
    /// Last health check result.
    last_result: Option<HealthCheckResult>,
    /// Current worker status.
    current_status: WorkerStatus,
    /// Circuit breaker statistics for this worker.
    circuit: CircuitStats,
    /// Last error message (for diagnostics).
    last_error: Option<String>,
}

impl Default for WorkerHealth {
    fn default() -> Self {
        Self {
            last_result: None,
            current_status: WorkerStatus::Healthy,
            circuit: CircuitStats::new(),
            last_error: None,
        }
    }
}

impl WorkerHealth {
    /// Create a new WorkerHealth with default state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Update health state based on check result.
    ///
    /// This drives circuit breaker state transitions based on health check
    /// outcomes by delegating to the single shared engine
    /// [`CircuitStats::apply_health_outcome`], so this diagnostic circuit stays
    /// in lockstep with the authoritative `WorkerState.circuit` that the
    /// scheduler reads. See [`Self::observe`], which is the same logic split out
    /// so the health-monitor loop can drive both circuits from one outcome.
    pub fn update(&mut self, result: HealthCheckResult, config: &HealthConfig, worker_id: &str) {
        let healthy = result.healthy;
        let transient = result.transient;
        let response_time_ms = result.response_time_ms;
        self.last_error = if healthy { None } else { result.error.clone() };
        self.last_result = Some(result);
        self.observe(healthy, transient, response_time_ms, config, worker_id);
    }

    /// Apply a single health outcome to the diagnostic circuit and recompute the
    /// worker status. Shared with [`Self::update`]; used directly by the
    /// health-monitor loop to mirror the authoritative outcome (already applied
    /// to `WorkerState.circuit`) into this panel-facing copy.
    pub fn observe(
        &mut self,
        healthy: bool,
        transient: bool,
        response_time_ms: u64,
        config: &HealthConfig,
        worker_id: &str,
    ) {
        let prior_circuit_state = self.circuit.state();

        let new_circuit_state =
            self.circuit
                .apply_health_outcome(healthy, transient, &config.circuit);

        self.current_status =
            derive_worker_status(new_circuit_state, healthy, response_time_ms, config);

        if prior_circuit_state != new_circuit_state {
            info!(
                "Worker {} circuit state: {:?} -> {:?}",
                worker_id, prior_circuit_state, new_circuit_state
            );
        }
    }

    /// Replace this diagnostic circuit with a snapshot of the authoritative
    /// `WorkerState.circuit` and recompute the worker status from it. Used by
    /// the health-monitor loop instead of [`Self::observe`] because the
    /// authoritative circuit also receives command-class evidence from the
    /// telemetry poller; copying keeps the two in lockstep by construction.
    pub fn mirror(
        &mut self,
        authoritative: CircuitStats,
        healthy: bool,
        response_time_ms: u64,
        config: &HealthConfig,
        worker_id: &str,
    ) {
        let prior_circuit_state = self.circuit.state();
        let new_circuit_state = authoritative.state();
        self.circuit = authoritative;
        self.current_status =
            derive_worker_status(new_circuit_state, healthy, response_time_ms, config);

        if prior_circuit_state != new_circuit_state {
            info!(
                "Worker {} circuit state: {:?} -> {:?}",
                worker_id, prior_circuit_state, new_circuit_state
            );
        }
    }

    /// Record the last check result on this diagnostic copy (and refresh the
    /// derived `last_error`). Used by the health-monitor loop, which drives the
    /// circuit via [`Self::observe`] (not [`Self::update`]) and separately stores
    /// the full result so diagnostics/panels keep the error text and latency.
    pub fn set_last_result(&mut self, result: HealthCheckResult) {
        self.last_error = if result.healthy {
            None
        } else {
            result.error.clone()
        };
        self.last_result = Some(result);
    }

    /// Get current worker status.
    pub fn status(&self) -> WorkerStatus {
        self.current_status
    }

    /// Get current circuit state.
    pub fn circuit_state(&self) -> CircuitState {
        self.circuit.state()
    }

    /// Get circuit statistics.
    pub fn circuit_stats(&self) -> &CircuitStats {
        &self.circuit
    }

    /// Get last check result.
    #[allow(dead_code)] // Will be used by status API
    pub fn last_result(&self) -> Option<&HealthCheckResult> {
        self.last_result.as_ref()
    }

    /// Get last error message.
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    /// Check if this worker can be used for a probe in half-open state.
    pub fn can_probe(&self, config: &HealthConfig) -> bool {
        self.circuit.can_probe(&config.circuit)
    }

    /// Start a probe request (call when sending a request to half-open circuit).
    pub fn start_probe(&mut self, config: &HealthConfig) -> bool {
        self.circuit.start_probe(&config.circuit)
    }
}

/// Health monitor that periodically checks all workers.
#[derive(Clone)]
pub struct HealthMonitor {
    /// Worker pool to monitor.
    pool: WorkerPool,
    /// Configuration.
    config: HealthConfig,
    /// Health state per worker.
    health_states: Arc<RwLock<std::collections::HashMap<String, WorkerHealth>>>,
    /// Whether monitor is running.
    running: Arc<RwLock<bool>>,
    /// Wake signal for prompt shutdown while the monitor is sleeping between checks.
    shutdown: Arc<Notify>,
    /// Optional worker status panel for log output.
    status_panel: Option<Arc<Mutex<WorkerStatusPanel>>>,
    /// Optional alert manager for worker health alerting.
    alert_manager: Option<Arc<AlertManager>>,
    /// Optional shared SSH connection pool. When `Some`, health/capability
    /// probes run over a warm reused ControlMaster; when `None`, per-call
    /// throwaway SSH sessions are used.
    ssh_pool: Option<Arc<rch_common::SshPool>>,
}

impl HealthMonitor {
    /// Create a new health monitor.
    pub fn new(pool: WorkerPool, config: HealthConfig) -> Self {
        Self {
            pool,
            config,
            health_states: Arc::new(RwLock::new(std::collections::HashMap::new())),
            running: Arc::new(RwLock::new(false)),
            shutdown: Arc::new(Notify::new()),
            status_panel: None,
            alert_manager: None,
            ssh_pool: None,
        }
    }

    /// Attach a shared SSH connection pool for warm ControlMaster reuse.
    #[must_use]
    pub fn with_ssh_pool(mut self, pool: Option<Arc<rch_common::SshPool>>) -> Self {
        self.ssh_pool = pool;
        self
    }

    /// Attach a worker status panel for periodic output.
    #[must_use]
    pub fn with_status_panel(mut self, panel: Arc<Mutex<WorkerStatusPanel>>) -> Self {
        self.status_panel = Some(panel);
        self
    }

    /// Attach an alert manager for worker health alerting.
    #[must_use]
    pub fn with_alert_manager(mut self, alert_manager: Arc<AlertManager>) -> Self {
        self.alert_manager = Some(alert_manager);
        self
    }

    /// Start the health monitoring background task.
    pub fn start(&self) -> tokio::task::JoinHandle<()> {
        let monitor = self.clone();
        let mut endpoint_changes = self.pool.subscribe_endpoint_changes();

        tokio::spawn(async move {
            *monitor.running.write().await = true;
            // Reserve capacity for already-reachable peers. A fleet-wide VPN
            // outage cannot fill every permit and starve healthy heartbeats.
            let healthy_probe_limit = Arc::new(Semaphore::new(4));
            let recovery_probe_limit = Arc::new(Semaphore::new(12));
            let reports = Arc::new(Notify::new());
            let status_changed = Arc::new(AtomicBool::new(false));
            let mut worker_jobs = tokio::task::JoinSet::new();
            let mut worker_tasks: std::collections::HashMap<
                usize,
                (Arc<WorkerState>, tokio::task::AbortHandle),
            > = std::collections::HashMap::new();
            let mut reporting = tokio::task::JoinSet::new();
            // Some inventory removal paths do not publish an endpoint change.
            // Reconcile those memberships without consulting worker-local
            // locks or restarting any task that still owns the same Arc.
            let reconcile_interval = monitor
                .config
                .check_interval
                .clamp(Duration::from_millis(1), Duration::from_secs(30));

            if monitor.status_panel.is_some() || monitor.alert_manager.is_some() {
                let reporter = monitor.clone();
                let reports = reports.clone();
                let status_changed = status_changed.clone();
                reporting.spawn(async move {
                    reporter.report_health(reports, status_changed).await;
                });
            }

            info!(
                "Health monitor started (interval: {:?})",
                monitor.config.check_interval
            );

            loop {
                // Fleet membership is the only shared state the supervisor
                // awaits. Worker locks, probes, publication, and output belong
                // to independently cancellable tasks.
                let workers = tokio::select! {
                    biased;
                    () = monitor.shutdown.notified() => break,
                    workers = monitor.pool.all_workers() => workers,
                };
                let current: std::collections::HashMap<_, _> = workers
                    .into_iter()
                    .map(|worker| (Arc::as_ptr(&worker) as usize, worker))
                    .collect();
                let mut fleet_changed = false;
                worker_tasks.retain(|identity, (_, task)| {
                    let keep = current.contains_key(identity) && !task.is_finished();
                    if !keep {
                        task.abort();
                        fleet_changed = true;
                    }
                    keep
                });
                for (identity, worker) in current {
                    if let std::collections::hash_map::Entry::Vacant(entry) =
                        worker_tasks.entry(identity)
                    {
                        // Keep the Arc alongside its task so a removed worker's
                        // address cannot be reused before reconciliation.
                        let task_worker = worker.clone();
                        let task_monitor = monitor.clone();
                        let healthy_limit = healthy_probe_limit.clone();
                        let recovery_limit = recovery_probe_limit.clone();
                        let reports = reports.clone();
                        let status_changed = status_changed.clone();
                        let changes = monitor.pool.subscribe_endpoint_changes();
                        let task = worker_jobs.spawn(async move {
                            task_monitor
                                .monitor_worker(
                                    task_worker,
                                    healthy_limit,
                                    recovery_limit,
                                    reports,
                                    status_changed,
                                    changes,
                                )
                                .await;
                        });
                        entry.insert((worker, task));
                        fleet_changed = true;
                    }
                }
                if fleet_changed {
                    status_changed.store(true, Ordering::Release);
                    reports.notify_one();
                }

                tokio::select! {
                    biased;
                    () = monitor.shutdown.notified() => break,
                    // Drain finished tasks before a busy reload stream can
                    // retain their completed records in the JoinSet.
                    completed = worker_jobs.join_next(), if !worker_jobs.is_empty() => {
                        if let Some(Err(error)) = completed
                            && !error.is_cancelled()
                        {
                            warn!("Worker health task failed: {}", error);
                        }
                    }
                    completed = reporting.join_next(), if !reporting.is_empty() => {
                        if let Some(Err(error)) = completed {
                            warn!("Worker health reporting task failed: {}", error);
                        }
                    }
                    _ = endpoint_changes.changed() => {}
                    () = tokio::time::sleep(reconcile_interval) => {}
                }
            }

            info!("Health monitor stopping");
            // Abort both groups before joining either. A held worker, panel,
            // or diagnostic lock must not keep shutdown waiting for its owner.
            worker_jobs.abort_all();
            reporting.abort_all();
            worker_jobs.shutdown().await;
            reporting.shutdown().await;
            *monitor.running.write().await = false;
        })
    }

    async fn monitor_worker(
        &self,
        worker: Arc<WorkerState>,
        healthy_probe_limit: Arc<Semaphore>,
        recovery_probe_limit: Arc<Semaphore>,
        reports: Arc<Notify>,
        status_changed: Arc<AtomicBool>,
        mut endpoint_changes: tokio::sync::watch::Receiver<u64>,
    ) {
        loop {
            if let Some(changed) = self
                .check_and_publish_worker(
                    worker.clone(),
                    &healthy_probe_limit,
                    &recovery_probe_limit,
                )
                .await
            {
                if changed {
                    status_changed.store(true, Ordering::Release);
                }
                reports.notify_one();
            }

            // Each worker owns its admission and publication waits, as well as
            // its next deadline. Retargeting wakes these loops without
            // cancelling unrelated in-flight probes or resetting their clocks.
            let idle = self
                .config
                .circuit
                .recovery_probe_interval()
                .max(self.config.check_interval)
                .min(Duration::from_secs(86_400));
            let delay = worker
                .next_health_probe_in()
                .await
                .map_or(idle, |due_in| idle.min(due_in))
                .max(Duration::from_millis(1));
            tokio::select! {
                _ = endpoint_changes.changed() => {}
                () = tokio::time::sleep(delay) => {}
            }
        }
    }

    /// Probe and publish under the worker's existing endpoint, network, and
    /// singleflight fences. Shared SSH capacity is released before any local
    /// publication lock is awaited.
    async fn check_and_publish_worker(
        &self,
        worker: Arc<WorkerState>,
        healthy_probe_limit: &Arc<Semaphore>,
        recovery_probe_limit: &Arc<Semaphore>,
    ) -> Option<bool> {
        let config = &self.config;
        let mut permit = worker
            .health_probe_permit(config.check_interval, &config.circuit)
            .await?;
        let limit = if permit.isolated {
            recovery_probe_limit.clone()
        } else {
            healthy_probe_limit.clone()
        };
        let endpoint = permit.endpoint.clone();
        let result = {
            let _fleet_permit = permit.network.run(limit.acquire_owned()).await?.ok()?;
            permit
                .network
                .run(check_worker_health_for_endpoint(
                    &endpoint.config,
                    is_mock_transport(&worker),
                    config,
                    if permit.isolated {
                        None
                    } else {
                        self.ssh_pool.as_ref()
                    },
                ))
                .await?
        };

        // Timestamp completion before waiting for either publication lock.
        // Discarded results must leave the current endpoint untouched.
        let finished_ms = chrono::Utc::now().timestamp_millis();
        let worker_id = endpoint.config.id.as_str().to_string();
        let Some(endpoint_guard) = worker.lock_current_endpoint(&endpoint).await else {
            debug!(
                "Discarding health result for replaced endpoint {}",
                worker_id
            );
            return None;
        };
        let publication_guard = worker.lock_network_publication(&permit.network).await?;
        let previous_effective_status = worker.status().await;
        if !worker
            .record_registry_storage_pressure(
                &endpoint,
                &permit.network,
                result.registry_storage_pressure,
            )
            .await
        {
            return None;
        }
        let (was_down, transport_down) = worker
            .record_health_transport_result(
                &permit,
                result.healthy || result.command_failure,
                config.check_interval,
                &config.circuit,
            )
            .await?;

        worker.record_probe_time(finished_ms, result.healthy);
        if result.healthy {
            metrics::observe_worker_latency(&worker_id, result.response_time_ms as f64);
            metrics::set_worker_last_seen(&worker_id, finished_ms as f64 / 1000.0);
        }

        // Drive the AUTHORITATIVE circuit on WorkerState — the one the
        // scheduler reads — through the shared engine. This is what
        // makes a failing worker actually short-circuit out of
        // selection and a recovered worker rejoin. The old code drove
        // only the ephemeral WorkerHealth.circuit below, which
        // selection never consulted.
        //
        // A probe that connected but whose command never completed
        // is command-class evidence (issue #48). Successful real
        // probes now execute storage operations too, so they can
        // supply command-class recovery rather than just liveness.
        let (previous_circuit_state, mut new_circuit_state) =
            record_probe_circuit_outcome(&worker, &result, config).await;

        if permit.isolated && result.healthy {
            // This probe ran the real storage/command check on a
            // fresh connection. Pure transport outages need no
            // second five-minute wait or capability quarantine.
            worker.close_circuit().await;
            new_circuit_state = CircuitState::Closed;
        }

        if result.healthy {
            worker.set_last_latency_ms(Some(result.response_time_ms));
        } else {
            worker.set_last_latency_ms(None);
        }

        // Derive the health-facing status from the authoritative
        // circuit outcome via the shared mapping, then apply it to the
        // worker lifecycle (respecting admin intent / quarantine).
        let new_status = if transport_down {
            WorkerStatus::Unreachable
        } else {
            registry_health::status_after_probe(
                previous_effective_status,
                new_circuit_state,
                &result,
                config,
            )
        };
        let effective_status = worker.apply_health_status(new_status).await;
        let circuit_stats = worker.circuit_stats().await;
        // All authoritative updates above are fenced against
        // retargeting. Diagnostics and slot access below may take
        // their own config locks, so release this guard first.
        drop(endpoint_guard);
        drop(publication_guard);

        // This worker's network is back, so ask the workers that were lost
        // together with it now. They still pass the recovery probe limit.
        let due = worker.grant_early_probes_after_recovery(&permit).await;
        if due > 0 {
            info!(
                "Worker {} connects again: probing {} more worker(s) lost in the same outage",
                worker_id, due
            );
            self.pool.notify_endpoint_change();
        }

        // Mirror the same outcome into the diagnostic WorkerHealth so
        // get_health()/all_health_states()/the status panel keep
        // reporting a circuit consistent with the authoritative one.
        //
        // Mirror by COPYING the authoritative stats rather than by
        // replaying the outcome: the authoritative circuit is also
        // advanced by command-class evidence from the telemetry
        // poller, which this loop never sees, so a replay would
        // drift.
        let mut states = self.health_states.write().await;
        let health = states.entry(worker_id.clone()).or_default();
        health.mirror(
            circuit_stats,
            result.healthy,
            result.response_time_ms,
            config,
            &worker_id,
        );
        health.set_last_result(result.clone());
        // Keep health separate from admin intent, but include the
        // storage exclusion rather than the circuit-only projection.
        health.current_status = new_status;

        // Notify alert manager of status changes and circuit state changes
        if let Some(ref alert_mgr) = self.alert_manager {
            // Status change notification
            if previous_effective_status != effective_status {
                alert_mgr.handle_worker_status_change(
                    &worker_id,
                    previous_effective_status,
                    effective_status,
                    health.last_error(),
                );
            }

            notify_circuit_alert(
                alert_mgr,
                &worker_id,
                previous_circuit_state,
                new_circuit_state,
            );
        }
        let consecutive_failures = health.circuit_stats().consecutive_failures();
        drop(states);

        // Record worker status metric
        let status_value = match effective_status {
            WorkerStatus::Healthy => 1.0,
            WorkerStatus::Degraded => 2.0,
            WorkerStatus::Draining => 2.0,
            WorkerStatus::Drained => 0.0,
            WorkerStatus::Unreachable => 0.0,
            WorkerStatus::Disabled => 0.0,
        };
        metrics::set_worker_status(&worker_id, "current", status_value);

        // Record circuit breaker state
        let circuit_value = match new_circuit_state {
            CircuitState::Closed => 0,
            CircuitState::HalfOpen => 1,
            CircuitState::Open => 2,
        };
        metrics::set_circuit_state(&worker_id, circuit_value);

        // Record slot metrics
        metrics::set_worker_slots_total(&worker_id, worker.effective_total_slots().await);
        metrics::set_worker_slots_available(&worker_id, worker.available_slots().await);
        if result.healthy {
            debug!(
                "Worker {} healthy ({}ms)",
                worker_id, result.response_time_ms
            );

            // Capability work runs separately from liveness checks.
            // probe_worker_capabilities skips overlapping requests,
            // including refreshes from operators or selection.
            let worker_clone = worker.clone();
            // Deliberately NOT `config.check_timeout`. That budget governs
            // liveness detection and must stay tight, but this probe already
            // runs separately (see the spawn below), so a slow probe does
            // not delay liveness. `rch-wkr capabilities` shells out to toolchain
            // binaries behind a fresh SSH handshake; on loaded build hosts it
            // was measured at 6-16s, so a 10s liveness budget silently dropped
            // capability data on exactly the busiest workers. Stale
            // `disk_free_gb` makes `is_low_disk()` return `None`, and the
            // low-disk admission gate then FAILS OPEN — the dispatcher keeps
            // scheduling onto a worker that is about to run out of disk.
            let timeout = scale_duration(CAPABILITY_PROBE_TIMEOUT);
            let probe_pool = self.ssh_pool.clone();
            // An admin-disabled worker receives no work, so its
            // capability facts have no consumer; the first cycle
            // after re-enable refreshes them. Probing anyway ran
            // `rch-wkr capabilities` on trj every few seconds for
            // a disabled entry, and each probe outlived this
            // timeout and aborted on the closed pipe (2026-10-15).
            if !worker.is_disabled().await {
                tokio::spawn(async move {
                    let _ = refresh_capabilities_after_heartbeat(
                        &worker_clone,
                        timeout,
                        probe_pool.as_ref(),
                    )
                    .await;
                });
            }
        } else if !was_down || previous_effective_status != effective_status {
            warn!(
                "Worker {} check failed: {:?} (failures: {})",
                worker_id, result.error, consecutive_failures
            );
        } else {
            debug!(worker = %worker_id, error = ?result.error,
                    "Worker remains offline; next attempt follows recovery cadence");
        }

        Some(previous_effective_status != effective_status)
    }

    /// Coalesce fleet alerts and panel output in one owned task. Snapshotting
    /// another worker or waiting for the output mutex cannot delay heartbeats.
    async fn report_health(&self, reports: Arc<Notify>, status_changed: Arc<AtomicBool>) {
        let mut next_panel = tokio::time::Instant::now();
        loop {
            reports.notified().await;

            if let Some(ref alert_mgr) = self.alert_manager {
                // Skipped down workers are still down; counting only due
                // probes would repeatedly clear the all-workers-offline alert.
                let workers = self.pool.all_workers().await;
                let total_workers = workers.len();
                let mut unreachable_count = 0;
                for worker in workers {
                    if worker.status().await == WorkerStatus::Unreachable {
                        unreachable_count += 1;
                    }
                }
                alert_mgr.handle_all_workers_offline(total_workers, unreachable_count);
            }

            let changed = status_changed.swap(false, Ordering::AcqRel);
            if let Some(panel) = &self.status_panel
                && (changed || tokio::time::Instant::now() >= next_panel)
            {
                let snapshot = WorkerStatusPanel::collect_snapshot(&self.pool).await;
                let mut panel = panel.lock().await;
                panel.emit_update(&snapshot, 0);
                next_panel = tokio::time::Instant::now()
                    + self
                        .config
                        .check_interval
                        .clamp(Duration::from_millis(1), Duration::from_secs(86_400));
            }
        }
    }

    /// Stop the health monitor.
    #[allow(dead_code)] // Will be used for graceful shutdown
    pub async fn stop(&self) {
        *self.running.write().await = false;
        // The supervisor is the only shutdown consumer. Retain a notification
        // while it reconciles membership so it always aborts and joins its
        // worker and reporting tasks, including tasks awaiting local locks.
        self.shutdown.notify_one();
    }

    /// Get health state for a worker.
    #[allow(dead_code)] // Will be used by status API
    pub async fn get_health(&self, worker_id: &str) -> Option<WorkerStatus> {
        let states = self.health_states.read().await;
        states.get(worker_id).map(|h| h.status())
    }

    /// Get all health states.
    #[allow(dead_code)] // Will be used by status API
    pub async fn all_health_states(&self) -> Vec<(String, WorkerStatus)> {
        let states = self.health_states.read().await;
        states
            .iter()
            .map(|(id, h)| (id.clone(), h.status()))
            .collect()
    }
}

/// Check health of a single worker.
async fn check_worker_health(
    worker: &Arc<WorkerState>,
    config: &HealthConfig,
    ssh_pool: Option<&Arc<rch_common::SshPool>>,
) -> HealthCheckResult {
    let endpoint = worker.endpoint_snapshot().await;
    check_worker_health_for_endpoint(
        &endpoint.config,
        is_mock_transport(worker),
        config,
        ssh_pool,
    )
    .await
}

async fn check_worker_health_for_endpoint(
    worker_config: &rch_common::WorkerConfig,
    mock_enabled: bool,
    config: &HealthConfig,
    ssh_pool: Option<&Arc<rch_common::SshPool>>,
) -> HealthCheckResult {
    // One total wall-clock budget covers connection setup, authentication,
    // command execution and cleanup. A blackholed VPN/ProxyCommand cannot
    // multiply this budget across retries or pool lock waits.
    let timeout = config
        .check_timeout
        .min(rch_common::timing::MAX_CONTROL_TIMEOUT);
    let Some(deadline) = tokio::time::Instant::now().checked_add(timeout) else {
        return HealthCheckResult::transient_failure(
            "Health probe deadline exceeds the monotonic clock range".to_string(),
        );
    };
    if tokio::time::Instant::now() >= deadline {
        return HealthCheckResult::transient_failure(format!(
            "Health probe deadline exceeded after {:?}",
            timeout,
        ));
    }

    let connected = AtomicBool::new(false);
    match tokio::time::timeout_at(
        deadline,
        check_worker_health_once(
            worker_config,
            mock_enabled,
            timeout,
            deadline,
            ssh_pool,
            &connected,
        ),
    )
    .await
    {
        // Tokio polls the operation before its timer. A ready result can
        // therefore arrive after the deadline when the runtime was busy.
        Ok(result) if tokio::time::Instant::now() < deadline => result,
        _ if connected.load(Ordering::Acquire) => HealthCheckResult::command_failure(
            format!("Health command deadline exceeded after {:?}", timeout),
            true,
        ),
        _ => HealthCheckResult::transient_failure(format!(
            "Health probe deadline exceeded after {:?}",
            timeout,
        )),
    }
}

/// Prove only that the immutable historical endpoint can authenticate and run
/// a harmless command. This does not inspect storage, kill work, settle a
/// lease, close a scheduling circuit, or reopen a current worker's pools.
/// One total deadline and one owned foreground process group cover the local
/// client inspection, connection, command and cleanup; no pool is consulted.
pub(crate) async fn probe_owned_recovery_transport(
    config: &rch_common::WorkerConfig,
    timeout: Duration,
) -> bool {
    let timeout = timeout.min(rch_common::timing::MAX_CONTROL_TIMEOUT);
    let Some(deadline) = tokio::time::Instant::now().checked_add(timeout) else {
        return false;
    };
    probe_owned_recovery_transport_until(config, timeout, deadline).await
}

/// Historical recovery shares the cancellation caller's original deadline;
/// queued admission cannot create a fresh transport window afterward.
pub(crate) async fn probe_owned_recovery_transport_until(
    config: &rch_common::WorkerConfig,
    timeout: Duration,
    caller_deadline: tokio::time::Instant,
) -> bool {
    use rch_common::ssh::{OwnedProcessGroup, configure_oneshot_ssh, ssh_can_disable_background};
    use std::path::Path;
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;

    const COMMAND: &str = "echo RCH_TRANSPORT_READY_V1";
    const SENTINEL: &str = "RCH_TRANSPORT_READY_V1";
    const OUTPUT_LIMIT: u64 = 128;

    let timeout = timeout.min(rch_common::timing::MAX_CONTROL_TIMEOUT);
    let Some(deadline) = tokio::time::Instant::now().checked_add(timeout) else {
        return false;
    };
    let deadline = deadline.min(caller_deadline);
    if tokio::time::Instant::now() >= deadline {
        return false;
    }

    tokio::time::timeout_at(deadline, async {
        if mock::is_mock_enabled() {
            let mut client = MockSshClient::new(config.clone(), MockConfig::from_env());
            client.connect().await.ok()?;
            if tokio::time::Instant::now() >= deadline {
                return None;
            }
            let result = client.execute(COMMAND).await.ok()?;
            let _ = client.disconnect().await;
            return Some(result.success() && result.stdout.trim() == SENTINEL);
        }
        let foreground = ssh_can_disable_background(
            Path::new("ssh"),
            deadline.saturating_duration_since(tokio::time::Instant::now()),
        )
        .await
        .ok()?;
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        let mut command = tokio::process::Command::new("ssh");
        configure_oneshot_ssh(&mut command, foreground);
        command
            .args([
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-o",
            ])
            .arg(format!(
                "ConnectTimeout={}",
                rch_common::timing::ceil_seconds(
                    deadline.saturating_duration_since(tokio::time::Instant::now()),
                )
                .max(1)
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if !config.identity_file.is_empty() {
            let identity = shellexpand::tilde(&config.identity_file);
            command.arg("-i").arg(identity.as_ref());
            if let Some(options) = rch_common::ssh::identities_only_args(identity.as_ref()) {
                command.args(options);
            }
        }
        command
            .arg(format!("{}@{}", config.user, config.host))
            .arg(COMMAND);
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        let mut child = OwnedProcessGroup::spawn(&mut command).ok()?;
        let stdout = child.take_stdout()?;
        let mut output = Vec::new();
        stdout
            .take(OUTPUT_LIMIT + 1)
            .read_to_end(&mut output)
            .await
            .ok()?;
        // Drain before reaping so the leader pins the process-group identity
        // while timeout/administrative revocation may stop its descendants.
        let status = child.wait().await.ok()?;
        Some(
            status.success()
                && output.len() <= OUTPUT_LIMIT as usize
                && std::str::from_utf8(&output).is_ok_and(|output| output.trim() == SENTINEL),
        )
    })
    .await
    .ok()
    .flatten()
    .filter(|_| tokio::time::Instant::now() < deadline)
    .unwrap_or(false)
}

async fn check_worker_health_once(
    worker_config: &rch_common::WorkerConfig,
    mock_enabled: bool,
    timeout: Duration,
    deadline: tokio::time::Instant,
    ssh_pool: Option<&Arc<rch_common::SshPool>>,
    connected: &AtomicBool,
) -> HealthCheckResult {
    let start = Instant::now();

    // Debug: log mock mode status and env var
    let mock_env = std::env::var("RCH_MOCK_SSH").unwrap_or_default();

    debug!(
        "Health check for {}: mock_enabled={}, RCH_MOCK_SSH='{}', host='{}'",
        worker_config.id, mock_enabled, mock_env, worker_config.host
    );

    if tokio::time::Instant::now() >= deadline {
        return HealthCheckResult::transient_failure(format!(
            "Health probe deadline exceeded after {:?}",
            timeout,
        ));
    }
    if mock_enabled {
        let mut client = MockSshClient::new(worker_config.clone(), MockConfig::from_env());
        match client.connect().await {
            Ok(()) => {
                connected.store(true, Ordering::Release);
                if tokio::time::Instant::now() >= deadline {
                    return HealthCheckResult::command_failure(
                        format!("Health command deadline exceeded after {:?}", timeout),
                        true,
                    );
                }
                match client.execute("echo health_check").await {
                    Ok(result) => {
                        let duration = start.elapsed();
                        let _ = client.disconnect().await;
                        if result.success() && result.stdout.trim().eq("health_check") {
                            return HealthCheckResult::success(duration_millis_u64(duration));
                        }
                        return HealthCheckResult::command_failure(
                            format!(
                                "Unexpected response: exit={}, stdout={}",
                                result.exit_code,
                                result.stdout.trim()
                            ),
                            false,
                        );
                    }
                    Err(e) => {
                        let _ = client.disconnect().await;
                        return HealthCheckResult::command_failure(
                            format!("Command failed: {}", e),
                            false,
                        );
                    }
                }
            }
            Err(e) => return HealthCheckResult::failure(format!("Connection failed: {}", e)),
        }
    }

    // Create SSH connection with timeout
    let ssh_options = SshOptions {
        connect_timeout: timeout,
        command_timeout: timeout,
        control_master: false, // Don't use control master for health checks
        ..Default::default()
    };

    // Failure thresholds count actual attempts; retrying inside one heartbeat
    // multiplied idle dials and hid them from the circuit's counter (#128).
    match probe_health_once(worker_config, ssh_options, ssh_pool, connected, deadline).await {
        Ok(()) => HealthCheckResult::success(duration_millis_u64(start.elapsed())),
        // "Connected, but the command never completed" is command-class
        // evidence regardless of whether the transport error text looks
        // retryable: three consecutive command-stage timeouts over an
        // established session is the signature of a host that cannot fork,
        // not of a network blip. See `HealthCheckResult::command_failure`.
        Err(err) => HealthCheckResult::from_probe_error(err),
    }
}

/// Which stage of a health probe failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeStage {
    /// The SSH session could not be established (connect/auth/resolution).
    Connect,
    /// The session was established but the probe command did not complete
    /// successfully (timed out, wait failed, or ran with the wrong output).
    Command,
}

/// Classified failure from a single health-probe attempt.
struct HealthProbeError {
    message: String,
    retryable: bool,
    stage: ProbeStage,
    registry_storage_pressure: Option<RegistryStoragePressure>,
}

/// Raise or clear a worker's circuit-open alert from the circuit state a
/// probe ended with.
///
/// The alert is raised when this probe opened the circuit. It is cleared
/// whenever the circuit is no longer open, whatever it was when the probe
/// started (bd-3ogaz, GH #163): the authoritative circuit also leaves `Open`
/// outside this loop (the cooldown moves it to half-open on its own, and a
/// successful build closes it), so waiting to see `Open` -> not `Open` here
/// left "Circuit opened" on `rch status` for a worker that was healthy and
/// being selected. Clearing is idempotent.
fn notify_circuit_alert(
    alert_mgr: &AlertManager,
    worker_id: &str,
    previous: CircuitState,
    new: CircuitState,
) {
    if new == CircuitState::Open {
        if previous != CircuitState::Open {
            alert_mgr.handle_circuit_open(worker_id);
        }
    } else {
        // Marks the alert cleared so UIs grey it out and evict it after the
        // retention window.
        alert_mgr.handle_circuit_closed(worker_id);
    }
}

async fn record_probe_circuit_outcome(
    worker: &WorkerState,
    result: &HealthCheckResult,
    config: &HealthConfig,
) -> (CircuitState, CircuitState) {
    if registry_health::is_degraded(result) || result.registry_storage_pressure.is_some() {
        // A complete storage refusal proves the control command ran; it is
        // not fork exhaustion or a hung transport. Keep placement excluded by
        // status_after_probe, but let disk recovery reach the worker before
        // every heartbeat poisons the circuit that recovery must respect.
        // Existing open/half-open cooldown and unrelated command debt remain.
        worker
            .record_health_check(true, false, &config.circuit)
            .await
    } else if result.command_failure || result.healthy {
        worker
            .record_command_outcome(result.healthy, &config.circuit)
            .await
    } else {
        worker
            .record_health_check(result.healthy, result.transient, &config.circuit)
            .await
    }
}

fn require_health_probe_time(
    deadline: tokio::time::Instant,
    stage: ProbeStage,
) -> Result<(), HealthProbeError> {
    if tokio::time::Instant::now() >= deadline {
        return Err(HealthProbeError {
            message: match stage {
                ProbeStage::Connect => "Health probe deadline exceeded before connection",
                ProbeStage::Command => "Health command deadline exceeded before execution",
            }
            .to_owned(),
            retryable: true,
            stage,
            registry_storage_pressure: None,
        });
    }
    Ok(())
}

/// Classify a pooled-transport error by stage. The pool multiplexes over a
/// warm ControlMaster, so a connection-level fault surfaces as a retryable
/// transport error that is NOT a command timeout (stale control socket,
/// connection refused/reset, resolution); anything else — including a
/// "timed out" on the established master — means the session was up and the
/// command did not finish.
fn pooled_error_stage(message: &str, retryable: bool) -> ProbeStage {
    let lower = message.to_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") || lower.contains("command") {
        // A timeout on the established master, or a spawned command that
        // could not be waited on, is a command that did not complete.
        ProbeStage::Command
    } else if retryable {
        // Stale control socket, reset/refused connection, resolution blip.
        ProbeStage::Connect
    } else {
        // Non-retryable and not command-shaped: auth / host-key / key-file
        // problems, all of which prevent a session from being established.
        ProbeStage::Connect
    }
}

/// Perform ONE health-probe attempt (connect + source-registry storage probe) against a
/// worker over a throwaway SSH session. Returns `Ok(())` on the expected
/// sentinel, or a classified [`HealthProbeError`] otherwise. The retry policy
/// lives in the caller ([`check_worker_health`]).
async fn probe_health_once(
    worker_config: &rch_common::WorkerConfig,
    ssh_options: SshOptions,
    ssh_pool: Option<&Arc<rch_common::SshPool>>,
    connected: &AtomicBool,
    deadline: tokio::time::Instant,
) -> Result<(), HealthProbeError> {
    let command = registry_health::command();
    require_health_probe_time(deadline, ProbeStage::Connect)?;
    let command_timeout = ssh_options.command_timeout;
    // Keep connection evidence separate from the command boundary. A client
    // lock that becomes available after the deadline cannot start new work.
    if let Some(pool) = ssh_pool {
        let client = pool
            .get_or_connect_until(worker_config, deadline)
            .await
            .map_err(|e| HealthProbeError {
                retryable: is_retryable_transport_error(&e),
                message: format!("Health connection failed: {e}"),
                stage: ProbeStage::Connect,
                registry_storage_pressure: None,
            })?;
        connected.store(true, Ordering::Release);
        require_health_probe_time(deadline, ProbeStage::Command)?;
        let client = client.read().await;
        require_health_probe_time(deadline, ProbeStage::Command)?;
        return match client
            .execute_with_timeout_until(&command, command_timeout, deadline)
            .await
        {
            Ok(result) => classify_health_output(&result),
            Err(e) => {
                let retryable = is_retryable_transport_error(&e);
                let message = format!("Health probe failed: {}", e);
                let stage = if rch_common::ssh::is_connection_error(&e) {
                    ProbeStage::Connect
                } else {
                    pooled_error_stage(&message, retryable)
                };
                Err(HealthProbeError {
                    message,
                    retryable,
                    stage,
                    registry_storage_pressure: None,
                })
            }
        };
    }

    let mut client = SshClient::new(worker_config.clone(), ssh_options);
    require_health_probe_time(deadline, ProbeStage::Connect)?;

    match client.connect_until(deadline).await {
        Ok(()) => {
            connected.store(true, Ordering::Release);
            require_health_probe_time(deadline, ProbeStage::Command)?;
            match client
                .execute_with_timeout_until(&command, command_timeout, deadline)
                .await
            {
                Ok(result) => {
                    let _ = client.disconnect().await;
                    classify_health_output(&result)
                }
                Err(e) => {
                    let _ = client.disconnect().await;
                    let retryable = is_retryable_transport_error(&e);
                    let stage = if rch_common::ssh::is_connection_error(&e) {
                        ProbeStage::Connect
                    } else {
                        ProbeStage::Command
                    };
                    Err(HealthProbeError {
                        message: format!("Command failed: {}", e),
                        retryable,
                        stage,
                        registry_storage_pressure: None,
                    })
                }
            }
        }
        Err(e) => {
            let retryable = is_retryable_transport_error(&e);
            Err(HealthProbeError {
                message: format!("Connection failed: {}", e),
                retryable,
                stage: ProbeStage::Connect,
                registry_storage_pressure: None,
            })
        }
    }
}

/// Classify the storage probe, preserving explicit refusal evidence even when
/// diagnostic output must be truncated for display.
fn classify_health_output(result: &rch_common::CommandResult) -> Result<(), HealthProbeError> {
    registry_health::classify_output(result)
}

/// Perform a one-time health check on a worker.
#[allow(dead_code)] // Will be used by workers probe command
pub async fn probe_worker(worker: &WorkerState) -> HealthCheckResult {
    let config = HealthConfig::default().with_timing_scale(rch_common::timing::configured());
    let Some(mut permit) = worker
        .health_probe_permit(config.check_interval, &config.circuit)
        .await
    else {
        return HealthCheckResult::failure(
            "Worker probe suppressed by lifecycle or recovery cadence".into(),
        );
    };
    let endpoint = permit.endpoint.clone();
    permit
        .network
        .run(check_worker_health_for_endpoint(
            &endpoint.config,
            is_mock_transport(worker),
            &config,
            None,
        ))
        .await
        .unwrap_or_else(|| {
            HealthCheckResult::failure("Worker probe cancelled by lifecycle change".into())
        })
}

/// The ` --tool-probe '<json>'` suffix for a worker's declared tool probes, or
/// an empty string when it declares none.
///
/// The JSON is single-quoted for the remote shell with embedded quotes escaped
/// the POSIX way. Names and argv reaching here were validated at config load,
/// but the quoting is unconditional: this string is interpolated into a remote
/// command, and "the validator upstream would have caught it" is not a property
/// this function should depend on.
fn capability_tool_argument(tools: &[rch_common::types::WorkerToolProbe]) -> String {
    if tools.is_empty() {
        return String::new();
    }
    let Ok(json) = serde_json::to_string(tools) else {
        return String::new();
    };
    format!(" --tool-probe '{}'", json.replace('\'', "'\\''"))
}

/// The worker-side `rch-wkr capabilities` call.
///
/// Many workers have two copies of `rch-wkr`. This asks the one that builds
/// run, not the first one on `PATH`: a feature that only the other copy has
/// must not be promised to a build (bd-vc7ab).
fn capability_probe_command(arguments: &str) -> String {
    format!(
        "{}\nrch_wkr_locate || {{ printf '%s\\n' 'RCH_WKR_MISSING: rch-wkr not found' >&2; exit 127; }}\nexec \"$RCH_WKR\" capabilities{arguments}",
        rch_common::wkr_locate::WKR_LOCATE_SHELL
    )
}

/// Probe worker capabilities (Bun, Node, Rust versions).
///
/// Runs `rch-wkr capabilities` on the worker and parses the JSON output.
/// Returns None if probing fails or another caller is already probing this worker.
/// Callers retain their existing snapshot; overlapping requests do not spawn SSH.
pub async fn probe_worker_capabilities(
    worker: &Arc<WorkerState>,
    timeout: Duration,
    ssh_pool: Option<&Arc<rch_common::SshPool>>,
) -> Option<rch_common::WorkerCapabilities> {
    probe_worker_capabilities_with(
        worker,
        timeout,
        ssh_pool,
        ToolchainVerdictRevocation::Always,
        false,
    )
    .await
}

/// The capability refresh that follows every successful heartbeat. It repeats
/// every `check_interval`, so only a changed rustc/rustup inventory revokes
/// concrete-toolchain verdicts. Revoking on every heartbeat made nearly every
/// selection re-run those preflights over SSH, serially per candidate, inside
/// its <10ms budget (bd-vw8ld).
pub(crate) async fn refresh_capabilities_after_heartbeat(
    worker: &Arc<WorkerState>,
    timeout: Duration,
    ssh_pool: Option<&Arc<rch_common::SshPool>>,
) -> Option<rch_common::WorkerCapabilities> {
    probe_worker_capabilities_with(
        worker,
        timeout,
        ssh_pool,
        ToolchainVerdictRevocation::OnInventoryChange,
        false,
    )
    .await
}

/// Refresh disk-capacity and capability facts in the background after a build
/// release, cancellation, or prelaunch disk refusal fences the previous sample
/// (bd-yeb9u). Waits for any older in-flight probe to finish before stamping
/// `started_at`, and preserves concrete-toolchain verdicts unless the worker's
/// rustc/rustup inventory changed.
pub(crate) async fn refresh_capabilities_after_disk_event(
    worker: &Arc<WorkerState>,
    timeout: Duration,
    ssh_pool: Option<&Arc<rch_common::SshPool>>,
) -> Option<rch_common::WorkerCapabilities> {
    probe_worker_capabilities_with(
        worker,
        timeout,
        ssh_pool,
        ToolchainVerdictRevocation::OnInventoryChange,
        true,
    )
    .await
}

/// Trigger a coalesced, non-blocking background capability/disk-capacity
/// refresh for `worker` (bd-yeb9u).
///
/// Only runs when a shared `ssh_pool` is configured (pool-less unit tests never
/// spawn throwaway SSH sessions). Multiple completions on the same worker share
/// a single runner task so `started_at` is guaranteed strictly after the latest
/// completion without spawning overlapping SSH probes.
pub(crate) fn spawn_background_disk_capacity_refresh(
    worker: Arc<WorkerState>,
    ssh_pool: Option<Arc<rch_common::SshPool>>,
) {
    let Some(ssh_pool) = ssh_pool else {
        return;
    };
    worker.request_disk_capacity_refresh();
    let Some(mut runner_guard) = worker.try_claim_disk_refresh_runner() else {
        return;
    };
    tokio::spawn(async move {
        loop {
            while worker.take_disk_capacity_refresh_pending() {
                if worker.is_disabled().await || worker.lifecycle().await.bypass_cause.is_some() {
                    worker.clear_disk_capacity_refresh_pending();
                    return;
                }
                let _ = refresh_capabilities_after_disk_event(
                    &worker,
                    scale_duration(CAPABILITY_PROBE_TIMEOUT),
                    Some(&ssh_pool),
                )
                .await;
            }
            if !runner_guard.release_or_reacquire() {
                break;
            }
        }
    });
}

/// [`probe_worker_capabilities`] with an explicit effect on cached
/// concrete-toolchain verdicts.
async fn probe_worker_capabilities_with(
    worker: &Arc<WorkerState>,
    timeout: Duration,
    ssh_pool: Option<&Arc<rch_common::SshPool>>,
    toolchain_verdicts: ToolchainVerdictRevocation,
    wait_for_in_flight: bool,
) -> Option<rch_common::WorkerCapabilities> {
    let timeout = timeout.min(rch_common::timing::MAX_CONTROL_TIMEOUT);
    if timeout.is_zero() {
        return None;
    }
    // Preserve the existing per-phase connect/command allowance, with one
    // fixed second for local disconnect. The entire operation, including
    // publication, remains bounded even when a caller supplies Duration::MAX.
    let budget = timeout
        .saturating_mul(2)
        .saturating_add(Duration::from_secs(1))
        .min(rch_common::timing::MAX_CONTROL_TIMEOUT);
    let deadline = tokio::time::Instant::now().checked_add(budget)?;
    probe_worker_capabilities_until_with(
        worker,
        timeout,
        ssh_pool,
        deadline,
        toolchain_verdicts,
        wait_for_in_flight,
    )
    .await
}

/// Probe and publish within the caller's original response deadline. This is
/// shared with the on-demand refresh, whose total allowance can be shorter than
/// the background probe's separate connect and command budgets.
pub(crate) async fn probe_worker_capabilities_until(
    worker: &Arc<WorkerState>,
    timeout: Duration,
    ssh_pool: Option<&Arc<rch_common::SshPool>>,
    deadline: tokio::time::Instant,
) -> Option<rch_common::WorkerCapabilities> {
    probe_worker_capabilities_until_with(
        worker,
        timeout,
        ssh_pool,
        deadline,
        ToolchainVerdictRevocation::Always,
        false,
    )
    .await
}

async fn probe_worker_capabilities_until_with(
    worker: &Arc<WorkerState>,
    timeout: Duration,
    ssh_pool: Option<&Arc<rch_common::SshPool>>,
    deadline: tokio::time::Instant,
    toolchain_verdicts: ToolchainVerdictRevocation,
    wait_for_in_flight: bool,
) -> Option<rch_common::WorkerCapabilities> {
    let timeout = timeout.min(rch_common::timing::MAX_CONTROL_TIMEOUT);
    let now = tokio::time::Instant::now();
    let maximum_deadline = now.checked_add(rch_common::timing::MAX_CONTROL_TIMEOUT)?;
    let deadline = deadline.min(maximum_deadline);
    if timeout.is_zero() || now >= deadline {
        return None;
    }
    let probe = async {
        let mut permit = worker.background_probe().await?;
        permit
            .run(probe_worker_capabilities_allowed(
                worker,
                timeout,
                ssh_pool,
                deadline,
                toolchain_verdicts,
                wait_for_in_flight,
            ))
            .await
            .flatten()
    };
    let capabilities = tokio::time::timeout_at(deadline, probe)
        .await
        .ok()
        .flatten();
    // A ready future can win Tokio's timeout race after an executor stall.
    // Publication checks this same deadline while holding its destination locks.
    if tokio::time::Instant::now() >= deadline {
        None
    } else {
        capabilities
    }
}

async fn probe_worker_capabilities_allowed(
    worker: &Arc<WorkerState>,
    timeout: Duration,
    ssh_pool: Option<&Arc<rch_common::SshPool>>,
    deadline: tokio::time::Instant,
    toolchain_verdicts: ToolchainVerdictRevocation,
    wait_for_in_flight: bool,
) -> Option<rch_common::WorkerCapabilities> {
    use rch_common::{SshClient, SshOptions, WorkerCapabilities};

    let _probe_guard = if wait_for_in_flight {
        worker.lock_capability_probe_until(deadline).await?
    } else {
        let Some(guard) = worker.try_capability_probe() else {
            debug!("Skipping capability refresh: another probe is already running for this worker");
            return None;
        };
        guard
    };
    let context = worker
        .capability_probe_context()
        .await
        .with_deadline(deadline)
        .with_toolchain_verdicts(toolchain_verdicts);
    let worker_config = &context.config;
    if tokio::time::Instant::now() >= deadline {
        return None;
    }
    let staging_argument = match capability_staging_argument(worker_config) {
        Ok(argument) => argument,
        Err(error) => {
            warn!(worker = %worker_config.id, "Invalid staging capacity probe root: {error}");
            return None;
        }
    };

    if is_mock_transport(worker) {
        debug!(
            "Worker {} capabilities probe: mock mode, returning mock capabilities",
            worker_config.id
        );
        // Mock SSH models a Rust worker with make and a finite build volume.
        // Publish through the same freshness and generation checks as SSH.
        let capabilities = WorkerCapabilities {
            build_disk_free_gb: Some(1024.0),
            build_disk_total_gb: Some(2048.0),
            staging_disk: worker_config.remote_base.as_ref().map(|root| {
                rch_common::types::StagingDiskProbe {
                    root: rch_common::types::validate_worker_remote_base(root, None)
                        .unwrap_or_else(|_| root.clone()),
                    free_gb: Some(1024.0),
                    total_gb: Some(2048.0),
                }
            }),
            native_tools: rch_common::types::NativeToolCapabilities {
                present: vec!["make".into()],
                ..Default::default()
            },
            ..WorkerCapabilities::mock_with_rust()
        };
        return worker
            .publish_capabilities(context, capabilities.clone())
            .await
            .then_some(capabilities);
    }

    let ssh_options = SshOptions {
        connect_timeout: timeout,
        command_timeout: timeout,
        control_master: false,
        ..Default::default()
    };

    // Optional arguments are sent only for configured tools or a staging
    // override. Older binaries reject unsupported flags; they cannot qualify
    // the new requirement until a successful probe supplies the evidence.
    let tool_argument = capability_tool_argument(&worker_config.tools);
    let cmd = capability_probe_command(&format!("{tool_argument}{staging_argument}"));
    let cmd = cmd.as_str();

    // Pooled path: run over the warm shared ControlMaster.
    if let Some(pool) = ssh_pool {
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        match pool
            .run_with_timeout_until(worker_config, cmd, timeout, deadline)
            .await
        {
            Ok(result) => {
                if result.success() {
                    match serde_json::from_str::<WorkerCapabilities>(&result.stdout) {
                        Ok(capabilities) => {
                            debug!(
                                "Worker {} capabilities: rustc={:?}, bun={:?}, node={:?}",
                                worker_config.id,
                                capabilities.rustc_version,
                                capabilities.bun_version,
                                capabilities.node_version
                            );
                            return worker
                                .publish_capabilities(context, capabilities.clone())
                                .await
                                .then_some(capabilities);
                        }
                        Err(e) => {
                            debug!(
                                "Worker {} capabilities JSON parse failed: {} (output: {})",
                                worker_config.id,
                                e,
                                result.stdout.trim()
                            );
                        }
                    }
                } else {
                    debug!(
                        "Worker {} capabilities probe failed (rch-wkr may not be installed): exit={}",
                        worker_config.id, result.exit_code
                    );
                }
            }
            Err(e) => {
                debug!(
                    "Worker {} capabilities probe (pooled) failed: {}",
                    worker_config.id, e
                );
            }
        }
        return None;
    }

    let mut client = SshClient::new(worker_config.clone(), ssh_options);
    if tokio::time::Instant::now() >= deadline {
        return None;
    }

    match client.connect_until(deadline).await {
        Ok(()) => {
            if tokio::time::Instant::now() >= deadline {
                return None;
            }
            match client
                .execute_with_timeout_until(cmd, timeout, deadline)
                .await
            {
                Ok(result) => {
                    let _ = client.disconnect().await;

                    if result.success() {
                        // Parse JSON output
                        match serde_json::from_str::<WorkerCapabilities>(&result.stdout) {
                            Ok(capabilities) => {
                                debug!(
                                    "Worker {} capabilities: rustc={:?}, bun={:?}, node={:?}",
                                    worker_config.id,
                                    capabilities.rustc_version,
                                    capabilities.bun_version,
                                    capabilities.node_version
                                );
                                return worker
                                    .publish_capabilities(context, capabilities.clone())
                                    .await
                                    .then_some(capabilities);
                            }
                            Err(e) => {
                                debug!(
                                    "Worker {} capabilities JSON parse failed: {} (output: {})",
                                    worker_config.id,
                                    e,
                                    result.stdout.trim()
                                );
                            }
                        }
                    } else {
                        // rch-wkr might not be installed yet, that's OK
                        debug!(
                            "Worker {} capabilities probe failed (rch-wkr may not be installed): exit={}",
                            worker_config.id, result.exit_code
                        );
                    }
                }
                Err(e) => {
                    let _ = client.disconnect().await;
                    debug!(
                        "Worker {} capabilities probe command failed: {}",
                        worker_config.id, e
                    );
                }
            }
        }
        Err(e) => {
            debug!(
                "Worker {} capabilities probe connection failed: {}",
                worker_config.id, e
            );
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use rch_common::mock::{
        clear_mock_overrides, set_mock_enabled_override, set_mock_ssh_config_override,
    };
    use rch_common::test_guard;
    use rch_common::{WorkerConfig, WorkerId};
    use std::sync::OnceLock;

    #[test]
    fn capability_tool_argument_is_absent_without_declarations_and_quoted_with_them() {
        let _guard = test_guard!();
        // THE compatibility property: for a worker that declares no tools,
        // `rch-wkr` receives the arguments older deployments have always sent,
        // so shipping this feature cannot break capability probing on a fleet
        // that has not been redeployed.
        assert_eq!(capability_tool_argument(&[]), "");

        let tools = vec![rch_common::types::WorkerToolProbe {
            name: "clang".to_string(),
            command: vec!["clang".to_string(), "--version".to_string()],
        }];
        let argument = capability_tool_argument(&tools);
        assert!(argument.starts_with(" --tool-probe '"), "{argument}");
        assert!(argument.ends_with('\''), "{argument}");
        assert!(argument.contains(r#""name":"clang""#), "{argument}");

        // The payload is interpolated into a REMOTE shell command, so a single
        // quote inside it must not be able to end the quoted argument. (Config
        // load rejects such names, but this function does not depend on an
        // upstream validator having run.)
        let tricky = vec![rch_common::types::WorkerToolProbe {
            name: "t".to_string(),
            command: vec!["sh".to_string(), "it's".to_string()],
        }];
        let argument = capability_tool_argument(&tricky);
        assert!(!argument.contains("it's"), "raw quote survived: {argument}");
        assert!(argument.contains(r"'\''"), "{argument}");
    }

    /// Nine of eleven Linux workers had two copies on 2026-12-23. The probe
    /// asked the one on `PATH`, and builds ran the other.
    #[test]
    #[cfg(unix)]
    fn capability_probe_asks_the_copy_that_builds_run() {
        use std::os::unix::fs::PermissionsExt as _;
        let _guard = test_guard!();
        let root = tempfile::tempdir().unwrap();
        let copy = |name: &str| {
            let path = root.path().join(name).join("rch-wkr");
            std::fs::create_dir(path.parent().unwrap()).unwrap();
            std::fs::write(&path, format!("#!/bin/sh\necho {name} \"$@\"\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        let on_path = copy("on-path");
        let for_builds = copy("for-builds");
        let path = format!(
            "{}:/usr/bin:/bin",
            on_path.parent().unwrap().to_str().unwrap()
        );
        let probe = |builds_run: &std::path::Path| {
            std::process::Command::new("sh")
                .args(["-c", &capability_probe_command(" --tool-probe 'a b'")])
                .env("PATH", &path)
                .env("RCH_WKR_BIN", builds_run)
                .output()
                .unwrap()
        };
        let output = probe(&for_builds);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            "for-builds capabilities --tool-probe a b\n"
        );
        // A copy that no build would run must not answer in its place.
        let output = probe(&root.path().join("missing"));
        assert_eq!(output.status.code(), Some(127), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
    }

    #[test]
    #[cfg(unix)]
    fn capability_staging_argument_preserves_legacy_and_quotes_literal_worker_path() {
        let mut config = WorkerConfig {
            id: WorkerId::new("staging-probe"),
            host: "localhost".into(),
            user: "worker".into(),
            identity_file: "/unused/key".into(),
            total_slots: 4,
            priority: 1,
            tags: Vec::new(),
            tools: Vec::new(),
            remote_base: None,
        };
        assert_eq!(capability_staging_argument(&config).unwrap(), "");
        let root = "/Volumes/Build Disk/$HOME/$(printf wrong)/'quoted";
        config.remote_base = Some(format!("{root}///"));
        let argument = capability_staging_argument(&config).unwrap();
        let output = std::process::Command::new("sh")
            .args([
                "-c",
                &format!("set --{argument}; printf '%s\\n' \"$#\" \"$1\" \"$2\""),
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!("2\n--staging-root\n{root}\n")
        );
        config.tags = vec!["os:windows".into()];
        assert!(capability_staging_argument(&config).is_err());
        config.tags.clear();
        config.remote_base = Some("/".into());
        assert!(capability_staging_argument(&config).is_err());
    }

    #[test]
    fn test_duration_millis_u64_saturates() {
        let _guard = test_guard!();
        assert_eq!(duration_millis_u64(Duration::from_secs(u64::MAX)), u64::MAX);
    }

    fn test_lock() -> &'static Mutex<()> {
        static ENV_MUTEX: OnceLock<Mutex<()>> = OnceLock::new();
        ENV_MUTEX.get_or_init(|| Mutex::new(()))
    }

    struct MockOverrideGuard;

    impl MockOverrideGuard {
        fn set_failure() -> Self {
            set_mock_enabled_override(Some(true));
            set_mock_ssh_config_override(Some(MockConfig::connection_failure()));
            Self
        }
    }

    impl Drop for MockOverrideGuard {
        fn drop(&mut self) {
            clear_mock_overrides();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn offline_worker_first_success_restores_real_health_and_admission() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard::set_failure();
        let pool = WorkerPool::new().with_connection_monitoring();
        let id = WorkerId::new("offline-worker-first-recovery");
        pool.add_worker(WorkerConfig {
            id: id.clone(),
            total_slots: 4,
            ..Default::default()
        })
        .await;
        let worker = pool.get(&id).await.unwrap();
        let monitor = HealthMonitor::new(
            pool,
            HealthConfig {
                circuit: CircuitBreakerConfig {
                    failure_threshold: 1,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let handle = monitor.start();
        tokio::time::timeout(Duration::from_secs(1), async {
            while !worker.transport_is_down().await {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(worker.status().await, WorkerStatus::Unreachable);
        assert_eq!(worker.circuit_state().await, Some(CircuitState::Open));
        assert!(worker.probe_times().last_probe_unix_ms.is_some());
        assert!(worker.probe_times().last_success_unix_ms.is_none());
        assert!(!worker.reserve_slots(1).await);
        let attempts = || {
            mock::global_ssh_invocations_snapshot()
                .iter()
                .filter(|call| call.worker_id == id && call.phase == mock::Phase::Connect)
                .count()
        };
        assert_eq!(attempts(), 1);

        set_mock_ssh_config_override(Some(MockConfig::success().with_stdout("health_check")));
        tokio::time::advance(Duration::from_secs(299)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            attempts(),
            1,
            "normal heartbeat must not bypass slow recovery"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::timeout(Duration::from_secs(1), async {
            while worker.status().await != WorkerStatus::Healthy {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            attempts(),
            2,
            "the first successful recovery probe is sufficient"
        );
        let observed = worker.probe_times();
        assert!(observed.last_success_unix_ms.is_some());
        assert_eq!(observed.last_success_unix_ms, observed.last_probe_unix_ms);
        assert_eq!(worker.circuit_state().await, Some(CircuitState::Closed));
        assert!(worker.reserve_slots(1).await);
        worker.release_slots(1).await;
        monitor.stop().await;
        handle.await.unwrap();
    }

    /// A short loss of the dispatcher's own network takes every worker down
    /// at once. The first worker that connects again ends the wait of all.
    #[tokio::test(start_paused = true)]
    async fn workers_lost_together_are_probed_as_soon_as_one_connects_again() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard::set_failure();
        let pool = WorkerPool::new().with_connection_monitoring();
        let monitor = HealthMonitor::new(
            pool.clone(),
            HealthConfig {
                circuit: CircuitBreakerConfig {
                    failure_threshold: 1,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let add = async |name: String| {
            let id = WorkerId::new(name);
            pool.add_worker(WorkerConfig {
                id: id.clone(),
                total_slots: 4,
                ..Default::default()
            })
            .await;
            let worker = pool.get(&id).await.unwrap();
            (id, worker)
        };
        let attempts = |id: &WorkerId| {
            mock::global_ssh_invocations_snapshot()
                .iter()
                .filter(|call| call.worker_id == *id && call.phase == mock::Phase::Connect)
                .count()
        };

        // This one has been offline for two minutes when the network drops.
        let (offline_id, offline) = add("offline-before-the-outage".into()).await;
        let handle = monitor.start();
        yield_health_probe_tasks().await;
        assert!(offline.transport_is_down().await);
        tokio::time::advance(Duration::from_secs(120)).await;
        let mut lost = Vec::new();
        for n in 0..16 {
            lost.push(add(format!("lost-together-{n}")).await);
        }
        pool.notify_endpoint_change();
        tokio::time::timeout(Duration::from_secs(1), async {
            for (_, worker) in &lost {
                while !worker.transport_is_down().await {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
        })
        .await
        .unwrap();

        // The network is back after a minute, but nobody asks before the
        // interval of five minutes is over.
        set_mock_ssh_config_override(Some(MockConfig::success().with_stdout("health_check")));
        tokio::time::advance(Duration::from_secs(60)).await;
        yield_health_probe_tasks().await;
        assert!(lost.iter().all(|(id, _)| attempts(id) == 1));

        // A finished build on the first worker asks for its health.
        let ((_, first), others) = lost.split_first().unwrap();
        assert!(
            first
                .request_probe_after_settlement(
                    &first.endpoint_snapshot().await,
                    tokio::time::Instant::now() + Duration::from_secs(1),
                    || false,
                )
                .await
        );
        pool.notify_endpoint_change();
        let mut most_running = 0;
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let mut healthy = 0;
                for (_, worker) in others {
                    healthy += usize::from(worker.status().await == WorkerStatus::Healthy);
                }
                let started: usize = others.iter().map(|(id, _)| attempts(id) - 1).sum();
                most_running = most_running.max(started - healthy);
                if healthy == others.len() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the others must not sit out the recovery interval");
        assert_eq!(first.status().await, WorkerStatus::Healthy);
        assert!(lost.iter().all(|(id, _)| attempts(id) == 2));
        assert!(
            (1..=12).contains(&most_running),
            "the limit for recovery probes must hold, but {most_running} ran at once"
        );
        assert_eq!(
            attempts(&offline_id),
            1,
            "a worker from another outage keeps its interval"
        );
        assert!(offline.transport_is_down().await);
        monitor.stop().await;
        handle.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn unreachable_worker_without_health_failures_recovers_on_next_heartbeat() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard;
        set_mock_enabled_override(Some(true));
        let mut healthy = MockConfig::success().with_stdout("health_check");
        healthy.execution_delay_ms = 1;
        set_mock_ssh_config_override(Some(healthy));

        let pool = WorkerPool::new().with_connection_monitoring();
        let id = WorkerId::new("unreachable-without-health-failures");
        pool.add_worker(WorkerConfig {
            id: id.clone(),
            total_slots: 4,
            ..Default::default()
        })
        .await;
        let worker = pool.get(&id).await.unwrap();
        let heartbeat = Duration::from_secs(30);
        let monitor = HealthMonitor::new(
            pool,
            HealthConfig {
                check_interval: heartbeat,
                ..Default::default()
            },
        );
        let handle = monitor.start();
        tokio::time::timeout(Duration::from_secs(1), async {
            while monitor.get_health(id.as_str()).await != Some(WorkerStatus::Healthy) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the initial heartbeat must establish worker health");
        yield_health_probe_tasks().await;

        // Issue #152: a DOWN transition need not have a counted health
        // failure. Ordinary Unreachable eligibility must still be rechecked.
        worker.apply_health_status(WorkerStatus::Unreachable).await;
        assert_eq!(worker.status().await, WorkerStatus::Unreachable);
        assert_eq!(
            worker.lifecycle().await.admin,
            crate::workers::AdminIntent::Active
        );
        let circuit = worker.circuit_stats().await;
        assert_eq!(circuit.state(), CircuitState::Closed);
        assert_eq!(circuit.consecutive_failures(), 0);
        assert_eq!(circuit.consecutive_command_failures(), 0);
        assert!(!worker.transport_is_down().await);
        assert!(!worker.reserve_slots(1).await);
        let attempts = || {
            mock::global_ssh_invocations_snapshot()
                .iter()
                .filter(|call| call.worker_id == id && call.phase == mock::Phase::Connect)
                .count()
        };
        assert_eq!(attempts(), 1);

        tokio::time::advance(heartbeat - Duration::from_secs(1)).await;
        yield_health_probe_tasks().await;
        assert_eq!(
            attempts(),
            1,
            "the normal heartbeat cadence must be retained"
        );
        assert_eq!(worker.status().await, WorkerStatus::Unreachable);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::timeout(Duration::from_secs(1), async {
            while worker.status().await != WorkerStatus::Healthy {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the next heartbeat must restore plain unreachable eligibility without enable");
        assert_eq!(attempts(), 2, "recovery must use a fresh health probe");
        let circuit = worker.circuit_stats().await;
        assert_eq!(circuit.consecutive_failures(), 0);
        assert_eq!(circuit.consecutive_command_failures(), 0);
        assert!(worker.lifecycle().await.is_schedulable());
        assert!(worker.reserve_slots(1).await);
        worker.release_slots(1).await;
        monitor.stop().await;
        handle.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn offline_worker_extreme_intervals_do_not_overflow_into_reconnects() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard::set_failure();
        for long_cooldown in [false, true] {
            let pool = WorkerPool::new().with_connection_monitoring();
            let id = WorkerId::new(format!("offline-worker-extreme-{long_cooldown}"));
            pool.add_worker(WorkerConfig {
                id: id.clone(),
                ..Default::default()
            })
            .await;
            let worker = pool.get(&id).await.unwrap();
            let monitor = HealthMonitor::new(
                pool,
                HealthConfig {
                    circuit: CircuitBreakerConfig {
                        failure_threshold: 1,
                        recovery_probe_interval_secs: if long_cooldown { 300 } else { u64::MAX },
                        open_cooldown_secs: if long_cooldown { u64::MAX } else { 30 },
                        ..Default::default()
                    },
                    ..Default::default()
                },
            );
            let handle = monitor.start();
            tokio::time::timeout(Duration::from_secs(1), async {
                while !worker.transport_is_down().await {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .unwrap();
            tokio::time::advance(Duration::from_secs(86_400)).await;
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert!(
                !handle.is_finished(),
                "large intervals must not panic the timer"
            );
            assert_eq!(
                mock::global_ssh_invocations_snapshot()
                    .iter()
                    .filter(|call| call.worker_id == id && call.phase == mock::Phase::Connect)
                    .count(),
                1,
                "a huge configured wait must not become an immediately due probe"
            );
            assert!(!worker.reserve_slots(1).await);
            monitor.stop().await;
            handle.await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn worker_local_locks_do_not_block_peer_heartbeats_or_shutdown() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard;
        set_mock_enabled_override(Some(true));
        set_mock_ssh_config_override(Some(MockConfig::success().with_stdout("health_check")));

        for block_publication in [false, true] {
            let pool = WorkerPool::new().with_connection_monitoring();
            let blocked_id = WorkerId::new(format!("local-lock-blocked-{block_publication}"));
            let healthy_id = WorkerId::new(format!("local-lock-healthy-{block_publication}"));
            for id in [&blocked_id, &healthy_id] {
                pool.add_worker(WorkerConfig {
                    id: id.clone(),
                    total_slots: 4,
                    ..Default::default()
                })
                .await;
            }
            let blocked = pool.get(&blocked_id).await.unwrap();
            let healthy = pool.get(&healthy_id).await.unwrap();
            let network = blocked.network_revision_guard();
            let configuration = if block_publication {
                None
            } else {
                Some(blocked.config.write().await)
            };
            let publication = if block_publication {
                blocked.lock_network_publication(&network).await
            } else {
                None
            };
            if block_publication {
                assert!(publication.is_some(), "the publication lock must be held");
            }
            // The configuration case also stalls the reporter's real fleet
            // snapshot, independently of the blocked worker's admission.
            let panel = Arc::new(Mutex::new(WorkerStatusPanel::new()));
            let monitor =
                HealthMonitor::new(pool, HealthConfig::default()).with_status_panel(panel);
            let mut handle = monitor.start();
            let first = tokio::time::timeout(Duration::from_secs(1), async {
                while monitor.get_health(healthy_id.as_str()).await != Some(WorkerStatus::Healthy) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await;
            let before = mock::global_ssh_invocations_snapshot()
                .iter()
                .filter(|call| {
                    call.worker_id == healthy_id
                        && call.command.as_deref() == Some("echo health_check")
                })
                .count();
            tokio::time::advance(Duration::from_secs(30)).await;
            let next = tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    let attempts = mock::global_ssh_invocations_snapshot()
                        .iter()
                        .filter(|call| {
                            call.worker_id == healthy_id
                                && call.command.as_deref() == Some("echo health_check")
                        })
                        .count();
                    if attempts > before {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await;
            monitor.stop().await;
            let stopped = tokio::time::timeout(Duration::from_secs(1), &mut handle).await;
            if stopped.is_err() {
                handle.abort();
                let _ = handle.await;
            }
            drop(publication);
            drop(configuration);
            assert!(
                first.is_ok(),
                "peer health blocked by publication={block_publication}"
            );
            assert!(
                next.is_ok(),
                "peer heartbeat blocked by publication={block_publication}"
            );
            assert!(
                stopped.is_ok(),
                "shutdown blocked by publication={block_publication}"
            );
            stopped.unwrap().unwrap();
            assert!(healthy.reserve_slots(1).await);
            healthy.release_slots(1).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_status_panel_does_not_block_heartbeats_or_shutdown() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard;
        set_mock_enabled_override(Some(true));
        set_mock_ssh_config_override(Some(MockConfig::success().with_stdout("health_check")));
        let pool = WorkerPool::new().with_connection_monitoring();
        let id = WorkerId::new("health-with-stalled-panel");
        pool.add_worker(WorkerConfig {
            id: id.clone(),
            ..Default::default()
        })
        .await;
        let panel = Arc::new(Mutex::new(WorkerStatusPanel::new()));
        let panel_guard = panel.lock().await;
        let monitor =
            HealthMonitor::new(pool, HealthConfig::default()).with_status_panel(panel.clone());
        let mut handle = monitor.start();
        let first = tokio::time::timeout(Duration::from_secs(1), async {
            while monitor.get_health(id.as_str()).await != Some(WorkerStatus::Healthy) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
        tokio::time::advance(Duration::from_secs(30)).await;
        let next = tokio::time::timeout(Duration::from_secs(1), async {
            while mock::global_ssh_invocations_snapshot()
                .iter()
                .filter(|call| {
                    call.worker_id == id && call.command.as_deref() == Some("echo health_check")
                })
                .count()
                < 2
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
        monitor.stop().await;
        let stopped = tokio::time::timeout(Duration::from_secs(1), &mut handle).await;
        if stopped.is_err() {
            handle.abort();
            let _ = handle.await;
        }
        drop(panel_guard);
        assert!(first.is_ok());
        assert!(
            next.is_ok(),
            "panel output cannot delay the next health check"
        );
        assert!(stopped.is_ok(), "panel output cannot delay shutdown");
        stopped.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn removed_worker_tasks_are_reaped_while_a_peer_configuration_is_locked() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard;
        set_mock_enabled_override(Some(true));
        set_mock_ssh_config_override(Some(MockConfig::success().with_stdout("health_check")));
        let pool = WorkerPool::new().with_connection_monitoring();
        let removed_id = WorkerId::new("removed-health-task");
        let blocked_id = WorkerId::new("removed-health-task-blocked-peer");
        for id in [&removed_id, &blocked_id] {
            pool.add_worker(WorkerConfig {
                id: id.clone(),
                ..Default::default()
            })
            .await;
        }
        let removed_worker = pool.get(&removed_id).await.unwrap();
        let removed_reference = Arc::downgrade(&removed_worker);
        let blocked = pool.get(&blocked_id).await.unwrap();
        let configuration = blocked.config.write().await;
        let monitor = HealthMonitor::new(pool.clone(), HealthConfig::default());
        let mut handle = monitor.start();
        let first = tokio::time::timeout(Duration::from_secs(1), async {
            while monitor.get_health(removed_id.as_str()).await != Some(WorkerStatus::Healthy) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;

        // Removal itself does not notify the endpoint watch. The supervisor's
        // bounded membership timer must abort the old task and release its Arc
        // without waiting on the remaining worker's configuration.
        let removed = pool.remove_worker(&removed_id).await;
        drop(removed_worker);
        tokio::time::advance(Duration::from_secs(30)).await;
        let reaped = tokio::time::timeout(Duration::from_secs(1), async {
            while removed_reference.upgrade().is_some() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
        monitor.stop().await;
        let stopped = tokio::time::timeout(Duration::from_secs(1), &mut handle).await;
        if stopped.is_err() {
            handle.abort();
            let _ = handle.await;
        }
        drop(configuration);
        assert!(
            first.is_ok(),
            "a locked peer cannot delay the initial probe"
        );
        assert!(removed);
        assert!(reaped.is_ok(), "removed worker task must release its Arc");
        assert!(stopped.is_ok(), "a locked peer cannot delay shutdown");
        stopped.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn offline_worker_total_deadline_preserves_connected_command_failure() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard;
        set_mock_enabled_override(Some(true));
        let mut stalled = MockConfig::success().with_stdout("health_check");
        stalled.execution_delay_ms = 10_000;
        set_mock_ssh_config_override(Some(stalled));
        let result = check_worker_health_for_endpoint(
            &WorkerConfig::default(),
            true,
            &HealthConfig {
                check_timeout: Duration::from_secs(1),
                ..Default::default()
            },
            None,
        )
        .await;
        assert!(!result.healthy);
        assert!(
            result.command_failure,
            "a connected command timeout must retain its quarantine class"
        );
    }

    async fn assert_health_probe_pending<F: std::future::Future>(mut probe: std::pin::Pin<&mut F>) {
        std::future::poll_fn(|context| {
            assert!(std::future::Future::poll(probe.as_mut(), context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
    }

    async fn yield_health_probe_tasks() {
        // Keep the test task runnable so Tokio cannot auto-advance past a
        // timer before the next explicit clock step.
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn health_deadlines_refuse_zero_budget_without_connecting() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard;
        set_mock_enabled_override(Some(true));
        set_mock_ssh_config_override(Some(MockConfig::success().with_stdout("health_check")));
        let worker = WorkerConfig {
            id: WorkerId::new("zero-health-and-recovery-budget"),
            ..Default::default()
        };

        let result = check_worker_health_for_endpoint(
            &worker,
            true,
            &HealthConfig {
                check_timeout: Duration::ZERO,
                ..Default::default()
            },
            None,
        )
        .await;
        assert!(!result.healthy);
        assert!(result.transient);
        assert!(!result.command_failure);
        assert!(!probe_owned_recovery_transport(&worker, Duration::ZERO).await);
        assert!(
            mock::global_ssh_invocations_snapshot()
                .iter()
                .all(|call| call.worker_id != worker.id),
            "an expired budget must not start a connection"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn health_and_recovery_do_not_execute_after_connection_observed_at_deadline() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard;
        set_mock_enabled_override(Some(true));
        set_mock_ssh_config_override(Some(MockConfig::success().with_stdout("health_check")));

        for lateness in [Duration::ZERO, Duration::from_millis(1)] {
            let budget = Duration::from_millis(20);
            let worker = WorkerConfig {
                id: WorkerId::new(format!("health-late-connect-{}", lateness.as_millis())),
                ..Default::default()
            };
            let config = HealthConfig {
                check_timeout: budget,
                ..Default::default()
            };
            let probe = check_worker_health_for_endpoint(&worker, true, &config, None);
            tokio::pin!(probe);
            assert_health_probe_pending(probe.as_mut()).await;
            // The mock handshake is ready after 5ms. Resume its owner only at
            // expiry, so Tokio can poll that ready connection before its timer.
            tokio::time::advance(budget + lateness).await;
            let result = probe.await;
            assert!(!result.healthy);
            assert!(
                result.command_failure,
                "the completed connection remains command-stage evidence"
            );
            let calls = mock::global_ssh_invocations_snapshot();
            assert_eq!(
                calls
                    .iter()
                    .filter(|call| call.worker_id == worker.id && call.phase == mock::Phase::Connect)
                    .count(),
                1
            );
            assert!(
                calls
                    .iter()
                    .all(|call| call.worker_id != worker.id || call.phase != mock::Phase::Execute),
                "an observed connection at expiry must not start the health command"
            );

            let historical = WorkerConfig {
                id: WorkerId::new(format!("recovery-late-connect-{}", lateness.as_millis())),
                ..Default::default()
            };
            let probe = probe_owned_recovery_transport(&historical, budget);
            tokio::pin!(probe);
            assert_health_probe_pending(probe.as_mut()).await;
            tokio::time::advance(budget + lateness).await;
            assert!(!probe.await, "late authentication does not prove recovery");
            let calls = mock::global_ssh_invocations_snapshot();
            assert_eq!(
                calls
                    .iter()
                    .filter(|call| {
                        call.worker_id == historical.id && call.phase == mock::Phase::Connect
                    })
                    .count(),
                1
            );
            assert!(
                calls.iter().all(|call| {
                    call.worker_id != historical.id || call.phase != mock::Phase::Execute
                }),
                "late authentication must not start the historical recovery command"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn historical_probe_keeps_inherited_deadline_after_queued_admission() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard;
        set_mock_enabled_override(Some(true));
        set_mock_ssh_config_override(Some(
            MockConfig::success().with_stdout("RCH_TRANSPORT_READY_V1"),
        ));
        for lateness in [Duration::ZERO, Duration::from_millis(1)] {
            let worker = WorkerConfig {
                id: WorkerId::new(format!("historical-inherited-{}", lateness.as_millis())),
                ..Default::default()
            };
            let budget = Duration::from_millis(20);
            let probe = probe_owned_recovery_transport_until(
                &worker,
                Duration::from_secs(30),
                tokio::time::Instant::now() + budget,
            );
            tokio::pin!(probe);
            assert_health_probe_pending(probe.as_mut()).await;
            tokio::time::advance(budget + lateness).await;
            assert!(!probe.await);
            assert!(
                mock::global_ssh_invocations_snapshot().iter().all(|call| {
                    call.worker_id != worker.id || call.phase != mock::Phase::Execute
                })
            );
        }
        let worker = WorkerConfig {
            id: WorkerId::new("historical-expired-before-connect"),
            ..Default::default()
        };
        assert!(
            !probe_owned_recovery_transport_until(
                &worker,
                Duration::from_secs(30),
                tokio::time::Instant::now(),
            )
            .await
        );
        assert!(
            mock::global_ssh_invocations_snapshot()
                .iter()
                .all(|call| call.worker_id != worker.id)
        );
        assert!(
            probe_owned_recovery_transport_until(
                &worker,
                Duration::from_secs(30),
                tokio::time::Instant::now() + Duration::from_millis(25),
            )
            .await,
            "a fresh timely attempt still proves historical transport recovery"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn health_deadline_rejects_ready_receipts_at_and_after_expiry() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard;
        set_mock_enabled_override(Some(true));
        let mut mock_config = MockConfig::success().with_stdout("health_check");
        mock_config.execution_delay_ms = 10;
        set_mock_ssh_config_override(Some(mock_config));

        for lateness in [Duration::ZERO, Duration::from_millis(1)] {
            let worker = WorkerConfig {
                id: WorkerId::new(format!("late-health-receipt-{}", lateness.as_millis())),
                ..Default::default()
            };
            let config = HealthConfig {
                check_timeout: Duration::from_millis(20),
                ..Default::default()
            };
            let probe = check_worker_health_for_endpoint(&worker, true, &config, None);
            tokio::pin!(probe);
            assert_health_probe_pending(probe.as_mut()).await;
            tokio::time::advance(Duration::from_millis(6)).await;
            assert_health_probe_pending(probe.as_mut()).await;
            assert!(
                mock::global_ssh_invocations_snapshot().iter().any(|call| {
                    call.worker_id == worker.id && call.phase == mock::Phase::Execute
                }),
                "the connection must complete before the command deadline"
            );

            // The command becomes ready at 16 ms, but its owner is not polled
            // until 20 ms or later. Timeout alone would accept that receipt.
            tokio::time::advance(Duration::from_millis(14) + lateness).await;
            let result = probe.await;
            assert!(!result.healthy);
            assert!(result.command_failure);
            assert!(
                result
                    .error
                    .as_deref()
                    .is_some_and(|error| error.contains("Health command deadline exceeded"))
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn scaled_health_budget_accepts_loaded_worker_before_deadline() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard;
        set_mock_enabled_override(Some(true));
        let mut mock_config = MockConfig::success().with_stdout("health_check");
        mock_config.execution_delay_ms = 10;
        set_mock_ssh_config_override(Some(mock_config));

        for scale in [1.0, 2.5, 10.0] {
            let config = HealthConfig {
                check_timeout: Duration::from_millis(10),
                ..Default::default()
            }
            .with_timing_scale(rch_common::timing::TimingScale::try_from(scale).unwrap());
            let result =
                check_worker_health_for_endpoint(&WorkerConfig::default(), true, &config, None)
                    .await;
            assert_eq!(result.healthy, scale > 1.0, "scale={scale}");
            assert_eq!(result.command_failure, scale == 1.0, "scale={scale}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn owned_recovery_deadline_requires_a_timely_complete_receipt() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard;
        set_mock_enabled_override(Some(true));
        let mut mock_config = MockConfig::success().with_stdout("RCH_TRANSPORT_READY_V1");
        mock_config.execution_delay_ms = 10;
        set_mock_ssh_config_override(Some(mock_config));
        let worker = WorkerConfig {
            id: WorkerId::new("historical-endpoint-late-receipt"),
            ..Default::default()
        };

        for lateness in [Duration::ZERO, Duration::from_millis(1)] {
            let probe = probe_owned_recovery_transport(&worker, Duration::from_millis(20));
            tokio::pin!(probe);
            assert_health_probe_pending(probe.as_mut()).await;
            tokio::time::advance(Duration::from_millis(6)).await;
            assert_health_probe_pending(probe.as_mut()).await;
            tokio::time::advance(Duration::from_millis(14) + lateness).await;
            assert!(
                !probe.await,
                "a complete receipt observed at or after expiry cannot prove timely recovery"
            );
        }

        assert!(probe_owned_recovery_transport(&worker, Duration::from_millis(25)).await);
        set_mock_ssh_config_override(Some(
            MockConfig::success().with_stdout("RCH_TRANSPORT_READY_V"),
        ));
        assert!(
            !probe_owned_recovery_transport(&worker, Duration::from_millis(25)).await,
            "a larger budget must not authorize a truncated receipt"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn health_and_recovery_cap_extreme_caller_budgets() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard;
        set_mock_enabled_override(Some(true));
        let cap = rch_common::timing::MAX_CONTROL_TIMEOUT;
        let mut mock_config = MockConfig::success().with_stdout("health_check");
        mock_config.execution_delay_ms = u64::try_from(cap.as_millis()).unwrap() + 1000;
        set_mock_ssh_config_override(Some(mock_config.clone()));
        let worker = WorkerConfig {
            id: WorkerId::new("bounded-health-and-recovery"),
            ..Default::default()
        };

        let start = tokio::time::Instant::now();
        let result = check_worker_health_for_endpoint(
            &worker,
            true,
            &HealthConfig {
                check_timeout: Duration::MAX,
                ..Default::default()
            },
            None,
        )
        .await;
        assert!(!result.healthy);
        assert!(result.command_failure);
        assert!(start.elapsed() >= cap);
        assert!(start.elapsed() <= cap + Duration::from_millis(2));

        mock_config.default_stdout = "RCH_TRANSPORT_READY_V1".to_string();
        set_mock_ssh_config_override(Some(mock_config));
        let start = tokio::time::Instant::now();
        assert!(!probe_owned_recovery_transport(&worker, Duration::MAX).await);
        assert!(start.elapsed() >= cap);
        assert!(start.elapsed() <= cap + Duration::from_millis(2));
    }

    #[tokio::test(start_paused = true)]
    async fn late_recovery_health_receipt_keeps_worker_excluded() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard::set_failure();
        let pool = WorkerPool::new().with_connection_monitoring();
        let id = WorkerId::new("late-recovery-keeps-admission-closed");
        pool.add_worker(WorkerConfig {
            id: id.clone(),
            total_slots: 4,
            ..Default::default()
        })
        .await;
        let worker = pool.get(&id).await.unwrap();
        let monitor = HealthMonitor::new(
            pool,
            HealthConfig {
                check_interval: Duration::from_secs(300),
                check_timeout: Duration::from_millis(20),
                circuit: CircuitBreakerConfig {
                    failure_threshold: 1,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let handle = monitor.start();
        yield_health_probe_tasks().await;
        assert!(worker.transport_is_down().await);
        assert_eq!(worker.status().await, WorkerStatus::Unreachable);
        assert_eq!(worker.circuit_state().await, Some(CircuitState::Open));
        assert!(!worker.reserve_slots(1).await);

        let mut recovered = MockConfig::success().with_stdout("health_check");
        recovered.execution_delay_ms = 10;
        set_mock_ssh_config_override(Some(recovered));
        tokio::time::advance(Duration::from_secs(300)).await;
        yield_health_probe_tasks().await;
        assert_eq!(
            mock::global_ssh_invocations_snapshot()
                .iter()
                .filter(|call| call.worker_id == id && call.phase == mock::Phase::Connect)
                .count(),
            2
        );
        tokio::time::advance(Duration::from_millis(6)).await;
        yield_health_probe_tasks().await;
        assert_eq!(
            mock::global_ssh_invocations_snapshot()
                .iter()
                .filter(|call| call.worker_id == id && call.phase == mock::Phase::Execute)
                .count(),
            1
        );

        // Both the command and deadline become ready while the owner is
        // descheduled. The late success must retain command-failure evidence.
        tokio::time::advance(Duration::from_millis(20)).await;
        yield_health_probe_tasks().await;
        let result = monitor
            .health_states
            .read()
            .await
            .get(id.as_str())
            .unwrap()
            .last_result()
            .unwrap()
            .clone();
        monitor.stop().await;
        handle.await.unwrap();

        assert!(!result.healthy);
        assert!(result.command_failure);
        assert!(!worker.transport_is_down().await);
        assert_eq!(
            worker.circuit_stats().await.consecutive_command_failures(),
            1
        );
        assert_eq!(worker.status().await, WorkerStatus::Unreachable);
        assert_eq!(worker.circuit_state().await, Some(CircuitState::Open));
        assert!(!worker.reserve_slots(1).await);
    }

    #[test]
    fn test_health_config_default() {
        let _guard = test_guard!();
        let config = HealthConfig::default();
        assert_eq!(config.check_interval, Duration::from_secs(30));
        assert_eq!(config.circuit.failure_threshold, 3);
    }

    #[test]
    fn health_timing_scale_changes_only_remote_operation_budget() {
        let _guard = test_guard!();
        let base = HealthConfig {
            check_interval: Duration::from_secs(17),
            check_timeout: Duration::from_secs(10),
            degraded_threshold_ms: 7000,
            circuit: CircuitBreakerConfig {
                open_cooldown_secs: 45,
                recovery_probe_interval_secs: 19,
                ..Default::default()
            },
        };
        for scale in [1.0, 2.5, 10.0] {
            let policy = rch_common::timing::TimingScale::try_from(scale).unwrap();
            let effective = base.clone().with_timing_scale(policy);
            assert_eq!(effective.check_timeout, policy.duration(base.check_timeout));
            assert_eq!(effective.check_interval, base.check_interval);
            assert_eq!(effective.degraded_threshold_ms, base.degraded_threshold_ms);
            assert_eq!(
                serde_json::to_value(&effective.circuit).unwrap(),
                serde_json::to_value(&base.circuit).unwrap()
            );
        }
        assert_eq!(
            HealthConfig::default()
                .with_timing_scale(rch_common::timing::TimingScale::default())
                .check_timeout,
            DEFAULT_CHECK_TIMEOUT
        );
        assert_eq!(
            HealthConfig {
                check_timeout: Duration::MAX,
                ..Default::default()
            }
            .with_timing_scale(rch_common::timing::TimingScale::try_from(10.0).unwrap())
            .check_timeout,
            rch_common::timing::MAX_CONTROL_TIMEOUT
        );
    }

    #[test]
    fn test_health_check_result_success() {
        let _guard = test_guard!();
        let result = HealthCheckResult::success(100);
        assert!(result.healthy);
        assert_eq!(result.response_time_ms, 100);
        assert!(result.error.is_none());
    }

    #[test]
    fn test_health_check_result_failure() {
        let _guard = test_guard!();
        let result = HealthCheckResult::failure("Connection timeout".to_string());
        assert!(!result.healthy);
        assert!(result.error.is_some());
    }

    #[test]
    fn test_worker_health_update_success() {
        let _guard = test_guard!();
        let config = HealthConfig::default();
        let mut health = WorkerHealth::default();

        // Successful check
        let result = HealthCheckResult::success(100);
        health.update(result, &config, "test-worker");
        assert_eq!(health.status(), WorkerStatus::Healthy);
        assert_eq!(health.circuit_stats().consecutive_failures(), 0);
    }

    #[test]
    fn test_worker_health_update_degraded() {
        let _guard = test_guard!();
        let config = HealthConfig::default();
        let mut health = WorkerHealth::default();

        // Slow response (degraded)
        let result = HealthCheckResult::success(6000); // Over threshold
        health.update(result, &config, "test-worker");
        assert_eq!(health.status(), WorkerStatus::Degraded);
    }

    #[test]
    fn test_worker_health_update_unreachable() {
        let _guard = test_guard!();
        let config = HealthConfig::default();
        let mut health = WorkerHealth::default();

        // Multiple failures
        for _ in 0..3 {
            let result = HealthCheckResult::failure("Connection failed".to_string());
            health.update(result, &config, "test-worker");
        }

        assert_eq!(health.status(), WorkerStatus::Unreachable);
        assert_eq!(health.circuit_stats().consecutive_failures(), 3);
    }

    #[test]
    fn test_worker_health_recovery() {
        let _guard = test_guard!();
        let config = HealthConfig::default();
        let mut health = WorkerHealth::default();

        // Fail twice
        for _ in 0..2 {
            let result = HealthCheckResult::failure("Error".to_string());
            health.update(result, &config, "test-worker");
        }
        assert_eq!(health.circuit_stats().consecutive_failures(), 2);

        // Then succeed
        let result = HealthCheckResult::success(100);
        health.update(result, &config, "test-worker");
        assert_eq!(health.status(), WorkerStatus::Healthy);
        assert_eq!(health.circuit_stats().consecutive_failures(), 0);
    }

    #[test]
    fn test_circuit_opens_on_failure_threshold() {
        let _guard = test_guard!();
        let config = HealthConfig {
            circuit: CircuitBreakerConfig {
                failure_threshold: 3,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut health = WorkerHealth::default();

        // Initial state is closed
        assert_eq!(health.circuit_state(), CircuitState::Closed);

        // Fail up to threshold
        for i in 0..3 {
            let result = HealthCheckResult::failure("Connection failed".to_string());
            health.update(result, &config, "test-worker");
            if i < 2 {
                // Circuit still closed before threshold
                assert_eq!(health.circuit_state(), CircuitState::Closed);
            }
        }

        // Circuit should now be open
        assert_eq!(health.circuit_state(), CircuitState::Open);
        assert_eq!(health.status(), WorkerStatus::Unreachable);
    }

    #[test]
    fn test_circuit_transitions_to_half_open() {
        let _guard = test_guard!();
        let config = HealthConfig {
            circuit: CircuitBreakerConfig {
                failure_threshold: 2,
                open_cooldown_secs: 0, // Instant cooldown for testing
                ..Default::default()
            },
            ..Default::default()
        };
        let mut health = WorkerHealth::default();

        // With open_cooldown_secs=0, the circuit opens then immediately transitions
        // to half-open in the same update() call when should_half_open() is checked.
        for _ in 0..2 {
            let result = HealthCheckResult::failure("Error".to_string());
            health.update(result, &config, "test-worker");
        }
        // With cooldown=0, we go straight to HalfOpen after opening
        assert_eq!(health.circuit_state(), CircuitState::HalfOpen);
    }

    #[test]
    fn test_circuit_closes_after_success_in_half_open() {
        let _guard = test_guard!();
        let config = HealthConfig {
            circuit: CircuitBreakerConfig {
                failure_threshold: 2,
                success_threshold: 2,
                open_cooldown_secs: 0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut health = WorkerHealth::default();

        // Open and transition to half-open
        for _ in 0..2 {
            let result = HealthCheckResult::failure("Error".to_string());
            health.update(result, &config, "test-worker");
        }
        // Trigger half-open transition
        let result = HealthCheckResult::success(50);
        health.update(result, &config, "test-worker");
        assert_eq!(health.circuit_state(), CircuitState::HalfOpen);

        // One more success should close circuit (success_threshold=2)
        let result = HealthCheckResult::success(50);
        health.update(result, &config, "test-worker");
        assert_eq!(health.circuit_state(), CircuitState::Closed);
        assert_eq!(health.status(), WorkerStatus::Healthy);
    }

    #[test]
    fn test_circuit_reopens_on_failure_in_half_open() {
        let _guard = test_guard!();
        // Use two configs: one with cooldown=0 to quickly get to half-open,
        // then one with longer cooldown to verify reopen stays open
        let config_fast = HealthConfig {
            circuit: CircuitBreakerConfig {
                failure_threshold: 2,
                open_cooldown_secs: 0,
                ..Default::default()
            },
            ..Default::default()
        };
        let config_slow = HealthConfig {
            circuit: CircuitBreakerConfig {
                failure_threshold: 2,
                open_cooldown_secs: 60, // Long cooldown so circuit stays open
                ..Default::default()
            },
            ..Default::default()
        };
        let mut health = WorkerHealth::default();

        // Open and transition to half-open (with fast cooldown)
        for _ in 0..2 {
            let result = HealthCheckResult::failure("Error".to_string());
            health.update(result, &config_fast, "test-worker");
        }
        // With cooldown=0, we're now in HalfOpen
        assert_eq!(health.circuit_state(), CircuitState::HalfOpen);

        // Failure in half-open should reopen circuit (use slow config so it stays open)
        let result = HealthCheckResult::failure("Failed again".to_string());
        health.update(result, &config_slow, "test-worker");
        assert_eq!(health.circuit_state(), CircuitState::Open);
        assert_eq!(health.status(), WorkerStatus::Unreachable);
    }

    #[test]
    fn test_transient_failure_in_half_open_does_not_reopen() {
        let _guard = test_guard!();
        // A TRANSIENT half-open failure must NOT reopen the circuit (contrast
        // with test_circuit_reopens_on_failure_in_half_open above). This is what
        // stops a single retryable transport blip during recovery from bouncing
        // a worker back to Unreachable.
        let config_fast = HealthConfig {
            circuit: CircuitBreakerConfig {
                failure_threshold: 2,
                open_cooldown_secs: 0,
                ..Default::default()
            },
            ..Default::default()
        };
        let config_slow = HealthConfig {
            circuit: CircuitBreakerConfig {
                failure_threshold: 2,
                open_cooldown_secs: 60,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut health = WorkerHealth::default();

        // Drive to half-open.
        for _ in 0..2 {
            health.update(
                HealthCheckResult::failure("Error".to_string()),
                &config_fast,
                "test-worker",
            );
        }
        assert_eq!(health.circuit_state(), CircuitState::HalfOpen);

        // A TRANSIENT failure in half-open (slow cooldown) must stay HalfOpen.
        health.update(
            HealthCheckResult::transient_failure("blip".to_string()),
            &config_slow,
            "test-worker",
        );
        assert_eq!(
            health.circuit_state(),
            CircuitState::HalfOpen,
            "transient half-open failure must not reopen the circuit"
        );
    }

    #[test]
    fn test_transient_failure_result_carries_flag() {
        let _guard = test_guard!();
        let transient = HealthCheckResult::transient_failure("timed out".to_string());
        assert!(!transient.healthy);
        assert!(transient.transient);
        // Plain failures/successes are NOT flagged transient.
        assert!(!HealthCheckResult::failure("nope".to_string()).transient);
        assert!(!HealthCheckResult::success(10).transient);
    }

    #[test]
    fn test_update_and_observe_agree_on_circuit() {
        let _guard = test_guard!();
        // update() and observe() must drive the circuit identically (update
        // delegates to observe). Feed the same outcome sequence to two
        // WorkerHealth copies via the two entry points and assert equal state.
        let config = HealthConfig {
            circuit: CircuitBreakerConfig {
                failure_threshold: 2,
                success_threshold: 2,
                open_cooldown_secs: 0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut via_update = WorkerHealth::default();
        let mut via_observe = WorkerHealth::default();

        let outcomes = [(false, false), (false, false), (true, false), (true, false)];
        for (healthy, transient) in outcomes {
            let result = if healthy {
                HealthCheckResult::success(10)
            } else if transient {
                HealthCheckResult::transient_failure("t".to_string())
            } else {
                HealthCheckResult::failure("f".to_string())
            };
            via_update.update(result, &config, "w");
            via_observe.observe(healthy, transient, 10, &config, "w");
            assert_eq!(
                via_update.circuit_state(),
                via_observe.circuit_state(),
                "update() and observe() diverged"
            );
        }
    }

    #[test]
    fn test_circuit_stats_accessors() {
        let _guard = test_guard!();
        let config = HealthConfig::default();
        let mut health = WorkerHealth::default();

        // Initially no error
        assert!(health.last_error().is_none());

        // After failure, error is stored
        let result = HealthCheckResult::failure("Test error message".to_string());
        health.update(result, &config, "test-worker");
        assert_eq!(health.last_error(), Some("Test error message"));

        // After success, error is cleared
        let result = HealthCheckResult::success(50);
        health.update(result, &config, "test-worker");
        assert!(health.last_error().is_none());
    }

    #[tokio::test]
    async fn test_check_worker_health_mock_failure() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard::set_failure();

        let worker = WorkerState::new(WorkerConfig {
            id: WorkerId::new("mock-fail"),
            host: "mock.host".to_string(),
            user: "mockuser".to_string(),
            identity_file: "~/.ssh/mock".to_string(),
            total_slots: 4,
            priority: 100,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        });

        let result = check_worker_health(&Arc::new(worker), &HealthConfig::default(), None).await;
        assert!(!result.healthy);
    }

    // ============================================================================
    // Integration tests: Health monitoring -> Circuit breaker -> Worker selection
    // ============================================================================

    mod integration_tests {
        use super::*;
        use crate::selection::{SelectionWeights, select_worker_with_config};
        use crate::workers::WorkerPool;
        use rch_common::{CommandPriority, RequiredRuntime, SelectionRequest};

        fn make_worker_config(id: &str) -> WorkerConfig {
            WorkerConfig {
                id: WorkerId::new(id),
                host: format!("{}.host", id),
                user: "testuser".to_string(),
                identity_file: "~/.ssh/test".to_string(),
                total_slots: 8,
                priority: 100,
                tags: vec![],
                tools: Vec::new(),
                remote_base: None,
            }
        }

        fn make_request(project: &str, cores: u32) -> SelectionRequest {
            SelectionRequest {
                source_topology: None,
                isolated_source: false,
                job_mode: false,
                project: project.to_string(),
                command: None,
                command_priority: CommandPriority::Normal,
                estimated_cores: cores,
                disk_headroom_gib: 0,
                disk_observation_version: 0,
                disk_growth_version: 0,
                preferred_workers: vec![],
                toolchain: None,
                required_runtime: RequiredRuntime::default(),
                classification_duration_us: None,
                hook_pid: None,
                required_tools: Vec::new(),
            }
        }

        #[tokio::test]
        async fn test_integration_health_failures_cause_selection_exclusion() {
            // Test that health failures leading to open circuit cause worker to be
            // excluded from selection, and when all workers are in open state,
            // selection returns AllCircuitsOpen.

            let pool = WorkerPool::new();
            pool.add_worker(make_worker_config("worker-1")).await;
            pool.add_worker(make_worker_config("worker-2")).await;

            let health_config = HealthConfig {
                circuit: CircuitBreakerConfig {
                    failure_threshold: 3,
                    ..Default::default()
                },
                ..Default::default()
            };
            let weights = SelectionWeights::default();
            let request = make_request("test-project", 2);

            // Initially, selection should succeed
            let result =
                select_worker_with_config(&pool, &request, &weights, &health_config.circuit).await;
            assert!(result.worker.is_some());
            assert_eq!(result.reason, rch_common::SelectionReason::Success);

            // Simulate consecutive failures on worker-1 to open its circuit
            let worker1 = pool.get(&WorkerId::new("worker-1")).await.unwrap();
            for _ in 0..3 {
                worker1
                    .record_failure(Some("Connection timeout".to_string()))
                    .await;
            }
            // Manually check if circuit should open and transition
            if worker1.should_open_circuit(&health_config.circuit).await {
                worker1.open_circuit().await;
            }

            // Selection should still work (worker-2 is available)
            let result =
                select_worker_with_config(&pool, &request, &weights, &health_config.circuit).await;
            assert!(result.worker.is_some());
            let selected = result.worker.unwrap();
            assert_eq!(selected.config.read().await.id.as_str(), "worker-2");

            // Now fail worker-2 as well
            let worker2 = pool.get(&WorkerId::new("worker-2")).await.unwrap();
            for _ in 0..3 {
                worker2
                    .record_failure(Some("Connection timeout".to_string()))
                    .await;
            }
            if worker2.should_open_circuit(&health_config.circuit).await {
                worker2.open_circuit().await;
            }

            // Both circuits open - selection should return AllCircuitsOpen
            let result =
                select_worker_with_config(&pool, &request, &weights, &health_config.circuit).await;
            assert!(result.worker.is_none());
            assert_eq!(result.reason, rch_common::SelectionReason::AllCircuitsOpen);
        }

        #[tokio::test]
        async fn test_integration_circuit_recovery_path() {
            // Test full recovery: Open -> HalfOpen -> Closed
            // Verify selection behavior at each stage.

            let pool = WorkerPool::new();
            pool.add_worker(make_worker_config("recovery-worker")).await;

            let health_config = HealthConfig {
                circuit: CircuitBreakerConfig {
                    failure_threshold: 2,
                    success_threshold: 2,
                    open_cooldown_secs: 0, // Immediate transition to half-open
                    half_open_max_probes: 1,
                    ..Default::default()
                },
                ..Default::default()
            };
            let weights = SelectionWeights::default();
            let request = make_request("test-project", 2);

            let worker = pool.get(&WorkerId::new("recovery-worker")).await.unwrap();

            // Stage 1: Circuit is Closed
            assert_eq!(worker.circuit_state().await.unwrap(), CircuitState::Closed);
            let result =
                select_worker_with_config(&pool, &request, &weights, &health_config.circuit).await;
            assert!(result.worker.is_some());

            // Stage 2: Cause failures to open circuit
            for _ in 0..2 {
                worker.record_failure(Some("Error".to_string())).await;
            }
            if worker.should_open_circuit(&health_config.circuit).await {
                worker.open_circuit().await;
            }
            assert_eq!(worker.circuit_state().await.unwrap(), CircuitState::Open);

            // Stage 3: Transition to half-open (cooldown=0)
            if worker.should_half_open(&health_config.circuit).await {
                worker.half_open_circuit().await;
            }
            assert_eq!(
                worker.circuit_state().await.unwrap(),
                CircuitState::HalfOpen
            );

            // Stage 4: Selection should work in half-open with probe budget
            let result =
                select_worker_with_config(&pool, &request, &weights, &health_config.circuit).await;
            assert!(result.worker.is_some());

            // Stage 5: Record successes to close circuit
            worker.record_success().await;
            worker.record_success().await;
            if worker.should_close_circuit(&health_config.circuit).await {
                worker.close_circuit().await;
            }
            assert_eq!(worker.circuit_state().await.unwrap(), CircuitState::Closed);

            // Stage 6: Selection works normally again
            let result =
                select_worker_with_config(&pool, &request, &weights, &health_config.circuit).await;
            assert!(result.worker.is_some());
            assert_eq!(result.reason, rch_common::SelectionReason::Success);
        }

        #[tokio::test]
        async fn test_integration_half_open_probe_exhaustion() {
            // Test that when a half-open worker exhausts its probe budget,
            // it's excluded until the probe completes.

            let pool = WorkerPool::new();
            pool.add_worker(make_worker_config("probe-worker")).await;

            let circuit_config = CircuitBreakerConfig {
                failure_threshold: 2,
                open_cooldown_secs: 0,
                half_open_max_probes: 1,
                ..Default::default()
            };
            let weights = SelectionWeights::default();
            let request = make_request("test-project", 2);

            let worker = pool.get(&WorkerId::new("probe-worker")).await.unwrap();

            // Open and transition to half-open
            for _ in 0..2 {
                worker.record_failure(None).await;
            }
            worker.open_circuit().await;
            worker.half_open_circuit().await;

            // First selection should succeed and start probe
            let result1 =
                select_worker_with_config(&pool, &request, &weights, &circuit_config).await;
            assert!(result1.worker.is_some());

            // Second selection should fail (probe budget exhausted)
            let result2 =
                select_worker_with_config(&pool, &request, &weights, &circuit_config).await;
            // With only one worker and probe exhausted, should return busy/circuits open
            assert!(result2.worker.is_none());
        }

        #[tokio::test]
        async fn test_integration_mixed_circuit_states() {
            // Test selection behavior with workers in different circuit states:
            // - Worker A: Closed (healthy)
            // - Worker B: Open (excluded)
            // - Worker C: HalfOpen (available with penalty)
            // Verify that closed is preferred over half-open due to penalty.

            let pool = WorkerPool::new();
            pool.add_worker(WorkerConfig {
                id: WorkerId::new("closed-worker"),
                host: "closed.host".to_string(),
                user: "testuser".to_string(),
                identity_file: "~/.ssh/test".to_string(),
                total_slots: 8,
                priority: 100,
                tags: vec![],
                tools: Vec::new(),
                remote_base: None,
            })
            .await;
            pool.add_worker(WorkerConfig {
                id: WorkerId::new("open-worker"),
                host: "open.host".to_string(),
                user: "testuser".to_string(),
                identity_file: "~/.ssh/test".to_string(),
                total_slots: 16, // More slots - would normally be preferred
                priority: 100,
                tags: vec![],
                tools: Vec::new(),
                remote_base: None,
            })
            .await;
            pool.add_worker(WorkerConfig {
                id: WorkerId::new("half-open-worker"),
                host: "half-open.host".to_string(),
                user: "testuser".to_string(),
                identity_file: "~/.ssh/test".to_string(),
                total_slots: 12, // More slots than closed
                priority: 100,
                tags: vec![],
                tools: Vec::new(),
                remote_base: None,
            })
            .await;

            let circuit_config = CircuitBreakerConfig {
                failure_threshold: 2,
                open_cooldown_secs: 0,
                half_open_max_probes: 10, // High limit to avoid probe exhaustion
                ..Default::default()
            };
            let weights = SelectionWeights::default();
            let request = make_request("test-project", 2);

            // Set up circuit states
            let open_worker = pool.get(&WorkerId::new("open-worker")).await.unwrap();
            open_worker.open_circuit().await;

            let half_open_worker = pool.get(&WorkerId::new("half-open-worker")).await.unwrap();
            half_open_worker.open_circuit().await;
            half_open_worker.half_open_circuit().await;

            // Selection should prefer closed-worker despite having fewer slots
            // because half-open has penalty and open is excluded
            let result =
                select_worker_with_config(&pool, &request, &weights, &circuit_config).await;
            assert!(result.worker.is_some());
            let selected = result.worker.unwrap();
            assert_eq!(selected.config.read().await.id.as_str(), "closed-worker");
        }

        #[tokio::test]
        async fn test_integration_failure_in_half_open_reopens() {
            // Test that a failure during half-open probe causes circuit to reopen.

            let pool = WorkerPool::new();
            pool.add_worker(make_worker_config("reopen-worker")).await;

            let circuit_config = CircuitBreakerConfig {
                failure_threshold: 2,
                open_cooldown_secs: 0,
                half_open_max_probes: 1,
                ..Default::default()
            };

            let worker = pool.get(&WorkerId::new("reopen-worker")).await.unwrap();

            // Transition to half-open
            worker.record_failure(None).await;
            worker.record_failure(None).await;
            worker.open_circuit().await;
            worker.half_open_circuit().await;
            assert_eq!(
                worker.circuit_state().await.unwrap(),
                CircuitState::HalfOpen
            );

            // Start a probe
            worker.start_probe(&circuit_config).await;

            // Simulate failure during probe - record failure and reopen
            worker
                .record_failure(Some("Probe failed".to_string()))
                .await;
            worker.open_circuit().await; // Failure in half-open should reopen

            assert_eq!(worker.circuit_state().await.unwrap(), CircuitState::Open);
            assert_eq!(worker.last_error().await, Some("Probe failed".to_string()));
        }

        #[tokio::test]
        async fn test_integration_health_update_drives_circuit_transitions() {
            // Test that WorkerHealth.update() correctly drives all circuit
            // state transitions based on health check results.

            let config = HealthConfig {
                circuit: CircuitBreakerConfig {
                    failure_threshold: 3,
                    success_threshold: 2,
                    open_cooldown_secs: 0, // Immediate half-open
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut health = WorkerHealth::default();

            // Initial state: Closed
            assert_eq!(health.circuit_state(), CircuitState::Closed);
            assert_eq!(health.status(), WorkerStatus::Healthy);

            // Failures 1 & 2: Still closed, status degrades
            health.update(
                HealthCheckResult::failure("Error 1".to_string()),
                &config,
                "test-worker",
            );
            assert_eq!(health.circuit_state(), CircuitState::Closed);
            assert_eq!(health.status(), WorkerStatus::Degraded);

            health.update(
                HealthCheckResult::failure("Error 2".to_string()),
                &config,
                "test-worker",
            );
            assert_eq!(health.circuit_state(), CircuitState::Closed);

            // Failure 3: Circuit opens, then immediately goes to half-open
            // (since open_cooldown_secs = 0)
            health.update(
                HealthCheckResult::failure("Error 3".to_string()),
                &config,
                "test-worker",
            );
            // With cooldown=0, after opening it checks should_half_open which is true
            assert_eq!(health.circuit_state(), CircuitState::HalfOpen);
            assert_eq!(health.status(), WorkerStatus::Degraded);

            // Success 1: Still half-open
            health.update(HealthCheckResult::success(50), &config, "test-worker");
            assert_eq!(health.circuit_state(), CircuitState::HalfOpen);

            // Success 2: Circuit closes (success_threshold = 2)
            health.update(HealthCheckResult::success(50), &config, "test-worker");
            assert_eq!(health.circuit_state(), CircuitState::Closed);
            assert_eq!(health.status(), WorkerStatus::Healthy);
        }
    }

    // ============================================================================
    // Additional coverage tests for WorkerHealth methods
    // ============================================================================

    #[test]
    fn test_worker_health_last_result() {
        let _guard = test_guard!();
        let config = HealthConfig::default();
        let mut health = WorkerHealth::default();

        // Initially no result
        assert!(health.last_result().is_none());

        // After update, result is stored
        let result = HealthCheckResult::success(100);
        health.update(result, &config, "test-worker");

        let last = health.last_result();
        assert!(last.is_some());
        assert!(last.unwrap().healthy);
        assert_eq!(last.unwrap().response_time_ms, 100);
    }

    #[test]
    fn test_worker_health_last_result_failure() {
        let _guard = test_guard!();
        let config = HealthConfig::default();
        let mut health = WorkerHealth::default();

        let result = HealthCheckResult::failure("Connection failed".to_string());
        health.update(result, &config, "test-worker");

        let last = health.last_result();
        assert!(last.is_some());
        assert!(!last.unwrap().healthy);
        assert!(last.unwrap().error.is_some());
    }

    #[test]
    fn test_worker_health_can_probe_closed() {
        let _guard = test_guard!();
        let config = HealthConfig::default();
        let health = WorkerHealth::default();

        // Closed circuit does NOT probe (probing is only for half-open)
        assert!(!health.can_probe(&config));
    }

    #[test]
    fn test_worker_health_can_probe_half_open() {
        let _guard = test_guard!();
        let config = HealthConfig {
            circuit: CircuitBreakerConfig {
                failure_threshold: 2,
                open_cooldown_secs: 0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut health = WorkerHealth::default();

        // Open the circuit, then transition to half-open
        for _ in 0..2 {
            health.update(
                HealthCheckResult::failure("Error".to_string()),
                &config,
                "test-worker",
            );
        }
        assert_eq!(health.circuit_state(), CircuitState::HalfOpen);

        // Half-open circuit can probe (limited)
        assert!(health.can_probe(&config));
    }

    #[test]
    fn test_worker_health_start_probe() {
        let _guard = test_guard!();
        let config = HealthConfig {
            circuit: CircuitBreakerConfig {
                failure_threshold: 2,
                open_cooldown_secs: 0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut health = WorkerHealth::default();

        // Get to half-open state
        for _ in 0..2 {
            health.update(
                HealthCheckResult::failure("Error".to_string()),
                &config,
                "test-worker",
            );
        }
        assert_eq!(health.circuit_state(), CircuitState::HalfOpen);

        // First probe should succeed
        assert!(health.start_probe(&config));
    }

    #[test]
    fn test_health_monitor_new() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        let config = HealthConfig::default();
        let _monitor = HealthMonitor::new(pool, config);
        // Just verify it can be created without panic
    }

    #[test]
    fn test_health_monitor_with_status_panel() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        let config = HealthConfig::default();
        let panel = Arc::new(Mutex::new(WorkerStatusPanel::new()));

        let monitor = HealthMonitor::new(pool, config).with_status_panel(panel.clone());

        // Verify panel is attached
        assert!(monitor.status_panel.is_some());
    }

    #[test]
    fn circuit_alert_clears_when_the_circuit_left_open_elsewhere_gh163() {
        let _guard = test_guard!();
        let manager = AlertManager::new(crate::alerts::AlertConfig::default());
        let states = |manager: &AlertManager| {
            manager
                .active_alerts()
                .iter()
                .map(|alert| alert.state.clone())
                .collect::<Vec<_>>()
        };

        // This probe opened the circuit.
        notify_circuit_alert(&manager, "w1", CircuitState::Closed, CircuitState::Open);
        assert_eq!(states(&manager), ["active"]);
        // Still open: nothing changes.
        notify_circuit_alert(&manager, "w1", CircuitState::Open, CircuitState::Open);
        assert_eq!(states(&manager), ["active"]);

        // The cooldown moved it to half-open and a build closed it between
        // probes, so this probe never saw it open. The alert still clears.
        notify_circuit_alert(&manager, "w1", CircuitState::HalfOpen, CircuitState::Closed);
        assert_eq!(states(&manager), ["cleared_pending_clean"]);

        // Reopened from half-open: the same incident is active again.
        notify_circuit_alert(&manager, "w1", CircuitState::HalfOpen, CircuitState::Open);
        assert_eq!(states(&manager), ["active"]);
        // Closed before the probe started.
        notify_circuit_alert(&manager, "w1", CircuitState::Closed, CircuitState::Closed);
        assert_eq!(states(&manager), ["cleared_pending_clean"]);

        // A worker that never opened gets no alert.
        notify_circuit_alert(&manager, "w2", CircuitState::Closed, CircuitState::HalfOpen);
        assert_eq!(manager.active_alerts().len(), 1);
    }

    #[test]
    fn test_health_monitor_with_alert_manager() {
        let _guard = test_guard!();
        let pool = WorkerPool::new();
        let config = HealthConfig::default();
        let alert_manager = Arc::new(AlertManager::new(crate::alerts::AlertConfig::default()));

        let monitor = HealthMonitor::new(pool, config).with_alert_manager(alert_manager.clone());

        // Verify alert manager is attached
        assert!(monitor.alert_manager.is_some());
    }

    #[test]
    fn test_health_check_result_record_metrics() {
        let _guard = test_guard!();
        // Test success case - should not panic
        let success = HealthCheckResult::success(100);
        success.record_metrics("test-worker-1");

        // Test failure case - should not panic
        let failure = HealthCheckResult::failure("Error".to_string());
        failure.record_metrics("test-worker-2");
    }

    #[test]
    fn test_health_config_custom() {
        let _guard = test_guard!();
        let config = HealthConfig {
            check_interval: Duration::from_secs(60),
            check_timeout: Duration::from_secs(5),
            degraded_threshold_ms: 3000,
            circuit: CircuitBreakerConfig {
                failure_threshold: 10,
                ..Default::default()
            },
        };

        assert_eq!(config.check_interval, Duration::from_secs(60));
        assert_eq!(config.check_timeout, Duration::from_secs(5));
        assert_eq!(config.degraded_threshold_ms, 3000);
        assert_eq!(config.circuit.failure_threshold, 10);
        assert_eq!(config.circuit.failure_threshold, 10);
    }

    #[test]
    fn test_health_check_result_checked_at() {
        let _guard = test_guard!();
        let before = Instant::now();
        let result = HealthCheckResult::success(50);
        let after = Instant::now();

        // checked_at should be between before and after
        assert!(result.checked_at >= before);
        assert!(result.checked_at <= after);
    }

    // ============================================================================
    // Additional coverage tests for HealthMonitor async methods
    // ============================================================================

    #[tokio::test]
    async fn test_health_monitor_stop() {
        let _lock = test_lock().lock().await;
        let pool = WorkerPool::new();
        let config = HealthConfig::default();
        let monitor = HealthMonitor::new(pool, config);

        // Verify initial state
        assert!(!*monitor.running.read().await);

        // Stop should set running to false (idempotent when not started)
        monitor.stop().await;
        assert!(!*monitor.running.read().await);
    }

    #[tokio::test]
    async fn test_health_monitor_get_health_empty() {
        let _lock = test_lock().lock().await;
        let pool = WorkerPool::new();
        let config = HealthConfig::default();
        let monitor = HealthMonitor::new(pool, config);

        // No workers tracked yet
        let health = monitor.get_health("nonexistent-worker").await;
        assert!(health.is_none());
    }

    #[tokio::test]
    async fn test_health_monitor_get_health_after_manual_insert() {
        let _lock = test_lock().lock().await;
        let pool = WorkerPool::new();
        let config = HealthConfig::default();
        let monitor = HealthMonitor::new(pool, config);

        // Manually insert a health state
        {
            let mut states = monitor.health_states.write().await;
            let health = WorkerHealth {
                current_status: WorkerStatus::Degraded,
                ..Default::default()
            };
            states.insert("test-worker".to_string(), health);
        }

        // Now get_health should find it
        let health = monitor.get_health("test-worker").await;
        assert_eq!(health, Some(WorkerStatus::Degraded));
    }

    #[tokio::test]
    async fn test_health_monitor_all_health_states_empty() {
        let _lock = test_lock().lock().await;
        let pool = WorkerPool::new();
        let config = HealthConfig::default();
        let monitor = HealthMonitor::new(pool, config);

        let states = monitor.all_health_states().await;
        assert!(states.is_empty());
    }

    #[tokio::test]
    async fn test_health_monitor_all_health_states_multiple() {
        let _lock = test_lock().lock().await;
        let pool = WorkerPool::new();
        let config = HealthConfig::default();
        let monitor = HealthMonitor::new(pool, config);

        // Insert multiple health states
        {
            let mut states = monitor.health_states.write().await;

            let health1 = WorkerHealth {
                current_status: WorkerStatus::Healthy,
                ..Default::default()
            };
            states.insert("worker-1".to_string(), health1);

            let health2 = WorkerHealth {
                current_status: WorkerStatus::Degraded,
                ..Default::default()
            };
            states.insert("worker-2".to_string(), health2);

            let health3 = WorkerHealth {
                current_status: WorkerStatus::Unreachable,
                ..Default::default()
            };
            states.insert("worker-3".to_string(), health3);
        }

        let all_states = monitor.all_health_states().await;
        assert_eq!(all_states.len(), 3);

        // Check that all expected workers are present
        let worker_ids: Vec<&str> = all_states.iter().map(|(id, _)| id.as_str()).collect();
        assert!(worker_ids.contains(&"worker-1"));
        assert!(worker_ids.contains(&"worker-2"));
        assert!(worker_ids.contains(&"worker-3"));
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_probes_do_not_block_peers_overlapping_reloads_or_endpoint_rechecks() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard;
        set_mock_enabled_override(Some(true));
        let mut slow = MockConfig::success().with_stdout("health_check");
        slow.execution_delay_ms = 60_000;
        set_mock_ssh_config_override(Some(slow));

        let pool = WorkerPool::new();
        let worker_id = WorkerId::new("reload-stalled-worker");
        let peer_id = WorkerId::new("reload-stalled-peer");
        let config = WorkerConfig {
            id: worker_id.clone(),
            host: "old-auth-stalled.host".into(),
            user: "user".into(),
            identity_file: "~/.ssh/key".into(),
            total_slots: 4,
            priority: 100,
            tags: vec![],
            tools: vec![],
            remote_base: None,
        };
        pool.add_worker(config.clone()).await;
        let mut peer = config.clone();
        peer.id = peer_id.clone();
        pool.add_worker(peer).await;
        let worker = pool.get(&worker_id).await.unwrap();
        assert!(worker.reserve_slots(2).await);
        let monitor = HealthMonitor::new(
            pool.clone(),
            HealthConfig {
                check_interval: Duration::from_secs(3600),
                check_timeout: Duration::from_secs(120),
                ..Default::default()
            },
        );
        let handle = monitor.start();

        // Wait for both actual probe futures to enter transport execution.
        // A serial monitor cannot reach this point while either is stalled.
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let calls = mock::global_ssh_invocations_snapshot();
                if [&worker_id, &peer_id].iter().all(|id| {
                    calls.iter().any(|call| {
                        &call.worker_id == *id
                            && call.command.as_deref() == Some("echo health_check")
                    })
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("a stalled worker must not delay its peer's health probe");

        let mut fast = MockConfig::success().with_stdout("health_check");
        fast.execution_delay_ms = 1;
        set_mock_ssh_config_override(Some(fast));
        let mut replacement = config;
        replacement.host = "new-lan-address".into();
        let diff = crate::reload::ConfigDiff {
            to_add: vec![],
            to_update: vec![replacement],
            to_remove: vec![],
        };
        tokio::time::timeout(Duration::from_secs(1), async {
            let (first, second, fleet) = tokio::join!(
                crate::reload::apply_worker_diff(&pool, &diff),
                crate::reload::apply_worker_diff(&pool, &diff),
                pool.all_workers(),
            );
            assert_eq!(first.unwrap().updated, 1);
            assert_eq!(second.unwrap().updated, 1);
            assert_eq!(fleet.len(), 2);
        })
        .await
        .expect("SSH must not hold a worker or fleet lock across I/O");

        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if monitor.get_health(worker_id.as_str()).await == Some(WorkerStatus::Healthy) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("retarget must cancel old probes and wake the hourly health loop immediately");
        assert_eq!(monitor.get_health(peer_id.as_str()).await, None);
        assert_eq!(
            mock::global_ssh_invocations_snapshot()
                .iter()
                .filter(|call| call.worker_id == peer_id && call.phase == mock::Phase::Connect)
                .count(),
            1,
            "retargeting another worker must not cancel and redial this peer"
        );
        // The unchanged peer keeps its original bounded probe. It can finish
        // normally while the replacement has already returned to service.
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::time::timeout(Duration::from_secs(1), async {
            while monitor.get_health(peer_id.as_str()).await != Some(WorkerStatus::Healthy) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the unaffected peer must retain its in-flight health result");
        assert_eq!(worker.config.read().await.host, "new-lan-address");
        assert_eq!(
            worker.used_slots(),
            2,
            "reload must preserve the running build"
        );
        monitor.stop().await;
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("monitor shutdown must cancel pending I/O")
            .unwrap();
        worker.release_slots(2).await;
    }

    #[tokio::test]
    async fn shutdown_during_health_publication_is_not_lost() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard;
        set_mock_enabled_override(Some(true));
        let mut fast = MockConfig::success().with_stdout("health_check");
        fast.execution_delay_ms = 1;
        set_mock_ssh_config_override(Some(fast));

        let pool = WorkerPool::new();
        let worker_id = WorkerId::new("publication-shutdown");
        pool.add_worker(WorkerConfig {
            id: worker_id.clone(),
            host: "mock://publication-shutdown".into(),
            user: "user".into(),
            identity_file: "~/.ssh/key".into(),
            total_slots: 4,
            priority: 100,
            tags: vec![],
            tools: vec![],
            remote_base: None,
        })
        .await;
        let worker = pool.get(&worker_id).await.unwrap();
        let monitor = HealthMonitor::new(
            pool,
            HealthConfig {
                check_interval: Duration::from_secs(3600),
                ..Default::default()
            },
        );
        let publication_guard = monitor.health_states.write().await;
        let mut handle = monitor.start();
        tokio::time::timeout(Duration::from_secs(1), async {
            while worker.last_latency_ms().is_none() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the completed probe must reach publication");

        // Keep diagnostics locked until shutdown has completed. Waiting for
        // publication must not keep the owned worker task alive after stop().
        monitor.stop().await;
        let stopped = tokio::time::timeout(Duration::from_secs(1), &mut handle).await;
        if stopped.is_err() {
            handle.abort();
            let _ = handle.await;
        }
        drop(publication_guard);
        stopped
            .expect("shutdown must cancel a task blocked on diagnostic publication")
            .unwrap();
    }

    #[tokio::test]
    async fn test_health_monitor_does_not_revive_draining_worker() {
        let _lock = test_lock().lock().await;
        set_mock_enabled_override(Some(true));
        set_mock_ssh_config_override(Some(MockConfig::success().with_stdout("health_check")));

        let pool = WorkerPool::new();
        let worker_id = WorkerId::new("draining-worker");
        pool.add_worker(WorkerConfig {
            id: worker_id.clone(),
            host: "draining.host".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/key".to_string(),
            total_slots: 4,
            priority: 100,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        })
        .await;

        let worker = pool.get(&worker_id).await.unwrap();
        assert!(worker.reserve_slots(1).await);
        worker.drain().await;

        let monitor = HealthMonitor::new(
            pool,
            HealthConfig {
                check_interval: Duration::from_millis(10),
                check_timeout: Duration::from_secs(1),
                ..Default::default()
            },
        );

        let handle = monitor.start();
        // On a busy host the first check alone can take longer than a fixed pause.
        tokio::time::timeout(Duration::from_secs(10), async {
            while monitor.get_health(worker_id.as_str()).await.is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the monitor checks a draining worker");
        monitor.stop().await;
        handle.await.unwrap();

        assert_eq!(worker.status().await, WorkerStatus::Draining);
        assert_eq!(
            monitor.get_health(worker_id.as_str()).await,
            Some(WorkerStatus::Healthy)
        );

        clear_mock_overrides();
    }

    // ============================================================================
    // Tests for probe_worker function
    // ============================================================================

    #[tokio::test]
    async fn test_probe_worker_mock_success() {
        let _lock = test_lock().lock().await;
        set_mock_enabled_override(Some(true));
        // Health check expects "health_check" as the response
        set_mock_ssh_config_override(Some(MockConfig::success().with_stdout("health_check")));

        let worker = WorkerState::new(WorkerConfig {
            id: WorkerId::new("probe-test"),
            host: "probe.host".to_string(),
            user: "probeuser".to_string(),
            identity_file: "~/.ssh/probe".to_string(),
            total_slots: 8,
            priority: 100,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        });

        let result = probe_worker(&worker).await;

        clear_mock_overrides();

        assert!(result.healthy);
        assert!(result.response_time_ms > 0);
    }

    #[tokio::test]
    async fn test_probe_worker_mock_failure() {
        let _lock = test_lock().lock().await;
        set_mock_enabled_override(Some(true));
        set_mock_ssh_config_override(Some(MockConfig::connection_failure()));

        let worker = WorkerState::new(WorkerConfig {
            id: WorkerId::new("probe-fail"),
            host: "fail.host".to_string(),
            user: "failuser".to_string(),
            identity_file: "~/.ssh/fail".to_string(),
            total_slots: 4,
            priority: 50,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        });

        let result = probe_worker(&worker).await;

        clear_mock_overrides();

        assert!(!result.healthy);
        assert!(result.error.is_some());
    }

    // ============================================================================
    // Tests for probe_worker_capabilities function
    // ============================================================================

    #[tokio::test]
    async fn test_probe_worker_capabilities_mock_mode() {
        use crate::disk_pressure::{DiskHeadroomAdmission, DiskHeadroomRejection};

        let _lock = test_lock().lock().await;
        set_mock_enabled_override(Some(true));

        let worker_config = WorkerConfig {
            id: WorkerId::new("cap-mock"),
            host: "cap.mock.host".to_string(),
            user: "capuser".to_string(),
            identity_file: "~/.ssh/cap".to_string(),
            total_slots: 64,
            priority: 100,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        };
        let worker = Arc::new(WorkerState::new(worker_config));

        let capabilities = probe_worker_capabilities(&worker, Duration::from_secs(5), None).await;

        clear_mock_overrides();

        let caps = capabilities.unwrap();
        assert!(caps.rustc_version.is_some());
        assert_eq!(caps.native_tools.missing_reason("make"), None);
        assert_eq!(worker.available_slots().await, 64);
        let disk = DiskHeadroomAdmission {
            capacity: worker.disk_capacity_observation().await,
            requested_gib: 1024 - 10,
            floor_gib: 10,
            ..Default::default()
        };
        assert_eq!(disk.check("cap-mock", 0), Ok(()));
        assert_eq!(
            disk.check("cap-mock", 1),
            Err(DiskHeadroomRejection::Insufficient {
                free_gib: 1024,
                required_gib: 1025,
            })
        );
    }

    /// Mock transport for this current-thread test only, so the refresh
    /// publishes the mock inventory (1024 GiB free, no rustup toolchains). A
    /// global override would also switch concurrently running tests in other
    /// modules to mock transport.
    struct ThreadMockGuard;

    impl Drop for ThreadMockGuard {
        fn drop(&mut self) {
            rch_common::mock::clear_thread_mock_override();
        }
    }

    fn thread_mock_transport() -> ThreadMockGuard {
        rch_common::mock::set_thread_mock_override(Some(true));
        ThreadMockGuard
    }

    async fn publish_heartbeat_refresh(worker: &Arc<WorkerState>) {
        assert!(
            refresh_capabilities_after_heartbeat(worker, Duration::from_secs(5), None)
                .await
                .is_some(),
            "the heartbeat's capability refresh must publish"
        );
    }

    /// Inventory the mock refresh will replace: same toolchain facts unless
    /// `installed_toolchain` lists one the refresh no longer reports.
    fn pre_refresh_capabilities(
        installed_toolchain: Option<&str>,
    ) -> rch_common::WorkerCapabilities {
        rch_common::WorkerCapabilities {
            build_disk_free_gb: Some(512.0),
            build_disk_total_gb: Some(2048.0),
            rustup_toolchains: installed_toolchain
                .map(|toolchain| vec![format!("{toolchain}-x86_64-unknown-linux-gnu")])
                .unwrap_or_default(),
            ..rch_common::WorkerCapabilities::mock_with_rust()
        }
    }

    /// bd-vw8ld: every heartbeat's capability refresh revoked every cached
    /// concrete-toolchain verdict, so the 10-minute verdict TTL lasted one
    /// heartbeat. The heartbeat now revokes only when the rustc/rustup
    /// inventory changed; an explicit refresh still revokes an unchanged
    /// inventory (#137).
    #[tokio::test]
    async fn heartbeat_refresh_keeps_toolchain_verdicts_until_rustup_inventory_changes() {
        let _mock = thread_mock_transport();
        let installed = "nightly-2026-11-11";
        let missing = "nightly-2026-07-06";
        for inventory_changed in [false, true] {
            let worker = Arc::new(WorkerState::new(WorkerConfig {
                id: WorkerId::new(format!("heartbeat-verdicts-changed-{inventory_changed}")),
                total_slots: 4,
                ..Default::default()
            }));
            worker
                .set_capabilities(pre_refresh_capabilities(
                    inventory_changed.then_some(installed),
                ))
                .await;
            worker
                .record_toolchain_preflight(installed.into(), true, None)
                .await;
            worker
                .record_toolchain_preflight(
                    missing.into(),
                    false,
                    Some("toolchain_preflight_command_failed:1:not installed".into()),
                )
                .await;

            publish_heartbeat_refresh(&worker).await;
            assert_eq!(worker.capabilities().await.build_disk_free_gb, Some(1024.0));

            let usable = worker.toolchain_preflight_status(installed).await;
            let refused = worker.toolchain_preflight_status(missing).await;
            if inventory_changed {
                assert!(usable.is_none(), "a removed toolchain must be re-executed");
                assert!(refused.is_none(), "a changed inventory re-checks refusals");
                continue;
            }
            assert!(
                usable
                    .expect("an unchanged inventory keeps execution proof")
                    .usable,
                "the heartbeat refresh must not revoke a fresh success"
            );
            assert!(
                !refused
                    .expect("an unchanged inventory keeps the refusal")
                    .usable,
                "the heartbeat refresh must not turn a refusal into admission"
            );

            // Operator, reload and admission refreshes remain recheck points.
            assert!(
                probe_worker_capabilities(&worker, Duration::from_secs(5), None)
                    .await
                    .is_some(),
                "an explicit refresh must publish"
            );
            assert!(worker.toolchain_preflight_status(installed).await.is_none());
            assert!(worker.toolchain_preflight_status(missing).await.is_none());
        }
    }

    /// bd-vw8ld: on a dispatcher with 19 workers and ~1 selection/s, the first
    /// toolchain-pinned selection after each heartbeat spent seconds in
    /// worker_selection (budget 10ms, panic 50ms) re-running every refreshed
    /// worker's toolchain preflight over SSH, one candidate after another.
    /// After a heartbeat refresh of 20 workers with unchanged inventories,
    /// that selection must reuse every verdict instead of probing.
    #[tokio::test]
    async fn heartbeat_refresh_keeps_toolchain_selection_off_ssh() {
        use crate::selection::WorkerSelector;
        use rch_common::{
            CommandPriority, RequiredRuntime, SelectionReason, SelectionRequest, ToolchainInfo,
        };

        let _mock = thread_mock_transport();
        let request = SelectionRequest {
            project: "heartbeat-hot-path".to_string(),
            command: Some("cargo build".to_string()),
            command_priority: CommandPriority::Normal,
            estimated_cores: 1,
            disk_headroom_gib: 0,
            disk_observation_version: 0,
            disk_growth_version: 0,
            preferred_workers: Vec::new(),
            toolchain: Some(ToolchainInfo::new(
                "nightly",
                Some("2026-11-11".into()),
                "nightly-2026-11-11",
            )),
            required_runtime: RequiredRuntime::Rust,
            classification_duration_us: None,
            job_mode: false,
            required_tools: Vec::new(),
            source_topology: None,
            isolated_source: false,
            hook_pid: None,
        };
        let requirements = crate::admission::ExecutionRequirements::new(&request);
        let verdict_key = requirements.preflight_cache_key().unwrap().to_owned();
        // An earlier timestamp than any new probe's, so reuse is observable.
        let proven_at = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
            - 1_000;

        let pool = WorkerPool::new();
        let mut workers = Vec::new();
        for index in 0..20 {
            let id = WorkerId::new(format!("heartbeat-hot-path-{index:02}"));
            pool.add_worker(WorkerConfig {
                id: id.clone(),
                total_slots: 8,
                ..Default::default()
            })
            .await;
            let worker = pool.get(&id).await.unwrap();
            worker
                .set_capabilities(pre_refresh_capabilities(None))
                .await;
            worker
                .record_toolchain_preflight_at(verdict_key.clone(), true, None, proven_at)
                .await;
            workers.push(worker);
        }

        for worker in &workers {
            publish_heartbeat_refresh(worker).await;
            assert!(
                worker
                    .toolchain_preflight_status(&verdict_key)
                    .await
                    .is_some_and(|verdict| verdict.usable),
                "the heartbeat refresh must not revoke {verdict_key} execution proof"
            );
        }

        // A re-probe would replace a verdict's timestamp. Wall time is not
        // asserted: a debug build under a parallel suite says nothing about
        // the release selection, which completes in a few milliseconds live.
        let mut selector = WorkerSelector::new();
        selector.set_build_history(Arc::new(crate::history::BuildHistory::new(100)));
        let selected = selector.select(&pool, &request).await;
        assert_eq!(selected.reason, SelectionReason::Success);
        for worker in &workers {
            let verdict = worker.toolchain_preflight_status(&verdict_key).await;
            assert_eq!(
                verdict.map(|verdict| verdict.checked_at_unix_ms),
                Some(proven_at),
                "selection must reuse the verdict, not re-probe the worker over SSH"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn capability_refresh_respects_scaled_caller_budget_while_worker_is_loaded() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard;
        set_mock_enabled_override(Some(true));

        for scale in [1.0, 2.0, 10.0] {
            let worker = Arc::new(WorkerState::new(WorkerConfig {
                id: WorkerId::new(format!("cap-loaded-{scale}")),
                ..Default::default()
            }));
            worker
                .set_capabilities(rch_common::WorkerCapabilities {
                    rustc_version: Some("previous observation".into()),
                    ..Default::default()
                })
                .await;
            let config_guard = worker.config.write().await;
            let policy = rch_common::timing::TimingScale::try_from(scale).unwrap();
            let deadline = tokio::time::Instant::now() + policy.duration(Duration::from_secs(2));
            // Per-phase SSH allowances are deliberately longer than the caller
            // budget: the response deadline must also fence publication.
            let probe = probe_worker_capabilities_until(
                &worker,
                policy.duration(Duration::from_secs(20)),
                None,
                deadline,
            );
            tokio::pin!(probe);
            assert_health_probe_pending(probe.as_mut()).await;
            assert!(worker.try_capability_probe().is_none());
            tokio::time::advance(Duration::from_secs(3)).await;
            drop(config_guard);
            let result = probe.await;
            let cached = worker.capabilities().await;
            assert_eq!(result.is_some(), scale > 1.0, "scale={scale}");
            assert_eq!(
                cached.rustc_version.as_deref() == Some("previous observation"),
                scale == 1.0,
                "expired data must not overwrite the existing snapshot"
            );
            assert!(
                probe_worker_capabilities(&worker, Duration::from_secs(1), None)
                    .await
                    .is_some(),
                "a timed-out request must release its per-worker guard"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn capability_refresh_refuses_receipts_at_and_after_caller_deadline() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard;
        set_mock_enabled_override(Some(true));

        for lateness in [Duration::ZERO, Duration::from_secs(1)] {
            let worker = Arc::new(WorkerState::new(WorkerConfig {
                id: WorkerId::new("cap-late-receipt"),
                ..Default::default()
            }));
            worker
                .set_capabilities(rch_common::WorkerCapabilities {
                    rustc_version: Some("previous observation".into()),
                    ..Default::default()
                })
                .await;
            let config_guard = worker.config.write().await;
            let budget = Duration::from_secs(2);
            let probe = probe_worker_capabilities_until(
                &worker,
                Duration::from_secs(20),
                None,
                tokio::time::Instant::now() + budget,
            );
            tokio::pin!(probe);
            assert_health_probe_pending(probe.as_mut()).await;
            tokio::time::advance(budget + lateness).await;
            drop(config_guard);
            assert!(probe.await.is_none());
            assert_eq!(
                worker.capabilities().await.rustc_version.as_deref(),
                Some("previous observation")
            );
            assert!(worker.try_capability_probe().is_some());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn capability_refresh_zero_and_extreme_budgets_remain_bounded() {
        let _lock = test_lock().lock().await;
        let _overrides = MockOverrideGuard;
        set_mock_enabled_override(Some(true));
        let worker = Arc::new(WorkerState::new(WorkerConfig {
            id: WorkerId::new("cap-bounded"),
            ..Default::default()
        }));
        let config_guard = worker.config.write().await;
        assert!(
            probe_worker_capabilities(&worker, Duration::ZERO, None)
                .await
                .is_none()
        );
        assert!(worker.try_capability_probe().is_some());

        let probe = probe_worker_capabilities(&worker, Duration::MAX, None);
        tokio::pin!(probe);
        assert_health_probe_pending(probe.as_mut()).await;
        tokio::time::advance(rch_common::timing::MAX_CONTROL_TIMEOUT).await;
        drop(config_guard);
        assert!(probe.await.is_none());
        assert!(worker.capabilities().await.rustc_version.is_none());
        assert!(
            probe_worker_capabilities(&worker, Duration::from_secs(1), None)
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn capability_refresh_skips_busy_worker_without_blocking_other_workers() {
        let _lock = test_lock().lock().await;
        set_mock_enabled_override(Some(true));
        let worker = Arc::new(WorkerState::new(WorkerConfig {
            id: WorkerId::new("cap-busy"),
            ..Default::default()
        }));
        let other = Arc::new(WorkerState::new(WorkerConfig {
            id: WorkerId::new("cap-other"),
            ..Default::default()
        }));
        let mut existing = rch_common::WorkerCapabilities::new();
        existing.rustc_version = Some("previous observation".to_owned());
        worker.set_capabilities(existing).await;

        // Represent an in-flight caller using the same guard that the public
        // probe entry point acquires before looking up any transport.
        let active = worker.try_capability_probe().unwrap();
        let skipped = tokio::time::timeout(
            Duration::from_millis(100),
            probe_worker_capabilities(&worker, Duration::from_secs(5), None),
        )
        .await;
        let independent = probe_worker_capabilities(&other, Duration::from_secs(5), None).await;
        let unchanged = worker.capabilities().await;
        drop(active);
        let recovered = probe_worker_capabilities(&worker, Duration::from_secs(5), None).await;
        clear_mock_overrides();

        assert!(
            skipped.unwrap().is_none(),
            "busy probe must not reach transport"
        );
        assert!(independent.is_some(), "one worker must not block another");
        assert_eq!(
            unchanged.rustc_version.as_deref(),
            Some("previous observation")
        );
        assert!(
            recovered.is_some(),
            "completion must permit a later refresh"
        );
    }

    #[tokio::test]
    async fn capability_refresh_guard_recovers_after_request_cancellation() {
        let _lock = test_lock().lock().await;
        set_mock_enabled_override(Some(true));
        let worker = Arc::new(WorkerState::new(WorkerConfig {
            id: WorkerId::new("cap-cancelled"),
            ..Default::default()
        }));
        // Stall the real probe after it claims the per-worker guard, before
        // it can inspect the configuration or reach a transport.
        let config_guard = worker.config.write().await;
        let task_worker = Arc::clone(&worker);
        let task = tokio::spawn(async move {
            probe_worker_capabilities(&task_worker, Duration::from_secs(5), None).await
        });
        let claimed = tokio::time::timeout(Duration::from_secs(1), async {
            while worker.try_capability_probe().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let skipped = tokio::time::timeout(
            Duration::from_millis(100),
            probe_worker_capabilities(&worker, Duration::from_secs(5), None),
        )
        .await;
        task.abort();
        let cancelled = task.await;
        drop(config_guard);
        let recovered = probe_worker_capabilities(&worker, Duration::from_secs(5), None).await;
        clear_mock_overrides();

        assert!(claimed.is_ok(), "the real probe did not acquire its guard");
        assert!(skipped.unwrap().is_none());
        assert!(cancelled.unwrap_err().is_cancelled());
        assert!(
            recovered.is_some(),
            "a cancelled refresh must not wedge the worker"
        );
    }

    // ============================================================================
    // Tests for check_worker_health edge cases
    // ============================================================================

    #[tokio::test]
    async fn test_check_worker_health_mock_command_failure() {
        let _lock = test_lock().lock().await;
        set_mock_enabled_override(Some(true));
        set_mock_ssh_config_override(Some(MockConfig::command_failure(42, "command failed")));

        let worker_config = WorkerConfig {
            id: WorkerId::new("cmd-fail"),
            host: "cmdfail.host".to_string(),
            user: "cmduser".to_string(),
            identity_file: "~/.ssh/cmd".to_string(),
            total_slots: 4,
            priority: 50,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        };
        let worker = Arc::new(WorkerState::new(worker_config));

        let result = check_worker_health(&worker, &HealthConfig::default(), None).await;

        clear_mock_overrides();

        // Command failure should result in unhealthy
        assert!(!result.healthy);
        assert!(result.error.is_some());
    }

    #[tokio::test]
    async fn test_check_worker_health_mock_unexpected_output() {
        let _lock = test_lock().lock().await;
        set_mock_enabled_override(Some(true));
        // Create a mock config that returns success but with wrong output
        let config = MockConfig::success().with_stdout("wrong_output");
        set_mock_ssh_config_override(Some(config));

        let worker_config = WorkerConfig {
            id: WorkerId::new("bad-output"),
            host: "badout.host".to_string(),
            user: "baduser".to_string(),
            identity_file: "~/.ssh/bad".to_string(),
            total_slots: 4,
            priority: 50,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        };
        let worker = Arc::new(WorkerState::new(worker_config));

        let result = check_worker_health(&worker, &HealthConfig::default(), None).await;

        clear_mock_overrides();

        // Wrong output should result in failure
        assert!(!result.healthy);
        assert!(result.error.is_some());
        assert!(result.error.unwrap().contains("Unexpected response"));
    }

    // ============================================================================
    // Tests for WorkerHealth new() method
    // ============================================================================

    #[test]
    fn test_worker_health_new() {
        let _guard = test_guard!();
        let health = WorkerHealth::new();

        assert!(health.last_result.is_none());
        assert_eq!(health.current_status, WorkerStatus::Healthy);
        assert_eq!(health.circuit.state(), CircuitState::Closed);
        assert!(health.last_error.is_none());
    }

    // ============================================================================
    // Tests for circuit stats accessor
    // ============================================================================

    #[test]
    fn test_worker_health_circuit_stats() {
        let _guard = test_guard!();
        let config = HealthConfig::default();
        let mut health = WorkerHealth::default();

        // Record some failures to change stats
        health.update(
            HealthCheckResult::failure("Error 1".to_string()),
            &config,
            "test-worker",
        );
        health.update(
            HealthCheckResult::failure("Error 2".to_string()),
            &config,
            "test-worker",
        );

        let stats = health.circuit_stats();
        assert_eq!(stats.consecutive_failures(), 2);
    }

    // ============================================================================
    // Tests for is_mock_transport helper
    // ============================================================================

    #[test]
    fn test_is_mock_transport_disabled() {
        let _guard = test_guard!();
        // Note: Don't call clear_mock_overrides() at test start - it breaks the
        // push/pop semantics of the active_scopes mechanism and causes race
        // conditions with parallel tests. Instead, just set the override directly.

        let worker = WorkerState::new(WorkerConfig {
            id: WorkerId::new("transport-test"),
            host: "transport.host".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/key".to_string(),
            total_slots: 4,
            priority: 100,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        });

        // When mock is not enabled, is_mock_transport returns false
        set_mock_enabled_override(Some(false));
        assert!(!is_mock_transport(&worker));
        clear_mock_overrides();
    }

    #[test]
    fn test_is_mock_transport_enabled() {
        let _guard = test_guard!();

        let worker = WorkerState::new(WorkerConfig {
            id: WorkerId::new("transport-test-2"),
            host: "transport2.host".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/key".to_string(),
            total_slots: 4,
            priority: 100,
            tags: vec![],
            tools: Vec::new(),
            remote_base: None,
        });

        set_mock_enabled_override(Some(true));
        assert!(is_mock_transport(&worker));
        clear_mock_overrides();
    }

    // ============================================================================
    // Edge case tests for circuit state transitions
    // ============================================================================

    #[test]
    fn test_circuit_stays_open_with_long_cooldown() {
        let _guard = test_guard!();
        let config = HealthConfig {
            circuit: CircuitBreakerConfig {
                failure_threshold: 2,
                open_cooldown_secs: 3600, // Long cooldown
                ..Default::default()
            },
            ..Default::default()
        };
        let mut health = WorkerHealth::default();

        // Fail enough to open circuit
        for _ in 0..2 {
            health.update(
                HealthCheckResult::failure("Error".to_string()),
                &config,
                "test-worker",
            );
        }

        // Circuit should be Open (not HalfOpen) because cooldown hasn't elapsed
        assert_eq!(health.circuit_state(), CircuitState::Open);
        assert_eq!(health.status(), WorkerStatus::Unreachable);
    }

    #[test]
    fn test_success_clears_consecutive_failures() {
        let _guard = test_guard!();
        let config = HealthConfig {
            circuit: CircuitBreakerConfig {
                failure_threshold: 5, // High threshold
                ..Default::default()
            },
            ..Default::default()
        };
        let mut health = WorkerHealth::default();

        // Record 3 failures
        for _ in 0..3 {
            health.update(
                HealthCheckResult::failure("Error".to_string()),
                &config,
                "test-worker",
            );
        }
        assert_eq!(health.circuit_stats().consecutive_failures(), 3);

        // Success should reset consecutive failures
        health.update(HealthCheckResult::success(50), &config, "test-worker");
        assert_eq!(health.circuit_stats().consecutive_failures(), 0);
    }

    #[test]
    fn test_degraded_status_on_slow_response() {
        let _guard = test_guard!();
        let config = HealthConfig {
            degraded_threshold_ms: 1000, // 1 second threshold
            ..Default::default()
        };
        let mut health = WorkerHealth::default();

        // Slow but successful response
        health.update(HealthCheckResult::success(1500), &config, "test-worker");

        assert_eq!(health.circuit_state(), CircuitState::Closed);
        assert_eq!(health.status(), WorkerStatus::Degraded);
    }

    #[test]
    fn test_healthy_status_on_fast_response() {
        let _guard = test_guard!();
        let config = HealthConfig {
            degraded_threshold_ms: 1000,
            ..Default::default()
        };
        let mut health = WorkerHealth::default();

        // Fast successful response
        health.update(HealthCheckResult::success(500), &config, "test-worker");

        assert_eq!(health.circuit_state(), CircuitState::Closed);
        assert_eq!(health.status(), WorkerStatus::Healthy);
    }

    #[tokio::test]
    async fn background_disk_refresh_coalesces_triggers_and_skips_disabled_workers() {
        struct MockProbeGuard;
        impl Drop for MockProbeGuard {
            fn drop(&mut self) {
                rch_common::mock::clear_thread_mock_override();
            }
        }
        rch_common::mock::set_thread_mock_override(Some(true));
        let _mock = MockProbeGuard;

        let ssh_pool = Some(Arc::new(rch_common::SshPool::new(
            rch_common::SshOptions::default(),
        )));

        // Disabled worker must not be probed in the background.
        let disabled = Arc::new(WorkerState::new(WorkerConfig {
            id: WorkerId::new("bg-disabled"),
            total_slots: 4,
            ..Default::default()
        }));
        disabled.disable(Some("maintenance".into())).await;
        spawn_background_disk_capacity_refresh(Arc::clone(&disabled), ssh_pool.clone());
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            disabled.disk_capacity_observation().await.is_none(),
            "disabled worker must not receive background disk-capacity refreshes"
        );
        assert!(!disabled.disk_refresh_runner_active());

        // Overlapping triggers coalesce behind a held pre-completion probe and
        // publish a fresh post-release observation once the held probe exits.
        let worker = Arc::new(WorkerState::new(WorkerConfig {
            id: WorkerId::new("bg-coalesce"),
            total_slots: 4,
            ..Default::default()
        }));
        let held_probe = worker.try_capability_probe().unwrap();
        let trigger_time = std::time::Instant::now();
        for _ in 0..5 {
            spawn_background_disk_capacity_refresh(Arc::clone(&worker), ssh_pool.clone());
        }
        assert!(worker.disk_refresh_runner_active());
        tokio::task::yield_now().await;
        assert!(
            worker.disk_capacity_observation().await.is_none(),
            "background refresh must wait for the held probe instead of overlapping"
        );
        drop(held_probe);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while worker.disk_capacity_observation().await.is_none()
            || worker.disk_refresh_runner_active()
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "coalesced background refresh should publish and exit cleanly"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let obs = worker.disk_capacity_observation().await.unwrap();
        assert!(
            obs.observed_at() >= trigger_time,
            "published observation must be stamped after the trigger"
        );
        assert!(!worker.disk_capacity_refresh_pending());
        assert!(!worker.disk_refresh_runner_active());
    }
}
