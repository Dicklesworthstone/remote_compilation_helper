//! Prometheus metrics for the RCH daemon.
//!
//! This module provides comprehensive observability metrics including:
//! - Worker metrics (status, slots, latency)
//! - Build metrics (total, active, duration)
//! - Transfer metrics (duration, bytes and files; nothing measures a
//!   compression ratio)
//! - Circuit breaker metrics (state, failures, trips, recoveries)
//! - Decision latency metrics (CRITICAL for AGENTS.md compliance)
//! - OpenTelemetry tracing support (optional)
//!
//! Command classification happens in the hook, per invocation; commands it
//! rejects never reach the daemon, so rchd exports no per-tier classification
//! counts. It records the classification time `rch exec` reports with a
//! command's selection in `rch_decision_latency_seconds{decision_type="compilation"}`.

// Allow dead code for metric helpers that are part of the public API but not yet used
// These will be used as the metrics integration is completed
#![allow(dead_code)]

pub mod budget;
pub mod latency;
pub mod tracing;

use crate::workers::WorkerPool;
use anyhow::Result;
use lazy_static::lazy_static;
use prometheus::{
    CounterVec, Encoder, GaugeVec, HistogramOpts, HistogramVec, Opts, Registry, TextEncoder,
};
use rch_common::{
    CircuitEventCounts, CommandTimingBreakdown, ReleaseTransferCounts, SelectionReason,
    WorkerStatus,
};
use std::time::{Duration, Instant};

lazy_static! {
    /// Global Prometheus registry for all RCH metrics.
    pub static ref REGISTRY: Registry = Registry::new();

    // =========================================================================
    // Worker Metrics
    // =========================================================================

    /// Legacy probe gauge. Keep its values stable for deployed dashboards.
    pub static ref WORKER_STATUS: GaugeVec = GaugeVec::new(
        Opts::new("rch_worker_status", "Last probe status (0=down or inactive, 1=healthy, 2=degraded or draining)"),
        &["worker", "status"]
    ).expect("Failed to create WORKER_STATUS metric");

    /// Current pool membership and lifecycle, including workers that skip probes.
    static ref WORKER_STATE: GaugeVec = GaugeVec::new(
        Opts::new("rch_worker_state", "Worker state (0=unreachable or bypassed, 1=healthy, 2=degraded, 3=draining, 4=drained, 5=disabled)"),
        &["worker"]
    ).expect("Failed to create WORKER_STATE metric");

    /// Total build slots per worker.
    pub static ref WORKER_SLOTS_TOTAL: GaugeVec = GaugeVec::new(
        Opts::new("rch_worker_slots_total", "Total build slots per worker"),
        &["worker"]
    ).expect("Failed to create WORKER_SLOTS_TOTAL metric");

    /// Available build slots per worker.
    pub static ref WORKER_SLOTS_AVAILABLE: GaugeVec = GaugeVec::new(
        Opts::new("rch_worker_slots_available", "Available build slots per worker"),
        &["worker"]
    ).expect("Failed to create WORKER_SLOTS_AVAILABLE metric");

    /// Worker health check latency in milliseconds.
    pub static ref WORKER_LATENCY: HistogramVec = HistogramVec::new(
        HistogramOpts::new("rch_worker_latency_ms", "Worker health check latency in milliseconds")
            .buckets(vec![1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0]),
        &["worker"]
    ).expect("Failed to create WORKER_LATENCY metric");

    /// Unix timestamp of last successful health check per worker.
    pub static ref WORKER_LAST_SEEN: GaugeVec = GaugeVec::new(
        Opts::new("rch_worker_last_seen_timestamp", "Unix timestamp of last successful health check"),
        &["worker"]
    ).expect("Failed to create WORKER_LAST_SEEN metric");

    // =========================================================================
    // Circuit Breaker Metrics
    // =========================================================================

    /// Circuit breaker state (0=closed, 1=half_open, 2=open).
    pub static ref CIRCUIT_STATE: GaugeVec = GaugeVec::new(
        Opts::new("rch_circuit_state", "Circuit breaker state (0=closed, 1=half_open, 2=open)"),
        &["worker"]
    ).expect("Failed to create CIRCUIT_STATE metric");

    /// Total failures triggering circuit breaker.
    pub static ref CIRCUIT_FAILURES_TOTAL: CounterVec = CounterVec::new(
        Opts::new("rch_circuit_failures_total", "Total failures triggering circuit"),
        &["worker"]
    ).expect("Failed to create CIRCUIT_FAILURES_TOTAL metric");

    /// Total circuit trips to open state.
    pub static ref CIRCUIT_TRIPS_TOTAL: CounterVec = CounterVec::new(
        Opts::new("rch_circuit_trips_total", "Total circuit trips to open"),
        &["worker"]
    ).expect("Failed to create CIRCUIT_TRIPS_TOTAL metric");

    /// Total recoveries from open to closed state.
    pub static ref CIRCUIT_RECOVERIES_TOTAL: CounterVec = CounterVec::new(
        Opts::new("rch_circuit_recoveries_total", "Total recoveries to closed"),
        &["worker"]
    ).expect("Failed to create CIRCUIT_RECOVERIES_TOTAL metric");

    // =========================================================================
    // Build Metrics
    // =========================================================================

    /// Total builds by result and location.
    pub static ref BUILDS_TOTAL: CounterVec = CounterVec::new(
        Opts::new("rch_builds_total", "Total builds"),
        &["result", "location"]
    ).expect("Failed to create BUILDS_TOTAL metric");

    /// Currently active builds by location.
    pub static ref BUILDS_ACTIVE: GaugeVec = GaugeVec::new(
        Opts::new("rch_builds_active", "Currently active builds"),
        &["location"]
    ).expect("Failed to create BUILDS_ACTIVE metric");

    /// Duration of completed remote builds whose command ran, in seconds.
    /// Remote builds commonly run for minutes, so buckets reach an hour.
    pub static ref BUILD_DURATION: HistogramVec = HistogramVec::new(
        HistogramOpts::new(
            "rch_build_duration_seconds",
            "Duration of completed remote builds whose command ran, in seconds"
        )
        .buckets(vec![
            0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0, 600.0, 1200.0, 1800.0,
            3600.0,
        ]),
        &["location"]
    ).expect("Failed to create BUILD_DURATION metric");

    /// Pending builds in queue.
    pub static ref BUILD_QUEUE_DEPTH: prometheus::Gauge = prometheus::Gauge::new(
        "rch_build_queue_depth", "Pending builds in queue"
    ).expect("Failed to create BUILD_QUEUE_DEPTH metric");

    // =========================================================================
    // Transfer Metrics
    //
    // The hook's release of each remote build carries what it uploaded and
    // downloaded: durations, bytes and files (bd-50j5k). Its bytes are those
    // moved on the wire, with no uncompressed size, so nothing measures a
    // compression ratio and that family stays empty.
    // =========================================================================

    /// Bytes the hook's releases report moving on the wire, by direction.
    pub static ref TRANSFER_BYTES_TOTAL: CounterVec = CounterVec::new(
        Opts::new(
            "rch_transfer_bytes_total",
            "Bytes completed remote builds moved on the wire (source upload; artifact and \
             result download), as the hook reports them at release"
        ),
        &["direction"]
    ).expect("Failed to create TRANSFER_BYTES_TOTAL metric");

    /// Files the hook's releases report moving, by direction.
    pub static ref TRANSFER_FILES_TOTAL: CounterVec = CounterVec::new(
        Opts::new(
            "rch_transfer_files_total",
            "Files completed remote builds moved (source upload; artifact and result download), \
             as the hook reports them at release"
        ),
        &["direction"]
    ).expect("Failed to create TRANSFER_FILES_TOTAL metric");

    /// Hook-reported upload (`sync_up`) and artifact download (`sync_down`)
    /// duration of each completed remote build, in seconds.
    pub static ref TRANSFER_DURATION: HistogramVec = HistogramVec::new(
        HistogramOpts::new(
            "rch_transfer_duration_seconds",
            "Source upload and artifact download duration of completed remote builds, in seconds"
        )
        .buckets(vec![0.1, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0]),
        &["direction"]
    ).expect("Failed to create TRANSFER_DURATION metric");

    // =========================================================================
    // Daemon Metrics
    // =========================================================================

    /// Daemon uptime in seconds, set when the metrics are scraped.
    pub static ref DAEMON_UPTIME: prometheus::Gauge = prometheus::Gauge::new(
        "rch_daemon_uptime_seconds", "Daemon uptime in seconds"
    ).expect("Failed to create DAEMON_UPTIME metric");

    /// Daemon version info (always 1, with version label).
    pub static ref DAEMON_INFO: GaugeVec = GaugeVec::new(
        Opts::new("rch_daemon_info", "Daemon version info (always 1)"),
        &["version"]
    ).expect("Failed to create DAEMON_INFO metric");

    /// Open connections on the daemon's Unix socket.
    pub static ref DAEMON_CONNECTIONS_ACTIVE: prometheus::Gauge = prometheus::Gauge::new(
        "rch_daemon_connections_active", "Open connections on the daemon socket"
    ).expect("Failed to create DAEMON_CONNECTIONS_ACTIVE metric");

    /// Total API requests by endpoint.
    pub static ref DAEMON_REQUESTS_TOTAL: CounterVec = CounterVec::new(
        Opts::new("rch_daemon_requests_total", "Total API requests"),
        &["endpoint"]
    ).expect("Failed to create DAEMON_REQUESTS_TOTAL metric");

    // =========================================================================
    // Decision Latency Metrics (CRITICAL for AGENTS.md compliance)
    // =========================================================================

    /// Decision latency histogram with fine-grained buckets.
    /// Non-compilation must be < 1ms, compilation must be < 5ms (95th percentile).
    pub static ref DECISION_LATENCY: HistogramVec = HistogramVec::new(
        HistogramOpts::new("rch_decision_latency_seconds", "Decision latency in seconds")
            .buckets(vec![
                0.0001,   // 100µs
                0.0002,   // 200µs
                0.0005,   // 500µs
                0.001,    // 1ms   <-- non-compilation budget
                0.002,    // 2ms
                0.005,    // 5ms   <-- compilation budget
                0.01,     // 10ms
                0.025,    // 25ms
                0.05,     // 50ms
                0.1,      // 100ms
            ]),
        &["decision_type"]  // "non_compilation" or "compilation"
    ).expect("Failed to create DECISION_LATENCY metric");

    /// Decision latency budget violations.
    pub static ref DECISION_BUDGET_VIOLATIONS: CounterVec = CounterVec::new(
        Opts::new("rch_decision_budget_violations_total", "Decision latency budget violations"),
        &["decision_type"]
    ).expect("Failed to create DECISION_BUDGET_VIOLATIONS metric");

    /// Decision latency panic-threshold violations.
    pub static ref DECISION_PANIC_THRESHOLD_VIOLATIONS: CounterVec = CounterVec::new(
        Opts::new(
            "rch_decision_panic_threshold_violations_total",
            "Decision latency violations exceeding panic thresholds"
        ),
        &["decision_type"]
    ).expect("Failed to create DECISION_PANIC_THRESHOLD_VIOLATIONS metric");

    // =========================================================================
    // Reliability Metrics (bd-vvmd.6.2)
    // =========================================================================

    /// Reliability and preflight decisions by service and outcome.
    pub static ref RELIABILITY_DECISIONS_TOTAL: CounterVec = CounterVec::new(
        Opts::new(
            "rch_reliability_decisions_total",
            "Reliability, preflight, and remediation decisions by service and outcome"
        ),
        &["service", "outcome"]
    ).expect("Failed to create RELIABILITY_DECISIONS_TOTAL metric");

    /// Reliability decision latency by service and outcome.
    pub static ref RELIABILITY_DECISION_LATENCY: HistogramVec = HistogramVec::new(
        HistogramOpts::new(
            "rch_reliability_decision_latency_seconds",
            "Reliability decision latency in seconds"
        )
        .buckets(vec![
            0.0001, // 100us
            0.0005, // 500us
            0.001,  // 1ms
            0.005,  // 5ms
            0.01,   // 10ms
            0.05,   // 50ms
            0.1,    // 100ms
            0.5,    // 500ms
            1.0,    // 1s
            5.0,    // 5s
        ]),
        &["service", "outcome"]
    ).expect("Failed to create RELIABILITY_DECISION_LATENCY metric");

    /// Reliability and remediation errors by service and normalized kind.
    pub static ref RELIABILITY_ERRORS_TOTAL: CounterVec = CounterVec::new(
        Opts::new(
            "rch_reliability_errors_total",
            "Reliability and remediation errors by service and normalized kind"
        ),
        &["service", "error_kind"]
    ).expect("Failed to create RELIABILITY_ERRORS_TOTAL metric");

    /// Selections that found no worker, by selection reason, and queued
    /// builds that timed out (`queue_timeout`).
    pub static ref LOCAL_FALLBACK_REASON_TOTAL: CounterVec = CounterVec::new(
        Opts::new(
            "rch_local_fallback_reason_total",
            "Selections that found no worker, by selection reason, and queued builds that timed out"
        ),
        &["reason"]
    ).expect("Failed to create LOCAL_FALLBACK_REASON_TOTAL metric");
}

/// Serializes scrapes, so each encodes the uptime it set.
static SCRAPE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Build the full list of daemon-owned Prometheus collectors registered into [`REGISTRY`].
fn daemon_collectors() -> Vec<Box<dyn prometheus::core::Collector>> {
    vec![
        // Worker metrics
        Box::new(WORKER_STATE.clone()),
        Box::new(WORKER_STATUS.clone()),
        Box::new(WORKER_SLOTS_TOTAL.clone()),
        Box::new(WORKER_SLOTS_AVAILABLE.clone()),
        Box::new(WORKER_LATENCY.clone()),
        Box::new(WORKER_LAST_SEEN.clone()),
        // Circuit breaker metrics
        Box::new(CIRCUIT_STATE.clone()),
        Box::new(CIRCUIT_FAILURES_TOTAL.clone()),
        Box::new(CIRCUIT_TRIPS_TOTAL.clone()),
        Box::new(CIRCUIT_RECOVERIES_TOTAL.clone()),
        // Build metrics
        Box::new(BUILDS_TOTAL.clone()),
        Box::new(BUILDS_ACTIVE.clone()),
        Box::new(BUILD_DURATION.clone()),
        Box::new(BUILD_QUEUE_DEPTH.clone()),
        // Transfer metrics
        Box::new(TRANSFER_BYTES_TOTAL.clone()),
        Box::new(TRANSFER_FILES_TOTAL.clone()),
        Box::new(TRANSFER_DURATION.clone()),
        // Daemon metrics
        Box::new(DAEMON_UPTIME.clone()),
        Box::new(DAEMON_INFO.clone()),
        Box::new(DAEMON_CONNECTIONS_ACTIVE.clone()),
        Box::new(DAEMON_REQUESTS_TOTAL.clone()),
        // Decision latency metrics (CRITICAL)
        Box::new(DECISION_LATENCY.clone()),
        Box::new(DECISION_BUDGET_VIOLATIONS.clone()),
        Box::new(DECISION_PANIC_THRESHOLD_VIOLATIONS.clone()),
        // Reliability metrics
        Box::new(RELIABILITY_DECISIONS_TOTAL.clone()),
        Box::new(RELIABILITY_DECISION_LATENCY.clone()),
        Box::new(RELIABILITY_ERRORS_TOTAL.clone()),
        Box::new(LOCAL_FALLBACK_REASON_TOTAL.clone()),
    ]
}

/// Register all daemon-owned metrics with the supplied registry.
pub(crate) fn register_metrics_into(registry: &Registry) -> Result<()> {
    for collector in daemon_collectors() {
        registry.register(collector)?;
    }

    // Both directions start at 0, so the first release's counts show up in
    // rate() and increase() rather than as the first sample.
    for direction in ["upload", "download"] {
        let _ = TRANSFER_BYTES_TOTAL.with_label_values(&[direction]);
        let _ = TRANSFER_FILES_TOTAL.with_label_values(&[direction]);
    }

    Ok(())
}

/// Register all metrics with the global registry.
///
/// Should be called once at daemon startup.
pub fn register_metrics() -> Result<()> {
    register_metrics_into(&REGISTRY)
}

/// Encode all metrics as Prometheus text format.
pub fn encode_metrics() -> Result<String> {
    let encoder = TextEncoder::new();
    let mut buffer = Vec::new();
    encoder.encode(&REGISTRY.gather(), &mut buffer)?;
    Ok(String::from_utf8(buffer)?)
}

/// Answer a scrape: bring the values read on demand up to date, then encode.
///
/// Uptime is set from the daemon's start, and each worker's circuit failures,
/// trips and recoveries counted since the previous scrape are added to their
/// counters. Both the HTTP and the socket `/metrics` routes use this.
pub async fn encode_scrape(pool: &WorkerPool, started_at: Instant) -> Result<String> {
    let _scrape = SCRAPE.lock().await;
    set_daemon_uptime(started_at.elapsed());
    // Rebuild under the scrape lock. Administrative transitions can happen
    // without a health check, and removed peers must leave the denominator.
    WORKER_STATE.reset();
    for worker in pool.all_workers().await {
        let worker_id = worker.config.read().await.id.clone();
        let state = match worker.status().await {
            WorkerStatus::Unreachable => 0.0,
            WorkerStatus::Healthy => 1.0,
            WorkerStatus::Degraded => 2.0,
            WorkerStatus::Draining => 3.0,
            WorkerStatus::Drained => 4.0,
            WorkerStatus::Disabled => 5.0,
        };
        WORKER_STATE
            .with_label_values(&[worker_id.as_str()])
            .set(state);
        let events = worker.take_circuit_event_counts().await;
        record_circuit_events(worker_id.as_str(), events);
    }
    encode_metrics()
}

// ============================================================================
// Worker Metric Helpers
// ============================================================================

/// Update worker status metric.
pub fn set_worker_status(worker_id: &str, status: &str, value: f64) {
    WORKER_STATUS
        .with_label_values(&[worker_id, status])
        .set(value);
}

/// Update worker slots total.
pub fn set_worker_slots_total(worker_id: &str, total: u32) {
    WORKER_SLOTS_TOTAL
        .with_label_values(&[worker_id])
        .set(f64::from(total));
}

/// Update worker slots available.
pub fn set_worker_slots_available(worker_id: &str, available: u32) {
    WORKER_SLOTS_AVAILABLE
        .with_label_values(&[worker_id])
        .set(f64::from(available));
}

/// Record worker health check latency.
pub fn observe_worker_latency(worker_id: &str, latency_ms: f64) {
    WORKER_LATENCY
        .with_label_values(&[worker_id])
        .observe(latency_ms);
}

/// Update worker last seen timestamp.
pub fn set_worker_last_seen(worker_id: &str, timestamp: f64) {
    WORKER_LAST_SEEN
        .with_label_values(&[worker_id])
        .set(timestamp);
}

// ============================================================================
// Circuit Breaker Metric Helpers
// ============================================================================

/// Update circuit breaker state (0=closed, 1=half_open, 2=open).
pub fn set_circuit_state(worker_id: &str, state: u8) {
    CIRCUIT_STATE
        .with_label_values(&[worker_id])
        .set(f64::from(state));
}

/// Add a worker's circuit failures, trips and recoveries to their counters.
///
/// Zero counts still create the worker's series, so the first real event shows
/// up in `increase()` and `rate()` rather than becoming the starting sample.
pub fn record_circuit_events(worker_id: &str, events: CircuitEventCounts) {
    CIRCUIT_FAILURES_TOTAL
        .with_label_values(&[worker_id])
        .inc_by(events.failures as f64);
    CIRCUIT_TRIPS_TOTAL
        .with_label_values(&[worker_id])
        .inc_by(events.trips as f64);
    CIRCUIT_RECOVERIES_TOTAL
        .with_label_values(&[worker_id])
        .inc_by(events.recoveries as f64);
}

// ============================================================================
// Build Metric Helpers
// ============================================================================

/// Record a completed build.
pub fn inc_build_total(result: &str, location: &str) {
    BUILDS_TOTAL.with_label_values(&[result, location]).inc();
}

/// Increment active builds.
pub fn inc_active_builds(location: &str) {
    BUILDS_ACTIVE.with_label_values(&[location]).inc();
}

/// Decrement active builds.
pub fn dec_active_builds(location: &str) {
    BUILDS_ACTIVE.with_label_values(&[location]).dec();
}

/// Record build duration.
pub fn observe_build_duration(location: &str, duration_secs: f64) {
    BUILD_DURATION
        .with_label_values(&[location])
        .observe(duration_secs);
}

/// Set build queue depth on both the daemon and remediation Prometheus gauges.
pub fn set_build_queue_depth(depth: usize) {
    BUILD_QUEUE_DEPTH.set(depth as f64);
    rch_telemetry::remediation::set_queue_depth(depth);
}

// ============================================================================
// Transfer Metric Helpers
// ============================================================================

/// Record bytes transferred.
pub fn inc_transfer_bytes(direction: &str, bytes: u64) {
    TRANSFER_BYTES_TOTAL
        .with_label_values(&[direction])
        .inc_by(bytes as f64);
}

/// Record files transferred.
pub fn inc_transfer_files(direction: &str, files: u64) {
    TRANSFER_FILES_TOTAL
        .with_label_values(&[direction])
        .inc_by(files as f64);
}

/// Record transfer duration.
pub fn observe_transfer_duration(direction: &str, duration_secs: f64) {
    TRANSFER_DURATION
        .with_label_values(&[direction])
        .observe(duration_secs);
}

/// Record the upload and download durations a completed build's release reported.
pub fn observe_transfer_timing(timing: &CommandTimingBreakdown) {
    if let Some(upload) = timing.sync_up {
        observe_transfer_duration("upload", upload.as_secs_f64());
    }
    if let Some(download) = timing.sync_down {
        observe_transfer_duration("download", download.as_secs_f64());
    }
}

/// Add the bytes and files a completed build's release reported to the
/// upload and download counters (and remediation artifact-retrieval counters).
pub fn record_transfer_counts(transfer: &ReleaseTransferCounts) {
    inc_transfer_bytes("upload", transfer.upload_bytes);
    inc_transfer_files("upload", transfer.upload_files);
    inc_transfer_bytes("download", transfer.download_bytes);
    inc_transfer_files("download", transfer.download_files);
    if transfer.download_files > 0 || transfer.download_bytes > 0 {
        rch_telemetry::remediation::record_artifact_retrieval(
            rch_common::artifact_cost::RetrievalMode::Glob,
            transfer.download_files,
            transfer.download_bytes,
        );
    }
}

// ============================================================================
// Daemon Metric Helpers
// ============================================================================

/// Set daemon uptime.
pub fn set_daemon_uptime(uptime: Duration) {
    DAEMON_UPTIME.set(uptime.as_secs_f64());
}

/// Set daemon info (call once at startup).
pub fn set_daemon_info(version: &str) {
    DAEMON_INFO.with_label_values(&[version]).set(1.0);
}

/// One open daemon socket connection, counted in
/// `rch_daemon_connections_active` for as long as this value lives.
#[must_use = "the connection stops counting when this is dropped"]
pub struct ActiveConnection(());

impl ActiveConnection {
    /// Start counting a newly accepted connection.
    pub fn open() -> Self {
        DAEMON_CONNECTIONS_ACTIVE.inc();
        Self(())
    }
}

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        DAEMON_CONNECTIONS_ACTIVE.dec();
    }
}

/// Record an API request.
pub fn inc_requests(endpoint: &str) {
    DAEMON_REQUESTS_TOTAL.with_label_values(&[endpoint]).inc();
}

// ============================================================================
// Reliability Metric Helpers
// ============================================================================

fn normalize_reliability_service_label(service: &str) -> &'static str {
    match service {
        "selection" => "selection",
        "preflight_convergence" => "preflight_convergence",
        "preflight_pressure" => "preflight_pressure",
        "reliability_aggregate" => "reliability_aggregate",
        "reliability_preflight" => "reliability_preflight",
        "convergence_signal" => "convergence_signal",
        "pressure_signal" => "pressure_signal",
        "process_signal" => "process_signal",
        "cancellation_signal" => "cancellation_signal",
        "process_triage_pipeline" => "process_triage_pipeline",
        "process_triage_action" => "process_triage_action",
        _ => "other",
    }
}

fn normalize_reliability_outcome_label(outcome: &str) -> &'static str {
    match outcome {
        "success" => "success",
        "failure" => "failure",
        "fallback" => "fallback",
        "admit" => "admit",
        "reject" => "reject",
        "ready" => "ready",
        "drifting" => "drifting",
        "converging" => "converging",
        "stale" => "stale",
        "failed" => "failed",
        "healthy" => "healthy",
        "warning" => "warning",
        "critical" => "critical",
        "telemetry_gap" => "telemetry_gap",
        "quarantined" => "quarantined",
        "degraded" => "degraded",
        "probing_recovery" => "probing_recovery",
        "clean" => "clean",
        "elevated" => "elevated",
        "applied" => "applied",
        "partially_applied" => "partially_applied",
        "escalated_no_action" => "escalated_no_action",
        "rejected_by_policy" => "rejected_by_policy",
        "executed" => "executed",
        "skipped" => "skipped",
        "escalated" => "escalated",
        "missing_service" => "missing_service",
        _ => "other",
    }
}

fn normalize_reliability_error_kind_label(error_kind: &str) -> &'static str {
    match error_kind {
        "invalid_request" => "invalid_request",
        "concurrent_limit" => "concurrent_limit",
        "worker_cooldown" => "worker_cooldown",
        "pipeline_timeout" => "pipeline_timeout",
        "action_failed" => "action_failed",
        "selection_error" => "selection_error",
        "convergence_failed" => "convergence_failed",
        "preflight_blocked" => "preflight_blocked",
        "critical_pressure" => "critical_pressure",
        "quarantined" => "quarantined",
        _ => "other",
    }
}

/// The label of a selection reason, one per `SelectionReason` variant (the
/// payload of a parameterized reason is not part of it, so the label set stays
/// bounded). A new variant cannot compile without one.
pub(crate) fn selection_reason_label(reason: &SelectionReason) -> &'static str {
    match reason {
        SelectionReason::Success => "success",
        SelectionReason::NoWorkersConfigured => "no_workers_configured",
        SelectionReason::AllWorkersUnreachable => "all_workers_unreachable",
        SelectionReason::AllCircuitsOpen => "all_circuits_open",
        SelectionReason::AllWorkersBusy => "all_workers_busy",
        SelectionReason::NoWorkersPassedHealth => "no_workers_passed_health",
        SelectionReason::AllWorkersFailedPreflight => "all_workers_failed_preflight",
        SelectionReason::SourceTopologyIncompatible => "source_topology_incompatible",
        SelectionReason::AllWorkersFailedConvergence => "all_workers_failed_convergence",
        SelectionReason::NoAdmissibleWorkers(_) => "no_admissible_workers",
        SelectionReason::NoMatchingWorkers => "no_matching_workers",
        SelectionReason::NoWorkersWithRuntime(_) => "no_workers_with_runtime",
        SelectionReason::SelectionError(_) => "selection_error",
        SelectionReason::AffinityPinned => "affinity_pinned",
        SelectionReason::AffinityFallback => "affinity_fallback",
    }
}

/// Record a reliability decision with latency and normalized labels.
pub fn observe_reliability_decision(service: &str, outcome: &str, duration: Duration) {
    let service = normalize_reliability_service_label(service);
    let outcome = normalize_reliability_outcome_label(outcome);
    RELIABILITY_DECISIONS_TOTAL
        .with_label_values(&[service, outcome])
        .inc();
    RELIABILITY_DECISION_LATENCY
        .with_label_values(&[service, outcome])
        .observe(duration.as_secs_f64());
}

/// Increment a normalized reliability error counter.
pub fn inc_reliability_error(service: &str, error_kind: &str) {
    RELIABILITY_ERRORS_TOTAL
        .with_label_values(&[
            normalize_reliability_service_label(service),
            normalize_reliability_error_kind_label(error_kind),
        ])
        .inc();
}

/// Count a selection that left its build without a worker, labelled by its
/// selection reason.
pub fn inc_local_fallback_for_selection(reason: &SelectionReason) {
    LOCAL_FALLBACK_REASON_TOTAL
        .with_label_values(&[selection_reason_label(reason)])
        .inc();
}

/// Count a queued build whose wait for a worker timed out.
pub fn inc_local_fallback_queue_timeout() {
    LOCAL_FALLBACK_REASON_TOTAL
        .with_label_values(&["queue_timeout"])
        .inc();
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::tracing::info;
    use rch_common::test_guard;

    fn setup_tracing() {
        let _ = tracing_subscriber::fmt()
            .with_test_writer()
            .with_max_level(::tracing::Level::INFO)
            .try_init();
    }

    #[test]
    fn test_metrics_registration() {
        let _guard = test_guard!();
        setup_tracing();
        info!("TEST START: test_metrics_registration");

        // Create a new registry for testing (don't pollute global)
        let test_registry = Registry::new();

        info!("INPUT: Creating counter metric with label");
        let counter =
            CounterVec::new(Opts::new("test_counter", "A test counter"), &["label"]).unwrap();
        test_registry.register(Box::new(counter.clone())).unwrap();

        // Increment the counter
        counter.with_label_values(&["value"]).inc();
        info!("ACTION: Incremented counter once");

        // Gather and verify
        let metrics = test_registry.gather();
        assert!(!metrics.is_empty());
        let names: Vec<_> = metrics.iter().map(|m| m.name()).collect();
        assert!(names.contains(&"test_counter"));

        info!("VERIFY: Metric registered and gatherable");
        info!("TEST PASS: test_metrics_registration");
    }

    #[test]
    fn test_histogram_observe() {
        let _guard = test_guard!();
        setup_tracing();
        info!("TEST START: test_histogram_observe");

        let histogram = prometheus::Histogram::with_opts(
            HistogramOpts::new("test_histogram", "A test histogram")
                .buckets(vec![0.1, 0.5, 1.0, 5.0]),
        )
        .unwrap();

        info!("INPUT: Observing values 0.3, 0.8, 3.0");
        histogram.observe(0.3);
        histogram.observe(0.8);
        histogram.observe(3.0);

        assert_eq!(histogram.get_sample_count(), 3);
        info!(
            "VERIFY: Histogram has {} samples",
            histogram.get_sample_count()
        );
        info!("TEST PASS: test_histogram_observe");
    }

    #[test]
    fn test_gauge_set() {
        let _guard = test_guard!();
        setup_tracing();
        info!("TEST START: test_gauge_set");

        let gauge = prometheus::Gauge::new("test_gauge", "A test gauge").unwrap();

        info!("INPUT: Setting gauge to 42.0");
        gauge.set(42.0);
        assert_eq!(gauge.get(), 42.0);

        info!("ACTION: Incrementing gauge");
        gauge.inc();
        assert_eq!(gauge.get(), 43.0);

        info!("ACTION: Decrementing gauge");
        gauge.dec();
        assert_eq!(gauge.get(), 42.0);

        info!("VERIFY: Gauge operations work correctly");
        info!("TEST PASS: test_gauge_set");
    }

    #[test]
    fn test_encode_format() {
        let _guard = test_guard!();
        setup_tracing();
        info!("TEST START: test_encode_format");

        let test_registry = Registry::new();
        let counter = prometheus::Counter::new("test_counter", "A test counter").unwrap();
        test_registry.register(Box::new(counter.clone())).unwrap();
        counter.inc();

        info!("ACTION: Encoding metrics to Prometheus text format");
        let encoder = TextEncoder::new();
        let mut buffer = Vec::new();
        encoder
            .encode(&test_registry.gather(), &mut buffer)
            .unwrap();

        let output = String::from_utf8(buffer).unwrap();
        info!("OUTPUT: Encoded {} bytes", output.len());

        assert!(output.contains("# HELP test_counter"));
        assert!(output.contains("# TYPE test_counter counter"));
        assert!(output.contains("test_counter 1"));

        info!("VERIFY: Output contains HELP, TYPE, and value");
        info!("TEST PASS: test_encode_format");
    }

    #[tokio::test]
    async fn scrape_tracks_lifecycle_without_probes_and_forgets_retired_workers() {
        use rch_common::{WorkerConfig, WorkerId};

        let _ = register_metrics();
        let pool = WorkerPool::new();
        let id = WorkerId::new("scrape-lifecycle");
        pool.add_worker(WorkerConfig {
            id: id.clone(),
            host: "localhost".to_owned(),
            user: "worker".to_owned(),
            identity_file: "~/.ssh/id_rsa".to_owned(),
            total_slots: 4,
            priority: 100,
            tags: vec![],
            tools: vec![],
            remote_base: None,
        })
        .await;
        let worker = pool.get(&id).await.unwrap();
        let start = Instant::now();
        let series = r#"rch_worker_state{worker="scrape-lifecycle"}"#;
        for (status, expected) in [
            (WorkerStatus::Healthy, 1),
            (WorkerStatus::Degraded, 2),
            (WorkerStatus::Draining, 3),
            (WorkerStatus::Drained, 4),
            (WorkerStatus::Disabled, 5),
            (WorkerStatus::Unreachable, 0),
            (WorkerStatus::Healthy, 1),
        ] {
            worker.set_status(status).await;
            let text = encode_scrape(&pool, start).await.unwrap();
            let mut rows = text.lines().filter(|line| line.starts_with(series));
            assert_eq!(rows.next().unwrap(), format!("{series} {expected}"));
            assert_eq!(rows.next(), None);
        }
        assert!(pool.remove_worker(&id).await);
        assert!(!encode_scrape(&pool, start).await.unwrap().contains(series));
    }

    #[test]
    fn test_worker_metric_helpers() {
        let _guard = test_guard!();
        setup_tracing();
        info!("TEST START: test_worker_metric_helpers");

        // Use a unique worker ID to avoid conflicts with other tests
        let worker_id = "test-worker-helpers";

        info!("INPUT: Setting worker metrics for {}", worker_id);

        set_worker_slots_total(worker_id, 16);
        set_worker_slots_available(worker_id, 12);
        set_worker_status(worker_id, "healthy", 1.0);
        set_worker_last_seen(worker_id, 1705936800.0);
        observe_worker_latency(worker_id, 5.5);

        // Verify by checking metric values directly
        let total = WORKER_SLOTS_TOTAL.with_label_values(&[worker_id]).get();
        let available = WORKER_SLOTS_AVAILABLE.with_label_values(&[worker_id]).get();
        let status = WORKER_STATUS
            .with_label_values(&[worker_id, "healthy"])
            .get();

        assert_eq!(total, 16.0);
        assert_eq!(available, 12.0);
        assert_eq!(status, 1.0);

        info!(
            "VERIFY: Worker slots total={}, available={}, status={}",
            total, available, status
        );
        info!("TEST PASS: test_worker_metric_helpers");
    }

    #[test]
    fn test_circuit_breaker_metric_helpers() {
        let _guard = test_guard!();
        setup_tracing();
        info!("TEST START: test_circuit_breaker_metric_helpers");

        let worker_id = "test-worker-circuit";

        info!("INPUT: Recording circuit breaker events for {}", worker_id);

        set_circuit_state(worker_id, 0); // closed
        record_circuit_events(
            worker_id,
            CircuitEventCounts {
                failures: 2,
                ..CircuitEventCounts::default()
            },
        );
        set_circuit_state(worker_id, 2); // open
        record_circuit_events(
            worker_id,
            CircuitEventCounts {
                trips: 1,
                ..CircuitEventCounts::default()
            },
        );
        set_circuit_state(worker_id, 0); // closed again
        record_circuit_events(
            worker_id,
            CircuitEventCounts {
                recoveries: 1,
                ..CircuitEventCounts::default()
            },
        );

        let state = CIRCUIT_STATE.with_label_values(&[worker_id]).get();
        let failures = CIRCUIT_FAILURES_TOTAL.with_label_values(&[worker_id]).get();
        let trips = CIRCUIT_TRIPS_TOTAL.with_label_values(&[worker_id]).get();
        let recoveries = CIRCUIT_RECOVERIES_TOTAL
            .with_label_values(&[worker_id])
            .get();

        assert_eq!(state, 0.0); // closed
        assert_eq!(failures, 2.0);
        assert_eq!(trips, 1.0);
        assert_eq!(recoveries, 1.0);

        info!(
            "VERIFY: Circuit state={}, failures={}, trips={}, recoveries={}",
            state, failures, trips, recoveries
        );
        info!("TEST PASS: test_circuit_breaker_metric_helpers");
    }

    #[test]
    fn test_build_metric_helpers() {
        let _guard = test_guard!();
        setup_tracing();
        info!("TEST START: test_build_metric_helpers");

        info!("INPUT: Recording build events");

        inc_active_builds("remote");
        inc_active_builds("remote");
        inc_build_total("success", "remote");
        observe_build_duration("remote", 15.5);
        dec_active_builds("remote");
        set_build_queue_depth(5);

        let active = BUILDS_ACTIVE.with_label_values(&["remote"]).get();
        let total = BUILDS_TOTAL.with_label_values(&["success", "remote"]).get();
        let queue_depth = BUILD_QUEUE_DEPTH.get();

        assert_eq!(active, 1.0); // 2 inc - 1 dec
        assert_eq!(total, 1.0);
        assert_eq!(queue_depth, 5.0);

        info!(
            "VERIFY: Active builds={}, total={}, queue_depth={}",
            active, total, queue_depth
        );
        info!("TEST PASS: test_build_metric_helpers");
    }

    #[test]
    fn test_transfer_metric_helpers() {
        let _guard = test_guard!();
        setup_tracing();
        info!("TEST START: test_transfer_metric_helpers");

        info!("INPUT: Recording transfer events");

        // Releases in other tests add to the real upload and download series
        // (bd-50j5k), so this exact check uses a label of its own.
        let direction = "helper-test";
        inc_transfer_bytes(direction, 1_000_000);
        inc_transfer_files(direction, 50);
        observe_transfer_duration(direction, 2.5);

        let bytes = TRANSFER_BYTES_TOTAL.with_label_values(&[direction]).get();
        let files = TRANSFER_FILES_TOTAL.with_label_values(&[direction]).get();

        assert_eq!(bytes, 1_000_000.0);
        assert_eq!(files, 50.0);

        info!("VERIFY: Transfer bytes={}, files={}", bytes, files);
        info!("TEST PASS: test_transfer_metric_helpers");
    }

    #[test]
    fn test_daemon_metric_helpers() {
        let _guard = test_guard!();
        setup_tracing();
        info!("TEST START: test_daemon_metric_helpers");

        info!("INPUT: Recording daemon metrics");

        // DAEMON_REQUESTS_TOTAL is process-global and the API handlers increment real
        // endpoint labels ("select-worker", "status", ...) while other tests in this
        // binary run in parallel, so this test counts labels no handler uses.
        // Socket connections are counted by the handler itself
        // (api::tests::test_open_socket_connections_count_as_active).
        set_daemon_info("0.1.0-test");
        inc_requests("metric-helpers-test-select");
        inc_requests("metric-helpers-test-status");

        let info_val = DAEMON_INFO.with_label_values(&["0.1.0-test"]).get();
        let select_requests = DAEMON_REQUESTS_TOTAL
            .with_label_values(&["metric-helpers-test-select"])
            .get();
        let status_requests = DAEMON_REQUESTS_TOTAL
            .with_label_values(&["metric-helpers-test-status"])
            .get();

        assert_eq!(info_val, 1.0);
        assert_eq!(select_requests, 1.0);
        assert_eq!(status_requests, 1.0);

        info!(
            "VERIFY: Daemon info={}, requests={}",
            info_val,
            select_requests + status_requests
        );
        info!("TEST PASS: test_daemon_metric_helpers");
    }

    #[test]
    fn test_reliability_decision_helpers_record_counter_and_latency() {
        let _guard = test_guard!();
        setup_tracing();

        let counter_before = RELIABILITY_DECISIONS_TOTAL
            .with_label_values(&["selection", "success"])
            .get();
        let latency_before = RELIABILITY_DECISION_LATENCY
            .with_label_values(&["selection", "success"])
            .get_sample_count();

        observe_reliability_decision("selection", "success", Duration::from_millis(2));

        let counter_after = RELIABILITY_DECISIONS_TOTAL
            .with_label_values(&["selection", "success"])
            .get();
        let latency_after = RELIABILITY_DECISION_LATENCY
            .with_label_values(&["selection", "success"])
            .get_sample_count();

        assert!(counter_after > counter_before);
        assert!(latency_after > latency_before);
    }

    #[test]
    fn test_reliability_label_normalization_routes_unknown_to_other() {
        let _guard = test_guard!();
        setup_tracing();

        let errors_before = RELIABILITY_ERRORS_TOTAL
            .with_label_values(&["other", "other"])
            .get();

        // Local fallback reasons are typed (selection reason or queue
        // timeout), so no free-form string can reach that counter.
        inc_reliability_error("custom_service_name", "custom_error_kind");

        let errors_after = RELIABILITY_ERRORS_TOTAL
            .with_label_values(&["other", "other"])
            .get();

        assert!(errors_after > errors_before);
    }

    /// bd-yh7eh: a queued build whose wait ran out was counted as "other".
    #[test]
    fn queue_timeouts_are_counted_under_their_own_reason() {
        let _guard = test_guard!();
        let counted = || {
            LOCAL_FALLBACK_REASON_TOTAL
                .with_label_values(&["queue_timeout"])
                .get()
        };
        let before = counted();
        inc_local_fallback_queue_timeout();
        assert!(counted() >= before + 1.0);
    }

    #[test]
    fn selection_reason_labels_never_collapse_to_other_in_remediation_metrics() {
        let _guard = test_guard!();
        let all_reasons = [
            SelectionReason::Success,
            SelectionReason::NoWorkersConfigured,
            SelectionReason::AllWorkersUnreachable,
            SelectionReason::AllCircuitsOpen,
            SelectionReason::AllWorkersBusy,
            SelectionReason::NoWorkersPassedHealth,
            SelectionReason::AllWorkersFailedPreflight,
            SelectionReason::SourceTopologyIncompatible,
            SelectionReason::AllWorkersFailedConvergence,
            SelectionReason::NoAdmissibleWorkers("disk_headroom".to_string()),
            SelectionReason::NoMatchingWorkers,
            SelectionReason::NoWorkersWithRuntime("rust".to_string()),
            SelectionReason::SelectionError("boom".to_string()),
            SelectionReason::AffinityPinned,
            SelectionReason::AffinityFallback,
        ];

        for reason in &all_reasons {
            // Exhaustive match ensures any future SelectionReason variant must be
            // added to this list and verified against FALLBACK_REASON_LABELS.
            match reason {
                SelectionReason::Success
                | SelectionReason::NoWorkersConfigured
                | SelectionReason::AllWorkersUnreachable
                | SelectionReason::AllCircuitsOpen
                | SelectionReason::AllWorkersBusy
                | SelectionReason::NoWorkersPassedHealth
                | SelectionReason::AllWorkersFailedPreflight
                | SelectionReason::SourceTopologyIncompatible
                | SelectionReason::AllWorkersFailedConvergence
                | SelectionReason::NoAdmissibleWorkers(_)
                | SelectionReason::NoMatchingWorkers
                | SelectionReason::NoWorkersWithRuntime(_)
                | SelectionReason::SelectionError(_)
                | SelectionReason::AffinityPinned
                | SelectionReason::AffinityFallback => {}
            }

            let label = selection_reason_label(reason);
            assert!(
                rch_telemetry::remediation::FALLBACK_REASON_LABELS.contains(&label),
                "selection_reason_label({reason:?}) = {label:?} missing from FALLBACK_REASON_LABELS"
            );
            assert_eq!(
                rch_telemetry::remediation::normalize_fallback_reason(label),
                label,
                "selection_reason_label({reason:?}) = {label:?} collapsed during normalization"
            );
            assert_ne!(label, "other");
        }
    }

    #[test]
    fn set_build_queue_depth_keeps_remediation_queue_depth_in_sync() {
        let _guard = test_guard!();
        let remediation = rch_telemetry::remediation::init_global(
            rch_telemetry::remediation::RemediationMetrics::new().unwrap(),
        );

        for depth in [0usize, 1, 4, 2, 0] {
            set_build_queue_depth(depth);
            assert_eq!(BUILD_QUEUE_DEPTH.get(), depth as f64);
            assert_eq!(remediation.queue_depth(), depth as f64);
        }
    }

    // Explicitly allowlisted unmeasured daemon metric families (must remain empty:
    // every registered daemon metric family must have a live production emitter).
    const KNOWN_UNMEASURED_DAEMON_FAMILIES: &[(&str, &str)] = &[];

    // Maps each daemon-registered family to the production emitter symbols
    // verified in non-test `rchd/src/` code outside `metrics/mod.rs`.
    const DAEMON_FAMILY_EMITTERS: &[(&str, &[&str])] = &[
        ("rch_worker_state", &["encode_scrape("]),
        ("rch_worker_status", &["set_worker_status("]),
        ("rch_worker_slots_total", &["set_worker_slots_total("]),
        (
            "rch_worker_slots_available",
            &["set_worker_slots_available("],
        ),
        ("rch_worker_latency_ms", &["observe_worker_latency("]),
        ("rch_worker_last_seen_timestamp", &["set_worker_last_seen("]),
        ("rch_circuit_state", &["set_circuit_state("]),
        ("rch_circuit_failures_total", &["encode_scrape("]),
        ("rch_circuit_trips_total", &["encode_scrape("]),
        ("rch_circuit_recoveries_total", &["encode_scrape("]),
        ("rch_builds_total", &["inc_build_total("]),
        (
            "rch_builds_active",
            &["inc_active_builds(", "dec_active_builds("],
        ),
        ("rch_build_duration_seconds", &["observe_build_duration("]),
        ("rch_build_queue_depth", &["set_build_queue_depth("]),
        ("rch_transfer_bytes_total", &["record_transfer_counts("]),
        ("rch_transfer_files_total", &["record_transfer_counts("]),
        (
            "rch_transfer_duration_seconds",
            &["observe_transfer_timing("],
        ),
        ("rch_daemon_uptime_seconds", &["encode_scrape("]),
        ("rch_daemon_info", &["set_daemon_info("]),
        (
            "rch_daemon_connections_active",
            &["ActiveConnection::open("],
        ),
        ("rch_daemon_requests_total", &["inc_requests("]),
        (
            "rch_decision_latency_seconds",
            &["DecisionTimer::new(", "record_reported_classification("],
        ),
        (
            "rch_decision_budget_violations_total",
            &["DecisionTimer::new(", "record_reported_classification("],
        ),
        (
            "rch_decision_panic_threshold_violations_total",
            &["DecisionTimer::new(", "record_reported_classification("],
        ),
        (
            "rch_reliability_decisions_total",
            &["observe_reliability_decision("],
        ),
        (
            "rch_reliability_decision_latency_seconds",
            &["observe_reliability_decision("],
        ),
        ("rch_reliability_errors_total", &["inc_reliability_error("]),
        (
            "rch_local_fallback_reason_total",
            &[
                "inc_local_fallback_for_selection(",
                "inc_local_fallback_queue_timeout(",
            ],
        ),
        (
            "rch_request_duration_seconds",
            &["observe_request_duration(", "RequestDuration::start("],
        ),
        (
            "rch_remediation_incident_total",
            &["remediation::record_incident("],
        ),
        (
            "rch_remediation_admission_total",
            &["remediation::record_admission("],
        ),
        ("rch_remediation_queue_depth", &["set_build_queue_depth("]),
        (
            "rch_remediation_queue_wait_seconds",
            &["remediation::observe_queue_wait("],
        ),
        (
            "rch_remediation_queue_outcome_total",
            &["remediation::record_queue_outcome("],
        ),
        (
            "rch_remediation_worker_ineligible_total",
            &["remediation::record_worker_ineligible("],
        ),
        (
            "rch_remediation_bypass_transition_total",
            &["remediation::record_bypass_transition("],
        ),
        (
            "rch_remediation_canary_total",
            &["remediation::record_canary("],
        ),
        (
            "rch_remediation_disk_pressure_level",
            &["remediation::set_disk_pressure("],
        ),
        (
            "rch_remediation_telemetry_freshness_total",
            &["remediation::record_telemetry_freshness("],
        ),
        (
            "rch_remediation_telemetry_confidence",
            &["remediation::record_telemetry_freshness("],
        ),
        (
            "rch_remediation_artifact_files_total",
            &["record_transfer_counts("],
        ),
        (
            "rch_remediation_artifact_bytes_total",
            &["record_transfer_counts("],
        ),
        (
            "rch_remediation_self_healing_total",
            &["remediation::record_self_healing("],
        ),
    ];

    fn collect_rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let entries = std::fs::read_dir(dir).expect("read rchd/src directory");
        for entry in entries {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                collect_rs_files(&path, out);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    /// Return whether a `cfg(...)` predicate expression activates test-only code
    /// (`test`, `all(..., test, ...)`, `any(..., test, ...)`), while explicitly
    /// returning `false` for `not(test)`.
    fn cfg_expr_is_test_only(expr: &str) -> bool {
        let trimmed = expr.trim();
        if trimmed == "test" {
            return true;
        }
        if trimmed.starts_with("not(") && trimmed.ends_with(')') {
            return false;
        }
        let inner = if let Some(rest) = trimmed.strip_prefix("all(") {
            rest.strip_suffix(')')
        } else if let Some(rest) = trimmed.strip_prefix("any(") {
            rest.strip_suffix(')')
        } else {
            None
        };
        let Some(inner) = inner else {
            return false;
        };
        // Split top-level comma-separated sub-expressions.
        let mut depth = 0usize;
        let mut start = 0usize;
        for (idx, ch) in inner.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    if cfg_expr_is_test_only(&inner[start..idx]) {
                        return true;
                    }
                    start = idx + 1;
                }
                _ => {}
            }
        }
        cfg_expr_is_test_only(&inner[start..])
    }

    fn is_cfg_test_attribute(attr_body: &str) -> bool {
        let trimmed = attr_body.trim();
        let Some(inner) = trimmed
            .strip_prefix("cfg")
            .map(str::trim_start)
            .and_then(|s| s.strip_prefix('('))
            .and_then(|s| s.strip_suffix(')'))
        else {
            return false;
        };
        cfg_expr_is_test_only(inner)
    }

    /// Advance `i` past a Rust line comment, nested block comment, string literal,
    /// raw string literal, or char literal starting at `bytes[i]`. Returns `Some(next_i)`
    /// if a comment or literal was consumed.
    fn consume_rust_comment_or_literal(bytes: &[u8], i: usize) -> Option<usize> {
        let len = bytes.len();
        if i >= len {
            return None;
        }
        // Line comment `//...\n`
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            let mut j = i + 2;
            while j < len && bytes[j] != b'\n' {
                j += 1;
            }
            return Some(j);
        }
        // Nested block comment `/* ... */`
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let mut j = i + 2;
            let mut depth = 1usize;
            while j + 1 < len && depth > 0 {
                if bytes[j] == b'/' && bytes[j + 1] == b'*' {
                    depth += 1;
                    j += 2;
                } else if bytes[j] == b'*' && bytes[j + 1] == b'/' {
                    depth -= 1;
                    j += 2;
                } else {
                    j += 1;
                }
            }
            return Some(j.min(len));
        }
        // Raw string literal: `r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`
        let raw_start = if bytes[i] == b'r' {
            Some(i + 1)
        } else if (bytes[i] == b'b' || bytes[i] == b'c') && i + 1 < len && bytes[i + 1] == b'r' {
            Some(i + 2)
        } else {
            None
        };
        if let Some(mut j) = raw_start {
            // Ensure `r`/`br`/`cr` is not the suffix of an identifier.
            let prev_is_ident =
                i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if !prev_is_ident {
                let mut hashes = 0usize;
                while j < len && bytes[j] == b'#' {
                    hashes += 1;
                    j += 1;
                }
                if j < len && bytes[j] == b'"' {
                    j += 1;
                    while j < len {
                        if bytes[j] == b'"' {
                            let mut h = 0usize;
                            while h < hashes && j + 1 + h < len && bytes[j + 1 + h] == b'#' {
                                h += 1;
                            }
                            if h == hashes {
                                return Some(j + 1 + hashes);
                            }
                        }
                        j += 1;
                    }
                    return Some(len);
                }
            }
        }
        // Normal string literal `"..."` or byte/c-string `b"..."` / `c"..."`
        let str_start = if bytes[i] == b'"' {
            Some(i + 1)
        } else if (bytes[i] == b'b' || bytes[i] == b'c')
            && i + 1 < len
            && bytes[i + 1] == b'"'
            && !(i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            Some(i + 2)
        } else {
            None
        };
        if let Some(mut j) = str_start {
            while j < len {
                if bytes[j] == b'\\' {
                    j = (j + 2).min(len);
                } else if bytes[j] == b'"' {
                    return Some(j + 1);
                } else {
                    j += 1;
                }
            }
            return Some(len);
        }
        // Char or byte-char literal (`'x'`, `'\''`, `'\n'`, `'\u{...}'`, `b'{'`),
        // without misclassifying Rust lifetimes like `'static` or `'a`.
        let char_quote = if bytes[i] == b'\'' {
            Some(i)
        } else if bytes[i] == b'b'
            && i + 1 < len
            && bytes[i + 1] == b'\''
            && !(i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            Some(i + 1)
        } else {
            None
        };
        if let Some(q) = char_quote {
            if q + 2 < len && bytes[q + 1] == b'\\' {
                // Skip past the escaped byte itself (handles `'\''`, `b'\''`, `'\\'`, `'\n'`, `'\u{...}'`).
                let mut j = q + 3;
                while j < len && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                if j < len && bytes[j] == b'\'' {
                    return Some(j + 1);
                }
            } else if q + 2 < len && bytes[q + 1] != b'\n' && bytes[q + 2] == b'\'' {
                return Some(q + 3);
            } else if q + 1 < len && bytes[q + 1] >= 0x80 {
                // Multi-byte UTF-8 char literal (up to 4 bytes + closing `'`)
                if let Ok(tail) = std::str::from_utf8(&bytes[q + 1..])
                    && let Some(ch) = tail.chars().next()
                {
                    let end = q + 1 + ch.len_utf8();
                    if end < len && bytes[end] == b'\'' {
                        return Some(end + 1);
                    }
                }
            }
        }
        None
    }

    /// Consume a balanced `#[...]` outer attribute starting at `bytes[i] == b'#'`.
    /// Returns `Some((inner_slice, next_i))`.
    fn consume_outer_attribute(source: &str, i: usize) -> Option<(&str, usize)> {
        let bytes = source.as_bytes();
        if bytes.get(i) != Some(&b'#') {
            return None;
        }
        let mut j = i + 1;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if bytes.get(j) != Some(&b'[') {
            return None;
        }
        let content_start = j + 1;
        let mut depth = 1usize;
        j += 1;
        while j < bytes.len() && depth > 0 {
            if let Some(next) = consume_rust_comment_or_literal(bytes, j) {
                j = next;
                continue;
            }
            match bytes[j] {
                b'[' => depth += 1,
                b']' => depth -= 1,
                _ => {}
            }
            j += 1;
        }
        if depth == 0 {
            Some((&source[content_start..j - 1], j))
        } else {
            None
        }
    }

    /// Determine whether the Rust token stream at `source[start..]` begins a
    /// standalone item (`fn`, `struct`, `enum`, `union`, `trait`, `impl`, `mod`,
    /// `type`, `static`, `const`, `use`, `extern`), which is terminated by `{...}`
    /// or `;` and NEVER by a top-level `,` (such as inside `<F, Fut>` or `Result<(), E>`).
    fn starts_with_item_keyword(source: &str, start: usize) -> bool {
        let bytes = source.as_bytes();
        let len = bytes.len();
        let mut idx = start;
        for _ in 0..8 {
            while idx < len && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            if idx >= len {
                return false;
            }
            let tok_start = idx;
            while idx < len && (bytes[idx].is_ascii_alphanumeric() || bytes[idx] == b'_') {
                idx += 1;
            }
            let tok = &source[tok_start..idx];
            match tok {
                "pub" => {
                    while idx < len && bytes[idx].is_ascii_whitespace() {
                        idx += 1;
                    }
                    if idx < len && bytes[idx] == b'(' {
                        let mut depth = 1usize;
                        idx += 1;
                        while idx < len && depth > 0 {
                            match bytes[idx] {
                                b'(' => depth += 1,
                                b')' => depth -= 1,
                                _ => {}
                            }
                            idx += 1;
                        }
                    }
                }
                "async" | "unsafe" | "default" => {}
                "extern" => {
                    // Skip optional ABI string literal like `extern "C"`.
                    while idx < len && bytes[idx].is_ascii_whitespace() {
                        idx += 1;
                    }
                    if let Some(next) = consume_rust_comment_or_literal(bytes, idx) {
                        idx = next;
                    }
                }
                "fn" | "struct" | "enum" | "union" | "trait" | "impl" | "mod" | "type"
                | "static" | "const" | "use" => return true,
                _ => return false,
            }
        }
        false
    }

    /// Remove `#[cfg(test)]` / `#[cfg(all(..., test))]` / `#[cfg(any(..., test))]`
    /// gated items (modules, functions, `use` statements, struct fields, match arms)
    /// while preserving all production code, comments, and literals intact.
    fn strip_cfg_test_items(source: &str) -> String {
        let bytes = source.as_bytes();
        let len = bytes.len();
        let mut out = String::with_capacity(len);
        let mut i = 0usize;

        while i < len {
            if let Some(next) = consume_rust_comment_or_literal(bytes, i) {
                out.push_str(&source[i..next]);
                i = next;
                continue;
            }
            if bytes[i] == b'#'
                && let Some((attr_body, after_attr)) = consume_outer_attribute(source, i)
                && is_cfg_test_attribute(attr_body)
            {
                let mut j = after_attr;
                // Skip whitespace, comments, and stacked attributes directly on the gated item.
                loop {
                    while j < len && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < len
                        && (bytes[j] == b'/'
                            && j + 1 < len
                            && (bytes[j + 1] == b'/' || bytes[j + 1] == b'*'))
                        && let Some(next) = consume_rust_comment_or_literal(bytes, j)
                    {
                        j = next;
                        continue;
                    }
                    if let Some((_, next)) = consume_outer_attribute(source, j) {
                        j = next;
                        continue;
                    }
                    break;
                }

                // Standalone items (`fn`, `struct`, `impl`, `use`, etc.) never end at `,`,
                // whereas struct fields, enum variants, and match arms do (outside `<...>`).
                let is_item = starts_with_item_keyword(source, j);
                let mut brace_depth = 0usize;
                let mut paren_depth = 0usize;
                let mut bracket_depth = 0usize;
                let mut angle_depth = 0usize;
                let mut saw_brace = false;
                while j < len {
                    if let Some(next) = consume_rust_comment_or_literal(bytes, j) {
                        j = next;
                        continue;
                    }
                    match bytes[j] {
                        b'(' => paren_depth += 1,
                        b')' => paren_depth = paren_depth.saturating_sub(1),
                        b'[' => bracket_depth += 1,
                        b']' => bracket_depth = bracket_depth.saturating_sub(1),
                        b'<' if !is_item && !saw_brace => angle_depth += 1,
                        b'>' if !is_item
                            && !saw_brace
                            && !(j > 0 && matches!(bytes[j - 1], b'=' | b'-')) =>
                        {
                            angle_depth = angle_depth.saturating_sub(1);
                        }
                        b'{' => {
                            brace_depth += 1;
                            saw_brace = true;
                        }
                        b'}' => {
                            if brace_depth == 0 {
                                // Closing brace belongs to the enclosing struct/match/block
                                // (last field/arm omitted trailing comma) — keep it in output.
                                break;
                            }
                            brace_depth -= 1;
                            if saw_brace
                                && brace_depth == 0
                                && paren_depth == 0
                                && bracket_depth == 0
                            {
                                j += 1;
                                // Consume optional trailing comma on a braced match arm.
                                let mut k = j;
                                while k < len && bytes[k].is_ascii_whitespace() {
                                    k += 1;
                                }
                                if k < len && bytes[k] == b',' {
                                    j = k + 1;
                                }
                                break;
                            }
                        }
                        b';' if !saw_brace
                            && brace_depth == 0
                            && paren_depth == 0
                            && bracket_depth == 0 =>
                        {
                            j += 1;
                            break;
                        }
                        b',' if !is_item
                            && !saw_brace
                            && brace_depth == 0
                            && paren_depth == 0
                            && bracket_depth == 0
                            && angle_depth == 0 =>
                        {
                            j += 1;
                            break;
                        }
                        _ => {}
                    }
                    j += 1;
                }
                out.push('\n');
                i = j;
                continue;
            }
            let ch = source[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn is_external_test_source_file(path: &std::path::Path) -> bool {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return false;
        };
        name == "tests.rs" || name.ends_with("_tests.rs")
    }

    fn load_rchd_production_source_corpus() -> String {
        let src_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let excluded = [
            src_dir.join("metrics").join("mod.rs"),
            src_dir.join("metrics").join("latency.rs"),
            src_dir.join("metrics").join("tracing.rs"),
        ];
        let mut files = Vec::new();
        collect_rs_files(&src_dir, &mut files);
        files.sort();

        let mut corpus = String::new();
        for path in files {
            if excluded.iter().any(|ex| ex == &path) || is_external_test_source_file(&path) {
                continue;
            }
            let content = std::fs::read_to_string(&path).expect("read rchd source file");
            corpus.push_str(&strip_cfg_test_items(&content));
            corpus.push('\n');
        }
        corpus
    }

    fn touch_all_telemetry_metrics(metrics: &rch_telemetry::metrics::Metrics) {
        metrics.record_doctor_verdict("pass", "full");
        metrics.observe_doctor_probe_duration("ssh", "pass", 0.05);
        metrics.record_doctor_diagnostic("RCH-E100", "warning");
        metrics.record_doctor_fix_step("applied");
        metrics.observe_doctor_fix_duration("applied", 0.05);
        metrics.record_doctor_daemon_unreachable();
        metrics.observe_request_duration("rchd_api", 0.01);
    }

    fn touch_all_remediation_metrics(metrics: &rch_telemetry::remediation::RemediationMetrics) {
        use rch_common::BypassFailureClass;
        use rch_common::artifact_cost::RetrievalMode;
        use rch_common::bypass_recovery::CanaryOutcome;
        use rch_common::disk_pressure_report::{DiskRootKind, PressureLevel};
        use rch_common::incident::{IncidentEventType, IncidentSource, SelectedMode};
        use rch_common::proof_replay::{ProofState, ReplayOutcome};
        use rch_common::queue_contract::QueueContractOutcome;
        use rch_common::telemetry_freshness::FreshnessVerdict;
        use rch_telemetry::remediation::{
            AdmissionDecision, BypassTransition, RemediationAttributes, SelfHealingAction,
            SelfHealingOutcome,
        };

        metrics.record_incident(&RemediationAttributes::new(
            IncidentEventType::WorkerLifecycle,
            BypassFailureClass::Ssh.incident_reason_code(),
            IncidentSource::Daemon,
            SelectedMode::Remote,
            "worker_bypass:ssh",
            "fleet",
        ));
        metrics.record_admission(AdmissionDecision::Remote, "success");
        metrics.set_proof_state(ProofState::Queued, 1);
        metrics.record_proof_transition(ProofState::Queued, ProofState::Replaying);
        metrics.record_proof_outcome(ReplayOutcome::Succeeded);
        metrics.set_queue_depth(1);
        metrics.observe_queue_wait(0.2);
        metrics.record_queue_outcome(&QueueContractOutcome::StartedRunning);
        metrics.record_worker_ineligible(BypassFailureClass::Ssh);
        metrics.record_bypass_transition(BypassTransition::Bypassed);
        metrics.record_canary(CanaryOutcome::Passed);
        metrics.set_disk_pressure(DiskRootKind::TargetRoot, PressureLevel::Ok);
        metrics.record_telemetry_freshness(FreshnessVerdict::Fresh, 1.0);
        metrics.record_artifact_retrieval(RetrievalMode::Glob, 2, 1024);
        metrics.record_self_healing(
            SelfHealingAction::DaemonInstallHooks,
            SelfHealingOutcome::Noop,
        );
    }

    fn daemon_registered_family_names() -> Vec<String> {
        let mut names = std::collections::BTreeSet::new();
        for collector in daemon_collectors() {
            for desc in collector.desc() {
                names.insert(desc.fq_name.clone());
            }
        }

        // Verify the daemon's REAL `metrics::tracing::PROMETHEUS_METRICS` registration
        // against `super::REGISTRY` (touching every metric, including CLI-only ones,
        // so reverting `tracing.rs` from `register_daemon_metrics` to `register` fails).
        let _ = register_metrics();
        let live_telemetry = super::tracing::prometheus_metrics_for_test();
        touch_all_telemetry_metrics(&live_telemetry);
        for mf in super::REGISTRY.gather() {
            names.insert(mf.name().to_string());
        }

        // Verify the exact remediation families registered by daemon startup.
        let remediation_registry = Registry::new();
        let remediation_metrics =
            rch_telemetry::remediation::RemediationMetrics::new().expect("construct remediation");
        remediation_metrics
            .register_daemon(&remediation_registry)
            .expect("register daemon remediation metrics");
        touch_all_remediation_metrics(&remediation_metrics);
        for mf in remediation_registry.gather() {
            names.insert(mf.name().to_string());
        }

        names.into_iter().collect()
    }

    fn audit_daemon_metric_families(
        registered_families: &[String],
        production_corpus: &str,
    ) -> std::result::Result<(), Vec<String>> {
        let mut dead = Vec::new();
        for family in registered_families {
            if family.starts_with("rch_doctor_") || family.starts_with("rch_hook_") {
                dead.push(format!("{family} (CLI-only family registered in rchd)"));
                continue;
            }
            if family.starts_with("rch_remediation_proof_") {
                dead.push(format!(
                    "{family} (non-daemon proof-replay family registered in rchd)"
                ));
                continue;
            }
            if KNOWN_UNMEASURED_DAEMON_FAMILIES
                .iter()
                .any(|(allowed, _)| allowed == family)
            {
                continue;
            }
            let Some((_, emitters)) = DAEMON_FAMILY_EMITTERS
                .iter()
                .find(|(mapped, _)| mapped == family)
            else {
                dead.push(format!(
                    "{family} (no registered production emitter mapping)"
                ));
                continue;
            };
            if !emitters
                .iter()
                .any(|symbol| production_corpus.contains(symbol))
            {
                dead.push(format!(
                    "{family} (mapped emitters {emitters:?} not found in non-test rchd/src/)"
                ));
            }
        }
        if dead.is_empty() { Ok(()) } else { Err(dead) }
    }

    #[test]
    fn dead_metric_guard_all_registered_daemon_families_have_live_emitters() {
        let _guard = test_guard!();
        let registered = daemon_registered_family_names();
        assert!(
            registered.contains(&"rch_request_duration_seconds".to_string()),
            "rch_request_duration_seconds must remain registered in rchd"
        );
        assert!(
            !registered
                .iter()
                .any(|name| name.starts_with("rch_doctor_") || name.starts_with("rch_hook_")),
            "rchd registry must not expose CLI rch_doctor_* or rch_hook_* families: {registered:?}"
        );

        let corpus = load_rchd_production_source_corpus();
        if let Err(dead) = audit_daemon_metric_families(&registered, &corpus) {
            panic!(
                "dead_metric_guard detected zero-producer daemon metrics:\n{}",
                dead.join("\n")
            );
        }
    }

    #[test]
    fn dead_metric_guard_rejects_planted_zero_emitter_family() {
        let _guard = test_guard!();
        let corpus = load_rchd_production_source_corpus();

        // Case 1: planted brand-new metric with no production emitter.
        let mut with_planted = daemon_registered_family_names();
        with_planted.push("rch_planted_dead_metric_total".to_string());
        let planted_err = audit_daemon_metric_families(&with_planted, &corpus)
            .expect_err("guard must reject planted zero-emitter metric");
        assert!(
            planted_err
                .iter()
                .any(|msg| msg.contains("rch_planted_dead_metric_total")),
            "expected planted metric in failure list, got: {planted_err:?}"
        );

        // Case 2: accidentally registering full CLI+daemon `Metrics::register()`.
        let full_registry = Registry::new();
        let full_metrics =
            rch_telemetry::metrics::Metrics::new().expect("construct telemetry metrics");
        full_metrics
            .register(&full_registry)
            .expect("register full telemetry metrics");
        touch_all_telemetry_metrics(&full_metrics);
        let full_families: Vec<String> = full_registry
            .gather()
            .into_iter()
            .map(|mf| mf.name().to_string())
            .collect();
        let cli_err = audit_daemon_metric_families(&full_families, &corpus)
            .expect_err("guard must reject CLI doctor families in rchd registry");
        assert_eq!(
            cli_err.len(),
            6,
            "expected all 6 zero-producer doctor families to be flagged, got: {cli_err:?}"
        );
        let planted_hook_err =
            audit_daemon_metric_families(&["rch_hook_planted_total".to_string()], &corpus)
                .expect_err("guard must reject any planted rch_hook_* family in rchd registry");
        assert!(
            planted_hook_err
                .iter()
                .any(|msg| msg.contains("rch_hook_planted_total")),
            "expected planted rch_hook_* family in failure list, got: {planted_hook_err:?}"
        );

        // Case 3: accidentally registering full 17 remediation families instead of daemon 14.
        let full_rem_registry = Registry::new();
        let full_rem =
            rch_telemetry::remediation::RemediationMetrics::new().expect("construct remediation");
        full_rem
            .register(&full_rem_registry)
            .expect("register full remediation metrics");
        touch_all_remediation_metrics(&full_rem);
        let full_rem_families: Vec<String> = full_rem_registry
            .gather()
            .into_iter()
            .map(|mf| mf.name().to_string())
            .collect();
        let proof_err = audit_daemon_metric_families(&full_rem_families, &corpus)
            .expect_err("guard must reject non-daemon proof families in rchd registry");
        assert_eq!(
            proof_err.len(),
            3,
            "expected all 3 zero-producer proof families to be flagged, got: {proof_err:?}"
        );
    }

    #[test]
    fn strip_cfg_test_items_preserves_production_across_edge_cases() {
        let sample = r###"
#[cfg(test)] use fake_test_emitter::emit_dead;
fn prod_after_single_line_use() { keep_me_1(); }

struct Holder {
    #[cfg(test)]
    test_only_field: Result<bool, String>,
    prod_field: usize,
    #[cfg(test)]
    trailing_without_comma: bool
}

#[cfg(test)]
pub(crate) async fn generic_test_helper<F, Fut>(f: F) -> Result<(), String> {
    let pair = ['\'', '}'];
    let _ = (f, pair);
    leaked_generic_test_body();
    Ok(())
}

fn match_example(x: u8) -> u8 {
    match x {
        #[cfg(test)]
        0 => test_arm_only(),
        #[cfg(any(feature = "extra", test))]
        1 => {
            let s = "http://example.com/}";
            let c = '}';
            let raw = r#"}"#;
            test_braced_arm(s, c, raw)
        },
        _ => keep_me_2(),
    }
}

#[cfg(not(test))]
fn prod_not_test() { keep_me_3(); }

#[cfg(test)] mod tests { fn hidden_test() { fake_in_mod(); } }
"###;
        let stripped = strip_cfg_test_items(sample);
        assert!(stripped.contains("keep_me_1()"), "got:\n{stripped}");
        assert!(stripped.contains("prod_field: usize"), "got:\n{stripped}");
        assert!(stripped.contains("keep_me_2()"), "got:\n{stripped}");
        assert!(stripped.contains("keep_me_3()"), "got:\n{stripped}");
        assert!(!stripped.contains("emit_dead"), "got:\n{stripped}");
        assert!(!stripped.contains("test_only_field"), "got:\n{stripped}");
        assert!(
            !stripped.contains("trailing_without_comma"),
            "got:\n{stripped}"
        );
        assert!(!stripped.contains("test_arm_only"), "got:\n{stripped}");
        assert!(!stripped.contains("test_braced_arm"), "got:\n{stripped}");
        assert!(
            !stripped.contains("leaked_generic_test_body"),
            "got:\n{stripped}"
        );
        assert!(!stripped.contains("fake_in_mod"), "got:\n{stripped}");
    }

    #[test]
    fn record_transfer_counts_feeds_remediation_artifact_retrieval() {
        let _guard = test_guard!();
        let metrics = rch_telemetry::remediation::init_global(
            rch_telemetry::remediation::RemediationMetrics::new().expect("construct remediation"),
        );
        let mode = rch_common::artifact_cost::RetrievalMode::Glob;
        let files_before = metrics.artifact_files_count(mode);
        let bytes_before = metrics.artifact_bytes_count(mode);

        // Upload-only transfer must not advance artifact retrieval counters.
        record_transfer_counts(&ReleaseTransferCounts {
            upload_bytes: 2048,
            upload_files: 3,
            download_bytes: 0,
            download_files: 0,
        });
        assert_eq!(metrics.artifact_files_count(mode), files_before);
        assert_eq!(metrics.artifact_bytes_count(mode), bytes_before);

        // Non-empty download advances both files and bytes counters.
        record_transfer_counts(&ReleaseTransferCounts {
            upload_bytes: 512,
            upload_files: 1,
            download_bytes: 16_384,
            download_files: 7,
        });
        assert_eq!(metrics.artifact_files_count(mode), files_before + 7);
        assert_eq!(metrics.artifact_bytes_count(mode), bytes_before + 16_384);
    }

    #[test]
    fn prometheus_alert_rules_have_valid_runbook_urls_and_live_metrics() {
        let workspace_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("rchd sits under workspace root");
        let alerts_path = workspace_root.join("docs/observability/prometheus-alerts.yaml");
        let content = std::fs::read_to_string(&alerts_path)
            .expect("read docs/observability/prometheus-alerts.yaml");

        assert!(
            !content.contains("docs.rch.dev"),
            "prometheus-alerts.yaml must not link to dead docs.rch.dev URLs"
        );
        assert!(
            !content.contains("RchPoorCompression")
                && !content.contains("rch_transfer_compression_ratio"),
            "dormant RchPoorCompression / rch_transfer_compression_ratio must stay removed"
        );

        let prefix = "https://github.com/Dicklesworthstone/remote_compilation_helper/blob/main/";
        let mut runbook_urls = 0usize;
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("runbook_url:") {
                let url = rest.trim().trim_matches('"').trim_matches('\'');
                runbook_urls += 1;
                let rel_with_anchor = url.strip_prefix(prefix).unwrap_or_else(|| {
                    panic!("runbook_url must point to canonical repo blob URL, got: {url}")
                });
                let rel_path = rel_with_anchor
                    .split('#')
                    .next()
                    .expect("non-empty runbook path");
                let target = workspace_root.join(rel_path);
                assert!(
                    target.is_file(),
                    "runbook_url target {rel_path} does not exist on disk"
                );
            }
        }
        assert!(
            runbook_urls >= 3,
            "expected at least 3 verified runbook_url annotations, found {runbook_urls}"
        );
    }
}
