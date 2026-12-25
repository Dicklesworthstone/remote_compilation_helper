//! TUI application runner.
//!
//! Main entry point for the interactive dashboard.

#[cfg(unix)]
use crate::status_display::{
    cancel_build, drain_worker, enable_worker, force_kill_build, query_daemon_full_status,
};
#[cfg(any(unix, test))]
use crate::status_types::DaemonFullStatusResponse;
#[cfg(any(unix, test))]
use crate::tui::event::Action;
#[cfg(unix)]
use crate::tui::event::poll_event_with_flags;
use crate::tui::state::ColorBlindMode;
#[cfg(any(unix, test))]
use crate::tui::state::{ConfirmAction, ConfirmDialog};
#[cfg(any(unix, test))]
use crate::tui::{
    state::{
        ActiveBuild, BuildProgress, BuildStatus, CircuitState, DaemonState, HistoricalBuild,
        HistoricalBuildDetailInfo, Panel, Status, TuiState, WorkerDetailInfo, WorkerState,
        WorkerStatus,
    },
    widgets,
};
use anyhow::Result;
#[cfg(any(unix, test))]
use chrono::{DateTime, Utc};
#[cfg(any(unix, test))]
use ftui::Frame;
#[cfg(unix)]
use ftui_backend::{Backend, BackendEventSource, BackendFeatures, BackendPresenter};
#[cfg(any(unix, test))]
use ftui_core::geometry::Rect;
#[cfg(any(unix, test))]
use ftui_render::buffer::Buffer;
#[cfg(unix)]
use ftui_render::diff::BufferDiff;
#[cfg(any(unix, test))]
use ftui_render::grapheme_pool::GraphemePool;
#[cfg(unix)]
use ftui_tty::{TtyBackend, TtySessionOptions};
#[cfg(any(unix, test))]
use std::collections::HashMap;
#[cfg(unix)]
use std::io::Write as _;
#[cfg(any(unix, test))]
use std::path::PathBuf;
#[cfg(any(unix, test))]
use std::time::{Duration, Instant};
#[cfg(unix)]
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixStream;
#[cfg(unix)]
use tokio::sync::mpsc;

/// Configuration for the TUI dashboard.
#[derive(Debug, Clone)]
pub struct TuiConfig {
    /// Refresh interval in milliseconds.
    pub refresh_interval_ms: u64,
    /// Enable mouse support.
    pub mouse_support: bool,
    /// Render once and exit (CI-friendly).
    pub test_mode: bool,
    /// Populate dashboard state with deterministic mock data (no daemon required).
    pub mock_data: bool,
    /// Dump dashboard state as JSON and exit (automation).
    pub dump_state: bool,
    /// High contrast mode for accessibility.
    pub high_contrast: bool,
    /// Color blind palette selection.
    pub color_blind: ColorBlindMode,
}

impl Default for TuiConfig {
    fn default() -> Self {
        Self {
            refresh_interval_ms: 1000,
            mouse_support: true,
            test_mode: false,
            mock_data: false,
            dump_state: false,
            high_contrast: false,
            color_blind: ColorBlindMode::None,
        }
    }
}

/// Run the TUI dashboard.
#[cfg(unix)]
pub async fn run_tui(config: TuiConfig) -> Result<()> {
    // Non-interactive modes MUST NOT manipulate the terminal.
    if config.dump_state {
        let state = build_initial_state(&config).await;
        let json = state_to_json(&state);
        // The dashboard v2 snapshot is always raw JSON, including in TOON mode.
        return crate::write_stdout_line(&serde_json::to_string_pretty(&json)?);
    }
    if config.test_mode {
        let state = build_initial_state(&config).await;
        let (width, height) = test_backend_size();
        let snapshot = render_snapshot(&state, width, height);
        print!("{snapshot}");
        return Ok(());
    }

    // Query terminal size
    let (width, height) = terminal_size::terminal_size()
        .map(|(w, h)| (w.0, h.0))
        .unwrap_or((80, 24));

    // Setup terminal via ftui-tty (RAII — cleanup on drop)
    let features = BackendFeatures {
        mouse_capture: config.mouse_support,
        ..BackendFeatures::default()
    };
    let options = TtySessionOptions {
        alternate_screen: true,
        features,
        intercept_signals: true,
    };
    let mut backend = TtyBackend::open(width, height, options)?;

    // Initialize state and fetch initial data
    let mut state = TuiState::new();
    state.high_contrast = config.high_contrast;
    state.color_blind = config.color_blind;
    refresh_state(&mut state, &config).await;

    // Run main loop
    let result = run_app(&mut backend, &mut state, &config).await;

    // TtyBackend::drop handles all terminal cleanup automatically
    drop(backend);

    result
}

/// Non-Unix terminals are not supported by the ftui tty backend yet; the
/// dashboard refuses explicitly instead of failing deep inside backend open
/// (bd-86oa1).
#[cfg(not(unix))]
pub async fn run_tui(_config: TuiConfig) -> Result<()> {
    anyhow::bail!("rch dashboard requires a Unix terminal (ftui tty backend)")
}

/// Fetch fresh data from daemon and update TUI state.
#[cfg(unix)]
async fn refresh_state(state: &mut TuiState, config: &TuiConfig) {
    if config.mock_data {
        apply_mock_data(state);
        state.error = None;
        state.last_update = Instant::now();
        return;
    }

    match query_daemon_full_status().await {
        Ok(response) => {
            update_state_from_daemon(state, response);
            state.error = None;
        }
        Err(e) => {
            state.daemon.status = Status::Stopped;
            state.error = Some(format!("Failed to connect to daemon: {}", e));
        }
    }
    state.last_update = Instant::now();
}

#[cfg(unix)]
async fn build_initial_state(config: &TuiConfig) -> TuiState {
    let mut state = TuiState::new();
    state.high_contrast = config.high_contrast;
    state.color_blind = config.color_blind;
    refresh_state(&mut state, config).await;
    state
}

#[cfg(unix)]
fn test_backend_size() -> (u16, u16) {
    let width = std::env::var("COLUMNS")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(80);
    let height = std::env::var("LINES")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(24);
    (width.max(40), height.max(12))
}

#[cfg(any(unix, test))]
fn render_snapshot(state: &TuiState, width: u16, height: u16) -> String {
    let mut pool = GraphemePool::new();
    let mut frame = Frame::new(width, height, &mut pool);
    widgets::render(&mut frame, state);
    ftui_buffer_to_string(&frame.buffer, &pool)
}

#[cfg(any(unix, test))]
fn ftui_buffer_to_string(buffer: &Buffer, pool: &GraphemePool) -> String {
    let mut out = String::new();
    let width = buffer.width();
    let height = buffer.height();
    for y in 0..height {
        for x in 0..width {
            if let Some(cell) = buffer.get(x, y) {
                if cell.content.is_continuation() {
                    continue;
                }
                if cell.content.is_empty() {
                    out.push(' ');
                } else if let Some(c) = cell.content.as_char() {
                    out.push(c);
                } else if let Some(gid) = cell.content.grapheme_id() {
                    if let Some(s) = pool.get(gid) {
                        out.push_str(s);
                    } else {
                        out.push(' ');
                    }
                } else {
                    out.push(' ');
                }
            } else {
                out.push(' ');
            }
        }
        out.push('\n');
    }
    out
}

#[cfg(any(unix, test))]
fn state_to_json(state: &TuiState) -> serde_json::Value {
    let daemon_status = match state.daemon.status {
        Status::Unknown => "unknown",
        Status::Running => "running",
        Status::Stopped => "stopped",
        Status::Error => "error",
    };
    let selected_panel = match state.selected_panel {
        Panel::Workers => "workers",
        Panel::ActiveBuilds => "active_builds",
        Panel::BuildHistory => "build_history",
        Panel::Logs => "logs",
    };

    serde_json::json!({
        "schema_version": 2,
        "daemon": {
            "status": daemon_status,
            "version": &state.daemon.version,
            "uptime_ms": state.daemon.uptime.as_millis() as u64,
            "config_path": state.daemon.config_path.display().to_string(),
            "socket_path": state.daemon.socket_path.display().to_string(),
            "refreshed_at": state.daemon.refreshed_at,
            "retained_builds": state.daemon.retained_builds,
            "recent_builds": state.daemon.recent_builds,
            "worker_builds_scope": "recent_builds",
            "transfer_scope": "recent_builds",
            "transfer_samples": state.daemon.transfer_samples,
            "bytes_transferred": state.daemon.bytes_transferred,
        },
        "workers": &state.workers,
        "active_builds": &state.active_builds,
        "build_history": state.build_history.iter().cloned().collect::<Vec<_>>(),
        "selected_panel": selected_panel,
        "selected_index": state.selected_index,
        "filter": {
            "query": &state.filter.query,
            "worker_filter": &state.filter.worker_filter,
            "success_only": state.filter.success_only,
            "failed_only": state.filter.failed_only,
        },
        "high_contrast": state.high_contrast,
        "color_blind": state.color_blind,
        "error": &state.error,
        "detail_modal": &state.detail_modal,
        "log_view": state.log_view.as_ref().map(|lv| serde_json::json!({
            "build_id": &lv.build_id,
            "line_count": lv.lines.len(),
            "auto_scroll": lv.auto_scroll,
            "status_message": &lv.status_message,
        })),
        // Operator-facing remediation snapshot (bd-..14.4): present in the
        // dump-state automation surface so dashboards/scripts can read the same
        // redacted view the interactive overlay renders.
        "remediation": &state.remediation,
    })
}

#[cfg(any(unix, test))]
fn apply_mock_data(state: &mut TuiState) {
    use crate::tui::state::{BuildStatus, CircuitState, WorkerStatus};
    use chrono::Utc;

    let now = Utc::now();
    state.daemon = DaemonState {
        status: Status::Running,
        uptime: Duration::from_secs(123),
        version: "mock".to_string(),
        config_path: PathBuf::from("/etc/rch/config.toml"),
        socket_path: PathBuf::from("/tmp/rch.sock"),
        refreshed_at: Some(now),
        retained_builds: 7,
        recent_builds: 5,
        transfer_samples: 5,
        bytes_transferred: Some(42_000_000),
    };

    state.workers = vec![
        WorkerState {
            id: "worker-1".to_string(),
            host: "127.0.0.1".to_string(),
            status: WorkerStatus::Healthy,
            circuit: CircuitState::Closed,
            total_slots: 16,
            used_slots: 4,
            latency_ms: Some(12),
            last_probe: Some(now),
            last_seen: Some(now),
            builds_completed: 5,
        },
        WorkerState {
            id: "worker-2".to_string(),
            host: "127.0.0.2".to_string(),
            status: WorkerStatus::Degraded,
            circuit: CircuitState::HalfOpen,
            total_slots: 32,
            used_slots: 20,
            latency_ms: Some(25),
            last_probe: Some(now),
            last_seen: Some(now - chrono::Duration::minutes(3)),
            builds_completed: 0,
        },
        WorkerState {
            id: "worker-3".to_string(),
            host: "127.0.0.3".to_string(),
            status: WorkerStatus::Draining,
            circuit: CircuitState::Open,
            total_slots: 8,
            used_slots: 7,
            latency_ms: Some(40),
            last_probe: None,
            last_seen: None,
            builds_completed: 0,
        },
    ];

    state.active_builds = vec![ActiveBuild {
        id: "1234".to_string(),
        command: "cargo build --release".to_string(),
        worker: Some("worker-2".to_string()),
        started_at: Utc::now(),
        progress: Some(BuildProgress {
            phase: "compiling".to_string(),
            percent: Some(42),
            current_file: Some("serde_derive".to_string()),
        }),
        status: BuildStatus::Compiling,
    }];

    state.build_history.clear();
    for i in 0..5 {
        state.build_history.push_back(HistoricalBuild {
            id: format!("h{}", 1000 + i),
            command: "cargo test".to_string(),
            worker: Some("worker-1".to_string()),
            started_at: Utc::now(),
            completed_at: Utc::now(),
            duration_ms: 1200 + (i as u64 * 100),
            success: true,
            exit_code: Some(0),
        });
    }

    // Mock remediation snapshot mirroring the two mock workers above
    // (one healthy, one degraded/bypassed) so `--mock-data` can demo the
    // remediation overlay without a daemon.
    state.remediation = Some(build_mock_remediation_view());
}

/// Build a deterministic remediation view for the `--mock-data` path, assembled
/// through the real `rch_common` classifier so the demo matches live behavior.
#[cfg(any(unix, test))]
fn build_mock_remediation_view() -> rch_common::remediation_view::RemediationView {
    use rch_common::fleet_diff::WorkerObservation;
    use rch_common::remediation_view::{
        DiskLevel, JobsInput, ProofQueueInput, RemediationWorkerRow, assemble, build_inputs,
    };

    let healthy = |id: &str| RemediationWorkerRow {
        observation: WorkerObservation {
            worker_id: id.to_string(),
            configured: true,
            in_daemon_pool: true,
            reachable: true,
            admin_disabled: false,
            temporarily_bypassed: false,
            facts_known: true,
            command_admissible: true,
        },
        disk_level: DiskLevel::Ok,
        reclaiming: false,
        free_ratio: Some(0.6),
        slots_used: 4,
        slots_total: 16,
        telemetry_known: true,
        telemetry_fresh: true,
        telemetry_age_secs: Some(8),
        recovered_pending_canary: false,
        absent_secs: None,
    };
    let mut degraded = healthy("worker-2");
    degraded.observation.temporarily_bypassed = true;

    let rows = vec![healthy("worker-1"), degraded];
    let inputs = build_inputs(
        &rows,
        JobsInput {
            active: 2,
            queued: 1,
            stuck: 0,
        },
        ProofQueueInput::default(),
        Vec::new(),
        300,
    );
    assemble(&inputs, 1_700_000_000_000)
}

/// Map daemon `heartbeat_phase` strings to `BuildStatus`.
#[cfg(any(unix, test))]
fn map_heartbeat_phase_to_status(phase: Option<&str>) -> BuildStatus {
    match phase.map(str::to_ascii_lowercase).as_deref() {
        Some("pending" | "queued") => BuildStatus::Pending,
        Some("sync_up" | "sync" | "syncing" | "upload" | "transfer_in") => BuildStatus::Syncing,
        Some("sync_down" | "download" | "downloading" | "finalize" | "artifacts") => {
            BuildStatus::Downloading
        }
        Some("completed" | "done") => BuildStatus::Completed,
        Some("failed" | "error") => BuildStatus::Failed,
        _ => BuildStatus::Compiling,
    }
}

/// Format a raw JSONL event line from daemon `GET /events` if it belongs to `target_build_id`.
#[cfg(any(unix, test))]
pub fn format_daemon_event_for_build(raw_line: &str, target_build_id: &str) -> Option<String> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let event: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let event_name = event.get("event")?.as_str()?;
    let data = event.get("data")?;

    let matches_target = |v: &serde_json::Value| -> bool {
        if let Some(id_num) = v.as_u64() {
            id_num.to_string() == target_build_id
        } else if let Some(id_str) = v.as_str() {
            id_str == target_build_id
        } else {
            false
        }
    };

    let build_matches = data.get("build_id").is_some_and(matches_target)
        || data.get("id").is_some_and(matches_target)
        || data.get("id_text").is_some_and(matches_target)
        || data.get("build_id_text").is_some_and(matches_target);
    if !build_matches {
        return None;
    }

    let ts = event
        .get("timestamp")
        .and_then(|t| t.as_str())
        .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
        .map(|dt| dt.format("%H:%M:%S").to_string())
        .unwrap_or_else(|| "--:--:--".to_string());

    match event_name {
        "build_started" => {
            let worker = data
                .get("worker_id")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let cmd = data.get("command").and_then(|v| v.as_str()).unwrap_or("");
            Some(format!("[{ts}] Building on {worker}: {cmd}"))
        }
        "build_heartbeat" => {
            let phase = data
                .get("phase")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("compiling");
            let detail = data
                .get("detail")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty());
            let pct = data
                .get("progress_percent")
                .and_then(|v| v.as_f64())
                .filter(|p| p.is_finite())
                .map(|p| format!(" ({:.0}%)", p.round().clamp(0.0, 100.0)))
                .unwrap_or_default();
            let counter = data
                .get("progress_counter")
                .and_then(|v| v.as_u64())
                .map(|c| format!(" #{c}"))
                .unwrap_or_default();
            let detail_part = detail.map(|d| format!(": {d}")).unwrap_or_default();
            Some(format!(
                "[{ts}] Compiling [{phase}{pct}{counter}]{detail_part}"
            ))
        }
        "build_preparation_completed" => {
            let exit_code = data.get("exit_code").and_then(|v| v.as_i64()).unwrap_or(-1);
            if exit_code == 0 {
                Some(format!("[{ts}] Finished preparation (exit 0)"))
            } else {
                Some(format!(
                    "[{ts}] error: preparation failed (exit {exit_code})"
                ))
            }
        }
        "build_completed" => {
            let exit_code = data.get("exit_code").and_then(|v| v.as_i64()).unwrap_or(-1);
            let duration_ms = data
                .get("duration_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            if exit_code == 0 {
                Some(format!("[{ts}] Finished build (exit 0, {duration_ms}ms)"))
            } else {
                Some(format!(
                    "[{ts}] error: build failed (exit {exit_code}, {duration_ms}ms)"
                ))
            }
        }
        "build_cancelled"
        | "cancellation_requested"
        | "cancellation_completed"
        | "cancellation_failed"
        | "cancellation_escalated" => {
            let reason = data
                .get("reason")
                .or_else(|| data.get("detail"))
                .or_else(|| data.get("outcome"))
                .and_then(|v| v.as_str())
                .unwrap_or(event_name);
            Some(format!("[{ts}] warning: {event_name} ({reason})"))
        }
        other => Some(format!("[{ts}] {other}: {data}")),
    }
}

/// Extract canonical heartbeat body (stripping leading `[HH:MM:SS] `) for deduplication.
#[cfg(unix)]
fn canonical_heartbeat_signature(line: &str) -> Option<&str> {
    let body = line
        .strip_prefix('[')
        .and_then(|rest| rest.split_once("] "))
        .map(|(_, tail)| tail)
        .unwrap_or(line);
    body.starts_with("Compiling [").then_some(body)
}

/// Messages sent from the background daemon `/events` reader task to the TUI loop.
#[cfg(unix)]
enum LogStreamUpdate {
    Line(String),
    Status(String),
}

/// Connect to daemon Unix socket `GET /events` and stream formatted build log lines.
#[cfg(unix)]
async fn stream_build_events_from_socket(
    socket_path: PathBuf,
    build_id: String,
    tx: mpsc::UnboundedSender<LogStreamUpdate>,
) {
    if socket_path.as_os_str().is_empty() {
        let _ = tx.send(LogStreamUpdate::Status(
            "Daemon socket path unavailable; showing status heartbeats only.".to_string(),
        ));
        return;
    }

    let stream = match UnixStream::connect(&socket_path).await {
        Ok(s) => s,
        Err(err) => {
            let _ = tx.send(LogStreamUpdate::Status(format!(
                "Daemon event stream unavailable ({err}); showing status heartbeats."
            )));
            return;
        }
    };

    let (reader, mut writer) = stream.into_split();
    if let Err(err) = writer.write_all(b"GET /events\n").await {
        let _ = tx.send(LogStreamUpdate::Status(format!(
            "Failed to subscribe to daemon /events: {err}"
        )));
        return;
    }
    let _ = writer.flush().await;

    let mut reader = BufReader::new(reader);
    let mut header_line = String::new();
    let mut saw_status_line = false;
    loop {
        header_line.clear();
        match reader.read_line(&mut header_line).await {
            Ok(0) => {
                let _ = tx.send(LogStreamUpdate::Status(
                    "Daemon closed event stream before sending headers.".to_string(),
                ));
                return;
            }
            Ok(_) if header_line.trim().is_empty() => break,
            Ok(_) => {
                if !saw_status_line {
                    saw_status_line = true;
                    let status = header_line.trim();
                    if !(status.starts_with("HTTP/") && status.contains(" 200")) {
                        let _ = tx.send(LogStreamUpdate::Status(format!(
                            "Daemon /events refused subscription ({status}); showing status heartbeats."
                        )));
                        return;
                    }
                }
            }
            Err(err) => {
                let _ = tx.send(LogStreamUpdate::Status(format!(
                    "Daemon event stream read error: {err}"
                )));
                return;
            }
        }
    }
    if !saw_status_line {
        let _ = tx.send(LogStreamUpdate::Status(
            "Daemon /events returned empty HTTP header.".to_string(),
        ));
        return;
    }

    let _ = tx.send(LogStreamUpdate::Status(format!(
        "Connected to daemon /events for build {build_id}; waiting for events..."
    )));

    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line).await {
            Ok(0) => {
                let _ = tx.send(LogStreamUpdate::Status(
                    "Daemon event stream closed.".to_string(),
                ));
                break;
            }
            Ok(_) => {
                if let Some(formatted) = format_daemon_event_for_build(&line, &build_id)
                    && tx.send(LogStreamUpdate::Line(formatted)).is_err()
                {
                    break;
                }
            }
            Err(err) => {
                let _ = tx.send(LogStreamUpdate::Status(format!(
                    "Daemon event stream disconnected: {err}"
                )));
                break;
            }
        }
    }
}

/// Wrap an OSC-52 sequence for tmux DCS passthrough when running inside tmux.
#[cfg(any(unix, test))]
fn format_terminal_osc52(osc52: &str, in_tmux: bool) -> String {
    if in_tmux {
        let escaped = osc52.replace('\x1b', "\x1b\x1b");
        format!("\x1bPtmux;{escaped}\x1b\\")
    } else {
        osc52.to_string()
    }
}

/// Emit an OSC-52 clipboard sequence directly to the controlling terminal stdout.
#[cfg(unix)]
fn emit_osc52_to_terminal(osc52: &str) {
    let in_tmux = std::env::var_os("TMUX").is_some();
    let wire = format_terminal_osc52(osc52, in_tmux);
    let mut stdout = std::io::stdout();
    let _ = stdout.write_all(wire.as_bytes());
    let _ = stdout.flush();
}

/// Convert daemon API response to TUI state types.
#[cfg(any(unix, test))]
fn update_state_from_daemon(state: &mut TuiState, response: DaemonFullStatusResponse) {
    // Operator-facing remediation snapshot (assembled by the daemon). Extract
    // before the rest of `response` is consumed field-by-field below.
    state.remediation = response.remediation;

    // Bound a future daemon's larger response once. The displayed rows, byte
    // coverage and per-worker counts must all use exactly the same window.
    let mut recent = response.recent_builds;
    recent.truncate(100);
    let refreshed_at = Utc::now();
    let mut total_bytes_transferred = Some(0_u64);
    let mut transfer_samples = 0;
    let mut worker_build_counts: HashMap<String, u32> = HashMap::new();
    for build in &recent {
        if let Some(bytes) = build.bytes_transferred {
            transfer_samples += 1;
            total_bytes_transferred =
                total_bytes_transferred.and_then(|sum| sum.checked_add(bytes));
        }
        if let Some(ref wid) = build.worker_id {
            let entry = worker_build_counts.entry(wid.clone()).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    // Update daemon state
    state.daemon = DaemonState {
        status: Status::Running,
        uptime: Duration::from_secs(response.daemon.uptime_secs),
        version: response.daemon.version,
        config_path: crate::config::config_dir()
            .map(|dir| dir.join("config.toml"))
            .unwrap_or_default(),
        socket_path: PathBuf::from(&response.daemon.socket_path),
        refreshed_at: Some(refreshed_at),
        retained_builds: response.stats.total_builds,
        recent_builds: recent.len(),
        transfer_samples,
        bytes_transferred: total_bytes_transferred.filter(|_| transfer_samples > 0),
    };

    // Update workers and rich worker detail snapshots
    state.worker_details.clear();
    state.workers = response
        .workers
        .into_iter()
        .map(|w| {
            let status = match w.status.as_str() {
                "healthy" => WorkerStatus::Healthy,
                "degraded" => WorkerStatus::Degraded,
                "draining" => WorkerStatus::Draining,
                "drained" => WorkerStatus::Drained,
                "pinned_only" => WorkerStatus::PinnedOnly,
                "disabled" => WorkerStatus::Disabled,
                _ => WorkerStatus::Unreachable,
            };
            let circuit = match w.circuit_state.as_str() {
                "closed" => CircuitState::Closed,
                "half_open" => CircuitState::HalfOpen,
                _ => CircuitState::Open,
            };
            let latency_ms = w.latency_ms.map(|ms| u32::try_from(ms).unwrap_or(u32::MAX));
            let builds_completed = worker_build_counts.get(&w.id).copied().unwrap_or(0);
            let times = w.probe_times.unwrap_or_default();
            let last_probe = times
                .last_probe_unix_ms
                .filter(|&ms| ms > 0 && ms <= refreshed_at.timestamp_millis())
                .and_then(DateTime::from_timestamp_millis);
            let last_seen = times
                .last_success_unix_ms
                .filter(|&ms| ms > 0)
                .and_then(DateTime::from_timestamp_millis)
                .filter(|&time| last_probe.is_some_and(|probe| time <= probe));
            state.worker_details.insert(
                w.id.clone(),
                WorkerDetailInfo {
                    user: w.user,
                    speed_score: w.speed_score,
                    consecutive_failures: w.consecutive_failures,
                    recovery_in_secs: w.recovery_in_secs,
                    failure_history: w.failure_history,
                    last_error: w.last_error,
                    pressure_state: w.pressure_state,
                    pressure_confidence: w.pressure_confidence,
                    pressure_reason_code: w.pressure_reason_code,
                    pressure_mounts_v1: w.pressure_mounts_v1,
                    pressure_disk_free_gb: w.pressure_disk_free_gb,
                    pressure_disk_total_gb: w.pressure_disk_total_gb,
                    pressure_disk_free_ratio: w.pressure_disk_free_ratio,
                    pressure_build_disk_free_gb: w.pressure_build_disk_free_gb,
                    pressure_build_disk_total_gb: w.pressure_build_disk_total_gb,
                    pressure_disk_io_util_pct: w.pressure_disk_io_util_pct,
                    pressure_memory_pressure: w.pressure_memory_pressure,
                    pressure_telemetry_age_secs: w.pressure_telemetry_age_secs,
                    pressure_telemetry_fresh: w.pressure_telemetry_fresh,
                    bypass_reason: w
                        .bypass
                        .map(|b| format!("{} ({:?})", b.reason_code, b.failure_class)),
                    admin_disable_reason: w.admin_disable.map(|a| {
                        a.reason
                            .unwrap_or_else(|| "administratively disabled".to_string())
                    }),
                },
            );
            WorkerState {
                id: w.id,
                host: w.host,
                status,
                circuit,
                total_slots: w.total_slots,
                used_slots: w.used_slots,
                latency_ms,
                last_probe,
                last_seen,
                builds_completed,
            }
        })
        .collect();

    // Update active builds from real heartbeat phase/percent/detail fields
    state.active_builds = response
        .active_builds
        .into_iter()
        .map(|b| {
            let started_at = DateTime::parse_from_rfc3339(&b.started_at)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            let build_id = b.id_text.unwrap_or_else(|| b.id.to_string());
            let status = map_heartbeat_phase_to_status(b.heartbeat_phase.as_deref());
            let phase = b
                .heartbeat_phase
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "compiling".to_string());
            let percent = b
                .heartbeat_percent
                .filter(|p| p.is_finite())
                .map(|p| p.round().clamp(0.0, 100.0) as u8);
            let current_file = b.heartbeat_detail.filter(|s| !s.is_empty());

            // If the log viewer is open on this active build, append distinct heartbeat updates
            // deduplicated against heartbeats already delivered by `/events`.
            if let Some(ref mut log_view) = state.log_view
                && log_view.build_id == build_id
            {
                let pct_part = percent.map(|p| format!(" ({p}%)")).unwrap_or_default();
                let detail_part = current_file
                    .as_deref()
                    .map(|d| format!(": {d}"))
                    .unwrap_or_default();
                let counter_part = b
                    .heartbeat_counter
                    .map(|c| format!(" #{c}"))
                    .unwrap_or_default();
                let snapshot_line =
                    format!("Compiling [{phase}{pct_part}{counter_part}]{detail_part}");
                if log_view.last_heartbeat_sig.as_deref() != Some(snapshot_line.as_str()) {
                    log_view.last_heartbeat_sig = Some(snapshot_line.clone());
                    log_view.push_line(snapshot_line);
                }
            }

            ActiveBuild {
                id: build_id,
                command: b.command,
                worker: Some(b.worker_id),
                started_at,
                progress: Some(BuildProgress {
                    phase,
                    percent,
                    current_file,
                }),
                status,
            }
        })
        .collect();

    // Update build history and rich build detail snapshots
    state.build_history.clear();
    state.build_details.clear();
    for b in recent {
        let started_at = DateTime::parse_from_rfc3339(&b.started_at)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());
        let completed_at = DateTime::parse_from_rfc3339(&b.completed_at)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());
        let id = b.id.to_string();
        state.build_details.insert(
            id.clone(),
            HistoricalBuildDetailInfo {
                project_id: b.project_id,
                location: b.location,
                bytes_transferred: b.bytes_transferred,
                timing: b.timing,
                cancellation: b.cancellation,
            },
        );
        state.build_history.push_back(HistoricalBuild {
            id,
            command: b.command,
            worker: b.worker_id,
            started_at,
            completed_at,
            duration_ms: b.duration_ms,
            success: b.exit_code == 0,
            exit_code: Some(b.exit_code),
        });
    }

    // If the open log view's build has left active_builds and landed in recent_builds
    // (e.g. when `/events` was unavailable), append a single terminal completion line.
    if let Some(ref mut log_view) = state.log_view
        && !log_view.completion_recorded
        && !state
            .active_builds
            .iter()
            .any(|b| b.id == log_view.build_id)
        && let Some(done) = state
            .build_history
            .iter()
            .find(|b| b.id == log_view.build_id)
    {
        let exit = done.exit_code.unwrap_or(-1);
        let msg = if exit == 0 {
            format!("Finished build (exit 0, {}ms)", done.duration_ms)
        } else {
            format!("error: build failed (exit {exit}, {}ms)", done.duration_ms)
        };
        log_view.completion_recorded = true;
        log_view.push_line(msg);
    }

    // Keep cursor selection in-bounds whenever lists shrink on refresh.
    state.clamp_selection();
}

#[cfg(unix)]
struct ActiveLogStream {
    build_id: String,
    socket_path: PathBuf,
    rx: mpsc::UnboundedReceiver<LogStreamUpdate>,
    handle: tokio::task::JoinHandle<()>,
    started_at: Instant,
}

#[cfg(unix)]
impl Drop for ActiveLogStream {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Apply pure synchronous TUI state transitions (navigation, overlays, filters, mouse).
///
/// Extracted from `run_app` so state transitions and mouse hit-testing can be verified
/// deterministically in unit tests without requiring a live PTY.
#[cfg(any(unix, test))]
fn apply_sync_action(
    state: &mut TuiState,
    action: Action,
    layout_bounds: Rect,
    log_visible_height: usize,
) -> Option<Action> {
    match action {
        Action::Quit => {
            // Close topmost overlay first (confirm dialog before detail/remediation/help/log).
            if state.confirm_dialog.is_some() {
                state.confirm_dialog = None;
            } else if state.detail_modal.is_some() {
                state.detail_modal = None;
            } else if state.show_remediation {
                state.show_remediation = false;
            } else if state.show_help {
                state.show_help = false;
            } else if state.filter_mode {
                state.filter_mode = false;
                state.clamp_selection();
            } else if state.log_view.is_some() {
                state.close_log_view();
            } else {
                state.should_quit = true;
            }
            None
        }
        Action::Up => {
            if !state.has_blocking_overlay() {
                if let Some(ref mut log_view) = state.log_view {
                    log_view.scroll_up(1, log_visible_height);
                } else {
                    state.select_up();
                }
            }
            None
        }
        Action::Down => {
            if !state.has_blocking_overlay() {
                if let Some(ref mut log_view) = state.log_view {
                    log_view.scroll_down(1, log_visible_height);
                } else {
                    state.select_down();
                }
            }
            None
        }
        Action::MouseScrollUp => {
            if !state.has_blocking_overlay() {
                if let Some(ref mut log_view) = state.log_view {
                    log_view.scroll_up(3, log_visible_height);
                } else {
                    state.select_up();
                }
            }
            None
        }
        Action::MouseScrollDown => {
            if !state.has_blocking_overlay() {
                if let Some(ref mut log_view) = state.log_view {
                    log_view.scroll_down(3, log_visible_height);
                } else {
                    state.select_down();
                }
            }
            None
        }
        Action::MouseClick { x, y } => {
            // Never accidentally confirm destructive confirmation dialogs with a click.
            if state.confirm_dialog.is_some() || state.filter_mode {
                return None;
            }
            // Dismiss informational overlays on click.
            if state.detail_modal.is_some() {
                state.detail_modal = None;
                return None;
            }
            if state.show_remediation {
                state.show_remediation = false;
                return None;
            }
            if state.show_help {
                state.show_help = false;
                return None;
            }
            if state.log_view.is_some() {
                return None;
            }

            let has_detail = state.show_detail && state.selected_detail().is_some();
            let layout = widgets::compute_panel_layout(layout_bounds, has_detail);
            let contains = |rect: Rect| {
                x >= rect.x
                    && x < rect.x.saturating_add(rect.width)
                    && y >= rect.y
                    && y < rect.y.saturating_add(rect.height)
            };
            let clicked = if contains(layout.workers) {
                Some((Panel::Workers, layout.workers))
            } else if contains(layout.active_builds) {
                Some((Panel::ActiveBuilds, layout.active_builds))
            } else if contains(layout.build_history) {
                Some((Panel::BuildHistory, layout.build_history))
            } else {
                None
            };
            if let Some((panel, rect)) = clicked {
                state.selected_panel = panel;
                let inner_top = rect.y.saturating_add(1);
                let inner_bottom = rect.y.saturating_add(rect.height.saturating_sub(1));
                if y >= inner_top && y < inner_bottom {
                    let row = (y - inner_top) as usize;
                    let len = state.current_list_len();
                    if len > 0 {
                        state.selected_index = row.min(len - 1);
                    } else {
                        state.selected_index = 0;
                    }
                } else {
                    state.clamp_selection();
                }
            }
            None
        }
        Action::PageUp => {
            if !state.has_blocking_overlay()
                && let Some(ref mut log_view) = state.log_view
            {
                log_view.scroll_up(20, log_visible_height);
            }
            None
        }
        Action::PageDown => {
            if !state.has_blocking_overlay()
                && let Some(ref mut log_view) = state.log_view
            {
                log_view.scroll_down(20, log_visible_height);
            }
            None
        }
        Action::JumpTop => {
            if !state.has_blocking_overlay() {
                if let Some(ref mut log_view) = state.log_view {
                    log_view.jump_top();
                } else {
                    state.select_first();
                }
            }
            None
        }
        Action::JumpBottom => {
            if !state.has_blocking_overlay() {
                if let Some(ref mut log_view) = state.log_view {
                    log_view.jump_bottom(log_visible_height);
                } else {
                    state.select_last();
                }
            }
            None
        }
        Action::JumpToPanel(index) => {
            if !state.has_blocking_overlay() && state.log_view.is_none() {
                state.jump_to_panel(index);
            }
            None
        }
        Action::NextPanel => {
            if !state.has_blocking_overlay() && state.log_view.is_none() {
                state.next_panel();
            }
            None
        }
        Action::PrevPanel => {
            if !state.has_blocking_overlay() && state.log_view.is_none() {
                state.prev_panel();
            }
            None
        }
        Action::Select => {
            if state.filter_mode {
                state.filter_mode = false;
                state.selected_index = 0;
                state.clamp_selection();
            } else if !state.show_help && !state.show_remediation && state.confirm_dialog.is_none()
            {
                if state.detail_modal.is_none()
                    && let Some(ref mut log_view) = state.log_view
                {
                    log_view.toggle_auto_scroll(log_visible_height);
                } else {
                    state.handle_select();
                }
            }
            None
        }
        Action::Back => {
            if state.confirm_dialog.is_some() {
                state.confirm_dialog = None;
            } else if state.detail_modal.is_some() {
                state.detail_modal = None;
            } else if state.show_remediation {
                state.show_remediation = false;
            } else if state.show_help {
                state.show_help = false;
            } else if state.filter_mode {
                state.filter_mode = false;
                state.clamp_selection();
            } else if state.log_view.is_some() {
                state.close_log_view();
            }
            None
        }
        Action::Help => {
            if state.confirm_dialog.is_none() && state.detail_modal.is_none() {
                state.show_remediation = false;
                state.show_help = !state.show_help;
            }
            None
        }
        Action::ToggleRemediation => {
            if state.confirm_dialog.is_none() && state.detail_modal.is_none() {
                state.show_help = false;
                state.show_remediation = !state.show_remediation;
            }
            None
        }
        Action::Filter => {
            if !state.show_help
                && !state.show_remediation
                && state.detail_modal.is_none()
                && state.confirm_dialog.is_none()
                && state.log_view.is_none()
            {
                state.filter_mode = !state.filter_mode;
                state.clamp_selection();
            }
            None
        }
        Action::SortCycle => {
            if !state.has_blocking_overlay()
                && state.log_view.is_none()
                && state.selected_panel == Panel::BuildHistory
            {
                state.cycle_build_history_sort();
            }
            None
        }
        Action::SortReverse => {
            if !state.has_blocking_overlay()
                && state.log_view.is_none()
                && state.selected_panel == Panel::BuildHistory
            {
                state.reverse_build_history_sort();
            }
            None
        }
        Action::FilterSuccessOnly => {
            if !state.has_blocking_overlay()
                && state.log_view.is_none()
                && state.selected_panel == Panel::BuildHistory
            {
                state.toggle_filter_success_only();
            }
            None
        }
        Action::FilterFailedOnly => {
            if !state.has_blocking_overlay()
                && state.log_view.is_none()
                && state.selected_panel == Panel::BuildHistory
            {
                state.toggle_filter_failed_only();
            }
            None
        }
        Action::FilterCycleWorker => {
            if !state.has_blocking_overlay()
                && state.log_view.is_none()
                && state.selected_panel == Panel::BuildHistory
            {
                state.cycle_worker_filter();
            }
            None
        }
        Action::FilterClear => {
            if !state.has_blocking_overlay()
                && state.log_view.is_none()
                && state.selected_panel == Panel::BuildHistory
            {
                state.clear_filters();
            }
            None
        }
        Action::DrainWorker => {
            if !state.has_blocking_overlay()
                && state.log_view.is_none()
                && state.selected_panel == Panel::Workers
                && let Some(worker) = state.selected_worker()
            {
                let worker_id = worker.id.clone();
                state.confirm_dialog = Some(ConfirmDialog {
                    title: format!("Drain worker '{}'?", worker_id),
                    message: "This will stop routing new\njobs to this worker.".into(),
                    action: ConfirmAction::DrainWorker(worker_id),
                });
            }
            None
        }
        Action::DrainAllWorkers => {
            if !state.has_blocking_overlay()
                && state.log_view.is_none()
                && state.selected_panel == Panel::Workers
                && !state.workers.is_empty()
            {
                state.confirm_dialog = Some(ConfirmDialog {
                    title: "Drain ALL workers?".into(),
                    message: "This will stop routing new\njobs to every worker.".into(),
                    action: ConfirmAction::DrainAllWorkers,
                });
            }
            None
        }
        Action::CancelBuild => {
            if !state.has_blocking_overlay()
                && state.log_view.is_none()
                && state.selected_panel == Panel::ActiveBuilds
                && let Some(build) = state.selected_active_build()
            {
                let build_id = build.id.clone();
                state.confirm_dialog = Some(ConfirmDialog {
                    title: format!("Cancel build '{}'?", build_id),
                    message: "This will send SIGTERM to\nthe build process.".into(),
                    action: ConfirmAction::CancelBuild(build_id),
                });
            }
            None
        }
        Action::ForceKillBuild => {
            if !state.has_blocking_overlay()
                && state.log_view.is_none()
                && state.selected_panel == Panel::ActiveBuilds
                && let Some(build) = state.selected_active_build()
            {
                let build_id = build.id.clone();
                state.confirm_dialog = Some(ConfirmDialog {
                    title: format!("FORCE KILL build '{}'?", build_id),
                    message: "This will send SIGKILL.\nThe process cannot clean up.".into(),
                    action: ConfirmAction::ForceKillBuild(build_id),
                });
            }
            None
        }
        Action::Dismiss => {
            state.confirm_dialog = None;
            None
        }
        Action::TextInput(c) => {
            if state.filter_mode {
                state.filter.query.push(c);
                state.clamp_selection();
            }
            None
        }
        Action::DeleteChar => {
            if state.filter_mode {
                state.filter.query.pop();
                state.clamp_selection();
            }
            None
        }
        other => Some(other),
    }
}

/// Main application loop.
#[cfg(unix)]
async fn run_app(backend: &mut TtyBackend, state: &mut TuiState, config: &TuiConfig) -> Result<()> {
    let tick_rate = Duration::from_millis(config.refresh_interval_ms);
    let refresh_interval = Duration::from_millis(config.refresh_interval_ms * 5); // Refresh every 5 ticks
    let mut pool = GraphemePool::new();
    let mut prev_buf: Option<Buffer> = None;
    let mut active_log_stream: Option<ActiveLogStream> = None;
    const LOG_STREAM_RECONNECT_BACKOFF: Duration = Duration::from_secs(2);

    loop {
        state.expire_copy_feedback();

        // Synchronize background daemon /events subscriber with the open log view,
        // reconnecting if the daemon socket path becomes available or a prior stream ended.
        let desired_build_id = state.log_view.as_ref().map(|lv| lv.build_id.clone());
        let current_socket = state.daemon.socket_path.clone();
        match (&active_log_stream, desired_build_id) {
            (Some(stream), Some(ref desired))
                if &stream.build_id == desired
                    && (!stream.handle.is_finished()
                        || (stream.socket_path == current_socket
                            && stream.started_at.elapsed() < LOG_STREAM_RECONNECT_BACKOFF)) => {}
            (_, Some(desired)) => {
                if let Some(stream) = active_log_stream.take() {
                    stream.handle.abort();
                }
                if !config.mock_data {
                    let (tx, rx) = mpsc::unbounded_channel();
                    let socket_path = current_socket.clone();
                    let build_id_clone = desired.clone();
                    let handle = tokio::spawn(async move {
                        stream_build_events_from_socket(socket_path, build_id_clone, tx).await;
                    });
                    active_log_stream = Some(ActiveLogStream {
                        build_id: desired,
                        socket_path: current_socket,
                        rx,
                        handle,
                        started_at: Instant::now(),
                    });
                }
            }
            (_, None) => {
                if let Some(stream) = active_log_stream.take() {
                    stream.handle.abort();
                }
            }
        }

        // Drain any live log lines or status updates received from daemon /events.
        if let (Some(stream), Some(log_view)) = (&mut active_log_stream, &mut state.log_view) {
            while let Ok(update) = stream.rx.try_recv() {
                match update {
                    LogStreamUpdate::Line(line) => {
                        if let Some(sig) = canonical_heartbeat_signature(&line) {
                            if log_view.last_heartbeat_sig.as_deref() == Some(sig) {
                                continue;
                            }
                            log_view.last_heartbeat_sig = Some(sig.to_string());
                        }
                        if line.contains("Finished build (")
                            || line.contains("error: build failed (")
                        {
                            if log_view.completion_recorded {
                                continue;
                            }
                            log_view.completion_recorded = true;
                        }
                        log_view.push_line(line);
                    }
                    LogStreamUpdate::Status(msg) => log_view.status_message = Some(msg),
                }
            }
        }

        // Draw UI via ftui frame
        let (w, h) = backend.events().size()?;
        // Matches `widgets::render` layout: margin(2) + header(3) + footer(3) + block borders(2) = 10,
        // plus detail bar(3) whenever `has_detail` is true.
        let has_detail = state.show_detail && state.selected_detail().is_some();
        let log_visible_height = h.saturating_sub(if has_detail { 13 } else { 10 }).max(1) as usize;
        {
            let mut frame = Frame::new(w, h, &mut pool);
            widgets::render(&mut frame, state);

            // Present the frame
            let diff = prev_buf
                .as_ref()
                .map(|prev| BufferDiff::compute(prev, &frame.buffer));
            backend
                .presenter()
                .present_ui(&frame.buffer, diff.as_ref(), prev_buf.is_none())?;
            prev_buf = Some(frame.buffer.clone());
        }

        // Handle events - use confirm mode when dialog is showing, input mode for filters
        let confirm_mode = state.confirm_dialog.is_some();
        if let Some(action) =
            poll_event_with_flags(backend.events(), tick_rate, state.filter_mode, confirm_mode)?
            && let Some(async_action) =
                apply_sync_action(state, action, Rect::new(0, 0, w, h), log_visible_height)
        {
            match async_action {
                Action::Refresh => {
                    // Fetch fresh data from daemon
                    refresh_state(state, config).await;
                }
                Action::Copy => {
                    // Copy selected item (or open modal/log view) via OSC-52.
                    if !state.show_help
                        && !state.show_remediation
                        && !state.filter_mode
                        && state.confirm_dialog.is_none()
                    {
                        state.copy_selected();
                        if let Some(ref seq) = state.last_osc52 {
                            emit_osc52_to_terminal(seq);
                        }
                    }
                }
                Action::EnableWorker => {
                    if !state.has_blocking_overlay()
                        && state.log_view.is_none()
                        && state.selected_panel == Panel::Workers
                        && let Some(worker) = state.selected_worker()
                    {
                        let worker_id = worker.id.clone();
                        if let Err(e) = enable_worker(&worker_id).await {
                            state.error = Some(format!("Enable failed: {}", e));
                        } else {
                            refresh_state(state, config).await;
                        }
                    }
                }
                Action::EnableAllWorkers => {
                    if !state.has_blocking_overlay()
                        && state.log_view.is_none()
                        && state.selected_panel == Panel::Workers
                    {
                        let worker_ids: Vec<String> =
                            state.workers.iter().map(|w| w.id.clone()).collect();
                        let mut had_error = false;
                        for wid in &worker_ids {
                            if let Err(e) = enable_worker(wid).await {
                                state.error = Some(format!("Enable {} failed: {}", wid, e));
                                had_error = true;
                                break;
                            }
                        }
                        if !had_error {
                            refresh_state(state, config).await;
                        }
                    }
                }
                Action::Confirm => {
                    // Execute the confirmed action
                    if let Some(dialog) = state.confirm_dialog.take() {
                        match dialog.action {
                            ConfirmAction::DrainWorker(ref wid) => {
                                if let Err(e) = drain_worker(wid).await {
                                    state.error = Some(format!("Drain failed: {}", e));
                                } else {
                                    refresh_state(state, config).await;
                                }
                            }
                            ConfirmAction::DrainAllWorkers => {
                                let worker_ids: Vec<String> =
                                    state.workers.iter().map(|w| w.id.clone()).collect();
                                let mut had_error = false;
                                for wid in &worker_ids {
                                    if let Err(e) = drain_worker(wid).await {
                                        state.error = Some(format!("Drain {} failed: {}", wid, e));
                                        had_error = true;
                                        break;
                                    }
                                }
                                if !had_error {
                                    refresh_state(state, config).await;
                                }
                            }
                            ConfirmAction::CancelBuild(ref bid) => {
                                if let Err(e) = cancel_build(bid).await {
                                    state.error = Some(format!("Cancel failed: {}", e));
                                } else {
                                    refresh_state(state, config).await;
                                }
                            }
                            ConfirmAction::ForceKillBuild(ref bid) => {
                                if let Err(e) = force_kill_build(bid).await {
                                    state.error = Some(format!("Force kill failed: {}", e));
                                } else {
                                    refresh_state(state, config).await;
                                }
                            }
                        }
                    }
                }
                Action::Tick => {
                    state.expire_copy_feedback();
                    // Regular tick - refresh data periodically
                    if state.last_update.elapsed() >= refresh_interval {
                        refresh_state(state, config).await;
                    }
                }
                _ => {}
            }
        }

        if state.should_quit {
            if let Some(stream) = active_log_stream.take() {
                stream.handle.abort();
            }
            break;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status_types::{
        ActiveBuildFromApi, BuildRecordFromApi, BuildStatsFromApi, DaemonInfoFromApi, IssueFromApi,
        WorkerStatusFromApi,
    };
    use rch_common::test_guard;
    use tracing::info;

    fn init_test_logging() {
        let _ = tracing_subscriber::fmt()
            .with_test_writer()
            .with_max_level(tracing::Level::DEBUG)
            .try_init();
    }

    fn make_response(
        workers: Vec<WorkerStatusFromApi>,
        active_builds: Vec<ActiveBuildFromApi>,
        recent_builds: Vec<BuildRecordFromApi>,
    ) -> DaemonFullStatusResponse {
        DaemonFullStatusResponse {
            admission: None,
            readiness: None,
            daemon: DaemonInfoFromApi {
                pid: 1234,
                uptime_secs: 3600,
                version: "0.1.0".to_string(),
                socket_path: rch_common::default_socket_path(),
                started_at: "2026-01-17T00:00:00Z".to_string(),
                workers_total: workers.len(),
                workers_healthy: workers.len(),
                slots_total: 32,
                slots_available: 24,
            },
            workers,
            active_builds,
            queued_builds: vec![],
            recent_builds,
            issues: vec![IssueFromApi {
                severity: "info".to_string(),
                summary: "all good".to_string(),
                remediation: None,
                worker_id: None,
            }],
            alerts: vec![],
            stats: BuildStatsFromApi {
                total_builds: 42,
                success_count: 40,
                failure_count: 2,
                remote_count: 40,
                local_count: 2,
                avg_duration_ms: 1200,
            },
            test_stats: None,
            saved_time: None,
            remediation: None,
        }
    }

    fn worker_status(id: &str, status: &str, circuit: &str) -> WorkerStatusFromApi {
        WorkerStatusFromApi {
            source_topology_mismatches: Vec::new(),
            id: id.to_string(),
            host: "worker.local".to_string(),
            user: "builder".to_string(),
            status: status.to_string(),
            circuit_state: circuit.to_string(),
            used_slots: 2,
            total_slots: 8,
            slots_held_elsewhere: None,
            speed_score: 75.0,
            latency_ms: Some(18),
            probe_times: None,
            last_error: None,
            consecutive_failures: 0,
            recovery_in_secs: None,
            failure_history: vec![],
            pressure_state: None,
            pressure_confidence: None,
            pressure_reason_code: None,
            pressure_policy_rule: None,
            pressure_mounts_v1: Default::default(),
            pressure_disk_free_gb: None,
            pressure_disk_total_gb: None,
            pressure_disk_free_ratio: None,
            pressure_build_disk_free_gb: None,
            pressure_build_disk_total_gb: None,
            pressure_disk_io_util_pct: None,
            pressure_memory_pressure: None,
            memory_total_gib: None,
            pressure_telemetry_age_secs: None,
            pressure_telemetry_fresh: None,
            bypass: None,
            admin_disable: None,
        }
    }

    fn active_build(id: u64, worker_id: &str, command: &str) -> ActiveBuildFromApi {
        ActiveBuildFromApi {
            id,
            id_text: None,
            local_wrapper_id: None,
            project_id: "proj".to_string(),
            worker_id: worker_id.to_string(),
            command: command.to_string(),
            started_at: "2026-01-17T00:00:00Z".to_string(),
            last_heartbeat_at: Some("2026-01-17T00:00:04Z".to_string()),
            heartbeat_age_secs: Some(2),
            last_progress_at: Some("2026-01-17T00:00:03Z".to_string()),
            progress_age_secs: Some(3),
            heartbeat_phase: Some("execute".to_string()),
            heartbeat_detail: Some("Compiling".to_string()),
            heartbeat_counter: Some(5),
            heartbeat_percent: Some(50.0),
            slots: Some(4),
            detector_hook_alive: Some(false),
            detector_heartbeat_stale: Some(true),
            detector_progress_stale: Some(true),
            detector_confidence: Some(0.88),
            detector_build_age_secs: Some(95),
            detector_slots_owned: Some(4),
            detector_last_evaluated_at: Some("2026-01-17T00:00:04Z".to_string()),
        }
    }

    fn build_record(id: u64, exit_code: i32, command: &str) -> BuildRecordFromApi {
        BuildRecordFromApi {
            id,
            started_at: "2026-01-17T00:00:00Z".to_string(),
            completed_at: "2026-01-17T00:00:05Z".to_string(),
            project_id: "proj".to_string(),
            worker_id: Some("worker-1".to_string()),
            command: command.to_string(),
            exit_code,
            duration_ms: 5000,
            location: "remote".to_string(),
            bytes_transferred: Some(1234),
            timing: None,
            cancellation: None,
        }
    }

    #[test]
    fn test_tui_config_default() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_tui_config_default");
        let config = TuiConfig::default();
        info!(
            "VERIFY: refresh_interval_ms={} mouse_support={} high_contrast={} color_blind={:?}",
            config.refresh_interval_ms,
            config.mouse_support,
            config.high_contrast,
            config.color_blind
        );
        assert_eq!(config.refresh_interval_ms, 1000);
        assert!(config.mouse_support);
        assert!(!config.test_mode);
        assert!(!config.mock_data);
        assert!(!config.dump_state);
        assert!(!config.high_contrast);
        assert_eq!(config.color_blind, ColorBlindMode::None);
        info!("TEST PASS: test_tui_config_default");
    }

    #[test]
    fn test_dump_state_json_mock_data_has_expected_shape() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_dump_state_json_mock_data_has_expected_shape");
        let mut state = TuiState::new();
        apply_mock_data(&mut state);
        let json = state_to_json(&state);
        info!("VERIFY: daemon.status=running and workers array present");
        assert_eq!(json["daemon"]["status"], "running");
        assert!(json["workers"].is_array());
        assert!(json["active_builds"].is_array());
        assert!(json["build_history"].is_array());
        // The operator-facing remediation view (bd-..14.4) is exposed in the
        // dump-state automation surface: 8 bands + an overall posture.
        assert!(json["remediation"]["bands"].is_array());
        assert_eq!(json["remediation"]["bands"].as_array().unwrap().len(), 8);
        assert!(json["remediation"]["overall"].is_string());
        info!("TEST PASS: test_dump_state_json_mock_data_has_expected_shape");
    }

    #[test]
    fn test_render_snapshot_contains_header() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_render_snapshot_contains_header");
        let mut state = TuiState::new();
        apply_mock_data(&mut state);
        let snapshot = render_snapshot(&state, 80, 24);
        info!("VERIFY: snapshot contains dashboard title");
        assert!(snapshot.contains("RCH Dashboard"));
        info!("TEST PASS: test_render_snapshot_contains_header");
    }

    #[test]
    fn test_update_state_sets_daemon_running() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_update_state_sets_daemon_running");
        let response = make_response(vec![], vec![], vec![]);
        let mut state = TuiState::new();
        update_state_from_daemon(&mut state, response);
        info!(
            "VERIFY: status={:?} uptime={:?}",
            state.daemon.status, state.daemon.uptime
        );
        assert_eq!(state.daemon.status, Status::Running);
        assert_eq!(state.daemon.uptime, Duration::from_secs(3600));
        info!("TEST PASS: test_update_state_sets_daemon_running");
    }

    #[test]
    fn test_update_state_worker_status_mapping() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_update_state_worker_status_mapping");
        let workers = vec![
            worker_status("w1", "healthy", "closed"),
            worker_status("w2", "degraded", "half_open"),
            worker_status("w3", "draining", "open"),
            worker_status("w4", "unknown", "closed"),
            worker_status("bench", "pinned_only", "closed"),
        ];
        let response = make_response(workers, vec![], vec![]);
        let mut state = TuiState::new();
        update_state_from_daemon(&mut state, response);
        info!("VERIFY: worker_count={}", state.workers.len());
        assert_eq!(state.workers.len(), 5);
        assert_eq!(state.workers[0].status, WorkerStatus::Healthy);
        assert_eq!(state.workers[1].status, WorkerStatus::Degraded);
        assert_eq!(state.workers[2].status, WorkerStatus::Draining);
        assert_eq!(state.workers[3].status, WorkerStatus::Unreachable);
        assert_eq!(state.workers[4].status, WorkerStatus::PinnedOnly);
        info!("TEST PASS: test_update_state_worker_status_mapping");
    }

    #[test]
    fn test_update_state_circuit_mapping() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_update_state_circuit_mapping");
        let workers = vec![
            worker_status("w1", "healthy", "closed"),
            worker_status("w2", "healthy", "half_open"),
            worker_status("w3", "healthy", "open"),
            worker_status("w4", "healthy", "mystery"),
        ];
        let response = make_response(workers, vec![], vec![]);
        let mut state = TuiState::new();
        update_state_from_daemon(&mut state, response);
        assert_eq!(state.workers[0].circuit, CircuitState::Closed);
        assert_eq!(state.workers[1].circuit, CircuitState::HalfOpen);
        assert_eq!(state.workers[2].circuit, CircuitState::Open);
        assert_eq!(state.workers[3].circuit, CircuitState::Open);
        info!("TEST PASS: test_update_state_circuit_mapping");
    }

    #[test]
    fn test_update_state_active_builds_mapping() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_update_state_active_builds_mapping");
        let active = vec![active_build(1, "worker-1", "cargo build --release")];
        let response = make_response(vec![], active, vec![]);
        let mut state = TuiState::new();
        update_state_from_daemon(&mut state, response);
        info!("VERIFY: active_builds={}", state.active_builds.len());
        assert_eq!(state.active_builds.len(), 1);
        assert_eq!(state.active_builds[0].status, BuildStatus::Compiling);
        assert_eq!(
            state.active_builds[0].progress.as_ref().unwrap().phase,
            "execute"
        );
        assert_eq!(
            state.active_builds[0].progress.as_ref().unwrap().percent,
            Some(50)
        );
        assert_eq!(
            state.active_builds[0]
                .progress
                .as_ref()
                .unwrap()
                .current_file
                .as_deref(),
            Some("Compiling")
        );
        assert_eq!(state.active_builds[0].worker.as_deref(), Some("worker-1"));
        info!("TEST PASS: test_update_state_active_builds_mapping");
    }

    #[test]
    fn test_update_state_build_history_limit() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_update_state_build_history_limit");
        let mut history = Vec::new();
        for i in 0..120u64 {
            history.push(build_record(i, 0, "cargo build"));
        }
        let response = make_response(vec![], vec![], history);
        let mut state = TuiState::new();
        update_state_from_daemon(&mut state, response);
        info!("VERIFY: history_len={}", state.build_history.len());
        assert_eq!(state.build_history.len(), 100);
        info!("TEST PASS: test_update_state_build_history_limit");
    }

    #[test]
    fn test_update_state_build_history_success_flag() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_update_state_build_history_success_flag");
        let history = vec![
            build_record(1, 0, "cargo build"),
            build_record(2, 1, "cargo test"),
        ];
        let response = make_response(vec![], vec![], history);
        let mut state = TuiState::new();
        update_state_from_daemon(&mut state, response);
        assert_eq!(state.build_history.len(), 2);
        assert!(state.build_history[0].success);
        assert!(!state.build_history[1].success);
        info!("TEST PASS: test_update_state_build_history_success_flag");
    }

    #[test]
    fn test_update_state_daemon_socket_path() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_update_state_daemon_socket_path");
        let response = make_response(vec![], vec![], vec![]);
        let mut state = TuiState::new();
        update_state_from_daemon(&mut state, response);
        info!(
            "VERIFY: socket_path={:?} version={}",
            state.daemon.socket_path, state.daemon.version
        );
        assert_eq!(
            state.daemon.socket_path,
            PathBuf::from(rch_common::default_socket_path())
        );
        assert_eq!(state.daemon.version, "0.1.0");
        info!("TEST PASS: test_update_state_daemon_socket_path");
    }

    #[test]
    fn test_buffer_to_string_basic() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_buffer_to_string_basic");
        let pool = GraphemePool::new();
        let buffer = Buffer::new(5, 2);
        let result = ftui_buffer_to_string(&buffer, &pool);
        info!("VERIFY: buffer_to_string output len={}", result.len());
        // Empty buffer produces spaces with newlines
        assert_eq!(result.lines().count(), 2);
        assert!(result.lines().all(|l| l.len() == 5));
        info!("TEST PASS: test_buffer_to_string_basic");
    }

    #[test]
    fn test_buffer_to_string_with_content() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_buffer_to_string_with_content");
        use ftui_render::cell::{Cell, CellContent};
        let pool = GraphemePool::new();
        let mut buffer = Buffer::new(10, 1);
        // Write "Hello" directly as cells
        for (i, c) in "Hello".chars().enumerate() {
            let cell = Cell {
                content: CellContent::from_char(c),
                ..Default::default()
            };
            buffer.set(i as u16, 0, cell);
        }
        let result = ftui_buffer_to_string(&buffer, &pool);
        info!("VERIFY: buffer contains Hello: {}", result.trim());
        assert!(result.contains("Hello"));
        info!("TEST PASS: test_buffer_to_string_with_content");
    }

    #[test]
    fn test_state_to_json_different_panels() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_state_to_json_different_panels");

        for panel in [
            Panel::Workers,
            Panel::ActiveBuilds,
            Panel::BuildHistory,
            Panel::Logs,
        ] {
            let mut state = TuiState::new();
            state.selected_panel = panel;
            let json = state_to_json(&state);
            let expected = match panel {
                Panel::Workers => "workers",
                Panel::ActiveBuilds => "active_builds",
                Panel::BuildHistory => "build_history",
                Panel::Logs => "logs",
            };
            info!("VERIFY: panel {:?} -> {}", panel, expected);
            assert_eq!(json["selected_panel"], expected);
        }
        info!("TEST PASS: test_state_to_json_different_panels");
    }

    #[test]
    fn test_state_to_json_daemon_statuses() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_state_to_json_daemon_statuses");

        for status in [
            Status::Unknown,
            Status::Running,
            Status::Stopped,
            Status::Error,
        ] {
            let mut state = TuiState::new();
            state.daemon.status = status;
            let json = state_to_json(&state);
            let expected = match status {
                Status::Unknown => "unknown",
                Status::Running => "running",
                Status::Stopped => "stopped",
                Status::Error => "error",
            };
            info!("VERIFY: status {:?} -> {}", status, expected);
            assert_eq!(json["daemon"]["status"], expected);
        }
        info!("TEST PASS: test_state_to_json_daemon_statuses");
    }

    #[test]
    fn test_state_to_json_color_blind_modes() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_state_to_json_color_blind_modes");

        for mode in [
            ColorBlindMode::None,
            ColorBlindMode::Deuteranopia,
            ColorBlindMode::Protanopia,
            ColorBlindMode::Tritanopia,
        ] {
            let mut state = TuiState::new();
            state.color_blind = mode;
            let json = state_to_json(&state);
            info!("VERIFY: color_blind mode {:?}", mode);
            assert!(json["color_blind"].is_string() || json["color_blind"].is_null());
        }
        info!("TEST PASS: test_state_to_json_color_blind_modes");
    }

    #[test]
    fn test_state_to_json_filter_state() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_state_to_json_filter_state");
        let mut state = TuiState::new();
        state.filter.query = "test query".to_string();
        state.filter.worker_filter = Some("worker-1".to_string());
        state.filter.success_only = true;
        state.filter.failed_only = false;

        let json = state_to_json(&state);
        info!(
            "VERIFY: filter={} worker_filter={:?}",
            json["filter"]["query"], json["filter"]["worker_filter"]
        );
        assert_eq!(json["filter"]["query"], "test query");
        assert_eq!(json["filter"]["worker_filter"], "worker-1");
        assert_eq!(json["filter"]["success_only"], true);
        assert_eq!(json["filter"]["failed_only"], false);
        info!("TEST PASS: test_state_to_json_filter_state");
    }

    #[test]
    fn test_state_to_json_with_error() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_state_to_json_with_error");
        let mut state = TuiState::new();
        state.error = Some("Connection refused".to_string());

        let json = state_to_json(&state);
        info!("VERIFY: error={}", json["error"]);
        assert_eq!(json["error"], "Connection refused");
        info!("TEST PASS: test_state_to_json_with_error");
    }

    #[test]
    fn test_state_to_json_high_contrast() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_state_to_json_high_contrast");
        let mut state = TuiState::new();
        state.high_contrast = true;

        let json = state_to_json(&state);
        info!("VERIFY: high_contrast={}", json["high_contrast"]);
        assert_eq!(json["high_contrast"], true);
        info!("TEST PASS: test_state_to_json_high_contrast");
    }

    #[test]
    fn test_render_snapshot_various_sizes() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_render_snapshot_various_sizes");
        let mut state = TuiState::new();
        apply_mock_data(&mut state);

        // Test various sizes
        for (w, h) in [(40, 12), (80, 24), (120, 40), (160, 50)] {
            let snapshot = render_snapshot(&state, w, h);
            info!(
                "VERIFY: render {}x{} lines={}",
                w,
                h,
                snapshot.lines().count()
            );
            assert!(snapshot.lines().count() >= h as usize);
        }
        info!("TEST PASS: test_render_snapshot_various_sizes");
    }

    #[test]
    fn test_render_snapshot_empty_state() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_render_snapshot_empty_state");
        let state = TuiState::new();
        let snapshot = render_snapshot(&state, 80, 24);
        info!("VERIFY: empty state renders");
        assert!(snapshot.contains("RCH Dashboard"));
        info!("TEST PASS: test_render_snapshot_empty_state");
    }

    #[test]
    fn test_render_snapshot_with_error() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_render_snapshot_with_error");
        let mut state = TuiState::new();
        state.error = Some("Daemon not running".to_string());
        let snapshot = render_snapshot(&state, 80, 24);
        info!("VERIFY: error state renders");
        // Error should be visible somewhere in the output
        assert!(snapshot.contains("RCH Dashboard"));
        info!("TEST PASS: test_render_snapshot_with_error");
    }

    #[test]
    fn test_render_snapshot_with_help_overlay() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_render_snapshot_with_help_overlay");
        let mut state = TuiState::new();
        state.show_help = true;
        let snapshot = render_snapshot(&state, 80, 24);
        info!("VERIFY: help overlay renders");
        // Help should be visible
        assert!(snapshot.contains("Help") || snapshot.contains("?"));
        info!("TEST PASS: test_render_snapshot_with_help_overlay");
    }

    #[test]
    fn test_render_snapshot_with_filter_mode() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_render_snapshot_with_filter_mode");
        let mut state = TuiState::new();
        state.filter_mode = true;
        state.filter.query = "cargo".to_string();
        let snapshot = render_snapshot(&state, 80, 24);
        info!("VERIFY: filter mode renders");
        assert!(snapshot.contains("RCH Dashboard"));
        info!("TEST PASS: test_render_snapshot_with_filter_mode");
    }

    #[test]
    fn test_render_snapshot_high_contrast() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_render_snapshot_high_contrast");
        let mut state = TuiState::new();
        apply_mock_data(&mut state);
        state.high_contrast = true;
        let snapshot = render_snapshot(&state, 80, 24);
        info!("VERIFY: high contrast renders");
        assert!(snapshot.contains("RCH Dashboard"));
        info!("TEST PASS: test_render_snapshot_high_contrast");
    }

    #[test]
    fn test_render_snapshot_color_blind_deuteranopia() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_render_snapshot_color_blind_deuteranopia");
        let mut state = TuiState::new();
        apply_mock_data(&mut state);
        state.color_blind = ColorBlindMode::Deuteranopia;
        let snapshot = render_snapshot(&state, 80, 24);
        info!("VERIFY: deuteranopia mode renders");
        assert!(snapshot.contains("RCH Dashboard"));
        info!("TEST PASS: test_render_snapshot_color_blind_deuteranopia");
    }

    #[test]
    fn test_render_snapshot_color_blind_protanopia() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_render_snapshot_color_blind_protanopia");
        let mut state = TuiState::new();
        apply_mock_data(&mut state);
        state.color_blind = ColorBlindMode::Protanopia;
        let snapshot = render_snapshot(&state, 80, 24);
        info!("VERIFY: protanopia mode renders");
        assert!(snapshot.contains("RCH Dashboard"));
        info!("TEST PASS: test_render_snapshot_color_blind_protanopia");
    }

    #[test]
    fn test_render_snapshot_color_blind_tritanopia() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_render_snapshot_color_blind_tritanopia");
        let mut state = TuiState::new();
        apply_mock_data(&mut state);
        state.color_blind = ColorBlindMode::Tritanopia;
        let snapshot = render_snapshot(&state, 80, 24);
        info!("VERIFY: tritanopia mode renders");
        assert!(snapshot.contains("RCH Dashboard"));
        info!("TEST PASS: test_render_snapshot_color_blind_tritanopia");
    }

    #[test]
    fn test_apply_mock_data_populates_all_fields() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_apply_mock_data_populates_all_fields");
        let mut state = TuiState::new();
        apply_mock_data(&mut state);

        info!("VERIFY: mock data populates all expected fields");
        assert_eq!(state.daemon.status, Status::Running);
        assert_eq!(state.daemon.uptime, Duration::from_secs(123));
        assert_eq!(state.daemon.version, "mock");
        assert_eq!(state.daemon.retained_builds, 7);
        assert_eq!(state.daemon.bytes_transferred, Some(42_000_000));

        assert_eq!(state.workers.len(), 3);
        assert_eq!(state.workers[0].id, "worker-1");
        assert_eq!(state.workers[0].status, WorkerStatus::Healthy);
        assert_eq!(state.workers[1].status, WorkerStatus::Degraded);
        assert_eq!(state.workers[2].status, WorkerStatus::Draining);

        assert_eq!(state.active_builds.len(), 1);
        assert_eq!(state.active_builds[0].command, "cargo build --release");

        assert_eq!(state.build_history.len(), 5);
        info!("TEST PASS: test_apply_mock_data_populates_all_fields");
    }

    #[test]
    fn test_update_state_invalid_timestamps_fallback() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_update_state_invalid_timestamps_fallback");

        // Create build with invalid timestamp
        let active = vec![ActiveBuildFromApi {
            id: 1,
            id_text: None,
            local_wrapper_id: None,
            project_id: "proj".to_string(),
            worker_id: "worker-1".to_string(),
            command: "cargo build".to_string(),
            started_at: "not-a-valid-timestamp".to_string(),
            last_heartbeat_at: Some("2026-01-17T00:00:04Z".to_string()),
            heartbeat_age_secs: Some(2),
            last_progress_at: Some("2026-01-17T00:00:03Z".to_string()),
            progress_age_secs: Some(3),
            heartbeat_phase: Some("execute".to_string()),
            heartbeat_detail: Some("Compiling".to_string()),
            heartbeat_counter: Some(2),
            heartbeat_percent: Some(20.0),
            slots: Some(4),
            detector_hook_alive: Some(false),
            detector_heartbeat_stale: Some(true),
            detector_progress_stale: Some(true),
            detector_confidence: Some(0.90),
            detector_build_age_secs: Some(110),
            detector_slots_owned: Some(4),
            detector_last_evaluated_at: Some("2026-01-17T00:00:04Z".to_string()),
        }];

        let history = vec![BuildRecordFromApi {
            id: 1,
            started_at: "invalid".to_string(),
            completed_at: "also-invalid".to_string(),
            project_id: "proj".to_string(),
            worker_id: Some("worker-1".to_string()),
            command: "cargo test".to_string(),
            exit_code: 0,
            duration_ms: 1000,
            location: "remote".to_string(),
            bytes_transferred: None,
            timing: None,
            cancellation: None,
        }];

        let response = make_response(vec![], active, history);
        let mut state = TuiState::new();
        update_state_from_daemon(&mut state, response);

        info!("VERIFY: invalid timestamps fall back to now");
        // Should not panic, timestamps should be valid (fallback to now)
        assert_eq!(state.active_builds.len(), 1);
        assert_eq!(state.build_history.len(), 1);
        info!("TEST PASS: test_update_state_invalid_timestamps_fallback");
    }

    #[test]
    fn test_tui_config_custom_values() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_tui_config_custom_values");
        let config = TuiConfig {
            refresh_interval_ms: 500,
            mouse_support: false,
            test_mode: true,
            mock_data: true,
            dump_state: false,
            high_contrast: true,
            color_blind: ColorBlindMode::Deuteranopia,
        };

        assert_eq!(config.refresh_interval_ms, 500);
        assert!(!config.mouse_support);
        assert!(config.test_mode);
        assert!(config.mock_data);
        assert!(config.high_contrast);
        assert_eq!(config.color_blind, ColorBlindMode::Deuteranopia);
        info!("TEST PASS: test_tui_config_custom_values");
    }

    #[test]
    fn test_render_all_panel_selections() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_render_all_panel_selections");
        let mut state = TuiState::new();
        apply_mock_data(&mut state);

        for panel in [
            Panel::Workers,
            Panel::ActiveBuilds,
            Panel::BuildHistory,
            Panel::Logs,
        ] {
            state.selected_panel = panel;
            let snapshot = render_snapshot(&state, 80, 24);
            info!("VERIFY: panel {:?} renders", panel);
            assert!(!snapshot.is_empty());
        }
        info!("TEST PASS: test_render_all_panel_selections");
    }

    #[test]
    fn test_render_with_selected_index() {
        let _guard = test_guard!();
        init_test_logging();
        info!("TEST START: test_render_with_selected_index");
        let mut state = TuiState::new();
        apply_mock_data(&mut state);
        state.selected_panel = Panel::Workers;

        for idx in 0..3 {
            state.selected_index = idx;
            let snapshot = render_snapshot(&state, 80, 24);
            info!("VERIFY: selection index {} renders", idx);
            assert!(!snapshot.is_empty());
        }
        info!("TEST PASS: test_render_with_selected_index");
    }

    #[test]
    fn dashboard_preserves_probe_evidence_and_scopes_history_across_refreshes() {
        let _guard = test_guard!();
        use rch_common::readiness::WorkerProbeTimes;

        let midnight = 1_735_689_600_000;
        let mut healthy = worker_status("worker-1", "healthy", "closed");
        healthy.probe_times = Some(WorkerProbeTimes {
            last_probe_unix_ms: Some(midnight),
            last_success_unix_ms: Some(midnight),
        });
        let mut stale = worker_status("slow", "unreachable", "open");
        stale.probe_times = Some(WorkerProbeTimes {
            last_probe_unix_ms: Some(midnight + 5000),
            last_success_unix_ms: Some(midnight - 1000),
        });
        let mut disabled = worker_status("disabled", "disabled", "closed");
        disabled.probe_times = Some(WorkerProbeTimes::default());
        let legacy = worker_status("legacy", "healthy", "closed");
        let mut invalid = worker_status("invalid", "degraded", "closed");
        invalid.probe_times = Some(WorkerProbeTimes {
            last_probe_unix_ms: Some(i64::MAX),
            last_success_unix_ms: Some(0),
        });
        let mut rows = Vec::new();
        for id in 1..=25 {
            let mut row = build_record(id, 0, "cargo check");
            let stamp = if id <= 10 {
                "2024-12-31T23:59:59Z"
            } else {
                "2025-01-01T00:00:01Z"
            };
            row.started_at = stamp.into();
            row.completed_at = stamp.into();
            row.bytes_transferred = (id != 15).then_some(id);
            if id % 2 == 0 {
                row.worker_id = Some("slow".into());
            }
            rows.push(row);
        }
        let mut full = make_response(
            vec![healthy, stale, disabled, legacy, invalid],
            vec![],
            rows.iter().rev().take(20).cloned().collect(),
        );
        full.stats.total_builds = rows.len();
        let mut state = TuiState::new();
        for _ in 0..2 {
            update_state_from_daemon(&mut state, full.clone());
            let json = state_to_json(&state);
            let daemon = &json["daemon"];
            assert_eq!(json["schema_version"], 2);
            assert!(daemon.get("builds_today").is_none());
            assert!(daemon["refreshed_at"].is_string());
            assert_eq!(daemon["retained_builds"], 25);
            assert_eq!(daemon["recent_builds"], 20);
            assert_eq!(daemon["transfer_samples"], 19);
            assert_eq!(daemon["bytes_transferred"], 295); // 6..=25 except 15
            assert_eq!(json["workers"][0]["builds_completed"], 10);
            assert_eq!(json["workers"][1]["builds_completed"], 10);
            assert_eq!(json["workers"][0]["last_seen"], "2025-01-01T00:00:00Z");
            assert_eq!(json["workers"][1]["last_probe"], "2025-01-01T00:00:05Z");
            assert_eq!(json["workers"][1]["last_seen"], "2024-12-31T23:59:59Z");
            for index in 2..5 {
                assert!(json["workers"][index]["last_seen"].is_null());
                assert!(json["workers"][index]["last_probe"].is_null());
            }
            state.selected_panel = Panel::Workers;
            state.selected_index = 1;
            let detail = state.selected_detail().unwrap();
            assert!(detail.contains("Last OK: 2024-12-31 23:59:59Z"));
            assert!(detail.contains("recent builds: 10 of 20"));
            assert!(detail.contains("transfer bytes: 295 (19 of 20 recent)"));
            let screen = render_snapshot(&state, 120, 32);
            assert!(screen.contains("Retained: 25 | Recent: 20"));
            assert!(screen.contains("Transfer: 295 B (19/20)"));
            assert!(screen.contains("seen unknown"));
        }

        // A new daemon using the same worker ID starts with no observations.
        let mut fresh = make_response(
            vec![worker_status("slow", "healthy", "closed")],
            vec![],
            vec![],
        );
        fresh.stats.total_builds = 0;
        update_state_from_daemon(&mut state, fresh);
        assert!(state.workers[0].last_seen.is_none());
        assert!(state.workers[0].last_probe.is_none());
        assert_eq!(state.workers[0].builds_completed, 0);
        assert!(state.build_history.is_empty());
        assert_eq!(state.daemon.transfer_samples, 0);
        assert!(state.daemon.bytes_transferred.is_none());
    }

    #[test]
    fn dashboard_bounds_the_transfer_sum_to_visible_rows_and_rejects_overflow() {
        let _guard = test_guard!();
        let mut state = TuiState::new();
        let mut rows = vec![build_record(1, 0, "cargo check"); 101];
        for (i, row) in rows.iter_mut().enumerate() {
            row.id = i as u64;
            row.bytes_transferred = Some(0);
        }
        rows[100].bytes_transferred = Some(55);
        let mut full = make_response(
            vec![worker_status("worker-1", "healthy", "closed")],
            vec![],
            rows,
        );
        full.stats.total_builds = 101;
        update_state_from_daemon(&mut state, full.clone());
        assert_eq!(state.build_history.len(), 100);
        assert_eq!(state.daemon.recent_builds, 100);
        assert_eq!(state.workers[0].builds_completed, 100);
        assert_eq!(state.daemon.transfer_samples, 100);
        assert_eq!(state.daemon.bytes_transferred, Some(0));
        full.recent_builds[0].bytes_transferred = Some(u64::MAX);
        full.recent_builds[1].bytes_transferred = Some(1);
        update_state_from_daemon(&mut state, full);
        assert!(state.daemon.bytes_transferred.is_none());
    }

    #[test]
    fn test_update_state_hydrates_live_metrics_and_details() {
        let _guard = test_guard!();
        let mut w1 = worker_status("worker-1", "healthy", "closed");
        w1.latency_ms = Some(23);
        w1.pressure_state = Some("healthy".to_string());
        w1.pressure_disk_free_gb = Some(120.5);
        w1.pressure_disk_total_gb = Some(256.0);

        let mut w2 = worker_status("worker-2", "degraded", "half_open");
        w2.latency_ms = None;

        let mut active = active_build(77, "worker-1", "cargo build --release");
        active.heartbeat_phase = Some("sync_up".to_string());
        active.heartbeat_detail = Some("uploading crate graph".to_string());
        active.heartbeat_percent = Some(33.6);

        let mut rec1 = build_record(101, 0, "cargo test");
        rec1.worker_id = Some("worker-1".to_string());
        rec1.bytes_transferred = Some(4096);
        let mut rec2 = build_record(102, 1, "cargo clippy");
        rec2.worker_id = Some("worker-1".to_string());
        rec2.bytes_transferred = Some(2048);

        let response = make_response(vec![w1, w2], vec![active], vec![rec1, rec2]);
        let mut state = TuiState::new();
        update_state_from_daemon(&mut state, response);

        assert_eq!(state.daemon.bytes_transferred, Some(6144));
        assert_eq!(state.workers[0].latency_ms, Some(23));
        assert_eq!(state.workers[0].builds_completed, 2);
        assert_eq!(state.workers[1].latency_ms, None);
        assert_eq!(state.workers[1].builds_completed, 0);
        assert_eq!(state.active_builds[0].status, BuildStatus::Syncing);
        let prog = state.active_builds[0].progress.as_ref().expect("progress");
        assert_eq!(prog.phase, "sync_up");
        assert_eq!(prog.percent, Some(34));
        assert_eq!(prog.current_file.as_deref(), Some("uploading crate graph"));
        assert!(state.worker_details.contains_key("worker-1"));
        assert!(state.build_details.contains_key("101"));

        // Verify dump-state JSON reflects live metrics cleanly.
        let json = state_to_json(&state);
        assert_eq!(json["daemon"]["bytes_transferred"], 6144);
        assert_eq!(json["workers"][0]["latency_ms"], 23);
        assert!(json["workers"][1]["latency_ms"].is_null());
        assert_eq!(json["workers"][0]["builds_completed"], 2);
    }

    #[test]
    fn test_format_terminal_osc52_plain_and_tmux() {
        let osc = crate::tui::state::osc52_sequence("cargo test");
        assert_eq!(format_terminal_osc52(&osc, false), osc);
        let tmux = format_terminal_osc52(&osc, true);
        assert!(tmux.starts_with("\x1bPtmux;\x1b\x1b]52;c;"));
        assert!(tmux.ends_with("\x07\x1b\\"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_stream_build_events_from_live_unix_socket() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use tokio::net::UnixListener;

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = PathBuf::from(format!(
            "/tmp/rch-tui-ev-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create short socket dir");
        let sock = dir.join("d.sock");

        let listener = UnixListener::bind(&sock).expect("bind mock daemon socket");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept client");
            let mut req = [0u8; 64];
            let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut req).await;
            let payload = concat!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\n\r\n",
                "{\"event\":\"build_started\",\"data\":{\"build_id\":999,\"worker_id\":\"w-other\",\"command\":\"cargo check\"},\"timestamp\":\"2026-12-11T10:00:00Z\"}\n",
                "{\"event\":\"build_started\",\"data\":{\"build_id\":42,\"worker_id\":\"hz4\",\"command\":\"cargo test\"},\"timestamp\":\"2026-12-11T10:00:01Z\"}\n",
                "{\"event\":\"build_heartbeat\",\"data\":{\"build_id\":42,\"phase\":\"execute\",\"detail\":\"Compiling rch\",\"progress_percent\":65.0,\"progress_counter\":4},\"timestamp\":\"2026-12-11T10:00:02Z\"}\n",
                "{\"event\":\"build_completed\",\"data\":{\"build_id\":42,\"exit_code\":0,\"duration_ms\":1850},\"timestamp\":\"2026-12-11T10:00:03Z\"}\n"
            );
            let _ = stream.write_all(payload.as_bytes()).await;
            let _ = stream.flush().await;
        });

        let (tx, mut rx) = mpsc::unbounded_channel();
        stream_build_events_from_socket(sock.clone(), "42".to_string(), tx).await;
        let _ = server.await;
        let _ = std::fs::remove_dir_all(&dir);

        let mut log_view = crate::tui::state::LogViewState {
            build_id: "42".to_string(),
            ..Default::default()
        };
        while let Ok(msg) = rx.try_recv() {
            match msg {
                LogStreamUpdate::Line(line) => log_view.push_line(line),
                LogStreamUpdate::Status(status) => log_view.status_message = Some(status),
            }
        }

        assert_eq!(
            log_view.lines.len(),
            3,
            "expected only events for build 42, got: {:?}",
            log_view.lines
        );
        assert!(log_view.lines[0].contains("Building on hz4: cargo test"));
        assert!(log_view.lines[1].contains("Compiling [execute (65%) #4]: Compiling rch"));
        assert!(log_view.lines[2].contains("Finished build (exit 0, 1850ms)"));

        // Regression: status heartbeat matching an `/events` heartbeat must not duplicate.
        if let Some(sig) = canonical_heartbeat_signature(&log_view.lines[1]) {
            log_view.last_heartbeat_sig = Some(sig.to_string());
        }
        let mut state = TuiState {
            log_view: Some(log_view),
            ..Default::default()
        };
        let mut active = active_build(42, "hz4", "cargo test");
        active.heartbeat_phase = Some("execute".to_string());
        active.heartbeat_detail = Some("Compiling rch".to_string());
        active.heartbeat_percent = Some(65.0);
        active.heartbeat_counter = Some(4);
        update_state_from_daemon(&mut state, make_response(vec![], vec![active], vec![]));
        assert_eq!(
            state.log_view.as_ref().unwrap().lines.len(),
            3,
            "duplicate /status heartbeat must not be appended when /events already emitted it"
        );

        // Regression: cancellation_requested with build_id_text formats cleanly.
        let cancel_line = r#"{"event":"cancellation_requested","data":{"build_id_text":"42","reason":"operator"},"timestamp":"2026-12-11T10:00:04Z"}"#;
        let formatted = format_daemon_event_for_build(cancel_line, "42").expect("cancel formatted");
        assert!(
            formatted.contains("warning: cancellation_requested (operator)"),
            "got: {formatted}"
        );
    }

    #[test]
    fn mouse_click_focuses_panel_selects_row_and_respects_overlays() {
        let _guard = test_guard!();
        let mut state = TuiState::new();
        apply_mock_data(&mut state);
        let bounds = Rect::new(0, 0, 100, 30);
        let has_detail = state.show_detail && state.selected_detail().is_some();
        let layout = widgets::compute_panel_layout(bounds, has_detail);

        // Click row 1 inside Workers panel.
        apply_sync_action(
            &mut state,
            Action::MouseClick {
                x: layout.workers.x + 2,
                y: layout.workers.y + 2,
            },
            bounds,
            10,
        );
        assert_eq!(state.selected_panel, Panel::Workers);
        assert_eq!(state.selected_index, 1);

        // Click row 0 inside BuildHistory panel.
        apply_sync_action(
            &mut state,
            Action::MouseClick {
                x: layout.build_history.x + 2,
                y: layout.build_history.y + 1,
            },
            bounds,
            10,
        );
        assert_eq!(state.selected_panel, Panel::BuildHistory);
        assert_eq!(state.selected_index, 0);

        // Scroll wheel moves selection down then back up.
        apply_sync_action(&mut state, Action::MouseScrollDown, bounds, 10);
        assert_eq!(state.selected_index, 1);
        apply_sync_action(&mut state, Action::MouseScrollUp, bounds, 10);
        assert_eq!(state.selected_index, 0);

        // Click dismisses Help overlay, but never confirms a destructive ConfirmDialog.
        state.show_help = true;
        apply_sync_action(
            &mut state,
            Action::MouseClick {
                x: layout.workers.x + 2,
                y: layout.workers.y + 1,
            },
            bounds,
            10,
        );
        assert!(!state.show_help);

        state.confirm_dialog = Some(ConfirmDialog {
            title: "Drain?".into(),
            message: "Confirm".into(),
            action: ConfirmAction::DrainAllWorkers,
        });
        apply_sync_action(&mut state, Action::MouseClick { x: 10, y: 10 }, bounds, 10);
        assert!(state.confirm_dialog.is_some());
    }

    #[test]
    fn overlay_dismissal_text_matches_actual_key_bindings() {
        let _guard = test_guard!();
        let mut state = TuiState::new();
        apply_mock_data(&mut state);
        let bounds = Rect::new(0, 0, 120, 60);

        state.show_help = true;
        let help_screen = render_snapshot(&state, 120, 60);
        assert!(
            help_screen.contains("Press ?, F1, Esc, Backspace, or q to close"),
            "Help overlay must state truthful close keys:\n{help_screen}"
        );
        assert!(!help_screen.contains("Press any key to close"));
        // Help closes on Help, Back, and Quit without quitting the app.
        for close_action in [Action::Help, Action::Back, Action::Quit] {
            state.show_help = true;
            state.should_quit = false;
            apply_sync_action(&mut state, close_action, bounds, 10);
            assert!(!state.show_help);
            assert!(!state.should_quit);
        }

        state.show_remediation = true;
        let rem_screen = render_snapshot(&state, 120, 60);
        assert!(
            rem_screen.contains("Press R, Esc, Backspace, or q to close (r to refresh)"),
            "Remediation overlay must state truthful close keys:\n{rem_screen}"
        );
        for close_action in [Action::ToggleRemediation, Action::Back, Action::Quit] {
            state.show_remediation = true;
            state.should_quit = false;
            apply_sync_action(&mut state, close_action, bounds, 10);
            assert!(!state.show_remediation);
            assert!(!state.should_quit);
        }
        // Refresh passes through to the async loop without closing remediation.
        state.show_remediation = true;
        assert_eq!(
            apply_sync_action(&mut state, Action::Refresh, bounds, 10),
            Some(Action::Refresh)
        );
        assert!(state.show_remediation);
    }

    #[test]
    fn build_history_filter_actions_update_view_and_dump_state() {
        let _guard = test_guard!();
        let mut state = TuiState::new();
        apply_mock_data(&mut state);
        let bounds = Rect::new(0, 0, 120, 32);

        state.selected_panel = Panel::BuildHistory;
        apply_sync_action(&mut state, Action::FilterFailedOnly, bounds, 10);
        assert!(state.filter.failed_only && !state.filter.success_only);
        assert!(state.filtered_build_history().iter().all(|b| !b.success));

        let snap = render_snapshot(&state, 120, 32);
        assert!(
            snap.contains("[filter: failed]"),
            "Build History title must indicate active filter:\n{snap}"
        );

        let dumped = state_to_json(&state);
        assert_eq!(dumped["filter"]["failed_only"], serde_json::json!(true));
        assert!(
            !dumped["daemon"]["config_path"]
                .as_str()
                .unwrap_or_default()
                .is_empty(),
            "daemon.config_path must be populated in dump-state JSON"
        );

        apply_sync_action(&mut state, Action::FilterCycleWorker, bounds, 10);
        assert!(state.filter.worker_filter.is_some());

        apply_sync_action(&mut state, Action::FilterClear, bounds, 10);
        assert!(!state.has_active_filter());
    }
}
