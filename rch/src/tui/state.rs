//! TUI state management.
//!
//! Maintains the dashboard state including worker status, active builds, and UI state.

use chrono::{DateTime, Utc};
use clap::ValueEnum;
use rch_common::{BuildCancellationMetadata, CommandTimingBreakdown};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Maximum number of log lines kept in memory for an open build log view.
pub const MAX_LOG_LINES: usize = 1000;

/// Maximum raw UTF-8 bytes encoded into an OSC-52 clipboard sequence
/// (~96 KiB base64, safely below the 100 KiB terminal/tmux OSC-52 limit).
pub const MAX_OSC52_RAW_BYTES: usize = 72_000;

/// How long the "Copied to clipboard!" feedback banner stays visible.
pub const COPY_FEEDBACK_DURATION: Duration = Duration::from_secs(3);

/// Encode bytes using standard RFC 4648 base64 (for OSC-52 clipboard payloads).
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);

        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Build a standard OSC-52 terminal clipboard escape sequence (`BEL`-terminated),
/// truncating oversized payloads at a UTF-8 boundary to stay under terminal limits.
pub fn osc52_sequence(text: &str) -> String {
    let bounded = if text.len() > MAX_OSC52_RAW_BYTES {
        let mut end = MAX_OSC52_RAW_BYTES;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    } else {
        text
    };
    format!("\x1b]52;c;{}\x07", encode_base64(bounded.as_bytes()))
}

/// Modal detail drawer opened via Enter on Workers or BuildHistory items.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum DetailModal {
    Worker(String),
    HistoricalBuild(String),
}

/// Extended worker diagnostics captured from `/status` for the Worker detail modal.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkerDetailInfo {
    pub user: String,
    pub speed_score: f64,
    pub consecutive_failures: u32,
    pub recovery_in_secs: Option<u64>,
    pub failure_history: Vec<bool>,
    pub last_error: Option<String>,
    pub pressure_state: Option<String>,
    pub pressure_confidence: Option<String>,
    pub pressure_reason_code: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "rch_common::types::PressureMounts::is_empty"
    )]
    pub pressure_mounts_v1: rch_common::types::PressureMounts,
    pub pressure_disk_free_gb: Option<f64>,
    pub pressure_disk_total_gb: Option<f64>,
    pub pressure_disk_free_ratio: Option<f64>,
    pub pressure_build_disk_free_gb: Option<f64>,
    pub pressure_build_disk_total_gb: Option<f64>,
    pub pressure_disk_io_util_pct: Option<f64>,
    pub pressure_memory_pressure: Option<f64>,
    pub pressure_telemetry_age_secs: Option<u64>,
    pub pressure_telemetry_fresh: Option<bool>,
    pub bypass_reason: Option<String>,
    pub admin_disable_reason: Option<String>,
}

/// Extended historical build metadata captured from `/status` for the BuildHistory detail modal.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HistoricalBuildDetailInfo {
    pub project_id: String,
    pub location: String,
    pub bytes_transferred: Option<u64>,
    pub timing: Option<CommandTimingBreakdown>,
    pub cancellation: Option<BuildCancellationMetadata>,
}

/// Which panel is currently selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Panel {
    #[default]
    Workers,
    ActiveBuilds,
    BuildHistory,
    Logs,
}

impl Panel {
    pub fn next(self) -> Self {
        match self {
            Panel::Workers => Panel::ActiveBuilds,
            Panel::ActiveBuilds => Panel::BuildHistory,
            Panel::BuildHistory => Panel::Logs,
            Panel::Logs => Panel::Workers,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Panel::Workers => Panel::Logs,
            Panel::ActiveBuilds => Panel::Workers,
            Panel::BuildHistory => Panel::ActiveBuilds,
            Panel::Logs => Panel::BuildHistory,
        }
    }
}

/// Color blind accessibility modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum, Default)]
#[value(rename_all = "kebab_case")]
#[serde(rename_all = "kebab-case")]
pub enum ColorBlindMode {
    /// Default palette.
    #[default]
    None,
    /// Red-green (deuteranopia) friendly palette.
    Deuteranopia,
    /// Red-green (protanopia) friendly palette.
    Protanopia,
    /// Blue-yellow (tritanopia) friendly palette.
    Tritanopia,
}

/// Sort order for build history panel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BuildHistorySort {
    /// Most recent first (default).
    #[default]
    TimeDesc,
    /// Oldest first.
    TimeAsc,
    /// Longest builds first.
    DurationDesc,
    /// Shortest builds first.
    DurationAsc,
    /// Grouped by worker ID.
    WorkerAsc,
    /// Failures first, then successes.
    StatusFailFirst,
}

impl BuildHistorySort {
    /// Get display name for the sort option.
    pub fn display_name(&self) -> &'static str {
        match self {
            BuildHistorySort::TimeDesc => "time \u{2193}",
            BuildHistorySort::TimeAsc => "time \u{2191}",
            BuildHistorySort::DurationDesc => "duration \u{2193}",
            BuildHistorySort::DurationAsc => "duration \u{2191}",
            BuildHistorySort::WorkerAsc => "worker",
            BuildHistorySort::StatusFailFirst => "status",
        }
    }

    /// Cycle to next sort option. All variants are reachable from the main cycle.
    pub fn next(self) -> Self {
        match self {
            BuildHistorySort::TimeDesc => BuildHistorySort::DurationDesc,
            BuildHistorySort::TimeAsc => BuildHistorySort::DurationDesc,
            BuildHistorySort::DurationDesc => BuildHistorySort::WorkerAsc,
            BuildHistorySort::DurationAsc => BuildHistorySort::WorkerAsc,
            BuildHistorySort::WorkerAsc => BuildHistorySort::StatusFailFirst,
            BuildHistorySort::StatusFailFirst => BuildHistorySort::TimeDesc,
        }
    }

    /// Reverse current sort direction.
    pub fn reverse(self) -> Self {
        match self {
            BuildHistorySort::TimeDesc => BuildHistorySort::TimeAsc,
            BuildHistorySort::TimeAsc => BuildHistorySort::TimeDesc,
            BuildHistorySort::DurationDesc => BuildHistorySort::DurationAsc,
            BuildHistorySort::DurationAsc => BuildHistorySort::DurationDesc,
            BuildHistorySort::WorkerAsc => BuildHistorySort::WorkerAsc, // no reverse
            BuildHistorySort::StatusFailFirst => BuildHistorySort::StatusFailFirst, // no reverse
        }
    }
}

/// Main TUI state container.
#[derive(Debug, Clone)]
pub struct TuiState {
    pub daemon: DaemonState,
    pub workers: Vec<WorkerState>,
    pub active_builds: Vec<ActiveBuild>,
    pub build_history: VecDeque<HistoricalBuild>,
    pub selected_panel: Panel,
    pub selected_index: usize,
    pub last_update: Instant,
    pub error: Option<String>,
    pub filter: FilterState,
    pub log_view: Option<LogViewState>,
    pub should_quit: bool,
    /// Show help overlay.
    pub show_help: bool,
    /// Filter mode active.
    pub filter_mode: bool,
    /// High contrast mode for accessibility.
    pub high_contrast: bool,
    /// Color blind palette selection.
    pub color_blind: ColorBlindMode,
    /// Last copied text (for feedback).
    pub last_copied: Option<String>,
    /// Timestamp when `last_copied` was set (used to expire the feedback banner).
    pub last_copied_at: Option<Instant>,
    /// Last generated OSC-52 clipboard escape sequence (emitted to terminal on copy).
    pub last_osc52: Option<String>,
    /// Pending confirmation dialog for destructive actions.
    pub confirm_dialog: Option<ConfirmDialog>,
    /// Open item detail modal (Workers or BuildHistory Enter drawer).
    pub detail_modal: Option<DetailModal>,
    /// Rich per-worker detail snapshots keyed by worker ID.
    pub worker_details: HashMap<String, WorkerDetailInfo>,
    /// Rich per-historical-build detail snapshots keyed by build ID.
    pub build_details: HashMap<String, HistoricalBuildDetailInfo>,
    /// Build history sort order.
    pub build_history_sort: BuildHistorySort,
    /// Show detail bar for selected item (full untruncated content).
    pub show_detail: bool,
    /// Show the remediation overlay (operator-facing status bands;
    /// bd-session-history-remediation-ocv9i.14.4).
    pub show_remediation: bool,
    /// Latest operator-facing remediation view from the daemon, if available.
    pub remediation: Option<rch_common::remediation_view::RemediationView>,
}

impl Default for TuiState {
    fn default() -> Self {
        Self {
            daemon: DaemonState::default(),
            workers: Vec::new(),
            active_builds: Vec::new(),
            build_history: VecDeque::with_capacity(100),
            selected_panel: Panel::Workers,
            selected_index: 0,
            last_update: Instant::now(),
            error: None,
            filter: FilterState::default(),
            log_view: None,
            build_history_sort: BuildHistorySort::default(),
            should_quit: false,
            show_help: false,
            filter_mode: false,
            high_contrast: false,
            color_blind: ColorBlindMode::None,
            last_copied: None,
            last_copied_at: None,
            last_osc52: None,
            confirm_dialog: None,
            detail_modal: None,
            worker_details: HashMap::new(),
            build_details: HashMap::new(),
            show_detail: true,
            show_remediation: false,
            remediation: None,
        }
    }
}

impl TuiState {
    /// Create new TUI state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Move selection up.
    pub fn select_up(&mut self) {
        self.clamp_selection();
        if self.selected_index > 0 {
            self.selected_index -= 1;
        }
    }

    /// Move selection down.
    pub fn select_down(&mut self) {
        self.clamp_selection();
        let max_index = self.current_list_len().saturating_sub(1);
        if self.selected_index < max_index {
            self.selected_index += 1;
        }
    }

    /// Clamp `selected_index` to stay within the current panel's bounds.
    pub fn clamp_selection(&mut self) {
        let len = self.current_list_len();
        if len == 0 {
            self.selected_index = 0;
        } else if self.selected_index >= len {
            self.selected_index = len - 1;
        }
    }

    /// Whether a blocking overlay/modal is active that should trap background actions.
    pub fn has_blocking_overlay(&self) -> bool {
        self.confirm_dialog.is_some()
            || self.detail_modal.is_some()
            || self.show_remediation
            || self.show_help
            || self.filter_mode
    }

    /// Clear expired clipboard copy feedback banner.
    pub fn expire_copy_feedback(&mut self) {
        if self
            .last_copied_at
            .is_some_and(|at| at.elapsed() >= COPY_FEEDBACK_DURATION)
        {
            self.last_copied = None;
            self.last_copied_at = None;
        }
    }

    /// Get length of current selected list.
    pub(crate) fn current_list_len(&self) -> usize {
        match self.selected_panel {
            Panel::Workers => self.workers.len(),
            Panel::ActiveBuilds => self.active_builds.len(),
            Panel::BuildHistory => self.filtered_build_history().len(),
            Panel::Logs => 0,
        }
    }

    /// Get the currently selected worker, if Workers panel is selected and has items.
    pub fn selected_worker(&self) -> Option<&WorkerState> {
        if self.selected_panel == Panel::Workers {
            self.workers.get(self.selected_index)
        } else {
            None
        }
    }

    /// Get the currently selected active build, if ActiveBuilds panel is selected.
    pub fn selected_active_build(&self) -> Option<&ActiveBuild> {
        if self.selected_panel == Panel::ActiveBuilds {
            self.active_builds.get(self.selected_index)
        } else {
            None
        }
    }

    /// Get detail text for the currently selected item (untruncated).
    ///
    /// Returns `None` if no item is selected or the panel is empty.
    pub fn selected_detail(&self) -> Option<String> {
        match self.selected_panel {
            Panel::Workers => {
                let w = self.workers.get(self.selected_index)?;
                let latency = w
                    .latency_ms
                    .map(|ms| format!("{ms}ms"))
                    .unwrap_or_else(|| "n/a".to_string());
                Some(format!(
                    "{} | host: {} | status: {:?} | slots: {}/{} | latency: {} | {} | recent builds: {} of {} | retained: {} | transfer bytes: {} ({} of {} recent) | refresh: {}",
                    w.id,
                    w.host,
                    w.status,
                    w.used_slots,
                    w.total_slots,
                    latency,
                    w.probe_summary(),
                    w.builds_completed,
                    self.daemon.recent_builds,
                    self.daemon.retained_builds,
                    self.daemon
                        .bytes_transferred
                        .map_or_else(|| "unknown".into(), |n| n.to_string()),
                    self.daemon.transfer_samples,
                    self.daemon.recent_builds,
                    self.daemon
                        .refreshed_at
                        .map_or_else(|| "unknown".into(), |t| t.to_rfc3339()),
                ))
            }
            Panel::ActiveBuilds => {
                let b = self.active_builds.get(self.selected_index)?;
                let worker = b.worker.as_deref().unwrap_or("pending");
                let phase = b
                    .progress
                    .as_ref()
                    .map(|p| format!(" [{}]", p.phase))
                    .unwrap_or_default();
                let progress = b
                    .progress
                    .as_ref()
                    .and_then(|p| p.percent)
                    .map(|p| format!(" ({p}%)"))
                    .unwrap_or_default();
                Some(format!(
                    "{} → {} | {}{}{}",
                    b.command, worker, b.id, phase, progress,
                ))
            }
            Panel::BuildHistory => {
                let filtered = self.filtered_build_history();
                let b = filtered.get(self.selected_index)?;
                let worker = b.worker.as_deref().unwrap_or("local");
                let status = if b.success { "ok" } else { "FAIL" };
                let exit = b
                    .exit_code
                    .map(|c| format!(" exit={}", c))
                    .unwrap_or_default();
                Some(format!(
                    "{} @ {} | {} | {}ms{}",
                    b.command, worker, status, b.duration_ms, exit,
                ))
            }
            Panel::Logs => None,
        }
    }

    /// Switch to next visible panel (skips `Panel::Logs` when `log_view` is closed).
    pub fn next_panel(&mut self) {
        let mut next = self.selected_panel.next();
        if next == Panel::Logs && self.log_view.is_none() {
            next = next.next();
        }
        self.selected_panel = next;
        self.selected_index = 0;
    }

    /// Switch to previous visible panel (skips `Panel::Logs` when `log_view` is closed).
    pub fn prev_panel(&mut self) {
        let mut prev = self.selected_panel.prev();
        if prev == Panel::Logs && self.log_view.is_none() {
            prev = prev.prev();
        }
        self.selected_panel = prev;
        self.selected_index = 0;
    }

    /// Jump to a specific panel by index (0=Workers, 1=ActiveBuilds, 2=BuildHistory, 3=Logs).
    ///
    /// When `log_view` is closed, `Panel::Logs` is invisible, so jumping to index `>= 3`
    /// focuses the last visible panel (`Panel::BuildHistory`) instead of a hidden ghost stop.
    pub fn jump_to_panel(&mut self, index: u8) {
        let panel = match index {
            0 => Panel::Workers,
            1 => Panel::ActiveBuilds,
            2 => Panel::BuildHistory,
            _ if self.log_view.is_some() => Panel::Logs,
            _ => Panel::BuildHistory,
        };
        self.selected_panel = panel;
        self.selected_index = 0;
    }

    /// Jump selection to first item in current list.
    pub fn select_first(&mut self) {
        self.selected_index = 0;
    }

    /// Jump selection to last item in current list.
    pub fn select_last(&mut self) {
        self.selected_index = self.current_list_len().saturating_sub(1);
    }

    /// Handle selection action on current item.
    pub fn handle_select(&mut self) {
        if self.detail_modal.is_some() {
            self.detail_modal = None;
            return;
        }
        if self.log_view.is_some() {
            if let Some(ref mut log_view) = self.log_view {
                log_view.auto_scroll = !log_view.auto_scroll;
            }
            return;
        }
        match self.selected_panel {
            Panel::Workers => {
                if let Some(worker) = self.workers.get(self.selected_index) {
                    self.detail_modal = Some(DetailModal::Worker(worker.id.clone()));
                }
            }
            Panel::ActiveBuilds => {
                // Open log view for selected build and focus Panel::Logs so Enter/Copy/Cancel
                // operate on the log viewer rather than the hidden ActiveBuilds table.
                if let Some(build) = self.active_builds.get(self.selected_index) {
                    let mut log_view = LogViewState {
                        build_id: build.id.clone(),
                        lines: VecDeque::with_capacity(MAX_LOG_LINES),
                        scroll_offset: 0,
                        auto_scroll: true,
                        status_message: Some(format!(
                            "Streaming daemon events for build {}...",
                            build.id
                        )),
                        last_heartbeat_sig: None,
                        completion_recorded: false,
                    };
                    let worker = build.worker.as_deref().unwrap_or("pending");
                    let phase_summary = build
                        .progress
                        .as_ref()
                        .map(|p| {
                            let pct = p.percent.map(|v| format!(" {v}%")).unwrap_or_default();
                            let detail = p
                                .current_file
                                .as_deref()
                                .map(|d| format!(" ({d})"))
                                .unwrap_or_default();
                            format!("{}{pct}{detail}", p.phase)
                        })
                        .unwrap_or_else(|| format!("{:?}", build.status));
                    log_view.push_line(format!(
                        "Build {} on {} [{}]: {}",
                        build.id, worker, phase_summary, build.command
                    ));
                    self.log_view = Some(log_view);
                    self.selected_panel = Panel::Logs;
                }
            }
            Panel::BuildHistory => {
                let selected_id = self
                    .filtered_build_history()
                    .get(self.selected_index)
                    .map(|b| b.id.clone());
                if let Some(build_id) = selected_id {
                    self.detail_modal = Some(DetailModal::HistoricalBuild(build_id));
                }
            }
            Panel::Logs => {}
        }
    }

    /// Close the open log view and restore panel focus back to ActiveBuilds if needed.
    pub fn close_log_view(&mut self) {
        self.log_view = None;
        if self.selected_panel == Panel::Logs {
            self.selected_panel = Panel::ActiveBuilds;
            self.clamp_selection();
        }
    }

    /// Copy selected item info to clipboard (generates OSC-52 payload and stores for display).
    pub fn copy_selected(&mut self) {
        let text = if let Some(ref modal) = self.detail_modal {
            match modal {
                DetailModal::Worker(id) => self
                    .workers
                    .iter()
                    .find(|w| &w.id == id)
                    .map(|w| format!("{}@{}", w.id, w.host)),
                DetailModal::HistoricalBuild(id) => self
                    .build_history
                    .iter()
                    .find(|b| &b.id == id)
                    .map(|b| b.command.clone()),
            }
        } else if self.log_view.is_some() || self.selected_panel == Panel::Logs {
            self.log_view.as_ref().and_then(|l| {
                if l.lines.is_empty() {
                    None
                } else {
                    Some(l.lines.iter().cloned().collect::<Vec<_>>().join("\n"))
                }
            })
        } else {
            match self.selected_panel {
                Panel::Workers => self
                    .workers
                    .get(self.selected_index)
                    .map(|w| format!("{}@{}", w.id, w.host)),
                Panel::ActiveBuilds => self
                    .active_builds
                    .get(self.selected_index)
                    .map(|b| b.command.clone()),
                Panel::BuildHistory => self
                    .filtered_build_history()
                    .get(self.selected_index)
                    .map(|b| b.command.clone()),
                Panel::Logs => None,
            }
        };
        self.last_osc52 = text.as_deref().map(osc52_sequence);
        self.last_copied_at = text.as_ref().map(|_| Instant::now());
        self.last_copied = text;
    }

    /// Cycle through build history sort options.
    pub fn cycle_build_history_sort(&mut self) {
        self.build_history_sort = self.build_history_sort.next();
        // Reset selection when sort changes
        self.selected_index = 0;
    }

    /// Reverse current build history sort direction.
    pub fn reverse_build_history_sort(&mut self) {
        self.build_history_sort = self.build_history_sort.reverse();
        // Reset selection when sort changes
        self.selected_index = 0;
    }

    /// Toggle success-only build history filter (mutually exclusive with `failed_only`).
    pub fn toggle_filter_success_only(&mut self) {
        self.filter.success_only = !self.filter.success_only;
        if self.filter.success_only {
            self.filter.failed_only = false;
        }
        self.selected_index = 0;
        self.clamp_selection();
    }

    /// Toggle failed-only build history filter (mutually exclusive with `success_only`).
    pub fn toggle_filter_failed_only(&mut self) {
        self.filter.failed_only = !self.filter.failed_only;
        if self.filter.failed_only {
            self.filter.success_only = false;
        }
        self.selected_index = 0;
        self.clamp_selection();
    }

    /// Cycle worker filter through `None` -> sorted distinct worker IDs -> `None`.
    pub fn cycle_worker_filter(&mut self) {
        let mut workers: Vec<String> = self
            .workers
            .iter()
            .map(|w| w.id.clone())
            .chain(self.build_history.iter().filter_map(|b| b.worker.clone()))
            .collect();
        workers.sort();
        workers.dedup();
        if workers.is_empty() {
            self.filter.worker_filter = None;
        } else {
            self.filter.worker_filter = match self.filter.worker_filter.as_deref() {
                None => workers.into_iter().next(),
                Some(current) => match workers.iter().position(|w| w == current) {
                    Some(idx) if idx + 1 < workers.len() => Some(workers[idx + 1].clone()),
                    _ => None,
                },
            };
        }
        self.selected_index = 0;
        self.clamp_selection();
    }

    /// Clear all active build history filters.
    pub fn clear_filters(&mut self) {
        self.filter = FilterState::default();
        self.selected_index = 0;
        self.clamp_selection();
    }

    /// True if any build-history filter field is active.
    pub fn has_active_filter(&self) -> bool {
        !self.filter.query.is_empty()
            || self.filter.worker_filter.is_some()
            || self.filter.success_only
            || self.filter.failed_only
    }

    /// Human-readable summary of active build-history filters for the panel title.
    pub fn active_filter_summary(&self) -> Option<String> {
        let mut parts = Vec::new();
        if self.filter.success_only {
            parts.push("passed".to_string());
        }
        if self.filter.failed_only {
            parts.push("failed".to_string());
        }
        if let Some(ref worker) = self.filter.worker_filter {
            parts.push(format!("worker={worker}"));
        }
        if !self.filter.query.is_empty() {
            parts.push(format!("q='{}'", self.filter.query));
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(", "))
        }
    }

    /// Get filtered and sorted build history based on current filter and sort state.
    pub fn filtered_build_history(&self) -> Vec<&HistoricalBuild> {
        let mut history: Vec<&HistoricalBuild> = self
            .build_history
            .iter()
            .filter(|b| {
                // Apply query filter
                if !self.filter.query.is_empty()
                    && !b
                        .command
                        .to_lowercase()
                        .contains(&self.filter.query.to_lowercase())
                {
                    return false;
                }
                // Apply worker filter
                if let Some(ref worker) = self.filter.worker_filter
                    && b.worker.as_ref() != Some(worker)
                {
                    return false;
                }
                // Apply success/failed filter
                if self.filter.success_only && !b.success {
                    return false;
                }
                if self.filter.failed_only && b.success {
                    return false;
                }
                true
            })
            .collect();

        // Apply sorting
        match self.build_history_sort {
            BuildHistorySort::TimeDesc => {
                // Default order - most recent first (already in this order from VecDeque)
            }
            BuildHistorySort::TimeAsc => {
                history.reverse();
            }
            BuildHistorySort::DurationDesc => {
                history.sort_by_key(|b| std::cmp::Reverse(b.duration_ms));
            }
            BuildHistorySort::DurationAsc => {
                history.sort_by_key(|b| b.duration_ms);
            }
            BuildHistorySort::WorkerAsc => {
                history.sort_by_key(|b| b.worker.as_deref().unwrap_or(""));
            }
            BuildHistorySort::StatusFailFirst => {
                history.sort_by_key(|b| b.success);
            }
        }

        history
    }
}

/// Daemon status information.
#[derive(Debug, Clone, Default)]
pub struct DaemonState {
    pub status: Status,
    pub uptime: Duration,
    pub version: String,
    pub config_path: PathBuf,
    pub socket_path: PathBuf,
    /// Time of the last successful status fetch, separate from worker contact.
    pub refreshed_at: Option<DateTime<Utc>>,
    pub retained_builds: usize,
    pub recent_builds: usize,
    pub transfer_samples: usize,
    /// Sum over recent rows reporting bytes. Unknown without samples or on overflow.
    pub bytes_transferred: Option<u64>,
}

/// Service status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Status {
    #[default]
    Unknown,
    Running,
    Stopped,
    Error,
}

/// Worker status information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerState {
    pub id: String,
    pub host: String,
    pub status: WorkerStatus,
    pub circuit: CircuitState,
    pub total_slots: u32,
    pub used_slots: u32,
    #[serde(default)]
    pub latency_ms: Option<u32>,
    pub last_probe: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
    pub builds_completed: u32,
}

impl WorkerState {
    pub fn probe_summary(&self) -> String {
        let stamp = |time: Option<DateTime<Utc>>| {
            time.map(|t| t.format("%Y-%m-%d %H:%M:%SZ").to_string())
                .unwrap_or_else(|| "unknown".into())
        };
        format!(
            "Probe: {} | Last OK: {}",
            stamp(self.last_probe),
            stamp(self.last_seen)
        )
    }
}

/// Worker availability status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkerStatus {
    Healthy,
    Degraded,
    Unreachable,
    Draining,
    Drained,
    Disabled,
    PinnedOnly,
}

/// Circuit breaker state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CircuitState {
    Closed,
    HalfOpen,
    Open,
}

/// Active build information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveBuild {
    pub id: String,
    pub command: String,
    pub worker: Option<String>,
    pub started_at: DateTime<Utc>,
    pub progress: Option<BuildProgress>,
    pub status: BuildStatus,
}

/// Build progress information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildProgress {
    pub phase: String,
    pub percent: Option<u8>,
    pub current_file: Option<String>,
}

/// Build execution status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BuildStatus {
    Pending,
    Syncing,
    Compiling,
    Downloading,
    Completed,
    Failed,
}

/// Historical build record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoricalBuild {
    pub id: String,
    pub command: String,
    pub worker: Option<String>,
    pub started_at: DateTime<Utc>,
    pub completed_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub success: bool,
    pub exit_code: Option<i32>,
}

/// Filter state for build history.
#[derive(Debug, Clone, Default)]
pub struct FilterState {
    pub query: String,
    pub worker_filter: Option<String>,
    pub success_only: bool,
    pub failed_only: bool,
}

/// A pending confirmation dialog for destructive TUI actions.
#[derive(Debug, Clone)]
pub struct ConfirmDialog {
    /// Title shown in the modal header.
    pub title: String,
    /// Description of the action and its consequences.
    pub message: String,
    /// The action to execute on confirmation.
    pub action: ConfirmAction,
}

/// Actions that can be confirmed via the dialog.
#[derive(Debug, Clone)]
pub enum ConfirmAction {
    /// Drain a single worker by ID.
    DrainWorker(String),
    /// Drain all workers.
    DrainAllWorkers,
    /// Cancel a build (SIGTERM) by ID.
    CancelBuild(String),
    /// Force kill a build (SIGKILL) by ID.
    ForceKillBuild(String),
}

/// Log view state for active build logs.
#[derive(Debug, Clone)]
pub struct LogViewState {
    pub build_id: String,
    pub lines: VecDeque<String>,
    pub scroll_offset: usize,
    pub auto_scroll: bool,
    /// Honest stream connection / waiting status shown in header and when empty.
    pub status_message: Option<String>,
    /// Canonical body of the last heartbeat line to prevent `/events` vs `/status` duplicates.
    pub last_heartbeat_sig: Option<String>,
    /// True once a terminal completion line has been recorded for this build.
    pub completion_recorded: bool,
}

impl Default for LogViewState {
    fn default() -> Self {
        Self {
            build_id: String::new(),
            lines: VecDeque::with_capacity(MAX_LOG_LINES),
            scroll_offset: 0,
            auto_scroll: true,
            status_message: None,
            last_heartbeat_sig: None,
            completion_recorded: false,
        }
    }
}

impl LogViewState {
    /// Maximum valid top-line scroll offset for a viewport of `visible_height` lines.
    pub fn max_scroll_offset(&self, visible_height: usize) -> usize {
        self.lines.len().saturating_sub(visible_height.max(1))
    }

    /// Scroll upward by `delta` lines, first resolving auto-scroll / `usize::MAX` to the
    /// actual bottom offset so the very first Up/PageUp keypress moves immediately.
    pub fn scroll_up(&mut self, delta: usize, visible_height: usize) {
        let max_offset = self.max_scroll_offset(visible_height);
        let current = if self.auto_scroll {
            max_offset
        } else {
            self.scroll_offset.min(max_offset)
        };
        self.scroll_offset = current.saturating_sub(delta);
        self.auto_scroll = false;
    }

    /// Scroll downward by `delta` lines, clamped at the real bottom offset (no overshoot).
    pub fn scroll_down(&mut self, delta: usize, visible_height: usize) {
        let max_offset = self.max_scroll_offset(visible_height);
        let current = if self.auto_scroll {
            max_offset
        } else {
            self.scroll_offset.min(max_offset)
        };
        self.scroll_offset = current.saturating_add(delta).min(max_offset);
    }

    /// Jump directly to the first line and disable auto-scroll.
    pub fn jump_top(&mut self) {
        self.scroll_offset = 0;
        self.auto_scroll = false;
    }

    /// Jump directly to the bottom and re-enable auto-scroll.
    pub fn jump_bottom(&mut self, visible_height: usize) {
        self.scroll_offset = self.max_scroll_offset(visible_height);
        self.auto_scroll = true;
    }

    /// Toggle auto-scroll cleanly, clamping `scroll_offset` to the current viewport
    /// bottom when pausing so incoming lines do not keep advancing the viewport.
    pub fn toggle_auto_scroll(&mut self, visible_height: usize) {
        if self.auto_scroll {
            self.scroll_offset = self.max_scroll_offset(visible_height);
            self.auto_scroll = false;
        } else {
            self.scroll_offset = self.max_scroll_offset(visible_height);
            self.auto_scroll = true;
        }
    }

    /// Append a log line to the bounded ring buffer, keeping auto-scroll pinned at bottom.
    pub fn push_line(&mut self, line: String) {
        while self.lines.len() >= MAX_LOG_LINES {
            self.lines.pop_front();
            if !self.auto_scroll {
                self.scroll_offset = self.scroll_offset.saturating_sub(1);
            }
        }
        self.lines.push_back(line);
        if self.auto_scroll {
            self.scroll_offset = self.lines.len().saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::info;

    fn init_test_logging() {
        let _ = tracing_subscriber::fmt()
            .with_test_writer()
            .with_max_level(tracing::Level::DEBUG)
            .try_init();
    }

    fn make_worker(id: &str) -> WorkerState {
        WorkerState {
            id: id.to_string(),
            host: "host".to_string(),
            status: WorkerStatus::Healthy,
            circuit: CircuitState::Closed,
            total_slots: 8,
            used_slots: 1,
            latency_ms: Some(10),
            last_probe: None,
            last_seen: None,
            builds_completed: 0,
        }
    }

    fn make_active_build(id: &str, command: &str) -> ActiveBuild {
        ActiveBuild {
            id: id.to_string(),
            command: command.to_string(),
            worker: Some("worker-1".to_string()),
            started_at: Utc::now(),
            progress: Some(BuildProgress {
                phase: "compiling".to_string(),
                percent: Some(50),
                current_file: None,
            }),
            status: BuildStatus::Compiling,
        }
    }

    fn make_history(
        id: &str,
        command: &str,
        worker: Option<&str>,
        success: bool,
    ) -> HistoricalBuild {
        HistoricalBuild {
            id: id.to_string(),
            command: command.to_string(),
            worker: worker.map(|w| w.to_string()),
            started_at: Utc::now(),
            completed_at: Utc::now(),
            duration_ms: 1200,
            success,
            exit_code: Some(if success { 0 } else { 1 }),
        }
    }

    #[test]
    fn test_state_default_values() {
        init_test_logging();
        info!("TEST START: test_state_default_values");
        let state = TuiState::default();
        info!(
            "VERIFY: panel={:?} index={} show_help={} filter_mode={} color_blind={:?}",
            state.selected_panel,
            state.selected_index,
            state.show_help,
            state.filter_mode,
            state.color_blind
        );
        assert_eq!(state.selected_panel, Panel::Workers);
        assert_eq!(state.selected_index, 0);
        assert!(state.workers.is_empty());
        assert!(state.active_builds.is_empty());
        assert!(state.build_history.is_empty());
        assert!(state.filter.query.is_empty());
        assert!(state.log_view.is_none());
        assert_eq!(state.color_blind, ColorBlindMode::None);
        info!("TEST PASS: test_state_default_values");
    }

    #[test]
    fn test_panel_cycle_next_prev() {
        init_test_logging();
        info!("TEST START: test_panel_cycle_next_prev");
        // When log_view is closed, Panel::Logs must be skipped so focus never vanishes.
        let mut state = TuiState::default();
        assert_eq!(state.selected_panel, Panel::Workers);
        state.next_panel();
        assert_eq!(state.selected_panel, Panel::ActiveBuilds);
        state.next_panel();
        assert_eq!(state.selected_panel, Panel::BuildHistory);
        state.next_panel();
        assert_eq!(state.selected_panel, Panel::Workers);

        state.prev_panel();
        assert_eq!(state.selected_panel, Panel::BuildHistory);
        state.prev_panel();
        assert_eq!(state.selected_panel, Panel::ActiveBuilds);

        // When log_view is open, Panel::Logs is included in the cycle.
        state.log_view = Some(LogViewState::default());
        state.selected_panel = Panel::BuildHistory;
        state.next_panel();
        assert_eq!(state.selected_panel, Panel::Logs);
        state.next_panel();
        assert_eq!(state.selected_panel, Panel::Workers);
        state.prev_panel();
        assert_eq!(state.selected_panel, Panel::Logs);
        state.prev_panel();
        assert_eq!(state.selected_panel, Panel::BuildHistory);
        info!("TEST PASS: test_panel_cycle_next_prev");
    }

    #[test]
    fn test_selection_bounds_for_workers() {
        init_test_logging();
        info!("TEST START: test_selection_bounds_for_workers");
        let mut state = TuiState {
            workers: vec![make_worker("w1"), make_worker("w2")],
            selected_panel: Panel::Workers,
            selected_index: 0,
            ..Default::default()
        };
        state.select_up();
        assert_eq!(state.selected_index, 0);
        state.select_down();
        assert_eq!(state.selected_index, 1);
        state.select_down();
        assert_eq!(state.selected_index, 1);
        info!("TEST PASS: test_selection_bounds_for_workers");
    }

    #[test]
    fn test_handle_select_active_build_opens_logs() {
        init_test_logging();
        info!("TEST START: test_handle_select_active_build_opens_logs");
        let mut state = TuiState {
            active_builds: vec![make_active_build("b1", "cargo build")],
            selected_panel: Panel::ActiveBuilds,
            ..Default::default()
        };
        state.handle_select();
        assert!(state.log_view.is_some());
        let log_view = state.log_view.as_ref().unwrap();
        assert_eq!(log_view.build_id, "b1");
        assert!(log_view.auto_scroll);
        info!("TEST PASS: test_handle_select_active_build_opens_logs");
    }

    #[test]
    fn test_handle_select_logs_toggles_auto_scroll() {
        init_test_logging();
        info!("TEST START: test_handle_select_logs_toggles_auto_scroll");
        let mut state = TuiState {
            log_view: Some(LogViewState::default()),
            selected_panel: Panel::Logs,
            ..Default::default()
        };
        let before = state.log_view.as_ref().unwrap().auto_scroll;
        state.handle_select();
        let after = state.log_view.as_ref().unwrap().auto_scroll;
        assert_ne!(before, after);
        info!("TEST PASS: test_handle_select_logs_toggles_auto_scroll");
    }

    #[test]
    fn test_copy_selected_variants() {
        init_test_logging();
        info!("TEST START: test_copy_selected_variants");
        let mut worker_state = TuiState {
            workers: vec![make_worker("w1")],
            selected_panel: Panel::Workers,
            ..Default::default()
        };
        worker_state.copy_selected();
        assert_eq!(worker_state.last_copied.as_deref(), Some("w1@host"));

        let mut build_state = TuiState {
            active_builds: vec![make_active_build("b1", "cargo test")],
            selected_panel: Panel::ActiveBuilds,
            ..Default::default()
        };
        build_state.copy_selected();
        assert_eq!(build_state.last_copied.as_deref(), Some("cargo test"));

        let mut history_state = TuiState {
            build_history: VecDeque::from([make_history("h1", "cargo check", Some("w1"), true)]),
            selected_panel: Panel::BuildHistory,
            ..Default::default()
        };
        history_state.copy_selected();
        assert_eq!(history_state.last_copied.as_deref(), Some("cargo check"));
        info!("TEST PASS: test_copy_selected_variants");
    }

    #[test]
    fn test_copy_selected_logs_joined_lines() {
        init_test_logging();
        info!("TEST START: test_copy_selected_logs_joined_lines");
        let mut log_view = LogViewState::default();
        log_view.lines.push_back("line1".to_string());
        log_view.lines.push_back("line2".to_string());
        let mut state = TuiState {
            log_view: Some(log_view),
            selected_panel: Panel::Logs,
            ..Default::default()
        };
        state.copy_selected();
        assert_eq!(state.last_copied.as_deref(), Some("line1\nline2"));
        info!("TEST PASS: test_copy_selected_logs_joined_lines");
    }

    #[test]
    fn test_filtered_build_history_filters() {
        init_test_logging();
        info!("TEST START: test_filtered_build_history_filters");
        let mut state = TuiState {
            build_history: VecDeque::from([
                make_history("h1", "cargo build", Some("w1"), true),
                make_history("h2", "cargo test", Some("w2"), false),
            ]),
            ..Default::default()
        };

        state.filter.query = "build".to_string();
        let filtered = state.filtered_build_history();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, "h1");

        state.filter.query.clear();
        state.filter.worker_filter = Some("w2".to_string());
        let filtered = state.filtered_build_history();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, "h2");

        state.filter.worker_filter = None;
        state.filter.success_only = true;
        let filtered = state.filtered_build_history();
        assert_eq!(filtered.len(), 1);
        assert!(filtered[0].success);

        state.filter.success_only = false;
        state.filter.failed_only = true;
        let filtered = state.filtered_build_history();
        assert_eq!(filtered.len(), 1);
        assert!(!filtered[0].success);
        info!("TEST PASS: test_filtered_build_history_filters");
    }

    // ==================== Selection bounds for all panel types ====================

    #[test]
    fn test_selection_bounds_for_active_builds() {
        init_test_logging();
        info!("TEST START: test_selection_bounds_for_active_builds");
        let mut state = TuiState {
            active_builds: vec![
                make_active_build("b1", "cmd1"),
                make_active_build("b2", "cmd2"),
                make_active_build("b3", "cmd3"),
            ],
            selected_panel: Panel::ActiveBuilds,
            selected_index: 0,
            ..Default::default()
        };
        // Try to go above first item
        state.select_up();
        assert_eq!(state.selected_index, 0);
        // Navigate down to last item
        state.select_down();
        assert_eq!(state.selected_index, 1);
        state.select_down();
        assert_eq!(state.selected_index, 2);
        // Try to go beyond last item
        state.select_down();
        assert_eq!(state.selected_index, 2);
        info!("TEST PASS: test_selection_bounds_for_active_builds");
    }

    #[test]
    fn test_selection_bounds_for_build_history() {
        init_test_logging();
        info!("TEST START: test_selection_bounds_for_build_history");
        let mut state = TuiState {
            build_history: VecDeque::from([
                make_history("h1", "cmd1", Some("w1"), true),
                make_history("h2", "cmd2", Some("w1"), true),
            ]),
            selected_panel: Panel::BuildHistory,
            selected_index: 0,
            ..Default::default()
        };
        state.select_up();
        assert_eq!(state.selected_index, 0);
        state.select_down();
        assert_eq!(state.selected_index, 1);
        state.select_down();
        assert_eq!(state.selected_index, 1);
        info!("TEST PASS: test_selection_bounds_for_build_history");
    }

    #[test]
    fn test_selection_bounds_for_logs() {
        init_test_logging();
        info!("TEST START: test_selection_bounds_for_logs");
        let mut log_view = LogViewState::default();
        for i in 0..50 {
            log_view.lines.push_back(format!("line {}", i));
        }
        let mut state = TuiState {
            log_view: Some(log_view),
            selected_panel: Panel::Logs,
            selected_index: 0,
            ..Default::default()
        };
        // In logs panel, navigation should work (scroll)
        state.select_up();
        state.select_down();
        info!("TEST PASS: test_selection_bounds_for_logs");
    }

    // ==================== Empty panel behavior ====================

    #[test]
    fn test_selection_on_empty_workers() {
        init_test_logging();
        info!("TEST START: test_selection_on_empty_workers");
        let mut state = TuiState {
            workers: vec![],
            selected_panel: Panel::Workers,
            selected_index: 0,
            ..Default::default()
        };
        state.select_up();
        assert_eq!(state.selected_index, 0);
        state.select_down();
        assert_eq!(state.selected_index, 0);
        info!("TEST PASS: test_selection_on_empty_workers");
    }

    #[test]
    fn test_selection_on_empty_active_builds() {
        init_test_logging();
        info!("TEST START: test_selection_on_empty_active_builds");
        let mut state = TuiState {
            active_builds: vec![],
            selected_panel: Panel::ActiveBuilds,
            selected_index: 0,
            ..Default::default()
        };
        state.select_down();
        assert_eq!(state.selected_index, 0);
        info!("TEST PASS: test_selection_on_empty_active_builds");
    }

    #[test]
    fn test_selection_on_empty_build_history() {
        init_test_logging();
        info!("TEST START: test_selection_on_empty_build_history");
        let mut state = TuiState {
            build_history: VecDeque::new(),
            selected_panel: Panel::BuildHistory,
            selected_index: 0,
            ..Default::default()
        };
        state.select_down();
        assert_eq!(state.selected_index, 0);
        info!("TEST PASS: test_selection_on_empty_build_history");
    }

    // ==================== Panel switch resets index ====================

    #[test]
    fn test_panel_switch_resets_selected_index() {
        init_test_logging();
        info!("TEST START: test_panel_switch_resets_selected_index");
        let mut state = TuiState {
            workers: vec![make_worker("w1"), make_worker("w2"), make_worker("w3")],
            active_builds: vec![make_active_build("b1", "cmd")],
            selected_panel: Panel::Workers,
            selected_index: 2,
            ..Default::default()
        };
        assert_eq!(state.selected_index, 2);
        state.next_panel();
        assert_eq!(state.selected_panel, Panel::ActiveBuilds);
        assert_eq!(state.selected_index, 0);
        info!("TEST PASS: test_panel_switch_resets_selected_index");
    }

    // ==================== Log view state tests ====================

    #[test]
    fn test_log_view_state_default() {
        init_test_logging();
        info!("TEST START: test_log_view_state_default");
        let log_view = LogViewState::default();
        assert!(log_view.build_id.is_empty());
        assert!(log_view.lines.is_empty());
        assert_eq!(log_view.scroll_offset, 0);
        assert!(log_view.auto_scroll);
        info!("TEST PASS: test_log_view_state_default");
    }

    #[test]
    fn test_handle_select_on_build_history_toggles_detail_modal() {
        init_test_logging();
        info!("TEST START: test_handle_select_on_build_history_toggles_detail_modal");
        let mut state = TuiState {
            build_history: VecDeque::from([make_history("hist-1", "cargo test", Some("w1"), true)]),
            selected_panel: Panel::BuildHistory,
            selected_index: 0,
            ..Default::default()
        };
        state.handle_select();
        // Log view should NOT be opened for build history (unlike active builds)
        assert!(state.log_view.is_none());
        assert_eq!(
            state.detail_modal,
            Some(DetailModal::HistoricalBuild("hist-1".to_string()))
        );
        // Pressing Enter again dismisses the detail modal.
        state.handle_select();
        assert!(state.detail_modal.is_none());
        info!("TEST PASS: test_handle_select_on_build_history_toggles_detail_modal");
    }

    #[test]
    fn test_handle_select_on_workers_toggles_detail_modal() {
        init_test_logging();
        info!("TEST START: test_handle_select_on_workers_toggles_detail_modal");
        let mut state = TuiState {
            workers: vec![make_worker("w1")],
            selected_panel: Panel::Workers,
            ..Default::default()
        };
        state.handle_select();
        // Selecting a worker opens worker detail modal rather than log view.
        assert!(state.log_view.is_none());
        assert_eq!(
            state.detail_modal,
            Some(DetailModal::Worker("w1".to_string()))
        );
        state.handle_select();
        assert!(state.detail_modal.is_none());
        info!("TEST PASS: test_handle_select_on_workers_toggles_detail_modal");
    }

    #[test]
    fn test_copy_selected_generates_osc52_payload() {
        let mut state = TuiState {
            workers: vec![make_worker("w1")],
            selected_panel: Panel::Workers,
            ..Default::default()
        };
        state.copy_selected();
        assert_eq!(state.last_copied.as_deref(), Some("w1@host"));
        assert_eq!(
            state.last_osc52.as_deref(),
            Some("\x1b]52;c;dzFAaG9zdA==\x07")
        );
    }

    #[test]
    fn test_log_view_push_line_enforces_ring_buffer_and_autoscroll() {
        let mut lv = LogViewState::default();
        for idx in 0..(MAX_LOG_LINES + 25) {
            lv.push_line(format!("line-{idx}"));
        }
        assert_eq!(lv.lines.len(), MAX_LOG_LINES);
        assert_eq!(lv.lines.front().map(String::as_str), Some("line-25"));
        assert_eq!(
            lv.lines.back().map(String::as_str),
            Some(format!("line-{}", MAX_LOG_LINES + 24).as_str())
        );
        assert_eq!(lv.scroll_offset, MAX_LOG_LINES - 1);

        // Regression: pressing Up immediately from auto-scroll must move up by 1 line
        // rather than getting stuck near usize::MAX.
        lv.scroll_up(1, 20);
        assert!(!lv.auto_scroll);
        assert_eq!(lv.scroll_offset, MAX_LOG_LINES - 20 - 1);

        // Regression: scrolling down clamps cleanly at max_scroll_offset without overshoot.
        lv.scroll_down(100, 20);
        assert_eq!(lv.scroll_offset, MAX_LOG_LINES - 20);
    }

    #[test]
    fn test_osc52_sequence_bounds_oversized_payloads_on_utf8_boundary() {
        let oversized = "é".repeat(MAX_OSC52_RAW_BYTES);
        let seq = osc52_sequence(&oversized);
        assert!(seq.starts_with("\x1b]52;c;"));
        assert!(seq.ends_with('\x07'));
        // Base64 overhead is 4/3 -> <= 96,000 bytes + framing, strictly below 100 KiB.
        assert!(
            seq.len() <= 100_000,
            "OSC-52 sequence too large: {}",
            seq.len()
        );
    }

    #[test]
    fn test_opening_logs_focuses_logs_panel_and_enter_toggles_autoscroll_without_wiping() {
        let mut state = TuiState {
            active_builds: vec![make_active_build("b1", "cargo build")],
            selected_panel: Panel::ActiveBuilds,
            ..Default::default()
        };
        state.handle_select();
        assert_eq!(state.selected_panel, Panel::Logs);
        let lv = state.log_view.as_mut().expect("log view opened");
        lv.push_line("extra-line".to_string());
        assert_eq!(lv.lines.len(), 2);

        // Pressing Enter again toggles auto_scroll instead of wiping lines.
        state.handle_select();
        let lv = state.log_view.as_ref().expect("log view still open");
        assert!(!lv.auto_scroll);
        assert_eq!(lv.lines.len(), 2);

        // Copy copies the log lines, not the ActiveBuilds command.
        state.copy_selected();
        assert!(
            state
                .last_copied
                .as_deref()
                .is_some_and(|s| s.contains("extra-line"))
        );

        // Closing restores Panel::ActiveBuilds.
        state.close_log_view();
        assert!(state.log_view.is_none());
        assert_eq!(state.selected_panel, Panel::ActiveBuilds);
    }

    #[test]
    fn test_selected_detail_formats_missing_latency_honestly() {
        let mut w = make_worker("w-unmeasured");
        w.latency_ms = None;
        let state = TuiState {
            workers: vec![w],
            selected_panel: Panel::Workers,
            ..Default::default()
        };
        let detail = state.selected_detail().expect("detail string");
        assert!(detail.contains("latency: n/a"), "got: {detail}");
        assert!(!detail.contains("latency: 0ms"), "got: {detail}");
    }

    // ==================== Filter state tests ====================

    #[test]
    fn test_filter_state_default() {
        init_test_logging();
        info!("TEST START: test_filter_state_default");
        let filter = FilterState::default();
        assert!(filter.query.is_empty());
        assert!(filter.worker_filter.is_none());
        assert!(!filter.success_only);
        assert!(!filter.failed_only);
        info!("TEST PASS: test_filter_state_default");
    }

    #[test]
    fn test_filtered_build_history_case_insensitive() {
        init_test_logging();
        info!("TEST START: test_filtered_build_history_case_insensitive");
        let mut state = TuiState {
            build_history: VecDeque::from([
                make_history("h1", "CARGO BUILD", Some("w1"), true),
                make_history("h2", "cargo test", Some("w2"), false),
            ]),
            ..Default::default()
        };
        state.filter.query = "cargo".to_string();
        let filtered = state.filtered_build_history();
        // Should match both due to case-insensitive search
        assert_eq!(filtered.len(), 2);
        info!("TEST PASS: test_filtered_build_history_case_insensitive");
    }

    #[test]
    fn test_filtered_build_history_empty_query() {
        init_test_logging();
        info!("TEST START: test_filtered_build_history_empty_query");
        let mut state = TuiState {
            build_history: VecDeque::from([
                make_history("h1", "cmd1", Some("w1"), true),
                make_history("h2", "cmd2", Some("w2"), false),
            ]),
            ..Default::default()
        };
        state.filter.query = "".to_string();
        let filtered = state.filtered_build_history();
        // Empty query returns all
        assert_eq!(filtered.len(), 2);
        info!("TEST PASS: test_filtered_build_history_empty_query");
    }

    #[test]
    fn test_filtered_build_history_combined_filters() {
        init_test_logging();
        info!("TEST START: test_filtered_build_history_combined_filters");
        let mut state = TuiState {
            build_history: VecDeque::from([
                make_history("h1", "cargo build", Some("worker-a"), true),
                make_history("h2", "cargo test", Some("worker-a"), false),
                make_history("h3", "cargo build", Some("worker-b"), true),
            ]),
            ..Default::default()
        };
        // Filter by query + worker + success
        state.filter.query = "build".to_string();
        state.filter.worker_filter = Some("worker-a".to_string());
        state.filter.success_only = true;
        let filtered = state.filtered_build_history();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, "h1");
        info!("TEST PASS: test_filtered_build_history_combined_filters");
    }

    // ==================== Copy selected tests ====================

    #[test]
    fn test_copy_selected_empty_panels() {
        init_test_logging();
        info!("TEST START: test_copy_selected_empty_panels");
        let mut state = TuiState {
            workers: vec![],
            active_builds: vec![],
            build_history: VecDeque::new(),
            selected_panel: Panel::Workers,
            ..Default::default()
        };
        state.copy_selected();
        assert!(state.last_copied.is_none());

        state.selected_panel = Panel::ActiveBuilds;
        state.copy_selected();
        assert!(state.last_copied.is_none());

        state.selected_panel = Panel::BuildHistory;
        state.copy_selected();
        assert!(state.last_copied.is_none());
        info!("TEST PASS: test_copy_selected_empty_panels");
    }

    #[test]
    fn test_copy_selected_empty_log_view() {
        init_test_logging();
        info!("TEST START: test_copy_selected_empty_log_view");
        let log_view = LogViewState::default();
        let mut state = TuiState {
            log_view: Some(log_view),
            selected_panel: Panel::Logs,
            ..Default::default()
        };
        state.copy_selected();
        // Empty log view must not emit an empty OSC-52 payload that wipes the user's clipboard.
        assert!(state.last_copied.is_none());
        assert!(state.last_osc52.is_none());
        info!("TEST PASS: test_copy_selected_empty_log_view");
    }

    // ==================== Status enum tests ====================

    #[test]
    fn test_status_enum_variants() {
        init_test_logging();
        info!("TEST START: test_status_enum_variants");
        let running = Status::Running;
        let stopped = Status::Stopped;
        let error = Status::Error;
        let unknown = Status::Unknown;
        // Test that variants are distinct
        assert_ne!(running, stopped);
        assert_ne!(stopped, error);
        assert_ne!(error, unknown);
        info!("TEST PASS: test_status_enum_variants");
    }

    // ==================== WorkerStatus enum tests ====================

    #[test]
    fn test_worker_status_enum_variants() {
        init_test_logging();
        info!("TEST START: test_worker_status_enum_variants");
        let healthy = WorkerStatus::Healthy;
        let degraded = WorkerStatus::Degraded;
        let unreachable = WorkerStatus::Unreachable;
        let draining = WorkerStatus::Draining;
        assert_ne!(healthy, degraded);
        assert_ne!(unreachable, draining);
        info!("TEST PASS: test_worker_status_enum_variants");
    }

    // ==================== CircuitState enum tests ====================

    #[test]
    fn test_circuit_state_enum_variants() {
        init_test_logging();
        info!("TEST START: test_circuit_state_enum_variants");
        let closed = CircuitState::Closed;
        let half_open = CircuitState::HalfOpen;
        let open = CircuitState::Open;
        assert_ne!(closed, half_open);
        assert_ne!(half_open, open);
        info!("TEST PASS: test_circuit_state_enum_variants");
    }

    // ==================== BuildStatus enum tests ====================

    #[test]
    fn test_build_status_enum_variants() {
        init_test_logging();
        info!("TEST START: test_build_status_enum_variants");
        let pending = BuildStatus::Pending;
        let syncing = BuildStatus::Syncing;
        let compiling = BuildStatus::Compiling;
        let downloading = BuildStatus::Downloading;
        let completed = BuildStatus::Completed;
        let failed = BuildStatus::Failed;
        assert_ne!(pending, syncing);
        assert_ne!(compiling, downloading);
        assert_ne!(completed, failed);
        info!("TEST PASS: test_build_status_enum_variants");
    }

    // ==================== ColorBlindMode enum tests ====================

    #[test]
    fn test_color_blind_mode_enum_variants() {
        init_test_logging();
        info!("TEST START: test_color_blind_mode_enum_variants");
        let none = ColorBlindMode::None;
        let deuter = ColorBlindMode::Deuteranopia;
        let proto = ColorBlindMode::Protanopia;
        let tritan = ColorBlindMode::Tritanopia;
        assert_ne!(none, deuter);
        assert_ne!(proto, tritan);
        info!("TEST PASS: test_color_blind_mode_enum_variants");
    }

    // ==================== Panel enum tests ====================

    #[test]
    fn test_panel_enum_variants() {
        init_test_logging();
        info!("TEST START: test_panel_enum_variants");
        let workers = Panel::Workers;
        let active = Panel::ActiveBuilds;
        let history = Panel::BuildHistory;
        let logs = Panel::Logs;
        assert_ne!(workers, active);
        assert_ne!(history, logs);
        info!("TEST PASS: test_panel_enum_variants");
    }

    // ==================== DaemonState tests ====================

    #[test]
    fn test_daemon_state_default() {
        init_test_logging();
        info!("TEST START: test_daemon_state_default");
        let daemon = DaemonState::default();
        assert_eq!(daemon.status, Status::Unknown);
        assert!(daemon.version.is_empty());
        info!("TEST PASS: test_daemon_state_default");
    }

    // ==================== Selected worker tests ====================

    #[test]
    fn test_selected_worker_when_workers_panel() {
        init_test_logging();
        info!("TEST START: test_selected_worker_when_workers_panel");
        let mut state = TuiState::new();
        state.workers.push(WorkerState {
            id: "worker-1".to_string(),
            host: "localhost".to_string(),
            status: WorkerStatus::Healthy,
            circuit: CircuitState::Closed,
            total_slots: 8,
            used_slots: 2,
            latency_ms: Some(10),
            last_probe: None,
            last_seen: None,
            builds_completed: 5,
        });
        state.selected_panel = Panel::Workers;
        state.selected_index = 0;

        let selected = state.selected_worker();
        assert!(selected.is_some());
        assert_eq!(selected.unwrap().id, "worker-1");
        info!("TEST PASS: test_selected_worker_when_workers_panel");
    }

    #[test]
    fn test_selected_worker_when_other_panel() {
        init_test_logging();
        info!("TEST START: test_selected_worker_when_other_panel");
        let mut state = TuiState::new();
        state.workers.push(WorkerState {
            id: "worker-1".to_string(),
            host: "localhost".to_string(),
            status: WorkerStatus::Healthy,
            circuit: CircuitState::Closed,
            total_slots: 8,
            used_slots: 2,
            latency_ms: Some(10),
            last_probe: None,
            last_seen: None,
            builds_completed: 5,
        });
        state.selected_panel = Panel::ActiveBuilds;
        state.selected_index = 0;

        let selected = state.selected_worker();
        assert!(selected.is_none());
        info!("TEST PASS: test_selected_worker_when_other_panel");
    }

    #[test]
    fn test_selected_worker_empty_list() {
        init_test_logging();
        info!("TEST START: test_selected_worker_empty_list");
        let state = TuiState::new();
        let selected = state.selected_worker();
        assert!(selected.is_none());
        info!("TEST PASS: test_selected_worker_empty_list");
    }

    // ==================== Vim navigation: jump_to_panel ====================

    #[test]
    fn test_jump_to_panel_workers() {
        init_test_logging();
        info!("TEST START: test_jump_to_panel_workers");
        let mut state = TuiState {
            selected_panel: Panel::Logs,
            selected_index: 5,
            ..Default::default()
        };
        state.jump_to_panel(0);
        assert_eq!(state.selected_panel, Panel::Workers);
        assert_eq!(state.selected_index, 0);
        info!("TEST PASS: test_jump_to_panel_workers");
    }

    #[test]
    fn test_jump_to_panel_active_builds() {
        init_test_logging();
        info!("TEST START: test_jump_to_panel_active_builds");
        let mut state = TuiState::default();
        state.jump_to_panel(1);
        assert_eq!(state.selected_panel, Panel::ActiveBuilds);
        assert_eq!(state.selected_index, 0);
        info!("TEST PASS: test_jump_to_panel_active_builds");
    }

    #[test]
    fn test_jump_to_panel_build_history() {
        init_test_logging();
        info!("TEST START: test_jump_to_panel_build_history");
        let mut state = TuiState::default();
        state.jump_to_panel(2);
        assert_eq!(state.selected_panel, Panel::BuildHistory);
        info!("TEST PASS: test_jump_to_panel_build_history");
    }

    #[test]
    fn test_jump_to_panel_logs() {
        init_test_logging();
        info!("TEST START: test_jump_to_panel_logs");
        let mut state = TuiState::default();
        // With log_view closed, jumping to index 3 lands on last visible panel (BuildHistory).
        state.jump_to_panel(3);
        assert_eq!(state.selected_panel, Panel::BuildHistory);
        // With log_view open, jumping to index 3 focuses Panel::Logs.
        state.log_view = Some(LogViewState::default());
        state.jump_to_panel(3);
        assert_eq!(state.selected_panel, Panel::Logs);
        info!("TEST PASS: test_jump_to_panel_logs");
    }

    #[test]
    fn test_jump_to_panel_invalid_index_focuses_last_visible_panel() {
        init_test_logging();
        info!("TEST START: test_jump_to_panel_invalid_index_focuses_last_visible_panel");
        let mut state = TuiState::default();
        state.jump_to_panel(99);
        assert_eq!(state.selected_panel, Panel::BuildHistory);
        state.log_view = Some(LogViewState::default());
        state.jump_to_panel(99);
        assert_eq!(state.selected_panel, Panel::Logs);
        info!("TEST PASS: test_jump_to_panel_invalid_index_focuses_last_visible_panel");
    }

    #[test]
    fn test_filter_toggle_helpers_and_worker_cycle() {
        init_test_logging();
        let mut state = TuiState {
            workers: vec![make_worker("w-b"), make_worker("w-a")],
            ..Default::default()
        };
        state
            .build_history
            .push_back(make_history("1", "cargo build", Some("w-a"), true));
        state
            .build_history
            .push_back(make_history("2", "cargo test", Some("w-b"), false));

        state.toggle_filter_success_only();
        assert!(state.filter.success_only && !state.filter.failed_only);
        assert_eq!(state.filtered_build_history().len(), 1);
        assert_eq!(state.filtered_build_history()[0].id, "1");

        // Switching to failed-only clears success-only cleanly.
        state.toggle_filter_failed_only();
        assert!(state.filter.failed_only && !state.filter.success_only);
        assert_eq!(state.filtered_build_history().len(), 1);
        assert_eq!(state.filtered_build_history()[0].id, "2");

        // Worker filter cycles deterministically through sorted worker IDs then None.
        state.clear_filters();
        assert!(!state.has_active_filter());
        state.cycle_worker_filter();
        assert_eq!(state.filter.worker_filter.as_deref(), Some("w-a"));
        assert_eq!(state.filtered_build_history().len(), 1);
        assert_eq!(state.filtered_build_history()[0].id, "1");
        state.cycle_worker_filter();
        assert_eq!(state.filter.worker_filter.as_deref(), Some("w-b"));
        assert_eq!(state.filtered_build_history().len(), 1);
        assert_eq!(state.filtered_build_history()[0].id, "2");
        state.cycle_worker_filter();
        assert_eq!(state.filter.worker_filter, None);
        assert_eq!(state.filtered_build_history().len(), 2);
    }

    // ==================== Vim navigation: select_first / select_last ====================

    #[test]
    fn test_select_first() {
        init_test_logging();
        info!("TEST START: test_select_first");
        let mut state = TuiState {
            workers: vec![make_worker("w1"), make_worker("w2"), make_worker("w3")],
            selected_panel: Panel::Workers,
            selected_index: 2,
            ..Default::default()
        };
        state.select_first();
        assert_eq!(state.selected_index, 0);
        info!("TEST PASS: test_select_first");
    }

    #[test]
    fn test_select_last() {
        init_test_logging();
        info!("TEST START: test_select_last");
        let mut state = TuiState {
            workers: vec![make_worker("w1"), make_worker("w2"), make_worker("w3")],
            selected_panel: Panel::Workers,
            selected_index: 0,
            ..Default::default()
        };
        state.select_last();
        assert_eq!(state.selected_index, 2);
        info!("TEST PASS: test_select_last");
    }

    #[test]
    fn test_select_last_empty_list() {
        init_test_logging();
        info!("TEST START: test_select_last_empty_list");
        let mut state = TuiState {
            workers: vec![],
            selected_panel: Panel::Workers,
            selected_index: 0,
            ..Default::default()
        };
        state.select_last();
        assert_eq!(state.selected_index, 0);
        info!("TEST PASS: test_select_last_empty_list");
    }

    #[test]
    fn test_select_first_already_at_first() {
        init_test_logging();
        info!("TEST START: test_select_first_already_at_first");
        let mut state = TuiState {
            workers: vec![make_worker("w1")],
            selected_panel: Panel::Workers,
            selected_index: 0,
            ..Default::default()
        };
        state.select_first();
        assert_eq!(state.selected_index, 0);
        info!("TEST PASS: test_select_first_already_at_first");
    }

    // ==================== Selected active build tests ====================

    #[test]
    fn test_selected_active_build_returns_build_when_panel_selected() {
        init_test_logging();
        let state = TuiState {
            active_builds: vec![
                make_active_build("b1", "cargo build"),
                make_active_build("b2", "cargo test"),
            ],
            selected_panel: Panel::ActiveBuilds,
            selected_index: 1,
            ..Default::default()
        };
        let build = state.selected_active_build();
        assert!(build.is_some());
        assert_eq!(build.unwrap().id, "b2");
    }

    #[test]
    fn test_selected_active_build_returns_none_when_wrong_panel() {
        init_test_logging();
        let state = TuiState {
            active_builds: vec![make_active_build("b1", "cargo build")],
            selected_panel: Panel::Workers,
            selected_index: 0,
            ..Default::default()
        };
        assert!(state.selected_active_build().is_none());
    }

    #[test]
    fn test_selected_active_build_returns_none_when_empty() {
        init_test_logging();
        let state = TuiState {
            active_builds: vec![],
            selected_panel: Panel::ActiveBuilds,
            selected_index: 0,
            ..Default::default()
        };
        assert!(state.selected_active_build().is_none());
    }

    // ==================== Confirm dialog state tests ====================

    #[test]
    fn test_confirm_dialog_default_is_none() {
        init_test_logging();
        let state = TuiState::default();
        assert!(state.confirm_dialog.is_none());
    }

    #[test]
    fn test_confirm_dialog_can_be_set() {
        init_test_logging();
        let state = TuiState {
            confirm_dialog: Some(ConfirmDialog {
                title: "Drain worker 'css'?".into(),
                message: "This will stop routing new\njobs to this worker.".into(),
                action: ConfirmAction::DrainWorker("css".into()),
            }),
            ..Default::default()
        };
        assert!(state.confirm_dialog.is_some());
        let dialog = state.confirm_dialog.as_ref().unwrap();
        assert_eq!(dialog.title, "Drain worker 'css'?");
        match &dialog.action {
            ConfirmAction::DrainWorker(id) => assert_eq!(id, "css"),
            _ => panic!("Expected DrainWorker action"),
        }
    }

    #[test]
    fn test_confirm_dialog_take_clears() {
        init_test_logging();
        let mut state = TuiState {
            confirm_dialog: Some(ConfirmDialog {
                title: "Test".into(),
                message: "Test message".into(),
                action: ConfirmAction::DrainAllWorkers,
            }),
            ..Default::default()
        };
        let dialog = state.confirm_dialog.take();
        assert!(dialog.is_some());
        assert!(state.confirm_dialog.is_none());
    }
}
