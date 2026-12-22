//! TUI widgets for dashboard components.
//!
//! Custom widgets for workers, builds, and status display.

use crate::tui::state::{
    BuildStatus, CircuitState, ColorBlindMode, ConfirmDialog, DetailModal, Panel, TuiState,
    WorkerStatus,
};
use crate::ui::theme::{StatusIndicator, Symbols};
use ftui::Frame;
use ftui_core::geometry::Rect;
use ftui_layout::{Constraint, Flex};
use ftui_render::cell::PackedRgba;
use ftui_style::Style;
use ftui_text::{Line, Span, WrapMode};
use ftui_widgets::Widget;
use ftui_widgets::block::{Alignment, Block};
use ftui_widgets::borders::Borders;
use ftui_widgets::list::{List, ListItem};
use ftui_widgets::paragraph::Paragraph;

// ANSI 16 color palette as PackedRgba constants
const C_WHITE: PackedRgba = PackedRgba::rgb(255, 255, 255);
const C_BLACK: PackedRgba = PackedRgba::rgb(0, 0, 0);
const C_RED: PackedRgba = PackedRgba::rgb(205, 0, 0);
const C_GREEN: PackedRgba = PackedRgba::rgb(0, 205, 0);
const C_YELLOW: PackedRgba = PackedRgba::rgb(205, 205, 0);
const C_BLUE: PackedRgba = PackedRgba::rgb(0, 0, 238);
const C_CYAN: PackedRgba = PackedRgba::rgb(0, 205, 205);
const C_DARK_GRAY: PackedRgba = PackedRgba::rgb(85, 85, 85);
const C_GRAY: PackedRgba = PackedRgba::rgb(170, 170, 170);
const C_LIGHT_GREEN: PackedRgba = PackedRgba::rgb(85, 255, 85);
const C_LIGHT_YELLOW: PackedRgba = PackedRgba::rgb(255, 255, 85);
const C_LIGHT_RED: PackedRgba = PackedRgba::rgb(255, 85, 85);
const C_LIGHT_CYAN: PackedRgba = PackedRgba::rgb(85, 255, 255);
const C_LIGHT_MAGENTA: PackedRgba = PackedRgba::rgb(255, 85, 255);
const C_LIGHT_BLUE: PackedRgba = PackedRgba::rgb(85, 85, 255);
const C_RESET: PackedRgba = PackedRgba::TRANSPARENT;

/// Standard unicode symbols shared with the CLI for consistent display.
const SYMBOLS: Symbols = Symbols::UNICODE;

/// Get the PackedRgba color for a StatusIndicator from the TUI color scheme.
fn indicator_color(indicator: StatusIndicator, colors: &ColorScheme) -> PackedRgba {
    match indicator {
        StatusIndicator::Success => colors.success,
        StatusIndicator::Error => colors.error,
        StatusIndicator::Warning => colors.warning,
        StatusIndicator::Info => colors.info,
        StatusIndicator::Pending | StatusIndicator::Disabled => colors.muted,
        StatusIndicator::InProgress => colors.info,
    }
}

/// Get color scheme based on high contrast mode.
fn get_colors(high_contrast: bool, color_blind: ColorBlindMode) -> ColorScheme {
    if high_contrast {
        return ColorScheme {
            fg: C_WHITE,
            bg: C_BLACK,
            highlight: C_YELLOW,
            success: C_LIGHT_GREEN,
            warning: C_LIGHT_YELLOW,
            error: C_LIGHT_RED,
            info: C_LIGHT_CYAN,
            muted: C_GRAY,
            selected_bg: C_WHITE,
            selected_fg: C_BLACK,
        };
    }

    match color_blind {
        ColorBlindMode::None => ColorScheme {
            fg: C_WHITE,
            bg: C_RESET,
            highlight: C_CYAN,
            success: C_GREEN,
            warning: C_YELLOW,
            error: C_RED,
            info: C_BLUE,
            muted: C_DARK_GRAY,
            selected_bg: C_DARK_GRAY,
            selected_fg: C_WHITE,
        },
        ColorBlindMode::Deuteranopia | ColorBlindMode::Protanopia => ColorScheme {
            fg: C_WHITE,
            bg: C_RESET,
            highlight: C_LIGHT_CYAN,
            success: C_LIGHT_CYAN,
            warning: C_YELLOW,
            error: C_LIGHT_MAGENTA,
            info: C_LIGHT_BLUE,
            muted: C_DARK_GRAY,
            selected_bg: C_DARK_GRAY,
            selected_fg: C_WHITE,
        },
        ColorBlindMode::Tritanopia => ColorScheme {
            fg: C_WHITE,
            bg: C_RESET,
            highlight: C_LIGHT_MAGENTA,
            success: C_LIGHT_GREEN,
            warning: C_LIGHT_RED,
            error: C_RED,
            info: C_LIGHT_CYAN,
            muted: C_DARK_GRAY,
            selected_bg: C_DARK_GRAY,
            selected_fg: C_WHITE,
        },
    }
}

struct ColorScheme {
    fg: PackedRgba,
    #[allow(dead_code)]
    bg: PackedRgba,
    highlight: PackedRgba,
    success: PackedRgba,
    warning: PackedRgba,
    error: PackedRgba,
    info: PackedRgba,
    muted: PackedRgba,
    selected_bg: PackedRgba,
    selected_fg: PackedRgba,
}

/// Computed layout rectangles shared by rendering and mouse hit-testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PanelLayout {
    pub header: Rect,
    pub main: Rect,
    pub detail: Option<Rect>,
    pub footer: Rect,
    pub workers: Rect,
    pub active_builds: Rect,
    pub build_history: Rect,
}

/// Split the main content area into `(workers, active_builds, build_history)`.
fn split_main_content(main: Rect) -> (Rect, Rect, Rect) {
    let h_chunks = Flex::horizontal()
        .constraints([
            Constraint::Percentage(40.0), // Workers
            Constraint::Percentage(60.0), // Builds
        ])
        .split(main);
    let build_chunks = Flex::vertical()
        .constraints([
            Constraint::Percentage(50.0), // Active builds
            Constraint::Percentage(50.0), // Build history
        ])
        .split(h_chunks[1]);
    (h_chunks[0], build_chunks[0], build_chunks[1])
}

/// Compute dashboard layout rectangles (single source of truth for both
/// rendering and mouse click hit-testing).
pub(crate) fn compute_panel_layout(area: Rect, has_detail: bool) -> PanelLayout {
    let chunks = if has_detail {
        Flex::vertical()
            .margin(ftui_core::geometry::Sides::all(1))
            .constraints([
                Constraint::Fixed(3), // Header
                Constraint::Min(10),  // Main content
                Constraint::Fixed(3), // Detail bar
                Constraint::Fixed(3), // Footer
            ])
            .split(area)
    } else {
        Flex::vertical()
            .margin(ftui_core::geometry::Sides::all(1))
            .constraints([
                Constraint::Fixed(3), // Header
                Constraint::Min(10),  // Main content
                Constraint::Fixed(3), // Footer
            ])
            .split(area)
    };
    let (header, main, detail, footer) = if has_detail {
        (chunks[0], chunks[1], Some(chunks[2]), chunks[3])
    } else {
        (chunks[0], chunks[1], None, chunks[2])
    };
    let (workers, active_builds, build_history) = split_main_content(main);
    PanelLayout {
        header,
        main,
        detail,
        footer,
        workers,
        active_builds,
        build_history,
    }
}

/// Render the main dashboard layout.
pub fn render(frame: &mut Frame, state: &TuiState) {
    let colors = get_colors(state.high_contrast, state.color_blind);

    let has_detail = state.show_detail && state.selected_detail().is_some();
    let layout = compute_panel_layout(frame.bounds(), has_detail);

    render_header(frame, layout.header, state, &colors);
    render_main_content(frame, layout.main, state, &colors);

    if let Some(detail_area) = layout.detail {
        render_detail_bar(frame, detail_area, state, &colors);
    }
    render_footer(frame, layout.footer, state, &colors);

    // Render overlays on top
    if let Some(ref modal) = state.detail_modal {
        render_detail_modal(frame, modal, state, &colors);
    }

    if state.show_remediation {
        render_remediation_overlay(frame, state, &colors);
    }

    if state.show_help {
        render_help_overlay(frame, &colors);
    }

    // Render filter input overlay when in filter mode
    if state.filter_mode {
        render_filter_input(frame, state, &colors);
    }

    // Render error message if present
    if let Some(ref error) = state.error {
        render_error_bar(frame, error, &colors);
    }

    // Render copy feedback
    if state.last_copied.is_some() {
        render_copy_feedback(frame, &colors);
    }

    // Render confirmation dialog on top of everything
    if let Some(ref dialog) = state.confirm_dialog {
        render_confirm_dialog(frame, dialog, &colors);
    }
}

/// Render filter input overlay.
fn render_filter_input(frame: &mut Frame, state: &TuiState, colors: &ColorScheme) {
    let area = frame.bounds();
    // Position at bottom of screen, above footer
    let width = 50.min(area.width.saturating_sub(4));
    let x = (area.width.saturating_sub(width)) / 2;
    let y = area.height.saturating_sub(8);
    let input_area = Rect::new(x, y, width, 3);

    // Clear the area behind the overlay
    frame
        .buffer
        .fill(input_area, ftui_render::cell::Cell::default());

    // Show search query with cursor indicator
    let cursor = "█";
    let input_text = format!("/{}{}", state.filter.query, cursor);
    let input = Paragraph::new(Line::from_spans(vec![
        Span::styled("Search: ", Style::new().fg(colors.highlight)),
        Span::styled(input_text, Style::new().fg(colors.fg)),
    ]))
    .block(
        Block::new()
            .borders(Borders::ALL)
            .title("Filter Build History (Enter to apply, Esc to cancel)")
            .border_style(Style::new().fg(colors.highlight)),
    );

    input.render(input_area, frame);
}

/// Render a centered confirmation dialog for destructive actions.
fn render_confirm_dialog(frame: &mut Frame, dialog: &ConfirmDialog, colors: &ColorScheme) {
    let area = frame.bounds();
    // Calculate dialog dimensions based on content
    let msg_lines: Vec<&str> = dialog.message.lines().collect();
    let content_width = dialog
        .title
        .len()
        .max(msg_lines.iter().map(|l| l.len()).max().unwrap_or(0))
        .max(20) as u16
        + 4; // padding
    let width = content_width.min(area.width.saturating_sub(4));
    // borders (2) + title (1) + blank (1) + message lines + blank (1) + prompt (1)
    let height = (msg_lines.len() as u16 + 6).min(area.height.saturating_sub(4));
    let x = (area.width.saturating_sub(width)) / 2;
    let y = (area.height.saturating_sub(height)) / 2;
    let dialog_area = Rect::new(x, y, width, height);

    frame
        .buffer
        .fill(dialog_area, ftui_render::cell::Cell::default());

    let mut lines = vec![
        Line::from(Span::styled(
            &dialog.title,
            Style::new().fg(colors.warning).bold(),
        )),
        Line::from(""),
    ];
    for msg_line in &msg_lines {
        lines.push(Line::from(Span::styled(
            *msg_line,
            Style::new().fg(colors.fg),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from_spans(vec![
        Span::styled("      [", Style::new().fg(colors.muted)),
        Span::styled("Y", Style::new().fg(colors.success).bold()),
        Span::styled("]es    [", Style::new().fg(colors.muted)),
        Span::styled("N", Style::new().fg(colors.error).bold()),
        Span::styled("]o", Style::new().fg(colors.muted)),
    ]));

    let confirm_widget = Paragraph::new(ftui_text::Text::from_lines(lines)).block(
        Block::new()
            .borders(Borders::ALL)
            .border_style(Style::new().fg(colors.warning)),
    );

    confirm_widget.render(dialog_area, frame);
}

/// Render the header with daemon status.
fn render_header(frame: &mut Frame, area: Rect, state: &TuiState, colors: &ColorScheme) {
    let (status_sym, status_indicator) = match state.daemon.status {
        crate::tui::state::Status::Running => (SYMBOLS.bullet_filled, StatusIndicator::Success),
        crate::tui::state::Status::Stopped => (SYMBOLS.bullet_empty, StatusIndicator::Pending),
        crate::tui::state::Status::Error => (SYMBOLS.failure, StatusIndicator::Error),
        crate::tui::state::Status::Unknown => (SYMBOLS.bullet_empty, StatusIndicator::Pending),
    };
    let status_label = match state.daemon.status {
        crate::tui::state::Status::Running => "Running",
        crate::tui::state::Status::Stopped => "Stopped",
        crate::tui::state::Status::Error => "Error",
        crate::tui::state::Status::Unknown => "Unknown",
    };
    let status_text = format!("{} {}", status_sym, status_label);
    let status_color = match state.daemon.status {
        // Stopped uses warning (yellow) to signal attention, not semantic "pending" color
        crate::tui::state::Status::Stopped => colors.warning,
        _ => indicator_color(status_indicator, colors),
    };
    let status_style = Style::new().fg(status_color);

    let daemon = &state.daemon;
    let transfer = daemon
        .bytes_transferred
        .map(format_bytes)
        .unwrap_or_else(|| "unknown".into());
    let title = format!(
        "Status | Retained: {} | Recent: {} | Transfer: {transfer} ({}/{})",
        daemon.retained_builds, daemon.recent_builds, daemon.transfer_samples, daemon.recent_builds
    );
    let refreshed = daemon
        .refreshed_at
        .map(|t| t.format(" | Refresh %H:%M:%SZ").to_string())
        .unwrap_or_default();

    let header = Paragraph::new(Line::from_spans(vec![
        Span::styled("RCH Dashboard", Style::new().fg(colors.highlight).bold()),
        Span::raw(" | "),
        Span::styled(status_text, status_style),
        Span::raw(" | "),
        Span::styled(
            format!(
                "Workers: {} | Builds: {}{}",
                state.workers.len(),
                state.active_builds.len(),
                refreshed,
            ),
            Style::new().fg(colors.fg),
        ),
    ]))
    .block(Block::new().borders(Borders::ALL).title(title.as_str()));

    header.render(area, frame);
}

/// Render the main content area with panels.
fn render_main_content(frame: &mut Frame, area: Rect, state: &TuiState, colors: &ColorScheme) {
    // If log view is open, show it full-screen
    if state.log_view.is_some() {
        render_logs_panel(frame, area, state, colors);
        return;
    }

    let (workers, active_builds, build_history) = split_main_content(area);
    render_workers_panel(frame, workers, state, colors);
    render_active_builds_panel(frame, active_builds, state, colors);
    render_build_history_panel(frame, build_history, state, colors);
}

/// Render the workers panel.
fn render_workers_panel(frame: &mut Frame, area: Rect, state: &TuiState, colors: &ColorScheme) {
    let is_selected = state.selected_panel == Panel::Workers;
    let border_style = if is_selected {
        Style::new().fg(colors.highlight)
    } else {
        Style::new()
    };

    let now = chrono::Utc::now();
    let items: Vec<ListItem> = state
        .workers
        .iter()
        .enumerate()
        .map(|(i, w)| {
            let (status_icon, status_color) = match w.status {
                WorkerStatus::Healthy => (
                    SYMBOLS.bullet_filled,
                    indicator_color(StatusIndicator::Success, colors),
                ),
                WorkerStatus::Degraded => (
                    SYMBOLS.bullet_half,
                    indicator_color(StatusIndicator::Warning, colors),
                ),
                WorkerStatus::Unreachable => (
                    SYMBOLS.bullet_empty,
                    indicator_color(StatusIndicator::Error, colors),
                ),
                WorkerStatus::Draining => (
                    SYMBOLS.bullet_half,
                    indicator_color(StatusIndicator::Info, colors),
                ),
                WorkerStatus::Drained => (
                    SYMBOLS.bullet_empty,
                    indicator_color(StatusIndicator::Info, colors),
                ),
                WorkerStatus::PinnedOnly => (
                    SYMBOLS.bullet_filled,
                    indicator_color(StatusIndicator::Info, colors),
                ),
                WorkerStatus::Disabled => (
                    SYMBOLS.bullet_empty,
                    indicator_color(StatusIndicator::Pending, colors),
                ),
            };
            // Use unicode symbols instead of emoji for terminal compatibility
            let circuit_icon = match w.circuit {
                CircuitState::Closed => "",
                CircuitState::HalfOpen => " ↻",
                CircuitState::Open => " ●",
            };

            let style = if is_selected && i == state.selected_index {
                Style::new().bg(colors.selected_bg).fg(colors.selected_fg)
            } else {
                Style::new()
            };

            ListItem::new(Line::from_spans(vec![
                Span::styled(status_icon, Style::new().fg(status_color)),
                Span::raw(" "),
                Span::raw(&w.id),
                Span::styled(
                    format!(" ({}/{})", w.used_slots, w.total_slots),
                    Style::new().fg(colors.muted),
                ),
                Span::raw(circuit_icon),
                Span::styled(
                    if w.status == WorkerStatus::PinnedOnly {
                        " pinned only"
                    } else {
                        ""
                    },
                    Style::new().fg(status_color),
                ),
                Span::styled(
                    format!(" seen {}", contact_age(now, w.last_seen)),
                    Style::new().fg(colors.muted),
                ),
            ]))
            .style(style)
        })
        .collect();

    let list = List::new(items).block(
        Block::new()
            .borders(Borders::ALL)
            .title("Workers")
            .border_style(border_style),
    );

    list.render(area, frame);
}

fn contact_age(
    now: chrono::DateTime<chrono::Utc>,
    last_seen: Option<chrono::DateTime<chrono::Utc>>,
) -> String {
    let Some(time) = last_seen.filter(|&time| time <= now) else {
        return "unknown".into();
    };
    let secs = (now - time).num_seconds();
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m", secs / 60),
        3600..86400 => format!("{}h", secs / 3600),
        _ => format!("{}d", secs / 86400),
    }
}

/// Render active builds panel.
fn render_active_builds_panel(
    frame: &mut Frame,
    area: Rect,
    state: &TuiState,
    colors: &ColorScheme,
) {
    let is_selected = state.selected_panel == Panel::ActiveBuilds;
    let border_style = if is_selected {
        Style::new().fg(colors.highlight)
    } else {
        Style::new()
    };

    let items: Vec<ListItem> = state
        .active_builds
        .iter()
        .enumerate()
        .map(|(i, b)| {
            // Use centralized symbols: StatusIndicator for success/error,
            // build-phase-specific symbols for intermediate states.
            let status_icon = match b.status {
                BuildStatus::Pending => SYMBOLS.bullet_empty,
                BuildStatus::Syncing => "↑",
                BuildStatus::Compiling => SYMBOLS.bullet_half,
                BuildStatus::Downloading => "↓",
                BuildStatus::Completed => StatusIndicator::Success.symbol(&SYMBOLS),
                BuildStatus::Failed => StatusIndicator::Error.symbol(&SYMBOLS),
            };

            let progress = b
                .progress
                .as_ref()
                .and_then(|p| p.percent)
                .map(|p| format!(" {}%", p))
                .unwrap_or_default();

            let worker = b
                .worker
                .as_ref()
                .map(|w| format!(" → {}", w))
                .unwrap_or_default();

            let style = if is_selected && i == state.selected_index {
                Style::new().bg(colors.selected_bg).fg(colors.selected_fg)
            } else {
                Style::new()
            };

            // Truncate command for display (preserves important flags)
            let cmd = truncate_command(&b.command, 40);

            ListItem::new(Line::from_spans(vec![
                Span::raw(status_icon),
                Span::raw(" "),
                Span::raw(cmd),
                Span::styled(worker, Style::new().fg(colors.info)),
                Span::styled(progress, Style::new().fg(colors.muted)),
            ]))
            .style(style)
        })
        .collect();

    let title = if state.active_builds.is_empty() {
        "Active Builds (none)"
    } else {
        "Active Builds"
    };

    let list = List::new(items).block(
        Block::new()
            .borders(Borders::ALL)
            .title(title)
            .border_style(border_style),
    );

    list.render(area, frame);
}

/// Render build history panel.
fn render_build_history_panel(
    frame: &mut Frame,
    area: Rect,
    state: &TuiState,
    colors: &ColorScheme,
) {
    let is_selected = state.selected_panel == Panel::BuildHistory;
    let border_style = if is_selected {
        Style::new().fg(colors.highlight)
    } else {
        Style::new()
    };

    // Use filtered history if filter is active
    let filtered = state.filtered_build_history();
    let items: Vec<ListItem> = filtered
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let (build_indicator, status_icon) = if b.success {
                (
                    StatusIndicator::Success,
                    StatusIndicator::Success.symbol(&SYMBOLS),
                )
            } else {
                (
                    StatusIndicator::Error,
                    StatusIndicator::Error.symbol(&SYMBOLS),
                )
            };
            let status_color = indicator_color(build_indicator, colors);

            let style = if is_selected && i == state.selected_index {
                Style::new().bg(colors.selected_bg).fg(colors.selected_fg)
            } else {
                Style::new()
            };

            let duration = format_duration_ms(b.duration_ms);
            let worker = b.worker.as_deref().unwrap_or("local");

            // Truncate command (preserves important flags)
            let cmd = truncate_command(&b.command, 30);

            ListItem::new(Line::from_spans(vec![
                Span::styled(status_icon, Style::new().fg(status_color)),
                Span::raw(" "),
                Span::raw(cmd),
                Span::raw(" @ "),
                Span::styled(worker, Style::new().fg(colors.highlight)),
                Span::styled(format!(" ({})", duration), Style::new().fg(colors.muted)),
            ]))
            .style(style)
        })
        .collect();

    // Build title with sort and active filter indicators
    let sort_indicator = state.build_history_sort.display_name();
    let title = if state.filter_mode || state.has_active_filter() {
        let filter_badge = state
            .active_filter_summary()
            .map(|summary| format!(" [filter: {summary}]"))
            .unwrap_or_default();
        format!(
            "Build History [{}/{}] (sorted: {}){} (/ to filter)",
            filtered.len(),
            state.build_history.len(),
            sort_indicator,
            filter_badge,
        )
    } else {
        format!(
            "Build History [{}] (sorted: {})",
            state.build_history.len(),
            sort_indicator
        )
    };

    let list = List::new(items).block(
        Block::new()
            .borders(Borders::ALL)
            .title(title.as_str())
            .border_style(border_style),
    );

    list.render(area, frame);
}

/// Format bytes in human-readable units.
fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Format duration in human-readable form.
fn format_duration_ms(ms: u64) -> String {
    if ms < 1000 {
        format!("{}ms", ms)
    } else if ms < 60_000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else {
        format!("{:.1}m", ms as f64 / 60_000.0)
    }
}

fn truncate_to_char_boundary(value: &str, max_len: usize) -> &str {
    if value.len() <= max_len {
        return value;
    }

    let mut end = max_len;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

/// Truncate a command string intelligently for display.
///
/// Preserves important suffixes like `--release`, `-p <package>`, `--test` when possible.
fn truncate_command(cmd: &str, max_len: usize) -> String {
    if cmd.len() <= max_len {
        return cmd.to_string();
    }

    // Important suffixes to preserve (in priority order)
    let important_suffixes = ["--release", "--test", "--bench", "--features"];

    // Check if any important suffix is at the end
    for suffix in important_suffixes {
        if cmd.ends_with(suffix) {
            let available = max_len.saturating_sub(suffix.len() + 4); // 4 for "... "
            if available > 8 {
                return format!(
                    "{}... {}",
                    truncate_to_char_boundary(cmd, available),
                    suffix
                );
            }
        }
    }

    // Check for -p <package> pattern
    if let Some(p_idx) = cmd.rfind(" -p ") {
        let suffix_start = p_idx;
        let suffix = &cmd[suffix_start..];
        if suffix.len() < max_len / 2 {
            let available = max_len.saturating_sub(suffix.len() + 3);
            if available > 8 {
                return format!("{}...{}", truncate_to_char_boundary(cmd, available), suffix);
            }
        }
    }

    // Default: simple truncation with ellipsis
    format!(
        "{}...",
        truncate_to_char_boundary(cmd, max_len.saturating_sub(3))
    )
}

/// Render the detail bar showing full content of the selected item.
fn render_detail_bar(frame: &mut Frame, area: Rect, state: &TuiState, colors: &ColorScheme) {
    let detail = state.selected_detail().unwrap_or_default();
    let paragraph = Paragraph::new(Line::from(Span::styled(detail, Style::new().fg(colors.fg))))
        .block(
            Block::new()
                .borders(Borders::ALL)
                .title("Selected")
                .border_style(Style::new().fg(colors.muted)),
        );
    paragraph.render(area, frame);
}

/// Render the footer with help hints.
fn render_footer(frame: &mut Frame, area: Rect, state: &TuiState, colors: &ColorScheme) {
    let hints = if state.detail_modal.is_some() {
        vec![("Esc/Enter", "Close details"), ("y", "Copy")]
    } else if state.show_help {
        vec![("?/F1/Esc/q", "Close help")]
    } else if state.show_remediation {
        vec![("R/Esc/q", "Close remediation"), ("r", "Refresh")]
    } else if state.filter_mode {
        vec![("Esc", "Exit filter"), ("Enter", "Apply")]
    } else if state.log_view.is_some() {
        vec![("Esc", "Close events"), ("↑/↓", "Scroll"), ("y", "Copy")]
    } else if state.selected_panel == Panel::BuildHistory {
        vec![
            ("q", "Quit"),
            ("/", "Search"),
            ("p/f/w/c", "Pass/Fail/Worker/Clear"),
            ("s/S", "Sort"),
            ("?", "Help"),
        ]
    } else {
        vec![
            ("q", "Quit"),
            ("↑/↓", "Navigate"),
            ("Tab", "Panel"),
            ("r", "Refresh"),
            ("R", "Remediation"),
            ("?", "Help"),
            ("/", "Filter"),
        ]
    };

    let spans: Vec<Span> = hints
        .iter()
        .flat_map(|(key, desc)| {
            vec![
                Span::styled(*key, Style::new().fg(colors.highlight).bold()),
                Span::raw(": "),
                Span::styled(*desc, Style::new().fg(colors.fg)),
                Span::raw(" | "),
            ]
        })
        .collect();

    let footer = Paragraph::new(Line::from_spans(spans))
        .block(Block::new().borders(Borders::ALL).title("Controls"));

    footer.render(area, frame);
}

/// Render the help overlay.
fn render_help_overlay(frame: &mut Frame, colors: &ColorScheme) {
    let area = frame.bounds();
    // Center the help box - increased height to accommodate more content
    // Content is ~46 lines, plus 2 for borders = 48 minimum for full content
    let width = 60.min(area.width.saturating_sub(4));
    let height = 50.min(area.height.saturating_sub(4));
    let x = (area.width.saturating_sub(width)) / 2;
    let y = (area.height.saturating_sub(height)) / 2;
    let help_area = Rect::new(x, y, width, height);

    // Clear the area behind the overlay
    frame
        .buffer
        .fill(help_area, ftui_render::cell::Cell::default());

    let help_text = vec![
        Line::from(Span::styled(
            "RCH Dashboard Help",
            Style::new().fg(colors.highlight).bold(),
        )),
        Line::from(""),
        Line::from_spans(vec![Span::styled("Navigation", Style::new().bold())]),
        Line::from("  ↑/k, ↓/j    Move selection up/down"),
        Line::from("  →/l, Tab    Next panel"),
        Line::from("  ←/h, S-Tab  Previous panel"),
        Line::from("  1-4         Jump to panel by number"),
        Line::from("  H / L       Jump to first / last panel"),
        Line::from("  g / G       Jump to first / last item"),
        Line::from("  Enter       Select/expand item"),
        Line::from("  Backspace   Go back / Close event stream"),
        Line::from("  Click/Wheel Focus panel, select row, scroll"),
        Line::from(""),
        Line::from_spans(vec![Span::styled(
            "Scrolling (Event Stream)",
            Style::new().bold(),
        )]),
        Line::from("  PgUp/PgDn   Scroll page up/down"),
        Line::from("  g / G       Jump to top / bottom (resume auto-scroll)"),
        Line::from(""),
        Line::from_spans(vec![Span::styled("Actions", Style::new().bold())]),
        Line::from("  r / R       Refresh data / toggle remediation overlay"),
        Line::from("  y           Copy selected item"),
        Line::from(""),
        Line::from_spans(vec![Span::styled(
            "Worker Actions (Workers panel)",
            Style::new().bold(),
        )]),
        Line::from("  d / D       Drain selected / Drain ALL workers"),
        Line::from("  e / E       Enable selected / Enable ALL workers"),
        Line::from(""),
        Line::from_spans(vec![Span::styled(
            "Build Actions (Active Builds panel)",
            Style::new().bold(),
        )]),
        Line::from("  x / X       Cancel selected (SIGTERM) / Force kill"),
        Line::from(""),
        Line::from_spans(vec![Span::styled("Search & Filter", Style::new().bold())]),
        Line::from("  /           Open text filter (Build History panel)"),
        Line::from("  p / f       Toggle passed-only / failed-only filter"),
        Line::from("  w / c       Cycle worker filter / clear all filters"),
        Line::from("  Enter / Esc Apply / cancel text filter"),
        Line::from(""),
        Line::from_spans(vec![Span::styled(
            "Sort (Build History panel)",
            Style::new().bold(),
        )]),
        Line::from("  s / S       Cycle sort order / reverse sort direction"),
        Line::from(""),
        Line::from_spans(vec![Span::styled("General", Style::new().bold())]),
        Line::from("  q, Esc      Quit / Close overlay"),
        Line::from("  ?, F1       Toggle this help"),
        Line::from("  Ctrl+C      Force quit"),
        Line::from(""),
        Line::from(Span::styled(
            "Press ?, F1, Esc, Backspace, or q to close",
            Style::new().fg(colors.muted),
        )),
    ];

    let help = Paragraph::new(ftui_text::Text::from_lines(help_text))
        .block(
            Block::new()
                .borders(Borders::ALL)
                .title("Help")
                .border_style(Style::new().fg(colors.highlight)),
        )
        .alignment(Alignment::Left)
        .wrap(WrapMode::Word);

    help.render(help_area, frame);
}

/// Render the operator-facing remediation overlay: compact status bands for
/// desired/live fleet, admissibility, proof queue, jobs, disk pressure,
/// telemetry freshness, and recent incidents, each tagged with whether it needs
/// operator action, is self-healing, or is normal fail-open
/// (bd-session-history-remediation-ocv9i.14.4).
fn render_remediation_overlay(frame: &mut Frame, state: &TuiState, colors: &ColorScheme) {
    use rch_common::remediation_view::{BandSeverity, RemediationActionClass};

    let area = frame.bounds();
    let width = 76.min(area.width.saturating_sub(4));
    let height = 44.min(area.height.saturating_sub(4));
    let x = (area.width.saturating_sub(width)) / 2;
    let y = (area.height.saturating_sub(height)) / 2;
    let overlay_area = Rect::new(x, y, width, height);

    frame
        .buffer
        .fill(overlay_area, ftui_render::cell::Cell::default());

    let sev_color = |sev: BandSeverity| match sev {
        BandSeverity::Ok => colors.success,
        BandSeverity::Info => colors.info,
        BandSeverity::Warn => colors.warning,
        BandSeverity::Critical => colors.error,
    };
    let class_tag = |class: RemediationActionClass| match class {
        RemediationActionClass::Healthy => ("OK", colors.success),
        RemediationActionClass::NormalFailOpen => ("FAIL-OPEN", colors.muted),
        RemediationActionClass::SelfHealingInProgress => ("HEALING", colors.info),
        RemediationActionClass::OperatorActionRequired => ("ACTION", colors.error),
    };

    let mut lines: Vec<Line> = Vec::new();

    match &state.remediation {
        None => {
            lines.push(Line::from(Span::styled(
                "Remediation view unavailable",
                Style::new().fg(colors.warning).bold(),
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "The daemon did not report a remediation snapshot. It may be",
                Style::new().fg(colors.muted),
            )));
            lines.push(Line::from(Span::styled(
                "starting up, or predates this feature. Press 'r' to refresh.",
                Style::new().fg(colors.muted),
            )));
        }
        Some(view) => {
            let (tag, tag_color) = class_tag(view.overall);
            lines.push(Line::from_spans(vec![
                Span::styled("Overall posture: ", Style::new().bold()),
                Span::styled(
                    view.overall.label().to_string(),
                    Style::new().fg(tag_color).bold(),
                ),
                Span::styled(format!("  [{tag}]"), Style::new().fg(tag_color)),
            ]));
            lines.push(Line::from(Span::styled(
                "operator-action  vs  self-healing  vs  normal fail-open",
                Style::new().fg(colors.muted),
            )));
            lines.push(Line::from(""));

            for band in &view.bands {
                let (btag, btag_color) = class_tag(band.action_class);
                lines.push(Line::from_spans(vec![
                    Span::styled("● ", Style::new().fg(sev_color(band.severity))),
                    Span::styled(format!("{:<20}", band.title), Style::new().bold()),
                    Span::styled(format!(" {}", band.headline), Style::new().fg(colors.fg)),
                ]));
                lines.push(Line::from_spans(vec![
                    Span::styled("    ", Style::new()),
                    Span::styled(format!("[{btag}]"), Style::new().fg(btag_color)),
                    Span::styled(
                        band.reason_code
                            .as_ref()
                            .map_or(String::new(), |r| format!("  reason: {r}")),
                        Style::new().fg(colors.muted),
                    ),
                ]));
                for detail in &band.detail_lines {
                    lines.push(Line::from(Span::styled(
                        format!("      {detail}"),
                        Style::new().fg(colors.muted),
                    )));
                }
            }

            lines.push(Line::from(""));
            if view.incidents.is_empty() {
                lines.push(Line::from(Span::styled(
                    "Recent incidents: none",
                    Style::new().fg(colors.success),
                )));
            } else {
                lines.push(Line::from_spans(vec![Span::styled(
                    "Recent incidents",
                    Style::new().bold(),
                )]));
                for inc in view.incidents.iter().take(5) {
                    let who = inc
                        .worker_id
                        .as_deref()
                        .map_or(String::new(), |w| format!(" [{w}]"));
                    lines.push(Line::from(Span::styled(
                        format!(
                            "  {} {}{} — {} ({}s ago)",
                            inc.reason_code, inc.event_type, who, inc.summary, inc.age_secs
                        ),
                        Style::new().fg(colors.muted),
                    )));
                }
            }
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Press R, Esc, Backspace, or q to close (r to refresh)",
        Style::new().fg(colors.muted),
    )));

    let overlay = Paragraph::new(ftui_text::Text::from_lines(lines))
        .block(
            Block::new()
                .borders(Borders::ALL)
                .title("Remediation")
                .border_style(Style::new().fg(colors.highlight)),
        )
        .alignment(Alignment::Left)
        .wrap(WrapMode::Word);

    overlay.render(overlay_area, frame);
}

/// Render centered detail modal for Workers or BuildHistory items (Enter drawer).
fn render_detail_modal(
    frame: &mut Frame,
    modal: &DetailModal,
    state: &TuiState,
    colors: &ColorScheme,
) {
    let area = frame.bounds();
    let width = 72.min(area.width.saturating_sub(4));
    let height = 24.min(area.height.saturating_sub(4));
    if width < 10 || height < 6 {
        return;
    }
    let x = (area.width.saturating_sub(width)) / 2;
    let y = (area.height.saturating_sub(height)) / 2;
    let modal_area = Rect::new(x, y, width, height);

    frame
        .buffer
        .fill(modal_area, ftui_render::cell::Cell::default());

    let (title, lines) = match modal {
        DetailModal::Worker(worker_id) => {
            let mut lines = Vec::new();
            if let Some(worker) = state.workers.iter().find(|w| &w.id == worker_id) {
                let latency = worker
                    .latency_ms
                    .map(|ms| format!("{ms}ms"))
                    .unwrap_or_else(|| "n/a".to_string());
                lines.push(Line::from(Span::styled(
                    format!("Worker: {} ({})", worker.id, worker.host),
                    Style::new().fg(colors.highlight).bold(),
                )));
                lines.push(Line::from(format!(
                    "Status: {:?}  |  Circuit: {:?}  |  Slots: {}/{}",
                    worker.status, worker.circuit, worker.used_slots, worker.total_slots
                )));
                lines.push(Line::from(format!(
                    "Latency: {latency}  |  Recent builds: {} of {}",
                    worker.builds_completed, state.daemon.recent_builds
                )));
                lines.push(Line::from(worker.probe_summary()));

                if let Some(detail) = state.worker_details.get(worker_id) {
                    lines.push(Line::from(format!(
                        "User: {}  |  Speed score: {:.1}  |  Consecutive failures: {}",
                        detail.user, detail.speed_score, detail.consecutive_failures
                    )));
                    if let Some(recovery) = detail.recovery_in_secs {
                        lines.push(Line::from(format!("Circuit recovery in: {recovery}s")));
                    }
                    if !detail.failure_history.is_empty() {
                        let spark: String = detail
                            .failure_history
                            .iter()
                            .map(|ok| if *ok { '✓' } else { '✗' })
                            .collect();
                        lines.push(Line::from(format!("Health history: {spark}")));
                    }
                    if let Some(ref pstate) = detail.pressure_state {
                        let mounts = &detail.pressure_mounts_v1;
                        let location = |mount: Option<&rch_common::types::DiskMount>| {
                            mount.map_or_else(String::new, |mount| format!(" on {mount}"))
                        };
                        lines.push(Line::from(format!(
                            "Disk pressure: {pstate}{}",
                            location(mounts.trigger.as_deref())
                        )));
                        for (label, free, total, mount) in [
                            (
                                "Lowest free ratio",
                                detail.pressure_disk_free_gb,
                                detail.pressure_disk_total_gb,
                                mounts.tightest.as_deref(),
                            ),
                            (
                                "Build disk",
                                detail.pressure_build_disk_free_gb,
                                detail.pressure_build_disk_total_gb,
                                mounts.build.as_deref(),
                            ),
                        ] {
                            if let Some(free) = free {
                                let total =
                                    total.map_or_else(String::new, |gb| format!("/{gb:.1}"));
                                lines.push(Line::from(format!(
                                    "{label}: {free:.1}{total} GB free{}",
                                    location(mount)
                                )));
                            }
                        }
                    }
                    if let Some(mem) = detail.pressure_memory_pressure {
                        lines.push(Line::from(format!("Memory pressure: {mem:.1}%")));
                    }
                    if let Some(ref err) = detail.last_error {
                        lines.push(Line::from(Span::styled(
                            format!("Last error: {err}"),
                            Style::new().fg(colors.error),
                        )));
                    }
                    if let Some(ref bypass) = detail.bypass_reason {
                        lines.push(Line::from(Span::styled(
                            format!("Bypass: {bypass}"),
                            Style::new().fg(colors.warning),
                        )));
                    }
                    if let Some(ref admin) = detail.admin_disable_reason {
                        lines.push(Line::from(Span::styled(
                            format!("Admin disabled: {admin}"),
                            Style::new().fg(colors.warning),
                        )));
                    }
                }
            } else {
                lines.push(Line::from(format!(
                    "Worker '{worker_id}' no longer present."
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Press Enter or Esc to close",
                Style::new().fg(colors.muted),
            )));
            ("Worker Details", lines)
        }
        DetailModal::HistoricalBuild(build_id) => {
            let mut lines = Vec::new();
            if let Some(build) = state.build_history.iter().find(|b| &b.id == build_id) {
                let worker = build.worker.as_deref().unwrap_or("local");
                let status = if build.success { "SUCCESS" } else { "FAILED" };
                let exit = build
                    .exit_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "n/a".to_string());
                lines.push(Line::from(Span::styled(
                    format!("Build {} ({status}, exit={exit})", build.id),
                    Style::new()
                        .fg(if build.success {
                            colors.success
                        } else {
                            colors.error
                        })
                        .bold(),
                )));
                lines.push(Line::from(format!("Command: {}", build.command)));
                lines.push(Line::from(format!(
                    "Worker: {worker}  |  Duration: {}",
                    format_duration_ms(build.duration_ms)
                )));

                if let Some(detail) = state.build_details.get(build_id) {
                    let xfer = detail
                        .bytes_transferred
                        .map(format_bytes)
                        .unwrap_or_else(|| "n/a".to_string());
                    lines.push(Line::from(format!(
                        "Project: {}  |  Location: {}  |  Transferred: {xfer}",
                        detail.project_id, detail.location
                    )));
                    if let Some(ref timing) = detail.timing {
                        let fmt_opt_ms = |d: Option<std::time::Duration>| {
                            d.map(|v| format!("{}ms", v.as_millis()))
                                .unwrap_or_else(|| "n/a".to_string())
                        };
                        if timing.classify.is_some() || timing.select.is_some() {
                            lines.push(Line::from(format!(
                                "Before pipeline   Classify {}   Select {}",
                                fmt_opt_ms(timing.classify),
                                fmt_opt_ms(timing.select),
                            )));
                        }
                        if timing.pre_sync.is_some() || timing.pre_exec.is_some() {
                            lines.push(Line::from(format!(
                                "Preparation       Before sync {}   Before exec {}",
                                fmt_opt_ms(timing.pre_sync),
                                fmt_opt_ms(timing.pre_exec),
                            )));
                        }
                        if let Some(confirm) = timing.confirm {
                            lines.push(Line::from(format!(
                                "After execution   Confirm {}ms",
                                confirm.as_millis()
                            )));
                        }
                        lines.push(Line::from(format!(
                            "Timing: sync_up={}  exec={}  sync_down={}  total={}",
                            fmt_opt_ms(timing.sync_up),
                            fmt_opt_ms(timing.exec),
                            fmt_opt_ms(timing.sync_down),
                            fmt_opt_ms(timing.total),
                        )));
                    }
                    if let Some(ref cancel) = detail.cancellation {
                        lines.push(Line::from(Span::styled(
                            format!("Cancellation: {} ({})", cancel.origin, cancel.reason_code),
                            Style::new().fg(colors.warning),
                        )));
                    }
                }
            } else {
                lines.push(Line::from(format!(
                    "Build '{build_id}' no longer in history."
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Press Enter or Esc to close",
                Style::new().fg(colors.muted),
            )));
            ("Build Details", lines)
        }
    };

    let overlay = Paragraph::new(ftui_text::Text::from_lines(lines))
        .block(
            Block::new()
                .borders(Borders::ALL)
                .title(title)
                .border_style(Style::new().fg(colors.highlight)),
        )
        .alignment(Alignment::Left)
        .wrap(WrapMode::Word);

    overlay.render(modal_area, frame);
}

/// Render error bar at bottom of screen.
fn render_error_bar(frame: &mut Frame, error: &str, colors: &ColorScheme) {
    let area = frame.bounds();
    let error_area = Rect::new(
        1,
        area.height.saturating_sub(2),
        area.width.saturating_sub(2),
        1,
    );

    let error_msg = Paragraph::new(Line::from_spans(vec![
        Span::styled("Error: ", Style::new().fg(colors.error).bold()),
        Span::styled(error, Style::new().fg(colors.error)),
    ]));

    error_msg.render(error_area, frame);
}

/// Render copy feedback.
fn render_copy_feedback(frame: &mut Frame, colors: &ColorScheme) {
    let area = frame.bounds();
    let message = "Copied to clipboard!";
    let max_width = area.width.saturating_sub(2).max(1);
    let width = (message.len() as u16).min(max_width);
    let x = area.width.saturating_sub(width.saturating_add(1));
    let feedback_area = Rect::new(x, 1, width, 1);
    let visible = &message[..width as usize];

    let feedback = Paragraph::new(Line::from(Span::styled(
        visible,
        Style::new().fg(colors.success),
    )));

    feedback.render(feedback_area, frame);
}

/// Render logs panel (full screen when viewing build logs).
fn render_logs_panel(frame: &mut Frame, area: Rect, state: &TuiState, colors: &ColorScheme) {
    let log_view = match &state.log_view {
        Some(lv) => lv,
        None => return,
    };

    let is_selected = state.selected_panel == Panel::Logs;
    let border_style = if is_selected {
        Style::new().fg(colors.highlight)
    } else {
        Style::new()
    };

    // Calculate visible window
    let visible_height = area.height.saturating_sub(2) as usize; // Account for borders
    let total_lines = log_view.lines.len();
    let max_offset = total_lines.saturating_sub(visible_height);
    let scroll_offset = if log_view.auto_scroll {
        max_offset
    } else {
        log_view.scroll_offset.min(max_offset)
    };
    let end_line = (scroll_offset + visible_height).min(total_lines);

    // Get visible lines with scroll offset, or show an honest stream status when empty
    let items: Vec<ListItem> = if log_view.lines.is_empty() {
        let placeholder = log_view
            .status_message
            .as_deref()
            .unwrap_or("Waiting for daemon build events...");
        vec![ListItem::new(Line::from(Span::styled(
            placeholder,
            Style::new().fg(colors.muted),
        )))]
    } else {
        log_view
            .lines
            .iter()
            .skip(scroll_offset)
            .take(visible_height)
            .map(|line| {
                // Color code log lines based on content
                let style = if line.contains("error") || line.contains("Error") {
                    Style::new().fg(colors.error)
                } else if line.contains("warning") || line.contains("Warning") {
                    Style::new().fg(colors.warning)
                } else if line.contains("Compiling") || line.contains("Building") {
                    Style::new().fg(colors.info)
                } else if line.contains("Finished") {
                    Style::new().fg(colors.success)
                } else {
                    Style::new().fg(colors.fg)
                };
                ListItem::new(Line::from(Span::styled(line.as_str(), style)))
            })
            .collect()
    };

    // Build title with scroll position indicator
    let scroll_indicator = if total_lines > visible_height {
        format!(" [{}-{}/{}]", scroll_offset + 1, end_line, total_lines)
    } else {
        String::new()
    };

    let auto_scroll_indicator = if log_view.auto_scroll { " [AUTO]" } else { "" };

    let status_suffix = log_view
        .status_message
        .as_deref()
        .filter(|_| !log_view.lines.is_empty())
        .map(|msg| format!(" — {msg}"))
        .unwrap_or_default();

    let title = format!(
        "Build Events: {}{}{}{} (Esc to close, PgUp/PgDn to scroll; compiler output streams to caller stderr)",
        log_view.build_id, scroll_indicator, auto_scroll_indicator, status_suffix,
    );

    let list = List::new(items).block(
        Block::new()
            .borders(Borders::ALL)
            .title(title.as_str())
            .border_style(border_style),
    );

    list.render(area, frame);

    // Render scroll bar on the right side if content exceeds visible area
    if total_lines > visible_height {
        render_scrollbar(
            frame,
            area,
            scroll_offset,
            total_lines,
            visible_height,
            colors,
        );
    }
}

/// Render a simple text-based scrollbar.
fn render_scrollbar(
    frame: &mut Frame,
    area: Rect,
    offset: usize,
    total: usize,
    visible: usize,
    colors: &ColorScheme,
) {
    // Calculate scrollbar position
    let scrollbar_height = area.height.saturating_sub(2) as usize; // Inside borders
    if scrollbar_height == 0 || total == 0 {
        return;
    }

    // Calculate thumb position and size
    let thumb_size = ((visible as f64 / total as f64) * scrollbar_height as f64).max(1.0) as u16;
    let scroll_range = total.saturating_sub(visible);
    let thumb_pos = if scroll_range > 0 {
        ((offset as f64 / scroll_range as f64) * (scrollbar_height as f64 - thumb_size as f64))
            as u16
    } else {
        0
    };

    // Render scrollbar track and thumb on the right edge
    let x = area.x + area.width - 1;
    for i in 0..scrollbar_height as u16 {
        let y = area.y + 1 + i; // Start after top border
        let char = if i >= thumb_pos && i < thumb_pos + thumb_size {
            "█" // Thumb
        } else {
            "│" // Track
        };
        let style = if i >= thumb_pos && i < thumb_pos + thumb_size {
            Style::new().fg(colors.highlight)
        } else {
            Style::new().fg(colors.muted)
        };
        Paragraph::new(Line::from(Span::styled(char, style))).render(Rect::new(x, y, 1, 1), frame);
    }
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests {
    use super::*;
    use crate::tui::state::{
        ActiveBuild, BuildProgress, BuildStatus, CircuitState, FilterState, LogViewState, Panel,
        TuiState, WorkerState, WorkerStatus,
    };
    use chrono::Utc;
    use ftui_render::buffer::Buffer;
    use ftui_render::grapheme_pool::GraphemePool;
    use tracing::info;

    fn init_test_logging() {
        let _ = tracing_subscriber::fmt()
            .with_test_writer()
            .with_max_level(tracing::Level::DEBUG)
            .try_init();
    }

    fn buffer_to_string(buffer: &Buffer, pool: &GraphemePool) -> String {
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

    fn render_to_string<F>(width: u16, height: u16, mut draw: F) -> String
    where
        F: FnMut(&mut Frame),
    {
        let mut pool = GraphemePool::new();
        let mut frame = Frame::new(width, height, &mut pool);
        draw(&mut frame);
        buffer_to_string(&frame.buffer, &pool)
    }

    fn sample_worker(id: &str, status: WorkerStatus, circuit: CircuitState) -> WorkerState {
        WorkerState {
            id: id.to_string(),
            host: "worker.local".to_string(),
            status,
            circuit,
            total_slots: 8,
            used_slots: 2,
            latency_ms: Some(10),
            last_probe: None,
            last_seen: None,
            builds_completed: 3,
        }
    }

    fn sample_active_build(id: &str, command: &str) -> ActiveBuild {
        ActiveBuild {
            id: id.to_string(),
            command: command.to_string(),
            worker: Some("worker-1".to_string()),
            started_at: Utc::now(),
            progress: Some(BuildProgress {
                phase: "compiling".to_string(),
                percent: Some(42),
                current_file: None,
            }),
            status: BuildStatus::Compiling,
        }
    }

    #[test]
    fn test_render_workers_panel_contains_ids() {
        init_test_logging();
        info!("TEST START: test_render_workers_panel_contains_ids");
        let state = TuiState {
            selected_panel: Panel::Workers,
            workers: vec![
                sample_worker("worker-a", WorkerStatus::Healthy, CircuitState::Closed),
                sample_worker("worker-b", WorkerStatus::Degraded, CircuitState::HalfOpen),
            ],
            ..Default::default()
        };
        let content = render_to_string(60, 10, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_workers_panel(f, Rect::new(0, 0, 60, 10), &state, &colors);
        });
        info!("VERIFY: content contains worker ids");
        assert!(content.contains("worker-a"));
        assert!(content.contains("worker-b"));
        info!("TEST PASS: test_render_workers_panel_contains_ids");
    }

    #[test]
    fn test_color_blind_palette_selection() {
        init_test_logging();
        info!("TEST START: test_color_blind_palette_selection");
        let deuter = get_colors(false, ColorBlindMode::Deuteranopia);
        let tritan = get_colors(false, ColorBlindMode::Tritanopia);
        info!(
            "VERIFY: deuter_highlight={:?} tritan_highlight={:?}",
            deuter.highlight, tritan.highlight
        );
        assert_eq!(deuter.highlight, C_LIGHT_CYAN);
        assert_eq!(tritan.highlight, C_LIGHT_MAGENTA);
        info!("TEST PASS: test_color_blind_palette_selection");
    }

    #[test]
    fn test_render_active_builds_panel_shows_command() {
        init_test_logging();
        info!("TEST START: test_render_active_builds_panel_shows_command");
        let state = TuiState {
            selected_panel: Panel::ActiveBuilds,
            active_builds: vec![sample_active_build("b1", "cargo build")],
            ..Default::default()
        };
        let content = render_to_string(80, 10, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_active_builds_panel(f, Rect::new(0, 0, 80, 10), &state, &colors);
        });
        assert!(content.contains("cargo build"));
        assert!(content.contains("worker-1"));
        info!("TEST PASS: test_render_active_builds_panel_shows_command");
    }

    #[test]
    fn test_render_build_history_panel_shows_filtered_title() {
        init_test_logging();
        info!("TEST START: test_render_build_history_panel_shows_filtered_title");
        let mut state = TuiState {
            selected_panel: Panel::BuildHistory,
            filter: FilterState {
                query: "build".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        state
            .build_history
            .push_back(crate::tui::state::HistoricalBuild {
                id: "h1".to_string(),
                command: "cargo build".to_string(),
                worker: Some("worker-1".to_string()),
                started_at: Utc::now(),
                completed_at: Utc::now(),
                duration_ms: 1200,
                success: true,
                exit_code: Some(0),
            });
        state
            .build_history
            .push_back(crate::tui::state::HistoricalBuild {
                id: "h2".to_string(),
                command: "cargo test".to_string(),
                worker: Some("worker-2".to_string()),
                started_at: Utc::now(),
                completed_at: Utc::now(),
                duration_ms: 1500,
                success: false,
                exit_code: Some(1),
            });
        let content = render_to_string(80, 10, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_build_history_panel(f, Rect::new(0, 0, 80, 10), &state, &colors);
        });
        assert!(content.contains("Build History [1/2]"));
        info!("TEST PASS: test_render_build_history_panel_shows_filtered_title");
    }

    #[test]
    fn test_render_logs_panel_scroll_indicator() {
        init_test_logging();
        info!("TEST START: test_render_logs_panel_scroll_indicator");
        let mut log_view = LogViewState::default();
        for i in 0..10 {
            log_view.lines.push_back(format!("line {}", i));
        }
        // When auto_scroll is enabled, the panel follows the tail even if
        // scroll_offset lags behind.
        log_view.scroll_offset = 2;
        log_view.auto_scroll = true;
        let auto_state = TuiState {
            log_view: Some(log_view.clone()),
            selected_panel: Panel::Logs,
            ..Default::default()
        };
        let auto_content = render_to_string(80, 6, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_logs_panel(f, Rect::new(0, 0, 80, 6), &auto_state, &colors);
        });
        assert!(auto_content.contains("[7-10/10]"), "got: {auto_content}");
        assert!(auto_content.contains("[AUTO]"), "got: {auto_content}");
        assert!(auto_content.contains("line 9"), "got: {auto_content}");

        // When auto_scroll is disabled, the panel honors scroll_offset directly.
        log_view.auto_scroll = false;
        let manual_state = TuiState {
            log_view: Some(log_view),
            selected_panel: Panel::Logs,
            ..Default::default()
        };
        let manual_content = render_to_string(80, 6, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_logs_panel(f, Rect::new(0, 0, 80, 6), &manual_state, &colors);
        });
        assert!(manual_content.contains("[3-6/10]"), "got: {manual_content}");
        assert!(!manual_content.contains("[AUTO]"), "got: {manual_content}");
        assert!(manual_content.contains("line 2"), "got: {manual_content}");
        assert!(manual_content.contains("line 5"), "got: {manual_content}");
        info!("TEST PASS: test_render_logs_panel_scroll_indicator");
    }

    #[test]
    fn test_render_help_overlay() {
        init_test_logging();
        info!("TEST START: test_render_help_overlay");
        let state = TuiState {
            show_help: true,
            ..Default::default()
        };
        let content = render_to_string(80, 24, |f| render(f, &state));
        assert!(content.contains("RCH Dashboard Help"));
        info!("TEST PASS: test_render_help_overlay");
    }

    #[test]
    fn test_help_overlay_contains_filter_shortcut() {
        init_test_logging();
        info!("TEST START: test_help_overlay_contains_filter_shortcut");
        let state = TuiState {
            show_help: true,
            ..Default::default()
        };
        // Need larger height to see all content (expanded for worker/build action sections)
        let content = render_to_string(80, 50, |f| render(f, &state));
        // Verify filter shortcut is documented
        assert!(
            content.contains("/"),
            "Filter shortcut (/) must be documented"
        );
        assert!(
            content.contains("filter") || content.contains("Filter") || content.contains("Search"),
            "Filter functionality must be described"
        );
        info!("TEST PASS: test_help_overlay_contains_filter_shortcut");
    }

    #[test]
    fn test_help_overlay_contains_all_navigation_shortcuts() {
        init_test_logging();
        info!("TEST START: test_help_overlay_contains_all_navigation_shortcuts");
        let state = TuiState {
            show_help: true,
            ..Default::default()
        };
        let content = render_to_string(80, 32, |f| render(f, &state));

        // Verify all navigation shortcuts are documented
        info!("VERIFY: checking navigation shortcuts");
        assert!(
            content.contains("j") || content.contains("↓"),
            "Down navigation must be documented"
        );
        assert!(
            content.contains("k") || content.contains("↑"),
            "Up navigation must be documented"
        );
        assert!(
            content.contains("Tab"),
            "Tab for panel switching must be documented"
        );
        assert!(
            content.contains("Enter"),
            "Enter for selection must be documented"
        );
        info!("TEST PASS: test_help_overlay_contains_all_navigation_shortcuts");
    }

    #[test]
    fn test_help_overlay_contains_all_action_shortcuts() {
        init_test_logging();
        info!("TEST START: test_help_overlay_contains_all_action_shortcuts");
        let state = TuiState {
            show_help: true,
            ..Default::default()
        };
        let content = render_to_string(80, 32, |f| render(f, &state));

        // Verify all action shortcuts are documented
        info!("VERIFY: checking action shortcuts");
        assert!(content.contains("r"), "Refresh shortcut must be documented");
        assert!(content.contains("y"), "Copy shortcut must be documented");
        assert!(content.contains("d"), "Drain shortcut must be documented");
        assert!(content.contains("e"), "Enable shortcut must be documented");
        info!("TEST PASS: test_help_overlay_contains_all_action_shortcuts");
    }

    #[test]
    fn test_help_overlay_contains_scrolling_shortcuts() {
        init_test_logging();
        info!("TEST START: test_help_overlay_contains_scrolling_shortcuts");
        let state = TuiState {
            show_help: true,
            ..Default::default()
        };
        let content = render_to_string(80, 32, |f| render(f, &state));

        // Verify scrolling shortcuts are documented
        info!("VERIFY: checking scrolling shortcuts");
        assert!(
            content.contains("PgUp") || content.contains("PageUp") || content.contains("Page"),
            "Page up must be documented"
        );
        assert!(content.contains("g"), "Jump to top (g) must be documented");
        assert!(
            content.contains("G"),
            "Jump to bottom (G) must be documented"
        );
        info!("TEST PASS: test_help_overlay_contains_scrolling_shortcuts");
    }

    #[test]
    fn test_help_overlay_contains_general_shortcuts() {
        init_test_logging();
        info!("TEST START: test_help_overlay_contains_general_shortcuts");
        let state = TuiState {
            show_help: true,
            ..Default::default()
        };
        // Need taller terminal to see all content (expanded for worker/build action sections)
        let content = render_to_string(80, 50, |f| render(f, &state));

        // Verify general shortcuts are documented
        info!("VERIFY: checking general shortcuts");
        assert!(content.contains("q"), "Quit shortcut must be documented");
        assert!(
            content.contains("Esc"),
            "Escape shortcut must be documented"
        );
        // The ? character in the help text - check for help toggle description
        assert!(
            content.contains("Toggle") || content.contains("Help") || content.contains("help"),
            "Help toggle shortcut must be documented"
        );
        assert!(
            content.contains("F1"),
            "F1 help shortcut must be documented"
        );
        assert!(content.contains("Ctrl"), "Ctrl+C must be documented");
        info!("TEST PASS: test_help_overlay_contains_general_shortcuts");
    }

    #[test]
    fn test_help_overlay_section_ordering() {
        init_test_logging();
        info!("TEST START: test_help_overlay_section_ordering");
        let state = TuiState {
            show_help: true,
            ..Default::default()
        };
        let content = render_to_string(80, 50, |f| render(f, &state));

        // Verify sections are in logical order
        info!("VERIFY: checking section order");
        let nav_pos = content.find("Navigation");
        let actions_pos = content.find("Actions");
        let general_pos = content.find("General");

        assert!(nav_pos.is_some(), "Navigation section must exist");
        assert!(actions_pos.is_some(), "Actions section must exist");
        assert!(general_pos.is_some(), "General section must exist");

        // Navigation should come before Actions, which should come before General
        let nav = nav_pos.unwrap();
        let actions = actions_pos.unwrap();
        let general = general_pos.unwrap();

        assert!(nav < actions, "Navigation should come before Actions");
        assert!(actions < general, "Actions should come before General");
        info!("TEST PASS: test_help_overlay_section_ordering");
    }

    #[test]
    fn test_help_overlay_fits_80x24() {
        init_test_logging();
        info!("TEST START: test_help_overlay_fits_80x24");
        let state = TuiState {
            show_help: true,
            ..Default::default()
        };
        // Standard terminal size - should render without panic
        let content = render_to_string(80, 24, |f| render(f, &state));

        // Should still contain the title - full content may be clipped
        assert!(content.contains("Help"), "Help title should be visible");
        // At 80x24, the overlay height is clamped to 20 lines, so not all content
        // may be visible. Just verify the title and at least one section header.
        assert!(
            content.contains("Navigation") || content.contains("RCH Dashboard"),
            "At least the title or first section should be visible"
        );
        info!("TEST PASS: test_help_overlay_fits_80x24");
    }

    #[test]
    fn test_help_overlay_fits_minimal_terminal() {
        init_test_logging();
        info!("TEST START: test_help_overlay_fits_minimal_terminal");
        let state = TuiState {
            show_help: true,
            ..Default::default()
        };
        // Minimal terminal size (40x12) - should not panic
        let content = render_to_string(40, 12, |f| render(f, &state));

        // Should render something
        assert!(!content.is_empty(), "Content should not be empty");
        info!("TEST PASS: test_help_overlay_fits_minimal_terminal");
    }

    #[test]
    fn test_help_overlay_worker_actions_context() {
        init_test_logging();
        info!("TEST START: test_help_overlay_worker_actions_context");
        let state = TuiState {
            show_help: true,
            ..Default::default()
        };
        let content = render_to_string(80, 32, |f| render(f, &state));

        // Verify worker actions mention they're panel-specific
        info!("VERIFY: worker actions should mention Workers panel");
        assert!(
            content.contains("Workers") || content.contains("worker"),
            "Worker actions should mention Workers panel context"
        );
        info!("TEST PASS: test_help_overlay_worker_actions_context");
    }

    #[test]
    fn test_help_overlay_filter_context() {
        init_test_logging();
        info!("TEST START: test_help_overlay_filter_context");
        let state = TuiState {
            show_help: true,
            ..Default::default()
        };
        let content = render_to_string(80, 50, |f| render(f, &state));

        // Verify filter mentions Build History panel
        info!("VERIFY: filter should mention Build History panel");
        assert!(
            content.contains("Build") || content.contains("History"),
            "Filter should mention Build History panel context"
        );
        info!("TEST PASS: test_help_overlay_filter_context");
    }

    #[test]
    fn test_render_filter_input_overlay() {
        init_test_logging();
        info!("TEST START: test_render_filter_input_overlay");
        let state = TuiState {
            filter_mode: true,
            filter: FilterState {
                query: "abc".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let content = render_to_string(80, 24, |f| render(f, &state));
        assert!(content.contains("Search:"));
        assert!(content.contains("/abc"));
        info!("TEST PASS: test_render_filter_input_overlay");
    }

    #[test]
    fn test_render_error_bar() {
        init_test_logging();
        info!("TEST START: test_render_error_bar");
        let state = TuiState {
            error: Some("daemon down".to_string()),
            ..Default::default()
        };
        let content = render_to_string(80, 24, |f| render(f, &state));
        assert!(content.contains("Error:"));
        assert!(content.contains("daemon down"));
        info!("TEST PASS: test_render_error_bar");
    }

    #[test]
    fn test_render_copy_feedback() {
        init_test_logging();
        info!("TEST START: test_render_copy_feedback");
        let state = TuiState {
            last_copied: Some("payload".to_string()),
            ..Default::default()
        };
        let content = render_to_string(80, 24, |f| render(f, &state));
        assert!(content.contains("Copied to clipboard!"));
        info!("TEST PASS: test_render_copy_feedback");
    }

    #[test]
    fn test_render_minimum_size_no_panic() {
        init_test_logging();
        info!("TEST START: test_render_minimum_size_no_panic");
        let state = TuiState::default();
        let result = std::panic::catch_unwind(|| {
            let _ = render_to_string(1, 1, |f| render(f, &state));
        });
        assert!(result.is_ok());
        info!("TEST PASS: test_render_minimum_size_no_panic");
    }

    // ==================== format_duration_ms tests ====================

    #[test]
    fn test_format_duration_ms_milliseconds() {
        init_test_logging();
        info!("TEST START: test_format_duration_ms_milliseconds");
        assert_eq!(format_duration_ms(0), "0ms");
        assert_eq!(format_duration_ms(1), "1ms");
        assert_eq!(format_duration_ms(500), "500ms");
        assert_eq!(format_duration_ms(999), "999ms");
        info!("TEST PASS: test_format_duration_ms_milliseconds");
    }

    #[test]
    fn test_format_duration_ms_seconds() {
        init_test_logging();
        info!("TEST START: test_format_duration_ms_seconds");
        assert_eq!(format_duration_ms(1000), "1.0s");
        assert_eq!(format_duration_ms(1500), "1.5s");
        assert_eq!(format_duration_ms(30000), "30.0s");
        assert_eq!(format_duration_ms(59999), "60.0s");
        info!("TEST PASS: test_format_duration_ms_seconds");
    }

    #[test]
    fn test_format_duration_ms_minutes() {
        init_test_logging();
        info!("TEST START: test_format_duration_ms_minutes");
        assert_eq!(format_duration_ms(60000), "1.0m");
        assert_eq!(format_duration_ms(90000), "1.5m");
        assert_eq!(format_duration_ms(300000), "5.0m");
        info!("TEST PASS: test_format_duration_ms_minutes");
    }

    // ==================== Color scheme tests ====================

    #[test]
    fn test_high_contrast_mode_colors() {
        init_test_logging();
        info!("TEST START: test_high_contrast_mode_colors");
        let high_contrast = get_colors(true, ColorBlindMode::None);
        assert_eq!(high_contrast.fg, C_WHITE);
        assert_eq!(high_contrast.bg, C_BLACK);
        assert_eq!(high_contrast.highlight, C_YELLOW);
        assert_eq!(high_contrast.success, C_LIGHT_GREEN);
        assert_eq!(high_contrast.error, C_LIGHT_RED);
        assert_eq!(high_contrast.selected_bg, C_WHITE);
        assert_eq!(high_contrast.selected_fg, C_BLACK);
        info!("TEST PASS: test_high_contrast_mode_colors");
    }

    #[test]
    fn test_color_blind_protanopia_same_as_deuteranopia() {
        init_test_logging();
        info!("TEST START: test_color_blind_protanopia_same_as_deuteranopia");
        let proto = get_colors(false, ColorBlindMode::Protanopia);
        let deuter = get_colors(false, ColorBlindMode::Deuteranopia);
        // Protanopia and Deuteranopia use the same palette
        assert_eq!(proto.highlight, deuter.highlight);
        assert_eq!(proto.success, deuter.success);
        assert_eq!(proto.error, deuter.error);
        assert_eq!(proto.highlight, C_LIGHT_CYAN);
        assert_eq!(proto.error, C_LIGHT_MAGENTA);
        info!("TEST PASS: test_color_blind_protanopia_same_as_deuteranopia");
    }

    #[test]
    fn test_color_blind_tritanopia_distinct_palette() {
        init_test_logging();
        info!("TEST START: test_color_blind_tritanopia_distinct_palette");
        let tritan = get_colors(false, ColorBlindMode::Tritanopia);
        let normal = get_colors(false, ColorBlindMode::None);
        // Tritanopia uses different highlight
        assert_eq!(tritan.highlight, C_LIGHT_MAGENTA);
        assert_ne!(tritan.highlight, normal.highlight);
        assert_eq!(tritan.warning, C_LIGHT_RED);
        info!("TEST PASS: test_color_blind_tritanopia_distinct_palette");
    }

    #[test]
    fn test_normal_mode_colors() {
        init_test_logging();
        info!("TEST START: test_normal_mode_colors");
        let normal = get_colors(false, ColorBlindMode::None);
        assert_eq!(normal.fg, C_WHITE);
        assert_eq!(normal.bg, C_RESET);
        assert_eq!(normal.highlight, C_CYAN);
        assert_eq!(normal.success, C_GREEN);
        assert_eq!(normal.warning, C_YELLOW);
        assert_eq!(normal.error, C_RED);
        assert_eq!(normal.info, C_BLUE);
        info!("TEST PASS: test_normal_mode_colors");
    }

    // ==================== Worker status rendering tests ====================

    #[test]
    fn test_render_worker_all_status_icons() {
        init_test_logging();
        info!("TEST START: test_render_worker_all_status_icons");
        let state = TuiState {
            selected_panel: Panel::Workers,
            workers: vec![
                sample_worker("healthy-w", WorkerStatus::Healthy, CircuitState::Closed),
                sample_worker("degraded-w", WorkerStatus::Degraded, CircuitState::Closed),
                sample_worker(
                    "unreachable-w",
                    WorkerStatus::Unreachable,
                    CircuitState::Closed,
                ),
                sample_worker("draining-w", WorkerStatus::Draining, CircuitState::Closed),
                sample_worker("bench", WorkerStatus::PinnedOnly, CircuitState::Closed),
            ],
            ..Default::default()
        };
        let content = render_to_string(60, 12, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_workers_panel(f, Rect::new(0, 0, 60, 12), &state, &colors);
        });
        // Verify all workers are shown
        assert!(content.contains("healthy-w"));
        assert!(content.contains("degraded-w"));
        assert!(content.contains("unreachable-w"));
        assert!(content.contains("draining-w"));
        assert!(
            content
                .lines()
                .any(|line| line.contains("bench") && line.contains("pinned only"))
        );
        info!("TEST PASS: test_render_worker_all_status_icons");
    }

    #[test]
    fn test_render_worker_circuit_state_icons() {
        init_test_logging();
        info!("TEST START: test_render_worker_circuit_state_icons");
        let state = TuiState {
            selected_panel: Panel::Workers,
            workers: vec![
                sample_worker("closed-w", WorkerStatus::Healthy, CircuitState::Closed),
                sample_worker("half-w", WorkerStatus::Healthy, CircuitState::HalfOpen),
                sample_worker("open-w", WorkerStatus::Healthy, CircuitState::Open),
            ],
            ..Default::default()
        };
        let content = render_to_string(60, 10, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_workers_panel(f, Rect::new(0, 0, 60, 10), &state, &colors);
        });
        // Check workers are rendered
        assert!(content.contains("half-w"));
        assert!(content.contains("open-w"));
        // Verify unicode symbols are used (not emoji) for terminal compatibility
        // HalfOpen uses ↻ (recycling), Open uses ● (filled circle)
        assert!(
            content.contains("↻") || content.contains("●"),
            "Circuit icons should use unicode symbols for terminal compatibility"
        );
        info!("TEST PASS: test_render_worker_circuit_state_icons");
    }

    #[test]
    fn test_circuit_icons_no_emoji() {
        init_test_logging();
        info!("TEST START: test_circuit_icons_no_emoji");
        let state = TuiState {
            selected_panel: Panel::Workers,
            workers: vec![
                sample_worker("w1", WorkerStatus::Healthy, CircuitState::Closed),
                sample_worker("w2", WorkerStatus::Healthy, CircuitState::HalfOpen),
                sample_worker("w3", WorkerStatus::Healthy, CircuitState::Open),
            ],
            ..Default::default()
        };
        let content = render_to_string(80, 24, |f| render(f, &state));
        // Emoji that should NOT be present
        assert!(
            !content.contains("🔴"),
            "Should not contain red circle emoji"
        );
        assert!(
            !content.contains("⚡"),
            "Should not contain lightning emoji"
        );
        assert!(
            !content.contains("🟢"),
            "Should not contain green circle emoji"
        );
        assert!(
            !content.contains("🟡"),
            "Should not contain yellow circle emoji"
        );
        info!("TEST PASS: test_circuit_icons_no_emoji");
    }

    #[test]
    fn test_status_icons_terminal_compatible() {
        init_test_logging();
        info!("TEST START: test_status_icons_terminal_compatible");
        // Verify the unicode symbols used are widely supported
        // These are from the Box Drawing and Geometric Shapes unicode blocks
        // which have very good terminal font support
        let symbols = ["✓", "✗", "●", "↻", "◐", "○"];
        for sym in symbols {
            assert!(
                sym.chars().all(|c| (c as u32) < 0x10000),
                "Symbol {} should be in BMP for terminal compatibility",
                sym
            );
        }
        info!("TEST PASS: test_status_icons_terminal_compatible");
    }

    #[test]
    fn test_render_workers_slot_display() {
        init_test_logging();
        info!("TEST START: test_render_workers_slot_display");
        let mut worker = sample_worker("slot-w", WorkerStatus::Healthy, CircuitState::Closed);
        worker.used_slots = 5;
        worker.total_slots = 10;
        let state = TuiState {
            selected_panel: Panel::Workers,
            workers: vec![worker],
            ..Default::default()
        };
        let content = render_to_string(60, 6, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_workers_panel(f, Rect::new(0, 0, 60, 6), &state, &colors);
        });
        assert!(content.contains("(5/10)"));
        info!("TEST PASS: test_render_workers_slot_display");
    }

    // ==================== Build status rendering tests ====================

    #[test]
    fn test_render_all_build_statuses() {
        init_test_logging();
        info!("TEST START: test_render_all_build_statuses");
        let builds = vec![
            ActiveBuild {
                id: "b1".to_string(),
                command: "pending cmd".to_string(),
                worker: None,
                started_at: Utc::now(),
                progress: None,
                status: BuildStatus::Pending,
            },
            ActiveBuild {
                id: "b2".to_string(),
                command: "syncing cmd".to_string(),
                worker: Some("w1".to_string()),
                started_at: Utc::now(),
                progress: None,
                status: BuildStatus::Syncing,
            },
            ActiveBuild {
                id: "b3".to_string(),
                command: "compiling cmd".to_string(),
                worker: Some("w1".to_string()),
                started_at: Utc::now(),
                progress: Some(BuildProgress {
                    phase: "compiling".to_string(),
                    percent: Some(50),
                    current_file: None,
                }),
                status: BuildStatus::Compiling,
            },
            ActiveBuild {
                id: "b4".to_string(),
                command: "downloading cmd".to_string(),
                worker: Some("w1".to_string()),
                started_at: Utc::now(),
                progress: None,
                status: BuildStatus::Downloading,
            },
        ];
        let state = TuiState {
            selected_panel: Panel::ActiveBuilds,
            active_builds: builds,
            ..Default::default()
        };
        let content = render_to_string(80, 12, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_active_builds_panel(f, Rect::new(0, 0, 80, 12), &state, &colors);
        });
        assert!(content.contains("pending cmd"));
        assert!(content.contains("syncing cmd"));
        assert!(content.contains("compiling cmd"));
        assert!(content.contains("downloading cmd"));
        info!("TEST PASS: test_render_all_build_statuses");
    }

    #[test]
    fn test_render_empty_active_builds_shows_none() {
        init_test_logging();
        info!("TEST START: test_render_empty_active_builds_shows_none");
        let state = TuiState {
            selected_panel: Panel::ActiveBuilds,
            active_builds: vec![],
            ..Default::default()
        };
        let content = render_to_string(60, 8, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_active_builds_panel(f, Rect::new(0, 0, 60, 8), &state, &colors);
        });
        assert!(content.contains("Active Builds (none)"));
        info!("TEST PASS: test_render_empty_active_builds_shows_none");
    }

    // ==================== Command truncation tests ====================

    #[test]
    fn test_active_build_command_truncation() {
        init_test_logging();
        info!("TEST START: test_active_build_command_truncation");
        let long_command = "cargo build --release --features=abc,def,ghi,jkl,mno,pqr";
        let build = ActiveBuild {
            id: "b1".to_string(),
            command: long_command.to_string(),
            worker: Some("w1".to_string()),
            started_at: Utc::now(),
            progress: None,
            status: BuildStatus::Compiling,
        };
        let state = TuiState {
            selected_panel: Panel::ActiveBuilds,
            active_builds: vec![build],
            ..Default::default()
        };
        let content = render_to_string(80, 6, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_active_builds_panel(f, Rect::new(0, 0, 80, 6), &state, &colors);
        });
        // Command should be truncated with "..."
        assert!(content.contains("..."));
        // Full command should not appear
        assert!(!content.contains(long_command));
        info!("TEST PASS: test_active_build_command_truncation");
    }

    #[test]
    fn test_history_command_truncation() {
        init_test_logging();
        info!("TEST START: test_history_command_truncation");
        let long_command = "cargo build --release --features=abc,def,ghi,jkl";
        let mut state = TuiState {
            selected_panel: Panel::BuildHistory,
            ..Default::default()
        };
        state
            .build_history
            .push_back(crate::tui::state::HistoricalBuild {
                id: "h1".to_string(),
                command: long_command.to_string(),
                worker: Some("w1".to_string()),
                started_at: Utc::now(),
                completed_at: Utc::now(),
                duration_ms: 1200,
                success: true,
                exit_code: Some(0),
            });
        let content = render_to_string(80, 8, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_build_history_panel(f, Rect::new(0, 0, 80, 8), &state, &colors);
        });
        // Command should be truncated with "..."
        assert!(content.contains("..."));
        info!("TEST PASS: test_history_command_truncation");
    }

    // ==================== Header rendering tests ====================

    #[test]
    fn test_render_header_all_daemon_statuses() {
        init_test_logging();
        info!("TEST START: test_render_header_all_daemon_statuses");
        use crate::tui::state::Status;

        for (status, expected_text) in [
            (Status::Running, "Running"),
            (Status::Stopped, "Stopped"),
            (Status::Error, "Error"),
            (Status::Unknown, "Unknown"),
        ] {
            let mut state = TuiState::default();
            state.daemon.status = status;
            let content = render_to_string(80, 5, |f| {
                let colors = get_colors(false, ColorBlindMode::None);
                render_header(f, Rect::new(0, 0, 80, 5), &state, &colors);
            });
            assert!(
                content.contains(expected_text),
                "Expected '{}' in output for status {:?}",
                expected_text,
                status
            );
        }
        info!("TEST PASS: test_render_header_all_daemon_statuses");
    }

    #[test]
    fn last_contact_age_never_treats_no_observation_as_fresh() {
        let now = Utc::now();
        assert_eq!(contact_age(now, None), "unknown");
        for (seconds, label) in [
            (-1, "unknown"),
            (0, "0s"),
            (59, "59s"),
            (60, "1m"),
            (3600, "1h"),
            (172800, "2d"),
        ] {
            assert_eq!(
                contact_age(now, Some(now - chrono::Duration::seconds(seconds))),
                label
            );
        }
    }

    #[test]
    fn test_render_header_shows_counts() {
        init_test_logging();
        info!("TEST START: test_render_header_shows_counts");
        let state = TuiState {
            workers: vec![
                sample_worker("w1", WorkerStatus::Healthy, CircuitState::Closed),
                sample_worker("w2", WorkerStatus::Healthy, CircuitState::Closed),
            ],
            active_builds: vec![sample_active_build("b1", "cmd")],
            ..Default::default()
        };
        let content = render_to_string(80, 5, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_header(f, Rect::new(0, 0, 80, 5), &state, &colors);
        });
        assert!(content.contains("Workers: 2"));
        assert!(content.contains("Builds: 1"));
        info!("TEST PASS: test_render_header_shows_counts");
    }

    // ==================== Footer rendering tests ====================

    #[test]
    fn test_render_footer_normal_mode_hints() {
        init_test_logging();
        info!("TEST START: test_render_footer_normal_mode_hints");
        let state = TuiState::default();
        let content = render_to_string(80, 5, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_footer(f, Rect::new(0, 0, 80, 5), &state, &colors);
        });
        assert!(content.contains("Quit"));
        assert!(content.contains("Navigate"));
        assert!(content.contains("Refresh"));
        assert!(content.contains("Help"));
        info!("TEST PASS: test_render_footer_normal_mode_hints");
    }

    #[test]
    fn test_render_footer_filter_mode_hints() {
        init_test_logging();
        info!("TEST START: test_render_footer_filter_mode_hints");
        let state = TuiState {
            filter_mode: true,
            ..Default::default()
        };
        let content = render_to_string(80, 5, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_footer(f, Rect::new(0, 0, 80, 5), &state, &colors);
        });
        assert!(content.contains("Exit filter"));
        assert!(content.contains("Apply"));
        info!("TEST PASS: test_render_footer_filter_mode_hints");
    }

    #[test]
    fn test_render_footer_log_view_hints() {
        init_test_logging();
        info!("TEST START: test_render_footer_log_view_hints");
        let state = TuiState {
            log_view: Some(LogViewState::default()),
            ..Default::default()
        };
        let content = render_to_string(80, 5, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_footer(f, Rect::new(0, 0, 80, 5), &state, &colors);
        });
        assert!(content.contains("Close events"));
        assert!(content.contains("Scroll"));
        assert!(content.contains("Copy"));
        info!("TEST PASS: test_render_footer_log_view_hints");
    }

    // ==================== Log panel rendering tests ====================

    #[test]
    fn test_render_logs_panel_empty_lines() {
        init_test_logging();
        info!("TEST START: test_render_logs_panel_empty_lines");
        let log_view = LogViewState::default();
        let state = TuiState {
            log_view: Some(log_view),
            selected_panel: Panel::Logs,
            ..Default::default()
        };
        let content = render_to_string(80, 8, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_logs_panel(f, Rect::new(0, 0, 80, 8), &state, &colors);
        });
        assert!(content.contains("Build Events"));
        info!("TEST PASS: test_render_logs_panel_empty_lines");
    }

    #[test]
    fn test_render_logs_panel_auto_scroll_indicator() {
        init_test_logging();
        info!("TEST START: test_render_logs_panel_auto_scroll_indicator");
        let mut log_view = LogViewState::default();
        log_view.auto_scroll = true;
        log_view.lines.push_back("test line".to_string());
        let state = TuiState {
            log_view: Some(log_view),
            selected_panel: Panel::Logs,
            ..Default::default()
        };
        let content = render_to_string(80, 8, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_logs_panel(f, Rect::new(0, 0, 80, 8), &state, &colors);
        });
        assert!(content.contains("[AUTO]"));
        info!("TEST PASS: test_render_logs_panel_auto_scroll_indicator");
    }

    #[test]
    fn test_render_logs_panel_no_scroll_indicator_when_disabled() {
        init_test_logging();
        info!("TEST START: test_render_logs_panel_no_scroll_indicator_when_disabled");
        let mut log_view = LogViewState::default();
        log_view.auto_scroll = false;
        log_view.lines.push_back("test line".to_string());
        let state = TuiState {
            log_view: Some(log_view),
            selected_panel: Panel::Logs,
            ..Default::default()
        };
        let content = render_to_string(80, 8, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_logs_panel(f, Rect::new(0, 0, 80, 8), &state, &colors);
        });
        assert!(!content.contains("[AUTO]"));
        info!("TEST PASS: test_render_logs_panel_no_scroll_indicator_when_disabled");
    }

    // ==================== Rendering at different widths ====================

    #[test]
    fn test_render_at_narrow_width() {
        init_test_logging();
        info!("TEST START: test_render_at_narrow_width");
        let state = TuiState {
            workers: vec![sample_worker(
                "w1",
                WorkerStatus::Healthy,
                CircuitState::Closed,
            )],
            active_builds: vec![sample_active_build("b1", "cargo build")],
            ..Default::default()
        };
        // Test at 40 columns (narrow terminal)
        let result = std::panic::catch_unwind(|| {
            let _ = render_to_string(40, 20, |f| render(f, &state));
        });
        assert!(result.is_ok());
        info!("TEST PASS: test_render_at_narrow_width");
    }

    #[test]
    fn test_render_at_wide_width() {
        init_test_logging();
        info!("TEST START: test_render_at_wide_width");
        let state = TuiState {
            workers: vec![sample_worker(
                "w1",
                WorkerStatus::Healthy,
                CircuitState::Closed,
            )],
            active_builds: vec![sample_active_build("b1", "cargo build")],
            ..Default::default()
        };
        // Test at 200 columns (wide terminal)
        let result = std::panic::catch_unwind(|| {
            let _ = render_to_string(200, 50, |f| render(f, &state));
        });
        assert!(result.is_ok());
        info!("TEST PASS: test_render_at_wide_width");
    }

    #[test]
    fn test_render_at_short_height() {
        init_test_logging();
        info!("TEST START: test_render_at_short_height");
        let state = TuiState::default();
        // Test at 5 rows (very short terminal)
        let result = std::panic::catch_unwind(|| {
            let _ = render_to_string(80, 5, |f| render(f, &state));
        });
        assert!(result.is_ok());
        info!("TEST PASS: test_render_at_short_height");
    }

    // ==================== Main content rendering tests ====================

    #[test]
    fn test_render_main_content_shows_log_view_fullscreen() {
        init_test_logging();
        info!("TEST START: test_render_main_content_shows_log_view_fullscreen");
        let mut log_view = LogViewState::default();
        log_view.build_id = "test-build-123".to_string();
        log_view.lines.push_back("Compiling test...".to_string());
        let state = TuiState {
            log_view: Some(log_view),
            selected_panel: Panel::Logs,
            ..Default::default()
        };
        let content = render_to_string(80, 20, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_main_content(f, Rect::new(0, 0, 80, 20), &state, &colors);
        });
        // Log view should be rendered, not the workers/builds panels
        assert!(content.contains("test-build-123"));
        assert!(content.contains("Compiling test"));
        info!("TEST PASS: test_render_main_content_shows_log_view_fullscreen");
    }

    #[test]
    fn test_render_main_content_normal_layout() {
        init_test_logging();
        info!("TEST START: test_render_main_content_normal_layout");
        let state = TuiState {
            workers: vec![sample_worker(
                "main-worker",
                WorkerStatus::Healthy,
                CircuitState::Closed,
            )],
            ..Default::default()
        };
        let content = render_to_string(100, 30, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_main_content(f, Rect::new(0, 0, 100, 30), &state, &colors);
        });
        // Workers panel should be visible
        assert!(content.contains("main-worker"));
        assert!(content.contains("Workers"));
        info!("TEST PASS: test_render_main_content_normal_layout");
    }

    // ==================== Selection highlighting tests ====================

    #[test]
    fn test_selection_highlight_in_workers_panel() {
        init_test_logging();
        info!("TEST START: test_selection_highlight_in_workers_panel");
        let state = TuiState {
            selected_panel: Panel::Workers,
            selected_index: 1,
            workers: vec![
                sample_worker("unselected", WorkerStatus::Healthy, CircuitState::Closed),
                sample_worker("selected", WorkerStatus::Healthy, CircuitState::Closed),
            ],
            ..Default::default()
        };
        let content = render_to_string(60, 10, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_workers_panel(f, Rect::new(0, 0, 60, 10), &state, &colors);
        });
        // Both workers should be visible
        assert!(content.contains("unselected"));
        assert!(content.contains("selected"));
        info!("TEST PASS: test_selection_highlight_in_workers_panel");
    }

    // ==================== History panel tests ====================

    #[test]
    fn test_history_success_and_failure_icons() {
        init_test_logging();
        info!("TEST START: test_history_success_and_failure_icons");
        let mut state = TuiState {
            selected_panel: Panel::BuildHistory,
            ..Default::default()
        };
        state
            .build_history
            .push_back(crate::tui::state::HistoricalBuild {
                id: "h1".to_string(),
                command: "success cmd".to_string(),
                worker: Some("w1".to_string()),
                started_at: Utc::now(),
                completed_at: Utc::now(),
                duration_ms: 1200,
                success: true,
                exit_code: Some(0),
            });
        state
            .build_history
            .push_back(crate::tui::state::HistoricalBuild {
                id: "h2".to_string(),
                command: "failed cmd".to_string(),
                worker: Some("w1".to_string()),
                started_at: Utc::now(),
                completed_at: Utc::now(),
                duration_ms: 500,
                success: false,
                exit_code: Some(1),
            });
        let content = render_to_string(80, 10, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_build_history_panel(f, Rect::new(0, 0, 80, 10), &state, &colors);
        });
        assert!(content.contains("success cmd"));
        assert!(content.contains("failed cmd"));
        info!("TEST PASS: test_history_success_and_failure_icons");
    }

    #[test]
    fn test_history_local_worker_display() {
        init_test_logging();
        info!("TEST START: test_history_local_worker_display");
        let mut state = TuiState {
            selected_panel: Panel::BuildHistory,
            ..Default::default()
        };
        state
            .build_history
            .push_back(crate::tui::state::HistoricalBuild {
                id: "h1".to_string(),
                command: "local build".to_string(),
                worker: None, // Local build, no worker assigned
                started_at: Utc::now(),
                completed_at: Utc::now(),
                duration_ms: 1200,
                success: true,
                exit_code: Some(0),
            });
        let content = render_to_string(80, 8, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_build_history_panel(f, Rect::new(0, 0, 80, 8), &state, &colors);
        });
        // Should show "local" for builds without a worker
        assert!(content.contains("local"));
        info!("TEST PASS: test_history_local_worker_display");
    }

    // ==================== Progress display tests ====================

    #[test]
    fn test_active_build_progress_percent_display() {
        init_test_logging();
        info!("TEST START: test_active_build_progress_percent_display");
        let build = ActiveBuild {
            id: "b1".to_string(),
            command: "cargo build".to_string(),
            worker: Some("w1".to_string()),
            started_at: Utc::now(),
            progress: Some(BuildProgress {
                phase: "compiling".to_string(),
                percent: Some(75),
                current_file: None,
            }),
            status: BuildStatus::Compiling,
        };
        let state = TuiState {
            selected_panel: Panel::ActiveBuilds,
            active_builds: vec![build],
            ..Default::default()
        };
        let content = render_to_string(80, 8, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_active_builds_panel(f, Rect::new(0, 0, 80, 8), &state, &colors);
        });
        assert!(content.contains("75%"));
        info!("TEST PASS: test_active_build_progress_percent_display");
    }

    #[test]
    fn test_active_build_no_progress() {
        init_test_logging();
        info!("TEST START: test_active_build_no_progress");
        let build = ActiveBuild {
            id: "b1".to_string(),
            command: "cargo build".to_string(),
            worker: Some("w1".to_string()),
            started_at: Utc::now(),
            progress: None,
            status: BuildStatus::Pending,
        };
        let state = TuiState {
            selected_panel: Panel::ActiveBuilds,
            active_builds: vec![build],
            ..Default::default()
        };
        // Should not panic with None progress
        let result = std::panic::catch_unwind(|| {
            let _ = render_to_string(80, 8, |f| {
                let colors = get_colors(false, ColorBlindMode::None);
                render_active_builds_panel(f, Rect::new(0, 0, 80, 8), &state, &colors);
            });
        });
        assert!(result.is_ok());
        info!("TEST PASS: test_active_build_no_progress");
    }

    #[test]
    fn test_truncate_command_short() {
        // Short commands should not be truncated
        assert_eq!(truncate_command("cargo build", 40), "cargo build");
    }

    #[test]
    fn test_truncate_command_preserves_release() {
        let cmd = "cargo build --target x86_64-unknown-linux-gnu --release";
        let result = truncate_command(cmd, 40);
        assert!(result.len() <= 40);
        assert!(
            result.contains("--release"),
            "Should preserve --release: {result}"
        );
    }

    #[test]
    fn test_truncate_command_preserves_package() {
        let cmd = "cargo test --target x86_64-unknown-linux-gnu -p my-pkg";
        let result = truncate_command(cmd, 35);
        assert!(result.len() <= 35);
        // Should try to preserve -p package
        assert!(
            result.contains("-p my-pkg") || result.ends_with("..."),
            "Result: {result}"
        );
    }

    #[test]
    fn test_truncate_command_fallback() {
        // When no important suffix, just truncate with ellipsis
        let cmd = "cargo build --target x86_64-unknown-linux-gnu --features full";
        let result = truncate_command(cmd, 30);
        assert!(result.len() <= 30);
        assert!(result.ends_with("..."));
    }

    // ==================== StatusIndicator integration tests ====================

    #[test]
    fn test_indicator_color_maps_all_variants() {
        init_test_logging();
        info!("TEST START: test_indicator_color_maps_all_variants");
        let colors = get_colors(false, ColorBlindMode::None);
        assert_eq!(
            indicator_color(StatusIndicator::Success, &colors),
            colors.success
        );
        assert_eq!(
            indicator_color(StatusIndicator::Error, &colors),
            colors.error
        );
        assert_eq!(
            indicator_color(StatusIndicator::Warning, &colors),
            colors.warning
        );
        assert_eq!(indicator_color(StatusIndicator::Info, &colors), colors.info);
        assert_eq!(
            indicator_color(StatusIndicator::Pending, &colors),
            colors.muted
        );
        assert_eq!(
            indicator_color(StatusIndicator::InProgress, &colors),
            colors.info
        );
        assert_eq!(
            indicator_color(StatusIndicator::Disabled, &colors),
            colors.muted
        );
        info!("TEST PASS: test_indicator_color_maps_all_variants");
    }

    #[test]
    fn test_indicator_color_respects_color_blind_mode() {
        init_test_logging();
        info!("TEST START: test_indicator_color_respects_color_blind_mode");
        let normal = get_colors(false, ColorBlindMode::None);
        let deuter = get_colors(false, ColorBlindMode::Deuteranopia);
        // Color blind mode should change success color (green -> cyan)
        assert_ne!(
            indicator_color(StatusIndicator::Success, &normal),
            indicator_color(StatusIndicator::Success, &deuter),
        );
        info!("TEST PASS: test_indicator_color_respects_color_blind_mode");
    }

    #[test]
    fn test_indicator_color_respects_high_contrast() {
        init_test_logging();
        info!("TEST START: test_indicator_color_respects_high_contrast");
        let normal = get_colors(false, ColorBlindMode::None);
        let high = get_colors(true, ColorBlindMode::None);
        // High contrast should use LightGreen for success instead of Green
        assert_ne!(
            indicator_color(StatusIndicator::Success, &normal),
            indicator_color(StatusIndicator::Success, &high),
        );
        info!("TEST PASS: test_indicator_color_respects_high_contrast");
    }

    #[test]
    fn test_symbols_match_status_indicator() {
        init_test_logging();
        info!("TEST START: test_symbols_match_status_indicator");
        // Verify TUI uses the same SYMBOLS source as StatusIndicator
        assert_eq!(SYMBOLS.success, StatusIndicator::Success.symbol(&SYMBOLS));
        assert_eq!(SYMBOLS.failure, StatusIndicator::Error.symbol(&SYMBOLS));
        assert_eq!(SYMBOLS.warning, StatusIndicator::Warning.symbol(&SYMBOLS));
        assert_eq!(
            SYMBOLS.bullet_filled,
            StatusIndicator::Info.symbol(&SYMBOLS)
        );
        assert_eq!(
            SYMBOLS.bullet_empty,
            StatusIndicator::Pending.symbol(&SYMBOLS)
        );
        assert_eq!(
            SYMBOLS.bullet_half,
            StatusIndicator::InProgress.symbol(&SYMBOLS)
        );
        assert_eq!(SYMBOLS.disabled, StatusIndicator::Disabled.symbol(&SYMBOLS));
        info!("TEST PASS: test_symbols_match_status_indicator");
    }

    #[test]
    fn test_build_history_uses_status_indicator_symbols() {
        init_test_logging();
        info!("TEST START: test_build_history_uses_status_indicator_symbols");
        let mut state = TuiState {
            selected_panel: Panel::BuildHistory,
            ..Default::default()
        };
        state
            .build_history
            .push_back(crate::tui::state::HistoricalBuild {
                id: "b1".to_string(),
                command: "cargo build".to_string(),
                worker: Some("w1".to_string()),
                started_at: Utc::now(),
                completed_at: Utc::now(),
                duration_ms: 1000,
                success: true,
                exit_code: Some(0),
            });
        state
            .build_history
            .push_back(crate::tui::state::HistoricalBuild {
                id: "b2".to_string(),
                command: "cargo test".to_string(),
                worker: Some("w1".to_string()),
                started_at: Utc::now(),
                completed_at: Utc::now(),
                duration_ms: 2000,
                success: false,
                exit_code: Some(1),
            });
        let content = render_to_string(80, 12, |f| {
            let colors = get_colors(false, ColorBlindMode::None);
            render_build_history_panel(f, Rect::new(0, 0, 80, 12), &state, &colors);
        });
        // Verify StatusIndicator symbols are used
        assert!(
            content.contains(StatusIndicator::Success.symbol(&SYMBOLS)),
            "Success builds should use StatusIndicator success symbol"
        );
        assert!(
            content.contains(StatusIndicator::Error.symbol(&SYMBOLS)),
            "Failed builds should use StatusIndicator error symbol"
        );
        info!("TEST PASS: test_build_history_uses_status_indicator_symbols");
    }

    // ==================== Confirm dialog rendering tests ====================

    #[test]
    fn test_confirm_dialog_renders() {
        init_test_logging();
        info!("TEST START: test_confirm_dialog_renders");
        use crate::tui::state::{ConfirmAction, ConfirmDialog};
        let state = TuiState {
            confirm_dialog: Some(ConfirmDialog {
                title: "Drain worker 'css'?".into(),
                message: "This will stop routing new\njobs to this worker.".into(),
                action: ConfirmAction::DrainWorker("css".into()),
            }),
            ..Default::default()
        };
        let content = render_to_string(80, 24, |f| render(f, &state));
        assert!(
            content.contains("Drain worker"),
            "Dialog title must be visible"
        );
        assert!(
            content.contains("stop routing"),
            "Dialog message must be visible"
        );
        assert!(content.contains("Y"), "Yes option must be visible");
        assert!(content.contains("N"), "No option must be visible");
        info!("TEST PASS: test_confirm_dialog_renders");
    }

    #[test]
    fn test_confirm_dialog_drain_all_renders() {
        init_test_logging();
        info!("TEST START: test_confirm_dialog_drain_all_renders");
        use crate::tui::state::{ConfirmAction, ConfirmDialog};
        let state = TuiState {
            confirm_dialog: Some(ConfirmDialog {
                title: "Drain ALL workers?".into(),
                message: "This will stop routing new\njobs to every worker.".into(),
                action: ConfirmAction::DrainAllWorkers,
            }),
            ..Default::default()
        };
        let content = render_to_string(80, 24, |f| render(f, &state));
        assert!(
            content.contains("Drain ALL"),
            "Dialog title must be visible"
        );
        info!("TEST PASS: test_confirm_dialog_drain_all_renders");
    }

    #[test]
    fn test_help_overlay_documents_worker_actions() {
        init_test_logging();
        let state = TuiState {
            show_help: true,
            ..Default::default()
        };
        let content = render_to_string(80, 50, |f| render(f, &state));
        assert!(
            content.contains("Worker Actions"),
            "Worker Actions section must exist"
        );
        assert!(
            content.contains("Drain ALL"),
            "Drain ALL shortcut must be documented"
        );
        assert!(
            content.contains("Enable ALL"),
            "Enable ALL shortcut must be documented"
        );
    }

    #[test]
    fn test_help_overlay_documents_build_actions() {
        init_test_logging();
        let state = TuiState {
            show_help: true,
            ..Default::default()
        };
        let content = render_to_string(80, 50, |f| render(f, &state));
        assert!(
            content.contains("Build Actions"),
            "Build Actions section must exist"
        );
        assert!(
            content.contains("Cancel selected"),
            "Cancel build shortcut must be documented"
        );
        assert!(
            content.contains("Force kill"),
            "Force kill shortcut must be documented"
        );
    }

    // -----------------------------------------------------------------------
    // Remediation overlay snapshot tests
    // (bd-session-history-remediation-ocv9i.14.4)
    //
    // Cover the seven mandated dashboard render states: healthy, degraded,
    // no admissible workers, proof queued, disk pressure, stale telemetry, and
    // auto-rejoin pending — plus the data-unavailable case.
    // -----------------------------------------------------------------------

    use crate::tui::test_data;

    fn remediation_state(view: rch_common::remediation_view::RemediationView) -> TuiState {
        let mut state = TuiState::new();
        state.show_remediation = true;
        state.remediation = Some(view);
        state
    }

    fn render_remediation(state: &TuiState) -> String {
        render_to_string(90, 60, |f| render(f, state))
    }

    #[test]
    fn test_remediation_overlay_healthy() {
        init_test_logging();
        let state = remediation_state(test_data::mock_remediation_view_healthy());
        let content = render_remediation(&state);
        assert!(content.contains("Remediation"), "overlay title present");
        assert!(content.contains("Overall posture"), "posture line present");
        assert!(
            content.contains("Desired Fleet"),
            "desired fleet band present"
        );
        assert!(
            content.contains("Live Eligibility"),
            "eligibility band present"
        );
        assert!(
            content.contains("Admissible Workers"),
            "admissible band present"
        );
        assert!(content.contains("Proof Queue"), "proof band present");
        assert!(
            content.contains("Telemetry Freshness"),
            "telemetry band present"
        );
        assert!(
            !content.contains("[ACTION]"),
            "a healthy fleet needs no operator action"
        );
    }

    #[test]
    fn test_remediation_overlay_degraded() {
        init_test_logging();
        let state = remediation_state(test_data::mock_remediation_view_degraded());
        let content = render_remediation(&state);
        assert!(
            content.contains("[HEALING]"),
            "degraded fleet is self-healing"
        );
        assert!(
            content.contains("bypassed"),
            "bypass is surfaced in the eligibility band"
        );
    }

    #[test]
    fn test_remediation_overlay_no_admissible_workers() {
        init_test_logging();
        let state = remediation_state(test_data::mock_remediation_view_no_admissible());
        let content = render_remediation(&state);
        assert!(
            content.contains("[ACTION]"),
            "no admissible workers requires operator action"
        );
        assert!(content.contains("Admissible Workers"));
    }

    #[test]
    fn test_remediation_overlay_proof_queued() {
        init_test_logging();
        let state = remediation_state(test_data::mock_remediation_view_proof_queued());
        let content = render_remediation(&state);
        assert!(content.contains("Proof Queue"));
        assert!(
            content.contains("[HEALING]"),
            "an active proof queue is self-healing"
        );
    }

    #[test]
    fn test_remediation_overlay_disk_pressure() {
        init_test_logging();
        let state = remediation_state(test_data::mock_remediation_view_disk_pressure());
        let content = render_remediation(&state);
        assert!(content.contains("Disk Pressure"));
        assert!(
            content.contains("[ACTION]"),
            "critical disk pressure without reclaim requires operator action"
        );
    }

    #[test]
    fn test_remediation_overlay_stale_telemetry() {
        init_test_logging();
        let state = remediation_state(test_data::mock_remediation_view_stale_telemetry());
        let content = render_remediation(&state);
        assert!(content.contains("Telemetry Freshness"));
        assert!(
            content.contains("[HEALING]"),
            "stale telemetry self-corrects"
        );
    }

    #[test]
    fn test_remediation_overlay_auto_rejoin_pending() {
        init_test_logging();
        let state = remediation_state(test_data::mock_remediation_view_auto_rejoin_pending());
        let content = render_remediation(&state);
        assert!(content.contains("[HEALING]"), "auto-rejoin is self-healing");
        assert!(
            content.contains("canary") || content.contains("bypassed"),
            "auto-rejoin state is surfaced"
        );
    }

    #[test]
    fn test_remediation_overlay_unavailable_when_none() {
        init_test_logging();
        let mut state = TuiState::new();
        state.show_remediation = true;
        state.remediation = None;
        let content = render_remediation(&state);
        assert!(
            content.contains("Remediation view unavailable"),
            "absent snapshot renders an explicit unavailable message"
        );
    }

    #[test]
    fn test_remediation_overlay_hidden_when_toggled_off() {
        init_test_logging();
        let mut state = TuiState::new();
        state.show_remediation = false;
        state.remediation = Some(test_data::mock_remediation_view_healthy());
        let content = render_remediation(&state);
        assert!(
            !content.contains("Overall posture"),
            "overlay must not render when toggled off"
        );
    }

    #[test]
    fn test_detail_modal_renders_worker_and_build_history_details() {
        use crate::tui::state::{HistoricalBuild, HistoricalBuildDetailInfo, WorkerDetailInfo};

        let mut state = TuiState::new();
        state.workers.push(sample_worker(
            "hz4",
            WorkerStatus::Healthy,
            CircuitState::Closed,
        ));
        state.worker_details.insert(
            "hz4".to_string(),
            WorkerDetailInfo {
                user: "ubuntu".to_string(),
                speed_score: 88.5,
                pressure_state: Some("healthy".to_string()),
                pressure_disk_free_gb: Some(90.0),
                pressure_disk_total_gb: Some(200.0),
                failure_history: vec![true, true, false],
                ..Default::default()
            },
        );
        state.detail_modal = Some(DetailModal::Worker("hz4".to_string()));
        let worker_view = render_to_string(90, 30, |f| render(f, &state));
        assert!(worker_view.contains("Worker Details"), "{worker_view}");
        assert!(
            worker_view.contains("Disk pressure: healthy"),
            "{worker_view}"
        );
        assert!(worker_view.contains("Speed score: 88.5"), "{worker_view}");

        let detail = state.worker_details.get_mut("hz4").unwrap();
        detail.pressure_state = Some("critical".into());
        detail.pressure_build_disk_free_gb = Some(25.0);
        detail.pressure_build_disk_total_gb = Some(50.0);
        detail.pressure_mounts_v1 = serde_json::from_value(serde_json::json!({
            "trigger":{"mount_point":"/tmp","fs_type":"tmpfs"},
            "tightest":{"mount_point":"/data"},
            "build":{"mount_point":"/scratch"}
        }))
        .unwrap();
        let view = render_to_string(90, 30, |f| render(f, &state));
        assert!(
            view.contains("Disk pressure: critical on \"/tmp\" (tmpfs)"),
            "{view}"
        );
        assert!(view.contains("90.0/200.0 GB free on \"/data\""), "{view}");
        assert!(view.contains("25.0/50.0 GB free on \"/scratch\""), "{view}");

        state.build_history.push_back(HistoricalBuild {
            id: "b-77".to_string(),
            command: "cargo test --workspace".to_string(),
            worker: Some("hz4".to_string()),
            started_at: Utc::now(),
            completed_at: Utc::now(),
            duration_ms: 2500,
            success: true,
            exit_code: Some(0),
        });
        state.build_details.insert(
            "b-77".to_string(),
            HistoricalBuildDetailInfo {
                project_id: "rch".to_string(),
                location: "remote".to_string(),
                bytes_transferred: Some(1_048_576),
                timing: None,
                cancellation: None,
            },
        );
        state.detail_modal = Some(DetailModal::HistoricalBuild("b-77".to_string()));
        let build_view = render_to_string(90, 30, |f| render(f, &state));
        assert!(build_view.contains("Build Details"), "{build_view}");
        assert!(
            build_view.contains("cargo test --workspace"),
            "{build_view}"
        );
        assert!(build_view.contains("1.0 MiB"), "{build_view}");
        assert!(!build_view.contains("Before pipeline"), "{build_view}");
        assert!(!build_view.contains("Before sync"), "{build_view}");
        assert!(!build_view.contains("After execution"), "{build_view}");

        let detail = state.build_details.get_mut("b-77").unwrap();
        detail.timing = Some(
            serde_json::from_value(serde_json::json!({
                "classify": 0, "select": 12, "pre_sync": 530, "sync_up": 100,
                "pre_exec": 40, "exec": 1800, "confirm": 27, "sync_down": 30,
                "cleanup": null, "total": 2500
            }))
            .unwrap(),
        );
        let measured = render_to_string(80, 24, |f| render(f, &state));
        for field in [
            "Classify 0ms",
            "Select 12ms",
            "Before sync 530ms",
            "Before exec 40ms",
            "Confirm 27ms",
            "total=2500ms",
        ] {
            assert!(measured.contains(field), "{field}: {measured}");
        }
    }
}
