//! Operator commands for repository convergence visibility and remediation (`bd-vvmd.3.5`).
//!
//! Surfaces:
//! - `rch convergence status [--worker <ID>]` — fleet or per-worker convergence status
//! - `rch convergence dry-run <WORKER>` — strictly read-only preview of scoped candidates
//! - `rch convergence repair <WORKER>` — separately authorized targeted repair + observation refresh
//!
//! Distinct from `rch sync --force` (which invalidates RCH-managed worker caches under
//! `transfer.remote_base`). Older daemons that do not implement `/repo-convergence/*`
//! surface an explicit `unknown` verdict rather than an unexplained healthy state.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};
use clap::Subcommand;
use rch_common::ApiResponse;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::status_types::{
    ConvergenceSummaryFromApi, ConvergenceWorkerViewFromApi, extract_json_body,
};
use crate::ui::context::OutputContext;
use crate::ui::theme::Theme;

use super::send_daemon_command;
#[cfg(unix)]
use super::send_daemon_command_to_socket;

/// Subcommands under `rch convergence`.
#[derive(Subcommand, Debug, Clone)]
pub enum ConvergenceAction {
    /// Show fleet or per-worker repo convergence status
    Status {
        /// Filter to a specific worker ID
        #[arg(long, short = 'w')]
        worker: Option<String>,
    },
    /// Preview what convergence repair would scope and do (strictly read-only, zero writes)
    DryRun {
        /// Target worker ID
        worker: String,
    },
    /// Authorize a targeted, auditable convergence repair and independent observation refresh
    Repair {
        /// Target worker ID
        worker: String,
    },
}

/// JSON/CLI representation of `GET /repo-convergence/status`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ConvergenceStatusOutput {
    pub status: String,
    #[serde(default)]
    pub workers: Vec<ConvergenceWorkerOutput>,
    pub summary: ConvergenceSummaryOutput,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub untracked_workers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remediation: Vec<String>,
}

/// Per-worker view returned by `rch convergence status`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ConvergenceWorkerOutput {
    pub worker_id: String,
    pub drift_state: String,
    #[serde(default)]
    pub drift_confidence: f64,
    #[serde(default)]
    pub required_repos: Vec<String>,
    #[serde(default)]
    pub synced_repos: Vec<String>,
    #[serde(default)]
    pub missing_repos: Vec<String>,
    #[serde(default)]
    pub attempt_budget_remaining: u32,
    #[serde(default)]
    pub time_budget_remaining_ms: u64,
    #[serde(default)]
    pub last_status_check_unix_ms: i64,
    #[serde(default)]
    pub remediation: Vec<String>,
}

/// Aggregate worker counts returned by `rch convergence status`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ConvergenceSummaryOutput {
    pub total_workers: usize,
    pub ready: usize,
    pub drifting: usize,
    pub converging: usize,
    pub failed: usize,
    pub stale: usize,
}

impl From<ConvergenceWorkerViewFromApi> for ConvergenceWorkerOutput {
    fn from(v: ConvergenceWorkerViewFromApi) -> Self {
        Self {
            worker_id: v.worker_id,
            drift_state: v.drift_state,
            drift_confidence: v.drift_confidence,
            required_repos: v.required_repos,
            synced_repos: v.synced_repos,
            missing_repos: v.missing_repos,
            attempt_budget_remaining: v.attempt_budget_remaining,
            time_budget_remaining_ms: v.time_budget_remaining_ms,
            last_status_check_unix_ms: v.last_status_check_unix_ms,
            remediation: v.remediation,
        }
    }
}

impl From<ConvergenceSummaryFromApi> for ConvergenceSummaryOutput {
    fn from(s: ConvergenceSummaryFromApi) -> Self {
        Self {
            total_workers: s.total_workers,
            ready: s.ready,
            drifting: s.drifting,
            converging: s.converging,
            failed: s.failed,
            stale: s.stale,
        }
    }
}

/// JSON/CLI representation of `GET /repo-convergence/dry-run?worker=<ID>`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ConvergenceDryRunOutput {
    pub status: String,
    pub worker_id: String,
    pub current_state: String,
    #[serde(default)]
    pub missing_repos: Vec<String>,
    #[serde(default)]
    pub has_budget: bool,
    #[serde(default)]
    pub attempt_budget_remaining: u32,
    #[serde(default)]
    pub time_budget_remaining_ms: u64,
    #[serde(default)]
    pub would_attempt: bool,
    pub reason: String,
    #[serde(default)]
    pub remediation: Vec<String>,
    #[serde(default)]
    pub scoped_candidate_repos: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected_repos: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bound_closures: Vec<String>,
    #[serde(default)]
    pub adapter_available: bool,
    #[serde(default = "default_true")]
    pub worker_admissible: bool,
    #[serde(default)]
    pub active_build_count: usize,
    #[serde(default = "default_true")]
    pub preview_only: bool,
}

/// JSON/CLI representation of `POST /repo-convergence/repair?worker=<ID>`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ConvergenceRepairOutput {
    pub status: String,
    pub worker_id: String,
    pub action: String,
    pub previous_state: String,
    pub new_state: String,
    pub message: String,
    #[serde(default)]
    pub scoped_repos: Vec<String>,
    #[serde(default)]
    pub refreshed_from_observation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_error: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub audit_id: String,
}

fn default_true() -> bool {
    true
}

/// Extract the HTTP status code from a daemon Unix-socket HTTP response, if present.
fn parse_http_status_code(raw_response: &str) -> Option<u16> {
    let first_line = raw_response.lines().next()?.trim();
    let mut parts = first_line.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

/// Check whether a raw Unix-socket response indicates an older daemon that
/// lacks `/repo-convergence/*`. Older `rchd` builds close unknown Unix-socket
/// routes immediately with a 0-byte EOF rather than writing an HTTP 404 body.
fn is_unsupported_endpoint(raw_response: &str) -> bool {
    raw_response.trim().is_empty()
        || matches!(parse_http_status_code(raw_response), Some(404 | 405 | 501))
}

/// Parse a raw daemon response for `GET /repo-convergence/status`.
pub fn parse_convergence_status_response(raw_response: &str) -> Result<ConvergenceStatusOutput> {
    if is_unsupported_endpoint(raw_response) {
        return Ok(ConvergenceStatusOutput {
            status: "unknown".to_string(),
            workers: vec![],
            summary: ConvergenceSummaryOutput::default(),
            untracked_workers: vec![],
            reason: Some("daemon_endpoint_unavailable".to_string()),
            remediation: vec![
                "Daemon does not expose /repo-convergence/status (older rchd); upgrade or restart rchd."
                    .to_string(),
            ],
        });
    }

    let json = extract_json_body(raw_response)
        .ok_or_else(|| anyhow::anyhow!("Invalid response format from daemon"))?;
    let mut parsed: ConvergenceStatusOutput = serde_json::from_str(json)
        .context("Failed to parse daemon /repo-convergence/status response")?;
    if parsed.summary.total_workers == 0 && parsed.status != "unknown" {
        parsed.status = "unknown".to_string();
    }
    if parsed.status == "unknown" && parsed.remediation.is_empty() {
        parsed.remediation.push(
            "No repo convergence observations recorded yet; run a remote build or inspect 'rch convergence dry-run <worker>'."
                .to_string(),
        );
    }
    Ok(parsed)
}

/// Parse a raw daemon response for `GET /repo-convergence/dry-run?worker=<ID>`.
pub fn parse_convergence_dry_run_response(
    worker_id: &str,
    raw_response: &str,
) -> Result<ConvergenceDryRunOutput> {
    if is_unsupported_endpoint(raw_response) {
        return Ok(ConvergenceDryRunOutput {
            status: "unknown".to_string(),
            worker_id: worker_id.to_string(),
            current_state: "unknown".to_string(),
            missing_repos: vec![],
            has_budget: false,
            attempt_budget_remaining: 0,
            time_budget_remaining_ms: 0,
            would_attempt: false,
            reason: "Daemon does not expose /repo-convergence/dry-run (older rchd); preview unavailable and no changes were made."
                .to_string(),
            remediation: vec![
                "Upgrade or restart rchd to enable repo convergence dry-run previews.".to_string(),
            ],
            scoped_candidate_repos: vec![],
            rejected_repos: vec![],
            bound_closures: vec![],
            adapter_available: false,
            worker_admissible: false,
            active_build_count: 0,
            preview_only: true,
        });
    }

    let json = extract_json_body(raw_response)
        .ok_or_else(|| anyhow::anyhow!("Invalid response format from daemon"))?;
    let mut parsed: ConvergenceDryRunOutput = serde_json::from_str(json)
        .context("Failed to parse daemon /repo-convergence/dry-run response")?;
    parsed.preview_only = true;
    Ok(parsed)
}

/// Parse a raw daemon response for `POST /repo-convergence/repair?worker=<ID>`.
pub fn parse_convergence_repair_response(
    worker_id: &str,
    raw_response: &str,
) -> Result<ConvergenceRepairOutput> {
    if is_unsupported_endpoint(raw_response) {
        return Ok(ConvergenceRepairOutput {
            status: "unknown".to_string(),
            worker_id: worker_id.to_string(),
            action: "unsupported_daemon".to_string(),
            previous_state: "unknown".to_string(),
            new_state: "unknown".to_string(),
            message: "Daemon does not expose /repo-convergence/repair (older rchd); no changes were made."
                .to_string(),
            scoped_repos: vec![],
            refreshed_from_observation: false,
            probe_error: Some("daemon_endpoint_unavailable".to_string()),
            audit_id: String::new(),
        });
    }

    let json = extract_json_body(raw_response)
        .ok_or_else(|| anyhow::anyhow!("Invalid response format from daemon"))?;
    serde_json::from_str(json).context("Failed to parse daemon /repo-convergence/repair response")
}

/// Entry point for `rch convergence <action>`.
pub async fn run(action: ConvergenceAction, ctx: &OutputContext) -> Result<()> {
    match action {
        ConvergenceAction::Status { worker } => run_status(worker.as_deref(), None, ctx).await,
        ConvergenceAction::DryRun { worker } => {
            let report = run_dry_run_inner(&worker, None, ctx).await?;
            if matches!(report.status.as_str(), "refused" | "unknown") {
                ctx.flush();
                std::io::stdout().flush()?;
                std::process::exit(1);
            }
            Ok(())
        }
        ConvergenceAction::Repair { worker } => {
            let report = run_repair_inner(&worker, None, ctx).await?;
            if !matches!(report.status.as_str(), "ok" | "noop") {
                // Flush output and exit directly after emitting the single
                // structured output document so main()'s top-level error
                // handler never appends a second JSON object to stdout
                // (matching `rch check` and `rch doctor`).
                ctx.flush();
                std::io::stdout().flush()?;
                std::process::exit(1);
            }
            Ok(())
        }
    }
}

async fn send_command(command: &str, socket_override: Option<&Path>) -> Result<String> {
    #[cfg(unix)]
    if let Some(path) = socket_override {
        return send_daemon_command_to_socket(path, command).await;
    }
    #[cfg(not(unix))]
    let _ = socket_override;
    send_daemon_command(command).await
}

pub(crate) async fn run_status(
    worker: Option<&str>,
    socket_override: Option<&Path>,
    ctx: &OutputContext,
) -> Result<()> {
    let request = match worker {
        Some(wid) => format!(
            "GET /repo-convergence/status?worker={}\n",
            urlencoding::encode(wid)
        ),
        None => "GET /repo-convergence/status\n".to_string(),
    };
    let raw = send_command(&request, socket_override).await?;
    let report = parse_convergence_status_response(&raw)?;

    if ctx.is_json() {
        ctx.json(&ApiResponse::ok("convergence status", report))?;
        return Ok(());
    }

    let mut out = std::io::stdout().lock();
    render_status_human(&mut out, &report, ctx.style())?;
    Ok(())
}

async fn run_dry_run_inner(
    worker: &str,
    socket_override: Option<&Path>,
    ctx: &OutputContext,
) -> Result<ConvergenceDryRunOutput> {
    let request = format!(
        "GET /repo-convergence/dry-run?worker={}\n",
        urlencoding::encode(worker)
    );
    let raw = send_command(&request, socket_override).await?;
    let report = parse_convergence_dry_run_response(worker, &raw)?;

    if ctx.is_json() {
        ctx.json(&ApiResponse::ok("convergence dry-run", &report))?;
        return Ok(report);
    }

    let mut out = std::io::stdout().lock();
    render_dry_run_human(&mut out, &report, ctx.style())?;
    Ok(report)
}

#[cfg(test)]
pub(crate) async fn run_dry_run(
    worker: &str,
    socket_override: Option<&Path>,
    ctx: &OutputContext,
) -> Result<()> {
    let report = run_dry_run_inner(worker, socket_override, ctx).await?;
    if matches!(report.status.as_str(), "refused" | "unknown") {
        anyhow::bail!(
            "convergence dry-run {} for '{}': {}",
            report.status,
            worker,
            report.reason
        );
    }
    Ok(())
}

async fn run_repair_inner(
    worker: &str,
    socket_override: Option<&Path>,
    ctx: &OutputContext,
) -> Result<ConvergenceRepairOutput> {
    let request = format!(
        "POST /repo-convergence/repair?worker={}\n",
        urlencoding::encode(worker)
    );
    let raw = send_command(&request, socket_override).await?;
    let report = parse_convergence_repair_response(worker, &raw)?;

    if ctx.is_json() {
        ctx.json(&ApiResponse::ok("convergence repair", &report))?;
        return Ok(report);
    }

    let mut out = std::io::stdout().lock();
    render_repair_human(&mut out, &report, ctx.style())?;
    Ok(report)
}

#[cfg(test)]
pub(crate) async fn run_repair(
    worker: &str,
    socket_override: Option<&Path>,
    ctx: &OutputContext,
) -> Result<()> {
    let report = run_repair_inner(worker, socket_override, ctx).await?;
    if !matches!(report.status.as_str(), "ok" | "noop") {
        anyhow::bail!(
            "convergence repair {} for '{}': {}",
            report.status,
            worker,
            report.message
        );
    }
    Ok(())
}

/// Render human-readable output for `rch convergence status`.
pub fn render_status_human<W: Write>(
    out: &mut W,
    report: &ConvergenceStatusOutput,
    style: &Theme,
) -> std::io::Result<()> {
    writeln!(out, "{}", style.format_header("Repo Convergence Status"))?;
    let status_badge = match report.status.as_str() {
        "healthy" => style.success(&report.status),
        "degraded" => style.error(&report.status),
        "converging" | "partial" | "unknown" => style.warning(&report.status),
        _ => style.muted(&report.status),
    };
    let s = &report.summary;
    writeln!(
        out,
        "  {} {} {} ({} ready, {} drifting, {} failed, {} stale)",
        style.key("Status"),
        style.muted(":"),
        status_badge,
        s.ready,
        s.drifting + s.converging,
        s.failed,
        s.stale
    )?;
    if let Some(ref reason) = report.reason {
        writeln!(
            out,
            "  {} {} {}",
            style.key("Reason"),
            style.muted(":"),
            style.warning(reason)
        )?;
    }
    if !report.untracked_workers.is_empty() {
        writeln!(
            out,
            "  {} {} {} ({})",
            style.key("Untracked"),
            style.muted(":"),
            report.untracked_workers.len(),
            style.muted(&report.untracked_workers.join(", "))
        )?;
    }

    for w in &report.workers {
        let state_badge = match w.drift_state.as_str() {
            "ready" => style.success(&w.drift_state),
            "drifting" => style.warning(&w.drift_state),
            "converging" => style.info(&w.drift_state),
            "failed" => style.error(&w.drift_state),
            _ => style.warning(&w.drift_state),
        };
        writeln!(
            out,
            "  {} {} {} (required: {}, missing: {}, budget: {} attempts / {}ms)",
            style.symbols.bullet_filled,
            style.highlight(&w.worker_id),
            state_badge,
            w.required_repos.len(),
            w.missing_repos.len(),
            w.attempt_budget_remaining,
            w.time_budget_remaining_ms
        )?;
        if !w.missing_repos.is_empty() {
            writeln!(
                out,
                "      {} {}",
                style.muted("missing:"),
                w.missing_repos.join(", ")
            )?;
        }
        for hint in &w.remediation {
            writeln!(out, "      {} {}", style.info("hint:"), hint)?;
        }
    }

    for hint in &report.remediation {
        writeln!(out, "  {} {}", style.info("Next:"), hint)?;
    }
    Ok(())
}

/// Render human-readable output for `rch convergence dry-run <worker>`.
pub fn render_dry_run_human<W: Write>(
    out: &mut W,
    report: &ConvergenceDryRunOutput,
    style: &Theme,
) -> std::io::Result<()> {
    writeln!(
        out,
        "{}",
        style.format_header("Repo Convergence Dry-Run (Read-Only)")
    )?;
    writeln!(
        out,
        "  {} {} {}",
        style.key("Worker"),
        style.muted(":"),
        style.highlight(&report.worker_id)
    )?;
    let status_badge = match report.status.as_str() {
        "ok" => style.info(&report.status),
        "refused" => style.error(&report.status),
        _ => style.warning(&report.status),
    };
    writeln!(
        out,
        "  {} {} {} (current state: {})",
        style.key("Preview"),
        style.muted(":"),
        status_badge,
        report.current_state
    )?;
    writeln!(
        out,
        "  {} {} {}",
        style.key("Would Run"),
        style.muted(":"),
        if report.would_attempt { "yes" } else { "no" }
    )?;
    writeln!(
        out,
        "  {} {} {}",
        style.key("Reason"),
        style.muted(":"),
        report.reason
    )?;
    writeln!(
        out,
        "  {} {} {} attempts, {}ms remaining (adapter: {}, active builds: {})",
        style.key("Budgets"),
        style.muted(":"),
        report.attempt_budget_remaining,
        report.time_budget_remaining_ms,
        if report.adapter_available {
            "available"
        } else {
            "unavailable"
        },
        report.active_build_count
    )?;
    if !report.scoped_candidate_repos.is_empty() {
        writeln!(
            out,
            "  {} {} {}",
            style.key("Scoped"),
            style.muted(":"),
            report.scoped_candidate_repos.join(", ")
        )?;
    }
    if !report.missing_repos.is_empty() {
        writeln!(
            out,
            "  {} {} {}",
            style.key("Missing"),
            style.muted(":"),
            report.missing_repos.join(", ")
        )?;
    }
    if !report.rejected_repos.is_empty() {
        writeln!(
            out,
            "  {} {} {}",
            style.key("Rejected"),
            style.muted(":"),
            style.error(&report.rejected_repos.join(", "))
        )?;
    }
    for hint in &report.remediation {
        writeln!(out, "  {} {}", style.info("Hint:"), hint)?;
    }
    Ok(())
}

/// Render human-readable output for `rch convergence repair <worker>`.
pub fn render_repair_human<W: Write>(
    out: &mut W,
    report: &ConvergenceRepairOutput,
    style: &Theme,
) -> std::io::Result<()> {
    writeln!(out, "{}", style.format_header("Repo Convergence Repair"))?;
    writeln!(
        out,
        "  {} {} {}",
        style.key("Worker"),
        style.muted(":"),
        style.highlight(&report.worker_id)
    )?;
    let status_badge = match report.status.as_str() {
        "ok" => style.success(&report.status),
        "refused" => style.error(&report.status),
        _ => style.warning(&report.status),
    };
    writeln!(
        out,
        "  {} {} {} ({} -> {}, action: {})",
        style.key("Outcome"),
        style.muted(":"),
        status_badge,
        report.previous_state,
        report.new_state,
        report.action
    )?;
    if !report.audit_id.is_empty() {
        writeln!(
            out,
            "  {} {} {}",
            style.key("Audit ID"),
            style.muted(":"),
            style.muted(&report.audit_id)
        )?;
    }
    writeln!(
        out,
        "  {} {} {}",
        style.key("Message"),
        style.muted(":"),
        report.message
    )?;
    if !report.scoped_repos.is_empty() {
        writeln!(
            out,
            "  {} {} {}",
            style.key("Scoped"),
            style.muted(":"),
            report.scoped_repos.join(", ")
        )?;
    }
    if let Some(ref err) = report.probe_error {
        writeln!(
            out,
            "  {} {} {}",
            style.key("Refresh"),
            style.muted(":"),
            style.warning(err)
        )?;
    } else if report.refreshed_from_observation {
        writeln!(
            out,
            "  {} {} verified from independent read-only observation",
            style.key("Refresh"),
            style.muted(":")
        )?;
    }
    writeln!(
        out,
        "  {} Verify with: rch convergence status --worker {}",
        style.info("Next:"),
        report.worker_id
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rch_common::test_guard;

    #[test]
    fn test_older_daemon_404_surfaces_explicit_unknown_never_healthy() {
        let _guard = test_guard!();
        let raw_404 = "HTTP/1.0 404 Not Found\r\nContent-Type: text/plain\r\n\r\nNot Found";

        let status = parse_convergence_status_response(raw_404).unwrap();
        assert_eq!(status.status, "unknown");
        assert_eq!(
            status.reason.as_deref(),
            Some("daemon_endpoint_unavailable")
        );
        assert!(!status.remediation.is_empty());

        let dry = parse_convergence_dry_run_response("w1", raw_404).unwrap();
        assert_eq!(dry.status, "unknown");
        assert!(!dry.would_attempt);
        assert!(dry.preview_only);
        assert!(!dry.worker_admissible);

        let rep = parse_convergence_repair_response("w1", raw_404).unwrap();
        assert_eq!(rep.status, "unknown");
        assert_eq!(rep.action, "unsupported_daemon");
        assert!(!rep.refreshed_from_observation);

        // Real older `rchd` closes unknown Unix-socket routes with a 0-byte EOF
        // instead of an HTTP 404 body; all three commands must still degrade to "unknown".
        let eof_status = parse_convergence_status_response("").unwrap();
        assert_eq!(eof_status.status, "unknown");
        assert_eq!(
            eof_status.reason.as_deref(),
            Some("daemon_endpoint_unavailable")
        );
        let eof_dry = parse_convergence_dry_run_response("w1", "").unwrap();
        assert_eq!(eof_dry.status, "unknown");
        assert!(!eof_dry.would_attempt);
        let eof_rep = parse_convergence_repair_response("w1", "").unwrap();
        assert_eq!(eof_rep.status, "unknown");
        assert_eq!(eof_rep.action, "unsupported_daemon");
    }

    #[test]
    fn test_parse_and_render_status_drifting_failed_and_unknown_without_sync_conflation() {
        let _guard = test_guard!();
        let style = Theme::new(false, true, false);

        let raw = concat!(
            "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n",
            r#"{"status":"converging","workers":[{"worker_id":"w-a","drift_state":"ready","drift_confidence":1.0,"required_repos":["/data/projects/app"],"synced_repos":["/data/projects/app"],"missing_repos":[],"attempt_budget_remaining":3,"time_budget_remaining_ms":120000,"last_status_check_unix_ms":1,"remediation":[]},{"worker_id":"w-b","drift_state":"drifting","drift_confidence":0.5,"required_repos":["/data/projects/app","/data/projects/dep"],"synced_repos":["/data/projects/app"],"missing_repos":["/data/projects/dep"],"attempt_budget_remaining":3,"time_budget_remaining_ms":120000,"last_status_check_unix_ms":1,"remediation":["Preview with 'rch convergence dry-run w-b'."]}],"summary":{"total_workers":2,"ready":1,"drifting":1,"converging":0,"failed":0,"stale":0},"untracked_workers":["w-c"]}"#
        );
        let parsed = parse_convergence_status_response(raw).unwrap();
        assert_eq!(parsed.status, "converging");
        assert_eq!(parsed.untracked_workers, vec!["w-c"]);

        let mut buf = Vec::new();
        render_status_human(&mut buf, &parsed, &style).unwrap();
        let rendered = String::from_utf8(buf).unwrap();
        assert!(rendered.contains("Repo Convergence Status"));
        assert!(rendered.contains("Untracked"));
        assert!(rendered.contains("w-c"));
        assert!(rendered.contains("/data/projects/dep"));
        assert!(!rendered.contains("rch sync --force"));
    }

    #[test]
    fn test_parse_and_render_dry_run_refused_and_repair_partial_failure() {
        let _guard = test_guard!();
        let style = Theme::new(false, true, false);

        let raw_refused = concat!(
            "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n",
            r#"{"status":"refused","worker_id":"w-denied","current_state":"ready","missing_repos":[],"has_budget":true,"attempt_budget_remaining":3,"time_budget_remaining_ms":120000,"would_attempt":false,"reason":"Worker 'w-denied' is Disabled and denied for convergence operations.","remediation":["Worker 'w-denied' is Disabled and denied for convergence operations."],"scoped_candidate_repos":[],"rejected_repos":["/etc/shadow"],"bound_closures":[],"adapter_available":false,"worker_admissible":false,"active_build_count":0,"preview_only":true}"#
        );
        let dr = parse_convergence_dry_run_response("w-denied", raw_refused).unwrap();
        assert_eq!(dr.status, "refused");
        assert!(!dr.would_attempt);
        assert!(dr.preview_only);
        assert_eq!(dr.rejected_repos, vec!["/etc/shadow"]);

        let mut buf = Vec::new();
        render_dry_run_human(&mut buf, &dr, &style).unwrap();
        let rendered = String::from_utf8(buf).unwrap();
        assert!(rendered.contains("Read-Only"));
        assert!(rendered.contains("/etc/shadow"));
        assert!(rendered.contains("unavailable"));

        let raw_partial = concat!(
            "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n",
            r#"{"status":"partial","worker_id":"w-fix","action":"reset_and_partial_refresh","previous_state":"drifting","new_state":"drifting","message":"partial probe failure","scoped_repos":["/data/projects/app"],"refreshed_from_observation":true,"probe_error":"other-app: timeout","audit_id":"conv-repair-123"}"#
        );
        let rep = parse_convergence_repair_response("w-fix", raw_partial).unwrap();
        assert_eq!(rep.status, "partial");
        assert_eq!(rep.audit_id, "conv-repair-123");
        assert!(rep.probe_error.is_some());

        let mut rep_buf = Vec::new();
        render_repair_human(&mut rep_buf, &rep, &style).unwrap();
        let rep_rendered = String::from_utf8(rep_buf).unwrap();
        assert!(rep_rendered.contains("conv-repair-123"));
        assert!(rep_rendered.contains("other-app: timeout"));
        assert!(rep_rendered.contains("rch convergence status --worker w-fix"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_convergence_cli_socket_json_mode_and_refusal_behavior() {
        use crate::ui::context::{OutputConfig, OutputMode};
        use crate::ui::writer::SharedOutputBuffer;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let _guard = test_guard!();
        let tmp = tempfile::Builder::new()
            .prefix("rchcv")
            .tempdir_in("/tmp")
            .or_else(|_| tempfile::TempDir::new())
            .unwrap();
        let sock_path = tmp.path().join("m.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (stream, _) = listener.accept().await.unwrap();
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut req_line = String::new();
                reader.read_line(&mut req_line).await.unwrap();
                let resp = if req_line.starts_with("GET /repo-convergence/status") {
                    "HTTP/1.0 404 Not Found\r\nContent-Type: text/plain\r\n\r\nNot Found"
                } else if req_line.starts_with("GET /repo-convergence/dry-run") {
                    concat!(
                        "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n",
                        r#"{"status":"ok","worker_id":"w1","current_state":"stale","missing_repos":[],"has_budget":true,"attempt_budget_remaining":3,"time_budget_remaining_ms":120000,"would_attempt":true,"reason":"Stale preview","remediation":[],"scoped_candidate_repos":["/data/projects/app"],"adapter_available":true,"worker_admissible":true,"active_build_count":0,"preview_only":true}"#
                    )
                } else {
                    concat!(
                        "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n",
                        r#"{"status":"refused","worker_id":"w1","action":"refused_worker_denied","previous_state":"ready","new_state":"ready","message":"worker disabled","scoped_repos":[],"refreshed_from_observation":false,"audit_id":"audit-1"}"#
                    )
                };
                write_half.write_all(resp.as_bytes()).await.unwrap();
                let _ = write_half.shutdown().await;
            }
        });

        // 1. Older daemon 404 on status -> pure JSON stdout, explicit status="unknown".
        let stdout_buf = SharedOutputBuffer::new();
        let stderr_buf = SharedOutputBuffer::new();
        let ctx = OutputContext::with_writers(
            OutputConfig {
                force_mode: Some(OutputMode::Json),
                ..Default::default()
            },
            stdout_buf.as_writer(false),
            stderr_buf.as_writer(false),
        );
        run_status(None, Some(&sock_path), &ctx).await.unwrap();
        let status_json: serde_json::Value =
            serde_json::from_str(stdout_buf.to_string_lossy().trim()).unwrap();
        assert_eq!(status_json["success"], true);
        assert_eq!(status_json["data"]["status"], "unknown");
        assert!(stderr_buf.to_string_lossy().is_empty());

        // 2. Dry-run preview -> pure JSON stdout with preview_only=true.
        let dry_buf = SharedOutputBuffer::new();
        let dry_err = SharedOutputBuffer::new();
        let dry_ctx = OutputContext::with_writers(
            OutputConfig {
                force_mode: Some(OutputMode::Json),
                ..Default::default()
            },
            dry_buf.as_writer(false),
            dry_err.as_writer(false),
        );
        run_dry_run("w1", Some(&sock_path), &dry_ctx).await.unwrap();
        let dry_json: serde_json::Value =
            serde_json::from_str(dry_buf.to_string_lossy().trim()).unwrap();
        assert_eq!(dry_json["data"]["preview_only"], true);
        assert_eq!(
            dry_json["data"]["scoped_candidate_repos"],
            serde_json::json!(["/data/projects/app"])
        );

        // 3. Refused repair -> writes structured JSON envelope AND returns Err (non-zero CLI exit).
        let rep_buf = SharedOutputBuffer::new();
        let rep_err_buf = SharedOutputBuffer::new();
        let rep_ctx = OutputContext::with_writers(
            OutputConfig {
                force_mode: Some(OutputMode::Json),
                ..Default::default()
            },
            rep_buf.as_writer(false),
            rep_err_buf.as_writer(false),
        );
        let rep_err = run_repair("w1", Some(&sock_path), &rep_ctx).await;
        assert!(
            rep_err.is_err(),
            "refused repair must return non-zero error"
        );
        let rep_json: serde_json::Value =
            serde_json::from_str(rep_buf.to_string_lossy().trim()).unwrap();
        assert_eq!(rep_json["data"]["status"], "refused");
        assert_eq!(rep_json["data"]["action"], "refused_worker_denied");

        server.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_convergence_cli_eof_older_daemon_and_degraded_repair_exit_errors() {
        use crate::ui::context::{OutputConfig, OutputMode};
        use crate::ui::writer::SharedOutputBuffer;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let _guard = test_guard!();
        let tmp = tempfile::Builder::new()
            .prefix("rchce")
            .tempdir_in("/tmp")
            .or_else(|_| tempfile::TempDir::new())
            .unwrap();
        let sock_path = tmp.path().join("m.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let server = tokio::spawn(async move {
            // Connection 1: simulate older rchd closing Unix socket with 0-byte EOF on /status.
            // Connection 2: 0-byte EOF on /dry-run.
            // Connection 3: degraded repair response on /repair.
            for idx in 0..3 {
                let (stream, _) = listener.accept().await.unwrap();
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut req_line = String::new();
                reader.read_line(&mut req_line).await.unwrap();
                if idx == 2 {
                    let resp = concat!(
                        "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n",
                        r#"{"status":"degraded","worker_id":"w1","action":"reset_without_refresh","previous_state":"drifting","new_state":"stale","message":"probe failed","scoped_repos":[],"refreshed_from_observation":false,"probe_error":"ssh timeout","audit_id":"audit-deg-1"}"#
                    );
                    write_half.write_all(resp.as_bytes()).await.unwrap();
                }
                let _ = write_half.shutdown().await;
            }
        });

        let make_ctx = || {
            let out = SharedOutputBuffer::new();
            let err = SharedOutputBuffer::new();
            let ctx = OutputContext::with_writers(
                OutputConfig {
                    force_mode: Some(OutputMode::Json),
                    ..Default::default()
                },
                out.as_writer(false),
                err.as_writer(false),
            );
            (out, err, ctx)
        };

        // 1. 0-byte EOF on status -> status "unknown", Ok(()).
        let (st_out, st_err, st_ctx) = make_ctx();
        run_status(None, Some(&sock_path), &st_ctx).await.unwrap();
        let st_json: serde_json::Value =
            serde_json::from_str(st_out.to_string_lossy().trim()).unwrap();
        assert_eq!(st_json["data"]["status"], "unknown");
        assert!(st_err.to_string_lossy().is_empty());

        // 2. 0-byte EOF on dry-run -> status "unknown" AND non-zero error.
        let (dr_out, _dr_err, dr_ctx) = make_ctx();
        assert!(run_dry_run("w1", Some(&sock_path), &dr_ctx).await.is_err());
        let dr_json: serde_json::Value =
            serde_json::from_str(dr_out.to_string_lossy().trim()).unwrap();
        assert_eq!(dr_json["data"]["status"], "unknown");

        // 3. Degraded repair -> structured JSON output AND non-zero error.
        let (rp_out, _rp_err, rp_ctx) = make_ctx();
        assert!(run_repair("w1", Some(&sock_path), &rp_ctx).await.is_err());
        let rp_json: serde_json::Value =
            serde_json::from_str(rp_out.to_string_lossy().trim()).unwrap();
        assert_eq!(rp_json["data"]["status"], "degraded");
        assert_eq!(rp_json["data"]["probe_error"], "ssh timeout");

        server.await.unwrap();
    }
}
