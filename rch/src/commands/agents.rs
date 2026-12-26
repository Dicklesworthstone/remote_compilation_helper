//! Agent management commands.
//!
//! This module contains commands for listing, inspecting, and managing
//! AI coding agent integrations (Claude Code, Cursor, etc.) and their RCH hooks.

use anyhow::Result;
use rch_common::{ApiError, ApiResponse, ErrorCode};

use crate::agent::AgentKind;
use crate::error::HookError;
use crate::ui::context::OutputContext;
use crate::ui::theme::StatusIndicator;

// =============================================================================
// Agents Commands
// =============================================================================

fn requested_agent(id: &str) -> Result<AgentKind> {
    AgentKind::from_id(id).ok_or_else(|| {
        let names = AgentKind::ALL
            .iter()
            .map(AgentKind::id)
            .collect::<Vec<_>>()
            .join(", ");
        ApiError {
            message: format!("Unknown agent {id:?}. Valid agents are {names}"),
            remediation: vec![
                "Run `rch agents list --all` to check agent names and hook support".into(),
            ],
            ..ApiError::from_code(ErrorCode::ConfigValidationError)
        }
        .into()
    })
}

fn hook_edit_error(error: anyhow::Error) -> anyhow::Error {
    // Detection-only agents are valid inventory entries. Preserve unrelated
    // failures (including settings I/O) for the normal error handler.
    let Some(unsupported @ HookError::NotSupported { .. }) = error.downcast_ref::<HookError>()
    else {
        return error;
    };
    ApiError {
        message: unsupported.to_string(),
        remediation: vec![
            "Run `rch agents list --all` to check hook support".into(),
            "Only request hook changes for agents with can_install_hook=true".into(),
        ],
        ..ApiError::from_code(ErrorCode::ConfigValidationError)
    }
    .into()
}

/// List detected AI coding agents and their RCH hook status.
pub fn agents_list(all: bool, ctx: &OutputContext) -> Result<()> {
    use crate::agent::{HookStatus, check_hook_status, detect_agents};

    let style = ctx.theme();

    // Detect all installed agents
    let detected = detect_agents()?;

    // Build agent info list
    let mut agent_infos: Vec<serde_json::Value> = Vec::new();

    // If --all flag, show all known agents; otherwise only detected ones
    let agents_to_show: Vec<AgentKind> = if all {
        AgentKind::ALL.to_vec()
    } else {
        detected.iter().map(|a| a.kind).collect()
    };

    for kind in &agents_to_show {
        let detected_info = detected.iter().find(|a| a.kind == *kind);
        let is_detected = detected_info.is_some();
        let hook_status = check_hook_status(*kind).unwrap_or(HookStatus::NeedsUpdate);

        let info = serde_json::json!({
            "name": kind.name(),
            "kind": format!("{:?}", kind),
            "detected": is_detected,
            "version": detected_info.and_then(|d| d.version.clone()),
            "config_path": detected_info.and_then(|d| d.config_path.as_ref().map(|p| p.display().to_string())),
            "hook_support": format!("{}", kind.hook_support()),
            "hook_status": hook_status.to_string(),
            "can_install_hook": kind.hook_support().can_install_hook(),
        });
        agent_infos.push(info);
    }

    if ctx.is_json() {
        ctx.json(&ApiResponse::ok(
            "agents list",
            serde_json::json!({
                "agents": agent_infos,
                "total": agent_infos.len(),
                "detected": detected.len(),
            }),
        ))?;
        return Ok(());
    }

    // Human-readable output
    println!("{}", style.format_header("Detected AI Coding Agents"));
    println!();

    if agents_to_show.is_empty() {
        println!("  {} No AI coding agents detected.", style.muted("ℹ"));
        println!();
        println!("  Run with --all to see all known agents.");
        return Ok(());
    }

    for kind in &agents_to_show {
        let detected_info = detected.iter().find(|a| a.kind == *kind);
        let is_detected = detected_info.is_some();
        let hook_status = check_hook_status(*kind).unwrap_or(HookStatus::NeedsUpdate);

        let status_indicator = if is_detected {
            match hook_status {
                HookStatus::Installed => StatusIndicator::Success,
                HookStatus::NeedsUpdate | HookStatus::Disabled => StatusIndicator::Warning,
                HookStatus::Configured => StatusIndicator::Pending,
                HookStatus::NotInstalled => StatusIndicator::Info,
                HookStatus::NotSupported => StatusIndicator::Pending,
            }
        } else {
            StatusIndicator::Pending
        };

        let detected_label = if is_detected {
            style.success("detected")
        } else {
            style.muted("not found")
        };

        println!(
            "  {} {} {}",
            status_indicator.display(style),
            style.key(kind.name()),
            detected_label
        );

        if let Some(info) = detected_info {
            if let Some(ref version) = info.version {
                println!("      {} {}", style.muted("Version:"), style.value(version));
            }
            if let Some(ref path) = info.config_path {
                println!(
                    "      {} {}",
                    style.muted("Config:"),
                    style.value(&path.display().to_string())
                );
            }
        }

        println!(
            "      {} {}",
            style.muted("Hook:"),
            match hook_status {
                HookStatus::Installed => style.success(&hook_status.to_string()),
                HookStatus::NeedsUpdate | HookStatus::Disabled => {
                    style.warning(&hook_status.to_string())
                }
                HookStatus::Configured => style.value(&hook_status.to_string()),
                HookStatus::NotInstalled => style.value(&hook_status.to_string()),
                HookStatus::NotSupported => style.muted(&hook_status.to_string()),
            }
        );
        println!();
    }

    Ok(())
}

/// Show detailed status for a specific agent or all detected agents.
pub async fn agents_status(agent: Option<String>, verify: bool, ctx: &OutputContext) -> Result<()> {
    use crate::agent::{HookStatus, check_hook_status, detect_single_agent, inspect_hook};

    let style = ctx.theme();

    // If specific agent requested, show only that one
    if let Some(ref agent_name) = agent {
        let kind = requested_agent(agent_name)?;

        let mut detected = detect_single_agent(kind)?;
        let hook_status = check_hook_status(kind).unwrap_or(HookStatus::NeedsUpdate);
        let verification = inspect_hook(kind, verify).await;
        if let Some(agent) = detected.as_mut() {
            if verify {
                // Client-selected paths may include private directory names.
                agent.config_path = None;
            }
            if let Some(version) = verification.client_version {
                agent.version = Some(version.to_owned());
            }
        }

        let info = serde_json::json!({
            "name": kind.name(),
            "kind": format!("{:?}", kind),
            "detected": detected.is_some(),
            "version": detected.as_ref().and_then(|d| d.version.clone()),
            "config_path": detected.as_ref().and_then(|d| d.config_path.as_ref().map(|p| p.display().to_string())),
            "verification": verification,
            "detection_method": detected.as_ref().map(|d| format!("{:?}", d.detection_method)),
            "hook_support": format!("{}", kind.hook_support()),
            "hook_status": hook_status.to_string(),
            "can_install_hook": kind.hook_support().can_install_hook(),
        });

        if ctx.is_json() {
            ctx.json(&ApiResponse::ok("agents status", info))?;
            return Ok(());
        }

        println!(
            "{}",
            style.format_header(&format!("Agent: {}", kind.name()))
        );
        println!();
        println!(
            "  {} {}",
            style.key("Detected:"),
            if detected.is_some() {
                style.success("Yes")
            } else {
                style.warning("No")
            }
        );
        if let Some(ref d) = detected {
            if let Some(ref version) = d.version {
                println!("  {} {}", style.key("Version:"), style.value(version));
            }
            if let Some(ref path) = d.config_path {
                println!(
                    "  {} {}",
                    style.key("Config:"),
                    style.value(&path.display().to_string())
                );
            }
            println!("  {} {:?}", style.key("Detection:"), d.detection_method);
        }
        println!(
            "  {} {}",
            style.key("Hook Support:"),
            style.value(&format!("{}", kind.hook_support()))
        );
        println!(
            "  {} {}",
            style.key("Hook Status:"),
            match hook_status {
                HookStatus::Installed => style.success(&hook_status.to_string()),
                HookStatus::NeedsUpdate | HookStatus::Disabled => {
                    style.warning(&hook_status.to_string())
                }
                HookStatus::Configured => style.value(&hook_status.to_string()),
                HookStatus::NotInstalled => style.value(&hook_status.to_string()),
                HookStatus::NotSupported => style.muted(&hook_status.to_string()),
            }
        );

        println!("  {verification}");
        return Ok(());
    }

    // No specific agent - show all detected agents
    agents_list(false, ctx)
}

/// Install the RCH hook for a specified AI coding agent.
pub fn agents_install_hook(agent: &str, dry_run: bool, ctx: &OutputContext) -> Result<()> {
    use crate::agent::install_hook;
    use crate::state::primitives::IdempotentResult;

    let style = ctx.theme();

    let kind = requested_agent(agent)?;

    if !ctx.is_json() {
        if dry_run {
            println!("Dry run: checking hook installation for {}...", kind.name());
        } else {
            println!("Installing RCH hook for {}...", kind.name());
        }
    }

    let result = install_hook(kind, dry_run).map_err(hook_edit_error)?;
    let review = match kind {
        AgentKind::CodexCli => Some(
            "Check /hooks in Codex for discovery, enablement and trust before relying on this hook.",
        ),
        AgentKind::GeminiCli => Some(
            "Review the BeforeTool command and enablement in Gemini /hooks. Execution is unverified.",
        ),
        _ => None,
    };

    if ctx.is_json() {
        ctx.json(&ApiResponse::ok(
            "agents install-hook",
            serde_json::json!({
                "agent": kind.id(),
                "action": "install",
                "result": format!("{:?}", result),
                "review": review,
                "dry_run": dry_run
            }),
        ))?;
    } else {
        match result {
            IdempotentResult::Changed => {
                println!(
                    "{} RCH hook configured for {}",
                    StatusIndicator::Success.display(style),
                    kind.name()
                );
            }
            IdempotentResult::Unchanged => {
                println!(
                    "{} RCH hook already configured for {}",
                    StatusIndicator::Success.display(style),
                    kind.name()
                );
            }
            IdempotentResult::WouldChange(msg) => {
                println!("{} {}", StatusIndicator::Info.display(style), msg);
            }
            IdempotentResult::NotApplicable(msg) => {
                println!("{} {}", StatusIndicator::Warning.display(style), msg);
            }
            // Other variants (Created, AlreadyExists, Updated, DryRun) not returned by hook install
            other => {
                println!(
                    "{} Hook installation result: {:?}",
                    StatusIndicator::Info.display(style),
                    other
                );
            }
        }
        if let Some(review) = review {
            println!("{review}");
        }
    }

    Ok(())
}

/// Uninstall the RCH hook from a specified AI coding agent.
pub fn agents_uninstall_hook(agent: &str, dry_run: bool, ctx: &OutputContext) -> Result<()> {
    use crate::agent::uninstall_hook;
    use crate::state::primitives::IdempotentResult;

    let style = ctx.theme();

    let kind = requested_agent(agent)?;

    if !ctx.is_json() {
        if dry_run {
            println!("Dry run: checking hook removal for {}...", kind.name());
        } else {
            println!("Uninstalling RCH hook from {}...", kind.name());
        }
    }

    let result = uninstall_hook(kind, dry_run).map_err(hook_edit_error)?;

    if ctx.is_json() {
        ctx.json(&ApiResponse::ok(
            "agents uninstall-hook",
            serde_json::json!({
                "agent": kind.id(),
                "action": "uninstall",
                "result": format!("{:?}", result),
                "dry_run": dry_run
            }),
        ))?;
    } else {
        match result {
            IdempotentResult::Changed => {
                println!(
                    "{} RCH hook removed from {}",
                    StatusIndicator::Success.display(style),
                    kind.name()
                );
            }
            IdempotentResult::Unchanged => {
                println!(
                    "{} RCH hook was not installed for {}",
                    StatusIndicator::Info.display(style),
                    kind.name()
                );
            }
            IdempotentResult::WouldChange(msg) => {
                println!("{} {}", StatusIndicator::Info.display(style), msg);
            }
            IdempotentResult::NotApplicable(msg) => {
                println!("{} {}", StatusIndicator::Warning.display(style), msg);
            }
            // Other variants (Created, AlreadyExists, Updated, DryRun) not returned by hook uninstall
            other => {
                println!(
                    "{} Hook uninstallation result: {:?}",
                    StatusIndicator::Info.display(style),
                    other
                );
            }
        }
    }

    Ok(())
}
