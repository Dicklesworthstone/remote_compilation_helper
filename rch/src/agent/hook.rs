//! Hook management for AI coding agents.
//!
//! Provides idempotent hook installation and management for supported agents.

use super::types::AgentKind;
use crate::error::HookError;
use crate::state::primitives::IdempotentResult;
use anyhow::{Context, Result, ensure};
use rch_common::hooks::{
    HookSettings, duplicate_hook_error, hook_command_needs_lean_upgrade, is_plain_rch_hook_command,
    is_rch_hook_command, preferred_hook_command,
};
use rch_common::{ApiError, ErrorCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;

/// Status of RCH hook for an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookStatus {
    /// Hook is installed and configured correctly.
    Installed,
    /// A user registration exists. Host discovery and trust are unverified.
    Configured,
    /// Hook execution is explicitly disabled by user settings.
    Disabled,
    /// Hook is installed but outdated or misconfigured.
    NeedsUpdate,
    /// Hook is not installed.
    NotInstalled,
    /// Agent doesn't support hooks.
    NotSupported,
}

impl std::fmt::Display for HookStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HookStatus::Installed => write!(f, "Installed"),
            HookStatus::Configured => write!(f, "Configured (trust unverified)"),
            HookStatus::Disabled => write!(f, "Disabled"),
            HookStatus::NeedsUpdate => write!(f, "Needs update"),
            HookStatus::NotInstalled => write!(f, "Not installed"),
            HookStatus::NotSupported => write!(f, "Not supported"),
        }
    }
}

/// Inspect the installed RCH hook command string for an agent, if present.
pub fn installed_hook_command(kind: AgentKind) -> Option<String> {
    match kind {
        AgentKind::ClaudeCode => {
            let path = claude_code_settings_path()?;
            installed_claude_code_hook_command_at_path(&path)
        }
        AgentKind::GeminiCli => {
            let path = gemini_cli_settings_path()?;
            installed_gemini_cli_hook_command_at_path(&path)
        }
        AgentKind::CodexCli => {
            let path = codex_cli_config_path()?;
            installed_codex_cli_hook_command_at_path(&path)
        }
        AgentKind::ContinueDev => {
            let path = continue_dev_config_path()?;
            let config = HookSettings::read(&path).ok()?.json_object().ok()?;
            continue_command(&config)
                .ok()?
                .filter(|cmd| is_rch_hook_command(cmd))
                .map(ToOwned::to_owned)
        }
        _ => None,
    }
}

/// Check the hook status for an agent.
pub fn check_hook_status(kind: AgentKind) -> Result<HookStatus> {
    if !kind.hook_support().can_install_hook() {
        return Ok(HookStatus::NotSupported);
    }

    match kind {
        AgentKind::ClaudeCode => check_claude_code_hook(),
        AgentKind::GeminiCli => check_gemini_cli_hook(),
        AgentKind::CodexCli => check_codex_cli_hook(),
        AgentKind::ContinueDev => check_continue_dev_hook(),
        _ => Ok(HookStatus::NotSupported),
    }
}

/// Install the RCH hook for an agent.
pub fn install_hook(kind: AgentKind, dry_run: bool) -> Result<IdempotentResult> {
    if !kind.hook_support().can_install_hook() {
        return Err(HookError::NotSupported {
            agent: kind.name().to_string(),
            operation: "installation".to_string(),
            reason: kind.hook_support().to_string(),
        }
        .into());
    }

    match kind {
        AgentKind::ClaudeCode => install_claude_code_hook(dry_run),
        AgentKind::GeminiCli => install_gemini_cli_hook(dry_run),
        AgentKind::CodexCli => install_codex_cli_hook(dry_run),
        AgentKind::ContinueDev => install_continue_dev_hook(dry_run),
        _ => Err(HookError::NotImplemented {
            agent: kind.name().to_string(),
            operation: "installation".to_string(),
        }
        .into()),
    }
}

/// Uninstall the RCH hook from an agent.
pub fn uninstall_hook(kind: AgentKind, dry_run: bool) -> Result<IdempotentResult> {
    if !kind.hook_support().can_install_hook() {
        return Err(HookError::NotSupported {
            agent: kind.name().to_string(),
            operation: "uninstallation".to_string(),
            reason: kind.hook_support().to_string(),
        }
        .into());
    }

    match kind {
        AgentKind::ClaudeCode => uninstall_claude_code_hook(dry_run),
        AgentKind::GeminiCli => uninstall_gemini_cli_hook(dry_run),
        AgentKind::CodexCli => uninstall_codex_cli_hook(dry_run),
        AgentKind::ContinueDev => uninstall_continue_dev_hook(dry_run),
        _ => Err(HookError::NotImplemented {
            agent: kind.name().to_string(),
            operation: "uninstallation".to_string(),
        }
        .into()),
    }
}

// === Claude Code Hook ===

fn edit_result(changed: bool, dry_run: bool, install: bool) -> IdempotentResult {
    if !changed {
        IdempotentResult::Unchanged
    } else if dry_run {
        IdempotentResult::WouldChange(if install {
            "Would install or update the RCH hook".to_owned()
        } else {
            "Would remove the RCH hook".to_owned()
        })
    } else {
        IdempotentResult::Changed
    }
}

fn claude_code_settings_path() -> Option<PathBuf> {
    rch_common::hooks::claude_code_settings_path()
}

fn check_claude_code_hook() -> Result<HookStatus> {
    let settings_path = match claude_code_settings_path() {
        Some(p) => p,
        None => return Ok(HookStatus::NotInstalled),
    };
    check_claude_code_hook_at_path(&settings_path)
}

fn installed_claude_code_hook_command_at_path(settings_path: &std::path::Path) -> Option<String> {
    let settings = HookSettings::read(settings_path).ok()?.claude_json().ok()?;
    rch_common::hooks::rch_pretooluse_hook_command(&settings)
}

/// Internal implementation that accepts a path for testability.
fn check_claude_code_hook_at_path(settings_path: &std::path::Path) -> Result<HookStatus> {
    let desired = preferred_hook_command();
    check_claude_code_hook_at_path_with_preferred(settings_path, &desired)
}

fn check_claude_code_hook_at_path_with_preferred(
    settings_path: &std::path::Path,
    desired_command: &str,
) -> Result<HookStatus> {
    let settings = match HookSettings::read(settings_path)?.claude_json() {
        Ok(settings) => settings,
        Err(_) => {
            // Malformed JSON should not crash status checks. Treat as misconfigured.
            return Ok(HookStatus::NeedsUpdate);
        }
    };

    // Check for PreToolUse hook with rch
    if let Some(hooks) = settings.get("hooks")
        && let Some(pre_tool_use) = hooks.get("PreToolUse")
        && let Some(arr) = pre_tool_use.as_array()
    {
        for hook in arr {
            // Check correct format: { "matcher": "Bash", "hooks": [{ "command": "rch" }] }
            if let Some(inner_hooks) = hook.get("hooks").and_then(|h| h.as_array()) {
                for inner in inner_hooks {
                    if let Some(cmd) = inner.get("command").and_then(|c| c.as_str())
                        && is_rch_hook_command(cmd)
                    {
                        if hook_command_needs_lean_upgrade(cmd, desired_command) {
                            return Ok(HookStatus::NeedsUpdate);
                        }
                        return Ok(HookStatus::Installed);
                    }
                }
            }
            // Also check obsolete format for backwards compatibility detection:
            // { "command": "rch", "description": "..." }
            if hook
                .as_str()
                .or_else(|| hook.get("command").and_then(Value::as_str))
                .is_some_and(is_rch_hook_command)
            {
                // Obsolete format detected - needs update
                return Ok(HookStatus::NeedsUpdate);
            }
        }
    }

    Ok(HookStatus::NotInstalled)
}

fn install_claude_code_hook(dry_run: bool) -> Result<IdempotentResult> {
    let settings_path = claude_code_settings_path()
        .ok_or_else(|| anyhow::anyhow!("Could not determine home directory"))?;
    install_claude_code_hook_at_path(&settings_path, dry_run)
}

/// Internal implementation that accepts a path for testability.
fn install_claude_code_hook_at_path(
    settings_path: &std::path::Path,
    dry_run: bool,
) -> Result<IdempotentResult> {
    // Check if the .claude directory exists - if not, user doesn't use Claude Code
    // We should NOT create the directory for them
    let claude_dir = settings_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("Could not determine .claude directory"))?;

    if !claude_dir.exists() {
        return Ok(IdempotentResult::NotApplicable(
            "~/.claude directory does not exist (user does not use Claude Code)".to_string(),
        ));
    }

    let file = HookSettings::read(settings_path)?;
    let changed = file.edit_claude(Some(&preferred_hook_command()), dry_run)?;
    Ok(edit_result(changed, dry_run, true))
}

fn uninstall_claude_code_hook(dry_run: bool) -> Result<IdempotentResult> {
    let settings_path = claude_code_settings_path()
        .ok_or_else(|| anyhow::anyhow!("Could not determine home directory"))?;

    let file = HookSettings::read(&settings_path)?;
    let changed = file.edit_claude(None, dry_run)?;
    Ok(edit_result(changed, dry_run, false))
}

// === Gemini CLI Hook ===

fn gemini_cli_settings_path() -> Option<PathBuf> {
    AgentKind::GeminiCli.default_config_path()
}

fn installed_gemini_cli_hook_command_at_path(settings_path: &std::path::Path) -> Option<String> {
    let settings = HookSettings::read(settings_path).ok()?.json_object().ok()?;
    gemini_registration(&settings)
        .ok()?
        .map(|reg| reg.command.to_owned())
}

const GEMINI_SHELL: &str = "^run_shell_command$";
const GEMINI_HOOK_NAME: &str = "rch";

#[derive(Clone, Copy)]
enum GeminiLocation {
    Legacy(usize),
    BeforeTool(usize, usize),
}

#[derive(Clone, Copy)]
struct GeminiRegistration<'a> {
    location: GeminiLocation,
    command: &'a str,
    name: Option<&'a str>,
}

fn gemini_registration(settings: &Value) -> Result<Option<GeminiRegistration<'_>>> {
    let Some(hooks) = settings.get("hooks") else {
        return Ok(None);
    };
    ensure!(hooks.is_object(), "Expected an object at Gemini hooks");
    let mut found = None;
    if let Some(before) = hooks.get("BeforeTool") {
        for (i, group) in before
            .as_array()
            .context("Expected Gemini BeforeTool groups")?
            .iter()
            .enumerate()
        {
            ensure!(
                group.get("matcher").is_none_or(Value::is_string)
                    && group.get("sequential").is_none_or(Value::is_boolean),
                "Invalid Gemini BeforeTool group"
            );
            let handlers = group
                .get("hooks")
                .and_then(Value::as_array)
                .context("Invalid Gemini BeforeTool handlers")?;
            for (j, handler) in handlers.iter().enumerate() {
                let kind = handler["type"]
                    .as_str()
                    .context("Missing Gemini handler type")?;
                let name = handler
                    .get("name")
                    .map(|n| n.as_str().context("Invalid Gemini hook name"))
                    .transpose()?
                    .filter(|s| !s.is_empty());
                if matches!(kind, "plugin" | "runtime") && handler.get("command").is_none() {
                    ensure!(name != Some(GEMINI_HOOK_NAME), "Gemini hook name conflict");
                    continue;
                }
                let command = handler["command"]
                    .as_str()
                    .context("Invalid Gemini command")?;
                ensure!(
                    kind == "command" && !command.is_empty(),
                    "Invalid Gemini command handler"
                );
                if is_rch_hook_command(command) {
                    ensure!(
                        found.is_none(),
                        duplicate_hook_error("Gemini settings.json")
                    );
                    ensure!(
                        group["matcher"].as_str() == Some(GEMINI_SHELL),
                        "Review the existing Gemini RCH matcher before editing"
                    );
                    found = Some(GeminiRegistration {
                        location: GeminiLocation::BeforeTool(i, j),
                        command,
                        name,
                    });
                } else {
                    ensure!(
                        name != Some(GEMINI_HOOK_NAME),
                        "Review the conflicting Gemini hook named rch"
                    );
                }
            }
        }
    }
    if let Some(entries) = hooks.get("pre_tool_use") {
        let entries = entries
            .as_array()
            .context("Expected a Gemini pre_tool_use array")?;
        for (index, entry) in entries.iter().enumerate() {
            let cmd = entry
                .get("command")
                .and_then(Value::as_str)
                .context("Invalid Gemini pre_tool_use command")?;
            if is_rch_hook_command(cmd) {
                ensure!(
                    found.is_none(),
                    duplicate_hook_error("Gemini settings.json")
                );
                ensure!(
                    entry.as_object().is_some_and(|fields| fields
                        .keys()
                        .all(|key| matches!(key.as_str(), "command" | "description")))
                        && entry.get("description").is_none_or(Value::is_string),
                    "Review customized legacy Gemini hook before migration"
                );
                found = Some(GeminiRegistration {
                    location: GeminiLocation::Legacy(index),
                    command: cmd,
                    name: None,
                });
            }
        }
    }
    Ok(found)
}

// Gemini disables named hooks by name and unnamed hooks by command. Check
// both the previous and proposed identity so an upgrade cannot undo a choice.
fn gemini_disabled(settings: &Value, name: &str) -> Result<bool> {
    let mut disabled = false;
    for key in ["hooksConfig", "hooks"] {
        let Some(policy) = settings.get(key) else {
            continue;
        };
        ensure!(
            policy.is_object(),
            "Expected an object for Gemini hook settings"
        );
        if let Some(flag) = policy.get("enabled") {
            disabled |= !flag.as_bool().context("Invalid Gemini hook enablement")?;
        }
        if let Some(names) = policy.get("disabled") {
            for entry in names
                .as_array()
                .context("Expected disabled Gemini hook names")?
            {
                disabled |= entry
                    .as_str()
                    .context("Invalid disabled Gemini hook name")?
                    == name;
            }
        }
    }
    Ok(disabled)
}

fn check_gemini_cli_hook() -> Result<HookStatus> {
    let settings_path =
        gemini_cli_settings_path().context("Set GEMINI_CLI_HOME to an absolute path")?;
    let desired = preferred_hook_command();
    check_gemini_cli_hook_at_path_with_preferred(&settings_path, &desired)
}

fn check_gemini_cli_hook_at_path_with_preferred(
    settings_path: &std::path::Path,
    desired_command: &str,
) -> Result<HookStatus> {
    let settings = HookSettings::read(settings_path)?.json_object()?;
    let registration = gemini_registration(&settings)?;
    let name = registration.map_or(GEMINI_HOOK_NAME, |r| r.name.unwrap_or(r.command));
    if gemini_disabled(&settings, name)? {
        return Ok(HookStatus::Disabled);
    }
    Ok(match registration {
        None => HookStatus::NotInstalled,
        Some(reg)
            if matches!(reg.location, GeminiLocation::Legacy(_))
                || hook_command_needs_lean_upgrade(reg.command, desired_command) =>
        {
            HookStatus::NeedsUpdate
        }
        Some(_) => HookStatus::Configured,
    })
}

fn install_gemini_cli_hook(dry_run: bool) -> Result<IdempotentResult> {
    let settings_path =
        gemini_cli_settings_path().context("Set GEMINI_CLI_HOME to an absolute path")?;
    let desired = preferred_hook_command();
    install_gemini_cli_hook_at_path_with_preferred(&settings_path, &desired, dry_run)
}

fn install_gemini_cli_hook_at_path_with_preferred(
    settings_path: &std::path::Path,
    desired_command: &str,
    dry_run: bool,
) -> Result<IdempotentResult> {
    edit_gemini_hook(settings_path, Some(desired_command), dry_run)
}

fn uninstall_gemini_cli_hook(dry_run: bool) -> Result<IdempotentResult> {
    let settings_path =
        gemini_cli_settings_path().context("Set GEMINI_CLI_HOME to an absolute path")?;

    edit_gemini_hook(&settings_path, None, dry_run)
}

fn edit_gemini_hook(
    path: &std::path::Path,
    desired: Option<&str>,
    dry_run: bool,
) -> Result<IdempotentResult> {
    let file = HookSettings::read(path)?;
    let mut settings = file.json_object()?;
    let registration = gemini_registration(&settings)?;
    let location = registration.map(|r| r.location);
    let mut command = desired.map(str::to_owned);
    let current = registration.map_or(GEMINI_HOOK_NAME, |r| r.name.unwrap_or(r.command));
    let disabled = gemini_disabled(&settings, current)?;
    if let Some(next) = desired {
        let proposed = match registration {
            Some(r) if matches!(r.location, GeminiLocation::BeforeTool(..)) => {
                r.name.unwrap_or(next)
            }
            _ => GEMINI_HOOK_NAME,
        };
        ensure!(
            !disabled && !gemini_disabled(&settings, proposed)?,
            "Gemini hooks are disabled. Review hooksConfig and /hooks"
        );
    }
    match (registration, desired) {
        (None, None) => return Ok(IdempotentResult::Unchanged),
        (Some(reg), Some(next))
            if matches!(reg.location, GeminiLocation::BeforeTool(..))
                && !hook_command_needs_lean_upgrade(reg.command, next) =>
        {
            return Ok(IdempotentResult::Unchanged);
        }
        (Some(reg), _) => {
            ensure!(
                is_plain_rch_hook_command(reg.command),
                "Review customized Gemini RCH command"
            );
            if let Some(next) = desired
                && !hook_command_needs_lean_upgrade(reg.command, next)
            {
                command = Some(reg.command.to_owned());
            }
        }
        (None, Some(_)) => {}
    }
    let hooks = settings
        .as_object_mut()
        .context("Invalid Gemini settings")?
        .entry("hooks")
        .or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
        .context("Invalid Gemini hooks")?;
    if let Some(GeminiLocation::BeforeTool(i, j)) = location {
        let groups = hooks
            .get_mut("BeforeTool")
            .and_then(Value::as_array_mut)
            .context("Missing Gemini BeforeTool groups")?;
        let handlers = groups[i]["hooks"]
            .as_array_mut()
            .context("Missing Gemini handlers")?;
        if let Some(next) = command {
            handlers[j]["command"] = Value::from(next);
        } else {
            handlers.remove(j);
            if handlers.is_empty() {
                groups.remove(i);
            }
        }
    } else {
        let mut handler = serde_json::json!({});
        if let Some(GeminiLocation::Legacy(i)) = location {
            let entries = hooks
                .get_mut("pre_tool_use")
                .and_then(Value::as_array_mut)
                .context("Missing legacy Gemini hooks")?;
            handler = entries.remove(i);
            if entries.is_empty() {
                hooks.shift_remove("pre_tool_use");
            }
        }
        if let Some(next) = command {
            handler["type"] = Value::from("command");
            handler["name"] = Value::from(GEMINI_HOOK_NAME);
            handler["command"] = Value::from(next);
            hooks
                .entry("BeforeTool")
                .or_insert_with(|| serde_json::json!([]))
                .as_array_mut()
                .context("Invalid Gemini groups")?
                .push(serde_json::json!({"matcher": GEMINI_SHELL, "hooks": [handler]}));
        }
    }
    file.publish(&serde_json::to_vec_pretty(&settings)?, dry_run)?;
    Ok(edit_result(true, dry_run, desired.is_some()))
}

// === Codex CLI Hook ===

#[derive(Clone, Copy, PartialEq, Eq)]
enum CodexLocation {
    Legacy(Option<usize>),
    Inline(usize, usize),
    Json(usize, usize),
}

struct CodexSettings<'a> {
    toml: HookSettings<'a>,
    json: HookSettings<'a>,
    sidecar: Value,
    registrations: Vec<CodexRegistration>,
    disabled: bool,
    would_shift_state: bool,
}

#[derive(PartialEq, Eq)]
pub(super) struct CodexRegistration {
    location: CodexLocation,
    pub command: String,
    pub matcher: Option<String>,
    pub disabled: bool,
}

impl CodexRegistration {
    pub fn source(&self) -> Option<(&'static str, usize, usize)> {
        match self.location {
            CodexLocation::Legacy(_) => None,
            CodexLocation::Inline(i, j) => Some(("config.toml", i, j)),
            CodexLocation::Json(i, j) => Some(("hooks.json", i, j)),
        }
    }
}

/// Keep every registration for discovery and detect changes to review state
/// even if the command and its position have stayed the same.
#[derive(PartialEq, Eq)]
pub(super) struct CodexSnapshot {
    pub registrations: Vec<CodexRegistration>,
    files: [Option<blake3::Hash>; 2],
}

pub(super) fn codex_snapshot(home: &std::path::Path) -> Result<CodexSnapshot> {
    let path = home.join("config.toml");
    let json_path = home.join("hooks.json");
    let config = CodexSettings::read_all(&path, &json_path)?;
    Ok(CodexSnapshot {
        registrations: config.registrations,
        files: [config.toml, config.json]
            .map(|file| file.contents().map(|text| blake3::hash(text.as_bytes()))),
    })
}

fn codex_hook_disabled(state: &Value, key: &str) -> Result<bool> {
    let Some(entry) = state.get(key) else {
        return Ok(false);
    };
    ensure!(entry.is_object(), "Invalid Codex hook review");
    match entry.get("enabled") {
        None => Ok(false),
        Some(enabled) => Ok(!enabled
            .as_bool()
            .context("Invalid Codex hook enabled flag")?),
    }
}

impl<'a> CodexSettings<'a> {
    fn read(path: &'a std::path::Path, json_path: &'a std::path::Path) -> Result<Self> {
        let config = Self::read_all(path, json_path)?;
        ensure!(
            config.registrations.len() <= 1,
            duplicate_hook_error("Codex config.toml or hooks.json")
        );
        Ok(config)
    }

    fn read_all(path: &'a std::path::Path, json_path: &'a std::path::Path) -> Result<Self> {
        let toml = HookSettings::read(path)?;
        let json = HookSettings::read(json_path)?;
        let sidecar = json.json_object().context("Check Codex hooks.json")?;
        let table =
            toml::from_str::<toml::Table>(toml.contents().unwrap_or_default()).map_err(|_| {
                ApiError {
                    message: "Invalid Codex config.toml".into(),
                    remediation: vec![
                        "Check Codex config.toml for TOML syntax and duplicate keys".into(),
                    ],
                    ..ApiError::from_code(ErrorCode::ConfigParseError)
                }
            })?;
        let mut disabled = false;
        if let Some(features) = table.get("features") {
            ensure!(features.is_table(), "Expected a Codex features table");
            for name in ["hooks", "codex_hooks"] {
                if let Some(flag) = features.get(name) {
                    disabled |= !flag.as_bool().context("Expected a boolean hooks feature")?;
                }
            }
        }
        let inline = serde_json::to_value(table.get("hooks"))?;
        ensure!(
            inline.is_null() || inline.is_object(),
            "Expected a Codex hooks table"
        );
        let mut registrations = Vec::new();
        if let Some(legacy) = inline.get("pre_tool_use") {
            let commands = legacy
                .as_array()
                .map_or_else(|| std::slice::from_ref(legacy), Vec::as_slice);
            for (index, value) in commands.iter().enumerate() {
                let command = value
                    .as_str()
                    .context("Invalid legacy pre_tool_use command")?;
                if is_rch_hook_command(command) {
                    registrations.push(CodexRegistration {
                        location: CodexLocation::Legacy(legacy.is_array().then_some(index)),
                        command: command.to_owned(),
                        matcher: None,
                        disabled,
                    });
                }
            }
        }
        let external = sidecar.get("hooks");
        ensure!(
            external.is_none_or(Value::is_object) && sidecar.get("PreToolUse").is_none(),
            "Expected hooks.PreToolUse in Codex hooks.json"
        );
        for (is_json, hooks) in [(false, Some(&inline)), (true, external)] {
            let Some(entries) = hooks.and_then(|h| h.get("PreToolUse")) else {
                continue;
            };
            let groups = entries.as_array().context("Expected PreToolUse groups")?;
            for (i, group) in groups.iter().enumerate() {
                ensure!(
                    group.get("matcher").is_none_or(Value::is_string),
                    "Invalid Codex PreToolUse matcher"
                );
                let handlers = group
                    .get("hooks")
                    .and_then(Value::as_array)
                    .context("Expected an array of Codex PreToolUse handlers")?;
                for (j, handler) in handlers.iter().enumerate() {
                    let kind = handler
                        .get("type")
                        .and_then(Value::as_str)
                        .context("Missing Codex hook type")?;
                    if kind != "command" && handler.get("command").is_none() {
                        continue;
                    }
                    let cmd = handler
                        .get("command")
                        .and_then(Value::as_str)
                        .context("Invalid Codex hook command")?;
                    if is_rch_hook_command(cmd) {
                        ensure!(
                            kind == "command"
                                && matches!(group["matcher"].as_str(), Some("^Bash$" | "Bash"))
                                && handler
                                    .get("async")
                                    .is_none_or(|v| v.as_bool() == Some(false)),
                            "Review custom Codex RCH hook scope or type before editing"
                        );
                        let location = if is_json {
                            CodexLocation::Json(i, j)
                        } else {
                            CodexLocation::Inline(i, j)
                        };
                        let source = if is_json { json_path } else { path };
                        let key = format!("{}:pre_tool_use:{i}:{j}", source.display());
                        registrations.push(CodexRegistration {
                            location,
                            command: cmd.to_owned(),
                            matcher: group["matcher"].as_str().map(str::to_owned),
                            disabled: disabled || codex_hook_disabled(&inline["state"], &key)?,
                        });
                    }
                }
            }
        }

        // Codex keys reviews by source path and positional indices. Never move
        // a peer under another handler's saved review or disablement.
        let (source, groups, i, j) = match registrations.first().map(|r| r.location) {
            Some(CodexLocation::Json(i, j)) => (json_path, &sidecar["hooks"]["PreToolUse"], i, j),
            Some(CodexLocation::Inline(i, j)) => (path, &inline["PreToolUse"], i, j),
            _ => {
                let groups = &inline["PreToolUse"];
                (path, groups, groups.as_array().map_or(0, Vec::len), 0)
            }
        };
        let mut would_shift_state = false;
        if let Some(state) = inline.get("state") {
            let entries = state.as_object().context("Invalid Codex hooks.state")?;
            let prefix = format!("{}:pre_tool_use:", source.display());
            disabled |= codex_hook_disabled(state, &format!("{prefix}{i}:{j}"))?;
            let shifts = groups[i]["hooks"].as_array().is_some_and(|handlers| {
                j + 1 < handlers.len()
                    || (handlers.len() == 1 && groups.as_array().is_some_and(|g| i + 1 < g.len()))
            });
            would_shift_state = shifts && entries.keys().any(|key| key.starts_with(&prefix));
        }
        Ok(Self {
            toml,
            json,
            sidecar,
            registrations,
            disabled,
            would_shift_state,
        })
    }

    fn status(&self, desired: &str) -> HookStatus {
        if self.disabled {
            return HookStatus::Disabled;
        }
        match self.registrations.first() {
            None => HookStatus::NotInstalled,
            Some(r) if matches!(r.location, CodexLocation::Legacy(_)) => HookStatus::NeedsUpdate,
            Some(r) if hook_command_needs_lean_upgrade(&r.command, desired) => {
                HookStatus::NeedsUpdate
            }
            Some(_) => HookStatus::Configured,
        }
    }
}

fn edit_codex_hook(
    path: &std::path::Path,
    desired: Option<&str>,
    dry_run: bool,
) -> Result<IdempotentResult> {
    use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, value};

    let json_path = path.with_file_name("hooks.json");
    let mut config = CodexSettings::read(path, &json_path)?;
    if let Some(command) = desired {
        ensure!(
            !config.disabled,
            "Codex hooks are disabled. Review /hooks and features.hooks"
        );
        if config.status(command) == HookStatus::Configured {
            return Ok(IdempotentResult::Unchanged);
        }
    } else {
        if config.registrations.is_empty() {
            return Ok(IdempotentResult::Unchanged);
        }
        ensure!(
            !config.would_shift_state,
            "Removal would shift saved Codex hook reviews. Review /hooks first"
        );
    }
    let registration = config.registrations.first();
    if let Some(r) = registration {
        ensure!(
            is_plain_rch_hook_command(&r.command),
            "Review customized Codex RCH command before editing"
        );
    }
    // Migration fixes the registration shape. Keep an operator's pinned
    // executable unless this is specifically a legacy-to-lean upgrade.
    let desired = match (registration, desired) {
        (Some(r), Some(next))
            if matches!(r.location, CodexLocation::Legacy(_))
                && !hook_command_needs_lean_upgrade(&r.command, next) =>
        {
            Some(r.command.as_str())
        }
        _ => desired,
    };
    let location = registration.map(|r| r.location);
    if let Some(CodexLocation::Json(i, j)) = location {
        let groups = config.sidecar["hooks"]["PreToolUse"]
            .as_array_mut()
            .context("Missing Codex hook groups")?;
        let handlers = groups[i]["hooks"]
            .as_array_mut()
            .context("Missing Codex handlers")?;
        if let Some(cmd) = desired {
            handlers[j]["command"] = Value::from(cmd);
        } else {
            handlers.remove(j);
            if handlers.is_empty() {
                groups.remove(i);
            }
        }
        let content = serde_json::to_vec_pretty(&config.sidecar)?;
        config
            .json
            .publish_with_peer(&content, dry_run, Some(&config.toml))?;
        return Ok(edit_result(true, dry_run, desired.is_some()));
    }

    let mut document = config
        .toml
        .contents()
        .unwrap_or_default()
        .parse::<DocumentMut>()
        .map_err(|_| anyhow::anyhow!("Cannot safely edit Codex config.toml"))?;
    let hooks = document
        .as_table_mut()
        .entry("hooks")
        .or_insert(Item::Table(Table::new()))
        .as_table_mut()
        .context("Use a [hooks] table to edit Codex hooks")?;
    if let Some(CodexLocation::Legacy(index)) = location {
        if let Some(index) = index {
            hooks["pre_tool_use"]
                .as_array_mut()
                .context("Invalid legacy hook array")?
                .remove(index);
        } else {
            hooks.remove("pre_tool_use");
        }
    }
    if desired.is_some() || matches!(location, Some(CodexLocation::Inline(..))) {
        let groups = hooks
            .entry("PreToolUse")
            .or_insert(Item::ArrayOfTables(ArrayOfTables::new()))
            .as_array_of_tables_mut()
            .context("Use [[hooks.PreToolUse]] tables to edit Codex hooks")?;
        if let Some(CodexLocation::Inline(i, j)) = location {
            let group = groups.get_mut(i).context("Missing Codex hook group")?;
            let handlers = group["hooks"]
                .as_array_of_tables_mut()
                .context("Use [[hooks.PreToolUse.hooks]] tables to edit Codex handlers")?;
            if let Some(cmd) = desired {
                let command = handlers
                    .get_mut(j)
                    .context("Missing Codex handler")?
                    .get_mut("command")
                    .and_then(Item::as_value_mut)
                    .context("Missing Codex command")?;
                let decor = command.decor().clone();
                *command = toml_edit::Value::from(cmd);
                *command.decor_mut() = decor;
            } else {
                handlers.remove(j);
                if handlers.is_empty() {
                    groups.remove(i);
                }
            }
        } else if let Some(cmd) = desired {
            let mut handler = Table::new();
            handler["type"] = value("command");
            handler["command"] = value(cmd);
            let mut handlers = ArrayOfTables::new();
            handlers.push(handler);
            let mut group = Table::new();
            group["matcher"] = value("^Bash$");
            group["hooks"] = Item::ArrayOfTables(handlers);
            groups.push(group);
        }
    }
    // toml_edit emits trailing trivia verbatim, including an unterminated
    // comment. A later appended table header must start on its own line.
    let mut rendered = document.to_string();
    if !rendered.is_empty() && !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    config
        .toml
        .publish_with_peer(rendered.as_bytes(), dry_run, Some(&config.json))?;
    Ok(edit_result(true, dry_run, desired.is_some()))
}

fn codex_cli_config_path() -> Option<PathBuf> {
    AgentKind::CodexCli.default_config_path()
}

fn installed_codex_cli_hook_command_at_path(config_path: &std::path::Path) -> Option<String> {
    let json_path = config_path.with_file_name("hooks.json");
    let config = CodexSettings::read(config_path, &json_path).ok()?;
    config.registrations.into_iter().next().map(|r| r.command)
}

fn check_codex_cli_hook() -> Result<HookStatus> {
    let config_path = codex_cli_config_path().context("Set CODEX_HOME to an absolute path")?;
    let desired = preferred_hook_command();
    check_codex_cli_hook_at_path_with_preferred(&config_path, &desired)
}

fn check_codex_cli_hook_at_path_with_preferred(
    config_path: &std::path::Path,
    desired_command: &str,
) -> Result<HookStatus> {
    let json_path = config_path.with_file_name("hooks.json");
    let config = CodexSettings::read(config_path, &json_path)?;
    Ok(config.status(desired_command))
}

fn install_codex_cli_hook(dry_run: bool) -> Result<IdempotentResult> {
    let config_path = codex_cli_config_path().context("Set CODEX_HOME to an absolute path")?;
    let desired = preferred_hook_command();
    install_codex_cli_hook_at_path_with_preferred(&config_path, &desired, dry_run)
}

fn install_codex_cli_hook_at_path_with_preferred(
    config_path: &std::path::Path,
    desired_command: &str,
    dry_run: bool,
) -> Result<IdempotentResult> {
    edit_codex_hook(config_path, Some(desired_command), dry_run)
}

fn uninstall_codex_cli_hook(dry_run: bool) -> Result<IdempotentResult> {
    let config_path = codex_cli_config_path().context("Set CODEX_HOME to an absolute path")?;
    edit_codex_hook(&config_path, None, dry_run)
}

// === Continue.dev Hook ===

fn continue_dev_config_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".continue").join("config.json"))
}

fn check_continue_dev_hook() -> Result<HookStatus> {
    let config_path = match continue_dev_config_path() {
        Some(p) => p,
        None => return Ok(HookStatus::NotInstalled),
    };

    let config = HookSettings::read(&config_path)?.json_object()?;
    Ok(match continue_command(&config)? {
        Some(cmd) if is_rch_hook_command(cmd) => HookStatus::Configured,
        _ => HookStatus::NotInstalled,
    })
}

fn continue_command(config: &Value) -> Result<Option<&str>> {
    let Some(experimental) = config.get("experimental") else {
        return Ok(None);
    };
    ensure!(
        experimental.is_object(),
        "Expected an experimental settings object"
    );
    experimental
        .get("preCompileCommand")
        .map(|cmd| cmd.as_str().context("Expected a preCompileCommand string"))
        .transpose()
}

fn edit_continue_hook(
    path: &std::path::Path,
    desired: Option<&str>,
    dry_run: bool,
) -> Result<IdempotentResult> {
    let file = HookSettings::read(path)?;
    let mut config = file.json_object()?;
    let current = continue_command(&config)?;
    if let Some(command) = desired {
        if let Some(cmd) = current {
            ensure!(
                is_rch_hook_command(cmd),
                "Another tool owns preCompileCommand"
            );
            if !hook_command_needs_lean_upgrade(cmd, command) {
                return Ok(IdempotentResult::Unchanged);
            }
        }
        config["experimental"]["preCompileCommand"] = Value::from(command);
    } else {
        let Some(cmd) = current.filter(|cmd| is_rch_hook_command(cmd)) else {
            return Ok(IdempotentResult::Unchanged);
        };
        ensure!(
            is_plain_rch_hook_command(cmd),
            "Review customized Continue RCH command"
        );
        config["experimental"]
            .as_object_mut()
            .context("Invalid experimental settings")?
            .shift_remove("preCompileCommand");
    }
    file.publish(&serde_json::to_vec_pretty(&config)?, dry_run)?;
    Ok(edit_result(true, dry_run, desired.is_some()))
}

fn install_continue_dev_hook(dry_run: bool) -> Result<IdempotentResult> {
    let config_path = continue_dev_config_path()
        .ok_or_else(|| anyhow::anyhow!("Could not determine home directory"))?;

    edit_continue_hook(&config_path, Some(&preferred_hook_command()), dry_run)
}

fn uninstall_continue_dev_hook(dry_run: bool) -> Result<IdempotentResult> {
    let config_path = continue_dev_config_path()
        .ok_or_else(|| anyhow::anyhow!("Could not determine home directory"))?;

    edit_continue_hook(&config_path, None, dry_run)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ===== TEST: is_rch_hook_command =====

    #[test]
    fn is_rch_hook_command_matches_bare_name() {
        assert!(is_rch_hook_command("rch"));
    }

    #[test]
    fn is_rch_hook_command_matches_absolute_path() {
        assert!(is_rch_hook_command("/usr/local/bin/rch"));
        assert!(is_rch_hook_command("/home/user/.local/bin/rch"));
    }

    #[test]
    fn is_rch_hook_command_matches_with_args() {
        assert!(is_rch_hook_command("rch --some-flag"));
        assert!(is_rch_hook_command("/opt/rch/bin/rch --verbose arg"));
    }

    #[test]
    fn is_rch_hook_command_rejects_substring_false_positives() {
        // Regression: the previous `contains("rch")` implementation
        // matched any of these, which caused `rch hook uninstall` to
        // silently remove unrelated hooks from the user's settings.
        assert!(!is_rch_hook_command("search"));
        assert!(!is_rch_hook_command("/usr/bin/search"));
        assert!(!is_rch_hook_command("archive"));
        assert!(!is_rch_hook_command("rearchive"));
        assert!(!is_rch_hook_command("arch"));
        assert!(!is_rch_hook_command("rch-wkr"));
        assert!(!is_rch_hook_command("/usr/bin/rchd"));
        assert!(!is_rch_hook_command("myrchwrapper"));
        assert!(!is_rch_hook_command("rchextra"));
    }

    #[test]
    fn is_rch_hook_command_rejects_empty() {
        assert!(!is_rch_hook_command(""));
        assert!(!is_rch_hook_command("   "));
    }

    // ===== TEST: is_pre_tool_use_rch (codex CLI hook detector) =====

    fn is_pre_tool_use_rch(line: &str) -> bool {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, format!("[hooks]\n{line}\n")).unwrap();
        installed_codex_cli_hook_command_at_path(&path).is_some()
    }

    #[test]
    fn is_pre_tool_use_rch_string_bare() {
        assert!(is_pre_tool_use_rch(r#"pre_tool_use = "rch""#));
        assert!(is_pre_tool_use_rch(r#"pre_tool_use = 'rch'"#));
    }

    #[test]
    fn is_pre_tool_use_rch_string_absolute_path() {
        // Regression for #11: absolute paths must match. Sanitized environments
        // (systemd units, sandboxes) often have a bare PATH that doesn't include
        // ~/.local/bin, so users legitimately configure pre_tool_use as an absolute
        // path. The previous exact-string equality rejected these, causing
        // status/install/uninstall to silently misbehave.
        assert!(is_pre_tool_use_rch(
            r#"pre_tool_use = "/home/user/.local/bin/rch""#
        ));
        assert!(is_pre_tool_use_rch(
            r#"pre_tool_use = "/usr/local/bin/rch""#
        ));
        assert!(is_pre_tool_use_rch(r#"pre_tool_use = "/opt/rch/bin/rch""#));
    }

    #[test]
    fn is_pre_tool_use_rch_array_bare() {
        assert!(is_pre_tool_use_rch(r#"pre_tool_use = ["rch"]"#));
        assert!(is_pre_tool_use_rch(r#"pre_tool_use = ["rch", "other"]"#));
    }

    #[test]
    fn is_pre_tool_use_rch_array_absolute_path() {
        // Regression for #11: absolute paths inside array form must also match.
        assert!(is_pre_tool_use_rch(
            r#"pre_tool_use = ["/home/user/.local/bin/rch"]"#
        ));
        assert!(is_pre_tool_use_rch(
            r#"pre_tool_use = ["/usr/local/bin/rch", "other"]"#
        ));
        assert!(is_pre_tool_use_rch(
            r#"pre_tool_use = ["other", "/opt/rch/bin/rch"]"#
        ));
    }

    #[test]
    fn is_pre_tool_use_rch_rejects_substring_false_positives() {
        // The false-positive cases that motivated is_rch_hook_command's basename
        // matching also apply here — pre_tool_use="search" or "rch-wrapper" must
        // NOT match, otherwise install/uninstall would clobber unrelated hooks.
        assert!(!is_pre_tool_use_rch(r#"pre_tool_use = "search""#));
        assert!(!is_pre_tool_use_rch(r#"pre_tool_use = "/usr/bin/search""#));
        assert!(!is_pre_tool_use_rch(r#"pre_tool_use = "rch-wrapper""#));
        assert!(!is_pre_tool_use_rch(r#"pre_tool_use = "/usr/bin/rchd""#));
        assert!(!is_pre_tool_use_rch(r#"pre_tool_use = ["search"]"#));
        assert!(!is_pre_tool_use_rch(r#"pre_tool_use = ["rch-wrapper"]"#));
    }

    #[test]
    fn malformed_unquoted_toml_is_never_an_owned_registration() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        for value in ["rch", "/home/user/.local/bin/rch", "search", ""] {
            let original = format!("[hooks]\npre_tool_use = {value}");
            std::fs::write(&path, &original).unwrap();
            assert!(installed_codex_cli_hook_command_at_path(&path).is_none());
            assert!(edit_codex_hook(&path, Some("rch-hook"), false).is_err());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        }
    }

    #[test]
    fn is_pre_tool_use_rch_ignores_comment_lines() {
        // Lines fully commented out, or with the value before a `#`.
        assert!(!is_pre_tool_use_rch(r#"# pre_tool_use = "rch""#));
        assert!(is_pre_tool_use_rch(r#"pre_tool_use = "rch"  # codex hook"#));
        assert!(is_pre_tool_use_rch(
            r#"pre_tool_use = "/home/user/.local/bin/rch"  # absolute path for sandbox"#
        ));
    }

    // ===== TEST: HookStatus =====

    #[test]
    fn test_hook_status_display() {
        eprintln!("TEST START: test_hook_status_display");
        assert_eq!(HookStatus::Installed.to_string(), "Installed");
        assert_eq!(HookStatus::NeedsUpdate.to_string(), "Needs update");
        assert_eq!(HookStatus::NotInstalled.to_string(), "Not installed");
        assert_eq!(HookStatus::NotSupported.to_string(), "Not supported");
        eprintln!("TEST PASS: test_hook_status_display");
    }

    #[test]
    fn test_hook_status_equality() {
        eprintln!("TEST START: test_hook_status_equality");
        assert_eq!(HookStatus::Installed, HookStatus::Installed);
        assert_ne!(HookStatus::Installed, HookStatus::NotInstalled);
        assert_ne!(HookStatus::NeedsUpdate, HookStatus::NotSupported);
        eprintln!("TEST PASS: test_hook_status_equality");
    }

    #[test]
    fn test_hook_status_serde_roundtrip() {
        eprintln!("TEST START: test_hook_status_serde_roundtrip");
        let statuses = [
            HookStatus::Installed,
            HookStatus::Configured,
            HookStatus::Disabled,
            HookStatus::NeedsUpdate,
            HookStatus::NotInstalled,
            HookStatus::NotSupported,
        ];
        for status in statuses {
            let json = serde_json::to_string(&status).expect("serialize");
            let parsed: HookStatus = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(status, parsed);
            eprintln!("  {:?} <-> {}", status, json);
        }
        eprintln!("TEST PASS: test_hook_status_serde_roundtrip");
    }

    // ===== TEST: check_hook_status =====

    #[test]
    fn test_check_unsupported_agents() {
        eprintln!("TEST START: test_check_unsupported_agents");
        // Agents without hook support should return NotSupported
        assert_eq!(
            check_hook_status(AgentKind::Cursor).unwrap(),
            HookStatus::NotSupported
        );
        assert_eq!(
            check_hook_status(AgentKind::Aider).unwrap(),
            HookStatus::NotSupported
        );
        assert_eq!(
            check_hook_status(AgentKind::Windsurf).unwrap(),
            HookStatus::NotSupported
        );
        assert_eq!(
            check_hook_status(AgentKind::Cline).unwrap(),
            HookStatus::NotSupported
        );
        eprintln!("TEST PASS: test_check_unsupported_agents");
    }

    #[test]
    fn test_check_hook_status_all_agents_no_panic() {
        eprintln!("TEST START: test_check_hook_status_all_agents_no_panic");
        for kind in AgentKind::ALL {
            let result = check_hook_status(*kind);
            assert!(
                result.is_ok(),
                "check_hook_status({:?}) should not error",
                kind
            );
            let status = result.unwrap();
            eprintln!("  {:?}: {:?}", kind, status);

            // Verify consistency with hook_support
            if !kind.hook_support().can_install_hook() {
                assert_eq!(
                    status,
                    HookStatus::NotSupported,
                    "Agent {:?} should be NotSupported",
                    kind
                );
            }
        }
        eprintln!("TEST PASS: test_check_hook_status_all_agents_no_panic");
    }

    #[test]
    fn test_check_hook_status_supported_agents() {
        eprintln!("TEST START: test_check_hook_status_supported_agents");
        // Supported agents: ClaudeCode, GeminiCli, CodexCli, ContinueDev
        let supported = [
            AgentKind::ClaudeCode,
            AgentKind::GeminiCli,
            AgentKind::CodexCli,
            AgentKind::ContinueDev,
        ];

        for kind in supported {
            let status = check_hook_status(kind).expect("should not error");
            assert!(
                matches!(
                    status,
                    HookStatus::Installed
                        | HookStatus::Configured
                        | HookStatus::Disabled
                        | HookStatus::NeedsUpdate
                        | HookStatus::NotInstalled
                ),
                "Unexpected status for {:?}: {:?}",
                kind,
                status
            );
            eprintln!("  {:?}: {:?}", kind, status);
        }
        eprintln!("TEST PASS: test_check_hook_status_supported_agents");
    }

    // ===== TEST: install_hook / uninstall_hook =====

    #[test]
    fn test_install_hook_unsupported_agents_error() {
        eprintln!("TEST START: test_install_hook_unsupported_agents_error");
        let unsupported = [
            AgentKind::Cursor,
            AgentKind::Windsurf,
            AgentKind::Aider,
            AgentKind::Cline,
        ];

        for kind in unsupported {
            let result = install_hook(kind, true); // dry_run = true
            assert!(
                result.is_err(),
                "install_hook({:?}) should error for unsupported agent",
                kind
            );
            eprintln!("  {:?}: correctly rejected", kind);
        }
        eprintln!("TEST PASS: test_install_hook_unsupported_agents_error");
    }

    #[test]
    fn test_uninstall_hook_unsupported_agents_error() {
        eprintln!("TEST START: test_uninstall_hook_unsupported_agents_error");
        let unsupported = [
            AgentKind::Cursor,
            AgentKind::Windsurf,
            AgentKind::Aider,
            AgentKind::Cline,
        ];

        for kind in unsupported {
            let result = uninstall_hook(kind, true); // dry_run = true
            assert!(
                result.is_err(),
                "uninstall_hook({:?}) should error for unsupported agent",
                kind
            );
            eprintln!("  {:?}: correctly rejected", kind);
        }
        eprintln!("TEST PASS: test_uninstall_hook_unsupported_agents_error");
    }

    #[test]
    fn test_install_hook_dry_run_supported_agents() {
        eprintln!("TEST START: test_install_hook_dry_run_supported_agents");
        let supported = [
            AgentKind::ClaudeCode,
            AgentKind::GeminiCli,
            AgentKind::CodexCli,
            AgentKind::ContinueDev,
        ];

        for kind in supported {
            let result = install_hook(kind, true); // dry_run = true
            assert!(
                result.is_ok(),
                "install_hook({:?}, dry_run=true) should not error: {:?}",
                kind,
                result
            );
            let outcome = result.unwrap();
            eprintln!("  {:?}: {:?}", kind, outcome);
        }
        eprintln!("TEST PASS: test_install_hook_dry_run_supported_agents");
    }

    #[test]
    fn test_uninstall_hook_dry_run_supported_agents() {
        eprintln!("TEST START: test_uninstall_hook_dry_run_supported_agents");
        let supported = [
            AgentKind::ClaudeCode,
            AgentKind::GeminiCli,
            AgentKind::CodexCli,
            AgentKind::ContinueDev,
        ];

        for kind in supported {
            let result = uninstall_hook(kind, true); // dry_run = true
            assert!(
                result.is_ok(),
                "uninstall_hook({:?}, dry_run=true) should not error: {:?}",
                kind,
                result
            );
            let outcome = result.unwrap();
            eprintln!("  {:?}: {:?}", kind, outcome);
        }
        eprintln!("TEST PASS: test_uninstall_hook_dry_run_supported_agents");
    }

    // ===== TEST: TOML parsing helpers =====

    #[test]
    fn test_is_pre_tool_use_rch_string_format() {
        eprintln!("TEST START: test_is_pre_tool_use_rch_string_format");
        // Double quotes
        assert!(is_pre_tool_use_rch("pre_tool_use = \"rch\""));
        assert!(is_pre_tool_use_rch("  pre_tool_use = \"rch\"  "));
        assert!(is_pre_tool_use_rch("pre_tool_use=\"rch\""));

        // Single quotes
        assert!(is_pre_tool_use_rch("pre_tool_use = 'rch'"));

        // With comments
        assert!(is_pre_tool_use_rch("pre_tool_use = \"rch\" # comment"));

        // Not rch
        assert!(!is_pre_tool_use_rch("pre_tool_use = \"other\""));
        assert!(!is_pre_tool_use_rch("pre_tool_use = \"rch-extended\""));
        eprintln!("TEST PASS: test_is_pre_tool_use_rch_string_format");
    }

    #[test]
    fn test_is_pre_tool_use_rch_array_format() {
        eprintln!("TEST START: test_is_pre_tool_use_rch_array_format");
        // Array with rch
        assert!(is_pre_tool_use_rch("pre_tool_use = [\"rch\"]"));
        assert!(is_pre_tool_use_rch("pre_tool_use = [\"rch\", \"other\"]"));
        assert!(is_pre_tool_use_rch("pre_tool_use = [\"other\", \"rch\"]"));
        assert!(is_pre_tool_use_rch("pre_tool_use = ['rch', 'other']"));

        // Array without rch
        assert!(!is_pre_tool_use_rch("pre_tool_use = [\"other\"]"));
        assert!(!is_pre_tool_use_rch("pre_tool_use = [\"foo\", \"bar\"]"));
        eprintln!("TEST PASS: test_is_pre_tool_use_rch_array_format");
    }

    #[test]
    fn test_is_pre_tool_use_rch_edge_cases() {
        eprintln!("TEST START: test_is_pre_tool_use_rch_edge_cases");

        // Empty line
        assert!(!is_pre_tool_use_rch(""));

        // Comment line
        assert!(!is_pre_tool_use_rch("# pre_tool_use = \"rch\""));

        // Different key
        assert!(!is_pre_tool_use_rch("post_tool_use = \"rch\""));

        // No value
        assert!(!is_pre_tool_use_rch("pre_tool_use"));
        assert!(!is_pre_tool_use_rch("pre_tool_use ="));

        // rch as substring (should not match)
        assert!(!is_pre_tool_use_rch("pre_tool_use = \"rch_extended\""));
        assert!(!is_pre_tool_use_rch("pre_tool_use = \"my_rch\""));

        // Mixed quotes in array
        assert!(is_pre_tool_use_rch("pre_tool_use = [\"rch\", 'other']"));

        eprintln!("TEST PASS: test_is_pre_tool_use_rch_edge_cases");
    }

    #[test]
    fn codex_migration_distinguishes_actual_keys_sections_and_comments() {
        for (original, legacy) in [
            ("", false),
            ("# just a comment", false),
            ("  [hooks]  \n\tpre_tool_use = 'rch'", true),
            ("[hooks]\npre_tool_use = 'rch'\n[other]\nkey = 1\n", true),
            ("[hooks]\n# pre_tool_use = 'rch'\n", false),
            (
                "[hooks]\npre_tool_useful = 'rch'\npre_tool_uses = 'rch'",
                false,
            ),
            ("[hooks]\n[hooks.child]\npre_tool_use = 'rch'", false),
            ("[other]\npre_tool_use = 'rch'\n", false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("config.toml");
            std::fs::write(&path, original).unwrap();
            assert_eq!(
                installed_codex_cli_hook_command_at_path(&path).is_some(),
                legacy
            );
            edit_codex_hook(&path, Some("rch-hook"), false).unwrap();
            let installed = std::fs::read_to_string(&path).unwrap();
            assert!(installed.ends_with('\n'), "input {original:?}");
            for comment in original.lines().filter(|line| line.starts_with('#')) {
                assert!(installed.lines().any(|line| line == comment));
            }
            assert_eq!(
                edit_codex_hook(&path, Some("rch-hook"), false).unwrap(),
                IdempotentResult::Unchanged
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), installed);
            let mut actual = toml::from_str::<toml::Table>(&installed).unwrap();
            let hooks = actual.get_mut("hooks").unwrap().as_table_mut().unwrap();
            let groups = hooks.remove("PreToolUse").unwrap();
            assert_eq!(groups.as_array().unwrap().len(), 1);
            assert_eq!(groups[0]["hooks"][0]["command"].as_str(), Some("rch-hook"));
            let mut expected = toml::from_str::<toml::Table>(original).unwrap();
            if legacy {
                expected
                    .get_mut("hooks")
                    .unwrap()
                    .as_table_mut()
                    .unwrap()
                    .remove("pre_tool_use");
            } else if !expected.contains_key("hooks") {
                actual.remove("hooks");
            }
            assert_eq!(actual, expected);
        }
    }

    // ===== TEST: Config path helpers =====

    #[test]
    fn test_claude_code_settings_path() {
        eprintln!("TEST START: test_claude_code_settings_path");
        let path = claude_code_settings_path();
        if let Some(p) = &path {
            assert_eq!(p.file_name().unwrap(), "settings.json");
            assert_eq!(path, rch_common::hooks::claude_code_settings_path());
            eprintln!("  Path: {:?}", p);
        } else {
            eprintln!("  Path: None (HOME not set)");
        }
        eprintln!("TEST PASS: test_claude_code_settings_path");
    }

    #[test]
    fn test_gemini_cli_settings_path() {
        eprintln!("TEST START: test_gemini_cli_settings_path");
        let path = gemini_cli_settings_path();
        if let Some(p) = &path {
            assert!(p.to_string_lossy().contains(".gemini"));
            assert!(p.to_string_lossy().contains("settings.json"));
            eprintln!("  Path: {:?}", p);
        } else {
            eprintln!("  Path: None (HOME not set)");
        }
        eprintln!("TEST PASS: test_gemini_cli_settings_path");
    }

    #[test]
    fn test_codex_cli_config_path() {
        eprintln!("TEST START: test_codex_cli_config_path");
        let path = codex_cli_config_path();
        if let Some(p) = &path {
            assert!(p.is_absolute());
            assert!(p.ends_with("config.toml"));
            eprintln!("  Path: {:?}", p);
        } else {
            eprintln!("  Path: None (HOME not set)");
        }
        eprintln!("TEST PASS: test_codex_cli_config_path");
    }

    #[test]
    fn test_continue_dev_config_path() {
        eprintln!("TEST START: test_continue_dev_config_path");
        let path = continue_dev_config_path();
        if let Some(p) = &path {
            assert!(p.to_string_lossy().contains(".continue"));
            assert!(p.to_string_lossy().contains("config.json"));
            eprintln!("  Path: {:?}", p);
        } else {
            eprintln!("  Path: None (HOME not set)");
        }
        eprintln!("TEST PASS: test_continue_dev_config_path");
    }

    // ===== TEST: Self-Healing Hook Installation (bd-59kg) =====
    //
    // These tests use the internal `_at_path` functions directly to avoid
    // needing to manipulate HOME env var (which requires unsafe in Rust 2024).

    /// Test environment helper for isolated hook tests.
    struct TestEnv {
        temp_dir: tempfile::TempDir,
    }

    impl TestEnv {
        fn new() -> Self {
            Self {
                temp_dir: tempfile::TempDir::new().expect("Failed to create temp dir"),
            }
        }

        fn claude_dir(&self) -> std::path::PathBuf {
            self.temp_dir.path().join(".claude")
        }

        fn settings_path(&self) -> std::path::PathBuf {
            self.claude_dir().join("settings.json")
        }

        fn create_claude_dir(&self) {
            std::fs::create_dir_all(self.claude_dir()).expect("Failed to create .claude dir");
        }

        fn write_settings_json(&self, value: &serde_json::Value) {
            std::fs::write(
                self.settings_path(),
                serde_json::to_string_pretty(value).unwrap(),
            )
            .expect("Failed to write settings.json");
        }

        fn read_settings_json(&self) -> serde_json::Value {
            let content = std::fs::read_to_string(self.settings_path())
                .expect("Failed to read settings.json");
            serde_json::from_str(&content).expect("Failed to parse settings.json")
        }
    }

    #[test]
    fn claude_status_recognizes_quoted_lean_hook_and_preserves_customized_entry() {
        let env = TestEnv::new();
        env.create_claude_dir();
        let settings = serde_json::json!({
            "theme": "dark",
            "hooks": {"PreToolUse": [{
                "matcher": "Bash",
                "hooks": [
                    {"type": "command", "command": "archive --record", "timeout": 7},
                    {"type": "command", "command": "'/opt/RCH Tools/rch-hook' --quiet", "timeout": 4}
                ]
            }]}
        });
        env.write_settings_json(&settings);
        assert_eq!(
            check_claude_code_hook_at_path(&env.settings_path()).unwrap(),
            HookStatus::Installed
        );
        assert_eq!(
            install_claude_code_hook_at_path(&env.settings_path(), false).unwrap(),
            IdempotentResult::Unchanged
        );
        assert_eq!(env.read_settings_json(), settings);
    }

    #[test]
    fn codex_hook_decodes_toml_then_shell_quoting_for_lean_binary() {
        let command = shell_words::quote("/opt/user's tools,#1/rch-hook").into_owned();
        assert!(is_pre_tool_use_rch(&format!(
            "pre_tool_use = {}",
            toml::Value::String(command.clone())
        )));
        assert!(is_pre_tool_use_rch(&format!(
            "pre_tool_use = {}",
            toml::Value::Array(vec![toml::Value::String(command)])
        )));
        assert!(!is_pre_tool_use_rch("pre_tool_use = \"rch-hook"));
        assert!(!is_pre_tool_use_rch("pre_tool_use = [\"rch-hook\""));
        assert!(!is_pre_tool_use_rch("pre_tool_use = \"rch-hook-helper\""));
    }

    /// CRITICAL TEST: When ~/.claude directory doesn't exist, return NotApplicable
    /// and do NOT create the directory.
    #[test]
    fn test_install_hook_at_path_no_claude_dir_returns_not_applicable() {
        eprintln!("TEST START: test_install_hook_at_path_no_claude_dir_returns_not_applicable");
        let test_env = TestEnv::new();

        // Verify .claude doesn't exist
        assert!(
            !test_env.claude_dir().exists(),
            ".claude should not exist initially"
        );

        // Action: call install_claude_code_hook_at_path
        let result = install_claude_code_hook_at_path(&test_env.settings_path(), false);
        eprintln!("  Result: {:?}", result);

        // Assert: returns NotApplicable (not error)
        assert!(result.is_ok(), "Should not error");
        let outcome = result.unwrap();
        assert!(
            matches!(outcome, IdempotentResult::NotApplicable(_)),
            "Expected NotApplicable, got: {:?}",
            outcome
        );

        // Assert: ~/.claude was NOT created
        assert!(
            !test_env.claude_dir().exists(),
            ".claude should NOT be created"
        );

        eprintln!("TEST PASS: test_install_hook_at_path_no_claude_dir_returns_not_applicable");
    }

    /// When .claude exists but settings.json doesn't, hook should be installed.
    #[test]
    fn test_install_hook_at_path_claude_dir_exists_no_settings() {
        eprintln!("TEST START: test_install_hook_at_path_claude_dir_exists_no_settings");
        let test_env = TestEnv::new();

        // Setup: create .claude directory (user uses Claude Code)
        test_env.create_claude_dir();
        assert!(!test_env.settings_path().exists());

        // Action: install hook
        let result = install_claude_code_hook_at_path(&test_env.settings_path(), false);
        eprintln!("  Result: {:?}", result);

        // Assert: returns Changed
        assert!(result.is_ok());
        let outcome = result.unwrap();
        assert!(
            matches!(outcome, IdempotentResult::Changed),
            "Expected Changed, got: {:?}",
            outcome
        );

        // Assert: settings.json created with hook
        assert!(test_env.settings_path().exists());
        let settings = test_env.read_settings_json();
        let hooks = settings["hooks"]["PreToolUse"].as_array();
        assert!(hooks.is_some(), "PreToolUse should exist");
        let has_rch = hooks.unwrap().iter().any(|h| {
            h.get("hooks")
                .and_then(|h| h.as_array())
                .map(|arr| {
                    arr.iter().any(|entry| {
                        entry
                            .get("command")
                            .and_then(|c| c.as_str())
                            .map(is_rch_hook_command)
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(false)
        });
        assert!(has_rch, "RCH hook should be present");

        eprintln!("TEST PASS: test_install_hook_at_path_claude_dir_exists_no_settings");
    }

    /// When hook is already installed, return Unchanged.
    #[test]
    fn test_install_hook_at_path_already_installed() {
        eprintln!("TEST START: test_install_hook_at_path_already_installed");
        let test_env = TestEnv::new();

        // Setup: create .claude directory and settings with RCH hook
        test_env.create_claude_dir();
        test_env.write_settings_json(&serde_json::json!({
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "rch"
                            }
                        ]
                    }
                ]
            }
        }));

        // Action: install hook (should detect already installed)
        let result = install_claude_code_hook_at_path(&test_env.settings_path(), false);
        eprintln!("  Result: {:?}", result);

        // Assert: returns Unchanged
        assert!(result.is_ok());
        let outcome = result.unwrap();
        assert!(
            matches!(outcome, IdempotentResult::Unchanged),
            "Expected Unchanged, got: {:?}",
            outcome
        );

        // Assert: file unchanged (still only one hook)
        let settings = test_env.read_settings_json();
        let hooks = settings["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(hooks.len(), 1, "Should still have exactly one hook");

        eprintln!("TEST PASS: test_install_hook_at_path_already_installed");
    }

    /// When other hooks exist, RCH hook should be added while preserving others.
    #[test]
    fn test_install_hook_at_path_preserves_existing_hooks() {
        eprintln!("TEST START: test_install_hook_at_path_preserves_existing_hooks");
        let test_env = TestEnv::new();

        // Setup: settings.json with other hooks (e.g., DCG)
        test_env.create_claude_dir();
        test_env.write_settings_json(&serde_json::json!({
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "dcg"
                            }
                        ]
                    }
                ]
            },
            "other_setting": "preserved"
        }));

        // Action: install RCH hook
        let result = install_claude_code_hook_at_path(&test_env.settings_path(), false);
        eprintln!("  Result: {:?}", result);

        // Assert: returns Changed
        assert!(result.is_ok());
        let outcome = result.unwrap();
        assert!(
            matches!(outcome, IdempotentResult::Changed),
            "Expected Changed, got: {:?}",
            outcome
        );

        // Assert: DCG hook still present
        let settings = test_env.read_settings_json();
        let hooks = settings["hooks"]["PreToolUse"].as_array().unwrap();
        let has_dcg = hooks.iter().any(|h| {
            h.get("hooks")
                .and_then(|arr| arr.as_array())
                .map(|arr| {
                    arr.iter()
                        .any(|e| e.get("command").and_then(|c| c.as_str()) == Some("dcg"))
                })
                .unwrap_or(false)
        });
        assert!(has_dcg, "DCG hook should still be present");

        // Assert: RCH hook added
        let has_rch = hooks.iter().any(|h| {
            h.get("hooks")
                .and_then(|arr| arr.as_array())
                .map(|arr| {
                    arr.iter().any(|e| {
                        e.get("command")
                            .and_then(|c| c.as_str())
                            .map(is_rch_hook_command)
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(false)
        });
        assert!(has_rch, "RCH hook should be added");

        // Assert: other settings preserved
        assert_eq!(
            settings["other_setting"], "preserved",
            "Other settings should be preserved"
        );

        eprintln!("TEST PASS: test_install_hook_at_path_preserves_existing_hooks");
    }

    /// Invalid JSON must survive both preview and installation byte for byte.
    #[test]
    fn malformed_settings_refuse_install_and_preserve_original_bytes() {
        let test_env = TestEnv::new();

        // Setup: settings.json with invalid JSON
        test_env.create_claude_dir();
        std::fs::write(test_env.settings_path(), "{ invalid json }").unwrap();

        // A syntactically valid replacement used to pass even if the user's
        // entire policy vanished. Both preview and apply must refuse it.
        for dry in [true, false] {
            assert!(install_claude_code_hook_at_path(&test_env.settings_path(), dry).is_err());
            assert_eq!(
                std::fs::read(test_env.settings_path()).unwrap(),
                b"{ invalid json }"
            );
        }
    }

    /// Dry run should return WouldChange without modifying anything.
    #[test]
    fn test_install_hook_at_path_dry_run_no_changes() {
        eprintln!("TEST START: test_install_hook_at_path_dry_run_no_changes");
        let test_env = TestEnv::new();

        // Setup: .claude directory exists but no settings
        test_env.create_claude_dir();
        assert!(!test_env.settings_path().exists());

        // Action: install hook with dry_run = true
        let result = install_claude_code_hook_at_path(&test_env.settings_path(), true);
        eprintln!("  Result: {:?}", result);

        // Assert: returns WouldChange
        assert!(result.is_ok());
        let outcome = result.unwrap();
        assert!(
            matches!(outcome, IdempotentResult::WouldChange(_)),
            "Expected WouldChange, got: {:?}",
            outcome
        );

        // Assert: settings.json NOT created
        assert!(
            !test_env.settings_path().exists(),
            "settings.json should NOT be created in dry run"
        );

        eprintln!("TEST PASS: test_install_hook_at_path_dry_run_no_changes");
    }

    /// Check hook status on non-existent settings file returns NotInstalled.
    #[test]
    fn test_check_hook_at_path_not_exists() {
        eprintln!("TEST START: test_check_hook_at_path_not_exists");
        let test_env = TestEnv::new();
        test_env.create_claude_dir();

        let result = check_claude_code_hook_at_path(&test_env.settings_path());
        eprintln!("  Result: {:?}", result);

        assert!(result.is_ok());
        assert_eq!(result.unwrap(), HookStatus::NotInstalled);

        eprintln!("TEST PASS: test_check_hook_at_path_not_exists");
    }

    /// Check hook status when installed returns Installed.
    #[test]
    fn test_check_hook_at_path_installed() {
        eprintln!("TEST START: test_check_hook_at_path_installed");
        let test_env = TestEnv::new();
        test_env.create_claude_dir();
        test_env.write_settings_json(&serde_json::json!({
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [
                            { "type": "command", "command": "rch" }
                        ]
                    }
                ]
            }
        }));

        let result = check_claude_code_hook_at_path(&test_env.settings_path());
        eprintln!("  Result: {:?}", result);

        assert!(result.is_ok());
        assert_eq!(result.unwrap(), HookStatus::Installed);

        eprintln!("TEST PASS: test_check_hook_at_path_installed");
    }

    /// Check hook status with obsolete format returns NeedsUpdate.
    #[test]
    fn test_check_hook_at_path_needs_update() {
        eprintln!("TEST START: test_check_hook_at_path_needs_update");
        let test_env = TestEnv::new();
        test_env.create_claude_dir();
        // Obsolete format: command at top level without matcher
        test_env.write_settings_json(&serde_json::json!({
            "hooks": {
                "PreToolUse": [
                    { "command": "rch", "description": "Old format" }
                ]
            }
        }));

        let result = check_claude_code_hook_at_path(&test_env.settings_path());
        eprintln!("  Result: {:?}", result);

        assert!(result.is_ok());
        assert_eq!(result.unwrap(), HookStatus::NeedsUpdate);

        eprintln!("TEST PASS: test_check_hook_at_path_needs_update");
    }

    #[test]
    fn claude_status_flags_legacy_rch_as_needs_update_when_lean_frontend_exists() {
        let test_env = TestEnv::new();
        test_env.create_claude_dir();
        test_env.write_settings_json(&serde_json::json!({
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [
                            { "type": "command", "command": "/home/test/.local/bin/rch" }
                        ]
                    }
                ]
            }
        }));

        assert_eq!(
            check_claude_code_hook_at_path_with_preferred(
                &test_env.settings_path(),
                "/home/test/.local/bin/rch-hook"
            )
            .unwrap(),
            HookStatus::NeedsUpdate
        );
        // When no lean frontend exists, legacy `rch` remains Installed.
        assert_eq!(
            check_claude_code_hook_at_path_with_preferred(
                &test_env.settings_path(),
                "/home/test/.local/bin/rch"
            )
            .unwrap(),
            HookStatus::Installed
        );
        assert_eq!(
            installed_claude_code_hook_command_at_path(&test_env.settings_path()).as_deref(),
            Some("/home/test/.local/bin/rch")
        );
    }

    #[test]
    fn gemini_install_migrates_legacy_rch_to_lean_frontend_and_status_tracks_it() {
        let dir = tempfile::tempdir().unwrap();
        let settings_path = dir.path().join("settings.json");
        std::fs::write(
            &settings_path,
            serde_json::to_string_pretty(&serde_json::json!({
                "hooks": {
                    "pre_tool_use": [
                        { "command": "other-hook", "description": "Other" },
                        { "command": "/home/test/.local/bin/rch", "description": "Remote Compilation Helper" }
                    ]
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let lean = "/home/test/.local/bin/rch-hook";
        assert_eq!(
            check_gemini_cli_hook_at_path_with_preferred(&settings_path, lean).unwrap(),
            HookStatus::NeedsUpdate
        );

        let res =
            install_gemini_cli_hook_at_path_with_preferred(&settings_path, lean, false).unwrap();
        assert_eq!(res, IdempotentResult::Changed);
        assert_eq!(
            check_gemini_cli_hook_at_path_with_preferred(&settings_path, lean).unwrap(),
            HookStatus::Configured
        );
        assert_eq!(
            installed_gemini_cli_hook_command_at_path(&settings_path).as_deref(),
            Some(lean)
        );
        // Re-running after migration is a no-op and preserves unrelated hooks.
        assert_eq!(
            install_gemini_cli_hook_at_path_with_preferred(&settings_path, lean, false).unwrap(),
            IdempotentResult::Unchanged
        );
        let content = std::fs::read_to_string(&settings_path).unwrap();
        assert!(content.contains("other-hook"));
        let updated: Value = serde_json::from_str(&content).unwrap();
        assert_eq!(
            updated["hooks"]["pre_tool_use"].as_array().unwrap().len(),
            1
        );
        assert_eq!(updated["hooks"]["pre_tool_use"][0]["command"], "other-hook");
        let before = &updated["hooks"]["BeforeTool"];
        assert_eq!(before.as_array().unwrap().len(), 1);
        assert_eq!(before[0]["matcher"], "^run_shell_command$");
        assert_eq!(before[0]["hooks"][0]["type"], "command");
        assert_eq!(before[0]["hooks"][0]["command"], lean);
        assert_eq!(
            before[0]["hooks"][0]["description"],
            "Remote Compilation Helper"
        );
    }

    #[test]
    fn gemini_native_upgrade_and_removal_preserve_peers_and_policy() {
        use serde_json::json;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let mut expected = json!({
            "policy":{"keep":true}, "hooksConfig":{"disabled":["another"]},
            "hooks":{
                "AfterTool":[{"hooks":[{"type":"command","command":"other"}]}],
                "BeforeTool":[{"matcher":"^run_shell_command$","sequential":true,"hooks":[
                    {"type":"command","command":"rch-hook-helper"},
                    {"type":"command","name":"mine","command":"'/opt/My RCH/rch'","timeout":430},
                    {"type":"command","command":"search"}
                ]}]
            }
        });
        let original = expected.to_string();
        std::fs::write(&path, &original).unwrap();
        let install = |dry| edit_gemini_hook(&path, Some("rch-hook"), dry);
        assert!(matches!(
            install(true).unwrap(),
            IdempotentResult::WouldChange(_)
        ));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        assert_eq!(install(false).unwrap(), IdempotentResult::Changed);
        expected["hooks"]["BeforeTool"][0]["hooks"][1]["command"] = json!("rch-hook");
        let read = || serde_json::from_slice::<Value>(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(read(), expected);
        assert_eq!(install(false).unwrap(), IdempotentResult::Unchanged);
        edit_gemini_hook(&path, None, false).unwrap();
        expected["hooks"]["BeforeTool"][0]["hooks"]
            .as_array_mut()
            .unwrap()
            .remove(1);
        assert_eq!(read(), expected);
    }

    #[test]
    fn gemini_declines_ambiguous_disabled_and_custom_migrations_without_writes() {
        use serde_json::json;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let legacy = json!([{"command":"rch"}]);
        let native = json!([{"matcher":"^run_shell_command$","hooks":[
            {"type":"command","command":"rch","name":"pinned"}
        ]}]);
        for input in [
            json!({"hooksConfig":{"enabled":false}}),
            json!({"hooksConfig":{"disabled":["rch"]}}),
            json!({"hooksConfig":{"disabled":["pinned"]},"hooks":{"BeforeTool":native}}),
            json!({"hooks":{"BeforeTool":native,"pre_tool_use":legacy}}),
            json!({"hooks":{"pre_tool_use":[{"command":"rch --private"}]}}),
            json!({"hooks":{"pre_tool_use":[{"command":"rch","custom":true}]}}),
            json!({"hooks":{"BeforeTool":[{"matcher":".*","hooks":[{"type":"command","command":"rch"}]}]}}),
            json!({"hooks":{"BeforeTool":[{"hooks":[{"type":"command","command":42}]}]}}),
            json!({"hooks":{"BeforeTool":[{"hooks":[{"name":"rch","type":"command","command":"user"}]}]}}),
        ] {
            let original = input.to_string();
            std::fs::write(&path, &original).unwrap();
            for dry in [true, false] {
                let err = edit_gemini_hook(&path, Some("rch-hook"), dry).unwrap_err();
                assert!(!err.to_string().contains("--private"));
                assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
            }
        }
    }

    #[test]
    fn codex_install_migrates_legacy_rch_to_lean_frontend_and_status_tracks_it() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        std::fs::write(
            &config_path,
            "[hooks]\npre_tool_use = [\"other-hook\", \"/home/test/.local/bin/rch\"]\n",
        )
        .unwrap();

        let lean = "/home/test/.local/bin/rch-hook";
        assert_eq!(
            check_codex_cli_hook_at_path_with_preferred(&config_path, lean).unwrap(),
            HookStatus::NeedsUpdate
        );

        let res = install_codex_cli_hook_at_path_with_preferred(&config_path, lean, false).unwrap();
        assert_eq!(res, IdempotentResult::Changed);
        assert_eq!(
            check_codex_cli_hook_at_path_with_preferred(&config_path, lean).unwrap(),
            HookStatus::Configured
        );
        assert_eq!(
            installed_codex_cli_hook_command_at_path(&config_path).as_deref(),
            Some(lean)
        );
        // Re-running after migration is idempotent and preserves unrelated hooks.
        assert_eq!(
            install_codex_cli_hook_at_path_with_preferred(&config_path, lean, false).unwrap(),
            IdempotentResult::Unchanged
        );
        let content = std::fs::read_to_string(&config_path).unwrap();
        assert!(content.contains("other-hook"));
        assert!(content.contains(lean));
        let parsed: toml::Table = toml::from_str(&content).unwrap();
        let hooks = &parsed["hooks"];
        assert_eq!(hooks["pre_tool_use"].as_array().unwrap().len(), 1);
        assert_eq!(hooks["PreToolUse"][0]["matcher"].as_str(), Some("^Bash$"));
        let handler = &hooks["PreToolUse"][0]["hooks"][0];
        assert_eq!(handler["type"].as_str(), Some("command"));
        assert_eq!(handler["command"].as_str(), Some(lean));
    }

    #[test]
    fn codex_installs_a_single_nested_registration_and_preserves_policy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let desired = Some("'/home/test bin/rch-hook'");
        for dry_run in [true, false] {
            assert_eq!(
                edit_codex_hook(&path, None, dry_run).unwrap(),
                IdempotentResult::Unchanged
            );
        }
        assert!(matches!(
            edit_codex_hook(&path, desired, true).unwrap(),
            IdempotentResult::WouldChange(_)
        ));
        assert_eq!(dir.path().read_dir().unwrap().count(), 0);
        let policy =
            "# operator policy\nmodel = 'custom' # keep this\n[hooks]\npre_tool_use = 'search'\n";
        std::fs::write(&path, policy).unwrap();
        assert_eq!(
            edit_codex_hook(&path, desired, false).unwrap(),
            IdempotentResult::Changed
        );
        let installed = std::fs::read_to_string(&path).unwrap();
        assert!(installed.starts_with(policy));
        let doc = toml::from_str::<toml::Table>(&installed).unwrap();
        let groups = doc["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0]["matcher"].as_str(), Some("^Bash$"));
        assert_eq!(groups[0]["hooks"][0]["command"].as_str(), desired);
        assert_eq!(
            edit_codex_hook(&path, desired, false).unwrap(),
            IdempotentResult::Unchanged
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), installed);
        assert_eq!(
            edit_codex_hook(&path, None, false).unwrap(),
            IdempotentResult::Changed
        );
        let remaining = std::fs::read_to_string(&path).unwrap();
        assert!(remaining.starts_with(policy));
        assert!(!remaining.contains("rch-hook"));
    }

    #[test]
    fn codex_json_registration_tracks_disable_state_and_preserves_other_handlers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let json = dir.path().join("hooks.json");
        let cmd = Some("rch-hook");
        let peer = serde_json::json!({"type": "command", "command": "search", "timeout": 7});
        let document = serde_json::json!({"hooks": {"PreToolUse": [{
            "matcher": "^Bash$", "hooks": [peer, {"type": "command", "command": "rch"}]
        }]}});
        std::fs::write(&json, document.to_string()).unwrap();
        let state = format!(
            "[hooks.state.'{}:pre_tool_use:0:1']\nenabled = false\n",
            json.display()
        );
        std::fs::write(&path, &state).unwrap();
        assert_eq!(
            check_codex_cli_hook_at_path_with_preferred(&path, "rch-hook").unwrap(),
            HookStatus::Disabled
        );
        assert!(edit_codex_hook(&path, cmd, false).is_err());
        assert_eq!(
            std::fs::read_to_string(&json).unwrap(),
            document.to_string()
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), state);
        let enabled = "[features]\nhooks = true\n";
        std::fs::write(&path, enabled).unwrap();
        assert_eq!(
            edit_codex_hook(&path, cmd, false).unwrap(),
            IdempotentResult::Changed
        );
        assert_eq!(
            installed_codex_cli_hook_command_at_path(&path).as_deref(),
            cmd
        );
        assert_eq!(
            edit_codex_hook(&path, cmd, false).unwrap(),
            IdempotentResult::Unchanged
        );
        assert_eq!(
            edit_codex_hook(&path, None, false).unwrap(),
            IdempotentResult::Changed
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), enabled);
        let saved = HookSettings::read(&json).unwrap().json_object().unwrap();
        assert_eq!(
            saved["hooks"]["PreToolUse"][0]["hooks"],
            serde_json::json!([peer])
        );
    }

    #[test]
    fn codex_keeps_a_pinned_scalar_and_refuses_to_shift_another_handlers_review() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let pinned = "'/pinned tools/rch-hook'";
        std::fs::write(&path, format!("[hooks]\npre_tool_use = \"{pinned}\"\n")).unwrap();
        edit_codex_hook(&path, Some("rch-hook"), false).unwrap();
        assert_eq!(
            installed_codex_cli_hook_command_at_path(&path).as_deref(),
            Some(pinned)
        );
        let installed = std::fs::read_to_string(&path).unwrap();
        let peer = format!(
            "{installed}\n[[hooks.PreToolUse.hooks]]\ntype = 'command'\ncommand = 'other'\n\
             [hooks.state.'{}:pre_tool_use:0:1']\nenabled = false\n",
            path.display()
        );
        std::fs::write(&path, &peer).unwrap();
        for dry in [true, false] {
            let err = edit_codex_hook(&path, None, dry).unwrap_err();
            assert!(err.to_string().contains("shift saved Codex hook reviews"));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), peer);
        }
    }

    #[test]
    fn codex_ambiguous_disabled_and_invalid_config_never_gets_replaced() {
        let native = r#"{"hooks":{"PreToolUse":[{"matcher":"^Bash$","hooks":[{"type":"command","command":"rch"}]}]}}"#;
        for (toml, json) in [
            ("[hooks]\npre_tool_use = 'rch'\n", native),
            ("[hooks]\npre_tool_use = 'rch --custom'\n", "{}"),
            ("[hooks]\npre_tool_use = ['rch', 'rch']\n", "{}"),
            ("[hooks]\npre_tool_use = 'secret", "{}"),
            ("[hooks]\npre_tool_use = 3\n", "{}"),
            ("[features]\nhooks = false\n", native),
            ("[features]\ncodex_hooks = false\n", "{}"),
            ("[hooks]\n", "{"),
            ("[hooks]\n", r#"{"hooks":{},"hooks":{}}"#),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("config.toml");
            let external = dir.path().join("hooks.json");
            std::fs::write(&path, toml).unwrap();
            std::fs::write(&external, json).unwrap();
            for dry_run in [true, false] {
                let err = edit_codex_hook(&path, Some("rch-hook"), dry_run).unwrap_err();
                assert!(!format!("{err:#}").contains("secret"));
                assert_eq!(std::fs::read_to_string(&path).unwrap(), toml);
                assert_eq!(std::fs::read_to_string(&external).unwrap(), json);
                assert_eq!(dir.path().read_dir().unwrap().count(), 2);
            }
        }
    }

    #[test]
    fn other_agent_editors_refuse_malformed_or_conflicting_settings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        for original in [
            "{",
            "[]",
            r#"{"hooks":false,"experimental":[]}"#,
            r#"{"hooks":{"pre_tool_use":[{"command":"rch"},{"command":"rch-hook"}]},"experimental":{"preCompileCommand":"search"}}"#,
        ] {
            std::fs::write(&path, original).unwrap();
            for dry_run in [true, false] {
                assert!(edit_gemini_hook(&path, Some("rch-hook"), dry_run).is_err());
                assert!(edit_continue_hook(&path, Some("rch-hook"), dry_run).is_err());
                assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
                assert_eq!(dir.path().read_dir().unwrap().count(), 1);
            }
        }
    }

    /// Generated settings through every editor. What must survive is worked out from the generated parts: these tests
    /// never ask the editors' own recognition which command belongs to RCH.
    mod generated_settings {
        use super::*;
        use proptest::prelude::*;
        use serde_json::json;
        use std::path::Path;

        const LEAN: &str = "'/opt/My RCH/rch-hook'";
        const EDITORS: [Editor; 4] = [
            Editor::Claude,
            Editor::CodexToml,
            Editor::CodexJson,
            Editor::Gemini,
        ];
        /// Commands of other tools, chosen to look like RCH's.
        const PEERS: [&str; 12] = [
            "search",
            "rch-wkr",
            "rchd --check",
            "rch-hook-helper",
            "rch.sh",
            "RCH",
            "/opt/rch/search",
            "'/opt/rch hook/run' rch",
            "env RCH=1 rch",
            "sh -c 'rch --json \"$1\"' sh rch-hook",
            "notify --after rch-hook",
            "search 'unfinished rch",
        ];
        const OWNED: [(&str, Owned); 7] = [
            ("rch", Owned::Legacy),
            ("'/old tools/rch'", Owned::Legacy),
            ("rch-hook", Owned::Pinned),
            ("'/pinned tools/rch-hook'", Owned::Pinned),
            ("rch --verbose", Owned::Custom),
            ("'/old tools/rch-hook' 'my argument'", Owned::Custom),
            ("rch # reviewed", Owned::Custom),
        ];

        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Editor {
            Claude,
            CodexToml,
            CodexJson,
            Gemini,
        }

        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Owned {
            Legacy,
            Pinned,
            Custom,
        }

        #[derive(Clone, Copy, Debug)]
        enum Handler {
            Peer(&'static str),
            Rch(&'static str, Owned),
        }

        impl Handler {
            fn command(self) -> &'static str {
                match self {
                    Self::Peer(command) | Self::Rch(command, _) => command,
                }
            }
        }

        #[derive(Clone, Debug)]
        struct Group {
            shell: bool,
            handlers: Vec<Handler>,
        }

        #[derive(Clone, Debug)]
        enum File {
            Valid,
            Absent,
            Cut(prop::sample::Index),
            KeyTwice,
            Shape(usize),
        }

        #[derive(Clone, Debug)]
        struct Settings {
            /// Hook groups in the form that the agent reads today.
            groups: Vec<Group>,
            /// Hooks in the older form that RCH once wrote.
            old: Vec<Handler>,
            policy: Vec<String>,
            file: File,
        }

        #[derive(Debug)]
        enum Expected {
            Refused,
            Unchanged,
            /// The RCH commands afterwards.
            Changed(Vec<&'static str>),
        }

        fn handler() -> impl Strategy<Value = Handler> {
            prop_oneof![
                4 => prop::sample::select(&PEERS[..]).prop_map(Handler::Peer),
                1 => prop::sample::select(&OWNED[..]).prop_map(|(command, owned)| Handler::Rch(command, owned)),
            ]
        }

        fn settings() -> impl Strategy<Value = Settings> {
            let group = (
                prop::bool::weighted(0.7),
                prop::collection::vec(handler(), 0..4),
            )
                .prop_map(|(shell, handlers)| Group { shell, handlers });
            let file = prop_oneof![
                8 => Just(File::Valid),
                1 => any::<prop::sample::Index>().prop_map(File::Cut),
                1 => Just(File::KeyTwice),
            ];
            (
                prop::collection::vec(group, 0..4),
                prop_oneof![2 => Just(Vec::new()), 1 => prop::collection::vec(handler(), 1..3)],
                prop::collection::vec("[ -~é]{0,12}", 0..3),
                file,
            )
                .prop_map(|(groups, old, policy, file)| Settings {
                    groups,
                    old,
                    policy,
                    file,
                })
        }

        impl Editor {
            fn shell(self) -> &'static str {
                match self {
                    Self::Claude => "Bash",
                    Self::CodexToml | Self::CodexJson => "^Bash$",
                    Self::Gemini => "^run_shell_command$",
                }
            }

            fn event(self) -> &'static str {
                match self {
                    Self::Gemini => "BeforeTool",
                    _ => "PreToolUse",
                }
            }

            /// The file under test, then the other one the agent merges with it.
            fn files(self) -> [&'static str; 2] {
                match self {
                    Self::CodexToml => ["config.toml", "hooks.json"],
                    Self::CodexJson => ["hooks.json", "config.toml"],
                    Self::Claude | Self::Gemini => ["settings.json", "absent"],
                }
            }

            fn edit(
                self,
                dir: &Path,
                desired: Option<&str>,
                dry_run: bool,
            ) -> Result<IdempotentResult> {
                match self {
                    Self::Claude => HookSettings::read(&dir.join("settings.json"))?
                        .edit_claude(desired, dry_run)
                        .map(|changed| edit_result(changed, dry_run, desired.is_some())),
                    Self::Gemini => edit_gemini_hook(&dir.join("settings.json"), desired, dry_run),
                    Self::CodexToml | Self::CodexJson => {
                        edit_codex_hook(&dir.join("config.toml"), desired, dry_run)
                    }
                }
            }

            /// Settings with one value of a wrong type.
            fn misshapen(self, number: usize) -> Value {
                let shell = self.shell();
                let event = match number {
                    0 => return json!({"hooks": 3}),
                    1 => json!({}),
                    2 => json!([{"matcher": 5, "hooks": []}]),
                    3 => json!([{"matcher": shell, "hooks": {}}]),
                    _ => {
                        json!([{"matcher": shell, "hooks": [{"type": "command", "command": 7}]}])
                    }
                };
                json!({"policy": "keep", "hooks": {self.event(): event}})
            }
        }

        impl Settings {
            fn json(&self, editor: Editor, old: bool) -> String {
                let mut number = 1000;
                let mut entry = |handler: &Handler| {
                    number += 1;
                    json!({"type": "command", "command": handler.command(), "timeout": number})
                };
                let mut groups = Vec::new();
                for group in &self.groups {
                    let matcher = if group.shell { editor.shell() } else { "Edit" };
                    let handlers: Vec<_> = group.handlers.iter().map(&mut entry).collect();
                    groups.push(json!({"matcher": matcher, "hooks": handlers}));
                }
                let mut hooks = json!({});
                if old && editor == Editor::Claude {
                    groups.extend(self.old.iter().enumerate().map(|(index, handler)| {
                        if index == 0 {
                            handler.command().into()
                        } else {
                            entry(handler)
                        }
                    }));
                } else if old && !self.old.is_empty() {
                    let old = self.old.iter();
                    hooks["pre_tool_use"] = old
                        .map(|h| json!({"command": h.command(), "description": "old"}))
                        .collect();
                }
                hooks[editor.event()] = groups.into();
                hooks["Stop"] = json!([{"hooks": [{"type": "command", "command": "rch"}]}]);
                hooks["AfterAll"] = json!([]);
                json!({"zebra": self.policy, "hooks": hooks, "alpha": {"z": 1, "a": [null, 2.5]}})
                    .to_string()
            }

            fn toml(&self, groups: bool) -> String {
                let quoted = |text: &str| Value::from(text).to_string();
                let mut text = format!(
                    "# my settings, keep\nzebra = {} # keep this too\n\n[hooks]\n",
                    json!(self.policy)
                );
                let old: Vec<_> = self.old.iter().map(|h| quoted(h.command())).collect();
                match old.as_slice() {
                    [] => {}
                    [one] => text += &format!("pre_tool_use = {one}\n"),
                    many => text += &format!("pre_tool_use = [{}]\n", many.join(", ")),
                }
                text += "[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = \"command\"\ncommand = \"rch\" # keep\n";
                let mut number = 1000;
                for group in self.groups.iter().filter(|_| groups) {
                    let matcher = if group.shell { "^Bash$" } else { "Edit" };
                    text += &format!("\n[[hooks.PreToolUse]]\nmatcher = \"{matcher}\"\n");
                    if group.handlers.is_empty() {
                        text += "hooks = []\n";
                    }
                    for handler in &group.handlers {
                        number += 1;
                        let note = match handler {
                            Handler::Peer(_) => "keep",
                            Handler::Rch(..) => "RCH",
                        };
                        text += &format!(
                            "[[hooks.PreToolUse.hooks]]\ntype = \"command\"\ncommand = {} # {note} {number}\ntimeout = {number}\n",
                            quoted(handler.command())
                        );
                    }
                }
                text + "\n[last]\nz = 1\na = 2 # keep the end\n"
            }

            /// Contents of the two files, or `None` for one that doesn't exist. Damage goes into the first.
            fn render(&self, editor: Editor) -> Option<[Option<String>; 2]> {
                let text = match editor {
                    Editor::CodexToml => self.toml(true),
                    Editor::CodexJson => self.json(editor, false),
                    Editor::Claude | Editor::Gemini => self.json(editor, true),
                };
                let text = match (&self.file, editor) {
                    (File::Valid, _) => Some(text),
                    (File::Absent, _) => None,
                    (File::Cut(index), _) => {
                        let mut end = index.index(text.len());
                        while !text.is_char_boundary(end) {
                            end -= 1;
                        }
                        let cut = text[..end].to_owned();
                        // Unlike JSON, TOML can still be complete after a cut.
                        if editor == Editor::CodexToml
                            && toml::from_str::<toml::Table>(&cut).is_ok()
                        {
                            return None;
                        }
                        Some(cut)
                    }
                    (File::KeyTwice, Editor::CodexToml) => Some(format!("zebra = 0\n{text}")),
                    (File::KeyTwice, _) => Some(format!("{{\"zebra\":0,{}", &text[1..])),
                    (File::Shape(number), Editor::CodexToml) => {
                        Some(toml::to_string(&editor.misshapen(*number)).unwrap())
                    }
                    (File::Shape(number), _) => Some(editor.misshapen(*number).to_string()),
                };
                let other = match editor {
                    Editor::CodexJson if !matches!(self.file, File::Absent) => {
                        Some(self.toml(false))
                    }
                    _ => None,
                };
                Some([text, other])
            }

            fn expected(&self, editor: Editor, install: bool) -> Expected {
                if matches!(self.file, File::Cut(_) | File::KeyTwice | File::Shape(_)) {
                    return Expected::Refused;
                }
                let grouped = self.groups.iter();
                let grouped = grouped.flat_map(|g| g.handlers.iter().map(|h| (*h, Some(g.shell))));
                let all = grouped.chain(self.old.iter().map(|h| (*h, None)));
                let owned: Vec<_> = all
                    .filter_map(|(handler, shell)| match handler {
                        Handler::Rch(command, kind) => Some((command, kind, shell)),
                        Handler::Peer(_) => None,
                    })
                    .collect();
                let (command, kind, shell) = match owned.as_slice() {
                    [] if install => return Expected::Changed(vec![LEAN]),
                    [] => return Expected::Unchanged,
                    [one] => *one,
                    _ => return Expected::Refused,
                };
                match (install, kind, shell) {
                    // RCH in a group for other tools: someone changed its scope.
                    (_, _, Some(false)) | (false, Owned::Custom, _) => Expected::Refused,
                    (false, ..) => Expected::Changed(vec![]),
                    (true, Owned::Legacy, _) => Expected::Changed(vec![LEAN]),
                    (true, _, Some(true)) => Expected::Unchanged,
                    (true, Owned::Pinned, None) => Expected::Changed(vec![command]),
                    (true, Owned::Custom, None) if editor == Editor::Claude => {
                        Expected::Changed(vec![command])
                    }
                    (true, Owned::Custom, None) => Expected::Refused,
                }
            }
        }

        /// Every file in the directory except the backups, with its mode.
        fn listing(dir: &Path) -> Vec<(String, u32, String)> {
            let mut found: Vec<_> = dir
                .read_dir()
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .map(|path| {
                    #[cfg(unix)]
                    let mode = std::os::unix::fs::MetadataExt::mode(&path.metadata().unwrap());
                    #[cfg(not(unix))]
                    let mode = 0;
                    let name = path.file_name().unwrap().to_string_lossy().into_owned();
                    (name, mode & 0o777, std::fs::read_to_string(path).unwrap())
                })
                .filter(|(name, ..)| !name.contains(".bak."))
                .collect();
            found.sort();
            found
        }

        /// Take the RCH handlers out of the hook lists that RCH edits, with every list this leaves empty. The rest is
        /// text, so that a changed key order counts as a difference.
        fn split(editor: Editor, dir: &Path) -> (String, Vec<Value>) {
            fn take(handler: &Value, found: &mut Vec<Value>) -> bool {
                let command = handler.as_str().or_else(|| handler["command"].as_str());
                let ours = command.is_some_and(|command| {
                    command == LEAN || OWNED.iter().any(|(owned, _)| *owned == command)
                });
                if ours {
                    found.push(handler.clone());
                }
                ours
            }
            let mut found = Vec::new();
            let mut rest = String::new();
            for name in editor.files() {
                let Ok(text) = std::fs::read_to_string(dir.join(name)) else {
                    continue;
                };
                let mut document = if name.ends_with(".toml") {
                    serde_json::to_value(toml::from_str::<toml::Table>(&text).unwrap()).unwrap()
                } else {
                    serde_json::from_str(&text).unwrap()
                };
                let root = document.as_object_mut().unwrap();
                if let Some(hooks) = root.get_mut("hooks").and_then(Value::as_object_mut) {
                    for list in [editor.event(), "pre_tool_use"] {
                        let empty = match hooks.get_mut(list) {
                            Some(Value::Array(entries)) => {
                                entries.retain_mut(|entry| match entry.get_mut("hooks") {
                                    Some(inner) => {
                                        let inner = inner.as_array_mut().unwrap();
                                        inner.retain(|handler| !take(handler, &mut found));
                                        !inner.is_empty()
                                    }
                                    None => !take(entry, &mut found),
                                });
                                entries.is_empty()
                            }
                            Some(one) => take(one, &mut found),
                            None => false,
                        };
                        if empty {
                            hooks.shift_remove(list);
                        }
                    }
                    if hooks.is_empty() {
                        root.shift_remove("hooks");
                    }
                }
                rest += &format!("{name}: {document}\n");
            }
            (rest, found)
        }

        fn check(settings: &Settings, editor: Editor) -> Result<(), TestCaseError> {
            let Some(files) = settings.render(editor) else {
                return Ok(());
            };
            for desired in [Some(LEAN), None] {
                let directory = tempfile::tempdir().unwrap();
                let dir = directory.path();
                for (name, text) in editor.files().into_iter().zip(&files) {
                    if let Some(text) = text {
                        std::fs::write(dir.join(name), text).unwrap();
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            let mode = std::fs::Permissions::from_mode(0o640);
                            std::fs::set_permissions(dir.join(name), mode).unwrap();
                        }
                    }
                }
                let action = if desired.is_some() {
                    "install"
                } else {
                    "removal"
                };
                let before = listing(dir);
                let expected = settings.expected(editor, desired.is_some());
                let preview = editor.edit(dir, desired, true);
                prop_assert_eq!(&before, &listing(dir), "{:?}: the preview wrote", editor);
                prop_assert_eq!(dir.read_dir().unwrap().count(), before.len());
                let split_before = match expected {
                    Expected::Changed(_) => Some(split(editor, dir)),
                    _ => None,
                };
                let edited = editor.edit(dir, desired, false);
                let after = listing(dir);
                let commands = match expected {
                    Expected::Refused | Expected::Unchanged => {
                        let refused = matches!(expected, Expected::Refused);
                        for result in [preview, edited] {
                            match result {
                                Err(_) if refused => {}
                                Ok(IdempotentResult::Unchanged) if !refused => {}
                                other => prop_assert!(
                                    false,
                                    "{editor:?} {action}: {other:?}, expected {expected:?}"
                                ),
                            }
                        }
                        prop_assert_eq!(&before, &after, "{:?} {} wrote", editor, action);
                        prop_assert_eq!(dir.read_dir().unwrap().count(), before.len());
                        continue;
                    }
                    Expected::Changed(commands) => commands,
                };
                prop_assert!(
                    matches!(&preview, Ok(IdempotentResult::WouldChange(_))),
                    "{editor:?} {action} preview: {preview:?}"
                );
                prop_assert!(
                    matches!(&edited, Ok(IdempotentResult::Changed)),
                    "{editor:?} {action}: {edited:?}"
                );
                #[cfg(unix)]
                for (name, mode, _) in &after {
                    let known = before.iter().any(|(old, ..)| old == name);
                    prop_assert_eq!(*mode, if known { 0o640 } else { 0o600 }, "{}", name);
                }
                let changed = before.iter().filter(|file| !after.contains(file)).count();
                prop_assert!(changed <= 1, "{editor:?} {action} changed both files");

                let found = |found: &[Value]| -> Vec<String> {
                    let command = |h: &Value| h.as_str().or(h["command"].as_str()).unwrap().into();
                    found.iter().map(command).collect()
                };
                let (rest, owned_before) = split_before.unwrap();
                let (rest_after, owned) = split(editor, dir);
                if before.is_empty() {
                    prop_assert!(rest_after.ends_with(": {}\n"), "{rest_after}");
                } else {
                    prop_assert_eq!(&rest, &rest_after, "{:?} {}", editor, action);
                }
                prop_assert_eq!(&found(&owned), &commands, "{:?} {}", editor, action);
                if let ([was], [now]) = (owned_before.as_slice(), owned.as_slice())
                    && was.get("timeout").is_some()
                {
                    let mut was = was.clone();
                    was["command"] = now["command"].clone();
                    prop_assert_eq!(&was, now, "{:?}: the hook lost a setting", editor);
                }
                for (.., text) in before.iter().filter(|(name, ..)| name.ends_with(".toml")) {
                    for line in text.lines().filter(|line| line.contains("# ")) {
                        let kept = after
                            .iter()
                            .any(|(.., text)| text.lines().any(|l| l == line));
                        prop_assert!(
                            kept || !line.contains("keep"),
                            "{editor:?} {action} lost: {line}"
                        );
                    }
                }

                prop_assert_eq!(
                    editor.edit(dir, desired, false).unwrap(),
                    IdempotentResult::Unchanged
                );
                prop_assert_eq!(
                    &after,
                    &listing(dir),
                    "{:?}: a repeated {} wrote",
                    editor,
                    action
                );
                // An installed hook can be removed and put back.
                let custom = commands
                    .iter()
                    .any(|c| OWNED.contains(&(*c, Owned::Custom)));
                if desired.is_some() && !custom {
                    editor.edit(dir, None, false).unwrap();
                    let (rest_removed, owned) = split(editor, dir);
                    prop_assert_eq!(&rest_after, &rest_removed, "{:?}: after removal", editor);
                    prop_assert_eq!(found(&owned), Vec::<String>::new());
                    editor.edit(dir, desired, false).unwrap();
                    let (rest_again, owned) = split(editor, dir);
                    prop_assert_eq!(&rest_after, &rest_again, "{:?}: installed again", editor);
                    prop_assert_eq!(found(&owned), vec![LEAN]);
                }
            }
            Ok(())
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(48))]
            #[test]
            fn edits_touch_only_the_rch_hook(settings in settings()) {
                for editor in EDITORS {
                    check(&settings, editor)?;
                }
            }
        }

        #[test]
        fn absent_and_misshapen_settings() {
            let shapes = (0..5).map(File::Shape);
            for file in std::iter::once(File::Absent).chain(shapes) {
                let settings = Settings {
                    groups: vec![],
                    old: vec![],
                    policy: vec![],
                    file,
                };
                for editor in EDITORS {
                    if let Err(error) = check(&settings, editor) {
                        panic!("{settings:?} {editor:?}: {error}");
                    }
                }
            }
        }
    }
}
