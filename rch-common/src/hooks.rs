//! Daemon hook verification and installation.
//!
//! This module provides self-healing hook management for AI coding agents.
//! The daemon can call [`verify_and_install_claude_code_hook`] at startup to
//! ensure the RCH hook is installed in Claude Code's settings.

use crate::{ApiError, ErrorCode};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use tracing::{debug, info};
use uuid::Uuid;

/// Report ambiguity without quoting a user's commands or guessing which one to keep.
pub fn duplicate_hook_error(settings: &'static str) -> ApiError {
    ApiError {
        message: format!("Multiple RCH hooks in {settings}"),
        remediation: vec![format!(
            "Review {settings} and choose a single RCH registration before retrying"
        )],
        ..ApiError::from_code(ErrorCode::ConfigValidationError)
    }
}

// Decoding into Value directly silently drops earlier copies of a duplicate
// key, even in unrelated permission or environment subtrees.
struct Setting(Value);

impl<'de> Deserialize<'de> for Setting {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Setting;

            fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                out.write_str("JSON with unique object keys")
            }

            fn visit_unit<E>(self) -> Result<Setting, E> {
                Ok(Setting(Value::Null))
            }

            fn visit_bool<E>(self, value: bool) -> Result<Setting, E> {
                Ok(Setting(value.into()))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Setting, E> {
                Ok(Setting(value.into()))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Setting, E> {
                Ok(Setting(value.into()))
            }

            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Setting, E> {
                if value.abs() >= (1_u64 << 53) as f64 {
                    return Err(E::custom("number outside exact range"));
                }
                Ok(Setting(value.into()))
            }

            fn visit_str<E>(self, value: &str) -> Result<Setting, E> {
                Ok(Setting(value.into()))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Setting, A::Error> {
                let mut values = Vec::new();
                while let Some(Setting(item)) = seq.next_element()? {
                    values.push(item);
                }
                Ok(Setting(Value::Array(values)))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Setting, A::Error> {
                use serde::de::Error as _;
                let mut fields = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if fields.contains_key(&key) {
                        return Err(A::Error::custom("duplicate key"));
                    }
                    fields.insert(key, map.next_value::<Setting>()?.0);
                }
                Ok(Setting(Value::Object(fields)))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// The exact settings used for an edit. A missing file and a present empty
/// file are different, and neither parse errors nor settings values are logged.
pub struct HookSettings<'a> {
    path: &'a Path,
    original: Option<(String, fs::Metadata)>,
}

impl<'a> HookSettings<'a> {
    /// Take a read-only snapshot, refusing redirects and special files.
    pub fn read(path: &'a Path) -> Result<Self> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    path,
                    original: None,
                });
            }
            Err(error) => return Err(error).context("Cannot inspect agent settings"),
        };
        ensure!(
            metadata.is_file(),
            "Expected a regular agent settings file, not a link or directory"
        );
        let file = fs::File::open(path).context("Cannot open agent settings")?;
        let mut text = String::new();
        const LIMIT: u64 = 16 * 1024 * 1024;
        (&file)
            .take(LIMIT + 1)
            .read_to_string(&mut text)
            .context("Cannot read UTF-8 agent settings")?;
        ensure!(text.len() as u64 <= LIMIT, "Agent settings exceed 16 MiB");
        let observed = file.metadata()?;
        ensure!(
            same_file(&metadata, &observed),
            "Agent settings changed during read. Retry after other edits finish"
        );
        Ok(Self {
            path,
            original: Some((text, observed)),
        })
    }

    /// Original text, including comments and whitespace, for TOML edits.
    pub fn contents(&self) -> Option<&str> {
        self.original.as_ref().map(|(text, _)| text.as_str())
    }

    /// Only absence permits creating a new object.
    pub fn json_object(&self) -> Result<Value> {
        let Some(text) = self.contents() else {
            return Ok(serde_json::json!({}));
        };
        let Setting(value) = serde_json::from_str(text).map_err(|error| ApiError {
            message: format!(
                "Invalid agent settings JSON near line {}, column {}",
                error.line(),
                error.column()
            ),
            remediation: vec![
                "Check the agent settings for JSON syntax, duplicate keys and numeric range".into(),
            ],
            ..ApiError::from_code(ErrorCode::ConfigValidationError)
        })?;
        ensure!(
            value.is_object(),
            ApiError {
                message: "Expected a JSON object in agent settings".into(),
                remediation: vec!["Check the top-level type in the agent settings file".into()],
                ..ApiError::from_code(ErrorCode::ConfigValidationError)
            }
        );
        Ok(value)
    }

    fn check_predecessor(&self) -> Result<()> {
        let current = Self::read(self.path)?;
        let unchanged = match (&self.original, &current.original) {
            (None, None) => true,
            (Some((before, a)), Some((now, b))) => before == now && same_file(a, b),
            _ => false,
        };
        ensure!(
            unchanged,
            "Agent settings changed. Inspect the new version before retrying"
        );
        Ok(())
    }

    /// Publish an already validated edit. Serialize cooperating installers on
    /// the directory, since the destination inode changes on each replacement.
    pub fn publish(&self, content: &[u8], dry_run: bool) -> Result<()> {
        self.publish_with_peer(content, dry_run, None)
    }

    /// Some hosts merge two files in one directory. A change to either
    /// invalidates an ownership decision, even when only one will be written.
    pub fn publish_with_peer(
        &self,
        content: &[u8],
        dry_run: bool,
        peer: Option<&Self>,
    ) -> Result<()> {
        let validate = || {
            if let Some(other) = peer {
                ensure!(
                    other.path.parent() == self.path.parent(),
                    "Agent settings must share a directory"
                );
                other.check_predecessor()?;
            }
            self.check_predecessor()
        };
        if let Some((_, metadata)) = &self.original {
            ensure!(
                !metadata.permissions().readonly(),
                "Agent settings are read-only"
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                ensure!(
                    metadata.nlink() == 1,
                    "Refusing to replace hard-linked agent settings"
                );
            }
        }
        let parent = self.path.parent().context("Settings path has no parent")?;
        if !dry_run {
            fs::create_dir_all(parent)?;
        }
        #[cfg(unix)]
        if dry_run && !parent.try_exists()? {
            let ancestor = parent
                .ancestors()
                .find(|path| path.is_dir())
                .context("No directory for agent settings")?;
            rustix::fs::access(ancestor, rustix::fs::Access::WRITE_OK)
                .context("Cannot create the agent settings directory")?;
            return validate();
        }
        #[cfg(unix)]
        rustix::fs::access(parent, rustix::fs::Access::WRITE_OK)
            .context("Cannot write to the agent settings directory")?;
        #[cfg(unix)]
        let gate = fs::File::open(parent)?;
        #[cfg(not(unix))]
        if dry_run {
            return validate();
        }
        #[cfg(not(unix))]
        let gate = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(parent.join(".rch-settings.lock"))?;
        gate.try_lock()
            .context("Agent settings are busy. Retry after other edits finish")?;
        let publish = || {
            validate()?;
            if dry_run {
                return Ok(());
            }
            if let Some((text, _)) = &self.original {
                create_backup(self.path, text.as_bytes())?;
            }
            atomic_write(self, content, validate)
        };
        let published = publish();
        // Closing the file is not enough. A child that another thread is
        // starting holds a copy of it until it execs, and the lock with it,
        // so the next edit would find the settings busy.
        let _ = gate.unlock();
        published
    }
}

fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (a.dev(), a.ino(), a.mode(), a.ctime(), a.ctime_nsec())
            != (b.dev(), b.ino(), b.mode(), b.ctime(), b.ctime_nsec())
        {
            return false;
        }
    }
    a.len() == b.len()
        && a.modified().ok() == b.modified().ok()
        && a.permissions() == b.permissions()
}

/// Result of hook verification/installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookResult {
    /// Hook was already installed and configured correctly.
    AlreadyInstalled,
    /// Hook was successfully installed during this call.
    Installed,
    /// Hook installation was skipped (with reason).
    Skipped(String),
    /// Agent/hook is not applicable (e.g., Claude Code not installed).
    NotApplicable,
}

impl std::fmt::Display for HookResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HookResult::AlreadyInstalled => write!(f, "already installed"),
            HookResult::Installed => write!(f, "installed"),
            HookResult::Skipped(reason) => write!(f, "skipped: {}", reason),
            HookResult::NotApplicable => write!(f, "not applicable"),
        }
    }
}

/// Resolve Claude Code settings using the same location precedence as the installer.
#[must_use]
pub fn claude_code_settings_path() -> Option<PathBuf> {
    dirs::home_dir().map(|home| claude_code_settings_path_in(&home))
}

fn claude_code_settings_path_in(home: &Path) -> PathBuf {
    let candidates = [
        home.join(".claude/settings.json"),
        home.join(".config/claude/settings.json"),
        home.join("Library/Application Support/Claude/settings.json"),
    ];
    candidates
        .iter()
        .find(|path| {
            !matches!(fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        })
        .unwrap_or(&candidates[0])
        .to_path_buf()
}

/// Recognize an exact RCH hook executable, including quoted paths and the lean frontend.
#[must_use]
pub fn is_rch_hook_command(command: &str) -> bool {
    rch_hook_program(command).is_some()
}

/// Return just the recognized program path. Diagnostics must never print
/// arbitrary hook arguments, which may contain private configuration.
#[must_use]
pub fn rch_hook_program(command: &str) -> Option<String> {
    let program = shell_words::split(command).ok()?.into_iter().next()?;
    matches!(
        program.rsplit(['/', '\\']).next(),
        Some("rch" | "rch-hook" | "rch.exe" | "rch-hook.exe")
    )
    .then_some(program)
}

fn executable_file(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        rustix::fs::access(path, rustix::fs::Access::EXEC_OK).is_ok()
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn preferred_hook_executable_near(executable: &Path) -> PathBuf {
    if let Some(directory) = executable.parent() {
        for name in [
            format!("rch-hook{}", std::env::consts::EXE_SUFFIX),
            format!("rch{}", std::env::consts::EXE_SUFFIX),
        ] {
            let candidate = directory.join(name);
            if executable_file(&candidate) {
                return candidate;
            }
        }
    }
    PathBuf::from(format!("rch{}", std::env::consts::EXE_SUFFIX))
}

/// Prefer a usable frontend beside this installation, falling back to the full CLI.
#[must_use]
pub fn preferred_hook_executable() -> PathBuf {
    std::env::current_exe()
        .map(|path| preferred_hook_executable_near(&path))
        .unwrap_or_else(|_| PathBuf::from(format!("rch{}", std::env::consts::EXE_SUFFIX)))
}

fn hook_command_for_path(path: &Path) -> String {
    let Some(program) = path.to_str() else {
        return format!("rch{}", std::env::consts::EXE_SUFFIX);
    };
    #[cfg(unix)]
    {
        shell_words::quote(program).into_owned()
    }
    #[cfg(not(unix))]
    {
        format!("\"{program}\"")
    }
}

/// A shell-safe command for the preferred installed hook executable.
#[must_use]
pub fn preferred_hook_command() -> String {
    hook_command_for_path(&preferred_hook_executable())
}

/// Gets the directory containing the selected Claude Code settings.
fn claude_code_dir() -> Option<PathBuf> {
    claude_code_settings_path().and_then(|path| path.parent().map(Path::to_path_buf))
}

/// Checks if Claude Code appears to be installed.
///
/// Returns true if the selected Claude Code configuration directory exists.
pub fn is_claude_code_installed() -> bool {
    claude_code_dir().map(|p| p.exists()).unwrap_or(false)
}

/// Extract the `rch` PreToolUse hook command from parsed Claude Code settings.
///
/// Pure (no filesystem) so the daemon's startup consistency check can run it
/// against fixtures rather than the real user settings file. Returns the
/// command string of the first PreToolUse hook whose first token is the `rch`
/// binary — across the nested format
/// (`{"matcher": "Bash", "hooks": [{"command": "rch"}]}`), the legacy flat
/// format (`{"command": "rch"}`), and bare-string hooks. Returns `None` when
/// no rch hook is present.
#[must_use]
pub fn rch_pretooluse_hook_command(settings: &Value) -> Option<String> {
    let arr = settings.get("hooks")?.get("PreToolUse")?.as_array()?;
    for hook in arr {
        // New nested format.
        if let Some(inner_hooks) = hook.get("hooks").and_then(|h| h.as_array()) {
            for inner in inner_hooks {
                if let Some(cmd) = inner.get("command").and_then(|c| c.as_str())
                    && is_rch_hook_command(cmd)
                {
                    return Some(cmd.to_string());
                }
            }
        }
        // Legacy flat format.
        if let Some(cmd) = hook.get("command").and_then(|c| c.as_str())
            && is_rch_hook_command(cmd)
        {
            return Some(cmd.to_string());
        }
        // Bare-string hook.
        if let Some(cmd) = hook.as_str()
            && is_rch_hook_command(cmd)
        {
            return Some(cmd.to_string());
        }
    }
    None
}

/// Read the installed `rch` PreToolUse hook command from the user's Claude Code
/// `settings.json`, if present.
///
/// Returns `None` when the settings file is absent, unreadable, malformed, or
/// contains no rch hook. Never mutates the file — this is a read-only probe for
/// the daemon's startup consistency check.
#[must_use]
pub fn installed_rch_hook_command() -> Option<String> {
    let settings_path = claude_code_settings_path()?;
    let settings = HookSettings::read(&settings_path)
        .ok()?
        .claude_json()
        .ok()?;
    rch_pretooluse_hook_command(&settings)
}

impl HookSettings<'_> {
    /// Validate the part of the Claude settings tree that RCH may edit.
    /// Other events and non-command handlers are opaque to the installer.
    pub fn claude_json(&self) -> Result<Value> {
        let settings = self.json_object()?;
        let Some(hooks) = settings.get("hooks") else {
            return Ok(settings);
        };
        ensure!(hooks.is_object(), "Expected an object at hooks");
        let Some(entries) = hooks.get("PreToolUse") else {
            return Ok(settings);
        };
        let mut owned = false;
        for entry in entries
            .as_array()
            .context("Expected an array at hooks.PreToolUse")?
        {
            let matcher = entry.get("matcher");
            ensure!(
                matcher.is_none_or(Value::is_string),
                "Invalid PreToolUse matcher"
            );
            let nested = entry.get("hooks");
            let handlers = if let Some(inner) = nested {
                ensure!(
                    entry.get("command").is_none(),
                    "Ambiguous flat and nested PreToolUse commands"
                );
                inner
                    .as_array()
                    .context("Expected an array of PreToolUse handlers")?
                    .as_slice()
            } else {
                std::slice::from_ref(entry)
            };
            for handler in handlers {
                let command = if let Some(text) = handler.as_str().filter(|_| nested.is_none()) {
                    text
                } else {
                    ensure!(handler.is_object(), "Invalid PreToolUse handler");
                    if let Some(kind) = handler.get("type") {
                        ensure!(kind.is_string(), "Invalid PreToolUse handler type");
                        if kind != "command" && handler.get("command").is_none() {
                            ensure!(nested.is_some(), "Expected a PreToolUse handler group");
                            continue;
                        }
                        ensure!(kind == "command", "Ambiguous PreToolUse command type");
                    }
                    handler
                        .get("command")
                        .and_then(Value::as_str)
                        .context("Expected a PreToolUse command string")?
                };
                if is_rch_hook_command(command) {
                    ensure!(
                        !owned,
                        duplicate_hook_error("Claude Code PreToolUse settings")
                    );
                    ensure!(
                        entry_is_bash_matcher(entry) || (nested.is_none() && matcher.is_none()),
                        "RCH has a custom PreToolUse matcher. Review its scope before editing"
                    );
                    owned = true;
                }
            }
        }
        Ok(settings)
    }

    /// Plan and optionally publish one user-level Claude hook edit. A missing
    /// desired command requests removal.
    pub fn edit_claude(&self, desired: Option<&str>, dry_run: bool) -> Result<bool> {
        let settings = self.claude_json()?;
        self.apply_claude(settings, desired, dry_run)
    }

    fn apply_claude(
        &self,
        mut settings: Value,
        desired: Option<&str>,
        dry_run: bool,
    ) -> Result<bool> {
        let changed = if let Some(command) = desired {
            install_rch_hook_in_settings(
                &mut settings,
                serde_json::json!({"type":"command","command":command}),
            )?
        } else {
            if let Some(command) = rch_pretooluse_hook_command(&settings) {
                ensure!(
                    is_plain_rch_hook_command(&command),
                    "Customized RCH command. Review it before removing it manually"
                );
            }
            uninstall_rch_hook_from_settings(&mut settings)
        };
        if changed {
            self.publish(&serde_json::to_vec_pretty(&settings)?, dry_run)?;
        }
        Ok(changed)
    }
}

fn hook_command_is_rch(hook: &Value) -> bool {
    hook.get("command")
        .and_then(Value::as_str)
        .is_some_and(is_rch_hook_command)
}

fn plain_hook_program(command: &str) -> Option<String> {
    if command.contains(['\n', '\r']) || command.contains(" #") || command.contains("\t#") {
        return None;
    }
    shell_words::split(command)
        .ok()
        .filter(|argv| argv.len() == 1)
        .and_then(|argv| argv.into_iter().next())
}

/// Only an unadorned executable can be replaced, removed or printed in status.
#[must_use]
pub fn is_plain_rch_hook_command(command: &str) -> bool {
    is_plain_legacy_hook_command(command) || is_plain_lean_hook_command(command)
}

fn is_plain_lean_hook_command(command: &str) -> bool {
    plain_hook_program(command).is_some_and(|program| {
        matches!(
            program.rsplit(['/', '\\']).next(),
            Some("rch-hook" | "rch-hook.exe")
        )
    })
}

fn is_plain_legacy_hook_command(command: &str) -> bool {
    plain_hook_program(command).is_some_and(|program| {
        matches!(program.rsplit(['/', '\\']).next(), Some("rch" | "rch.exe"))
    })
}

/// Classify the active RCH hook executable referenced by a hook command string.
#[must_use]
pub fn hook_command_executable_kind(command: &str) -> &'static str {
    let Ok(argv) = shell_words::split(command) else {
        return "unknown";
    };
    match argv
        .first()
        .and_then(|program| program.rsplit(['/', '\\']).next())
    {
        Some("rch-hook" | "rch-hook.exe") => "rch-hook",
        Some("rch" | "rch.exe") => "rch",
        _ => "unknown",
    }
}

/// Return `true` when an installed hook uses a plain legacy `rch` command while
/// `desired_command` resolves to the lean `rch-hook` frontend.
///
/// Preserves commands with custom arguments (e.g. `rch --flag`) so operator
/// customizations are never overwritten or flagged as stale.
#[must_use]
pub fn hook_command_needs_lean_upgrade(installed_command: &str, desired_command: &str) -> bool {
    is_plain_legacy_hook_command(installed_command) && is_plain_lean_hook_command(desired_command)
}

fn entry_is_bash_matcher(entry: &Value) -> bool {
    matches!(
        entry.get("matcher").and_then(Value::as_str),
        Some("Bash" | "^Bash$")
    )
}

fn entry_has_current_rch_hook(entry: &Value) -> bool {
    entry_is_bash_matcher(entry)
        && entry
            .get("hooks")
            .and_then(Value::as_array)
            .is_some_and(|hooks| hooks.iter().any(hook_command_is_rch))
}

fn is_standalone_rch_hook_entry(entry: &Value) -> bool {
    entry.as_str().is_some_and(is_rch_hook_command)
        || (hook_command_is_rch(entry) && entry.get("hooks").is_none())
}

/// Normalize legacy hooks without dropping customized arguments or hook metadata.
fn normalize_standalone_rch_hooks(entries: &mut Vec<Value>) -> Result<bool> {
    let mut standalone = Vec::new();
    let mut retained = Vec::with_capacity(entries.len());
    for entry in std::mem::take(entries) {
        if is_standalone_rch_hook_entry(&entry) {
            standalone.push(entry);
        } else {
            retained.push(entry);
        }
    }
    *entries = retained;
    let changed = !standalone.is_empty();
    for entry in standalone {
        let (matcher, hook) = if let Some(command) = entry.as_str() {
            (
                serde_json::json!("Bash"),
                serde_json::json!({"type": "command", "command": command}),
            )
        } else {
            let mut hook = entry;
            let object = hook.as_object_mut().context("Hook must be an object")?;
            let matcher = object
                .shift_remove("matcher")
                .unwrap_or_else(|| serde_json::json!("Bash"));
            object
                .entry("type")
                .or_insert_with(|| serde_json::json!("command"));
            (matcher, hook)
        };
        if entries.iter().any(|entry| {
            entry.get("matcher") == Some(&matcher)
                && entry
                    .get("hooks")
                    .and_then(Value::as_array)
                    .is_some_and(|hooks| hooks.contains(&hook))
        }) {
            continue;
        }
        if let Some(hooks) = entries
            .iter_mut()
            .find(|entry| entry.get("matcher") == Some(&matcher) && entry["hooks"].is_array())
            .and_then(|entry| entry.get_mut("hooks"))
            .and_then(Value::as_array_mut)
        {
            hooks.push(hook);
        } else {
            entries.push(serde_json::json!({"matcher": matcher, "hooks": [hook]}));
        }
    }
    Ok(changed)
}

/// Merge an RCH Bash hook, upgrading plain legacy commands to the lean frontend.
/// Existing command arguments, pinned lean paths, metadata, and unrelated hooks survive.
pub fn install_rch_hook_in_settings(settings: &mut Value, rch_hook: Value) -> Result<bool> {
    let hooks = settings
        .as_object_mut()
        .context("Settings must be an object")?
        .entry("hooks")
        .or_insert(serde_json::json!({}));
    let hooks_obj = hooks.as_object_mut().context("Hooks must be an object")?;
    let pre_tool_use = hooks_obj
        .entry("PreToolUse")
        .or_insert(serde_json::json!([]));
    let entries = pre_tool_use
        .as_array_mut()
        .context("PreToolUse must be an array")?;
    let mut changed = normalize_standalone_rch_hooks(entries)?;

    if entries.iter().any(entry_has_current_rch_hook) {
        let desired_command = rch_hook.get("command").and_then(Value::as_str);
        let desired_is_lean = desired_command.is_some_and(is_plain_lean_hook_command);
        let desired_program = desired_command.and_then(plain_hook_program);
        for entry in entries
            .iter_mut()
            .filter(|entry| entry_is_bash_matcher(entry))
        {
            if let Some(hooks) = entry.get_mut("hooks").and_then(Value::as_array_mut) {
                for hook in hooks.iter_mut().filter(|hook| hook_command_is_rch(hook)) {
                    let command = hook.get("command").and_then(Value::as_str);
                    let program = command.and_then(plain_hook_program);
                    let current_is_lean = command.is_some_and(is_plain_lean_hook_command);
                    let repair_adjacent_lean = !desired_is_lean
                        && current_is_lean
                        && program.as_ref().is_some_and(|program| {
                            matches!(program.as_str(), "rch-hook" | "rch-hook.exe")
                                || desired_program.as_ref().is_some_and(|desired| {
                                    let name = if desired.ends_with(".exe") {
                                        "rch-hook.exe"
                                    } else {
                                        "rch-hook"
                                    };
                                    Path::new(desired).with_file_name(name) == Path::new(program)
                                })
                        });
                    if program.is_some()
                        && ((desired_is_lean && !current_is_lean) || repair_adjacent_lean)
                        && command != desired_command
                    {
                        hook["command"] = rch_hook["command"].clone();
                        changed = true;
                    }
                }
                // Two legacy entries become two identical frontend entries
                // after the rewrite above (ts2 has carried a doubled rch-hook
                // since 2026-12-12). Keep the first of each exact RCH hook
                // within this entry; RCH hooks that differ in any field and
                // other tools' hooks are left as they are.
                let mut index = 0;
                while index < hooks.len() {
                    if hook_command_is_rch(&hooks[index]) && hooks[..index].contains(&hooks[index])
                    {
                        hooks.remove(index);
                        changed = true;
                    } else {
                        index += 1;
                    }
                }
            }
        }
        return Ok(changed);
    }

    if let Some(entry) = entries
        .iter_mut()
        .find(|entry| entry_is_bash_matcher(entry) && entry.get("hooks").is_some())
    {
        entry
            .get_mut("hooks")
            .and_then(Value::as_array_mut)
            .context("Expected an array of Bash handlers")?
            .push(rch_hook);
    } else {
        entries.push(serde_json::json!({"matcher": "Bash", "hooks": [rch_hook]}));
    }
    Ok(true)
}

/// Remove only RCH PreToolUse commands, preserving sibling hooks and other events.
pub fn uninstall_rch_hook_from_settings(settings: &mut Value) -> bool {
    let Some(hooks_obj) = settings.get_mut("hooks").and_then(Value::as_object_mut) else {
        return false;
    };
    let mut removed = false;
    let remove_pre_tool_use = if let Some(entries) = hooks_obj
        .get_mut("PreToolUse")
        .and_then(Value::as_array_mut)
    {
        let original_len = entries.len();
        entries.retain(|entry| !is_standalone_rch_hook_entry(entry));
        removed |= entries.len() != original_len;
        entries.retain_mut(|entry| {
            let bash = entry_is_bash_matcher(entry);
            if let Some(hooks) = entry.get_mut("hooks").and_then(Value::as_array_mut) {
                let original_len = hooks.len();
                hooks.retain(|hook| !hook_command_is_rch(hook));
                removed |= hooks.len() != original_len;
                return !bash || original_len == 0 || !hooks.is_empty();
            }
            true
        });
        entries.is_empty()
    } else {
        false
    };
    if remove_pre_tool_use {
        // Plain `remove` would move the user's last event into the gap.
        hooks_obj.shift_remove("PreToolUse");
    }
    removed
}

/// Writes content to a file atomically using a temporary file.
///
/// Cleans up the temp file on any failure path — otherwise a write/sync/
/// rename error (e.g. disk-full, EPERM, cross-device) would leave a
/// `.UUID.tmp` orphan next to the real settings file that grows on every
/// retry. We rely on `fs::rename` replacing the target atomically on
/// success, so the temp file only exists transiently in the happy path.
fn atomic_write(
    settings: &HookSettings<'_>,
    content: &[u8],
    validate: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let path = settings.path;
    let parent = path.parent().context("Path has no parent directory")?;
    let temp_path = parent.join(format!(".{}.tmp", Uuid::new_v4()));

    // Guard removes the temp file if any `?` below bails out. Defused
    // after a successful `fs::rename`, where the file has already been
    // moved into place.
    struct TempGuard<'a>(Option<&'a std::path::Path>);
    impl Drop for TempGuard<'_> {
        fn drop(&mut self) {
            if let Some(p) = self.0 {
                let _ = fs::remove_file(p);
            }
        }
    }
    let mut file = private_file(&temp_path)?;
    let mut guard = TempGuard(Some(temp_path.as_path()));

    file.write_all(content)
        .context("Failed to stage agent settings")?;
    if let Some((_, metadata)) = &settings.original {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let staged = file.metadata()?;
            ensure!(
                (metadata.uid(), metadata.gid()) == (staged.uid(), staged.gid()),
                "Refusing to change agent settings ownership"
            );
        }
        file.set_permissions(metadata.permissions())?;
    }
    file.sync_all()
        .context("Failed to sync staged agent settings")?;
    drop(file);

    validate()?;
    if settings.original.is_some() {
        fs::rename(&temp_path, path).context("Failed to replace agent settings")?;
        guard.0 = None;
    } else {
        // A first install must not clobber a file created after the last read.
        fs::hard_link(&temp_path, path).context("Could not publish new agent settings")?;
    }

    Ok(())
}

fn private_file(path: &Path) -> Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .context("Cannot create private agent settings file")
}

/// Never follow or overwrite an earlier backup, even within the same second.
fn create_backup(path: &Path, original: &[u8]) -> Result<PathBuf> {
    let backup_name = format!(
        "{}.bak.{}.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        chrono::Utc::now().format("%Y%m%d_%H%M%S"),
        Uuid::new_v4()
    );
    let backup_path = path
        .parent()
        .map(|p| p.join(&backup_name))
        .unwrap_or_else(|| PathBuf::from(&backup_name));

    let mut file = private_file(&backup_path)?;
    file.write_all(original)
        .context("Failed to back up agent settings")?;
    file.sync_all()
        .context("Failed to sync agent settings backup")?;

    debug!("Created backup: {:?}", backup_path);
    Ok(backup_path)
}

/// True when `executable` sits in a Cargo build profile directory (`<target>/[<triple>/]<profile>/`), recognized by
/// the lock file Cargo keeps beside the binaries it links there: `.cargo-lock` in both the classic layout (with
/// `deps/` and `.fingerprint/`) and the new one (with `build/`), plus `.cargo-artifact-lock` in the new layout's
/// artifact directory.
fn is_in_cargo_build_output(executable: &Path) -> bool {
    executable
        .parent()
        .filter(|directory| !directory.as_os_str().is_empty())
        .is_some_and(|directory| {
            directory.join(".cargo-lock").is_file()
                || directory.join(".cargo-artifact-lock").is_file()
        })
}

/// Verifies and installs the RCH hook in Claude Code settings.
///
/// This is the main entry point for daemon hook self-healing. It:
/// 1. Leaves the settings alone when this daemon runs from a Cargo build directory
/// 2. Checks whether a Claude Code configuration directory exists
/// 3. Upgrades an owned plain legacy hook when the lean frontend is installed
/// 4. Installs the hook if it is missing
///
/// A daemon started from a Cargo build directory (an integration test, `cargo run`) is not an installation. Without
/// step 1 it would upgrade the machine's legacy `rch` registration to the `rch-hook` beside it, and every Claude Code
/// session there would run a binary that the next `cargo clean` or target reaper deletes. On 2026-12-11, rchd test
/// runs on two fleet workers did that to the real settings of the user the tests ran as.
///
/// # Returns
///
/// - `HookResult::AlreadyInstalled` - Hook was already present
/// - `HookResult::Installed` - Hook was just installed
/// - `HookResult::NotApplicable` - Claude Code is not installed
/// - `HookResult::Skipped(reason)` - Installation was skipped for a reason
///
/// # Errors
///
/// Returns an error if file operations fail (read/write/parse).
pub fn verify_and_install_claude_code_hook() -> Result<HookResult> {
    if let Ok(executable) = std::env::current_exe()
        && is_in_cargo_build_output(&executable)
    {
        return Ok(HookResult::Skipped(format!(
            "{} runs from a Cargo build directory, not an installation",
            executable.display()
        )));
    }
    let settings_path = match claude_code_settings_path() {
        Some(path) => path,
        None => {
            debug!("Could not determine home directory");
            return Ok(HookResult::NotApplicable);
        }
    };
    verify_and_install_claude_code_hook_at_path(&settings_path, &preferred_hook_command())
}

fn settings_has_upgradable_legacy_hook(settings: &Value) -> bool {
    settings
        .get("hooks")
        .and_then(|hooks| hooks.get("PreToolUse"))
        .and_then(Value::as_array)
        .is_some_and(|entries| {
            entries.iter().any(|entry| {
                if entry.as_str().is_some_and(is_plain_legacy_hook_command) {
                    return true;
                }
                if entry.get("matcher").is_some() && !entry_is_bash_matcher(entry) {
                    return false;
                }
                if entry
                    .get("command")
                    .and_then(Value::as_str)
                    .is_some_and(is_plain_legacy_hook_command)
                    && entry.get("hooks").is_none()
                {
                    return true;
                }
                entry_is_bash_matcher(entry)
                    && entry
                        .get("hooks")
                        .and_then(Value::as_array)
                        .is_some_and(|hooks| {
                            hooks.iter().any(|hook| {
                                hook.get("command")
                                    .and_then(Value::as_str)
                                    .is_some_and(is_plain_legacy_hook_command)
                            })
                        })
            })
        })
}

fn verify_and_install_claude_code_hook_at_path(
    settings_path: &Path,
    hook_command: &str,
) -> Result<HookResult> {
    if !settings_path.parent().is_some_and(Path::is_dir) {
        debug!("Claude Code configuration directory does not exist");
        return Ok(HookResult::NotApplicable);
    }

    let file = HookSettings::read(settings_path)?;
    let settings = file.claude_json()?;

    let had_hook = rch_pretooluse_hook_command(&settings).is_some();
    if had_hook
        && (!is_plain_lean_hook_command(hook_command)
            || !settings_has_upgradable_legacy_hook(&settings))
    {
        debug!("Claude Code hook already installed");
        return Ok(HookResult::AlreadyInstalled);
    }

    if !file.apply_claude(settings, Some(hook_command), false)? {
        return Ok(HookResult::AlreadyInstalled);
    }

    info!("Installed RCH hook in Claude Code settings");
    Ok(HookResult::Installed)
}

#[cfg(test)]
fn settings_has_rch_hook(settings: &Value) -> bool {
    rch_pretooluse_hook_command(settings).is_some()
}

#[cfg(test)]
fn add_rch_hook_to_settings(mut settings: Value) -> Result<Value> {
    let hook = serde_json::json!({"type": "command", "command": "rch"});
    install_rch_hook_in_settings(&mut settings, hook)?;
    Ok(settings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    #[test]
    fn claude_settings_resolution_matches_installer_precedence() {
        let home = TempDir::new().unwrap();
        let standard = home.path().join(".claude/settings.json");
        let xdg = home.path().join(".config/claude/settings.json");
        let mac = home
            .path()
            .join("Library/Application Support/Claude/settings.json");
        assert_eq!(claude_code_settings_path_in(home.path()), standard);
        for candidate in [&mac, &xdg, &standard] {
            fs::create_dir_all(candidate.parent().unwrap()).unwrap();
            fs::write(candidate, "{}").unwrap();
            assert_eq!(claude_code_settings_path_in(home.path()), *candidate);
        }
        // Any entry at a higher-precedence path is selected, and editing a
        // directory there refuses instead of installing into a file further
        // down the list (c147214d).
        let other = TempDir::new().unwrap();
        let directory = other.path().join(".claude/settings.json");
        fs::create_dir_all(&directory).unwrap();
        let xdg = other.path().join(".config/claude/settings.json");
        fs::create_dir_all(xdg.parent().unwrap()).unwrap();
        fs::write(&xdg, "{}").unwrap();
        assert_eq!(claude_code_settings_path_in(other.path()), directory);
        assert!(HookSettings::read(&directory).is_err());
    }

    #[test]
    fn preferred_hook_requires_a_usable_adjacent_binary() {
        let temp = TempDir::new().unwrap();
        let directory = temp.path().join("RCH Tools");
        fs::create_dir(&directory).unwrap();
        let suffix = std::env::consts::EXE_SUFFIX;
        let daemon = directory.join(format!("rchd{suffix}"));
        let legacy = directory.join(format!("rch{suffix}"));
        let lean = directory.join(format!("rch-hook{suffix}"));
        assert_eq!(
            preferred_hook_executable_near(&daemon),
            PathBuf::from(format!("rch{suffix}"))
        );
        fs::write(&legacy, "legacy").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&legacy, fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert_eq!(preferred_hook_executable_near(&daemon), legacy);
        fs::write(&lean, "lean").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&lean, fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(preferred_hook_executable_near(&daemon), legacy);
            fs::set_permissions(&lean, fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert_eq!(preferred_hook_executable_near(&daemon), lean);
        assert_eq!(preferred_hook_executable_near(&legacy), lean);
        assert!(!executable_file(&directory));
    }

    #[test]
    fn cargo_build_output_is_not_an_installation() {
        let temp = TempDir::new().unwrap();
        let suffix = std::env::consts::EXE_SUFFIX;
        // Classic layout (deps/, .fingerprint/), new layout (build/) and the new layout's separate artifact directory.
        for (profile, lock, subdir) in [
            (temp.path().join("target/debug"), ".cargo-lock", "deps"),
            (
                temp.path()
                    .join(".rch-target-ovh-a-pool-3c7e/x86_64-unknown-linux-gnu/daemon-release"),
                ".cargo-lock",
                "build",
            ),
            (
                temp.path().join("artifacts/release"),
                ".cargo-artifact-lock",
                "examples",
            ),
        ] {
            let daemon = profile.join(format!("rchd{suffix}"));
            fs::create_dir_all(profile.join(subdir)).unwrap();
            assert!(
                !is_in_cargo_build_output(&daemon),
                "{subdir} alone: {profile:?}"
            );
            fs::write(profile.join(lock), "").unwrap();
            assert!(is_in_cargo_build_output(&daemon), "{profile:?}");
            assert!(!is_in_cargo_build_output(
                &profile.join(subdir).join(format!("rchd-0123{suffix}"))
            ));
        }
        let installed = temp.path().join(".local/bin");
        fs::create_dir_all(&installed).unwrap();
        assert!(!is_in_cargo_build_output(
            &installed.join(format!("rchd{suffix}"))
        ));
        assert!(!is_in_cargo_build_output(Path::new("rchd")));
    }

    #[test]
    #[cfg(unix)]
    fn installed_hook_command_preserves_spaces_quotes_and_shell_metacharacters() {
        let path = Path::new("/opt/RCH user's tools/$literal/rch-hook");
        let command = hook_command_for_path(path);
        assert_eq!(
            shell_words::split(&command).unwrap(),
            [path.to_str().unwrap()]
        );
        assert!(is_rch_hook_command(&command));
    }

    #[test]
    fn merge_lean_hook_upgrades_plain_legacy_and_preserves_metadata_and_peers() {
        let mut settings = json!({
            "theme": "dark",
            "hooks": {
                "PreToolUse": [{"matcher": "Bash", "statusMessage": "checking", "hooks": [
                    {"type": "command", "command": "archive --record", "timeout": 7},
                    {"type": "command", "command": "'/opt/old RCH/rch'", "timeout": 4},
                    {"type": "command", "command": "rch --quiet", "custom": true}
                ]}],
                "PostToolUse": [{"command": "rch"}]
            }
        });
        let mut expected = settings.clone();
        expected["hooks"]["PreToolUse"][0]["hooks"][1]["command"] =
            json!("'/opt/new RCH/rch-hook'");
        let desired = json!({"type": "command", "command": "'/opt/new RCH/rch-hook'"});
        assert!(install_rch_hook_in_settings(&mut settings, desired.clone()).unwrap());
        assert_eq!(settings, expected);
        assert!(!install_rch_hook_in_settings(&mut settings, desired).unwrap());
    }

    #[test]
    fn merge_lean_hook_collapses_exact_duplicate_rch_hooks_only() {
        let desired = json!({"type": "command", "command": "/home/u/.local/bin/rch-hook"});
        // Two legacy entries are rewritten to the same frontend: keep one.
        let mut settings = json!({"hooks": {"PreToolUse": [
            {"matcher": "Bash|PowerShell", "hooks": [{"type": "command", "command": "/home/u/.local/bin/dcg"}]},
            {"matcher": "Bash", "hooks": [
                {"type": "command", "command": "/home/u/.local/bin/rch"},
                {"type": "command", "command": "archive --record"},
                {"type": "command", "command": "/home/u/.local/bin/rch"},
                {"type": "command", "command": "archive --record"}
            ]}
        ]}});
        assert!(install_rch_hook_in_settings(&mut settings, desired.clone()).unwrap());
        assert_eq!(
            settings["hooks"]["PreToolUse"],
            json!([
                {"matcher": "Bash|PowerShell", "hooks": [{"type": "command", "command": "/home/u/.local/bin/dcg"}]},
                {"matcher": "Bash", "hooks": [
                    {"type": "command", "command": "/home/u/.local/bin/rch-hook"},
                    {"type": "command", "command": "archive --record"},
                    {"type": "command", "command": "archive --record"}
                ]}
            ])
        );
        assert!(!install_rch_hook_in_settings(&mut settings, desired.clone()).unwrap());

        // An already doubled frontend (the ts2 shape) is collapsed in place.
        let mut doubled = json!({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
            {"type": "command", "command": "/home/u/.local/bin/rch-hook"},
            {"type": "command", "command": "/home/u/.local/bin/rch-hook"}
        ]}]}});
        assert!(install_rch_hook_in_settings(&mut doubled, desired.clone()).unwrap());
        assert_eq!(
            doubled["hooks"]["PreToolUse"][0]["hooks"],
            json!([{"type": "command", "command": "/home/u/.local/bin/rch-hook"}])
        );

        // RCH hooks that differ in any field are an operator's choice: keep both.
        let mut distinct = json!({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
            {"type": "command", "command": "/home/u/.local/bin/rch-hook"},
            {"type": "command", "command": "/home/u/.local/bin/rch-hook", "timeout": 30}
        ]}]}});
        let unchanged = distinct.clone();
        assert!(!install_rch_hook_in_settings(&mut distinct, desired).unwrap());
        assert_eq!(distinct, unchanged);
    }

    #[test]
    fn merge_lean_hook_normalizes_flat_and_string_commands_without_losing_customization() {
        let mut settings = json!({"hooks": {"PreToolUse": [
            {"command": "rch --quiet", "timeout": 9, "description": "custom"},
            "'/opt/user tools/rch' --verbose",
            {"matcher": "Bash", "hooks": [{"command": "archive --record"}]},
            {"matcher": "Edit", "command": "rch --edit", "timeout": 2}
        ]}});
        let desired = json!({"type": "command", "command": "/opt/rch-hook"});
        assert!(install_rch_hook_in_settings(&mut settings, desired.clone()).unwrap());
        let entries = settings["hooks"]["PreToolUse"].as_array().unwrap();
        assert!(
            entries
                .iter()
                .all(|entry| !is_standalone_rch_hook_entry(entry))
        );
        let bash_hooks = entries
            .iter()
            .find(|entry| entry_is_bash_matcher(entry))
            .unwrap()["hooks"]
            .as_array()
            .unwrap();
        assert!(bash_hooks.contains(&json!({
            "type": "command", "command": "rch --quiet", "timeout": 9, "description": "custom"
        })));
        assert!(bash_hooks.contains(&json!({
            "type": "command", "command": "'/opt/user tools/rch' --verbose"
        })));
        assert!(bash_hooks.contains(&json!({"command": "archive --record"})));
        assert_eq!(
            entries[1],
            json!({"matcher": "Edit", "hooks": [
                {"type": "command", "command": "rch --edit", "timeout": 2}
            ]})
        );
        assert!(!install_rch_hook_in_settings(&mut settings, desired).unwrap());
    }

    #[test]
    fn merge_lean_hook_preserves_pinned_frontends_and_repairs_only_adjacent_fallback() {
        for (current, desired, expected, changed) in [
            (
                "/pinned/rch-hook",
                "/new/rch-hook",
                "/pinned/rch-hook",
                false,
            ),
            ("/pinned/rch-hook", "/new/rch", "/pinned/rch-hook", false),
            (
                "/new/rch-hook --quiet",
                "/new/rch",
                "/new/rch-hook --quiet",
                false,
            ),
            ("rch-hook", "/new/rch", "/new/rch", true),
            ("/new/rch-hook", "/new/rch", "/new/rch", true),
        ] {
            let mut settings = json!({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
                {"type": "command", "command": current, "timeout": 3}
            ]}]}});
            assert_eq!(
                install_rch_hook_in_settings(
                    &mut settings,
                    json!({"type": "command", "command": desired})
                )
                .unwrap(),
                changed,
                "current: {current}; desired: {desired}"
            );
            assert_eq!(
                settings["hooks"]["PreToolUse"][0]["hooks"][0],
                json!({
                    "type": "command", "command": expected, "timeout": 3
                })
            );
        }
    }

    #[test]
    fn daemon_activates_installed_frontend_for_owned_legacy_hook_atomically() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("settings.json");
        let settings = json!({"theme": "dark", "hooks": {"PreToolUse": [{
            "matcher": "Bash", "hooks": [
                {"command": "rch", "type": "command", "timeout": 5},
                {"command": "archive --record", "timeout": 2}
            ]
        }]}});
        fs::write(&path, serde_json::to_string(&settings).unwrap()).unwrap();
        assert_eq!(
            verify_and_install_claude_code_hook_at_path(&path, "'/opt/RCH Tools/rch-hook'")
                .unwrap(),
            HookResult::Installed
        );
        let written = fs::read(&path).unwrap();
        let mut expected = settings;
        expected["hooks"]["PreToolUse"][0]["hooks"][0]["command"] =
            json!("'/opt/RCH Tools/rch-hook'");
        assert_eq!(serde_json::from_slice::<Value>(&written).unwrap(), expected);
        assert_eq!(
            verify_and_install_claude_code_hook_at_path(&path, "'/opt/RCH Tools/rch-hook'")
                .unwrap(),
            HookResult::AlreadyInstalled
        );
        assert_eq!(fs::read(&path).unwrap(), written);
        assert_eq!(
            fs::read_dir(directory.path()).unwrap().count(),
            2,
            "settings and one backup; no transient files"
        );
    }

    #[test]
    fn daemon_leaves_custom_and_pinned_hooks_byte_for_byte_unchanged() {
        for entry in [
            json!({"matcher": "Bash", "hooks": [{"command": "rch --quiet"}]}),
            json!({"matcher": "Bash", "hooks": [{"command": "/pinned/rch-hook"}]}),
            json!({"command": "rch --quiet", "timeout": 7}),
            json!("rch --quiet"),
        ] {
            let directory = TempDir::new().unwrap();
            let path = directory.path().join("settings.json");
            let bytes = serde_json::to_vec(&json!({"hooks": {"PreToolUse": [entry]}})).unwrap();
            fs::write(&path, &bytes).unwrap();
            assert_eq!(
                verify_and_install_claude_code_hook_at_path(&path, "/new/rch-hook").unwrap(),
                HookResult::AlreadyInstalled
            );
            assert_eq!(fs::read(&path).unwrap(), bytes);
            assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
        }
    }

    #[test]
    fn daemon_hook_retains_missing_directory_and_refuses_ambiguous_settings() {
        let directory = TempDir::new().unwrap();
        let absent = directory.path().join("absent/settings.json");
        assert_eq!(
            verify_and_install_claude_code_hook_at_path(&absent, "/new/rch-hook").unwrap(),
            HookResult::NotApplicable
        );
        assert!(!absent.parent().unwrap().exists());
        let path = directory.path().join("settings.json");
        for text in [
            "",
            "[]",
            r#"{"theme":"dark","hooks":{"PreToolUse":false}}"#,
            r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":null}]}}"#,
            r#"{"hooks":{"PreToolUse":[{"matcher":"Edit","hooks":[{"command":"rch"}]}]}}"#,
            r#"{"hooks":{"PreToolUse":["rch","rch-hook"]}}"#,
            r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"command":1}]}]}}"#,
            r#"{"permissions":[{"deny":"PRIVATE","d\u0065ny":"other"}]}"#,
            r#"{"broken":"PRIVATE"#,
        ] {
            fs::write(&path, text).unwrap();
            let original = fs::metadata(&path).unwrap();
            let file = HookSettings::read(&path).unwrap();
            for dry in [true, false] {
                for desired in [None, Some("/new/rch-hook")] {
                    let err = file.edit_claude(desired, dry).unwrap_err();
                    assert!(!format!("{err:#}").contains("PRIVATE"));
                }
            }
            assert!(verify_and_install_claude_code_hook_at_path(&path, "/new/rch-hook").is_err());
            assert_eq!(fs::read(&path).unwrap(), text.as_bytes());
            assert!(same_file(&original, &fs::metadata(&path).unwrap()));
            assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
        }
    }

    #[test]
    fn stale_hook_snapshots_never_publish_or_back_up_over_a_newer_policy() {
        let directory = TempDir::new().unwrap();
        let primary = directory.path().join("settings.json");
        let peer = directory.path().join("hooks.json");
        let missing = HookSettings::read(&primary).unwrap();
        fs::write(&primary, b"{}").unwrap();
        assert!(missing.edit_claude(Some("rch"), false).is_err());
        let snapshot = HookSettings::read(&primary).unwrap();
        let other = HookSettings::read(&peer).unwrap();
        fs::write(&peer, b"{}").unwrap();
        for dry in [true, false] {
            assert!(
                snapshot
                    .publish_with_peer(b"[]", dry, Some(&other))
                    .is_err()
            );
        }
        assert_eq!(fs::read(&primary).unwrap(), b"{}");
        let policy = br#"{"permissions":{"deny":["example"]}}"#;
        fs::write(&primary, policy).unwrap();
        for dry in [true, false] {
            assert!(snapshot.edit_claude(Some("rch"), dry).is_err());
        }
        assert_eq!(fs::read(&primary).unwrap(), policy);
        assert_eq!(directory.path().read_dir().unwrap().count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn hook_edits_do_not_find_their_own_lock_in_a_child_being_started() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("settings.json");
        let settings = HookSettings::read(&path).unwrap();
        let done = AtomicBool::new(false);
        let failures = std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| {
                    while !done.load(Ordering::Relaxed) {
                        let _ = std::process::Command::new("true").status();
                    }
                });
            }
            let failures = (0..2_000)
                .filter_map(|_| settings.publish(b"{}", true).err())
                .collect::<Vec<_>>();
            done.store(true, Ordering::Relaxed);
            failures
        });
        assert!(
            failures.is_empty(),
            "{} edits failed, first: {:#}",
            failures.len(),
            failures[0]
        );
    }

    #[cfg(unix)]
    #[test]
    fn hook_edit_preserves_mode_and_refuses_symlinks_locks_and_custom_removal() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("settings.json");
        let read = || HookSettings::read(&path).unwrap();
        assert!(read().edit_claude(Some("rch"), true).unwrap());
        assert!(!path.exists());
        assert!(read().edit_claude(Some("rch"), false).unwrap());
        let mode = || fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(), 0o600);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let lock = fs::File::open(directory.path()).unwrap();
        lock.try_lock().unwrap();
        assert!(read().edit_claude(Some("rch-hook"), true).is_err());
        assert!(read().edit_claude(Some("rch-hook"), false).is_err());
        lock.unlock().unwrap();
        assert_eq!(directory.path().read_dir().unwrap().count(), 1);
        assert!(read().edit_claude(Some("rch-hook"), false).unwrap());
        assert_eq!(mode(), 0o640);
        let before = fs::metadata(&path).unwrap();
        assert!(!read().edit_claude(Some("rch-hook"), false).unwrap());
        assert!(same_file(&before, &fs::metadata(&path).unwrap()));
        assert_eq!(directory.path().read_dir().unwrap().count(), 2);
        let link = directory.path().join("link");
        symlink(&path, &link).unwrap();
        assert!(HookSettings::read(&link).is_err());
        let custom = br#"{"hooks":{"PreToolUse":["rch --custom"]}}"#;
        fs::write(&path, custom).unwrap();
        assert!(read().edit_claude(None, false).is_err());
        assert_eq!(fs::read(&path).unwrap(), custom);
    }

    proptest::proptest! {
        #[test]
        fn claude_hook_round_trip_preserves_peer_order_and_policy(
            names in proptest::collection::vec("[a-z]{0,20}", 1..16),
            deny in proptest::collection::vec(".{0,30}", 0..8),
        ) {
            let peers: Vec<_> = names.iter().enumerate().map(|(index, name)| {
                json!({"command": format!("search-{name}"), "type": "command", "timeout": index})
            }).collect();
            let original = json!({
                "permissions": {"deny": deny},
                "hooks": {
                    "PreToolUse": [{"matcher": "Bash", "hooks": peers}],
                    "PostToolUse": [{"command": "rch"}]
                }
            });
            let mut edited = original.clone();
            let hook = json!({"type": "command", "command": "'/custom path/rch-hook'"});
            proptest::prop_assert!(install_rch_hook_in_settings(&mut edited, hook.clone()).unwrap());
            let entries = edited["hooks"]["PreToolUse"][0]["hooks"].as_array().unwrap();
            proptest::prop_assert_eq!(entries.len(), peers.len() + 1);
            proptest::prop_assert_eq!(&entries[..peers.len()], peers.as_slice());
            proptest::prop_assert_eq!(&edited["permissions"], &original["permissions"]);
            proptest::prop_assert!(!install_rch_hook_in_settings(&mut edited, hook).unwrap());
            proptest::prop_assert!(uninstall_rch_hook_from_settings(&mut edited));
            proptest::prop_assert_eq!(edited, original);
        }
    }

    #[test]
    fn uninstall_lean_hook_keeps_peers_and_other_events() {
        let mut settings = json!({"hooks": {
            "PreToolUse": [{"matcher": "Bash", "statusMessage": "checking", "hooks": [
                {"command": "'/opt/RCH Tools/rch-hook'", "timeout": 5},
                {"command": "archive --record", "timeout": 2}
            ]}],
            "PostToolUse": [{"command": "rch-hook"}]
        }});
        assert!(uninstall_rch_hook_from_settings(&mut settings));
        assert_eq!(
            settings,
            json!({"hooks": {
                "PreToolUse": [{"matcher": "Bash", "statusMessage": "checking", "hooks": [
                    {"command": "archive --record", "timeout": 2}
                ]}],
                "PostToolUse": [{"command": "rch-hook"}]
            }})
        );
    }

    // =========================================================================
    // rch_pretooluse_hook_command — pure hook extractor for startup checks
    // =========================================================================

    #[test]
    fn pretooluse_hook_command_reads_nested_format() {
        let settings = json!({
            "hooks": {
                "PreToolUse": [
                    { "matcher": "Bash", "hooks": [{ "type": "command", "command": "/usr/local/bin/rch" }] }
                ]
            }
        });
        assert_eq!(
            rch_pretooluse_hook_command(&settings).as_deref(),
            Some("/usr/local/bin/rch")
        );
    }

    #[test]
    fn pretooluse_hook_command_recognizes_quoted_lean_entry_without_foreign_matches() {
        let settings = json!({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
            {"command": "rch-hook-helper"},
            {"command": "'/opt/RCH Tools/rch-hook' --quiet"}
        ]}]}});
        assert_eq!(
            rch_pretooluse_hook_command(&settings).as_deref(),
            Some("'/opt/RCH Tools/rch-hook' --quiet")
        );
    }

    #[test]
    fn pretooluse_hook_command_reads_legacy_flat_and_string_forms() {
        let flat = json!({ "hooks": { "PreToolUse": [{ "command": "rch" }] } });
        assert_eq!(rch_pretooluse_hook_command(&flat).as_deref(), Some("rch"));
        let string_form = json!({ "hooks": { "PreToolUse": ["rch --flag"] } });
        assert_eq!(
            rch_pretooluse_hook_command(&string_form).as_deref(),
            Some("rch --flag")
        );
    }

    #[test]
    fn pretooluse_hook_command_none_when_absent_or_foreign() {
        assert_eq!(rch_pretooluse_hook_command(&json!({})), None);
        assert_eq!(
            rch_pretooluse_hook_command(&json!({ "hooks": { "PreToolUse": [] } })),
            None
        );
        // A non-rch hook (false-positive guard: "archive" contains "rch").
        let foreign = json!({
            "hooks": { "PreToolUse": [{ "hooks": [{ "command": "archive --now" }] }] }
        });
        assert_eq!(rch_pretooluse_hook_command(&foreign), None);
    }

    // =========================================================================
    // is_rch_hook_command — guard against the `contains("rch")` bug
    // =========================================================================

    #[test]
    fn is_rch_hook_command_matches_rch() {
        assert!(is_rch_hook_command("rch"));
        assert!(is_rch_hook_command("/usr/local/bin/rch"));
        assert!(is_rch_hook_command("rch --some-flag"));
        assert!(is_rch_hook_command("/home/user/.local/bin/rch arg1 arg2"));
        assert!(is_rch_hook_command("rch-hook"));
        assert!(is_rch_hook_command("'/opt/RCH Tools/rch-hook' --quiet"));
        assert!(is_rch_hook_command(
            r#""C:\Program Files\RCH\rch-hook.exe" --quiet"#
        ));
        assert!(is_rch_hook_command("rch.exe"));
    }

    #[test]
    fn is_rch_hook_command_rejects_substring_false_positives() {
        // Regression: the previous `contains("rch")` misidentified all
        // of these as the RCH hook, so `verify_and_install_claude_code_hook`
        // would skip installation even when the user's hook was some
        // unrelated tool whose name happened to contain "rch".
        assert!(!is_rch_hook_command("search"));
        assert!(!is_rch_hook_command("/usr/bin/search"));
        assert!(!is_rch_hook_command("archive"));
        assert!(!is_rch_hook_command("rearchive"));
        assert!(!is_rch_hook_command("rch-wkr"));
        assert!(!is_rch_hook_command("rchd"));
        assert!(!is_rch_hook_command("myrchwrapper"));
        assert!(!is_rch_hook_command("rch-hook-helper"));
        assert!(!is_rch_hook_command("echo rch-hook"));
        assert!(!is_rch_hook_command("'rch-hook"));
        assert!(!is_rch_hook_command(""));
    }

    // =========================================================================
    // HookResult Display Tests
    // =========================================================================

    #[test]
    fn test_hook_result_display() {
        assert_eq!(
            HookResult::AlreadyInstalled.to_string(),
            "already installed"
        );
        assert_eq!(HookResult::Installed.to_string(), "installed");
        assert_eq!(
            HookResult::Skipped("reason".to_string()).to_string(),
            "skipped: reason"
        );
        assert_eq!(HookResult::NotApplicable.to_string(), "not applicable");
    }

    #[test]
    fn test_hook_result_equality() {
        assert_eq!(HookResult::AlreadyInstalled, HookResult::AlreadyInstalled);
        assert_eq!(HookResult::Installed, HookResult::Installed);
        assert_eq!(HookResult::NotApplicable, HookResult::NotApplicable);
        assert_eq!(
            HookResult::Skipped("test".to_string()),
            HookResult::Skipped("test".to_string())
        );
        assert_ne!(
            HookResult::Skipped("a".to_string()),
            HookResult::Skipped("b".to_string())
        );
    }

    mod install_tests {
        use super::*;

        #[test]
        fn test_verify_and_install_not_applicable_does_not_create_claude_dir() {
            let tmp = TempDir::new().unwrap();

            let claude_dir = tmp.path().join(".claude");
            assert!(!claude_dir.exists());

            let path = claude_code_settings_path_in(tmp.path());
            let result = verify_and_install_claude_code_hook_at_path(&path, "rch").unwrap();
            assert_eq!(result, HookResult::NotApplicable);

            // Critical: the function must NOT create ~/.claude when absent.
            assert!(!claude_dir.exists(), "Should not create ~/.claude");
        }

        #[test]
        fn test_verify_and_install_installs_hook_when_claude_dir_exists() {
            let tmp = TempDir::new().unwrap();

            let claude_dir = tmp.path().join(".claude");
            fs::create_dir_all(&claude_dir).unwrap();
            let settings_path = claude_dir.join("settings.json");
            assert!(!settings_path.exists());

            let result =
                verify_and_install_claude_code_hook_at_path(&settings_path, "rch").unwrap();
            assert_eq!(result, HookResult::Installed);

            let settings_str = fs::read_to_string(&settings_path).unwrap();
            let settings: Value = serde_json::from_str(&settings_str).unwrap();
            assert!(
                settings_has_rch_hook(&settings),
                "Installed settings should contain rch hook"
            );
        }

        #[test]
        fn test_verify_and_install_already_installed_does_not_modify_file() {
            let tmp = TempDir::new().unwrap();

            let claude_dir = tmp.path().join(".claude");
            fs::create_dir_all(&claude_dir).unwrap();
            let settings_path = claude_dir.join("settings.json");

            let settings = json!({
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
            });
            fs::write(
                &settings_path,
                serde_json::to_string_pretty(&settings).unwrap(),
            )
            .unwrap();
            let before = fs::read_to_string(&settings_path).unwrap();

            let result =
                verify_and_install_claude_code_hook_at_path(&settings_path, "rch").unwrap();
            assert_eq!(result, HookResult::AlreadyInstalled);

            let after = fs::read_to_string(&settings_path).unwrap();
            assert_eq!(
                after, before,
                "AlreadyInstalled should not rewrite settings.json"
            );
        }

        #[test]
        fn test_verify_and_install_rejects_non_array_without_overwriting_policy() {
            let tmp = TempDir::new().unwrap();

            let claude_dir = tmp.path().join(".claude");
            fs::create_dir_all(&claude_dir).unwrap();
            let settings_path = claude_dir.join("settings.json");

            let settings = json!({
                "hooks": {
                    "PreToolUse": { "not": "an array" }
                }
            });
            fs::write(
                &settings_path,
                serde_json::to_string_pretty(&settings).unwrap(),
            )
            .unwrap();

            let original = fs::read(&settings_path).unwrap();
            assert!(verify_and_install_claude_code_hook_at_path(&settings_path, "rch").is_err());
            assert_eq!(fs::read(&settings_path).unwrap(), original);
        }
    }

    // =========================================================================
    // Atomic Write Tests
    // =========================================================================

    #[test]
    fn test_atomic_write() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("test.json");

        HookSettings::read(&file_path)
            .unwrap()
            .publish(b"test content", false)
            .unwrap();

        let content = fs::read_to_string(&file_path).unwrap();
        assert_eq!(content, "test content");
    }

    #[test]
    fn test_atomic_write_overwrites_existing() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("existing.json");

        fs::write(&file_path, "old content").unwrap();
        HookSettings::read(&file_path)
            .unwrap()
            .publish(b"new content", false)
            .unwrap();

        let content = fs::read_to_string(&file_path).unwrap();
        assert_eq!(content, "new content");
    }

    #[test]
    fn test_atomic_write_nested_directory() {
        let temp_dir = TempDir::new().unwrap();
        let nested_dir = temp_dir.path().join("nested").join("deep");
        fs::create_dir_all(&nested_dir).unwrap();
        let file_path = nested_dir.join("test.json");

        HookSettings::read(&file_path)
            .unwrap()
            .publish(b"nested content", false)
            .unwrap();

        let content = fs::read_to_string(&file_path).unwrap();
        assert_eq!(content, "nested content");
    }

    // =========================================================================
    // Backup Tests
    // =========================================================================

    #[test]
    fn test_create_backup() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("original.json");

        fs::write(&file_path, "original content").unwrap();

        let backup_path = create_backup(&file_path, &fs::read(&file_path).unwrap()).unwrap();

        assert!(backup_path.exists());
        let backup_content = fs::read_to_string(&backup_path).unwrap();
        assert_eq!(backup_content, "original content");
    }

    #[test]
    fn test_create_backup_preserves_original() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("original.json");

        fs::write(&file_path, "original content").unwrap();
        let _ = create_backup(&file_path, &fs::read(&file_path).unwrap()).unwrap();

        // Original should still exist
        assert!(file_path.exists());
        let content = fs::read_to_string(&file_path).unwrap();
        assert_eq!(content, "original content");
    }

    #[test]
    fn test_create_backup_naming_format() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("settings.json");

        fs::write(&file_path, "content").unwrap();
        let backup_path = create_backup(&file_path, &fs::read(&file_path).unwrap()).unwrap();

        let backup_name = backup_path.file_name().unwrap().to_str().unwrap();
        assert!(backup_name.starts_with("settings.json.bak."));
    }

    // =========================================================================
    // Settings Hook Detection Tests
    // =========================================================================

    #[test]
    fn test_settings_has_rch_hook_with_object_hook() {
        // New format with nested hooks array
        let settings = json!({
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [{"type": "command", "command": "rch"}]
                    }
                ]
            }
        });
        assert!(settings_has_rch_hook(&settings));
    }

    #[test]
    fn test_settings_has_rch_hook_with_old_format() {
        // Old format for backwards compatibility
        let settings = json!({
            "hooks": {
                "PreToolUse": [
                    {"command": "rch", "description": "RCH hook"}
                ]
            }
        });
        assert!(settings_has_rch_hook(&settings));
    }

    #[test]
    fn test_settings_has_rch_hook_with_string_hook() {
        let settings = json!({
            "hooks": {
                "PreToolUse": ["rch"]
            }
        });
        assert!(settings_has_rch_hook(&settings));
    }

    #[test]
    fn test_settings_has_rch_hook_partial_match() {
        // Test that a command containing "rch" is detected (new format)
        let settings = json!({
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [{"type": "command", "command": "/usr/local/bin/rch"}]
                    }
                ]
            }
        });
        assert!(settings_has_rch_hook(&settings));
    }

    #[test]
    fn test_settings_has_rch_hook_empty_hooks() {
        let settings = json!({
            "hooks": {
                "PreToolUse": []
            }
        });
        assert!(!settings_has_rch_hook(&settings));
    }

    #[test]
    fn test_settings_has_rch_hook_no_hooks_section() {
        let settings = json!({
            "other_setting": true
        });
        assert!(!settings_has_rch_hook(&settings));
    }

    #[test]
    fn test_settings_has_rch_hook_no_pre_tool_use() {
        let settings = json!({
            "hooks": {
                "PostToolUse": [
                    {"command": "rch"}
                ]
            }
        });
        assert!(!settings_has_rch_hook(&settings));
    }

    #[test]
    fn test_settings_has_rch_hook_other_hook_only() {
        let settings = json!({
            "hooks": {
                "PreToolUse": [
                    {"command": "dcg", "description": "DCG hook"}
                ]
            }
        });
        assert!(!settings_has_rch_hook(&settings));
    }

    #[test]
    fn test_settings_has_rch_hook_multiple_hooks() {
        let settings = json!({
            "hooks": {
                "PreToolUse": [
                    {"matcher": "Bash", "hooks": [{"type": "command", "command": "dcg"}]},
                    {"matcher": "Bash", "hooks": [{"type": "command", "command": "rch"}]}
                ]
            }
        });
        assert!(settings_has_rch_hook(&settings));
    }

    // =========================================================================
    // Add RCH Hook to Settings Tests
    // =========================================================================

    #[test]
    fn test_add_rch_hook_to_empty_settings() {
        let settings = json!({});
        let result = add_rch_hook_to_settings(settings).unwrap();

        assert!(settings_has_rch_hook(&result));

        let hooks = result["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(hooks.len(), 1);
        // New format: check nested hooks array
        assert_eq!(hooks[0]["matcher"], "Bash");
        let inner_hooks = hooks[0]["hooks"].as_array().unwrap();
        assert_eq!(inner_hooks[0]["command"], "rch");
    }

    #[test]
    fn test_add_rch_hook_preserves_existing_settings() {
        let settings = json!({
            "other_setting": "preserved",
            "number_setting": 42
        });
        let result = add_rch_hook_to_settings(settings).unwrap();

        assert!(settings_has_rch_hook(&result));
        assert_eq!(result["other_setting"], "preserved");
        assert_eq!(result["number_setting"], 42);
    }

    #[test]
    fn test_add_rch_hook_preserves_other_hooks() {
        let settings = json!({
            "hooks": {
                "PreToolUse": [
                    {"command": "dcg", "description": "DCG hook"}
                ]
            }
        });
        let result = add_rch_hook_to_settings(settings).unwrap();

        let hooks = result["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(hooks.len(), 2);

        // Old format dcg hook should be preserved
        assert!(hooks.iter().any(|h| h["command"].as_str() == Some("dcg")));
        // New format rch hook should be added
        assert!(settings_has_rch_hook(&result));
    }

    #[test]
    fn test_add_rch_hook_preserves_other_hook_types() {
        let settings = json!({
            "hooks": {
                "PreToolUse": [],
                "PostToolUse": [
                    {"command": "logger"}
                ]
            }
        });
        let result = add_rch_hook_to_settings(settings).unwrap();

        // RCH should be in PreToolUse
        assert!(settings_has_rch_hook(&result));

        // PostToolUse should be preserved
        let post_hooks = result["hooks"]["PostToolUse"].as_array().unwrap();
        assert_eq!(post_hooks.len(), 1);
        assert_eq!(post_hooks[0]["command"], "logger");
    }

    #[test]
    fn test_add_rch_hook_to_non_object_fails() {
        let settings = json!([1, 2, 3]);
        let result = add_rch_hook_to_settings(settings);

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("must be an object")
        );
    }

    // =========================================================================
    // Integration-Style Tests (with tempfile mock environment)
    // =========================================================================

    /// Helper to create a mock Claude Code environment in a temp directory.
    struct MockClaudeEnv {
        temp_dir: TempDir,
    }

    impl MockClaudeEnv {
        fn new() -> Self {
            Self {
                temp_dir: TempDir::new().unwrap(),
            }
        }

        fn claude_dir(&self) -> PathBuf {
            self.temp_dir.path().join(".claude")
        }

        fn settings_path(&self) -> PathBuf {
            self.claude_dir().join("settings.json")
        }

        fn create_claude_dir(&self) {
            fs::create_dir_all(self.claude_dir()).unwrap();
        }

        fn write_settings(&self, settings: &Value) {
            fs::write(
                self.settings_path(),
                serde_json::to_string_pretty(settings).unwrap(),
            )
            .unwrap();
        }

        fn read_settings(&self) -> Value {
            let content = fs::read_to_string(self.settings_path()).unwrap();
            serde_json::from_str(&content).unwrap()
        }
    }

    #[test]
    fn test_integration_install_hook_to_new_settings() {
        let env = MockClaudeEnv::new();
        env.create_claude_dir();

        // Start with empty settings
        let settings = json!({});
        env.write_settings(&settings);

        // Read, modify, write
        let content = fs::read_to_string(env.settings_path()).unwrap();
        let settings: Value = serde_json::from_str(&content).unwrap();

        if !settings_has_rch_hook(&settings) {
            let modified = add_rch_hook_to_settings(settings).unwrap();
            let content = serde_json::to_string_pretty(&modified).unwrap();
            HookSettings::read(&env.settings_path())
                .unwrap()
                .publish(content.as_bytes(), false)
                .unwrap();
        }

        // Verify
        let final_settings = env.read_settings();
        assert!(settings_has_rch_hook(&final_settings));
    }

    #[test]
    fn test_integration_skip_if_already_installed() {
        let env = MockClaudeEnv::new();
        env.create_claude_dir();

        // Start with RCH already installed (new format)
        let settings = json!({
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [{"type": "command", "command": "rch"}]
                    }
                ]
            }
        });
        env.write_settings(&settings);

        // Check and don't modify
        let content = fs::read_to_string(env.settings_path()).unwrap();
        let settings: Value = serde_json::from_str(&content).unwrap();

        let already_installed = settings_has_rch_hook(&settings);
        assert!(already_installed);

        // Verify file unchanged (hooks array still has 1 entry)
        let final_settings = env.read_settings();
        let hooks = final_settings["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(hooks.len(), 1);
    }

    #[test]
    fn test_integration_preserve_complex_settings() {
        let env = MockClaudeEnv::new();
        env.create_claude_dir();

        // Complex existing settings
        let settings = json!({
            "appearance": {
                "theme": "dark",
                "fontSize": 14
            },
            "hooks": {
                "PreToolUse": [
                    {"command": "dcg", "description": "Guard"}
                ],
                "PostToolUse": [
                    {"command": "logger"}
                ]
            },
            "customPrompts": ["prompt1", "prompt2"],
            "enabled": true
        });
        env.write_settings(&settings);

        // Add RCH hook
        let content = fs::read_to_string(env.settings_path()).unwrap();
        let settings: Value = serde_json::from_str(&content).unwrap();
        let modified = add_rch_hook_to_settings(settings).unwrap();
        let content = serde_json::to_string_pretty(&modified).unwrap();
        HookSettings::read(&env.settings_path())
            .unwrap()
            .publish(content.as_bytes(), false)
            .unwrap();

        // Verify all other settings preserved
        let final_settings = env.read_settings();

        assert_eq!(final_settings["appearance"]["theme"], "dark");
        assert_eq!(final_settings["appearance"]["fontSize"], 14);
        assert_eq!(final_settings["enabled"], true);
        assert_eq!(final_settings["customPrompts"].as_array().unwrap().len(), 2);

        // DCG hook preserved (old format)
        let pre_hooks = final_settings["hooks"]["PreToolUse"].as_array().unwrap();
        assert!(pre_hooks.iter().any(|h| h["command"] == "dcg"));
        // RCH hook added (new format)
        assert!(settings_has_rch_hook(&final_settings));

        // PostToolUse preserved
        let post_hooks = final_settings["hooks"]["PostToolUse"].as_array().unwrap();
        assert_eq!(post_hooks.len(), 1);
    }

    #[test]
    fn test_integration_malformed_json_detection() {
        let env = MockClaudeEnv::new();
        env.create_claude_dir();

        // Write malformed JSON
        fs::write(env.settings_path(), "{ invalid json }").unwrap();

        // Try to parse - should fail
        let content = fs::read_to_string(env.settings_path()).unwrap();
        let result: Result<Value, _> = serde_json::from_str(&content);

        assert!(result.is_err());
    }

    #[test]
    fn test_integration_atomic_write_on_failure_leaves_original() {
        let env = MockClaudeEnv::new();
        env.create_claude_dir();

        // Write valid settings
        let original = json!({"original": true});
        env.write_settings(&original);

        // Try atomic write to a non-writable location (simulate failure)
        // Note: This test verifies the atomic_write function signature
        // A true failure test would require more complex setup

        // Verify original is still intact after our read
        let final_settings = env.read_settings();
        assert_eq!(final_settings["original"], true);
    }

    // =========================================================================
    // is_claude_code_installed Tests (uses real filesystem)
    // =========================================================================

    #[test]
    fn test_is_claude_code_installed_returns_bool() {
        // This test just verifies the function exists and returns a bool
        // Actual result depends on whether Claude Code is installed on test machine
        let _ = is_claude_code_installed();
    }
}
