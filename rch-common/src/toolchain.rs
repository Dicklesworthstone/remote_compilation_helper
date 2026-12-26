//! Rust toolchain information types.
//!
//! Types for representing Rust toolchain information used in the RCH protocol
//! for toolchain synchronization between local and remote workers.

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::ops::Range;

use crate::ssh_utils::is_valid_env_key;
use crate::types::ColorMode;

#[cfg(feature = "full")]
mod worker_cache;

/// Detected Rust toolchain information.
///
/// Contains the channel, optional date, and full version string needed
/// to ensure worker uses the same toolchain as the local project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainInfo {
    /// The channel: "stable", "beta", "nightly", or specific version like "1.75.0".
    pub channel: String,
    /// Optional date for nightly/beta: "2024-01-15".
    pub date: Option<String>,
    /// Full version string from rustc --version.
    pub full_version: String,
    /// For a floating channel, the release of it installed on the dispatcher.
    /// Absent for dated and numbered pins, which already name one release,
    /// and when the dispatcher has no installation of the channel. Daemons
    /// and hooks that predate it ignore it and keep the floating name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<ExactRelease>,
}

/// One release of a floating channel (bd-g4ho1). Each worker keeps its own
/// release of "stable", "beta" or "nightly", which can be months older than
/// the dispatcher's, so the floating name alone does not pick a compiler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExactRelease {
    /// The rustup name that installs exactly this release, such as
    /// "1.100.1" or "nightly-2026-12-17".
    pub toolchain: String,
    /// What this release's `rustc --version` prints.
    pub rustc_version: String,
}

impl ToolchainInfo {
    /// Create a new ToolchainInfo.
    pub fn new(
        channel: impl Into<String>,
        date: Option<String>,
        full_version: impl Into<String>,
    ) -> Self {
        Self {
            channel: channel.into(),
            date,
            full_version: full_version.into(),
            release: None,
        }
    }

    /// The dispatcher's release of this floating channel, when it is known
    /// and safe to name on a worker. A dated or numbered pin has none.
    pub fn exact_release(&self) -> Option<&ExactRelease> {
        self.release.as_ref().filter(|release| {
            self.date.is_none()
                && matches!(self.channel.as_str(), "stable" | "beta" | "nightly")
                && release.toolchain != self.channel
                && valid_toolchain_argument(&release.toolchain)
                && !release.rustc_version.is_empty()
                && !release.rustc_version.chars().any(char::is_control)
        })
    }

    /// Format for rustup run command.
    ///
    /// Returns the toolchain identifier suitable for `rustup run <toolchain>`.
    pub fn rustup_toolchain(&self) -> String {
        match &self.date {
            Some(date) => format!("{}-{}", self.channel, date),
            None => self.channel.clone(),
        }
    }

    /// Whether the name can be passed as a Rustup positional argument.
    /// Installation and compiler compatibility still require worker preflight.
    pub fn is_valid_rustup_argument(&self) -> bool {
        valid_toolchain_argument(&self.rustup_toolchain())
    }

    /// Check if this is a nightly toolchain.
    pub fn is_nightly(&self) -> bool {
        self.channel == "nightly"
    }

    /// Check if this is a beta toolchain.
    pub fn is_beta(&self) -> bool {
        self.channel == "beta"
    }

    /// Check if this is a stable toolchain.
    pub fn is_stable(&self) -> bool {
        self.channel == "stable"
    }
}

impl std::fmt::Display for ToolchainInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.rustup_toolchain())
    }
}

/// A literal toolchain pin on the command being executed. Rustup gives an
/// immediate Cargo or rustc +toolchain selector precedence over environment
/// settings. Only leading assignments belong to that environment;
/// assignment-looking arguments and nested shell commands are not toolchain
/// declarations.
///
/// # Errors
/// Returns an error when expansion or an opaque prefix makes the pin unknown.
/// Callers must distinguish this from a command that inherits its toolchain.
pub fn rustup_toolchain_from_command(
    command: &str,
) -> Result<Option<String>, UnresolvedCommandToolchain> {
    command_toolchain(command)
        .map(|pin| pin.name)
        .map_err(|_| UnresolvedCommandToolchain)
}

/// The word at which [`rustup_toolchain_from_command`] stops, for the message
/// that refuses such a command. Of a NAME=value setting only the name.
pub fn unread_toolchain_word(command: &str) -> Option<String> {
    command_toolchain(command).err()
}

/// An opaque command cannot be safely assigned an ambient Rust toolchain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnresolvedCommandToolchain;

impl std::fmt::Display for UnresolvedCommandToolchain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("command toolchain depends on an unresolved shell or environment prefix")
    }
}

impl std::error::Error for UnresolvedCommandToolchain {}

struct CommandToolchain {
    name: Option<String>,
    selector: Option<Range<usize>>,
}

/// `Err` holds the word at which reading stopped.
fn command_toolchain(command: &str) -> Result<CommandToolchain, String> {
    let literal_word =
        |(start, end): (usize, usize)| Some((literal_shell_word(command.get(start..end)?)?, end));
    let unread = |stop| unread_word(command, stop);
    let (executable, mut name, cleared) =
        literal_launch(command, "RUSTUP_TOOLCHAIN").map_err(unread)?;
    let (program, executable_end) = next_shell_token_span(command, executable)
        .and_then(literal_word)
        .ok_or_else(|| unread(executable))?;
    if matches!(
        program.rsplit('/').next(),
        Some(
            "sudo"
                | "time"
                | "timeout"
                | "nice"
                | "ionice"
                | "chrt"
                | "strace"
                | "ltrace"
                | "perf"
                | "taskset"
                | "numactl"
                | "sh"
                | "bash"
                | "dash"
                | "zsh"
                | "command"
                | "exec"
        )
    ) {
        return Err(unread(executable));
    }
    let mut selector = None;
    if matches!(
        program.rsplit('/').next(),
        Some("cargo" | "rustc" | "cargo-zigbuild")
    ) && next_shell_token_span(command, executable_end).is_some()
    {
        let (argument, end) = next_command_prefix_token(command, executable_end)
            .and_then(literal_word)
            .ok_or_else(|| unread(executable_end))?;
        if let Some(selected) = argument.strip_prefix('+') {
            name = Some(selected.to_owned());
            selector = Some(executable_end..end);
        }
    }
    if name
        .as_deref()
        .map_or(cleared, |name| !valid_toolchain_argument(name))
    {
        return Err(selector.map_or_else(
            || "RUSTUP_TOOLCHAIN".to_owned(),
            |selector| unread(selector.start),
        ));
    }
    Ok(CommandToolchain { name, selector })
}

/// The first word from `offset` on that is not a readable NAME=value setting.
/// Of a setting that cannot be read, only the name: the value may be a secret.
fn unread_word(command: &str, offset: usize) -> String {
    let mut cursor = offset;
    while let Some((start, end)) = next_shell_token_span(command, cursor) {
        let word = &command[start..end];
        let (key, value) = word.split_once('=').unwrap_or_default();
        if !is_valid_env_key(key) {
            return word.to_owned();
        }
        if literal_shell_word(value).is_none() {
            return key.to_owned();
        }
        cursor = end;
    }
    String::new()
}

fn valid_toolchain_argument(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && !name.chars().any(|ch| ch.is_whitespace() || ch.is_control())
}

/// Return the invoked program and an explicit nonempty environment setting.
/// Inspect only the literal prefixes that [`literal_launch`] reads, leaving
/// argv opaque.
pub fn explicit_command_env<'a>(
    command: &'a str,
    variable: &str,
) -> Option<(Cow<'a, str>, String)> {
    if !command.contains(variable) {
        return None;
    }
    let (start, setting, _) = literal_launch(command, variable).ok()?;
    let (_, end) = next_shell_token_span(command, start)?;
    Some((literal_shell_word(command.get(start..end)?)?, setting?))
}

/// Find the program that a command starts in the end, and what it finds in
/// `variable`: a setting, or that the prefix has cleared it. Besides `env`,
/// also nested, this reads through the launchers of
/// [`launcher_operand_count`], which leave the environment as it is. A launcher
/// is itself the program if it is not clear what it starts. `Err` holds the
/// offset of a prefix that cannot be read and does not follow a launcher.
fn literal_launch(command: &str, variable: &str) -> Result<(usize, Option<String>, bool), usize> {
    let mut offset = 0;
    let mut setting = None;
    let mut cleared = false;
    let mut last_launcher = None;
    loop {
        let prefix = command.get(offset..).and_then(|rest| {
            let (start, value, unset) = literal_command_prefix(rest, variable)?;
            let (start, end) = next_shell_token_span(command, offset + start)?;
            let program = literal_shell_word(command.get(start..end)?)?;
            Some((start, end, program, value, unset))
        });
        let Some((start, end, program, value, unset)) = prefix else {
            return last_launcher.ok_or(offset);
        };
        if unset || value.is_some() {
            setting = value;
            cleared = unset;
        }
        let launcher = program.rsplit('/').next().unwrap_or_default();
        if launcher == "env" {
            offset = start;
            continue;
        }
        if !matches!(launcher, "nice" | "time" | "timeout") {
            return Ok((start, setting, cleared));
        }
        let mut words = Vec::new();
        let mut cursor = end;
        while let Some((start, end)) = next_command_prefix_token(command, cursor)
            && let Some(word) = command.get(start..end).and_then(literal_shell_word)
        {
            words.push((word, end));
            cursor = end;
        }
        // Only a shell or env reads NAME=value; a launcher would run it.
        let operands = launcher_operand_count(launcher, words.iter().map(|(word, _)| &**word))
            .filter(|&program| {
                let (key, _) = words[program].0.split_once('=').unwrap_or_default();
                !is_valid_env_key(key)
            });
        let this = (start, setting.clone(), cleared);
        let Some(operands) = operands else {
            return Ok(this);
        };
        last_launcher = Some(this);
        offset = operands.checked_sub(1).map_or(end, |last| words[last].1);
    }
}

/// How many of `words` are options and operands of `launcher` itself. The word
/// after them is the program that it starts. `None` if there is no such word,
/// or for a launcher or an option that is not listed here: a wrong guess would
/// take an option's value for the program.
pub fn launcher_operand_count<'a>(
    launcher: &str,
    words: impl IntoIterator<Item = &'a str>,
) -> Option<usize> {
    let (with_value, alone): (&[&str], &[&str]) = match launcher {
        "nice" => (&["-n", "--adjustment"], &[]),
        "time" => (
            &["-f", "--format", "-o", "--output"],
            &[
                "-p",
                "--portability",
                "-v",
                "--verbose",
                "-a",
                "--append",
                "-q",
                "--quiet",
            ],
        ),
        "timeout" => (
            &["-s", "--signal", "-k", "--kill-after"],
            &["--foreground", "--preserve-status", "-v", "--verbose"],
        ),
        _ => return None,
    };
    // `--signal=TERM`, `-sTERM`
    let joined = |word: &str| {
        with_value.iter().any(|option| {
            word.strip_prefix(option)
                .is_some_and(|value| !option.starts_with("--") || value.starts_with('='))
        })
    };
    let mut words = words.into_iter();
    let mut count = 0;
    let mut options = true;
    loop {
        let word = words.next()?;
        if options && word.starts_with('-') {
            count += 1;
            if word == "--" {
                options = false;
            } else if with_value.contains(&word) {
                words.next()?;
                count += 1;
            } else if !(alone.contains(&word)
                || joined(word)
                || launcher == "nice" && word[1..].parse::<u8>().is_ok())
            {
                return None;
            }
        } else if launcher == "timeout" {
            let duration = word.starts_with(|ch: char| ch.is_ascii_digit());
            return (duration && words.next().is_some()).then_some(count + 1);
        } else {
            return Some(count);
        }
    }
}

/// Find the executable after literal POSIX assignments and an optional env.
/// This does not evaluate expansion, env split-string options, or env files.
/// Unknown prefixes cannot authorize rewriting a selector hidden inside them.
fn literal_command_prefix(command: &str, variable: &str) -> Option<(usize, Option<String>, bool)> {
    let mut cursor = 0;
    let mut setting = None;
    let mut cleared = false;
    let (start, end) = loop {
        let (start, end) = next_command_prefix_token(command, cursor)?;
        let token = command.get(start..end)?;
        if let Some((key, value)) = token.split_once('=')
            && is_valid_env_key(key)
        {
            let value = literal_shell_word(value)?;
            if key == variable {
                cleared = value.is_empty();
                setting = (!value.is_empty()).then(|| value.into_owned());
            }
            cursor = end;
        } else {
            break (start, end);
        }
    };
    let program = literal_shell_word(command.get(start..end)?)?;
    if program.rsplit('/').next() != Some("env") {
        return Some((start, setting, cleared));
    }

    cursor = end;
    let mut options = true;
    loop {
        let (start, end) = next_command_prefix_token(command, cursor)?;
        let token = literal_shell_word(command.get(start..end)?)?;
        cursor = end;
        if options {
            match token.as_ref() {
                "--" => {
                    options = false;
                    continue;
                }
                "-" | "-i" | "--ignore-environment" => {
                    setting = None;
                    cleared = true;
                    continue;
                }
                "-u" | "--unset" | "-C" | "--chdir" | "-a" | "--argv0" => {
                    let (value_start, value_end) = next_command_prefix_token(command, cursor)?;
                    let value = literal_shell_word(command.get(value_start..value_end)?)?;
                    if matches!(token.as_ref(), "-u" | "--unset") && value == variable {
                        setting = None;
                        cleared = true;
                    }
                    cursor = value_end;
                    continue;
                }
                _ if token.starts_with("--unset=") || token.starts_with("-u") => {
                    let key = token
                        .strip_prefix("--unset=")
                        .or_else(|| token.strip_prefix("-u"))?;
                    if key == variable {
                        setting = None;
                        cleared = true;
                    }
                    continue;
                }
                _ if token.starts_with("--chdir=")
                    || token.starts_with("--argv0=")
                    || token.starts_with("-C")
                    || token.starts_with("-a") =>
                {
                    continue;
                }
                _ if token.starts_with('-') => return None,
                _ => {}
            }
        }
        if let Some((key, value)) = token.split_once('=')
            && is_valid_env_key(key)
        {
            options = false;
            if key == variable {
                cleared = value.is_empty();
                setting = (!value.is_empty()).then(|| value.to_owned());
            }
        } else {
            return Some((start, setting, cleared));
        }
    }
}

fn next_command_prefix_token(command: &str, offset: usize) -> Option<(usize, usize)> {
    let span = next_shell_token_span(command, offset)?;
    let horizontal_gap = command
        .get(offset..span.0)?
        .chars()
        .all(|ch| matches!(ch, ' ' | '\t'));
    let boundary = command.get(span.1..)?.chars().next();
    let shell_boundary = boundary.is_none_or(|ch| matches!(ch, ' ' | '\t' | '\n'));
    (horizontal_gap && shell_boundary).then_some(span)
}

/// Decode one literal word without shell expansion. Ordinary words borrow the
/// input; quoting is decoded only to identify a pin, never to reconstruct argv.
fn literal_shell_word(word: &str) -> Option<Cow<'_, str>> {
    if !word.contains([
        '\'', '"', '\\', '$', '\u{60}', ';', '&', '|', '<', '>', '(', ')', '*', '?', '[', ']', '{',
        '}', '~', '#',
    ]) {
        return Some(Cow::Borrowed(word));
    }
    let mut decoded = String::with_capacity(word.len());
    let mut quote = None;
    let mut chars = word.chars();
    while let Some(ch) = chars.next() {
        match (quote, ch) {
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some('\''), _) => decoded.push(ch),
            (None, '\'' | '"') => quote = Some(ch),
            (None | Some('"'), '$' | '\u{60}') => return None,
            (
                None,
                ';' | '&' | '|' | '<' | '>' | '(' | ')' | '*' | '?' | '[' | ']' | '{' | '}' | '~'
                | '#',
            ) => return None,
            (None, '\\') => {
                let escaped = chars.next()?;
                if escaped != '\n' {
                    decoded.push(escaped);
                }
            }
            (Some('"'), '\\') => {
                let escaped = chars.next()?;
                if !matches!(escaped, '$' | '\u{60}' | '"' | '\\' | '\n') {
                    decoded.push('\\');
                }
                if escaped != '\n' {
                    decoded.push(escaped);
                }
            }
            _ => decoded.push(ch),
        }
    }
    quote.is_none().then_some(Cow::Owned(decoded))
}

/// Wrap a command to run with a specific toolchain.
///
/// If toolchain is provided, wraps the command with `rustup run <toolchain>`.
/// A literal command pin takes precedence, and an immediate Cargo or rustc
/// selector is consumed by that handoff. Opaque commands remain unchanged;
/// callers must reject unresolved Rust toolchains before admission, and use
/// [`launch_with_toolchain`] for shells that rch itself adds. Without a
/// toolchain, the original command retains its selector for the proxy. An explicit
/// `RCH_RABS_WORKER_CACHE=1` on the command-building process additionally
/// prepares worker-local RABS for literal Cargo commands. Preparation runs
/// after environment prefixes, preserving the original toolchain runner and
/// Cargo executable selection. No preparation runs on the dispatcher.
///
/// When a floating channel carries the dispatcher's release, the worker picks
/// the toolchain as the command starts (see [`exact_release_toolchain_word`]).
/// That runner is POSIX sh, so callers send it only to POSIX workers.
pub fn wrap_command_with_toolchain(command: &str, toolchain: Option<&ToolchainInfo>) -> String {
    #[cfg(feature = "full")]
    let worker_cache = worker_cache::enabled();
    #[cfg(not(feature = "full"))]
    let worker_cache = false;
    wrap_command_with_toolchain_policy(command, toolchain, worker_cache)
}

fn wrap_command_with_toolchain_policy(
    command: &str,
    toolchain: Option<&ToolchainInfo>,
    worker_cache: bool,
) -> String {
    let explicit = toolchain.and_then(|_| command_toolchain(command).ok());
    if toolchain.is_some() && explicit.is_none() && !command.is_empty() {
        // Admission must reject unresolved Rust pins. Do not reinterpret an
        // opaque command if another caller reaches this lower-level renderer.
        return command.to_owned();
    }
    let selected = toolchain.map(|tc| {
        explicit
            .as_ref()
            .and_then(|pin| pin.name.clone())
            .unwrap_or_else(|| tc.rustup_toolchain())
    });
    if selected
        .as_deref()
        .is_some_and(|name| !valid_toolchain_argument(name))
    {
        return command.to_owned();
    }
    // The dispatcher's release applies only to the floating name it was
    // resolved for, not to a different literal pin on the command.
    let release = toolchain.and_then(|tc| {
        tc.exact_release()
            .filter(|_| selected.as_deref() == Some(tc.rustup_toolchain().as_str()))
    });
    // Rustup run executes the toolchain binary directly. The + argument belongs
    // to its proxy, not to Cargo, rustc, or an authenticated direct toolchain shim.
    let command = if let Some(selector) = explicit.as_ref().and_then(|pin| pin.selector.as_ref()) {
        Cow::Owned(format!(
            "{}{}",
            &command[..selector.start],
            &command[selector.end..]
        ))
    } else {
        Cow::Borrowed(command)
    };
    let selected = selected.map(|name| match release {
        Some(release) => exact_release_toolchain_word(
            &name,
            release,
            required_component_binary(&command),
            &command_targets(&command),
        ),
        None => shell_escape::escape(Cow::Owned(name)).into_owned(),
    });
    #[cfg(feature = "full")]
    let cache_runner = worker_cache
        .then(|| worker_cache::runner_for(&command))
        .flatten();
    #[cfg(not(feature = "full"))]
    let cache_runner: Option<String> = {
        let _ = worker_cache;
        None
    };
    if let Some(cache_runner) = cache_runner {
        let runner = match selected {
            Some(word) => format!("{cache_runner} rustup run {word}"),
            None => cache_runner,
        };
        return insert_toolchain_runner(&command, &runner);
    }
    match selected {
        Some(word) => insert_toolchain_runner(&command, &format!("rustup run {word}")),
        None => command.into_owned(),
    }
}

/// Start a command that rch has put into a shell of its own with the toolchain
/// the caller selected (bd-wr7tc).
///
/// [`wrap_command_with_toolchain`] needs a command it can read. The managed
/// Cargo cache, the clean-overlay guard and the build source aliases each put
/// the caller's `command` into a shell, so it leaves the result, `wrapped`,
/// unchanged, and the worker would build with whatever it selects itself.
///
/// The toolchain goes into the environment of that shell. One that the command
/// names itself therefore still wins, as it does on the caller's host. When the
/// worker selects the same compiler on its own, usually because of the uploaded
/// toolchain file, the environment stays as it is: Rustup then also provides
/// the components and targets which that file declares.
///
/// `declared_targets` are the targets the project declares. The dispatcher's
/// release of a floating channel is used only if it has them.
pub fn launch_with_toolchain(
    command: &str,
    wrapped: String,
    toolchain: Option<&ToolchainInfo>,
    declared_targets: &[String],
) -> String {
    let Some(toolchain) = toolchain.filter(|tc| tc.is_valid_rustup_argument()) else {
        return wrapped;
    };
    if command_toolchain(&wrapped).is_ok()
        || command_toolchain(command)
            .ok()
            .is_none_or(|pin| pin.name.is_some())
    {
        return wrapped;
    }
    let name = toolchain.rustup_toolchain();
    let selected = match toolchain.exact_release() {
        Some(release) => {
            let mut targets = command_targets(command);
            targets.extend_from_slice(declared_targets);
            targets.sort();
            targets.dedup();
            exact_release_toolchain_word(
                &name,
                release,
                required_component_binary(command),
                &targets,
            )
        }
        None => shell_escape::escape(Cow::Owned(name)).into_owned(),
    };
    let script = format!(
        "rch_tc={selected}; \
rch_own=$(RUSTUP_AUTO_INSTALL=0 rustup which rustc 2>/dev/null); \
if [ -z \"$rch_own\" ] || [ \"$rch_own\" != \
\"$(RUSTUP_AUTO_INSTALL=0 rustup which --toolchain \"$rch_tc\" rustc 2>/dev/null)\" ]; then \
RUSTUP_TOOLCHAIN=$rch_tc; export RUSTUP_TOOLCHAIN; fi; exec env \"$@\""
    );
    format!(
        "sh -c {} rch-toolchain {wrapped}",
        shell_escape::escape(Cow::Owned(script))
    )
}

/// The standard libraries a command asks for with `--target`, as admission
/// checks them for the floating channel.
fn command_targets(command: &str) -> Vec<String> {
    #[cfg(feature = "full")]
    return crate::admit_preflight::preflight(command, false)
        .required
        .needs_targets;
    #[cfg(not(feature = "full"))]
    {
        let _ = command;
        Vec::new()
    }
}

/// A POSIX sh word naming the toolchain a worker runs for a floating channel
/// (bd-g4ho1). In order of preference:
/// 1. the worker's own release of the channel, when its rustc is the dispatcher's;
/// 2. the dispatcher's exact release, when it is installed with `component`
///    and `targets`;
/// 3. the worker's own release, after one stderr line naming both compilers.
///
/// It never installs a toolchain. Rustup's own messages are discarded so that
/// a missing release cannot read as a failed build (`is_toolchain_failure`).
fn exact_release_toolchain_word(
    channel: &str,
    release: &ExactRelease,
    component: Option<&str>,
    targets: &[String],
) -> String {
    let channel = shell_escape::escape(Cow::Borrowed(channel));
    let exact = shell_escape::escape(Cow::Borrowed(release.toolchain.as_str()));
    let expected = shell_escape::escape(Cow::Borrowed(release.rustc_version.as_str()));
    let component = component.map_or_else(String::new, |binary| {
        format!(
            " && rustup run {exact} {} --version >/dev/null 2>&1",
            shell_escape::escape(Cow::Borrowed(binary))
        )
    });
    let targets: String = targets
        .iter()
        .map(|target| {
            format!(
                " && rustup target list --installed --toolchain {exact} 2>/dev/null \
| grep -qxFe {}",
                shell_escape::escape(Cow::Borrowed(target.as_str()))
            )
        })
        .collect();
    format!(
        "\"$(export RUSTUP_AUTO_INSTALL=0; \
rch_v=$(rustup run {channel} rustc --version 2>/dev/null); \
if [ \"$rch_v\" = {expected} ]; then printf '%s\\n' {channel}; \
elif rustup run {exact} rustc --version >/dev/null 2>&1 && \
rustup run {exact} cargo --version >/dev/null 2>&1{component}{targets}; then printf '%s\\n' {exact}; \
else printf '%s\\n' \"[RCH] warning: this worker lacks \"{exact}\" (\"{expected}\"), the local \"{channel}\"; \
building with its own \"{channel}\": ${{rch_v:-an unknown release}}. \
rch workers sync-toolchain installs it.\" >&2; printf '%s\\n' {channel}; fi)\""
    )
}

/// The rustup component binary a Cargo subcommand needs beyond rustc and
/// Cargo, as the daemon's component gate reads it: clippy, or rustfmt for
/// `cargo fmt`.
fn required_component_binary(command: &str) -> Option<&'static str> {
    if matches!(
        crate::patterns::classify_command(command).kind,
        Some(crate::patterns::CompilationKind::CargoClippy)
    ) {
        return Some("cargo-clippy");
    }
    let mut tokens = command
        .split_whitespace()
        .map(|token| token.trim_matches(['\'', '"']))
        .skip_while(|token| *token != "cargo" && !token.ends_with("/cargo"))
        .skip(1)
        .skip_while(|token| token.starts_with('+'));
    (tokens.next() == Some("fmt")).then_some("rustfmt")
}

fn insert_toolchain_runner(command: &str, runner: &str) -> String {
    if command.is_empty() {
        return format!("{runner} ");
    }

    let insert_at = toolchain_runner_insert_index(command);
    if insert_at == 0 {
        format!("{runner} {command}")
    } else if insert_at >= command.len() {
        format!("{command} {runner} ")
    } else {
        let Some(prefix) = command.get(..insert_at) else {
            return format!("{runner} {command}");
        };
        let Some(suffix) = command.get(insert_at..) else {
            return format!("{command} {runner} ");
        };
        format!("{prefix}{runner} {suffix}")
    }
}

fn toolchain_runner_insert_index(command: &str) -> usize {
    if let Ok((executable, _, _)) = literal_launch(command, "RUSTUP_TOOLCHAIN") {
        return executable;
    }
    let Some((start, end)) = next_shell_token_span(command, 0) else {
        return command.len();
    };

    let Some(first) = command.get(start..end) else {
        return start;
    };
    if matches!(first, "env") {
        return env_command_insert_index(command, skip_shell_whitespace(command, end));
    }

    let mut index = start;
    let mut cursor = start;
    while let Some((token_start, token_end)) = next_shell_token_span(command, cursor) {
        let Some(token) = command.get(token_start..token_end) else {
            return token_start;
        };
        if !is_env_assignment_token(token) {
            return token_start;
        }
        index = skip_shell_whitespace(command, token_end);
        cursor = index;
    }

    index
}

fn env_command_insert_index(command: &str, mut cursor: usize) -> usize {
    while let Some((token_start, token_end)) = next_shell_token_span(command, cursor) {
        let Some(token) = command.get(token_start..token_end) else {
            return token_start;
        };
        if matches!(token, "--") {
            return skip_shell_whitespace(command, token_end);
        }
        if env_option_takes_next_token(token) {
            cursor = skip_shell_whitespace(command, token_end);
            if let Some((_, value_end)) = next_shell_token_span(command, cursor) {
                cursor = skip_shell_whitespace(command, value_end);
            }
            continue;
        }
        match token {
            "-u" | "--unset" => {
                cursor = skip_shell_whitespace(command, token_end);
                if let Some((_, unset_end)) = next_shell_token_span(command, cursor) {
                    cursor = skip_shell_whitespace(command, unset_end);
                }
            }
            _ if token.starts_with("--unset=") => {
                cursor = skip_shell_whitespace(command, token_end);
            }
            _ if env_option_has_inline_value(token) => {
                cursor = skip_shell_whitespace(command, token_end);
            }
            _ if token.starts_with('-') && !token.contains('=') => {
                cursor = skip_shell_whitespace(command, token_end);
            }
            _ if is_env_assignment_token(token) => {
                cursor = skip_shell_whitespace(command, token_end);
            }
            _ => return token_start,
        }
    }

    command.len()
}

fn env_option_takes_next_token(token: &str) -> bool {
    matches!(
        token,
        "-C" | "--chdir"
            | "-f"
            | "--file"
            | "-S"
            | "--split-string"
            | "-a"
            | "--argv0"
            | "--ignore-signal"
    )
}

fn env_option_has_inline_value(token: &str) -> bool {
    token.starts_with("--chdir=")
        || token.starts_with("--file=")
        || token.starts_with("--split-string=")
        || token.starts_with("--argv0=")
        || token.starts_with("--ignore-signal=")
        || token.starts_with("-C")
        || token.starts_with("-f")
        || token.starts_with("-S")
        || token.starts_with("-a")
        || token.starts_with("-u")
}

fn is_env_assignment_token(token: &str) -> bool {
    token
        .split_once('=')
        .is_some_and(|(key, _)| is_valid_env_key(key))
}

fn next_shell_token_span(command: &str, offset: usize) -> Option<(usize, usize)> {
    let start = skip_shell_whitespace(command, offset);
    if start >= command.len() {
        return None;
    }

    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    let rest = command.get(start..)?;
    for (relative_index, ch) in rest.char_indices() {
        let index = start + relative_index;

        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if ch.is_whitespace() && !in_single && !in_double {
            return Some((start, index));
        }
    }

    Some((start, command.len()))
}

fn skip_shell_whitespace(command: &str, mut offset: usize) -> usize {
    while offset < command.len() {
        let Some(rest) = command.get(offset..) else {
            break;
        };
        let Some(ch) = rest.chars().next() else {
            break;
        };
        if !ch.is_whitespace() {
            break;
        }
        offset += ch.len_utf8();
    }
    offset
}

/// Wrap a command with environment variables to force color output.
///
/// Remote SSH connections typically don't allocate a PTY, which causes tools
/// like cargo, rustc, and bun to detect a non-TTY and disable color output.
/// This function adds environment variables that force color output regardless
/// of terminal detection.
///
/// # Environment Variables Set
///
/// - `CARGO_TERM_COLOR=always` - Forces cargo to output ANSI colors
/// - `RUST_LOG_STYLE=always` - Forces env_logger/tracing to use colors
/// - `CLICOLOR_FORCE=1` - Standard env var for forcing color output
/// - `FORCE_COLOR=1` - Used by many Node.js/JS tools including Bun
///
/// # Arguments
///
/// * `command` - The command to wrap
/// * `color_mode` - The color mode configuration
///
/// # Returns
///
/// The command prefixed with color-forcing environment variables,
/// or the original command if color mode is Auto or Never.
pub fn wrap_command_with_color(command: &str, color_mode: ColorMode) -> String {
    match color_mode {
        ColorMode::Always => {
            // Environment variables that force color output across different tools:
            // - CARGO_TERM_COLOR: cargo's native color setting
            // - RUST_LOG_STYLE: env_logger and tracing-subscriber color setting
            // - CLICOLOR_FORCE: de facto standard for forcing colors (clicolors.org)
            // - FORCE_COLOR: Node.js/JS ecosystem standard (used by Bun, chalk, etc.)
            // - NO_COLOR: Ensure it's unset (some tools check this first)
            format!(
                "env -u NO_COLOR CARGO_TERM_COLOR=always RUST_LOG_STYLE=always CLICOLOR_FORCE=1 FORCE_COLOR=1 {}",
                command
            )
        }
        ColorMode::Auto => {
            // Let the remote command auto-detect (default behavior)
            command.to_string()
        }
        ColorMode::Never => {
            // Explicitly disable colors
            format!("env NO_COLOR=1 CARGO_TERM_COLOR=never {}", command)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_toolchain_info_new() {
        let tc = ToolchainInfo::new(
            "nightly",
            Some("2024-01-15".to_string()),
            "rustc 1.76.0-nightly",
        );
        assert_eq!(tc.channel, "nightly");
        assert_eq!(tc.date, Some("2024-01-15".to_string()));
    }

    #[test]
    fn test_rustup_toolchain_with_date() {
        let tc = ToolchainInfo {
            channel: "nightly".to_string(),
            date: Some("2024-01-15".to_string()),
            full_version: "".to_string(),
            release: None,
        };
        assert_eq!(tc.rustup_toolchain(), "nightly-2024-01-15");
    }

    #[test]
    fn test_rustup_toolchain_without_date() {
        let tc = ToolchainInfo {
            channel: "stable".to_string(),
            date: None,
            full_version: "".to_string(),
            release: None,
        };
        assert_eq!(tc.rustup_toolchain(), "stable");
    }

    #[test]
    fn test_toolchain_info_display() {
        let tc = ToolchainInfo {
            channel: "nightly".to_string(),
            date: Some("2024-01-15".to_string()),
            full_version: "".to_string(),
            release: None,
        };
        assert_eq!(tc.to_string(), "nightly-2024-01-15");
    }

    #[test]
    fn test_is_nightly() {
        let tc = ToolchainInfo::new("nightly", None, "");
        assert!(tc.is_nightly());
        assert!(!tc.is_stable());
        assert!(!tc.is_beta());
    }

    #[test]
    fn test_is_stable() {
        let tc = ToolchainInfo::new("stable", None, "");
        assert!(tc.is_stable());
        assert!(!tc.is_nightly());
        assert!(!tc.is_beta());
    }

    #[test]
    fn test_serialization_roundtrip() {
        let tc = ToolchainInfo {
            channel: "nightly".to_string(),
            date: Some("2024-01-15".to_string()),
            full_version: "rustc 1.76.0-nightly (abc123 2024-01-15)".to_string(),
            release: None,
        };
        let json = serde_json::to_string(&tc).unwrap();
        let parsed: ToolchainInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(tc, parsed);
    }

    #[test]
    fn command_pin_uses_rustup_precedence_and_only_leading_assignments() {
        for (command, expected) in [
            ("cargo build", None),
            ("rustc main.rs", None),
            ("rustc +nightly main.rs", Some("nightly")),
            (
                "RUSTUP_TOOLCHAIN=stable rustc +nightly main.rs",
                Some("nightly"),
            ),
            (
                "env -u RUSTUP_TOOLCHAIN /usr/bin/rustc +1.80.0 main.rs",
                Some("1.80.0"),
            ),
            (
                "env -i 'rustc' '+nightly-2026-08-31' src/lib.rs",
                Some("nightly-2026-08-31"),
            ),
            ("RUSTUP_TOOLCHAIN=beta rustc main.rs", Some("beta")),
            ("rustc --cfg '+payload' main.rs", None),
            ("rustc main.rs +payload", None),
            (
                "RUSTUP_TOOLCHAIN=--help cargo +nightly build",
                Some("nightly"),
            ),
            ("RUSTUP_TOOLCHAIN=stable cargo build", Some("stable")),
            ("env 'RUSTUP_TOOLCHAIN=stable' cargo build", Some("stable")),
            (
                "env RUSTUP_TOOLCHAIN=stable RUSTUP_TOOLCHAIN=beta cargo build",
                Some("beta"),
            ),
            (
                "RUSTUP_TOOLCHAIN=stable cargo +nightly clippy",
                Some("nightly"),
            ),
            (
                "env -u RUSTUP_TOOLCHAIN -- 'RUSTUP_TOOLCHAIN=beta' 'cargo' '+nightly-2026-08-31' test",
                Some("nightly-2026-08-31"),
            ),
            (
                "'/tools with spaces/cargo' \"+custom\" check",
                Some("custom"),
            ),
            ("cargo test -- RUSTUP_TOOLCHAIN=payload", None),
            ("cargo build --features +payload", None),
            ("printf cargo +payload", None),
            ("env -i cargo +nightly build", Some("nightly")),
            (
                "env -u RUSTUP_TOOLCHAIN RUSTUP_TOOLCHAIN=beta cargo build",
                Some("beta"),
            ),
            (
                "env RUSTUP_TOOLCHAIN= cargo +nightly build",
                Some("nightly"),
            ),
        ] {
            assert_eq!(
                rustup_toolchain_from_command(command),
                Ok(expected.map(str::to_owned)),
                "{command}"
            );
        }
    }

    #[test]
    fn opaque_command_pins_cannot_become_ambient_toolchain_requests() {
        let tc = ToolchainInfo::new("stable", None, "");
        for command in [
            "cargo +",
            "rustc +",
            "rustc +--help main.rs",
            "rustc +$CHANNEL main.rs",
            "rustc \"+$CHANNEL\" main.rs",
            "env -u RUSTUP_TOOLCHAIN rustc main.rs",
            "rustc\n+nightly main.rs",
            "sh -c 'cargo +nested build'",
            "timeout 10 sh -c 'cargo +nested build'",
            "sudo cargo +nightly build",
            "ionice -c 3 cargo +nightly build",
            // An option that is not known here may take the next word.
            "timeout --unknown 10 cargo +nightly build",
            "nice -x 5 cargo +nightly build",
            "time --unknown cargo +nightly build",
            "timeout $LIMIT cargo +nightly build",
            "timeout cargo +nightly build",
            "timeout 10",
            "nice -n",
            // `nice` would look for a program with this name.
            "nice RUSTUP_TOOLCHAIN=beta cargo build",
            "timeout 10 RUSTUP_TOOLCHAIN=beta cargo build",
            "RUSTUP_TOOLCHAIN=stable timeout 10 env -u RUSTUP_TOOLCHAIN cargo build",
            "env -u RUSTUP_TOOLCHAIN timeout 10 cargo build",
            "env -u RUSTUP_TOOLCHAIN cargo build",
            "env -i cargo build",
            "env A=1 env -i cargo test",
            "env RUSTUP_TOOLCHAIN=stable env -u RUSTUP_TOOLCHAIN cargo build",
            "RUSTUP_TOOLCHAIN= cargo build",
            "env RUSTUP_TOOLCHAIN=stable RUSTUP_TOOLCHAIN= cargo build",
            "cargo\u{a0}+nightly build",
            "cargo +nightly\u{a0}build",
            "cargo +nightly\r",
            "cargo +--help build",
            "env RUSTUP_TOOLCHAIN=--help cargo build",
            "RUSTUP_TOOLCHAIN=--version cargo build",
            "cargo +$CHANNEL build",
            "cargo \"+$CHANNEL\" build",
            "RUSTUP_TOOLCHAIN=$CHANNEL cargo build",
            "env -S 'cargo +nightly' build",
            "env --split-string='cargo +nightly' build",
            "env -f .env cargo +nightly build",
            "env --file=.env cargo +nightly build",
            "FLAG=1; cargo +nightly build",
            "RUSTUP_TOOLCHAIN=stable\ncargo +nightly build",
            "cargo\n+nightly build",
        ] {
            assert_eq!(
                rustup_toolchain_from_command(command),
                Err(UnresolvedCommandToolchain),
                "{command}"
            );
            for cache in [false, true] {
                assert_eq!(
                    wrap_command_with_toolchain_policy(command, Some(&tc), cache),
                    command,
                    "opaque command must retain its original interpretation"
                );
            }
        }
    }

    #[test]
    fn a_launcher_keeps_its_place_before_the_toolchain_runner() {
        let tc = ToolchainInfo::new("nightly", None, "");
        for (command, pin, expected) in [
            (
                "timeout 300 cargo test -- --nocapture",
                None,
                "timeout 300 rustup run nightly cargo test -- --nocapture",
            ),
            (
                "nice cargo check",
                None,
                "nice rustup run nightly cargo check",
            ),
            (
                "/usr/bin/time -v cargo build",
                None,
                "/usr/bin/time -v rustup run nightly cargo build",
            ),
            (
                "timeout -s KILL --kill-after=5s -v -- 1.5m cargo +beta test",
                Some("beta"),
                "timeout -s KILL --kill-after=5s -v -- 1.5m rustup run beta cargo test",
            ),
            (
                "timeout -k5 --signal INT --foreground 90s cargo test timeout 3",
                None,
                "timeout -k5 --signal INT --foreground 90s rustup run nightly cargo test timeout 3",
            ),
            (
                "nice -n 5 nice --adjustment=+5 nice -n-3 nice -7 cargo build",
                None,
                "nice -n 5 nice --adjustment=+5 nice -n-3 nice -7 rustup run nightly cargo build",
            ),
            // The values of options are not programs, whatever they say.
            (
                "time -f 'cargo +decoy' -o nice -a cargo +beta build",
                Some("beta"),
                "time -f 'cargo +decoy' -o nice -a rustup run beta cargo build",
            ),
            (
                "RUSTUP_TOOLCHAIN=stable timeout 10 nice env A=b cargo build",
                Some("stable"),
                "RUSTUP_TOOLCHAIN=stable timeout 10 nice env A=b rustup run stable cargo build",
            ),
            // The inner setting wins, as it does when the command runs.
            (
                "RUSTUP_TOOLCHAIN=stable timeout 10 env RUSTUP_TOOLCHAIN=beta cargo build",
                Some("beta"),
                "RUSTUP_TOOLCHAIN=stable timeout 10 env RUSTUP_TOOLCHAIN=beta rustup run beta cargo build",
            ),
            (
                "env env RUSTUP_TOOLCHAIN=nightly cargo +beta build",
                Some("beta"),
                "env env RUSTUP_TOOLCHAIN=nightly rustup run beta cargo build",
            ),
            (
                "env A=1 env B=1 cargo test",
                None,
                "env A=1 env B=1 rustup run nightly cargo test",
            ),
            (
                "env A=1 env RUSTUP_TOOLCHAIN=beta cargo test",
                Some("beta"),
                "env A=1 env RUSTUP_TOOLCHAIN=beta rustup run beta cargo test",
            ),
        ] {
            assert_eq!(
                rustup_toolchain_from_command(command),
                Ok(pin.map(str::to_owned)),
                "{command}"
            );
            assert_eq!(unread_toolchain_word(command), None, "{command}");
            assert_eq!(
                wrap_command_with_toolchain_policy(command, Some(&tc), false),
                expected,
                "{command}"
            );
        }
    }

    #[test]
    fn a_refusal_names_the_word_at_which_reading_stopped() {
        for (command, word) in [
            ("sudo cargo build", "sudo"),
            ("A=1 timeout 10 ionice -c 3 cargo build", "ionice"),
            ("timeout --unknown 10 cargo build", "timeout"),
            ("timeout 10 env -S 'cargo build'", "timeout"),
            ("env -S 'cargo build'", "env"),
            ("cargo +$CHANNEL build", "+$CHANNEL"),
            ("nice cargo +--help build", "+--help"),
            ("env -u RUSTUP_TOOLCHAIN cargo build", "RUSTUP_TOOLCHAIN"),
            ("RUSTUP_TOOLCHAIN=--help cargo build", "RUSTUP_TOOLCHAIN"),
            // The value can be a secret.
            ("A=1 TOKEN=abc$DEF cargo build", "TOKEN"),
        ] {
            assert_eq!(
                unread_toolchain_word(command).as_deref(),
                Some(word),
                "{command}"
            );
        }
    }

    #[test]
    fn a_setting_before_a_launcher_applies_to_the_program_after_it() {
        for (command, expected) in [
            ("KEY=1 timeout 10 cargo test", Some(("cargo", "1"))),
            ("KEY=1 time env KEY=2 cargo test", Some(("cargo", "2"))),
            ("KEY=1 timeout 10 env -u KEY cargo test", None),
            // What it starts is unknown. The setting still applies to it.
            (
                "KEY=1 timeout --unknown 5 cargo test",
                Some(("timeout", "1")),
            ),
            (
                "KEY=1 timeout 5 env -S 'cargo test'",
                Some(("timeout", "1")),
            ),
            ("timeout 10 KEY=1 cargo test", None),
        ] {
            let found = explicit_command_env(command, "KEY");
            assert_eq!(
                found
                    .as_ref()
                    .map(|(program, value)| (program.as_ref(), value.as_str())),
                expected,
                "{command}"
            );
        }
    }

    #[test]
    fn toolchain_handoff_consumes_only_the_immediate_cargo_selector() {
        let tc = ToolchainInfo::new("wrong-ambient", None, "");
        for (command, expected) in [
            (
                "RUSTUP_TOOLCHAIN=stable cargo +nightly clippy -- -D warnings",
                "RUSTUP_TOOLCHAIN=stable rustup run nightly cargo clippy -- -D warnings",
            ),
            (
                "env 'RUSTUP_TOOLCHAIN=stable' 'cargo' '+nightly' test -- 'a b' '$(false)' RUSTUP_TOOLCHAIN=payload",
                "env 'RUSTUP_TOOLCHAIN=stable' rustup run nightly 'cargo' test -- 'a b' '$(false)' RUSTUP_TOOLCHAIN=payload",
            ),
            (
                "'/tools with spaces/cargo'\t\"+custom\"\t--version",
                "rustup run custom '/tools with spaces/cargo'\t--version",
            ),
            (
                "RUSTUP_TOOLCHAIN=beta cargo test --features '+payload'",
                "RUSTUP_TOOLCHAIN=beta rustup run beta cargo test --features '+payload'",
            ),
            (
                "cargo +nightly\nprintf unchanged",
                "rustup run nightly cargo\nprintf unchanged",
            ),
            ("cargo +nightly", "rustup run nightly cargo"),
            (
                "env 'LABEL=日本語' '/工具/cargo' '+nightly' --version",
                "env 'LABEL=日本語' rustup run nightly '/工具/cargo' --version",
            ),
        ] {
            assert_eq!(
                wrap_command_with_toolchain_policy(command, Some(&tc), false),
                expected,
                "{command}"
            );
            assert_eq!(
                wrap_command_with_toolchain_policy(command, None, false),
                command,
                "the proxy still owns its selector without a Rustup handoff"
            );
        }
    }

    #[test]
    fn rustc_handoff_consumes_only_the_immediate_proxy_selector() {
        let tc = ToolchainInfo::new("wrong-ambient", None, "");
        for (command, expected) in [
            (
                "RUSTUP_TOOLCHAIN=stable rustc +nightly --crate-type lib src/lib.rs",
                "RUSTUP_TOOLCHAIN=stable rustup run nightly rustc --crate-type lib src/lib.rs",
            ),
            (
                "env -u RUSTUP_TOOLCHAIN 'rustc' '+1.80.0' main.rs -o 'result dir/app'",
                "env -u RUSTUP_TOOLCHAIN rustup run 1.80.0 'rustc' main.rs -o 'result dir/app'",
            ),
            (
                "'/tools with spaces/rustc' '+custom' --cfg '+payload' main.rs",
                "rustup run custom '/tools with spaces/rustc' --cfg '+payload' main.rs",
            ),
            (
                "rustc +nightly main.rs +payload",
                "rustup run nightly rustc main.rs +payload",
            ),
            (
                "RUSTUP_TOOLCHAIN=beta rustc --cfg '+payload' main.rs",
                "RUSTUP_TOOLCHAIN=beta rustup run beta rustc --cfg '+payload' main.rs",
            ),
        ] {
            for cache in [false, true] {
                assert_eq!(
                    wrap_command_with_toolchain_policy(command, Some(&tc), cache),
                    expected,
                    "{command}"
                );
                assert_eq!(
                    wrap_command_with_toolchain_policy(command, None, cache),
                    command,
                    "the rustc proxy retains its selector without a Rustup handoff"
                );
            }
        }
    }

    #[test]
    fn invalid_supplied_toolchain_cannot_turn_a_build_into_rustup_help() {
        for name in ["--help", "-V", "", "nightly\n", "nightly bad"] {
            let tc = ToolchainInfo::new(name, None, "");
            assert!(!tc.is_valid_rustup_argument());
            assert_eq!(
                wrap_command_with_toolchain_policy("cargo build", Some(&tc), false),
                "cargo build"
            );
        }
    }

    #[test]
    fn standalone_zigbuild_toolchain_selectors_preserve_literal_precedence() {
        for command in [
            "cargo-zigbuild +nightly build",
            "RUSTUP_TOOLCHAIN=stable cargo-zigbuild +nightly build",
            "env -u RUSTUP_TOOLCHAIN cargo-zigbuild +nightly build",
        ] {
            assert_eq!(
                rustup_toolchain_from_command(command),
                Ok(Some("nightly".into())),
                "{command}"
            );
        }
        for command in [
            "cargo-zigbuild +$CHANNEL build",
            "cargo-zigbuild +\"$CHANNEL\" build",
            "RUSTUP_TOOLCHAIN=stable cargo-zigbuild +$CHANNEL build",
            "cargo-zigbuild +--help build",
        ] {
            assert_eq!(
                rustup_toolchain_from_command(command),
                Err(UnresolvedCommandToolchain),
                "{command}"
            );
        }
        let project = ToolchainInfo::new("stable", None, "");
        assert_eq!(
            wrap_command_with_toolchain_policy(
                "cargo-zigbuild +nightly build --target wasm32-wasip1",
                Some(&project),
                false,
            ),
            "rustup run nightly cargo-zigbuild build --target wasm32-wasip1"
        );
    }

    #[test]
    fn test_wrap_command_with_toolchain() {
        let tc = ToolchainInfo::new("nightly", Some("2024-01-15".to_string()), "");
        let wrapped = wrap_command_with_toolchain("cargo build", Some(&tc));
        assert_eq!(wrapped, "rustup run nightly-2024-01-15 cargo build");
    }

    #[test]
    fn test_wrap_command_with_toolchain_preserves_inline_env_assignment() {
        let tc = ToolchainInfo::new("nightly", None, "");
        let wrapped = wrap_command_with_toolchain(
            "RUSTFLAGS=\"-C target-cpu=native\" cargo build",
            Some(&tc),
        );
        assert_eq!(
            wrapped,
            "RUSTFLAGS=\"-C target-cpu=native\" rustup run nightly cargo build"
        );
    }

    #[test]
    fn test_wrap_command_with_toolchain_preserves_env_wrapper() {
        let tc = ToolchainInfo::new("stable", None, "");
        let wrapped = wrap_command_with_toolchain(
            "env -u RUST_LOG RUSTFLAGS=\"-C target-cpu=native\" cargo test",
            Some(&tc),
        );
        assert_eq!(
            wrapped,
            "env -u RUST_LOG RUSTFLAGS=\"-C target-cpu=native\" rustup run stable cargo test"
        );
    }

    #[test]
    fn test_wrap_command_with_toolchain_preserves_env_options_with_operands() {
        let tc = ToolchainInfo::new("stable", None, "");
        let wrapped = wrap_command_with_toolchain(
            "env -C \"/tmp/project dir\" RUSTFLAGS=-Awarnings cargo test",
            Some(&tc),
        );
        assert_eq!(
            wrapped,
            "env -C \"/tmp/project dir\" RUSTFLAGS=-Awarnings rustup run stable cargo test"
        );
    }

    #[test]
    fn test_wrap_command_with_toolchain_preserves_env_options_with_inline_operands() {
        let tc = ToolchainInfo::new("stable", None, "");
        let wrapped = wrap_command_with_toolchain(
            "env --chdir=\"/tmp/project dir\" RUSTFLAGS=-Awarnings cargo test",
            Some(&tc),
        );
        assert_eq!(
            wrapped,
            "env --chdir=\"/tmp/project dir\" RUSTFLAGS=-Awarnings rustup run stable cargo test"
        );
    }

    #[test]
    fn test_wrap_command_with_toolchain_quotes_toolchain_name() {
        let tc = ToolchainInfo::new("nightly;echo_injected", None, "");
        let wrapped = wrap_command_with_toolchain("cargo build", Some(&tc));
        assert_eq!(wrapped, "rustup run 'nightly;echo_injected' cargo build");
    }

    #[test]
    fn test_wrap_command_no_toolchain() {
        let wrapped = wrap_command_with_toolchain("cargo build", None);
        assert_eq!(wrapped, "cargo build");
    }

    #[test]
    fn test_wrap_command_stable_toolchain() {
        let tc = ToolchainInfo::new("stable", None, "");
        let wrapped = wrap_command_with_toolchain("cargo test", Some(&tc));
        assert_eq!(wrapped, "rustup run stable cargo test");
    }

    // === Additional command wrapping tests for toolchain synchronization ===

    #[test]
    fn test_is_beta() {
        let tc = ToolchainInfo::new("beta", None, "");
        assert!(tc.is_beta());
        assert!(!tc.is_stable());
        assert!(!tc.is_nightly());
    }

    #[test]
    fn test_wrap_command_beta_with_date() {
        let tc = ToolchainInfo::new("beta", Some("2024-02-01".to_string()), "");
        let wrapped = wrap_command_with_toolchain("cargo check", Some(&tc));
        assert_eq!(wrapped, "rustup run beta-2024-02-01 cargo check");
    }

    #[test]
    fn test_wrap_command_specific_version() {
        // Specific version like "1.75.0" without date
        let tc = ToolchainInfo::new("1.75.0", None, "rustc 1.75.0");
        let wrapped = wrap_command_with_toolchain("cargo build --release", Some(&tc));
        assert_eq!(wrapped, "rustup run 1.75.0 cargo build --release");
    }

    #[test]
    fn test_wrap_command_with_complex_args() {
        let tc = ToolchainInfo::new("nightly", None, "");
        let cmd = "cargo build --features \"feature1,feature2\" --target x86_64-unknown-linux-gnu";
        let wrapped = wrap_command_with_toolchain(cmd, Some(&tc));
        assert_eq!(
            wrapped,
            "rustup run nightly cargo build --features \"feature1,feature2\" --target x86_64-unknown-linux-gnu"
        );
    }

    #[test]
    fn test_wrap_command_with_path_spaces() {
        let tc = ToolchainInfo::new("stable", None, "");
        let cmd = "cargo build --manifest-path \"/path/with spaces/Cargo.toml\"";
        let wrapped = wrap_command_with_toolchain(cmd, Some(&tc));
        assert_eq!(
            wrapped,
            "rustup run stable cargo build --manifest-path \"/path/with spaces/Cargo.toml\""
        );
    }

    #[test]
    fn test_wrap_command_empty_string() {
        let tc = ToolchainInfo::new("stable", None, "");
        let wrapped = wrap_command_with_toolchain("", Some(&tc));
        assert_eq!(wrapped, "rustup run stable ");
    }

    #[test]
    fn test_wrap_command_empty_string_no_toolchain() {
        let wrapped = wrap_command_with_toolchain("", None);
        assert_eq!(wrapped, "");
    }

    #[test]
    fn test_wrap_command_clippy() {
        let tc = ToolchainInfo::new("nightly", Some("2024-03-15".to_string()), "");
        let wrapped = wrap_command_with_toolchain("cargo clippy -- -D warnings", Some(&tc));
        assert_eq!(
            wrapped,
            "rustup run nightly-2024-03-15 cargo clippy -- -D warnings"
        );
    }

    #[test]
    fn test_wrap_command_rustfmt() {
        let tc = ToolchainInfo::new("nightly", None, "");
        let wrapped = wrap_command_with_toolchain("cargo fmt --check", Some(&tc));
        assert_eq!(wrapped, "rustup run nightly cargo fmt --check");
    }

    #[test]
    fn test_wrap_command_test_with_filter() {
        let tc = ToolchainInfo::new("stable", None, "");
        let wrapped = wrap_command_with_toolchain("cargo test test_name -- --nocapture", Some(&tc));
        assert_eq!(
            wrapped,
            "rustup run stable cargo test test_name -- --nocapture"
        );
    }

    #[test]
    fn test_rustup_toolchain_beta_with_date() {
        let tc = ToolchainInfo {
            channel: "beta".to_string(),
            date: Some("2024-02-01".to_string()),
            full_version: "".to_string(),
            release: None,
        };
        assert_eq!(tc.rustup_toolchain(), "beta-2024-02-01");
    }

    #[test]
    fn test_rustup_toolchain_specific_version() {
        let tc = ToolchainInfo {
            channel: "1.75.0".to_string(),
            date: None,
            full_version: "rustc 1.75.0".to_string(),
            release: None,
        };
        assert_eq!(tc.rustup_toolchain(), "1.75.0");
    }

    #[test]
    fn test_display_stable() {
        let tc = ToolchainInfo::new("stable", None, "");
        assert_eq!(tc.to_string(), "stable");
    }

    #[test]
    fn test_display_beta_with_date() {
        let tc = ToolchainInfo::new("beta", Some("2024-02-01".to_string()), "");
        assert_eq!(tc.to_string(), "beta-2024-02-01");
    }

    #[test]
    fn test_serialization_stable() {
        let tc = ToolchainInfo::new("stable", None, "rustc 1.75.0 (hash 2024-01-01)");
        let json = serde_json::to_string(&tc).unwrap();
        assert!(json.contains("\"channel\":\"stable\""));
        assert!(json.contains("\"date\":null"));
        let parsed: ToolchainInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(tc, parsed);
    }

    #[test]
    fn test_serialization_beta_with_date() {
        let tc = ToolchainInfo::new("beta", Some("2024-02-01".to_string()), "rustc 1.76.0-beta");
        let json = serde_json::to_string(&tc).unwrap();
        let parsed: ToolchainInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(tc, parsed);
        assert_eq!(parsed.date, Some("2024-02-01".to_string()));
    }

    #[test]
    fn test_toolchain_info_clone() {
        let tc = ToolchainInfo::new("nightly", Some("2024-01-15".to_string()), "rustc 1.76.0");
        let cloned = tc.clone();
        assert_eq!(tc, cloned);
        assert_eq!(tc.channel, cloned.channel);
        assert_eq!(tc.date, cloned.date);
        assert_eq!(tc.full_version, cloned.full_version);
    }

    #[test]
    fn test_toolchain_info_equality() {
        let tc1 = ToolchainInfo::new("nightly", Some("2024-01-15".to_string()), "rustc 1.76.0");
        let tc2 = ToolchainInfo::new("nightly", Some("2024-01-15".to_string()), "rustc 1.76.0");
        let tc3 = ToolchainInfo::new("nightly", Some("2024-01-16".to_string()), "rustc 1.76.0");
        assert_eq!(tc1, tc2);
        assert_ne!(tc1, tc3);
    }

    #[test]
    fn test_channel_detection_methods_consistency() {
        // Only one of the is_* methods should return true for a given toolchain
        for channel in &["stable", "beta", "nightly", "1.75.0", "custom"] {
            let tc = ToolchainInfo::new(*channel, None, "");
            let count = [tc.is_stable(), tc.is_beta(), tc.is_nightly()]
                .iter()
                .filter(|&&b| b)
                .count();
            // Should have at most one true (custom channels have none)
            assert!(count <= 1, "Multiple channel types for: {}", channel);
        }
    }

    // === Exact release of a floating channel (bd-g4ho1) ===

    const LOCAL_NIGHTLY: &str = "rustc 1.102.0-nightly (09a4ad6b6 2026-12-16)";
    const STALE_NIGHTLY: &str = "rustc 1.100.0-nightly (1a2b3c4d5 2026-09-23)";

    fn floating_nightly_with_release() -> ToolchainInfo {
        ToolchainInfo {
            release: Some(ExactRelease {
                toolchain: "nightly-2026-12-17".into(),
                rustc_version: LOCAL_NIGHTLY.into(),
            }),
            ..ToolchainInfo::new("nightly", None, "nightly")
        }
    }

    #[test]
    fn release_is_off_the_wire_when_absent_and_optional_when_read() {
        let plain = ToolchainInfo::new("nightly", None, "nightly");
        let json = serde_json::to_string(&plain).unwrap();
        assert!(!json.contains("release"), "{json}");
        let old: ToolchainInfo =
            serde_json::from_str(r#"{"channel":"nightly","date":null,"full_version":"nightly"}"#)
                .unwrap();
        assert_eq!(old, plain);

        let exact = floating_nightly_with_release();
        let json = serde_json::to_string(&exact).unwrap();
        assert!(
            json.contains(r#""toolchain":"nightly-2026-12-17""#),
            "{json}"
        );
        assert_eq!(serde_json::from_str::<ToolchainInfo>(&json).unwrap(), exact);
    }

    #[test]
    fn exact_release_belongs_only_to_a_floating_channel() {
        let floating = floating_nightly_with_release();
        assert_eq!(
            floating.exact_release().map(|r| r.toolchain.as_str()),
            Some("nightly-2026-12-17")
        );
        let dated = ToolchainInfo {
            date: Some("2026-12-12".into()),
            ..floating.clone()
        };
        let numbered = ToolchainInfo {
            channel: "1.95.0".into(),
            ..floating.clone()
        };
        assert_eq!(dated.exact_release(), None);
        assert_eq!(numbered.exact_release(), None);
        for (toolchain, rustc_version) in [
            ("nightly", LOCAL_NIGHTLY),
            ("-nightly-2026-12-17", LOCAL_NIGHTLY),
            ("nightly 2026", LOCAL_NIGHTLY),
            ("nightly-2026-12-17", ""),
            ("nightly-2026-12-17", "rustc 1.102.0\nrustc 1.0"),
        ] {
            let unusable = ToolchainInfo {
                release: Some(ExactRelease {
                    toolchain: toolchain.into(),
                    rustc_version: rustc_version.into(),
                }),
                ..floating.clone()
            };
            assert_eq!(
                unusable.exact_release(),
                None,
                "{toolchain:?} {rustc_version:?}"
            );
            assert_eq!(
                wrap_command_with_toolchain_policy("cargo build", Some(&unusable), false),
                "rustup run nightly cargo build"
            );
        }
    }

    #[test]
    fn a_different_literal_pin_ignores_the_resolved_release() {
        let tc = floating_nightly_with_release();
        assert_eq!(
            wrap_command_with_toolchain_policy("cargo +stable build", Some(&tc), false),
            "rustup run stable cargo build"
        );
        assert!(
            wrap_command_with_toolchain_policy("cargo +nightly build", Some(&tc), false)
                .contains("nightly-2026-12-17")
        );
    }

    #[test]
    fn component_binary_follows_the_cargo_subcommand() {
        assert_eq!(
            required_component_binary("cargo clippy --workspace -- -D warnings"),
            Some("cargo-clippy")
        );
        assert_eq!(
            required_component_binary("RUSTFLAGS=-Dwarnings cargo clippy"),
            Some("cargo-clippy")
        );
        assert_eq!(
            required_component_binary("cargo fmt --check"),
            Some("rustfmt")
        );
        assert_eq!(
            required_component_binary("/usr/bin/cargo fmt --check"),
            Some("rustfmt")
        );
        assert_eq!(
            required_component_binary("cargo build --features fmt"),
            None
        );
        assert_eq!(
            required_component_binary("cargo test -p clippy_lints"),
            None
        );
    }

    /// Run a wrapped command under /bin/sh against a fake `rustup` that knows
    /// "nightly" (`FAKE_NIGHTLY`) and, when `FAKE_EXACT` is set, the dated
    /// release. Version checks fail if automatic installation is enabled.
    #[cfg(unix)]
    fn run_with_fake_rustup(
        wrapped: &str,
        env: &[(&str, &str)],
    ) -> (String, String, tempfile::TempDir) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let rustup = dir.path().join("rustup");
        std::fs::write(
            &rustup,
            r#"#!/bin/sh
[ "$1" = run ] || exit 2
tc=$2; prog=$3; shift 3
if [ "$*" = --version ] && [ "${RUSTUP_AUTO_INSTALL-}" != 0 ]; then
  echo AUTO_INSTALL_ENABLED >&2; exit 9
fi
case "$tc" in
  nightly) ver=$FAKE_NIGHTLY ;;
  nightly-2026-12-17)
    if [ -z "${FAKE_EXACT-}" ]; then
      echo "error: toolchain 'nightly-2026-12-17' is not installed" >&2; exit 1
    fi
    ver=$FAKE_EXACT ;;
  *) echo "error: toolchain '$tc' is not installed" >&2; exit 1 ;;
esac
case "$prog" in
  rustc) printf '%s\n' "$ver" ;;
  cargo)
    if [ "$*" = --version ]; then echo "cargo 1.0"; else printf 'RAN %s %s\n' "$tc" "$*"; fi ;;
  cargo-clippy)
    if [ -z "${FAKE_CLIPPY-}" ]; then
      echo "error: 'cargo-clippy' is not installed for the toolchain '$tc'" >&2; exit 1
    fi
    echo clippy ;;
  *) exit 1 ;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&rustup, std::fs::Permissions::from_mode(0o755)).unwrap();
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(wrapped)
            .current_dir(dir.path())
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", dir.path().display()))
            .envs(env.iter().copied())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        (
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
            dir,
        )
    }

    #[cfg(unix)]
    #[test]
    fn worker_runs_its_own_channel_when_it_is_the_local_release() {
        let wrapped = wrap_command_with_toolchain_policy(
            "cargo build",
            Some(&floating_nightly_with_release()),
            false,
        );
        let (stdout, stderr, _dir) = run_with_fake_rustup(
            &wrapped,
            &[
                ("FAKE_NIGHTLY", LOCAL_NIGHTLY),
                ("FAKE_EXACT", LOCAL_NIGHTLY),
            ],
        );
        assert_eq!(stdout, "RAN nightly build\n");
        assert_eq!(stderr, "");
    }

    #[cfg(unix)]
    #[test]
    fn worker_runs_the_installed_exact_release_over_its_stale_channel() {
        let wrapped = wrap_command_with_toolchain_policy(
            "cargo build",
            Some(&floating_nightly_with_release()),
            false,
        );
        let (stdout, stderr, _dir) = run_with_fake_rustup(
            &wrapped,
            &[
                ("FAKE_NIGHTLY", STALE_NIGHTLY),
                ("FAKE_EXACT", LOCAL_NIGHTLY),
            ],
        );
        assert_eq!(stdout, "RAN nightly-2026-12-17 build\n");
        assert_eq!(stderr, "");
    }

    #[cfg(unix)]
    #[test]
    fn worker_without_the_release_builds_on_its_channel_and_names_both() {
        let wrapped = wrap_command_with_toolchain_policy(
            "cargo build",
            Some(&floating_nightly_with_release()),
            false,
        );
        let (stdout, stderr, _dir) =
            run_with_fake_rustup(&wrapped, &[("FAKE_NIGHTLY", STALE_NIGHTLY)]);
        assert_eq!(stdout, "RAN nightly build\n");
        assert_eq!(
            stderr,
            format!(
                "[RCH] warning: this worker lacks nightly-2026-12-17 ({LOCAL_NIGHTLY}), the local \
nightly; building with its own nightly: {STALE_NIGHTLY}. rch workers sync-toolchain installs it.\n"
            )
        );
        // Rustup's own "error: toolchain ... is not installed" stays out of
        // the log: the hook would read it as a worker without a toolchain.
        assert!(!stderr.contains("error:"), "{stderr}");
    }

    #[cfg(unix)]
    #[test]
    fn exact_release_without_the_commands_component_is_not_used() {
        let tc = floating_nightly_with_release();
        let wrapped =
            wrap_command_with_toolchain_policy("cargo clippy -- -D warnings", Some(&tc), false);
        let env = [
            ("FAKE_NIGHTLY", STALE_NIGHTLY),
            ("FAKE_EXACT", LOCAL_NIGHTLY),
        ];
        let (stdout, stderr, _dir) = run_with_fake_rustup(&wrapped, &env);
        assert_eq!(stdout, "RAN nightly clippy -- -D warnings\n");
        assert!(
            stderr.starts_with("[RCH] warning: this worker lacks"),
            "{stderr}"
        );

        let with_clippy = [env[0], env[1], ("FAKE_CLIPPY", "1")];
        let (stdout, stderr, _dir) = run_with_fake_rustup(&wrapped, &with_clippy);
        assert_eq!(stdout, "RAN nightly-2026-12-17 clippy -- -D warnings\n");
        assert_eq!(stderr, "");
    }

    #[cfg(unix)]
    #[test]
    fn release_text_is_compared_literally_never_run() {
        let hostile = "rustc 1.0 ('$(touch pwned)' `touch pwned2` \"x\")";
        let tc = ToolchainInfo {
            release: Some(ExactRelease {
                toolchain: "nightly-2026-12-17".into(),
                rustc_version: hostile.into(),
            }),
            ..ToolchainInfo::new("nightly", None, "nightly")
        };
        let wrapped = wrap_command_with_toolchain_policy("cargo build", Some(&tc), false);
        let (stdout, stderr, dir) = run_with_fake_rustup(&wrapped, &[("FAKE_NIGHTLY", hostile)]);
        assert_eq!(stdout, "RAN nightly build\n");
        assert_eq!(stderr, "");
        assert!(!dir.path().join("pwned").exists());
        assert!(!dir.path().join("pwned2").exists());
    }

    // === Commands inside rch's own shells (bd-wr7tc) ===

    /// Run a launched command under /bin/sh on a stand-in worker. Its `rustup`
    /// has the toolchains in `INSTALLED` and selects `RUSTUP_TOOLCHAIN`, else
    /// `OWN`; `nightly` is the stale release and `TARGETS` belong to the dated
    /// one. Its `cargo` prints the toolchain it was started with.
    #[cfg(unix)]
    fn run_on_stand_in_worker(launched: &str, env: &[(&str, &str)]) -> (String, String) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        for (name, body) in [
            (
                "rustup",
                r#"#!/bin/sh
installed() { case " $INSTALLED " in *" $1 "*) ;; *) echo "error: toolchain '$1' is not installed" >&2; exit 1 ;; esac; }
[ "${RUSTUP_AUTO_INSTALL-}" = 0 ] || { echo AUTO_INSTALL_ENABLED >&2; exit 9; }
case "$1 $2" in
  "which rustc") tc=${RUSTUP_TOOLCHAIN:-$OWN}; installed "$tc"; echo "/toolchains/$tc/bin/rustc" ;;
  "which --toolchain") installed "$3"; echo "/toolchains/$3/bin/rustc" ;;
  "target list") installed "$5"; printf '%s\n' $TARGETS ;;
  "run nightly") installed nightly; echo "$STALE" ;;
  run*) installed "$2"; echo "$3 of $2" ;;
  *) exit 2 ;;
esac
"#,
            ),
            (
                "cargo",
                r#"#!/bin/sh
tc=${RUSTUP_TOOLCHAIN-its own choice}
case "$1" in +*) tc=${1#+}; shift ;; esac
printf 'cargo %s: %s\n' "$*" "$tc"
"#,
            ),
        ] {
            let path = dir.path().join(name);
            std::fs::write(&path, body).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(launched)
            .current_dir(dir.path())
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", dir.path().display()))
            .env("STALE", STALE_NIGHTLY)
            .envs(env.iter().copied())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        (
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    }

    fn in_a_shell(command: &str) -> String {
        format!(
            "sh -c {} rch-cargo-cache \"${{UNSET:-}}\"",
            shell_escape::escape(command.into())
        )
    }

    #[cfg(unix)]
    #[test]
    fn selected_toolchain_reaches_cargo_inside_rchs_own_shells() {
        let tc = ToolchainInfo::new("nightly", Some("2026-08-31".into()), "nightly-2026-08-31");
        let shell = in_a_shell("CARGO_INCREMENTAL=0 cargo build -j 1");
        for wrapped in [
            shell.clone(),
            format!("env -u GIT_COMMIT BUILD_COMMIT=abc {shell}"),
            format!("CARGO_INCREMENTAL=0 /bin/{shell}"),
        ] {
            // What the transfer layer does with it on its own: nothing.
            assert_eq!(wrap_command_with_toolchain(&wrapped, Some(&tc)), wrapped);
            let launched = launch_with_toolchain(
                "CARGO_INCREMENTAL=0 cargo build -j 1",
                wrapped,
                Some(&tc),
                &[],
            );
            // ... nor does it change the launched command again.
            assert_eq!(wrap_command_with_toolchain(&launched, Some(&tc)), launched);
            let (stdout, stderr) = run_on_stand_in_worker(
                &launched,
                &[
                    ("OWN", "nightly"),
                    ("INSTALLED", "nightly nightly-2026-08-31"),
                ],
            );
            assert_eq!(stdout, "cargo build -j 1: nightly-2026-08-31\n");
            assert_eq!(stderr, "");
        }
    }

    #[cfg(unix)]
    #[test]
    fn worker_that_selects_the_same_compiler_is_left_alone() {
        let dated = ToolchainInfo::new("nightly", Some("2026-08-31".into()), "nightly-2026-08-31");
        let floating = ToolchainInfo::new("nightly", None, "nightly");
        let env = |own| {
            [
                ("OWN", own),
                ("INSTALLED", "nightly nightly-2026-08-31 nightly-2026"),
            ]
        };
        for (tc, own, expected) in [
            (&dated, "nightly-2026-08-31", "its own choice"),
            (&floating, "nightly", "its own choice"),
            // Names that merely begin alike are different toolchains.
            (&floating, "nightly-2026-08-31", "nightly"),
            (&dated, "nightly-2026", "nightly-2026-08-31"),
            // A worker that cannot say what it selects gets the selected one.
            (&dated, "missing", "nightly-2026-08-31"),
        ] {
            let launched =
                launch_with_toolchain("cargo test", in_a_shell("cargo test"), Some(tc), &[]);
            let (stdout, _) = run_on_stand_in_worker(&launched, &env(own));
            assert_eq!(stdout, format!("cargo test: {expected}\n"), "{own}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn toolchain_named_in_the_command_wins_over_the_launch() {
        let tc = ToolchainInfo::new("1.95.0", None, "1.95.0");
        for command in ["cargo +1.95.0 build", "RUSTUP_TOOLCHAIN=1.95.0 cargo build"] {
            let wrapped = in_a_shell(command);
            let launched = launch_with_toolchain(command, wrapped.clone(), Some(&tc), &[]);
            assert_eq!(launched, wrapped);
            let env = [("OWN", "nightly"), ("INSTALLED", "nightly 1.95.0")];
            let (stdout, _) = run_on_stand_in_worker(&launched, &env);
            assert_eq!(stdout, "cargo build: 1.95.0\n");
        }
    }

    #[test]
    fn launch_without_a_selected_toolchain_or_a_shell_is_unchanged() {
        let tc = ToolchainInfo::new("nightly", None, "nightly");
        let option = ToolchainInfo::new("--help", None, "--help");
        let shell = in_a_shell("cargo build");
        for (command, wrapped, toolchain) in [
            ("cargo build", shell.as_str(), None),
            ("cargo build", shell.as_str(), Some(&option)),
            // The transfer layer reads this one and uses `rustup run`.
            ("cargo build", "cargo build", Some(&tc)),
            // Admission has no toolchain for a pin only the worker can expand.
            (
                "RUSTUP_TOOLCHAIN=$PIN cargo build",
                shell.as_str(),
                Some(&tc),
            ),
        ] {
            assert_eq!(
                launch_with_toolchain(command, wrapped.to_owned(), toolchain, &[]),
                wrapped,
                "{command}"
            );
        }
    }

    #[cfg(all(unix, feature = "full"))]
    #[test]
    fn release_of_a_floating_channel_is_chosen_inside_rchs_own_shells() {
        let tc = floating_nightly_with_release();
        let run = |command: &str, declared: &[String], installed: &str, targets: &str| {
            let launched = launch_with_toolchain(command, in_a_shell(command), Some(&tc), declared);
            run_on_stand_in_worker(
                &launched,
                &[
                    ("OWN", "nightly"),
                    ("INSTALLED", installed),
                    ("TARGETS", targets),
                ],
            )
        };
        let both = "nightly nightly-2026-12-17";
        let wasm = "wasm32-unknown-unknown";
        let host = "x86_64-unknown-linux-gnu";
        let with_wasm = format!("{host} {wasm}");

        let (stdout, stderr) = run("cargo build", &[], both, host);
        assert_eq!(stdout, "cargo build: nightly-2026-12-17\n");
        assert_eq!(stderr, "");

        let (stdout, stderr) = run("cargo build", &[], "nightly", host);
        assert_eq!(stdout, "cargo build: its own choice\n");
        assert!(
            stderr.starts_with("[RCH] warning: this worker lacks nightly-2026-12-17"),
            "{stderr}"
        );

        // Admission checks --target for the channel only, and a declared
        // target is one that Rustup adds when it reads the project's file.
        let build_wasm = format!("cargo build --target {wasm}");
        for (command, declared) in [
            (build_wasm.as_str(), Vec::new()),
            ("cargo build", vec![wasm.to_owned()]),
        ] {
            let args = command.trim_start_matches("cargo ");
            let (stdout, stderr) = run(command, &declared, both, host);
            assert_eq!(stdout, format!("cargo {args}: its own choice\n"));
            assert!(stderr.starts_with("[RCH] warning:"), "{stderr}");
            let (stdout, stderr) = run(command, &declared, both, &with_wasm);
            assert_eq!(stdout, format!("cargo {args}: nightly-2026-12-17\n"));
            assert_eq!(stderr, "");
        }
    }

    // === Color wrapping tests ===

    #[test]
    fn test_wrap_command_with_color_always() {
        let wrapped = wrap_command_with_color("cargo test", ColorMode::Always);
        assert!(wrapped.contains("CARGO_TERM_COLOR=always"));
        assert!(wrapped.contains("RUST_LOG_STYLE=always"));
        assert!(wrapped.contains("CLICOLOR_FORCE=1"));
        assert!(wrapped.contains("FORCE_COLOR=1"));
        assert!(wrapped.contains("env -u NO_COLOR"));
        assert!(wrapped.contains("cargo test"));
    }

    #[test]
    fn test_wrap_command_with_color_auto() {
        let wrapped = wrap_command_with_color("cargo test", ColorMode::Auto);
        // Auto mode should not modify the command
        assert_eq!(wrapped, "cargo test");
    }

    #[test]
    fn test_wrap_command_with_color_never() {
        let wrapped = wrap_command_with_color("cargo test", ColorMode::Never);
        assert!(wrapped.starts_with("env "));
        assert!(wrapped.contains("NO_COLOR=1"));
        assert!(wrapped.contains("CARGO_TERM_COLOR=never"));
        assert!(wrapped.contains("cargo test"));
    }

    #[test]
    fn test_wrap_command_with_color_never_is_timeout_safe() {
        let wrapped = wrap_command_with_color("sh -c 'exit 43'", ColorMode::Never);
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!(
                "timeout --foreground --preserve-status 5 {}",
                wrapped
            ))
            .status()
            .expect("timeout-wrapped color-disabled command should execute");

        assert_eq!(
            status.code(),
            Some(43),
            "timeout must execute env, not an environment assignment argv"
        );
    }

    #[test]
    fn test_wrap_command_with_color_preserves_complex_command() {
        let cmd = "cargo test --release -- --test-threads=4";
        let wrapped = wrap_command_with_color(cmd, ColorMode::Always);
        assert!(wrapped.contains(cmd));
    }

    #[test]
    fn test_wrap_command_with_color_bun_commands() {
        // Verify Bun commands work with color wrapping (uses FORCE_COLOR)
        let wrapped = wrap_command_with_color("bun test", ColorMode::Always);
        assert!(wrapped.contains("FORCE_COLOR=1"));
        assert!(wrapped.contains("bun test"));
    }

    #[test]
    fn test_color_mode_display() {
        assert_eq!(ColorMode::Always.to_string(), "always");
        assert_eq!(ColorMode::Auto.to_string(), "auto");
        assert_eq!(ColorMode::Never.to_string(), "never");
    }

    #[test]
    fn test_color_mode_from_str() {
        assert_eq!("always".parse::<ColorMode>(), Ok(ColorMode::Always));
        assert_eq!("force".parse::<ColorMode>(), Ok(ColorMode::Always));
        assert_eq!("auto".parse::<ColorMode>(), Ok(ColorMode::Auto));
        assert_eq!("never".parse::<ColorMode>(), Ok(ColorMode::Never));
        assert_eq!("no".parse::<ColorMode>(), Ok(ColorMode::Never));
        assert!("invalid".parse::<ColorMode>().is_err());
    }

    #[test]
    fn test_color_mode_default() {
        // Default should be Always to preserve colors in remote SSH
        assert_eq!(ColorMode::default(), ColorMode::Always);
    }
}
