//! Pure, PLATFORM-NEUTRAL helper functions shared by every hook backend.
//!
//! Command-string parsing: tokenization and the cargo flag/env analyzers that
//! feed classification and core estimation. Principal items:
//! [`estimate_cores_for_command`] (offload core sizing) and
//! [`cargo_job_count_for_command`] are `pub(crate)` (also called by
//! `commands::status`); [`tokenize_command`] is the shared lexer; the
//! `--test-threads` / `-j` / `--ignored` / `--exact` / filtered-test detectors
//! are `pub(super)` for the test suite. The numeric `parse_*` helpers stay
//! module-private.
//!
//! Both backends share command fingerprints, project identity extraction
//! (canonical path + short blake3 suffix) and preferred-worker selection
//! (`RCH_WORKER(S)` merged with project `.rch/config.toml` `[routing] preferred_workers`).
//!
//! NOTHING in this module may depend on daemon/socket/SSH state or on a
//! specific parent module: it is included verbatim (`#[path]`) by the
//! non-Unix hook stub (bd-86oa1).

use anyhow::Context;
use rch_common::CompilationKind;
use rch_common::WorkerId;
use rch_common::classify_shell_line;
use rch_common::hook_decision::{ConfigLocalPolicy, RCH_REQUIRE_REMOTE_ENV, env_flag_enabled};
use rch_common::normalize_project_path_with_policy;
use rch_common::path_topology::PathTopologyPolicy;
use std::path::{Path, PathBuf};
use tracing::{debug, warn};

pub(crate) fn exec_requires_remote() -> bool {
    std::env::var(RCH_REQUIRE_REMOTE_ENV).is_ok_and(|value| env_flag_enabled(&value))
}

/// Dispatchers require remote builds by default. An explicit environment
/// setting, including a false value, overrides the role default.
pub(crate) fn role_requires_remote(role: rch_common::BoxRole) -> bool {
    role == rch_common::BoxRole::Dispatcher
        && std::env::var(RCH_REQUIRE_REMOTE_ENV).is_err()
        && std::env::var("RCH_FORCE_REMOTE").is_err()
}

/// Explicit guarantees cannot be met locally. An administrator may override
/// the shim or dispatcher default, but an allowlist miss alone cannot do so.
pub(crate) fn local_fallback_forbidden(
    policy: Option<ConfigLocalPolicy>,
    caller_requires_remote: bool,
    inherited_requires_remote: bool,
) -> bool {
    caller_requires_remote
        || (inherited_requires_remote
            && !policy.is_some_and(ConfigLocalPolicy::overrides_require_remote))
}

/// Explain when the worker mirror cannot place this project. The execution
/// path and both preview commands use the same configured root.
pub(crate) fn project_topology_local_reason(
    policy: &PathTopologyPolicy,
    cwd: &Path,
) -> Option<String> {
    normalize_project_path_with_policy(cwd, policy)
        .err()
        .map(|error| {
            format!(
                "project {} is outside canonical root {} ({error}); set [path_topology] \
                 canonical_root or RCH_CANONICAL_PROJECT_ROOT to offload it",
                cwd.display(),
                policy.canonical_root().display()
            )
        })
}

fn parse_u32(value: &str) -> Option<u32> {
    value
        .trim_matches('"')
        .parse::<u32>()
        .ok()
        .filter(|n| *n > 0)
}

fn parse_env_u32(command: &str, key: &str) -> Option<u32> {
    let needle = format!("{}=", key);
    command
        .split_whitespace()
        .find_map(|token| token.strip_prefix(&needle).and_then(parse_u32))
}

#[cfg(test)]
pub(super) fn parse_jobs_flag(command: &str) -> Option<u32> {
    let (tokens, cargo_index, _) = cargo_scheduling_tokens(command)?;
    cargo_jobs_from_args(&tokens[cargo_index + 1..]).flatten()
}

/// Only Cargo's arguments describe compiler parallelism. A run/test payload,
/// another option's value or a wrapper's argv is not a scheduler request.
/// The outer Option distinguishes an unresolved override from no override:
/// malformed explicit controls must not reveal an earlier small env value.
fn cargo_jobs_from_args(tokens: &[String]) -> Option<Option<u32>> {
    let mut args = tokens.iter();
    let mut jobs = None;
    while let Some(token) = args.next() {
        if token == "--" {
            break;
        }
        if matches!(token.as_str(), "-j" | "--jobs") {
            jobs = Some(parse_u32(args.next()?)?);
        } else if let Some(value) = token
            .strip_prefix("--jobs=")
            .or_else(|| token.strip_prefix("-j="))
            .or_else(|| token.strip_prefix("-j"))
        {
            jobs = Some(parse_u32(value)?);
        } else if cargo_option_takes_value(token) {
            args.next()?;
        }
    }
    Some(jobs)
}

fn cargo_option_takes_value(option: &str) -> bool {
    rch_common::cargo_args::takes_separate_value(option)
}

/// The job count the REMOTE build will actually use, when the command says so:
/// `-j`/`--jobs`, or `CARGO_BUILD_JOBS=N` written inline in the command.
///
/// The dispatcher's ambient `CARGO_BUILD_JOBS` is deliberately ignored. It is
/// a local-build throttle (every dispatcher sets 16-32 in /etc/environment),
/// it is not forwarded to the worker (the worker picks its own via
/// `remote_build_jobs_fragment`), and reading it sized every `-j`-less
/// `cargo test` from ts1 at 16 slots: only two workers qualified, and
/// thousands of builds a day were refused and ran locally.
pub(crate) fn cargo_job_count_for_command(command: &str) -> Option<u32> {
    let (tokens, cargo_index, inline_jobs) = cargo_scheduling_tokens(command)?;
    cargo_jobs_from_args(&tokens[cargo_index + 1..])?.or(inline_jobs)
}

pub(super) fn parse_test_threads(command: &str) -> Option<u32> {
    let tokens: Vec<&str> = command.split_whitespace().collect();
    for (idx, token) in tokens.iter().enumerate() {
        if *token == "--test-threads"
            && let Some(next) = tokens.get(idx + 1)
            && let Some(value) = parse_u32(next)
        {
            return Some(value);
        }
        if let Some(value) = token.strip_prefix("--test-threads=").and_then(parse_u32) {
            return Some(value);
        }
    }
    None
}

fn tokenize_command(command: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for c in command.chars() {
        if escaped {
            current.push(c);
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if c.is_whitespace() && !in_single && !in_double {
            if !current.is_empty() {
                tokens.push(current.clone());
                current.clear();
            }
            continue;
        }
        current.push(c);
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Detect if a cargo test command has a test name filter.
///
/// Filtered tests (e.g., `cargo test my_test`) typically run fewer tests
/// and thus require fewer slots than a full test suite.
///
/// Returns true if the command appears to filter tests by name.
pub(super) fn is_filtered_test_command(command: &str) -> bool {
    // Cargo's short manifest selector may carry a grouped flag prefix and a
    // separate path. Normalize only its actual argv, so the path cannot become
    // a test-name filter. Other runners retain their existing argument grammar.
    let (tokens, cargo) =
        if let Some((tokens, cargo_index, _)) = cargo_scheduling_tokens_raw(command) {
            let Ok(args) =
                rch_common::cargo_args::normalize_manifest_options(&tokens[cargo_index + 1..])
            else {
                return false;
            };
            (args, true)
        } else {
            (tokenize_command(command), false)
        };

    // A wrapper or global Cargo option value named "test" is not the command.
    let test_pos = if cargo {
        let mut args = tokens.iter().enumerate();
        let mut selected = None;
        while let Some((index, token)) = args.next() {
            if token == "--" {
                break;
            }
            if rch_common::cargo_args::takes_separate_value(token) {
                let _ = args.next();
                continue;
            }
            if token.starts_with('-') || token.starts_with('+') {
                continue;
            }
            selected = match token.as_str() {
                "test" | "t" => Some(index),
                "nextest" => args
                    .next()
                    .and_then(|(index, token)| (token == "run").then_some(index)),
                _ => None,
            };
            break;
        }
        selected
    } else {
        tokens
            .iter()
            .position(|t| t == "test" || t == "t" || t == "run")
    };
    let Some(test_idx) = test_pos else {
        return false;
    };

    // Preserve the existing non-Cargo grammar. Cargo uses the shared arity
    // rules below, including grouped short options such as -qF.
    let flags_with_args = [
        "-p",
        "--package",
        "--bin",
        "--test",
        "--bench",
        "--example",
        "--features",
        "--target",
        "--target-dir",
        "-j",
        "--jobs",
        "--color",
        "--message-format",
        "--manifest-path",
        "--profile",
        "--config",
        "-Z",
    ];

    let mut i = test_idx + 1;
    while i < tokens.len() {
        let token = &tokens[i];

        // Stop at the separator
        if token == "--" {
            // Check if there is a positional argument after --
            if i + 1 < tokens.len() {
                let next = &tokens[i + 1];
                if !next.starts_with('-') {
                    return true;
                }
            }
            break;
        }

        // Check if this is a flag that takes an argument
        let takes_value = if cargo {
            rch_common::cargo_args::takes_separate_value(token)
        } else {
            flags_with_args.contains(&token.as_str())
        };
        if takes_value {
            i += 2;
            continue;
        }

        // Check if this is a flag=value style
        if flags_with_args
            .iter()
            .any(|&f| token.starts_with(&format!("{}=", f)))
        {
            i += 1;
            continue;
        }

        // Skip any other flag-like tokens
        if token.starts_with('-') {
            i += 1;
            continue;
        }

        // Found a non-flag token - this is a test name filter
        return true;
    }

    false
}

/// Check if the command has the --ignored flag (for running only ignored tests).
///
/// Tests marked with `#[ignore]` are typically a small subset, so they need
/// fewer slots. However, --include-ignored runs all tests plus ignored ones.
pub(super) fn has_ignored_only_flag(command: &str) -> bool {
    let tokens = tokenize_command(command);

    let has_ignored = tokens.iter().any(|t| t == "--ignored");
    let has_include_ignored = tokens.iter().any(|t| t == "--include-ignored");

    has_ignored && !has_include_ignored
}

/// Check if the command has the --exact flag for exact test name matching.
pub(super) fn has_exact_flag(command: &str) -> bool {
    tokenize_command(command).iter().any(|t| t == "--exact")
}

/// Locate Cargo without treating a wrapper's option value as the executable.
/// Wrapper `--` belongs to that wrapper, not to Cargo's argument passthrough.
/// Keep this platform-neutral: both hook backends use the profile analyzer.
fn cargo_profile_tokens(command: &str) -> Option<(Vec<String>, usize)> {
    let (tokens, index, _) = cargo_scheduling_tokens(command)?;
    Some((tokens, index))
}

/// Locate the actual Cargo executable and resolve the command-local scheduler
/// environment in order. Env clears/unsets and later assignments take effect;
/// option payloads and command arguments never create environment bindings.
fn cargo_scheduling_tokens(command: &str) -> Option<(Vec<String>, usize, Option<u32>)> {
    let (mut tokens, cargo_index, inline_jobs) = cargo_scheduling_tokens_raw(command)?;
    let args =
        rch_common::cargo_args::normalize_manifest_options(&tokens[cargo_index + 1..]).ok()?;
    tokens.truncate(cargo_index + 1);
    tokens.extend(args);
    Some((tokens, cargo_index, inline_jobs))
}

/// Resolve wrappers before normalizing Cargo options, preserving the distinction
/// between an unknown runner and malformed options on a known Cargo command.
fn cargo_scheduling_tokens_raw(command: &str) -> Option<(Vec<String>, usize, Option<u32>)> {
    let tokens = shell_words::split(command).ok()?;
    let (index, inline_jobs) = cargo_scheduling_prefix(&tokens)?;
    Some((tokens, index, inline_jobs))
}

/// Find the Cargo executable and wrapper job override without flattening
/// literal argv from a recorded invocation into a shell command.
pub(crate) fn cargo_scheduling_prefix(tokens: &[String]) -> Option<(usize, Option<u32>)> {
    let assignment = |word: &str| {
        word.split_once('=')
            .is_some_and(|(key, _)| rch_common::ssh_utils::is_valid_env_key(key))
    };
    let mut index = 0;
    let mut inline_jobs = None;
    loop {
        while tokens.get(index).is_some_and(|word| assignment(word)) {
            if let Some(value) = tokens[index].strip_prefix("CARGO_BUILD_JOBS=") {
                inline_jobs = parse_u32(value);
            }
            index += 1;
        }
        let executable = Path::new(tokens.get(index)?).file_name()?.to_str()?;
        match executable {
            "cargo" | "cargo.exe" | "cargo-zigbuild" | "cargo-zigbuild.exe" | "cargo-xwin"
            | "cargo-xwin.exe" => return Some((index, inline_jobs)),
            "env" | "time" => {
                let is_env = executable == "env";
                index += 1;
                while let Some(word) = tokens.get(index) {
                    if word == "--" {
                        index += 1;
                        break;
                    }
                    let takes_value = if is_env {
                        matches!(word.as_str(), "-u" | "--unset" | "-C" | "--chdir")
                    } else {
                        matches!(word.as_str(), "-f" | "--format" | "-o" | "--output")
                    };
                    if takes_value {
                        let value = tokens.get(index + 1)?;
                        if is_env
                            && matches!(word.as_str(), "-u" | "--unset")
                            && value == "CARGO_BUILD_JOBS"
                        {
                            inline_jobs = None;
                        }
                        index += 2;
                        continue;
                    }
                    let flag = if is_env {
                        matches!(word.as_str(), "-i" | "--ignore-environment" | "--debug")
                            || word.starts_with("--unset=")
                            || word.starts_with("--chdir=")
                            || word.starts_with("-u") && word.len() > 2
                            || word.starts_with("-C") && word.len() > 2
                    } else {
                        matches!(
                            word.as_str(),
                            "-p" | "--portability"
                                | "-v"
                                | "--verbose"
                                | "-a"
                                | "--append"
                                | "-q"
                                | "--quiet"
                        ) || word.starts_with("--format=")
                            || word.starts_with("--output=")
                            || word.starts_with("-f") && word.len() > 2
                            || word.starts_with("-o") && word.len() > 2
                    };
                    if flag {
                        if is_env
                            && (matches!(word.as_str(), "-i" | "--ignore-environment")
                                || word == "--unset=CARGO_BUILD_JOBS"
                                || word == "-uCARGO_BUILD_JOBS")
                        {
                            inline_jobs = None;
                        }
                        index += 1;
                    } else if word.starts_with('-') {
                        // In particular env -S reparses its payload; it is not
                        // an unchanged Cargo argv suffix we can inspect here.
                        return None;
                    } else {
                        break;
                    }
                }
            }
            "rustup" => {
                if tokens.get(index + 1)?.as_str() != "run" {
                    return None;
                }
                index += 2;
                if tokens.get(index).is_some_and(|word| word == "--install") {
                    index += 1;
                }
                if tokens.get(index).is_some_and(|word| word == "--") {
                    index += 1;
                }
                let channel = tokens.get(index)?;
                if channel.is_empty() || channel.starts_with('-') {
                    return None;
                }
                index += 1;
            }
            "nice" => {
                index += 1;
                if let Some(word) = tokens.get(index) {
                    if matches!(word.as_str(), "-n" | "--adjustment") {
                        tokens.get(index + 1)?;
                        index += 2;
                    } else if word.starts_with("--adjustment=")
                        || word.starts_with("-n") && word.len() > 2
                        || word.strip_prefix('-').is_some_and(|value| {
                            !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
                        })
                    {
                        index += 1;
                    }
                }
                if tokens.get(index).is_some_and(|word| word == "--") {
                    index += 1;
                }
            }
            "timeout" => {
                index += 1;
                while let Some(word) = tokens.get(index) {
                    if word == "--" {
                        index += 1;
                        break;
                    }
                    if matches!(word.as_str(), "-s" | "--signal" | "-k" | "--kill-after") {
                        tokens.get(index + 1)?;
                        index += 2;
                    } else if matches!(
                        word.as_str(),
                        "--foreground" | "--preserve-status" | "-v" | "--verbose"
                    ) || word.starts_with("--signal=")
                        || word.starts_with("--kill-after=")
                        || word.starts_with("-s") && word.len() > 2
                        || word.starts_with("-k") && word.len() > 2
                    {
                        index += 1;
                    } else {
                        break;
                    }
                }
                let duration = tokens.get(index)?;
                if !duration
                    .chars()
                    .next()
                    .is_some_and(|ch| ch.is_ascii_digit())
                {
                    return None;
                }
                index += 1;
            }
            _ => {
                // Reuse the classifier for its other wrappers (taskset,
                // ionice, ...), but only when it identifies an unchanged argv
                // suffix. Never search arbitrary argument values for "cargo".
                let remaining = shell_words::join(&tokens[index..]);
                let normalized = rch_common::patterns::normalize_command(&remaining);
                let suffix = shell_words::split(&normalized).ok()?;
                let start = tokens.len().checked_sub(suffix.len())?;
                if suffix.is_empty() || start <= index || tokens[start + 1..] != suffix[1..] {
                    return None;
                }
                // The normalizer establishes an argv suffix, not an env
                // contract for opaque wrappers such as sudo. Keep explicit
                // Cargo job flags, but do not carry a small env estimate
                // across a wrapper whose environment effects are unknown.
                inline_jobs = None;
                index = start;
            }
        }
    }
}

/// Resolve the output-directory name cargo will use for the `--profile <name>`
/// this command selects — but only when it differs from the two directories
/// the default artifact globs already cover (`debug/`, `release/`).
///
/// cargo maps a profile to its output directory via the profile's *dir name*
/// (cargo `Profile::dir_name`): the built-in `dev` and `test` profiles write
/// to `target/debug/`, the built-in `release` and `bench` profiles write to
/// `target/release/`, and every CUSTOM profile writes to
/// `target/<profile-name>/`. (Verified empirically against cargo 1.93:
/// `--profile test` leaves no `test/` directory, and `--profile bench` leaves
/// no `bench/` directory — both reuse the covered dirs.) So:
///
/// - `cargo build`, `--release`, `-r`, `--profile dev|test|release|bench`
///   → `None` (output dir already covered by default patterns).
/// - `cargo build --profile release-perf` → `Some("release-perf")`.
///
/// Wrappers and their option values are skipped before inspecting Cargo's
/// arguments. Only Cargo's own `--` ends the scan. Values of other Cargo
/// options cannot masquerade as a profile selector. Profile names are plain
/// path components, never rsync patterns or traversal components.
pub(super) fn cargo_custom_profile_output_dir(command: &str) -> Option<String> {
    let (tokens, cargo_index) = cargo_profile_tokens(command)?;
    let mut iter = tokens[cargo_index + 1..].iter();
    while let Some(token) = iter.next() {
        if token == "--" {
            break;
        }
        let value = if token == "--profile" {
            iter.next()?.as_str()
        } else if let Some(name) = token.strip_prefix("--profile=") {
            name
        } else {
            // These values are opaque even if they look like --profile=P or
            // --. Joined options already keep their value in the same token.
            if cargo_option_takes_value(token) {
                iter.next()?;
            }
            continue;
        };
        if matches!(value, "dev" | "test" | "release" | "bench") {
            return None;
        }
        let is_plain_profile_name = !value.is_empty()
            && !matches!(value, "." | "..")
            && !value.starts_with('-')
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
        return is_plain_profile_name.then(|| value.to_string());
    }
    None
}

/// Recognize Cargo's build-only test/bench mode without treating another
/// option's value, a wrapper argument, or a libtest argument as --no-run.
/// This selects artifact/capacity policy; Cargo still validates the invocation.
/// Unknown option shapes retain the previous policy rather than guessing.
fn cargo_build_only_test_options(command: &str) -> Option<(CompilationKind, Option<u32>)> {
    let (tokens, cargo_index) = cargo_profile_tokens(command)?;
    if !matches!(
        Path::new(&tokens[cargo_index]).file_name()?.to_str()?,
        "cargo" | "cargo.exe"
    ) {
        return None;
    }
    let mut args = tokens[cargo_index + 1..].iter().peekable();
    if args.peek().is_some_and(|arg| arg.starts_with('+')) && args.next()?.len() == 1 {
        return None;
    }
    let takes_value = cargo_option_takes_value;
    let mut kind = None;
    let mut no_run = false;
    let mut jobs = None;
    while let Some(arg) = args.next() {
        if arg == "--" {
            break;
        }
        if takes_value(arg) {
            let value = args.next()?;
            if matches!(arg.as_str(), "-j" | "--jobs") {
                jobs = parse_u32(value);
            }
            continue;
        }
        if arg == "--no-run" {
            // Cargo owns this flag, not a wrapper or a command alias value.
            kind?;
            no_run = true;
            continue;
        }
        if matches!(
            arg.as_str(),
            "--help" | "-h" | "--version" | "-V" | "--list" | "--doc"
        ) {
            return None;
        }
        if let Some(value) = arg
            .strip_prefix("--jobs=")
            .or_else(|| arg.strip_prefix("-j="))
            .or_else(|| arg.strip_prefix("-j"))
        {
            jobs = parse_u32(value);
            continue;
        }
        if arg.split_once('=').is_some_and(|(key, _)| takes_value(key))
            || ["-p", "-F", "-Z", "-C"]
                .iter()
                .any(|prefix| arg.starts_with(*prefix) && arg.len() > prefix.len())
        {
            continue;
        }
        if matches!(
            arg.as_str(),
            "--workspace"
                | "--all"
                | "--lib"
                | "--bins"
                | "--tests"
                | "--benches"
                | "--examples"
                | "--all-targets"
                | "--all-features"
                | "--no-default-features"
                | "--no-fail-fast"
                | "--release"
                | "--quiet"
                | "--verbose"
                | "--frozen"
                | "--locked"
                | "--offline"
                | "--future-incompat-report"
                | "--timings"
                | "--keep-going"
                | "--ignore-rust-version"
        ) || arg.starts_with("--timings=")
            || arg.strip_prefix('-').is_some_and(|flags| {
                !flags.is_empty() && flags.chars().all(|flag| matches!(flag, 'v' | 'q' | 'r'))
            })
        {
            continue;
        }
        if arg.starts_with('-') || matches!(arg.as_str(), ";" | "&&" | "||" | "|" | "&") {
            return None;
        }
        if kind.is_none() {
            kind = Some(match arg.as_str() {
                "test" | "t" => CompilationKind::CargoTest,
                "bench" => CompilationKind::CargoBench,
                _ => return None,
            });
        }
        // Other positional arguments are test/bench name filters. They do not
        // reduce compilation work and cannot select the build-only mode.
    }
    no_run.then_some((kind?, jobs))
}

/// Whether the classified test/bench invocation explicitly compiles without
/// running. Nextest and other test runners have separate command contracts.
pub(super) fn cargo_build_only_test(kind: Option<CompilationKind>, command: &str) -> bool {
    matches!(
        kind,
        Some(CompilationKind::CargoTest | CompilationKind::CargoBench)
    ) && cargo_build_only_test_options(command).is_some_and(|(selected, _)| Some(selected) == kind)
}

/// Decimal spellings whose meaning is identical for Go's flag parser and
/// GOMAXPROCS. Other numeric forms retain the configured reservation.
fn parse_go_parallelism(value: &str) -> Option<u32> {
    if value.is_empty()
        || value.starts_with('0')
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    value.parse().ok()
}

/// Locate a literal Go argv. Unknown wrappers retain the configured capacity;
/// their option values must never become evidence of Go package parallelism.
fn go_command_tokens(command: &str) -> Option<(Vec<String>, usize, Option<u32>)> {
    // shell_words removes quotes but does not evaluate shell syntax. Reject
    // substitutions/operators before trusting its result as an actual argv.
    let (mut single, mut double, mut escaped) = (false, false, false);
    for ch in command.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && !single {
            escaped = true;
            continue;
        }
        if ch == '\'' && !double {
            single = !single;
            continue;
        }
        if ch == '"' && !single {
            double = !double;
            continue;
        }
        if (!single && matches!(ch, '$' | '`'))
            || (!single
                && !double
                && matches!(
                    ch,
                    ';' | '&'
                        | '|'
                        | '<'
                        | '>'
                        | '('
                        | ')'
                        | '\n'
                        | '\r'
                        | '*'
                        | '?'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | '#'
                ))
        {
            return None;
        }
    }
    let tokens = shell_words::split(command).ok()?;
    let mut index = 0;
    let mut inline_maxprocs = None;
    let mut assignments_allowed = true;
    let mut shell_assignments = true;
    let mut opaque_goflags = false;
    loop {
        while let Some(word) = tokens.get(index) {
            let Some((key, value)) = word.split_once('=') else {
                break;
            };
            if !rch_common::ssh_utils::is_valid_env_key(key) {
                break;
            }
            if !assignments_allowed {
                return None;
            }
            if shell_assignments && command.split_whitespace().nth(index) != Some(word.as_str()) {
                // Quoted shell assignment syntax is outside this estimator's
                // evidence boundary. Env assignments are literal argv and
                // may be quoted normally.
                return None;
            }
            if key == "GOMAXPROCS" {
                inline_maxprocs = parse_go_parallelism(value);
            }
            opaque_goflags |= key == "GOFLAGS" && !value.is_empty();
            index += 1;
        }
        let executable = Path::new(tokens.get(index)?).file_name()?.to_str()?;
        if matches!(executable, "go" | "go.exe") {
            return Some((tokens, index, inline_maxprocs.filter(|_| !opaque_goflags)));
        }
        let is_env = match executable {
            "env" => true,
            "time" => false,
            _ => return None,
        };
        // Do not infer inherited environment across a wrapper boundary. Only
        // a fresh literal assignment to the actual Go invocation is evidence.
        inline_maxprocs = None;
        assignments_allowed = is_env;
        shell_assignments = false;
        index += 1;
        while let Some(word) = tokens.get(index) {
            if word == "--" {
                index += 1;
                break;
            }
            let takes_value = if is_env {
                matches!(word.as_str(), "-u" | "--unset" | "-C" | "--chdir")
            } else {
                matches!(word.as_str(), "-f" | "--format" | "-o" | "--output")
            };
            if takes_value {
                tokens.get(index + 1)?;
                index += 2;
                continue;
            }
            let flag = if is_env {
                matches!(word.as_str(), "-i" | "--ignore-environment" | "--debug")
                    || word.starts_with("--unset=")
                    || word.starts_with("--chdir=")
                    || word.starts_with("-u") && word.len() > 2
                    || word.starts_with("-C") && word.len() > 2
            } else {
                matches!(
                    word.as_str(),
                    "-p" | "--portability"
                        | "-v"
                        | "--verbose"
                        | "-a"
                        | "--append"
                        | "-q"
                        | "--quiet"
                ) || word.starts_with("--format=")
                    || word.starts_with("--output=")
                    || word.starts_with("-f") && word.len() > 2
                    || word.starts_with("-o") && word.len() > 2
            };
            if flag {
                index += 1;
            } else if word.starts_with('-') {
                return None;
            } else {
                break;
            }
        }
    }
}

/// Go package parallelism belongs to Go's own argv, not test-binary flags,
/// compiler/linker payloads, package names, or a dispatcher's ambient env.
fn go_parallelism_for_command(command: &str, kind: CompilationKind) -> Option<u32> {
    let (tokens, index, inline_maxprocs) = go_command_tokens(command)?;
    let mut args = tokens[index + 1..].iter().peekable();
    if args.peek().is_some_and(|arg| arg.as_str() == "-C") {
        args.next();
        args.next()?;
    } else if args.peek().is_some_and(|arg| arg.starts_with("-C=")) {
        args.next();
    }
    let selected = match args.next()?.as_str() {
        "build" => CompilationKind::GoBuild,
        "test" => CompilationKind::GoTest,
        "vet" => CompilationKind::GoVet,
        _ => return None,
    };
    if selected != kind {
        return None;
    }
    let is_test = selected == CompilationKind::GoTest;
    let mut jobs = None;
    let mut saw_packages = false;
    let mut in_packages = false;
    while let Some(arg) = args.next() {
        if arg == "--" || is_test && matches!(arg.as_str(), "-args" | "--args") {
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            // Build/vet stop parsing flags at their first package. Test permits
            // flags after ONE contiguous package list; later positional args
            // belong to the test executable and end Go's flag scan.
            if !is_test || saw_packages && !in_packages {
                break;
            }
            saw_packages = true;
            in_packages = true;
            continue;
        }
        in_packages = false;
        let raw_flag = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'))?;
        let (raw_flag, attached) = raw_flag
            .split_once('=')
            .map_or((raw_flag, None), |(flag, value)| (flag, Some(value)));
        if raw_flag == "p" {
            let value = match attached {
                Some(value) => value,
                None => args.next()?.as_str(),
            };
            // Last valid repeat wins. Any malformed occurrence invalidates
            // the whole override, including an earlier low value.
            jobs = Some(parse_go_parallelism(value)?);
            continue;
        }
        let (flag, test_prefix) = match raw_flag.strip_prefix("test.") {
            Some(flag) if is_test => (flag, true),
            Some(_) => return None,
            None => (raw_flag, false),
        };
        let common_value = !test_prefix
            && matches!(
                flag,
                "C" | "asmflags"
                    | "buildmode"
                    | "compiler"
                    | "gccgoflags"
                    | "gcflags"
                    | "installsuffix"
                    | "ldflags"
                    | "mod"
                    | "modfile"
                    | "overlay"
                    | "pgo"
                    | "pkgdir"
                    | "tags"
                    | "toolexec"
                    | "covermode"
                    | "coverpkg"
            );
        let test_value = is_test
            && matches!(
                flag,
                "bench"
                    | "benchtime"
                    | "blockprofile"
                    | "blockprofilerate"
                    | "count"
                    | "cpu"
                    | "cpuprofile"
                    | "fuzz"
                    | "fuzztime"
                    | "fuzzminimizetime"
                    | "list"
                    | "memprofile"
                    | "memprofilerate"
                    | "mutexprofile"
                    | "mutexprofilefraction"
                    | "outputdir"
                    | "parallel"
                    | "run"
                    | "shuffle"
                    | "skip"
                    | "timeout"
                    | "trace"
            );
        let command_value = !test_prefix
            && (matches!(selected, CompilationKind::GoBuild | CompilationKind::GoTest)
                && flag == "o"
                || is_test && matches!(flag, "exec" | "vet" | "coverprofile")
                || selected == CompilationKind::GoVet && flag == "vettool");
        if common_value || test_value || command_value {
            if attached.is_none() {
                args.next()?;
            }
            continue;
        }
        let common_bool = !test_prefix
            && matches!(
                flag,
                "a" | "n"
                    | "race"
                    | "msan"
                    | "asan"
                    | "cover"
                    | "v"
                    | "work"
                    | "x"
                    | "linkshared"
                    | "modcacherw"
                    | "trimpath"
                    | "buildvcs"
                    | "json"
            );
        let test_bool = is_test
            && matches!(
                flag,
                "benchmem" | "failfast" | "fullpath" | "short" | "v" | "artifacts"
            );
        if common_bool || test_bool || is_test && !test_prefix && flag == "c" {
            if attached.is_some_and(|value| {
                !matches!(
                    value,
                    "1" | "0"
                        | "t"
                        | "f"
                        | "T"
                        | "F"
                        | "true"
                        | "false"
                        | "TRUE"
                        | "FALSE"
                        | "True"
                        | "False"
                ) && !(flag == "buildvcs" && value == "auto")
            }) {
                return None;
            }
            continue;
        }
        // Unknown flags may consume the following token, or be passed to a
        // test binary. Neither permits retaining an earlier low reservation.
        return None;
    }
    jobs.or(inline_maxprocs)
}

/// Bound a native build's scheduler to the reservation committed by the daemon.
/// Missing reservation evidence and opaque argv must fail before remote transfer;
/// neither the requested estimate nor remaining worker capacity is a grant.
pub(crate) fn bounded_native_build_command(
    kind: Option<CompilationKind>,
    command: &str,
    reserved_slots: Option<u32>,
) -> anyhow::Result<Option<String>> {
    let Some(
        kind @ (CompilationKind::Make
        | CompilationKind::Ninja
        | CompilationKind::CmakeBuild
        | CompilationKind::Meson),
    ) = kind
    else {
        return Ok(None);
    };
    let slots = reserved_slots.filter(|slots| *slots > 0).ok_or_else(|| {
        anyhow::anyhow!(
            "native build requires a positive committed slot reservation; update rchd and retry"
        )
    })?;
    let jobs =
        rch_common::native_build_jobs::native_build_jobs(kind, command).ok_or_else(|| {
            anyhow::anyhow!("native build job controls cannot be safely bounded to the reservation")
        })?;
    let command = jobs
        .bounded_command(slots)
        .ok_or_else(|| anyhow::anyhow!("native build lost its validated scheduler job budget"))?;
    Ok(Some(command))
}

pub(crate) fn estimate_cores_for_command(
    kind: Option<CompilationKind>,
    command: &str,
    config: &rch_common::CompilationConfig,
) -> u32 {
    let build_default = config.build_slots.max(1);
    let test_default = config.test_slots.max(1);
    let check_default = config.check_slots.max(1);

    if matches!(
        kind,
        Some(CompilationKind::CargoTest | CompilationKind::CargoBench)
    ) && let Some((selected, _)) = cargo_build_only_test_options(command)
        && Some(selected) == kind
    {
        // --no-run starts no test harness. Name filters, --test-threads and
        // RUST_TEST_THREADS cannot shrink its compiler reservation. Job counts
        // come only from Cargo's argv and its actual inline environment.
        // Ambient CARGO_BUILD_JOBS is ignored for the same reason as in
        // `cargo_job_count_for_command`: it never reaches the worker.
        return cargo_job_count_for_command(command).unwrap_or(build_default);
    }

    // Slot reduction for filtered tests (fewer tests = fewer slots needed)
    let filtered_test_slots = (test_default / 2).max(2).min(test_default);

    match kind {
        Some(CompilationKind::CargoTest | CompilationKind::CargoNextest) => {
            // Priority order for test slot estimation:
            // 1. Explicit cargo -j/--jobs or CARGO_BUILD_JOBS
            // 2. Explicit --test-threads flag
            // 3. RUST_TEST_THREADS environment variable (inline or ambient)
            // 4. Inferred from test filtering (reduced slots)
            // 5. Default test_slots from config
            if let Some(jobs) = cargo_job_count_for_command(command) {
                return jobs.max(1);
            }
            if let Some(threads) = parse_test_threads(command) {
                return threads.max(1);
            }
            // Inline only: the dispatcher's ambient RUST_TEST_THREADS is not
            // forwarded to the worker (empty environment allowlist), so it
            // must not size the reservation either (same as CARGO_BUILD_JOBS).
            if let Some(threads) = parse_env_u32(command, "RUST_TEST_THREADS") {
                return threads.max(1);
            }

            // Reduce slots for filtered tests:
            // - Specific test name filter (cargo test my_test)
            // - --exact flag (single test match)
            // - --ignored only (typically few ignored tests)
            if is_filtered_test_command(command) || has_exact_flag(command) {
                return filtered_test_slots;
            }
            if has_ignored_only_flag(command) {
                return filtered_test_slots;
            }

            test_default.max(1)
        }
        Some(CompilationKind::BunTest) => {
            if let Some(threads) = parse_test_threads(command) {
                return threads.max(1);
            }
            // Inline only: the dispatcher's ambient RUST_TEST_THREADS is not
            // forwarded to the worker (empty environment allowlist), so it
            // must not size the reservation either (same as CARGO_BUILD_JOBS).
            if let Some(threads) = parse_env_u32(command, "RUST_TEST_THREADS") {
                return threads.max(1);
            }

            if is_filtered_test_command(command) || has_exact_flag(command) {
                return filtered_test_slots;
            }
            if has_ignored_only_flag(command) {
                return filtered_test_slots;
            }

            test_default.max(1)
        }
        Some(
            CompilationKind::CargoCheck
            | CompilationKind::CargoClippy
            | CompilationKind::BunTypecheck
            // TypeScript's no-emit mode is a diagnostic pass.
            | CompilationKind::Tsc,
        ) => cargo_job_count_for_command(command)
            .unwrap_or(check_default)
            .max(1),
        Some(kind @ (CompilationKind::GoBuild | CompilationKind::GoTest | CompilationKind::GoVet)) => {
            let default = match kind {
                CompilationKind::GoTest => test_default,
                CompilationKind::GoVet => check_default,
                _ => build_default,
            };
            go_parallelism_for_command(command, kind).unwrap_or(default)
        }
        Some(
            kind @ (CompilationKind::Make
            | CompilationKind::Ninja
            | CompilationKind::CmakeBuild
            | CompilationKind::Meson),
        ) => rch_common::native_build_jobs::native_build_jobs(kind, command)
            .and_then(|jobs| jobs.requested_jobs())
            .unwrap_or(build_default),
        Some(_) => cargo_job_count_for_command(command)
            .unwrap_or(build_default)
            .max(1),
        None => build_default,
    }
}

/// Whether `rch exec --job`'s core estimate is only the configured
/// `build_slots` default rather than a job count the job states itself.
///
/// [`estimate_cores_for_command`] sizes a job from a Cargo job count in the
/// job's own Cargo argv (`rch exec --job -- cargo test -j 3`) and otherwise from
/// the default: a script or shell payload is never read, so `sh -c 'cargo test
/// -j 1'` is sized at the default. rchd may cap only a default at the size of
/// an explicitly requested worker (bd-8csrs). Any Cargo job control counts as
/// stated, including one rch cannot resolve (`-j -1`, `CARGO_BUILD_JOBS=bad`,
/// `env -u CARGO_BUILD_JOBS`): it overrides the `CARGO_BUILD_JOBS` the worker
/// derives from the reservation, so fitting it could oversubscribe the worker.
pub(crate) fn job_estimate_is_default(command: &str) -> bool {
    let Some((tokens, cargo_index, inline_jobs)) = cargo_scheduling_tokens(command) else {
        return true;
    };
    inline_jobs.is_none()
        && !tokens[..cargo_index]
            .iter()
            .any(|word| word.contains("CARGO_BUILD_JOBS"))
        && cargo_jobs_from_args(&tokens[cargo_index + 1..]) == Some(None)
}

// --- Preferred-worker env selection (moved verbatim from hook.rs, bd-86oa1) ---

const RCH_WORKER_ENV: &str = "RCH_WORKER";
const RCH_WORKERS_ENV: &str = "RCH_WORKERS";

pub(crate) fn preferred_workers_from_env() -> Vec<WorkerId> {
    let mut preferred = Vec::new();
    if let Ok(value) = std::env::var(RCH_WORKER_ENV) {
        preferred.extend(parse_preferred_workers(&value));
    }
    if let Ok(value) = std::env::var(RCH_WORKERS_ENV) {
        preferred.extend(parse_preferred_workers(&value));
    }
    dedupe_worker_ids(preferred)
}

/// Env (`RCH_WORKER`/`RCH_WORKERS`) merged with project-local
/// `.rch/config.toml` `[routing] preferred_workers`, then deduped.
/// The daemon treats a non-empty list as a hard preference.
pub(crate) fn preferred_workers() -> Vec<WorkerId> {
    let mut combined = preferred_workers_from_env();
    combined.extend(preferred_workers_from_project_config());
    dedupe_worker_ids(combined)
}

/// Read `[routing] preferred_workers` from the project-local `.rch/config.toml`
/// relative to the current dir. Best-effort: missing/malformed/wrong-typed
/// config yields no pinning, never an error.
pub(crate) fn preferred_workers_from_project_config() -> Vec<WorkerId> {
    let path = std::env::current_dir()
        .map(|dir| dir.join(".rch/config.toml"))
        .unwrap_or_else(|_| PathBuf::from(".rch/config.toml"));
    preferred_workers_from_config_path(&path)
}

pub(super) fn preferred_workers_from_config_path(path: &Path) -> Vec<WorkerId> {
    match std::fs::read_to_string(path) {
        Ok(contents) => parse_preferred_workers_from_toml(&contents),
        Err(_) => Vec::new(),
    }
}

/// Extract `[routing] preferred_workers = ["id", ...]` from project-config TOML.
/// Unknown sections are ignored; a wrong-typed or malformed value yields empty.
pub(super) fn parse_preferred_workers_from_toml(contents: &str) -> Vec<WorkerId> {
    #[derive(serde::Deserialize)]
    struct Doc {
        routing: Option<RoutingSection>,
    }
    #[derive(serde::Deserialize)]
    struct RoutingSection {
        preferred_workers: Option<Vec<String>>,
    }
    let Ok(doc) = toml::from_str::<Doc>(contents) else {
        return Vec::new();
    };
    doc.routing
        .and_then(|routing| routing.preferred_workers)
        .unwrap_or_default()
        .iter()
        .map(|id| id.trim())
        .filter(|id| !id.is_empty())
        .map(WorkerId::new)
        .collect()
}

pub(super) fn parse_preferred_workers(value: &str) -> Vec<WorkerId> {
    value
        .split(',')
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(WorkerId::new)
        .collect()
}

pub(super) fn dedupe_worker_ids(workers: Vec<WorkerId>) -> Vec<WorkerId> {
    let mut deduped = Vec::new();
    for worker in workers {
        if !deduped.contains(&worker) {
            deduped.push(worker);
        }
    }
    deduped
}

/// Preserve word boundaries when the command passes through `sh -c`. The
/// caller's shell has already removed quotes around spaces and metacharacters.
/// Exec, admit and diagnose must agree on this spelling for lease correlation.
pub(crate) fn join_exec_command(command_parts: &[String]) -> String {
    shell_words::join(exec_argv(command_parts))
}

pub(super) fn exec_argv(command_parts: &[String]) -> Vec<String> {
    let mut normalized_parts = normalize_exec_command_parts(command_parts);
    // `shell_words::join` quotes `FOO=1` as a whole word, which would
    // run a program named `FOO=1` (exit 127). An explicit `env` keeps the
    // assignment bytes as real argv, as in the Cargo token parser.
    if normalized_parts
        .first()
        .is_some_and(|part| is_shell_assignment(part))
    {
        normalized_parts.insert(0, "env".to_string());
    }
    normalized_parts
}

/// `NAME=value` where NAME is a valid POSIX shell variable name.
pub(super) fn is_shell_assignment(token: &str) -> bool {
    token.split_once('=').is_some_and(|(key, _)| {
        !key.is_empty()
            && key.chars().enumerate().all(|(index, ch)| {
                ch == '_' || ch.is_ascii_alphabetic() || index > 0 && ch.is_ascii_digit()
            })
    })
}

/// A caller can supply a whole command as a single shell-quoted argument.
pub(super) fn normalize_exec_command_parts(command_parts: &[String]) -> Vec<String> {
    if command_parts.len() == 1 {
        match shell_words::split(&command_parts[0]) {
            Ok(parts) if parts.len() > 1 => return parts,
            _ => {}
        }
    }

    command_parts.to_vec()
}

/// The first operator that a shell would act on instead of passing it to the
/// program, and its position. Quoted text and escaped characters are arguments.
fn unquoted_shell_operator(command: &str) -> Option<(usize, &str)> {
    let bytes = command.as_bytes();
    let (mut single, mut double, mut at) = (false, false, 0);
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b'\\' if !single => at += 1,
            b'\'' if !double => single = !single,
            b'"' if !single => double = !double,
            _ if single || double => {}
            b'|' | b'&' | b';' | b'<' | b'>' | b'(' | b')' | b'`' | b'\n' => {
                let two = command.get(at..at + 2).filter(|two| {
                    matches!(*two, "&&" | "||" | ">>" | "<<" | ">&" | "<&" | "&>" | ">|")
                });
                return Some((at, two.unwrap_or(&command[at..=at])));
            }
            _ => {}
        }
        at += 1;
    }
    None
}

/// One argument that holds a whole shell command line, and its first operator.
/// Separate arguments never do: the caller's shell has read their operators.
fn shell_command_line(command_parts: &[String]) -> Option<(&str, &str)> {
    let [only] = command_parts else {
        return None;
    };
    let text = only.trim();
    let (_, operator) = unquoted_shell_operator(text)?;
    (!Path::new(only).is_file()).then_some((text, operator))
}

/// Why `rch exec` won't run this command line. Splitting it into words would
/// hand the operator to the compiler as an argument.
pub(crate) fn shell_operator_refusal(command_parts: &[String]) -> Option<String> {
    let (_, operator) = shell_command_line(command_parts)?;
    Some(format!(
        "refusing `{}` inside a single argument: rch exec starts one program and no shell. \
         Leave the command unquoted, so that your shell handles the operator, as in \
         `rch exec -- cargo build 2>&1 | tail`. A --job can run it as `sh -c '...'`",
        operator.escape_debug()
    ))
}

/// The words a shell would pass to the program: up to the first `|` or `&`,
/// without redirections and their targets.
fn words_without_redirections(command: &str) -> Option<Vec<String>> {
    let mut kept = String::new();
    let mut rest = command;
    while let Some((at, operator)) = unquoted_shell_operator(rest) {
        let before = &rest[..at];
        if !operator.contains(['<', '>']) {
            rest = before;
            break;
        }
        // The 2 in `2>` names a descriptor; the 2 in `a2>` belongs to the word.
        let word = before.trim_end_matches(|c: char| c.is_ascii_digit());
        kept.push_str(if word.is_empty() || word.ends_with(char::is_whitespace) {
            word
        } else {
            before
        });
        kept.push(' ');
        let target = rest[at + operator.len()..].trim_start();
        let (mut quote, mut escaped) = (None, false);
        let end = target.find(|c: char| {
            if std::mem::take(&mut escaped) {
                return false;
            }
            match (quote, c) {
                (Some(open), _) if open == c => quote = None,
                (Some('\''), _) => {}
                (_, '\\') => escaped = true,
                (Some(_), _) => {}
                (None, '\'' | '"') => quote = Some(c),
                (None, _) => return c.is_whitespace() || "|&;<>()".contains(c),
            }
            false
        });
        rest = &target[end.unwrap_or(target.len())..];
    }
    kept.push_str(rest);
    shell_words::split(&kept).ok()
}

/// Where the shell is when it reaches the last build of a command list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChainDirectory {
    Unchanged,
    Changed(PathBuf),
    /// `cd` to something that only the shell can expand.
    Unknown,
}

/// `before` is the part of the command line that runs before the build.
fn chain_directory(before: &str) -> ChainDirectory {
    let mut directory = ChainDirectory::Unchanged;
    let commands = rch_common::split_shell_commands(before);
    for segment in commands.iter().flat_map(|command| command.split('\n')) {
        let words = shell_words::split(segment).unwrap_or_default();
        if words.first().is_none_or(|word| word != "cd") {
            continue;
        }
        directory = match (words.as_slice(), directory) {
            ([_, target], previous)
                if !target.starts_with(['-', '~'])
                    && !segment.contains(['$', '`', '*', '?', '[', '{']) =>
            {
                match previous {
                    ChainDirectory::Changed(base) => ChainDirectory::Changed(base.join(target)),
                    ChainDirectory::Unknown if Path::new(target).is_relative() => {
                        ChainDirectory::Unknown
                    }
                    _ => ChainDirectory::Changed(PathBuf::from(target)),
                }
            }
            _ => ChainDirectory::Unknown,
        };
    }
    directory
}

/// A command as `rch diagnose` and `rch admit` are asked about it.
#[derive(Debug, Clone)]
pub(crate) struct PreviewCommand {
    /// What the hook classifies.
    pub(crate) text: String,
    /// What `rch exec` receives for it, in the spelling of its job records.
    pub(crate) exec: String,
    /// Where that `rch exec` runs.
    pub(crate) directory: ChainDirectory,
    /// What the hook makes of a command line with shell operators.
    pub(crate) hook_runs: Option<String>,
}

impl PreviewCommand {
    pub(crate) fn new(command_parts: &[String]) -> Self {
        let Some((text, _)) = shell_command_line(command_parts) else {
            let joined = join_exec_command(command_parts);
            return Self {
                text: joined.clone(),
                exec: joined,
                directory: ChainDirectory::Unchanged,
                hook_runs: None,
            };
        };
        let classification = classify_shell_line(text);
        if !classification.is_compilation {
            return Self {
                text: text.to_string(),
                exec: text.to_string(),
                directory: ChainDirectory::Unchanged,
                hook_runs: None,
            };
        }
        let last = classification.extracted_command.as_deref().unwrap_or(text);
        Self {
            text: text.to_string(),
            exec: words_without_redirections(last)
                .map_or_else(|| last.to_string(), |words| join_exec_command(&words)),
            directory: chain_directory(classification.command_prefix.as_deref().unwrap_or("")),
            hook_runs: Some(classification.offloaded_command(text)),
        }
    }

    /// The hook refuses a build that asks for a worker in a form it can't offload.
    pub(crate) fn requires_remote(&self) -> bool {
        self.hook_runs.is_none() && rch_common::hook_decision::requires_remote_build(&self.text)
    }

    /// Look at the folder that the command changes to first: configuration,
    /// project and toolchain all depend on it.
    pub(crate) fn enter_directory(&self) -> anyhow::Result<()> {
        if let ChainDirectory::Changed(directory) = &self.directory {
            std::env::set_current_dir(directory).with_context(|| {
                format!(
                    "the command first changes to {}, which is not possible",
                    directory.display()
                )
            })?;
        }
        Ok(())
    }
}

/// Exact identity shared by the durable job lease and incident replay.
pub(crate) fn lease_command_fingerprint(command: &str) -> String {
    format!("blake3:{}", blake3::hash(command.as_bytes()).to_hex())
}

/// Default-policy project identity for local-fallback incident records, where
/// no topology policy is in scope. Quiet: see [`project_name_for_cwd`].
pub(crate) fn extract_project_name() -> String {
    project_name_for_cwd(&PathTopologyPolicy::default(), false)
}

/// Extract project name from current working directory, honoring the
/// supplied [`PathTopologyPolicy`].
pub(crate) fn extract_project_name_with_policy(policy: &PathTopologyPolicy) -> String {
    project_name_for_cwd(policy, true)
}

/// `warn_on_failure` is false only for the default-policy identity stamped on
/// incident records: every local fallback records one, and cwds outside the
/// default root (scratchpads, /tmp clones, hosts with a configured root) are
/// routine there, so a multi-line WARN on each would be pure noise.
fn project_name_for_cwd(policy: &PathTopologyPolicy, warn_on_failure: bool) -> String {
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("unknown"));
    let normalized_cwd = match normalize_project_path_with_policy(&cwd, policy) {
        Ok(normalized) => {
            for decision in normalized.decision_trace() {
                debug!("[RCH] project identity normalization: {}", decision);
            }
            normalized.canonical_path().to_path_buf()
        }
        Err(err) => {
            if warn_on_failure {
                warn!(
                    "Project path normalization failed for {}: {}",
                    cwd.display(),
                    err
                );
            } else {
                debug!(
                    "Project path normalization failed for {}: {}",
                    cwd.display(),
                    err
                );
            }
            for decision in err.decision_trace() {
                debug!(
                    "[RCH] project identity normalization failed at: {}",
                    decision
                );
            }
            cwd.clone()
        }
    };

    let name = normalized_cwd
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown".to_string());

    // Compute short hash of the canonical project path to ensure stable identity
    // across equivalent aliases (for example /dp/repo and /data/projects/repo).
    // This prevents cache affinity collisions for projects with same dir name (e.g. "app")
    let hash = blake3::hash(normalized_cwd.to_string_lossy().as_bytes()).to_hex();
    let short_hash = &hash[..8];

    format!("{}-{}", name, short_hash)
}

#[cfg(test)]
mod native_build_budget_tests {
    use super::{CompilationKind, bounded_native_build_command, estimate_cores_for_command};

    #[test]
    fn native_estimates_follow_the_build_tool_instead_of_cargo_or_target_names() {
        let config = rch_common::CompilationConfig {
            build_slots: 12,
            ..Default::default()
        };
        for (kind, command, expected) in [
            (CompilationKind::Make, "make", 1),
            (CompilationKind::Make, "make -j3 all", 3),
            (CompilationKind::Make, "make -j all", 12),
            (CompilationKind::Ninja, "ninja -j0", 12),
            (CompilationKind::Ninja, "CARGO_BUILD_JOBS=1 ninja -j5", 5),
            (
                CompilationKind::CmakeBuild,
                "cmake --build out --parallel 6",
                6,
            ),
            (
                CompilationKind::CmakeBuild,
                "cmake --build out --target=-j1",
                12,
            ),
            (
                CompilationKind::CmakeBuild,
                "cmake --build out --parallel 8 -- -j2",
                2,
            ),
            (CompilationKind::Meson, "meson compile -C out -j4", 4),
            (
                CompilationKind::Meson,
                "CARGO_BUILD_JOBS=1 meson compile -C out",
                12,
            ),
        ] {
            assert_eq!(
                estimate_cores_for_command(Some(kind), command, &config),
                expected,
                "{command}"
            );
        }
    }

    #[test]
    fn native_execution_uses_the_committed_grant_and_keeps_smaller_requests() {
        for (kind, command) in [
            (CompilationKind::Make, "make -j32 all"),
            (CompilationKind::Ninja, "ninja -j32 all"),
            (
                CompilationKind::CmakeBuild,
                "cmake --build out --parallel 32",
            ),
            (CompilationKind::Meson, "meson compile -C out -j32"),
        ] {
            let bounded = bounded_native_build_command(Some(kind), command, Some(2))
                .unwrap()
                .unwrap();
            let jobs = rch_common::native_build_jobs::native_build_jobs(kind, &bounded).unwrap();
            assert_eq!(jobs.requested_jobs(), Some(2), "{bounded}");
        }
        let bounded =
            bounded_native_build_command(Some(CompilationKind::Ninja), "ninja -j1 all", Some(8))
                .unwrap()
                .unwrap();
        assert_eq!(
            rch_common::native_build_jobs::native_build_jobs(CompilationKind::Ninja, &bounded)
                .unwrap()
                .requested_jobs(),
            Some(1)
        );
    }

    #[test]
    fn native_execution_refuses_unknown_grants_and_opaque_job_controls() {
        for slots in [None, Some(0)] {
            assert!(
                bounded_native_build_command(Some(CompilationKind::Ninja), "ninja", slots).is_err()
            );
        }
        for command in [
            "ninja -j$JOBS",
            "ninja && ninja -j64",
            "env -S 'ninja -j64'",
        ] {
            assert!(
                bounded_native_build_command(Some(CompilationKind::Ninja), command, Some(2))
                    .is_err(),
                "{command}"
            );
        }
        assert_eq!(
            bounded_native_build_command(Some(CompilationKind::CargoBuild), "cargo build", None)
                .unwrap(),
            None
        );
    }
}

#[cfg(test)]
mod go_parallelism_tests {
    use super::{CompilationKind, estimate_cores_for_command};

    fn slots(kind: CompilationKind, command: &str) -> u32 {
        let config = rch_common::CompilationConfig {
            build_slots: 12,
            test_slots: 8,
            check_slots: 4,
            ..Default::default()
        };
        estimate_cores_for_command(Some(kind), command, &config)
    }

    #[test]
    fn go_kinds_use_their_own_default_and_never_cargo_job_flags() {
        for (kind, verb, expected) in [
            (CompilationKind::GoBuild, "build", 12),
            (CompilationKind::GoTest, "test", 8),
            (CompilationKind::GoVet, "vet", 4),
        ] {
            for command in [
                format!("go {verb} ./..."),
                format!("CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1 go {verb} ./..."),
                format!("go {verb} -j1 ./..."),
                format!("go {verb} --jobs=1 ./..."),
            ] {
                assert_eq!(slots(kind, &command), expected, "{command}");
            }
            let config = rch_common::CompilationConfig {
                build_slots: 0,
                test_slots: 0,
                check_slots: 0,
                ..Default::default()
            };
            assert_eq!(
                estimate_cores_for_command(Some(kind), &format!("go {verb}"), &config),
                1
            );
        }
    }

    #[test]
    fn go_parallelism_is_taken_from_the_actual_argv() {
        for (kind, command, expected) in [
            (CompilationKind::GoTest, "go test -p 2 ./...", 2),
            (CompilationKind::GoTest, "go test ./... -p=3", 3),
            (CompilationKind::GoTest, "go test -p 2 -p=5 ./...", 5),
            (CompilationKind::GoTest, "go test --p=64 ./...", 64),
            (CompilationKind::GoTest, "go test --p 64 ./...", 64),
            (CompilationKind::GoTest, "go test -p 2 --p=64 ./...", 64),
            (CompilationKind::GoBuild, "go build --p 3 ./...", 3),
            (CompilationKind::GoVet, "go vet --p=2 ./...", 2),
            (
                CompilationKind::GoTest,
                "go test ./a ./b -run '^Test(a|b)$' -p 2",
                2,
            ),
            (
                CompilationKind::GoBuild,
                "go build -p 3 -tags='slow -p=1' ./...",
                3,
            ),
            (CompilationKind::GoVet, "go vet -p=2 -tags unit ./...", 2),
            (
                CompilationKind::GoBuild,
                "env -- /usr/local/go/bin/go build -p 7 ./...",
                7,
            ),
            (
                CompilationKind::GoTest,
                "time -p env -- go test -p 2 ./...",
                2,
            ),
            (
                CompilationKind::GoTest,
                "/usr/bin/time -f 'go test -p 1' -- go test -p 6 ./...",
                6,
            ),
            (
                CompilationKind::GoTest,
                "env -u '-p=1' go test -p=4 ./...",
                4,
            ),
            (CompilationKind::GoTest, "go test -run -p=1 -p=3", 3),
            (CompilationKind::GoTest, "go test -ldflags -p=1 -p=3", 3),
            (CompilationKind::GoTest, "go test -tags -p=1 -p=3", 3),
            (CompilationKind::GoTest, "go test --run --p=64 --p=3", 3),
            (CompilationKind::GoTest, "go test --tags --p=64 --p=3", 3),
        ] {
            assert_eq!(slots(kind, command), expected, "{command}");
        }
    }

    #[test]
    fn go_package_and_test_binary_boundaries_do_not_change_package_parallelism() {
        for (kind, command, expected) in [
            (CompilationKind::GoBuild, "go build -p 5 ./... -p 1", 5),
            (CompilationKind::GoVet, "go vet -p 5 ./... -p 1", 5),
            (CompilationKind::GoBuild, "go build ./... -p 1", 12),
            (CompilationKind::GoVet, "go vet ./... -p 1", 4),
            (CompilationKind::GoTest, "go test ./... -p 5 -args -p 1", 5),
            (CompilationKind::GoTest, "go test ./... -p 5 --args -p=1", 5),
            (CompilationKind::GoTest, "go test ./... -p 5 -- -p=1", 5),
            (CompilationKind::GoTest, "go test -p 2 -- -p 0", 2),
            (
                CompilationKind::GoTest,
                "go test ./... -p 5 -run Test opaque -p 1",
                5,
            ),
        ] {
            assert_eq!(slots(kind, command), expected, "{command}");
        }
    }

    #[test]
    fn ambiguous_or_malformed_go_options_keep_default_capacity() {
        for command in [
            "go test -run '-p=1'",
            "go test -ldflags '-p=1'",
            "go test -tags '-p=1'",
            "go test -run 'go test -p 1'",
            "go test -args -p 1",
            "go test --args -p=1",
            "go test -- -p 1",
            "time -p go test ./...",
            "printf '%s' 'go test -p 1'",
            "go test -p 1 -unknown -p 2",
            "go test -p 1 -unknown=-p=2",
            "go test -p 1 -run",
            "go test -p1",
            "go test ---p=1",
            "go test -p",
            "go test -p=",
            "go test -p=0",
            "go test -p -2",
            "go test -p=4294967296",
            "go test -p=999999999999999999999999999999",
            "go test -p 2 -p 0",
            "go test -p 2 -p -1",
            "go test -p 2 -p invalid",
            "go test -p 2 -p 4294967296",
            "go test -p 01",
            "go test -p 0x10",
            "go test -p 2 $GO_TEST_FLAGS",
            "go test -p 2 {-p=64,./...}",
            "go test -p 2 && go test -p 32",
            "go test -p 2 | go test -p 32",
            "go test -p 'unterminated",
            "env -S 'go test -p 1'",
            "time --unknown go test -p 1",
        ] {
            assert_eq!(slots(CompilationKind::GoTest, command), 8, "{command}");
        }
        assert_eq!(slots(CompilationKind::GoBuild, "go test -p 1"), 12);
        assert_eq!(slots(CompilationKind::GoVet, "go build -p 1"), 4);
    }

    #[test]
    fn gomaxprocs_requires_literal_environment_evidence_for_go() {
        for (command, expected) in [
            ("GOMAXPROCS=6 go test ./...", 6),
            ("env GOMAXPROCS=6 go test ./...", 6),
            ("env 'GOMAXPROCS=6' go test ./...", 6),
            ("GOMAXPROCS=6 go test -p 2 ./...", 2),
            ("GOMAXPROCS=3 GOMAXPROCS=5 go test", 5),
            ("GOMAXPROCS=3 GOMAXPROCS=invalid go test", 8),
            ("GOMAXPROCS=0 go test", 8),
            ("GOMAXPROCS=-2 go test", 8),
            ("GOMAXPROCS=4294967296 go test", 8),
            ("GOMAXPROCS=3 env -u GOMAXPROCS go test", 8),
            ("env GOMAXPROCS=3 env -i go test", 8),
            ("GOMAXPROCS=3 /usr/bin/time -p go test", 8),
            ("env -u GOMAXPROCS GOMAXPROCS=5 go test", 5),
            ("GOMAXPROCS=3 env GOMAXPROCS=5 go test", 5),
            ("env GOFLAGS=-p=64 GOMAXPROCS=2 go test", 8),
            ("env GOFLAGS=-p=64 GOMAXPROCS=2 go test -p 3", 3),
            ("env -S 'GOMAXPROCS=2 go test'", 8),
            ("time GOMAXPROCS=1 go test", 8),
            ("'GOMAXPROCS=1' go test", 8),
            ("NOTE='GOMAXPROCS=1' go test", 8),
            ("go test -run GOMAXPROCS=1", 8),
            ("go test 'GOMAXPROCS=1'", 8),
        ] {
            assert_eq!(
                slots(CompilationKind::GoTest, command),
                expected,
                "{command}"
            );
        }
        assert_eq!(slots(CompilationKind::GoBuild, "GOMAXPROCS=6 go build"), 6);
        assert_eq!(slots(CompilationKind::GoVet, "GOMAXPROCS=6 go vet"), 6);
    }
}

#[cfg(test)]
mod cargo_profile_tests {
    use super::cargo_custom_profile_output_dir;

    #[test]
    fn short_manifest_options_preserve_build_only_artifact_and_scheduler_policy() {
        use super::{CompilationKind, cargo_build_only_test, estimate_cores_for_command};
        let config = rch_common::CompilationConfig {
            build_slots: 12,
            test_slots: 4,
            ..Default::default()
        };
        for selector in [
            "-m 'crates/an app/Cargo.toml'",
            "'-mcrates/an app/Cargo.toml'",
            "'-m=crates/an app/Cargo.toml'",
            "-qm 'crates/an app/Cargo.toml'",
            "'-vvm=crates/an app/Cargo.toml'",
        ] {
            for (kind, verb) in [
                (CompilationKind::CargoTest, "test"),
                (CompilationKind::CargoBench, "bench"),
            ] {
                let command = format!(
                    "env -u NOTE -- cargo +nightly {verb} {selector} --no-run --profile release-perf -- --test-threads=1"
                );
                assert!(cargo_build_only_test(Some(kind), &command), "{command}");
                assert_eq!(
                    estimate_cores_for_command(Some(kind), &command, &config),
                    12,
                    "{command}"
                );
                assert_eq!(
                    cargo_custom_profile_output_dir(&command).as_deref(),
                    Some("release-perf"),
                    "{command}"
                );
                let command = format!(
                    "cargo {verb} {selector} --no-run --jobs=3 -- --jobs=99 --test-threads=1"
                );
                assert_eq!(
                    estimate_cores_for_command(Some(kind), &command, &config),
                    3,
                    "{command}"
                );
            }
        }
        let release = "cargo test -vrmcrates/app/Cargo.toml --no-run";
        assert!(cargo_build_only_test(
            Some(CompilationKind::CargoTest),
            release
        ));
        assert_eq!(
            estimate_cores_for_command(Some(CompilationKind::CargoTest), release, &config),
            12
        );
        assert_eq!(cargo_custom_profile_output_dir(release), None);
    }

    #[test]
    fn short_manifest_paths_are_not_running_test_filters() {
        use super::{CompilationKind, estimate_cores_for_command, is_filtered_test_command};
        let config = rch_common::CompilationConfig {
            test_slots: 8,
            ..Default::default()
        };
        for (kind, command) in [
            (
                CompilationKind::CargoTest,
                "cargo test -m 'crates/an app/Cargo.toml'",
            ),
            (
                CompilationKind::CargoTest,
                "env -u test -- cargo test -qm crates/app/Cargo.toml",
            ),
            (
                CompilationKind::CargoTest,
                "time -f test -- cargo --config test test -m=crates/app/Cargo.toml",
            ),
            (
                CompilationKind::CargoTest,
                "cargo test -vvmcrates/app/Cargo.toml",
            ),
            (
                CompilationKind::CargoTest,
                "cargo test -m crates/app/Cargo.toml -F manifest_helpers",
            ),
            (
                CompilationKind::CargoTest,
                "cargo test -qF manifest_helpers -qmcrates/app/Cargo.toml",
            ),
            (
                CompilationKind::CargoNextest,
                "cargo nextest run -m crates/app/Cargo.toml",
            ),
        ] {
            assert!(!is_filtered_test_command(command), "{command}");
            assert_eq!(
                estimate_cores_for_command(Some(kind), command, &config),
                8,
                "{command}"
            );
            let filtered = format!("{command} actual_test_filter");
            assert!(is_filtered_test_command(&filtered), "{filtered}");
            assert_eq!(
                estimate_cores_for_command(Some(kind), &filtered, &config),
                4,
                "{filtered}"
            );
        }
        assert!(is_filtered_test_command("bun test tests/suite.test.ts"));
        assert!(!is_filtered_test_command("bun test --coverage"));
    }

    #[test]
    fn short_manifest_values_and_passthrough_do_not_create_cargo_controls() {
        use super::{
            CompilationKind, cargo_build_only_test, cargo_job_count_for_command,
            is_filtered_test_command,
        };
        for command in [
            "cargo test --config '-mcrates/decoy/Cargo.toml' --no-run --jobs=3 --profile release-perf",
            "cargo test -F '-mcrates/decoy/Cargo.toml' --no-run --jobs=3 --profile release-perf",
            "time -f '-mcrates/decoy/Cargo.toml' -- cargo test --no-run --jobs=3 --profile release-perf",
            "cargo test -m '--jobs=99' --no-run --jobs=3 --profile release-perf",
            "cargo test -qm '--profile=decoy' --no-run --jobs=3 --profile release-perf",
        ] {
            assert!(
                cargo_build_only_test(Some(CompilationKind::CargoTest), command),
                "{command}"
            );
            assert_eq!(cargo_job_count_for_command(command), Some(3), "{command}");
            assert_eq!(
                cargo_custom_profile_output_dir(command).as_deref(),
                Some("release-perf"),
                "{command}"
            );
        }
        for command in [
            "cargo test -qF --jobs=1 -m Cargo.toml",
            "cargo test -qF --profile=decoy -m Cargo.toml",
        ] {
            assert_eq!(cargo_job_count_for_command(command), None, "{command}");
            assert_eq!(cargo_custom_profile_output_dir(command), None, "{command}");
            assert!(!is_filtered_test_command(command), "{command}");
        }
        let command =
            "cargo test -qF --jobs=1 -m Cargo.toml --jobs=3 --no-run --profile release-perf";
        assert_eq!(cargo_job_count_for_command(command), Some(3));
        assert_eq!(
            cargo_custom_profile_output_dir(command).as_deref(),
            Some("release-perf")
        );
        assert!(cargo_build_only_test(
            Some(CompilationKind::CargoTest),
            command
        ));
        for command in [
            "cargo test -- -m crates/app/Cargo.toml --no-run --jobs=99 --profile decoy",
            "cargo test --config '-m --no-run --jobs=99 --profile decoy'",
            "cargo test --no-run -m",
            "cargo test --no-run -m=",
            "cargo test --no-run -m Cargo.toml --manifest-path other/Cargo.toml",
            "cargo test --no-run -qm Cargo.toml -mOther.toml",
        ] {
            assert!(
                !cargo_build_only_test(Some(CompilationKind::CargoTest), command),
                "{command}"
            );
            assert_eq!(cargo_job_count_for_command(command), None, "{command}");
            assert_eq!(cargo_custom_profile_output_dir(command), None, "{command}");
            assert!(!is_filtered_test_command(command), "{command}");
        }
    }

    #[test]
    fn nextest_option_operands_preserve_scheduler_evidence() {
        use super::{CompilationKind, estimate_cores_for_command, is_filtered_test_command};
        let config = rch_common::CompilationConfig {
            test_slots: 8,
            ..Default::default()
        };
        for (option, expected_slots) in [
            ("-E 'all()'", 8),
            ("--filter-expr 'all()'", 8),
            ("--filterset 'test(fast)'", 8),
            ("-P ci", 8),
            ("--profile ci", 8),
            ("--test-threads 4", 4),
            ("--test-threads=4", 4),
            ("--test-threads num-cpus", 8),
            ("--status-level pass", 8),
        ] {
            let command = format!("cargo nextest run -m Cargo.toml {option}");
            // A filter expression can select the full suite. Its syntax alone
            // does not prove a reduced reservation, unlike a positional filter.
            assert!(!is_filtered_test_command(&command), "{command}");
            assert_eq!(
                estimate_cores_for_command(Some(CompilationKind::CargoNextest), &command, &config),
                expected_slots,
                "{command}"
            );
            assert!(
                is_filtered_test_command(&format!("{command} actual_test_filter")),
                "{command}"
            );
        }
    }

    #[test]
    fn build_only_test_mode_belongs_to_cargo_not_option_values_or_libtest() {
        use super::{CompilationKind, cargo_build_only_test};
        for command in [
            "cargo test --no-run",
            "cargo t -vv --no-run --release",
            "env -- cargo +nightly --config net.offline=true test --no-run",
            "env -u --no-run time -f cargo -- cargo test --no-run --profile release-perf",
            "rustup run nightly cargo test name_filter --no-run -- --exact",
            "cargo test --config --no-run --no-run",
        ] {
            assert!(
                cargo_build_only_test(Some(CompilationKind::CargoTest), command),
                "{command}"
            );
        }
        assert!(cargo_build_only_test(
            Some(CompilationKind::CargoBench),
            "cargo bench --no-run --bench timing"
        ));
        for command in [
            "cargo test -- --no-run",
            "cargo test --no-runner",
            "cargo test --no-run=true",
            "cargo test --no-run --help",
            "cargo test --no-run --doc",
            "cargo --no-run test",
            "cargo run -- --no-run",
            "cargo build --no-run",
            "cargo nextest run --no-run",
            "cargo-zigbuild test --no-run",
            "env -u --no-run cargo test",
            "time -f --no-run cargo test",
            "printf '%s' 'cargo test --no-run'",
            "cargo test --no-run && echo done",
            "cargo test --no-run --unknown-option",
            "cargo test --no-run 'unterminated",
        ] {
            assert!(
                !cargo_build_only_test(Some(CompilationKind::CargoTest), command),
                "{command}"
            );
        }
        for option in [
            "--config",
            "--package",
            "--test",
            "--bench",
            "--profile",
            "--features",
            "--target",
            "--target-dir",
            "--manifest-path",
            "--message-format",
            "-Z",
            "-C",
        ] {
            let command = format!("cargo test {option} --no-run");
            assert!(
                !cargo_build_only_test(Some(CompilationKind::CargoTest), &command),
                "{command}"
            );
        }
        assert!(!cargo_build_only_test(
            Some(CompilationKind::CargoBench),
            "cargo test --no-run"
        ));
        assert!(!cargo_build_only_test(
            Some(CompilationKind::CargoTest),
            "cargo bench --no-run"
        ));
    }

    #[test]
    fn build_only_tests_reserve_compiler_capacity_not_filtered_test_capacity() {
        use super::{CompilationKind, estimate_cores_for_command};
        let mut config = rch_common::CompilationConfig {
            build_slots: 12,
            test_slots: 4,
            ..Default::default()
        };
        for (kind, command, expected) in [
            (
                CompilationKind::CargoTest,
                "cargo test filter --no-run -- --exact --test-threads=1",
                12,
            ),
            (
                CompilationKind::CargoTest,
                "RUST_TEST_THREADS=1 cargo test --no-run",
                12,
            ),
            (
                CompilationKind::CargoTest,
                "cargo test --no-run -- --jobs=99",
                12,
            ),
            (
                CompilationKind::CargoTest,
                "cargo test --no-run -j3 -- --jobs=99",
                3,
            ),
            (CompilationKind::CargoTest, "cargo test --no-run -j=3", 3),
            (
                CompilationKind::CargoTest,
                "cargo --jobs 5 test --no-run",
                5,
            ),
            (
                CompilationKind::CargoTest,
                "CARGO_BUILD_JOBS=6 cargo test --no-run",
                6,
            ),
            (
                CompilationKind::CargoBench,
                "cargo bench --no-run --jobs=2",
                2,
            ),
            (
                CompilationKind::CargoTest,
                "cargo test filter -- --exact --test-threads=1",
                1,
            ),
        ] {
            assert_eq!(
                estimate_cores_for_command(Some(kind), command, &config),
                expected,
                "{command}"
            );
        }
        config.build_slots = 0;
        assert_eq!(
            estimate_cores_for_command(
                Some(CompilationKind::CargoTest),
                "cargo test --no-run",
                &config
            ),
            1
        );
    }

    #[test]
    fn cargo_profile_boundaries_skip_wrappers_without_losing_the_selected_output_tree() {
        for command in [
            "env -- cargo build --profile release-perf",
            "env -- KEY=value /usr/bin/cargo +nightly build --profile=release-perf",
            "env -u --profile=wrong -- cargo build --profile release-perf",
            "env -C 'directory with spaces' -- cargo build --profile release-perf",
            "/usr/bin/time -f cargo -- cargo build --profile release-perf",
            "/usr/bin/time --format=--profile=wrong -- cargo build --profile release-perf",
            "env -- /usr/bin/time -f '--profile=wrong' -- rustup run nightly cargo build --profile release-perf",
            "rustup run --install nightly cargo build --profile release-perf",
            "nice -n 10 env -- cargo build --profile release-perf",
            "timeout 60 env -- cargo build --profile release-perf",
            "env -- cargo-zigbuild zigbuild --profile release-perf --target aarch64-unknown-linux-gnu",
            "env -- cargo-xwin build --profile release-perf",
        ] {
            assert_eq!(
                cargo_custom_profile_output_dir(command).as_deref(),
                Some("release-perf"),
                "{command}"
            );
        }
    }

    #[test]
    fn cargo_profile_boundaries_ignore_other_option_values_and_program_arguments() {
        for option in [
            "--config",
            "--target",
            "--target-dir",
            "--manifest-path",
            "--package",
            "-p",
            "--exclude",
            "--features",
            "-F",
            "--bin",
            "--example",
            "--test",
            "--bench",
            "--color",
            "--message-format",
            "--jobs",
            "-j",
            "-Z",
            "-C",
            "--lockfile-path",
            "--artifact-dir",
            "--out-dir",
        ] {
            let command =
                format!("env -- cargo build {option} --profile=decoy --profile release-perf");
            assert_eq!(
                cargo_custom_profile_output_dir(&command).as_deref(),
                Some("release-perf"),
                "{command}"
            );
            assert_eq!(
                cargo_custom_profile_output_dir(&format!("cargo build {option} --profile=decoy")),
                None,
                "{option} value is not a profile selector"
            );
        }
        for command in [
            "env -- cargo run -- --profile release-perf",
            "rustup run nightly cargo test -- --profile=release-perf",
            "cargo build --config=--profile=decoy",
            "env -- print-args cargo build --profile release-perf",
            "printf '%s' 'cargo build --profile release-perf'",
        ] {
            assert_eq!(cargo_custom_profile_output_dir(command), None, "{command}");
        }
    }

    #[test]
    fn cargo_profile_boundaries_preserve_literals_and_refuse_pattern_or_path_components() {
        for profile in [
            "dev", "test", "release", "bench", "", ".", "..", "../peer", "a/b", "a*b", "a?b",
            "[ab]", "--", "-bad", "a\\b",
        ] {
            let command = shell_words::join(["cargo", "build", "--profile", profile]);
            assert_eq!(
                cargo_custom_profile_output_dir(&command),
                None,
                "{profile:?}"
            );
        }
        for command in [
            "cargo build --profile",
            "cargo build --profile=",
            "cargo build --profile 'unterminated",
            "cargo build --profile 'release\\-perf'",
        ] {
            assert_eq!(cargo_custom_profile_output_dir(command), None, "{command}");
        }
        assert_eq!(
            cargo_custom_profile_output_dir("cargo build --profile 'release-perf.v2'").as_deref(),
            Some("release-perf.v2")
        );
    }
}
