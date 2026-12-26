//! Remote cargo target-dir resolution / naming / command-rewrite for the hook.
//!
//! This submodule owns the logic that decides *where* a remote cargo build writes
//! its artifacts and *how* the delegated command is reshaped so the worker uses
//! that location, extracted from `hook.rs` per bead
//! `remote_compilation_helper-zcecy.14`:
//!
//! - **`CARGO_TARGET_DIR` forwarding** — [`resolve_forwarded_cargo_target_dir`]
//!   (and its lookup-injected core [`resolve_forwarded_cargo_target_dir_with_lookup`])
//!   decide whether the agent asked for a specific local target dir (via the
//!   environment or the delegated command tokens) so the artifacts can be synced
//!   back there, plus [`cargo_target_env_allowlist`] / [`cargo_target_env_overrides`]
//!   that thread `CARGO_TARGET_DIR` through the worker env.
//! - **Remote target-dir naming** — [`remote_cargo_target_dir_name`] (unique
//!   per-job) and [`remote_cargo_pooled_target_dir_name`] (the stable, cache-warm
//!   pooled name keyed on toolchain/triple/profile/feature-set), with
//!   [`sanitize_cargo_home_token`] producing the path-safe segment they share.
//!   [`target_reuse_disabled`] selects between the two; [`stale_target_reap_idle_hours`]
//!   tunes the abandoned-per-job-dir reaper.
//! - **Command rewriting** — [`rewrite_cargo_target_dir_command_for_remote`] strips
//!   any local `CARGO_TARGET_DIR` / `--target-dir` from the command before remote
//!   execution (so the worker-scoped dir is injected instead), built on the
//!   token-level [`strip_cargo_target_dir_assignments_from_command_tokens`],
//!   [`strip_cargo_target_dir_flags_from_command_tokens`], and
//!   [`extract_cargo_target_dir_from_command_tokens`] helpers.
//!
//! It reaches its support layer from the parent via `use super::*`: `HookReporter`,
//! the `rch_common` types (`CompilationKind`, `WorkerId`, `ToolchainInfo`,
//! `pooled_target_key::*`), the `RCH_DISABLE_TARGET_REUSE_ENV` const, and the
//! parent helpers `parse_command_tokens` / `join_exec_command`. `detect_target_label`
//! is imported directly from the sibling `super::formatting` module.
//!
//! Items consumed by the parent (`run_hook` / `run_exec` call
//! `resolve_forwarded_cargo_target_dir` + `rewrite_cargo_target_dir_command_for_remote`,
//! and `add_cargo_isolation` shares `sanitize_cargo_home_token`) are re-exported
//! into `hook`; the sibling `transfer_orchestration` imports the six dir-naming /
//! env helpers it needs directly from `super::cargo_target_dir`. The remaining
//! `pub(super)` items are reached only by the hook test suite (which imports them
//! into `hook::tests`). Four helpers used solely within this cluster
//! (`env_allowlist_contains`, `cargo_kind_uses_target_dir`,
//! `default_host_target_triple`) stay private.

use super::formatting::detect_target_label;
use super::*;
use std::collections::HashMap;

fn env_allowlist_contains(env_allowlist: &[String], key: &str) -> bool {
    env_allowlist
        .iter()
        .map(|item| item.trim())
        .any(|item| item == key)
}

fn cargo_kind_uses_target_dir(kind: Option<CompilationKind>) -> bool {
    matches!(
        kind,
        Some(
            CompilationKind::CargoBuild
                | CompilationKind::CargoCheck
                | CompilationKind::CargoClippy
                | CompilationKind::CargoDoc
                | CompilationKind::CargoTest
                | CompilationKind::CargoNextest
                | CompilationKind::CargoBench
                // Zigbuild writes into CARGO_TARGET_DIR exactly like a plain
                // build; omitting it here left the forwarded target dir (and
                // its sync-back) disengaged, so cross-built binaries stayed in
                // the worker's default .rch-target and never came home (hfdt
                // aarch64 release leg, 2026-08-06 — same class as the
                // command_uses_cargo_dependency_graph omission).
                | CompilationKind::CargoZigbuild,
        )
    )
}

pub(super) fn resolve_forwarded_cargo_target_dir_with_lookup<F>(
    kind: Option<CompilationKind>,
    invocation_cwd: &Path,
    reporter: &HookReporter,
    mut lookup_env: F,
    command_tokens: Option<&[String]>,
) -> Option<PathBuf>
where
    F: FnMut(&str) -> Option<String>,
{
    if !cargo_kind_uses_target_dir(kind) {
        return None;
    }

    let command_value = command_tokens
        .map(cargo_target_dir_override_from_command_tokens)
        .unwrap_or_default();
    let raw = match command_value {
        CommandEnvironmentValue::Set(value) => {
            reporter.verbose(
                "[RCH] CARGO_TARGET_DIR forwarding detected from delegated command tokens",
            );
            Some(value)
        }
        CommandEnvironmentValue::Unset => None,
        CommandEnvironmentValue::Inherited => lookup_env("CARGO_TARGET_DIR").inspect(|_| {
            reporter.verbose("[RCH] CARGO_TARGET_DIR forwarding detected from environment");
        }),
    };

    let resolved = raw.and_then(|value| {
        if value.is_empty() {
            reporter.verbose("[RCH] CARGO_TARGET_DIR is empty; using default Cargo target dir");
            return None;
        }

        // Whitespace inside a quoted assignment is part of Cargo's path.
        let requested = PathBuf::from(value);
        Some(if requested.is_absolute() {
            requested
        } else {
            invocation_cwd.join(requested)
        })
    });

    let resolved = resolved.unwrap_or_else(|| invocation_cwd.join("target"));

    reporter.verbose(&format!(
        "[RCH] Cargo target sync active; forcing worker CARGO_TARGET_DIR to an isolated remote target and syncing back to {}",
        resolved.display()
    ));
    Some(resolved)
}

pub(super) fn resolve_forwarded_cargo_target_dir(
    kind: Option<CompilationKind>,
    invocation_cwd: &Path,
    reporter: &HookReporter,
    command_tokens: Option<&[String]>,
) -> Option<PathBuf> {
    resolve_forwarded_cargo_target_dir_with_lookup(
        kind,
        invocation_cwd,
        reporter,
        |key| std::env::var(key).ok(),
        command_tokens,
    )
}

pub(super) fn cargo_target_env_allowlist(
    env_allowlist: &[String],
    cargo_target_sync: bool,
) -> Vec<String> {
    let mut effective = env_allowlist.to_vec();
    if cargo_target_sync && !env_allowlist_contains(&effective, "CARGO_TARGET_DIR") {
        effective.push("CARGO_TARGET_DIR".to_string());
    }
    effective
}

pub(super) fn cargo_target_env_overrides(
    local_target_dir: Option<&Path>,
) -> Option<HashMap<String, String>> {
    let local_target_dir = local_target_dir?;
    let mut overrides = HashMap::new();
    overrides.insert(
        "CARGO_TARGET_DIR".to_string(),
        local_target_dir.to_string_lossy().to_string(),
    );
    Some(overrides)
}

/// Reduce an arbitrary token to a path-safe basename component: ASCII
/// alphanumerics, `-` and `_` are kept; everything else collapses to `-`,
/// leading/trailing `-` are trimmed, and an empty result falls back to
/// `"worker"`. Shared by the per-job target dir and isolated CARGO_HOME naming.
pub(crate) fn sanitize_cargo_home_token(token: &str) -> String {
    let safe = token
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .collect::<String>();
    let safe = safe.trim_matches('-');
    if safe.is_empty() {
        "worker".to_string()
    } else {
        safe.to_string()
    }
}

pub(super) fn remote_cargo_target_dir_name(build_id: Option<u64>, worker_id: &WorkerId) -> String {
    static REMOTE_CARGO_TARGET_DIR_SEQUENCE: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0);

    let safe_worker_id = sanitize_cargo_home_token(worker_id.as_str());
    let job_id = build_id
        .map(|id| format!("job-{id}"))
        .unwrap_or_else(|| format!("pid-{}", std::process::id()));
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let sequence =
        REMOTE_CARGO_TARGET_DIR_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    format!(".rch-target-{safe_worker_id}-{job_id}-{timestamp}-{sequence}")
}

/// Whether remote target-dir REUSE is disabled via [`RCH_DISABLE_TARGET_REUSE_ENV`].
/// Any non-empty value other than `0`/`false`/`no`/`off` (case-insensitive) opts out.
pub(super) fn target_reuse_disabled() -> bool {
    target_reuse_disabled_from_value(std::env::var(RCH_DISABLE_TARGET_REUSE_ENV).ok())
}

/// Pure predicate behind [`target_reuse_disabled`] (env value injected so it is
/// unit-testable under `#![forbid(unsafe_code)]`, where `set_var` is unusable).
pub(super) fn target_reuse_disabled_from_value(value: Option<String>) -> bool {
    value
        .map(|v| {
            let v = v.trim().to_ascii_lowercase();
            !v.is_empty() && v != "0" && v != "false" && v != "no" && v != "off"
        })
        .unwrap_or(false)
}

/// The Rust target triple this build will compile for: an explicit `--target`
/// or inline `--config build.target=...` wins, otherwise the host default the
/// binary was built for (`std::env::consts`-derived). This is a pooled-dir cache
/// DIMENSION — a cross-compile must not share a host build's pool.
pub(super) fn target_triple_for_command(command: &str) -> String {
    explicit_target_triple_for_command(command).unwrap_or_else(default_host_target_triple)
}

/// The target pinned by Cargo's own arguments, not arguments after `--`.
/// An explicit `--target` outranks inline `--config build.target=...`; repeated
/// string config overrides are applied left-to-right, as in Cargo. This does
/// not resolve config files, environment defaults, or multi-target arrays.
///
/// GitHub #68: ignoring inline build.target misclassified worker-host proc
/// macros as foreign target output, and also selected the wrong pooled cache.
pub(super) fn explicit_target_triple_for_command(command: &str) -> Option<String> {
    let (tokens, cargo_index) = cargo_command_tokens(command).ok()?;
    let args =
        rch_common::cargo_args::normalize_manifest_options(&tokens[cargo_index + 1..]).ok()?;
    let mut iter = args.iter();
    let mut configured_target = None;
    while let Some(token) = iter.next() {
        if token == "--" {
            break;
        }
        if let Some(value) = token.strip_prefix("--target=") {
            if !value.is_empty() {
                return Some(value.to_string());
            }
        } else if token == "--target" {
            if let Some(value) = iter.next().filter(|value| !value.is_empty()) {
                return Some(value.to_string());
            }
        } else {
            let config = if token == "--config" {
                iter.next().map(String::as_str)
            } else {
                if rch_common::cargo_args::takes_separate_value(token) {
                    iter.next()?;
                }
                token.strip_prefix("--config=")
            };
            if let Some(config) = config
                && let Ok(config) = toml::from_str::<toml::Value>(config)
                && let Some(target) = config.get("build").and_then(|build| build.get("target"))
            {
                configured_target = target
                    .as_str()
                    .filter(|value| !value.is_empty())
                    .map(str::to_string);
            }
        }
    }
    configured_target
}

/// Best-effort host target triple, assembled from compile-time `std::env::consts`.
/// Cargo's own triples are `<arch>-<vendor>-<os>[-<env>]`; we reconstruct the
/// common Linux/macOS/Windows shapes. Only used as a *cache-key dimension* (and to
/// disambiguate pools), so an approximate-but-stable value is acceptable — it just
/// needs to be the SAME across invocations on the same host and DIFFERENT across
/// architectures/OSes.
pub(super) fn default_host_target_triple() -> String {
    let arch = std::env::consts::ARCH; // e.g. "x86_64", "aarch64"
    match std::env::consts::OS {
        "linux" => format!("{arch}-unknown-linux-gnu"),
        "macos" => format!("{arch}-apple-darwin"),
        "windows" => format!("{arch}-pc-windows-msvc"),
        other => format!("{arch}-unknown-{other}"),
    }
}

/// Parse the cargo feature set that affects compiled artifacts from `command`.
/// Captures `--features <list>` / `--features=<list>` (space- or comma-separated),
/// `-F <list>`, `--all-features`, and `--no-default-features`. The result feeds
/// `PooledTargetDimensions` whose key derivation is order- and duplicate-insensitive,
/// so two commands that enable the same feature SET share a pool regardless of
/// flag order. `--all-features`/`--no-default-features` are recorded as sentinel
/// pseudo-features so they partition pools (they change the compiled output).
pub(super) fn feature_set_for_command(command: &str) -> Vec<String> {
    let mut features: Vec<String> = Vec::new();
    let push_list = |list: &str, features: &mut Vec<String>| {
        for f in list
            .split([',', ' '])
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            features.push(f.to_string());
        }
    };

    let tokens: Vec<&str> = command.split_whitespace().collect();
    let mut iter = tokens.iter().peekable();
    while let Some(token) = iter.next() {
        if let Some(value) = token.strip_prefix("--features=") {
            push_list(value, &mut features);
        } else if let Some(value) = token.strip_prefix("-F=") {
            push_list(value, &mut features);
        } else if *token == "--features" || *token == "-F" {
            if let Some(value) = iter.next() {
                push_list(value, &mut features);
            }
        } else if *token == "--all-features" {
            features.push("__rch_all_features".to_string());
        } else if *token == "--no-default-features" {
            features.push("__rch_no_default_features".to_string());
        }
    }
    features
}

/// Derive the STABLE pooled remote target-dir name for a build's cache dimensions,
/// so independent jobs sharing (project, toolchain, triple, profile, feature-set)
/// REUSE the same warm remote incremental cache instead of cold-recompiling into a
/// unique-per-job dir.
///
/// The key (`rch_common::PooledTargetKey`) is a domain-separated 32-char hex over
/// those dimensions; its native layout is `.rch-pool/<key>` but that contains a
/// `/` which `TransferPipeline::with_remote_cargo_target_dir_name` rejects (the
/// name must be a single path segment). So we flatten to one segment that keeps
/// the `.rch-target-` prefix the stale-dir reaper recognizes and adds a `-pool-`
/// marker the reaper's `REAP_GLOBS` matches: `.rch-target-<worker>-pool-<key>`.
///
/// CONCURRENCY: two concurrent jobs with identical dimensions now share one remote
/// target dir. cargo's own `target/.cargo-lock` (an flock) serializes them
/// correctly — this is expected/fine. The 12h-idle reaper won't evict an
/// actively-building dir (fresh mtime), so the immediate eviction race is
/// low-risk. (Fuller active-build pinning — marking a pool dir in-use for the
/// duration of a job — is a follow-up; the idle-based reaper + cargo flock are the
/// safety mechanism today.)
pub(super) fn remote_cargo_pooled_target_dir_name(
    worker_id: &WorkerId,
    normalized_project_root: &Path,
    toolchain: Option<&ToolchainInfo>,
    command: &str,
) -> String {
    let key = pooled_target_key(normalized_project_root, toolchain, command);
    let safe_worker_id = sanitize_cargo_home_token(worker_id.as_str());
    // Flatten `.rch-pool/<key>` to a single, slash-free segment while keeping the
    // reaper-recognized `.rch-target-…-pool-…` shape. The key is lowercase hex and
    // the worker id is sanitized, so the result is filesystem- and reaper-safe.
    format!(".rch-target-{safe_worker_id}-pool-{}", key.as_str())
}

/// The part of the pooled name that is the same on every worker.
pub(super) fn pooled_target_key(
    normalized_project_root: &Path,
    toolchain: Option<&ToolchainInfo>,
    command: &str,
) -> rch_common::pooled_target_key::PooledTargetKey {
    let toolchain_id = toolchain
        .map(ToolchainInfo::rustup_toolchain)
        .unwrap_or_else(|| "unknown".to_string());
    let profile = detect_target_label(command, "").unwrap_or_else(|| "dev".to_string());
    let triple = target_triple_for_command(command);

    let dims = rch_common::pooled_target_key::PooledTargetDimensions::new(
        normalized_project_root.to_string_lossy().to_string(),
        toolchain_id,
        triple,
        profile,
    )
    .with_features(feature_set_for_command(command));

    rch_common::pooled_target_key::PooledTargetKey::derive(&dims)
}

/// Idle threshold (hours) after which an abandoned per-job remote target dir is
/// eligible for reaping. Defaults to 12h: empirically (ts2 disk-fill incident,
/// 2026-05) active per-job dirs are touched within ~2h while abandoned ones sit
/// idle 18h+, so 12h cleanly separates the two with margin. Overridable via
/// `RCH_STALE_TARGET_REAP_HOURS`; floored at 1h so a misconfiguration can never
/// reap a live incremental cache.
pub(super) fn stale_target_reap_idle_hours() -> u32 {
    parse_stale_target_reap_idle_hours(std::env::var("RCH_STALE_TARGET_REAP_HOURS").ok())
}

pub(super) fn parse_stale_target_reap_idle_hours(raw: Option<String>) -> u32 {
    const DEFAULT_IDLE_HOURS: u32 = 12;
    raw.and_then(|v| v.trim().parse::<u32>().ok())
        .map(|hours| hours.max(1))
        .unwrap_or(DEFAULT_IDLE_HOURS)
}

pub(super) fn rewrite_cargo_target_dir_command_for_remote(
    command: &str,
    command_tokens: Option<&[String]>,
    forwarded_cargo_target_dir: Option<&PathBuf>,
    reporter: &HookReporter,
) -> String {
    if forwarded_cargo_target_dir.is_none() {
        return command.to_string();
    }

    let parsed_tokens;
    let tokens = if let Some(tokens) = command_tokens {
        tokens
    } else {
        parsed_tokens = parse_command_tokens(command, reporter);
        let Some(tokens) = parsed_tokens.as_deref() else {
            return command.to_string();
        };
        tokens
    };

    let mut stripped = tokens.to_vec();
    let mut removed_target_dir = false;
    if let Some(without_assignments) =
        strip_cargo_target_dir_assignments_from_command_tokens(&stripped)
    {
        stripped = without_assignments;
        removed_target_dir = true;
    }
    if let Some(without_flags) = strip_cargo_target_dir_flags_from_command_tokens(&stripped) {
        stripped = without_flags;
        removed_target_dir = true;
    }
    if removed_target_dir {
        reporter.verbose(
            "[RCH] removed local Cargo target-dir setting before remote execution; worker-scoped target dir will be injected",
        );
        return join_exec_command(&stripped);
    }

    command.to_string()
}

/// Parse the supported literal command grammar and locate the Cargo executable.
/// Leading assignments are normalized with an explicit `env` token; the returned
/// index refers to this normalized argv, after any supported wrapper prefixes.
pub(super) fn managed_clean_overlay_cargo_tokens(
    command: &str,
) -> anyhow::Result<(Vec<String>, usize)> {
    literal_command_tokens(command, CommandPrefixMode::Cargo)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CommandPrefixMode {
    Cargo,
    ClassifiedCargo,
    Compiler,
    Job,
}

fn literal_command_tokens(
    command: &str,
    mode: CommandPrefixMode,
) -> anyhow::Result<(Vec<String>, usize)> {
    // shell_words preserves literal argv, not shell evaluation. Refuse syntax
    // whose expansion or execution would change when those words are re-quoted.
    let mut quote = None;
    let mut escaped = false;
    for ch in command.chars() {
        if escaped {
            escaped = false;
        } else if ch == '\\' && quote != Some('\'') {
            escaped = true;
        } else if quote == Some(ch) {
            quote = None;
        } else if quote.is_none() && matches!(ch, '\'' | '"') {
            quote = Some(ch);
        } else if quote != Some('\'') && matches!(ch, '$' | '`')
            || quote.is_none()
                && matches!(
                    ch,
                    ';' | '|' | '&' | '<' | '>' | '\n' | '*' | '?' | '[' | '~' | '(' | ')'
                )
        {
            anyhow::bail!("cannot safely bind Cargo build directory across shell evaluation");
        }
    }
    // A shell reads a trailing backslash as a line continuation, so the command
    // it runs is not the argv the tokenizer below would return.
    if escaped || quote.is_some() {
        anyhow::bail!("cannot safely bind Cargo build directory across shell evaluation");
    }
    command_tokens_with_wrappers(command, mode)
}

/// Resolve only a literal command-local Cargo home. The isolated worker home
/// otherwise remains authoritative. Removing its environment or introducing
/// shell evaluation cannot certify a bounded set of cache output roots.
pub(crate) fn cargo_disk_home_override(command: &str) -> anyhow::Result<Option<String>> {
    let (tokens, executable_index) = literal_command_tokens(command, CommandPrefixMode::Cargo)?;
    disk_home_override(&tokens, executable_index)
}

/// Resolve the cache scope of a literal native compiler invocation. Compiler
/// arguments may spell environment options or CARGO_HOME without changing the
/// environment. Shells and other command launchers require their own contract.
pub(crate) fn compiler_disk_home_override(command: &str) -> anyhow::Result<Option<String>> {
    let (tokens, executable_index) = literal_command_tokens(command, CommandPrefixMode::Compiler)?;
    disk_home_override(&tokens, executable_index)
}

/// An explicitly admitted job may invoke a script whose arguments mention
/// Cargo. Resolve the environment presented to that executable, without
/// interpreting its payload as another command or an environment prefix.
/// Nested commands remain the job's responsibility; the isolated worker home
/// and any literal top-level override still belong to the disk monitor.
pub(crate) fn job_disk_home_override(command: &str) -> anyhow::Result<Option<String>> {
    let (tokens, executable_index) = literal_command_tokens(command, CommandPrefixMode::Job)?;
    disk_home_override(&tokens, executable_index)
}

fn disk_home_override(
    tokens: &[String],
    executable_index: usize,
) -> anyhow::Result<Option<String>> {
    match command_prefix_environment(tokens, executable_index, "CARGO_HOME")?.value {
        CommandEnvironmentValue::Inherited => Ok(None),
        CommandEnvironmentValue::Unset => {
            anyhow::bail!("command removes the supervised Cargo home")
        }
        CommandEnvironmentValue::Set(value) => {
            anyhow::ensure!(
                Path::new(&value).is_absolute(),
                "disk supervision requires an absolute literal CARGO_HOME"
            );
            Ok(Some(value))
        }
    }
}

#[derive(Default)]
enum CommandEnvironmentValue {
    #[default]
    Inherited,
    Unset,
    Set(String),
}

#[derive(Default)]
struct CommandPrefixEnvironment {
    value: CommandEnvironmentValue,
    assignment_indices: Vec<usize>,
    final_assignment_end: Option<usize>,
}

/// Read environment changes in execution order, sharing the same wrapper and
/// opaque-operand rules for Cargo home supervision and artifact placement.
/// An explicit unset is distinct from absence of a command-local override.
fn command_prefix_environment(
    tokens: &[String],
    executable_index: usize,
    key: &str,
) -> anyhow::Result<CommandPrefixEnvironment> {
    let mut environment = CommandPrefixEnvironment::default();
    let mut index = 0;
    while index < executable_index {
        match Path::new(&tokens[index])
            .file_name()
            .and_then(|name| name.to_str())
        {
            Some("env") => {
                index += 1;
                let mut options = true;
                while index < executable_index {
                    let token = &tokens[index];
                    if super::is_shell_assignment(token) {
                        if let Some((name, value)) = token.split_once('=')
                            && name == key
                        {
                            environment.value = CommandEnvironmentValue::Set(value.to_owned());
                            environment.assignment_indices.push(index);
                        }
                        options = false;
                        index += 1;
                    } else if options {
                        match token.as_str() {
                            "--" => {
                                options = false;
                                index += 1;
                            }
                            "-i" | "--ignore-environment" => {
                                environment.value = CommandEnvironmentValue::Unset;
                                index += 1;
                            }
                            "-" => {
                                environment.value = CommandEnvironmentValue::Unset;
                                options = false;
                                index += 1;
                            }
                            "-u" | "--unset" | "-C" | "--chdir" => {
                                let value = tokens
                                    .get(index + 1)
                                    .ok_or_else(|| anyhow::anyhow!("missing env option value"))?;
                                if matches!(token.as_str(), "-u" | "--unset") && value == key {
                                    environment.value = CommandEnvironmentValue::Unset;
                                }
                                index += 2;
                            }
                            value if value.starts_with("--unset=") => {
                                if value.strip_prefix("--unset=") == Some(key) {
                                    environment.value = CommandEnvironmentValue::Unset;
                                }
                                index += 1;
                            }
                            value if value.starts_with('-') && !value.starts_with("--") => {
                                // GNU env accepts short option clusters. A -u
                                // operand consumes the remainder of its word,
                                // so -iuNAME clears the environment then NAME,
                                // while -uiv unsets the variable named "iv".
                                for (offset, flag) in value[1..].char_indices() {
                                    match flag {
                                        'i' => environment.value = CommandEnvironmentValue::Unset,
                                        'v' => {}
                                        'u' => {
                                            let suffix = &value[offset + 2..];
                                            let name = if suffix.is_empty() {
                                                index += 1;
                                                tokens
                                                    .get(index)
                                                    .ok_or_else(|| {
                                                        anyhow::anyhow!("missing env unset operand")
                                                    })?
                                                    .as_str()
                                            } else {
                                                suffix
                                            };
                                            if name == key {
                                                environment.value = CommandEnvironmentValue::Unset;
                                            }
                                            break;
                                        }
                                        _ => {
                                            anyhow::bail!("unsupported env option in Cargo prefix")
                                        }
                                    }
                                }
                                index += 1;
                            }
                            "--debug" => index += 1,
                            value if value.starts_with("--chdir=") => index += 1,
                            _ => break,
                        }
                    } else {
                        break;
                    }
                }
                environment.final_assignment_end = Some(index);
            }
            Some("time") => {
                index += 1;
                while index < executable_index && tokens[index].starts_with('-') {
                    let token = &tokens[index];
                    // Option values remain opaque, even when they spell an
                    // assignment or an environment-clearing option.
                    index += if matches!(token.as_str(), "-f" | "--format" | "-o" | "--output") {
                        2
                    } else {
                        1
                    };
                    if token == "--" {
                        break;
                    }
                }
            }
            Some("rustup") => {
                index += 2; // rustup run, already validated by the shared parser
                if tokens.get(index).is_some_and(|token| token == "--install") {
                    index += 1;
                }
                index += 1; // the toolchain is an opaque option value
            }
            Some(launcher @ ("nice" | "timeout")) => {
                index += 1 + launcher_operands(launcher, &tokens[index + 1..])?;
            }
            Some("sudo") => {
                index += 1;
                while index < executable_index && tokens[index].starts_with('-') {
                    let separator = tokens[index] == "--";
                    index += 1;
                    if separator {
                        break;
                    }
                }
                // sudo itself accepts NAME=value operands before the command;
                // unlike time/nice, these are not executable names.
                while index < executable_index && super::is_shell_assignment(&tokens[index]) {
                    if let Some((name, value)) = tokens[index].split_once('=')
                        && name == key
                    {
                        environment.value = CommandEnvironmentValue::Set(value.to_owned());
                        environment.assignment_indices.push(index);
                    }
                    index += 1;
                }
                environment.final_assignment_end = Some(index);
            }
            _ => anyhow::bail!("unsupported Cargo cache environment prefix"),
        }
    }
    anyhow::ensure!(index == executable_index, "invalid command prefix operands");
    Ok(environment)
}

fn launcher_operands(launcher: &str, words: &[String]) -> anyhow::Result<usize> {
    rch_common::toolchain::launcher_operand_count(launcher, words.iter().map(String::as_str))
        .ok_or_else(|| anyhow::anyhow!("unsupported {launcher} option in Cargo prefix"))
}

/// Tokenize without evaluating shell syntax and skip supported executable
/// prefixes. Shared with target detection so `env --` and wrapper option values
/// are not mistaken for Cargo's argument separator or executable.
fn cargo_command_tokens(command: &str) -> anyhow::Result<(Vec<String>, usize)> {
    command_tokens_with_wrappers(command, CommandPrefixMode::Cargo)
}

fn command_tokens_with_wrappers(
    command: &str,
    mode: CommandPrefixMode,
) -> anyhow::Result<(Vec<String>, usize)> {
    let allow_classified_wrappers = mode == CommandPrefixMode::ClassifiedCargo;
    let mut tokens = shell_words::split(command)?;
    let assignment = super::is_shell_assignment;
    // Quoting an assignment as an entire shell word makes it an executable.
    // An explicit env prefix keeps the same assignment bytes as real argv.
    if tokens.first().is_some_and(|token| assignment(token)) {
        tokens.insert(0, "env".to_string());
    }
    let mut index = 0;
    loop {
        let token = tokens
            .get(index)
            .ok_or_else(|| anyhow::anyhow!("missing Cargo command"))?;
        let executable = Path::new(token).file_name().and_then(|name| name.to_str());
        let wrapper_start = index;
        match executable {
            Some(
                "cargo" | "cargo.exe" | "cargo-zigbuild" | "cargo-zigbuild.exe" | "cargo-xwin"
                | "cargo-xwin.exe",
            ) if mode != CommandPrefixMode::Compiler => break,
            Some("rustc" | "gcc" | "g++" | "cc" | "c++" | "clang" | "clang++")
                if mode == CommandPrefixMode::Compiler =>
            {
                break;
            }
            Some("env") => {
                index += 1;
                while let Some(token) = tokens.get(index) {
                    match token.as_str() {
                        "--" => {
                            index += 1;
                            break;
                        }
                        "-i" | "--ignore-environment" => index += 1,
                        "--debug" if allow_classified_wrappers => index += 1,
                        "-u" | "--unset" | "-C" | "--chdir" => {
                            anyhow::ensure!(
                                tokens.get(index + 1).is_some(),
                                "missing env option value"
                            );
                            index += 2;
                        }
                        value
                            if value.starts_with("--unset=")
                                || value.starts_with("--chdir=")
                                || assignment(value) =>
                        {
                            index += 1
                        }
                        value if value.starts_with('-') && allow_classified_wrappers => {
                            let cargo_index = classified_cargo_suffix(&tokens, wrapper_start)?;
                            return Ok((tokens, cargo_index));
                        }
                        value if value.starts_with('-') => anyhow::bail!(
                            "unsupported env option in managed Cargo command: {value}"
                        ),
                        _ => break,
                    }
                }
                while tokens.get(index).is_some_and(|token| assignment(token)) {
                    index += 1;
                }
            }
            Some("time") => {
                index += 1;
                while let Some(token) = tokens.get(index) {
                    match token.as_str() {
                        "--" => {
                            index += 1;
                            break;
                        }
                        "-p" | "--portability" | "-v" | "--verbose" | "-a" | "--append" | "-q"
                        | "--quiet" => index += 1,
                        "-f" | "--format" | "-o" | "--output" => {
                            anyhow::ensure!(
                                tokens.get(index + 1).is_some(),
                                "missing time option value"
                            );
                            index += 2;
                        }
                        value
                            if value.starts_with("--format=") || value.starts_with("--output=") =>
                        {
                            index += 1
                        }
                        value if value.starts_with('-') && allow_classified_wrappers => {
                            let cargo_index = classified_cargo_suffix(&tokens, wrapper_start)?;
                            return Ok((tokens, cargo_index));
                        }
                        value if value.starts_with('-') => anyhow::bail!(
                            "unsupported time option in managed Cargo command: {value}"
                        ),
                        _ => break,
                    }
                }
            }
            Some("rustup") => {
                anyhow::ensure!(
                    tokens.get(index + 1).is_some_and(|token| token == "run"),
                    "expected rustup run before Cargo"
                );
                index += 2;
                if tokens.get(index).is_some_and(|token| token == "--install") {
                    index += 1;
                }
                anyhow::ensure!(
                    tokens
                        .get(index)
                        .is_some_and(|token| !token.is_empty() && !token.starts_with('-')),
                    "missing rustup toolchain"
                );
                index += 1;
            }
            Some(launcher @ ("nice" | "timeout")) if mode == CommandPrefixMode::Cargo => {
                index += 1 + launcher_operands(launcher, &tokens[index + 1..])?;
            }
            _ if allow_classified_wrappers => {
                let cargo_index = classified_cargo_suffix(&tokens, wrapper_start)?;
                return Ok((tokens, cargo_index));
            }
            _ if mode == CommandPrefixMode::Job => {
                anyhow::ensure!(!token.is_empty(), "missing job executable");
                break;
            }
            _ => anyhow::bail!("unsupported executable prefix in managed Cargo command: {token}"),
        }
    }
    Ok((tokens, index))
}

/// Reuse the classifier's wrapper vocabulary only for an unchanged argv
/// suffix. Execution retains wrapper arguments and the actual executable path.
fn classified_cargo_suffix(tokens: &[String], wrapper_start: usize) -> anyhow::Result<usize> {
    let remaining = join_exec_command(&tokens[wrapper_start..]);
    let normalized = rch_common::patterns::normalize_command(&remaining);
    let suffix = shell_words::split(&normalized)?;
    let start = tokens.len().checked_sub(suffix.len());
    if let Some(start) = start.filter(|&start| start >= wrapper_start)
        && !suffix.is_empty()
        && matches!(
            Path::new(&tokens[start])
                .file_name()
                .and_then(|name| name.to_str()),
            Some(
                "cargo"
                    | "cargo.exe"
                    | "cargo-zigbuild"
                    | "cargo-zigbuild.exe"
                    | "cargo-xwin"
                    | "cargo-xwin.exe"
            )
        )
        && tokens[start + 1..] == suffix[1..]
    {
        return Ok(start);
    }
    anyhow::bail!("cannot locate an unchanged Cargo argv suffix: {remaining}");
}

/// Bind Cargo's intermediate cache to the same managed directory as its
/// artifacts. A final CLI config wins over inherited files, environment and
/// earlier CLI config without intercepting either compiler wrapper.
pub(super) fn managed_clean_overlay_cargo_build_dir(
    command: &str,
    managed_target: &str,
) -> anyhow::Result<String> {
    anyhow::ensure!(
        !managed_target.is_empty() && !managed_target.chars().any(char::is_control),
        "managed Cargo build directory must be a nonempty path without control characters"
    );
    let (mut tokens, cargo_index) = managed_clean_overlay_cargo_tokens(command)?;
    let executable = Path::new(&tokens[cargo_index])
        .file_name()
        .and_then(|name| name.to_str());
    let standalone_xwin = matches!(executable, Some("cargo-xwin" | "cargo-xwin.exe"));
    let standalone_zigbuild = matches!(executable, Some("cargo-zigbuild" | "cargo-zigbuild.exe"));
    anyhow::ensure!(
        standalone_xwin || standalone_zigbuild || matches!(executable, Some("cargo" | "cargo.exe")),
        "managed clean-overlay build directory requires Cargo or an exact supported Cargo plugin"
    );
    let mut index = cargo_index + 1;
    if !standalone_xwin
        && tokens
            .get(index)
            .is_some_and(|token| token.starts_with('+'))
    {
        index += 1;
    }
    // Locate the subcommand without confusing option values for its name.
    while let Some(token) = tokens.get(index) {
        match token.as_str() {
            "--config" | "--color" | "-Z" | "-C" => {
                anyhow::ensure!(
                    tokens.get(index + 1).is_some_and(|value| value != "--"),
                    "missing Cargo global option value"
                );
                index += 2;
            }
            "-v" | "-vv" | "-q" | "--verbose" | "--quiet" | "--locked" | "--offline"
            | "--frozen" => index += 1,
            value
                if value.starts_with("--config=")
                    || value.starts_with("--color=")
                    || value.starts_with("-Z") && value.len() > 2 =>
            {
                index += 1
            }
            value if value.starts_with('-') => {
                anyhow::bail!("unsupported Cargo global option: {value}")
            }
            _ => break,
        }
    }
    let subcommand = tokens
        .get(index)
        .ok_or_else(|| anyhow::anyhow!("missing Cargo subcommand"))?;
    let xwin = standalone_xwin || subcommand == "xwin";
    let zigbuild = standalone_zigbuild || subcommand == "zigbuild";
    let nextest = !standalone_xwin && !standalone_zigbuild && subcommand == "nextest";
    if xwin {
        // Match the exact plugin entry points used by classification and
        // worker admission. Check and Clippy need the same managed cache
        // binding as build, including placement before compiler arguments.
        anyhow::ensure!(
            rch_common::patterns::cargo_xwin_compilation_kind(command).is_some(),
            "managed xwin requires an exact classified build, check, or clippy command"
        );
        if subcommand == "xwin" {
            index += 1;
        }
    } else if zigbuild || nextest {
        let expected = if zigbuild {
            CompilationKind::CargoZigbuild
        } else {
            CompilationKind::CargoNextest
        };
        let classified = rch_common::patterns::classify_command(command);
        anyhow::ensure!(
            classified.is_compilation && classified.kind == Some(expected),
            "managed Cargo plugin requires an exact classified zigbuild build or nextest run"
        );
        if nextest {
            index += 1;
        }
    }
    let subcommand = tokens
        .get(index)
        .ok_or_else(|| anyhow::anyhow!("missing Cargo build subcommand"))?;
    if !xwin && subcommand == "fmt" {
        return Ok(command.to_string());
    }
    let packaging = !xwin && matches!(subcommand.as_str(), "package" | "publish");
    if packaging {
        // Apply the SAME authority check as classification, before inserting
        // any worker configuration. A dry-run token inside an option value,
        // --no-verify, or an unknown flag must never enable real publication.
        anyhow::ensure!(
            rch_common::patterns::is_cargo_package_verification(command),
            "managed packaging requires verified cargo package or explicit cargo publish --dry-run"
        );
    }
    anyhow::ensure!(
        packaging
            || zigbuild
            || matches!(
                subcommand.as_str(),
                "build"
                    | "b"
                    | "check"
                    | "c"
                    | "test"
                    | "t"
                    | "clippy"
                    | "doc"
                    | "d"
                    | "bench"
                    | "run"
                    | "r"
                    | "rustc"
                    | "rustdoc"
                    | "fix"
            ),
        "unsupported Cargo subcommand for managed build directory: {subcommand}"
    );
    let end = tokens[index + 1..]
        .iter()
        .position(|token| token == "--")
        .map_or(tokens.len(), |offset| index + 1 + offset);
    if zigbuild || nextest {
        anyhow::ensure!(
            !tokens[index + 1..end]
                .iter()
                .any(|token| matches!(token.as_str(), "--help" | "-h" | "--version" | "-V")),
            "managed Cargo plugin requires compilation rather than help or version output"
        );
    }
    if nextest {
        // Archive reuse and metadata/remap modes can execute binaries outside
        // this invocation's selected source and managed build directory.
        // They remain available on ordinary routes, but cannot acquire this
        // fresh-source binding merely by carrying the `run` subcommand.
        const REUSE_OPTIONS: &[&str] = &[
            "--archive-file",
            "--archive-format",
            "--extract-to",
            "--extract-overwrite",
            "--persist-extract-tempdir",
            "--cargo-metadata",
            "--workspace-remap",
            "--binaries-metadata",
            "--target-dir-remap",
            "--build-dir-remap",
        ];
        anyhow::ensure!(
            !tokens[index + 1..end].iter().any(|token| {
                REUSE_OPTIONS.contains(
                    &token
                        .split_once('=')
                        .map_or(token.as_str(), |(flag, _)| flag),
                )
            }),
            "managed nextest requires a fresh build without archive reuse or path remapping"
        );
    }
    anyhow::ensure!(
        !tokens[index + 1..end]
            .iter()
            .any(|token| token == "--build-dir" || token.starts_with("--build-dir=")),
        "explicit --build-dir is unsupported for clean-overlay execution"
    );
    let value = format!(
        "build.build-dir={}",
        toml::Value::String(managed_target.to_string())
    );
    tokens.splice(end..end, ["--config".to_string(), value]);
    Ok(join_exec_command(&tokens))
}

/// Bind the owned closure's final artifacts to its granted pool using Cargo's
/// actual CLI option, which takes precedence over environment and configuration.
/// This is applied only to execution after the caller's output policy is saved.
pub(super) fn bind_owned_cargo_target_dir(
    command: &str,
    managed_target: &str,
) -> anyhow::Result<String> {
    anyhow::ensure!(
        Path::new(managed_target).is_absolute()
            && Path::new(managed_target).file_name().is_some()
            && !managed_target.chars().any(char::is_control)
            && !managed_target.contains('\\')
            && !managed_target
                .split('/')
                .any(|part| part == "." || part == ".."),
        "owned Cargo target must be an absolute literal pool path"
    );
    let (mut tokens, cargo_index) = managed_clean_overlay_cargo_tokens(command)?;
    anyhow::ensure!(
        Path::new(&tokens[cargo_index])
            .file_name()
            .is_some_and(|name| name == "cargo" || name == "cargo.exe"),
        "owned target binding requires the Cargo executable"
    );
    let mut index = cargo_index + 1;
    if tokens
        .get(index)
        .is_some_and(|token| token.starts_with('+'))
    {
        index += 1;
    }
    while let Some(token) = tokens.get(index) {
        match token.as_str() {
            "--config" | "--color" | "-Z" => {
                anyhow::ensure!(
                    tokens.get(index + 1).is_some_and(|value| value != "--"),
                    "missing Cargo global option value"
                );
                index += 2;
            }
            "-v" | "-vv" | "-q" | "--verbose" | "--quiet" | "--locked" | "--offline"
            | "--frozen" => index += 1,
            value
                if value.starts_with("--config=")
                    || value.starts_with("--color=")
                    || value.starts_with("-Z") && value.len() > 2 =>
            {
                index += 1
            }
            value if value.starts_with('-') => {
                anyhow::bail!("unsupported owned Cargo global option: {value}")
            }
            _ => break,
        }
    }
    let subcommand = tokens
        .get(index)
        .ok_or_else(|| anyhow::anyhow!("missing Cargo subcommand"))?;
    anyhow::ensure!(
        matches!(
            subcommand.as_str(),
            "build"
                | "b"
                | "check"
                | "c"
                | "test"
                | "t"
                | "clippy"
                | "doc"
                | "d"
                | "bench"
                | "run"
                | "r"
                | "rustc"
                | "rustdoc"
                | "fix"
                | "package"
                | "publish"
        ),
        "unsupported Cargo subcommand for owned target binding: {subcommand}"
    );
    let end = tokens[index + 1..]
        .iter()
        .position(|token| token == "--")
        .map_or(tokens.len(), |offset| index + 1 + offset);
    anyhow::ensure!(
        !tokens[index + 1..end]
            .iter()
            .any(|token| token == "--target-dir" || token.starts_with("--target-dir=")),
        "owned Cargo target binding requires the caller's target selector to be absent"
    );
    tokens.splice(
        end..end,
        ["--target-dir".to_owned(), managed_target.to_owned()],
    );
    Ok(join_exec_command(&tokens))
}

/// Rebind the worker target inside the last caller environment wrapper.
/// An outer exported target can be erased by `env -u`, `env -i`, or sudo.
/// Appending to the last assignment list preserves those wrappers and their
/// other effects, without introducing a wrapper that hides Cargo preparation.
pub(super) fn bind_remote_cargo_target_environment(
    command: &str,
    managed_target: &str,
) -> anyhow::Result<String> {
    // The pipeline validates the worker path. Do not interpret a Windows
    // worker's drive path using the client's native Path::is_absolute rules.
    anyhow::ensure!(
        !managed_target.is_empty() && !managed_target.chars().any(char::is_control),
        "managed Cargo target must be a nonempty literal worker path"
    );
    let (mut tokens, cargo_index) =
        literal_command_tokens(command, CommandPrefixMode::ClassifiedCargo)?;
    let environment = command_prefix_environment(&tokens, cargo_index, "CARGO_TARGET_DIR")?;
    let Some(index) = environment.final_assignment_end else {
        // Plain Cargo and time/nice/rustup wrappers preserve the pipeline's
        // existing outer export. Keep their command bytes unchanged.
        return Ok(command.to_owned());
    };
    tokens.insert(index, format!("CARGO_TARGET_DIR={managed_target}"));
    if shell_words::split(command)?
        .first()
        .is_some_and(|token| super::is_shell_assignment(token))
    {
        // Tokenization adds an env for leading shell assignments. Rendering
        // that synthetic wrapper before a real env would hide Cargo from the
        // existing toolchain/preparer parser. Quote values as assignments.
        let end = 1 + tokens[1..]
            .iter()
            .take_while(|token| super::is_shell_assignment(token))
            .count();
        let assignments = tokens[1..end]
            .iter()
            .map(|token| {
                let (key, value) = token.split_once('=').expect("validated assignment");
                format!("{key}={}", shell_words::quote(value))
            })
            .collect::<Vec<_>>()
            .join(" ");
        return Ok(format!(
            "{assignments} {}",
            join_exec_command(&tokens[end..])
        ));
    }
    Ok(join_exec_command(&tokens))
}

/// Keep the caller's output contract separate from execution-only rewrites.
/// In particular, injected TOML configuration contains shell quotes which the
/// conservative package classifier must not interpret as publication authority.
/// Both live retrieval and the durable recovery recipe use `policy_command`.
pub(super) struct ManagedCargoCommand<'a> {
    original: &'a str,
    rewritten: Option<String>,
}

impl<'a> ManagedCargoCommand<'a> {
    pub(super) fn new(command: &'a str, managed_target: Option<&str>) -> anyhow::Result<Self> {
        let rewritten = managed_target
            .map(|target| managed_clean_overlay_cargo_build_dir(command, target))
            .transpose()?;
        Ok(Self {
            original: command,
            rewritten,
        })
    }

    pub(super) fn policy_command(&self) -> &str {
        self.original
    }

    pub(super) fn execution_command(&self) -> &str {
        self.rewritten.as_deref().unwrap_or(self.original)
    }
}

pub(super) fn bind_build_source_stamp(command: &str, stamp: &str) -> anyhow::Result<String> {
    anyhow::ensure!(
        !stamp.is_empty() && !stamp.chars().any(char::is_control),
        "invalid build-source stamp"
    );
    let (mut tokens, cargo_index) =
        literal_command_tokens(command, CommandPrefixMode::ClassifiedCargo)?;
    let end = tokens
        .iter()
        .enumerate()
        .skip(cargo_index + 1)
        .find_map(|(index, token)| (token == "--").then_some(index))
        .unwrap_or(tokens.len());
    let value = format!(
        "env.RCH_BUILD_SOURCE.value={}",
        toml::Value::String(stamp.to_owned())
    );
    if cargo_plugin_reads_each_config(&tokens, cargo_index) {
        // cargo-nextest, and cargo-zigbuild 0.23.3 with `--target`, deserialize
        // each `--config` as a whole `[env]` entry, so a lone `force=true` has
        // no `value`: nextest exits 96 and zigbuild fails with "did not match
        // any variant of untagged enum EnvConfigValue". Cargo refuses the
        // inline-table form. Bind the value alone and give Cargo's process
        // environment the same stamp, which is all `force` overrides.
        tokens.splice(end..end, ["--config".to_owned(), value]);
        tokens.splice(
            cargo_index..cargo_index,
            ["env".to_owned(), format!("RCH_BUILD_SOURCE={stamp}")],
        );
        return Ok(join_exec_command(&tokens));
    }
    tokens.splice(
        end..end,
        [
            "--config".to_owned(),
            value,
            "--config".to_owned(),
            "env.RCH_BUILD_SOURCE.force=true".to_owned(),
        ],
    );
    Ok(join_exec_command(&tokens))
}

/// The standalone `cargo-zigbuild` executable, or `cargo nextest` / `cargo
/// zigbuild` by the classifier's subcommand rule: skip `+toolchain` and global
/// flags, including the separate value of `--color`, `-Z`, `-C` and `--config`.
fn cargo_plugin_reads_each_config(tokens: &[String], cargo_index: usize) -> bool {
    const CARGO_VALUE_FLAGS: &[&str] = &["--color", "-Z", "-C", "--config"];
    if matches!(
        Path::new(&tokens[cargo_index])
            .file_name()
            .and_then(|name| name.to_str()),
        Some("cargo-zigbuild" | "cargo-zigbuild.exe")
    ) {
        return true;
    }
    let mut rest = tokens.iter().skip(cargo_index + 1);
    while let Some(token) = rest.next() {
        if token.starts_with('+') {
            continue;
        }
        if token.starts_with('-') {
            if !token.contains('=') && CARGO_VALUE_FLAGS.contains(&token.as_str()) {
                rest.next();
            }
            continue;
        }
        return token == "nextest" || token == "zigbuild";
    }
    false
}

/// Bind opt-in preparation to Cargo before a configuration guard hides it
/// inside an opaque shell. Prefix environment controls and the guard still
/// execute before any installed launcher or Cargo code.
pub(super) fn prepare_guarded_worker_cargo(tokens: &mut Vec<String>, cargo_index: usize) {
    let command = join_exec_command(&tokens[cargo_index..]);
    let prepared = rch_common::wrap_command_with_toolchain(&command, None);
    if prepared != command {
        tokens.splice(
            cargo_index..,
            ["/bin/sh".to_owned(), "-c".to_owned(), prepared],
        );
    }
}

/// Refuse unselected worker Cargo configuration immediately before Unix Cargo.
/// The outer command prefixes run first, so the guard sees Cargo's effective
/// environment. This checks ordinary filesystem state, not atomic protection
/// against an adversary changing paths between inspection and execution.
pub(super) fn guard_clean_overlay_cargo_config(
    command: &str,
    selected_repository_root: &str,
) -> anyhow::Result<String> {
    anyhow::ensure!(
        selected_repository_root.starts_with('/')
            && !selected_repository_root.chars().any(char::is_control),
        "selected Cargo configuration root must be an absolute Unix path"
    );
    let (mut tokens, cargo_index) = managed_clean_overlay_cargo_tokens(command)?;
    let guard = r#"rch_config_refuse() {
    printf '%s\n' 'RCH-E413 clean-overlay unselected Cargo configuration' >&2
    exit 113
}
rch_config_directory() {
    [ -d "$1" ] && [ -r "$1" ] && [ -x "$1" ] || rch_config_refuse
    /bin/ls -a "$1" >/dev/null 2>&1 || rch_config_refuse
}
rch_config_absent() {
    for rch_config_name in config config.toml; do
        if [ -e "$1/$rch_config_name" ] || [ -L "$1/$rch_config_name" ]; then
            rch_config_refuse
        fi
    done
}
case "${CARGO_HOME-}" in
    /*) ;;
    *) rch_config_refuse ;;
esac
rch_config_directory "$CARGO_HOME"
rch_config_absent "$CARGO_HOME"
rch_config_current=$(pwd -P) || rch_config_refuse
case "$1" in
    /*) ;;
    *) rch_config_refuse ;;
esac
rch_config_directory "$1"
rch_config_parent=$(CDPATH= cd -P "$1" && pwd -P) || rch_config_refuse
shift
if [ "$rch_config_parent" != / ]; then
    case "$rch_config_current" in
        "$rch_config_parent"|"$rch_config_parent"/*) ;;
        *) rch_config_refuse ;;
    esac
fi
while [ "$rch_config_parent" != / ]; do # ubs:ignore — compares a directory path with filesystem root, not a secret.
    rch_config_parent=${rch_config_parent%/*}
    [ -n "$rch_config_parent" ] || rch_config_parent=/
    rch_config_directory "$rch_config_parent"
    if [ -e "$rch_config_parent/.cargo" ] || [ -L "$rch_config_parent/.cargo" ]; then
        rch_config_directory "$rch_config_parent/.cargo"
        rch_config_absent "$rch_config_parent/.cargo"
    fi
done
exec "$@""#;
    prepare_guarded_worker_cargo(&mut tokens, cargo_index);
    tokens.splice(
        cargo_index..cargo_index,
        [
            "/bin/sh".to_string(),
            "-c".to_string(),
            guard.to_string(),
            "rch-clean-overlay-config".to_string(),
            selected_repository_root.to_string(),
        ],
    );
    Ok(join_exec_command(&tokens))
}

pub(super) fn strip_cargo_target_dir_assignments_from_command_tokens(
    tokens: &[String],
) -> Option<Vec<String>> {
    let environment = cargo_target_dir_prefix_environment(tokens)?;
    if environment.assignment_indices.is_empty() {
        return None;
    }
    let mut stripped = tokens.to_vec();
    for index in environment.assignment_indices.into_iter().rev() {
        stripped.remove(index);
    }
    Some(stripped)
}

fn cargo_target_dir_prefix_environment(tokens: &[String]) -> Option<CommandPrefixEnvironment> {
    let command = shell_words::join(tokens);
    let (normalized, cargo_index) =
        command_tokens_with_wrappers(&command, CommandPrefixMode::ClassifiedCargo).ok()?;
    let added = normalized.len().checked_sub(tokens.len())?;
    if added > 1 || normalized.get(added..)? != tokens {
        return None;
    }
    let mut environment =
        command_prefix_environment(&normalized, cargo_index, "CARGO_TARGET_DIR").ok()?;
    // Prefix parsing uses the normalized argv (possibly with an inserted env),
    // while removal must preserve the caller's exact original wrapper words.
    environment.assignment_indices = environment
        .assignment_indices
        .into_iter()
        .map(|index| index.checked_sub(added))
        .collect::<Option<_>>()?;
    if let Some(index) = environment.final_assignment_end {
        environment.final_assignment_end = Some(index.checked_sub(added)?);
    }
    Some(environment)
}

/// Find the single literal --target-dir option belonging to Cargo. Both
/// extraction and removal use this span, so a wrapper separator or opaque
/// option value cannot make those two operations disagree about the target.
fn cargo_target_dir_flag_span(tokens: &[String]) -> Option<(std::ops::Range<usize>, String)> {
    let command = shell_words::join(tokens);
    let (normalized, cargo_index) =
        command_tokens_with_wrappers(&command, CommandPrefixMode::ClassifiedCargo).ok()?;
    // The shared parser may add `env` for leading assignments. Map its index
    // back to the original argv; never reconstruct or change wrapper arguments.
    let added = normalized.len().checked_sub(tokens.len())?;
    if added > 1 || normalized.get(added..)? != tokens {
        return None;
    }
    let mut index = cargo_index.checked_sub(added)? + 1;
    // Read original spans: normalizing -qvm here would shift the indices used
    // to remove only Cargo's actual --target-dir from the caller's argv.
    let cargo_args_start = index;
    let manifest = rch_common::cargo_args::parse_manifest_selection(&tokens[index..])
        .ok()?
        .manifest;
    let mut selected = None;
    while let Some(token) = tokens.get(index) {
        if token == "--" {
            break;
        }
        if let Some(manifest) = &manifest
            && index == cargo_args_start + manifest.option_index
        {
            index = cargo_args_start + manifest.value_index + 1;
            continue;
        }
        let (end, value) = if token == "--target-dir" {
            let value = tokens.get(index + 1)?;
            if value.starts_with('-') {
                return None;
            }
            (index + 2, Some(value.as_str()))
        } else if let Some(value) = token.strip_prefix("--target-dir=") {
            (index + 1, Some(value))
        } else {
            // A value can itself spell --target-dir or --. It remains an
            // opaque value, not an option to extract/remove or a separator.
            let takes_value = rch_common::cargo_args::takes_separate_value(token);
            if takes_value {
                tokens.get(index + 1)?;
            }
            (index + if takes_value { 2 } else { 1 }, None)
        };
        if let Some(value) = value {
            if selected.is_some() || value.is_empty() || value.chars().any(char::is_control) {
                // Do not turn an invalid or ambiguous invocation into a valid
                // build by deleting its diagnostics-producing arguments.
                return None;
            }
            selected = Some((index..end, value.to_string()));
        }
        index = end;
    }
    selected
}

pub(super) fn strip_cargo_target_dir_flags_from_command_tokens(
    tokens: &[String],
) -> Option<Vec<String>> {
    let (span, _) = cargo_target_dir_flag_span(tokens)?;
    let mut stripped = tokens.to_vec();
    stripped.drain(span);
    Some(stripped)
}

#[cfg(test)]
pub(super) fn extract_cargo_target_dir_from_command_tokens(tokens: &[String]) -> Option<String> {
    match cargo_target_dir_override_from_command_tokens(tokens) {
        CommandEnvironmentValue::Set(value) => Some(value),
        CommandEnvironmentValue::Inherited | CommandEnvironmentValue::Unset => None,
    }
}

fn cargo_target_dir_override_from_command_tokens(tokens: &[String]) -> CommandEnvironmentValue {
    // Cargo's explicit option wins over inline and inherited environment.
    // Resolve it before scanning assignment prefixes, not afterward.
    if let Some((_, value)) = cargo_target_dir_flag_span(tokens) {
        return CommandEnvironmentValue::Set(value);
    }
    cargo_target_dir_prefix_environment(tokens)
        .map(|environment| environment.value)
        .unwrap_or_default()
}

#[cfg(test)]
mod managed_build_dir_tests {
    use super::{
        bind_owned_cargo_target_dir, managed_clean_overlay_cargo_build_dir,
        managed_clean_overlay_cargo_tokens,
    };

    #[test]
    fn cargo_disk_cache_scope_preserves_literal_home_and_supported_prefixes() {
        for command in [
            "cargo check",
            "RUSTFLAGS='-C debuginfo=0' cargo build",
            "env -- CARGO_INCREMENTAL=1 rustup run nightly cargo check",
            "time -p cargo test -- --nocapture",
            "time -f CARGO_HOME=/format cargo check",
            "time -f '-i' cargo check",
            "timeout -s CARGO_HOME=/signal 300 cargo test",
            "nice -n 5 env -- cargo check",
            "env -C CARGO_HOME=/cwd cargo check",
            "rustup run CARGO_HOME=/toolchain cargo check",
        ] {
            assert_eq!(
                super::cargo_disk_home_override(command).unwrap(),
                None,
                "{command}"
            );
        }
        for (command, home) in [
            ("CARGO_HOME=/worker/cache cargo check", "/worker/cache"),
            (
                "env -- CARGO_HOME='/worker/cache with spaces' cargo check",
                "/worker/cache with spaces",
            ),
            (
                "env -i CARGO_HOME=/worker/cache cargo check",
                "/worker/cache",
            ),
            (
                "env -u CARGO_HOME CARGO_HOME=/worker/cache cargo check",
                "/worker/cache",
            ),
            (
                "rustup run nightly env CARGO_HOME=/worker/cache cargo check",
                "/worker/cache",
            ),
        ] {
            assert_eq!(
                super::cargo_disk_home_override(command).unwrap().as_deref(),
                Some(home),
                "{command}"
            );
        }
    }

    #[test]
    fn cargo_disk_cache_scope_rejects_unset_relative_and_opaque_homes() {
        for command in [
            "CARGO_HOME=relative cargo check",
            "CARGO_HOME= cargo check",
            "CARGO_HOME=$HOME/cache cargo check",
            "env -i cargo check",
            "env -u CARGO_HOME cargo check",
            "env --unset=CARGO_HOME cargo check",
            "env -uCARGO_HOME cargo check",
            "env -u CARGO_HOME time -f CARGO_HOME=/format cargo check",
            "env -u CARGO_HOME rustup run CARGO_HOME=/toolchain cargo check",
            "env -S 'CARGO_HOME=/worker/cache OTHER=1' cargo check",
            "sh -c 'CARGO_HOME=/worker/cache cargo check'",
            "CARGO_HOME=/worker/cache cargo check; cargo build",
        ] {
            assert!(
                super::cargo_disk_home_override(command).is_err(),
                "{command}"
            );
        }
    }

    #[test]
    fn compiler_disk_cache_scope_separates_arguments_from_environment() {
        for (command, home) in [
            ("gcc -S cargo_bridge.c", None),
            ("/usr/bin/gcc -S cargo_bridge.c", None),
            ("cc -S cargo_bridge.c", None),
            ("c++ -S cargo_bridge.cpp", None),
            ("gcc -c 'cargo bridge.c' -DCARGO_HOME=relative", None),
            (
                "rustc -C link-arg=CARGO_HOME=relative cargo_bridge.rs",
                None,
            ),
            ("time -f CARGO_HOME=/format gcc -S cargo_bridge.c", None),
            ("time -f '-i' gcc -S cargo_bridge.c", None),
            (
                "CARGO_HOME='/worker/cache with spaces' gcc -S cargo_bridge.c",
                Some("/worker/cache with spaces"),
            ),
            (
                "env -u CARGO_HOME CARGO_HOME='/worker/cache with spaces' gcc -S cargo_bridge.c",
                Some("/worker/cache with spaces"),
            ),
            (
                "env -i CARGO_HOME=/worker/cache clang -DCARGO_HOME=payload -S cargo_bridge.c",
                Some("/worker/cache"),
            ),
        ] {
            assert_eq!(
                super::compiler_disk_home_override(command)
                    .unwrap()
                    .as_deref(),
                home,
                "{command}"
            );
        }
        for command in [
            "env -i gcc -S cargo_bridge.c",
            "env -u CARGO_HOME gcc -S cargo_bridge.c",
            "env --unset=CARGO_HOME clang -S cargo_bridge.c",
            "env CARGO_HOME=/one env -i gcc cargo_bridge.c",
            "CARGO_HOME=relative gcc -S cargo_bridge.c",
            "CARGO_HOME=$HOME/cache rustc cargo_bridge.rs",
            "env -S 'CARGO_HOME=/worker/cache gcc -S cargo_bridge.c'",
            "gcc -S cargo_bridge.c; CARGO_HOME=relative cargo check",
            "timeout 10 env CARGO_HOME=/untracked gcc -S cargo_bridge.c",
            "sh -c 'env -u CARGO_HOME gcc -S cargo_bridge.c'",
            "nix develop -c env CARGO_HOME=/untracked cargo check",
            "timeout 10 gcc -S cargo_bridge.c",
            "sh -c 'gcc -S cargo_bridge.c'",
            "cargo check",
        ] {
            assert!(
                super::compiler_disk_home_override(command).is_err(),
                "{command}"
            );
        }
    }

    #[test]
    fn job_disk_cache_scope_treats_script_arguments_as_data() {
        for command in [
            "bash scripts/gate_of_record_job.sh /stage cargo_test_05 cargo -j 2 test -p mtdt-page --test movement_headings",
            "bash scripts/cargo_gate.sh /stage row",
            "./cargo-gate.sh row",
            "bash scripts/gate.sh cargo -i --ignore-environment -S --split-string=CARGO_HOME=relative CARGO_HOME=relative",
            "time -f CARGO_HOME=/format bash scripts/gate.sh cargo",
            "env -C CARGO_HOME=/cwd bash scripts/gate.sh cargo",
            "rustup run CARGO_HOME=/toolchain bash scripts/gate.sh cargo",
            "sh -c 'cargo test -- --nocapture'",
        ] {
            assert_eq!(
                super::job_disk_home_override(command).unwrap(),
                None,
                "{command}"
            );
            assert!(
                super::cargo_disk_home_override(command).is_err(),
                "arbitrary scripts still require explicit job admission: {command}"
            );
        }
    }

    #[test]
    fn job_disk_cache_scope_preserves_literal_top_level_homes() {
        for (command, home) in [
            (
                "CARGO_HOME='/worker/cache with spaces' bash scripts/gate.sh cargo",
                "/worker/cache with spaces",
            ),
            (
                "env -- CARGO_HOME=/worker/cache bash scripts/gate.sh cargo",
                "/worker/cache",
            ),
            (
                "env -i CARGO_HOME=/worker/cache bash scripts/gate.sh cargo",
                "/worker/cache",
            ),
            (
                "env -u CARGO_HOME CARGO_HOME=/worker/cache bash scripts/gate.sh cargo",
                "/worker/cache",
            ),
            (
                "rustup run nightly env CARGO_HOME=/worker/cache bash scripts/gate.sh cargo",
                "/worker/cache",
            ),
            (
                "time -f CARGO_HOME=/format env CARGO_HOME=/worker/cache bash scripts/gate.sh cargo",
                "/worker/cache",
            ),
        ] {
            assert_eq!(
                super::job_disk_home_override(command).unwrap().as_deref(),
                Some(home),
                "{command}"
            );
        }

        // `--job` can also name Cargo itself. Its home contract is unchanged.
        for command in [
            "cargo check",
            "env -- CARGO_INCREMENTAL=1 rustup run nightly cargo test",
            "CARGO_HOME='/worker/cache with spaces' cargo check",
            "env -i CARGO_HOME=/worker/cache cargo check",
        ] {
            assert_eq!(
                super::job_disk_home_override(command).unwrap(),
                super::cargo_disk_home_override(command).unwrap(),
                "{command}"
            );
        }
    }

    #[test]
    fn job_disk_cache_scope_rejects_unbounded_top_level_homes() {
        for command in [
            "CARGO_HOME=relative bash scripts/gate.sh cargo",
            "CARGO_HOME= bash scripts/gate.sh cargo",
            "CARGO_HOME=$HOME/cache bash scripts/gate.sh cargo",
            "env -i bash scripts/gate.sh cargo",
            "env -u CARGO_HOME bash scripts/gate.sh cargo CARGO_HOME=/payload",
            "env --unset=CARGO_HOME bash scripts/gate.sh cargo",
            "env -uCARGO_HOME bash scripts/gate.sh cargo",
            "env -u CARGO_HOME time -f CARGO_HOME=/format bash scripts/gate.sh cargo",
            "env -S 'CARGO_HOME=/worker/cache OTHER=1' bash scripts/gate.sh cargo",
            "bash scripts/gate.sh cargo; cargo build",
            "env -u CARGO_HOME cargo check",
            "CARGO_HOME=relative cargo check",
        ] {
            assert!(super::job_disk_home_override(command).is_err(), "{command}");
        }
    }

    #[test]
    fn owned_target_binding_preserves_wrappers_and_passthrough() {
        let target = "/worker/pools/target with ' quotes";
        for argv in [
            vec![
                "cargo",
                "build",
                "--config",
                "build.target-dir=\"/unselected\"",
            ],
            vec![
                "env",
                "--",
                "CARGO_TARGET_DIR=/unselected",
                "cargo",
                "+nightly",
                "test",
                "--",
                "--target-dir=/test-payload",
            ],
            vec![
                "time",
                "-f",
                "literal --target-dir",
                "cargo",
                "--color",
                "never",
                "clippy",
                "--",
                "-D",
                "warnings",
            ],
            vec![
                "rustup",
                "run",
                "nightly",
                "cargo",
                "check",
                "--all-targets",
            ],
        ] {
            let command = shell_words::join(&argv);
            let managed = managed_clean_overlay_cargo_build_dir(&command, target).unwrap();
            let mut expected = shell_words::split(&managed).unwrap();
            let (_, cargo_index) = managed_clean_overlay_cargo_tokens(&managed).unwrap();
            let separator = expected[cargo_index + 1..]
                .iter()
                .position(|token| token == "--")
                .map_or(expected.len(), |offset| cargo_index + 1 + offset);
            expected.splice(
                separator..separator,
                ["--target-dir".to_owned(), target.to_owned()],
            );
            let bound = bind_owned_cargo_target_dir(&managed, target).unwrap();
            assert_eq!(shell_words::split(&bound).unwrap(), expected, "{command}");
        }
    }

    #[test]
    fn owned_target_binding_refuses_unsupported_or_duplicate_output_authority() {
        for command in [
            "cargo fmt",
            "cargo clean",
            "cargo build --target-dir /unselected",
            "cargo build --target-dir=/unselected",
            "cargo -C /elsewhere build",
            "cargo-xwin build",
            "cargo build; echo changed",
        ] {
            assert!(
                bind_owned_cargo_target_dir(command, "/worker/pool").is_err(),
                "{command}"
            );
        }
        for target in ["relative", "/", "/worker/../pool", "/worker/pool\nother"] {
            assert!(
                bind_owned_cargo_target_dir("cargo build", target).is_err(),
                "{target:?}"
            );
        }
    }

    /// Real Cargo verifies the extracted archive, not merely the working tree.
    /// The transfer below is local rsync fed by the production artifact policy;
    /// it does not stand in for daemon admission, SSH or source-lease qualification.
    #[cfg(target_os = "linux")]
    #[test]
    fn managed_packaging_real_cargo_verifies_archive_and_returns_identical_bytes() {
        use super::super::artifact_patterns::get_custom_target_artifact_patterns;
        use std::fs;
        use std::io::{Read as _, Write as _};
        use std::path::{Path, PathBuf};
        use std::process::{Command, Stdio};

        fn files(root: &Path, directory: &Path, paths: &mut Vec<PathBuf>) {
            for entry in fs::read_dir(directory).unwrap() {
                let entry = entry.unwrap();
                let kind = entry.file_type().unwrap();
                assert!(
                    !kind.is_symlink(),
                    "unexpected fixture symlink: {:?}",
                    entry.path()
                );
                if kind.is_dir() {
                    files(root, &entry.path(), paths);
                } else if kind.is_file() {
                    paths.push(entry.path().strip_prefix(root).unwrap().to_path_buf());
                }
            }
        }

        let container = tempfile::Builder::new()
            .prefix("rch-managed-package-src-")
            .tempdir_in("/tmp")
            .unwrap()
            .keep();
        let root = container.join("pkg");
        fs::create_dir(&root).unwrap();
        let storage = tempfile::Builder::new()
            .prefix("rch-managed-package-storage-")
            .tempdir()
            .unwrap()
            .keep();
        eprintln!(
            "managed packaging fixture retained at {} (storage at {})",
            root.display(),
            storage.display()
        );
        for directory in ["src", ".cargo", "bin"] {
            fs::create_dir(root.join(directory)).unwrap();
        }
        for directory in ["cargo-home", "logs", "returned"] {
            fs::create_dir(storage.join(directory)).unwrap();
        }
        // Explicit inclusion keeps the toolchain symlink, logs and managed
        // caches out of the package, and makes the negative source meaningful.
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='managed_package_fixture'\nversion='0.1.0'\nedition='2021'\n\
             include=['Cargo.toml', 'build.rs', 'src/**', 'packaged.txt']\n[workspace]\n",
        )
        .unwrap();
        fs::write(root.join("packaged.txt"), "archive-owned input\n").unwrap();
        fs::write(root.join("worktree-only.txt"), "excluded input\n").unwrap();
        let source = b"pub const MESSAGE: &str = include_str!(\"../packaged.txt\");\n";
        fs::write(root.join("src/lib.rs"), source).unwrap();
        fs::write(
            root.join("build.rs"),
            r#"fn main() {
    let origin = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    std::fs::write(out.join("rch-package-origin"), origin).unwrap();
}
"#,
        )
        .unwrap();
        let outside_file = storage.join("outside-file-config");
        let outside_env = storage.join("outside-environment");
        fs::write(
            root.join(".cargo/config.toml"),
            format!(
                "[build]\nbuild-dir={}\n",
                toml::Value::String(outside_file.to_str().unwrap().to_owned())
            ),
        )
        .unwrap();

        // Follow the same test-only real-Cargo resolution as the other native
        // managed-build-dir fixtures. Never intercept or replace a real compiler.
        let mut cargo = PathBuf::from(env!("CARGO"));
        if fs::metadata(&cargo).unwrap().len() <= 8 * 1024
            && fs::read_to_string(&cargo)
                .unwrap()
                .lines()
                .any(|line| line.starts_with("# rch-toolchain-wrap-version:"))
        {
            cargo.set_file_name("cargo-rch-real");
        }
        let mut magic = [0; 4];
        fs::File::open(&cargo)
            .unwrap()
            .read_exact(&mut magic)
            .unwrap();
        assert_eq!(&magic, b"\x7fELF", "fixture requires real Cargo");
        let cargo_bin = cargo.parent().unwrap();
        std::os::unix::fs::symlink(&cargo, root.join("bin/cargo")).unwrap();
        let path = std::env::join_paths([
            root.join("bin"),
            cargo_bin.to_path_buf(),
            PathBuf::from("/usr/bin"),
            PathBuf::from("/bin"),
        ])
        .unwrap();
        let run = |name: &str, command: &str, pool: &Path| {
            let plan =
                super::ManagedCargoCommand::new(command, Some(pool.to_str().unwrap())).unwrap();
            let stamped =
                super::bind_build_source_stamp(plan.execution_command(), &"a".repeat(40)).unwrap();
            let guarded =
                super::guard_clean_overlay_cargo_config(&stamped, root.to_str().unwrap()).unwrap();
            // Fixed, fixture-owned commands only. timeout also bounds compiler
            // descendants; no test relies on an indefinitely running child.
            let output = Command::new("/usr/bin/timeout") // ubs:ignore — native Cargo regression in an owned temporary project.
                .args(["--kill-after=5", "120", "sh", "-c", &guarded])
                .current_dir(&root)
                .env_clear()
                .env("PATH", &path)
                .env("HOME", &root)
                .env("CARGO_HOME", storage.join("cargo-home"))
                .env("CARGO_TARGET_DIR", pool)
                .env("CARGO_BUILD_BUILD_DIR", &outside_env)
                .env("RUSTC", cargo_bin.join("rustc"))
                .env("RUSTUP_AUTO_INSTALL", "0")
                .env("RCH_CARGO_WRAPPER_BYPASS", "1")
                .env("RCH_CARGO_WRAPPER_ORIGIN", "rch")
                .env("LC_ALL", "C")
                .output()
                .expect("GNU timeout and the fixture's native Cargo must be available");
            fs::write(storage.join(format!("logs/{name}.stdout")), &output.stdout).unwrap();
            fs::write(storage.join(format!("logs/{name}.stderr")), &output.stderr).unwrap();
            output
        };

        let command = "cargo package --offline --allow-dirty --no-metadata -j1";
        let pool = storage.join("managed pool");
        let packaged = run("package", command, &pool);
        assert!(packaged.status.success(), "{packaged:?}");
        let mut inventory = Vec::new();
        files(&pool, &pool, &mut inventory);
        let extracted = pool.join("package/managed_package_fixture-0.1.0");
        assert!(
            inventory.iter().any(|relative| {
                relative
                    .file_name()
                    .is_some_and(|name| name == "rch-package-origin")
                    && fs::read_to_string(pool.join(relative)).unwrap()
                        == extracted.to_str().unwrap()
            }),
            "verification must execute the build script from the extracted archive"
        );

        let plan = super::ManagedCargoCommand::new(command, Some(pool.to_str().unwrap())).unwrap();
        let patterns = get_custom_target_artifact_patterns(
            Some(rch_common::CompilationKind::CargoBuild),
            Some(plan.policy_command()),
        );
        let returned_dir = storage.join("returned");
        let pipeline = crate::transfer::TransferPipeline::new(
            returned_dir.clone(),
            "native-package".into(),
            "fixture".into(),
            rch_common::TransferConfig::default(),
        );
        let (selected, _) = pipeline
            .partition_staged_artifact_paths(&inventory, &patterns)
            .unwrap();
        let archive = PathBuf::from("package/managed_package_fixture-0.1.0.crate");
        // Cargo can retain its identical archive staging copy. The production
        // policy deliberately retrieves tmp-crate archives for dry-run publish;
        // keep that contract while rejecting every unrelated selected file.
        let temporary_archive =
            PathBuf::from("package/tmp-crate/managed_package_fixture-0.1.0.crate");
        let mut expected = vec![archive.clone()];
        if pool.join(&temporary_archive).is_file() {
            assert_eq!(
                fs::read(pool.join(&temporary_archive)).unwrap(),
                fs::read(pool.join(&archive)).unwrap(),
                "Cargo's staging archive must be byte-identical to its final archive"
            );
            expected.push(temporary_archive.clone());
        }
        expected.sort();
        let mut selected_set = selected.clone();
        selected_set.sort();
        assert_eq!(selected_set, expected);
        let mut rsync = Command::new("/usr/bin/timeout") // ubs:ignore — copies only production-selected fixture archives, locally.
            .args([
                "--kill-after=5",
                "60",
                "rsync",
                "-a",
                "--from0",
                "--files-from=-",
                "--",
            ])
            .arg(format!("{}/", pool.display()))
            .arg(format!("{}/", returned_dir.display()))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("rsync must be available for the native retrieval fixture");
        {
            let mut input = rsync.stdin.take().unwrap();
            for relative in &selected {
                input
                    .write_all(relative.as_os_str().as_encoded_bytes())
                    .unwrap();
                input.write_all(&[0]).unwrap();
            }
        }
        let transferred = rsync.wait_with_output().unwrap();
        assert!(transferred.status.success(), "{transferred:?}");
        for relative in &selected {
            let original = fs::read(pool.join(relative)).unwrap();
            let returned = fs::read(returned_dir.join(relative)).unwrap();
            assert_eq!(
                blake3::hash(&returned),
                blake3::hash(&original),
                "returned archive bytes differ for {relative:?}"
            );
        }
        let original = fs::read(pool.join(&archive)).unwrap();
        let returned = fs::read(returned_dir.join(&archive)).unwrap();
        assert_eq!(blake3::hash(&returned), blake3::hash(&original));
        let mut members = tar::Archive::new(flate2::read::GzDecoder::new(returned.as_slice()));
        let mut saw_source = false;
        for entry in members.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().into_owned();
            assert!(!path.ends_with("worktree-only.txt"));
            if path.ends_with("src/lib.rs") {
                let mut bytes = Vec::new();
                entry.read_to_end(&mut bytes).unwrap();
                assert_eq!(bytes.as_slice(), &source[..]);
                saw_source = true;
            }
        }
        assert!(saw_source);
        assert!(!outside_file.exists() && !outside_env.exists());

        // The worktree remains buildable, but the archive deliberately omits
        // the required input. Verification must fail, not silently build the
        // working tree or reuse artifacts from the earlier verified package.
        let failing_source = b"pub const MESSAGE: &str = include_str!(\"../worktree-only.txt\");\n";
        fs::write(root.join("src/lib.rs"), failing_source).unwrap();
        let check = run(
            "worktree",
            "cargo check --offline -j1",
            &storage.join("check pool"),
        );
        assert!(check.status.success(), "{check:?}");
        let failed_pool = storage.join("failed package pool");
        let failed = run("package-missing-input", command, &failed_pool);
        assert_eq!(failed.status.code(), Some(101), "{failed:?}");
        assert!(String::from_utf8_lossy(&failed.stderr).contains("worktree-only.txt"));
        // Cargo promotes the staged archive only after verification succeeds.
        // The failed package must retain the new source in staging without
        // presenting it as a successfully verified final archive.
        assert!(
            failed_pool.join(&temporary_archive).is_file(),
            "verification failure must occur after staging the archive"
        );
        assert!(
            !failed_pool.join(&archive).exists(),
            "failed verification must not promote a final archive"
        );
        let failed_archive = fs::read(failed_pool.join(&temporary_archive)).unwrap();
        assert_ne!(
            failed_archive, original,
            "failed package must use the new source"
        );
        let mut members =
            tar::Archive::new(flate2::read::GzDecoder::new(failed_archive.as_slice()));
        let mut saw_failing_source = false;
        let mut saw_packaged_input = false;
        for entry in members.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().into_owned();
            assert!(!path.ends_with("worktree-only.txt"));
            if path == Path::new("managed_package_fixture-0.1.0/src/lib.rs") {
                let mut bytes = Vec::new();
                entry.read_to_end(&mut bytes).unwrap();
                assert_eq!(bytes.as_slice(), &failing_source[..]);
                saw_failing_source = true;
            } else if path == Path::new("managed_package_fixture-0.1.0/packaged.txt") {
                let mut bytes = Vec::new();
                entry.read_to_end(&mut bytes).unwrap();
                assert_eq!(bytes, b"archive-owned input\n");
                saw_packaged_input = true;
            }
        }
        assert!(saw_failing_source && saw_packaged_input);
        let mut failed_inventory = Vec::new();
        files(&failed_pool, &failed_pool, &mut failed_inventory);
        let failed_extracted = failed_pool.join("package/managed_package_fixture-0.1.0");
        assert!(
            failed_inventory.iter().any(|relative| {
                relative
                    .file_name()
                    .is_some_and(|name| name == "rch-package-origin")
                    && fs::read_to_string(failed_pool.join(relative)).unwrap()
                        == failed_extracted.to_str().unwrap()
            }),
            "failed verification must execute the build script from the extracted archive"
        );
        assert_eq!(
            fs::read(root.join("worktree-only.txt")).unwrap(),
            b"excluded input\n"
        );
        assert!(!outside_file.exists() && !outside_env.exists());

        // Planted unselected physical ancestor config is refused before Cargo starts.
        fs::create_dir(container.join(".cargo")).unwrap();
        fs::write(container.join(".cargo/config.toml"), "[build]\njobs=1\n").unwrap();
        let ancestor_pool = storage.join("ancestor pool");
        let refused = run(
            "unselected-ancestor",
            "cargo check --offline -j1",
            &ancestor_pool,
        );
        assert_eq!(refused.status.code(), Some(113), "{refused:?}");
        assert_eq!(
            refused.stderr,
            b"RCH-E413 clean-overlay unselected Cargo configuration\n"
        );
        assert!(!ancestor_pool.exists());
    }

    #[test]
    fn managed_packaging_preserves_the_classified_command_and_binds_the_cache() {
        use rch_common::patterns::{classify_command, is_cargo_package_verification};

        let target = "/worker/cache with 'single' and \"double\" quotes";
        for command in [
            "cargo package --offline -j1",
            "cargo publish --dry-run --locked -j1",
            "cargo publish -n --workspace -p demo",
            "cargo +nightly package --locked",
            "cargo --offline publish --dry-run",
            "env CARGO_HOME=/tmp/cargo cargo publish --dry-run",
        ] {
            assert!(is_cargo_package_verification(command), "{command}");
            assert_eq!(
                classify_command(command).kind,
                Some(rch_common::CompilationKind::CargoBuild),
                "{command}"
            );
            let plan = super::ManagedCargoCommand::new(command, Some(target)).unwrap();
            assert_eq!(plan.policy_command(), command);
            let original = shell_words::split(command).unwrap();
            let rewritten = shell_words::split(plan.execution_command()).unwrap();
            assert_eq!(&rewritten[..original.len()], original.as_slice());
            assert_eq!(rewritten.len(), original.len() + 2);
            assert_eq!(rewritten[original.len()], "--config");
            let config: toml::Value = toml::from_str(&rewritten[original.len() + 1]).unwrap();
            assert_eq!(config["build"]["build-dir"].as_str(), Some(target));
        }
    }

    #[test]
    fn managed_packaging_never_promotes_publication_or_a_dry_run_option_value() {
        for command in [
            "cargo publish",
            "cargo publish --no-verify --dry-run",
            "cargo package --no-verify",
            "cargo package --list",
            "cargo publish --help --dry-run",
            "cargo publish --token --dry-run",
            "cargo publish --token=--dry-run",
            "cargo publish --registry=-n",
            "cargo publish --config=--dry-run",
            "cargo publish --manifest-path --dry-run",
            "cargo publish --unknown --dry-run",
            "cargo publish -- --dry-run",
            "cargo publish --dry-run=false",
            "cargo publish --dry-run --build-dir /unmanaged",
            "cargo publish --dry-run; cargo publish",
            "cargo publish '$MODE'",
            "cargo package --config 'build.jobs=1'",
        ] {
            assert!(
                super::ManagedCargoCommand::new(command, Some("/worker/target")).is_err(),
                "{command}"
            );
        }
    }

    #[test]
    fn managed_packaging_keeps_archive_only_delivery_through_all_execution_rewrites() {
        use super::super::artifact_patterns::{
            expected_output_glob_list, get_custom_target_artifact_patterns,
            get_project_artifact_patterns, sync_back_verified_zero_package_archives,
        };
        use std::collections::BTreeSet;
        use std::path::PathBuf;

        let kind = Some(rch_common::CompilationKind::CargoBuild);
        let archives: Vec<PathBuf> = [
            "package/demo-0.1.0.crate",
            "package/tmp-registry/dependency-0.1.0.crate",
            "package/tmp-crate/demo-0.1.0.crate",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect();
        let mut inventory = archives.clone();
        inventory.extend(
            [
                "package/demo-0.1.0/src/lib.rs",
                "package/tmp-registry/index/config.json",
                ".rustc_info.json",
                "debug/stale-executable",
                "debug/incremental/stale.o",
            ]
            .into_iter()
            .map(PathBuf::from),
        );
        for command in [
            "cargo package --offline",
            "cargo publish --dry-run --locked",
        ] {
            for target in [None, Some("/worker/managed pool")] {
                let plan = super::ManagedCargoCommand::new(command, target).unwrap();
                let stamped =
                    super::bind_build_source_stamp(plan.execution_command(), &"a".repeat(40))
                        .unwrap();
                assert!(stamped.contains("RCH_BUILD_SOURCE"));
                assert_eq!(plan.policy_command(), command);
                let patterns =
                    get_custom_target_artifact_patterns(kind, Some(plan.policy_command()));
                assert_eq!(
                    expected_output_glob_list(&patterns),
                    [
                        "package/*.crate",
                        "package/tmp-registry/*.crate",
                        "package/tmp-crate/*.crate",
                    ]
                );
                assert!(
                    get_project_artifact_patterns(kind, Some(plan.policy_command()), true)
                        .is_empty()
                );
                assert_eq!(
                    get_project_artifact_patterns(kind, Some(plan.policy_command()), false),
                    [
                        "target/package/*.crate",
                        "target/package/tmp-registry/*.crate",
                        "target/package/tmp-crate/*.crate",
                    ]
                );
                let pipeline = crate::transfer::TransferPipeline::new(
                    PathBuf::from("/unused/local"),
                    "package-policy".into(),
                    "fixture".into(),
                    rch_common::TransferConfig::default(),
                );
                let (selected, excluded) = pipeline
                    .partition_staged_artifact_paths(&inventory, &patterns)
                    .unwrap();
                assert_eq!(
                    selected.into_iter().collect::<BTreeSet<_>>(),
                    archives.iter().cloned().collect::<BTreeSet<_>>()
                );
                assert_eq!(excluded.len(), 5);
                assert!(sync_back_verified_zero_package_archives(
                    Some(0),
                    plan.policy_command()
                ));
                assert!(!sync_back_verified_zero_package_archives(
                    Some(1),
                    plan.policy_command()
                ));
                assert!(!sync_back_verified_zero_package_archives(
                    None,
                    plan.policy_command()
                ));
            }
        }
    }

    #[test]
    fn unmanaged_command_plan_does_not_reclassify_or_rewrite_non_cargo_jobs() {
        let command = "python3 -I collect.py --config 'literal $value'";
        let plan = super::ManagedCargoCommand::new(command, None).unwrap();
        assert_eq!(plan.policy_command(), command);
        assert_eq!(plan.execution_command(), command);
    }

    #[test]
    fn explicit_target_honors_inline_config_and_shell_quoting() {
        let target = "aarch64-apple-darwin";
        for command in [
            r#"cargo build --config 'build.target="aarch64-apple-darwin"'"#,
            r#"cargo build --config='build.target="aarch64-apple-darwin"'"#,
            r#"cargo --config "build.target = 'aarch64-apple-darwin'" build"#,
            r#"cargo build --target 'aarch64-apple-darwin'"#,
            r#"cargo build '--target=aarch64-apple-darwin'"#,
            r#"timeout 300 cargo build --target aarch64-apple-darwin"#,
            r#"env -- CARGO_TARGET_DIR='/custom target' /opt/bin/cargo +nightly build --config 'build.target="aarch64-apple-darwin"'"#,
            r#"/usr/bin/time -f cargo env -u cargo -- rustup run nightly cargo build --config 'build.target="aarch64-apple-darwin"'"#,
        ] {
            assert_eq!(
                super::explicit_target_triple_for_command(command).as_deref(),
                Some(target),
                "{command}"
            );
            assert_eq!(super::target_triple_for_command(command), target);
        }
    }

    #[test]
    fn explicit_target_obeys_precedence_and_ignores_passthrough() {
        for command in [
            r#"cargo build --config 'build.target="x86_64-unknown-linux-gnu"' --target aarch64-apple-darwin"#,
            r#"cargo build --target=aarch64-apple-darwin --config 'build.target="x86_64-unknown-linux-gnu"'"#,
            r#"cargo build --config 'build.target="x86_64-unknown-linux-gnu"' --config 'build.target="aarch64-apple-darwin"' --config 'build.jobs=2'"#,
            r#"cargo rustc --config 'build.target="aarch64-apple-darwin"' -- --target x86_64-unknown-linux-gnu"#,
        ] {
            assert_eq!(
                super::explicit_target_triple_for_command(command).as_deref(),
                Some("aarch64-apple-darwin"),
                "{command}"
            );
        }
        for command in [
            "cargo build --release",
            "cargo build --target-dir /tmp/target",
            "cargo test -- --target aarch64-apple-darwin",
            r#"cargo test -- --config 'build.target="aarch64-apple-darwin"'"#,
            "cargo build --config .cargo/extra.toml",
            r#"cargo build --config 'build.target-dir="aarch64-apple-darwin"'"#,
            r#"cargo build --config 'build.target=["aarch64-apple-darwin", "x86_64-unknown-linux-gnu"]'"#,
            "cargo build --config 'unterminated",
        ] {
            assert_eq!(
                super::explicit_target_triple_for_command(command),
                None,
                "{command}"
            );
        }
    }

    #[test]
    fn configured_cross_target_artifacts_exclude_host_tools_but_keep_target_guard() {
        use super::super::artifact_triple::foreign_target_artifacts;

        let command = r#"cargo build --release --config 'build.target="aarch64-apple-darwin"' --config 'target.aarch64-apple-darwin.linker="/usr/local/bin/zigcc-aarch64-darwin"'"#;
        let pinned = super::explicit_target_triple_for_command(command).unwrap();
        for custom in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let prefix = if custom { "" } else { "target/" };
            let host = format!("{prefix}release/deps/libclap_derive-fixture.so");
            let target = format!("{prefix}{pinned}/release/app");
            for path in [&host, &target] {
                std::fs::create_dir_all(dir.path().join(path).parent().unwrap()).unwrap();
            }
            std::fs::write(dir.path().join(&host), b"\x7fELF\0\0\0\0").unwrap();
            std::fs::write(dir.path().join(&target), b"\xcf\xfa\xed\xfe\0\0\0\0").unwrap();
            let manifest = vec![host.clone(), target.clone()];
            assert!(
                foreign_target_artifacts(dir.path(), &manifest, custom, &pinned, Some(&pinned))
                    .is_empty()
            );
            // The exclusion is only for host tools. A foreign binary under the
            // requested triple still fails, and native builds keep their guard.
            std::fs::write(dir.path().join(&target), b"\x7fELF\0\0\0\0").unwrap();
            let foreign =
                foreign_target_artifacts(dir.path(), &manifest, custom, &pinned, Some(&pinned));
            assert_eq!(foreign.len(), 1);
            assert_eq!(foreign[0].path, target);
            let native = foreign_target_artifacts(dir.path(), &manifest, custom, &pinned, None);
            assert_eq!(native.len(), 1);
            assert_eq!(native[0].path, host);
        }
    }

    #[cfg(unix)]
    struct ConfigGuardFixture {
        root: std::path::PathBuf,
        project: std::path::PathBuf,
        home: std::path::PathBuf,
        cargo: std::path::PathBuf,
        sentinel: std::path::PathBuf,
    }

    #[cfg(unix)]
    impl ConfigGuardFixture {
        fn new() -> Self {
            use std::os::unix::fs::PermissionsExt as _;

            let root = tempfile::Builder::new()
                .prefix("rch-cfg-")
                .tempdir_in("/tmp")
                .unwrap()
                .keep();
            let project = root.join("project");
            let home = root.join("cargo home");
            let cargo = root.join("cargo");
            let sentinel = root.join("child-started");
            std::fs::create_dir(&project).unwrap();
            std::fs::create_dir(&home).unwrap();
            std::fs::write(
                &cargo,
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$RCH_CONFIG_GUARD_SENTINEL\"\n",
            )
            .unwrap();
            std::fs::set_permissions(&cargo, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self {
                root,
                project,
                home,
                cargo,
                sentinel,
            }
        }

        fn run(&self, prefix: &str) -> std::process::Output {
            self.run_from(prefix, &self.project)
        }

        fn run_from(&self, prefix: &str, directory: &std::path::Path) -> std::process::Output {
            let command = format!(
                "{prefix} {} test -- 'literal $value; with spaces'",
                shell_words::quote(self.cargo.to_str().unwrap())
            );
            let guarded =
                super::guard_clean_overlay_cargo_config(&command, self.project.to_str().unwrap())
                    .unwrap();
            std::process::Command::new("/bin/sh") // ubs:ignore — executes the quoted guard under test with owned fixture argv.
                .args(["-c", &guarded])
                .current_dir(directory)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("CARGO_HOME", &self.home)
                .env("RCH_CONFIG_GUARD_SENTINEL", &self.sentinel)
                .output()
                .unwrap()
        }

        fn assert_refused(&self, output: &std::process::Output) {
            assert_eq!(output.status.code(), Some(113), "{output:?}");
            assert_eq!(
                output.stderr,
                b"RCH-E413 clean-overlay unselected Cargo configuration\n"
            );
            assert!(output.stdout.is_empty());
            assert!(!self.sentinel.exists(), "Cargo child must not start");
        }
    }

    #[cfg(unix)]
    #[test]
    fn source_pair_config_guard_allows_clean_home_and_selected_project_config() {
        let fixture = ConfigGuardFixture::new();
        std::fs::create_dir(fixture.project.join(".cargo")).unwrap();
        std::fs::write(
            fixture.project.join(".cargo/config.toml"),
            "[build]\njobs=1\n",
        )
        .unwrap();
        let output = fixture.run("");
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty());
        assert_eq!(
            std::fs::read_to_string(&fixture.sentinel).unwrap(),
            "test\n--\nliteral $value; with spaces\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn clean_overlay_subdirectory_config_guard_allows_selected_ancestors_only() {
        let fixture = ConfigGuardFixture::new();
        let nested = fixture.project.join("crates/app/src");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::create_dir(fixture.project.join(".cargo")).unwrap();
        std::fs::write(
            fixture.project.join(".cargo/config.toml"),
            "[build]\njobs=1\n",
        )
        .unwrap();
        let output = fixture.run_from("", &nested);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            std::fs::read_to_string(&fixture.sentinel).unwrap(),
            "test\n--\nliteral $value; with spaces\n"
        );

        let outside = ConfigGuardFixture::new();
        let nested = outside.project.join("crates/app/src");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::create_dir(outside.root.join(".cargo")).unwrap();
        std::fs::write(outside.root.join(".cargo/config"), "[build]\njobs=1\n").unwrap();
        outside.assert_refused(&outside.run_from("", &nested));

        let escaped = ConfigGuardFixture::new();
        let sibling = escaped.root.join("project-other");
        std::fs::create_dir(&sibling).unwrap();
        escaped.assert_refused(&escaped.run_from("", &sibling));
    }

    #[cfg(unix)]
    #[test]
    fn source_pair_config_guard_refuses_home_config_and_broken_symlink() {
        for name in ["config", "config.toml"] {
            for symlink in [false, true] {
                let fixture = ConfigGuardFixture::new();
                let path = fixture.home.join(name);
                if symlink {
                    std::os::unix::fs::symlink(fixture.root.join("absent"), &path).unwrap();
                } else {
                    std::fs::write(&path, "secret-looking-config-value").unwrap();
                }
                fixture.assert_refused(&fixture.run(""));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn source_pair_config_guard_checks_inline_home_after_env_prefix() {
        let fixture = ConfigGuardFixture::new();
        let inline_home = fixture.root.join("inline 'cargo' home");
        std::fs::create_dir(&inline_home).unwrap();
        std::fs::write(inline_home.join("config.toml"), "must-not-be-printed").unwrap();
        let prefix = format!(
            "env -- CARGO_HOME={}",
            shell_words::quote(inline_home.to_str().unwrap())
        );
        fixture.assert_refused(&fixture.run(&prefix));
    }

    #[cfg(unix)]
    #[test]
    fn source_pair_config_guard_refuses_ancestor_config() {
        for name in ["config", "config.toml"] {
            let fixture = ConfigGuardFixture::new();
            std::fs::create_dir(fixture.root.join(".cargo")).unwrap();
            std::fs::write(fixture.root.join(".cargo").join(name), "unselected").unwrap();
            fixture.assert_refused(&fixture.run(""));
        }
    }

    #[cfg(unix)]
    #[test]
    fn source_pair_config_guard_refuses_unknown_home_and_non_directory() {
        for prefix in ["CARGO_HOME=relative", "CARGO_HOME=", "env -u CARGO_HOME"] {
            let fixture = ConfigGuardFixture::new();
            fixture.assert_refused(&fixture.run(prefix));
        }
        for exists in [false, true] {
            let fixture = ConfigGuardFixture::new();
            let unusable = fixture.root.join("unusable");
            if exists {
                std::fs::write(&unusable, "not a directory").unwrap();
            }
            let prefix = format!(
                "CARGO_HOME={}",
                shell_words::quote(unusable.to_str().unwrap())
            );
            fixture.assert_refused(&fixture.run(&prefix));
        }
    }

    #[test]
    fn source_pair_cargo_tokens_distinguishes_prefix_values_from_executable() {
        for (command, cargo_index) in [
            ("cargo test", 0),
            ("/opt/bin/cargo.exe +nightly test", 0),
            ("/usr/bin/time -f cargo cargo test", 3),
            ("rustup run cargo /opt/bin/cargo test", 3),
            (
                "CARGO_MARK='cargo' /usr/bin/time -f cargo env -u cargo -- X=cargo /opt/bin/cargo test",
                10,
            ),
        ] {
            let (tokens, actual_index) = managed_clean_overlay_cargo_tokens(command).unwrap();
            assert_eq!(actual_index, cargo_index, "{command}");
            let mut expected = shell_words::split(command).unwrap();
            if command.starts_with("CARGO_MARK=") {
                expected.insert(0, "env".to_string());
            }
            assert_eq!(tokens, expected, "{command}");
            assert!(matches!(
                std::path::Path::new(&tokens[actual_index])
                    .file_name()
                    .unwrap()
                    .to_str(),
                Some("cargo" | "cargo.exe")
            ));
        }
    }

    #[test]
    fn source_pair_cargo_tokens_rejects_unfinished_syntax_but_keeps_literal_backslash() {
        for command in [
            "cargo test --manifest-path unfinished\\",
            "cargo test --manifest-path \"unfinished",
            "cargo test --manifest-path 'unfinished",
        ] {
            assert!(
                managed_clean_overlay_cargo_tokens(command).is_err(),
                "{command:?}"
            );
        }
        for command in [
            r#"cargo test --manifest-path 'trailing\'"#,
            r#"cargo test --manifest-path "trailing\\""#,
        ] {
            let (tokens, index) = managed_clean_overlay_cargo_tokens(command).unwrap();
            assert_eq!(index, 0);
            assert_eq!(
                tokens,
                ["cargo", "test", "--manifest-path", "trailing\\"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn source_pair_build_dir_real_cargo_overrides_file_env_and_cli() {
        use std::io::Read as _;
        use std::path::{Path, PathBuf};

        let root = tempfile::tempdir().unwrap().keep();
        for directory in ["src", ".cargo", "bin", "cargo-home"] {
            std::fs::create_dir(root.join(directory)).unwrap();
        }
        std::fs::write(root.join("Cargo.toml"), "[package]\nname='managed_build_dir_fixture'\nversion='0.1.0'\nedition='2024'\n[workspace]\n").unwrap();
        std::fs::write(root.join("fixture.txt"), "sealed fixture").unwrap();
        std::fs::write(root.join("src/lib.rs"), "#[test] fn reads_fixture() { let root = std::path::Path::new(env!(\"CARGO_MANIFEST_DIR\")); assert_eq!(std::fs::read_to_string(root.join(\"fixture.txt\")).unwrap(), \"sealed fixture\"); }\n").unwrap();
        let outside: Vec<_> = ["outside-A", "outside-B", "outside-C"]
            .into_iter()
            .map(|name| root.join(name))
            .collect();
        let config_value = |path: &Path| toml::Value::String(path.to_str().unwrap().to_string());
        std::fs::write(
            root.join(".cargo/config.toml"),
            format!("[build]\nbuild-dir={}\n", config_value(&outside[0])),
        )
        .unwrap();
        // The harness's Cargo identifies the compiler used to build this test.
        // A managed toolchain shim retains its real executable beside it.
        let mut cargo = PathBuf::from(env!("CARGO"));
        if std::fs::metadata(&cargo).unwrap().len() <= 8 * 1024
            && std::fs::read_to_string(&cargo)
                .unwrap()
                .lines()
                .any(|line| line.starts_with("# rch-toolchain-wrap-version:"))
        {
            cargo.set_file_name("cargo-rch-real");
        }
        let mut magic = [0; 4];
        std::fs::File::open(&cargo)
            .unwrap()
            .read_exact(&mut magic)
            .unwrap();
        assert_eq!(
            &magic, b"\x7fELF",
            "fixture must execute a real Cargo binary"
        );
        let cargo_bin = cargo.parent().unwrap();
        let executable = root.join("bin/cargo");
        std::os::unix::fs::symlink(&cargo, &executable).unwrap();
        let path = std::env::join_paths(
            std::iter::once(cargo_bin.to_path_buf())
                .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
        )
        .unwrap();
        let pool = root.join("managed pool");
        for (subcommand, passthrough) in [("test", "--nocapture"), ("clippy", "-D warnings")] {
            let command = format!(
                "{} {subcommand} --offline --jobs 1 --message-format=json --config {} -- {passthrough}",
                shell_words::quote(executable.to_str().unwrap()),
                shell_words::quote(&format!("build.build-dir={}", config_value(&outside[2])))
            );
            let managed =
                managed_clean_overlay_cargo_build_dir(&command, pool.to_str().unwrap()).unwrap();
            let output = std::process::Command::new("sh") // ubs:ignore — executes the managed argv rewriter against an owned fixture.
                .args(["-c", &managed])
                .current_dir(&root)
                .env("PATH", &path)
                .env("CARGO_HOME", root.join("cargo-home"))
                .env("CARGO_BUILD_BUILD_DIR", &outside[1])
                .env("CARGO_TARGET_DIR", &pool)
                .env("RUSTC", cargo_bin.join("rustc"))
                .env("RUSTFLAGS", "")
                .env("RUSTUP_AUTO_INSTALL", "0")
                .env("RCH_CARGO_WRAPPER_BYPASS", "1")
                .env("RCH_CARGO_WRAPPER_ORIGIN", "rch")
                .env_remove("RUSTUP_TOOLCHAIN")
                .env_remove("CARGO_ENCODED_RUSTFLAGS")
                .env_remove("CARGO_BUILD_RUSTC")
                .env_remove("CARGO_BUILD_TARGET")
                .env_remove("CARGO_BUILD_TARGET_DIR")
                .env_remove("CARGO_BUILD_RUSTFLAGS")
                .env_remove("RUSTC_WRAPPER")
                .env_remove("RUSTC_WORKSPACE_WRAPPER")
                .env_remove("CARGO_BUILD_RUSTC_WRAPPER")
                .env_remove("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER")
                .output()
                .unwrap();
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert!(
                output.status.success(),
                "{subcommand}: {stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let artifacts: Vec<_> = stdout
                .lines()
                .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                .filter(|message| {
                    message["reason"] == "compiler-artifact"
                        && message["target"]["name"] == "managed_build_dir_fixture"
                })
                .collect();
            assert!(
                !artifacts.is_empty(),
                "real compiler artifact receipt required: {stdout}"
            );
            for artifact in artifacts {
                assert_eq!(
                    artifact["manifest_path"].as_str(),
                    root.join("Cargo.toml").to_str()
                );
                assert!(!artifact["filenames"].as_array().unwrap().is_empty());
                for filename in artifact["filenames"].as_array().unwrap() {
                    let filename = Path::new(filename.as_str().unwrap());
                    assert!(
                        filename.starts_with(&pool) && filename.is_file(),
                        "{}",
                        filename.display()
                    );
                }
            }
            if subcommand == "test" {
                assert!(stdout.contains("test reads_fixture ... ok"), "{stdout}");
            }
            assert!(
                outside.iter().all(|path| !path.exists()),
                "unmanaged cache directory was created"
            );
        }
        eprintln!(
            "managed build-dir real Cargo evidence retained at {}",
            root.display()
        );
    }

    #[test]
    fn source_pair_build_dir_keeps_wrappers_and_literal_arguments() {
        let command = "env -- CARGO_BUILD_BUILD_DIR='/outside cache' /usr/bin/time -f '%e seconds' rustup run nightly-2026-08-31 /opt/rust/bin/cargo +nightly test --config 'build.build-dir=\"/also outside\"' -p 'space name' -- 'literal $value; with quotes'";
        let target = "/managed/cache with 'single' and \"double\" quotes";
        let rewritten = managed_clean_overlay_cargo_build_dir(command, target).unwrap();
        let original = shell_words::split(command).unwrap();
        let actual = shell_words::split(&rewritten).unwrap();
        let separator = original.iter().rposition(|token| token == "--").unwrap();
        assert_eq!(&actual[..separator], &original[..separator]);
        assert_eq!(actual[separator], "--config");
        let config: toml::Value = toml::from_str(&actual[separator + 1]).unwrap();
        assert_eq!(config["build"]["build-dir"].as_str(), Some(target));
        assert_eq!(&actual[separator + 2..], &original[separator..]);
    }

    #[test]
    fn source_pair_build_dir_final_config_wins_before_clippy_passthrough() {
        let rewritten = managed_clean_overlay_cargo_build_dir(
            "RUSTC_WRAPPER='/wrapper with spaces' cargo --config 'build.build-dir=\"/global\"' clippy --all-targets --config=build.build-dir='\"/later\"' -- -D warnings",
            "/managed",
        ).unwrap();
        let tokens = shell_words::split(&rewritten).unwrap();
        assert_eq!(tokens[0], "env");
        assert_eq!(tokens[1], "RUSTC_WRAPPER=/wrapper with spaces");
        let separator = tokens.iter().position(|token| token == "--").unwrap();
        assert_eq!(&tokens[separator..], ["--", "-D", "warnings"]);
        assert_eq!(tokens[separator - 2], "--config");
        let config: toml::Value = toml::from_str(&tokens[separator - 1]).unwrap();
        assert_eq!(config["build"]["build-dir"].as_str(), Some("/managed"));
        assert!(
            tokens
                .iter()
                .any(|token| token == "--config=build.build-dir=\"/later\"")
        );
    }

    #[test]
    fn build_source_stamp_bind_places_config_before_cargo_separator() {
        let stamp = "a".repeat(40);
        let vergen_command = format!("env -- VERGEN_GIT_SHA={} cargo build", "b".repeat(40));
        let alias_command = format!(
            "RCH_GIT_COMMIT={} cargo test -- --config fixture",
            "c".repeat(40)
        );
        for command in [
            "cargo build",
            "cargo +nightly test -- --nocapture",
            "env -i cargo check",
            "env --debug cargo build",
            "env -uCARGO_HOME cargo build",
            "time -f%U cargo build",
            "time -l cargo build",
            "cargo-xwin xwin build --release",
            "nice -n 10 cargo build",
            "nice --adjustment=+5 cargo build",
            "timeout -s KILL 90 cargo test -- --nocapture",
            "ionice -c 2 -n 4 cargo build",
            "sudo nice -n 5 cargo build",
            "/usr/bin/time -f cargo nice -n 5 cargo build",
            vergen_command.as_str(),
            alias_command.as_str(),
            "/usr/bin/time -f cargo rustup run nightly cargo build",
        ] {
            let bound = super::bind_build_source_stamp(command, &stamp)
                .unwrap_or_else(|error| panic!("{command}: {error}"));
            let original = shell_words::split(command).unwrap();
            let mut expected = original.clone();
            if original.first().is_some_and(|token| {
                token.split_once('=').is_some_and(|(key, _)| {
                    !key.is_empty()
                        && key
                            .chars()
                            .all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
                })
            }) {
                expected.insert(0, "env".to_string());
            }
            let actual = shell_words::split(&bound).unwrap();
            let configs: Vec<_> = actual
                .iter()
                .enumerate()
                .filter(|(index, token)| {
                    *token == "--config" && actual[index + 1].starts_with("env.RCH_BUILD_SOURCE.")
                })
                .collect();
            assert_eq!(configs.len(), 2, "{command}: {bound}");
            let (config_index, _) = configs[0];
            let value_config: toml::Value = toml::from_str(&actual[config_index + 1]).unwrap();
            assert_eq!(
                value_config["env"]["RCH_BUILD_SOURCE"]["value"].as_str(),
                Some(stamp.as_str()),
                "{command}"
            );
            assert_eq!(actual[config_index + 2], "--config", "{command}: {bound}");
            let force_config: toml::Value = toml::from_str(&actual[config_index + 3]).unwrap();
            assert_eq!(
                force_config["env"]["RCH_BUILD_SOURCE"]["force"].as_bool(),
                Some(true),
                "{command}"
            );
            assert_eq!(
                &actual[..config_index],
                &expected[..config_index],
                "{command}"
            );
            assert_eq!(
                &actual[config_index + 4..],
                &expected[config_index..],
                "{command}"
            );
            if let Some(token) = expected.get(config_index) {
                assert_eq!(token, "--", "{command}: {bound}");
            } else {
                assert_eq!(config_index, expected.len(), "{command}: {bound}");
            }
        }
    }

    /// Nextest (bd-k90ud) and cargo-zigbuild 0.23.3 with `--target` read each
    /// `--config` alone and reject a lone `force=true`.
    #[test]
    fn build_source_stamp_binds_nextest_and_zigbuild_with_value_config_and_process_env() {
        let stamp = format!("{}-dirty", "a".repeat(40));
        for (command, expected) in [
            (
                "cargo zigbuild --release --target aarch64-unknown-linux-gnu",
                "env RCH_BUILD_SOURCE={stamp} cargo zigbuild --release --target aarch64-unknown-linux-gnu --config {value}",
            ),
            (
                "cargo +nightly --locked zigbuild --bin cli",
                "env RCH_BUILD_SOURCE={stamp} cargo +nightly --locked zigbuild --bin cli --config {value}",
            ),
            (
                "cargo-zigbuild zigbuild --target x86_64-unknown-linux-gnu",
                "env RCH_BUILD_SOURCE={stamp} cargo-zigbuild zigbuild --target x86_64-unknown-linux-gnu --config {value}",
            ),
            (
                "env -i /opt/bin/cargo-zigbuild build --release",
                "env -i env RCH_BUILD_SOURCE={stamp} /opt/bin/cargo-zigbuild build --release --config {value}",
            ),
            (
                "rustup run nightly cargo-zigbuild zigbuild --locked",
                "rustup run nightly env RCH_BUILD_SOURCE={stamp} cargo-zigbuild zigbuild --locked --config {value}",
            ),
            (
                "cargo nextest run --workspace",
                "env RCH_BUILD_SOURCE={stamp} cargo nextest run --workspace --config {value}",
            ),
            (
                "cargo +nightly nextest run -- --nocapture",
                "env RCH_BUILD_SOURCE={stamp} cargo +nightly nextest run --config {value} -- --nocapture",
            ),
            (
                "cargo --color never --locked nextest run",
                "env RCH_BUILD_SOURCE={stamp} cargo --color never --locked nextest run --config {value}",
            ),
            (
                "CARGO_TERM_COLOR=never cargo nextest run",
                "env CARGO_TERM_COLOR=never env RCH_BUILD_SOURCE={stamp} cargo nextest run --config {value}",
            ),
            (
                "rustup run nightly cargo nextest run",
                "rustup run nightly env RCH_BUILD_SOURCE={stamp} cargo nextest run --config {value}",
            ),
        ] {
            let value = format!(
                "env.RCH_BUILD_SOURCE.value={}",
                toml::Value::String(stamp.clone())
            );
            let expected: Vec<String> = expected
                .split(' ')
                .map(|token| token.replace("{stamp}", &stamp).replace("{value}", &value))
                .collect();
            let bound = super::bind_build_source_stamp(command, &stamp)
                .unwrap_or_else(|error| panic!("{command}: {error}"));
            assert_eq!(shell_words::split(&bound).unwrap(), expected, "{command}");
            assert!(!bound.contains("force"), "{command}: {bound}");
        }
        // Not a plugin: a `nextest` or `zigbuild` package name, test filter or
        // option value keeps the cargo form.
        for command in [
            "cargo test nextest",
            "cargo -C nextest build",
            "cargo test zigbuild",
            "cargo build -p zigbuild",
            "cargo --config zigbuild build",
        ] {
            let bound = super::bind_build_source_stamp(command, &stamp).unwrap();
            assert!(
                bound.contains("env.RCH_BUILD_SOURCE.force=true") && !bound.starts_with("env "),
                "{command}: {bound}"
            );
        }
    }

    fn real_cargo_plugin_path(plugin: &str) -> (std::path::PathBuf, std::ffi::OsString) {
        let cargo = std::path::PathBuf::from(env!("CARGO"));
        let cargo_bin = cargo.parent().unwrap().to_path_buf();
        let cargo_home_bin = std::env::var_os("CARGO_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|home| std::path::Path::new(&home).join(".cargo"))
            })
            .map(|home| home.join("bin"));
        let path = std::env::join_paths(
            std::iter::once(cargo_bin.clone())
                .chain(std::env::split_paths(
                    &std::env::var_os("PATH").unwrap_or_default(),
                ))
                .chain(cargo_home_bin),
        )
        .unwrap();
        assert!(
            std::env::split_paths(&path).any(|directory| directory.join(plugin).is_file()),
            "this explicit integration test requires the real {plugin} executable"
        );
        (cargo_bin, path)
    }

    /// Exercise the actual plugin, including Cargo's intermediate-directory
    /// override and source stamp. Nextest rejected the former force=true stamp
    /// config with exit 96 (bd-k90ud); a test failure must instead retain 100.
    #[test]
    #[ignore = "requires real cargo-nextest; run explicitly with --ignored"]
    fn build_source_stamp_real_nextest_accepts_bound_command() {
        let (cargo_bin, path) = real_cargo_plugin_path("cargo-nextest");
        let root = tempfile::tempdir().unwrap().keep();
        for directory in ["src", ".cargo", "cargo-home"] {
            std::fs::create_dir(root.join(directory)).unwrap();
        }
        eprintln!("real Nextest evidence retained at {}", root.display());
        let pool = root.join("managed pool");
        let outside: Vec<_> = ["outside-file", "outside-env", "outside-cli"]
            .into_iter()
            .map(|name| root.join(name))
            .collect();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='nextest_stamp_fixture'\nversion='0.1.0'\nedition='2021'\n[workspace]\n",
        )
        .unwrap();
        std::fs::write(
            root.join(".cargo/config.toml"),
            format!(
                "[build]\nbuild-dir={}\n",
                toml::Value::String(outside[0].to_str().unwrap().to_owned())
            ),
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            r#"#[test]
fn stamp() {
    assert_eq!(env!("RCH_BUILD_SOURCE"), "bound");
    assert_eq!(std::env::var("RCH_BUILD_SOURCE").unwrap(), "bound");
    let executable = std::env::current_exe().unwrap();
    let pool = std::path::PathBuf::from(std::env::var_os("CARGO_TARGET_DIR").unwrap());
    assert!(executable.starts_with(pool), "test executable outside managed pool: {executable:?}");
    println!("RCH_MANAGED_NEXTEST_EXECUTED:{}", executable.display());
    assert_ne!(std::env::var("RCH_TEST_EXPECT_FAIL").as_deref(), Ok("1"), "intentional failure");
}
"#,
        )
        .unwrap();
        for (label, subcommand, managed, fail, expected_exit) in [
            ("run", "run", true, false, 0),
            ("alias", "r", true, false, 0),
            ("test-failure", "run", true, true, 100),
            ("unmanaged-control", "run", false, false, 100),
        ] {
            let command = format!(
                "cargo nextest {subcommand} --offline --no-capture --config {} -- --exact stamp",
                shell_words::quote(&format!(
                    "build.build-dir={}",
                    toml::Value::String(outside[2].to_str().unwrap().to_owned())
                ))
            );
            let managed =
                super::ManagedCargoCommand::new(&command, managed.then(|| pool.to_str().unwrap()))
                    .unwrap();
            assert_eq!(managed.policy_command(), command);
            let bound =
                super::bind_build_source_stamp(managed.execution_command(), "bound").unwrap();
            let output = std::process::Command::new("/bin/sh") // ubs:ignore — executes the production binding with the actual plugin in an owned fixture.
                .args(["-c", &bound])
                .current_dir(&root)
                .env("PATH", &path)
                .env("CARGO_HOME", root.join("cargo-home"))
                .env("CARGO_TARGET_DIR", &pool)
                .env("CARGO_BUILD_BUILD_DIR", &outside[1])
                .env("CARGO_BUILD_JOBS", "1")
                .env("CARGO_INCREMENTAL", "0")
                .env("RUSTC", cargo_bin.join("rustc"))
                .env("RCH_BUILD_SOURCE", "ambient")
                .env("RCH_TEST_EXPECT_FAIL", if fail { "1" } else { "0" })
                .env("RCH_CARGO_WRAPPER_BYPASS", "1")
                .env("RCH_CARGO_WRAPPER_ORIGIN", "rch")
                .env_remove("RUSTUP_TOOLCHAIN")
                .env_remove("CARGO_BUILD_TARGET")
                .env_remove("CARGO_BUILD_TARGET_DIR")
                .env_remove("CARGO_BUILD_RUSTC")
                .env_remove("RUSTC_WRAPPER")
                .env_remove("RUSTC_WORKSPACE_WRAPPER")
                .env_remove("CARGO_BUILD_RUSTC_WRAPPER")
                .env_remove("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER")
                .output()
                .unwrap();
            let evidence = format!(
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            std::fs::write(root.join(format!("{label}.log")), &evidence).unwrap();
            assert_eq!(
                output.status.code(),
                Some(expected_exit),
                "{bound}\n{evidence}"
            );
            if label == "unmanaged-control" {
                assert!(
                    evidence.contains("test executable outside managed pool"),
                    "{evidence}"
                );
                assert!(outside[2].is_dir());
            } else {
                assert!(
                    evidence.contains("RCH_MANAGED_NEXTEST_EXECUTED:"),
                    "{evidence}"
                );
                assert!(outside.iter().all(|directory| !directory.exists()));
            }
            assert!(pool.is_dir());
        }
    }

    #[test]
    fn build_source_stamp_bind_rejects_shell_evaluation_and_bad_stamps() {
        let stamp = "a".repeat(40);
        assert!(super::bind_build_source_stamp("cargo build $FLAGS", &stamp).is_err());
        assert!(super::bind_build_source_stamp("cargo build; echo x", &stamp).is_err());
        assert!(super::bind_build_source_stamp("env --debug cargo build; echo x", &stamp).is_err());
        assert!(super::bind_build_source_stamp("env -u cargo build", &stamp).is_err());
        assert!(super::bind_build_source_stamp("cargo test `id`", &stamp).is_err());
        assert!(super::bind_build_source_stamp("sh -c 'cargo test'", &stamp).is_err());
        assert!(super::bind_build_source_stamp("cargo build", "").is_err());
        assert!(super::bind_build_source_stamp("cargo build", "bad\nstamp").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn build_source_stamp_real_cargo_binds_stamp_through_build_script() {
        use std::io::Read as _;
        use std::path::PathBuf;

        let root = tempfile::tempdir().unwrap().keep();
        for directory in ["src", "bin", "cargo-home", "target", ".cargo"] {
            std::fs::create_dir(root.join(directory)).unwrap();
        }
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='build_source_stamp_fixture'\nversion='0.1.0'\nedition='2021'\n[workspace]\n",
        )
        .unwrap();
        std::fs::write(
            root.join("build.rs"),
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../rch-common/build.rs"
            )),
        )
        .unwrap();
        std::fs::write(
            root.join("src/main.rs"),
            "fn main() { println!(\"{}\", option_env!(\"RCH_GIT_COMMIT\").unwrap_or(\"\")); }\n",
        )
        .unwrap();
        let fixture_git = |args: &[&str]| {
            let output = std::process::Command::new("git")
                .current_dir(&root)
                .args(args)
                .output()
                .expect("git fixture command runs");
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap().trim().to_owned()
        };
        fixture_git(&["init", "-q", "-b", "main"]);
        fixture_git(&["add", "Cargo.toml", "build.rs", "src/main.rs"]);
        fixture_git(&[
            "-c",
            "user.name=RCH-Test",
            "-c",
            "user.email=rch-test@example.invalid",
            "commit",
            "-q",
            "--no-gpg-sign",
            "-m",
            "fixture",
        ]);
        let fixture_head = fixture_git(&["rev-parse", "HEAD"]);
        assert_ne!(fixture_head, "a".repeat(40));

        let mut cargo = PathBuf::from(env!("CARGO"));
        if std::fs::metadata(&cargo).unwrap().len() <= 8 * 1024
            && std::fs::read_to_string(&cargo)
                .unwrap()
                .lines()
                .any(|line| line.starts_with("# rch-toolchain-wrap-version:"))
        {
            cargo.set_file_name("cargo-rch-real");
        }
        let mut magic = [0; 4];
        std::fs::File::open(&cargo)
            .unwrap()
            .read_exact(&mut magic)
            .unwrap();
        assert_eq!(
            &magic, b"\x7fELF",
            "fixture must execute a real Cargo binary"
        );
        let cargo_bin = cargo.parent().unwrap();
        let executable = root.join("bin/cargo");
        std::os::unix::fs::symlink(&cargo, &executable).unwrap();
        let path = std::env::join_paths(
            std::iter::once(cargo_bin.to_path_buf())
                .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
        )
        .unwrap();
        let rustc = cargo_bin.join("rustc");

        let source_a = "a".repeat(40);
        let dirty_a = format!("{source_a}-dirty");
        let overlay = format!("{source_a}-overlay-{}", "b".repeat(64));
        let alias_c = "c".repeat(40);
        let alias_d = "d".repeat(40);
        let alias = |key: &str, value: &str| {
            [(key.to_owned(), value.to_owned())]
                .into_iter()
                .collect::<std::collections::HashMap<_, _>>()
        };
        let cases: Vec<(&str, &str, std::collections::HashMap<String, String>, &str)> = vec![
            ("plain", &source_a, Default::default(), &source_a),
            ("dirty", &dirty_a, Default::default(), &dirty_a),
            ("overlay", &overlay, Default::default(), &overlay),
            ("unknown-stamp", "unknown", Default::default(), ""),
            ("malformed-stamp", "not a stamp!", Default::default(), ""),
            ("cargo-cli-config", &source_a, Default::default(), &alias_d),
            (
                "cargo-project-config",
                &source_a,
                Default::default(),
                &alias_d,
            ),
            (
                "cargo-cli-config-caller-wins",
                &source_a,
                alias("VERGEN_GIT_SHA", &alias_c),
                &alias_c,
            ),
            (
                "cargo-cli-config-empty-caller",
                &source_a,
                alias("VERGEN_GIT_SHA", ""),
                &source_a,
            ),
            (
                "cargo-cli-config-invalid-caller",
                &source_a,
                alias("VERGEN_GIT_SHA", "not-a-revision"),
                &source_a,
            ),
            (
                "explicit-rch-git-commit",
                &source_a,
                alias("RCH_GIT_COMMIT", &alias_c),
                &alias_c,
            ),
            (
                "explicit-vergen",
                &source_a,
                alias("VERGEN_GIT_SHA", &alias_d),
                &alias_d,
            ),
            (
                "caller-alias-precedence",
                &source_a,
                [
                    ("RCH_GIT_COMMIT".to_owned(), alias_c.clone()),
                    ("VERGEN_GIT_SHA".to_owned(), alias_d.clone()),
                ]
                .into_iter()
                .collect(),
                &alias_c,
            ),
        ];
        for (name, stamp, aliases, expected_stdout) in &cases {
            std::fs::write(
                root.join(".cargo/config.toml"),
                if *name == "cargo-project-config" {
                    format!("[env]\nVERGEN_GIT_SHA = '{alias_d}'\n")
                } else {
                    String::new()
                },
            )
            .unwrap();
            let extra_config = if name.starts_with("cargo-cli-config") {
                format!(
                    " --config {}",
                    shell_words::quote(&format!("env.VERGEN_GIT_SHA='{alias_d}'"))
                )
            } else {
                String::new()
            };
            let command = format!(
                "{} run --quiet --offline --jobs 1{extra_config}",
                shell_words::quote(executable.to_str().unwrap())
            );
            let bound = super::bind_build_source_stamp(&command, stamp).unwrap();
            let env = super::super::source_fidelity::build_source_commit_env(|key| {
                aliases.get(key).cloned()
            });
            let bound = super::super::source_fidelity::bind_build_source_aliases(&bound, &env);
            let mut process = std::process::Command::new("sh");
            process
                .args(["-c", &bound])
                .current_dir(&root)
                .env("PATH", &path)
                .env("HOME", &root)
                .env("CARGO_HOME", root.join("cargo-home"))
                .env("CARGO_TARGET_DIR", root.join("target"))
                .env("RUSTC", &rustc)
                .env("RUSTFLAGS", "")
                .env("RUSTUP_AUTO_INSTALL", "0")
                .env("RCH_CARGO_WRAPPER_BYPASS", "1")
                .env("RCH_CARGO_WRAPPER_ORIGIN", "rch")
                .env_remove("RUSTUP_TOOLCHAIN")
                .env_remove("CARGO_ENCODED_RUSTFLAGS")
                .env_remove("CARGO_BUILD_RUSTC")
                .env_remove("CARGO_BUILD_TARGET")
                .env_remove("CARGO_BUILD_TARGET_DIR")
                .env_remove("CARGO_BUILD_RUSTFLAGS")
                .env_remove("RUSTC_WRAPPER")
                .env_remove("RUSTC_WORKSPACE_WRAPPER")
                .env_remove("CARGO_BUILD_RUSTC_WRAPPER")
                .env_remove("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER")
                .env_remove("RCH_BUILD_SOURCE");
            for key in rch_common::BUILD_COMMIT_ENV_VARS {
                process.env(key, "e".repeat(40));
            }
            let output = process.output().unwrap();
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert!(
                output.status.success(),
                "{name}: {stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                stdout.trim_end(),
                *expected_stdout,
                "{name}: stderr={}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let env_i_command = format!(
            "env -i PATH={} HOME={} RUSTC={} CARGO_HOME={} CARGO_TARGET_DIR={} RUSTUP_AUTO_INSTALL=0 RCH_CARGO_WRAPPER_BYPASS=1 RCH_CARGO_WRAPPER_ORIGIN=rch {} run --quiet --offline --jobs 1",
            shell_words::quote(path.to_str().unwrap()),
            shell_words::quote(root.to_str().unwrap()),
            shell_words::quote(rustc.to_str().unwrap()),
            shell_words::quote(root.join("cargo-home").to_str().unwrap()),
            shell_words::quote(root.join("target").to_str().unwrap()),
            shell_words::quote(executable.to_str().unwrap()),
        );
        let bound = super::bind_build_source_stamp(&env_i_command, &source_a).unwrap();
        let bound = super::super::source_fidelity::bind_build_source_aliases(
            &bound,
            &alias("RCH_GIT_COMMIT", &alias_c),
        );
        let output = std::process::Command::new("sh")
            .args(["-c", &bound])
            .current_dir(&root)
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            output.status.success(),
            "env -i: {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            stdout.trim_end(),
            source_a,
            "env -i: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::fs::write(
            root.join(".cargo/config.toml"),
            format!("[env]\nVERGEN_GIT_SHA = '{alias_d}'\n"),
        )
        .unwrap();
        let output = std::process::Command::new("sh")
            .args(["-c", &bound])
            .current_dir(&root)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "env -i with config: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8(output.stdout).unwrap().trim_end(),
            alias_d,
            "Cargo config must apply after caller env -i clears restored aliases"
        );
        eprintln!(
            "build-source real Cargo evidence retained at {}",
            root.display()
        );
    }

    #[test]
    fn managed_xwin_compilations_preserve_plugin_argv_and_original_output_policy() {
        use rch_common::CompilationKind;

        for (subcommand, kind, arguments) in [
            (
                "build",
                CompilationKind::CargoBuild,
                "--release --target=x86_64-pc-windows-msvc --bin cli",
            ),
            (
                "check",
                CompilationKind::CargoCheck,
                "--locked --all-targets '--target=aarch64-pc-windows-msvc'",
            ),
            (
                "clippy",
                CompilationKind::CargoClippy,
                "--locked --all-targets --target=x86_64-pc-windows-msvc -- -D warnings",
            ),
        ] {
            for prefix in [
                "cargo xwin",
                "cargo +nightly xwin",
                "cargo --color never --config build.jobs=2 xwin",
                "env -- CARGO_HOME=/selected/cargo-home cargo xwin",
                "cargo-xwin",
                "cargo-xwin xwin",
                "/home/ubuntu/.local/bin/cargo-xwin xwin",
            ] {
                let command = format!("{prefix} {subcommand} {arguments}");
                let classification = rch_common::patterns::classify_command(&command);
                assert!(classification.is_compilation, "{command}");
                assert_eq!(classification.kind, Some(kind), "{command}");
                let managed =
                    super::ManagedCargoCommand::new(&command, Some("/managed/cache")).unwrap();
                let original = shell_words::split(&command).unwrap();
                let actual = shell_words::split(managed.execution_command()).unwrap();
                let (_, cargo_index) = managed_clean_overlay_cargo_tokens(&command).unwrap();
                let separator = original[cargo_index + 1..]
                    .iter()
                    .position(|token| token == "--")
                    .map_or(original.len(), |offset| cargo_index + 1 + offset);
                assert_eq!(&actual[..separator], &original[..separator], "{command}");
                assert_eq!(actual[separator], "--config", "{command}");
                assert_eq!(
                    actual[separator + 1],
                    "build.build-dir=\"/managed/cache\"",
                    "{command}"
                );
                assert_eq!(
                    &actual[separator + 2..],
                    &original[separator..],
                    "{command}"
                );
                assert_eq!(actual.len(), original.len() + 2, "{command}");
                assert_eq!(managed.policy_command(), command);
                assert_eq!(
                    rch_common::patterns::cargo_xwin_compilation_kind(managed.policy_command()),
                    Some(kind),
                    "{command}"
                );
            }
        }
    }

    #[test]
    fn managed_xwin_compilations_preserve_refusals() {
        for command in [
            "cargo xwin build --help",
            "cargo xwin check --help",
            "cargo xwin clippy --version",
            "cargo-xwin xwin check -h",
            "cargo-xwin clippy -V",
            "cargo xwin install cli",
            "cargo xwin cache clear",
            "cargo xwin publish --dry-run",
            "cargo xwin check-extra --bin cli",
            "cargo xwin 'check' --bin cli",
            "cargo-xwin +nightly build --bin cli",
            "cargo-xwin xwin test --bin cli",
            "cargo xwin build --build-dir=/unmanaged",
            "cargo xwin check --build-dir /unmanaged",
            "cargo-xwin clippy --build-dir=/unmanaged -- -D warnings",
            "cargo xwin build --bin cli; echo surprise",
            "cargo xwin check && cargo check",
            "cargo xwin clippy | cat",
        ] {
            assert!(
                super::ManagedCargoCommand::new(command, Some("/managed/cache")).is_err(),
                "{command}"
            );
        }
    }

    #[test]
    fn managed_nextest_and_zigbuild_preserve_plugin_argv_and_policy() {
        use rch_common::CompilationKind;

        for (command, kind) in [
            (
                "cargo nextest run --workspace",
                CompilationKind::CargoNextest,
            ),
            (
                "cargo +nightly nextest r --no-capture -- --exact fixture",
                CompilationKind::CargoNextest,
            ),
            (
                "cargo --color never --config build.jobs=2 nextest run --locked -- --skip slow",
                CompilationKind::CargoNextest,
            ),
            (
                "env -- CARGO_HOME=/selected/cargo-home cargo nextest run -- --nocapture",
                CompilationKind::CargoNextest,
            ),
            (
                "cargo nextest run --config 'build.build-dir=\"/caller/cache\"'",
                CompilationKind::CargoNextest,
            ),
            (
                "cargo zigbuild --release --target=aarch64-unknown-linux-gnu",
                CompilationKind::CargoZigbuild,
            ),
            (
                "cargo +nightly zigbuild --locked --bin cli",
                CompilationKind::CargoZigbuild,
            ),
            (
                "env -- cargo-zigbuild build --target x86_64-unknown-linux-musl",
                CompilationKind::CargoZigbuild,
            ),
            (
                "/opt/bin/cargo-zigbuild b --config 'build.build-dir=\"/caller/cache\"'",
                CompilationKind::CargoZigbuild,
            ),
            (
                "/usr/bin/time -p cargo-zigbuild zigbuild --locked",
                CompilationKind::CargoZigbuild,
            ),
            (
                "cargo-zigbuild +nightly --color never zigbuild --release",
                CompilationKind::CargoZigbuild,
            ),
        ] {
            let classified = rch_common::patterns::classify_command(command);
            assert!(classified.is_compilation, "{command}");
            assert_eq!(classified.kind, Some(kind), "{command}");
            let managed =
                super::ManagedCargoCommand::new(command, Some("/managed/cache pool")).unwrap();
            let (original, cargo_index) = managed_clean_overlay_cargo_tokens(command).unwrap();
            let actual = shell_words::split(managed.execution_command()).unwrap();
            let separator = original[cargo_index + 1..]
                .iter()
                .position(|token| token == "--")
                .map_or(original.len(), |offset| cargo_index + 1 + offset);
            let mut expected = original;
            expected.splice(
                separator..separator,
                [
                    "--config".to_owned(),
                    "build.build-dir=\"/managed/cache pool\"".to_owned(),
                ],
            );
            assert_eq!(actual, expected, "{command}");
            assert_eq!(managed.policy_command(), command);
            assert_eq!(
                rch_common::patterns::classify_command(managed.policy_command()).kind,
                Some(kind)
            );
        }
    }

    #[test]
    fn managed_nextest_refuses_reuse_before_test_separator() {
        for flag in [
            "--archive-file",
            "--archive-format",
            "--extract-to",
            "--extract-overwrite",
            "--persist-extract-tempdir",
            "--cargo-metadata",
            "--workspace-remap",
            "--binaries-metadata",
            "--target-dir-remap",
            "--build-dir-remap",
        ] {
            for spelling in [format!("{flag} /outside"), format!("{flag}=/outside")] {
                let command = format!("cargo nextest run {spelling}");
                assert!(
                    super::ManagedCargoCommand::new(&command, Some("/managed")).is_err(),
                    "{command}"
                );
                assert_eq!(
                    super::ManagedCargoCommand::new(&command, None)
                        .unwrap()
                        .execution_command(),
                    command,
                    "the ordinary route retains the caller's plugin policy"
                );
                let tail = format!("cargo nextest run -- {spelling}");
                let managed = super::ManagedCargoCommand::new(&tail, Some("/managed")).unwrap();
                let tokens = shell_words::split(managed.execution_command()).unwrap();
                let separator = tokens.iter().position(|token| token == "--").unwrap();
                assert_eq!(
                    tokens[separator + 1..],
                    shell_words::split(&spelling).unwrap()
                );
            }
        }
    }

    #[test]
    fn managed_nextest_and_zigbuild_preserve_refusals() {
        for command in [
            "cargo nextest",
            "cargo nextest list",
            "cargo nextest archive --archive-file /archive",
            "cargo nextest show-config",
            "cargo nextest run-extra",
            "cargo-nextest nextest run",
            "cargo nextest run --help",
            "cargo nextest r -V",
            "cargo nextest run --build-dir /outside",
            "cargo nextest run --build-dir=/outside",
            "cargo nextest run && echo surprise",
            "cargo nextest r $FILTER",
            "rustup run nightly cargo nextest run",
            "cargo-zigbuild",
            "cargo-zigbuild check",
            "cargo-zigbuild test",
            "cargo-zigbuild install cli",
            "cargo-zigbuild run",
            "cargo-zigbuild build-extra",
            "cargo-zigbuild build --help",
            "cargo zigbuild --version",
            "cargo zigbuild --build-dir /outside",
            "cargo-zigbuild build --build-dir=/outside",
            "cargo zigbuild; echo surprise",
            "cargo-zigbuild build $(echo flags)",
            "rustup run nightly cargo-zigbuild build",
        ] {
            assert!(
                super::ManagedCargoCommand::new(command, Some("/managed")).is_err(),
                "{command}"
            );
        }
        // A plugin's compilation classification does not expand the separate
        // owned-source-content route's narrower Cargo output contract.
        for command in [
            "cargo nextest run",
            "cargo zigbuild",
            "cargo-zigbuild build",
        ] {
            assert!(
                super::bind_owned_cargo_target_dir(command, "/owned/pool").is_err(),
                "{command}"
            );
        }
    }

    /// Without --target, the real plugin delegates to Cargo without requiring
    /// Zig. This verifies plugin argv/config/output binding, not cross linking.
    /// On Linux two cases also pass `--target` for the host, which needs Zig:
    /// only then does cargo-zigbuild 0.23.3 read each `--config` itself, and
    /// it refused the former lone `force=true` stamp config.
    #[test]
    #[ignore = "requires real cargo-zigbuild (and Zig on Linux); run explicitly with --ignored"]
    fn managed_zigbuild_real_plugin_uses_managed_pool() {
        let (cargo_bin, path) = real_cargo_plugin_path("cargo-zigbuild");
        let root = tempfile::tempdir().unwrap().keep();
        for directory in ["src", ".cargo", "cargo-home"] {
            std::fs::create_dir(root.join(directory)).unwrap();
        }
        eprintln!("real Zigbuild evidence retained at {}", root.display());
        let pool = root.join("managed pool");
        let outside = root.join("outside-build");
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='zigbuild_managed_fixture'\nversion='0.1.0'\nedition='2021'\n[workspace]\n",
        )
        .unwrap();
        std::fs::write(
            root.join(".cargo/config.toml"),
            format!(
                "[build]\nbuild-dir={}\n",
                toml::Value::String(outside.to_str().unwrap().to_owned())
            ),
        )
        .unwrap();
        std::fs::write(
            root.join("src/main.rs"),
            "fn main() { assert_eq!(env!(\"RCH_BUILD_SOURCE\"), \"bound\"); println!(\"RCH_MANAGED_ZIGBUILD_EXECUTED\"); }\n",
        )
        .unwrap();
        let host = cfg!(target_os = "linux")
            .then(|| format!("{}-unknown-linux-gnu", std::env::consts::ARCH));
        let mut cases: Vec<(String, Option<&str>)> = [
            "cargo zigbuild",
            "cargo-zigbuild build",
            "cargo-zigbuild b",
            "cargo-zigbuild zigbuild",
        ]
        .into_iter()
        .map(|prefix| (prefix.to_owned(), None))
        .collect();
        if let Some(host) = host.as_deref() {
            cases.push((format!("cargo zigbuild --target {host}"), Some(host)));
            cases.push((format!("cargo-zigbuild build --target {host}"), Some(host)));
        }
        for (index, (prefix, target)) in cases.into_iter().enumerate() {
            let command = format!(
                "{prefix} --offline --jobs 1 --config {}",
                shell_words::quote(&format!(
                    "build.build-dir={}",
                    toml::Value::String(outside.to_str().unwrap().to_owned())
                ))
            );
            let managed =
                super::ManagedCargoCommand::new(&command, Some(pool.to_str().unwrap())).unwrap();
            assert_eq!(managed.policy_command(), command);
            let bound =
                super::bind_build_source_stamp(managed.execution_command(), "bound").unwrap();
            let output = std::process::Command::new("/bin/sh") // ubs:ignore — executes the production binding with the actual plugin in an owned fixture.
                .args(["-c", &bound])
                .current_dir(&root)
                .env("PATH", &path)
                .env("CARGO_HOME", root.join("cargo-home"))
                .env("CARGO_TARGET_DIR", &pool)
                .env("CARGO_BUILD_BUILD_DIR", &outside)
                .env("CARGO_BUILD_JOBS", "1")
                .env("CARGO_INCREMENTAL", "0")
                .env("RUSTC", cargo_bin.join("rustc"))
                .env("RCH_BUILD_SOURCE", "ambient")
                .env("RCH_CARGO_WRAPPER_BYPASS", "1")
                .env("RCH_CARGO_WRAPPER_ORIGIN", "rch")
                .env_remove("RUSTUP_TOOLCHAIN")
                .env_remove("CARGO_BUILD_TARGET")
                .env_remove("CARGO_BUILD_TARGET_DIR")
                .env_remove("CARGO_BUILD_RUSTC")
                .env_remove("RUSTC_WRAPPER")
                .env_remove("RUSTC_WORKSPACE_WRAPPER")
                .env_remove("CARGO_BUILD_RUSTC_WRAPPER")
                .env_remove("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER")
                .output()
                .unwrap();
            let evidence = format!(
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            std::fs::write(root.join(format!("plugin-{index}.log")), &evidence).unwrap();
            assert!(
                output.status.success(),
                "{bound}: {:?}\n{evidence}",
                output.status
            );
            assert!(!outside.exists());
            let binary = match target {
                Some(target) => pool.join(target).join("debug/zigbuild_managed_fixture"),
                None => pool.join("debug/zigbuild_managed_fixture"),
            };
            let output = std::process::Command::new(binary) // ubs:ignore — the fixture binary this test just built in its own temp dir.
                .output()
                .unwrap();
            assert!(output.status.success());
            assert_eq!(
                String::from_utf8(output.stdout).unwrap().trim(),
                "RCH_MANAGED_ZIGBUILD_EXECUTED"
            );
        }
    }

    #[test]
    fn source_pair_build_dir_preserves_format_and_refuses_ambiguous_commands() {
        let fmt = "env RUSTUP_TOOLCHAIN=nightly cargo fmt --check";
        assert_eq!(
            managed_clean_overlay_cargo_build_dir(fmt, "/managed").unwrap(),
            fmt
        );
        for command in [
            "",
            "cargo",
            "cargo-zigbuild check --release",
            "nice -x 5 cargo build",
            "timeout cargo build",
            "timeout 5 CARGO_HOME=/decoy cargo build",
            "ionice -c 3 cargo build",
            "env --debug cargo build",
            "cargo --config",
            "cargo test 'unterminated",
            "cargo test; echo surprise",
            "cargo test $(echo filter)",
            "cargo test $FILTER",
            "cargo test > output",
            "sh -c 'cargo test'",
            "env -S 'cargo test'",
            "env -u",
            "rustup run",
            "cargo custom-build",
            "cargo test --build-dir /unmanaged",
            "cargo test --build-dir=/unmanaged",
        ] {
            assert!(
                managed_clean_overlay_cargo_build_dir(command, "/managed").is_err(),
                "{command}"
            );
        }
        assert!(managed_clean_overlay_cargo_build_dir("cargo test", "").is_err());
        assert!(managed_clean_overlay_cargo_build_dir("cargo test", "/bad\npath").is_err());
        let launched = managed_clean_overlay_cargo_build_dir(
            "timeout -k 5 300 nice cargo test -- --nocapture",
            "/managed",
        )
        .unwrap();
        let launched = shell_words::split(&launched).unwrap();
        assert_eq!(
            launched[..7],
            ["timeout", "-k", "5", "300", "nice", "cargo", "test"]
        );
        assert_eq!(launched[7], "--config");
        assert_eq!(launched[9..], ["--", "--nocapture"]);
        // This is a test-binary argument, not an override of Cargo's cache.
        let passthrough =
            managed_clean_overlay_cargo_build_dir("cargo test -- --build-dir=/literal", "/managed")
                .unwrap();
        assert_eq!(
            shell_words::split(&passthrough).unwrap().last().unwrap(),
            "--build-dir=/literal"
        );
    }

    #[test]
    fn target_dir_worker_binding_preserves_caller_prefixes_and_arguments() {
        for (command, expected) in [
            (
                "env -u CARGO_TARGET_DIR cargo build",
                "env -u CARGO_TARGET_DIR CARGO_TARGET_DIR=/managed cargo build",
            ),
            (
                "env -i CARGO_HOME=/restored cargo build",
                "env -i CARGO_HOME=/restored CARGO_TARGET_DIR=/managed cargo build",
            ),
            (
                "time -f CARGO_TARGET_DIR=decoy env -u CARGO_TARGET_DIR rustup run nightly cargo test -- CARGO_TARGET_DIR=argument",
                "time -f CARGO_TARGET_DIR=decoy env -u CARGO_TARGET_DIR CARGO_TARGET_DIR=/managed rustup run nightly cargo test -- CARGO_TARGET_DIR=argument",
            ),
            (
                "nice -n 5 env -u OTHER cargo-zigbuild build --target aarch64-unknown-linux-gnu",
                "nice -n 5 env -u OTHER CARGO_TARGET_DIR=/managed cargo-zigbuild build --target aarch64-unknown-linux-gnu",
            ),
            (
                "sudo -- CARGO_TARGET_DIR=caller cargo build",
                "sudo -- CARGO_TARGET_DIR=caller CARGO_TARGET_DIR=/managed cargo build",
            ),
            (
                "CARGO_HOME='/cache path' env -u CARGO_TARGET_DIR cargo build",
                "CARGO_HOME='/cache path' env -u CARGO_TARGET_DIR CARGO_TARGET_DIR=/managed cargo build",
            ),
            (
                "CARGO_HOME='/cache path' cargo build",
                "CARGO_HOME='/cache path' CARGO_TARGET_DIR=/managed cargo build",
            ),
        ] {
            let bound = super::bind_remote_cargo_target_environment(command, "/managed")
                .unwrap_or_else(|error| panic!("{command}: {error}"));
            assert_eq!(
                shell_words::split(&bound).unwrap(),
                shell_words::split(expected).unwrap(),
                "{command}"
            );
        }
        let windows = super::bind_remote_cargo_target_environment(
            "env -u CARGO_TARGET_DIR cargo.exe build",
            "D:/rch target/worker",
        )
        .unwrap();
        assert_eq!(
            shell_words::split(&windows).unwrap(),
            [
                "env",
                "-u",
                "CARGO_TARGET_DIR",
                "CARGO_TARGET_DIR=D:/rch target/worker",
                "cargo.exe",
                "build"
            ]
        );
        for command in [
            "cargo build",
            "rustup run nightly cargo build",
            "time -p cargo build",
            "nice -n 5 cargo build",
            "timeout -s KILL 300 cargo test",
        ] {
            assert_eq!(
                super::bind_remote_cargo_target_environment(command, "/managed").unwrap(),
                command,
                "the outer pipeline export survives {command}"
            );
        }
        for command in [
            "cargo test $FILTER",
            "cargo build; echo next",
            "env -S 'cargo build'",
            "env -u",
            "sh -c 'cargo build'",
        ] {
            assert!(
                super::bind_remote_cargo_target_environment(command, "/managed").is_err(),
                "{command}"
            );
        }
    }

    #[test]
    fn target_dir_worker_binding_preserves_toolchain_preparation() {
        let toolchain = super::ToolchainInfo::new("stable", None, "");
        for command in [
            "env -u CARGO_TARGET_DIR cargo build",
            "env -u RUSTC_WRAPPER cargo build",
            "CARGO_HOME='/cache path' env -u CARGO_TARGET_DIR cargo build",
            "CARGO_HOME='/cache path' cargo build",
        ] {
            let bound =
                super::bind_remote_cargo_target_environment(command, "/managed target").unwrap();
            assert_eq!(
                rch_common::toolchain::rustup_toolchain_from_command(&bound).unwrap(),
                rch_common::toolchain::rustup_toolchain_from_command(command).unwrap(),
                "{command}: {bound}"
            );
            let prepared = rch_common::wrap_command_with_toolchain(&bound, Some(&toolchain));
            assert!(
                prepared.contains("rustup run stable cargo build"),
                "{command}: {prepared}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn target_dir_worker_binding_survives_real_cargo_environment_resets() {
        use std::io::Read;

        let root = tempfile::tempdir().unwrap().keep();
        let cargo_home = root.join("cargo-home");
        std::fs::create_dir(&cargo_home).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='target_binding_fixture'\nversion='0.1.0'\nedition='2024'\n[lib]\npath='lib.rs'\n[workspace]\n",
        )
        .unwrap();
        std::fs::write(root.join("lib.rs"), "pub const VALUE: u8 = 1;\n").unwrap();

        let mut cargo = std::path::PathBuf::from(env!("CARGO"));
        if std::fs::metadata(&cargo).unwrap().len() <= 8 * 1024
            && std::fs::read_to_string(&cargo)
                .unwrap()
                .lines()
                .any(|line| line.starts_with("# rch-toolchain-wrap-version:"))
        {
            cargo.set_file_name("cargo-rch-real");
        }
        let mut magic = [0; 4];
        std::fs::File::open(&cargo)
            .unwrap()
            .read_exact(&mut magic)
            .unwrap();
        assert_eq!(&magic, b"\x7fELF", "fixture requires real Cargo");
        let cargo_bin = cargo.parent().unwrap();
        let fixture_bin = root.join("bin");
        std::fs::create_dir(&fixture_bin).unwrap();
        let fixture_cargo = fixture_bin.join("cargo");
        std::os::unix::fs::symlink(&cargo, &fixture_cargo).unwrap();
        let path = std::env::join_paths([
            cargo_bin.to_path_buf(),
            std::path::PathBuf::from("/usr/bin"),
            std::path::PathBuf::from("/bin"),
        ])
        .unwrap();
        let managed = root.join("managed target");
        let cargo_args = [
            fixture_cargo.to_str().unwrap().to_owned(),
            "metadata".to_owned(),
            "--no-deps".to_owned(),
            "--format-version=1".to_owned(),
        ];
        for mut prefix in [
            vec![
                "env".to_owned(),
                "-u".to_owned(),
                "CARGO_TARGET_DIR".to_owned(),
            ],
            vec![
                "env".to_owned(),
                "-i".to_owned(),
                format!("CARGO_HOME={}", cargo_home.display()),
                format!("PATH={}", path.to_str().unwrap()),
                format!("RUSTC={}", cargo_bin.join("rustc").display()),
            ],
            vec![
                "env".to_owned(),
                "CARGO_TARGET_DIR=outer".to_owned(),
                "env".to_owned(),
                "-u".to_owned(),
                "CARGO_TARGET_DIR".to_owned(),
            ],
        ] {
            prefix.extend(cargo_args.iter().cloned());
            let original = shell_words::join(&prefix);
            let bound =
                super::bind_remote_cargo_target_environment(&original, managed.to_str().unwrap())
                    .unwrap();
            for (command, expected) in [
                (original.as_str(), root.join("target")),
                (bound.as_str(), managed.clone()),
            ] {
                let output = std::process::Command::new("/usr/bin/timeout")
                    .args(["--kill-after=2", "20", "/bin/sh", "-c", command])
                    .current_dir(&root)
                    .env_clear()
                    .env("PATH", &path)
                    .env("HOME", &root)
                    .env("CARGO_HOME", &cargo_home)
                    .env("CARGO_TARGET_DIR", root.join("outer target"))
                    .env("RUSTC", cargo_bin.join("rustc"))
                    .env("RUSTUP_AUTO_INSTALL", "0")
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "{command}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(
                    metadata["target_directory"].as_str(),
                    expected.to_str(),
                    "{command}"
                );
            }
        }
    }

    #[test]
    fn target_dir_environment_uses_effective_assignment_and_wrapper_operands() {
        let reporter = super::HookReporter::new(super::OutputVisibility::None);
        for (command, expected) in [
            (
                "CARGO_TARGET_DIR=first CARGO_TARGET_DIR=last cargo build",
                "/project/last",
            ),
            (
                "env -- CARGO_TARGET_DIR=first CARGO_TARGET_DIR=last cargo check",
                "/project/last",
            ),
            (
                "env CARGO_TARGET_DIR=outer env CARGO_TARGET_DIR=inner cargo test",
                "/project/inner",
            ),
            (
                "/usr/bin/time -f CARGO_TARGET_DIR=decoy /usr/bin/env CARGO_TARGET_DIR=actual cargo build",
                "/project/actual",
            ),
            (
                "nice -n 10 env CARGO_TARGET_DIR=actual cargo build",
                "/project/actual",
            ),
            (
                "CARGO_TARGET_DIR=actual timeout -s CARGO_TARGET_DIR=decoy 300 cargo test",
                "/project/actual",
            ),
            (
                "timeout -k 5 300 env CARGO_TARGET_DIR=actual cargo test",
                "/project/actual",
            ),
            (
                "sudo CARGO_TARGET_DIR=first CARGO_TARGET_DIR=last cargo build",
                "/project/last",
            ),
            (
                "sudo -- CARGO_TARGET_DIR=first CARGO_TARGET_DIR=last cargo build",
                "/project/last",
            ),
            (
                "env CARGO_TARGET_DIR=outer rustup run nightly cargo check",
                "/project/outer",
            ),
            (
                "env -u CARGO_TARGET_DIR CARGO_TARGET_DIR=restored cargo build",
                "/project/restored",
            ),
            (
                "env -i CARGO_TARGET_DIR=restored cargo build",
                "/project/restored",
            ),
            (
                "env CARGO_TARGET_DIR=' target with spaces ' cargo build",
                "/project/ target with spaces ",
            ),
            (
                "cargo build --target-dir ' target with spaces '",
                "/project/ target with spaces ",
            ),
            ("cargo test -- CARGO_TARGET_DIR=program", "/ambient"),
            (
                "/usr/bin/time -f CARGO_TARGET_DIR=decoy cargo build",
                "/ambient",
            ),
        ] {
            let tokens = shell_words::split(command).unwrap();
            let local = super::resolve_forwarded_cargo_target_dir_with_lookup(
                Some(super::CompilationKind::CargoBuild),
                std::path::Path::new("/project"),
                &reporter,
                |_| Some("/ambient".to_string()),
                Some(&tokens),
            );
            assert_eq!(
                local.as_deref(),
                Some(std::path::Path::new(expected)),
                "{command}"
            );
        }
    }

    #[test]
    fn target_dir_environment_clear_never_resurrects_ambient_target() {
        let reporter = super::HookReporter::new(super::OutputVisibility::None);
        for command in [
            "env -i cargo build",
            "env - cargo build",
            "env -iv cargo build",
            "env -iuCARGO_TARGET_DIR cargo build",
            "env --ignore-environment cargo build",
            "env -u CARGO_TARGET_DIR cargo build",
            "env -uCARGO_TARGET_DIR cargo build",
            "env --unset CARGO_TARGET_DIR cargo build",
            "env --unset=CARGO_TARGET_DIR cargo build",
            "CARGO_TARGET_DIR=outer env -u CARGO_TARGET_DIR cargo build",
            "env CARGO_TARGET_DIR=outer env -i cargo build",
            "/usr/bin/time -p env --unset=CARGO_TARGET_DIR rustup run nightly cargo build",
        ] {
            let tokens = shell_words::split(command).unwrap();
            let local = super::resolve_forwarded_cargo_target_dir_with_lookup(
                Some(super::CompilationKind::CargoBuild),
                std::path::Path::new("/project"),
                &reporter,
                |_| panic!("{command} must not read the removed ambient target"),
                Some(&tokens),
            );
            assert_eq!(
                local.as_deref(),
                Some(std::path::Path::new("/project/target")),
                "{command}"
            );
        }
    }

    #[test]
    fn target_dir_removal_preserves_opaque_words_and_every_other_assignment() {
        let command = "/usr/bin/time -f CARGO_TARGET_DIR=decoy env CARGO_TARGET_DIR=first OTHER=keep env -- CARGO_TARGET_DIR=last cargo test -- CARGO_TARGET_DIR=program";
        let tokens = shell_words::split(command).unwrap();
        assert_eq!(
            super::extract_cargo_target_dir_from_command_tokens(&tokens).as_deref(),
            Some("last")
        );
        let stripped = super::strip_cargo_target_dir_assignments_from_command_tokens(&tokens)
            .expect("both actual assignments must be removed");
        assert_eq!(
            stripped,
            shell_words::split("/usr/bin/time -f CARGO_TARGET_DIR=decoy env OTHER=keep env -- cargo test -- CARGO_TARGET_DIR=program").unwrap()
        );
        for separator in ["", "-- "] {
            let command = format!(
                "sudo {separator}CARGO_TARGET_DIR=first OTHER=keep CARGO_TARGET_DIR=last cargo build"
            );
            let tokens = shell_words::split(&command).unwrap();
            let stripped = super::strip_cargo_target_dir_assignments_from_command_tokens(&tokens)
                .expect("sudo assignments must be removed");
            assert_eq!(
                stripped,
                shell_words::split(&format!("sudo {separator}OTHER=keep cargo build")).unwrap()
            );
        }
        for command in [
            "cargo test -- CARGO_TARGET_DIR=program",
            "/usr/bin/time -f CARGO_TARGET_DIR=decoy cargo build",
            "env -u CARGO_TARGET_DIR cargo build",
        ] {
            assert!(
                super::strip_cargo_target_dir_assignments_from_command_tokens(
                    &shell_words::split(command).unwrap()
                )
                .is_none(),
                "{command}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn target_dir_environment_matches_real_env_execution() {
        let reporter = super::HookReporter::new(super::OutputVisibility::None);
        for prefix in [
            "env CARGO_TARGET_DIR=first CARGO_TARGET_DIR=last",
            "env -i",
            "env -",
            "env -iv",
            "env -iuCARGO_TARGET_DIR",
            "env -u CARGO_TARGET_DIR",
            "env --unset=CARGO_TARGET_DIR CARGO_TARGET_DIR=restored",
            "env CARGO_TARGET_DIR=outer env -u CARGO_TARGET_DIR",
            "env CARGO_TARGET_DIR=' target with spaces '",
        ] {
            // Observe the actual shell/env semantics without invoking Cargo or
            // replacing its parser with a second model of those semantics.
            let probe = format!("{prefix} /bin/sh -c 'printf %s \"${{CARGO_TARGET_DIR-target}}\"'");
            let output = std::process::Command::new("/bin/sh")
                .args(["-c", &probe])
                .env("CARGO_TARGET_DIR", "ambient")
                .output()
                .expect("execute environment probe");
            assert!(output.status.success(), "{prefix}: {:?}", output.stderr);
            let effective = String::from_utf8(output.stdout).unwrap();
            let tokens = shell_words::split(&format!("{prefix} cargo build")).unwrap();
            let local = super::resolve_forwarded_cargo_target_dir_with_lookup(
                Some(super::CompilationKind::CargoBuild),
                std::path::Path::new("/project"),
                &reporter,
                |_| Some("ambient".to_string()),
                Some(&tokens),
            );
            assert_eq!(
                local,
                Some(std::path::Path::new("/project").join(effective)),
                "{prefix}"
            );
        }
    }

    #[test]
    fn target_dir_scope_wrappers_and_cli_precedence_agree_with_removal() {
        for command in [
            "env -- cargo build --target-dir 'caller target'",
            "/usr/bin/time -f cargo -- cargo build --target-dir='caller target'",
            "env -- rustup run nightly cargo +nightly test --target-dir 'caller target' -- --target-dir=program-value",
            "nice -n 10 cargo build --target-dir 'caller target'",
            "CARGO_TARGET_DIR=env-target cargo build --target-dir 'caller target'",
            "env -- CARGO_TARGET_DIR=env-target cargo build --target-dir 'caller target'",
        ] {
            let tokens = shell_words::split(command).unwrap();
            assert_eq!(
                super::extract_cargo_target_dir_from_command_tokens(&tokens).as_deref(),
                Some("caller target"),
                "{command}"
            );
            let (span, _) = super::cargo_target_dir_flag_span(&tokens).unwrap();
            let mut expected = tokens.clone();
            expected.drain(span);
            assert_eq!(
                super::strip_cargo_target_dir_flags_from_command_tokens(&tokens),
                Some(expected),
                "{command}"
            );
            let reporter = super::HookReporter::new(super::OutputVisibility::None);
            let local = super::resolve_forwarded_cargo_target_dir_with_lookup(
                Some(super::CompilationKind::CargoBuild),
                std::path::Path::new("/project"),
                &reporter,
                |_| Some("ambient-target".to_string()),
                Some(&tokens),
            )
            .unwrap();
            assert_eq!(local, std::path::Path::new("/project/caller target"));
            let rewritten = super::rewrite_cargo_target_dir_command_for_remote(
                command,
                Some(&tokens),
                Some(&local),
                &reporter,
            );
            assert!(
                super::cargo_target_dir_flag_span(&shell_words::split(&rewritten).unwrap())
                    .is_none(),
                "caller target-dir survived in remote Cargo argv: {rewritten}"
            );
        }
    }

    #[test]
    fn target_dir_scope_keeps_opaque_values_passthrough_and_invalid_options() {
        for option in [
            "--config",
            "--target",
            "--manifest-path",
            "-m",
            "-qm",
            "-vvm",
            "--lockfile-path",
            "--profile",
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
            "--artifact-dir",
            "--out-dir",
            "--build-dir",
        ] {
            let tokens = shell_words::split(&format!(
                "env -- cargo build {option} --target-dir=decoy --target-dir actual -- --target-dir=program"
            ))
            .unwrap();
            assert_eq!(
                super::extract_cargo_target_dir_from_command_tokens(&tokens).as_deref(),
                Some("actual"),
                "{option}"
            );
            let stripped =
                super::strip_cargo_target_dir_flags_from_command_tokens(&tokens).unwrap();
            assert!(stripped.iter().any(|word| word == "--target-dir=decoy"));
            assert_eq!(stripped.last().unwrap(), "--target-dir=program");
        }
        for command in [
            "env -- cargo test -- --target-dir=program",
            "cargo build --config --target-dir=decoy",
            "/usr/bin/time -f --target-dir=decoy cargo build",
            "env -u --target-dir=decoy cargo build",
            "printf cargo --target-dir decoy",
            "cargo build --target-dir",
            "cargo build --target-dir=",
            "cargo build --target-dir --release",
            "cargo build --target-dir one --target-dir two",
        ] {
            let tokens = shell_words::split(command).unwrap();
            assert_eq!(
                super::cargo_target_dir_flag_span(&tokens),
                None,
                "{command}"
            );
            assert_eq!(
                super::strip_cargo_target_dir_flags_from_command_tokens(&tokens),
                None,
                "{command}"
            );
        }
    }

    #[test]
    fn short_manifest_operands_preserve_target_and_original_rewrite_spans() {
        for selector in [
            vec!["-m", "crates/an app/Cargo.toml"],
            vec!["-mcrates/an app/Cargo.toml"],
            vec!["-m=crates/an app/Cargo.toml"],
            vec!["-qrm", "crates/an app/Cargo.toml"],
            vec!["-vvm=crates/an app/Cargo.toml"],
        ] {
            let mut tokens = vec!["env", "--", "cargo", "build"];
            tokens.extend(selector);
            let mut expected: Vec<_> = tokens.iter().map(|word| (*word).to_owned()).collect();
            expected.extend(["--".into(), "--target-dir=program".into()]);
            tokens.extend([
                "--target-dir",
                "actual outputs",
                "--",
                "--target-dir=program",
            ]);
            let tokens: Vec<_> = tokens.into_iter().map(str::to_owned).collect();
            assert_eq!(
                super::extract_cargo_target_dir_from_command_tokens(&tokens).as_deref(),
                Some("actual outputs")
            );
            assert_eq!(
                super::strip_cargo_target_dir_flags_from_command_tokens(&tokens),
                Some(expected)
            );
        }
        for selector in [
            "--manifest-path '--target=x86_64-pc-windows-msvc'",
            "-m '--target=x86_64-pc-windows-msvc'",
            "-qm '--target=x86_64-pc-windows-msvc'",
            "-vvm=--target=x86_64-pc-windows-msvc",
        ] {
            let command = format!("cargo build {selector} --target wasm32-unknown-unknown");
            assert_eq!(
                super::explicit_target_triple_for_command(&command).as_deref(),
                Some("wasm32-unknown-unknown"),
                "{command}"
            );
            let command = format!(
                "cargo build {selector} --config 'build.target=\"aarch64-unknown-linux-gnu\"'"
            );
            assert_eq!(
                super::explicit_target_triple_for_command(&command).as_deref(),
                Some("aarch64-unknown-linux-gnu"),
                "{command}"
            );
        }
        for command in [
            "cargo build -m Cargo.toml --manifest-path other/Cargo.toml --target-dir target",
            "cargo build --target-dir target -qm=",
        ] {
            let tokens = shell_words::split(command).unwrap();
            assert_eq!(
                super::cargo_target_dir_flag_span(&tokens),
                None,
                "{command}"
            );
        }
    }
}
