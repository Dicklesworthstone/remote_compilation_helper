//! Synchronous shell hook policy shared by the CLI and the small hook binary.
//!
//! This layer only classifies and rewrites. It never starts a runtime, contacts
//! the daemon, or executes a command. Configuration is supplied by the existing
//! source-fingerprinted loader so both entry points observe identical policy.

use crate::{
    Classification, CompilationKind, HookInput, HookOutput, OutputVisibility, RchConfig,
    classify_shell_line, declined_compilation_due_to_structure,
};
use std::borrow::Cow;
use std::time::Instant;
use tracing::{debug, info, warn};

/// Validates an optional JSON string field (`session_id`, `description`)
/// identically to `Option<String>` without allocating, even when escaped.
#[derive(Debug, Default)]
struct IgnoredOptionalStr;

impl<'de> serde::Deserialize<'de> for IgnoredOptionalStr {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OptVisitor;
        impl<'de> serde::de::Visitor<'de> for OptVisitor {
            type Value = IgnoredOptionalStr;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an optional string")
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(IgnoredOptionalStr)
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(IgnoredOptionalStr)
            }
            fn visit_some<D2: serde::Deserializer<'de>>(
                self,
                deserializer: D2,
            ) -> Result<Self::Value, D2::Error> {
                struct StrVisitor;
                impl<'de> serde::de::Visitor<'de> for StrVisitor {
                    type Value = IgnoredOptionalStr;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("a string")
                    }
                    fn visit_borrowed_str<E: serde::de::Error>(
                        self,
                        _: &'de str,
                    ) -> Result<Self::Value, E> {
                        Ok(IgnoredOptionalStr)
                    }
                    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                        Ok(IgnoredOptionalStr)
                    }
                    fn visit_string<E: serde::de::Error>(
                        self,
                        _: String,
                    ) -> Result<Self::Value, E> {
                        Ok(IgnoredOptionalStr)
                    }
                }
                deserializer.deserialize_str(StrVisitor)
            }
        }
        deserializer.deserialize_option(OptVisitor)
    }
}

/// Borrowed mirror of [`HookInput`] for zero-allocation JSON decoding on the
/// hot hook passthrough path. Preserves the exact field types and validation
/// rules of [`HookInput`] so malformed `session_id`/`description` values fail
/// open identically.
#[derive(Debug, serde::Deserialize)]
struct BorrowedHookInput<'a> {
    #[serde(default)]
    hook_event_name: crate::protocol::ShellEvent,
    #[serde(default)]
    mcp_context: Option<serde::de::IgnoredAny>,
    #[serde(borrow)]
    tool_name: Cow<'a, str>,
    #[serde(borrow)]
    tool_input: BorrowedToolInput<'a>,
    #[serde(default, rename = "session_id")]
    _session_id: IgnoredOptionalStr,
}

impl BorrowedHookInput<'_> {
    fn is_shell(&self) -> bool {
        self.mcp_context.is_none() && self.hook_event_name.matches(&self.tool_name)
    }
}

#[derive(Debug, serde::Deserialize)]
struct BorrowedToolInput<'a> {
    #[serde(borrow)]
    command: Cow<'a, str>,
    #[serde(default, rename = "description")]
    _description: IgnoredOptionalStr,
}

/// Maximum accepted request. Readers take one additional byte to detect overflow.
pub const HOOK_INPUT_LIMIT: u64 = 10 * 1024 * 1024;
pub const RCH_REQUIRE_REMOTE_ENV: &str = "RCH_REQUIRE_REMOTE";

/// Config-driven local policy, also used by explicit `rch exec` admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigLocalPolicy {
    Disabled,
    ForceLocal,
    ConflictingForceFlags,
    CargoRunLocal,
    NotAllowlisted(&'static str),
}

impl ConfigLocalPolicy {
    const DISABLED_REASON: &'static str = "rch disabled (general.enabled=false)";
    const FORCE_LOCAL_REASON: &'static str = "force_local";
    const CONFLICT_REASON: &'static str = "invalid config: force_local+force_remote";
    pub(crate) const CARGO_RUN_LOCAL_REASON: &'static str = "compilation.cargo_run_local";
    const NOT_ALLOWLISTED_SUFFIX: &'static str = "not in execution.allowlist";

    pub fn reason(self) -> String {
        match self {
            Self::Disabled => Self::DISABLED_REASON.to_owned(),
            Self::ForceLocal => Self::FORCE_LOCAL_REASON.to_owned(),
            Self::ConflictingForceFlags => Self::CONFLICT_REASON.to_owned(),
            Self::CargoRunLocal => Self::CARGO_RUN_LOCAL_REASON.to_owned(),
            Self::NotAllowlisted(base) => {
                format!("command '{base}' {}", Self::NOT_ALLOWLISTED_SUFFIX)
            }
        }
    }

    /// Explicit execution can honor announced local policy over a generic
    /// shim's strict default. Hook fallback still checks the command's own
    /// inline strict request through [`local_fallback`].
    pub fn overrides_require_remote(self) -> bool {
        !matches!(self, Self::NotAllowlisted(_))
    }

    pub fn is_policy_reason(reason: &str) -> bool {
        matches!(
            reason,
            Self::DISABLED_REASON
                | Self::FORCE_LOCAL_REASON
                | Self::CONFLICT_REASON
                | Self::CARGO_RUN_LOCAL_REASON
        ) || (reason.starts_with("command '") && reason.ends_with(Self::NOT_ALLOWLISTED_SUFFIX))
    }
}

pub fn config_local_policy(
    config: &RchConfig,
    kind: Option<CompilationKind>,
) -> Option<ConfigLocalPolicy> {
    if !config.general.enabled {
        return Some(ConfigLocalPolicy::Disabled);
    }
    if config.general.force_local && config.general.force_remote {
        return Some(ConfigLocalPolicy::ConflictingForceFlags);
    }
    if config.general.force_local {
        return Some(ConfigLocalPolicy::ForceLocal);
    }
    match kind {
        Some(CompilationKind::Job) | None => None,
        Some(kind) => {
            let base = kind.command_base();
            (!config.execution.is_allowed(base)).then_some(ConfigLocalPolicy::NotAllowlisted(base))
        }
    }
}

/// [`config_local_policy`] for a classified command. It also knows the setting
/// that keeps `cargo run` local, which the kind alone cannot show: `cargo run`
/// has the kind of `cargo build`. That setting is only a default for where the
/// program runs, so a caller who asks for a worker with the command gets one.
pub fn command_local_policy(
    config: &RchConfig,
    classification: &Classification,
    caller_requires_remote: bool,
) -> Option<ConfigLocalPolicy> {
    match config_local_policy(config, classification.kind) {
        None | Some(ConfigLocalPolicy::NotAllowlisted(_))
            if config.compilation.cargo_run_local
                && classification.is_cargo_run()
                && !caller_requires_remote =>
        {
            Some(ConfigLocalPolicy::CargoRunLocal)
        }
        policy => policy,
    }
}

/// Keep the hook's existing inline boolean grammar; a similar environment
/// parser elsewhere also accepts whitespace and is not this wire contract.
pub fn env_flag_enabled(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// The program governed by an inline strict-remote assignment, if enabled.
pub fn inline_remote_program(command: &str) -> Option<std::borrow::Cow<'_, str>> {
    let (program, value) = crate::toolchain::explicit_command_env(command, RCH_REQUIRE_REMOTE_ENV)?;
    env_flag_enabled(&value).then_some(program)
}

pub fn requires_remote_build(command: &str) -> bool {
    command.contains(RCH_REQUIRE_REMOTE_ENV)
        && crate::split_shell_commands(command).iter().any(|segment| {
            inline_remote_program(segment).is_some_and(|program| {
                let executable = program.rsplit('/').next().unwrap_or(&program);
                crate::patterns::COMPILATION_KEYWORDS.contains(&executable)
            })
        })
}

pub fn local_fallback(command: &str) -> HookOutput {
    if requires_remote_build(command) {
        HookOutput::deny(
            "RCH_REQUIRE_REMOTE requested for this build; refusing local fallback [RCH-E301]",
        )
    } else {
        HookOutput::allow()
    }
}

/// Resolve opted-in arbitrary jobs without running them or approving the
/// executable. Compilation classification has precedence at the caller.
pub fn configured_job_command(command: &str, config: &RchConfig) -> Result<Option<String>, String> {
    if config_local_policy(config, Some(CompilationKind::Job)).is_some() {
        return Ok(None);
    }
    let Some(matched) = crate::job_rules::match_command(&config.jobs, command)? else {
        return Ok(None);
    };
    let mut argv = vec!["rch".to_owned(), "exec".to_owned(), "--job".to_owned()];
    for directory in &matched.result_dirs {
        let directory = directory
            .to_str()
            .ok_or_else(|| "jobs.rules result directory is not UTF-8".to_owned())?;
        argv.push(format!("--result-dir={directory}"));
    }
    if matched.fresh_result_dirs {
        argv.push("--fresh-result-dirs".to_owned());
    }
    for tool in &matched.rule.require_tools {
        argv.push(format!("--require-tool={tool}"));
    }
    argv.push("--".to_owned());
    argv.extend(matched.argv);
    Ok(Some(shell_words::join(argv)))
}

/// A plain allow with no diagnostics or other effects, used before the old
/// monolithic CLI starts. Every substantive decision uses [`process_hook`].
pub fn fast_passthrough_allows(
    input: &str,
    load_config: impl FnOnce() -> anyhow::Result<RchConfig>,
) -> bool {
    if input.is_empty() {
        return true;
    }
    let Ok(hook_input) = serde_json::from_str::<BorrowedHookInput<'_>>(input) else {
        return false;
    };
    if !hook_input.is_shell() {
        return true;
    }
    let command = hook_input.tool_input.command.as_ref();
    if classify_shell_line(command.trim()).is_compilation
        || declined_compilation_due_to_structure(command).is_some()
        || requires_remote_build(command)
    {
        return false;
    }
    load_config()
        .ok()
        .and_then(|config| configured_job_command(command, &config).ok().flatten())
        .is_none()
}

#[derive(Clone, Copy)]
struct Reporter(OutputVisibility);

impl Reporter {
    fn summary(self, message: &str) {
        if self.0 != OutputVisibility::None {
            eprintln!("{message}");
        }
    }

    fn verbose(self, message: &str) {
        if self.0 == OutputVisibility::Verbose {
            eprintln!("{message}");
        }
    }
}

fn env_is_verbose() -> bool {
    std::env::var("RCH_VISIBILITY")
        .ok()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("verbose"))
}

/// Decide a valid hook request using the same five-tier classifier and config
/// loader as `rch`. A config read error allows ordinary commands but preserves
/// an inline strict-remote refusal. No async or rich-UI initialization is needed.
pub fn process_hook(
    input: HookInput,
    load_config: impl FnMut() -> anyhow::Result<RchConfig>,
) -> HookOutput {
    process_hook_with_jobs_hint(input, || true, load_config)
}

/// Decide a raw JSON hook request using borrowed deserialization so unescaped
/// non-shell and ordinary shell passthrough requests avoid heap string
/// allocations. Invalid JSON fails open with [`HookOutput::allow`].
pub fn process_hook_json_with_jobs_hint(
    input: &str,
    may_have_job_rules: impl FnOnce() -> bool,
    load_config: impl FnMut() -> anyhow::Result<RchConfig>,
) -> HookOutput {
    let Ok(request) = serde_json::from_str::<BorrowedHookInput<'_>>(input) else {
        return HookOutput::allow();
    };
    if !request.is_shell() {
        return HookOutput::allow();
    }
    decide_shell_command(
        request.tool_input.command.as_ref(),
        may_have_job_rules,
        load_config,
    )
}

/// Decide a valid hook request with a fast-path hint indicating whether on-disk
/// configuration could possibly enable `[jobs]` interception.
///
/// Guarantees:
/// - Non-Bash tools invoke neither `may_have_job_rules` nor `load_config`.
/// - Plain non-compilation Bash commands invoke `load_config` **0 times** when
///   `may_have_job_rules()` is `false` and the command was not declined due to
///   shell structure.
/// - Every other Bash command invokes `load_config` **at most once**.
pub fn process_hook_with_jobs_hint(
    input: HookInput,
    may_have_job_rules: impl FnOnce() -> bool,
    load_config: impl FnMut() -> anyhow::Result<RchConfig>,
) -> HookOutput {
    process_hook_command_with_jobs_hint(
        &input.tool_name,
        &input.tool_input.command,
        may_have_job_rules,
        load_config,
    )
}

/// Borrowed-slice core of [`process_hook_with_jobs_hint`].
pub fn process_hook_command_with_jobs_hint(
    tool_name: &str,
    command: &str,
    may_have_job_rules: impl FnOnce() -> bool,
    load_config: impl FnMut() -> anyhow::Result<RchConfig>,
) -> HookOutput {
    if tool_name != "Bash" {
        return HookOutput::allow();
    }
    decide_shell_command(command, may_have_job_rules, load_config)
}

fn decide_shell_command(
    command: &str,
    may_have_job_rules: impl FnOnce() -> bool,
    mut load_config: impl FnMut() -> anyhow::Result<RchConfig>,
) -> HookOutput {
    let trimmed = command.trim();
    let classify_start = Instant::now();
    let classification = classify_shell_line(trimmed);
    let classification_duration = classify_start.elapsed();

    if !classification.is_compilation {
        let structure_reason =
            crate::patterns::declined_compilation_due_to_structure_for_non_compilation(trimmed);
        let needs_job_check = may_have_job_rules();

        // Fast-path: plain non-compilation commands with no configured job rules
        // skip full config parsing completely.
        if !needs_job_check && structure_reason.is_none() {
            let duration_ms = classify_start.elapsed().as_secs_f64() * 1000.0;
            if duration_ms > 1.0 {
                warn!("Non-compilation decision exceeded 1ms budget: {duration_ms:.3}ms");
            }
            return local_fallback(command);
        }

        // Load configuration at most once and reuse across job-rule matching and
        // structure-decline reporting.
        let loaded_config = load_config().ok();
        if needs_job_check && let Some(config) = loaded_config.as_ref() {
            match configured_job_command(command, config) {
                Ok(Some(modified)) => {
                    Reporter(config.output.visibility)
                        .verbose("[RCH] delegating configured job to rch exec --job");
                    return HookOutput::rewrite_with_permission_check(modified);
                }
                Ok(None) => {}
                Err(error) => {
                    warn!("Configured job interception declined: {error}");
                    if config.output.visibility == OutputVisibility::Verbose || env_is_verbose() {
                        eprintln!("[RCH] configured job interception declined: {error}");
                    }
                }
            }
        }

        let duration_ms = classify_start.elapsed().as_secs_f64() * 1000.0;
        if duration_ms > 1.0 {
            warn!("Non-compilation decision exceeded 1ms budget: {duration_ms:.3}ms");
        }
        if let Some(structure_reason) = structure_reason {
            let force_remote = loaded_config
                .as_ref()
                .is_some_and(|config| config.general.force_remote);
            let visibility = loaded_config
                .as_ref()
                .map_or(OutputVisibility::Summary, |config| config.output.visibility);
            Reporter(visibility).summary(&format!("[RCH] local ({structure_reason})"));
            if force_remote {
                warn!(
                    "RCH declined a compilation command due to shell structure ({structure_reason}) \
                     while force_remote=true; run it as a bare command to offload"
                );
                if visibility == OutputVisibility::Verbose || env_is_verbose() {
                    eprintln!(
                        "[RCH] warning: declined compilation command due to shell structure \
                         ({structure_reason}) while force_remote=true; run it as a bare command to offload"
                    );
                }
            }
        }
        return local_fallback(command);
    }

    let config = match load_config() {
        Ok(config) => config,
        Err(error) => {
            warn!("Failed to load config: {error}, allowing local execution");
            if env_is_verbose() {
                eprintln!(
                    "[RCH] warning: failed to load config ({error}), allowing local execution"
                );
            }
            return local_fallback(command);
        }
    };
    let reporter = Reporter(config.output.visibility);
    if !config.general.enabled {
        return local_fallback(command);
    }
    if config.general.force_local && config.general.force_remote {
        warn!("Invalid config: both general.force_local and general.force_remote are set");
        reporter.summary("[RCH] local (invalid config: force_local+force_remote)");
        return local_fallback(command);
    }
    if config.general.force_local {
        reporter.summary("[RCH] local (force_local)");
        return local_fallback(command);
    }
    // In a list or a pipeline `rch exec` makes this decision for its part.
    if command_local_policy(&config, &classification, requires_remote_build(command))
        == Some(ConfigLocalPolicy::CargoRunLocal)
    {
        reporter.summary(&format!(
            "[RCH] local ({})",
            ConfigLocalPolicy::CARGO_RUN_LOCAL_REASON
        ));
        return local_fallback(command);
    }

    let duration_ms = classification_duration.as_secs_f64() * 1000.0;
    if duration_ms > 5.0 {
        warn!("Compilation decision exceeded 5ms budget: {duration_ms:.3}ms");
    }
    info!(
        "Compilation detected: {:?} (confidence: {:.2}, classified in {duration_ms:.3}ms)",
        classification.kind, classification.confidence
    );
    reporter.verbose(&format!(
        "[RCH] compile {:?} (confidence {:.2})",
        classification.kind, classification.confidence
    ));

    let confidence_threshold = if config.general.force_remote {
        reporter.verbose("[RCH] force_remote enabled: bypassing confidence threshold");
        0.0
    } else {
        config.compilation.confidence_threshold
    };
    if classification.confidence < confidence_threshold {
        reporter.summary("[RCH] local (confidence below threshold)");
        return local_fallback(command);
    }
    if let Some(kind) = classification.kind {
        let command_base = kind.command_base();
        if !config.execution.is_allowed(command_base) {
            reporter.summary(&format!(
                "[RCH] local (command '{command_base}' not in execution.allowlist)"
            ));
            return local_fallback(command);
        }
    }

    debug!("Delegating compilation to rch exec");
    reporter.verbose("[RCH] delegating to rch exec...");
    if classification.command_prefix.is_some() && classification.extracted_command.is_some() {
        for segment in crate::compound_local_compilation_segments(command) {
            if requires_remote_build(&segment) {
                return local_fallback(&segment);
            }
            reporter.summary(&format!(
                "[RCH] local (compound segment not offloadable: '{segment}')"
            ));
        }
    }
    let modified = classification.offloaded_command(command);
    if classification.command_prefix.is_some() {
        HookOutput::rewrite_with_permission_check(modified)
    } else {
        HookOutput::allow_with_modified_command(modified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(tool: &str, command: &str) -> HookInput {
        serde_json::from_value(serde_json::json!({
            "tool_name": tool, "tool_input": {"command": command}
        }))
        .unwrap()
    }

    #[test]
    fn gemini_shell_requires_the_exact_event_and_tool_before_any_config_lookup() {
        let valid = r#"{"hook_event_name":"BeforeTool","tool_name":"run_shell_command","tool_input":{"command":"cargo check"}}"#;
        let no_config = || panic!("unexpected config read");
        assert!(!fast_passthrough_allows(valid, no_config));
        let changed =
            process_hook_json_with_jobs_hint(valid, || false, || Ok(RchConfig::default()));
        let reply = changed.response_for_request(valid).unwrap().unwrap();
        let reply: serde_json::Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(
            reply["hookSpecificOutput"]["tool_input"]["command"],
            "rch exec -- cargo check"
        );
        for input in [
            valid.replace("cargo check", "git status"),
            valid.replace("BeforeTool", "AfterTool"),
            valid.replace("BeforeTool", "PreToolUse"),
            valid.replace("run_shell_command", "Bash"),
            valid.replace("run_shell_command", "run_shell_command_other"),
            valid.replace("\"hook_event_name\":\"BeforeTool\",", ""),
            valid.replace("\"BeforeTool\"", "null"),
            valid.replace("\"BeforeTool\"", r#"{"BeforeTool":null}"#),
            valid.replace(
                "\"BeforeTool\"",
                "\"BeforeTool\",\"hook_event_name\":\"BeforeTool\"",
            ),
            valid.replace("\"tool_input\"", "\"mcp_context\":{},\"tool_input\""),
        ] {
            let output = process_hook_json_with_jobs_hint(&input, || false, no_config);
            assert!(matches!(output, HookOutput::Allow(_)), "{input}");
            assert_eq!(output.response_for_request(&input).unwrap(), None);
        }
    }

    #[test]
    fn non_bash_never_reads_configuration() {
        assert!(matches!(
            process_hook(request("Read", "cargo build"), || panic!(
                "unexpected config read"
            )),
            HookOutput::Allow(_)
        ));
    }

    #[test]
    fn config_failure_preserves_inline_strict_builds_without_broadening_detection() {
        for command in [
            "RCH_REQUIRE_REMOTE=yes cargo build",
            "cd project && env RCH_REQUIRE_REMOTE=ON cargo build --artifact-dir out && cargo test",
        ] {
            assert!(
                matches!(
                    process_hook(request("Bash", command), || {
                        Err(anyhow::anyhow!("unreadable configuration"))
                    }),
                    HookOutput::Deny(_)
                ),
                "{command}"
            );
        }
        for command in [
            "cargo build",
            "RCH_REQUIRE_REMOTE=0 cargo build",
            "echo RCH_REQUIRE_REMOTE=1 cargo build",
            "RCH_REQUIRE_REMOTE=1 rch exec -- cargo check",
        ] {
            assert!(
                matches!(
                    process_hook(request("Bash", command), || {
                        Err(anyhow::anyhow!("unreadable configuration"))
                    }),
                    HookOutput::Allow(_)
                ),
                "{command}"
            );
        }
    }

    #[test]
    fn local_operator_policy_does_not_erase_a_commands_strict_request_in_the_hook() {
        for policy in [ConfigLocalPolicy::Disabled, ConfigLocalPolicy::ForceLocal] {
            let mut config = RchConfig::default();
            match policy {
                ConfigLocalPolicy::Disabled => config.general.enabled = false,
                ConfigLocalPolicy::ForceLocal => config.general.force_local = true,
                _ => unreachable!(),
            }
            assert!(policy.overrides_require_remote());
            assert!(matches!(
                process_hook(
                    request("Bash", "RCH_REQUIRE_REMOTE=true cargo test"),
                    || Ok(config.clone()),
                ),
                HookOutput::Deny(_)
            ));
            assert!(matches!(
                process_hook(request("Bash", "cargo test"), || Ok(config.clone()),),
                HookOutput::Allow(_)
            ));
        }
    }

    #[test]
    fn fast_allow_never_swallows_a_rewrite_diagnostic_or_strict_refusal() {
        for command in ["ls -la", "git status", "echo cargo build"] {
            let input = serde_json::json!({"tool_name":"Bash", "tool_input":{"command":command}})
                .to_string();
            assert!(fast_passthrough_allows(&input, || Ok(RchConfig::default())));
            assert!(matches!(
                process_hook(request("Bash", command), || Ok(RchConfig::default())),
                HookOutput::Allow(_)
            ));
        }
        for command in [
            "cargo test",
            "cargo build | tee output.log",
            "RCH_REQUIRE_REMOTE=yes cargo build --artifact-dir out",
        ] {
            let input = serde_json::json!({"tool_name":"Bash", "tool_input":{"command":command}})
                .to_string();
            assert!(
                !fast_passthrough_allows(&input, || Ok(RchConfig::default())),
                "{command}"
            );
        }
    }

    #[test]
    fn non_compilation_declined_due_to_structure_loads_config_at_most_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = AtomicUsize::new(0);
        let output = process_hook(request("Bash", "cargo build | sh ; cargo clean"), || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(RchConfig::default())
        });
        assert!(matches!(output, HookOutput::Allow(_)));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "process_hook must never call load_config twice on structure-declined commands"
        );
    }

    #[test]
    fn non_compilation_with_no_job_rules_hint_skips_config_load_completely() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Non-Bash tool invokes neither may_have_job_rules nor load_config.
        let non_bash_hint_calls = AtomicUsize::new(0);
        let non_bash_load_calls = AtomicUsize::new(0);
        let non_bash = process_hook_with_jobs_hint(
            request("Read", "cargo build"),
            || {
                non_bash_hint_calls.fetch_add(1, Ordering::SeqCst);
                true
            },
            || {
                non_bash_load_calls.fetch_add(1, Ordering::SeqCst);
                Ok(RchConfig::default())
            },
        );
        assert!(matches!(non_bash, HookOutput::Allow(_)));
        assert_eq!(non_bash_hint_calls.load(Ordering::SeqCst), 0);
        assert_eq!(non_bash_load_calls.load(Ordering::SeqCst), 0);

        let calls = AtomicUsize::new(0);
        let output = process_hook_with_jobs_hint(
            request("Bash", "git status --short"),
            || false,
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(RchConfig::default())
            },
        );
        assert!(matches!(output, HookOutput::Allow(_)));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "ordinary non-compilation command with no job rules must not call load_config"
        );

        // Structure-declined compilation still loads config once for visibility/force_remote.
        let declined_calls = AtomicUsize::new(0);
        let declined = process_hook_with_jobs_hint(
            request("Bash", "cargo check | sh || echo failed"),
            || false,
            || {
                declined_calls.fetch_add(1, Ordering::SeqCst);
                Ok(RchConfig::default())
            },
        );
        assert!(matches!(declined, HookOutput::Allow(_)));
        assert_eq!(declined_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn borrowed_json_path_matches_owned_hook_input_and_handles_escapes_and_types() {
        // Unescaped ordinary command borrows directly without touching load_config.
        let unescaped = r#"{"tool_name":"Bash","tool_input":{"command":"git status --short"},"session_id":"s1"}"#;
        let parsed: BorrowedHookInput<'_> = serde_json::from_str(unescaped).unwrap();
        assert!(matches!(parsed.tool_name, Cow::Borrowed("Bash")));
        assert!(matches!(
            parsed.tool_input.command,
            Cow::Borrowed("git status --short")
        ));
        assert!(matches!(
            process_hook_json_with_jobs_hint(unescaped, || false, || panic!("unexpected load")),
            HookOutput::Allow(_)
        ));
        // Null and missing optional fields are accepted without allocation.
        let with_null = r#"{"tool_name":"Bash","tool_input":{"command":"ls","description":null},"session_id":null}"#;
        assert!(serde_json::from_str::<BorrowedHookInput<'_>>(with_null).is_ok());

        // Escaped compilation command decodes to Cow::Owned and still rewrites.
        let escaped = r#"{"tool_name":"Bash","tool_input":{"command":"cargo test -- \"with quotes\"","description":"run \"tests\""},"session_id":"s\"2"}"#;
        let out = process_hook_json_with_jobs_hint(escaped, || false, || Ok(RchConfig::default()));
        match out {
            HookOutput::AllowWithModifiedCommand(modified) => {
                assert_eq!(
                    modified.hook_specific_output.updated_input.command,
                    "rch exec -- cargo test -- \"with quotes\""
                );
            }
            other => panic!("expected AllowWithModifiedCommand, got {other:?}"),
        }

        // Wrong type on optional session_id or description fails open identically to HookInput.
        for malformed in [
            r#"{"tool_name":"Bash","tool_input":{"command":"cargo build"},"session_id":123}"#,
            r#"{"tool_name":"Bash","tool_input":{"command":"cargo build","description":false}}"#,
        ] {
            assert!(serde_json::from_str::<HookInput>(malformed).is_err());
            assert!(matches!(
                process_hook_json_with_jobs_hint(
                    malformed,
                    || true,
                    || panic!("malformed JSON must fail open before config")
                ),
                HookOutput::Allow(_)
            ));
        }
    }
}
