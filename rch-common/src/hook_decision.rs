//! Synchronous PreToolUse policy shared by the CLI and the small hook binary.
//!
//! This layer only classifies and rewrites. It never starts a runtime, contacts
//! the daemon, or executes a command. Configuration is supplied by the existing
//! source-fingerprinted loader so both entry points observe identical policy.

use crate::{
    CompilationKind, HookInput, HookOutput, OutputVisibility, RchConfig, classify_command,
    declined_compilation_due_to_structure,
};
use std::time::Instant;
use tracing::{debug, info, warn};

/// Maximum stdin bytes consumed by either hook entry point.
pub const HOOK_INPUT_LIMIT: u64 = 10 * 1024 * 1024;
pub const RCH_REQUIRE_REMOTE_ENV: &str = "RCH_REQUIRE_REMOTE";

/// Config-driven local policy, also used by explicit `rch exec` admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigLocalPolicy {
    Disabled,
    ForceLocal,
    ConflictingForceFlags,
    NotAllowlisted(&'static str),
}

impl ConfigLocalPolicy {
    const DISABLED_REASON: &'static str = "rch disabled (general.enabled=false)";
    const FORCE_LOCAL_REASON: &'static str = "force_local";
    const CONFLICT_REASON: &'static str = "invalid config: force_local+force_remote";
    const NOT_ALLOWLISTED_SUFFIX: &'static str = "not in execution.allowlist";

    pub fn reason(self) -> String {
        match self {
            Self::Disabled => Self::DISABLED_REASON.to_owned(),
            Self::ForceLocal => Self::FORCE_LOCAL_REASON.to_owned(),
            Self::ConflictingForceFlags => Self::CONFLICT_REASON.to_owned(),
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
            Self::DISABLED_REASON | Self::FORCE_LOCAL_REASON | Self::CONFLICT_REASON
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
    let Ok(hook_input) = serde_json::from_str::<HookInput>(input) else {
        return false;
    };
    if hook_input.tool_name != "Bash" {
        return true;
    }
    let command = &hook_input.tool_input.command;
    if classify_command(command.trim()).is_compilation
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
    mut load_config: impl FnMut() -> anyhow::Result<RchConfig>,
) -> HookOutput {
    if input.tool_name != "Bash" {
        return HookOutput::allow();
    }
    let command = &input.tool_input.command;
    let trimmed = command.trim();
    let classify_start = Instant::now();
    let classification = classify_command(trimmed);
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
    let modified = if let (Some(prefix), Some(extracted)) = (
        &classification.command_prefix,
        &classification.extracted_command,
    ) {
        for segment in crate::compound_local_compilation_segments(command) {
            if requires_remote_build(&segment) {
                return local_fallback(&segment);
            }
            reporter.summary(&format!(
                "[RCH] local (compound segment not offloadable: '{segment}')"
            ));
        }
        format!("{prefix}rch exec -- {extracted}")
    } else {
        format!("rch exec -- {command}")
    };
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
        let output = process_hook(request("Bash", "cargo build ; cargo test"), || {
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
            request("Bash", "cargo check || echo failed"),
            || false,
            || {
                declined_calls.fetch_add(1, Ordering::SeqCst);
                Ok(RchConfig::default())
            },
        );
        assert!(matches!(declined, HookOutput::Allow(_)));
        assert_eq!(declined_calls.load(Ordering::SeqCst), 1);
    }
}
