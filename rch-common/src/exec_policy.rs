//! Explicit-exec policy for non-compilation commands
//! (bd-session-history-remediation-ocv9i.13.2).
//!
//! There are two execution contexts and they must behave differently:
//!
//! - **Hook mode** (the PreToolUse hook): a non-compilation command stays
//!   local and fail-open — RCH must never get in the way of a command the agent
//!   didn't ask it to offload.
//! - **Explicit `rch exec`**: the user explicitly asked RCH to participate, so
//!   silence is wrong. The output must say clearly whether RCH will **reject**
//!   the command, **run it remotely** by explicit override, or **run it locally**
//!   as a fallback — and the policy is deliberately conservative for commands
//!   that mutate local state (formatting, installs), which must never be
//!   shipped to a worker where the mutation would land on the wrong filesystem.
//!
//! [`decide_exec_policy`] is the pure decision; [`ExecDecision`] carries the
//! disposition and the operator/agent-facing message.

use serde::{Deserialize, Serialize};

use crate::patterns::classify_command;
use crate::{CompilationKind, RemoteTestThreads};

/// Stamp the same managed environment onto an RCH-owned worker probe shell.
/// Exporting covers every command in a compound probe, including rustup's
/// toolchain child. Never prepend this to a caller's local command before its
/// placement policy has authorized execution.
#[must_use]
pub fn managed_cargo_shell_exports() -> String {
    crate::MANAGED_CARGO_ENV
        .iter()
        .map(|(key, value)| {
            format!(
                "export {key}={}; ",
                shell_escape::escape(std::borrow::Cow::Borrowed(*value))
            )
        })
        .collect()
}

/// Recognize a single Cargo banner. Keep distribution metadata and nightly
/// suffixes intact. Older worker facts may omit the patch number.
#[must_use]
pub fn cargo_version_line(output: &str) -> Option<&str> {
    let line = output.strip_suffix('\n').unwrap_or(output);
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.chars().any(char::is_control) {
        return None;
    }
    let core = line.strip_prefix("cargo ")?.split([' ', '-', '+']).next()?;
    let mut parts = core.split('.');
    let numeric = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    (numeric(parts.next()?)
        && numeric(parts.next()?)
        && parts.next().is_none_or(numeric)
        && parts.next().is_none())
    .then_some(line)
}

/// Shell counterpart of [`cargo_version_line`] for workers probed over SSH.
/// Bound the capture even for a noisy shim. Append the child's status before
/// piping to head so a failed Cargo with plausible stdout still fails with its
/// original status. Use the system utility path even on a minimal service PATH.
pub const CARGO_VERSION_PROBE_SHELL: &str = r#"
rch_cargo_version() (
    rch_cv=$({ "$@" --version; printf '\n%s' "$?"; } | command -p head -c 16385) || exit $?
    LC_ALL=C
    rch_lf='
'
    rch_cr=$(printf '\r')
    if [ "${#rch_cv}" -le 16384 ]; then
        rch_status=${rch_cv##*"$rch_lf"}
        [ "$rch_status" = 0 ] || exit "$rch_status"
        rch_cv=${rch_cv%"$rch_lf"*}
        rch_cv=${rch_cv%"$rch_lf"}
        rch_cv=${rch_cv%"$rch_cr"}
        case "$rch_cv" in
            *[[:cntrl:]]*) ;;
            'cargo '*)
                rch_core=${rch_cv#cargo }
                rch_core=${rch_core%%[ +\-]*}
                case "$rch_core" in
                    *[!0-9.]*|.*|*.|*..*|*.*.*.*) ;;
                    *.*) printf '%s\n' "$rch_cv"; exit 0 ;;
                esac ;;
        esac
    fi
    printf '%s\n' 'invalid Cargo version output' >&2
    exit 1
)
"#;

/// Default test harness concurrency to the current attempt's admitted CPU slots.
///
/// The caller must only use this POSIX-shell fragment for non-Windows workers.
/// A nonempty worker-session value is preserved, while an inline assignment or
/// runner flag remains free to override the default. No caller command is parsed
/// or rewritten. Generic jobs receive both defaults for test runners they spawn.
#[must_use]
pub fn remote_test_threads_shell_exports(
    policy: RemoteTestThreads,
    kind: Option<CompilationKind>,
    granted_slots: Option<u32>,
) -> String {
    let Some(threads) = policy.for_grant(granted_slots) else {
        return String::new();
    };
    let variables: &[&str] = match kind {
        Some(CompilationKind::CargoTest) => &["RUST_TEST_THREADS"],
        Some(CompilationKind::CargoNextest) => &["NEXTEST_TEST_THREADS"],
        Some(CompilationKind::Job) => &["RUST_TEST_THREADS", "NEXTEST_TEST_THREADS"],
        _ => return String::new(),
    };
    variables
        .iter()
        .map(|variable| {
            format!(
                "if [ -z \"${{{variable}:-}}\" ]; then {variable}={threads}; export {variable}; fi; "
            )
        })
        .collect()
}

/// What RCH will do with the command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecDisposition {
    /// Run on a remote worker (a compilation, or an explicit safe override).
    RunRemote,
    /// Run locally as a fallback (non-compilation, or a state-mutating command
    /// that must stay local).
    RunLocalFallback,
    /// Refuse to run (proof mode cannot prove a non-compilation command).
    Reject,
}

impl ExecDisposition {
    /// Stable lowercase token.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ExecDisposition::RunRemote => "run_remote",
            ExecDisposition::RunLocalFallback => "run_local_fallback",
            ExecDisposition::Reject => "reject",
        }
    }
}

/// The execution context + explicit overrides for the policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecContext {
    /// True for explicit `rch exec`; false for the PreToolUse hook.
    pub explicit_exec: bool,
    /// Proof/strict-remote mode is in force.
    pub proof_mode: bool,
    /// An explicit force-remote override (`RCH_FORCE_REMOTE`).
    pub force_remote: bool,
}

impl ExecContext {
    /// The hook context (non-explicit), fail-open by default.
    #[must_use]
    pub fn hook() -> Self {
        Self {
            explicit_exec: false,
            proof_mode: false,
            force_remote: false,
        }
    }

    /// A plain explicit `rch exec` context.
    #[must_use]
    pub fn explicit() -> Self {
        Self {
            explicit_exec: true,
            proof_mode: false,
            force_remote: false,
        }
    }
}

/// The policy decision plus its message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecDecision {
    pub disposition: ExecDisposition,
    pub is_compilation: bool,
    /// Whether the command mutates local state (formatting, installs, …).
    pub mutates_local_state: bool,
    /// Clear operator/agent-facing message.
    pub message: String,
}

/// Known commands that mutate the local working tree (so they must never be
/// shipped to a worker). Matched as a normalized `<tool> <subcommand>` pair, so
/// an `env VAR=… ` prefix or extra flags do not hide them.
const LOCAL_MUTATING: &[(&str, &str)] = &[
    ("cargo", "fmt"),
    ("cargo", "fix"),
    ("cargo", "add"),
    ("cargo", "remove"),
    ("cargo", "update"),
    ("bun", "install"),
    ("bun", "add"),
    ("bun", "remove"),
    ("npm", "install"),
    ("npm", "ci"),
    ("pnpm", "install"),
    ("yarn", "install"),
];

/// Whether `command` is a known local-state-mutating command. Skips leading
/// `env VAR=value` assignments and any flags between the tool and subcommand.
#[must_use]
pub fn mutates_local_state(command: &str) -> bool {
    let mut tokens = command.split_whitespace().peekable();
    // Skip a leading `env` and its `VAR=value` assignments.
    if tokens.peek() == Some(&"env") {
        tokens.next();
        while tokens
            .peek()
            .is_some_and(|t| t.contains('=') && !t.starts_with('-'))
        {
            tokens.next();
        }
    }
    // Skip any remaining leading `VAR=value` assignments (env-style without `env`).
    while tokens
        .peek()
        .is_some_and(|t| t.contains('=') && !t.starts_with('-') && !t.contains('/'))
    {
        tokens.next();
    }
    let Some(tool) = tokens.next() else {
        return false;
    };
    // First token after the tool that is neither a flag nor a `+toolchain`
    // override is the subcommand — without skipping `+toolchain`, `cargo
    // +nightly fmt` would be read with subcommand `+nightly` and the mutating
    // `fmt` would go undetected (and could be shipped remote under force-remote).
    let subcommand = tokens.find(|t| !t.starts_with('-') && !t.starts_with('+'));
    let Some(subcommand) = subcommand else {
        return false;
    };
    LOCAL_MUTATING
        .iter()
        .any(|(t, s)| *t == tool && *s == subcommand)
}

/// Decide the explicit-exec policy for a command. Pure and total.
#[must_use]
pub fn decide_exec_policy(command: &str, ctx: &ExecContext) -> ExecDecision {
    let is_compilation = classify_command(command).is_compilation;
    let mutates = mutates_local_state(command);

    let (disposition, message): (ExecDisposition, String) = if is_compilation {
        // Compilation offloads in both contexts (the normal path).
        (
            ExecDisposition::RunRemote,
            "compilation command — running on a remote worker".to_string(),
        )
    } else if !ctx.explicit_exec {
        // Hook mode: non-compilation stays local, fail-open, silently.
        (
            ExecDisposition::RunLocalFallback,
            "non-compilation in hook mode — running locally (fail-open)".to_string(),
        )
    } else if ctx.proof_mode {
        // Explicit proof mode can't prove a non-compilation command.
        (
            ExecDisposition::Reject,
            "proof mode requires a provable remote compilation; this command cannot be proven — rejected".to_string(),
        )
    } else if mutates {
        // Conservative: a state-mutating command must run where the state lives.
        (
            ExecDisposition::RunLocalFallback,
            "non-compilation that mutates local state — running locally (never shipped to a worker)".to_string(),
        )
    } else if ctx.force_remote {
        // Explicit override for a safe, non-mutating command.
        (
            ExecDisposition::RunRemote,
            "non-compilation, but RCH_FORCE_REMOTE set and command is side-effect-safe — running remotely by explicit override".to_string(),
        )
    } else {
        // Default explicit-exec fallback.
        (
            ExecDisposition::RunLocalFallback,
            "non-compilation under explicit rch exec — running locally as fallback".to_string(),
        )
    };

    ExecDecision {
        disposition,
        is_compilation,
        mutates_local_state: mutates,
        message,
    }
}

/// Decide whether an explicit command may run locally on a client without a
/// supported remote transport. This is not the fail-open PreToolUse policy.
///
/// The caller supplies the already-loaded configuration and the two original
/// environment values. Presence matters: an explicit `RCH_REQUIRE_REMOTE=0`
/// or `RCH_FORCE_REMOTE=0` overrides the dispatcher default, but never a
/// configured prohibition on compilation fallback. Force-remote preference
/// alone is not strict-remote policy.
///
/// Selected-source, job, worker-pin and verified-tool requests must be refused
/// by the transport before calling this function. Explicit local configuration
/// cannot satisfy those guarantees. This function performs no I/O and never
/// grants remote execution authority.
///
/// # Errors
/// Returns a stable policy reason when no local command may be started.
pub fn unavailable_remote_fallback(
    command: &str,
    config: &crate::RchConfig,
    require_remote_env: Option<&str>,
    force_remote_env: Option<&str>,
) -> Result<&'static str, &'static str> {
    // As in Unix exec and admit, an inline request belongs to this command.
    // A configured local override can only supersede an inherited default.
    if crate::hook_decision::inline_remote_program(command).is_some() {
        return Err("inline RCH_REQUIRE_REMOTE");
    }
    let require_remote = require_remote_env.is_some_and(crate::hook_decision::env_flag_enabled);
    let classification = classify_command(command);
    // Like explicit Unix exec, ordinary non-compilation commands stay local,
    // but an explicit strict-remote request never silently runs them there.
    if !classification.is_compilation {
        return if require_remote {
            Err("RCH_REQUIRE_REMOTE")
        } else {
            Ok("non-compilation command")
        };
    }
    if config.general.force_local && config.general.force_remote {
        return Err("invalid config: force_local+force_remote");
    }
    // A deliberate local placement is not silent fallback. These settings
    // outrank ambient strict-remote intent, as in the Unix config policy.
    if !config.general.enabled {
        return Ok("rch disabled (general.enabled=false)");
    }
    if config.general.force_local {
        return Ok("force_local");
    }
    if config.compilation.cargo_run_local && classification.is_cargo_run() {
        return Ok(crate::hook_decision::ConfigLocalPolicy::CARGO_RUN_LOCAL_REASON);
    }
    if require_remote {
        return Err("RCH_REQUIRE_REMOTE");
    }
    if config.general.role == crate::BoxRole::Dispatcher
        && require_remote_env.is_none()
        && force_remote_env.is_none()
    {
        return Err("role=dispatcher");
    }
    if !config.compilation.allow_local_fallback {
        return Err("compilation.allow_local_fallback=false");
    }
    // An allowlist exclusion is not an explicit local override of any of the
    // refusals above. Do not mislabel it as a transport connectivity problem.
    if classification
        .kind
        .is_some_and(|kind| !config.execution.is_allowed(kind.command_base()))
    {
        return Ok("command not in execution.allowlist");
    }
    Ok("remote transport unavailable")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn managed_cargo_environment_replaces_inherited_markers_for_each_child() {
        let script = format!(
            "{}sh -c 'printf \"%s:%s\\n\" \"$RCH_CARGO_WRAPPER_BYPASS\" \"$RCH_CARGO_WRAPPER_ORIGIN\"'; \
sh -c 'printf \"%s:%s\\n\" \"$RCH_CARGO_WRAPPER_BYPASS\" \"$RCH_CARGO_WRAPPER_ORIGIN\"'",
            managed_cargo_shell_exports()
        );
        let output = std::process::Command::new("/bin/sh")
            .args(["-c", &script])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("RCH_CARGO_WRAPPER_BYPASS", "0")
            .env("RCH_CARGO_WRAPPER_ORIGIN", "caller")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"1:rch\n1:rch\n");
    }

    #[cfg(unix)]
    fn run_test_threads_shell(
        policy: RemoteTestThreads,
        kind: Option<CompilationKind>,
        grant: Option<u32>,
        inherited: &[(&str, &str)],
        command: &str,
    ) -> String {
        let script = format!(
            "{}{command}",
            remote_test_threads_shell_exports(policy, kind, grant)
        );
        let output = std::process::Command::new("/bin/sh")
            .args(["-eu", "-c", &script])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .envs(inherited.iter().copied())
            .output()
            .unwrap();
        assert!(output.status.success(), "script: {script}\n{output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    #[cfg(unix)]
    const PRINT_CHILD_TEST_THREADS: &str = "/bin/sh -c 'printf \"%s:%s\\n\" \"${RUST_TEST_THREADS-unset}\" \"${NEXTEST_TEST_THREADS-unset}\"'";

    #[cfg(unix)]
    #[test]
    fn remote_test_threads_exports_matching_runner_default_to_children() {
        for (kind, expected) in [
            (CompilationKind::CargoTest, "4:unset\n"),
            (CompilationKind::CargoNextest, "unset:4\n"),
            (CompilationKind::Job, "4:4\n"),
        ] {
            assert_eq!(
                run_test_threads_shell(
                    RemoteTestThreads::Slots,
                    Some(kind),
                    Some(4),
                    &[],
                    PRINT_CHILD_TEST_THREADS,
                ),
                expected,
                "{kind:?}"
            );
        }
        assert_eq!(
            run_test_threads_shell(
                RemoteTestThreads::Fixed(8),
                Some(CompilationKind::Job),
                Some(2),
                &[],
                PRINT_CHILD_TEST_THREADS,
            ),
            "2:2\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn remote_test_threads_preserves_worker_and_inline_overrides() {
        assert_eq!(
            run_test_threads_shell(
                RemoteTestThreads::Slots,
                Some(CompilationKind::Job),
                Some(4),
                &[("RUST_TEST_THREADS", "12"), ("NEXTEST_TEST_THREADS", "3")],
                PRINT_CHILD_TEST_THREADS,
            ),
            "12:3\n"
        );
        assert_eq!(
            run_test_threads_shell(
                RemoteTestThreads::Slots,
                Some(CompilationKind::Job),
                Some(4),
                &[("RUST_TEST_THREADS", ""), ("NEXTEST_TEST_THREADS", "")],
                PRINT_CHILD_TEST_THREADS,
            ),
            "4:4\n"
        );
        let inline =
            format!("RUST_TEST_THREADS=9 NEXTEST_TEST_THREADS=7 {PRINT_CHILD_TEST_THREADS}");
        assert_eq!(
            run_test_threads_shell(
                RemoteTestThreads::Slots,
                Some(CompilationKind::Job),
                Some(4),
                &[("RUST_TEST_THREADS", "12")],
                &inline,
            ),
            "9:7\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn remote_test_threads_skips_disabled_ungranted_and_non_test_commands() {
        for (policy, kind, grant) in [
            (RemoteTestThreads::Off, Some(CompilationKind::Job), Some(4)),
            (
                RemoteTestThreads::Slots,
                Some(CompilationKind::CargoTest),
                None,
            ),
            (
                RemoteTestThreads::Slots,
                Some(CompilationKind::CargoNextest),
                Some(0),
            ),
            (
                RemoteTestThreads::Fixed(3),
                Some(CompilationKind::Job),
                None,
            ),
            (
                RemoteTestThreads::Fixed(0),
                Some(CompilationKind::Job),
                Some(4),
            ),
            (
                RemoteTestThreads::Slots,
                Some(CompilationKind::CargoBuild),
                Some(4),
            ),
            (RemoteTestThreads::Slots, None, Some(4)),
        ] {
            assert!(remote_test_threads_shell_exports(policy, kind, grant).is_empty());
            assert_eq!(
                run_test_threads_shell(policy, kind, grant, &[], PRINT_CHILD_TEST_THREADS),
                "unset:unset\n"
            );
        }
    }

    #[test]
    fn cargo_fmt_runs_local_and_is_flagged_mutating() {
        assert!(mutates_local_state("cargo fmt"));
        let d = decide_exec_policy("cargo fmt", &ExecContext::explicit());
        assert_eq!(d.disposition, ExecDisposition::RunLocalFallback);
        assert!(d.mutates_local_state);
        assert!(!d.is_compilation);
        assert!(d.message.contains("locally"));
    }

    #[test]
    fn cargo_fmt_stays_local_even_with_force_remote() {
        // Conservative: force-remote must NOT ship a state-mutating command.
        let ctx = ExecContext {
            explicit_exec: true,
            proof_mode: false,
            force_remote: true,
        };
        let d = decide_exec_policy("cargo fmt", &ctx);
        assert_eq!(d.disposition, ExecDisposition::RunLocalFallback);
    }

    #[test]
    fn env_prefixed_cargo_fmt_is_still_detected() {
        // `env CARGO_TARGET_DIR=... cargo fmt` must not hide the mutation.
        assert!(mutates_local_state("env CARGO_TARGET_DIR=/tmp/t cargo fmt"));
        let d = decide_exec_policy(
            "env CARGO_TARGET_DIR=/tmp/t cargo fmt",
            &ExecContext::explicit(),
        );
        assert_eq!(d.disposition, ExecDisposition::RunLocalFallback);
        assert!(d.mutates_local_state);
    }

    #[test]
    fn bun_install_runs_local() {
        assert!(mutates_local_state("bun install"));
        let d = decide_exec_policy("bun install", &ExecContext::explicit());
        assert_eq!(d.disposition, ExecDisposition::RunLocalFallback);
        assert!(d.mutates_local_state);
    }

    #[test]
    fn explicit_proof_mode_rejects_non_compilation() {
        let ctx = ExecContext {
            explicit_exec: true,
            proof_mode: true,
            force_remote: false,
        };
        let d = decide_exec_policy("ls -la", &ctx);
        assert_eq!(d.disposition, ExecDisposition::Reject);
        assert!(d.message.contains("rejected"));
    }

    #[test]
    fn proof_mode_rejects_even_state_mutating() {
        // Proof mode is the strongest: it rejects rather than silently running
        // a non-compilation locally.
        let ctx = ExecContext {
            explicit_exec: true,
            proof_mode: true,
            force_remote: false,
        };
        assert_eq!(
            decide_exec_policy("cargo fmt", &ctx).disposition,
            ExecDisposition::Reject
        );
    }

    #[test]
    fn hook_mode_non_compilation_is_local_failopen() {
        let d = decide_exec_policy("ls -la", &ExecContext::hook());
        assert_eq!(d.disposition, ExecDisposition::RunLocalFallback);
        assert!(d.message.contains("fail-open"));
    }

    #[test]
    fn compilation_runs_remote() {
        let d = decide_exec_policy("cargo build --release", &ExecContext::explicit());
        assert_eq!(d.disposition, ExecDisposition::RunRemote);
        assert!(d.is_compilation);
    }

    #[test]
    fn safe_non_compilation_with_force_remote_runs_remote() {
        let ctx = ExecContext {
            explicit_exec: true,
            proof_mode: false,
            force_remote: true,
        };
        // A side-effect-safe non-compilation honored by explicit override.
        let d = decide_exec_policy("echo hello", &ctx);
        assert_eq!(d.disposition, ExecDisposition::RunRemote);
        assert!(!d.mutates_local_state);
        assert!(d.message.contains("override"));
    }

    #[test]
    fn plain_explicit_non_compilation_falls_back_local() {
        let d = decide_exec_policy("echo hi", &ExecContext::explicit());
        assert_eq!(d.disposition, ExecDisposition::RunLocalFallback);
    }

    #[test]
    fn non_mutating_tool_is_not_flagged() {
        assert!(!mutates_local_state("cargo build"));
        assert!(!mutates_local_state("ls -la"));
        assert!(!mutates_local_state("bun test"));
    }

    #[test]
    fn decision_serializes_with_stable_tokens() {
        let d = decide_exec_policy("cargo fmt", &ExecContext::explicit());
        let v = serde_json::to_value(&d).unwrap();
        assert_eq!(v["disposition"], "run_local_fallback");
        assert_eq!(v["mutates_local_state"], true);
        let back: ExecDecision = serde_json::from_value(v).unwrap();
        assert_eq!(back, d);
    }

    fn fallback_config() -> crate::RchConfig {
        let mut config = crate::RchConfig::default();
        config.general.enabled = true;
        config.general.force_local = false;
        config.general.force_remote = false;
        config.general.role = crate::BoxRole::Hybrid;
        config.compilation.allow_local_fallback = true;
        config
    }

    #[test]
    fn unavailable_transport_strict_exec_refuses_builds_and_non_compilations() {
        let config = fallback_config();
        for command in [
            "cargo build",
            "cargo test",
            "go build ./...",
            "echo hello",
            "cargo fmt",
        ] {
            for flag in ["1", "true", "TRUE", "yes", "on"] {
                assert_eq!(
                    unavailable_remote_fallback(command, &config, Some(flag), None),
                    Err("RCH_REQUIRE_REMOTE"),
                    "{command}: {flag}",
                );
            }
        }
    }

    #[test]
    fn unavailable_transport_honors_inline_strictness_before_local_overrides() {
        let mut config = fallback_config();
        config.general.force_local = true;
        for command in [
            "RCH_REQUIRE_REMOTE=1 cargo build",
            "env RCH_REQUIRE_REMOTE=YES echo hello",
            "env 'RCH_REQUIRE_REMOTE=on' cargo test",
        ] {
            assert_eq!(
                unavailable_remote_fallback(command, &config, Some("0"), None),
                Err("inline RCH_REQUIRE_REMOTE"),
                "{command}",
            );
        }
        for command in [
            "echo RCH_REQUIRE_REMOTE=1",
            "env RCH_REQUIRE_REMOTE=false echo hello",
            "env RCH_REQUIRE_REMOTE=1 env -u RCH_REQUIRE_REMOTE echo hello",
        ] {
            assert_eq!(
                unavailable_remote_fallback(command, &config, None, None),
                Ok("non-compilation command"),
                "{command}",
            );
        }
    }

    #[test]
    fn unavailable_transport_dispatcher_defaults_apply_only_to_compilations() {
        let mut config = fallback_config();
        config.general.role = crate::BoxRole::Dispatcher;
        assert_eq!(
            unavailable_remote_fallback("cargo build", &config, None, None),
            Err("role=dispatcher"),
        );
        assert_eq!(
            unavailable_remote_fallback("echo hello", &config, None, None),
            Ok("non-compilation command"),
        );
        for flag in ["0", "false", "FALSE", "no", "off"] {
            assert!(unavailable_remote_fallback("cargo build", &config, Some(flag), None).is_ok());
            assert!(unavailable_remote_fallback("cargo build", &config, None, Some(flag)).is_ok());
        }
        assert_eq!(
            unavailable_remote_fallback("cargo build", &config, Some("1"), Some("0")),
            Err("RCH_REQUIRE_REMOTE"),
        );
    }

    #[test]
    fn unavailable_transport_no_fallback_cannot_be_overridden_by_force_preference() {
        let mut config = fallback_config();
        config.compilation.allow_local_fallback = false;
        for role in [
            crate::BoxRole::Hybrid,
            crate::BoxRole::Worker,
            crate::BoxRole::Dispatcher,
        ] {
            config.general.role = role;
            for force_remote in [false, true] {
                config.general.force_remote = force_remote;
                for flag in ["0", "1"] {
                    assert_eq!(
                        unavailable_remote_fallback("cargo build", &config, Some("0"), Some(flag)),
                        Err("compilation.allow_local_fallback=false"),
                    );
                }
            }
        }
    }

    #[test]
    fn unavailable_transport_explicit_local_config_is_not_fallback() {
        for enabled in [false, true] {
            let mut config = fallback_config();
            config.general.enabled = enabled;
            config.general.force_local = enabled;
            config.general.role = crate::BoxRole::Dispatcher;
            config.compilation.allow_local_fallback = false;
            assert_eq!(
                unavailable_remote_fallback("cargo build", &config, Some("1"), None),
                Ok(if enabled {
                    "force_local"
                } else {
                    "rch disabled (general.enabled=false)"
                }),
            );
            // Explicit exec classifies non-compilations before config-local
            // overrides; strict non-compilation requests remain refusals.
            assert_eq!(
                unavailable_remote_fallback("echo hello", &config, Some("1"), None),
                Err("RCH_REQUIRE_REMOTE"),
            );
        }
    }

    #[test]
    fn unavailable_transport_keeps_cargo_run_local_only_by_its_setting() {
        let mut config = fallback_config();
        config.general.role = crate::BoxRole::Dispatcher;
        config.compilation.allow_local_fallback = false;
        for (setting, command, expected) in [
            (false, "cargo run", Err("RCH_REQUIRE_REMOTE")),
            (true, "cargo run", Ok("compilation.cargo_run_local")),
            (
                true,
                "cargo +nightly r -- --port 80",
                Ok("compilation.cargo_run_local"),
            ),
            (true, "cargo build", Err("RCH_REQUIRE_REMOTE")),
            (true, "cargo test run", Err("RCH_REQUIRE_REMOTE")),
            (
                true,
                "RCH_REQUIRE_REMOTE=1 cargo run",
                Err("inline RCH_REQUIRE_REMOTE"),
            ),
        ] {
            config.compilation.cargo_run_local = setting;
            assert_eq!(
                unavailable_remote_fallback(command, &config, Some("1"), None),
                expected,
                "{command} with cargo_run_local={setting}",
            );
        }
    }

    #[test]
    fn unavailable_transport_force_remote_is_not_require_remote() {
        let mut config = fallback_config();
        config.general.force_remote = true;
        for flag in [None, Some("0"), Some("1")] {
            assert!(unavailable_remote_fallback("cargo build", &config, None, flag).is_ok());
        }
        config.general.force_local = true;
        assert_eq!(
            unavailable_remote_fallback("cargo build", &config, None, None),
            Err("invalid config: force_local+force_remote"),
        );
    }

    #[test]
    fn unavailable_transport_allowlist_is_not_a_strict_policy_override() {
        let mut config = fallback_config();
        config.execution.allowlist = vec!["make".into()];
        assert_eq!(
            unavailable_remote_fallback("cargo build", &config, None, None),
            Ok("command not in execution.allowlist"),
        );
        assert_eq!(
            unavailable_remote_fallback("cargo build", &config, Some("1"), None),
            Err("RCH_REQUIRE_REMOTE"),
        );
        config.compilation.allow_local_fallback = false;
        assert_eq!(
            unavailable_remote_fallback("cargo build", &config, Some("0"), None),
            Err("compilation.allow_local_fallback=false"),
        );
    }

    #[test]
    fn unavailable_transport_local_non_compilation_does_not_consume_fallback_permission() {
        let mut config = fallback_config();
        config.compilation.allow_local_fallback = false;
        assert_eq!(
            unavailable_remote_fallback("echo hello", &config, None, None),
            Ok("non-compilation command"),
        );
        assert_eq!(
            decide_exec_policy("echo hello", &ExecContext::hook()).disposition,
            ExecDisposition::RunLocalFallback,
            "explicit-exec refusal must not change the passive hook policy",
        );
    }
}
