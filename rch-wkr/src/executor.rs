//! Command execution on worker.

mod prepared;
mod relay;

use anyhow::{Context, Result};
use rch_common::types::RequiredRuntime;
use std::io::Write as _;
use std::path::Path;
use std::process::Stdio;
use thiserror::Error;
use tokio::process::Command;
use tracing::{debug, error, info};

/// Best-effort write of a worker-side message to the real stderr (the SSH
/// channel relayed to the client). Unlike `eprintln!`, this never panics if the
/// channel is broken — important on the output-truncation path, which is reached
/// precisely when the client's stream has already failed (and release builds use
/// `panic = "abort"`, so a panic here would abort the process).
fn eprintln_best_effort(msg: &str) {
    let _ = writeln!(std::io::stderr(), "{msg}");
}

/// Error returned when a command exits with a non-zero status.
#[derive(Debug, Error)]
#[error("Command failed with exit code: {exit_code}")]
pub struct CommandFailed {
    pub exit_code: i32,
}

/// Structured worker budget failure; a possibly started job cannot be replayed.
#[derive(Debug, Error)]
#[error("remote_build_disk_budget_exceeded: {reason} (started: {started})")]
pub struct BuildDiskBudgetExceeded {
    pub reason: String,
    pub started: bool,
}

pub(crate) fn quote_shell_argument(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Start an RCH-owned worker child without letting its Cargo shim offload the
/// job again. Override inherited values together, including on opaque scripts
/// and the disk supervisor, so every descendant sees the same loop-break
/// contract. This does not change the worker process's own environment.
pub(crate) fn managed_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(program);
    command.envs(rch_common::MANAGED_CARGO_ENV);
    command
}

/// Sentinel exit code returned when worker-side dependency prepare
/// (`bun install` / `npm install`) fails or times out *before* the user command
/// runs. Distinct from a real build/test exit 1 so the client can report
/// "remote dependency install failed" instead of a misleading user-command
/// failure (bd-review-wkr-prepare-exit-collision). Chosen below 124 to avoid the
/// shell-reserved range (124 timeout, 125-127 shell, 128+ signals).
pub const EXIT_PREPARE_FAILED: i32 = 121;

/// Sentinel exit code returned when the command exited 0 but its output stream
/// to the client was truncated by a relay write/read error. The (success) exit
/// status and the (incomplete) output are then inconsistent, so report a failure
/// rather than a trusted-but-partial result (bd-review-wkr-output-truncation).
pub const EXIT_OUTPUT_TRUNCATED: i32 = 122;

/// Strip leading `VAR=value` shell env assignments from a command.
/// Returns the remainder. Tokens that look like flags (`-foo`) or that
/// contain no `=` are not stripped. Path-valued env vars are handled
/// correctly — `LD_LIBRARY_PATH=/usr/lib bun test` correctly leaves
/// `bun test` after stripping.
fn strip_leading_env_assignments(command: &str) -> &str {
    let mut rest = command.trim_start();
    loop {
        // Take the next whitespace-delimited token without copying.
        let token_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        if token_end == 0 {
            return rest;
        }
        let token = &rest[..token_end];
        // Heuristic: a `VAR=value` assignment has the shape NAME=ANYTHING
        // where NAME is a valid shell identifier (alphanumeric + underscore,
        // starting with a letter or underscore). The VALUE may contain
        // anything (including `/`). A flag like `-x=1` is NOT stripped.
        let Some(eq_idx) = token.find('=') else {
            return rest;
        };
        let name = &token[..eq_idx];
        if name.is_empty()
            || !name
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return rest;
        }
        // It's a VAR=value assignment; advance past it.
        rest = rest[token_end..].trim_start();
    }
}

#[cfg(test)]
fn detect_runtime_from_command(command: &str) -> RequiredRuntime {
    prepared::Invocation::parse(command)
        .filter(prepared::Invocation::is_relocatable)
        .map(|invocation| invocation.runtime)
        .unwrap_or_else(|| legacy_runtime_from_command(command))
}

/// Return true for script names that should have dependencies prepared before
/// worker execution.
fn is_test_or_typecheck_script(script: &str) -> bool {
    matches!(script, "test" | "typecheck")
        || script
            .strip_prefix("test:")
            .is_some_and(|suffix| !suffix.is_empty())
        || script
            .strip_prefix("typecheck:")
            .is_some_and(|suffix| !suffix.is_empty())
}

fn next_package_manager_token<'a>(tokens: &mut impl Iterator<Item = &'a str>) -> Option<&'a str> {
    loop {
        match tokens.next()? {
            "--if-present" | "--silent" | "-s" => {}
            token => return Some(token),
        }
    }
}

/// Detect whether a worker-side command requires Bun/Node prepare (i.e.
/// `bun test`, `bun typecheck`, or any Node-flavored test runner). Returns
/// `RequiredRuntime::None` for Rust / shell / unrelated commands. The
/// detection is intentionally conservative — only commands that genuinely
/// need `node_modules/` to be installed map to Bun/Node, so a misclassified
/// Rust command never accidentally triggers `bun install`.
fn runtime_for_head(command: &str) -> RequiredRuntime {
    let Some((program, mut remaining)) = prepared::literal_word(command) else {
        return RequiredRuntime::None;
    };
    let Some(program) = Path::new(&program)
        .file_name()
        .and_then(|name| name.to_str())
    else {
        return RequiredRuntime::None;
    };
    let mut arguments = Vec::new();
    for _ in 0..256 {
        let Some((word, tail)) = prepared::literal_word(remaining) else {
            break;
        };
        arguments.push(word);
        remaining = tail;
    }
    let tokens = std::iter::once(program).chain(arguments.iter().map(String::as_str));
    runtime_for_words(tokens)
}

/// Preserve existing preparation for opaque shell forms which cannot safely
/// move inside the contextual selector. Their original shell is unchanged.
fn legacy_runtime_from_command(command: &str) -> RequiredRuntime {
    runtime_for_words(strip_leading_env_assignments(command).split_whitespace())
}

fn runtime_for_words<'a>(mut tokens: impl Iterator<Item = &'a str>) -> RequiredRuntime {
    match tokens.next() {
        Some("bun") => match tokens.next() {
            Some("test" | "typecheck") => return RequiredRuntime::Bun,
            Some("run")
                if next_package_manager_token(&mut tokens)
                    .is_some_and(is_test_or_typecheck_script) =>
            {
                return RequiredRuntime::Bun;
            }
            _ => {}
        },
        Some("npm") => match tokens.next() {
            Some("test") => return RequiredRuntime::Node,
            Some("run" | "run-script")
                if next_package_manager_token(&mut tokens)
                    .is_some_and(is_test_or_typecheck_script) =>
            {
                return RequiredRuntime::Node;
            }
            _ => {}
        },
        Some("yarn" | "pnpm") => {
            let first = next_package_manager_token(&mut tokens);
            let script = if matches!(first, Some("run")) {
                next_package_manager_token(&mut tokens)
            } else {
                first
            };
            if script.is_some_and(is_test_or_typecheck_script) {
                return RequiredRuntime::Node;
            }
        }
        Some("npx") => match tokens.next() {
            Some("jest" | "vitest") => return RequiredRuntime::Node,
            // `npx tsc --noEmit` needs node_modules installed before it can
            // resolve types, so it must report the Node runtime to get prepare().
            Some("tsc") => return RequiredRuntime::Node,
            _ => {}
        },
        // Bare `tsc` likewise runs under Node and needs node_modules.
        Some("tsc") => return RequiredRuntime::Node,
        // Go resolves modules from the module cache; prepare() is a no-op for it,
        // but the runtime must still be reported so the right prepare branch runs.
        Some("go") => {
            if let Some("build" | "test" | "vet") = tokens.next() {
                return RequiredRuntime::Go;
            }
        }
        _ => {}
    }
    RequiredRuntime::None
}

#[cfg(test)]
mod runtime_detection_tests {
    use super::*;

    #[test]
    fn test_detect_runtime_bun_test() {
        assert_eq!(
            detect_runtime_from_command("bun test"),
            RequiredRuntime::Bun
        );
        assert_eq!(
            detect_runtime_from_command("bun typecheck"),
            RequiredRuntime::Bun
        );
    }

    #[test]
    fn test_detect_runtime_bun_run_script_form() {
        // `bun run test` is the script-runner form — same intent as `bun test`.
        assert_eq!(
            detect_runtime_from_command("bun run test"),
            RequiredRuntime::Bun
        );
        assert_eq!(
            detect_runtime_from_command("bun run typecheck"),
            RequiredRuntime::Bun
        );
        assert_eq!(
            detect_runtime_from_command("bun run test:integration"),
            RequiredRuntime::Bun
        );
        assert_eq!(
            detect_runtime_from_command("bun run typecheck:ci"),
            RequiredRuntime::Bun
        );
        assert_eq!(
            detect_runtime_from_command("bun run --if-present test:integration"),
            RequiredRuntime::Bun
        );
        // `bun run` of anything else is NOT a test runner — don't auto-prepare.
        assert_eq!(
            detect_runtime_from_command("bun run build"),
            RequiredRuntime::None
        );
        assert_eq!(
            detect_runtime_from_command("bun run dev"),
            RequiredRuntime::None
        );
    }

    #[test]
    fn test_detect_runtime_bun_with_env_assignment() {
        // The previous regex-style heuristic incorrectly rejected env
        // values containing slashes (LD_LIBRARY_PATH=/...). Now correct.
        assert_eq!(
            detect_runtime_from_command("LD_LIBRARY_PATH=/usr/local/lib bun test"),
            RequiredRuntime::Bun
        );
        assert_eq!(
            detect_runtime_from_command("RUST_LOG=debug bun test"),
            RequiredRuntime::Bun
        );
        assert_eq!(
            detect_runtime_from_command("FOO=bar BAZ=qux bun test"),
            RequiredRuntime::Bun
        );
    }

    #[test]
    fn test_detect_runtime_word_boundary_strict() {
        // `bun testfoo` is NOT bun test.
        assert_eq!(
            detect_runtime_from_command("bun testfoo"),
            RequiredRuntime::None
        );
        // npm script names need `run`; `npm test:integration` is not the
        // `npm test` lifecycle command and should not be matched by prefix.
        assert_eq!(
            detect_runtime_from_command("npm test:integration"),
            RequiredRuntime::None
        );
        assert_eq!(
            detect_runtime_from_command("npm run testfoo"),
            RequiredRuntime::None
        );
    }

    #[test]
    fn test_detect_runtime_npm_test_variants() {
        assert_eq!(
            detect_runtime_from_command("npm test"),
            RequiredRuntime::Node
        );
        assert_eq!(
            detect_runtime_from_command("npm run test"),
            RequiredRuntime::Node
        );
        assert_eq!(
            detect_runtime_from_command("npm run test:integration"),
            RequiredRuntime::Node
        );
        assert_eq!(
            detect_runtime_from_command("npm run-script typecheck:ci"),
            RequiredRuntime::Node
        );
        assert_eq!(
            detect_runtime_from_command("npm run --if-present test"),
            RequiredRuntime::Node
        );
        assert_eq!(
            detect_runtime_from_command("yarn test"),
            RequiredRuntime::Node
        );
        assert_eq!(
            detect_runtime_from_command("yarn run test:integration"),
            RequiredRuntime::Node
        );
        assert_eq!(
            detect_runtime_from_command("yarn typecheck:ci"),
            RequiredRuntime::Node
        );
        assert_eq!(
            detect_runtime_from_command("yarn --silent test:integration"),
            RequiredRuntime::Node
        );
        assert_eq!(
            detect_runtime_from_command("pnpm test"),
            RequiredRuntime::Node
        );
        assert_eq!(
            detect_runtime_from_command("pnpm run test:integration"),
            RequiredRuntime::Node
        );
        assert_eq!(
            detect_runtime_from_command("pnpm typecheck:ci"),
            RequiredRuntime::Node
        );
        assert_eq!(
            detect_runtime_from_command("pnpm --silent run test"),
            RequiredRuntime::Node
        );
        assert_eq!(
            detect_runtime_from_command("npx jest"),
            RequiredRuntime::Node
        );
        assert_eq!(
            detect_runtime_from_command("npx vitest"),
            RequiredRuntime::Node
        );
    }

    #[test]
    fn test_detect_runtime_unrelated_commands_are_none() {
        assert_eq!(
            detect_runtime_from_command("cargo test"),
            RequiredRuntime::None
        );
        assert_eq!(
            detect_runtime_from_command("cargo build --release"),
            RequiredRuntime::None
        );
        assert_eq!(
            detect_runtime_from_command("gcc -O2 main.c"),
            RequiredRuntime::None
        );
        assert_eq!(detect_runtime_from_command(""), RequiredRuntime::None);
        assert_eq!(detect_runtime_from_command("   "), RequiredRuntime::None);
    }

    #[test]
    fn literal_environment_prefixes_and_quoted_tools_select_preparation() {
        for (command, expected) in [
            ("CI='agent job' npm test", RequiredRuntime::Node),
            ("env CI=1 bun test", RequiredRuntime::Bun),
            (
                "env -i PATH=/usr/bin:/bin npm run 'test:integration'",
                RequiredRuntime::Node,
            ),
            (
                "env -u NODE_OPTIONS --unset=NODE_PATH tsc --noEmit",
                RequiredRuntime::Node,
            ),
            (
                "env --chdir='nested project' pnpm typecheck",
                RequiredRuntime::Node,
            ),
            (
                "env -C nested env -C child bun typecheck",
                RequiredRuntime::Bun,
            ),
            ("'/usr/local/bin/bun' 'test'", RequiredRuntime::Bun),
            ("\"/usr/bin/tsc\" --noEmit", RequiredRuntime::Node),
            (
                "env -- 'CI=agent job' yarn run typecheck",
                RequiredRuntime::Node,
            ),
        ] {
            assert_eq!(detect_runtime_from_command(command), expected, "{command}");
        }
    }

    #[test]
    fn opaque_prefixes_and_malformed_heads_are_not_relocated() {
        for command in [
            "'CI=agent job' npm test",
            "CI=1; npm test",
            "env -S 'npm test'",
            "env -C",
            "env --chdir= npm test",
            "env -u npm test",
            "cd nested && bun test",
            "printf npm test",
        ] {
            assert!(prepared::Invocation::parse(command).is_none(), "{command}");
        }
    }

    #[test]
    fn opaque_existing_assignments_keep_the_original_preparation_path() {
        for (command, expected) in [
            ("CI=$CI npm test", RequiredRuntime::Node),
            ("RUST_LOG=$RUST_LOG bun test", RequiredRuntime::Bun),
            ("CI=1 npm test && printf done", RequiredRuntime::Node),
            ("CI=1 npm test \"$FILTER\"", RequiredRuntime::Node),
        ] {
            assert!(
                prepared::Invocation::parse(command)
                    .filter(prepared::Invocation::is_relocatable)
                    .is_none(),
                "{command}"
            );
            assert_eq!(detect_runtime_from_command(command), expected, "{command}");
        }
    }

    #[test]
    fn bare_runtime_detection_does_not_parse_unrelated_shell_tails() {
        for command in [
            "npm test\nprintf after".to_owned(),
            "bun test \"$FILTER\" && printf after".to_owned(),
            format!("npm test {}", "x".repeat(70_000)),
        ] {
            let expected = if command.starts_with("bun") {
                RequiredRuntime::Bun
            } else {
                RequiredRuntime::Node
            };
            assert_eq!(detect_runtime_from_command(&command), expected);
        }
    }

    #[test]
    fn test_is_test_or_typecheck_script() {
        assert!(is_test_or_typecheck_script("test"));
        assert!(is_test_or_typecheck_script("test:integration"));
        assert!(is_test_or_typecheck_script("typecheck"));
        assert!(is_test_or_typecheck_script("typecheck:ci"));
        assert!(!is_test_or_typecheck_script("testfoo"));
        assert!(!is_test_or_typecheck_script("typechecker"));
        assert!(!is_test_or_typecheck_script("build"));
    }

    #[test]
    fn test_next_package_manager_token_skips_safe_no_value_flags() {
        let mut tokens = ["--silent", "--if-present", "test"].into_iter();
        assert_eq!(next_package_manager_token(&mut tokens), Some("test"));

        let mut tokens = ["--workspace", "test"].into_iter();
        assert_eq!(next_package_manager_token(&mut tokens), Some("--workspace"));
    }
}

/// Execute a command in the specified working directory.
///
/// Streams stdout/stderr in real-time and returns Ok on success. For
/// Bun/Node test runners, runs `prepare::prepare()` first to ensure
/// `node_modules/` is in place (cache-aware via the dependency
/// fingerprint stored in `<workdir>/.rch_dep_fingerprint.json`).
pub async fn execute(workdir: &str, command: &str) -> Result<()> {
    execute_with_disk_budget(workdir, command, None).await
}

pub async fn execute_with_disk_budget(
    workdir: &str,
    command: &str,
    disk_budget: Option<rch_common::BuildDiskBudget>,
) -> Result<()> {
    info!(
        "Executing in {}: {}",
        workdir,
        rch_common::util::mask_sensitive_command(command)
    );

    if command.trim().is_empty() {
        anyhow::bail!("Empty command");
    }

    // br-4998x: pre-execution hook for Bun/Node projects.
    let invocation =
        prepared::Invocation::parse(command).filter(prepared::Invocation::is_relocatable);
    let runtime = invocation
        .as_ref()
        .map(|invocation| invocation.runtime)
        .unwrap_or_else(|| legacy_runtime_from_command(command));
    let prefixed = invocation.as_ref().filter(|invocation| {
        invocation.is_prefixed() && matches!(runtime, RequiredRuntime::Bun | RequiredRuntime::Node)
    });
    if disk_budget.is_some()
        && prefixed.is_some_and(|invocation| !invocation.preserves_disk_scope())
    {
        eprintln_best_effort(
            "rch-wkr: environment prefix clears or overrides the admitted CARGO_TARGET_DIR/TMPDIR/TMP/TEMP paths; preserve those paths when using a disk budget; the command was not run",
        );
        return Err(CommandFailed {
            exit_code: EXIT_PREPARE_FAILED,
        }
        .into());
    }
    let prefixed_roots = prefixed
        .map(|invocation| -> Result<_> {
            let project = invocation.working_directory(Path::new(workdir))?;
            let preparation = crate::prepare::preparation_root(&project)?;
            Ok((project, preparation))
        })
        .transpose()
        .map_err(|error| {
            eprintln_best_effort(&format!(
                "rch-wkr: dependency invocation could not be prepared: {error:#}; the command was not run"
            ));
            CommandFailed {
                exit_code: EXIT_PREPARE_FAILED,
            }
        })?;
    let mut dependency_layout = crate::prepare::DependencyLayout::NodeModules;
    let mut preparation_project = None;
    if disk_budget.is_none()
        && prefixed.is_none()
        && matches!(runtime, RequiredRuntime::Bun | RequiredRuntime::Node)
    {
        let project_root = Path::new(workdir);
        let log_dir = project_root.join(".rch_prepare_logs");
        match crate::prepare::prepare(project_root, runtime, &log_dir, None, None).await {
            Ok(prepared) => {
                let report = prepared.report;
                info!(
                    target: "rch::wkr::executor",
                    runtime = ?report.runtime,
                    action = ?report.action,
                    took_ms = report.took_ms,
                    bytes_added = report.bytes_added_to_node_modules,
                    "prepare completed"
                );
                if matches!(
                    report.action,
                    crate::prepare::PrepareAction::Failed | crate::prepare::PrepareAction::Timeout
                ) {
                    let log_hint = report
                        .install_log_path
                        .as_ref()
                        .map(|p| format!(" (install log: {})", p.display()))
                        .unwrap_or_default();
                    if let Some(p) = &report.install_log_path {
                        error!(
                            target: "rch::wkr::executor",
                            action = ?report.action,
                            "pre-execution prepare did not finish cleanly - install log at {}",
                            p.display()
                        );
                    }
                    // Write to the worker's real stderr (relayed over SSH to the
                    // client) with a distinct exit code, so the client reports a
                    // dependency-install failure rather than a misleading
                    // user-command exit 1 — the user command never ran.
                    eprintln_best_effort(&format!(
                        "rch-wkr: remote dependency install ({runtime:?}) did not finish cleanly ({:?}); the command was not run{log_hint}",
                        report.action
                    ));
                    return Err(CommandFailed {
                        exit_code: EXIT_PREPARE_FAILED,
                    }
                    .into());
                }
                dependency_layout = report.dependency_layout;
                preparation_project = Some(prepared.project);
            }
            Err(e) => {
                // Fail-open: if prepare itself errored (no manifest, IO error)
                // we log and continue. The user's command will run and likely
                // fail with a clearer error from the test runner itself.
                tracing::warn!(
                    target: "rch::wkr::executor",
                    error = %e,
                    "prepare hook errored; continuing without install"
                );
            }
        }
    }

    // Use shell execution to properly handle quoted arguments and shell features
    // This matches how the SSH client executes commands (sh -c "...")
    let mut disk_receipt = None;
    let mut cmd = if let Some(budget) = disk_budget {
        anyhow::ensure!(budget.max_growth_bytes > 0, "positive disk budget required");
        anyhow::ensure!(
            budget.warm_policy.is_none(),
            "conditional warm budgets require dispatcher-owned admission"
        );
        let root = std::fs::canonicalize(workdir)?;
        let prepared_root = if let Some((_, preparation)) = &prefixed_roots {
            preparation.clone()
        } else if matches!(runtime, RequiredRuntime::Bun | RequiredRuntime::Node) {
            crate::prepare::preparation_root(&root).map_err(|error| {
                eprintln_best_effort(&format!(
                    "rch-wkr: workspace dependency preparation refused: {error:#}; the command was not run"
                ));
                CommandFailed { exit_code: EXIT_PREPARE_FAILED }
            })?
        } else {
            root.clone()
        };
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| root.join("target"));
        let target = if target.is_absolute() {
            target
        } else {
            root.join(target)
        };
        let temporary = root.join(".rch-tmp");
        let run = root.join(".rch-run");
        for directory in [&target, &temporary, &run] {
            std::fs::create_dir_all(directory)?;
        }
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let marker = format!("RCH_WORKER_{}_{nonce}_DISK_BUDGET:", std::process::id());
        let receipt = run.join(format!("disk-{}-{nonce}.receipt", std::process::id()));
        // A workspace member may install hoisted dependencies in its declared
        // root. Admit that complete output scope before the installer starts;
        // the child binds its resolution to this same root under the monitor.
        let outputs = vec![prepared_root.clone(), target.clone(), temporary.clone()];
        let mut probes = outputs.clone();
        // Shared Cargo/toolchain downloads may land on a separate filesystem.
        // Probe that free space without charging another project's existing
        // cache or toolchains to this job's allocated-output highwater.
        if command.contains("cargo") || command.contains("prepare-toolchain") {
            for (key, leaf) in [("RUSTUP_HOME", ".rustup"), ("CARGO_HOME", ".cargo")] {
                let directory = std::env::var_os(key)
                    .map(std::path::PathBuf::from)
                    .or_else(|| dirs::home_dir().map(|home| home.join(leaf)))
                    .context("toolchain cache directory is unavailable")?;
                let directory = if directory.is_absolute() {
                    directory
                } else {
                    root.join(directory)
                };
                std::fs::create_dir_all(&directory)?;
                probes.push(directory);
            }
        }
        let output_paths = outputs
            .iter()
            .map(|path| path.to_str().context("disk output path is not UTF-8"))
            .collect::<Result<Vec<_>>>()?;
        let probe_paths = probes
            .iter()
            .map(|path| path.to_str().context("disk probe path is not UTF-8"))
            .collect::<Result<Vec<_>>>()?;
        let plan =
            serde_json::json!({"probe": probe_paths, "output": output_paths, "receipt": receipt});
        let guarded_command = if let (Some(invocation), Some((project, preparation))) =
            (prefixed, prefixed_roots.as_ref())
        {
            invocation.prepared_command(&root, project, preparation)?
        } else if matches!(runtime, RequiredRuntime::Bun | RequiredRuntime::Node) {
            prepared::disk_guard_command(&root, &prepared_root, runtime, command)?
        } else {
            prepared::workload_command(crate::prepare::DependencyLayout::NodeModules, command)?
        };
        let mut guarded = managed_command(crate::native_worker_executable()?);
        guarded
            .arg("disk-supervise")
            .arg(budget.max_growth_bytes.to_string())
            .arg(budget.min_free_bytes.to_string())
            .arg(&marker)
            .arg(&target)
            .arg(plan.to_string())
            .arg("standalone")
            .arg(guarded_command.as_std().get_program())
            .args(guarded_command.as_std().get_args())
            .env("CARGO_TARGET_DIR", &target)
            .env("TMPDIR", &temporary)
            .env("TMP", &temporary)
            .env("TEMP", &temporary);
        disk_receipt = Some((receipt, marker, budget));
        guarded
    } else if let (Some(invocation), Some((project, preparation))) =
        (prefixed, prefixed_roots.as_ref())
    {
        invocation.prepared_command(Path::new(workdir), project, preparation)?
    } else {
        prepared::workload_command(dependency_layout, command)?
    };
    cmd.current_dir(workdir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    // For Node/Bun projects, put the project's own `node_modules/.bin` FIRST on
    // PATH. Workers have no global `tsc`, so a bare `tsc --noEmit` would
    // otherwise fail to resolve — and if we papered over that with a global
    // install, a project pinned to an older TypeScript would be typechecked by a
    // newer compiler and could report errors the user never sees locally.
    // Resolving the project's own binary keeps remote results identical to local.
    // The disk selector adds this path only after preparing a NodeModules
    // layout. PnP must keep the original PATH that selected its Yarn manager.
    if disk_budget.is_none()
        && prefixed.is_none()
        && dependency_layout == crate::prepare::DependencyLayout::NodeModules
        && matches!(runtime, RequiredRuntime::Bun | RequiredRuntime::Node)
    {
        cmd.env(
            "PATH",
            prepared::node_modules_path(
                Path::new(workdir),
                preparation_project
                    .as_deref()
                    .unwrap_or_else(|| Path::new(workdir)),
                std::env::var_os("PATH").as_deref(),
            )?,
        );
    }

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(error) if disk_budget.is_some() => {
            return Err(BuildDiskBudgetExceeded {
                reason: format!("monitor_unavailable: {error}"),
                started: false,
            }
            .into());
        }
        Err(error) => return Err(error.into()),
    };

    let stdout = child.stdout.take().expect("Failed to capture stdout");
    let stderr = child.stderr.take().expect("Failed to capture stderr");

    // A descendant may retain either pipe after the foreground command exits.
    // Drain both while waiting, then bound the remaining EOF wait. Keeping the
    // relays inside this future also prevents cancellation from detaching them.
    let (status, stdout_relayed, stderr_relayed) = relay::collect(
        child.wait(),
        relay::stream(stdout, tokio::io::stdout(), "stdout"),
        relay::stream(stderr, tokio::io::stderr(), "stderr"),
        relay::POST_EXIT_DRAIN,
    )
    .await?;

    if let Some((path, marker, budget)) = disk_receipt {
        #[cfg(unix)]
        let observed_exit_code = {
            use std::os::unix::process::ExitStatusExt;
            status
                .code()
                .or_else(|| status.signal().map(|value| 128 + value))
        };
        #[cfg(not(unix))]
        let observed_exit_code = status.code();
        let text = std::fs::symlink_metadata(&path)
            .ok()
            .filter(|info| info.is_file() && info.len() <= 8192)
            .and_then(|_| std::fs::read_to_string(&path).ok());
        let mut valid_usage = false;
        if let Some(text) = text {
            // Replay after stopping the workload: monitor stderr may have
            // been full when it needed to kill writers immediately.
            eprintln_best_effort(&text);
            let usage_marker = format!("{}_DISK_USAGE:", marker.trim_end_matches("_DISK_BUDGET:"));
            for line in text
                .split_inclusive('\n')
                .filter(|line| line.ends_with('\n'))
            {
                let line = line.trim_end_matches(['\r', '\n']);
                let failure = line.strip_prefix(&marker);
                let usage = line.strip_prefix(&usage_marker);
                let Some(body) = failure.or(usage) else {
                    continue;
                };
                let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
                    continue;
                };
                if value["max_growth_bytes"].as_u64() != Some(budget.max_growth_bytes)
                    || value["min_free_bytes"].as_u64() != Some(budget.min_free_bytes)
                {
                    continue;
                }
                if failure.is_some() {
                    let Some(started) = value["started"].as_bool() else {
                        continue;
                    };
                    let Some(reason) = value["reason"].as_str() else {
                        continue;
                    };
                    if matches!(
                        reason,
                        "admission"
                            | "growth"
                            | "free_floor"
                            | "monitor_unavailable"
                            | "interrupted"
                    ) {
                        return Err(BuildDiskBudgetExceeded {
                            reason: reason.to_owned(),
                            started,
                        }
                        .into());
                    }
                } else if let (Some(peak), Some(growth), Some(complete)) = (
                    value["peak_output_bytes"].as_u64(),
                    value["peak_growth_bytes"].as_u64(),
                    value["complete"].as_bool(),
                ) {
                    valid_usage |= complete
                        && peak >= growth
                        && growth <= budget.max_growth_bytes
                        && value["exit_code"].as_i64() == observed_exit_code.map(i64::from);
                }
            }
        }
        if !valid_usage {
            return Err(BuildDiskBudgetExceeded {
                reason: "monitor_unavailable: execution receipt is unconfirmed".into(),
                started: true,
            }
            .into());
        }
    }

    if status.success() {
        if !stdout_relayed || !stderr_relayed {
            // Exit status says success, but the client only received a truncated
            // output stream. Reporting success would make the result and the
            // (incomplete) output inconsistent — the client would trust a build
            // whose output it never fully saw. Surface a distinct failure;
            // this does not authorize retrying a stateful command.
            error!(
                "Command exited 0 but output relay was truncated (stdout_ok={stdout_relayed}, stderr_ok={stderr_relayed})"
            );
            eprintln_best_effort(
                "rch-wkr: command exited 0 but its output stream to the client was truncated; reporting failure to avoid a trusted-but-incomplete result",
            );
            return Err(CommandFailed {
                exit_code: EXIT_OUTPUT_TRUNCATED,
            }
            .into());
        }
        debug!("Command completed successfully");
        Ok(())
    } else {
        #[cfg(unix)]
        let code = {
            use std::os::unix::process::ExitStatusExt;
            status
                .code()
                .or_else(|| status.signal().map(|s| 128 + s))
                .unwrap_or(-1)
        };

        #[cfg(not(unix))]
        let code = status.code().unwrap_or(-1);

        error!("Command failed with exit code: {}", code);
        Err(CommandFailed { exit_code: code }.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn contextual_prefix_cannot_escape_an_admitted_disk_scope() {
        let directory = tempfile::tempdir().unwrap();
        let budget = Some(rch_common::BuildDiskBudget {
            max_growth_bytes: 8 << 20,
            uncapped_growth_bytes: None,
            growth_limit_bytes: None,
            min_free_bytes: 0,
            warm_policy: None,
        });
        for command in [
            "env -i npm test",
            "env --ignore-environment npm test",
            "env -u TMPDIR npm test",
            "env --unset=CARGO_TARGET_DIR npm test",
            "env -uTMP npm test",
            "TEMP=/outside npm test",
            "env TMPDIR=/outside npm test",
            "env CARGO_TARGET_DIR=/outside npm test",
        ] {
            let error =
                execute_with_disk_budget(directory.path().to_str().unwrap(), command, budget)
                    .await
                    .unwrap_err();
            assert_eq!(
                error.downcast_ref::<CommandFailed>().unwrap().exit_code,
                EXIT_PREPARE_FAILED,
                "{command}: {error:#}"
            );
            assert!(!directory.path().join("target").exists());
            assert!(!directory.path().join(".rch_prepare_logs").exists());
        }
    }

    /// The budget also covers `CARGO_TARGET_DIR`. Inherited from an outer
    /// `cargo test`, that is the directory every other test is writing to, so
    /// their output would be charged here. Admission also charges every live
    /// reservation in the UID-wide ledger, and on a shared worker those are
    /// real builds' reservations: on ovh-a they refused admission with 67 GB
    /// free. Returns whether the caller may run: unless this process already
    /// runs without the variable and with its own ledger, runs `test` in a
    /// child that does instead.
    #[cfg(target_os = "linux")]
    fn owns_every_budgeted_directory(test: &str) -> bool {
        use rch_common::testing::injection::RCH_DISK_SUPERVISOR_INJECT_REGISTRY as REGISTRY;
        if std::env::var_os("CARGO_TARGET_DIR").is_none() && std::env::var_os(REGISTRY).is_some() {
            return true;
        }
        let ledger = tempfile::tempdir().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test])
            .env_remove("CARGO_TARGET_DIR")
            .env(REGISTRY, ledger.path().join("registry"))
            .output()
            .unwrap();
        let report = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && report.contains("test result: ok. 1 passed"),
            "{report}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn disk_budget_small_workload_preserves_success_and_compiler_failure() {
        if !owns_every_budgeted_directory(
            "executor::tests::disk_budget_small_workload_preserves_success_and_compiler_failure",
        ) {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let budget = Some(rch_common::BuildDiskBudget {
            max_growth_bytes: 8 << 20,
            uncapped_growth_bytes: None,
            growth_limit_bytes: None,
            min_free_bytes: 0,
            warm_policy: None,
        });
        execute_with_disk_budget(
            directory.path().to_str().unwrap(),
            "printf small > output",
            budget,
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::read(directory.path().join("output")).unwrap(),
            b"small"
        );
        let error =
            execute_with_disk_budget(directory.path().to_str().unwrap(), "exit 101", budget)
                .await
                .unwrap_err();
        assert_eq!(
            error.downcast_ref::<CommandFailed>().unwrap().exit_code,
            101
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn disk_budget_preflight_refuses_before_any_build_output() {
        let directory = tempfile::tempdir().unwrap();
        let error = execute_with_disk_budget(
            directory.path().to_str().unwrap(),
            "printf started > output",
            Some(rch_common::BuildDiskBudget {
                max_growth_bytes: 1 << 20,
                uncapped_growth_bytes: None,
                growth_limit_bytes: None,
                min_free_bytes: 1 << 62,
                warm_policy: None,
            }),
        )
        .await
        .unwrap_err();
        let failure = error.downcast_ref::<BuildDiskBudgetExceeded>().unwrap();
        assert_eq!(failure.reason, "admission");
        assert!(!failure.started);
        assert!(!directory.path().join("output").exists());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn disk_budget_workspace_output_growth_stops_and_preserves_artifacts() {
        if !owns_every_budgeted_directory(
            "executor::tests::disk_budget_workspace_output_growth_stops_and_preserves_artifacts",
        ) {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        // The output would fit the original 4 MiB allowance. Only the
        // effective 1 MiB cap must reach the worker's allocation monitor.
        let capped = rch_common::BuildDiskBudget {
            max_growth_bytes: 4 << 20,
            uncapped_growth_bytes: None,
            growth_limit_bytes: None,
            min_free_bytes: 1 << 20,
            warm_policy: None,
        }
        .with_growth_cap(1 << 20);
        assert_eq!(capped.max_growth_bytes, 1 << 20);
        // The file comes in one step. The guard may look while a file is still
        // being written, and then it rightly stops the build before the end.
        let outside = tempfile::tempdir().unwrap();
        let file = outside.path().join("finished");
        std::fs::write(&file, vec![0_u8; 2 << 20]).unwrap();
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            execute_with_disk_budget(
                directory.path().to_str().unwrap(),
                &format!("mv '{}' outside-target; sleep 20", file.display()),
                Some(capped),
            ),
        )
        .await
        .expect("guard must stop the writer promptly")
        .unwrap_err();
        let failure = error.downcast_ref::<BuildDiskBudgetExceeded>().unwrap();
        assert_eq!(failure.reason, "growth");
        assert!(failure.started);
        assert_eq!(
            std::fs::metadata(directory.path().join("outside-target"))
                .unwrap()
                .len(),
            2 << 20
        );
    }

    // === Command Parsing and Execution Tests ===

    #[tokio::test]
    async fn test_execute_echo() {
        println!("TEST START: test_execute_echo");
        let result = execute("/tmp", "echo hello").await;
        assert!(result.is_ok(), "echo should succeed");
        println!("TEST PASS: test_execute_echo");
    }

    #[tokio::test]
    async fn test_execute_invalid_dir() {
        println!("TEST START: test_execute_invalid_dir");
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing-workdir");
        assert!(!missing.exists(), "fixture directory must not exist");
        let error = execute(missing.to_str().unwrap(), "ls")
            .await
            .expect_err("should fail for nonexistent directory");
        assert!(
            error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            "missing working directory must report NotFound: {error:#}"
        );
        println!("TEST PASS: test_execute_invalid_dir");
    }

    #[tokio::test]
    async fn test_execute_empty_command() {
        println!("TEST START: test_execute_empty_command");
        let result = execute("/tmp", "").await;
        assert!(result.is_err(), "empty command should fail");
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("Empty command"),
            "error should mention empty command"
        );
        println!("TEST PASS: test_execute_empty_command");
    }

    #[tokio::test]
    async fn test_execute_whitespace_only_command() {
        println!("TEST START: test_execute_whitespace_only_command");
        let result = execute("/tmp", "   \t\n  ").await;
        assert!(result.is_err(), "whitespace-only command should fail");
        println!("TEST PASS: test_execute_whitespace_only_command");
    }

    #[tokio::test]
    async fn test_execute_command_with_arguments() {
        println!("TEST START: test_execute_command_with_arguments");
        let result = execute("/tmp", "echo -n test").await;
        assert!(result.is_ok(), "echo with args should succeed");
        println!("TEST PASS: test_execute_command_with_arguments");
    }

    #[tokio::test]
    async fn test_execute_command_with_quotes() {
        println!("TEST START: test_execute_command_with_quotes");
        let result = execute("/tmp", "echo 'hello world'").await;
        assert!(result.is_ok(), "command with single quotes should work");
        println!("TEST PASS: test_execute_command_with_quotes");
    }

    #[tokio::test]
    async fn test_execute_command_with_double_quotes() {
        println!("TEST START: test_execute_command_with_double_quotes");
        let result = execute("/tmp", r#"echo "hello world""#).await;
        assert!(result.is_ok(), "command with double quotes should work");
        println!("TEST PASS: test_execute_command_with_double_quotes");
    }

    #[tokio::test]
    async fn test_execute_piped_commands() {
        println!("TEST START: test_execute_piped_commands");
        let result = execute("/tmp", "echo hello | cat").await;
        assert!(result.is_ok(), "piped commands should work");
        println!("TEST PASS: test_execute_piped_commands");
    }

    #[tokio::test]
    async fn test_execute_chained_commands() {
        println!("TEST START: test_execute_chained_commands");
        let result = execute("/tmp", "echo first && echo second").await;
        assert!(result.is_ok(), "chained commands should work");
        println!("TEST PASS: test_execute_chained_commands");
    }

    #[tokio::test]
    async fn test_execute_env_variable_expansion() {
        println!("TEST START: test_execute_env_variable_expansion");
        let result = execute("/tmp", "echo $HOME").await;
        assert!(result.is_ok(), "env variable expansion should work");
        println!("TEST PASS: test_execute_env_variable_expansion");
    }

    #[tokio::test]
    async fn test_execute_command_substitution() {
        println!("TEST START: test_execute_command_substitution");
        let result = execute("/tmp", "echo $(echo nested)").await;
        assert!(result.is_ok(), "command substitution should work");
        println!("TEST PASS: test_execute_command_substitution");
    }

    #[tokio::test]
    async fn test_execute_glob_patterns() {
        println!("TEST START: test_execute_glob_patterns");
        // List all .txt files (may be none, but should not error)
        let result = execute("/tmp", "ls *.nonexistent 2>/dev/null || true").await;
        assert!(result.is_ok(), "glob pattern command should execute");
        println!("TEST PASS: test_execute_glob_patterns");
    }

    // === Exit Code Capture Tests ===

    #[test]
    fn test_worker_sentinel_exit_codes_are_distinct() {
        // Regression: a prepare failure (bd-review-wkr-prepare-exit-collision) and
        // a truncated-output success (bd-review-wkr-output-truncation) must each
        // have a sentinel exit code that the client can distinguish from a real
        // build/test exit 1, from success, and from each other — and must stay
        // out of the shell-reserved range (124 timeout, 125-127 shell, 128+
        // signals).
        assert_ne!(EXIT_PREPARE_FAILED, 0);
        assert_ne!(EXIT_PREPARE_FAILED, 1);
        assert_ne!(EXIT_OUTPUT_TRUNCATED, 0);
        assert_ne!(EXIT_OUTPUT_TRUNCATED, 1);
        assert_ne!(EXIT_PREPARE_FAILED, EXIT_OUTPUT_TRUNCATED);
        for code in [EXIT_PREPARE_FAILED, EXIT_OUTPUT_TRUNCATED] {
            assert!(
                (2..124).contains(&code),
                "sentinel {code} should be a plain, non-reserved exit code"
            );
        }
    }

    #[tokio::test]
    async fn test_execute_exit_code_zero() {
        println!("TEST START: test_execute_exit_code_zero");
        let result = execute("/tmp", "exit 0").await;
        assert!(result.is_ok(), "exit 0 should succeed");
        println!("TEST PASS: test_execute_exit_code_zero");
    }

    #[tokio::test]
    async fn test_execute_exit_code_one() {
        println!("TEST START: test_execute_exit_code_one");
        let result = execute("/tmp", "exit 1").await;
        assert!(result.is_err(), "exit 1 should fail");

        let err = result.unwrap_err();
        if let Some(cmd_failed) = err.downcast_ref::<CommandFailed>() {
            assert_eq!(cmd_failed.exit_code, 1, "exit code should be 1");
            println!("Exit code captured: {}", cmd_failed.exit_code);
        } else {
            panic!("Expected CommandFailed error");
        }
        println!("TEST PASS: test_execute_exit_code_one");
    }

    #[tokio::test]
    async fn test_execute_exit_code_42() {
        println!("TEST START: test_execute_exit_code_42");
        let result = execute("/tmp", "exit 42").await;
        assert!(result.is_err(), "exit 42 should fail");

        let err = result.unwrap_err();
        if let Some(cmd_failed) = err.downcast_ref::<CommandFailed>() {
            assert_eq!(cmd_failed.exit_code, 42, "exit code should be 42");
            println!("Exit code captured: {}", cmd_failed.exit_code);
        } else {
            panic!("Expected CommandFailed error");
        }
        println!("TEST PASS: test_execute_exit_code_42");
    }

    #[tokio::test]
    async fn test_execute_exit_code_255() {
        println!("TEST START: test_execute_exit_code_255");
        let result = execute("/tmp", "exit 255").await;
        assert!(result.is_err(), "exit 255 should fail");

        let err = result.unwrap_err();
        if let Some(cmd_failed) = err.downcast_ref::<CommandFailed>() {
            assert_eq!(cmd_failed.exit_code, 255, "exit code should be 255");
        } else {
            panic!("Expected CommandFailed error");
        }
        println!("TEST PASS: test_execute_exit_code_255");
    }

    #[tokio::test]
    async fn test_execute_false_command() {
        println!("TEST START: test_execute_false_command");
        let result = execute("/tmp", "false").await;
        assert!(result.is_err(), "false command should fail");

        let err = result.unwrap_err();
        if let Some(cmd_failed) = err.downcast_ref::<CommandFailed>() {
            assert_eq!(cmd_failed.exit_code, 1, "false returns exit code 1");
        } else {
            panic!("Expected CommandFailed error");
        }
        println!("TEST PASS: test_execute_false_command");
    }

    #[tokio::test]
    async fn test_execute_command_not_found() {
        println!("TEST START: test_execute_command_not_found");
        let result = execute("/tmp", "nonexistent_command_xyz123").await;
        assert!(result.is_err(), "nonexistent command should fail");

        let err = result.unwrap_err();
        if let Some(cmd_failed) = err.downcast_ref::<CommandFailed>() {
            // Command not found typically returns 127
            assert_eq!(cmd_failed.exit_code, 127, "command not found returns 127");
            println!("Exit code for not found: {}", cmd_failed.exit_code);
        } else {
            panic!("Expected CommandFailed error");
        }
        println!("TEST PASS: test_execute_command_not_found");
    }

    // === Output Streaming Tests ===

    #[tokio::test]
    async fn test_execute_stdout_output() {
        println!("TEST START: test_execute_stdout_output");
        // The output goes to actual stdout, we just verify the command works
        let result = execute("/tmp", "echo 'stdout test line'").await;
        assert!(result.is_ok(), "stdout output should work");
        println!("TEST PASS: test_execute_stdout_output");
    }

    #[tokio::test]
    async fn test_execute_stderr_output() {
        println!("TEST START: test_execute_stderr_output");
        // Redirect to stderr and verify command works
        let result = execute("/tmp", "echo 'stderr test line' >&2").await;
        assert!(result.is_ok(), "stderr output should work");
        println!("TEST PASS: test_execute_stderr_output");
    }

    #[tokio::test]
    async fn test_execute_mixed_stdout_stderr() {
        println!("TEST START: test_execute_mixed_stdout_stderr");
        let result = execute("/tmp", "echo stdout; echo stderr >&2; echo stdout2").await;
        assert!(result.is_ok(), "mixed output should work");
        println!("TEST PASS: test_execute_mixed_stdout_stderr");
    }

    #[tokio::test]
    async fn test_execute_multiline_output() {
        println!("TEST START: test_execute_multiline_output");
        let result = execute("/tmp", "echo line1; echo line2; echo line3").await;
        assert!(result.is_ok(), "multiline output should work");
        println!("TEST PASS: test_execute_multiline_output");
    }

    #[tokio::test]
    async fn test_execute_large_output() {
        println!("TEST START: test_execute_large_output");
        // Generate many lines of output
        let result = execute("/tmp", "seq 1 1000").await;
        assert!(result.is_ok(), "large output should work");
        println!("TEST PASS: test_execute_large_output");
    }

    #[tokio::test]
    async fn test_execute_binary_like_output() {
        println!("TEST START: test_execute_binary_like_output");
        // Generate some binary-like output (null bytes get handled)
        let result = execute("/tmp", "printf 'text\\nmore text'").await;
        assert!(result.is_ok(), "output with special chars should work");
        println!("TEST PASS: test_execute_binary_like_output");
    }

    // === Working Directory Tests ===

    #[tokio::test]
    async fn test_execute_respects_workdir() {
        println!("TEST START: test_execute_respects_workdir");
        // Create a temp dir with a marker file
        let temp_dir =
            std::env::temp_dir().join(format!("rch-test-workdir-{}", std::process::id()));
        std::fs::create_dir_all(&temp_dir).unwrap();
        std::fs::write(temp_dir.join("marker.txt"), "exists").unwrap();

        let result = execute(temp_dir.to_str().unwrap(), "test -f marker.txt").await;
        assert!(result.is_ok(), "should find marker file in workdir");

        // Cleanup
        let _ = std::fs::remove_dir_all(&temp_dir);
        println!("TEST PASS: test_execute_respects_workdir");
    }

    #[tokio::test]
    async fn test_execute_pwd_matches_workdir() {
        println!("TEST START: test_execute_pwd_matches_workdir");
        // pwd should return the workdir
        let result = execute("/tmp", "pwd").await;
        assert!(result.is_ok(), "pwd should work");
        println!("TEST PASS: test_execute_pwd_matches_workdir");
    }

    #[tokio::test]
    async fn test_execute_relative_paths_in_workdir() {
        println!("TEST START: test_execute_relative_paths_in_workdir");
        let temp_dir =
            std::env::temp_dir().join(format!("rch-test-relpath-{}", std::process::id()));
        let subdir = temp_dir.join("subdir");
        std::fs::create_dir_all(&subdir).unwrap();
        std::fs::write(subdir.join("file.txt"), "test").unwrap();

        // Access file via relative path
        let result = execute(temp_dir.to_str().unwrap(), "cat subdir/file.txt").await;
        assert!(result.is_ok(), "relative paths should work");

        // Cleanup
        let _ = std::fs::remove_dir_all(&temp_dir);
        println!("TEST PASS: test_execute_relative_paths_in_workdir");
    }

    // === Signal and Process Tests ===

    #[tokio::test]
    async fn test_execute_quick_command() {
        println!("TEST START: test_execute_quick_command");
        let result = execute("/tmp", "true").await;
        assert!(result.is_ok(), "true command should succeed immediately");
        println!("TEST PASS: test_execute_quick_command");
    }

    #[tokio::test]
    async fn test_execute_command_with_sleep() {
        println!("TEST START: test_execute_command_with_sleep");
        // Short sleep to verify async execution works
        let start = std::time::Instant::now();
        let result = execute("/tmp", "sleep 0.1").await;
        let elapsed = start.elapsed();

        assert!(result.is_ok(), "sleep command should succeed");
        assert!(
            elapsed.as_millis() >= 100,
            "should have waited at least 100ms"
        );
        println!("TEST PASS: test_execute_command_with_sleep");
    }

    #[tokio::test]
    async fn test_execute_sigpipe_handling() {
        println!("TEST START: test_execute_sigpipe_handling");
        // Generate large output but only read first line - tests SIGPIPE handling
        let result = execute("/tmp", "yes | head -n 1").await;
        assert!(result.is_ok(), "sigpipe scenario should handle gracefully");
        println!("TEST PASS: test_execute_sigpipe_handling");
    }

    // === Error Message Tests ===

    #[tokio::test]
    async fn test_command_failed_error_display() {
        println!("TEST START: test_command_failed_error_display");
        let err = CommandFailed { exit_code: 42 };
        let msg = err.to_string();
        assert!(msg.contains("42"), "error message should contain exit code");
        assert!(
            msg.contains("exit code"),
            "error message should mention exit code"
        );
        println!("Error display: {}", msg);
        println!("TEST PASS: test_command_failed_error_display");
    }

    #[tokio::test]
    async fn test_command_failed_error_debug() {
        println!("TEST START: test_command_failed_error_debug");
        let err = CommandFailed { exit_code: 123 };
        let debug_str = format!("{:?}", err);
        assert!(
            debug_str.contains("CommandFailed"),
            "debug should contain type name"
        );
        assert!(debug_str.contains("123"), "debug should contain exit code");
        println!("Error debug: {}", debug_str);
        println!("TEST PASS: test_command_failed_error_debug");
    }

    // === Edge Cases ===

    #[tokio::test]
    async fn test_execute_special_characters_in_command() {
        println!("TEST START: test_execute_special_characters_in_command");
        let result = execute("/tmp", "echo '$HOME' \"$HOME\"").await;
        assert!(result.is_ok(), "special characters should work");
        println!("TEST PASS: test_execute_special_characters_in_command");
    }

    #[tokio::test]
    async fn test_execute_backslash_in_command() {
        println!("TEST START: test_execute_backslash_in_command");
        let result = execute("/tmp", "echo 'back\\slash'").await;
        assert!(result.is_ok(), "backslash should work");
        println!("TEST PASS: test_execute_backslash_in_command");
    }

    #[tokio::test]
    async fn test_execute_command_with_redirects() {
        println!("TEST START: test_execute_command_with_redirects");
        let temp_file =
            std::env::temp_dir().join(format!("rch-test-redirect-{}.txt", std::process::id()));
        let cmd = format!("echo 'redirect test' > '{}'", temp_file.display());

        let result = execute("/tmp", &cmd).await;
        assert!(result.is_ok(), "redirect should work");

        // Verify file was created
        assert!(temp_file.exists(), "redirected file should exist");
        let contents = std::fs::read_to_string(&temp_file).unwrap();
        assert!(
            contents.contains("redirect test"),
            "file should have content"
        );

        // Cleanup
        let _ = std::fs::remove_file(&temp_file);
        println!("TEST PASS: test_execute_command_with_redirects");
    }

    #[tokio::test]
    async fn test_execute_background_command_in_subshell() {
        println!("TEST START: test_execute_background_command_in_subshell");
        // Background job in subshell should complete
        let result = execute("/tmp", "(echo bg_test &); sleep 0.1").await;
        assert!(result.is_ok(), "background command should work");
        println!("TEST PASS: test_execute_background_command_in_subshell");
    }
}
