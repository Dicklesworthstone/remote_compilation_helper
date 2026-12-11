//! Small synchronous hook frontend. Execution remains in `rch exec`.

#![forbid(unsafe_code)]

// Share the complete loader, including project precedence, runtime overrides
// and source-fingerprinted cache invalidation. A partial hook-only parser would
// eventually disagree with explicit execution about configured job rules.
// Unused CLI inspection helpers are intentionally not linked into this binary.
#[cfg(unix)]
#[allow(dead_code)]
#[path = "../../rch/src/config.rs"]
mod config;
#[cfg(unix)]
#[allow(dead_code)]
#[path = "../../rch/src/config_error.rs"]
mod config_error;
#[cfg(unix)]
#[allow(dead_code)]
#[path = "../../rch/src/self_healing_overrides.rs"]
mod self_healing_overrides;
#[cfg(unix)]
mod error {
    pub use crate::config_error::ConfigError;
}

use rch_common::hook_decision::HOOK_INPUT_LIMIT;
use std::io::Read;
#[cfg(unix)]
use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    if let Some(argument) = args.next() {
        if args.next().is_none() {
            if argument == "--version" || argument == "-V" {
                println!("rch-hook {}", rch_common::build_version_value());
                return ExitCode::SUCCESS;
            }
            if argument == "--help" || argument == "-h" {
                println!(
                    "rch-hook: synchronous RCH PreToolUse frontend\n\n\
                     Reads one JSON hook request on stdin. Use rch for CLI commands."
                );
                return ExitCode::SUCCESS;
            }
        }
        eprintln!("rch-hook accepts only a JSON request on stdin, --version, or --help");
        return ExitCode::from(2);
    }

    // A hook failure must not block the agent's Bash command. Release packaging
    // uses wrapper-release (panic=unwind), so this also contains parser/config
    // panics without starting a runtime or invoking a second executable.
    std::panic::set_hook(Box::new(|_| {}));
    let _ = std::panic::catch_unwind(run_hook);
    ExitCode::SUCCESS
}

fn run_hook() {
    let mut stdin = std::io::stdin().lock();
    let mut stack_buf = [0u8; 4096];
    let mut filled = 0usize;
    let mut overflow: Option<Vec<u8>> = None;
    loop {
        if let Some(ref mut buf) = overflow {
            let remaining = (HOOK_INPUT_LIMIT as usize).saturating_sub(buf.len());
            if remaining == 0 {
                break;
            }
            if stdin
                .by_ref()
                .take(remaining as u64)
                .read_to_end(buf)
                .is_err()
            {
                return;
            }
            break;
        }
        match stdin.read(&mut stack_buf[filled..]) {
            Ok(0) => break,
            Ok(n) => {
                filled += n;
                if filled == stack_buf.len() {
                    let mut buf = Vec::with_capacity(stack_buf.len() * 2);
                    buf.extend_from_slice(&stack_buf);
                    overflow = Some(buf);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return,
        }
    }
    let bytes = overflow.as_deref().unwrap_or(&stack_buf[..filled]);
    let Ok(input) = std::str::from_utf8(bytes) else {
        return;
    };

    // Non-Unix clients deliberately have a passive hook: they cannot use the
    // Unix daemon transport. Keep that policy even for strict-looking input.
    #[cfg(not(unix))]
    let _ = input;

    #[cfg(unix)]
    write_decision(input.trim());
}

#[cfg(unix)]
fn write_decision(input: &str) {
    use rch_common::{HookInput, HookOutput};

    if input.is_empty() {
        return;
    }
    let Ok(request) = serde_json::from_str::<HookInput>(input) else {
        return;
    };
    let output = rch_common::hook_decision::process_hook_with_jobs_hint(
        request,
        config::may_have_configured_job_rules,
        config::load_config,
    );
    if matches!(output, HookOutput::Allow(_)) {
        return;
    }
    // `updatedInput` replaces the whole input object. Carry timeout,
    // run_in_background and future fields through without interpreting them.
    let original_tool_input = matches!(output, HookOutput::AllowWithModifiedCommand(_))
        .then(|| serde_json::from_str::<serde_json::Value>(input).ok())
        .flatten()
        .and_then(|mut raw| raw.get_mut("tool_input").map(serde_json::Value::take));
    if let Ok(json) = output.to_hook_json(original_tool_input.as_ref()) {
        let mut stdout = std::io::stdout().lock();
        let _ = writeln!(stdout, "{json}");
        let _ = stdout.flush();
    }
}
