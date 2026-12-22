//! hook.wasm: the reply Claude Code receives from `rch hook` for one PreToolUse event.
//!
//! The package also carries `classify` and `keywords` (it is the classifier plus this module), so a
//! page that shows both loads one file. `protocol` is rch-common/src/protocol.rs, the PreToolUse wire
//! types, included unchanged by lib.rs.

use crate::patterns;
use crate::protocol::{HookInput, HookOutput};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::wasm_bindgen;

#[derive(serde::Serialize)]
struct HookReply<'a> {
    /// Exactly what `rch hook` writes to stdout: one JSON line, or "" (allow unchanged).
    stdout: String,
    /// "allow" (stdout empty), "rewrite" (command replaced and approved),
    /// "rewrite-ask" (command replaced; the user's permission rules still decide) or
    /// "unmodelled" (rch decides by a rule this page doesn't run; see `inline_require_remote`).
    outcome: &'static str,
    /// Lines the hook writes to stderr when `[output] visibility` is summary or verbose.
    stderr: Vec<String>,
    /// Why, in one phrase.
    reason: String,
    /// The classifier's verdict the decision rests on (null for non-Bash tools and unparseable input).
    classification: Option<&'a patterns::Classification>,
}

/// What `rch hook` answers Claude Code for one PreToolUse event, with RCH's default configuration.
///
/// `input` is the event exactly as Claude Code sends it on stdin, e.g.
/// `{"tool_name":"Bash","tool_input":{"command":"cargo test","timeout":600000}}`.
/// `confidence_threshold` is `[compilation] confidence_threshold` (the page passes the default the
/// site reads from rch-common/src/types.rs).
///
/// The wire types, their constructors and `to_hook_json` are rch-common/src/protocol.rs; the verdict
/// is `classify_command`. The steps between them follow the Unix default-config path shared by
/// both frontends in rch-common/src/hook_decision.rs. `the_websites_demo_answers_like_this_hook`
/// (rch-hook/tests/protocol.rs) compiles this file too and compares its answers with the real hook's.
/// With no configured job rules, empty, unparseable and non-Bash input falls open; a non-compilation command
/// is allowed, with a note when its shell structure declined a build; a confidence below the
/// threshold stays local; otherwise the build is delegated to `rch exec --`, keeping a compound
/// command's prefix and leaving that prefix to the user's permission rules.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn hook(input: &str, confidence_threshold: f64) -> String {
    let input = input.trim();
    let mut stderr = Vec::new();
    if input.is_empty() {
        return reply(input, HookOutput::allow(), stderr, "no input".to_owned(), None);
    }
    let parsed: HookInput = match serde_json::from_str(input) {
        Ok(parsed) => parsed,
        Err(error) => {
            let reason = format!("unparseable hook input ({error}); falling open");
            return reply(input, HookOutput::allow(), stderr, reason, None);
        }
    };
    if parsed.tool_name != "Bash" {
        let reason = format!("{} is not the Bash tool", parsed.tool_name);
        return reply(input, HookOutput::allow(), stderr, reason, None);
    }
    let command = &parsed.tool_input.command;
    // Both hook frontends classify the trimmed command and preserve the original for a rewrite.
    let trimmed = command.trim();
    let classification = patterns::classify_command(trimmed);
    if let Some(unmodelled) = inline_require_remote(command, &classification) {
        return unmodelled;
    }

    if !classification.is_compilation {
        if let Some(structure_reason) =
            patterns::declined_compilation_due_to_structure_for_non_compilation(trimmed)
        {
            stderr.push(format!("[RCH] local ({structure_reason})"));
        }
        let reason = classification.reason.to_string();
        return reply(input, HookOutput::allow(), stderr, reason, Some(&classification));
    }
    if classification.confidence < confidence_threshold {
        stderr.push("[RCH] local (confidence below threshold)".to_owned());
        let reason = "confidence below threshold".to_owned();
        return reply(input, HookOutput::allow(), stderr, reason, Some(&classification));
    }

    let modified_command = if let (Some(prefix), Some(extracted)) =
        (&classification.command_prefix, &classification.extracted_command)
    {
        for segment in patterns::compound_local_compilation_segments(command) {
            stderr.push(format!("[RCH] local (compound segment not offloadable: '{segment}')"));
        }
        format!("{}rch exec -- {}", prefix, extracted)
    } else {
        format!("rch exec -- {}", command)
    };
    let output = if classification.command_prefix.is_some() {
        HookOutput::rewrite_with_permission_check(modified_command)
    } else {
        HookOutput::allow_with_modified_command(modified_command)
    };
    let reason = format!("delegated to rch exec ({})", classification.reason);
    reply(input, output, stderr, reason, Some(&classification))
}

/// The variable rch-common/src/hook_decision.rs reads as `RCH_REQUIRE_REMOTE_ENV`.
const RCH_REQUIRE_REMOTE: &str = "RCH_REQUIRE_REMOTE";

/// Wherever the default path would let a command (or a compound command's segment) run locally, rch first asks
/// `requires_remote_build`: a build segment that sets `RCH_REQUIRE_REMOTE` inline gets `local_fallback`'s
/// refusal (RCH-E301) instead. That rule parses the command with rch-common/src/toolchain.rs, which needs types.rs and
/// doesn't build for wasm32, so for any command naming the variable the page doesn't answer rather than guess: the
/// reply says so, with outcome "unmodelled".
fn inline_require_remote(command: &str, classification: &patterns::Classification) -> Option<String> {
    if !command.contains(RCH_REQUIRE_REMOTE) {
        return None;
    }
    let reason = format!("mentions {RCH_REQUIRE_REMOTE}, which requires the installed hook's strict policy check");
    Some(
        serde_json::to_string(&HookReply {
            stdout: String::new(),
            outcome: "unmodelled",
            stderr: Vec::new(),
            reason,
            classification: Some(classification),
        })
        .unwrap_or_else(|_| String::from("null")),
    )
}

/// Serialize one hook decision the way `run_hook` writes it, plus the page's annotations.
fn reply(
    input: &str,
    output: HookOutput,
    stderr: Vec<String>,
    reason: String,
    classification: Option<&patterns::Classification>,
) -> String {
    let (stdout, outcome) = match &output {
        HookOutput::Allow(_) => (String::new(), "allow"),
        HookOutput::Deny(_) => (output.to_hook_json(None).unwrap_or_default(), "deny"),
        HookOutput::AllowWithModifiedCommand(modified) => {
            // run_hook carries the original tool_input through so `timeout` and
            // `run_in_background` survive the rewrite.
            let original = serde_json::from_str::<serde_json::Value>(input)
                .ok()
                .and_then(|mut raw| raw.get_mut("tool_input").map(serde_json::Value::take));
            let outcome = if modified.hook_specific_output.permission_decision.is_some() {
                "rewrite"
            } else {
                "rewrite-ask"
            };
            (output.to_hook_json(original.as_ref()).unwrap_or_default(), outcome)
        }
    };
    serde_json::to_string(&HookReply { stdout, outcome, stderr, reason, classification })
        .unwrap_or_else(|_| String::from("null"))
}
