//! classifier.wasm: the hook's command classifier.
//!
//! `patterns` is rch-common/src/patterns.rs and `ssh_utils` the one helper it calls from
//! rch-common/src/ssh_utils.rs, both included unchanged by lib.rs.

use crate::patterns;
use wasm_bindgen::prelude::wasm_bindgen;

#[derive(serde::Serialize)]
struct Answer {
    /// What the hook acts on: `classify_shell_line`, the function `rch hook` calls.
    hook: patterns::Classification,
    /// The per-tier trace `rch diagnose` prints: `classify_shell_line_detailed`.
    details: patterns::ClassificationDetails,
}

/// The hook's verdict and the per-tier trace for one command, as JSON.
#[wasm_bindgen]
pub fn classify(command: &str) -> String {
    let answer = Answer {
        hook: patterns::classify_shell_line(command.trim()),
        details: patterns::classify_shell_line_detailed(command),
    };
    serde_json::to_string(&answer).unwrap_or_else(|_| String::from("null"))
}

/// The keywords that let a command past the classifier's keyword tier.
#[wasm_bindgen]
pub fn keywords() -> String {
    serde_json::to_string(patterns::COMPILATION_KEYWORDS).unwrap_or_else(|_| String::from("[]"))
}
