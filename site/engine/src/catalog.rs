//! catalog.wasm: `rch error explain` and `rch error list`.
//!
//! `errors` is rch-common/src/errors/ (the `RCH-E` catalog, the `RCH-R` reliability codes and the
//! explainer that bridges them), and `incident` is the `RCH-I` registry the explainer also answers
//! for, all included unchanged by lib.rs.

use crate::errors::explain;
use wasm_bindgen::prelude::wasm_bindgen;

#[derive(serde::Serialize)]
struct Explained {
    /// `explain::lookup`: the `--json` answer, or null for an unknown code.
    explanation: Option<explain::CodeExplanation>,
    /// `explain::render_human`: the text `rch error explain CODE` prints.
    human: Option<String>,
}

/// `rch error explain CODE`: any `RCH-Ennn`, `RCH-Rnnn` or `RCH-Innn` code, as JSON.
#[wasm_bindgen]
pub fn explain(code: &str) -> String {
    let explanation = explain::lookup(code);
    let human = explanation.as_ref().map(explain::render_human);
    serde_json::to_string(&Explained { explanation, human }).unwrap_or_else(|_| String::from("null"))
}

/// `rch error list --json`, or `rch error list --category=NAME --json` when `category` is not empty.
#[wasm_bindgen]
pub fn codes(category: &str) -> String {
    let list = if category.trim().is_empty() {
        explain::list_all()
    } else {
        explain::list_by_category(category)
    };
    serde_json::to_string(&list).unwrap_or_else(|_| String::from("[]"))
}

/// The category names `rch error list --category` accepts.
#[wasm_bindgen]
pub fn categories() -> String {
    serde_json::to_string(&explain::known_categories()).unwrap_or_else(|_| String::from("[]"))
}
