//! Agent detection and hook management.
//!
//! This module provides automatic detection of installed AI coding agents
//! and idempotent hook configuration for each supported agent.
//!
//! # Supported Agents
//!
//! | Agent | Hook Support | Detection |
//! |-------|--------------|-----------|
//! | Claude Code | PreToolUse (JSON) | Full |
//! | Gemini CLI | BeforeTool shell settings and input overrides (0.49.0 format) | Partial |
//! | Codex CLI | User PreToolUse settings and opt-in 0.179.0 and 0.180.0 host discovery | Partial |
//! | Cursor | Unknown | Detection only |
//! | Continue.dev | config.json | Partial |
//! | Windsurf | Unknown | Detection only |
//! | Aider | None | Detection only |
//! | Cline | Unknown | Detection only |
//!
//! # Example
//!
//! ```no_run
//! use rch::agent::{detect_agents, AgentKind};
//!
//! let agents = detect_agents()?;
//! for agent in agents {
//!     println!("{}: {}", agent.kind.name(), agent.version.as_deref().unwrap_or("unknown"));
//! }
//! # Ok::<(), anyhow::Error>(())
//! ```

mod detect;
mod discovery;
mod hook;
mod types;

pub use detect::{detect_agents, detect_single_agent};
pub use discovery::{HookDiscovery, inspect_hook};
pub use hook::{
    HookStatus, check_hook_status, install_hook, installed_hook_command, uninstall_hook,
};
#[cfg(test)]
pub(crate) use rch_common::hooks::is_rch_hook_command;
pub(crate) use rch_common::hooks::{preferred_hook_command, preferred_hook_executable};
pub use types::{AgentKind, DetectedAgent, HookSupport};
