//! RCH's own code, compiled to WebAssembly for rch-tool.com.
//!
//! The `#[path]` modules below are files from the RCH repository, included as they are; the RABS
//! crates come in as `path =` dependencies (Cargo.toml). The only code this crate adds is a JSON
//! boundary for the page, one module per wasm package:
//!
//! - `classifier` (feature `classifier`, classifier.wasm): `classify`, `keywords`;
//! - `hook` (feature `hook`, hook.wasm): the classifier's exports plus `hook`;
//! - `catalog` (feature `catalog`, catalog.wasm): `explain`, `codes`, `categories`;
//! - `rabs` (feature `rabs`, rabs.wasm): `rabs_plan`, `rabs_key`, `rabs_why_miss`;
//! - `storm` (feature `storm`, storm.wasm): `storm`.
//!
//! The included files refer to each other as `crate::<module>`, so each sits at the crate root
//! under the name it has in its own crate.
#![forbid(unsafe_code)]

/* ---------- classifier.wasm ---------- */
#[cfg(feature = "classifier")]
#[allow(dead_code, clippy::all)]
#[path = "../../../rch-common/src/patterns.rs"]
mod patterns;

#[cfg(feature = "classifier")]
#[allow(dead_code, clippy::all)]
#[path = "../../../rch-common/src/ssh_utils.rs"]
mod ssh_utils;

#[cfg(feature = "classifier")]
#[allow(dead_code, clippy::all)]
#[path = "../../../rch-common/src/cargo_args.rs"]
mod cargo_args;

/// patterns.rs asks `crate::config::env` which Cargo profile variables are safe to pass along, and `env.rs` reads
/// `super::source`. Only those two files of rch-common's config module are compiled (the rest reads files and the
/// environment). They sit at the crate root, so `super::source` resolves, and `config::env` names the first; a
/// `#[path]` inside an inline `mod config` would resolve under src/config/, a directory this crate doesn't have.
#[cfg(feature = "classifier")]
#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../../rch-common/src/config/env.rs"]
mod config_env;

#[cfg(feature = "classifier")]
#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../../rch-common/src/config/source.rs"]
mod source;

#[cfg(feature = "classifier")]
mod config {
    pub(crate) use crate::config_env as env;
}

#[cfg(feature = "classifier")]
mod classifier;

/* ---------- hook.wasm (the classifier plus this) ---------- */
#[cfg(feature = "hook")]
#[allow(dead_code, clippy::all)]
#[path = "../../../rch-common/src/protocol.rs"]
mod protocol;

#[cfg(feature = "hook")]
mod hook;

/* ---------- catalog.wasm ---------- */
#[cfg(feature = "catalog")]
#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../../rch-common/src/errors/mod.rs"]
mod errors;

#[cfg(feature = "catalog")]
#[allow(dead_code, clippy::all)]
#[path = "../../../rch-common/src/incident.rs"]
mod incident;

#[cfg(feature = "catalog")]
#[allow(dead_code, clippy::all)]
#[path = "../../../rch-common/src/schema_versions.rs"]
mod schema_versions;

#[cfg(feature = "catalog")]
#[allow(dead_code, clippy::all)]
#[path = "../../../rch-common/src/redaction.rs"]
mod redaction;

#[cfg(feature = "catalog")]
#[allow(dead_code, clippy::all)]
#[path = "../../../rch-common/src/util.rs"]
mod util;

#[cfg(feature = "catalog")]
mod catalog;

/* ---------- rabs.wasm ---------- */
#[cfg(feature = "rabs")]
#[allow(dead_code, clippy::all)]
#[path = "../../../rabs-cas/src/digest_set.rs"]
mod digest_set;

#[cfg(feature = "rabs")]
mod rabs;

/* ---------- storm.wasm ---------- */
#[cfg(feature = "storm")]
#[allow(dead_code, clippy::all)]
#[path = "../../../rch-common/src/storm_control.rs"]
mod storm_control;

#[cfg(feature = "storm")]
#[allow(dead_code, clippy::all)]
#[path = "../../../rch-common/src/queue_contract.rs"]
mod queue_contract;

#[cfg(feature = "storm")]
#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../../rch-common/src/job_identity.rs"]
mod job_identity;

#[cfg(feature = "storm")]
#[allow(dead_code, clippy::all)]
#[path = "../../../rch-common/src/fleet_smoke_profile.rs"]
mod fleet_smoke_profile;

#[cfg(feature = "storm")]
#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../../rch-common/src/process_identity.rs"]
mod process_identity;

/// job_identity.rs reaches two names from rch-common's types.rs, whose closure (tokio and ~40k lines) can't build
/// for wasm32, in `source_sync_recovery_is_valid`, a recovery-recipe check that storm_control never calls. These
/// stand-ins only satisfy the names: the type parses just the field that check reads, and the function panics, so
/// if the simulator ever starts calling that check the page fails loudly instead of running a copy of rch's rule.
#[cfg(feature = "storm")]
#[derive(serde::Deserialize)]
pub(crate) struct WorkerConfig {
    #[serde(default)]
    pub tags: Vec<String>,
}

#[cfg(feature = "storm")]
pub(crate) fn declared_os(_tags: &[String]) -> Option<String> {
    unreachable!("storm.wasm does not include rch-common's types.rs; job_identity's recovery check is not part of the storm")
}

#[cfg(feature = "storm")]
mod storm;
