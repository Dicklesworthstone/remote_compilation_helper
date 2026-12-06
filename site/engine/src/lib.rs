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

#[cfg(feature = "storm")]
mod storm;
