//! Narrowly admitted `CargoWholeCommandBounded` result cache for closed
//! canonical Cargo checks and ordinary library builds (Plan §159 / M9).
//!
//! Canonical whole-command execution stays strictly execution-only by default
//! and whenever ANY side-effect, command-family, stdin, native-tool, namespace,
//! or eligibility-matrix boundary is unclosed:
//! - `rabs_action::cargo_command_eligibility::enforce` must admit the expanded
//!   invocation under [`ActionClass::CargoWholeCommandBounded`].
//! - [`rabs_protocol::class_policy::policy_for`] must allow local caching under
//!   `NetworkPolicy::DenyAll`, `SecretPolicy::NonePresented`, and
//!   `provisional_outputs == false`.
//! - Only closed `cargo check` commands and `cargo build` commands whose
//!   complete validated graph builds only ordinary Rust libraries
//!   are admitted. Both require zero build scripts, zero procedural macros,
//!   zero doctests, closed stdin, zero native C/C++/AR wrappers, closed network,
//!   and read-only source/toolchain/home mounts. Other builds, `test`, `nextest`,
//!   `run`, `bench`, `clippy`, `doc`, and any graph containing project executors
//!   remain strictly execution-only.
//! - Every cached result stores its exact stdout, stderr, and complete verified
//!   regular-file target output tree in `LiveCas` (`DurabilityPolicy::FULL`),
//!   adds manifest -> object CAS edges, pins the manifest against GC, and
//!   verifies every referenced blob before serving a cache hit.

use super::{CoordLive, TARGET, create_private, private_directory};
use crate::coord::live::{read_live_object, store_small_blobs_packed};
use crate::coord::live_dependency::canonical::WholeCommandProducers;
use crate::janitor::store::LiveCas;
use rabs_action::cargo_command_eligibility::{
    BaseEligibility, CargoCommandFamily, EnforcementOutcome, ExpandedCargoInvocation, enforce,
};
use rabs_cas::blob_store::{BlobStoreLayout, DurabilityPolicy, PutLimits, put_if_absent};
use rabs_cas::digest_set::{DigestRequest, digest_set};
use rabs_cas::metadata_store::{RabsMetadataStore, SqlValue, digest_key};
use rabs_protocol::class_policy::{NetworkPolicy, SecretPolicy, policy_for};
use rabs_protocol::descriptor::ActionClass;
use rabs_protocol::raw_bytes::encode_hex;
use rabs_protocol::result_identity::{DigestAlgorithm, TypedDigest};
use rabs_sandbox::canonical_namespace::{CanonicalNamespaceSpec, HostIsolationSupport};
use rabs_sandbox::cargo_check::CompilationCommand;
use rabs_sandbox::cargo_home::CargoHomeProjection;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const WHOLE_COMMAND_ACTION_KEY_VERSION: &str = "cargo-whole-command-bounded-v1";
const WHOLE_COMMAND_MANIFEST_KIND: &str = "rabs-cargo-whole-command-bounded-result-v2";
const WHOLE_COMMAND_INDEX_VERSION: &str = "rabs-whole-command-index-v1";
const WHOLE_COMMAND_ACTION_CLASS_TAG: &str = "cargo-whole-command-bounded";
const WHOLE_COMMAND_CACHE_DIR: &str = "whole-command-cache";
const WHOLE_COMMAND_PIN_OWNER: &str = "cargo-whole-command-bounded";
const WHOLE_COMMAND_PIN_CLASS: &str = "whole_command_result";
const WHOLE_COMMAND_EDGE_KIND: &str = "whole_command_blob";

const MAX_WHOLE_COMMAND_OUTPUT_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB hard ceiling
const MAX_WHOLE_COMMAND_SINGLE_FILE_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB
const MAX_WHOLE_COMMAND_FILES: usize = 16_384;
const MAX_WHOLE_COMMAND_ENTRIES: usize = 256;
pub(super) const MAX_WHOLE_COMMAND_TRANSCRIPT_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
const MAX_WHOLE_COMMAND_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_WHOLE_COMMAND_INDEX_BYTES: u64 = 8 * 1024;
// Cargo fingerprints and dep-info occur in groups of small files. Limit each
// pack to 512 KiB of payload independently of the per-command output budget.
const PACK_MEMBER_BYTES: usize = 16 * 1024;
const PACK_MEMBERS: usize = 32;

fn default_max_output_bytes() -> u64 {
    256 * 1024 * 1024
}

fn default_max_entries() -> usize {
    64
}

fn invalid(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason.into())
}

fn require(condition: bool, reason: &str) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(invalid(reason))
    }
}

/// Operator-owned configuration for narrowly admitted `CargoWholeCommandBounded`
/// result caching. `runtime_epoch` fences host runtime inputs outside the
/// captured Rust toolchain (such as `/usr`), matching [`super::TargetCacheConfig`].
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WholeCommandCacheConfig {
    pub runtime_epoch: String,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: u64,
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,
}

impl WholeCommandCacheConfig {
    pub fn validate(&self) -> io::Result<()> {
        require(
            !self.runtime_epoch.is_empty()
                && self.runtime_epoch.len() <= 256
                && self
                    .runtime_epoch
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')),
            "whole_command_cache runtime_epoch must be 1..256 ASCII letters, digits, dots, underscores or hyphens",
        )?;
        require(
            self.max_output_bytes > 0 && self.max_output_bytes <= MAX_WHOLE_COMMAND_OUTPUT_BYTES,
            "whole_command_cache max_output_bytes must be between 1 and 1073741824",
        )?;
        require(
            (1..=MAX_WHOLE_COMMAND_ENTRIES).contains(&self.max_entries),
            "whole_command_cache max_entries must be between 1 and 256",
        )
    }
}

/// Complete closed-input context evaluated before admitting a canonical Cargo
/// command to `CargoWholeCommandBounded` result caching.
pub(super) struct WholeCommandContext<'a> {
    pub command: CompilationCommand,
    pub request: &'a Value,
    pub full_source: [u8; 32],
    pub projection: Option<&'a CargoHomeProjection>,
    pub spec: &'a CanonicalNamespaceSpec,
    pub support: &'a HostIsolationSupport,
    pub program: &'a str,
    pub args: &'a [String],
    pub build_identity: &'a str,
    pub wrapper: [u8; 32],
    pub closed_dependency_execution: bool,
    pub contains_doctests: bool,
    pub ordinary_library_builds_only: bool,
    pub inherits_stdin: bool,
    pub has_captured_stdin: bool,
    pub has_native_tools: bool,
    pub authenticated_edge_pin: Option<[u8; 32]>,
}

/// Outcome of the narrow `CargoWholeCommandBounded` admission gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum WholeCommandAdmission {
    Admitted {
        action_class: ActionClass,
        action_key: [u8; 32],
        action_key_hex: String,
        max_output_bytes: u64,
        max_entries: usize,
    },
    Refused {
        reason_code: &'static str,
        detail: String,
    },
}

/// Verified whole-command cache hit loaded from `LiveCas`.
#[derive(Debug)]
pub(super) struct WholeCommandCacheHit {
    pub producers: WholeCommandProducers,
    pub action_key_hex: String,
    pub manifest_object_hex: String,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub output_file_count: usize,
    pub total_output_bytes: u64,
}

/// Receipt emitted after publishing a verified whole-command result into CAS.
#[derive(Debug)]
pub(super) struct PublishedWholeCommandResult {
    pub action_key_hex: String,
    pub manifest_object_hex: String,
    pub output_file_count: usize,
    pub total_output_bytes: u64,
    pub stdout_bytes: usize,
    pub stderr_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WholeCommandOutputFile {
    rel_path: String,
    mode: u32,
    size: u64,
    object_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WholeCommandResultManifest {
    kind: String,
    producers: WholeCommandProducers,
    action_class: String,
    action_key_hex: String,
    exit_code: i32,
    stdout_object_hex: String,
    stdout_len: u64,
    stderr_object_hex: String,
    stderr_len: u64,
    output_files: Vec<WholeCommandOutputFile>,
    total_output_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WholeCommandIndexEntry {
    version: String,
    action_key_hex: String,
    manifest_object_hex: String,
    pin_id: u128,
    stored_unix_ms: u64,
    total_output_bytes: u64,
}

/// Evaluate whether `ctx` satisfies EVERY narrow `CargoWholeCommandBounded`
/// admission rule. Any single unmet check returns `WholeCommandAdmission::Refused`
/// so the caller keeps the invocation strictly execution-only.
pub(super) fn evaluate_admission(
    ctx: &WholeCommandContext<'_>,
    config: &WholeCommandCacheConfig,
) -> io::Result<WholeCommandAdmission> {
    config.validate()?;

    let class_policy = policy_for(ActionClass::CargoWholeCommandBounded);
    if !class_policy.local_cache
        || class_policy.provisional_outputs
        || class_policy.network != NetworkPolicy::DenyAll
        || class_policy.secrets != SecretPolicy::NonePresented
    {
        return Ok(WholeCommandAdmission::Refused {
            reason_code: "class_policy_disallows_whole_command_cache",
            detail: "CargoWholeCommandBounded class policy does not permit closed local caching"
                .to_owned(),
        });
    }

    // 1. Enforce the K016 expanded Cargo command eligibility matrix.
    let mut expanded_argv = Vec::with_capacity(ctx.args.len() + 1);
    expanded_argv.push("cargo".to_owned());
    expanded_argv.extend(ctx.args.iter().cloned());
    let custom_runner_declared = ctx
        .spec
        .env
        .iter()
        .any(|(key, _)| key.starts_with("CARGO_TARGET_") && key.ends_with("_RUNNER"));
    let decision = enforce(&ExpandedCargoInvocation {
        argv: expanded_argv,
        pty_requested: false,
        custom_runner_declared,
    });
    if let EnforcementOutcome::ExplainedBypass { reason } = &decision.outcome {
        return Ok(WholeCommandAdmission::Refused {
            reason_code: "eligibility_matrix_bypass",
            detail: reason.clone(),
        });
    }
    if decision.action_class_hint() != Some(ActionClass::CargoWholeCommandBounded)
        || decision.family != CargoCommandFamily::CompilePhase
        || decision.base != BaseEligibility::UnitDecompositionAccelerated
    {
        return Ok(WholeCommandAdmission::Refused {
            reason_code: "eligibility_matrix_refused",
            detail: format!(
                "expanded command family {:?} ({:?}) is not admitted for CargoWholeCommandBounded",
                decision.family, decision.base
            ),
        });
    }

    // 2. Admit checks and ordinary library-only builds. Cargo's default,
    // package and workspace selections can all produce this closed graph;
    // no selection flag can substitute for the full graph proof below.
    let closed_check = ctx.command == CompilationCommand::Check
        && ctx.args.first().map(String::as_str) == Some("check");
    let library_build = ctx.command == CompilationCommand::Build
        && ctx.args.first().map(String::as_str) == Some("build");
    if !closed_check && !library_build {
        return Ok(WholeCommandAdmission::Refused {
            reason_code: "command_not_closed_check_or_library_build",
            detail: format!(
                "command '{}' remains execution-only; CargoWholeCommandBounded admits only closed cargo check or library-only cargo build graphs",
                ctx.command.as_str()
            ),
        });
    }
    if has_unclosed_output_flag(ctx.args) {
        return Ok(WholeCommandAdmission::Refused {
            reason_code: "unclosed_output_flag",
            detail: "arguments redirecting Cargo outputs (--target-dir, --build-dir, --artifact-dir, --out-dir, --timings) remain execution-only".to_owned(),
        });
    }

    // 3. Refuse any unclosed project executors (build scripts, proc macros) or doctests.
    if ctx.closed_dependency_execution {
        return Ok(WholeCommandAdmission::Refused {
            reason_code: "unclosed_project_executors",
            detail: "selected Cargo unit graph contains build scripts or procedural macros"
                .to_owned(),
        });
    }
    if ctx.contains_doctests {
        return Ok(WholeCommandAdmission::Refused {
            reason_code: "unclosed_doctest_execution",
            detail: "selected Cargo unit graph contains doctests".to_owned(),
        });
    }
    if library_build && !ctx.ordinary_library_builds_only {
        return Ok(WholeCommandAdmission::Refused {
            reason_code: "unclosed_library_build_graph",
            detail: "cargo build requires every selected graph unit to build only lib/rlib outputs, without linked targets or test harnesses".to_owned(),
        });
    }

    // 4. Refuse open stdin or host native C/C++/AR tool overrides.
    if ctx.inherits_stdin || ctx.has_captured_stdin {
        return Ok(WholeCommandAdmission::Refused {
            reason_code: "unclosed_stdin_input",
            detail: "whole-command result caching requires closed stdin".to_owned(),
        });
    }
    if ctx.has_native_tools {
        return Ok(WholeCommandAdmission::Refused {
            reason_code: "unclosed_native_toolchain",
            detail: "native C/C++/AR wrappers remain execution-only".to_owned(),
        });
    }

    // 5. Verify closed canonical namespace (zero external write/network channels).
    if ctx.spec.allows_network() {
        return Ok(WholeCommandAdmission::Refused {
            reason_code: "unclosed_network",
            detail: "whole-command result caching requires closed network isolation".to_owned(),
        });
    }
    if !ctx.support.missing_for_canonical().is_empty() {
        return Ok(WholeCommandAdmission::Refused {
            reason_code: "unclosed_namespace",
            detail: "host lacks complete canonical bubblewrap namespace isolation".to_owned(),
        });
    }
    let required_ro = ["/__rabs/workspace", "/__rabs/toolchain", "/__rabs/home"];
    for required in required_ro {
        if !ctx
            .spec
            .ro_binds
            .iter()
            .any(|bind| bind.visible == Path::new(required))
        {
            return Ok(WholeCommandAdmission::Refused {
                reason_code: "unclosed_readonly_mount",
                detail: format!("required read-only canonical mount {required} is absent"),
            });
        }
    }
    let allowed_rw = [TARGET, "/__rabs/cargo-home"];
    for bind in &ctx.spec.rw_binds {
        if !allowed_rw
            .iter()
            .any(|allowed| bind.visible == Path::new(allowed))
        {
            return Ok(WholeCommandAdmission::Refused {
                reason_code: "unclosed_writable_bind",
                detail: format!(
                    "unexpected writable bind {} disables whole-command caching",
                    bind.visible.display()
                ),
            });
        }
    }
    if !ctx
        .spec
        .rw_binds
        .iter()
        .any(|bind| bind.visible == Path::new(TARGET))
    {
        return Ok(WholeCommandAdmission::Refused {
            reason_code: "missing_canonical_target_bind",
            detail: format!("required canonical target bind {TARGET} is absent"),
        });
    }
    let mut target_dir_entries = ctx
        .spec
        .env
        .iter()
        .filter(|(key, _)| key == "CARGO_TARGET_DIR");
    let has_exact_target_dir = target_dir_entries.clone().next().is_some()
        && target_dir_entries.all(|(_, value)| value == TARGET);
    if !has_exact_target_dir {
        return Ok(WholeCommandAdmission::Refused {
            reason_code: "unclosed_target_dir_env",
            detail: format!("CARGO_TARGET_DIR must equal {TARGET}"),
        });
    }
    if ctx.spec.env.iter().any(|(key, _)| {
        matches!(
            key.as_str(),
            "CARGO_BUILD_TARGET_DIR" | "CARGO_BUILD_BUILD_DIR" | "CARGO_ARTIFACT_DIR"
        )
    }) {
        return Ok(WholeCommandAdmission::Refused {
            reason_code: "unclosed_output_env",
            detail:
                "environment variables redirecting Cargo output directories remain execution-only"
                    .to_owned(),
        });
    }

    let Some(toolchain) = super::super::worker_delivery::toolchain_identity(ctx.request)? else {
        return Ok(WholeCommandAdmission::Refused {
            reason_code: "missing_captured_toolchain_identity",
            detail: "whole-command result caching requires a captured toolchain digest".to_owned(),
        });
    };

    let mut ro: Vec<_> = ctx.spec.ro_binds.iter().map(|b| &b.visible).collect();
    let mut rw: Vec<_> = ctx.spec.rw_binds.iter().map(|b| &b.visible).collect();
    ro.sort();
    rw.sort();

    let identity = json!({
        "version": WHOLE_COMMAND_ACTION_KEY_VERSION,
        "action_class": WHOLE_COMMAND_ACTION_CLASS_TAG,
        "runtime_epoch": config.runtime_epoch,
        "driver": ctx.build_identity,
        "wrapper": encode_hex(&ctx.wrapper),
        "source_manifest_sha256": encode_hex(&ctx.full_source),
        "projection": ctx.projection.map(|home| (home.version(), home.prefix())),
        "toolchain": {
            "sha256": toolchain.sha256,
            "files": toolchain.files,
            "bytes": toolchain.bytes,
        },
        "program": ctx.program,
        "args": ctx.args,
        "cwd": ctx.spec.cwd,
        "env": ctx.spec.env,
        "hostname": ctx.spec.hostname,
        "ro": ro,
        "rw": rw,
        "output": TARGET,
        "bubblewrap": ctx.support.bubblewrap,
        "userns": ctx.support.unprivileged_userns,
    });
    let mut hasher = Sha256::new();
    hasher.update(b"rabs.cargo-whole-command-bounded.v1\0");
    if let Some(peer) = ctx.authenticated_edge_pin {
        require(
            peer != [0; 32],
            "whole-command cache requires a valid authenticated edge pin",
        )?;
        hasher.update(b"edge-peer\0");
        hasher.update(peer);
    } else {
        hasher.update(b"local\0");
    }
    hasher.update(serde_json::to_vec(&identity)?);
    let action_key: [u8; 32] = hasher.finalize().into();
    let action_key_hex = encode_hex(&action_key);

    Ok(WholeCommandAdmission::Admitted {
        action_class: ActionClass::CargoWholeCommandBounded,
        action_key,
        action_key_hex,
        max_output_bytes: config.max_output_bytes,
        max_entries: config.max_entries,
    })
}

const MAX_CARGO_HOME_BASELINE_ENTRIES: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq)]
enum CargoHomeEntryMeta {
    Dir {
        dev: u64,
        ino: u64,
    },
    File {
        len: u64,
        mode: u32,
        dev: u64,
        ino: u64,
        mtime: i64,
        mtime_nsec: i64,
        ctime: i64,
        ctime_nsec: i64,
    },
}

/// Recursive pre-execution baseline of `cargo_root` used to verify that Cargo
/// neither mutated/deleted any projected file nor created any side effect
/// outside Cargo's benign top-level lock/cache/breaker files.
#[derive(Debug)]
pub(super) struct CargoHomeBaseline {
    entries: BTreeMap<String, CargoHomeEntryMeta>,
}

fn is_benign_top_level_cargo_home_file(rel_path: &str) -> bool {
    matches!(
        rel_path,
        ".package-cache"
            | ".package-cache-mutate"
            | ".global-cache"
            | ".global-cache-wal"
            | ".global-cache-shm"
            | ".global-cache-journal"
            | "CACHEDIR.TAG"
            | ".rabs-breaker"
            | ".rabs-breaker.lock"
    )
}

fn walk_cargo_home_tree(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, CargoHomeEntryMeta>,
    allow_benign_skip: bool,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|err| format!("read cargo_home: {err}"))?;
    for entry in entries {
        let entry = entry.map_err(|err| format!("cargo_home entry: {err}"))?;
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .map_err(|_| "cargo_home entry escaped root".to_owned())?
            .to_str()
            .ok_or_else(|| "non-UTF-8 file inside cargo_home".to_owned())?
            .to_owned();
        let meta = fs::symlink_metadata(&path)
            .map_err(|err| format!("lstat cargo_home entry {rel}: {err}"))?;
        if meta.file_type().is_symlink() {
            return Err(format!("symlink refused inside cargo_home: '{rel}'"));
        }
        if allow_benign_skip && is_benign_top_level_cargo_home_file(&rel) {
            if !meta.is_file() {
                return Err(format!(
                    "unexpected non-regular benign cargo_home entry '{rel}'"
                ));
            }
            continue;
        }
        if out.len() >= MAX_CARGO_HOME_BASELINE_ENTRIES {
            return Err(format!(
                "cargo_home exceeds entry verification bound ({MAX_CARGO_HOME_BASELINE_ENTRIES})"
            ));
        }
        if meta.is_dir() {
            out.insert(
                rel,
                CargoHomeEntryMeta::Dir {
                    dev: meta.dev(),
                    ino: meta.ino(),
                },
            );
            walk_cargo_home_tree(root, &path, out, false)?;
        } else if meta.is_file() {
            out.insert(
                rel,
                CargoHomeEntryMeta::File {
                    len: meta.len(),
                    mode: meta.mode(),
                    dev: meta.dev(),
                    ino: meta.ino(),
                    mtime: meta.mtime(),
                    mtime_nsec: meta.mtime_nsec(),
                    ctime: meta.ctime(),
                    ctime_nsec: meta.ctime_nsec(),
                },
            );
        } else {
            return Err(format!(
                "unexpected non-regular side effect '{rel}' inside cargo_home"
            ));
        }
    }
    Ok(())
}

/// Snapshot existing entries inside `cargo_root` recursively before Cargo runs
/// so we can detect any unexpected creation, deletion, or mutation outside
/// Cargo's top-level lock/breaker metadata.
pub(super) fn snapshot_cargo_home_entries(cargo_root: &Path) -> io::Result<CargoHomeBaseline> {
    let mut entries = BTreeMap::new();
    walk_cargo_home_tree(cargo_root, cargo_root, &mut entries, true).map_err(io::Error::other)?;
    Ok(CargoHomeBaseline { entries })
}

/// Verify recursively that Cargo did not create, delete, or mutate any entry
/// inside `cargo_root` outside benign top-level regular lock/breaker files
/// (`.package-cache`, `.package-cache-mutate`, `.rabs-breaker`).
fn verify_cargo_home_side_effects(
    cargo_root: &Path,
    baseline: &CargoHomeBaseline,
) -> Result<(), String> {
    let mut after = BTreeMap::new();
    walk_cargo_home_tree(cargo_root, cargo_root, &mut after, true)?;
    for (rel, after_meta) in &after {
        match baseline.entries.get(rel) {
            None => {
                return Err(format!(
                    "unexpected side-effect entry '{rel}' created in cargo_home"
                ));
            }
            Some(before_meta) if before_meta != after_meta => {
                return Err(format!(
                    "existing cargo_home entry '{rel}' was mutated during command execution"
                ));
            }
            Some(_) => {}
        }
    }
    for rel in baseline.entries.keys() {
        if !after.contains_key(rel) {
            return Err(format!(
                "existing cargo_home entry '{rel}' was removed during command execution"
            ));
        }
    }
    Ok(())
}

fn lookup_checkpoint(cancelled: &impl Fn() -> bool) -> io::Result<()> {
    if cancelled() {
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "whole-command cache verification cancelled",
        ))
    } else {
        Ok(())
    }
}

/// Each object holds the shared metadata lock only through its own verified
/// read. Waiting for another CAS user remains cancellable; malformed or
/// quarantined objects and a poisoned store still cause an ordinary miss.
fn read_verified_cache_object(
    cas: &LiveCas,
    digest: &TypedDigest,
    maximum: u64,
    cancelled: &impl Fn() -> bool,
) -> io::Result<Option<Vec<u8>>> {
    let bytes = {
        let mut store = match super::acquire_target_cache_lock(cas.store(), cancelled) {
            Ok(store) => store,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => return Err(error),
            Err(_) => {
                lookup_checkpoint(cancelled)?;
                return Ok(None);
            }
        };
        read_live_object(&mut *store, digest, maximum)
            .ok()
            .flatten()
    };
    // Drop the lock before checking the next stage or retaining any payload.
    lookup_checkpoint(cancelled)?;
    Ok(bytes)
}

/// Re-establish one common disposition point after releasing the CAS lock
/// between payloads. Earlier byte verification cannot override a quarantine
/// or the loss of every usable replica during the rest of the scan.
fn verified_cache_objects_available(
    cas: &LiveCas,
    objects: &BTreeSet<String>,
    cancelled: &impl Fn() -> bool,
) -> io::Result<bool> {
    let mut store = match super::acquire_target_cache_lock(cas.store(), cancelled) {
        Ok(store) => store,
        Err(error) if error.kind() == io::ErrorKind::Interrupted => return Err(error),
        Err(_) => {
            lookup_checkpoint(cancelled)?;
            return Ok(false);
        }
    };
    for object in objects {
        lookup_checkpoint(cancelled)?;
        match store.query(
            "SELECT 1 FROM object_locations WHERE object_key = ?1 AND quarantined = 0 \
             AND NOT EXISTS (SELECT 1 FROM quarantines \
             WHERE scope = 'logical-object' AND subject = ?1) LIMIT 1",
            &[SqlValue::Text(object.clone())],
        ) {
            Ok(rows) if !rows.is_empty() => {}
            _ => return Ok(false),
        }
    }
    drop(store);
    lookup_checkpoint(cancelled)?;
    Ok(true)
}

/// Look up and cryptographically verify a cached `CargoWholeCommandBounded`
/// result in `LiveCas`. Any missing, quarantined, corrupted, or out-of-bounds
/// object fails closed and returns `Ok(None)` so Cargo executes fresh.
/// Cancellation returns `Interrupted`, including while waiting for the CAS
/// mutex and between verified objects, so it cannot become a fresh execution.
pub(super) fn lookup_verified_hit(
    state_root: &Path,
    coord: &CoordLive,
    action_key_hex: &str,
    max_output_bytes: u64,
    materialize_into: Option<&Path>,
    cancelled: &impl Fn() -> bool,
) -> io::Result<Option<WholeCommandCacheHit>> {
    lookup_checkpoint(cancelled)?;
    if !is_valid_sha256_hex(action_key_hex) {
        return Ok(None);
    }
    let Some(cas) = coord.live_cas() else {
        return Ok(None);
    };
    let cache_dir = state_root.join(WHOLE_COMMAND_CACHE_DIR);
    match fs::symlink_metadata(&cache_dir) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {
            if private_directory(&cache_dir).is_err() {
                return Ok(None);
            }
        }
        Ok(_) => return Ok(None),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    }
    let index_path = cache_dir.join(format!("{action_key_hex}.json"));
    let index_bytes = match read_bounded_regular_file(&index_path, MAX_WHOLE_COMMAND_INDEX_BYTES) {
        Ok((_, bytes)) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Ok(None),
    };
    let Ok(index) = serde_json::from_slice::<WholeCommandIndexEntry>(&index_bytes) else {
        return Ok(None);
    };
    if index.version != WHOLE_COMMAND_INDEX_VERSION || index.action_key_hex != action_key_hex {
        return Ok(None);
    }
    let Ok(manifest_digest) = typed_object_digest(&index.manifest_object_hex) else {
        return Ok(None);
    };

    let Some(manifest_bytes) = read_verified_cache_object(
        cas,
        &manifest_digest,
        MAX_WHOLE_COMMAND_MANIFEST_BYTES,
        cancelled,
    )?
    else {
        return Ok(None);
    };
    let Ok(manifest) = serde_json::from_slice::<WholeCommandResultManifest>(&manifest_bytes) else {
        return Ok(None);
    };
    if manifest.kind != WHOLE_COMMAND_MANIFEST_KIND
        || manifest.action_class != WHOLE_COMMAND_ACTION_CLASS_TAG
        || manifest.action_key_hex != action_key_hex
        || manifest.exit_code != 0
        || manifest.stdout_len > MAX_WHOLE_COMMAND_TRANSCRIPT_BYTES
        || manifest.stderr_len > MAX_WHOLE_COMMAND_TRANSCRIPT_BYTES
        || manifest.output_files.len() > MAX_WHOLE_COMMAND_FILES
        || manifest.total_output_bytes > max_output_bytes
        || manifest.total_output_bytes != index.total_output_bytes
    {
        return Ok(None);
    }

    let Ok(stdout_digest) = typed_object_digest(&manifest.stdout_object_hex) else {
        return Ok(None);
    };
    let Ok(stderr_digest) = typed_object_digest(&manifest.stderr_object_hex) else {
        return Ok(None);
    };
    let mut verified_objects = BTreeSet::from([
        digest_key(&manifest_digest),
        digest_key(&stdout_digest),
        digest_key(&stderr_digest),
    ]);

    let Some(stdout) =
        read_verified_cache_object(cas, &stdout_digest, manifest.stdout_len, cancelled)?
    else {
        return Ok(None);
    };
    if stdout.len() as u64 != manifest.stdout_len {
        return Ok(None);
    }
    let Some(stderr) =
        read_verified_cache_object(cas, &stderr_digest, manifest.stderr_len, cancelled)?
    else {
        return Ok(None);
    };
    if stderr.len() as u64 != manifest.stderr_len {
        return Ok(None);
    }

    let mut prev_path: Option<&str> = None;
    let mut verified_total = 0_u64;
    let mut output_payloads: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut verified_sizes: BTreeMap<String, u64> = BTreeMap::new();
    for file in &manifest.output_files {
        lookup_checkpoint(cancelled)?;
        if !is_safe_relative_path(&file.rel_path)
            || prev_path.is_some_and(|prev| prev >= file.rel_path.as_str())
            || file.mode & !0o777 != 0
            || file.size > MAX_WHOLE_COMMAND_SINGLE_FILE_BYTES
        {
            return Ok(None);
        }
        prev_path = Some(file.rel_path.as_str());
        let Some(next_total) = verified_total.checked_add(file.size) else {
            return Ok(None);
        };
        if next_total > max_output_bytes {
            return Ok(None);
        }
        verified_total = next_total;

        if let Some(&known_size) = verified_sizes.get(&file.object_hex) {
            if known_size != file.size {
                return Ok(None);
            }
            continue;
        }
        let Ok(digest) = typed_object_digest(&file.object_hex) else {
            return Ok(None);
        };
        let Some(bytes) = read_verified_cache_object(cas, &digest, file.size, cancelled)? else {
            return Ok(None);
        };
        if bytes.len() as u64 != file.size {
            return Ok(None);
        }
        verified_objects.insert(digest_key(&digest));
        verified_sizes.insert(file.object_hex.clone(), file.size);
        if materialize_into.is_some() {
            output_payloads.insert(file.object_hex.clone(), bytes);
        }
    }
    if verified_total != manifest.total_output_bytes {
        return Ok(None);
    }

    // Valid object bytes can outlive the standing of their producer.
    // Consult durable lineage after releasing the blob-store lock.
    lookup_checkpoint(cancelled)?;
    if manifest.producers.verify(coord).is_err() {
        return Ok(None);
    }
    if !verified_cache_objects_available(cas, &verified_objects, cancelled)? {
        return Ok(None);
    }
    lookup_checkpoint(cancelled)?;
    if let Some(destination) = materialize_into {
        materialize_private_outputs(
            destination,
            &manifest.output_files,
            &output_payloads,
            cancelled,
        )?;
    }

    Ok(Some(WholeCommandCacheHit {
        producers: manifest.producers,
        action_key_hex: action_key_hex.to_owned(),
        manifest_object_hex: index.manifest_object_hex,
        stdout,
        stderr,
        output_file_count: manifest.output_files.len(),
        total_output_bytes: manifest.total_output_bytes,
    }))
}

/// Verify post-execution side effects and output closure, store stdout, stderr,
/// every output file, and the manifest durably in `LiveCas` with GC edges/pin,
/// and atomically publish the bounded index entry under `state_root`.
#[allow(clippy::too_many_arguments)]
pub(super) fn publish_verified_result(
    state_root: &Path,
    coord: &CoordLive,
    action_key_hex: &str,
    max_output_bytes: u64,
    max_entries: usize,
    target_root: &Path,
    cargo_root: &Path,
    cargo_home_baseline: &CargoHomeBaseline,
    producers: WholeCommandProducers,
    stdout_bytes: &[u8],
    stderr_bytes: &[u8],
) -> Result<PublishedWholeCommandResult, String> {
    if !is_valid_sha256_hex(action_key_hex) {
        return Err("invalid whole-command action key".to_owned());
    }
    verify_cargo_home_side_effects(cargo_root, cargo_home_baseline)?;
    if stdout_bytes.len() as u64 > MAX_WHOLE_COMMAND_TRANSCRIPT_BYTES
        || stderr_bytes.len() as u64 > MAX_WHOLE_COMMAND_TRANSCRIPT_BYTES
    {
        return Err("transcript exceeds CargoWholeCommandBounded byte limit".to_owned());
    }

    let cas = coord
        .live_cas()
        .ok_or_else(|| "coordinator CAS is not mounted".to_owned())?;

    let mut collected = Vec::new();
    collect_verified_target_files(target_root, target_root, &mut collected)?;
    collected.sort_by(|a, b| a.0.cmp(&b.0));

    let stdout_digest = cas_object_id(stdout_bytes)?;
    let stderr_digest = cas_object_id(stderr_bytes)?;

    let mut output_files = Vec::with_capacity(collected.len());
    let mut total_output_bytes = 0_u64;
    let mut edge_targets: BTreeMap<String, TypedDigest> = BTreeMap::new();
    edge_targets.insert(encode_hex(&stdout_digest.bytes), stdout_digest.clone());
    edge_targets.insert(encode_hex(&stderr_digest.bytes), stderr_digest.clone());

    {
        let mut store = cas
            .store()
            .lock()
            .map_err(|_| "CAS store lock poisoned".to_owned())?;
        store_blob_durable(cas.layout(), &mut *store, &stdout_digest, stdout_bytes)?;
        if stderr_digest != stdout_digest {
            store_blob_durable(cas.layout(), &mut *store, &stderr_digest, stderr_bytes)?;
        }

        let mut pending = Vec::new();
        for (rel_path, full_path) in collected {
            let (mode, bytes) =
                read_bounded_regular_file(&full_path, MAX_WHOLE_COMMAND_SINGLE_FILE_BYTES)
                    .map_err(|err| format!("read output {rel_path}: {err}"))?;
            total_output_bytes = total_output_bytes
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| "whole-command output byte overflow".to_owned())?;
            if total_output_bytes > max_output_bytes {
                return Err(format!(
                    "target output tree exceeds whole-command byte cap ({max_output_bytes})"
                ));
            }
            let digest = cas_object_id(&bytes)?;
            let hex = encode_hex(&digest.bytes);
            let size = bytes.len() as u64;
            // Count every path against the logical budget, but publish each
            // distinct object once. Empty files need a raw representation.
            if let std::collections::btree_map::Entry::Vacant(slot) =
                edge_targets.entry(hex.clone())
            {
                if !(1..=PACK_MEMBER_BYTES).contains(&bytes.len()) {
                    store_blob_durable(cas.layout(), &mut *store, &digest, &bytes)?;
                } else if !store
                    .object_durably_located(&digest)
                    .map_err(|err| format!("check packed CAS member: {err:?}"))?
                {
                    pending.push((digest.clone(), bytes));
                    if pending.len() == PACK_MEMBERS {
                        flush_output_pack(cas.layout(), &mut *store, &mut pending)?;
                    }
                }
                slot.insert(digest);
            }
            output_files.push(WholeCommandOutputFile {
                rel_path,
                mode,
                size,
                object_hex: hex,
            });
        }
        flush_output_pack(cas.layout(), &mut *store, &mut pending)?;
    }

    producers.verify(coord)?;
    let manifest = WholeCommandResultManifest {
        kind: WHOLE_COMMAND_MANIFEST_KIND.to_owned(),
        producers,
        action_class: WHOLE_COMMAND_ACTION_CLASS_TAG.to_owned(),
        action_key_hex: action_key_hex.to_owned(),
        exit_code: 0,
        stdout_object_hex: encode_hex(&stdout_digest.bytes),
        stdout_len: stdout_bytes.len() as u64,
        stderr_object_hex: encode_hex(&stderr_digest.bytes),
        stderr_len: stderr_bytes.len() as u64,
        output_files,
        total_output_bytes,
    };
    let manifest_bytes =
        serde_json::to_vec(&manifest).map_err(|err| format!("serialize manifest: {err}"))?;
    if manifest_bytes.len() as u64 > MAX_WHOLE_COMMAND_MANIFEST_BYTES {
        return Err("whole-command manifest exceeds byte bound".to_owned());
    }
    let manifest_digest = cas_object_id(&manifest_bytes)?;
    let manifest_object_hex = encode_hex(&manifest_digest.bytes);
    let pin_id = coord.allocate_pin_id();

    {
        let mut store = cas
            .store()
            .lock()
            .map_err(|_| "CAS store lock poisoned".to_owned())?;
        store_blob_durable(cas.layout(), &mut *store, &manifest_digest, &manifest_bytes)?;
        let children: Vec<_> = edge_targets.into_values().collect();
        store
            .add_object_edges(&manifest_digest, &children, WHOLE_COMMAND_EDGE_KIND)
            .map_err(|err| format!("add whole-command edges: {err:?}"))?;
        store
            .create_pin(
                pin_id,
                &manifest_digest,
                WHOLE_COMMAND_PIN_OWNER,
                WHOLE_COMMAND_PIN_CLASS,
                None,
                None,
                true,
                "narrowly admitted CargoWholeCommandBounded result",
            )
            .map_err(|err| format!("pin whole-command result: {err:?}"))?;
    }

    let publish_index = (|| -> Result<(PathBuf, Option<u128>), String> {
        let cache_dir = state_root.join(WHOLE_COMMAND_CACHE_DIR);
        match fs::symlink_metadata(&cache_dir) {
            Ok(_) => private_directory(&cache_dir).map_err(|err| err.to_string())?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                create_private(&cache_dir).map_err(|err| err.to_string())?;
            }
            Err(err) => return Err(format!("stat cache dir: {err}")),
        }

        let index_path = cache_dir.join(format!("{action_key_hex}.json"));
        let replaced_pin = read_bounded_regular_file(&index_path, MAX_WHOLE_COMMAND_INDEX_BYTES)
            .ok()
            .and_then(|(_, raw)| serde_json::from_slice::<WholeCommandIndexEntry>(&raw).ok())
            .map(|old| old.pin_id);

        let stored_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let index_entry = WholeCommandIndexEntry {
            version: WHOLE_COMMAND_INDEX_VERSION.to_owned(),
            action_key_hex: action_key_hex.to_owned(),
            manifest_object_hex: manifest_object_hex.clone(),
            pin_id,
            stored_unix_ms,
            total_output_bytes,
        };
        let index_bytes = serde_json::to_vec(&index_entry)
            .map_err(|err| format!("serialize whole-command index: {err}"))?;
        write_atomic_private_file(&cache_dir, &index_path, &index_bytes)?;
        Ok((cache_dir, replaced_pin))
    })();

    let (cache_dir, replaced_pin) = match publish_index {
        Ok(committed) => committed,
        Err(err) => {
            if let Ok(mut store) = cas.store().lock() {
                let _ = store.release_pin(pin_id, WHOLE_COMMAND_PIN_OWNER);
            }
            return Err(err);
        }
    };

    // Index entry is durably committed on disk referencing `pin_id`; release
    // any superseded pin and evict excess oldest entries as post-commit cleanup.
    if let Some(old_pin_id) = replaced_pin
        && old_pin_id != pin_id
        && let Ok(mut store) = cas.store().lock()
    {
        let _ = store.release_pin(old_pin_id, WHOLE_COMMAND_PIN_OWNER);
    }
    let _ = evict_excess_entries(&cache_dir, cas, action_key_hex, max_entries);

    Ok(PublishedWholeCommandResult {
        action_key_hex: action_key_hex.to_owned(),
        manifest_object_hex,
        output_file_count: manifest.output_files.len(),
        total_output_bytes,
        stdout_bytes: stdout_bytes.len(),
        stderr_bytes: stderr_bytes.len(),
    })
}

fn evict_excess_entries(
    cache_dir: &Path,
    cas: &crate::janitor::store::LiveCas,
    keep_key_hex: &str,
    max_entries: usize,
) -> Result<(), String> {
    let keep_name = format!("{keep_key_hex}.json");
    let mut existing: Vec<(u64, String, PathBuf, Option<u128>)> = Vec::new();
    for entry in fs::read_dir(cache_dir).map_err(|err| format!("read cache dir: {err}"))? {
        let entry = entry.map_err(|err| format!("cache dir entry: {err}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".json") || name.starts_with('.') || name == keep_name {
            continue;
        }
        let path = entry.path();
        let parsed = read_bounded_regular_file(&path, MAX_WHOLE_COMMAND_INDEX_BYTES)
            .ok()
            .and_then(|(_, bytes)| serde_json::from_slice::<WholeCommandIndexEntry>(&bytes).ok());
        let (ts, pin) = parsed.map_or((0, None), |e| (e.stored_unix_ms, Some(e.pin_id)));
        existing.push((ts, name, path, pin));
    }
    let limit = max_entries.saturating_sub(1);
    if existing.len() <= limit {
        return Ok(());
    }
    existing.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let evict_count = existing.len() - limit;
    for (_, _, path, pin) in existing.into_iter().take(evict_count) {
        let removed = match fs::remove_file(&path) {
            Ok(()) => true,
            Err(err) if err.kind() == io::ErrorKind::NotFound => true,
            Err(_) => false,
        };
        if removed
            && let Some(pin_id) = pin
            && let Ok(mut store) = cas.store().lock()
        {
            let _ = store.release_pin(pin_id, WHOLE_COMMAND_PIN_OWNER);
        }
    }
    Ok(())
}

fn write_atomic_private_file(dir: &Path, dest: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut tmp = tempfile::Builder::new()
        .prefix(".wcc-idx-")
        .tempfile_in(dir)
        .map_err(|err| format!("create temp index: {err}"))?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|err| format!("chmod temp index: {err}"))?;
    tmp.write_all(bytes)
        .map_err(|err| format!("write temp index: {err}"))?;
    tmp.as_file()
        .sync_all()
        .map_err(|err| format!("fsync temp index: {err}"))?;
    tmp.persist(dest)
        .map_err(|err| format!("persist index {}: {}", dest.display(), err.error))?;
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|err| format!("fsync cache dir: {err}"))?;
    Ok(())
}

fn collect_verified_target_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|err| format!("read target dir: {err}"))?;
    for entry in entries {
        let entry = entry.map_err(|err| format!("target dir entry: {err}"))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|err| format!("lstat target {}: {err}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "symlink refused in whole-command output tree: {}",
                path.display()
            ));
        }
        if meta.is_dir() {
            collect_verified_target_files(root, &path, out)?;
        } else if meta.is_file() {
            if out.len() >= MAX_WHOLE_COMMAND_FILES {
                return Err(format!(
                    "whole-command output tree exceeds max file count ({MAX_WHOLE_COMMAND_FILES})"
                ));
            }
            if meta.mode() & !0o17_0777 != 0 || meta.mode() & 0o7000 != 0 {
                return Err(format!(
                    "special permission bits refused on output file: {}",
                    path.display()
                ));
            }
            let rel = path
                .strip_prefix(root)
                .map_err(|_| "output path escaped target root".to_owned())?
                .to_str()
                .ok_or_else(|| "non-UTF-8 output path refused".to_owned())?
                .to_owned();
            if !is_safe_relative_path(&rel) {
                return Err(format!("unsafe output relative path: {rel:?}"));
            }
            out.push((rel, path));
        } else {
            return Err(format!(
                "non-regular file refused in whole-command output tree: {}",
                path.display()
            ));
        }
    }
    Ok(())
}

fn materialize_private_outputs(
    destination: &Path,
    files: &[WholeCommandOutputFile],
    payloads: &BTreeMap<String, Vec<u8>>,
    cancelled: &impl Fn() -> bool,
) -> io::Result<()> {
    lookup_checkpoint(cancelled)?;
    let parent = destination
        .parent()
        .ok_or_else(|| invalid("materialization destination requires parent"))?;
    let staging = tempfile::Builder::new()
        .prefix(".wcc-mat-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    let tree = staging.path().join("tree");
    create_private(&tree)?;

    for entry in files {
        lookup_checkpoint(cancelled)?;
        let bytes = payloads
            .get(&entry.object_hex)
            .ok_or_else(|| io::Error::other("missing verified whole-command output payload"))?;
        let out_path = tree.join(&entry.rel_path);
        if let Some(dir) = out_path.parent() {
            fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(dir)?;
        }
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&out_path)?;
        file.write_all(bytes)?;
        // Creation is subject to umask. Restore the verified mode only once
        // the complete private file exists, including read-only outputs.
        file.set_permissions(fs::Permissions::from_mode(entry.mode & 0o777))?;
        drop(file);
        let meta = fs::symlink_metadata(&out_path)?;
        if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o7777 != entry.mode {
            return Err(io::Error::other(
                "I33 violation: materialized output must be private nlink=1 file",
            ));
        }
    }

    // Once the replacement starts, finish or roll it back as one operation.
    // Cancellation must not strand the previous target under its backup name.
    lookup_checkpoint(cancelled)?;
    match fs::symlink_metadata(destination) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(invalid(
                    "materialization destination must be an ordinary directory",
                ));
            }
            let backup = staging.path().join("previous");
            fs::rename(destination, &backup)?;
            if let Err(err) = fs::rename(&tree, destination) {
                let _ = fs::rename(&backup, destination);
                return Err(err);
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::rename(&tree, destination)?;
        }
        Err(err) => return Err(err),
    }
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> io::Result<(u32, Vec<u8>)> {
    // The shared bounded reader checks both the descriptor and its name
    // before and after the read. Bind the mode to that same generation.
    let (generation, bytes) = super::read_stable(path, max_bytes)?;
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || metadata.mode() & 0o7000 != 0
        || super::FileSig::of(&metadata) != generation
    {
        return Err(invalid("output mode or generation changed during capture"));
    }
    Ok((metadata.mode() & 0o777, bytes))
}

fn flush_output_pack(
    layout: &BlobStoreLayout,
    store: &mut dyn RabsMetadataStore,
    pending: &mut Vec<(TypedDigest, Vec<u8>)>,
) -> Result<(), String> {
    match pending.as_slice() {
        [] => return Ok(()),
        [(digest, bytes)] => store_blob_durable(layout, store, digest, bytes)?,
        members => {
            let inputs: Vec<_> = members
                .iter()
                .map(|(digest, bytes)| (digest.clone(), bytes.as_slice()))
                .collect();
            store_small_blobs_packed(layout, store, &inputs, DurabilityPolicy::FULL)
                .map_err(|err| format!("pack whole-command outputs: {err:?}"))?;
        }
    }
    pending.clear();
    Ok(())
}

fn store_blob_durable(
    layout: &BlobStoreLayout,
    store: &mut dyn RabsMetadataStore,
    digest: &TypedDigest,
    bytes: &[u8],
) -> Result<(), String> {
    let already_durable = store
        .object_durably_located(digest)
        .map_err(|err| format!("check CAS object: {err:?}"))?;
    if !already_durable {
        put_if_absent(
            layout,
            store,
            digest,
            &mut &bytes[..],
            PutLimits {
                max_logical_bytes: Some(bytes.len() as u64),
                expected_size: Some(bytes.len() as u64),
            },
            DurabilityPolicy::FULL,
        )
        .map_err(|err| format!("store whole-command CAS blob: {err:?}"))?;
    }
    Ok(())
}

fn cas_object_id(bytes: &[u8]) -> Result<TypedDigest, String> {
    digest_set(bytes, DigestRequest::default(), None)
        .map(|set| set.atp_content_id)
        .map_err(|err| format!("digest_set: {err:?}"))
}

fn has_unclosed_output_flag(args: &[String]) -> bool {
    for arg in args.iter().take_while(|a| a.as_str() != "--") {
        let opt = arg.split_once('=').map_or(arg.as_str(), |(k, _)| k);
        if matches!(
            opt,
            "--target-dir" | "--build-dir" | "--artifact-dir" | "--out-dir" | "--timings"
        ) {
            return true;
        }
    }
    false
}

fn is_valid_sha256_hex(hex_str: &str) -> bool {
    hex_str.len() == 64
        && hex_str
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn typed_object_digest(hex_str: &str) -> Result<TypedDigest, String> {
    if !is_valid_sha256_hex(hex_str) {
        return Err("expected 64-char lowercase hex digest".to_owned());
    }
    let mut bytes = [0u8; 32];
    for (idx, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex_str[idx * 2..idx * 2 + 2], 16)
            .map_err(|_| "invalid hex digest".to_owned())?;
    }
    Ok(TypedDigest {
        algorithm: DigestAlgorithm::Sha256V1,
        domain: "rabs.object.sha256.v1",
        bytes,
    })
}

fn is_safe_relative_path(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.starts_with('/')
        && !rel.contains('\0')
        && Path::new(rel)
            .components()
            .all(|comp| matches!(comp, Component::Normal(_)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::janitor::store::mount_and_reconcile;
    use rabs_sandbox::canonical_mounts::{CanonicalMountPlan, UnitMount};
    use rabs_sandbox::canonical_namespace::Bind;
    use std::sync::Arc;

    fn sample_spec(root: &Path) -> CanonicalNamespaceSpec {
        let tc = root.join("tc");
        let ws = root.join("ws");
        let ch = root.join("ch");
        let hm = root.join("hm");
        let out = root.join("out");
        for d in [&tc, &ws, &ch, &hm, &out] {
            fs::create_dir_all(d).unwrap();
        }
        let mut plan = CanonicalMountPlan::new(&tc, &ws, &ch, &hm);
        plan.out_units.push(UnitMount {
            unit: "cargo".into(),
            backing: out,
        });
        plan.extra_env
            .push(("CARGO_TARGET_DIR".into(), TARGET.into()));
        let mut spec = plan.to_spec().unwrap();
        super::super::make_read_only(&mut spec, "/__rabs/workspace").unwrap();
        super::super::make_read_only(&mut spec, "/__rabs/home").unwrap();
        spec
    }

    fn sample_request() -> Value {
        json!({
            "toolchain_identity": {
                "version": rabs_sandbox::toolchain_dataset::TOOLCHAIN_DATASET_VERSION,
                "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "files": 10,
                "bytes": 1024
            }
        })
    }

    fn supported_host() -> HostIsolationSupport {
        HostIsolationSupport {
            bubblewrap: Some("bubblewrap 0.11.0".to_owned()),
            unprivileged_userns: true,
            overlayfs: false,
            cgroup_v2: false,
            landlock: false,
        }
    }

    fn base_config() -> WholeCommandCacheConfig {
        WholeCommandCacheConfig {
            runtime_epoch: "unit-test-epoch-v1".to_owned(),
            max_output_bytes: 64 * 1024 * 1024,
            max_entries: 4,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_ctx<'a>(
        command: CompilationCommand,
        request: &'a Value,
        args: &'a [String],
        spec: &'a CanonicalNamespaceSpec,
        support: &'a HostIsolationSupport,
        executors: bool,
        native: bool,
        stdin_open: bool,
    ) -> WholeCommandContext<'a> {
        WholeCommandContext {
            command,
            request,
            full_source: [0x11; 32],
            projection: None,
            spec,
            support,
            program: "/__rabs/toolchain/bin/cargo",
            args,
            build_identity: "rabsd-test",
            wrapper: [0x22; 32],
            closed_dependency_execution: executors,
            contains_doctests: false,
            ordinary_library_builds_only: false,
            inherits_stdin: stdin_open,
            has_captured_stdin: false,
            has_native_tools: native,
            authenticated_edge_pin: None,
        }
    }

    #[test]
    fn admission_accepts_closed_check_and_refuses_unclosed_commands_and_side_effects() {
        let dir = crate::test_util::private_tempdir();
        let spec = sample_spec(dir.path());
        let req = sample_request();
        let support = supported_host();
        let cfg = base_config();
        let args = vec![
            "check".to_owned(),
            "--offline".to_owned(),
            "--locked".to_owned(),
            "--lib".to_owned(),
        ];

        // 1. Closed `cargo check` with no build scripts/proc macros admits!
        let admitted = evaluate_admission(
            &make_ctx(
                CompilationCommand::Check,
                &req,
                &args,
                &spec,
                &support,
                false,
                false,
                false,
            ),
            &cfg,
        )
        .unwrap();
        let key1 = match admitted {
            WholeCommandAdmission::Admitted {
                action_class,
                action_key_hex,
                ..
            } => {
                assert_eq!(action_class, ActionClass::CargoWholeCommandBounded);
                action_key_hex
            }
            other => panic!("expected Admitted, got {other:?}"),
        };

        // 2. Source edit changes action key immediately.
        let mut edited_ctx = make_ctx(
            CompilationCommand::Check,
            &req,
            &args,
            &spec,
            &support,
            false,
            false,
            false,
        );
        edited_ctx.full_source = [0x33; 32];
        let WholeCommandAdmission::Admitted {
            action_key_hex: key2,
            ..
        } = evaluate_admission(&edited_ctx, &cfg).unwrap()
        else {
            panic!("edited check must still be admitted with a new key");
        };
        assert_ne!(key1, key2);

        // 3. Project executors (build script / proc macro) MUST refuse!
        assert!(matches!(
            evaluate_admission(
                &make_ctx(
                    CompilationCommand::Check,
                    &req,
                    &args,
                    &spec,
                    &support,
                    true,
                    false,
                    false
                ),
                &cfg
            )
            .unwrap(),
            WholeCommandAdmission::Refused {
                reason_code: "unclosed_project_executors",
                ..
            }
        ));

        // 4. Builds without a closed graph and unsupported command families MUST refuse!
        for (cmd, argv0) in [
            (CompilationCommand::Build, "build"),
            (CompilationCommand::Run, "run"),
            (CompilationCommand::Test, "test"),
            (CompilationCommand::Bench, "bench"),
            (CompilationCommand::Clippy, "clippy"),
        ] {
            let cmd_args = vec![argv0.to_owned(), "--offline".to_owned()];
            assert!(
                matches!(
                    evaluate_admission(
                        &make_ctx(cmd, &req, &cmd_args, &spec, &support, false, false, false),
                        &cfg
                    )
                    .unwrap(),
                    WholeCommandAdmission::Refused { .. }
                ),
                "command {argv0} must remain execution-only"
            );
        }

        // 5. Unstable `-Z build-std` MUST be refused by eligibility matrix!
        let z_args = vec!["check".to_owned(), "-Zbuild-std".to_owned()];
        assert!(matches!(
            evaluate_admission(
                &make_ctx(
                    CompilationCommand::Check,
                    &req,
                    &z_args,
                    &spec,
                    &support,
                    false,
                    false,
                    false
                ),
                &cfg
            )
            .unwrap(),
            WholeCommandAdmission::Refused {
                reason_code: "eligibility_matrix_bypass",
                ..
            }
        ));

        // 6. Native toolchain override, open stdin, or extra writable bind MUST refuse!
        assert!(matches!(
            evaluate_admission(
                &make_ctx(
                    CompilationCommand::Check,
                    &req,
                    &args,
                    &spec,
                    &support,
                    false,
                    true,
                    false
                ),
                &cfg
            )
            .unwrap(),
            WholeCommandAdmission::Refused {
                reason_code: "unclosed_native_toolchain",
                ..
            }
        ));
        assert!(matches!(
            evaluate_admission(
                &make_ctx(
                    CompilationCommand::Check,
                    &req,
                    &args,
                    &spec,
                    &support,
                    false,
                    false,
                    true
                ),
                &cfg
            )
            .unwrap(),
            WholeCommandAdmission::Refused {
                reason_code: "unclosed_stdin_input",
                ..
            }
        ));
        let mut extra_rw_spec = spec.clone();
        extra_rw_spec
            .rw_binds
            .push(Bind::new(dir.path().join("extra"), "/__rabs/out/extra"));
        assert!(matches!(
            evaluate_admission(
                &make_ctx(
                    CompilationCommand::Check,
                    &req,
                    &args,
                    &extra_rw_spec,
                    &support,
                    false,
                    false,
                    false
                ),
                &cfg
            )
            .unwrap(),
            WholeCommandAdmission::Refused {
                reason_code: "unclosed_writable_bind",
                ..
            }
        ));

        // 7. Output-redirecting flags (`--target-dir`, `--timings`) and altered CARGO_TARGET_DIR MUST refuse!
        for flag in ["--target-dir=/tmp/escape", "--timings"] {
            let mut flag_args = args.clone();
            flag_args.push(flag.to_owned());
            assert!(matches!(
                evaluate_admission(
                    &make_ctx(
                        CompilationCommand::Check,
                        &req,
                        &flag_args,
                        &spec,
                        &support,
                        false,
                        false,
                        false
                    ),
                    &cfg
                )
                .unwrap(),
                WholeCommandAdmission::Refused {
                    reason_code: "unclosed_output_flag",
                    ..
                }
            ));
        }
        let mut bad_env_spec = spec.clone();
        bad_env_spec
            .env
            .push(("CARGO_TARGET_DIR".into(), "/tmp/other".into()));
        assert!(matches!(
            evaluate_admission(
                &make_ctx(
                    CompilationCommand::Check,
                    &req,
                    &args,
                    &bad_env_spec,
                    &support,
                    false,
                    false,
                    false
                ),
                &cfg
            )
            .unwrap(),
            WholeCommandAdmission::Refused {
                reason_code: "unclosed_target_dir_env",
                ..
            }
        ));
    }

    #[test]
    fn library_build_admission_requires_full_graph_proof_and_closed_execution() {
        let dir = crate::test_util::private_tempdir();
        let spec = sample_spec(dir.path());
        let req = sample_request();
        let support = supported_host();
        let cfg = base_config();
        let args = vec![
            "build".to_owned(),
            "--offline".to_owned(),
            "--lib".to_owned(),
        ];
        let mut ctx = make_ctx(
            CompilationCommand::Build,
            &req,
            &args,
            &spec,
            &support,
            false,
            false,
            false,
        );
        assert!(matches!(
            evaluate_admission(&ctx, &cfg).unwrap(),
            WholeCommandAdmission::Refused {
                reason_code: "unclosed_library_build_graph",
                ..
            }
        ));
        ctx.ordinary_library_builds_only = true;
        let WholeCommandAdmission::Admitted { action_key, .. } =
            evaluate_admission(&ctx, &cfg).unwrap()
        else {
            panic!("closed ordinary library build must be admitted");
        };

        // Code generation can read data (for example assembler .incbin)
        // absent from rustc dep-info. The complete source snapshot stays keyed.
        ctx.full_source = [0x44; 32];
        let WholeCommandAdmission::Admitted {
            action_key: edited_key,
            ..
        } = evaluate_admission(&ctx, &cfg).unwrap()
        else {
            panic!("edited library build must remain admitted");
        };
        assert_ne!(action_key, edited_key);

        for (boundary, reason) in [
            ("executors", "unclosed_project_executors"),
            ("doctests", "unclosed_doctest_execution"),
            ("stdin", "unclosed_stdin_input"),
            ("captured-stdin", "unclosed_stdin_input"),
            ("native", "unclosed_native_toolchain"),
        ] {
            let mut ctx = make_ctx(
                CompilationCommand::Build,
                &req,
                &args,
                &spec,
                &support,
                false,
                false,
                false,
            );
            ctx.ordinary_library_builds_only = true;
            match boundary {
                "executors" => ctx.closed_dependency_execution = true,
                "doctests" => ctx.contains_doctests = true,
                "stdin" => ctx.inherits_stdin = true,
                "captured-stdin" => ctx.has_captured_stdin = true,
                "native" => ctx.has_native_tools = true,
                _ => unreachable!(),
            }
            assert!(
                matches!(evaluate_admission(&ctx, &cfg).unwrap(),
                    WholeCommandAdmission::Refused { reason_code, .. } if reason_code == reason),
                "library build bypassed {boundary}"
            );
        }

        // Graph evidence cannot override a command mismatch or output redirection.
        for (args, reason) in [
            (vec!["check"], "command_not_closed_check_or_library_build"),
            (vec!["build", "--lib", "--timings"], "unclosed_output_flag"),
            (
                vec!["build", "--lib", "--target-dir=/tmp/escape"],
                "unclosed_output_flag",
            ),
        ] {
            let args = args.into_iter().map(str::to_owned).collect::<Vec<_>>();
            let mut ctx = make_ctx(
                CompilationCommand::Build,
                &req,
                &args,
                &spec,
                &support,
                false,
                false,
                false,
            );
            ctx.ordinary_library_builds_only = true;
            assert!(matches!(evaluate_admission(&ctx, &cfg).unwrap(),
                WholeCommandAdmission::Refused { reason_code, .. } if reason_code == reason));
        }
        let mut writable_spec = spec.clone();
        writable_spec
            .rw_binds
            .push(Bind::new(dir.path().join("extra"), "/__rabs/out/extra"));
        ctx.spec = &writable_spec;
        assert!(matches!(
            evaluate_admission(&ctx, &cfg).unwrap(),
            WholeCommandAdmission::Refused {
                reason_code: "unclosed_writable_bind",
                ..
            }
        ));
    }

    #[test]
    fn library_build_admission_uses_the_graph_for_default_package_and_workspace_selection() {
        let dir = crate::test_util::private_tempdir();
        let spec = sample_spec(dir.path());
        let req = sample_request();
        let support = supported_host();
        let cfg = base_config();
        let mut keys = BTreeSet::new();
        for selection in [
            vec![],
            vec!["--lib"],
            vec!["--package", "ordinary"],
            vec!["--workspace"],
            vec!["--workspace", "--exclude", "unselected"],
        ] {
            let args = ["build", "--offline", "--locked"]
                .into_iter()
                .chain(selection)
                .map(str::to_owned)
                .collect::<Vec<_>>();
            let mut ctx = make_ctx(
                CompilationCommand::Build,
                &req,
                &args,
                &spec,
                &support,
                false,
                false,
                false,
            );
            assert!(matches!(
                evaluate_admission(&ctx, &cfg).unwrap(),
                WholeCommandAdmission::Refused {
                    reason_code: "unclosed_library_build_graph",
                    ..
                }
            ));
            ctx.ordinary_library_builds_only = true;
            let WholeCommandAdmission::Admitted { action_key, .. } =
                evaluate_admission(&ctx, &cfg).unwrap()
            else {
                panic!("closed library graph must admit {args:?}");
            };
            // The selection still participates in exact command identity;
            // allowing more closed selections must not coalesce their keys.
            assert!(keys.insert(action_key), "selection lost from key: {args:?}");
        }
    }

    #[test]
    fn quarantined_producer_turns_intact_cached_success_into_a_miss() {
        use crate::coord::live::WorkspaceLineageFixture;
        use rabs_protocol::result_identity::OutputRole;

        let fixture = WorkspaceLineageFixture::new();
        let name = "libupstream.rmeta";
        let offer = fixture
            .commit_metadata_leaf(80, &[(name, OutputRole::ProvisionalMetadata, b"metadata")]);
        let object = &offer
            .manifest
            .logical_outputs
            .iter()
            .find(|output| output.role == OutputRole::ProvisionalMetadata)
            .unwrap()
            .object
            .0;
        let producers = serde_json::from_value(json!({
            "outputs": [{
                "path": format!("{TARGET}/debug/deps/{name}"),
                "producer_action": offer.manifest.action_key.bytes,
                "producer_descriptor": offer.manifest.canonical_descriptor_digest.bytes,
                "producer_manifest": offer.manifest_id.0.bytes,
                "role": "metadata",
                "virtual_path": name.as_bytes(),
                "object": object.bytes,
            }],
            "terminals": [],
            "publications": [],
        }))
        .unwrap();
        let target = crate::test_util::private_tempdir();
        fs::write(target.path().join(name), b"metadata").unwrap();
        let cargo_home = crate::test_util::private_tempdir();
        let baseline = snapshot_cargo_home_entries(cargo_home.path()).unwrap();
        let key = "a".repeat(64);
        publish_verified_result(
            fixture.root.path(),
            &fixture.coord,
            &key,
            1024,
            1,
            target.path(),
            cargo_home.path(),
            &baseline,
            producers,
            b"successful check",
            b"",
        )
        .unwrap();
        let lookup = || {
            lookup_verified_hit(
                fixture.root.path(),
                &fixture.coord,
                &key,
                1024,
                None,
                &|| false,
            )
            .unwrap()
        };
        assert_eq!(lookup().unwrap().stdout, b"successful check");
        fixture.quarantine(&offer.manifest.action_key);
        assert!(lookup().is_none());
    }

    fn published_small_cache() -> (
        tempfile::TempDir,
        Arc<CoordLive>,
        PublishedWholeCommandResult,
    ) {
        let state = crate::test_util::private_tempdir();
        let cas = Arc::new(mount_and_reconcile(&state.path().join("cas")).unwrap());
        let coord = Arc::new(CoordLive::with_cas(cas));
        coord.acquire_boot_authority("wcc-cancellation").unwrap();
        coord.mark_up();
        let target = crate::test_util::private_tempdir();
        fs::write(target.path().join("libsmall.rmeta"), b"small metadata").unwrap();
        let cargo_home = crate::test_util::private_tempdir();
        let baseline = snapshot_cargo_home_entries(cargo_home.path()).unwrap();
        let published = publish_verified_result(
            state.path(),
            &coord,
            &"b".repeat(64),
            1024,
            1,
            target.path(),
            cargo_home.path(),
            &baseline,
            WholeCommandProducers::default(),
            b"successful check\n",
            b"check diagnostic\n",
        )
        .unwrap();
        (state, coord, published)
    }

    #[test]
    fn cancelled_lookup_leaves_contended_cas_without_losing_the_cache_entry() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let (state, coord, published) = published_small_cache();
        let cas = coord.live_cas().unwrap();
        let held = cas.store().lock().unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let (polled, observe_poll) = std::sync::mpsc::channel();
        let (completed, observe_completion) = std::sync::mpsc::channel();
        let waiter = {
            let coord = Arc::clone(&coord);
            let cancelled = Arc::clone(&cancelled);
            let state_root = state.path().to_owned();
            let key = published.action_key_hex.clone();
            std::thread::spawn(move || {
                let result = lookup_verified_hit(&state_root, &coord, &key, 1024, None, &|| {
                    let _ = polled.send(());
                    cancelled.load(Ordering::Acquire)
                });
                let _ = completed.send(result);
            })
        };
        // The entry checkpoint and first lock attempt precede the retry poll.
        let retried = (0..3).try_for_each(|_| observe_poll.recv_timeout(Duration::from_secs(2)));
        cancelled.store(true, Ordering::Release);
        let result = observe_completion.recv_timeout(Duration::from_secs(2));
        // Release and join even on a regression so a failed test cannot strand
        // a worker behind the CAS lock it is intentionally holding.
        drop(held);
        waiter.join().unwrap();
        retried.expect("lookup must reach the contended CAS lock");
        assert_eq!(
            result
                .expect("cancelled lookup must finish while the CAS remains locked")
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );

        let destination = crate::test_util::private_tempdir();
        let hit = lookup_verified_hit(
            state.path(),
            &coord,
            &published.action_key_hex,
            1024,
            Some(destination.path()),
            &|| false,
        )
        .unwrap()
        .expect("cancellation must leave the persisted result reusable");
        assert_eq!(hit.stdout, b"successful check\n");
        assert_eq!(hit.stderr, b"check diagnostic\n");
        assert_eq!(
            fs::read(destination.path().join("libsmall.rmeta")).unwrap(),
            b"small metadata"
        );
    }

    #[test]
    fn final_disposition_gate_rejects_objects_revoked_after_byte_verification() {
        use rabs_cas::metadata_store::QuarantineScope;

        // Every object role participates in the common final disposition gate.
        for revoked_index in 0..4 {
            for logical_quarantine in [false, true] {
                let (_state, coord, published) = published_small_cache();
                let cas = coord.live_cas().unwrap();
                let manifest_digest = typed_object_digest(&published.manifest_object_hex).unwrap();
                let manifest_bytes = read_verified_cache_object(
                    cas,
                    &manifest_digest,
                    MAX_WHOLE_COMMAND_MANIFEST_BYTES,
                    &|| false,
                )
                .unwrap()
                .unwrap();
                let manifest: WholeCommandResultManifest =
                    serde_json::from_slice(&manifest_bytes).unwrap();
                let digests = [
                    manifest_digest,
                    typed_object_digest(&manifest.stdout_object_hex).unwrap(),
                    typed_object_digest(&manifest.stderr_object_hex).unwrap(),
                    typed_object_digest(&manifest.output_files[0].object_hex).unwrap(),
                ];
                let objects = digests.iter().map(digest_key).collect();
                let verified: Vec<Vec<u8>> = digests
                    .iter()
                    .map(|digest| {
                        read_verified_cache_object(
                            cas,
                            digest,
                            MAX_WHOLE_COMMAND_MANIFEST_BYTES,
                            &|| false,
                        )
                        .unwrap()
                        .unwrap()
                    })
                    .collect();
                assert!(verified_cache_objects_available(cas, &objects, &|| false).unwrap());
                let revoked = &digests[revoked_index];
                {
                    let mut store = cas.store().lock().unwrap();
                    if logical_quarantine {
                        store
                            .add_quarantine(
                                QuarantineScope::LogicalObject,
                                &digest_key(revoked),
                                "revoked after byte verification",
                            )
                            .unwrap();
                    } else {
                        let locations = store.object_locations(revoked).unwrap();
                        assert!(!locations.is_empty());
                        for (path, _, _) in locations {
                            store
                                .set_location_quarantined(revoked, &path, true)
                                .unwrap();
                        }
                    }
                }
                assert_eq!(cas_object_id(&verified[revoked_index]).unwrap(), *revoked);
                assert!(
                    !verified_cache_objects_available(cas, &objects, &|| false).unwrap(),
                    "already verified bytes must not override a later disposition change"
                );
            }
        }
    }

    #[test]
    fn cancelled_materialization_preserves_existing_target_after_staging() {
        let parent = crate::test_util::private_tempdir();
        let destination = parent.path().join("target");
        fs::create_dir(&destination).unwrap();
        fs::write(destination.join("old.rmeta"), b"previous metadata").unwrap();
        let bytes = b"new metadata".to_vec();
        let object_hex = encode_hex(&cas_object_id(&bytes).unwrap().bytes);
        let files = vec![WholeCommandOutputFile {
            rel_path: "fresh.rmeta".to_owned(),
            mode: 0o600,
            size: bytes.len() as u64,
            object_hex: object_hex.clone(),
        }];
        let payloads = BTreeMap::from([(object_hex, bytes)]);
        let result = materialize_private_outputs(&destination, &files, &payloads, &|| {
            fs::read_dir(parent.path())
                .unwrap()
                .any(|entry| entry.unwrap().path().join("tree/fresh.rmeta").is_file())
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert_eq!(
            fs::read(destination.join("old.rmeta")).unwrap(),
            b"previous metadata"
        );
        assert!(!destination.join("fresh.rmeta").exists());
    }

    #[test]
    fn packed_target_replays_modes_duplicates_and_bounds_then_refuses_a_revoked_member() {
        let state = crate::test_util::private_tempdir();
        let cas = Arc::new(mount_and_reconcile(&state.path().join("cas")).unwrap());
        let coord = CoordLive::with_cas(Arc::clone(&cas));
        coord.acquire_boot_authority("wcc-pack").unwrap();
        coord.mark_up();
        let target = crate::test_util::private_tempdir();
        let home = crate::test_util::private_tempdir();
        let baseline = snapshot_cargo_home_entries(home.path()).unwrap();
        let key = "a".repeat(64);
        let mut files = BTreeMap::new();
        for i in 0..=PACK_MEMBERS {
            files.insert(format!("dep-{i:02}"), (vec![i as u8; 100], 0o400));
        }
        files.insert("duplicate".into(), (vec![0; 100], 0o750));
        files.insert("empty".into(), (Vec::new(), 0o600));
        files.insert("large".into(), (vec![42; PACK_MEMBER_BYTES + 1], 0o640));
        let mut total = 0;
        for (name, (bytes, mode)) in &files {
            let path = target.path().join(name);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(*mode)).unwrap();
            total += bytes.len() as u64;
        }
        let published = publish_verified_result(
            state.path(),
            &coord,
            &key,
            total,
            1,
            target.path(),
            home.path(),
            &baseline,
            WholeCommandProducers::default(),
            b"",
            b"",
        )
        .unwrap();
        assert_eq!(published.total_output_bytes, total);
        assert_eq!(published.output_file_count, files.len());
        let destination = state.path().join("restored");
        let lookup = |budget| {
            lookup_verified_hit(
                state.path(),
                &coord,
                &key,
                budget,
                Some(&destination),
                &|| false,
            )
            .unwrap()
        };
        assert!(lookup(total - 1).is_none());
        assert!(!destination.exists());
        assert!(lookup(total).is_some());
        for (name, (bytes, mode)) in &files {
            let path = destination.join(name);
            let meta = fs::symlink_metadata(&path).unwrap();
            assert_eq!(meta.nlink(), 1);
            assert_eq!(meta.mode() & 0o7777, *mode);
            assert_eq!(&fs::read(path).unwrap(), bytes);
        }
        let mut store = cas.store().lock().unwrap();
        let mut packs = BTreeSet::new();
        for (name, (bytes, _)) in &files {
            let digest = cas_object_id(bytes).unwrap();
            let locations = store.object_locations(&digest).unwrap();
            assert_eq!(locations.len(), 1);
            let (path, encoding, durable) = &locations[0];
            assert!(*durable);
            if matches!(name.as_str(), "dep-32" | "large" | "empty") {
                assert_eq!(encoding, rabs_cas::blob_store::RAW_PROFILE_V1);
            } else {
                assert_eq!(encoding, rabs_cas::pack::PACK_PROFILE_V1);
                let (pack, _) = rabs_cas::pack::parse_member_location(path).unwrap();
                packs.insert(pack.to_owned());
            }
            if name == "dep-01" {
                store.set_location_quarantined(&digest, path, true).unwrap();
            }
        }
        assert_eq!(packs.len(), 1);
        drop(store);
        assert!(lookup(total).is_none());
        assert_eq!(fs::read(destination.join("dep-01")).unwrap(), vec![1; 100]);
    }

    #[test]
    fn cas_publish_hit_corruption_refusal_and_symlink_output_refusal() {
        let state = crate::test_util::private_tempdir();
        let cas = Arc::new(mount_and_reconcile(&state.path().join("cas")).unwrap());
        let coord = Arc::new(CoordLive::with_cas(cas));
        coord.acquire_boot_authority("wcc-unit").unwrap();
        coord.mark_up();

        let target = crate::test_util::private_tempdir();
        fs::create_dir_all(target.path().join("debug/deps")).unwrap();
        fs::write(
            target.path().join("debug/deps/libfoo.rmeta"),
            b"rmeta-bytes",
        )
        .unwrap();
        let cargo_home = crate::test_util::private_tempdir();
        fs::create_dir_all(cargo_home.path().join("nested")).unwrap();
        fs::write(
            cargo_home.path().join("config.toml"),
            b"[net]\noffline = true\n",
        )
        .unwrap();
        let baseline = snapshot_cargo_home_entries(cargo_home.path()).unwrap();
        // Benign top-level Cargo lock/cache files are permitted.
        fs::write(cargo_home.path().join(".package-cache"), b"").unwrap();
        fs::write(cargo_home.path().join(".global-cache"), b"sqlite").unwrap();
        fs::write(
            cargo_home.path().join("CACHEDIR.TAG"),
            b"Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();

        let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pub_rec = publish_verified_result(
            state.path(),
            &coord,
            key,
            64 * 1024 * 1024,
            2,
            target.path(),
            cargo_home.path(),
            &baseline,
            WholeCommandProducers::default(),
            b"stdout-json\n",
            b"warning: unused\n",
        )
        .expect("publish verified check result");
        assert_eq!(pub_rec.output_file_count, 1);

        // Verified cache hit replays exact stdout/stderr and privately materializes nlink=1 files
        // into both an existing directory and a brand-new non-existent directory.
        let restore_existing = crate::test_util::private_tempdir();
        let restore_fresh_parent = crate::test_util::private_tempdir();
        let restore_fresh = restore_fresh_parent.path().join("fresh-target");
        for dest in [restore_existing.path(), restore_fresh.as_path()] {
            let hit = lookup_verified_hit(
                state.path(),
                &coord,
                key,
                64 * 1024 * 1024,
                Some(dest),
                &|| false,
            )
            .unwrap()
            .expect("expected verified cache hit");
            assert_eq!(hit.stdout, b"stdout-json\n");
            assert_eq!(hit.stderr, b"warning: unused\n");
            assert_eq!(hit.output_file_count, 1);
            let mat = dest.join("debug/deps/libfoo.rmeta");
            assert_eq!(fs::read(&mat).unwrap(), b"rmeta-bytes");
            assert_eq!(fs::symlink_metadata(&mat).unwrap().nlink(), 1);
        }

        // Invalid path-traversal key fails closed cleanly.
        assert!(
            lookup_verified_hit(
                state.path(),
                &coord,
                "../escape",
                64 * 1024 * 1024,
                None,
                &|| false
            )
            .unwrap()
            .is_none()
        );
        assert!(
            publish_verified_result(
                state.path(),
                &coord,
                "../escape",
                64 * 1024 * 1024,
                2,
                target.path(),
                cargo_home.path(),
                &baseline,
                WholeCommandProducers::default(),
                b"",
                b"",
            )
            .is_err()
        );

        // Unexpected top-level or nested side-effect file in cargo_home refuses publication!
        for rogue in [
            cargo_home.path().join("rogue-side-effect.txt"),
            cargo_home.path().join("nested/hidden-side-effect.txt"),
        ] {
            fs::write(&rogue, b"leak").unwrap();
            assert!(
                publish_verified_result(
                    state.path(),
                    &coord,
                    key,
                    64 * 1024 * 1024,
                    2,
                    target.path(),
                    cargo_home.path(),
                    &baseline,
                    WholeCommandProducers::default(),
                    b"",
                    b"",
                )
                .is_err()
            );
            fs::remove_file(&rogue).unwrap();
        }

        // Mutating an existing file in cargo_home refuses publication!
        let original_cfg = fs::read(cargo_home.path().join("config.toml")).unwrap();
        fs::write(cargo_home.path().join("config.toml"), b"# mutated!\n").unwrap();
        assert!(
            publish_verified_result(
                state.path(),
                &coord,
                key,
                64 * 1024 * 1024,
                2,
                target.path(),
                cargo_home.path(),
                &baseline,
                WholeCommandProducers::default(),
                b"",
                b"",
            )
            .is_err()
        );
        fs::write(cargo_home.path().join("config.toml"), original_cfg).unwrap();
        let baseline_after_restore = snapshot_cargo_home_entries(cargo_home.path()).unwrap();

        // Eviction respects `max_entries = 2` (publishing 3 distinct keys leaves at most 2).
        let key_b = "1111111111111111111111111111111111111111111111111111111111111111";
        let key_c = "2222222222222222222222222222222222222222222222222222222222222222";
        for next_key in [key_b, key_c] {
            publish_verified_result(
                state.path(),
                &coord,
                next_key,
                64 * 1024 * 1024,
                2,
                target.path(),
                cargo_home.path(),
                &baseline_after_restore,
                WholeCommandProducers::default(),
                b"ok\n",
                b"",
            )
            .expect("publish entry for eviction test");
        }
        let remaining_indices = fs::read_dir(state.path().join(WHOLE_COMMAND_CACHE_DIR))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
            .count();
        assert!(
            remaining_indices <= 2,
            "eviction must bound index count to max_entries=2, found {remaining_indices}"
        );

        // Corrupting a cached index entry fails closed to Ok(None) rather than panicking or serving.
        fs::write(
            state
                .path()
                .join(WHOLE_COMMAND_CACHE_DIR)
                .join(format!("{key_c}.json")),
            b"{not-valid-json",
        )
        .unwrap();
        assert!(
            lookup_verified_hit(state.path(), &coord, key_c, 64 * 1024 * 1024, None, &|| {
                false
            })
            .unwrap()
            .is_none()
        );

        // Symlink inside target output tree refuses publication!
        std::os::unix::fs::symlink(
            target.path().join("debug/deps/libfoo.rmeta"),
            target.path().join("debug/deps/escape-link"),
        )
        .unwrap();
        assert!(
            publish_verified_result(
                state.path(),
                &coord,
                key,
                64 * 1024 * 1024,
                2,
                target.path(),
                cargo_home.path(),
                &baseline_after_restore,
                WholeCommandProducers::default(),
                b"",
                b"",
            )
            .is_err()
        );
    }
}
