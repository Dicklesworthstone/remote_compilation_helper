//! The shadow decision plane (bead S4 / bridge plan Phase S) — M0's
//! "shadow-only" promise, delivered: every wrapper consult computes a
//! key through the REAL Epic F pipeline (`rabs_key::action_key::
//! compute_action_key` — the same twelve-slot canonical encoding
//! production will use), records a decision receipt, and answers
//! pass-through. Nothing is served; everything is learned.
//!
//! ## Shadow-grade honesty
//!
//! Shadow consults extract all twelve [`ActionDescriptor`] slots from the
//! observed compiler invocation, toolchain stat metadata, working directory,
//! and environment-variable names (via `rabs_key::invocation::parse`) so
//! shadow-mode key diffs and fragmentation diagnostics reflect real flags,
//! `--extern` dependencies, `--emit`/`--crate-type` outputs, `--target`
//! platforms, `-C`/`-Z` execution semantics, `--remap-path-prefix` path
//! policy, and `--cfg` conditions. Because shadow pass-through does not hash
//! transitive source or dependency file contents, `projection_epoch` stays `0`
//! and every receipt declares `grade: shadow-upper-bound`: two invocations
//! with identical arguments but modified file contents still shadow-collide,
//! so the reported hit count remains an honest upper bound.

use rabs_key::action_key::compute_action_key;
use rabs_key::invocation::{
    NormalizedRustcInvocation, SourceInput, parse as parse_rustc_invocation,
};
use rabs_key::typed_digest::compute;
use rabs_protocol::descriptor::{ActionClass, ActionDescriptor};
use rabs_protocol::redaction::redact_argv;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Write;
use std::path::PathBuf;

/// What the edge observes about one consult (parsed from the frame).
#[derive(Debug, Clone)]
pub struct ConsultObservation {
    /// Full argv after the wrapper (argv[0] = real tool path).
    pub argv: Vec<String>,
    /// Working directory of the invocation.
    pub cwd: String,
    /// `CARGO_*`/`RUSTC_*` env NAMES present (values stay client-side
    /// in shadow tier; names participate in the key).
    pub env_names: Vec<String>,
}

/// The plane's answer for one consult.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowDecision {
    /// Hex of the final action key (shadow grade).
    pub key_hex: String,
    /// Upper-bound would-have-hit (a prior completion shares the key).
    pub would_have_hit_upper_bound: bool,
    /// Classified action class tag (Debug format).
    pub class: String,
    /// Daemon-recorded consult identity persisted in the matching receipt.
    pub consult_id: String,
}

/// Bounded in-memory retention of accepted consult IDs exposed on daemon status
/// so long-running production daemons never accumulate unbounded memory and
/// `rabsd --coord-status` replies always stay well below frame size limits
/// (`MAX_FRAME_BYTES = 64 KiB`, CLI `MAX_REPLY_BYTES = 256 KiB`).
pub const MAX_RETAINED_ACCEPTED_IDS: usize = 512;

/// Hard wire-size budget (in JSON bytes, counting quotes and comma per ID) for
/// `accepted_ids` in `ShadowStatusSnapshot`.
pub const MAX_RETAINED_ACCEPTED_ID_BYTES: usize = 32 * 1024;

/// Snapshot of daemon-side shadow consult acceptance and persistence counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowStatusSnapshot {
    /// Consults that crossed the daemon's `on_consult` acceptance boundary.
    pub accepted_consults: u64,
    /// Receipts confirmed written to `shadow-receipts.ndjson`.
    pub persisted_receipts: u64,
    /// Accepted consults whose receipt write returned an I/O error.
    pub failed_receipts: u64,
    /// True once accepted consults exceeded `MAX_RETAINED_ACCEPTED_IDS`.
    pub accepted_ids_truncated: bool,
    /// Accepted consult identities in acceptance order (bounded by `MAX_RETAINED_ACCEPTED_IDS`).
    pub accepted_ids: Vec<String>,
}

/// Classify the invocation (shadow heuristics; F-epic classes).
#[must_use]
pub fn classify(argv: &[String]) -> ActionClass {
    classify_parsed(parse_rustc_invocation(argv, None).ok().as_ref(), "")
}

fn classify_parsed(invocation: Option<&NormalizedRustcInvocation>, cwd: &str) -> ActionClass {
    let Some(invocation) = invocation else {
        return ActionClass::RustcWorkspaceCompile;
    };
    if invocation.crate_name.as_deref() == Some("build_script_build") {
        return ActionClass::BuildScriptCompile;
    }
    if let Some(SourceInput::Path(source)) = &invocation.source
        && cargo_cache_source(source, cwd)
    {
        ActionClass::RustcDependencyCompile
    } else {
        ActionClass::RustcWorkspaceCompile
    }
}

// Shadow frames have no Cargo source ID or directory-source witness. Use only
// the compiler's source operand and its cwd; other arguments can point into
// Cargo's cache even while compiling a workspace member.
fn cargo_cache_source(source: &str, cwd: &str) -> bool {
    let windows_absolute = |path: &str| {
        path.starts_with(r"\\")
            || matches!(path.as_bytes(), [drive, b':', b'/' | b'\\', ..] if drive.is_ascii_alphabetic())
    };
    let absolute = source.starts_with('/') || windows_absolute(source);
    let windows = windows_absolute(source) || (!absolute && windows_absolute(cwd));
    let mut components = Vec::new();
    for path in [if absolute { "" } else { cwd }, source] {
        for part in path.split(|c| c == '/' || (windows && c == '\\')) {
            match part {
                "" | "." => continue,
                // Lexically resolving parents could cross a symlink.
                ".." | ".git" => return false,
                _ => components.push(part),
            }
        }
    }
    components.windows(5).any(|parts| match parts {
        ["registry", "src", _, _, _] => true,
        ["git", "checkouts", _, revision, _] => {
            (7..=64).contains(&revision.len()) && revision.bytes().all(|c| c.is_ascii_hexdigit())
        }
        _ => false,
    })
}

fn format_kv_list(items: &[(String, Option<String>)]) -> String {
    items
        .iter()
        .map(|(k, v)| match v {
            Some(val) => format!("{k}={val}"),
            None => k.clone(),
        })
        .collect::<Vec<_>>()
        .join("\u{1f}")
}

fn extract_flag_values(argv: &[String], flag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let prefix = format!("{flag}=");
    let mut i = 0;
    while i < argv.len() {
        if let Some(val) = argv[i].strip_prefix(&prefix) {
            out.push(val.to_owned());
        } else if argv[i] == flag
            && let Some(next) = argv.get(i + 1)
        {
            out.push(next.clone());
            i += 1;
        }
        i += 1;
    }
    out
}

fn extract_short_flag_values(argv: &[String], flag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        if argv[i] == flag {
            if let Some(next) = argv.get(i + 1) {
                out.push(next.clone());
                i += 1;
            }
        } else if !argv[i].starts_with("--")
            && let Some(rest) = argv[i].strip_prefix(flag)
        {
            out.push(rest.to_owned());
        }
        i += 1;
    }
    out
}

/// Build the shadow-grade descriptor from an observation. All twelve slots are
/// derived from the real observed invocation, toolchain stat metadata, working
/// directory, and environment-variable names (never hardcoded placeholders),
/// while `projection_epoch = 0` keeps the shadow upper-bound contract explicit.
#[must_use]
pub fn shadow_descriptor(observation: &ConsultObservation) -> ActionDescriptor {
    let argv_joined = observation.argv.join("\u{1f}");
    let parsed = parse_rustc_invocation(&observation.argv, None).ok();
    let compiler_tool = parsed
        .as_ref()
        .map(|inv| inv.compiler_argv0.as_str())
        .or_else(|| observation.argv.first().map(String::as_str));
    let toolchain_identity =
        compiler_tool.map_or_else(String::new, |tool| match std::fs::metadata(tool) {
            Ok(meta) => format!("{tool}|len={}|mtime={:?}", meta.len(), meta.modified().ok()),
            Err(_) => format!("{tool}|unstat"),
        });

    let mut env_names: Vec<&str> = observation.env_names.iter().map(String::as_str).collect();
    env_names.sort_unstable();
    env_names.dedup();

    let (
        normalized_invocation_bytes,
        action_inputs_payload,
        negative_deps_payload,
        dependency_inputs_payload,
        output_platform_payload,
        sandbox_policy_payload,
        path_policy_payload,
        exec_semantics_payload,
        output_decls_payload,
    ) = if let Some(inv) = &parsed {
        let source_desc = match &inv.source {
            Some(SourceInput::Path(path)) => format!("path:{path}"),
            Some(SourceInput::Stdin(digest)) => format!("stdin:{}", hex(&digest.bytes)),
            None => "none".to_owned(),
        };
        let extra_filename = inv
            .codegen
            .iter()
            .filter(|(k, _)| k == "extra-filename" || k == "metadata")
            .map(|(k, v)| format!("{k}={}", v.as_deref().unwrap_or("")))
            .collect::<Vec<_>>()
            .join(",");
        let action_inputs = format!(
            "shadow-declared|source={source_desc}|crate={}|edition={}|id={extra_filename}",
            inv.crate_name.as_deref().unwrap_or(""),
            inv.edition.as_deref().unwrap_or(""),
        );

        let mut cfgs = inv.cfgs.clone();
        cfgs.sort();
        let mut features = inv.features.clone();
        features.sort();
        let mut check_cfgs = extract_flag_values(&inv.passthrough, "--check-cfg");
        check_cfgs.sort();
        let negative_deps = format!(
            "cfgs={}|features={}|check_cfg={}",
            cfgs.join("\u{1f}"),
            features.join("\u{1f}"),
            check_cfgs.join("\u{1f}"),
        );

        let mut externs = inv.externs.clone();
        externs.sort();
        let dependency_inputs = format!(
            "externs={}|lib_search={}|native_libs={}",
            format_kv_list(&externs),
            inv.lib_search.join("\u{1f}"),
            inv.native_libs.join("\u{1f}"),
        );

        let output_platform = inv
            .target
            .clone()
            .unwrap_or_else(|| format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS));

        let has_wrapper_env = env_names.iter().any(|name| {
            name.starts_with("RUSTC_WRAPPER")
                || name.starts_with("RUSTC_WORKSPACE_WRAPPER")
                || *name == "CARGO_BUILD_RUSTC_WRAPPER"
                || name.starts_with("CARGO_RABS_")
        });
        let sandbox_policy = format!(
            "mode=shadow-pass-through|wrappers={}|wrapper_env={has_wrapper_env}",
            inv.wrapper_chain.join(",")
        );

        let remaps = extract_flag_values(&inv.passthrough, "--remap-path-prefix");
        let path_unstable: Vec<String> = inv
            .unstable
            .iter()
            .filter(|(k, _)| k.contains("remap") || k.contains("trim-paths"))
            .map(|(k, v)| match v {
                Some(val) => format!("{k}={val}"),
                None => k.clone(),
            })
            .collect();
        let path_policy = format!(
            "remap={}|unstable={}",
            remaps.join("\u{1f}"),
            path_unstable.join("\u{1f}"),
        );

        let lints: Vec<String> = inv
            .lints
            .iter()
            .map(|l| format!("{}={}", l.level, l.name))
            .collect();
        let exec_semantics = format!(
            "edition={}|cap_lints={}|codegen={}|unstable={}|lints={}",
            inv.edition.as_deref().unwrap_or(""),
            inv.cap_lints.as_deref().unwrap_or(""),
            format_kv_list(&inv.codegen),
            format_kv_list(&inv.unstable),
            lints.join("\u{1f}"),
        );

        let explicit_out = extract_short_flag_values(&inv.passthrough, "-o");
        let output_decls = format!(
            "emit={}|crate_types={}|out_dir={}|output={}",
            inv.emit.join(","),
            inv.crate_types.join(","),
            inv.out_dir.as_deref().unwrap_or(""),
            explicit_out.join(","),
        );

        (
            inv.canonical_bytes(),
            action_inputs,
            negative_deps,
            dependency_inputs,
            output_platform,
            sandbox_policy,
            path_policy,
            exec_semantics,
            output_decls,
        )
    } else {
        // Unparsed / non-rustc fallback: still derive each slot from observed
        // argv flags rather than a shared hardcoded constant.
        let action_inputs = format!(
            "unparsed-argv|len={}|cwd={}",
            observation.argv.len(),
            observation.cwd
        );
        let negative_deps = format!(
            "cfgs={}|check_cfg={}",
            extract_flag_values(&observation.argv, "--cfg").join("\u{1f}"),
            extract_flag_values(&observation.argv, "--check-cfg").join("\u{1f}"),
        );
        let dependency_inputs = format!(
            "externs={}|L={}",
            extract_flag_values(&observation.argv, "--extern").join("\u{1f}"),
            extract_short_flag_values(&observation.argv, "-L").join("\u{1f}"),
        );
        let output_platform = extract_flag_values(&observation.argv, "--target")
            .into_iter()
            .next()
            .unwrap_or_else(|| format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS));
        let sandbox_policy = "mode=shadow-pass-through|unparsed=true".to_owned();
        let path_policy = format!(
            "remap={}",
            extract_flag_values(&observation.argv, "--remap-path-prefix").join("\u{1f}")
        );
        let exec_semantics = format!(
            "C={}|Z={}",
            extract_short_flag_values(&observation.argv, "-C").join("\u{1f}"),
            extract_short_flag_values(&observation.argv, "-Z").join("\u{1f}"),
        );
        let output_decls = format!(
            "emit={}|crate_type={}|out_dir={}|o={}",
            extract_flag_values(&observation.argv, "--emit").join(","),
            extract_flag_values(&observation.argv, "--crate-type").join(","),
            extract_flag_values(&observation.argv, "--out-dir").join(","),
            extract_short_flag_values(&observation.argv, "-o").join(","),
        );
        (
            argv_joined.into_bytes(),
            action_inputs,
            negative_deps,
            dependency_inputs,
            output_platform,
            sandbox_policy,
            path_policy,
            exec_semantics,
            output_decls,
        )
    };

    ActionDescriptor {
        key_epoch: 1,
        projection_epoch: 0, // 0 = shadow projection (upper bound)
        action_class: classify_parsed(parsed.as_ref(), &observation.cwd),
        normalized_invocation: compute(
            "rabs.shadow.normalized-invocation.v2",
            &normalized_invocation_bytes,
        ),
        virtual_working_directory: compute(
            "rabs.shadow.working-directory.v1",
            observation.cwd.as_bytes(),
        ),
        action_inputs: compute(
            "rabs.shadow.action-inputs.v2",
            action_inputs_payload.as_bytes(),
        ),
        negative_dependencies: compute(
            "rabs.shadow.negative-deps.v2",
            negative_deps_payload.as_bytes(),
        ),
        dependency_inputs: compute(
            "rabs.shadow.dependency-inputs.v2",
            dependency_inputs_payload.as_bytes(),
        ),
        toolchain: compute("rabs.shadow.toolchain.v1", toolchain_identity.as_bytes()),
        output_platform: compute(
            "rabs.shadow.output-platform.v2",
            output_platform_payload.as_bytes(),
        ),
        environment: compute(
            "rabs.shadow.environment-names.v2",
            env_names.join("\u{1f}").as_bytes(),
        ),
        sandbox_semantic_policy: compute(
            "rabs.shadow.sandbox-policy.v2",
            sandbox_policy_payload.as_bytes(),
        ),
        build_path_semantic_policy: compute(
            "rabs.shadow.path-policy.v2",
            path_policy_payload.as_bytes(),
        ),
        execution_semantics: compute(
            "rabs.shadow.exec-semantics.v2",
            exec_semantics_payload.as_bytes(),
        ),
        output_declarations: compute(
            "rabs.shadow.output-decls.v2",
            output_decls_payload.as_bytes(),
        ),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The shadow plane: persisted completion index + receipt stream. The
/// index is a SET of seen keys — would-have-hit is presence, not count
/// (a shadow hit is "this key completed before", nothing finer).
#[derive(Debug)]
pub struct ShadowPlane {
    index: BTreeSet<String>,
    index_path: PathBuf,
    receipts_path: PathBuf,
    accepted_consults: u64,
    persisted_receipts: u64,
    failed_receipts: u64,
    accepted_ids: VecDeque<(String, usize)>,
    accepted_id_bytes: usize,
    accepted_ids_truncated: bool,
}

impl ShadowPlane {
    /// Open (or create) the plane's state under `state_dir`.
    pub fn open(state_dir: &std::path::Path) -> std::io::Result<Self> {
        std::fs::create_dir_all(state_dir)?;
        let index_path = state_dir.join("shadow-index.ndjson");
        let receipts_path = state_dir.join("shadow-receipts.ndjson");
        let mut index = BTreeSet::new();
        if let Ok(text) = std::fs::read_to_string(&index_path) {
            for line in text.lines() {
                if let Some(key) = line
                    .strip_prefix("{\"key\":\"")
                    .and_then(|rest| rest.split('"').next())
                {
                    index.insert(key.to_string());
                }
            }
        }
        Ok(Self {
            index,
            index_path,
            receipts_path,
            accepted_consults: 0,
            persisted_receipts: 0,
            failed_receipts: 0,
            accepted_ids: VecDeque::new(),
            accepted_id_bytes: 0,
            accepted_ids_truncated: false,
        })
    }

    /// Process one consult using a daemon-generated unique consult identity.
    pub fn on_consult(
        &mut self,
        trace: &str,
        observation: &ConsultObservation,
        flight_of: impl FnOnce(&str) -> &'static str,
    ) -> std::io::Result<ShadowDecision> {
        self.on_consult_with_id(trace, None, observation, flight_of)
    }

    /// Process one consult: REAL key computation, upper-bound lookup,
    /// receipt append, completion recorded (the F discovery cycle in
    /// shadow form: this consult's key becomes next consult's lookup).
    ///
    /// Records acceptance in memory at the `on_consult` boundary before
    /// persisting the receipt, without adding any extra disk I/O to the
    /// hot consult path.
    pub fn on_consult_with_id(
        &mut self,
        trace: &str,
        explicit_consult_id: Option<&str>,
        observation: &ConsultObservation,
        flight_of: impl FnOnce(&str) -> &'static str,
    ) -> std::io::Result<ShadowDecision> {
        self.accepted_consults += 1;
        let consult_id = explicit_consult_id
            .filter(|id| !id.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| next_fallback_consult_id(trace));
        let consult_id_json =
            serde_json::to_string(&consult_id).unwrap_or_else(|_| "\"\"".to_string());
        let entry_wire_bytes = consult_id_json.len().saturating_add(1);
        while self.accepted_ids.len() >= MAX_RETAINED_ACCEPTED_IDS
            || (!self.accepted_ids.is_empty()
                && self.accepted_id_bytes.saturating_add(entry_wire_bytes)
                    > MAX_RETAINED_ACCEPTED_ID_BYTES)
        {
            if let Some((_, evicted_wire_bytes)) = self.accepted_ids.pop_front() {
                self.accepted_id_bytes = self.accepted_id_bytes.saturating_sub(evicted_wire_bytes);
                self.accepted_ids_truncated = true;
            }
        }
        if entry_wire_bytes <= MAX_RETAINED_ACCEPTED_ID_BYTES {
            self.accepted_id_bytes = self.accepted_id_bytes.saturating_add(entry_wire_bytes);
            self.accepted_ids
                .push_back((consult_id.clone(), entry_wire_bytes));
        } else {
            self.accepted_ids_truncated = true;
        }

        let descriptor = shadow_descriptor(observation);
        let breakdown = compute_action_key(&descriptor);
        let key_hex = hex(&breakdown.final_key.bytes);
        let flight = flight_of(&key_hex);
        let would_have_hit_upper_bound = self.index.contains(&key_hex);
        let class = format!("{:?}", descriptor.action_class);

        // Receipt first (a crash between receipt and index loses a
        // completion, never a receipt — receipts are the audit trail).
        // argv0 and consult_id can carry caller input, so both are JSON-escaped
        // to preserve INV-4 (no torn/malformed JSON lines).
        let argv_redacted = redact_argv(&observation.argv);
        let argv0_json =
            serde_json::to_string(argv_redacted.first().map(String::as_str).unwrap_or(""))
                .unwrap_or_else(|_| "\"\"".to_string());
        let trace_json = serde_json::to_string(trace).unwrap_or_else(|_| "\"\"".to_string());
        let receipt = format!(
            "{{\"v\":1,\"kind\":\"shadow-receipt\",\"trace\":{trace_json},\
             \"consult_id\":{consult_id_json},\
             \"class\":\"{class}\",\"key\":\"{key_hex}\",\
             \"hit_upper_bound\":{would_have_hit_upper_bound},\
             \"flight\":\"{flight}\",\
             \"grade\":\"shadow-upper-bound\",\"decision\":\"pass-through\",\
             \"argv0\":{argv0_json},\"argc\":{}}}",
            observation.argv.len(),
        );
        if let Err(error) = append_line(&self.receipts_path, &receipt) {
            self.failed_receipts += 1;
            return Err(error);
        }
        self.persisted_receipts += 1;

        // Record the completion (shadow-observed: pass-through always
        // completes locally). Persist the key only on first sight — the
        // on-disk index is one line per unique key, and the in-memory
        // set mirrors it exactly.
        if !would_have_hit_upper_bound {
            append_line(&self.index_path, &format!("{{\"key\":\"{key_hex}\"}}"))?;
            self.index.insert(key_hex.clone());
        }

        Ok(ShadowDecision {
            key_hex,
            would_have_hit_upper_bound,
            class,
            consult_id,
        })
    }

    /// Consults accepted by this instance at the `on_consult` boundary.
    #[must_use]
    pub fn consults(&self) -> u64 {
        self.accepted_consults
    }

    /// Current daemon-side acceptance and receipt-persistence counters + IDs.
    #[must_use]
    pub fn status_snapshot(&self) -> ShadowStatusSnapshot {
        ShadowStatusSnapshot {
            accepted_consults: self.accepted_consults,
            persisted_receipts: self.persisted_receipts,
            failed_receipts: self.failed_receipts,
            accepted_ids_truncated: self.accepted_ids_truncated,
            accepted_ids: self.accepted_ids.iter().map(|(id, _)| id.clone()).collect(),
        }
    }
}

fn next_fallback_consult_id(trace: &str) -> String {
    static FALLBACK_CONSULT_SEQ: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(1);
    let seq = FALLBACK_CONSULT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let epoch_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{trace}#{}-{epoch_ns}-{seq}", std::process::id())
}

fn append_line(path: &std::path::Path, line: &str) -> std::io::Result<()> {
    let mut file = std::fs::File::options()
        .create(true)
        .append(true)
        .open(path)?;
    // Assemble the record + newline into a single buffer so the write executes
    // in one write(2) call under O_APPEND instead of splitting line and '\n'.
    let mut payload = Vec::with_capacity(line.len() + 1);
    payload.extend_from_slice(line.as_bytes());
    payload.push(b'\n');
    file.write_all(&payload)
}

/// Complete audit of `shadow-receipts.ndjson` without silently skipping
/// malformed, torn, wrong-kind, wrong-grade, or duplicate rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptStreamAudit {
    pub file_missing: bool,
    pub empty_file: bool,
    pub total_valid_receipts: u64,
    pub per_class: BTreeMap<String, (u64, u64)>,
    pub persisted_ids: Vec<String>,
    pub duplicate_ids: Vec<String>,
    pub malformed_lines: Vec<usize>,
    pub wrong_kind_lines: Vec<usize>,
    pub wrong_grade_lines: Vec<usize>,
    pub missing_id_lines: Vec<usize>,
}

impl ReceiptStreamAudit {
    /// True when no malformed, torn, wrong-kind, wrong-grade, missing-ID, or duplicate
    /// receipts were observed.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.malformed_lines.is_empty()
            && self.wrong_kind_lines.is_empty()
            && self.wrong_grade_lines.is_empty()
            && self.missing_id_lines.is_empty()
            && self.duplicate_ids.is_empty()
    }

    /// Human-readable summary of all stream faults (empty when clean).
    #[must_use]
    pub fn fault_summary(&self) -> String {
        let mut parts = Vec::new();
        if !self.malformed_lines.is_empty() {
            parts.push(format!("malformed_lines={:?}", self.malformed_lines));
        }
        if !self.wrong_kind_lines.is_empty() {
            parts.push(format!("wrong_kind_lines={:?}", self.wrong_kind_lines));
        }
        if !self.wrong_grade_lines.is_empty() {
            parts.push(format!("wrong_grade_lines={:?}", self.wrong_grade_lines));
        }
        if !self.missing_id_lines.is_empty() {
            parts.push(format!("missing_id_lines={:?}", self.missing_id_lines));
        }
        if !self.duplicate_ids.is_empty() {
            parts.push(format!("duplicate_ids={:?}", self.duplicate_ids));
        }
        parts.join(", ")
    }
}

/// Read and strictly audit `shadow-receipts.ndjson`.
///
/// Only `ErrorKind::NotFound` is treated as an empty stream; any other I/O error
/// (permission denied, directory at path, invalid UTF-8) is returned as `Err`.
pub fn audit_receipt_stream(state_dir: &std::path::Path) -> std::io::Result<ReceiptStreamAudit> {
    let path = state_dir.join("shadow-receipts.ndjson");
    let receipts = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ReceiptStreamAudit {
                file_missing: true,
                empty_file: true,
                total_valid_receipts: 0,
                per_class: BTreeMap::new(),
                persisted_ids: Vec::new(),
                duplicate_ids: Vec::new(),
                malformed_lines: Vec::new(),
                wrong_kind_lines: Vec::new(),
                wrong_grade_lines: Vec::new(),
                missing_id_lines: Vec::new(),
            });
        }
        Err(error) => return Err(error),
    };

    let mut per_class: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut persisted_ids = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut duplicate_set: BTreeSet<String> = BTreeSet::new();
    let mut malformed_lines = Vec::new();
    let mut wrong_kind_lines = Vec::new();
    let mut wrong_grade_lines = Vec::new();
    let mut missing_id_lines = Vec::new();
    let mut total_valid_receipts = 0u64;
    let mut saw_non_empty = false;

    for (idx, line) in receipts.lines().enumerate() {
        let line_no = idx + 1;
        if line.trim().is_empty() {
            continue;
        }
        saw_non_empty = true;
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            malformed_lines.push(line_no);
            continue;
        };
        if !value.is_object() {
            malformed_lines.push(line_no);
            continue;
        }
        if value.get("kind").and_then(|k| k.as_str()) != Some("shadow-receipt") {
            wrong_kind_lines.push(line_no);
            continue;
        }
        if value.get("grade").and_then(|g| g.as_str()) != Some("shadow-upper-bound") {
            wrong_grade_lines.push(line_no);
            continue;
        }
        let id = value
            .get("consult_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                value
                    .get("trace")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
            });
        let Some(id) = id else {
            missing_id_lines.push(line_no);
            continue;
        };
        let Some(class) = value
            .get("class")
            .and_then(|c| c.as_str())
            .filter(|s| !s.is_empty())
        else {
            malformed_lines.push(line_no);
            continue;
        };
        let Some(hit) = value
            .get("hit_upper_bound")
            .and_then(serde_json::Value::as_bool)
        else {
            malformed_lines.push(line_no);
            continue;
        };
        if !seen_ids.insert(id.to_owned()) {
            duplicate_set.insert(id.to_owned());
        }
        persisted_ids.push(id.to_owned());
        total_valid_receipts += 1;
        let entry = per_class.entry(class.to_owned()).or_insert((0, 0));
        entry.0 += 1;
        if hit {
            entry.1 += 1;
        }
    }

    Ok(ReceiptStreamAudit {
        file_missing: false,
        empty_file: !saw_non_empty,
        total_valid_receipts,
        per_class,
        persisted_ids,
        duplicate_ids: duplicate_set.into_iter().collect(),
        malformed_lines,
        wrong_kind_lines,
        wrong_grade_lines,
        missing_id_lines,
    })
}

/// Identity-based reconciliation across attempted, daemon-accepted, abandoned,
/// persisted, missing-after-accept, unexpected-surplus, and crash-unresolved IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowReconciliation {
    pub attempted_ids: Vec<String>,
    pub accepted_ids: Option<Vec<String>>,
    pub abandoned_before_accept_ids: Vec<String>,
    pub persisted_ids: Vec<String>,
    pub missing_after_accept_ids: Vec<String>,
    pub unexpected_persisted_ids: Vec<String>,
    pub unexpected_accepted_ids: Vec<String>,
    pub duplicate_accepted_ids: Vec<String>,
    pub unresolved_ids: Vec<String>,
    pub duplicate_ids: Vec<String>,
    pub malformed_lines: Vec<usize>,
    pub wrong_kind_lines: Vec<usize>,
    pub wrong_grade_lines: Vec<usize>,
    pub missing_id_lines: Vec<usize>,
    pub file_missing: bool,
    pub empty_file: bool,
    pub read_error: Option<String>,
}

impl ShadowReconciliation {
    /// True when the receipt stream is readable and clean with zero INV-4 faults,
    /// accepted IDs are known, unique, non-empty, and a subset of attempted IDs,
    /// and `persisted == accepted` 1:1 by identity.
    #[must_use]
    pub fn is_strictly_reconciled_stable(&self) -> bool {
        self.read_error.is_none()
            && !self.file_missing
            && !self.empty_file
            && self.has_zero_stream_faults()
            && self.duplicate_accepted_ids.is_empty()
            && self.unexpected_accepted_ids.is_empty()
            && self
                .accepted_ids
                .as_ref()
                .is_some_and(|ids| !ids.is_empty() && ids.len() == self.persisted_ids.len())
            && self.missing_after_accept_ids.is_empty()
            && self.unexpected_persisted_ids.is_empty()
    }

    /// True when the receipt stream is readable and clean with zero INV-4 faults
    /// under a crash (where `accepted_ids` is `None` and `unresolved_ids` tracks
    /// attempted IDs whose daemon-side acceptance could not be observed after SIGKILL).
    #[must_use]
    pub fn is_crash_clean(&self) -> bool {
        self.read_error.is_none()
            && self.has_zero_stream_faults()
            && self.unexpected_persisted_ids.is_empty()
    }

    #[must_use]
    pub fn has_zero_stream_faults(&self) -> bool {
        self.duplicate_ids.is_empty()
            && self.malformed_lines.is_empty()
            && self.wrong_kind_lines.is_empty()
            && self.wrong_grade_lines.is_empty()
            && self.missing_id_lines.is_empty()
    }
}

/// Reconcile attempted, daemon-accepted (when observable), and persisted shadow consult IDs.
#[must_use]
pub fn reconcile_shadow_consults(
    attempted_ids: &[String],
    accepted_ids: Option<&[String]>,
    state_dir: &std::path::Path,
) -> ShadowReconciliation {
    let audit = match audit_receipt_stream(state_dir) {
        Ok(audit) => audit,
        Err(error) => {
            return ShadowReconciliation {
                attempted_ids: attempted_ids.to_vec(),
                accepted_ids: accepted_ids.map(<[String]>::to_vec),
                abandoned_before_accept_ids: Vec::new(),
                persisted_ids: Vec::new(),
                missing_after_accept_ids: Vec::new(),
                unexpected_persisted_ids: Vec::new(),
                unexpected_accepted_ids: Vec::new(),
                duplicate_accepted_ids: Vec::new(),
                unresolved_ids: Vec::new(),
                duplicate_ids: Vec::new(),
                malformed_lines: Vec::new(),
                wrong_kind_lines: Vec::new(),
                wrong_grade_lines: Vec::new(),
                missing_id_lines: Vec::new(),
                file_missing: false,
                empty_file: false,
                read_error: Some(error.to_string()),
            };
        }
    };

    let attempted_set: BTreeSet<&str> = attempted_ids.iter().map(String::as_str).collect();
    let persisted_set: BTreeSet<&str> = audit.persisted_ids.iter().map(String::as_str).collect();

    let (
        abandoned_before_accept_ids,
        missing_after_accept_ids,
        unexpected_persisted_ids,
        unexpected_accepted_ids,
        duplicate_accepted_ids,
        unresolved_ids,
    ) = if let Some(accepted) = accepted_ids {
        let mut accepted_set: BTreeSet<&str> = BTreeSet::new();
        let mut duplicate_accepted: BTreeSet<String> = BTreeSet::new();
        for id in accepted {
            if !accepted_set.insert(id.as_str()) {
                duplicate_accepted.insert(id.clone());
            }
        }
        let abandoned = attempted_ids
            .iter()
            .filter(|id| !accepted_set.contains(id.as_str()))
            .cloned()
            .collect();
        let missing_after_accept = accepted
            .iter()
            .filter(|id| !persisted_set.contains(id.as_str()))
            .cloned()
            .collect();
        let unexpected = audit
            .persisted_ids
            .iter()
            .filter(|id| !accepted_set.contains(id.as_str()))
            .cloned()
            .collect();
        let unexpected_accepted = accepted
            .iter()
            .filter(|id| !attempted_set.contains(id.as_str()))
            .cloned()
            .collect();
        (
            abandoned,
            missing_after_accept,
            unexpected,
            unexpected_accepted,
            duplicate_accepted.into_iter().collect(),
            Vec::new(),
        )
    } else {
        let unexpected = audit
            .persisted_ids
            .iter()
            .filter(|id| !attempted_set.contains(id.as_str()))
            .cloned()
            .collect();
        let unresolved = attempted_ids
            .iter()
            .filter(|id| !persisted_set.contains(id.as_str()))
            .cloned()
            .collect();
        (
            Vec::new(),
            Vec::new(),
            unexpected,
            Vec::new(),
            Vec::new(),
            unresolved,
        )
    };

    ShadowReconciliation {
        attempted_ids: attempted_ids.to_vec(),
        accepted_ids: accepted_ids.map(<[String]>::to_vec),
        abandoned_before_accept_ids,
        persisted_ids: audit.persisted_ids,
        missing_after_accept_ids,
        unexpected_persisted_ids,
        unexpected_accepted_ids,
        duplicate_accepted_ids,
        unresolved_ids,
        duplicate_ids: audit.duplicate_ids,
        malformed_lines: audit.malformed_lines,
        wrong_kind_lines: audit.wrong_kind_lines,
        wrong_grade_lines: audit.wrong_grade_lines,
        missing_id_lines: audit.missing_id_lines,
        file_missing: audit.file_missing,
        empty_file: audit.empty_file,
        read_error: None,
    }
}

/// The shadow report: per-class consults and hit-upper-bound counts,
/// straight from the receipt stream (the audit trail is the input —
/// not in-memory state). Fails closed on unreadable files or incomplete/corrupt
/// receipt rows so broken evidence never masquerades as a clean zero report.
pub fn shadow_report(state_dir: &std::path::Path) -> std::io::Result<String> {
    let audit = audit_receipt_stream(state_dir)?;
    if audit.file_missing {
        let index_path = state_dir.join("shadow-index.ndjson");
        match std::fs::read_to_string(&index_path) {
            Ok(index_text) if index_text.lines().any(|line| !line.trim().is_empty()) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "missing shadow receipt stream ({}) despite persisted shadow index ({})",
                        state_dir.join("shadow-receipts.ndjson").display(),
                        index_path.display()
                    ),
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    } else if audit.empty_file {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "empty shadow receipt stream ({})",
                state_dir.join("shadow-receipts.ndjson").display()
            ),
        ));
    }
    if !audit.is_clean() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "incomplete or corrupt shadow receipt stream ({}): {}",
                state_dir.join("shadow-receipts.ndjson").display(),
                audit.fault_summary()
            ),
        ));
    }
    let total = audit.total_valid_receipts;
    let mut lines = vec![format!(
        "{{\"v\":1,\"kind\":\"shadow-report\",\"total_consults\":{total},\"grade\":\"shadow-upper-bound\"}}"
    )];
    for (class, (consults, hits)) in audit.per_class {
        let class_json = serde_json::to_string(&class).unwrap_or_else(|_| "\"\"".to_owned());
        lines.push(format!(
            "{{\"class\":{class_json},\"consults\":{consults},\"hit_upper_bound\":{hits}}}"
        ));
    }
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(argv: &[&str]) -> ConsultObservation {
        ConsultObservation {
            argv: argv.iter().map(|s| (*s).to_string()).collect(),
            cwd: "/work".to_string(),
            env_names: vec!["CARGO_HOME".to_string()],
        }
    }

    #[test]
    fn discovery_cycle_first_miss_then_upper_bound_hit_no_smearing() {
        let dir = tempfile::tempdir().unwrap();
        let mut plane = ShadowPlane::open(dir.path()).unwrap();
        let invocation = observation(&["/tc/rustc", "--crate-name", "fx"]);
        let first = plane.on_consult("t1", &invocation, |_| "leader").unwrap();
        assert!(!first.would_have_hit_upper_bound, "first sight = miss");
        let second = plane.on_consult("t2", &invocation, |_| "leader").unwrap();
        assert!(
            second.would_have_hit_upper_bound,
            "repeat = upper-bound hit"
        );
        assert_eq!(first.key_hex, second.key_hex);
        // Different argv MUST NOT smear into a hit.
        let other = plane
            .on_consult(
                "t3",
                &observation(&["/tc/rustc", "--crate-name", "other"]),
                |_| "leader",
            )
            .unwrap();
        assert!(!other.would_have_hit_upper_bound);
        assert_ne!(other.key_hex, first.key_hex);
    }

    #[test]
    fn index_survives_reopen_and_receipts_reconcile_one_to_one() {
        let dir = tempfile::tempdir().unwrap();
        let invocation = observation(&["/tc/rustc", "--crate-name", "fx"]);
        {
            let mut plane = ShadowPlane::open(dir.path()).unwrap();
            plane.on_consult("t1", &invocation, |_| "leader").unwrap();
        }
        // A NEW instance (daemon restart) still knows the completion.
        let mut plane = ShadowPlane::open(dir.path()).unwrap();
        let decision = plane.on_consult("t2", &invocation, |_| "leader").unwrap();
        assert!(decision.would_have_hit_upper_bound, "index persisted");
        // Receipts: exactly one line per consult.
        let receipts = std::fs::read_to_string(dir.path().join("shadow-receipts.ndjson")).unwrap();
        assert_eq!(receipts.lines().count(), 2);
        for line in receipts.lines() {
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(value["grade"], "shadow-upper-bound");
            assert_eq!(value["decision"], "pass-through");
        }
    }

    #[test]
    fn classification_heuristics() {
        assert_eq!(
            classify(&observation(&["/tc/rustc", "--crate-name", "build_script_build"]).argv),
            ActionClass::BuildScriptCompile
        );
        assert_eq!(
            classify(
                &observation(&[
                    "/tc/rustc",
                    "--crate-name",
                    "serde",
                    "/home/u/.cargo/registry/src/index/serde-1.0/src/lib.rs",
                ])
                .argv
            ),
            ActionClass::RustcDependencyCompile
        );
        assert_eq!(
            classify(&observation(&["/tc/rustc", "--crate-name", "fx", "src/main.rs"]).argv),
            ActionClass::RustcWorkspaceCompile
        );
    }

    #[test]
    fn shadow_receipts_classify_the_compiler_input_in_its_working_directory() {
        let dir = tempfile::tempdir().unwrap();
        let mut plane = ShadowPlane::open(dir.path()).unwrap();
        let git = "/home/u/.cargo/git/checkouts/demo-abcd/1234abc/crates/demo";
        let cases: &[(&str, &[&str], ActionClass)] = &[
            (git, &["src/lib.rs"], ActionClass::RustcDependencyCompile),
            (
                "/workspace",
                &[r"C:\cargo\git\checkouts\demo-abcd\1234abc\src\lib.rs"],
                ActionClass::RustcDependencyCompile,
            ),
            (
                "/workspace",
                &[
                    "--extern",
                    "dep=/cargo/registry/src/index/dep-1.0/libdep.rlib",
                    "--out-dir=/cargo/registry/src/index/dep-1.0/out",
                    "src/main.rs",
                ],
                ActionClass::RustcWorkspaceCompile,
            ),
            (
                git,
                &["/workspace/src/main.rs"],
                ActionClass::RustcWorkspaceCompile,
            ),
            (
                "/workspace",
                &["git/checkouts/project/main/src/lib.rs"],
                ActionClass::RustcWorkspaceCompile,
            ),
            (
                git,
                &["--crate-name=build_script_build", "build.rs"],
                ActionClass::BuildScriptCompile,
            ),
        ];
        for (cwd, args, class) in cases {
            let mut obs = observation(&["/tc/rustc"]);
            obs.cwd = (*cwd).into();
            obs.argv.extend(args.iter().map(|s| (*s).to_owned()));
            let decision = plane.on_consult("test", &obs, |_| "leader").unwrap();
            assert_eq!(decision.class, format!("{class:?}"), "{cwd} {args:?}");
        }
        let report = shadow_report(dir.path()).unwrap();
        for (class, count) in [
            ("RustcDependencyCompile", 2),
            ("RustcWorkspaceCompile", 3),
            ("BuildScriptCompile", 1),
        ] {
            assert!(report.contains(&format!("\"class\":\"{class}\",\"consults\":{count}")));
        }
    }

    #[test]
    fn report_aggregates_per_class_from_receipts() {
        let dir = tempfile::tempdir().unwrap();
        let mut plane = ShadowPlane::open(dir.path()).unwrap();
        let invocation = observation(&["/tc/rustc", "--crate-name", "fx"]);
        plane.on_consult("t1", &invocation, |_| "leader").unwrap();
        plane.on_consult("t2", &invocation, |_| "leader").unwrap();
        let report = shadow_report(dir.path()).unwrap();
        assert!(report.contains("\"total_consults\":2"), "{report}");
        assert!(
            report.contains(
                "\"class\":\"RustcWorkspaceCompile\",\"consults\":2,\"hit_upper_bound\":1"
            ),
            "{report}"
        );
    }

    #[test]
    fn secrets_cannot_reach_receipts() {
        let dir = tempfile::tempdir().unwrap();
        let mut plane = ShadowPlane::open(dir.path()).unwrap();
        let invocation = ConsultObservation {
            argv: vec![
                "/tc/rustc".to_string(),
                "--cfg=API_TOKEN=\"hunter2-super-secret\"".to_string(),
            ],
            cwd: "/work".to_string(),
            env_names: vec![],
        };
        plane.on_consult("t1", &invocation, |_| "leader").unwrap();
        let receipts = std::fs::read_to_string(dir.path().join("shadow-receipts.ndjson")).unwrap();
        // argv0 is recorded; argv payload beyond argv0 stays OUT of the
        // receipt entirely (only the key digest carries it).
        assert!(!receipts.contains("hunter2"), "{receipts}");
    }

    #[test]
    fn hostile_argv0_does_not_tear_the_receipt() {
        // A tool path carrying JSON-breaking bytes must NOT produce a
        // malformed receipt (INV-4): argv0 is JSON-escaped.
        let dir = tempfile::tempdir().unwrap();
        let mut plane = ShadowPlane::open(dir.path()).unwrap();
        let invocation = ConsultObservation {
            argv: vec![
                "/weird/rustc\"with\\quote\tand\ttab\n".to_string(),
                "--crate-name".to_string(),
                "fx".to_string(),
            ],
            cwd: "/work".to_string(),
            env_names: vec![],
        };
        plane.on_consult("t1", &invocation, |_| "leader").unwrap();
        let receipts = std::fs::read_to_string(dir.path().join("shadow-receipts.ndjson")).unwrap();
        assert_eq!(receipts.lines().count(), 1, "no torn/multi-line receipt");
        // The single line parses as valid JSON and round-trips argv0.
        let value: serde_json::Value = serde_json::from_str(receipts.trim()).unwrap();
        assert_eq!(value["argv0"], "/weird/rustc\"with\\quote\tand\ttab\n");
    }

    #[test]
    fn shadow_descriptor_extracts_real_per_slot_components_without_placeholders() {
        let base = ConsultObservation {
            argv: vec![
                "/tc/rustc".into(),
                "--crate-name".into(),
                "demo".into(),
                "--crate-type".into(),
                "lib".into(),
                "--edition=2024".into(),
                "--emit=dep-info,metadata".into(),
                "--out-dir".into(),
                "/work/target/debug/deps".into(),
                "--extern".into(),
                "serde=/work/target/debug/deps/libserde-1.rmeta".into(),
                "--cfg".into(),
                "feature=\"std\"".into(),
                "--remap-path-prefix=/work=/rabs/src".into(),
                "-C".into(),
                "opt-level=0".into(),
                "--target".into(),
                "x86_64-unknown-linux-gnu".into(),
                "src/lib.rs".into(),
            ],
            cwd: "/work".into(),
            env_names: vec!["CARGO_PKG_NAME".into(), "CARGO_HOME".into()],
        };
        let d_base = shadow_descriptor(&base);

        // Reordered env_names produce identical environment slot.
        let mut reordered_env = base.clone();
        reordered_env.env_names.reverse();
        assert_eq!(
            d_base.environment,
            shadow_descriptor(&reordered_env).environment
        );

        // Volatile presentation flags (--color) do not fragment shadow keys.
        let mut color_always = base.clone();
        color_always.argv.push("--color=always".into());
        let mut color_never = base.clone();
        color_never.argv.push("--color=never".into());
        assert_eq!(
            shadow_descriptor(&color_always),
            shadow_descriptor(&color_never)
        );

        // Equals-form --crate-name=build_script_build classifies truthfully.
        assert_eq!(
            classify(&observation(&["/tc/rustc", "--crate-name=build_script_build"]).argv),
            ActionClass::BuildScriptCompile
        );

        // Attached -o form mutates output_declarations and preserves exact filename (e.g. -o=foo != -ofoo).
        let mut explicit_out = base.clone();
        explicit_out.argv.push("-o/tmp/out.rlib".into());
        assert_ne!(
            d_base.output_declarations,
            shadow_descriptor(&explicit_out).output_declarations
        );
        let mut eq_out = base.clone();
        eq_out.argv.push("-o=foo".into());
        let mut plain_out = base.clone();
        plain_out.argv.push("-ofoo".into());
        assert_ne!(
            shadow_descriptor(&eq_out).output_declarations,
            shadow_descriptor(&plain_out).output_declarations
        );

        // Wrapper env vars (including RUSTC_WORKSPACE_WRAPPER) mutate sandbox_semantic_policy.
        let mut with_ws_wrapper = base.clone();
        with_ws_wrapper
            .env_names
            .push("RUSTC_WORKSPACE_WRAPPER".into());
        assert_ne!(
            d_base.sandbox_semantic_policy,
            shadow_descriptor(&with_ws_wrapper).sandbox_semantic_policy
        );

        // Changing --extern mutates dependency_inputs without touching output_declarations.
        let mut diff_extern = base.clone();
        diff_extern.argv[10] = "serde=/work/target/debug/deps/libserde-2.rmeta".into();
        let d_extern = shadow_descriptor(&diff_extern);
        assert_ne!(d_base.dependency_inputs, d_extern.dependency_inputs);
        assert_eq!(d_base.output_declarations, d_extern.output_declarations);

        // Changing --emit mutates output_declarations without touching execution_semantics.
        let mut diff_emit = base.clone();
        diff_emit.argv[6] = "--emit=dep-info,link".into();
        let d_emit = shadow_descriptor(&diff_emit);
        assert_ne!(d_base.output_declarations, d_emit.output_declarations);
        assert_eq!(d_base.execution_semantics, d_emit.execution_semantics);

        // Changing -C opt-level mutates execution_semantics without touching dependency_inputs.
        let mut diff_opt = base.clone();
        diff_opt.argv[15] = "opt-level=3".into();
        let d_opt = shadow_descriptor(&diff_opt);
        assert_ne!(d_base.execution_semantics, d_opt.execution_semantics);
        assert_eq!(d_base.dependency_inputs, d_opt.dependency_inputs);

        // Changing --remap-path-prefix mutates build_path_semantic_policy.
        let mut diff_remap = base.clone();
        diff_remap.argv[13] = "--remap-path-prefix=/other=/rabs/src".into();
        let d_remap = shadow_descriptor(&diff_remap);
        assert_ne!(
            d_base.build_path_semantic_policy,
            d_remap.build_path_semantic_policy
        );

        // Changing --cfg mutates negative_dependencies.
        let mut diff_cfg = base.clone();
        diff_cfg.argv[12] = "feature=\"alloc\"".into();
        let d_cfg = shadow_descriptor(&diff_cfg);
        assert_ne!(d_base.negative_dependencies, d_cfg.negative_dependencies);

        // Changing --target mutates output_platform.
        let mut diff_target = base.clone();
        diff_target.argv[17] = "aarch64-unknown-linux-gnu".into();
        let d_target = shadow_descriptor(&diff_target);
        assert_ne!(d_base.output_platform, d_target.output_platform);

        // Changing source path mutates action_inputs.
        let mut diff_src = base.clone();
        diff_src.argv[18] = "src/main.rs".into();
        let d_src = shadow_descriptor(&diff_src);
        assert_ne!(d_base.action_inputs, d_src.action_inputs);
    }

    #[test]
    fn shadow_report_fails_closed_on_unreadable_malformed_torn_duplicate_and_wrong_grade() {
        let dir = tempfile::tempdir().unwrap();
        // Missing file -> clean zero report.
        let empty = shadow_report(dir.path()).unwrap();
        assert!(empty.contains("\"total_consults\":0"), "{empty}");

        // Valid receipts + status snapshot identity tracking.
        let mut plane = ShadowPlane::open(dir.path()).unwrap();
        let invocation = observation(&["/tc/rustc", "--crate-name", "fx"]);
        let d1 = plane
            .on_consult_with_id("conn-1", Some("cid-1"), &invocation, |_| "leader")
            .unwrap();
        let d2 = plane
            .on_consult_with_id("conn-2", Some("cid-2"), &invocation, |_| "leader")
            .unwrap();
        assert_eq!(d1.consult_id, "cid-1");
        assert_eq!(d2.consult_id, "cid-2");
        let snap = plane.status_snapshot();
        assert_eq!(snap.accepted_consults, 2);
        assert_eq!(snap.persisted_receipts, 2);
        assert_eq!(snap.failed_receipts, 0);
        assert!(!snap.accepted_ids_truncated);
        assert_eq!(snap.accepted_ids, vec!["cid-1", "cid-2"]);

        let receipts_path = dir.path().join("shadow-receipts.ndjson");
        let valid_text = std::fs::read_to_string(&receipts_path).unwrap();

        // Reordered valid receipts -> still clean and strictly reconciled!
        let mut reversed_lines: Vec<&str> = valid_text.lines().collect();
        reversed_lines.reverse();
        std::fs::write(&receipts_path, format!("{}\n", reversed_lines.join("\n"))).unwrap();
        let report = shadow_report(dir.path()).unwrap();
        assert!(report.contains("\"total_consults\":2"), "{report}");
        let rec = reconcile_shadow_consults(
            &["cid-1".into(), "cid-2".into(), "cid-abandoned".into()],
            Some(&snap.accepted_ids),
            dir.path(),
        );
        assert!(rec.is_strictly_reconciled_stable(), "{rec:?}");
        assert_eq!(rec.abandoned_before_accept_ids, vec!["cid-abandoned"]);

        // Drop-after-accept (missing cid-2) -> reconciliation fails naming cid-2.
        let first_only = format!("{}\n", valid_text.lines().next().unwrap());
        std::fs::write(&receipts_path, &first_only).unwrap();
        let rec = reconcile_shadow_consults(
            &["cid-1".into(), "cid-2".into()],
            Some(&snap.accepted_ids),
            dir.path(),
        );
        assert!(!rec.is_strictly_reconciled_stable());
        assert_eq!(rec.missing_after_accept_ids, vec!["cid-2"]);

        // Empty existing file -> shadow_report errors AND reconciliation fails!
        std::fs::write(&receipts_path, "").unwrap();
        assert!(shadow_report(dir.path()).is_err());
        let rec = reconcile_shadow_consults(
            &["cid-1".into(), "cid-2".into()],
            Some(&snap.accepted_ids),
            dir.path(),
        );
        assert!(!rec.is_strictly_reconciled_stable());
        assert_eq!(rec.missing_after_accept_ids, vec!["cid-1", "cid-2"]);

        // Missing receipts file while shadow-index.ndjson exists -> shadow_report errors!
        std::fs::remove_file(&receipts_path).unwrap();
        assert!(shadow_report(dir.path()).is_err());
        let rec = reconcile_shadow_consults(
            &["cid-1".into(), "cid-2".into()],
            Some(&snap.accepted_ids),
            dir.path(),
        );
        assert!(!rec.is_strictly_reconciled_stable());
        assert_eq!(rec.missing_after_accept_ids, vec!["cid-1", "cid-2"]);

        // Non-object JSON row -> shadow_report errors and flags malformed_lines.
        std::fs::write(&receipts_path, format!("{valid_text}42\n")).unwrap();
        assert!(shadow_report(dir.path()).is_err());
        let non_obj = audit_receipt_stream(dir.path()).unwrap();
        assert_eq!(non_obj.malformed_lines, vec![3]);

        // Duplicate receipt -> shadow_report errors AND reconciliation flags duplicate.
        std::fs::write(&receipts_path, format!("{first_only}{first_only}")).unwrap();
        assert!(shadow_report(dir.path()).is_err());
        let rec = reconcile_shadow_consults(&["cid-1".into()], Some(&["cid-1".into()]), dir.path());
        assert!(!rec.is_strictly_reconciled_stable());
        assert_eq!(rec.duplicate_ids, vec!["cid-1"]);

        // Malformed JSON -> shadow_report errors.
        std::fs::write(&receipts_path, format!("{valid_text}not-json{{{{\n")).unwrap();
        assert!(shadow_report(dir.path()).is_err());

        // Torn JSON line -> shadow_report errors.
        std::fs::write(
            &receipts_path,
            format!("{valid_text}{{\"v\":1,\"kind\":\"shadow-receipt\",\"trace\":\"t3\""),
        )
        .unwrap();
        assert!(shadow_report(dir.path()).is_err());

        // Wrong kind -> shadow_report errors.
        std::fs::write(
            &receipts_path,
            format!("{valid_text}{{\"v\":1,\"kind\":\"other\",\"consult_id\":\"x\"}}\n"),
        )
        .unwrap();
        assert!(shadow_report(dir.path()).is_err());

        // Wrong grade -> shadow_report errors.
        std::fs::write(
            &receipts_path,
            valid_text.replace("shadow-upper-bound", "forged-grade"),
        )
        .unwrap();
        assert!(shadow_report(dir.path()).is_err());

        // Crash mode (accepted_ids = None): separates unresolved IDs from faults.
        std::fs::write(&receipts_path, &first_only).unwrap();
        let crash = reconcile_shadow_consults(&["cid-1".into(), "cid-2".into()], None, dir.path());
        assert!(crash.is_crash_clean(), "{crash:?}");
        assert_eq!(crash.persisted_ids, vec!["cid-1"]);
        assert_eq!(crash.unresolved_ids, vec!["cid-2"]);

        // Duplicate or unattempted accepted_ids -> reconciliation MUST reject!
        std::fs::write(&receipts_path, &first_only).unwrap();
        let dup_accepted = reconcile_shadow_consults(
            &["cid-1".into()],
            Some(&["cid-1".into(), "cid-1".into()]),
            dir.path(),
        );
        assert!(!dup_accepted.is_strictly_reconciled_stable());
        assert_eq!(dup_accepted.duplicate_accepted_ids, vec!["cid-1"]);
        let ghost_accepted =
            reconcile_shadow_consults(&["cid-other".into()], Some(&["cid-1".into()]), dir.path());
        assert!(!ghost_accepted.is_strictly_reconciled_stable());
        assert_eq!(ghost_accepted.unexpected_accepted_ids, vec!["cid-1"]);

        // Crafted class name with JSON metacharacters -> shadow_report still emits valid JSON.
        let escaped_class_row = valid_text
            .lines()
            .next()
            .unwrap()
            .replace("RustcWorkspaceCompile", r#"Class\"With\\Quotes"#);
        std::fs::write(&receipts_path, format!("{escaped_class_row}\n")).unwrap();
        let report_with_quotes = shadow_report(dir.path()).unwrap();
        for line in report_with_quotes.lines() {
            assert!(
                serde_json::from_str::<serde_json::Value>(line).is_ok(),
                "shadow_report emitted invalid JSON: {line}"
            );
        }

        // Unreadable receipts path (directory at path) -> fails on root and non-root alike.
        let unreadable_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(unreadable_dir.path().join("shadow-receipts.ndjson")).unwrap();
        assert!(shadow_report(unreadable_dir.path()).is_err());
        let unreadable_rec = reconcile_shadow_consults(
            &["cid-1".into()],
            Some(&["cid-1".into()]),
            unreadable_dir.path(),
        );
        assert!(unreadable_rec.read_error.is_some());
        assert!(!unreadable_rec.is_strictly_reconciled_stable());
        assert!(!unreadable_rec.is_crash_clean());
    }

    #[test]
    fn accepted_ids_retention_is_byte_and_count_bounded_for_status_frames() {
        let dir = tempfile::tempdir().unwrap();
        let mut plane = ShadowPlane::open(dir.path()).unwrap();
        let invocation = observation(&["/tc/rustc", "--crate-name", "fx"]);

        // 400 consults with 128-byte IDs = ~52 KiB if unbounded; must cap under 32 KiB
        // so `rabsd --coord-status` never exceeds frame limits on long-running daemons.
        let prefix = "x".repeat(120);
        for i in 0..400u32 {
            let id = format!("{prefix}-{i:07}");
            assert_eq!(id.len(), 128);
            plane
                .on_consult_with_id("conn", Some(&id), &invocation, |_| "leader")
                .unwrap();
        }
        let snap = plane.status_snapshot();
        assert_eq!(snap.accepted_consults, 400);
        assert_eq!(snap.persisted_receipts, 400);
        assert_eq!(snap.failed_receipts, 0);
        assert!(
            snap.accepted_ids_truncated,
            "byte cap must evict oldest IDs and set accepted_ids_truncated"
        );
        assert!(snap.accepted_ids.len() <= MAX_RETAINED_ACCEPTED_IDS);
        let serialized_len = serde_json::to_string(&snap.accepted_ids).unwrap().len();
        assert!(
            serialized_len <= MAX_RETAINED_ACCEPTED_ID_BYTES + 2,
            "accepted_ids JSON ({serialized_len} bytes) exceeded status frame budget"
        );
        assert_eq!(
            snap.accepted_ids.last().map(String::as_str),
            Some(format!("{prefix}-0000399").as_str()),
            "retention ring must preserve the most recent accepted IDs"
        );
    }
}
