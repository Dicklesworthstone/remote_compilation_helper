//! rabs.wasm: how RABS decides whether a dependency compile is cacheable, and the key it files it under.
//!
//! Everything that decides is the RABS crates themselves (Cargo.toml `path =` dependencies):
//! `rabs_key::live_dependency::plan_dependency_action` admits or refuses one `RUSTC_WRAPPER` request,
//! `check_dependency_cache_read_closure` is the serving gate, `live_dependency_key` assembles the
//! twelve-component action key, and `rabs_key::why::why_miss` / `rabs_key::key_diff::diff_breakdowns`
//! are what `rch why miss` prints. `digest_set` is rabs-cas/src/digest_set.rs, the CAS's object
//! identity, included unchanged by lib.rs.
//!
//! rabs-key does no I/O: "callers supply all observed bytes". Here the page is that caller. It
//! supplies the file contents, the dependency artifacts' bytes and the toolchain probe as text, and
//! this module hashes them with the CAS's own `digest_set`, as the edge hashes what it reads from disk.
//! One step of the edge (rabsd, a binary crate) is followed here rather than compiled: on the local
//! lane it narrows the keyed environment to the names the captured sources spell
//! (`plan.narrow_to_source_env_reads` over `source_env_reads` of every file; site/src/facts.ts checks
//! rabsd still does that). Build-script `rustc-env` binding (`bind_rustc_environment`) is not modeled:
//! a request with `OUT_DIR` keys an empty build-script output unless `build_script_output` is given.

use std::collections::BTreeMap;

use rabs_key::action_key::{ActionKeyBreakdown, action_class_tag, compute_action_key};
use rabs_key::invocation::{NormalizedRustcInvocation, SourceInput, parse};
use rabs_key::key_diff::diff_breakdowns;
use rabs_key::live_dependency::{
    DependencyActionPlan, DependencyDirectoryFact, ExternFact, LiveDependencyKey, LiveRefusal, LiveRustcRequest,
    PlannedExtern, ToolchainFacts, check_dependency_cache_read_closure, live_dependency_key, plan_dependency_action,
    source_env_reads,
};
use rabs_key::why::why_miss;
use rabs_protocol::input_evidence::{
    ActionInputManifest, DirectoryEnumeration, INPUT_EVIDENCE_SCHEMA_VERSION, InputFileType, PositiveInput,
};
use rabs_protocol::raw_bytes::RawBytes;
use rabs_protocol::result_identity::{ObjectId, TypedDigest};
use serde::Deserialize;
use serde_json::{Value, json};
use wasm_bindgen::prelude::wasm_bindgen;

use crate::digest_set::{DigestRequest, digest_set};

/// One `RUSTC_WRAPPER` request, plus (for a key) what the edge observed.
#[derive(Deserialize)]
struct Request {
    /// The real compiler followed by every argument, as Cargo passes them.
    argv: Vec<String>,
    /// rustc's working directory.
    cwd: String,
    /// The compiler's whole environment: `[["NAME", "value"], ...]` or `{"NAME": "value"}`.
    #[serde(default)]
    env: Env,
    /// The host triple from the toolchain probe.
    #[serde(default = "default_host")]
    host: String,
    /// The toolchain probe. Defaults to the repository's pinned nightly on `host`.
    #[serde(default)]
    toolchain: Option<Toolchain>,
    /// The complete source tree, relative to the package's source root (key only).
    #[serde(default)]
    files: Vec<File>,
    /// Bytes of each planned `--extern` file, by its real path (key only). Unlisted files get a stand-in.
    #[serde(default)]
    externs: BTreeMap<String, String>,
    /// Cargo's completed build-script output, when the compile reads an `OUT_DIR`.
    #[serde(default)]
    build_script_output: Option<String>,
    /// "local" (default) or "remote". The local lane keys an ambient variable only when the
    /// package's sources name it (dependency-env-v3); the remote lane keys the exact environment.
    #[serde(default)]
    lane: String,
}

#[derive(Deserialize, Default)]
#[serde(untagged)]
enum Env {
    Pairs(Vec<(String, String)>),
    Map(BTreeMap<String, String>),
    #[default]
    #[serde(skip)]
    Empty,
}

impl Env {
    fn pairs(&self) -> Vec<(String, String)> {
        match self {
            Self::Pairs(pairs) => pairs.clone(),
            Self::Map(map) => map.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            Self::Empty => Vec::new(),
        }
    }
}

#[derive(Deserialize)]
struct Toolchain {
    /// `rustc -vV` stdout. Its `host:` line must match `host`.
    verbose_version: String,
    /// Bytes standing in for the resolved rustc binary.
    #[serde(default)]
    compiler: String,
    /// Bytes standing in for the sysroot object tree.
    #[serde(default)]
    sysroot: String,
    /// Bytes standing in for each runtime library the compiler loads.
    #[serde(default)]
    runtime_libraries: Vec<String>,
}

#[derive(Deserialize)]
struct File {
    /// Path below the source root, `/`-separated.
    path: String,
    /// The file's contents.
    #[serde(default)]
    text: String,
    #[serde(default)]
    executable: bool,
}

fn default_host() -> String {
    "x86_64-unknown-linux-gnu".to_owned()
}

/// `rustc -vV` of the toolchain rust-toolchain.toml pins (nightly-2026-08-31), on `host`.
fn pinned_toolchain(host: &str) -> String {
    format!(
        "rustc 1.100.0-nightly (908501772 2026-08-30)\nbinary: rustc\n\
         commit-hash: 90850177249efe0321573c569aec5d12b257f8d6\ncommit-date: 2026-08-30\n\
         host: {host}\nrelease: 1.100.0-nightly\nLLVM version: 23.1.0"
    )
}

/// The CAS object identity of `bytes` (rabs-cas `digest_set`: domain-framed SHA-256).
fn object(bytes: &[u8]) -> TypedDigest {
    match digest_set(bytes, DigestRequest::default(), Some(bytes.len() as u64)) {
        Ok(set) => set.atp_content_id,
        // Unreachable: the declared size is the slice's own length.
        Err(_) => rabs_key::typed_digest::compute("rabs.object.sha256.v1", bytes),
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn digest_json(d: &TypedDigest) -> Value {
    json!({ "domain": d.domain, "hex": hex(&d.bytes) })
}

fn refusal_json(refusal: &LiveRefusal) -> Value {
    json!({ "code": refusal.code(), "message": refusal.to_string() })
}

fn pairs_json(pairs: &[(String, Option<String>)]) -> Value {
    Value::Array(pairs.iter().map(|(n, v)| json!([n, v])).collect())
}

fn invocation_json(inv: &NormalizedRustcInvocation) -> Value {
    json!({
        "wrapper_chain": inv.wrapper_chain,
        "stripped_wrapper_flags": inv.stripped_wrapper_flags,
        "compiler_argv0": inv.compiler_argv0,
        "source": match &inv.source {
            None => Value::Null,
            Some(SourceInput::Path(p)) => json!({ "path": p }),
            Some(SourceInput::Stdin(d)) => json!({ "stdin": digest_json(d) }),
        },
        "crate_name": inv.crate_name,
        "crate_types": inv.crate_types,
        "edition": inv.edition,
        "target": inv.target,
        "emit": inv.emit,
        "codegen": pairs_json(&inv.codegen),
        "unstable": pairs_json(&inv.unstable),
        "cfgs": inv.cfgs,
        "features": inv.features,
        "lints": inv.lints.iter().map(|l| json!({ "level": l.level, "name": l.name })).collect::<Vec<_>>(),
        "cap_lints": inv.cap_lints,
        "externs": pairs_json(&inv.externs),
        "lib_search": inv.lib_search,
        "native_libs": inv.native_libs,
        "out_dir": inv.out_dir,
        "passthrough": inv.passthrough,
        "excluded_presentation": inv.excluded_presentation,
        "canonical_bytes": inv.canonical_bytes().len(),
    })
}

fn plan_json(plan: &DependencyActionPlan) -> Value {
    let keyed: Vec<&str> = plan.keyed_env.iter().map(|(n, _)| n.as_str()).collect();
    json!({
        "source_kind": plan.source_kind.as_str(),
        "source_root": plan.source_root,
        "source_virtual_root": plan.source_virtual_root(),
        "package_root": plan.package_root,
        "cwd": plan.cwd,
        "out_dir": plan.out_dir,
        "target_triple": plan.target_triple,
        "host_triple": plan.host_triple,
        "generated_root": plan.generated_root,
        "externs": plan.externs.iter().map(|e| match e {
            PlannedExtern::File { name, path, kind } => json!({ "name": name, "path": path, "kind": format!("{kind:?}") }),
            PlannedExtern::Toolchain { name } => json!({ "name": name, "toolchain": true }),
        }).collect::<Vec<_>>(),
        "dependency_dirs": plan.dependency_dirs,
        "placements": plan.placement_mappings(),
        "outputs": plan.outputs.declarations.iter().map(|o| json!({
            "path": o.virtual_path, "class": format!("{:?}", o.class), "optional": o.optional,
        })).collect::<Vec<_>>(),
        "keyed_env": plan.keyed_env,
        "unkeyed_env": plan.execution_env.iter()
            .map(|(n, _)| n.as_str())
            .filter(|n| !keyed.contains(n))
            .collect::<Vec<_>>(),
    })
}

/// Admission: the parsed invocation, the plan or its typed refusal, and the serving gate.
fn plan(request: &Request) -> (Value, Result<DependencyActionPlan, LiveRefusal>) {
    let env = request.env.pairs();
    let planned = plan_dependency_action(
        LiveRustcRequest { argv: &request.argv, cwd: &request.cwd, env: &env },
        &request.host,
    );
    let invocation = match parse(&request.argv, None) {
        Ok(inv) => invocation_json(&inv),
        Err(error) => json!({ "error": format!("{error:?}") }),
    };
    let serving = match &planned {
        Ok(plan) => match check_dependency_cache_read_closure(&plan.invocation) {
            Ok(()) => json!({ "ok": true }),
            Err(refusal) => json!({ "ok": false, "refusal": refusal_json(&refusal) }),
        },
        Err(_) => Value::Null,
    };
    let value = json!({
        "invocation": invocation,
        "admitted": planned.is_ok(),
        "refusal": planned.as_ref().err().map(refusal_json),
        "plan": planned.as_ref().ok().map(plan_json),
        "serving": serving,
    });
    (value, planned)
}

/// The edge's observations for a plan, hashed, then `live_dependency_key`.
fn key(request: &Request, plan: &DependencyActionPlan) -> (Value, Option<ActionKeyBreakdown>) {
    // rabsd/src/edge/server/rustc_request.rs: on the local lane, key ambient variables only when the
    // captured sources name them (`source_env_reads` of every regular file, as live_facts.rs collects).
    let mut plan = plan.clone();
    let remote = request.lane == "remote";
    if !remote {
        let mut names = std::collections::BTreeSet::new();
        for file in &request.files {
            names.extend(source_env_reads(file.text.as_bytes()));
        }
        plan.narrow_to_source_env_reads(&names.into_iter().collect::<Vec<_>>());
    }
    let plan = &plan;
    let env_json = json!({
        "policy": if plan.source_named_env.is_some() { "dependency-env-v3" } else { "dependency-env-v2" },
        "keyed": plan.keyed_env,
        "keyed_absent": plan.source_named_env,
    });
    let pinned;
    let toolchain = match &request.toolchain {
        Some(t) => t,
        None => {
            pinned = Toolchain {
                verbose_version: pinned_toolchain(&request.host),
                compiler: String::new(),
                sysroot: String::new(),
                runtime_libraries: Vec::new(),
            };
            &pinned
        }
    };
    let stand_in = |what: &str, text: &str| -> TypedDigest {
        if text.is_empty() { object(format!("(stand-in bytes: {what})").as_bytes()) } else { object(text.as_bytes()) }
    };
    let facts = ToolchainFacts {
        compiler_binary_digest: stand_in("rustc binary", &toolchain.compiler),
        verbose_version: toolchain.verbose_version.trim_end().to_owned(),
        sysroot_root_digest: stand_in("sysroot", &toolchain.sysroot),
        runtime_libraries: if toolchain.runtime_libraries.is_empty() {
            vec![stand_in("librustc_driver", "")]
        } else {
            toolchain.runtime_libraries.iter().map(|t| object(t.as_bytes())).collect()
        },
    };

    let externs: Vec<ExternFact> = plan
        .externs
        .iter()
        .filter_map(|planned| match planned {
            PlannedExtern::File { path, .. } => Some(ExternFact {
                path: path.clone(),
                content_digest: match request.externs.get(path) {
                    Some(text) => object(text.as_bytes()),
                    None => stand_in(path, ""),
                },
            }),
            PlannedExtern::Toolchain { .. } => None,
        })
        .collect();
    // Each dependency directory's complete candidate inventory: here, exactly the planned externs in it.
    let directories: Vec<DependencyDirectoryFact> = plan
        .dependency_dirs
        .iter()
        .map(|root| {
            let mut artifacts: Vec<ExternFact> = externs
                .iter()
                .filter(|fact| fact.path.rsplit_once('/').is_some_and(|(parent, _)| parent == root))
                .cloned()
                .collect();
            artifacts.sort_by(|a, b| a.path.cmp(&b.path));
            DependencyDirectoryFact { path: root.clone(), artifacts }
        })
        .collect();

    let mut inputs: Vec<PositiveInput> = request
        .files
        .iter()
        .map(|file| PositiveInput {
            virtual_path: RawBytes::new(plan.input_virtual_path(file.path.trim_start_matches('/')).into_bytes()),
            object: ObjectId(object(file.text.as_bytes())),
            file_type: InputFileType::Regular,
            executable: file.executable,
            symlink_resolution: Vec::new(),
        })
        .collect();
    inputs.sort_by(|a, b| a.virtual_path.as_bytes().cmp(b.virtual_path.as_bytes()));
    let manifest = ActionInputManifest {
        schema_version: INPUT_EVIDENCE_SCHEMA_VERSION,
        inputs,
        // A build-script OUT_DIR, when present, is captured here as an empty tree.
        directory_enumerations: plan
            .generated_root
            .as_ref()
            .map(|_| DirectoryEnumeration {
                virtual_path: RawBytes::new(plan.generated_virtual_root().into_bytes()),
                entries: Vec::new(),
            })
            .into_iter()
            .collect(),
        ..ActionInputManifest::default()
    };
    let build_script_output = plan
        .generated_root
        .as_ref()
        .map(|_| request.build_script_output.as_deref().unwrap_or("").as_bytes());

    let inputs_json: Vec<Value> = manifest
        .inputs
        .iter()
        .map(|i| json!({ "virtual_path": String::from_utf8_lossy(i.virtual_path.as_bytes()), "object": hex(&i.object.0.bytes) }))
        .collect();
    match live_dependency_key(plan, &facts, &externs, &directories, build_script_output, &manifest) {
        Ok(LiveDependencyKey { descriptor, action_key, descriptor_digest }) => {
            let breakdown = compute_action_key(&descriptor);
            let value = json!({
                "action_key": digest_json(&action_key),
                "descriptor_digest": digest_json(&descriptor_digest),
                "key_epoch": breakdown.key_epoch,
                "projection_epoch": breakdown.projection_epoch,
                "action_class": format!("{:?}", descriptor.action_class),
                "action_class_tag": action_class_tag(descriptor.action_class),
                "components": breakdown.components.iter()
                    .map(|c| json!({ "name": c.name, "domain": c.digest.domain, "hex": hex(&c.digest.bytes) }))
                    .collect::<Vec<_>>(),
                "inputs": inputs_json,
                "externs": externs.iter().map(|e| json!({ "path": e.path, "object": hex(&e.content_digest.bytes) })).collect::<Vec<_>>(),
                "env": env_json,
            });
            (value, Some(breakdown))
        }
        Err(refusal) => (json!({ "refusal": refusal_json(&refusal), "inputs": inputs_json, "env": env_json }), None),
    }
}

fn read(json: &str) -> Result<Request, String> {
    serde_json::from_str(json).map_err(|e| format!("request: {e}"))
}

fn error(message: String) -> String {
    json!({ "error": message }).to_string()
}

/// Would RABS take this compile? The normalized invocation, the plan or its typed refusal
/// (`LIVE_DEP_*` code), and the serving gate, for one `RUSTC_WRAPPER` request `{argv, cwd, env, host}`.
#[wasm_bindgen]
pub fn rabs_plan(request: &str) -> String {
    match read(request) {
        Ok(request) => plan(&request).0.to_string(),
        Err(message) => error(message),
    }
}

/// The action key RABS files a planned compile under, with its twelve-component breakdown.
/// The request adds the observed bytes: `files`, `externs`, `toolchain`.
#[wasm_bindgen]
pub fn rabs_key(request: &str) -> String {
    let request = match read(request) {
        Ok(request) => request,
        Err(message) => return error(message),
    };
    let (mut value, planned) = plan(&request);
    if let Ok(plan) = &planned {
        value["key"] = key(&request, plan).0;
    }
    value.to_string()
}

/// `rch why miss`: two requests (`{"cached": ..., "requested": ...}`), their keys, and why they differ.
#[wasm_bindgen]
pub fn rabs_why_miss(pair: &str) -> String {
    #[derive(Deserialize)]
    struct Pair {
        cached: Request,
        requested: Request,
    }
    let pair: Pair = match serde_json::from_str(pair) {
        Ok(pair) => pair,
        Err(e) => return error(format!("request: {e}")),
    };
    let keyed = |request: &Request| -> (Value, Option<ActionKeyBreakdown>) {
        let (mut value, planned) = plan(request);
        let breakdown = match &planned {
            Ok(plan) => {
                let (key, breakdown) = key(request, plan);
                value["key"] = key;
                breakdown
            }
            Err(_) => None,
        };
        (value, breakdown)
    };
    let (cached, cached_key) = keyed(&pair.cached);
    let (requested, requested_key) = keyed(&pair.requested);
    let diff = match (&cached_key, &requested_key) {
        (Some(c), Some(r)) => json!({
            "hit": c.final_key == r.final_key,
            "why_miss": why_miss(r, c).iter()
                .map(|row| json!({ "reason_code": row.reason_code, "component": row.component }))
                .collect::<Vec<_>>(),
            "causes": diff_breakdowns(c, r).iter()
                .map(|cause| json!({ "code": cause.code(), "explain": cause.explain() }))
                .collect::<Vec<_>>(),
        }),
        _ => Value::Null,
    };
    json!({ "cached": cached, "requested": requested, "diff": diff }).to_string()
}
