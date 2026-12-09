//! Cargo-selected output names for canonical compilation, documentation and execution.
//!
//! Cargo owns target selection and hashed output names. Its complete bounded JSON
//! stream supplies the required artifacts. Legacy contracts retain the complete
//! output tree; the explicit private-incremental contracts omit only precisely
//! derived compiler-state roots while retaining every reported output. Both
//! still verify bytes and drain all writers. These messages never authorize
//! cache publication, compiler skipping or runtime execution success.
//! Rustdoc reports each crate's index, not every HTML page or shared asset;
//! its reported files are a minimum for full-tree capture, never a delivery filter.

use crate::artifact_tree::{MAX_TREE_FILES, TREE_FILES_VERSION, validate_tree_names};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, BufReader, Read};

pub mod nextest;
pub mod test_threads;

/// Explicit opt-in under artifacts.cargo; old endpoints must reject this field.
pub const CARGO_ARTIFACTS_VERSION: &str = "cargo-json-v1";
/// Test execution has arbitrary program output after Cargo's build-finished.
/// Its native final process status, never that JSON record, decides success.
pub const CARGO_TEST_ARTIFACTS_VERSION: &str = "cargo-test-json-v1";
/// Cargo builds one selected executable, then runs it with an opaque argv tail.
pub const CARGO_RUN_ARTIFACTS_VERSION: &str = "cargo-run-json-v1";
/// Cargo builds benchmarks, then their native execution decides success.
pub const CARGO_BENCH_ARTIFACTS_VERSION: &str = "cargo-bench-json-v1";
/// Cargo may retain incremental compiler state privately on the worker. Only
/// this explicit contract omits its precisely derived roots from delivery.
pub const CARGO_PRIVATE_INCREMENTAL_ARTIFACTS_VERSION: &str = "cargo-private-incremental-json-v1";
/// The private-state projection with native test execution semantics.
pub const CARGO_PRIVATE_INCREMENTAL_TEST_ARTIFACTS_VERSION: &str =
    "cargo-private-incremental-test-json-v1";
/// A run may keep compiler state on the worker while returning actual products.
pub const CARGO_PRIVATE_INCREMENTAL_RUN_ARTIFACTS_VERSION: &str =
    "cargo-private-incremental-run-json-v1";
/// Benchmarks use the same private-state projection with their own profile.
pub const CARGO_PRIVATE_INCREMENTAL_BENCH_ARTIFACTS_VERSION: &str =
    "cargo-private-incremental-bench-json-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CargoArtifactMode {
    Compilation,
    /// HTML documentation must include a crate index reported by this invocation.
    Documentation,
    TestExecution,
    RunExecution,
    BenchExecution,
    /// Nextest owns its opaque transcript; the complete target tree is delivered.
    NextestCompilation,
    NextestExecution,
}

impl CargoArtifactMode {
    /// Whether stdout after Cargo's build-finished belongs to executed programs.
    #[must_use]
    pub const fn is_execution(self) -> bool {
        !matches!(
            self,
            Self::Compilation | Self::Documentation | Self::NextestCompilation
        )
    }

    /// Nextest does not emit Cargo's artifact-selection JSON protocol.
    #[must_use]
    pub const fn is_nextest(self) -> bool {
        matches!(self, Self::NextestCompilation | Self::NextestExecution)
    }
}
/// Bound the whole stream, including non-JSON output from procedural macros.
pub const MAX_CARGO_REPORT_BYTES: u64 = 64 * 1024 * 1024;
/// Do not allocate an unbounded line before checking the stream budget.
pub const MAX_CARGO_MESSAGE_BYTES: usize = 1024 * 1024;
const OUTPUT_ROOT: &str = "/__rabs/out/cargo";

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Validate the command as well as the version before execution admission.
/// The version distinguishes compilation-only output from programs' arbitrary
/// stdout after build-finished. The caller separately validates artifact names
/// and the final native process status before offering a successful result.
pub fn requested(request: &Value) -> io::Result<Option<CargoArtifactMode>> {
    let Some(contract) = request
        .get("artifacts")
        .and_then(|value| value.get("cargo"))
    else {
        return Ok(None);
    };
    if contract.is_object() {
        return nextest::requested(request).map(Some);
    }
    if request["artifacts"]["tree"].as_str() != Some(TREE_FILES_VERSION)
        || request["artifacts"]["unit"].as_str() != Some("cargo")
        || request.get("dependency_context").is_some()
    {
        return Err(invalid("unsupported Cargo artifact contract"));
    }
    let args = request["args"]
        .as_array()
        .filter(|args| !args.is_empty() && args.len() <= 272)
        .ok_or_else(|| invalid("Cargo artifact contract requires bounded arguments"))?
        .iter()
        .map(|arg| {
            arg.as_str()
                .filter(|arg| arg.len() <= 4096 && !arg.contains('\0'))
                .ok_or_else(|| invalid("invalid Cargo artifact argument"))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let command = args[0];
    if !matches!(
        command,
        "build" | "check" | "clippy" | "doc" | "test" | "run" | "bench"
    ) {
        return Err(invalid(
            "Cargo artifact contract requires build, check, clippy, doc, test, run or bench",
        ));
    }
    let mode = match contract.as_str() {
        Some(CARGO_ARTIFACTS_VERSION | CARGO_PRIVATE_INCREMENTAL_ARTIFACTS_VERSION) => {
            if command == "doc" {
                CargoArtifactMode::Documentation
            } else {
                CargoArtifactMode::Compilation
            }
        }
        Some(CARGO_TEST_ARTIFACTS_VERSION | CARGO_PRIVATE_INCREMENTAL_TEST_ARTIFACTS_VERSION) => {
            CargoArtifactMode::TestExecution
        }
        Some(CARGO_RUN_ARTIFACTS_VERSION | CARGO_PRIVATE_INCREMENTAL_RUN_ARTIFACTS_VERSION) => {
            CargoArtifactMode::RunExecution
        }
        Some(CARGO_BENCH_ARTIFACTS_VERSION | CARGO_PRIVATE_INCREMENTAL_BENCH_ARTIFACTS_VERSION) => {
            CargoArtifactMode::BenchExecution
        }
        _ => return Err(invalid("unsupported Cargo artifact contract")),
    };
    if command == "doc"
        && (request["command_context"]["env"]["RUSTDOC"] != "/__rabs/toolchain/bin/rustdoc"
            || request["command_context"]["env"]["RUSTC"] != "/__rabs/toolchain/bin/rustc")
    {
        return Err(invalid(
            "Cargo doc requires captured rustdoc and rustc bindings",
        ));
    }
    if command == "doc"
        && request["command_context"]["env"]
            .as_object()
            .is_some_and(|environment| {
                environment.keys().any(|name| {
                    name == "RUSTDOCFLAGS"
                        || (name.starts_with("CARGO_") && name.ends_with("RUSTDOCFLAGS"))
                })
            })
    {
        return Err(invalid(
            "Cargo doc refuses rustdoc flag environment overrides",
        ));
    }
    // cargo-clippy is an external Cargo command. Naming its retained binary
    // directly prevents a missing component from falling through to a host
    // PATH entry. It locates clippy-driver beside itself; its child Cargo and
    // rustc are explicitly bound to the same captured toolchain.
    let program = if command == "clippy" {
        if request["command_context"]["env"]["CARGO"] != "/__rabs/toolchain/bin/cargo"
            || request["command_context"]["env"]["RUSTC"] != "/__rabs/toolchain/bin/rustc"
        {
            return Err(invalid("Clippy requires captured Cargo and rustc bindings"));
        }
        "/__rabs/toolchain/bin/cargo-clippy"
    } else {
        "/__rabs/toolchain/bin/cargo"
    };
    if request["program"].as_str() != Some(program) {
        return Err(invalid("Cargo artifact command requires its captured tool"));
    }
    let mut format = false;
    let mut target = false;
    let mut no_run = false;
    let mut at = 1;
    while at < args.len() {
        if args[at] == "--" && command == "clippy" && mode == CargoArtifactMode::Compilation {
            validate_clippy_lints(&args[at + 1..])?;
            break;
        }
        // Every remaining byte belongs to the selected executable/harness. In
        // particular --no-run/--help/--target-dir here are not Cargo options.
        if args[at] == "--" && mode.is_execution() {
            break;
        }
        let (option, inline) = args[at]
            .split_once('=')
            .map_or((args[at], None), |(option, value)| (option, Some(value)));
        match option {
            "--message-format" | "--target-dir" => {
                let value = match inline {
                    Some(value) => value,
                    None => {
                        at += 1;
                        *args
                            .get(at)
                            .ok_or_else(|| invalid("missing Cargo artifact option value"))?
                    }
                };
                if option == "--message-format" {
                    if format || value != "json" {
                        return Err(invalid(
                            "Cargo artifact contract requires one JSON message format",
                        ));
                    }
                    format = true;
                } else {
                    if target || value != OUTPUT_ROOT {
                        return Err(invalid(
                            "Cargo artifact contract requires one canonical target directory",
                        ));
                    }
                    target = true;
                }
            }
            "--no-run" if inline.is_none() && matches!(command, "test" | "bench") && !no_run => {
                no_run = true;
            }
            "--release" | "-r" if command == "bench" => {
                return Err(invalid("Cargo bench selects its profile with --profile"));
            }
            "--fix" | "--allow-dirty" | "--allow-staged" | "--allow-no-vcs" | "--explain"
                if command == "clippy" =>
            {
                return Err(invalid(
                    "Clippy artifact capture requires a read-only lint run",
                ));
            }
            "--open" | "--output-format" | "--tests" | "--test" | "--benches" | "--bench"
            | "--all-targets" | "--doc" | "--no-fail-fast" | "--config" | "--unit-graph"
                if command == "doc" =>
            {
                return Err(invalid(
                    "Cargo doc artifact capture requires the bounded HTML documentation command",
                ));
            }
            "--no-deps" | "--document-private-items" if command == "doc" && inline.is_some() => {
                return Err(invalid("Cargo doc switches do not take values"));
            }
            "--no-run" | "--" | "--help" | "-h" | "--version" | "-V" => {
                return Err(invalid(
                    "Cargo artifact command does not compile the selected targets",
                ));
            }
            _ => {}
        }
        at += 1;
    }
    let matching_command = match mode {
        CargoArtifactMode::Compilation => {
            command != "run" && (!matches!(command, "test" | "bench") || no_run)
        }
        CargoArtifactMode::Documentation => command == "doc",
        CargoArtifactMode::TestExecution => command == "test" && !no_run,
        CargoArtifactMode::RunExecution => command == "run" && !no_run,
        CargoArtifactMode::BenchExecution => command == "bench" && !no_run,
        CargoArtifactMode::NextestCompilation | CargoArtifactMode::NextestExecution => false,
    };
    if !format || !target || !matching_command {
        return Err(invalid("incomplete Cargo compilation artifact contract"));
    }
    if private_incremental_contract(request) {
        validate_private_incremental_environment(request)?;
        let roots = derive_private_incremental_roots(&args)?;
        if request["artifacts"]["files"]
            .as_array()
            .is_some_and(|files| {
                files.iter().any(|name| {
                    name.as_str()
                        .is_some_and(|name| is_private_incremental_file(&roots, name))
                })
            })
        {
            return Err(invalid(
                "required Cargo artifact is private incremental state",
            ));
        }
    }
    Ok(Some(mode))
}

fn private_incremental_contract(request: &Value) -> bool {
    matches!(
        request["artifacts"]["cargo"].as_str(),
        Some(
            CARGO_PRIVATE_INCREMENTAL_ARTIFACTS_VERSION
                | CARGO_PRIVATE_INCREMENTAL_TEST_ARTIFACTS_VERSION
                | CARGO_PRIVATE_INCREMENTAL_RUN_ARTIFACTS_VERSION
                | CARGO_PRIVATE_INCREMENTAL_BENCH_ARTIFACTS_VERSION
        )
    )
}

fn validate_private_incremental_environment(request: &Value) -> io::Result<()> {
    let environment = request["command_context"]["env"]
        .as_object()
        .ok_or_else(|| invalid("private incremental Cargo requires an explicit environment"))?;
    if environment.get("CARGO_INCREMENTAL").and_then(Value::as_str) != Some("1") {
        return Err(invalid(
            "private incremental Cargo requires CARGO_INCREMENTAL=1",
        ));
    }
    // The launcher already refuses these controls, but direct native requests
    // must not redirect Cargo's target/build directories or rustc's incremental
    // path behind the independently reconstructed output projection.
    if environment.keys().any(|name| {
        (name.starts_with("CARGO_") && name != "CARGO_INCREMENTAL")
            || matches!(
                name.as_str(),
                "RUSTFLAGS" | "RUSTDOCFLAGS" | "RUSTC_WRAPPER" | "RUSTC_WORKSPACE_WRAPPER"
            )
    }) {
        return Err(invalid(
            "private incremental Cargo refuses ambient build controls",
        ));
    }
    Ok(())
}

/// Reconstruct the worker-private state roots from the original validated
/// request. Receivers call this independently; no worker-supplied exclusion
/// list grants authority. Legacy Cargo contracts retain their complete trees.
pub fn private_incremental_roots(request: &Value) -> io::Result<Option<Vec<String>>> {
    if requested(request)?.is_none() {
        return Ok(None);
    }
    if request["artifacts"]["cargo"].is_object() {
        let contract: nextest::NextestTree =
            serde_json::from_value(request["artifacts"]["cargo"].clone())?;
        return contract.private_incremental_roots();
    }
    if !private_incremental_contract(request) {
        return Ok(None);
    }
    let args = request["args"]
        .as_array()
        .ok_or_else(|| invalid("Cargo arguments missing"))?
        .iter()
        .map(|argument| {
            argument
                .as_str()
                .ok_or_else(|| invalid("Cargo argument missing"))
        })
        .collect::<io::Result<Vec<_>>>()?;
    derive_private_incremental_roots(&args).map(Some)
}

/// Match descendants of an exact admitted root. A profile, binary, build-script
/// output or unrelated directory merely named `incremental` is not private.
pub fn is_private_incremental_file(roots: &[String], name: &str) -> bool {
    roots.iter().any(|root| {
        name.strip_prefix(root)
            .is_some_and(|suffix| suffix.starts_with('/'))
    })
}

fn derive_private_incremental_roots(args: &[&str]) -> io::Result<Vec<String>> {
    let mut profile = None;
    let mut targets = Vec::new();
    let mut release = false;
    let mut test_filter = false;
    let mut at = 1;
    while at < args.len() {
        if args[at] == "--" {
            // The command validator owns this runtime or Clippy lint tail.
            // Neither tail can change Cargo's output layout.
            break;
        }
        let (option, inline) = args[at]
            .split_once('=')
            .map_or((args[at], None), |(option, value)| (option, Some(value)));
        match option {
            "--profile" | "--target" | "--bin" | "--example" | "--test" | "--bench"
            | "--package" | "-p" | "--exclude" | "--features" | "-F" | "--color"
            | "--manifest-path" | "--target-dir" | "--message-format" | "--jobs" | "-j" => {
                let value = match inline {
                    Some(value) => value,
                    None => {
                        at += 1;
                        *args
                            .get(at)
                            .ok_or_else(|| invalid("Cargo option requires a value"))?
                    }
                };
                if value.is_empty() || value.starts_with('-') {
                    return Err(invalid("invalid private incremental Cargo option value"));
                }
                if option == "--profile" {
                    if profile.is_some() || release || !ordinary_name(value, 64) {
                        return Err(invalid(
                            "private incremental Cargo requires one literal profile",
                        ));
                    }
                    profile = Some(value);
                } else if option == "--target" {
                    // Cargo's special `host-tuple` spelling expands to another
                    // directory name. Admit the same explicit Linux triples as
                    // the canonical frontend, never aliases or JSON targets.
                    if !matches!(
                        value,
                        "x86_64-unknown-linux-gnu"
                            | "aarch64-unknown-linux-gnu"
                            | "x86_64-unknown-linux-musl"
                            | "aarch64-unknown-linux-musl"
                    ) {
                        return Err(invalid(
                            "private incremental Cargo requires supported explicit Linux targets",
                        ));
                    }
                    targets.push(value);
                }
            }
            "--release" | "-r" if inline.is_none() && args[0] != "bench" => {
                if profile.is_some() || release {
                    return Err(invalid(
                        "conflicting private incremental Cargo profile selectors",
                    ));
                }
                release = true;
            }
            "--workspace"
            | "--all"
            | "--lib"
            | "--bins"
            | "--examples"
            | "--tests"
            | "--benches"
            | "--all-targets"
            | "--locked"
            | "--offline"
            | "--frozen"
            | "--all-features"
            | "--no-default-features"
            | "--verbose"
            | "-v"
            | "-vv"
            | "--quiet"
            | "-q"
            | "--no-run"
            | "--no-fail-fast"
            | "--doc"
            | "--no-deps"
                if inline.is_none() => {}
            "--document-private-items" if inline.is_none() && args[0] == "doc" => {}
            _ if matches!(args[0], "test" | "bench")
                && !args[at].starts_with('-')
                && !test_filter =>
            {
                test_filter = true;
            }
            _ => {
                return Err(invalid(
                    "unsupported private incremental Cargo layout option",
                ));
            }
        }
        at += 1;
    }
    let profile = match profile {
        Some("dev" | "test") => "debug",
        Some("release" | "bench") => "release",
        Some(name) => name,
        None if release || args[0] == "bench" => "release",
        None => "debug",
    };
    if args[0] == "doc" && profile == "doc" {
        // With this custom profile, the compiler's private-state root would
        // be doc/incremental, also a valid rustdoc crate/output directory.
        // The projection cannot identify those writers from names alone.
        return Err(invalid(
            "private incremental Cargo doc profile overlaps documentation outputs",
        ));
    }
    if args[0] == "run" && targets.len() > 1 {
        return Err(invalid("Cargo run selects at most one compilation target"));
    }
    // Cargo shares host build-script/proc-macro state across all requested
    // triples, while each target has its own compiler-state directory. Repeated
    // selectors name the same directory and must not duplicate exclusions.
    let mut roots = vec![format!("{profile}/incremental")];
    roots.extend(
        targets
            .into_iter()
            .map(|target| format!("{target}/{profile}/incremental")),
    );
    roots.sort();
    roots.dedup();
    Ok(roots)
}

fn ordinary_name(value: &str, limit: usize) -> bool {
    !value.is_empty()
        && value.len() <= limit
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
}

/// Only lint controls may cross Clippy's argument separator. In particular,
/// cargo-clippy's CLIPPY_ARGS delimiter cannot occur in lowercase lint names,
/// so an encoded argument cannot become a second compiler option.
fn validate_clippy_lints(args: &[&str]) -> io::Result<()> {
    if args.len() > 128 || args.iter().map(|arg| arg.len()).sum::<usize>() > 16 * 1024 {
        return Err(invalid("Clippy lint arguments exceed their bounds"));
    }
    let short = ["-A", "-W", "-D", "-F"];
    let long = [
        "--allow",
        "--warn",
        "--force-warn",
        "--deny",
        "--forbid",
        "--cap-lints",
    ];
    let mut args = args.iter().copied();
    while let Some(arg) = args.next() {
        let (option, value) = if short.contains(&arg) || long.contains(&arg) {
            (
                arg,
                args.next()
                    .ok_or_else(|| invalid("Clippy lint option lacks its value"))?,
            )
        } else if let Some((option, value)) = arg.split_once('=')
            && long.contains(&option)
        {
            (option, value)
        } else if let Some(option) = short.into_iter().find(|option| arg.starts_with(option)) {
            (option, &arg[option.len()..])
        } else {
            return Err(invalid("Clippy accepts only lint controls after --"));
        };
        let valid = if option == "--cap-lints" {
            matches!(value, "allow" | "warn" | "deny" | "forbid")
        } else {
            value.len() <= 256
                && value.split("::").all(|part| {
                    part.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                        && part.bytes().all(|byte| {
                            byte.is_ascii_lowercase()
                                || byte.is_ascii_digit()
                                || matches!(byte, b'_' | b'-')
                        })
                })
        };
        if !valid {
            return Err(invalid(
                "Clippy requires literal lowercase lint names or a lint cap",
            ));
        }
    }
    Ok(())
}

/// Required real compiler outputs, reconstructed independently by both peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoArtifactReport {
    files: BTreeSet<String>,
    executables: BTreeSet<String>,
}

impl CargoArtifactReport {
    /// Read Cargo's actual stdout, preserving unrelated output in its original
    /// diagnostic stream. Non-JSON lines are allowed, as Cargo cannot control
    /// procedural macro stdout. Malformed JSON-shaped records fail closed in
    /// the compilation report; runtime output after build-finished stays opaque.
    pub fn read(reader: impl Read, output_root: &str, mode: CargoArtifactMode) -> io::Result<Self> {
        if mode.is_nextest() {
            return Err(invalid(
                "nextest output is not a Cargo JSON artifact report",
            ));
        }
        if !output_root.starts_with('/') || output_root.ends_with('/') {
            return Err(invalid("Cargo output root must be an absolute directory"));
        }
        let prefix = format!("{output_root}/");
        let mut reader = BufReader::new(reader);
        let mut line = Vec::new();
        let mut total = 0_u64;
        let mut files = BTreeSet::new();
        let mut executables = BTreeSet::new();
        let mut runtime_executables = BTreeSet::new();
        let mut finished = false;
        let mut compiled_target = false;
        let mut documented_target = false;
        let mut artifact_messages = 0_usize;
        loop {
            if finished && mode.is_execution() {
                // Stock Cargo emits build-finished before starting runtime
                // programs. Their stdout is opaque: even a JSON-shaped record
                // or an unterminated/long line cannot add an artifact or change
                // compilation success. Still consume and bound the entire
                // verified stream without buffering an arbitrary runtime line.
                loop {
                    let available = reader.fill_buf()?;
                    if available.is_empty() {
                        break;
                    }
                    let count = available.len();
                    total = total
                        .checked_add(count as u64)
                        .filter(|total| *total <= MAX_CARGO_REPORT_BYTES)
                        .ok_or_else(|| invalid("Cargo artifact report exceeds its byte bound"))?;
                    reader.consume(count);
                }
                break;
            }
            line.clear();
            loop {
                let available = reader.fill_buf()?;
                if available.is_empty() {
                    break;
                }
                let newline = available.iter().position(|byte| *byte == b'\n');
                let count = newline.map_or(available.len(), |index| index + 1);
                total = total
                    .checked_add(count as u64)
                    .filter(|total| *total <= MAX_CARGO_REPORT_BYTES)
                    .ok_or_else(|| invalid("Cargo artifact report exceeds its byte bound"))?;
                if line.len() + count > MAX_CARGO_MESSAGE_BYTES {
                    return Err(invalid("Cargo artifact message exceeds its line bound"));
                }
                line.extend_from_slice(&available[..count]);
                reader.consume(count);
                if newline.is_some() {
                    break;
                }
            }
            if line.is_empty() {
                break;
            }
            if line.first() != Some(&b'{') {
                continue;
            }
            if line.last() != Some(&b'\n') {
                return Err(invalid("truncated Cargo JSON message"));
            }
            let value: Value = serde_json::from_slice(&line)
                .map_err(|_| invalid("malformed Cargo JSON message"))?;
            let reason = value.get("reason").and_then(Value::as_str);
            if finished && reason.is_some() {
                return Err(invalid("Cargo message follows build-finished"));
            }
            match reason {
                Some("build-finished") => {
                    if value["success"].as_bool() != Some(true) {
                        return Err(invalid("Cargo did not report a successful build"));
                    }
                    finished = true;
                }
                Some("compiler-artifact") => {
                    artifact_messages += 1;
                    if artifact_messages > MAX_TREE_FILES {
                        return Err(invalid("too many Cargo artifact records"));
                    }
                    let kinds = value["target"]["kind"]
                        .as_array()
                        .filter(|kinds| !kinds.is_empty() && kinds.len() <= 16)
                        .ok_or_else(|| invalid("Cargo artifact target kind is missing"))?;
                    if kinds.iter().any(|kind| kind.as_str().is_none()) {
                        return Err(invalid("invalid Cargo artifact target kind"));
                    }
                    let paths = value["filenames"]
                        .as_array()
                        .filter(|paths| !paths.is_empty() && paths.len() <= MAX_TREE_FILES)
                        .ok_or_else(|| invalid("Cargo artifact filenames are missing"))?;
                    let relative = |value: &Value| -> io::Result<String> {
                        value
                            .as_str()
                            .and_then(|path| path.strip_prefix(&prefix))
                            .map(str::to_owned)
                            .ok_or_else(|| {
                                invalid("Cargo artifact escapes the declared output root")
                            })
                    };
                    let paths = paths.iter().map(relative).collect::<io::Result<Vec<_>>>()?;
                    let names = validate_tree_names(paths.iter().map(String::as_str))?;
                    if !kinds.iter().any(|kind| kind == "custom-build") {
                        compiled_target = true;
                        if mode == CargoArtifactMode::Documentation
                            && !documented_target
                            && let Some(name) = value["target"]["name"].as_str()
                        {
                            // Cargo reports doc/<crate>/index.html, optionally under a
                            // target directory. A dependency artifact or an index left
                            // in the restored tree is not a current documentation output.
                            let crate_name = name.replace('-', "_");
                            documented_target = names.iter().any(|path| {
                                let mut parts = path.rsplit('/');
                                parts.next() == Some("index.html")
                                    && parts.next() == Some(crate_name.as_str())
                                    && parts.next() == Some("doc")
                                    && parts.count() <= 1
                            });
                        }
                    }
                    match value.get("executable") {
                        Some(Value::Null) => {}
                        Some(value) => {
                            let executable = relative(value)?;
                            if !names.contains(&executable) {
                                return Err(invalid("Cargo executable is not in its artifact set"));
                            }
                            if !kinds.iter().any(|kind| kind == "custom-build") {
                                runtime_executables.insert(executable.clone());
                            }
                            executables.insert(executable);
                        }
                        None => return Err(invalid("Cargo artifact executable field is missing")),
                    }
                    files.extend(names);
                    if files.len() > MAX_TREE_FILES {
                        return Err(invalid("Cargo artifact file count exceeds its bound"));
                    }
                }
                _ => {}
            }
        }
        if !finished || !compiled_target {
            return Err(invalid(
                "Cargo did not complete a real non-build-script target",
            ));
        }
        if mode == CargoArtifactMode::Documentation && !documented_target {
            return Err(invalid(
                "Cargo did not report a documented target's crate index",
            ));
        }
        if (mode == CargoArtifactMode::RunExecution && runtime_executables.len() != 1)
            || (mode == CargoArtifactMode::BenchExecution && runtime_executables.is_empty())
        {
            return Err(invalid(
                "Cargo did not report the selected runtime executable",
            ));
        }
        validate_tree_names(files.iter().map(String::as_str))?;
        Ok(Self { files, executables })
    }

    /// Dynamic minimum for the complete, quiescent tree capture.
    pub fn files(&self) -> impl Iterator<Item = &str> {
        self.files.iter().map(String::as_str)
    }

    /// Recheck reported artifacts against the complete verified manifest. Merely
    /// receiving Cargo JSON, a fingerprint file or build-finished is insufficient.
    pub fn validate_outputs<'a>(
        &self,
        files: impl IntoIterator<Item = (&'a str, bool)>,
    ) -> io::Result<()> {
        let mut observed = BTreeMap::new();
        for (name, executable) in files {
            if observed.len() >= MAX_TREE_FILES || observed.insert(name, executable).is_some() {
                return Err(invalid(
                    "duplicate or excessive Cargo output manifest entries",
                ));
            }
        }
        validate_tree_names(observed.keys().copied())?;
        if self
            .files
            .iter()
            .any(|name| !observed.contains_key(name.as_str()))
        {
            return Err(invalid(
                "Cargo-reported output is absent from the captured tree",
            ));
        }
        if self
            .executables
            .iter()
            .any(|name| observed.get(name.as_str()) != Some(&true))
        {
            return Err(invalid(
                "Cargo-reported executable lost its executable mode",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn record(kind: &str, files: &[&str], executable: Option<&str>) -> Value {
        json!({"reason":"compiler-artifact", "target":{"kind":[kind]},
            "filenames":files, "executable":executable})
    }

    fn stream(records: &[Value]) -> Vec<u8> {
        records
            .iter()
            .flat_map(|value| {
                let mut bytes = serde_json::to_vec(value).unwrap();
                bytes.push(b'\n');
                bytes
            })
            .collect()
    }

    fn private_request(command: &str, extra: &[&str]) -> Value {
        let mut args = vec![
            command,
            "--message-format=json",
            "--target-dir",
            OUTPUT_ROOT,
        ];
        args.extend_from_slice(extra);
        let no_run = extra
            .iter()
            .take_while(|argument| **argument != "--")
            .any(|argument| *argument == "--no-run");
        let contract = match command {
            "test" if !no_run => CARGO_PRIVATE_INCREMENTAL_TEST_ARTIFACTS_VERSION,
            "run" => CARGO_PRIVATE_INCREMENTAL_RUN_ARTIFACTS_VERSION,
            "bench" if !no_run => CARGO_PRIVATE_INCREMENTAL_BENCH_ARTIFACTS_VERSION,
            _ => CARGO_PRIVATE_INCREMENTAL_ARTIFACTS_VERSION,
        };
        json!({
            "program":if command == "clippy" { "/__rabs/toolchain/bin/cargo-clippy" } else { "/__rabs/toolchain/bin/cargo" },
            "args":args,
            "command_context":{"env":{"CARGO_INCREMENTAL":"1", "CARGO":"/__rabs/toolchain/bin/cargo", "RUSTC":"/__rabs/toolchain/bin/rustc"}},
            "artifacts":{"unit":"cargo", "tree":TREE_FILES_VERSION, "files":[],
                "cargo":contract},
        })
    }

    #[test]
    fn private_incremental_contract_derives_only_exact_cargo_roots() {
        for (arguments, profile) in [
            (vec![], "debug"),
            (vec!["--profile=dev"], "debug"),
            (vec!["--profile", "test"], "debug"),
            (vec!["--profile=bench"], "release"),
            (vec!["--profile", "release"], "release"),
            (vec!["--release"], "release"),
            (vec!["-r"], "release"),
            (vec!["--profile", "ci-fast"], "ci-fast"),
            (vec!["--profile", "incremental"], "incremental"),
        ] {
            let mut request = private_request("build", &arguments);
            let root = format!("{profile}/incremental");
            assert_eq!(
                private_incremental_roots(&request).unwrap(),
                Some(vec![root.clone()])
            );
            request["args"]
                .as_array_mut()
                .unwrap()
                .push(json!("--target=aarch64-unknown-linux-gnu"));
            let mut expected = vec![root.clone(), format!("aarch64-unknown-linux-gnu/{root}")];
            expected.sort();
            let roots = private_incremental_roots(&request).unwrap().unwrap();
            assert_eq!(roots, expected);
            assert!(is_private_incremental_file(
                &roots,
                &format!("{root}/crate/session/query-cache.bin")
            ));
            for public in [
                root.clone(),
                format!("{root}-data/file"),
                format!("{profile}/build/pkg/out/incremental/data"),
                "other/incremental/data".into(),
                "incremental/deps/libapp.rlib".into(),
            ] {
                assert!(!is_private_incremental_file(&roots, &public), "{public}");
            }
        }
    }

    #[test]
    fn private_incremental_contract_preserves_test_and_clippy_argument_boundaries() {
        let test = private_request(
            "test",
            &[
                "filter",
                "--",
                "--profile",
                "arbitrary-harness-value",
                "--target=host-tuple",
            ],
        );
        assert_eq!(
            requested(&test).unwrap(),
            Some(CargoArtifactMode::TestExecution)
        );
        assert_eq!(
            private_incremental_roots(&test).unwrap(),
            Some(vec!["debug/incremental".into()])
        );
        let compilation = private_request("test", &["--no-run", "--profile=ci"]);
        assert_eq!(
            requested(&compilation).unwrap(),
            Some(CargoArtifactMode::Compilation)
        );
        assert_eq!(
            private_incremental_roots(&compilation).unwrap(),
            Some(vec!["ci/incremental".into()])
        );
        let clippy = private_request("clippy", &["--release", "--", "-D", "clippy::all"]);
        assert_eq!(
            requested(&clippy).unwrap(),
            Some(CargoArtifactMode::Compilation)
        );
        assert_eq!(
            private_incremental_roots(&clippy).unwrap(),
            Some(vec!["release/incremental".into()])
        );
        // A value is consumed according to option arity; it cannot become a
        // second selector even when its spelling resembles an option.
        for option in ["--features", "--package", "--color", "--manifest-path"] {
            assert!(
                private_incremental_roots(&private_request("build", &[option, "--profile=ci"]))
                    .is_err()
            );
        }
    }

    #[test]
    fn private_incremental_multiple_targets_keep_host_and_each_target_state_private() {
        let targets = [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "x86_64-unknown-linux-musl",
            "aarch64-unknown-linux-musl",
        ];
        for (command, extra, profile) in [
            ("build", vec![], "debug"),
            ("check", vec!["--profile=ci"], "ci"),
            ("clippy", vec!["--release"], "release"),
            ("doc", vec!["--no-deps"], "debug"),
            ("test", vec!["--no-run"], "debug"),
            ("test", vec![], "debug"),
            ("bench", vec!["--no-run"], "release"),
            ("bench", vec![], "release"),
        ] {
            let mut arguments = extra;
            for target in targets {
                arguments.extend(["--target", target]);
            }
            arguments.push("--target=x86_64-unknown-linux-gnu");
            let mut request = private_request(command, &arguments);
            if command == "doc" {
                request["command_context"]["env"]["RUSTDOC"] =
                    json!("/__rabs/toolchain/bin/rustdoc");
            }
            let roots = private_incremental_roots(&request).unwrap().unwrap();
            let mut expected = vec![format!("{profile}/incremental")];
            expected.extend(
                targets
                    .iter()
                    .map(|target| format!("{target}/{profile}/incremental")),
            );
            expected.sort();
            assert_eq!(roots, expected, "{command}");
            for root in &roots {
                let private_file = format!("{root}/crate/session/query-cache.bin");
                assert!(is_private_incremental_file(&roots, &private_file));
                let mut required_private = request.clone();
                required_private["artifacts"]["files"] = json!([private_file]);
                assert!(requested(&required_private).is_err());
            }
            for target in targets {
                for public in [
                    format!("{target}/{profile}/deps/libapp.rlib"),
                    format!("{target}/{profile}/build/app/out/incremental/data"),
                    format!("{target}/{profile}/incremental-data/file"),
                    format!("{target}/doc/app/index.html"),
                ] {
                    assert!(!is_private_incremental_file(&roots, &public), "{public}");
                }
            }
        }
        assert!(
            private_incremental_roots(&private_request(
                "run",
                &[
                    "--target=x86_64-unknown-linux-gnu",
                    "--target=aarch64-unknown-linux-gnu",
                ],
            ))
            .is_err()
        );
    }

    #[test]
    fn private_run_and_bench_projection_follows_the_compilation_profile_only() {
        for (command, extra, mode, profile) in [
            (
                "run",
                vec!["--bin=app", "--", "--no-run", "--profile=release"],
                CargoArtifactMode::RunExecution,
                "debug",
            ),
            (
                "run",
                vec!["--profile=ci", "--example=demo", "--", "--target=outside"],
                CargoArtifactMode::RunExecution,
                "ci",
            ),
            (
                "bench",
                vec!["filtered_case", "--", "--no-run", "--profile=dev"],
                CargoArtifactMode::BenchExecution,
                "release",
            ),
            (
                "bench",
                vec!["--no-run", "--bench=measured"],
                CargoArtifactMode::Compilation,
                "release",
            ),
            (
                "bench",
                vec!["--profile=dev", "--bench=measured"],
                CargoArtifactMode::BenchExecution,
                "debug",
            ),
            (
                "bench",
                vec![
                    "--no-run",
                    "--profile=ci",
                    "--target=x86_64-unknown-linux-gnu",
                ],
                CargoArtifactMode::Compilation,
                "ci",
            ),
        ] {
            let request = private_request(command, &extra);
            assert_eq!(requested(&request).unwrap(), Some(mode), "{request}");
            let mut roots = vec![format!("{profile}/incremental")];
            if extra.contains(&"--target=x86_64-unknown-linux-gnu") {
                roots.push(format!("x86_64-unknown-linux-gnu/{profile}/incremental"));
            }
            roots.sort();
            assert_eq!(private_incremental_roots(&request).unwrap(), Some(roots));
        }
        for (command, extra) in [
            ("run", vec!["--no-run"]),
            ("run", vec!["program-argument-without-delimiter"]),
            ("bench", vec!["--release"]),
            ("bench", vec!["-r"]),
            ("bench", vec!["--no-run", "--", "runtime-argument"]),
        ] {
            assert!(requested(&private_request(command, &extra)).is_err());
        }
    }

    #[test]
    fn private_incremental_contract_refuses_ambiguous_layout_and_environment() {
        for arguments in [
            vec!["--profile=ci", "--profile=dev"],
            vec!["--profile=ci", "--release"],
            vec!["--release", "--profile=ci"],
            vec!["--release", "-r"],
            vec!["--target=host-tuple"],
            vec!["--target=custom.json"],
            vec!["--target=../target"],
            vec!["--profile=../ci"],
            vec!["--config", "build.target='elsewhere'"],
            vec!["-Zbuild-dir"],
            vec!["--build-dir", "/elsewhere"],
            vec!["--profile"],
        ] {
            assert!(
                private_incremental_roots(&private_request("build", &arguments)).is_err(),
                "{arguments:?}"
            );
        }
        for value in [
            Value::Null,
            json!(0),
            json!("0"),
            json!(true),
            json!("true"),
        ] {
            let mut request = private_request("build", &[]);
            request["command_context"]["env"]["CARGO_INCREMENTAL"] = value;
            assert!(requested(&request).is_err());
        }
        for name in [
            "CARGO_BUILD_TARGET",
            "CARGO_BUILD_PROFILE",
            "CARGO_BUILD_BUILD_DIR",
            "CARGO_TARGET_DIR",
            "CARGO_PROFILE_DEV_DIR_NAME",
            "CARGO_ENCODED_RUSTFLAGS",
            "RUSTFLAGS",
            "RUSTDOCFLAGS",
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
        ] {
            let mut request = private_request("build", &[]);
            request["command_context"]["env"][name] = json!("override");
            assert!(requested(&request).is_err(), "{name}");
        }
    }

    #[test]
    fn private_incremental_contract_cannot_hide_required_outputs_or_change_legacy_contracts() {
        let mut request = private_request("build", &[]);
        request["artifacts"]["files"] = json!(["debug/incremental/pkg/output"]);
        assert!(requested(&request).is_err());
        request["artifacts"]["files"] = json!(["debug/build/pkg/out/incremental/output"]);
        assert!(requested(&request).is_ok());
        request["artifacts"]["cargo"] = json!(CARGO_ARTIFACTS_VERSION);
        request["artifacts"]["files"] = json!(["debug/incremental/pkg/output"]);
        assert_eq!(
            requested(&request).unwrap(),
            Some(CargoArtifactMode::Compilation)
        );
        assert_eq!(private_incremental_roots(&request).unwrap(), None);
    }

    #[test]
    fn compilation_commands_require_the_exact_output_contract() {
        let base = json!({"program":"/__rabs/toolchain/bin/cargo",
            "args":["build", "--message-format=json", "--target-dir", OUTPUT_ROOT],
            "artifacts":{"unit":"cargo", "tree":TREE_FILES_VERSION,
                "files":[], "cargo":CARGO_ARTIFACTS_VERSION}});
        assert_eq!(
            requested(&base).unwrap(),
            Some(CargoArtifactMode::Compilation)
        );
        for command in ["check", "test", "bench"] {
            let mut request = base.clone();
            request["args"][0] = json!(command);
            if matches!(command, "test" | "bench") {
                assert!(requested(&request).is_err());
                request["args"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!("--no-run"));
            }
            assert_eq!(
                requested(&request).unwrap(),
                Some(CargoArtifactMode::Compilation)
            );
        }
        for extra in [
            "--message-format=human",
            "--target-dir=/tmp/out",
            "--",
            "--help",
            "--no-run",
        ] {
            let mut request = base.clone();
            request["args"].as_array_mut().unwrap().push(json!(extra));
            assert!(requested(&request).is_err(), "{extra}");
        }
        for version in [Value::Null, json!(true), json!("cargo-json-v2")] {
            let mut request = base.clone();
            request["artifacts"]["cargo"] = version;
            assert!(requested(&request).is_err());
        }
        let mut plain = base;
        plain["artifacts"].as_object_mut().unwrap().remove("cargo");
        assert_eq!(requested(&plain).unwrap(), None);
    }

    fn doc_request() -> Value {
        json!({"program":"/__rabs/toolchain/bin/cargo",
            "args":["doc", "--workspace", "--no-deps", "--document-private-items",
                "--message-format=json", "--target-dir", OUTPUT_ROOT],
            "command_context":{"env":{"RUSTDOC":"/__rabs/toolchain/bin/rustdoc",
                "RUSTC":"/__rabs/toolchain/bin/rustc", "CARGO_INCREMENTAL":"1"}},
            "artifacts":{"unit":"cargo", "tree":TREE_FILES_VERSION,
                "files":[], "cargo":CARGO_ARTIFACTS_VERSION}})
    }

    #[test]
    fn documentation_requires_captured_tools_and_the_complete_compilation_contract() {
        let request = doc_request();
        assert_eq!(
            requested(&request).unwrap(),
            Some(CargoArtifactMode::Documentation)
        );
        for field in ["RUSTDOC", "RUSTC"] {
            for value in [
                Value::Null,
                json!(true),
                json!("/host/tool"),
                json!("rustdoc"),
            ] {
                let mut invalid = request.clone();
                invalid["command_context"]["env"][field] = value;
                assert!(requested(&invalid).is_err(), "{field}");
            }
        }
        for field in [
            "RUSTDOCFLAGS",
            "CARGO_ENCODED_RUSTDOCFLAGS",
            "CARGO_BUILD_RUSTDOCFLAGS",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTDOCFLAGS",
        ] {
            let mut invalid = request.clone();
            invalid["command_context"]["env"][field] = json!("--output-format=json");
            assert!(requested(&invalid).is_err(), "{field}");
        }
        for contract in [
            CARGO_TEST_ARTIFACTS_VERSION,
            CARGO_RUN_ARTIFACTS_VERSION,
            CARGO_BENCH_ARTIFACTS_VERSION,
        ] {
            let mut invalid = request.clone();
            invalid["artifacts"]["cargo"] = json!(contract);
            assert!(requested(&invalid).is_err(), "{contract}");
        }
        let mut invalid = request.clone();
        invalid["program"] = json!("/__rabs/toolchain/bin/rustdoc");
        assert!(requested(&invalid).is_err());
        let mut invalid = request;
        invalid["artifacts"]["tree"] = Value::Null;
        assert!(requested(&invalid).is_err());
    }

    #[test]
    fn documentation_refuses_browser_alternate_formats_and_runtime_selection() {
        for option in [
            "--open",
            "--output-format=json",
            "--output-format=html",
            "--tests",
            "--test=unit",
            "--benches",
            "--bench=timing",
            "--all-targets",
            "--doc",
            "--no-run",
            "--no-fail-fast",
            "--config=build.rustdocflags=['--output-format=json']",
            "--unit-graph",
            "--document-private-items=true",
            "--no-deps=false",
            "--message-format=human",
            "--target-dir=/outside",
            "--help",
            "--",
        ] {
            let mut request = doc_request();
            request["args"].as_array_mut().unwrap().push(json!(option));
            assert!(requested(&request).is_err(), "{option}");
        }
    }

    #[test]
    fn documentation_private_projection_preserves_pages_and_rejects_profile_collision() {
        let mut request = doc_request();
        request["artifacts"]["cargo"] = json!(CARGO_PRIVATE_INCREMENTAL_ARTIFACTS_VERSION);
        request["args"]
            .as_array_mut()
            .unwrap()
            .push(json!("--target=x86_64-unknown-linux-gnu"));
        let roots = private_incremental_roots(&request).unwrap().unwrap();
        assert_eq!(
            roots,
            [
                "debug/incremental",
                "x86_64-unknown-linux-gnu/debug/incremental"
            ]
        );
        for name in [
            "doc/incremental/index.html",
            "doc/static.files/main.js",
            "x86_64-unknown-linux-gnu/doc/incremental/fn.item.html",
            "x86_64-unknown-linux-gnu/doc/src/incremental/lib.rs.html",
        ] {
            assert!(!is_private_incremental_file(&roots, name), "{name}");
        }
        for selector in [vec!["--profile=doc"], vec!["--profile", "doc"]] {
            let mut collision = request.clone();
            collision["args"]
                .as_array_mut()
                .unwrap()
                .extend(selector.into_iter().map(|value| json!(value)));
            assert!(private_incremental_roots(&collision).is_err());
            // Complete-tree delivery makes no private-state exclusion.
            collision["artifacts"]["cargo"] = json!(CARGO_ARTIFACTS_VERSION);
            assert_eq!(private_incremental_roots(&collision).unwrap(), None);
        }
    }

    #[test]
    fn documentation_report_indexes_are_a_minimum_for_full_tree_delivery() {
        for prefix in ["doc", "x86_64-unknown-linux-gnu/doc"] {
            let index = format!("{prefix}/app/index.html");
            let source = format!("{prefix}/src/app/lib.rs.html");
            let asset = format!("{prefix}/static.files/main.js");
            let item = format!("{prefix}/app/fn.private_item.html");
            let mut documented = record("lib", &[&format!("{OUTPUT_ROOT}/{index}")], None);
            documented["target"]["name"] = json!("app");
            let bytes = stream(&[
                documented,
                json!({"reason":"build-finished", "success":true}),
            ]);
            let report = CargoArtifactReport::read(
                bytes.as_slice(),
                OUTPUT_ROOT,
                CargoArtifactMode::Documentation,
            )
            .unwrap();
            assert_eq!(report.files().collect::<Vec<_>>(), [index.as_str()]);
            report
                .validate_outputs([
                    (index.as_str(), false),
                    (source.as_str(), false),
                    (asset.as_str(), false),
                    (item.as_str(), false),
                ])
                .unwrap();
            assert!(
                report
                    .validate_outputs([(asset.as_str(), false), (source.as_str(), false)])
                    .is_err(),
                "assets cannot substitute for the selected crate's index"
            );
        }
    }

    #[test]
    fn documentation_requires_a_matching_index_in_the_current_compiler_report() {
        let mut dependency = record(
            "lib",
            &[&format!("{OUTPUT_ROOT}/debug/deps/liba.rmeta")],
            None,
        );
        dependency["target"]["name"] = json!("a");
        let finished = json!({"reason":"build-finished", "success":true});
        for (kind, name, path) in [
            ("lib", "app", "doc/other/index.html"),
            ("bin", "app", "doc/app/module/index.html"),
            ("lib", "app", "debug/build/out/doc/app/index.html"),
            ("lib", "app", "doc/static.files/main.js"),
            ("custom-build", "app", "doc/app/index.html"),
        ] {
            let mut unrelated = record(kind, &[&format!("{OUTPUT_ROOT}/{path}")], None);
            unrelated["target"]["name"] = json!(name);
            let bytes = stream(&[dependency.clone(), unrelated, finished.clone()]);
            assert!(
                CargoArtifactReport::read(
                    bytes.as_slice(),
                    OUTPUT_ROOT,
                    CargoArtifactMode::Documentation,
                )
                .is_err(),
                "{path}"
            );
            // The metadata is a legitimate ordinary Cargo compilation result.
            assert!(
                CargoArtifactReport::read(
                    bytes.as_slice(),
                    OUTPUT_ROOT,
                    CargoArtifactMode::Compilation
                )
                .is_ok()
            );
        }
        let mut binary = record(
            "bin",
            &[&format!("{OUTPUT_ROOT}/doc/my_app/index.html")],
            None,
        );
        binary["target"]["name"] = json!("my-app");
        let bytes = stream(&[dependency, binary, finished]);
        assert!(
            CargoArtifactReport::read(
                bytes.as_slice(),
                OUTPUT_ROOT,
                CargoArtifactMode::Documentation
            )
            .is_ok()
        );
    }

    fn clippy_request() -> Value {
        json!({"program":"/__rabs/toolchain/bin/cargo-clippy",
            "args":["clippy", "--workspace", "--all-targets", "--message-format=json",
                "--target-dir", OUTPUT_ROOT],
            "command_context":{"env":{"CARGO":"/__rabs/toolchain/bin/cargo",
                "RUSTC":"/__rabs/toolchain/bin/rustc"}},
            "artifacts":{"unit":"cargo", "tree":TREE_FILES_VERSION,
                "files":[], "cargo":CARGO_ARTIFACTS_VERSION}})
    }

    #[test]
    fn clippy_requires_captured_tools_and_preserves_compilation_report_semantics() {
        for lints in [
            vec![],
            vec!["-D", "warnings"],
            vec![
                "--warn=clippy::pedantic",
                "-Aclippy::module-name-repetitions",
            ],
            vec![
                "--allow",
                "dead_code",
                "-Funsafe-code",
                "--force-warn",
                "unused",
            ],
            vec!["--cap-lints=warn"],
        ] {
            let mut request = clippy_request();
            request["args"]
                .as_array_mut()
                .unwrap()
                .extend(std::iter::once("--").chain(lints).map(|arg| json!(arg)));
            assert_eq!(
                requested(&request).unwrap(),
                Some(CargoArtifactMode::Compilation)
            );
            request["artifacts"]["cargo"] = json!(CARGO_TEST_ARTIFACTS_VERSION);
            assert!(requested(&request).is_err());
        }
        for (field, value) in [("CARGO", "/usr/bin/cargo"), ("RUSTC", "rustc")] {
            let mut request = clippy_request();
            request["command_context"]["env"][field] = json!(value);
            assert!(requested(&request).is_err());
        }
        let mut request = clippy_request();
        request["program"] = json!("/__rabs/toolchain/bin/cargo");
        assert!(
            requested(&request).is_err(),
            "Cargo's external-command search is not a captured Clippy identity"
        );
        request["program"] = json!("/__rabs/toolchain/bin/cargo-clippy");
        request["args"][0] = json!("build");
        assert!(requested(&request).is_err());
    }

    #[test]
    fn clippy_lint_tail_cannot_replace_inputs_outputs_or_request_source_mutation() {
        for lints in [
            vec!["-D"],
            vec!["-D", "--emit=link"],
            vec!["-D", "warnings__CLIPPY_HACKERY__--print"],
            vec!["--warn=clippy:all"],
            vec!["--warn=clippy::all\n--print=sysroot"],
            vec!["--cap-lints=unknown"],
            vec!["--fix"],
            vec!["--emit=metadata"],
            vec!["--sysroot=/outside"],
            vec!["--out-dir=/outside"],
            vec!["--extern=other=/outside"],
            vec!["--cfg=hidden_mode"],
            vec!["-Copt-level=3"],
            vec!["-Zthreads=4"],
            vec!["@response"],
            vec!["--message-format=json", "--target-dir", OUTPUT_ROOT],
        ] {
            let mut request = clippy_request();
            request["args"].as_array_mut().unwrap().extend(
                std::iter::once("--")
                    .chain(lints.iter().copied())
                    .map(|arg| json!(arg)),
            );
            assert!(
                requested(&request).is_err(),
                "unmodeled Clippy tail: {lints:?}"
            );
        }
        for option in [
            "--fix",
            "--allow-dirty",
            "--allow-staged",
            "--allow-no-vcs",
            "--explain",
            "--no-run",
        ] {
            let mut request = clippy_request();
            request["args"].as_array_mut().unwrap().push(json!(option));
            assert!(
                requested(&request).is_err(),
                "unmodeled Clippy option: {option}"
            );
        }
        let mut request = clippy_request();
        request["args"] = json!([
            "clippy",
            "--",
            "--message-format=json",
            "--target-dir",
            OUTPUT_ROOT
        ]);
        assert!(
            requested(&request).is_err(),
            "lint arguments cannot supply Cargo controls"
        );
        assert!(validate_clippy_lints(&vec!["-Awarnings"; 129]).is_err());
        let long = format!("-A{}", "a".repeat(257));
        assert!(validate_clippy_lints(&[&long]).is_err());
        let ordinary = format!("-A{}", "a".repeat(256));
        assert!(validate_clippy_lints(&vec![ordinary.as_str(); 128]).is_err());
    }

    #[test]
    fn test_execution_requires_its_own_contract_and_keeps_harness_options_opaque() {
        let base = json!({"program":"/__rabs/toolchain/bin/cargo",
            "args":["test", "--workspace", "--message-format=json", "--target-dir", OUTPUT_ROOT],
            "artifacts":{"unit":"cargo", "tree":TREE_FILES_VERSION,
                "files":[], "cargo":CARGO_TEST_ARTIFACTS_VERSION}});
        assert_eq!(
            requested(&base).unwrap(),
            Some(CargoArtifactMode::TestExecution)
        );
        for command in ["build", "check", "run"] {
            let mut request = base.clone();
            request["args"][0] = json!(command);
            assert!(requested(&request).is_err());
        }
        let mut compilation = base.clone();
        compilation["args"]
            .as_array_mut()
            .unwrap()
            .push(json!("--no-run"));
        assert!(requested(&compilation).is_err());
        compilation["artifacts"]["cargo"] = json!(CARGO_ARTIFACTS_VERSION);
        assert_eq!(
            requested(&compilation).unwrap(),
            Some(CargoArtifactMode::Compilation)
        );
        let mut harness = base.clone();
        harness["args"].as_array_mut().unwrap().extend(
            [
                "--",
                "--nocapture",
                "--no-run",
                "--help",
                "--target-dir",
                "/elsewhere",
                "--message-format=json",
            ]
            .map(|arg| json!(arg)),
        );
        assert_eq!(
            requested(&harness).unwrap(),
            Some(CargoArtifactMode::TestExecution)
        );
        harness["artifacts"]["cargo"] = json!(CARGO_ARTIFACTS_VERSION);
        assert!(requested(&harness).is_err());
        let mut late_options = base;
        late_options["args"] = json!([
            "test",
            "--",
            "--message-format=json",
            "--target-dir",
            OUTPUT_ROOT
        ]);
        assert!(
            requested(&late_options).is_err(),
            "test arguments cannot supply Cargo controls"
        );
    }

    #[test]
    fn run_and_bench_require_their_own_contracts_and_leave_runtime_argv_opaque() {
        for (command, contract, mode) in [
            (
                "run",
                CARGO_RUN_ARTIFACTS_VERSION,
                CargoArtifactMode::RunExecution,
            ),
            (
                "bench",
                CARGO_BENCH_ARTIFACTS_VERSION,
                CargoArtifactMode::BenchExecution,
            ),
        ] {
            let base = json!({"program":"/__rabs/toolchain/bin/cargo",
                "args":[command, "--message-format=json", "--target-dir", OUTPUT_ROOT],
                "artifacts":{"unit":"cargo", "tree":TREE_FILES_VERSION,
                    "files":[], "cargo":contract}});
            assert_eq!(requested(&base).unwrap(), Some(mode));
            for mismatched in [
                CARGO_ARTIFACTS_VERSION,
                CARGO_TEST_ARTIFACTS_VERSION,
                if command == "run" {
                    CARGO_BENCH_ARTIFACTS_VERSION
                } else {
                    CARGO_RUN_ARTIFACTS_VERSION
                },
            ] {
                let mut request = base.clone();
                request["artifacts"]["cargo"] = json!(mismatched);
                assert!(requested(&request).is_err());
            }
            let mut runtime = base.clone();
            runtime["args"].as_array_mut().unwrap().extend(
                [
                    "--",
                    "--no-run",
                    "--help",
                    "--target-dir=/elsewhere",
                    "--message-format=human",
                    "--release",
                ]
                .map(|argument| json!(argument)),
            );
            assert_eq!(requested(&runtime).unwrap(), Some(mode));
            let mut no_run = base.clone();
            no_run["args"]
                .as_array_mut()
                .unwrap()
                .push(json!("--no-run"));
            assert!(requested(&no_run).is_err());
            no_run["artifacts"]["cargo"] = json!(CARGO_ARTIFACTS_VERSION);
            assert_eq!(requested(&no_run).is_ok(), command == "bench");
            let mut late_controls = base;
            late_controls["args"] = json!([
                command,
                "--",
                "--message-format=json",
                "--target-dir",
                OUTPUT_ROOT
            ]);
            assert!(requested(&late_controls).is_err());
        }
    }

    #[test]
    fn runtime_stdout_cannot_change_the_completed_cargo_artifact_report() {
        let prefix = stream(&[
            record(
                "test",
                &["/out/deps/integration-123"],
                Some("/out/deps/integration-123"),
            ),
            json!({"reason":"build-finished", "success":true}),
        ]);
        for tail in [
            b"test result: ok. 1 passed\n".as_slice(),
            b"{not a Cargo message}\n".as_slice(),
            b"{\"reason\":\"build-finished\",\"success\":false}\n".as_slice(),
            b"{\"reason\":\"compiler-artifact\",\"filenames\":[\"/outside/fake\"]}\n".as_slice(),
            b"\xff\x00unterminated test stdout".as_slice(),
        ] {
            for mode in [
                CargoArtifactMode::TestExecution,
                CargoArtifactMode::RunExecution,
                CargoArtifactMode::BenchExecution,
            ] {
                let report =
                    CargoArtifactReport::read(prefix.as_slice().chain(tail), "/out", mode).unwrap();
                assert_eq!(report.files().collect::<Vec<_>>(), ["deps/integration-123"]);
                report
                    .validate_outputs([("deps/integration-123", true)])
                    .unwrap();
            }
        }
        assert!(
            CargoArtifactReport::read(
                prefix
                    .as_slice()
                    .chain(b"{not a Cargo message}\n".as_slice()),
                "/out",
                CargoArtifactMode::Compilation,
            )
            .is_err(),
            "compilation-only messages must retain strict framing"
        );
        for records in [
            vec![record("test", &["/out/deps/integration-123"], None)],
            vec![
                record("test", &["/out/deps/integration-123"], None),
                json!({"reason":"build-finished", "success":false}),
            ],
            vec![
                json!({"reason":"build-finished", "success":true}),
                record("test", &["/out/deps/integration-123"], None),
            ],
        ] {
            assert!(
                CargoArtifactReport::read(
                    stream(&records).as_slice(),
                    "/out",
                    CargoArtifactMode::TestExecution,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn test_stdout_has_a_total_byte_bound_without_a_json_line_limit() {
        let prefix = stream(&[
            record("test", &["/out/deps/test-123"], Some("/out/deps/test-123")),
            json!({"reason":"build-finished", "success":true}),
        ]);
        let budget = MAX_CARGO_REPORT_BYTES - prefix.len() as u64;
        assert!(
            CargoArtifactReport::read(
                prefix.as_slice().chain(io::repeat(b'x').take(budget)),
                "/out",
                CargoArtifactMode::TestExecution,
            )
            .is_ok()
        );
        assert!(
            CargoArtifactReport::read(
                prefix.as_slice().chain(io::repeat(b'x').take(budget + 1)),
                "/out",
                CargoArtifactMode::TestExecution,
            )
            .is_err()
        );
    }

    #[test]
    fn run_and_bench_require_real_runtime_executable_outputs() {
        let no_program = stream(&[
            record(
                "custom-build",
                &["/out/build/helper"],
                Some("/out/build/helper"),
            ),
            record("lib", &["/out/deps/libdep.rlib"], None),
            json!({"reason":"build-finished", "success":true}),
        ]);
        for mode in [
            CargoArtifactMode::RunExecution,
            CargoArtifactMode::BenchExecution,
        ] {
            assert!(CargoArtifactReport::read(no_program.as_slice(), "/out", mode).is_err());
        }
        let two_programs = stream(&[
            record("bin", &["/out/app"], Some("/out/app")),
            record(
                "bench",
                &["/out/deps/measured-123"],
                Some("/out/deps/measured-123"),
            ),
            json!({"reason":"build-finished", "success":true}),
        ]);
        assert!(
            CargoArtifactReport::read(
                two_programs.as_slice(),
                "/out",
                CargoArtifactMode::RunExecution
            )
            .is_err()
        );
        let report = CargoArtifactReport::read(
            two_programs.as_slice(),
            "/out",
            CargoArtifactMode::BenchExecution,
        )
        .unwrap();
        assert!(
            report
                .validate_outputs([("app", true), ("deps/measured-123", false)])
                .is_err()
        );
        report
            .validate_outputs([("app", true), ("deps/measured-123", true)])
            .unwrap();
    }

    #[test]
    fn metadata_libraries_tests_and_build_script_artifacts_are_retained() {
        let bytes = stream(&[
            record(
                "custom-build",
                &["/out/build/helper"],
                Some("/out/build/helper"),
            ),
            record(
                "lib",
                &["/out/deps/libdep.rmeta", "/out/deps/libdep.rlib"],
                None,
            ),
            record(
                "test",
                &["/out/deps/integration-123"],
                Some("/out/deps/integration-123"),
            ),
            json!({"reason":"build-finished", "success":true}),
        ]);
        let report =
            CargoArtifactReport::read(bytes.as_slice(), "/out", CargoArtifactMode::Compilation)
                .unwrap();
        assert_eq!(report.files().count(), 4);
        report
            .validate_outputs([
                ("build/helper", true),
                ("deps/libdep.rmeta", false),
                ("deps/libdep.rlib", false),
                ("deps/integration-123", true),
                (".fingerprint/extra", false),
            ])
            .unwrap();
        assert!(
            report
                .validate_outputs([(".fingerprint/extra", false)])
                .is_err()
        );
        assert!(
            report
                .validate_outputs(report.files().map(|name| (name, false)))
                .is_err()
        );
    }

    #[test]
    fn missing_failed_truncated_or_late_completion_never_becomes_success() {
        let artifact = record("lib", &["/out/deps/libapp.rmeta"], None);
        for records in [
            vec![],
            vec![artifact.clone()],
            vec![
                artifact.clone(),
                json!({"reason":"build-finished", "success":false}),
            ],
            vec![
                json!({"reason":"build-finished", "success":true}),
                artifact.clone(),
            ],
            vec![
                record("custom-build", &["/out/build/helper"], None),
                json!({"reason":"build-finished", "success":true}),
            ],
        ] {
            assert!(
                CargoArtifactReport::read(
                    stream(&records).as_slice(),
                    "/out",
                    CargoArtifactMode::Compilation,
                )
                .is_err()
            );
        }
        let mut bytes = stream(&[artifact, json!({"reason":"build-finished", "success":true})]);
        bytes.pop();
        assert!(
            CargoArtifactReport::read(bytes.as_slice(), "/out", CargoArtifactMode::Compilation,)
                .is_err()
        );
    }

    #[test]
    fn traversal_aliases_and_external_executables_are_refused() {
        for paths in [
            vec!["/outside/app"],
            vec!["/out/../app"],
            vec!["/out//app"],
            vec!["/out/a", "/out/A"],
            vec!["/out/a", "/out/a/b"],
            vec!["/out/a", "/out/a"],
        ] {
            let bytes = stream(&[
                record("bin", &paths, None),
                json!({"reason":"build-finished", "success":true}),
            ]);
            assert!(
                CargoArtifactReport::read(
                    bytes.as_slice(), "/out", CargoArtifactMode::Compilation,
                ).is_err(),
                "{paths:?}"
            );
        }
        let bytes = stream(&[
            record("bin", &["/out/app"], Some("/out/other")),
            json!({"reason":"build-finished", "success":true}),
        ]);
        assert!(
            CargoArtifactReport::read(bytes.as_slice(), "/out", CargoArtifactMode::Compilation,)
                .is_err()
        );
    }

    #[test]
    fn unrelated_macro_stdout_is_retained_but_message_allocations_are_bounded() {
        let mut bytes = b"macro output \xff\n".to_vec();
        bytes.extend(stream(&[
            record("lib", &["/out/deps/libapp.rmeta"], None),
            json!({"reason":"build-finished", "success":true}),
        ]));
        assert!(
            CargoArtifactReport::read(bytes.as_slice(), "/out", CargoArtifactMode::Compilation,)
                .is_ok()
        );
        let huge = vec![b'a'; MAX_CARGO_MESSAGE_BYTES + 1];
        assert!(
            CargoArtifactReport::read(huge.as_slice(), "/out", CargoArtifactMode::Compilation,)
                .is_err()
        );
        assert!(
            CargoArtifactReport::read(
                b"{bad json}\n".as_slice(),
                "/out",
                CargoArtifactMode::Compilation,
            )
            .is_err()
        );
    }
}
