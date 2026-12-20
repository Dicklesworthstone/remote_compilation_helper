//! Receiver for the worker's files-v1/ranges-v1 delivery protocols.
//!
//! This is byte delivery, not action-cache admission or publication. A worker's
//! identity and result are claims until the authenticated ATP path supplies its
//! own proof. Plaintext operator transport is deliberately restricted to loopback.
//! Nothing is installed into a Cargo target directory. A new private directory
//! receives all bytes; delivery.json is finalized only after complete verification
//! and filesystem sync. ACK loss after that frontier must never trigger execution
//! again. Failed directories are retained, never repaired in place or deleted.
//! Explicit resume may copy local prefixes, but verifies the complete new files.

mod byte_cache;
mod metadata_prefetch;
mod ranges;
mod reuse;
mod sealed_result;
pub use byte_cache::{
    ArtifactByteCache, ArtifactCachePeer, DEFAULT_ARTIFACT_CACHE_BYTES,
    DEFAULT_ARTIFACT_CACHE_ENTRIES, MAX_ARTIFACT_CACHE_BYTES, MAX_ARTIFACT_CACHE_ENTRIES,
};
use ranges::download;
pub use reuse::{ResumePeer, ResumeSource};
pub use sealed_result::SealedResult;

use rabs_sandbox::artifact_tree::{
    MAX_TREE_ENTRIES, MAX_TREE_FILES, MAX_TREE_MANIFEST_BYTES, TREE_FILES_VERSION,
    validate_tree_names,
};
use rabs_sandbox::cargo_artifacts::{self, CargoArtifactReport};
use rabs_sandbox::dependency_context::{
    CANONICAL_DEPENDENCY_CONTEXT_VERSION, CANONICAL_NATIVE_METADATA_CAPABILITY,
    CANONICAL_NATIVE_MODIFIERS_CAPABILITY, CANONICAL_NATIVE_ROOTS_CAPABILITY,
    CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION, CANONICAL_WORKSPACE_CONTEXT_VERSION,
    DEPENDENCY_CONTEXT_VERSION, DependencyExecutionHost, DependencyExecutionMode,
};
use rabs_sandbox::process_context::{
    COMMAND_CONTEXT_VERSION, CommandContext, MAX_COMMAND_ENV_ENTRIES,
};
use rabs_sandbox::toolchain_dataset::{TOOLCHAIN_DATASET_VERSION, ToolchainIdentity};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

/// Shared wire bounds; these match the worker contract, not its Rust layouts.
pub const CHUNK_BYTES: usize = 65_536;
/// Aggregate receiver disk budget for artifacts AND both diagnostic streams.
pub const MAX_DELIVERY_BYTES: u64 = 1024 * 1024 * 1024;
/// Maximum UTF-8 JSON frame before parsing or allocating its decoded payload.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
/// Local canonical intent carries the complete source declaration, which the
/// edge/coordinator protocol transfers in bounded pages. This is never a worker
/// frame allowance: retain one frame for command fields and at most 4096 source
/// rows, each with a 1024-byte path (at most doubled by JSON escaping) and fixed
/// metadata. SourceManifest independently enforces the file/path/data limits.
pub(crate) const MAX_LOCAL_CANONICAL_REQUEST_BYTES: usize =
    MAX_FRAME_BYTES + rabs_sandbox::source_transfer::MAX_SOURCE_FILES * (2 * 1024 + 160);

/// Local operator intent, never inferred from a peer response or a failed run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryMode {
    /// Admit one new execution. Authenticated archives require durable result
    /// retention. Other executions select it when advertised.
    Execute,
    /// Retrieve a previously sealed result. No execution dispatch is permitted.
    Resume,
}

impl DeliveryMode {
    pub(crate) fn frame(self, request: &Value) -> Value {
        match self {
            Self::Execute => request.clone(),
            Self::Resume => {
                json!({"kind":"result-resume", "request_id":request["request_id"], "request":request})
            }
        }
    }
}

/// A dependency profile changes the worker's filesystem authority. Select it
/// only from this exact request and an explicit worker advertisement, before
/// disk creation, authentication grants or input upload. Recovery retrieves a
/// sealed result and must not require the restarted worker to execute it again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NegotiatedDependencyContext {
    pub(crate) version: &'static str,
    pub(crate) mode: DependencyExecutionMode,
}

pub(crate) fn negotiated_dependency_context(
    hello: &Value,
    request: &Value,
    mode: DeliveryMode,
) -> io::Result<Option<NegotiatedDependencyContext>> {
    if mode == DeliveryMode::Resume {
        return Ok(None);
    }
    let Some(context) = request.get("dependency_context") else {
        return Ok(None);
    };
    let version = match context.get("version").and_then(Value::as_str) {
        Some(DEPENDENCY_CONTEXT_VERSION) => DEPENDENCY_CONTEXT_VERSION,
        Some(CANONICAL_DEPENDENCY_CONTEXT_VERSION) => CANONICAL_DEPENDENCY_CONTEXT_VERSION,
        Some(CANONICAL_WORKSPACE_CONTEXT_VERSION) => CANONICAL_WORKSPACE_CONTEXT_VERSION,
        Some(CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION) => {
            CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION
        }
        _ => return Err(invalid("unsupported dependency execution context")),
    };
    require(
        hello["dependency_contexts"]
            .as_array()
            .is_some_and(|versions| versions.iter().any(|offered| offered == version)),
        "worker lacks the required dependency execution context",
    )?;
    let selected = match context.get("execution_mode").and_then(Value::as_str) {
        Some("metadata") => DependencyExecutionMode::Metadata,
        Some("rlib") => DependencyExecutionMode::Rlib,
        Some("closed-metadata") => DependencyExecutionMode::ClosedMetadata,
        _ => return Err(invalid("unsupported dependency execution mode")),
    };
    require(
        (selected == DependencyExecutionMode::ClosedMetadata)
            == (version == CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION),
        "closed metadata requires its exact workspace context and mode",
    )?;
    require(
        hello["dependency_execution_modes"]
            .as_array()
            .is_some_and(|modes| modes.iter().any(|mode| mode == selected.as_str())),
        "worker lacks the required measured dependency execution mode",
    )?;
    if let Some(roots) = context.get("native_roots") {
        let roots = roots
            .as_array()
            .ok_or_else(|| invalid("native roots must be an array"))?;
        if !roots.is_empty() {
            require(
                version != DEPENDENCY_CONTEXT_VERSION,
                "propagated native roots require canonical execution",
            )?;
            require(
                hello["dependency_native_inputs"]
                    .as_array()
                    .is_some_and(|profiles| {
                        profiles
                            .iter()
                            .any(|profile| profile == CANONICAL_NATIVE_ROOTS_CAPABILITY)
                    }),
                "worker lacks the required canonical propagated native roots capability",
            )?;
        }
    }
    if version != DEPENDENCY_CONTEXT_VERSION
        && let Some(arguments) = request.get("args")
    {
        let mut argv = vec![
            request["program"]
                .as_str()
                .ok_or_else(|| invalid("dependency execution program must be a string"))?
                .to_owned(),
        ];
        for argument in arguments
            .as_array()
            .ok_or_else(|| invalid("dependency execution args must be an array"))?
        {
            argv.push(
                argument
                    .as_str()
                    .ok_or_else(|| invalid("dependency execution args must be strings"))?
                    .to_owned(),
            );
        }
        let invocation = rabs_key::invocation::parse(&argv, None)
            .map_err(|error| invalid(&format!("dependency execution invocation: {error:?}")))?;
        if matches!(
            selected,
            DependencyExecutionMode::Metadata | DependencyExecutionMode::ClosedMetadata
        ) && (!invocation.native_libs.is_empty()
            || invocation
                .lib_search
                .iter()
                .any(|search| search.starts_with("native=")))
        {
            // Use the same argv parser as planning and worker validation.
            // Neither metadata execution capability implies this newer input
            // class; fail before source/toolchain upload or execution ownership.
            require(
                hello["dependency_native_inputs"]
                    .as_array()
                    .is_some_and(|profiles| {
                        profiles
                            .iter()
                            .any(|profile| profile == CANONICAL_NATIVE_METADATA_CAPABILITY)
                    }),
                "worker lacks the required canonical static native metadata capability",
            )?;
        }
        if rabs_key::live_dependency::remote::requires_generated_native_archive_modifiers(
            &invocation,
        ) {
            // Native modifiers change archive selection and bundling. Older
            // workers accept bare static libraries but do not model these
            // spellings. Require the extension in every canonical mode before
            // upload or admission; the selected worker still validates the
            // complete modifier grammar and retained archive closure.
            require(
                supports(
                    hello,
                    "dependency_native_inputs",
                    CANONICAL_NATIVE_MODIFIERS_CAPABILITY,
                ),
                "worker lacks the required canonical static native modifiers capability",
            )?;
        }
    }
    Ok(Some(NegotiatedDependencyContext {
        version,
        mode: selected,
    }))
}

fn supports(hello: &Value, field: &str, version: &str) -> bool {
    hello
        .get(field)
        .and_then(Value::as_array)
        .is_some_and(|items| items.iter().any(|item| item.as_str() == Some(version)))
}

fn delivery_capabilities(hello: &Value, require_canonical: bool) -> io::Result<()> {
    require(
        (!require_canonical || hello.get("canonical").and_then(Value::as_bool) == Some(true))
            && number(hello, "slots")? > 0
            && number(hello, "boot_generation")? > 0
            && supports(hello, "recovery_protocols", "request-journal-v1")
            && supports(hello, "output_transfers", "ranges-v1"),
        "worker lacks required delivery/recovery capabilities",
    )?;
    let incarnation = text(hello, "incarnation")?;
    require(
        is_hex(incarnation, 32) && incarnation.bytes().any(|byte| byte != b'0'),
        "invalid worker incarnation",
    )
}

/// Check an execution's required protocols against one immutable worker hello.
/// Placement may supply the request's capability-bearing fields before it owns
/// a request id, captured source or artifact unit. This grants no admission and
/// does not replace full request, transport or durable high-water validation.
pub(crate) fn validate_worker_execution_capabilities(
    hello: &Value,
    request: &Value,
) -> io::Result<Option<NegotiatedDependencyContext>> {
    let context = negotiated_dependency_context(hello, request, DeliveryMode::Execute)?;
    delivery_capabilities(
        hello,
        context.is_none_or(|selected| selected.mode.requires_canonical_namespace()),
    )?;
    if let Some(slots) = rabs_sandbox::cargo_artifacts::nextest::fresh_execution_slots(request)? {
        require(
            supports(
                hello,
                "nextest_admission_versions",
                rabs_sandbox::cargo_artifacts::nextest::RUNTIME_ADMISSION_VERSION,
            ),
            "worker lacks nextest-runtime-admission-v1 execution accounting",
        )?;
        require(
            u64::from(slots) <= number(hello, "slots")?,
            "nextest build or test execution slots exceed worker capacity",
        )?;
    }
    if let Some(execution) = rabs_sandbox::cargo_artifacts::test_threads::requested(request)? {
        require(
            supports(
                hello,
                "cargo_test_admission_versions",
                rabs_sandbox::cargo_artifacts::test_threads::RUNTIME_ADMISSION_VERSION,
            ),
            "worker lacks cargo-test-runtime-admission-v1 execution accounting",
        )?;
        let slots = u32::try_from(number(hello, "slots")?)
            .map_err(|_| invalid("worker slot capacity exceeds its supported bound"))?;
        execution.execution_slots(slots)?;
    }
    if context.is_some() {
        let host = request
            .get("dependency_execution_host")
            .and_then(Value::as_str)
            .and_then(DependencyExecutionHost::parse)
            .ok_or_else(|| {
                invalid("dependency execution requires a supported compiler host capability")
            })?;
        require(
            supports(hello, "dependency_execution_hosts", host.as_str()),
            "worker cannot execute the required compiler host ISA",
        )?;
    } else {
        require(
            request.get("dependency_execution_host").is_none(),
            "compiler host capability requires a dependency execution context",
        )?;
    }
    // Presence selects the protocol requirement; only the later request and
    // upload owners validate the complete payload and its execution authority.
    if request.get("command_context").is_some() {
        require(
            supports(hello, "command_contexts", COMMAND_CONTEXT_VERSION),
            "worker lacks required env-cwd-v1 command context capability",
        )?;
    }
    if request.get("captured_stdin").is_some() {
        require(
            supports(
                hello,
                "captured_stdin_versions",
                rabs_sandbox::captured_stdin::CAPTURED_STDIN_VERSION,
            ),
            "worker lacks required source-file-stdin-v1 execution input capability",
        )?;
    }
    if request.get("toolchain_identity").is_some() {
        require(
            supports(hello, "toolchain_datasets", TOOLCHAIN_DATASET_VERSION),
            "worker lacks required toolchain-dataset-v1 execution binding",
        )?;
    }
    if toolchain_transfer(request)? {
        require(
            supports(
                hello,
                "toolchain_transfers",
                rabs_sandbox::toolchain_transfer::TOOLCHAIN_TRANSFER_VERSION,
            ),
            "worker lacks required toolchain-tree-v1 transfer capability",
        )?;
    }
    if request.get("artifacts").is_some() {
        require(
            supports(hello, "artifact_transfers", "files-v1"),
            "worker lacks files-v1",
        )?;
    }
    Ok(context)
}

pub(super) const RESULT_RETENTION: &str = "durable-result-v1";

pub(super) fn supports_result_retention(hello: &Value) -> bool {
    supports(hello, "result_retentions", RESULT_RETENTION)
}

/// Evidence supplied by a trusted transport adapter AFTER session admission.
/// Never deserialize this from a worker's JSON: labels and claimed peer IDs are
/// not transport proof. Authentication does not authorize cache publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerAuthentication {
    pub spki_sha256: [u8; 32],
    pub session_id: u64,
    pub identity_generation: u32,
}

/// Ordered, bounded message transport. Implementations must enforce a deadline
/// on the entire exchange, not restart the deadline for every received byte.
pub trait WorkerPeer {
    fn send(&mut self, frame: &Value) -> io::Result<()>;
    fn receive(&mut self) -> io::Result<Value>;

    /// Send a record already encoded for transfer accounting. The default
    /// deliberately calls this adapter's normal send path: an optimization
    /// must never bypass its admission, ownership or cancellation checks.
    fn send_encoded(&mut self, frame: EncodedWorkerFrame<'_>) -> io::Result<()> {
        self.send(frame.value())
    }

    /// Complete transport-specific admission before the first execution write.
    /// The default is the explicitly unauthenticated loopback protocol. Secure
    /// transports must verify the hello against their authenticated peer and
    /// complete the challenge before sending the selected session grant.
    fn negotiate(&mut self, _hello: &Value, grant: &Value) -> io::Result<()> {
        self.send(grant)
    }

    /// Only the trusted adapter may supply authenticated provenance. A worker
    /// cannot upgrade the receipt by adding fields to its hello or result.
    fn authentication(&self) -> Option<WorkerAuthentication> {
        None
    }

    /// Explicit LOCAL byte hints, never supplied by worker JSON. These are
    /// accepted only for result resume and still require complete-file hashing.
    fn resume_source(&self) -> Option<&ResumeSource> {
        None
    }

    /// Optional local byte reuse after the current authenticated result and
    /// diagnostics pass validation. This never supplies an execution result.
    fn artifact_byte_cache(&self) -> Option<&ArtifactByteCache> {
        None
    }

    /// The trusted transport's original absolute result-transfer deadline.
    /// A peer without this bound cannot create live continuation evidence.
    fn transfer_deadline(&self) -> Option<Instant> {
        None
    }

    /// A still-owned execution's already observed sealed result. Only the
    /// bounded live continuation path supplies this; ordinary operator resume
    /// remains result delivery without live execution authority.
    fn live_continuation(&self) -> Option<&SealedResult> {
        None
    }

    /// Honor absolute transfer deadlines and operator cancellation during local
    /// work too. Cache copies must not bypass a transport's send/receive checks.
    fn checkpoint(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// One immutable message and the exact JSON record encoded from it.
///
/// Private fields prevent pairing validated semantics with different wire
/// bytes. Holding the borrow also prevents changing the Value after encoding.
/// This is byte preparation only; every send still requires the transport's
/// ordinary authentication, phase, deadline and cancellation checks.
pub struct EncodedWorkerFrame<'a> {
    value: &'a Value,
    bytes: Vec<u8>,
}

impl<'a> EncodedWorkerFrame<'a> {
    pub fn new(value: &'a Value) -> io::Result<Self> {
        let mut bytes = serde_json::to_vec(value)?;
        bytes.push(b'\n');
        Ok(Self { value, bytes })
    }

    pub fn value(&self) -> &'a Value {
        self.value
    }

    /// Exact byte charge, including JSON escaping and the record delimiter.
    pub fn encoded_len(&self) -> usize {
        self.bytes.len()
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// Verified local delivery, even when its final ACK response was lost.
#[derive(Debug)]
pub struct Delivery {
    pub directory: PathBuf,
    pub receipt: Value,
    pub acknowledgments_confirmed: bool,
    pub acknowledgment_error: Option<String>,
    /// The failed ACK exchange ended at a known transport I/O boundary. Local
    /// verification, protocol refusals and cancellation never set this hint.
    pub acknowledgment_interrupted: bool,
}

impl Delivery {
    /// Status output deliberately carries no cache-hit or publication claim.
    pub fn to_json(&self) -> Value {
        json!({"kind":"worker-delivery", "directory":self.directory,
            "receipt":self.receipt, "acknowledgments_confirmed":self.acknowledgments_confirmed,
            "acknowledgment_error":self.acknowledgment_error,
            "acknowledgment_interrupted":self.acknowledgment_interrupted, "reexecute":false})
    }
}

/// Once sending execution begins, even a partial write is an uncertain run.
#[derive(Debug)]
pub struct DeliveryFailure {
    pub directory: PathBuf,
    pub execution_may_have_run: bool,
    /// A transient socket I/O failure, not an inference from diagnostic text or
    /// from the error kind of a mixed filesystem/protocol operation.
    pub transport_interrupted: bool,
    pub detail: String,
    /// Authenticated successful terminal metadata observed before transfer
    /// failed. This is not verified output or permission to reexecute. Only a
    /// typed transport interruption with the original live owner may use it to
    /// request the exact same sealed result before its original deadline.
    pub sealed_result: Option<Box<SealedResult>>,
}

#[derive(Debug)]
struct InterruptedTransport(io::Error);

impl std::fmt::Display for InterruptedTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for InterruptedTransport {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Preserve provenance immediately around a worker socket read/write or its
/// deadline. Do not call this on combined protocol, filesystem or cancellation
/// results: equal `ErrorKind`s from those operations are not network evidence.
pub fn worker_transport_error(error: io::Error) -> io::Error {
    if transport_interrupted(&error) {
        return error;
    }
    if matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::TimedOut
            | io::ErrorKind::WriteZero
    ) {
        io::Error::new(error.kind(), InterruptedTransport(error))
    } else {
        error
    }
}

/// Inspect the typed evidence attached by the actual transport adapter.
#[must_use]
pub fn transport_interrupted(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|source| source.is::<InterruptedTransport>())
}

impl std::fmt::Display for DeliveryFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} (execution_may_have_run={}; directory={})",
            self.detail,
            self.execution_may_have_run,
            self.directory.display()
        )
    }
}
impl std::error::Error for DeliveryFailure {}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn require(condition: bool, message: &str) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(invalid(message))
    }
}
fn number(value: &Value, field: &str) -> io::Result<u64> {
    value
        .get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid(field))
}
fn text<'a>(value: &'a Value, field: &str) -> io::Result<&'a str> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(field))
}
fn is_hex(value: &str, digits: usize) -> bool {
    value.len() == digits
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn digest(value: &Value, field: &str) -> io::Result<String> {
    let value = text(value, field)?;
    require(is_hex(value, 64), "non-canonical SHA-256")?;
    Ok(value.to_owned())
}
fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 1024
        && !name.contains(['\\', ':'])
        && !name.chars().any(char::is_control)
        && name.split('/').count() <= 32
        && name
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

#[derive(Debug, Clone)]
struct Declaration {
    unit: String,
    names: BTreeSet<String>,
    tree: bool,
    private_incremental: Option<Vec<String>>,
}

fn declaration(request: &Value) -> io::Result<Option<Declaration>> {
    let Some(value) = request.get("artifacts") else {
        return Ok(None);
    };
    let tree = match value.get("tree") {
        None => false,
        Some(value) if value.as_str() == Some(TREE_FILES_VERSION) => true,
        Some(_) => return Err(invalid("unsupported artifact tree declaration")),
    };
    let cargo = cargo_artifacts::requested(request)?;
    let private_incremental = cargo_artifacts::private_incremental_roots(request)?;
    require(
        value
            .as_object()
            .is_some_and(|v| v.len() == 2 + usize::from(tree) + usize::from(cargo.is_some())),
        "invalid artifact declaration",
    )?;
    let unit = text(value, "unit")?;
    require(
        !unit.is_empty()
            && unit.len() <= 64
            && unit != "."
            && unit != ".."
            && unit
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "unsafe unit",
    )?;
    let files = value
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("artifact files"))?;
    require(
        (cargo.is_some() || !files.is_empty()) && files.len() <= 128,
        "artifact count",
    )?;
    let mut names = BTreeSet::new();
    for file in files {
        let name = file.as_str().ok_or_else(|| invalid("artifact name"))?;
        require(
            safe_name(name) && names.insert(name.to_owned()),
            "unsafe or duplicate artifact name",
        )?;
    }
    for name in &names {
        let mut parent = Path::new(name).parent();
        while let Some(path) = parent {
            if let Some(path) = path.to_str() {
                require(!names.contains(path), "file is also an artifact directory")?;
            }
            parent = path.parent();
        }
    }
    if tree && !names.is_empty() {
        validate_tree_names(names.iter().map(String::as_str))?;
    }
    Ok(Some(Declaration {
        unit: unit.to_owned(),
        names,
        tree,
        private_incremental,
    }))
}

/// Decode only the JSON transport shape here. The same sandbox type used by
/// the worker owns cwd, environment, reserved-name and byte-limit policy.
/// Keep the original request untouched: sorting or dropping empty values here
/// would change the durable execution/recovery fingerprint.
fn command_context(request: &Value) -> io::Result<Option<CommandContext>> {
    let Some(value) = request.get("command_context") else {
        return Ok(None);
    };
    let object = value
        .as_object()
        .filter(|object| object.len() == 3)
        .ok_or_else(|| invalid("command_context requires exactly version, cwd and env"))?;
    require(
        object.get("version").and_then(Value::as_str) == Some(COMMAND_CONTEXT_VERSION),
        "unsupported command_context version",
    )?;
    let cwd = text(value, "cwd")?;
    let env = object
        .get("env")
        .and_then(Value::as_object)
        .filter(|env| env.len() <= MAX_COMMAND_ENV_ENTRIES)
        .ok_or_else(|| invalid("command_context env must be a bounded string map"))?;
    let entries = env
        .iter()
        .map(|(name, value)| {
            value
                .as_str()
                .map(|value| (name.clone(), value.to_owned()))
                .ok_or_else(|| invalid("command_context env values must be strings"))
        })
        .collect::<io::Result<Vec<_>>>()?;
    CommandContext::new(cwd, entries)
        .map(Some)
        .map_err(|error| invalid(&error.to_string()))
}

/// Validate before listening, reserving disk, or sending execution. Unknown
/// top-level extensions remain in the exact request sent and fingerprinted.
pub fn validate_request(request: &Value) -> io::Result<()> {
    validate_request_fields(request)?;
    require(
        serde_json::to_vec(request)?.len() <= MAX_FRAME_BYTES,
        "request frame too large",
    )
}

/// Validate private canonical-driver intent without treating its complete
/// source manifest as one worker frame. Only this closed local shape may use
/// the larger metadata budget; actual worker dispatch still calls
/// [`validate_request`] and retains its original frame limit.
pub(crate) fn validate_local_canonical_request(request: &Value) -> io::Result<()> {
    let allowed = [
        "kind",
        "request_id",
        "program",
        "args",
        "command_context",
        "source_manifest",
        "toolchain_transfer",
        "toolchain_identity",
        "cargo_home",
    ];
    let fields = request
        .as_object()
        .filter(|fields| fields.keys().all(|field| allowed.contains(&field.as_str())))
        .ok_or_else(|| invalid("local canonical request contains unsupported fields"))?;
    require(
        serde_json::to_vec(request)?.len() <= MAX_LOCAL_CANONICAL_REQUEST_BYTES,
        "local canonical request exceeds its source metadata bound",
    )?;
    let command: std::collections::BTreeMap<_, _> = fields
        .iter()
        .filter(|(name, _)| name.as_str() != "source_manifest")
        .collect();
    require(
        serde_json::to_vec(&command)?.len() <= MAX_FRAME_BYTES,
        "local canonical command exceeds its frame bound",
    )?;
    validate_request_fields(request)?;
    require(
        number(request, "request_id")? != 0
            && toolchain_transfer(request)?
            && request.get("command_context").is_some(),
        "local canonical request requires explicit command and source/compiler custody",
    )
}

fn validate_request_fields(request: &Value) -> io::Result<()> {
    require(
        request.get("kind").and_then(Value::as_str) == Some("canonical-exec"),
        "expected canonical-exec",
    )?;
    number(request, "request_id")?;
    require(
        request.get("toolchain_source").is_none(),
        "toolchain_source is local preparation input, not an execution field",
    )?;
    let toolchain = toolchain_identity(request)?;
    let transferred_toolchain = toolchain_transfer(request)?;
    let fields: &[&str] = if transferred_toolchain {
        require(
            toolchain.is_some(),
            "toolchain transfer requires a complete identity",
        )?;
        require(
            request.get("toolchain_backing").is_none(),
            "toolchain transfer cannot fall back to a worker path",
        )?;
        require(
            request.get("source_manifest").is_some(),
            "toolchain transfer requires a prepared source manifest",
        )?;
        &["program"]
    } else {
        &["program", "toolchain_backing"]
    };
    for field in fields {
        let value = text(request, field)?;
        require(
            !value.is_empty() && !value.contains('\0'),
            "invalid execution string",
        )?;
    }
    // The worker owns the backing directory for a transferred projection.
    // Validate its canonical manifest here, including the mutually exclusive
    // workspace_backing rule. Recovery validates identity without source bytes.
    let source_manifest = super::source_manifest::request_manifest(request)?;
    if source_manifest.is_none() {
        let backing = text(request, "workspace_backing")?;
        require(
            !backing.is_empty() && !backing.contains('\0'),
            "invalid workspace backing",
        )?;
    }
    rabs_sandbox::captured_stdin::validate_request(request, source_manifest.as_ref())?;
    if let Some(args) = request.get("args") {
        require(
            args.as_array().is_some_and(|args| {
                args.iter()
                    .all(|arg| arg.as_str().is_some_and(|arg| !arg.contains('\0')))
            }),
            "invalid argv",
        )?;
    }
    if request.get("jobserver_grant").is_some() {
        number(request, "jobserver_grant")?;
    }
    if request.get("timeout_ms").is_some() {
        require(number(request, "timeout_ms")? > 0, "zero execution budget")?;
    }
    command_context(request)?;
    declaration(request)?;
    Ok(())
}

/// A transferred compiler is selected explicitly and never by a worker hint.
/// Recovery retains this selection in request identity without needing bytes.
pub fn toolchain_transfer(request: &Value) -> io::Result<bool> {
    match request.get("toolchain_transfer") {
        None => Ok(false),
        Some(value) if value == rabs_sandbox::toolchain_transfer::TOOLCHAIN_TRANSFER_VERSION => {
            Ok(true)
        }
        Some(_) => Err(invalid("unsupported toolchain transfer selection")),
    }
}

/// Parse the exact expected dataset before any worker admission or source upload.
/// An absent identity permits unpinned execution; malformed identity is an error.
pub fn toolchain_identity(request: &Value) -> io::Result<Option<ToolchainIdentity>> {
    let Some(value) = request.get("toolchain_identity") else {
        return Ok(None);
    };
    require(
        value.as_object().is_some_and(|fields| fields.len() == 4),
        "toolchain_identity requires exactly version, sha256, files and bytes",
    )?;
    require(
        text(value, "version")? == TOOLCHAIN_DATASET_VERSION,
        "unsupported toolchain_identity version",
    )?;
    let digest = text(value, "sha256")?;
    require(
        is_hex(digest, 64),
        "toolchain_identity sha256 must be lowercase SHA-256",
    )?;
    let mut sha256 = [0u8; 32];
    for (index, byte) in sha256.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digest[index * 2..index * 2 + 2], 16)
            .map_err(|_| invalid("invalid toolchain_identity sha256"))?;
    }
    Ok(Some(ToolchainIdentity {
        sha256,
        files: number(value, "files")?,
        bytes: number(value, "bytes")?,
    }))
}

pub(super) fn toolchain_identity_value(identity: &ToolchainIdentity) -> Value {
    json!({"version":TOOLCHAIN_DATASET_VERSION,
        "sha256":identity.sha256.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
        "files":identity.files,"bytes":identity.bytes})
}

#[derive(Clone)]
struct Item {
    name: String,
    len: u64,
    sha256: String,
    executable: bool,
}
struct Manifest {
    files: Vec<Item>,
    sha256: String,
    total: u64,
}
fn field(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}
fn manifest(value: &Value, expected: &Declaration) -> io::Result<Manifest> {
    require(
        text(value, "unit")? == expected.unit,
        "artifact unit mismatch",
    )?;
    require(
        serde_json::to_vec(value)?.len() <= MAX_TREE_MANIFEST_BYTES,
        "artifact manifest exceeds its byte bound",
    )?;
    let rows = value
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("manifest files"))?;
    let names = if expected.tree {
        require(
            !rows.is_empty() && rows.len() <= MAX_TREE_FILES,
            "artifact tree file count",
        )?;
        let paths = rows
            .iter()
            .map(|row| text(row, "name"))
            .collect::<io::Result<Vec<_>>>()?;
        let names = validate_tree_names(paths)?;
        require(
            expected.names.is_subset(&names),
            "missing required tree artifact",
        )?;
        names
    } else {
        require(rows.len() == expected.names.len(), "artifact set mismatch")?;
        expected.names.clone()
    };
    if let Some(roots) = &expected.private_incremental {
        require(
            names
                .iter()
                .all(|name| !cargo_artifacts::is_private_incremental_file(roots, name)),
            "worker offered private incremental state as a Cargo artifact",
        )?;
    }
    let mut files = Vec::new();
    let mut total = 0_u64;
    let mut hasher = Sha256::new();
    field(&mut hasher, b"rabs.worker-artifact-manifest.v1");
    field(&mut hasher, expected.unit.as_bytes());
    hasher.update((rows.len() as u64).to_be_bytes());
    for (row, expected_name) in rows.iter().zip(&names) {
        require(
            text(row, "name")? == expected_name,
            "artifact names missing, extra or unsorted",
        )?;
        let len = number(row, "bytes")?;
        total = total
            .checked_add(len)
            .ok_or_else(|| invalid("artifact length overflow"))?;
        require(total <= MAX_DELIVERY_BYTES, "artifact budget exceeded")?;
        let executable = row
            .get("executable")
            .and_then(Value::as_bool)
            .ok_or_else(|| invalid("artifact mode"))?;
        let sha256 = digest(row, "sha256")?;
        field(&mut hasher, expected_name.as_bytes());
        hasher.update([u8::from(executable)]);
        hasher.update(len.to_be_bytes());
        field(&mut hasher, sha256.as_bytes());
        files.push(Item {
            name: expected_name.clone(),
            len,
            sha256,
            executable,
        });
    }
    let sha256: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    require(
        number(value, "total_bytes")? == total && digest(value, "manifest_sha256")? == sha256,
        "artifact manifest identity mismatch",
    )?;
    Ok(Manifest {
        files,
        sha256,
        total,
    })
}

/// The single manifest admission rule used by live delivery, local recovery
/// and CAS archive/restore. Exact declarations require equality. Tree requests
/// require a bounded, safe, canonical full set containing every required name.
/// Manifest identity validates descriptors; each consumer must still verify bytes.
pub(crate) fn verified_artifact_names(
    request: &Value,
    value: &Value,
) -> io::Result<BTreeSet<String>> {
    let expected = declaration(request)?.ok_or_else(|| invalid("missing artifact declaration"))?;
    Ok(manifest(value, &expected)?
        .files
        .into_iter()
        .map(|file| file.name)
        .collect())
}

/// Check Cargo's independently delivered stdout against the verified complete
/// artifact manifest before accepting live delivery or restoring a retained one.
/// A build-finished record alone never substitutes for actual compiler outputs.
pub(crate) fn verify_cargo_artifacts(
    request: &Value,
    artifacts: &Value,
    stdout: impl std::io::Read,
) -> io::Result<()> {
    let Some(mode) = cargo_artifacts::requested(request)? else {
        return Ok(());
    };
    verified_artifact_names(request, artifacts)?;
    if mode.is_nextest() {
        // Every delivered file still passes the ordinary complete-manifest,
        // chunk digest, mode and destination-custody checks. Runner output has
        // no Cargo artifact authority, even if it looks like Cargo JSON.
        return Ok(());
    }
    let report = CargoArtifactReport::read(stdout, "/__rabs/out/cargo", mode)?;
    if let Some(roots) = cargo_artifacts::private_incremental_roots(request)? {
        require(
            report
                .files()
                .all(|name| !cargo_artifacts::is_private_incremental_file(&roots, name)),
            "Cargo reported an output inside private incremental state",
        )?;
    }
    let files = artifacts["files"]
        .as_array()
        .ok_or_else(|| invalid("Cargo artifact manifest"))?
        .iter()
        .map(|row| {
            Ok((
                text(row, "name")?,
                row["executable"]
                    .as_bool()
                    .ok_or_else(|| invalid("Cargo artifact executable mode"))?,
            ))
        })
        .collect::<io::Result<Vec<_>>>()?;
    report.validate_outputs(files)
}

/// Create each implied directory exactly once in a new, caller-owned output
/// root. Never use create_dir_all to silently merge case/normalization aliases
/// on the receiving filesystem. The complete path set is validated beforehand.
pub(crate) fn create_artifact_directories<'a>(
    root: &Path,
    names: impl IntoIterator<Item = &'a str>,
) -> io::Result<()> {
    let mut directories = BTreeSet::new();
    let mut files = 0_usize;
    for name in names {
        require(safe_name(name), "unsafe output path")?;
        files += 1;
        for parent in Path::new(name).ancestors().skip(1) {
            if !parent.as_os_str().is_empty() {
                directories.insert(parent.to_path_buf());
            }
        }
        require(
            files + directories.len() <= MAX_TREE_ENTRIES,
            "artifact tree entry count",
        )?;
    }
    // Lexical path order puts parents before their descendants.
    for directory in directories {
        create_directory(&root.join(directory))?;
    }
    Ok(())
}

const MAX_HEARTBEAT_BURST: usize = 64;
const HEARTBEAT_WINDOW: Duration = Duration::from_secs(1);

fn receive(peer: &mut impl WorkerPeer, worker: &str) -> io::Result<Value> {
    receive_with_clock(peer, worker, Instant::now)
}

/// Bound telemetry RATE, not the lifetime of a legitimate compiler operation.
/// The transport owns the absolute execution/transfer/ACK deadline and checks
/// it on every receive, including buffered frames. This window never changes
/// that deadline. The clock seam lets tests exercise long waits without sleeps.
fn receive_with_clock(
    peer: &mut impl WorkerPeer,
    worker: &str,
    mut now: impl FnMut() -> Instant,
) -> io::Result<Value> {
    let mut window_start = now();
    let mut heartbeats = 0;
    loop {
        let value = peer.receive()?;
        if value.get("kind").and_then(Value::as_str) != Some("heartbeat") {
            return Ok(value);
        }
        require(text(&value, "worker_id")? == worker, "foreign heartbeat")?;
        let observed = now();
        if observed.saturating_duration_since(window_start) >= HEARTBEAT_WINDOW {
            window_start = observed;
            heartbeats = 0;
        }
        require(
            heartbeats < MAX_HEARTBEAT_BURST,
            "too much telemetry in one heartbeat window",
        )?;
        heartbeats += 1;
    }
}
fn create_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    // Retain this original inode for optional artifact-byte cache seeding after
    // verification; no pathname reopen or hardlink may substitute its contents.
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}
fn create_directory(path: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}
fn sync_tree_directories(root: &Path) -> io::Result<()> {
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            sync_tree_directories(&entry.path())?;
        }
    }
    File::open(root)?.sync_all()
}

fn acknowledge(
    peer: &mut impl WorkerPeer,
    worker: &str,
    frame: Value,
    expected_kind: &str,
) -> io::Result<()> {
    peer.send(&frame)?;
    let reply = receive(peer, worker)?;
    require(
        text(&reply, "kind")? == expected_kind
            && reply.get("request_id") == frame.get("request_id")
            && reply
                .get("already_released")
                .and_then(Value::as_bool)
                .is_some(),
        "acknowledgment mismatch",
    )
}

/// Execute ONCE and receive verified files into a new private directory. Only a
/// complete durable local receipt permits release ACKs. No error path resubmits
/// execution. Existing destinations are never touched, including empty ones.
///
/// Failed staging directories have no valid delivery.json and are not usable
/// builds. Local storage must support file/directory fsync. This routine blocks;
/// use it on an operator thread, not the daemon's asynchronous control reactor.
pub fn receive_execution(
    peer: &mut impl WorkerPeer,
    request: &Value,
    expected_worker: &str,
    destination: &Path,
) -> Result<Delivery, DeliveryFailure> {
    receive_operation(
        peer,
        request,
        expected_worker,
        destination,
        DeliveryMode::Execute,
    )
}

/// Receive one explicitly selected operation through the same byte verifier.
/// Resume sends only result-resume, never canonical-exec or a fallback request.
/// Its destination must be NEW. ResumePeer may supply untrusted local prefixes;
/// complete hashes from the current retained result still verify every byte.
/// The original command may already have run even if resume fails before
/// contacting a worker, so uncertainty remains true in that mode.
pub fn receive_operation(
    peer: &mut impl WorkerPeer,
    request: &Value,
    expected_worker: &str,
    destination: &Path,
    mode: DeliveryMode,
) -> Result<Delivery, DeliveryFailure> {
    let mut execution_may_have_run = mode == DeliveryMode::Resume;
    let mut sealed_result = None;
    let continuation = peer.live_continuation().cloned();
    let outcome = (|| -> io::Result<Delivery> {
        validate_request(request)?;
        if let Some(continuation) = &continuation {
            require(
                mode == DeliveryMode::Resume,
                "live result continuation cannot dispatch execution",
            )?;
            continuation.verify_request(request)?;
        }
        if let Some(source) = peer.resume_source() {
            require(
                mode == DeliveryMode::Resume,
                "local prefixes require explicit result resume",
            )?;
            source.validate_destination(destination)?;
        }
        let dispatch = mode.frame(request);
        require(
            serde_json::to_vec(&dispatch)?.len() <= MAX_FRAME_BYTES,
            "operation frame too large",
        )?;
        require(!expected_worker.is_empty(), "empty expected worker")?;
        require(
            destination.is_absolute()
                && destination
                    .components()
                    .all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
            "destination must be absolute without traversal",
        )?;
        let expected = declaration(request)?;
        let id = number(request, "request_id")?;
        let hello = peer.receive()?;
        require(
            text(&hello, "kind")? == "worker-hello"
                && text(&hello, "worker_id")? == expected_worker,
            "unexpected worker (claimed identity is not authentication)",
        )?;
        // Placement uses these same checks as an advisory filter. Recheck the
        // actual hello before disk creation, authentication grants or upload.
        // Recovery retrieves a sealed result without requiring new execution.
        let dependency_context = match mode {
            DeliveryMode::Execute => validate_worker_execution_capabilities(&hello, request)?,
            DeliveryMode::Resume => {
                delivery_capabilities(&hello, false)?;
                None
            }
        };
        let incarnation = text(&hello, "incarnation")?;
        if mode == DeliveryMode::Resume {
            require(
                hello.get("request_high_water").and_then(Value::as_u64) == Some(id),
                "resume does not name the worker's retained admission",
            )?;
        } else {
            match hello.get("request_high_water") {
                Some(Value::Null) => {}
                Some(value) => require(
                    value.as_u64().is_some_and(|last| id > last),
                    "request is already admitted or retired; reconcile instead of reexecuting",
                )?,
                None => return Err(invalid("missing durable request high-water")),
            }
        }
        let retention = supports_result_retention(&hello);
        require(
            mode != DeliveryMode::Resume || retention,
            "worker lacks durable result recovery",
        )?;
        if expected.is_some() {
            require(
                supports(&hello, "artifact_transfers", "files-v1"),
                "worker lacks files-v1",
            )?;
        }
        let prefetch_name = if mode == DeliveryMode::Execute
            && supports(
                &hello,
                "metadata_prefetches",
                rabs_protocol::metadata_prefetch::VERSION,
            ) {
            expected
                .as_ref()
                .filter(|declaration| !declaration.tree)
                .and_then(|declaration| {
                    rabs_protocol::metadata_prefetch::candidate(
                        declaration.names.iter().map(String::as_str),
                    )
                    .map(str::to_owned)
                })
        } else {
            None
        };
        let mut prefetched = metadata_prefetch::MetadataPrefetch::new(id, prefetch_name);
        // Atomic create, never exists-then-truncate. Everything written below is
        // in this caller-owned private tree; no peer controls a host root.
        create_directory(destination)?;
        create_directory(&destination.join("diagnostics"))?;
        create_directory(&destination.join("artifacts"))?;
        let mut ack = json!({"kind":"session-ok","output_transfer":"ranges-v1","recovery_protocol":"request-journal-v1"});
        if let Some(selected) = dependency_context {
            ack["dependency_context"] = json!(selected.version);
            ack["dependency_execution_mode"] = json!(selected.mode.as_str());
        }
        if expected.is_some() {
            ack["artifact_transfer"] = json!("files-v1");
        }
        if prefetched.selected() {
            ack["metadata_prefetch"] = json!(rabs_protocol::metadata_prefetch::VERSION);
        }
        if retention {
            ack["result_retention"] = json!(RESULT_RETENTION);
        }
        peer.negotiate(&hello, &ack)?;
        let authentication = peer.authentication();
        if let Some(continuation) = &continuation {
            continuation.verify_peer(
                &hello,
                authentication.ok_or_else(|| {
                    invalid("live result continuation requires authenticated delivery")
                })?,
            )?;
        }
        require(
            mode != DeliveryMode::Execute
                || !toolchain_transfer(request)?
                || authentication.is_some(),
            "transferred toolchains require authenticated execution admission",
        )?;
        execution_may_have_run = true; // before even a partially successful write
        peer.send(&dispatch)?;
        let result = loop {
            let frame = receive(peer, expected_worker)?;
            if frame.get("kind").and_then(Value::as_str) != Some("metadata-prefetch") {
                break frame;
            }
            peer.checkpoint()?;
            prefetched.accept(&frame)?;
        };
        require(
            text(&result, "kind")? == "exec-result" && number(&result, "request_id")? == id,
            "execution refused or returned an unexpected identity; do not resubmit",
        )?;
        if mode == DeliveryMode::Resume {
            require(
                result.get("resumed").and_then(Value::as_bool) == Some(true),
                "worker did not return an explicitly resumed result",
            )?;
        } else {
            require(
                result
                    .get("resumed")
                    .is_none_or(|value| value.as_bool() == Some(false)),
                "new execution unexpectedly returned a resumed result",
            )?;
        }
        let retained_digest = if retention {
            require(
                text(&result, "result_retention")? == RESULT_RETENTION,
                "worker did not seal negotiated result",
            )?;
            Some(digest(&result, "retained_result_sha256")?)
        } else {
            None
        };
        require(
            result.get("executed").and_then(Value::as_bool) == Some(true)
                && number(&result, "residual_group_members")? == 0,
            "execution incomplete or descendants unresolved",
        )?;
        let exit_code = result
            .get("exit_code")
            .and_then(Value::as_i64)
            .filter(|code| (0..=255).contains(code))
            .ok_or_else(|| invalid("invalid exit code"))?;
        let stop = result
            .get("stop_reason")
            .ok_or_else(|| invalid("missing stop reason"))?;
        require(
            stop.is_null()
                || matches!(
                    stop.as_str(),
                    Some("cancelled" | "deadline-exceeded" | "session-lost" | "lease-expired")
                ),
            "unknown interruption",
        )?;
        require(
            stop.is_null() || exit_code != 0,
            "interrupted success contradiction",
        )?;
        require(
            text(&result, "output_transfer")? == "ranges-v1"
                && result.get("output_ack_required").and_then(Value::as_bool) == Some(true),
            "missing complete diagnostics",
        )?;
        let stdout = Item {
            name: "stdout".into(),
            len: number(&result, "stdout_bytes")?,
            sha256: digest(&result, "stdout_sha256")?,
            executable: false,
        };
        let stderr = Item {
            name: "stderr".into(),
            len: number(&result, "stderr_bytes")?,
            sha256: digest(&result, "stderr_sha256")?,
            executable: false,
        };
        let mut total = stdout
            .len
            .checked_add(stderr.len)
            .ok_or_else(|| invalid("diagnostic length overflow"))?;
        let artifacts = if exit_code == 0 && stop.is_null() && expected.is_some() {
            require(
                text(&result, "artifact_transfer")? == "files-v1"
                    && result.get("artifact_ack_required").and_then(Value::as_bool) == Some(true),
                "missing requested artifacts",
            )?;
            Some(manifest(
                &result["artifact_manifest"],
                expected
                    .as_ref()
                    .ok_or_else(|| invalid("missing declaration"))?,
            )?)
        } else {
            require(
                result.get("artifact_ack_required").and_then(Value::as_bool) == Some(false)
                    && result.get("artifact_manifest").is_some_and(Value::is_null),
                "unexpected or failed-execution artifacts",
            )?;
            None
        };
        if let Some(manifest) = &artifacts {
            total = total
                .checked_add(manifest.total)
                .ok_or_else(|| invalid("delivery length overflow"))?;
        }
        require(
            total <= MAX_DELIVERY_BYTES,
            "aggregate delivery budget exceeded",
        )?;
        if let Some(continuation) = &continuation {
            // Check the complete sealed-result identity before requesting any
            // range, creating output bytes or acknowledging remote custody.
            continuation.verify_result(&result)?;
        } else if mode == DeliveryMode::Execute && retention {
            sealed_result = SealedResult::observe(
                request,
                expected_worker,
                &hello,
                authentication,
                &result,
                total,
                peer.transfer_deadline(),
            )?
            .map(Box::new);
        }
        download(
            peer,
            expected_worker,
            id,
            &stdout,
            None,
            &destination.join("diagnostics/stdout"),
        )?;
        download(
            peer,
            expected_worker,
            id,
            &stderr,
            None,
            &destination.join("diagnostics/stderr"),
        )?;
        if artifacts.is_some() {
            verify_cargo_artifacts(
                request,
                &result["artifact_manifest"],
                File::open(destination.join("diagnostics/stdout"))?,
            )?;
        }
        if let Some(manifest) = &artifacts {
            create_artifact_directories(
                &destination.join("artifacts"),
                manifest.files.iter().map(|file| file.name.as_str()),
            )?;
            ranges::download_artifacts(
                peer,
                expected_worker,
                id,
                manifest,
                &destination.join("artifacts"),
                prefetched.complete(),
            )?;
        }
        sync_tree_directories(destination)?;
        // Sync parent ancestry too: a power loss must not erase a newly linked
        // delivery directory after the worker has discarded its only copies.
        for parent in destination.ancestors().skip(1) {
            File::open(parent)?.sync_all()?;
        }
        let mut receipt = json!({"version":1,"kind":"verified-worker-delivery","request_id":id,
            "worker_id":expected_worker,"boot_generation":hello["boot_generation"],"incarnation":incarnation,
            "request_sha256":hash(&serde_json::to_vec(request)?),"exit_code":exit_code,"stop_reason":stop,
            "stdout_bytes":stdout.len,"stdout_sha256":stdout.sha256,
            "stderr_bytes":stderr.len,"stderr_sha256":stderr.sha256,
            "artifact_manifest":result["artifact_manifest"],"total_bytes":total,
            "transport_authenticated":authentication.is_some(),
            "worker_spki_sha256":authentication.map(|proof| proof.spki_sha256.iter()
                .map(|byte| format!("{byte:02x}")).collect::<String>()),
            "authenticated_session_id":authentication.map(|proof| proof.session_id),
            "identity_generation":authentication.map(|proof| proof.identity_generation),
            "publication_authorized":false,"reexecute":false});
        if let Some(digest) = retained_digest {
            receipt["result_retention"] = json!(RESULT_RETENTION);
            receipt["retained_result_sha256"] = json!(digest);
        }
        if mode == DeliveryMode::Resume {
            // The authenticated hello identifies this DELIVERY session, not the
            // process incarnation that executed before the worker restarted.
            receipt["resumed"] = json!(true);
            receipt["worker_identity_scope"] = json!("delivery-session");
            receipt["execution_boot_generation"] = Value::Null;
        }
        let receipt_bytes = serde_json::to_vec_pretty(&receipt)?;
        require(
            receipt_bytes.len() <= MAX_FRAME_BYTES,
            "delivery receipt exceeds recovery bound",
        )?;
        let mut marker = create_file(&destination.join("delivery.pending"))?;
        marker.write_all(&receipt_bytes)?;
        marker.sync_all()?;
        drop(marker);
        std::fs::rename(
            destination.join("delivery.pending"),
            destination.join("delivery.json"),
        )?;
        File::open(destination)?.sync_all()?;
        // Crossing the local delivery frontier is independent of remote ACK
        // confirmation. Losing this response does not invalidate verified bytes.
        let acknowledgments = (|| -> io::Result<()> {
            acknowledge(
                peer,
                expected_worker,
                json!({"kind":"output-ack","request_id":id,
                "stdout_bytes":stdout.len,"stdout_sha256":stdout.sha256,
                "stderr_bytes":stderr.len,"stderr_sha256":stderr.sha256}),
                "output-acknowledged",
            )?;
            if let Some(manifest) = artifacts {
                acknowledge(
                    peer,
                    expected_worker,
                    json!({"kind":"artifact-ack","request_id":id,
                    "manifest_sha256":manifest.sha256,"total_bytes":manifest.total}),
                    "artifact-acknowledged",
                )?;
            }
            Ok(())
        })();
        Ok(Delivery {
            directory: destination.to_path_buf(),
            receipt,
            acknowledgments_confirmed: acknowledgments.is_ok(),
            acknowledgment_interrupted: acknowledgments.as_ref().is_err_and(transport_interrupted),
            acknowledgment_error: acknowledgments.err().map(|e| e.to_string()),
        })
    })();
    outcome.map_err(|error| DeliveryFailure {
        directory: destination.to_path_buf(),
        execution_may_have_run,
        transport_interrupted: transport_interrupted(&error),
        detail: error.to_string(),
        sealed_result,
    })
}

#[cfg(all(test, unix))]
mod tests {
    mod byte_cache_tests;
    mod cross_file_range_tests;
    mod metadata_prefetch_tests;
    mod range_pipeline_tests;
    mod tree_tests;

    use super::*;
    use std::collections::VecDeque;

    fn local_canonical_request(files: usize) -> Value {
        use rabs_sandbox::source_transfer::{SourceFile, SourceManifest};

        let manifest = SourceManifest::new(
            (0..files)
                .map(|index| SourceFile {
                    path: format!("{}/{index:04}.rs", "x".repeat(1000)),
                    len: 0,
                    sha256: Sha256::digest([]).into(),
                    executable: false,
                })
                .collect(),
        )
        .unwrap();
        json!({
            "kind":"canonical-exec", "request_id":1,
            "program":"/__rabs/toolchain/bin/cargo", "args":["check", "--locked", "--offline"],
            "command_context":{"version":COMMAND_CONTEXT_VERSION,
                "cwd":"/__rabs/workspace", "env":{}},
            "toolchain_transfer":rabs_sandbox::toolchain_transfer::TOOLCHAIN_TRANSFER_VERSION,
            "toolchain_identity":toolchain_identity_value(&ToolchainIdentity {
                sha256:[0xab; 32], files:1, bytes:123,
            }),
            "source_manifest":{
                "manifest_sha256":rabs_protocol::raw_bytes::encode_hex(&manifest.digest()),
                "files":manifest.files().iter().map(|file| json!({
                    "path":file.path, "bytes":file.len,
                    "sha256":rabs_protocol::raw_bytes::encode_hex(&file.sha256),
                    "executable":file.executable,
                })).collect::<Vec<_>>(),
            },
        })
    }

    #[test]
    fn local_canonical_manifest_capacity_never_expands_worker_frames() {
        let request = local_canonical_request(rabs_sandbox::source_transfer::MAX_SOURCE_FILES);
        let encoded = serde_json::to_vec(&request).unwrap();
        assert!(encoded.len() > MAX_FRAME_BYTES);
        assert!(encoded.len() <= MAX_LOCAL_CANONICAL_REQUEST_BYTES);
        validate_local_canonical_request(&request).unwrap();
        assert_eq!(
            validate_request(&request).unwrap_err().to_string(),
            "request frame too large"
        );
        assert_eq!(serde_json::to_vec(&request).unwrap(), encoded);

        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("refused");
        let mut peer = fixture(&destination);
        let replies = peer.replies.len();
        let failure = receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
        assert!(!failure.execution_may_have_run);
        assert!(peer.sent.is_empty());
        assert_eq!(peer.replies.len(), replies);
        assert!(!destination.exists());
    }

    #[test]
    fn local_canonical_metadata_capacity_keeps_source_and_command_guards() {
        let original = local_canonical_request(1);
        validate_local_canonical_request(&original).unwrap();
        for case in 0..11 {
            let mut request = original.clone();
            match case {
                0 => request["source_manifest"]["manifest_sha256"] = json!("00".repeat(32)),
                1 => request["source_manifest"]["files"][0]["path"] = json!("../escape"),
                2 => request["source_manifest"]["files"][0]["bytes"] = json!(u64::MAX),
                3 => request["toolchain_backing"] = json!("/unapproved/compiler"),
                4 => request["workspace_backing"] = json!("/unapproved/source"),
                5 => request["extension"] = json!({"unrecognized":true}),
                6 => request["args"] = json!(["x".repeat(MAX_FRAME_BYTES)]),
                7 => request["request_id"] = json!(0),
                8 => request["command_context"]["cwd"] = json!("/etc"),
                9 => {
                    request.as_object_mut().unwrap().remove("command_context");
                }
                _ => {
                    request
                        .as_object_mut()
                        .unwrap()
                        .remove("toolchain_identity");
                }
            }
            assert!(
                validate_local_canonical_request(&request).is_err(),
                "case {case}"
            );
        }
    }

    #[test]
    fn encoded_worker_frame_charges_exact_escaped_bytes_and_one_delimiter() {
        let value = json!("\"\\\n\r\t\u{1}雪");
        let expected = "\"\\\"\\\\\\n\\r\\t\\u0001雪\"\n".as_bytes();
        let encoded = EncodedWorkerFrame::new(&value).unwrap();
        assert!(std::ptr::eq(encoded.value(), &value));
        assert_eq!(encoded.encoded_len(), expected.len());
        let bytes = encoded.into_bytes();
        assert_eq!(bytes, expected);
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), value);
        assert_eq!(bytes.iter().filter(|byte| **byte == b'\n').count(), 1);
    }

    struct Script {
        replies: VecDeque<Value>,
        sent: Vec<Value>,
        destination: PathBuf,
        fail_send: Option<&'static str>,
        expected_stdout: Vec<u8>,
    }
    impl WorkerPeer for Script {
        fn send(&mut self, frame: &Value) -> io::Result<()> {
            self.sent.push(frame.clone());
            if matches!(frame["kind"].as_str(), Some("output-ack" | "artifact-ack")) {
                let receipt: Value = serde_json::from_slice(&std::fs::read(
                    self.destination.join("delivery.json"),
                )?)?;
                assert_eq!(receipt["kind"], "verified-worker-delivery");
                assert_eq!(
                    std::fs::read(self.destination.join("diagnostics/stdout"))?,
                    self.expected_stdout
                );
            }
            if frame["kind"].as_str() == self.fail_send {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected lost write",
                ));
            }
            Ok(())
        }
        fn receive(&mut self) -> io::Result<Value> {
            self.replies
                .pop_front()
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "lost reply"))
        }
    }
    fn request() -> Value {
        json!({"kind":"canonical-exec","request_id":7,"program":"rustc","args":["lib.rs"],
            "toolchain_backing":"/tc","workspace_backing":"/ws","artifacts":{"unit":"dep","files":["a"]}})
    }
    fn chunk(name: &str, bytes: &[u8], artifact: bool) -> Value {
        let mut frame = json!({"kind":if artifact {"artifact-chunk"} else {"output-chunk"},
            "request_id":7,"offset":0,"next_offset":bytes.len(),"total_bytes":bytes.len(),
            "sha256":hash(bytes),"chunk_sha256":hash(bytes),"eof":true,
            "data_hex":bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()});
        frame[if artifact { "name" } else { "stream" }] = json!(name);
        if artifact {
            frame["executable"] = json!(false);
            frame["manifest_sha256"] =
                json!("548324c3a5c96511944c6ec6af94ee9bbb6683170bb0143f9d99cd192f80bfd6");
        }
        frame
    }
    fn fixture(destination: &Path) -> Script {
        let output = b"diagnostic\0\xff";
        Script {
            destination: destination.to_path_buf(),
            sent: vec![],
            fail_send: None,
            expected_stdout: output.to_vec(),
            replies: VecDeque::from([
                json!({"kind":"worker-hello","worker_id":"worker","canonical":true,"slots":4,
                "boot_generation":1,"incarnation":"00000000000000000000000000000001","request_high_water":null,
                "dependency_execution_hosts":[DependencyExecutionHost::LinuxX86_64.as_str()],
                "recovery_protocols":["request-journal-v1"],"output_transfers":["ranges-v1"],"artifact_transfers":["files-v1"]}),
                json!({"kind":"exec-result","request_id":7,"executed":true,"exit_code":0,
                "residual_group_members":0,"stop_reason":null,"output_transfer":"ranges-v1","output_ack_required":true,
                "stdout_bytes":output.len(),"stdout_sha256":hash(output),"stderr_bytes":0,"stderr_sha256":hash(b""),
                "artifact_transfer":"files-v1","artifact_ack_required":true,"artifact_manifest":{
                    "unit":"dep","files":[{"name":"a","bytes":4,"sha256":hash(b"A\0\xffB"),"executable":false}],
                    "total_bytes":4,"manifest_sha256":"548324c3a5c96511944c6ec6af94ee9bbb6683170bb0143f9d99cd192f80bfd6"}}),
                chunk("stdout", output, false),
                chunk("stderr", b"", false),
                chunk("a", b"A\0\xffB", true),
                json!({"kind":"output-acknowledged","request_id":7,"already_released":false}),
                json!({"kind":"artifact-acknowledged","request_id":7,"already_released":false}),
            ]),
        }
    }
    fn no_ack(peer: &Script) -> bool {
        !peer
            .sent
            .iter()
            .any(|v| matches!(v["kind"].as_str(), Some("output-ack" | "artifact-ack")))
    }

    #[test]
    fn nextest_capacity_and_version_are_required_before_dispatch_or_output_allocation() {
        use rabs_sandbox::cargo_artifacts::nextest::{
            NextestTree, PROGRAM, RUNTIME_ADMISSION_VERSION,
        };
        use rabs_sandbox::cargo_check::CompilationSelection;

        let contract = NextestTree::new(
            "Cargo.toml".into(),
            CompilationSelection {
                test_threads: Some(8),
                ..Default::default()
            },
            2,
        )
        .unwrap();
        let mut request = request();
        request["program"] = json!(PROGRAM);
        request["args"] = json!(contract.arguments().unwrap());
        request["jobserver_grant"] = json!(contract.build_jobs);
        request["command_context"] = json!({
            "version":COMMAND_CONTEXT_VERSION, "cwd":"/__rabs/workspace",
            "env":{"CARGO":"/__rabs/toolchain/bin/cargo",
                "RUSTC":"/__rabs/toolchain/bin/rustc", "CARGO_INCREMENTAL":"0"},
        });
        request["artifacts"] = json!({
            "unit":"cargo", "files":[], "tree":"tree-files-v1", "cargo":contract,
        });
        validate_request(&request).unwrap();

        for (slots, version, expected) in [
            (4, json!([RUNTIME_ADMISSION_VERSION]), "worker capacity"),
            (8, Value::Null, "nextest-runtime-admission-v1"),
            (
                8,
                json!(["nextest-runtime-admission-v0"]),
                "nextest-runtime-admission-v1",
            ),
        ] {
            let owner = tempfile::tempdir().unwrap();
            let destination = owner.path().join("never-admitted");
            let mut peer = fixture(&destination);
            peer.replies[0]["command_contexts"] = json!([COMMAND_CONTEXT_VERSION]);
            peer.replies[0]["slots"] = json!(slots);
            peer.replies[0]["nextest_admission_versions"] = version;
            let failure =
                receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
            assert!(failure.detail.contains(expected), "{}", failure.detail);
            assert!(!failure.execution_may_have_run);
            assert!(peer.sent.is_empty());
            assert!(!destination.exists());
        }

        let mut supported = fixture(Path::new("/unused-nextest")).replies[0].clone();
        supported["command_contexts"] = json!([COMMAND_CONTEXT_VERSION]);
        supported["nextest_admission_versions"] = json!([RUNTIME_ADMISSION_VERSION]);
        supported["slots"] = json!(8);
        validate_worker_execution_capabilities(&supported, &request).unwrap();
        // Admission must not rewrite the smaller compiler grant.
        assert_eq!(request["jobserver_grant"], 2);
        assert_eq!(request["artifacts"]["cargo"]["build_jobs"], 2);
    }

    #[test]
    fn explicit_test_capacity_and_capability_are_required_only_for_fresh_execution() {
        use rabs_sandbox::cargo_artifacts::test_threads::RUNTIME_ADMISSION_VERSION;

        for command in ["test", "bench"] {
            let request = json!({
                "kind":"canonical-exec", "request_id":7,
                "program":"/__rabs/toolchain/bin/cargo",
                "args":[command, "--message-format=json", "--target-dir=/__rabs/out/cargo",
                    "--", "--test-threads=8", "--test-threads", "1"],
                "jobserver_grant":2, "toolchain_backing":"/tc", "workspace_backing":"/ws",
                "artifacts":{"unit":"cargo", "tree":"tree-files-v1", "files":[],
                    "cargo":format!("cargo-{command}-json-v1")},
            });
            for (slots, version, expected) in [
                (4, json!([RUNTIME_ADMISSION_VERSION]), "worker capacity"),
                (8, Value::Null, "cargo-test-runtime-admission-v1"),
                (
                    8,
                    json!(["cargo-test-runtime-admission-v0"]),
                    "cargo-test-runtime-admission-v1",
                ),
            ] {
                let root = tempfile::tempdir().unwrap();
                let destination = root.path().join("unadmitted-test");
                let mut peer = fixture(&destination);
                peer.replies[0]["slots"] = json!(slots);
                peer.replies[0]["cargo_test_admission_versions"] = version;
                let failure =
                    receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
                assert!(failure.detail.contains(expected), "{}", failure.detail);
                assert!(!failure.execution_may_have_run);
                assert!(peer.sent.is_empty());
                assert!(!destination.exists());
            }
            let legacy = fixture(Path::new("/unused-test-admission")).replies[0].clone();
            let mut supported = legacy.clone();
            supported["slots"] = json!(8);
            supported["cargo_test_admission_versions"] = json!([RUNTIME_ADMISSION_VERSION]);
            validate_worker_execution_capabilities(&supported, &request).unwrap();
            assert_eq!(request["jobserver_grant"], 2);

            let mut ordinary = request.clone();
            ordinary["args"] = json!([
                command,
                "--message-format=json",
                "--target-dir=/__rabs/out/cargo",
                "--",
                "--nocapture"
            ]);
            validate_worker_execution_capabilities(&legacy, &ordinary).unwrap();
            ordinary["args"] = json!([
                command,
                "--message-format=json",
                "--target-dir=/__rabs/out/cargo",
                "--",
                "--",
                "--test-threads=8"
            ]);
            validate_worker_execution_capabilities(&legacy, &ordinary).unwrap();
            ordinary["args"] = json!([
                command,
                "--no-run",
                "--message-format=json",
                "--target-dir=/__rabs/out/cargo"
            ]);
            ordinary["artifacts"]["cargo"] = json!("cargo-json-v1");
            validate_worker_execution_capabilities(&legacy, &ordinary).unwrap();
        }
    }

    #[test]
    fn execution_capability_projection_requires_exact_profile_and_toolchain_protocols() {
        let mut offered = fixture(Path::new("/unused-capability-projection")).replies[0].clone();
        offered["dependency_contexts"] =
            json!([CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION]);
        offered["dependency_execution_modes"] = json!(["closed-metadata"]);
        offered["dependency_execution_hosts"] = json!(["linux-x86_64-v1"]);
        offered["toolchain_datasets"] = json!([TOOLCHAIN_DATASET_VERSION]);
        offered["toolchain_transfers"] =
            json!([rabs_sandbox::toolchain_transfer::TOOLCHAIN_TRANSFER_VERSION]);
        let projection = json!({
            "program":"rustc", "args":["lib.rs"],
            "dependency_execution_host":"linux-x86_64-v1",
            "dependency_context":{
                "version":CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION,
                "execution_mode":"closed-metadata"
            },
            "toolchain_identity":null,
            "toolchain_transfer":rabs_sandbox::toolchain_transfer::TOOLCHAIN_TRANSFER_VERSION,
            "artifacts":{"files":["libdep.rmeta"]}
        });
        validate_worker_execution_capabilities(&offered, &projection).unwrap();
        // The closed metadata profile deliberately omits the broader procfs
        // and device namespace. Its measured mode is sufficient on this host.
        let mut restricted = offered.clone();
        restricted["canonical"] = json!(false);
        validate_worker_execution_capabilities(&restricted, &projection).unwrap();
        for (field, incompatible) in [
            (
                "dependency_contexts",
                json!([CANONICAL_WORKSPACE_CONTEXT_VERSION]),
            ),
            ("dependency_execution_modes", json!(["metadata", "rlib"])),
            ("toolchain_datasets", json!(["toolchain-dataset-v0"])),
            ("toolchain_transfers", json!(["toolchain-tree-v0"])),
            ("slots", json!(0)),
            ("boot_generation", json!(0)),
            ("incarnation", json!("0".repeat(32))),
            ("artifact_transfers", json!([])),
        ] {
            let mut alternative = offered.clone();
            alternative[field] = incompatible;
            assert!(
                validate_worker_execution_capabilities(&alternative, &projection).is_err(),
                "{field} must not substitute for the exact execution requirement"
            );
        }
        let mut wrong_mode = projection.clone();
        wrong_mode["dependency_context"]["execution_mode"] = json!("metadata");
        offered["dependency_execution_modes"] = json!(["metadata", "closed-metadata"]);
        assert!(validate_worker_execution_capabilities(&offered, &wrong_mode).is_err());
    }

    #[test]
    fn captured_stdin_requires_worker_capability_before_upload_or_execution() {
        let source = tempfile::tempdir().unwrap();
        let (_upload, mut request) = source_request(source.path());
        request["program"] = json!("/__rabs/toolchain/bin/cargo");
        request["args"] = json!([
            "run",
            "--message-format=json",
            "--target-dir=/__rabs/out/cargo"
        ]);
        request["artifacts"] = json!({"unit":"cargo", "tree":"tree-files-v1", "files":[], "cargo":"cargo-run-json-v1"});
        request["captured_stdin"] = json!({"version":"source-file-stdin-v1", "path":"lib.rs"});
        validate_request(&request).unwrap();
        for versions in [
            Value::Null,
            json!("source-file-stdin-v1"),
            json!([]),
            json!(["source-file-stdin-v0"]),
        ] {
            let parent = tempfile::tempdir().unwrap();
            let destination = parent.path().join("refused");
            let mut peer = fixture(&destination);
            peer.replies[0]["captured_stdin_versions"] = versions;
            let error = receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
            assert!(!error.execution_may_have_run);
            assert!(error.detail.contains("source-file-stdin-v1"));
            assert!(
                peer.sent.is_empty(),
                "no admission, source upload or execution"
            );
            assert!(!destination.exists());
        }
        let mut hello = fixture(Path::new("/unused-stdin-capability")).replies[0].clone();
        hello["captured_stdin_versions"] = json!(["source-file-stdin-v1"]);
        validate_worker_execution_capabilities(&hello, &request).unwrap();
        // Retrieval remains possible without reasserting execution capability.
        hello
            .as_object_mut()
            .unwrap()
            .remove("captured_stdin_versions");
        delivery_capabilities(&hello, false).unwrap();
        request["captured_stdin"]["path"] = json!("absent.bin");
        assert!(validate_request(&request).is_err());
    }

    #[test]
    fn execution_capability_projection_keeps_native_input_requirements() {
        let mut offered = fixture(Path::new("/unused-native-projection")).replies[0].clone();
        offered["dependency_contexts"] = json!([CANONICAL_WORKSPACE_CONTEXT_VERSION]);
        offered["dependency_execution_modes"] = json!(["metadata"]);
        offered["dependency_execution_hosts"] = json!(["linux-x86_64-v1"]);
        let projection = json!({
            "program":"rustc",
            "args":["-Lnative=/__rabs/out/cargo/debug/build/provider/out", "-lstatic=provider", "lib.rs"],
            "dependency_execution_host":"linux-x86_64-v1",
            "dependency_context":{
                "version":CANONICAL_WORKSPACE_CONTEXT_VERSION, "execution_mode":"metadata",
                "native_roots":[{"path":"/__rabs/out/cargo/debug/build/provider/out", "prefix":"native/0000", "directories":[]}]
            }
        });
        for capabilities in [
            json!([]),
            json!([CANONICAL_NATIVE_METADATA_CAPABILITY]),
            json!([CANONICAL_NATIVE_ROOTS_CAPABILITY]),
        ] {
            offered["dependency_native_inputs"] = capabilities;
            assert!(validate_worker_execution_capabilities(&offered, &projection).is_err());
        }
        offered["dependency_native_inputs"] = json!([
            CANONICAL_NATIVE_METADATA_CAPABILITY,
            CANONICAL_NATIVE_ROOTS_CAPABILITY
        ]);
        validate_worker_execution_capabilities(&offered, &projection).unwrap();
    }

    #[test]
    fn execution_capability_projection_requires_a_known_compiler_host_requirement() {
        let mut offered = fixture(Path::new("/unused-host-projection")).replies[0].clone();
        offered["dependency_contexts"] = json!([DEPENDENCY_CONTEXT_VERSION]);
        offered["dependency_execution_modes"] = json!(["metadata"]);
        offered["dependency_execution_hosts"] = json!(["linux-x86_64-v1"]);
        let mut projection = json!({
            "program":"rustc", "args":["lib.rs"],
            "dependency_context":{
                "version":DEPENDENCY_CONTEXT_VERSION, "execution_mode":"metadata"
            }
        });
        assert!(
            validate_worker_execution_capabilities(&offered, &projection)
                .unwrap_err()
                .to_string()
                .contains("supported compiler host capability")
        );
        for host in [
            Value::Null,
            json!(1),
            json!(["linux-x86_64-v1"]),
            json!({"arch":"x86_64"}),
            json!("linux-x86_64-v2"),
            json!("x86_64-unknown-linux-gnu"),
        ] {
            projection["dependency_execution_host"] = host;
            assert!(
                validate_worker_execution_capabilities(&offered, &projection)
                    .unwrap_err()
                    .to_string()
                    .contains("supported compiler host capability")
            );
        }
        projection["dependency_execution_host"] = json!("linux-x86_64-v1");
        validate_worker_execution_capabilities(&offered, &projection).unwrap();
        assert!(
            validate_worker_execution_capabilities(
                &offered,
                &json!({"dependency_execution_host":"linux-x86_64-v1"}),
            )
            .unwrap_err()
            .to_string()
            .contains("requires a dependency execution context")
        );
    }

    #[test]
    fn capability_match_cannot_reexecute_a_retired_request() {
        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("retired-after-placement");
        let mut peer = fixture(&destination);
        validate_worker_execution_capabilities(&peer.replies[0], &request()).unwrap();
        // The same compatible worker has consumed this request before actual
        // delivery. Placement evidence never replaces the durable admission.
        peer.replies[0]["request_high_water"] = request()["request_id"].clone();
        let failure = receive_execution(&mut peer, &request(), "worker", &destination).unwrap_err();
        assert!(!failure.execution_may_have_run);
        assert!(failure.detail.contains("already admitted or retired"));
        assert!(peer.sent.is_empty());
        assert!(!destination.exists());
    }

    #[test]
    fn recovery_hint_requires_transport_provenance_not_error_kind_or_text() {
        use std::io::Read;

        let parent = tempfile::tempdir().unwrap();
        let truncated = parent.path().join("truncated-local-output");
        std::fs::write(&truncated, b"a").unwrap();
        let disk_error = File::open(truncated)
            .unwrap()
            .read_exact(&mut [0; 2])
            .unwrap_err();
        assert_eq!(disk_error.kind(), io::ErrorKind::UnexpectedEof);
        assert!(!transport_interrupted(&disk_error));

        for kind in [
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::TimedOut,
            io::ErrorKind::WriteZero,
        ] {
            let diagnostic = "worker connection interrupted";
            assert!(!transport_interrupted(&io::Error::new(kind, diagnostic)));
            let marked = worker_transport_error(io::Error::new(kind, diagnostic));
            assert!(transport_interrupted(&marked));
            assert_eq!(marked.kind(), kind);
            assert_eq!(marked.to_string(), diagnostic);
            assert!(transport_interrupted(&worker_transport_error(marked)));
        }
        for kind in [
            io::ErrorKind::InvalidData,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::Interrupted,
            io::ErrorKind::Other,
        ] {
            assert!(!transport_interrupted(&worker_transport_error(
                io::Error::new(kind, "BrokenPipe: worker read deadline; ConnectionReset")
            )));
        }
    }

    #[test]
    fn complete_binary_delivery_is_durable_before_either_ack() {
        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("delivery");
        let mut peer = fixture(&destination);
        let delivery = receive_execution(&mut peer, &request(), "worker", &destination).unwrap();
        assert!(delivery.acknowledgments_confirmed);
        assert!(peer.replies.is_empty());
        assert_eq!(
            std::fs::read(destination.join("artifacts/a")).unwrap(),
            b"A\0\xffB"
        );
        assert_eq!(delivery.receipt["publication_authorized"], false);
        assert_eq!(delivery.receipt["transport_authenticated"], false);
        assert_eq!(
            peer.sent
                .iter()
                .filter(|v| v["kind"] == "canonical-exec")
                .count(),
            1
        );
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(destination.join("artifacts/a"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&destination)
                .unwrap()
                .permissions()
                .mode()
                & 0o077,
            0
        );
    }

    #[test]
    fn mismatched_chunks_never_ack_or_form_a_delivery() {
        for (field, value) in [
            ("request_id", json!(8)),
            ("offset", json!(1)),
            ("next_offset", json!(3)),
            ("total_bytes", json!(5)),
            ("name", json!("../secret")),
            ("executable", json!(true)),
            ("data_hex", json!("4100ff43")),
            ("eof", json!(false)),
            ("sha256", json!("00".repeat(32))),
            ("chunk_sha256", json!("00".repeat(32))),
            ("manifest_sha256", json!("00".repeat(32))),
        ] {
            let parent = tempfile::tempdir().unwrap();
            let dest = parent.path().join("delivery");
            let mut peer = fixture(&dest);
            peer.replies[4][field] = value;
            let error = receive_execution(&mut peer, &request(), "worker", &dest).unwrap_err();
            assert!(error.execution_may_have_run, "{field}");
            assert!(no_ack(&peer), "{field}");
            assert!(!dest.join("delivery.json").exists(), "{field}");
        }
    }

    #[test]
    fn valid_chunk_hash_does_not_substitute_for_complete_file_hash() {
        let parent = tempfile::tempdir().unwrap();
        let dest = parent.path().join("delivery");
        let mut peer = fixture(&dest);
        peer.replies[4]["data_hex"] = json!("4100ff43");
        peer.replies[4]["chunk_sha256"] = json!(hash(b"A\0\xffC"));
        assert!(
            receive_execution(&mut peer, &request(), "worker", &dest)
                .unwrap_err()
                .detail
                .contains("complete file")
        );
        assert!(no_ack(&peer));
    }

    #[test]
    fn manifest_and_aggregate_budget_are_checked_before_reading_bytes() {
        for case in 0..6 {
            let parent = tempfile::tempdir().unwrap();
            let dest = parent.path().join("delivery");
            let mut peer = fixture(&dest);
            match case {
                0 => peer.replies[1]["artifact_manifest"]["files"][0]["name"] = json!("../outside"),
                1 => peer.replies[1]["artifact_manifest"]["files"][0]["executable"] = json!(true),
                2 => peer.replies[1]["artifact_manifest"]["total_bytes"] = json!(5),
                3 => peer.replies[1]["stdout_bytes"] = json!(MAX_DELIVERY_BYTES),
                4 => peer.replies[1]["artifact_manifest"]["files"] = json!([]),
                _ => peer.replies[1]["residual_group_members"] = json!(1),
            }
            assert!(receive_execution(&mut peer, &request(), "worker", &dest).is_err());
            assert_eq!(peer.sent.len(), 2);
            assert!(no_ack(&peer));
            assert_eq!(
                std::fs::read_dir(dest.join("diagnostics")).unwrap().count(),
                0
            );
        }
    }

    #[test]
    fn ack_loss_keeps_verified_files_without_resubmitting_execution() {
        for fail_send in [Some("output-ack"), Some("artifact-ack"), None] {
            let parent = tempfile::tempdir().unwrap();
            let dest = parent.path().join("delivery");
            let mut peer = fixture(&dest);
            peer.fail_send = fail_send;
            if fail_send.is_none() {
                peer.replies[5]["request_id"] = json!(999);
            }
            let delivery = receive_execution(&mut peer, &request(), "worker", &dest).unwrap();
            assert!(!delivery.acknowledgments_confirmed);
            assert!(delivery.acknowledgment_error.is_some());
            assert_eq!(
                std::fs::read(dest.join("artifacts/a")).unwrap(),
                b"A\0\xffB"
            );
            assert!(dest.join("delivery.json").is_file());
            assert_eq!(
                peer.sent
                    .iter()
                    .filter(|v| v["kind"] == "canonical-exec")
                    .count(),
                1
            );
        }
    }

    #[test]
    fn existing_destination_or_retired_request_never_launches_work() {
        let parent = tempfile::tempdir().unwrap();
        let dest = parent.path().join("delivery");
        std::fs::create_dir(&dest).unwrap();
        let mut peer = fixture(&dest);
        let error = receive_execution(&mut peer, &request(), "worker", &dest).unwrap_err();
        assert!(!error.execution_may_have_run);
        assert!(peer.sent.is_empty());
        assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 0);
        for high_water in [json!(7), json!(8), json!("6")] {
            let dest = parent.path().join("not-created");
            let mut peer = fixture(&dest);
            peer.replies[0]["request_high_water"] = high_water;
            assert!(
                !receive_execution(&mut peer, &request(), "worker", &dest)
                    .unwrap_err()
                    .execution_may_have_run
            );
            assert!(!dest.exists());
            assert!(peer.sent.is_empty());
        }
    }

    #[test]
    fn partial_execution_write_is_uncertain_and_never_retried() {
        let parent = tempfile::tempdir().unwrap();
        let dest = parent.path().join("delivery");
        let mut peer = fixture(&dest);
        peer.fail_send = Some("canonical-exec");
        assert!(
            receive_execution(&mut peer, &request(), "worker", &dest)
                .unwrap_err()
                .execution_may_have_run
        );
        assert_eq!(peer.sent.len(), 2);
        assert!(no_ack(&peer));
    }

    #[test]
    fn compiler_failure_delivers_diagnostics_but_never_artifacts() {
        let parent = tempfile::tempdir().unwrap();
        let dest = parent.path().join("delivery");
        let mut peer = fixture(&dest);
        peer.replies[1]["exit_code"] = json!(1);
        peer.replies[1]["artifact_ack_required"] = json!(false);
        peer.replies[1]["artifact_manifest"] = Value::Null;
        peer.replies.remove(4);
        peer.replies.pop_back();
        let delivery = receive_execution(&mut peer, &request(), "worker", &dest).unwrap();
        assert_eq!(delivery.receipt["exit_code"], 1);
        assert!(delivery.acknowledgments_confirmed);
        assert_eq!(
            std::fs::read_dir(dest.join("artifacts")).unwrap().count(),
            0
        );
    }

    #[test]
    fn malformed_requests_never_create_directories_or_contact_peers() {
        for files in [
            json!(["../x"]),
            json!(["a", "a"]),
            json!(["a", "a-z", "a/b"]),
            json!([]),
            json!(["/abs"]),
        ] {
            let parent = tempfile::tempdir().unwrap();
            let dest = parent.path().join("delivery");
            let mut request = request();
            request["artifacts"]["files"] = files;
            let mut peer = fixture(&dest);
            assert!(
                !receive_execution(&mut peer, &request, "worker", &dest)
                    .unwrap_err()
                    .execution_may_have_run
            );
            assert!(!dest.exists());
            assert_eq!(peer.replies.len(), 7);
        }
    }

    #[test]
    fn wire_claims_cannot_upgrade_transport_provenance() {
        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("delivery");
        let mut peer = fixture(&destination);
        peer.replies[0]["transport_authenticated"] = json!(true);
        peer.replies[0]["worker_spki_sha256"] = json!("01".repeat(32));
        peer.replies[1]["transport_authenticated"] = json!(true);
        let delivered = receive_execution(&mut peer, &request(), "worker", &destination).unwrap();
        assert_eq!(delivered.receipt["transport_authenticated"], false);
        assert!(delivered.receipt["worker_spki_sha256"].is_null());
    }

    struct AdmissionPeer {
        inner: Script,
        reject: bool,
        admitted: bool,
    }
    impl WorkerPeer for AdmissionPeer {
        fn negotiate(&mut self, _hello: &Value, grant: &Value) -> io::Result<()> {
            if self.reject {
                return Err(invalid("injected authentication refusal"));
            }
            self.inner.send(grant)?;
            self.admitted = true;
            Ok(())
        }
        fn authentication(&self) -> Option<WorkerAuthentication> {
            self.admitted.then_some(WorkerAuthentication {
                spki_sha256: [1; 32],
                session_id: 42,
                identity_generation: 1,
            })
        }
        fn send(&mut self, value: &Value) -> io::Result<()> {
            if matches!(value["kind"].as_str(), Some("output-ack" | "artifact-ack")) {
                let receipt: Value = serde_json::from_slice(&std::fs::read(
                    self.inner.destination.join("delivery.json"),
                )?)?;
                assert_eq!(receipt["transport_authenticated"], true);
                assert_eq!(receipt["worker_spki_sha256"], "01".repeat(32));
                assert_eq!(receipt["authenticated_session_id"], 42);
                assert_eq!(receipt["publication_authorized"], false);
            }
            self.inner.send(value)
        }
        fn receive(&mut self) -> io::Result<Value> {
            self.inner.receive()
        }
    }

    #[test]
    fn authentication_precedes_execution_and_is_durable_before_release() {
        for reject in [true, false] {
            let parent = tempfile::tempdir().unwrap();
            let destination = parent.path().join("delivery");
            let mut peer = AdmissionPeer {
                inner: fixture(&destination),
                reject,
                admitted: false,
            };
            let result = receive_execution(&mut peer, &request(), "worker", &destination);
            if reject {
                assert!(!result.unwrap_err().execution_may_have_run);
                assert!(peer.inner.sent.is_empty());
                assert!(!destination.join("delivery.json").exists());
            } else {
                assert!(result.unwrap().acknowledgments_confirmed);
            }
        }
    }

    fn resumable(destination: &Path) -> Script {
        let mut peer = fixture(destination);
        peer.replies[0]["request_high_water"] = json!(7);
        peer.replies[0]["boot_generation"] = json!(2);
        peer.replies[0]["result_retentions"] = json!([RESULT_RETENTION]);
        peer.replies[1]["resumed"] = json!(true);
        peer.replies[1]["result_retention"] = json!(RESULT_RETENTION);
        peer.replies[1]["retained_result_sha256"] = json!(hash(b"sealed result"));
        peer
    }

    #[test]
    fn resumed_delivery_reuses_full_verification_without_any_execution_dispatch() {
        let parent = tempfile::tempdir().unwrap();
        let dest = parent.path().join("resumed");
        let mut peer = resumable(&dest);
        peer.replies[0]["canonical"] = json!(false);
        peer.replies[0]["dependency_execution_modes"] = json!([]);
        let delivery =
            receive_operation(&mut peer, &request(), "worker", &dest, DeliveryMode::Resume)
                .unwrap();
        assert!(delivery.acknowledgments_confirmed);
        assert_eq!(peer.sent[0]["result_retention"], RESULT_RETENTION);
        assert_eq!(peer.sent[1], DeliveryMode::Resume.frame(&request()));
        assert!(
            !peer
                .sent
                .iter()
                .any(|frame| frame["kind"] == "canonical-exec")
        );
        assert_eq!(delivery.receipt["resumed"], true);
        assert_eq!(
            delivery.receipt["worker_identity_scope"],
            "delivery-session"
        );
        assert!(delivery.receipt["execution_boot_generation"].is_null());
        assert_eq!(
            std::fs::read(dest.join("artifacts/a")).unwrap(),
            b"A\0\xffB"
        );
        super::super::delivery_recovery::recover_existing_delivery(
            &request(),
            "worker",
            &dest,
            super::super::delivery_recovery::DeliveryTrust::Loopback,
        )
        .unwrap()
        .unwrap();
    }

    #[test]
    fn resume_refuses_wrong_high_water_or_missing_retention_before_sending() {
        for case in 0..5 {
            let parent = tempfile::tempdir().unwrap();
            let dest = parent.path().join("resumed");
            let mut peer = resumable(&dest);
            match case {
                0 => peer.replies[0]["request_high_water"] = Value::Null,
                1 => peer.replies[0]["request_high_water"] = json!(6),
                2 => peer.replies[0]["request_high_water"] = json!(8),
                3 => peer.replies[0]["result_retentions"] = json!([]),
                _ => peer.replies[0]["result_retentions"] = json!(["durable-result-v2"]),
            }
            assert!(
                receive_operation(&mut peer, &request(), "worker", &dest, DeliveryMode::Resume)
                    .is_err()
            );
            assert!(peer.sent.is_empty());
            assert!(!dest.exists());
        }
    }

    #[test]
    fn resumed_corruption_refusal_and_lost_write_never_fall_back_to_execution() {
        for case in 0..5 {
            let parent = tempfile::tempdir().unwrap();
            let dest = parent.path().join("resumed");
            let mut peer = resumable(&dest);
            match case {
                0 => peer.replies[1]["resumed"] = json!(false),
                1 => peer.replies[1]["retained_result_sha256"] = json!("bad"),
                2 => {
                    peer.replies[1] =
                        json!({"kind":"error","request_id":7,"reason":"result unavailable"})
                }
                3 => peer.replies[4]["data_hex"] = json!("4100ff43"),
                _ => peer.fail_send = Some("result-resume"),
            }
            let error =
                receive_operation(&mut peer, &request(), "worker", &dest, DeliveryMode::Resume)
                    .unwrap_err();
            assert!(
                error.execution_may_have_run,
                "prior execution remains possible"
            );
            assert!(
                !peer
                    .sent
                    .iter()
                    .any(|frame| frame["kind"] == "canonical-exec")
            );
            assert!(no_ack(&peer));
            assert!(!dest.join("delivery.json").exists());
        }
    }

    #[test]
    fn new_execution_selects_advertised_retention_and_persists_the_seal() {
        let parent = tempfile::tempdir().unwrap();
        let dest = parent.path().join("retained");
        let mut peer = resumable(&dest);
        peer.replies[0]["request_high_water"] = Value::Null;
        peer.replies[1].as_object_mut().unwrap().remove("resumed");
        let delivery = receive_execution(&mut peer, &request(), "worker", &dest).unwrap();
        assert_eq!(peer.sent[0]["result_retention"], RESULT_RETENTION);
        assert_eq!(peer.sent[1], request());
        assert_eq!(
            delivery.receipt["retained_result_sha256"],
            hash(b"sealed result")
        );
        assert_eq!(delivery.receipt["publication_authorized"], false);
    }

    fn source_request(root: &Path) -> (super::super::source_delivery::SourceUpload, Value) {
        use super::super::source_delivery::SourceUpload;
        use rabs_sandbox::snapshot_capture::capture_sealed_source;
        use std::sync::Arc;

        std::fs::write(root.join("lib.rs"), b"pub fn answer() -> u32 { 42 }\n").unwrap();
        std::fs::write(root.join("private.key"), b"not selected for upload").unwrap();
        let image = capture_sealed_source(
            &[("workspace".into(), root.to_path_buf())],
            false,
            2,
            200_000,
        )
        .unwrap();
        let upload =
            SourceUpload::from_snapshot(Arc::new(image), "workspace", &["lib.rs".into()]).unwrap();
        let mut request = request();
        request.as_object_mut().unwrap().remove("workspace_backing");
        request["source_manifest"] = upload.wire_manifest();
        (upload, request)
    }

    fn source_replies(peer: &mut Script, request: &Value) {
        let manifest = &request["source_manifest"];
        peer.replies[0]["source_transfers"] = json!(["source-files-v1"]);
        peer.replies.insert(
            1,
            json!({"kind":"source-ready", "request_id":7,
            "manifest_sha256":manifest["manifest_sha256"], "sealed":false}),
        );
        peer.replies.insert(
            2,
            json!({"kind":"source-chunk-accepted", "request_id":7,
            "manifest_sha256":manifest["manifest_sha256"], "path":"lib.rs",
            "next_offset":manifest["files"][0]["bytes"]}),
        );
        peer.replies.insert(
            3,
            json!({"kind":"source-ready", "request_id":7,
            "manifest_sha256":manifest["manifest_sha256"], "sealed":true}),
        );
    }

    #[test]
    fn source_projection_runs_through_the_complete_delivery_receiver() {
        use super::super::source_delivery::SourcePeer;

        let parent = tempfile::tempdir().unwrap();
        let source = tempfile::tempdir().unwrap();
        let (upload, request) = source_request(source.path());
        // The sender must use the sealed image, not this mutable checkout.
        std::fs::write(source.path().join("lib.rs"), b"changed after capture").unwrap();
        let destination = parent.path().join("delivery");
        let mut peer = fixture(&destination);
        source_replies(&mut peer, &request);
        let delivery = receive_execution(
            &mut SourcePeer::new(&mut peer, &upload, &request).unwrap(),
            &request,
            "worker",
            &destination,
        )
        .unwrap();
        assert!(delivery.acknowledgments_confirmed);
        assert!(peer.replies.is_empty());
        assert_eq!(peer.sent[0]["source_transfer"], "source-files-v1");
        assert_eq!(peer.sent[1]["kind"], "source-begin");
        assert_eq!(peer.sent[2]["kind"], "source-chunk");
        assert_eq!(peer.sent[2]["path"], "lib.rs");
        assert_eq!(
            peer.sent[2]["chunk_sha256"],
            request["source_manifest"]["files"][0]["sha256"]
        );
        assert_eq!(peer.sent[3]["kind"], "source-seal");
        assert_eq!(peer.sent[4], request);
        assert!(peer.sent[4].get("workspace_backing").is_none());
        assert_eq!(
            std::fs::read(destination.join("artifacts/a")).unwrap(),
            b"A\0\xffB"
        );
        assert_eq!(
            delivery.receipt["request_sha256"],
            hash(&serde_json::to_vec(&request).unwrap())
        );
        assert_eq!(delivery.receipt["publication_authorized"], false);
    }

    #[test]
    fn source_failures_stop_before_the_execution_frontier() {
        use super::super::source_delivery::SourcePeer;

        let source = tempfile::tempdir().unwrap();
        let (upload, request) = source_request(source.path());
        for case in 0..7 {
            let parent = tempfile::tempdir().unwrap();
            let destination = parent.path().join("delivery");
            let mut peer = fixture(&destination);
            source_replies(&mut peer, &request);
            match case {
                0 => peer.replies[0]["source_transfers"] = json!([]),
                1 => peer.replies[1]["request_id"] = json!(8),
                2 => peer.replies[2]["next_offset"] = json!(0),
                3 => peer.replies[3]["manifest_sha256"] = json!("00".repeat(32)),
                4 => peer.replies[3]["sealed"] = json!(false),
                5 => peer.fail_send = Some("source-chunk"),
                _ => {
                    peer.replies.remove(3);
                }
            }
            let failure = receive_execution(
                &mut SourcePeer::new(&mut peer, &upload, &request).unwrap(),
                &request,
                "worker",
                &destination,
            )
            .unwrap_err();
            assert!(!failure.execution_may_have_run, "case {case}: {failure}");
            assert!(
                !peer
                    .sent
                    .iter()
                    .any(|frame| frame["kind"] == "canonical-exec")
            );
            assert!(no_ack(&peer));
            assert!(!destination.join("delivery.json").exists());
        }
    }

    #[test]
    fn invalid_source_identity_is_rejected_without_contacting_the_worker() {
        let source = tempfile::tempdir().unwrap();
        let (_, original) = source_request(source.path());
        for case in 0..6 {
            let mut request = original.clone();
            match case {
                0 => request["workspace_backing"] = json!("/ws"),
                1 => request["source_manifest"] = Value::Null,
                2 => request["source_manifest"]["manifest_sha256"] = json!("00".repeat(32)),
                3 => request["source_manifest"]["files"][0]["path"] = json!("../private.key"),
                4 => request["source_manifest"]["files"][0]["bytes"] = json!(u64::MAX),
                _ => {
                    request.as_object_mut().unwrap().remove("source_manifest");
                }
            }
            let parent = tempfile::tempdir().unwrap();
            let destination = parent.path().join("delivery");
            let mut peer = fixture(&destination);
            let failure =
                receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
            assert!(!failure.execution_may_have_run, "case {case}");
            assert!(peer.sent.is_empty());
            assert_eq!(peer.replies.len(), 7);
            assert!(!destination.exists());
        }
    }

    #[test]
    fn source_backed_result_recovery_needs_no_checkout_or_source_upload() {
        let parent = tempfile::tempdir().unwrap();
        let request = {
            let source = tempfile::tempdir().unwrap();
            source_request(source.path()).1
        };
        let destination = parent.path().join("resumed");
        let mut peer = resumable(&destination);
        let delivery = receive_operation(
            &mut peer,
            &request,
            "worker",
            &destination,
            DeliveryMode::Resume,
        )
        .unwrap();
        assert!(delivery.acknowledgments_confirmed);
        assert_eq!(peer.sent[1], DeliveryMode::Resume.frame(&request));
        assert!(!peer.sent.iter().any(|frame| {
            matches!(
                frame["kind"].as_str(),
                Some("canonical-exec" | "source-begin" | "source-chunk" | "source-seal")
            )
        }));
        super::super::delivery_recovery::recover_existing_delivery(
            &request,
            "worker",
            &destination,
            super::super::delivery_recovery::DeliveryTrust::Loopback,
        )
        .unwrap()
        .unwrap();
    }

    fn explicit_context() -> Value {
        json!({"version":COMMAND_CONTEXT_VERSION,"cwd":"/__rabs/workspace/packages/雪",
            "env":{"BUILD_LABEL":"spaces, \"quotes\", $HOME and\n雪","EMPTY":""}})
    }

    #[test]
    fn command_context_delivery_preserves_exact_request_and_transport_admission() {
        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("context");
        let mut request = request();
        request["command_context"] = explicit_context();
        let original = serde_json::to_vec(&request).unwrap();
        let mut peer = AdmissionPeer {
            inner: fixture(&destination),
            reject: false,
            admitted: false,
        };
        peer.inner.replies[0]["command_contexts"] = json!([COMMAND_CONTEXT_VERSION]);
        let delivery = receive_execution(&mut peer, &request, "worker", &destination).unwrap();
        assert!(delivery.acknowledgments_confirmed);
        assert!(peer.admitted);
        assert_eq!(serde_json::to_vec(&peer.inner.sent[1]).unwrap(), original);
        assert_eq!(serde_json::to_vec(&request).unwrap(), original);
        assert_eq!(delivery.receipt["request_sha256"], hash(&original));
        assert_eq!(delivery.receipt["transport_authenticated"], true);
        assert_eq!(delivery.receipt["publication_authorized"], false);
        assert!(
            !serde_json::to_string(&delivery.receipt)
                .unwrap()
                .contains("BUILD_LABEL")
        );
    }

    #[test]
    fn malformed_command_context_never_contacts_a_peer_or_creates_storage() {
        for case in 0..14 {
            let parent = tempfile::tempdir().unwrap();
            let destination = parent.path().join("refused");
            let mut request = request();
            request["command_context"] = explicit_context();
            match case {
                0 => request["command_context"] = Value::Null,
                1 => request["command_context"] = json!([]),
                2 => request["command_context"]["version"] = json!("env-cwd-v2"),
                3 => request["command_context"]["cwd"] = json!("/etc"),
                4 => request["command_context"]["cwd"] = json!("/__rabs/workspace/../home"),
                5 => request["command_context"]["cwd"] = json!("/__rabs/workspace//member"),
                6 => request["command_context"]["cwd"] = json!(false),
                7 => request["command_context"]["env"] = Value::Null,
                8 => request["command_context"]["env"]["SECRET"] = json!({"secret-marker":1}),
                9 => request["command_context"]["env"]["HOME"] = json!("secret-marker"),
                10 => request["command_context"]["env"]["BAD=NAME"] = json!("secret-marker"),
                11 => request["command_context"]["env"]["SECRET"] = json!("secret-marker\0"),
                12 => request["command_context"]["extra"] = json!(true),
                _ => {
                    request["command_context"]
                        .as_object_mut()
                        .unwrap()
                        .remove("env");
                }
            }
            let mut peer = fixture(&destination);
            let failure =
                receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
            assert!(!failure.execution_may_have_run, "case {case}");
            assert!(!failure.detail.contains("secret-marker"), "case {case}");
            assert!(peer.sent.is_empty());
            assert_eq!(peer.replies.len(), 7);
            assert!(!destination.exists());
        }
    }

    #[test]
    fn coordinator_enforces_shared_command_environment_limits() {
        use rabs_sandbox::process_context::{MAX_COMMAND_ENV_BYTES, MAX_COMMAND_ENV_VALUE_BYTES};

        let mut request = request();
        request["command_context"] = explicit_context();
        let env: serde_json::Map<String, Value> = (0..MAX_COMMAND_ENV_ENTRIES)
            .map(|index| (format!("V{index}"), json!("")))
            .collect();
        request["command_context"]["env"] = Value::Object(env);
        validate_request(&request).unwrap();
        request["command_context"]["env"]["ONE_TOO_MANY"] = json!("");
        assert!(validate_request(&request).is_err());
        request["command_context"]["env"] = json!({"A":"x".repeat(MAX_COMMAND_ENV_VALUE_BYTES)});
        validate_request(&request).unwrap();
        request["command_context"]["env"]["A"] = json!("x".repeat(MAX_COMMAND_ENV_VALUE_BYTES + 1));
        assert!(validate_request(&request).is_err());
        // Each value is individually legal; their encoded aggregate is not.
        request["command_context"]["env"] = json!({
            "A":"x".repeat(MAX_COMMAND_ENV_BYTES / 2),
            "B":"x".repeat(MAX_COMMAND_ENV_BYTES / 2)
        });
        assert!(validate_request(&request).is_err());
    }

    #[test]
    fn command_context_requires_an_explicit_supported_worker_capability() {
        for advertised in [
            None,
            Some(Value::Null),
            Some(json!(true)),
            Some(json!(COMMAND_CONTEXT_VERSION)),
            Some(json!([])),
            Some(json!(["env-cwd-v2"])),
            Some(json!([{ "version":COMMAND_CONTEXT_VERSION }])),
        ] {
            let parent = tempfile::tempdir().unwrap();
            let destination = parent.path().join("refused");
            let mut request = request();
            request["command_context"] = explicit_context();
            let mut peer = fixture(&destination);
            if let Some(value) = advertised {
                peer.replies[0]["command_contexts"] = value;
            }
            let failure =
                receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
            assert!(!failure.execution_may_have_run);
            assert!(failure.detail.contains("env-cwd-v1"));
            assert!(peer.sent.is_empty());
            assert_eq!(peer.replies.len(), 6);
            assert!(!destination.exists());
        }
    }

    #[test]
    fn archive_delivery_negotiates_its_profile_without_requiring_proc_mounts() {
        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("delivery");
        let mut request = request();
        request["dependency_context"] = json!({
            "version":DEPENDENCY_CONTEXT_VERSION, "execution_mode":"rlib"
        });
        request["dependency_execution_host"] = json!(DependencyExecutionHost::LinuxX86_64.as_str());
        let mut peer = fixture(&destination);
        peer.replies[0]["canonical"] = json!(false);
        peer.replies[0]["dependency_contexts"] = json!([DEPENDENCY_CONTEXT_VERSION]);
        peer.replies[0]["dependency_execution_modes"] = json!(["rlib"]);
        let delivery = receive_execution(&mut peer, &request, "worker", &destination).unwrap();
        assert!(delivery.acknowledgments_confirmed);
        assert_eq!(
            peer.sent[0]["dependency_context"],
            DEPENDENCY_CONTEXT_VERSION
        );
        assert_eq!(peer.sent[0]["dependency_execution_mode"], "rlib");
        assert_eq!(peer.sent[1], request);
    }

    #[test]
    fn closed_metadata_delivery_requires_its_exact_context_and_independent_capability() {
        let version = CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION;
        for (requested_version, requested_mode, offered_versions, offered_modes, accepted) in [
            (
                version,
                "closed-metadata",
                json!([version]),
                json!(["closed-metadata"]),
                true,
            ),
            (
                version,
                "closed-metadata",
                json!([version]),
                json!(["metadata", "rlib"]),
                false,
            ),
            (
                version,
                "closed-metadata",
                json!([CANONICAL_WORKSPACE_CONTEXT_VERSION]),
                json!(["closed-metadata"]),
                false,
            ),
            (
                CANONICAL_WORKSPACE_CONTEXT_VERSION,
                "closed-metadata",
                json!([CANONICAL_WORKSPACE_CONTEXT_VERSION]),
                json!(["closed-metadata"]),
                false,
            ),
            (
                CANONICAL_DEPENDENCY_CONTEXT_VERSION,
                "closed-metadata",
                json!([CANONICAL_DEPENDENCY_CONTEXT_VERSION]),
                json!(["closed-metadata"]),
                false,
            ),
            (
                DEPENDENCY_CONTEXT_VERSION,
                "closed-metadata",
                json!([DEPENDENCY_CONTEXT_VERSION]),
                json!(["closed-metadata"]),
                false,
            ),
            (
                version,
                "metadata",
                json!([version]),
                json!(["metadata"]),
                false,
            ),
            (version, "rlib", json!([version]), json!(["rlib"]), false),
        ] {
            let parent = tempfile::tempdir().unwrap();
            let destination = parent.path().join("delivery");
            let mut request = request();
            request["dependency_context"] = json!({
                "version":requested_version, "execution_mode":requested_mode,
            });
            request["dependency_execution_host"] =
                json!(DependencyExecutionHost::LinuxX86_64.as_str());
            let mut peer = fixture(&destination);
            peer.replies[0]["canonical"] = json!(false);
            peer.replies[0]["dependency_contexts"] = offered_versions;
            peer.replies[0]["dependency_execution_modes"] = offered_modes;
            let result = receive_execution(&mut peer, &request, "worker", &destination);
            assert_eq!(
                result.is_ok(),
                accepted,
                "{requested_version}/{requested_mode}: {result:?}"
            );
            if accepted {
                assert_eq!(peer.sent[0]["dependency_context"], version);
                assert_eq!(peer.sent[0]["dependency_execution_mode"], "closed-metadata");
                assert_eq!(peer.sent[1], request);
            } else {
                assert!(
                    peer.sent.is_empty(),
                    "unsupported profile must not dispatch"
                );
                assert!(!destination.exists());
                assert!(!result.unwrap_err().execution_may_have_run);
            }
        }
    }

    #[test]
    fn canonical_dependency_delivery_selects_the_exact_version_before_dispatch() {
        for (version, offered, execution_mode, accepted) in [
            (
                CANONICAL_WORKSPACE_CONTEXT_VERSION,
                json!([CANONICAL_WORKSPACE_CONTEXT_VERSION]),
                "metadata",
                true,
            ),
            (
                CANONICAL_WORKSPACE_CONTEXT_VERSION,
                json!([CANONICAL_WORKSPACE_CONTEXT_VERSION]),
                "rlib",
                true,
            ),
            (
                CANONICAL_WORKSPACE_CONTEXT_VERSION,
                json!([
                    DEPENDENCY_CONTEXT_VERSION,
                    CANONICAL_DEPENDENCY_CONTEXT_VERSION
                ]),
                "metadata",
                false,
            ),
            (
                CANONICAL_DEPENDENCY_CONTEXT_VERSION,
                json!([CANONICAL_DEPENDENCY_CONTEXT_VERSION]),
                "metadata",
                true,
            ),
            (
                CANONICAL_DEPENDENCY_CONTEXT_VERSION,
                json!([DEPENDENCY_CONTEXT_VERSION]),
                "metadata",
                false,
            ),
            (
                DEPENDENCY_CONTEXT_VERSION,
                json!([CANONICAL_DEPENDENCY_CONTEXT_VERSION]),
                "metadata",
                false,
            ),
            (
                CANONICAL_DEPENDENCY_CONTEXT_VERSION,
                json!([
                    DEPENDENCY_CONTEXT_VERSION,
                    CANONICAL_DEPENDENCY_CONTEXT_VERSION
                ]),
                "rlib",
                true,
            ),
            (
                "canonical-dependency-exec-v1",
                json!(["canonical-dependency-exec-v1"]),
                "rlib",
                false,
            ),
        ] {
            let parent = tempfile::tempdir().unwrap();
            let destination = parent.path().join("delivery");
            let mut request = request();
            request["dependency_context"] =
                json!({"version":version,"execution_mode":execution_mode});
            request["dependency_execution_host"] =
                json!(DependencyExecutionHost::LinuxX86_64.as_str());
            let mut peer = fixture(&destination);
            peer.replies[0]["dependency_contexts"] = offered;
            peer.replies[0]["dependency_execution_modes"] = json!(["metadata", "rlib"]);
            let result = receive_execution(&mut peer, &request, "worker", &destination);
            if accepted {
                let delivery = result.unwrap();
                assert!(delivery.acknowledgments_confirmed);
                assert_eq!(peer.sent[0]["dependency_context"], version);
                assert_eq!(peer.sent[0]["dependency_execution_mode"], execution_mode);
                assert_eq!(peer.sent[1], request);
            } else {
                assert!(!result.unwrap_err().execution_may_have_run);
                assert!(peer.sent.is_empty());
                assert!(!destination.exists());
            }
        }
    }

    #[test]
    fn canonical_dependency_recovery_does_not_reauthorize_execution() {
        let no_execution = json!({"dependency_contexts":[],"dependency_execution_modes":[]});
        for execution_mode in ["metadata", "rlib"] {
            let request = json!({"dependency_context":{
                "version":CANONICAL_DEPENDENCY_CONTEXT_VERSION,"execution_mode":execution_mode
            }});
            assert_eq!(
                negotiated_dependency_context(&no_execution, &request, DeliveryMode::Resume)
                    .unwrap(),
                None
            );
            assert!(
                negotiated_dependency_context(&no_execution, &request, DeliveryMode::Execute)
                    .is_err()
            );
        }
    }

    #[test]
    fn compiler_host_delivery_matches_the_compiler_without_rewriting_cross_target_args() {
        for (host, target) in [
            (
                DependencyExecutionHost::LinuxX86_64,
                "aarch64-unknown-linux-gnu",
            ),
            (
                DependencyExecutionHost::LinuxAarch64,
                "x86_64-unknown-linux-gnu",
            ),
        ] {
            let parent = tempfile::tempdir().unwrap();
            let destination = parent.path().join("cross-target");
            let mut request = request();
            request["dependency_context"] = json!({
                "version":DEPENDENCY_CONTEXT_VERSION, "execution_mode":"metadata"
            });
            request["dependency_execution_host"] = json!(host.as_str());
            request["args"] = json!([format!("--target={target}"), "lib.rs"]);
            let mut peer = fixture(&destination);
            peer.replies[0]["dependency_contexts"] = json!([DEPENDENCY_CONTEXT_VERSION]);
            peer.replies[0]["dependency_execution_modes"] = json!(["metadata"]);
            peer.replies[0]["dependency_execution_hosts"] = json!([host.as_str()]);
            let delivery = receive_execution(&mut peer, &request, "worker", &destination).unwrap();
            assert!(delivery.acknowledgments_confirmed);
            assert_eq!(peer.sent[1], request);
            assert_eq!(
                std::fs::read(destination.join("artifacts/a")).unwrap(),
                b"A\0\xffB"
            );
        }
    }

    #[test]
    fn missing_foreign_or_malformed_compiler_host_refuses_before_any_delivery_effect() {
        for advertised in [
            None,
            Some(Value::Null),
            Some(json!(DependencyExecutionHost::LinuxX86_64.as_str())),
            Some(json!([])),
            Some(json!([DependencyExecutionHost::LinuxAarch64.as_str()])),
            Some(json!(["linux-x86_64-v0"])),
            Some(json!([{"host":DependencyExecutionHost::LinuxX86_64.as_str()}])),
            Some(json!([17])),
        ] {
            let parent = tempfile::tempdir().unwrap();
            let destination = parent.path().join("host-refused");
            let mut request = request();
            request["dependency_context"] = json!({
                "version":DEPENDENCY_CONTEXT_VERSION, "execution_mode":"metadata"
            });
            request["dependency_execution_host"] =
                json!(DependencyExecutionHost::LinuxX86_64.as_str());
            request["args"] = json!(["--target=aarch64-unknown-linux-gnu", "lib.rs"]);
            let mut peer = fixture(&destination);
            peer.replies[0]["dependency_contexts"] = json!([DEPENDENCY_CONTEXT_VERSION]);
            peer.replies[0]["dependency_execution_modes"] = json!(["metadata"]);
            if let Some(advertised) = advertised {
                peer.replies[0]["dependency_execution_hosts"] = advertised;
            } else {
                peer.replies[0]
                    .as_object_mut()
                    .unwrap()
                    .remove("dependency_execution_hosts");
            }
            let failure =
                receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
            assert!(!failure.execution_may_have_run);
            assert!(
                failure.detail.contains("required compiler host ISA"),
                "{failure:?}"
            );
            assert!(
                peer.sent.is_empty(),
                "host refusal must precede grants, input upload and execution"
            );
            assert_eq!(
                peer.replies.len(),
                6,
                "only the worker hello may be consumed"
            );
            assert!(!destination.exists());
        }
    }

    #[test]
    fn retained_dependency_recovery_does_not_require_current_compiler_host_compatibility() {
        use super::super::delivery_recovery::{DeliveryTrust, recover_existing_delivery};

        for declared in [false, true] {
            let parent = tempfile::tempdir().unwrap();
            let destination = parent.path().join("host-independent-resume");
            let mut request = request();
            request["dependency_context"] = json!({
                "version":DEPENDENCY_CONTEXT_VERSION, "execution_mode":"metadata"
            });
            if declared {
                request["dependency_execution_host"] =
                    json!(DependencyExecutionHost::LinuxX86_64.as_str());
            }
            let mut peer = resumable(&destination);
            peer.replies[0]["canonical"] = json!(false);
            peer.replies[0]["dependency_execution_hosts"] =
                json!([DependencyExecutionHost::LinuxAarch64.as_str()]);
            let delivery = receive_operation(
                &mut peer,
                &request,
                "worker",
                &destination,
                DeliveryMode::Resume,
            )
            .unwrap();
            assert!(delivery.acknowledgments_confirmed);
            assert_eq!(peer.sent[1], DeliveryMode::Resume.frame(&request));
            assert!(
                !peer
                    .sent
                    .iter()
                    .any(|frame| frame["kind"] == "canonical-exec")
            );
            recover_existing_delivery(&request, "worker", &destination, DeliveryTrust::Loopback)
                .unwrap()
                .unwrap();
            request["dependency_execution_host"] =
                json!(DependencyExecutionHost::LinuxAarch64.as_str());
            assert!(
                recover_existing_delivery(
                    &request,
                    "worker",
                    &destination,
                    DeliveryTrust::Loopback,
                )
                .is_err(),
                "recovery must preserve the originally dispatched host identity"
            );
        }
    }

    #[test]
    fn native_metadata_negotiates_its_input_extension_without_changing_other_modes() {
        for version in [
            CANONICAL_DEPENDENCY_CONTEXT_VERSION,
            CANONICAL_WORKSPACE_CONTEXT_VERSION,
        ] {
            for arguments in [
                json!(["-Lnative=/__rabs/out/cargo/debug/build/leaf/out", "lib.rs"]),
                json!([
                    "-L",
                    "native=/__rabs/out/cargo/debug/build/leaf/out",
                    "-l",
                    "static=leaf",
                    "lib.rs"
                ]),
                json!([
                    "-Lnative=/__rabs/out/cargo/debug/build/leaf/out",
                    "-lstatic=leaf",
                    "lib.rs"
                ]),
            ] {
                let mut request = request();
                request["args"] = arguments;
                request["dependency_context"] =
                    json!({"version":version,"execution_mode":"metadata"});
                let mut hello = json!({
                    "dependency_contexts":[version],
                    "dependency_execution_modes":["metadata", "rlib"],
                });
                assert!(
                    negotiated_dependency_context(&hello, &request, DeliveryMode::Execute).is_err()
                );
                assert_eq!(
                    negotiated_dependency_context(&hello, &request, DeliveryMode::Resume).unwrap(),
                    None
                );
                hello["dependency_native_inputs"] = json!([CANONICAL_NATIVE_METADATA_CAPABILITY]);
                assert_eq!(
                    negotiated_dependency_context(&hello, &request, DeliveryMode::Execute).unwrap(),
                    Some(NegotiatedDependencyContext {
                        version,
                        mode: DependencyExecutionMode::Metadata
                    })
                );
                hello
                    .as_object_mut()
                    .unwrap()
                    .remove("dependency_native_inputs");
                request["dependency_context"]["execution_mode"] = json!("rlib");
                assert!(
                    negotiated_dependency_context(&hello, &request, DeliveryMode::Execute).is_ok()
                );
                request["dependency_context"]["execution_mode"] = json!("metadata");
                request["args"] = json!(["-Ldependency=/__rabs/out/cargo/debug/deps", "lib.rs"]);
                assert!(
                    negotiated_dependency_context(&hello, &request, DeliveryMode::Execute).is_ok()
                );
            }
        }
    }

    #[test]
    fn closed_native_metadata_capability_precedes_grant_upload_and_dispatch() {
        use super::super::source_delivery::SourcePeer;

        let version = CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION;
        for arguments in [
            json!(["-Lnative=/__rabs/out/cargo/debug/build/leaf/out", "lib.rs"]),
            json!(["-l", "static=leaf", "lib.rs"]),
            json!([
                "-L",
                "native=/__rabs/out/cargo/debug/build/leaf/out",
                "-lstatic=leaf",
                "lib.rs"
            ]),
        ] {
            let source = tempfile::tempdir().unwrap();
            let (upload, mut request) = source_request(source.path());
            request["args"] = arguments;
            request["dependency_context"] =
                json!({"version":version, "execution_mode":"closed-metadata"});
            request["dependency_execution_host"] =
                json!(DependencyExecutionHost::LinuxX86_64.as_str());
            for (offered, accepted) in [
                (None, false),
                (Some(Value::Null), false),
                (Some(json!([])), false),
                (Some(json!(CANONICAL_NATIVE_METADATA_CAPABILITY)), false),
                (
                    Some(json!(["canonical-generated-static-metadata-v0"])),
                    false,
                ),
                (
                    Some(json!([
                        CANONICAL_NATIVE_ROOTS_CAPABILITY,
                        CANONICAL_NATIVE_MODIFIERS_CAPABILITY
                    ])),
                    false,
                ),
                (Some(json!([CANONICAL_NATIVE_METADATA_CAPABILITY])), true),
            ] {
                let parent = tempfile::tempdir().unwrap();
                let destination = parent.path().join("delivery");
                let mut peer = fixture(&destination);
                source_replies(&mut peer, &request);
                peer.replies[0]["canonical"] = json!(false);
                peer.replies[0]["dependency_contexts"] = json!([version]);
                peer.replies[0]["dependency_execution_modes"] = json!(["closed-metadata"]);
                if let Some(offered) = offered {
                    peer.replies[0]["dependency_native_inputs"] = offered;
                }
                let result = receive_execution(
                    &mut SourcePeer::new(&mut peer, &upload, &request).unwrap(),
                    &request,
                    "worker",
                    &destination,
                );
                if accepted {
                    let delivery = result.unwrap();
                    assert!(delivery.acknowledgments_confirmed);
                    assert_eq!(peer.sent[0]["dependency_context"], version);
                    assert_eq!(peer.sent[0]["dependency_execution_mode"], "closed-metadata");
                    assert_eq!(peer.sent[4], request);
                } else {
                    let failure = result.unwrap_err();
                    assert!(!failure.execution_may_have_run);
                    assert!(failure.detail.contains("static native metadata capability"));
                    assert!(peer.sent.is_empty());
                    assert!(!destination.exists());
                    assert_eq!(peer.replies.len(), 9, "only the hello may have been read");
                }
            }
            assert_eq!(
                negotiated_dependency_context(&json!({}), &request, DeliveryMode::Resume).unwrap(),
                None,
                "sealed-result recovery must not acquire new execution authority"
            );
        }
    }

    const CANONICAL_NATIVE_MODIFIER_PROFILES: [(&str, &str); 5] = [
        (CANONICAL_DEPENDENCY_CONTEXT_VERSION, "metadata"),
        (CANONICAL_DEPENDENCY_CONTEXT_VERSION, "rlib"),
        (CANONICAL_WORKSPACE_CONTEXT_VERSION, "metadata"),
        (CANONICAL_WORKSPACE_CONTEXT_VERSION, "rlib"),
        (
            CANONICAL_WORKSPACE_CLOSED_METADATA_CONTEXT_VERSION,
            "closed-metadata",
        ),
    ];

    #[test]
    fn static_native_modifier_projection_requires_its_own_capability_in_every_mode() {
        for (version, mode) in CANONICAL_NATIVE_MODIFIER_PROFILES {
            for (roots, arguments) in [
                (
                    json!([]),
                    json!([
                        "-Lnative=/__rabs/out/cargo/debug/build/consumer/out",
                        "-lstatic:+bundle=own",
                        "lib.rs"
                    ]),
                ),
                (
                    json!([{"path":"/__rabs/out/cargo/debug/build/provider/out",
                        "prefix":"native/0000", "directories":[]}]),
                    json!([
                        "-L",
                        "native=/__rabs/out/cargo/debug/build/provider/out",
                        "-l",
                        "static:+bundle,+verbatim,+whole-archive=vendor-native.a",
                        "lib.rs"
                    ]),
                ),
                (
                    json!([{"path":"/__rabs/out/cargo/debug/build/provider/out",
                        "prefix":"native/0000", "directories":[]}]),
                    json!([
                        "-Lnative=/__rabs/out/cargo/debug/build/consumer/out",
                        "-lstatic:+bundle=own",
                        "-Lnative=/__rabs/out/cargo/debug/build/provider/out",
                        "-l",
                        "static:+verbatim,-whole-archive=vendor-native.a",
                        "lib.rs"
                    ]),
                ),
            ] {
                // Placement has no source bytes or request ID yet. The same
                // required capability must follow generated, foreign and mixed
                // roots, including attached and separate native-library flags.
                let projection = json!({
                    "program":"rustc", "args":arguments,
                    "dependency_execution_host":"linux-x86_64-v1",
                    "dependency_context":{
                        "version":version, "execution_mode":mode, "native_roots":roots,
                    },
                });
                let mut hello =
                    fixture(Path::new("/unused-native-modifier-projection")).replies[0].clone();
                hello["dependency_contexts"] = json!([version]);
                hello["dependency_execution_modes"] = json!([mode]);
                for unsupported in [
                    json!([
                        CANONICAL_NATIVE_METADATA_CAPABILITY,
                        CANONICAL_NATIVE_ROOTS_CAPABILITY
                    ]),
                    json!([
                        CANONICAL_NATIVE_METADATA_CAPABILITY,
                        CANONICAL_NATIVE_ROOTS_CAPABILITY,
                        "canonical-generated-static-modifiers-v0"
                    ]),
                    json!([
                        CANONICAL_NATIVE_METADATA_CAPABILITY,
                        CANONICAL_NATIVE_ROOTS_CAPABILITY,
                        {"profile":CANONICAL_NATIVE_MODIFIERS_CAPABILITY}
                    ]),
                ] {
                    hello["dependency_native_inputs"] = unsupported;
                    let error =
                        validate_worker_execution_capabilities(&hello, &projection).unwrap_err();
                    assert!(
                        error
                            .to_string()
                            .contains("static native modifiers capability"),
                        "{version}/{mode}: {error}"
                    );
                }
                hello["dependency_native_inputs"] = json!([
                    CANONICAL_NATIVE_METADATA_CAPABILITY,
                    CANONICAL_NATIVE_ROOTS_CAPABILITY,
                    CANONICAL_NATIVE_MODIFIERS_CAPABILITY
                ]);
                validate_worker_execution_capabilities(&hello, &projection).unwrap();
            }
        }
    }

    #[test]
    fn static_native_modifiers_preserve_native_requirements_and_bare_static_compatibility() {
        for (version, mode) in CANONICAL_NATIVE_MODIFIER_PROFILES {
            let mut projection = json!({
                "program":"rustc",
                "args":["-Lnative=/__rabs/out/cargo/debug/build/provider/out",
                    "-lstatic:+bundle=provider", "lib.rs"],
                "dependency_execution_host":"linux-x86_64-v1",
                "dependency_context":{
                    "version":version, "execution_mode":mode,
                    "native_roots":[{"path":"/__rabs/out/cargo/debug/build/provider/out",
                        "prefix":"native/0000", "directories":[]}]
                }
            });
            let mut hello =
                fixture(Path::new("/unused-native-modifier-requirements")).replies[0].clone();
            hello["dependency_contexts"] = json!([version]);
            hello["dependency_execution_modes"] = json!([mode]);
            hello["dependency_native_inputs"] = json!([
                CANONICAL_NATIVE_METADATA_CAPABILITY,
                CANONICAL_NATIVE_MODIFIERS_CAPABILITY
            ]);
            assert!(
                validate_worker_execution_capabilities(&hello, &projection)
                    .unwrap_err()
                    .to_string()
                    .contains("propagated native roots capability")
            );
            hello["dependency_native_inputs"] = json!([
                CANONICAL_NATIVE_ROOTS_CAPABILITY,
                CANONICAL_NATIVE_MODIFIERS_CAPABILITY
            ]);
            let result = validate_worker_execution_capabilities(&hello, &projection);
            if matches!(mode, "metadata" | "closed-metadata") {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("static native metadata capability")
                );
            } else {
                result.unwrap();
            }

            hello["dependency_native_inputs"] = json!([
                CANONICAL_NATIVE_METADATA_CAPABILITY,
                CANONICAL_NATIVE_ROOTS_CAPABILITY
            ]);
            projection["args"] = json!([
                "-Lnative=/__rabs/out/cargo/debug/build/provider/out",
                "-l",
                "static=provider",
                "lib.rs"
            ]);
            validate_worker_execution_capabilities(&hello, &projection).unwrap();
            // A literal cfg value resembling -l is not a native-library flag.
            // Capability projection must use the invocation parser, not scan
            // arbitrary arguments for a native modifier substring.
            projection["args"] = json!([
                "--cfg",
                "native_hint=\"-lstatic:+verbatim=vendor-native.a\"",
                "lib.rs"
            ]);
            projection["dependency_context"]["native_roots"] = json!([]);
            hello
                .as_object_mut()
                .unwrap()
                .remove("dependency_native_inputs");
            validate_worker_execution_capabilities(&hello, &projection).unwrap();
        }
    }

    #[test]
    fn static_native_modifier_handshake_precedes_upload_and_preserves_raw_argv() {
        use super::super::source_delivery::SourcePeer;

        for (version, mode) in CANONICAL_NATIVE_MODIFIER_PROFILES {
            let source = tempfile::tempdir().unwrap();
            let (upload, mut request) = source_request(source.path());
            request["dependency_context"] = json!({"version":version,"execution_mode":mode});
            request["dependency_execution_host"] =
                json!(DependencyExecutionHost::LinuxX86_64.as_str());
            request["args"] = json!([
                "-L",
                "native=/__rabs/out/cargo/debug/build/consumer/out",
                "-l",
                "static:+bundle,+verbatim,-whole-archive=vendor-native.a",
                "-lstatic:-verbatim,+whole-archive=other",
                "lib.rs"
            ]);
            for supported in [false, true] {
                let parent = tempfile::tempdir().unwrap();
                let destination = parent.path().join("delivery");
                let mut peer = fixture(&destination);
                source_replies(&mut peer, &request);
                peer.replies[0]["dependency_contexts"] = json!([version]);
                peer.replies[0]["dependency_execution_modes"] = json!([mode]);
                peer.replies[0]["dependency_native_inputs"] = json!([
                    CANONICAL_NATIVE_METADATA_CAPABILITY,
                    if supported {
                        CANONICAL_NATIVE_MODIFIERS_CAPABILITY
                    } else {
                        "canonical-generated-static-modifiers-v0"
                    }
                ]);
                let result = receive_execution(
                    &mut SourcePeer::new(&mut peer, &upload, &request).unwrap(),
                    &request,
                    "worker",
                    &destination,
                );
                if supported {
                    let delivered = result.unwrap();
                    assert!(delivered.acknowledgments_confirmed);
                    assert_eq!(peer.sent[0]["dependency_context"], version);
                    assert_eq!(peer.sent[0]["dependency_execution_mode"], mode);
                    assert_eq!(peer.sent[4], request);
                    assert_eq!(
                        delivered.receipt["request_sha256"],
                        hash(&serde_json::to_vec(&request).unwrap())
                    );
                } else {
                    let failure = result.unwrap_err();
                    assert!(!failure.execution_may_have_run);
                    assert!(
                        failure
                            .detail
                            .contains("static native modifiers capability")
                    );
                    assert!(!destination.exists());
                    assert!(
                        peer.sent.is_empty(),
                        "no grant, upload or execution before negotiation"
                    );
                    assert_eq!(peer.replies.len(), 9, "only the hello may have been read");
                }
            }

            // Reconciliation retrieves the previously sealed request; it must
            // not demand a restarted worker's current execution capabilities.
            let parent = tempfile::tempdir().unwrap();
            let destination = parent.path().join("resumed");
            let mut peer = resumable(&destination);
            peer.replies[0]["canonical"] = json!(false);
            let delivered = receive_operation(
                &mut peer,
                &request,
                "worker",
                &destination,
                DeliveryMode::Resume,
            )
            .unwrap();
            assert!(delivered.acknowledgments_confirmed);
            assert_eq!(peer.sent[1], DeliveryMode::Resume.frame(&request));
            assert!(peer.sent[0].get("dependency_context").is_none());
            assert!(
                !peer
                    .sent
                    .iter()
                    .any(|frame| frame["kind"] == "canonical-exec")
            );
        }
    }

    #[test]
    fn propagated_native_roots_require_explicit_capability_before_any_effect() {
        for version in [
            CANONICAL_DEPENDENCY_CONTEXT_VERSION,
            CANONICAL_WORKSPACE_CONTEXT_VERSION,
        ] {
            for mode in ["metadata", "rlib"] {
                let parent = tempfile::tempdir().unwrap();
                let destination = parent.path().join("refused-native-roots");
                let mut request = request();
                request["dependency_context"] = json!({
                    "version":version, "execution_mode":mode,
                    "native_roots":[{"path":"/__rabs/out/cargo/debug/build/provider/out", "prefix":"native/0000", "directories":[]}]
                });
                request["dependency_execution_host"] =
                    json!(DependencyExecutionHost::LinuxX86_64.as_str());
                request["args"] = json!([
                    "-Lnative=/__rabs/out/cargo/debug/build/provider/out",
                    "lib.rs"
                ]);
                let mut peer = fixture(&destination);
                peer.replies[0]["dependency_contexts"] = json!([version]);
                peer.replies[0]["dependency_execution_modes"] = json!(["metadata", "rlib"]);
                peer.replies[0]["dependency_native_inputs"] =
                    json!([CANONICAL_NATIVE_METADATA_CAPABILITY]);
                let mut hello = peer.replies[0].clone();
                let failure =
                    receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
                assert!(!failure.execution_may_have_run);
                assert!(
                    failure
                        .detail
                        .contains("propagated native roots capability")
                );
                assert!(peer.sent.is_empty());
                assert!(!destination.exists());

                hello["dependency_native_inputs"] = json!([
                    CANONICAL_NATIVE_METADATA_CAPABILITY,
                    CANONICAL_NATIVE_ROOTS_CAPABILITY
                ]);
                assert!(
                    negotiated_dependency_context(&hello, &request, DeliveryMode::Execute).is_ok()
                );
                assert_eq!(
                    negotiated_dependency_context(&json!({}), &request, DeliveryMode::Resume)
                        .unwrap(),
                    None
                );
            }
        }
    }

    #[test]
    fn missing_native_metadata_capability_refuses_before_disk_upload_or_dispatch() {
        for version in [
            CANONICAL_DEPENDENCY_CONTEXT_VERSION,
            CANONICAL_WORKSPACE_CONTEXT_VERSION,
        ] {
            for offered in [
                Value::Null,
                json!(CANONICAL_NATIVE_METADATA_CAPABILITY),
                json!([]),
                json!(["canonical-generated-static-rlib-v1"]),
                json!([{"profile":CANONICAL_NATIVE_METADATA_CAPABILITY}]),
            ] {
                let parent = tempfile::tempdir().unwrap();
                let destination = parent.path().join("refused-native-metadata");
                let mut request = request();
                request["dependency_context"] =
                    json!({"version":version,"execution_mode":"metadata"});
                request["dependency_execution_host"] =
                    json!(DependencyExecutionHost::LinuxX86_64.as_str());
                request["args"] = json!([
                    "-Lnative=/__rabs/out/cargo/debug/build/leaf/out",
                    "-lstatic=leaf",
                    "lib.rs"
                ]);
                let mut peer = fixture(&destination);
                peer.replies[0]["dependency_contexts"] = json!([version]);
                peer.replies[0]["dependency_execution_modes"] = json!(["metadata", "rlib"]);
                peer.replies[0]["dependency_native_inputs"] = offered;
                let failure =
                    receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
                assert!(!failure.execution_may_have_run);
                assert!(failure.detail.contains("static native metadata capability"));
                assert!(
                    peer.sent.is_empty(),
                    "no grant, input transfer or execution may precede negotiation"
                );
                assert!(!destination.exists());
            }
        }
    }

    #[test]
    fn canonical_archive_requires_both_the_version_and_measured_archive_capability() {
        let request = json!({"dependency_context":{
            "version":CANONICAL_DEPENDENCY_CONTEXT_VERSION,"execution_mode":"rlib"
        }});
        for hello in [
            json!({"dependency_contexts":[CANONICAL_DEPENDENCY_CONTEXT_VERSION],
                "dependency_execution_modes":["metadata"]}),
            json!({"dependency_contexts":["canonical-dependency-exec-v1"],
                "dependency_execution_modes":["metadata","rlib"]}),
        ] {
            assert!(
                negotiated_dependency_context(&hello, &request, DeliveryMode::Execute).is_err()
            );
        }
        let hello = json!({"canonical":false,
            "dependency_contexts":[CANONICAL_DEPENDENCY_CONTEXT_VERSION],
            "dependency_execution_modes":["rlib"]});
        assert_eq!(
            negotiated_dependency_context(&hello, &request, DeliveryMode::Execute).unwrap(),
            Some(NegotiatedDependencyContext {
                version: CANONICAL_DEPENDENCY_CONTEXT_VERSION,
                mode: DependencyExecutionMode::Rlib,
            })
        );
    }

    #[test]
    fn missing_or_wrong_archive_capability_refuses_before_disk_or_dispatch() {
        for advertised in [
            None,
            Some(Value::Null),
            Some(json!("rlib")),
            Some(json!([])),
            Some(json!(["metadata"])),
            Some(json!([{"mode":"rlib"}])),
        ] {
            let parent = tempfile::tempdir().unwrap();
            let destination = parent.path().join("refused");
            let mut request = request();
            request["dependency_context"] = json!({
                "version":DEPENDENCY_CONTEXT_VERSION, "execution_mode":"rlib"
            });
            request["dependency_execution_host"] =
                json!(DependencyExecutionHost::LinuxX86_64.as_str());
            let mut peer = fixture(&destination);
            peer.replies[0]["dependency_contexts"] = json!([DEPENDENCY_CONTEXT_VERSION]);
            if let Some(value) = advertised {
                peer.replies[0]["dependency_execution_modes"] = value;
            }
            let failure =
                receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
            assert!(!failure.execution_may_have_run);
            assert!(
                failure
                    .detail
                    .contains("measured dependency execution mode")
            );
            assert!(peer.sent.is_empty());
            assert!(!destination.exists());
        }
    }

    #[test]
    fn archive_capability_cannot_authorize_metadata_or_whole_command_execution() {
        for dependency in [false, true] {
            let parent = tempfile::tempdir().unwrap();
            let destination = parent.path().join("refused");
            let mut request = request();
            if dependency {
                request["dependency_context"] = json!({
                    "version":DEPENDENCY_CONTEXT_VERSION, "execution_mode":"metadata"
                });
                request["dependency_execution_host"] =
                    json!(DependencyExecutionHost::LinuxX86_64.as_str());
            }
            let mut peer = fixture(&destination);
            peer.replies[0]["canonical"] = json!(false);
            peer.replies[0]["dependency_contexts"] = json!([DEPENDENCY_CONTEXT_VERSION]);
            peer.replies[0]["dependency_execution_modes"] = json!(["metadata", "rlib"]);
            let failure =
                receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
            assert!(!failure.execution_may_have_run);
            assert!(peer.sent.is_empty());
            assert!(!destination.exists());
        }
    }

    #[test]
    fn toolchain_binding_requires_worker_support_before_any_upload_or_dispatch() {
        use super::super::source_delivery::SourcePeer;
        let source = tempfile::tempdir().unwrap();
        let (upload, mut request) = source_request(source.path());
        let identity = ToolchainIdentity {
            sha256: [0xab; 32],
            files: 12,
            bytes: 345,
        };
        request["toolchain_identity"] = toolchain_identity_value(&identity);
        assert_eq!(toolchain_identity(&request).unwrap(), Some(identity));
        for supported in [false, true] {
            let parent = tempfile::tempdir().unwrap();
            let destination = parent.path().join("delivery");
            let mut peer = fixture(&destination);
            source_replies(&mut peer, &request);
            if supported {
                peer.replies[0]["toolchain_datasets"] = json!([TOOLCHAIN_DATASET_VERSION]);
            }
            let result = receive_execution(
                &mut SourcePeer::new(&mut peer, &upload, &request).unwrap(),
                &request,
                "worker",
                &destination,
            );
            if supported {
                let delivery = result.unwrap();
                assert_eq!(peer.sent[4], request);
                assert_eq!(
                    delivery.receipt["request_sha256"],
                    hash(&serde_json::to_vec(&request).unwrap())
                );
            } else {
                let failure = result.unwrap_err();
                assert!(!failure.execution_may_have_run);
                assert!(failure.detail.contains(TOOLCHAIN_DATASET_VERSION));
                assert!(peer.sent.is_empty());
                assert!(!destination.exists());
            }
        }
    }

    #[test]
    fn toolchain_binding_resume_uses_exact_request_without_requiring_execution_capability() {
        use super::super::delivery_recovery::{DeliveryTrust, recover_existing_delivery};
        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("resumed");
        let mut request = request();
        request["toolchain_identity"] = toolchain_identity_value(&ToolchainIdentity {
            sha256: [0xab; 32],
            files: 12,
            bytes: 345,
        });
        let mut peer = resumable(&destination);
        assert!(peer.replies[0].get("toolchain_datasets").is_none());
        receive_operation(
            &mut peer,
            &request,
            "worker",
            &destination,
            DeliveryMode::Resume,
        )
        .unwrap();
        assert_eq!(peer.sent[1], DeliveryMode::Resume.frame(&request));
        recover_existing_delivery(&request, "worker", &destination, DeliveryTrust::Loopback)
            .unwrap()
            .unwrap();
        request["toolchain_identity"]["sha256"] = json!("cd".repeat(32));
        assert!(
            recover_existing_delivery(&request, "worker", &destination, DeliveryTrust::Loopback)
                .is_err()
        );
    }

    #[test]
    fn invalid_toolchain_identity_refuses_before_receiving_a_worker_hello() {
        for invalid in [
            Value::Null,
            json!({"version":"v2","sha256":"ab".repeat(32),"files":12,"bytes":345}),
            json!({"version":TOOLCHAIN_DATASET_VERSION,"sha256":"AB".repeat(32),"files":12,"bytes":345}),
            json!({"version":TOOLCHAIN_DATASET_VERSION,"sha256":"ab".repeat(32),"files":12.5,"bytes":345}),
            json!({"version":TOOLCHAIN_DATASET_VERSION,"sha256":"ab".repeat(32),"files":12}),
            json!({"version":TOOLCHAIN_DATASET_VERSION,"sha256":"ab".repeat(32),"files":12,"bytes":345,"extra":true}),
        ] {
            let parent = tempfile::tempdir().unwrap();
            let destination = parent.path().join("refused");
            let mut request = request();
            request["toolchain_identity"] = invalid;
            let mut peer = fixture(&destination);
            let reply_count = peer.replies.len();
            assert!(
                !receive_execution(&mut peer, &request, "worker", &destination)
                    .unwrap_err()
                    .execution_may_have_run
            );
            assert_eq!(peer.replies.len(), reply_count);
            assert!(peer.sent.is_empty());
            assert!(!destination.exists());
        }
    }

    #[test]
    fn toolchain_transfer_requires_source_identity_and_excludes_host_path_fallback() {
        let source = tempfile::tempdir().unwrap();
        let (_, mut request) = source_request(source.path());
        request["toolchain_transfer"] = json!("toolchain-tree-v1");
        request["toolchain_identity"] = toolchain_identity_value(&ToolchainIdentity {
            sha256: [0xab; 32],
            files: 1,
            bytes: 12,
        });
        assert!(
            validate_request(&request).is_err(),
            "worker backing and transfer cannot coexist"
        );
        request.as_object_mut().unwrap().remove("toolchain_backing");
        validate_request(&request).unwrap();
        for field in ["toolchain_identity", "source_manifest"] {
            let mut incomplete = request.clone();
            incomplete.as_object_mut().unwrap().remove(field);
            assert!(validate_request(&incomplete).is_err(), "{field}");
        }
        for selection in [Value::Null, json!(true), json!("toolchain-tree-v2")] {
            request["toolchain_transfer"] = selection;
            assert!(validate_request(&request).is_err());
        }
    }

    #[test]
    fn unsupported_toolchain_transport_refuses_before_admission_or_dispatch() {
        let source = tempfile::tempdir().unwrap();
        let (_, mut request) = source_request(source.path());
        request.as_object_mut().unwrap().remove("toolchain_backing");
        request["toolchain_transfer"] = json!("toolchain-tree-v1");
        request["toolchain_identity"] = toolchain_identity_value(&ToolchainIdentity {
            sha256: [0xab; 32],
            files: 1,
            bytes: 12,
        });
        let owner = tempfile::tempdir().unwrap();
        let destination = owner.path().join("delivery");
        let mut peer = fixture(&destination);
        peer.replies[0]["toolchain_datasets"] = json!([TOOLCHAIN_DATASET_VERSION]);
        let failure = receive_execution(&mut peer, &request, "worker", &destination).unwrap_err();
        assert!(!failure.execution_may_have_run);
        assert!(failure.detail.contains("toolchain-tree-v1"));
        assert!(peer.sent.is_empty());
        assert!(!destination.exists());
    }

    #[test]
    fn source_upload_cannot_precede_command_context_capability_admission() {
        use super::super::source_delivery::SourcePeer;

        let source = tempfile::tempdir().unwrap();
        let (upload, request) = source_request(source.path());
        let mut request = request;
        request["command_context"] = explicit_context();
        for supported in [false, true] {
            let parent = tempfile::tempdir().unwrap();
            let destination = parent.path().join("delivery");
            let mut peer = fixture(&destination);
            source_replies(&mut peer, &request);
            if supported {
                peer.replies[0]["command_contexts"] = json!([COMMAND_CONTEXT_VERSION]);
            }
            let result = receive_execution(
                &mut SourcePeer::new(&mut peer, &upload, &request).unwrap(),
                &request,
                "worker",
                &destination,
            );
            if supported {
                let delivery = result.unwrap();
                assert!(delivery.acknowledgments_confirmed);
                assert_eq!(peer.sent[4], request);
                assert_eq!(peer.sent[4]["command_context"], explicit_context());
                assert_eq!(
                    delivery.receipt["request_sha256"],
                    hash(&serde_json::to_vec(&request).unwrap())
                );
            } else {
                assert!(!result.unwrap_err().execution_may_have_run);
                assert!(!destination.exists());
                assert!(peer.sent.is_empty());
            }
        }
    }

    #[test]
    fn context_resume_requires_exact_identity_not_current_execution_capability() {
        use super::super::delivery_recovery::{DeliveryTrust, recover_existing_delivery};

        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("resumed");
        let mut request = request();
        request["command_context"] = explicit_context();
        let mut peer = resumable(&destination);
        peer.replies[0]["canonical"] = json!(false);
        assert!(peer.replies[0].get("command_contexts").is_none());
        let delivery = receive_operation(
            &mut peer,
            &request,
            "worker",
            &destination,
            DeliveryMode::Resume,
        )
        .unwrap();
        assert!(delivery.acknowledgments_confirmed);
        assert_eq!(peer.sent[1], DeliveryMode::Resume.frame(&request));
        assert!(
            !peer
                .sent
                .iter()
                .any(|frame| frame["kind"] == "canonical-exec")
        );
        recover_existing_delivery(&request, "worker", &destination, DeliveryTrust::Loopback)
            .unwrap()
            .unwrap();
        for field in ["cwd", "env"] {
            let mut changed = request.clone();
            if field == "cwd" {
                changed["command_context"]["cwd"] = json!("/__rabs/workspace/other");
            } else {
                changed["command_context"]["env"]["EMPTY"] = json!("now-present");
            }
            assert!(
                recover_existing_delivery(
                    &changed,
                    "worker",
                    &destination,
                    DeliveryTrust::Loopback,
                )
                .is_err()
            );
        }
    }

    fn heartbeat() -> Value {
        json!({"kind":"heartbeat", "worker_id":"worker","active_request_id":7})
    }

    #[test]
    fn paced_heartbeats_do_not_impose_a_lifetime_limit_on_long_execution() {
        let parent = tempfile::tempdir().unwrap();
        let mut peer = fixture(&parent.path().join("unused"));
        peer.replies = std::iter::repeat_with(heartbeat).take(4096).collect();
        let terminal = json!({"kind":"exec-result", "request_id":7});
        peer.replies.push_back(terminal.clone());
        let mut clock = Instant::now();
        let result = receive_with_clock(&mut peer, "worker", || {
            let observed = clock;
            clock += HEARTBEAT_WINDOW;
            observed
        })
        .unwrap();
        assert_eq!(result, terminal);
        assert!(peer.replies.is_empty());
        assert!(peer.sent.is_empty());
    }

    #[test]
    fn heartbeat_flood_is_bounded_at_the_exact_window_boundary() {
        let parent = tempfile::tempdir().unwrap();
        let start = Instant::now();
        for renew in [false, true] {
            let mut peer = fixture(&parent.path().join("unused"));
            peer.replies = std::iter::repeat_with(heartbeat)
                .take(MAX_HEARTBEAT_BURST + 1)
                .collect();
            peer.replies
                .push_back(json!({"kind":"exec-result", "request_id":7}));
            let mut observations = 0;
            let result = receive_with_clock(&mut peer, "worker", || {
                let elapsed = if observations > MAX_HEARTBEAT_BURST {
                    if renew {
                        HEARTBEAT_WINDOW
                    } else {
                        HEARTBEAT_WINDOW - Duration::from_nanos(1)
                    }
                } else {
                    Duration::ZERO
                };
                observations += 1;
                start + elapsed
            });
            if renew {
                assert_eq!(result.unwrap()["kind"], "exec-result");
                assert!(peer.replies.is_empty());
            } else {
                let error = result.unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                assert!(error.to_string().contains("heartbeat window"));
                assert_eq!(peer.replies.len(), 1);
            }
            assert!(peer.sent.is_empty());
        }
    }

    #[test]
    fn sustained_telemetry_does_not_mask_a_transport_deadline() {
        struct ExpiringPeer {
            remaining: usize,
        }
        impl WorkerPeer for ExpiringPeer {
            fn send(&mut self, _: &Value) -> io::Result<()> {
                panic!("waiting for a result must not send a retry");
            }
            fn receive(&mut self) -> io::Result<Value> {
                if self.remaining == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "absolute phase deadline",
                    ));
                }
                self.remaining -= 1;
                Ok(heartbeat())
            }
        }
        let mut peer = ExpiringPeer { remaining: 256 };
        let mut clock = Instant::now();
        let error = receive_with_clock(&mut peer, "worker", || {
            let observed = clock;
            clock += HEARTBEAT_WINDOW;
            observed
        })
        .unwrap_err();
        assert_eq!(peer.remaining, 0);
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "absolute phase deadline");
    }

    #[test]
    fn full_heartbeat_burst_preserves_complete_delivery_and_release_order() {
        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("delivery");
        let mut peer = fixture(&destination);
        for _ in 0..MAX_HEARTBEAT_BURST {
            peer.replies.insert(1, heartbeat());
        }
        let delivery = receive_execution(&mut peer, &request(), "worker", &destination).unwrap();
        assert!(delivery.acknowledgments_confirmed);
        assert!(peer.replies.is_empty());
        assert_eq!(
            std::fs::read(destination.join("artifacts/a")).unwrap(),
            b"A\0\xffB"
        );
        assert_eq!(
            peer.sent
                .iter()
                .filter(|frame| frame["kind"] == "canonical-exec")
                .count(),
            1
        );
        assert_eq!(delivery.receipt["publication_authorized"], false);
    }

    #[test]
    fn foreign_heartbeat_never_releases_outputs_or_reexecutes() {
        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("delivery");
        let mut peer = fixture(&destination);
        let mut foreign = heartbeat();
        foreign["worker_id"] = json!("another-worker");
        peer.replies.insert(1, foreign);
        let failure = receive_execution(&mut peer, &request(), "worker", &destination).unwrap_err();
        assert!(failure.execution_may_have_run);
        assert!(failure.detail.contains("foreign heartbeat"));
        assert!(no_ack(&peer));
        assert!(!destination.join("delivery.json").exists());
        assert_eq!(
            peer.sent
                .iter()
                .filter(|frame| frame["kind"] == "canonical-exec")
                .count(),
            1
        );
    }
}
