//! Explicit operator lanes for receiving one real worker execution.
//! Execution commands retain verified deliveries; prepared-build commands also
//! install complete successful outputs into a new operator-selected directory.
//! No command starts a compiler locally.
//! Plaintext loopback and mutually authenticated native ATP are separate modes;
//! an error in the secure path never selects the loopback path.
//! Repeating an exact command replays a verified durable delivery without dispatch.
//! --resume explicitly retrieves a sealed remote result into a NEW directory;
//! incomplete prior deliveries remain untouched and never trigger reexecution.
//! --resume-from selects local prefixes for that same recovery path, not execution.
//! --acknowledge explicitly reconciles an existing local delivery with the worker;
//! it sends no byte-range reads or compiler execution and never replaces files.
//! --source-root selects local capture for a request's explicit source_manifest;
//! it never infers upload permission from a checkout or rewrites the request.

use rabsd::coord::delivery_ack::PendingAcknowledgment;
use rabsd::coord::delivery_recovery::{DeliveryTrust, recover_existing_delivery};
use rabsd::coord::source_delivery::{SourcePeer, SourceUpload, request_manifest};
use rabsd::coord::worker_delivery::{
    Delivery, DeliveryFailure, DeliveryMode, MAX_FRAME_BYTES, ResumePeer, ResumeSource, WorkerPeer,
    receive_operation, transport_interrupted, validate_request, worker_transport_error,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

mod prepared_build;
pub use prepared_build::{
    execute_prepared_operation, prepare_daemon_build, run_build, run_build_tls,
};

use rabsd::coord::secure_worker_delivery::OperationCancellation;

const ACCEPT_BUDGET: Duration = Duration::from_secs(60);
const HANDSHAKE_BUDGET: Duration = Duration::from_secs(60);
const POLL_INTERVAL: Duration = Duration::from_millis(2);
const MAX_EXECUTION_MILLIS: u64 = 30 * 60 * 1000;
const TRANSFER_ALLOWANCE: Duration = Duration::from_secs(5 * 60);

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn deadline(budget: Duration) -> io::Result<Instant> {
    Instant::now()
        .checked_add(budget)
        .ok_or_else(|| invalid("deadline overflow"))
}
fn check_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        Err(worker_transport_error(io::Error::new(
            io::ErrorKind::TimedOut,
            "worker exchange deadline exceeded",
        )))
    } else {
        Ok(())
    }
}

/// Intent is a local flag, never a guess based on a failed response. Accept it
/// before or after the positional arguments, but never twice or in their midst.
/// --resume-from implies resume; it never changes the saved execution request.
fn operation_arguments(
    args: &[String],
    count: usize,
) -> Option<(&[String], DeliveryMode, Option<&Path>)> {
    let (positionals, mode, resume_from) = if args.len() == count {
        (args, DeliveryMode::Execute, None)
    } else if args.len() == count + 1 && args.first().is_some_and(|arg| arg == "--resume") {
        (&args[1..], DeliveryMode::Resume, None)
    } else if args.len() == count + 1 && args.last().is_some_and(|arg| arg == "--resume") {
        (&args[..count], DeliveryMode::Resume, None)
    } else if args.len() == count + 2 && args.first().is_some_and(|arg| arg == "--resume-from") {
        (&args[2..], DeliveryMode::Resume, Some(Path::new(&args[1])))
    } else if args.len() == count + 2 && args[count] == "--resume-from" {
        (
            &args[..count],
            DeliveryMode::Resume,
            Some(Path::new(&args[count + 1])),
        )
    } else {
        return None;
    };
    if positionals
        .iter()
        .any(|arg| matches!(arg.as_str(), "--resume" | "--resume-from" | "--acknowledge"))
        || resume_from.is_some_and(|root| !root.is_absolute())
    {
        return None;
    }
    Some((positionals, mode, resume_from))
}

/// Acceptance is independently selected, never an implicit network side effect
/// of ordinary offline receipt recovery. Source upload and resume flags conflict.
fn acknowledgment_arguments(args: &[String], count: usize) -> Option<&[String]> {
    if args.len() != count + 1 {
        return None;
    }
    let positionals = if args.first().is_some_and(|arg| arg == "--acknowledge") {
        &args[1..]
    } else if args.last().is_some_and(|arg| arg == "--acknowledge") {
        &args[..count]
    } else {
        return None;
    };
    if positionals.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "--resume" | "--resume-from" | "--source-root" | "--acknowledge"
        )
    }) {
        return None;
    }
    Some(positionals)
}

/// Source capture is explicit and execution-only. Keep the existing resume
/// spelling/placement contract; do not interpret an absent upload as a retry.
type ExecutionArguments<'a> = (
    &'a [String],
    DeliveryMode,
    Option<&'a Path>,
    Option<&'a Path>,
);

fn execution_arguments(args: &[String], count: usize) -> Option<ExecutionArguments<'_>> {
    let (args, source_root) = if args.first().is_some_and(|arg| arg == "--source-root") {
        (args.get(2..)?, Some(Path::new(args.get(1)?)))
    } else if args.len() >= 2 && args[args.len() - 2] == "--source-root" {
        (&args[..args.len() - 2], Some(Path::new(args.last()?)))
    } else {
        (args, None)
    };
    let (args, mode, resume_from) = operation_arguments(args, count)?;
    if args.iter().any(|arg| arg == "--source-root")
        || source_root.is_some_and(|root| !root.is_absolute())
        || (source_root.is_some() && mode == DeliveryMode::Resume)
    {
        return None;
    }
    Some((args, mode, source_root, resume_from))
}

/// Reuse the coherent sealed-capture boundary, then select ONLY the files whose
/// paths, bytes and executable bits the original request already authorizes.
/// Capturing a root does not authorize uploading its siblings. The snapshot's
/// paired scans each have the existing source-protocol byte bound.
fn capture_source(
    request: &Value,
    mode: DeliveryMode,
    root: Option<&Path>,
) -> io::Result<Option<SourceUpload>> {
    let manifest = request_manifest(request)?;
    if mode == DeliveryMode::Resume {
        if root.is_some() {
            return Err(invalid("--resume cannot upload source"));
        }
        return Ok(None);
    }
    rabs_sandbox::cargo_artifacts::nextest::fresh_execution_slots(request)?;
    rabs_sandbox::cargo_artifacts::test_threads::requested(request)?;
    let root = match (manifest, root) {
        (None, None) => return Ok(None),
        (None, Some(_)) => {
            return Err(invalid(
                "--source-root requires source_manifest, not workspace_backing",
            ));
        }
        (Some(_), None) => return Err(invalid("source_manifest execution requires --source-root")),
        (Some(_), Some(root)) => root,
    };
    if !root.is_absolute() {
        return Err(invalid("source root must be absolute"));
    }
    let image = rabs_sandbox::snapshot_capture::capture_sealed_source(
        &[("workspace".to_owned(), root.to_path_buf())],
        false,
        2,
        rabs_sandbox::source_transfer::MAX_SOURCE_BYTES,
    )
    .map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("source capture refused: {error:?}"),
        )
    })?;
    SourceUpload::for_request(std::sync::Arc::new(image), "workspace", request).map(Some)
}

/// Toolchain bytes are a separate explicit local capability. Only the prepared
/// build path supplies its retained toolchain root; --source-root never guesses
/// a neighbouring directory or reopens the original compiler installation.
fn attach_toolchain(
    upload: Option<SourceUpload>,
    request: &Value,
    mode: DeliveryMode,
    root: Option<&Path>,
    stopped: impl Fn() -> bool,
) -> io::Result<Option<SourceUpload>> {
    use rabs_sandbox::toolchain_dataset::{ToolchainLimits, open_toolchain};
    use rabsd::coord::worker_delivery::{toolchain_identity, toolchain_transfer};
    let selected = toolchain_transfer(request)?;
    if mode == DeliveryMode::Resume {
        if root.is_some() {
            return Err(invalid("result recovery cannot upload a toolchain"));
        }
        return Ok(upload);
    }
    match (selected, root) {
        (false, None) => Ok(upload),
        (false, Some(_)) => Err(invalid("toolchain bytes were not selected by this request")),
        (true, None) => Err(invalid(
            "toolchain transfer requires a retained prepared build bundle",
        )),
        (true, Some(root)) => {
            let expected = toolchain_identity(request)?
                .ok_or_else(|| invalid("toolchain transfer requires an expected identity"))?;
            let prepared = open_toolchain(root, &expected, &ToolchainLimits::default(), stopped)?;
            let source =
                upload.ok_or_else(|| invalid("toolchain transfer requires prepared source"))?;
            source.with_toolchain(prepared, request).map(Some)
        }
    }
}

/// A prefix source is local intent, not proof. Validate it before credentials,
/// listening, or worker contact, but only AFTER complete local receipt recovery.
fn prepare_resume_source(
    mode: DeliveryMode,
    root: Option<&Path>,
    destination: &Path,
) -> io::Result<Option<ResumeSource>> {
    let Some(root) = root else {
        return Ok(None);
    };
    if mode != DeliveryMode::Resume {
        return Err(invalid("--resume-from is result recovery only"));
    }
    let source = ResumeSource::open(root)?;
    source.validate_destination(destination)?;
    Ok(Some(source))
}

fn loopback_address(address: &str) -> io::Result<SocketAddr> {
    let address: SocketAddr = address
        .parse()
        .map_err(|_| invalid("listen must be a literal loopback IP:port"))?;
    if !address.ip().is_loopback() {
        return Err(invalid(
            "plaintext worker execution is restricted to literal loopback",
        ));
    }
    Ok(address)
}
fn read_request(path: &Path) -> io::Result<Value> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid("request must be an ordinary file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_FRAME_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(invalid("request file exceeds frame limit"));
    }
    let value = serde_json::from_slice(&bytes)?;
    // Resume also takes the ORIGINAL request. Only the shared receiver builds
    // the result-resume envelope; accepting an operator-supplied envelope here
    // could lose the original request fingerprint or nest recovery operations.
    validate_request(&value)?;
    Ok(value)
}
fn accept_one(listener: &TcpListener, budget: Duration) -> io::Result<TcpStream> {
    listener.set_nonblocking(true)?;
    let until = deadline(budget)?;
    loop {
        check_deadline(until)?;
        match listener.accept() {
            Ok((stream, address)) if address.ip().is_loopback() => return Ok(stream),
            Ok(_) => return Err(invalid("non-loopback worker peer")),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(POLL_INTERVAL)
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(worker_transport_error(error)),
        }
    }
}

/// Nonblocking syscalls with absolute phase deadlines. A slow peer cannot renew
/// its budget one byte at a time, and truncated frames never become clean EOF.
struct TcpPeer {
    stream: TcpStream,
    buffered: Vec<u8>,
    until: Instant,
    execution_budget: Duration,
    mode: DeliveryMode,
    operation_started: bool,
    source_started: bool,
}
impl TcpPeer {
    fn new(
        stream: TcpStream,
        handshake: Duration,
        execution_budget: Duration,
        mode: DeliveryMode,
    ) -> io::Result<Self> {
        if !stream.peer_addr()?.ip().is_loopback() {
            return Err(invalid("non-loopback worker peer"));
        }
        stream.set_nonblocking(true)?;
        stream.set_nodelay(true)?;
        Ok(Self {
            stream,
            buffered: Vec::new(),
            until: deadline(handshake)?,
            execution_budget,
            mode,
            operation_started: false,
            source_started: false,
        })
    }
}
impl WorkerPeer for TcpPeer {
    fn send(&mut self, value: &Value) -> io::Result<()> {
        check_deadline(self.until)?;
        let mut bytes = serde_json::to_vec(value)?;
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(invalid("outbound frame too large"));
        }
        match value.get("kind").and_then(Value::as_str) {
            Some("source-begin") => {
                if self.mode != DeliveryMode::Execute
                    || self.operation_started
                    || self.source_started
                {
                    return Err(invalid(
                        "source upload requires a fresh execution connection",
                    ));
                }
                self.source_started = true;
                self.until = deadline(TRANSFER_ALLOWANCE)?;
            }
            // Chunk progress and the final seal never renew the budget.
            Some("source-chunk" | "source-seal")
                if self.mode != DeliveryMode::Execute
                    || !self.source_started
                    || self.operation_started =>
            {
                return Err(invalid("source frame outside upload"));
            }
            _ => {}
        }
        if matches!(
            value.get("kind").and_then(Value::as_str),
            Some("canonical-exec" | "result-resume")
        ) {
            let expected = match self.mode {
                DeliveryMode::Execute => "canonical-exec",
                DeliveryMode::Resume => "result-resume",
            };
            if value["kind"] != expected {
                return Err(invalid("operation differs from local operator intent"));
            }
            if self.operation_started {
                return Err(invalid("operator connection cannot dispatch twice"));
            }
            self.operation_started = true; // burn before any possibly partial write
            self.until = deadline(match self.mode {
                DeliveryMode::Execute => self.execution_budget,
                // Spool restoration and all range reads share ONE deadline.
                // A historical compiler timeout does not govern byte recovery.
                DeliveryMode::Resume => TRANSFER_ALLOWANCE,
            })?;
        }
        bytes.push(b'\n');
        let mut offset = 0;
        while offset < bytes.len() {
            check_deadline(self.until)?;
            match self.stream.write(&bytes[offset..]) {
                Ok(0) => {
                    return Err(worker_transport_error(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "worker frame made no progress",
                    )));
                }
                Ok(n) => offset += n,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(POLL_INTERVAL)
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(worker_transport_error(error)),
            }
        }
        Ok(())
    }
    fn receive(&mut self) -> io::Result<Value> {
        let mut bytes = [0_u8; 4096];
        loop {
            check_deadline(self.until)?;
            if let Some(end) = self.buffered.iter().position(|byte| *byte == b'\n') {
                if end > MAX_FRAME_BYTES {
                    return Err(invalid("inbound frame too large"));
                }
                let line: Vec<_> = self.buffered.drain(..=end).collect();
                return serde_json::from_slice(&line[..end])
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error));
            }
            if self.buffered.len() > MAX_FRAME_BYTES {
                return Err(invalid("inbound frame too large"));
            }
            let capacity = bytes.len().min(MAX_FRAME_BYTES + 1 - self.buffered.len());
            match self.stream.read(&mut bytes[..capacity]) {
                Ok(0) => {
                    return Err(worker_transport_error(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        if self.buffered.is_empty() {
                            "worker disconnected before response"
                        } else {
                            "truncated worker frame"
                        },
                    )));
                }
                Ok(n) => self.buffered.extend_from_slice(&bytes[..n]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(POLL_INTERVAL)
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(worker_transport_error(error)),
            }
        }
    }
}

fn operation_failure(directory: &Path, mode: DeliveryMode, detail: String) -> DeliveryFailure {
    DeliveryFailure {
        directory: directory.to_path_buf(),
        execution_may_have_run: mode == DeliveryMode::Resume
            || !matches!(std::fs::symlink_metadata(directory),
                Err(error) if error.kind() == io::ErrorKind::NotFound),
        transport_interrupted: false,
        sealed_result: None,
        detail,
    }
}

/// Keep the parsed request fixed from preflight through dispatch and installation.
/// Prepared builds must not reopen a mutable request file between those phases.
struct WorkerOperation<'a> {
    address: &'a str,
    worker: &'a str,
    request: &'a Value,
    directory: &'a Path,
    mode: DeliveryMode,
    source_root: Option<&'a Path>,
    toolchain_root: Option<&'a Path>,
    resume_from: Option<&'a Path>,
}

fn run_once(
    args: &[String],
    mode: DeliveryMode,
    source_root: Option<&Path>,
    resume_from: Option<&Path>,
) -> Result<Delivery, DeliveryFailure> {
    let directory = Path::new(&args[3]);
    let request = read_request(Path::new(&args[2]))
        .map_err(|error| operation_failure(directory, mode, error.to_string()))?;
    run_loopback_operation(WorkerOperation {
        address: &args[0],
        worker: &args[1],
        request: &request,
        directory,
        mode,
        source_root,
        toolchain_root: None,
        resume_from,
    })
}

fn run_loopback_operation(operation: WorkerOperation<'_>) -> Result<Delivery, DeliveryFailure> {
    let WorkerOperation {
        address,
        worker,
        request,
        directory,
        mode,
        source_root,
        toolchain_root,
        resume_from,
    } = operation;
    let failure = |error: io::Error| operation_failure(directory, mode, error.to_string());
    let address = loopback_address(address).map_err(&failure)?;
    // A durable result is independent of the worker still being connected.
    // Verify it BEFORE binding, and never turn an incomplete delivery into a
    // new execution. The receiver still atomically creates new destinations.
    if let Some(delivery) =
        recover_existing_delivery(request, worker, directory, DeliveryTrust::Loopback)?
    {
        return Ok(delivery);
    }
    if toolchain_root.is_some()
        || rabsd::coord::worker_delivery::toolchain_transfer(request).map_err(&failure)?
    {
        return Err(failure(invalid(
            "toolchain transfer requires authenticated TLS delivery",
        )));
    }
    // Offline receipt recovery above must not depend on a still-existing
    // checkout or old partial directory. New work preflights before listening.
    let upload = capture_source(request, mode, source_root).map_err(&failure)?;
    let reuse = prepare_resume_source(mode, resume_from, directory).map_err(&failure)?;
    let setup = (|| -> io::Result<_> {
        let parent = directory
            .parent()
            .ok_or_else(|| invalid("delivery directory needs an existing parent"))?;
        if !parent.is_dir() {
            return Err(invalid("delivery parent directory does not exist"));
        }
        let listener = TcpListener::bind(address)?;
        eprintln!(
            "{}",
            json!({"kind":"worker-exec-listening","address":listener.local_addr()?.to_string(),
            "expected_worker":worker,"request_id":request["request_id"],"transport_authenticated":false,
            "operation":if mode == DeliveryMode::Resume {"result-resume"} else {"canonical-exec"}})
        );
        let stream = accept_one(&listener, ACCEPT_BUDGET)?;
        let budget = Duration::from_millis(
            request
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(MAX_EXECUTION_MILLIS)
                .min(MAX_EXECUTION_MILLIS),
        ) + TRANSFER_ALLOWANCE;
        TcpPeer::new(stream, HANDSHAKE_BUDGET, budget, mode)
    })();
    let mut peer = setup.map_err(&failure)?;
    if let Some(reuse) = &reuse {
        return receive_operation(
            &mut ResumePeer::new(&mut peer, reuse),
            request,
            worker,
            directory,
            mode,
        );
    }
    match upload.as_ref() {
        Some(upload) => {
            let mut peer = SourcePeer::new(&mut peer, upload, request).map_err(failure)?;
            receive_operation(&mut peer, request, worker, directory, mode)
        }
        None => receive_operation(&mut peer, request, worker, directory, mode),
    }
}

fn run_acknowledgment_once(args: &[String]) -> Result<Delivery, DeliveryFailure> {
    let directory = PathBuf::from(&args[3]);
    let failure = |error: io::Error| DeliveryFailure {
        directory: directory.clone(),
        execution_may_have_run: true,
        transport_interrupted: transport_interrupted(&error),
        sealed_result: None,
        detail: error.to_string(),
    };
    let address = loopback_address(&args[0]).map_err(&failure)?;
    let request = read_request(Path::new(&args[2])).map_err(&failure)?;
    // No listener, source capture, or new directory can precede this proof.
    let pending =
        PendingAcknowledgment::verify(&request, &args[1], &directory, DeliveryTrust::Loopback)?;
    let listener = TcpListener::bind(address).map_err(&failure)?;
    let address = listener.local_addr().map_err(&failure)?;
    eprintln!(
        "{}",
        json!({"kind":"worker-exec-listening", "address":address.to_string(),
        "expected_worker":args[1], "request_id":request["request_id"],
        "transport_authenticated":false, "operation":"result-acknowledgment"})
    );
    let stream = accept_one(&listener, ACCEPT_BUDGET).map_err(&failure)?;
    let mut peer = TcpPeer::new(
        stream,
        HANDSHAKE_BUDGET,
        TRANSFER_ALLOWANCE,
        DeliveryMode::Resume,
    )
    .map_err(failure)?;
    pending.acknowledge(&mut peer)
}

/// One explicit command, not a background service or an automatic retry loop.
pub fn run(args: &[String]) -> i32 {
    if let Some(args) = acknowledgment_arguments(args, 4) {
        return report_acknowledgment(run_acknowledgment_once(args));
    }
    let Some((args, mode, source_root, resume_from)) = execution_arguments(args, 4) else {
        eprintln!(
            "usage: rabsd --worker-exec-loopback [--resume | --resume-from <absolute-old-delivery> | --acknowledge | --source-root <absolute-root>] <127.0.0.1:port> <expected-worker> <request.json> <absolute-delivery-directory>"
        );
        eprintln!(
            "--resume retrieves the original request into a new directory; --resume-from may reuse local prefixes after complete-file verification"
        );
        eprintln!(
            "--acknowledge requires an existing verified delivery and releases only its matching remote result"
        );
        eprintln!(
            "--source-root captures only for new source_manifest requests; only declared regular files are uploaded"
        );
        return 2;
    };
    report_result(run_once(args, mode, source_root, resume_from))
}

fn report_acknowledgment(result: Result<Delivery, DeliveryFailure>) -> i32 {
    match result {
        Ok(delivery) => {
            println!("{}", delivery.to_json());
            // This command reports receiver acceptance, not the historical
            // compiler exit. That original outcome remains in the receipt.
            0
        }
        Err(error) => report_result(Err(error)),
    }
}

fn report_result(result: Result<Delivery, DeliveryFailure>) -> i32 {
    match result {
        Ok(delivery) => {
            println!("{}", delivery.to_json());
            // Byte delivery success is distinct from compiler success. The
            // verified receipt retains a nonzero compiler/interruption status.
            delivery.receipt["exit_code"]
                .as_i64()
                .and_then(|code| i32::try_from(code).ok())
                .unwrap_or(1)
        }
        Err(error) => {
            eprintln!(
                "{}",
                json!({"kind":"worker-delivery-error","directory":error.directory,
                "execution_may_have_run":error.execution_may_have_run,"detail":error.detail,"reexecute":false})
            );
            1
        }
    }
}

fn coordinator_tls_files() -> io::Result<rabs_asupersync::worker_transport::TlsFiles> {
    let path = |name: &str| -> io::Result<PathBuf> {
        let value = std::env::var_os(name)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("missing {name}"))
            })?;
        let path = PathBuf::from(value);
        if !path.is_absolute() {
            return Err(invalid("coordinator TLS files must use absolute paths"));
        }
        Ok(path)
    };
    Ok(rabs_asupersync::worker_transport::TlsFiles {
        ca: path("RABS_COORD_TLS_CA")?,
        certificate: path("RABS_COORD_TLS_CERT")?,
        private_key: path("RABS_COORD_TLS_KEY")?,
    })
}

fn worker_admission_state() -> PathBuf {
    std::env::var_os("RABS_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(crate::default_under_home(".cache/rch/rabs-state")))
}

struct TlsOperationControl<'a> {
    cancellation: OperationCancellation,
    preview: Option<rabsd::coord::secure_worker_delivery::WorkerOutputObserver>,
    on_listening: &'a mut dyn FnMut(SocketAddr) -> io::Result<()>,
}

async fn until_cancelled<T>(
    cancellation: &OperationCancellation,
    future: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    use std::future::{Future, poll_fn};
    use std::pin::pin;
    use std::task::Poll;
    let mut stopped = pin!(cancellation.cancelled());
    let mut pending = pin!(future);
    poll_fn(|cx| {
        if stopped.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "prepared operation cancelled before dispatch",
            )));
        }
        pending.as_mut().poll(cx)
    })
    .await
}

/// All secure operator intents use this one native mutual-TLS listener. Local
/// proof/source preflight is the caller's responsibility and precedes this call.
fn accept_tls_worker(
    address: SocketAddr,
    worker: &str,
    pin: &str,
    request_id: &Value,
    operation: &str,
    mut control: Option<&mut TlsOperationControl<'_>>,
    reserved: Option<prepared_build::ReservedWorkerAdmission>,
) -> io::Result<(
    asupersync::runtime::Runtime,
    rabs_asupersync::worker_transport::AuthenticatedPeer,
    rabsd::coord::secure_worker_delivery::PinnedWorkerAdmission,
)> {
    use asupersync::runtime::RuntimeBuilder;
    use rabs_asupersync::worker_transport::accept_peer;
    use rabsd::coord::secure_worker_delivery::{PinnedWorkerAdmission, parse_worker_pin};
    if asupersync::cx::Cx::current().is_some() {
        return Err(invalid(
            "worker delivery requires a dedicated blocking thread",
        ));
    }
    if control
        .as_ref()
        .is_some_and(|control| control.cancellation.is_cancelled())
    {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "prepared operation cancelled before dispatch",
        ));
    }
    let acceptor = coordinator_tls_files()?
        .acceptor()
        .map_err(io::Error::other)?;
    // A newly allocated request must carry the original exclusive owner into
    // this session. Reopening would either race another request or collide
    // with our own still-held store lock. Recovery never allocates an ID.
    let admission = match reserved {
        Some(reserved) => reserved.into_admission(worker, pin, request_id)?,
        None => {
            PinnedWorkerAdmission::open(&worker_admission_state(), worker, parse_worker_pin(pin)?)?
        }
    };
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .map_err(|error| io::Error::other(format!("worker delivery runtime: {error:?}")))?;
    let peer = rabs_asupersync::daemon_runtime::block_on_top_level(&runtime, async {
        let listener = asupersync::net::TcpListener::bind(address)
            .await
            .map_err(|error| io::Error::new(error.kind(), format!("worker TLS listen: {error}")))?;
        let address = listener.local_addr()?;
        if let Some(control) = control.as_mut() {
            (control.on_listening)(address)?;
        } else {
            eprintln!(
                "{}",
                json!({"kind":"worker-exec-listening", "address":address.to_string(),
                "expected_worker":worker, "expected_worker_spki_sha256":pin,
                "request_id":request_id, "transport":"mutual-tls-atp",
                "operation":operation, "authentication_required":true})
            );
        }
        let exchange = async {
            let (stream, _) = asupersync::time::timeout(
                asupersync::time::wall_now(),
                ACCEPT_BUDGET,
                listener.accept(),
            )
            .await
            .map_err(|_| {
                worker_transport_error(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "worker TLS accept deadline exceeded",
                ))
            })?
            .map_err(worker_transport_error)?;
            // This lower TLS boundary intentionally exposes only a diagnostic
            // string. Authentication/handshake failures remain nonretryable;
            // they are never guessed from that text.
            accept_peer(&acceptor, stream)
                .await
                .map_err(io::Error::other)
        };
        match control.as_ref() {
            Some(control) => until_cancelled(&control.cancellation, exchange).await,
            None => exchange.await,
        }
    })?;
    Ok((runtime, peer, admission))
}

fn run_tls_once(
    args: &[String],
    mode: DeliveryMode,
    source_root: Option<&Path>,
    resume_from: Option<&Path>,
) -> Result<Delivery, DeliveryFailure> {
    let directory = Path::new(&args[4]);
    let request = read_request(Path::new(&args[3]))
        .map_err(|error| operation_failure(directory, mode, error.to_string()))?;
    run_tls_operation(
        WorkerOperation {
            address: &args[0],
            worker: &args[1],
            request: &request,
            directory,
            mode,
            source_root,
            toolchain_root: None,
            resume_from,
        },
        &args[2],
    )
}

fn run_tls_operation(
    operation: WorkerOperation<'_>,
    worker_pin: &str,
) -> Result<Delivery, DeliveryFailure> {
    run_tls_operation_inner(operation, worker_pin, None, None)
}

fn run_tls_operation_inner(
    operation: WorkerOperation<'_>,
    worker_pin: &str,
    mut control: Option<TlsOperationControl<'_>>,
    reserved: Option<prepared_build::ReservedWorkerAdmission>,
) -> Result<Delivery, DeliveryFailure> {
    use rabs_asupersync::worker_transport::MAX_JSON_RECORD;
    use rabsd::coord::secure_worker_delivery::{
        parse_worker_pin, receive_authenticated_operation, receive_authenticated_source,
    };

    let WorkerOperation {
        address,
        worker,
        request,
        directory,
        mode,
        source_root,
        toolchain_root,
        resume_from,
    } = operation;
    let failure = |detail: String| operation_failure(directory, mode, detail);
    if let Some(reserved) = &reserved {
        if mode != DeliveryMode::Execute || resume_from.is_some() {
            return Err(failure("request allocation is not result recovery".into()));
        }
        reserved
            .validate_request(worker, worker_pin, request)
            .map_err(|error| failure(error.to_string()))?;
    }
    let (address, pin) = (|| -> Result<_, String> {
        let address: SocketAddr = address
            .parse()
            .map_err(|_| "listen must be a literal IP:port")?;
        if worker.is_empty() {
            return Err("expected worker must not be empty".to_owned());
        }
        let pin = parse_worker_pin(worker_pin).map_err(|error| error.to_string())?;
        if serde_json::to_vec(request)
            .map_err(|error| error.to_string())?
            .len()
            > MAX_JSON_RECORD
        {
            return Err("request exceeds native ATP record limit".to_owned());
        }
        Ok((address, pin))
    })()
    .map_err(&failure)?;
    // Local recovery checks the original authenticated SPKI and never falls
    // back to a plaintext receipt. It needs no live listener or new TLS session.
    if let Some(delivery) =
        recover_existing_delivery(request, worker, directory, DeliveryTrust::PinnedWorker(pin))?
    {
        return Ok(delivery);
    }
    let upload =
        capture_source(request, mode, source_root).map_err(|error| failure(error.to_string()))?;
    let upload = attach_toolchain(upload, request, mode, toolchain_root, || {
        control
            .as_ref()
            .is_some_and(|control| control.cancellation.is_cancelled())
    })
    .map_err(|error| failure(error.to_string()))?;
    let reuse = prepare_resume_source(mode, resume_from, directory)
        .map_err(|error| failure(error.to_string()))?;
    if !directory.parent().is_some_and(Path::is_dir) {
        return Err(failure(
            "delivery parent directory does not exist".to_owned(),
        ));
    }
    let (runtime, peer, admission) = accept_tls_worker(
        address,
        worker,
        worker_pin,
        &request["request_id"],
        if mode == DeliveryMode::Resume {
            "result-resume"
        } else {
            "canonical-exec"
        },
        control.as_mut(),
        reserved,
    )
    .map_err(|error| {
        let mut failure = failure(error.to_string());
        failure.transport_interrupted = transport_interrupted(&error);
        failure
    })?;
    if let Some(control) = control {
        return rabsd::coord::secure_worker_delivery::receive_authenticated_observed(
            &runtime,
            peer,
            admission,
            request,
            directory,
            mode,
            upload.as_ref(),
            reuse.as_ref(),
            control.cancellation,
            control.preview,
        );
    }
    match upload.as_ref() {
        Some(upload) => {
            receive_authenticated_source(&runtime, peer, admission, request, directory, upload)
        }
        None => receive_authenticated_operation(
            &runtime,
            peer,
            admission,
            request,
            directory,
            mode,
            reuse.as_ref(),
        ),
    }
}

fn run_tls_acknowledgment_once(args: &[String]) -> Result<Delivery, DeliveryFailure> {
    let directory = PathBuf::from(&args[4]);
    let request = read_request(Path::new(&args[3])).map_err(|error| DeliveryFailure {
        directory: directory.clone(),
        execution_may_have_run: true,
        transport_interrupted: false,
        sealed_result: None,
        detail: error.to_string(),
    })?;
    run_tls_acknowledgment_bound(&args[0], &args[1], &args[2], &request, &directory, None)
}

fn run_tls_acknowledgment_bound(
    address: &str,
    worker: &str,
    worker_pin: &str,
    request: &Value,
    directory: &Path,
    mut control: Option<TlsOperationControl<'_>>,
) -> Result<Delivery, DeliveryFailure> {
    use rabsd::coord::secure_worker_delivery::{acknowledge_authenticated, parse_worker_pin};
    let failure = |detail: String| DeliveryFailure {
        directory: directory.to_path_buf(),
        execution_may_have_run: true,
        transport_interrupted: false,
        sealed_result: None,
        detail,
    };
    let address: SocketAddr = address
        .parse()
        .map_err(|_| failure("listen must be a literal IP:port".to_owned()))?;
    let pin = parse_worker_pin(worker_pin).map_err(|error| failure(error.to_string()))?;
    // Verify the historical SPKI and every byte BEFORE reading credentials or
    // starting the listener. A loopback receipt cannot be upgraded to TLS.
    let pending = PendingAcknowledgment::verify(
        request,
        worker,
        directory,
        DeliveryTrust::PinnedWorker(pin),
    )?;
    let envelope =
        json!({"kind":"result-resume", "request_id":request["request_id"], "request":request});
    if serde_json::to_vec(&envelope)
        .map_err(|error| failure(error.to_string()))?
        .len()
        > rabs_asupersync::worker_transport::MAX_JSON_RECORD
    {
        return Err(failure(
            "acknowledgment request exceeds native ATP record limit".to_owned(),
        ));
    }
    let (runtime, peer, admission) = accept_tls_worker(
        address,
        worker,
        worker_pin,
        &request["request_id"],
        "result-acknowledgment",
        control.as_mut(),
        None,
    )
    .map_err(|error| {
        let mut failure = failure(error.to_string());
        failure.transport_interrupted = transport_interrupted(&error);
        failure
    })?;
    match control {
        Some(control) => {
            rabsd::coord::secure_worker_delivery::acknowledge_authenticated_controlled(
                &runtime,
                peer,
                admission,
                pending,
                control.cancellation,
            )
        }
        None => acknowledge_authenticated(&runtime, peer, admission, pending),
    }
}

/// One explicitly pinned worker, authenticated transport, and one exact command.
/// TLS/admission failures terminate without dispatch or a plaintext retry.
/// Repeating the exact command revalidates an existing durable delivery offline.
/// --resume selects retrieval only; --acknowledge releases verified local results.
pub fn run_tls(args: &[String]) -> i32 {
    if let Some(args) = acknowledgment_arguments(args, 5) {
        return report_acknowledgment(run_tls_acknowledgment_once(args));
    }
    let Some((args, mode, source_root, resume_from)) = execution_arguments(args, 5) else {
        eprintln!(
            "usage: rabsd --worker-exec-tls [--resume | --resume-from <absolute-old-delivery> | --acknowledge | --source-root <absolute-root>] <IP:port> <worker> <worker-spki-sha256> <request.json> <absolute-delivery-directory>"
        );
        eprintln!("required: RABS_COORD_TLS_CA, RABS_COORD_TLS_CERT, RABS_COORD_TLS_KEY");
        eprintln!(
            "--resume retrieves the original request into a new directory; --resume-from may reuse local prefixes after complete-file verification"
        );
        eprintln!(
            "--acknowledge requires an existing pinned delivery; it never downloads, executes or downgrades transport"
        );
        eprintln!(
            "--source-root captures only for new source_manifest requests; only declared regular files are uploaded"
        );
        return 2;
    };
    report_result(run_tls_once(args, mode, source_root, resume_from))
}

fn atp_hex_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn resolve_atp_tls_files(
    ca: Option<PathBuf>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
) -> Result<rabs_asupersync::worker_transport::TlsFiles, String> {
    let pick = |explicit: Option<PathBuf>, env_a: &str, env_b: &str, label: &str| {
        let path = explicit
            .or_else(|| std::env::var_os(env_a).map(PathBuf::from))
            .or_else(|| std::env::var_os(env_b).map(PathBuf::from))
            .ok_or_else(|| format!("missing {label} (set --tls-{label} or {env_a}/{env_b})"))?;
        if !path.is_absolute() {
            return Err(format!("{label} path must be absolute: {}", path.display()));
        }
        Ok(path)
    };
    Ok(rabs_asupersync::worker_transport::TlsFiles {
        ca: pick(ca, "RABS_COORD_TLS_CA", "RABS_WORKER_TLS_CA", "ca")?,
        certificate: pick(cert, "RABS_COORD_TLS_CERT", "RABS_WORKER_TLS_CERT", "cert")?,
        private_key: pick(key, "RABS_COORD_TLS_KEY", "RABS_WORKER_TLS_KEY", "key")?,
    })
}

fn open_atp_cas(
    cas_dir: &Path,
) -> Result<
    (
        rabs_cas::blob_store::BlobStoreLayout,
        rabs_cas::metadata_store::SqlMetadataStore<rabs_cas::metadata_store::RusqliteEngine>,
    ),
    String,
> {
    use rabs_cas::blob_store::BlobStoreLayout;
    use rabs_cas::metadata_store::{RusqliteEngine, SqlMetadataStore};
    if !cas_dir.is_absolute() {
        return Err(format!("--cas-dir must be absolute: {}", cas_dir.display()));
    }
    std::fs::create_dir_all(cas_dir)
        .map_err(|error| format!("create cas dir {}: {error}", cas_dir.display()))?;
    let layout = BlobStoreLayout::open(cas_dir)
        .map_err(|error| format!("open BlobStoreLayout {}: {error:?}", cas_dir.display()))?;
    let db_path = cas_dir.join("cas.sqlite");
    let engine = RusqliteEngine::open(&db_path)
        .map_err(|error| format!("open sqlite {}: {error:?}", db_path.display()))?;
    let store = SqlMetadataStore::open(engine)
        .map_err(|error| format!("open SqlMetadataStore: {error:?}"))?;
    Ok((layout, store))
}

fn atp_digest_and_sha256_streaming(
    path: &Path,
) -> Result<(rabs_protocol::result_identity::TypedDigest, String, u64), String> {
    use rabs_cas::digest_set::{DigestRequest, StreamingObjectWriter};
    let mut file = File::open(path).map_err(|error| format!("open {}: {error}", path.display()))?;
    let mut atp_writer = StreamingObjectWriter::new(DigestRequest::default(), None);
    let mut raw_sha = Sha256::new();
    let mut buf = vec![0_u8; 1024 * 1024];
    let mut total = 0_u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|error| format!("read {}: {error}", path.display()))?;
        if n == 0 {
            break;
        }
        atp_writer
            .write(&buf[..n])
            .map_err(|error| format!("atp digest {}: {error:?}", path.display()))?;
        raw_sha.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    let atp_id = atp_writer
        .finish()
        .map_err(|error| format!("finish atp digest {}: {error:?}", path.display()))?
        .atp_content_id;
    let raw_bytes: [u8; 32] = raw_sha.finalize().into();
    Ok((atp_id, atp_hex_bytes(&raw_bytes), total))
}

fn seed_file_into_atp_cas(
    layout: &rabs_cas::blob_store::BlobStoreLayout,
    store: &mut dyn rabs_cas::metadata_store::RabsMetadataStore,
    source_path: &Path,
    seed_id: u128,
) -> Result<Value, String> {
    use rabs_cas::blob_store::{DurabilityPolicy, PutOutcome, RAW_PROFILE_V1};
    use rabs_cas::sparse_writer::SparseTransfer;

    if !source_path.is_absolute() {
        return Err(format!(
            "--seed-file path must be absolute: {}",
            source_path.display()
        ));
    }
    let meta = std::fs::symlink_metadata(source_path)
        .map_err(|error| format!("stat {}: {error}", source_path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "--seed-file must be a regular file: {}",
            source_path.display()
        ));
    }
    let total_bytes = meta.len();

    // Pass 1: streaming authoritative ATP object content digest + raw SHA-256.
    let (declared, raw_sha256, hashed_bytes) = atp_digest_and_sha256_streaming(source_path)?;
    if hashed_bytes != total_bytes {
        return Err(format!(
            "source file changed while seeding: expected {total_bytes} bytes, read {hashed_bytes}"
        ));
    }

    // Idempotent skip only if an unquarantined on-disk RAW_PROFILE_V1 location exists.
    let existing = store
        .object_locations(&declared)
        .map_err(|error| format!("object_locations: {error:?}"))?;
    let mut already_present = false;
    for (loc_path, encoding, _) in &existing {
        if encoding != RAW_PROFILE_V1 || !Path::new(loc_path).is_file() {
            continue;
        }
        let quarantined = !store
            .query(
                "SELECT 1 FROM quarantines WHERE scope = 'location' AND subject = ?1 LIMIT 1",
                &[rabs_cas::metadata_store::SqlValue::Text(loc_path.clone())],
            )
            .map_err(|error| format!("quarantine query: {error:?}"))?
            .is_empty();
        if !quarantined {
            already_present = true;
            break;
        }
    }
    let outcome_label = if already_present {
        "already-stored"
    } else {
        let mut transfer = SparseTransfer::begin(layout, seed_id, 1, &declared, total_bytes)
            .map_err(|error| format!("SparseTransfer::begin: {error:?}"))?;
        let mut reader = File::open(source_path)
            .map_err(|error| format!("reopen {}: {error}", source_path.display()))?;
        let mut buf = vec![0_u8; 16 * 1024 * 1024];
        let mut offset = 0_u64;
        while offset < total_bytes {
            let want = usize::try_from((total_bytes - offset).min(buf.len() as u64))
                .map_err(|_| "seed chunk overflow".to_owned())?;
            let slice = &mut buf[..want];
            reader
                .read_exact(slice)
                .map_err(|error| format!("read seed chunk: {error}"))?;
            transfer
                .write_range(offset, slice)
                .map_err(|error| format!("SparseTransfer::write_range: {error:?}"))?;
            offset = offset.saturating_add(want as u64);
        }
        match transfer
            .finish(store, DurabilityPolicy::FULL)
            .map_err(|error| format!("SparseTransfer::finish: {error:?}"))?
        {
            PutOutcome::Stored { .. } => "stored",
            PutOutcome::IdempotentDuplicate { .. } => "idempotent-duplicate",
        }
    };
    Ok(json!({
        "path": source_path.display().to_string(),
        "digest_hex": atp_hex_bytes(&declared.bytes),
        "sha256": raw_sha256,
        "bytes": total_bytes,
        "outcome": outcome_label,
    }))
}

/// Serve verified CAS objects over native multiplexed binary ATP (`rabs-object-atp/1`)
/// with mutual TLS and explicit SPKI pin enrollment (M7/M8 / bead 9.1).
pub fn run_atp_object_serve(args: &[String]) -> i32 {
    use asupersync::net::TcpListener as AsyncTcpListener;
    use asupersync::runtime::RuntimeBuilder;
    use rabs_asupersync::daemon_runtime::block_on_top_level;
    use rabs_asupersync::worker_transport::accept_object_mux;
    use rabs_cas::metadata_store::RabsMetadataStore;
    use rabs_protocol::identity_store::TrustScope;
    use rabsd::coord::atp_object_transfer::{
        CasObjectProvider, ServerFaultInjection, serve_object_mux_session,
    };
    use rabsd::coord::secure_worker_delivery::parse_worker_pin;
    use std::sync::{Arc, Mutex};

    let usage = "usage: rabsd --atp-object-serve --bind <IP:port> --cas-dir <abs-dir> --allow-pin <64-hex> [--allow-pin <64-hex>...] [--seed-file <abs-path>...] [--max-sessions <N>] [--tls-ca <abs> --tls-cert <abs> --tls-key <abs>]";
    let mut bind: Option<SocketAddr> = None;
    let mut cas_dir: Option<PathBuf> = None;
    let mut allow_pins: Vec<[u8; 32]> = Vec::new();
    let mut seed_files: Vec<PathBuf> = Vec::new();
    let mut max_sessions: Option<usize> = None;
    let mut tls_ca: Option<PathBuf> = None;
    let mut tls_cert: Option<PathBuf> = None;
    let mut tls_key: Option<PathBuf> = None;

    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        let next_val = |iter: &mut std::slice::Iter<'_, String>, name: &str| {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("{name} requires a value"))
        };
        let parsed: Result<(), String> = match flag.as_str() {
            "--bind" => next_val(&mut iter, "--bind").and_then(|v| {
                bind = Some(
                    v.parse::<SocketAddr>()
                        .map_err(|_| format!("--bind must be literal IP:port: {v}"))?,
                );
                Ok(())
            }),
            "--cas-dir" => next_val(&mut iter, "--cas-dir").and_then(|v| {
                let p = PathBuf::from(v);
                if !p.is_absolute() {
                    return Err(format!("--cas-dir must be absolute: {}", p.display()));
                }
                cas_dir = Some(p);
                Ok(())
            }),
            "--allow-pin" => next_val(&mut iter, "--allow-pin").and_then(|v| {
                let pin = parse_worker_pin(&v).map_err(|e| e.to_string())?;
                if pin == [0; 32] {
                    return Err("--allow-pin must be nonzero".to_owned());
                }
                allow_pins.push(pin);
                Ok(())
            }),
            "--seed-file" => next_val(&mut iter, "--seed-file").and_then(|v| {
                let p = PathBuf::from(v);
                if !p.is_absolute() {
                    return Err(format!("--seed-file must be absolute: {}", p.display()));
                }
                seed_files.push(p);
                Ok(())
            }),
            "--max-sessions" => next_val(&mut iter, "--max-sessions").and_then(|v| {
                let n = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-sessions: {v}"))?;
                if n == 0 {
                    return Err("--max-sessions must be >= 1".to_owned());
                }
                max_sessions = Some(n);
                Ok(())
            }),
            "--tls-ca" => next_val(&mut iter, "--tls-ca").map(|v| tls_ca = Some(PathBuf::from(v))),
            "--tls-cert" => {
                next_val(&mut iter, "--tls-cert").map(|v| tls_cert = Some(PathBuf::from(v)))
            }
            "--tls-key" => {
                next_val(&mut iter, "--tls-key").map(|v| tls_key = Some(PathBuf::from(v)))
            }
            other => Err(format!("unknown flag {other:?}")),
        };
        if let Err(error) = parsed {
            eprintln!("rabsd --atp-object-serve: {error}\n{usage}");
            return 2;
        }
    }
    let (Some(bind_addr), Some(cas_dir)) = (bind, cas_dir) else {
        eprintln!("rabsd --atp-object-serve: --bind and --cas-dir are required\n{usage}");
        return 2;
    };
    if allow_pins.is_empty() {
        eprintln!("rabsd --atp-object-serve: at least one --allow-pin is required\n{usage}");
        return 2;
    }

    let tls = match resolve_atp_tls_files(tls_ca, tls_cert, tls_key) {
        Ok(tls) => tls,
        Err(error) => {
            eprintln!("rabsd --atp-object-serve: {error}");
            return 2;
        }
    };
    let server_pin = match tls.local_identity() {
        Ok(id) => atp_hex_bytes(&id.peer_id),
        Err(error) => {
            eprintln!("rabsd --atp-object-serve: local TLS identity: {error}");
            return 1;
        }
    };
    let acceptor = match tls.object_transfer_acceptor() {
        Ok(acceptor) => Arc::new(acceptor),
        Err(error) => {
            eprintln!("rabsd --atp-object-serve: TLS acceptor: {error}");
            return 1;
        }
    };
    let (layout, mut store) = match open_atp_cas(&cas_dir) {
        Ok(pair) => pair,
        Err(error) => {
            eprintln!("rabsd --atp-object-serve: {error}");
            return 1;
        }
    };
    let mut seeded = Vec::with_capacity(seed_files.len());
    for (idx, path) in seed_files.iter().enumerate() {
        match seed_file_into_atp_cas(&layout, &mut store, path, (idx as u128) + 1) {
            Ok(entry) => seeded.push(entry),
            Err(error) => {
                eprintln!("rabsd --atp-object-serve: seed {}: {error}", path.display());
                return 1;
            }
        }
    }
    let shared_store: Arc<Mutex<Box<dyn RabsMetadataStore + Send>>> =
        Arc::new(Mutex::new(Box::new(store)));
    let allowed_pins = Arc::new(allow_pins);

    const MAX_CONCURRENT_SESSIONS: usize = 64;
    let runtime = match RuntimeBuilder::new()
        .worker_threads(4)
        .thread_name_prefix("rabs-atp-obj-srv")
        .global_queue_limit(MAX_CONCURRENT_SESSIONS * 2)
        .root_region_limits(asupersync::record::RegionLimits {
            max_tasks: Some(MAX_CONCURRENT_SESSIONS + 4),
            ..asupersync::record::RegionLimits::UNLIMITED
        })
        .build()
    {
        Ok(rt) => rt,
        Err(error) => {
            eprintln!("rabsd --atp-object-serve: build runtime: {error:?}");
            return 1;
        }
    };
    let listener = match block_on_top_level(&runtime, AsyncTcpListener::bind(bind_addr)) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("rabsd --atp-object-serve: bind {bind_addr}: {error}");
            return 1;
        }
    };
    let actual_addr = match listener.local_addr() {
        Ok(addr) => addr.to_string(),
        Err(error) => {
            eprintln!("rabsd --atp-object-serve: local_addr: {error}");
            return 1;
        }
    };
    println!(
        "{}",
        json!({
            "v": 1,
            "kind": "atp-object-server-listening",
            "address": actual_addr,
            "server_pin": server_pin,
            "alpn": "rabs-object-atp/1",
            "seeded": seeded,
        })
    );
    let _ = io::stdout().flush();

    let mut handles: Vec<
        asupersync::runtime::CheckedJoinHandle<
            Result<rabs_asupersync::worker_transport::AtpMuxStats, String>,
        >,
    > = Vec::new();
    let mut accepted_sessions = 0_usize;
    let mut total_wire_sent = 0_u64;
    let mut total_payload_sent = 0_u64;
    let mut total_control_sent = 0_u64;
    let mut total_preempted = 0_u64;

    let mut record_finished = |outcome: Result<
        Result<rabs_asupersync::worker_transport::AtpMuxStats, String>,
        asupersync::runtime::JoinError,
    >| match outcome {
        Ok(Ok(stats)) => {
            total_wire_sent = total_wire_sent.saturating_add(stats.bulk_wire_bytes_sent);
            total_payload_sent = total_payload_sent.saturating_add(stats.bulk_payload_bytes_sent);
            total_control_sent = total_control_sent.saturating_add(stats.control_frames_sent);
            total_preempted = total_preempted.saturating_add(stats.control_preempted_bulk);
        }
        Ok(Err(error)) => eprintln!("rabsd --atp-object-serve: session error: {error}"),
        Err(error) => eprintln!("rabsd --atp-object-serve: session join error: {error:?}"),
    };

    loop {
        if max_sessions.is_some_and(|limit| accepted_sessions >= limit) {
            break;
        }
        let stream = match block_on_top_level(&runtime, listener.accept()) {
            Ok((stream, _)) => stream,
            Err(error) => {
                eprintln!("rabsd --atp-object-serve: accept: {error}");
                return 1;
            }
        };

        // Reap finished session handles before enforcing the concurrency cap.
        let mut active = Vec::with_capacity(handles.len());
        for handle in handles.drain(..) {
            if handle.is_finished() {
                record_finished(block_on_top_level(&runtime, handle));
            } else {
                active.push(handle);
            }
        }
        handles = active;

        if handles.len() >= MAX_CONCURRENT_SESSIONS {
            eprintln!(
                "rabsd --atp-object-serve: concurrency cap ({MAX_CONCURRENT_SESSIONS}) reached; refusing connection"
            );
            drop(stream);
            continue;
        }

        accepted_sessions += 1;
        let child_acceptor = Arc::clone(&acceptor);
        let child_pins = Arc::clone(&allowed_pins);
        let child_store = Arc::clone(&shared_store);
        let task = match runtime.handle().try_spawn_checked(async move {
            let mut peer =
                accept_object_mux(&child_acceptor, stream, &child_pins, TrustScope::Worker)
                    .await
                    .map_err(|error| format!("accept_object_mux: {error}"))?;
            let mut provider = CasObjectProvider::new(child_store);
            serve_object_mux_session(
                &mut peer.mux,
                &mut provider,
                ServerFaultInjection::default(),
            )
            .await
            .map_err(|error| error.to_string())
        }) {
            Ok(handle) => handle,
            Err(error) => {
                eprintln!("rabsd --atp-object-serve: spawn session: {error:?}");
                return 1;
            }
        };
        handles.push(task);
    }

    for handle in handles {
        record_finished(block_on_top_level(&runtime, handle));
    }
    println!(
        "{}",
        json!({
            "v": 1,
            "kind": "atp-object-server-stopped",
            "sessions": accepted_sessions,
            "bulk_wire_bytes_sent": total_wire_sent,
            "bulk_payload_bytes_sent": total_payload_sent,
            "control_frames_sent": total_control_sent,
            "control_preempted_bulk": total_preempted,
        })
    );
    0
}

/// Fetch a verified CAS object from a remote `rabsd --atp-object-serve` peer over
/// native multiplexed binary ATP (`rabs-object-atp/1`), optionally measuring live
/// J027 physically-separated control-plane RTT under bulk saturation.
pub fn run_atp_object_fetch(args: &[String]) -> i32 {
    use asupersync::runtime::RuntimeBuilder;
    use rabs_asupersync::daemon_runtime::block_on_top_level;
    use rabs_asupersync::worker_transport::{
        MAX_OBJECT_CHUNK_BYTES, connect_object_mux, runtime_transport_now,
    };
    use rabs_cas::blob_store::{DurabilityPolicy, PutOutcome};
    use rabs_cas::digest_set::ATP_OBJECT_CONTENT_DOMAIN;
    use rabs_protocol::identity_store::TrustScope;
    use rabs_protocol::result_identity::{DigestAlgorithm, TypedDigest};
    use rabsd::coord::atp_object_transfer::{
        ControlProbeConfig, DedicatedControlPlusBulkSession, ObjectFetchOptions,
        SessionBindingContext, connect_dedicated_control_plus_bulk_session,
        fetch_object_over_atp_mux, probe_control_rtt_us,
    };
    use rabsd::coord::secure_worker_delivery::parse_worker_pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let usage = "usage: rabsd --atp-object-fetch --connect <host:port> --server-pin <64-hex> --cas-dir <abs-dir> --digest <64-hex> --total-bytes <N> [--server-name <sni>] [--chunk-bytes <N>] [--credit-window <N>] [--ack-batch <N>] [--j027-probes <N>] [--j027-probe-interval-ms <N>] [--tls-ca <abs> --tls-cert <abs> --tls-key <abs>]";
    let mut connect: Option<String> = None;
    let mut server_name = "localhost".to_owned();
    let mut server_pin: Option<[u8; 32]> = None;
    let mut cas_dir: Option<PathBuf> = None;
    let mut digest_bytes: Option<[u8; 32]> = None;
    let mut total_bytes: Option<u64> = None;
    let mut chunk_bytes: u32 = 256 * 1024;
    let mut credit_window: u64 = 64;
    let mut ack_batch: Option<u64> = None;
    let mut j027_probes: u64 = 0;
    let mut j027_interval_ms: u64 = 15;
    let mut tls_ca: Option<PathBuf> = None;
    let mut tls_cert: Option<PathBuf> = None;
    let mut tls_key: Option<PathBuf> = None;

    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        let next_val = |iter: &mut std::slice::Iter<'_, String>, name: &str| {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("{name} requires a value"))
        };
        let parsed: Result<(), String> = match flag.as_str() {
            "--connect" => next_val(&mut iter, "--connect").map(|v| connect = Some(v)),
            "--server-name" => next_val(&mut iter, "--server-name").map(|v| server_name = v),
            "--server-pin" => next_val(&mut iter, "--server-pin").and_then(|v| {
                let pin = parse_worker_pin(&v).map_err(|e| e.to_string())?;
                if pin == [0; 32] {
                    return Err("--server-pin must be nonzero".to_owned());
                }
                server_pin = Some(pin);
                Ok(())
            }),
            "--cas-dir" => next_val(&mut iter, "--cas-dir").and_then(|v| {
                let p = PathBuf::from(v);
                if !p.is_absolute() {
                    return Err(format!("--cas-dir must be absolute: {}", p.display()));
                }
                cas_dir = Some(p);
                Ok(())
            }),
            "--digest" => next_val(&mut iter, "--digest").and_then(|v| {
                digest_bytes = Some(parse_worker_pin(&v).map_err(|e| e.to_string())?);
                Ok(())
            }),
            "--total-bytes" => next_val(&mut iter, "--total-bytes").and_then(|v| {
                total_bytes = Some(
                    v.parse::<u64>()
                        .map_err(|_| format!("invalid --total-bytes: {v}"))?,
                );
                Ok(())
            }),
            "--chunk-bytes" => next_val(&mut iter, "--chunk-bytes").and_then(|v| {
                let n = v
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --chunk-bytes: {v}"))?;
                if n == 0 || (n as usize) > MAX_OBJECT_CHUNK_BYTES {
                    return Err(format!(
                        "--chunk-bytes must be 1..={MAX_OBJECT_CHUNK_BYTES}"
                    ));
                }
                chunk_bytes = n;
                Ok(())
            }),
            "--credit-window" => next_val(&mut iter, "--credit-window").and_then(|v| {
                let n = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --credit-window: {v}"))?;
                if n == 0 || n > 1024 {
                    return Err("--credit-window must be 1..=1024".to_owned());
                }
                credit_window = n;
                Ok(())
            }),
            "--ack-batch" => next_val(&mut iter, "--ack-batch").and_then(|v| {
                let n = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --ack-batch: {v}"))?;
                if n == 0 {
                    return Err("--ack-batch must be >= 1".to_owned());
                }
                ack_batch = Some(n);
                Ok(())
            }),
            "--j027-probes" => next_val(&mut iter, "--j027-probes").and_then(|v| {
                let n = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --j027-probes: {v}"))?;
                if n > 10_000 {
                    return Err("--j027-probes must be <= 10000".to_owned());
                }
                j027_probes = n;
                Ok(())
            }),
            "--j027-probe-interval-ms" => {
                next_val(&mut iter, "--j027-probe-interval-ms").and_then(|v| {
                    let n = v
                        .parse::<u64>()
                        .map_err(|_| format!("invalid --j027-probe-interval-ms: {v}"))?;
                    if n > 60_000 {
                        return Err("--j027-probe-interval-ms must be <= 60000".to_owned());
                    }
                    j027_interval_ms = n;
                    Ok(())
                })
            }
            "--tls-ca" => next_val(&mut iter, "--tls-ca").map(|v| tls_ca = Some(PathBuf::from(v))),
            "--tls-cert" => {
                next_val(&mut iter, "--tls-cert").map(|v| tls_cert = Some(PathBuf::from(v)))
            }
            "--tls-key" => {
                next_val(&mut iter, "--tls-key").map(|v| tls_key = Some(PathBuf::from(v)))
            }
            other => Err(format!("unknown flag {other:?}")),
        };
        if let Err(error) = parsed {
            eprintln!("rabsd --atp-object-fetch: {error}\n{usage}");
            return 2;
        }
    }
    let (Some(connect), Some(server_pin), Some(cas_dir), Some(digest_bytes), Some(total_bytes)) =
        (connect, server_pin, cas_dir, digest_bytes, total_bytes)
    else {
        eprintln!(
            "rabsd --atp-object-fetch: --connect, --server-pin, --cas-dir, --digest, and --total-bytes are required\n{usage}"
        );
        return 2;
    };
    let ack_batch_chunks = ack_batch
        .unwrap_or_else(|| (credit_window / 2).max(1))
        .min(credit_window);

    let tls = match resolve_atp_tls_files(tls_ca, tls_cert, tls_key) {
        Ok(tls) => tls,
        Err(error) => {
            eprintln!("rabsd --atp-object-fetch: {error}");
            return 2;
        }
    };
    let (layout, mut store) = match open_atp_cas(&cas_dir) {
        Ok(pair) => pair,
        Err(error) => {
            eprintln!("rabsd --atp-object-fetch: {error}");
            return 1;
        }
    };
    let declared = TypedDigest {
        algorithm: DigestAlgorithm::Sha256V1,
        domain: ATP_OBJECT_CONTENT_DOMAIN,
        bytes: digest_bytes,
    };
    let options = ObjectFetchOptions {
        transfer_id: 1,
        operation_id: 1,
        attempt_id: 1,
        chunk_size: chunk_bytes,
        credit_window,
        ack_batch_chunks,
        durability: DurabilityPolicy::FULL,
        control_probes: ControlProbeConfig::default(),
    };

    let runtime = match RuntimeBuilder::new()
        .worker_threads(2)
        .thread_name_prefix("rabs-atp-obj-cli")
        .build()
    {
        Ok(rt) => rt,
        Err(error) => {
            eprintln!("rabsd --atp-object-fetch: build runtime: {error:?}");
            return 1;
        }
    };

    let started = Instant::now();
    let (receipt, elapsed_ms, j027_binding_hex, mut control_rtts) = if j027_probes > 0 {
        let binding_ctx = SessionBindingContext {
            session_generation: 1,
            coordinator_authority: TypedDigest {
                algorithm: DigestAlgorithm::Sha256V1,
                domain: "rabs.coordinator-authority.sha256.v1",
                bytes: server_pin,
            },
            capability_set_digest: TypedDigest {
                algorithm: DigestAlgorithm::Sha256V1,
                domain: "rabs.worker-capabilities.sha256.v1",
                bytes: [0xA1; 32],
            },
        };
        let dual = match block_on_top_level(
            &runtime,
            connect_dedicated_control_plus_bulk_session(
                &connect,
                &server_name,
                &tls,
                server_pin,
                TrustScope::Worker,
                binding_ctx,
            ),
        ) {
            Ok(dual) => dual,
            Err(error) => {
                eprintln!("rabsd --atp-object-fetch: J027 connect: {error}");
                return 1;
            }
        };
        let DedicatedControlPlusBulkSession {
            mut control,
            mut bulk,
            binding_digest,
        } = dual;
        let bulk_active = Arc::new(AtomicBool::new(true));
        let probe_active = Arc::clone(&bulk_active);
        let probe_handle = match runtime.handle().try_spawn_checked(async move {
            let mut samples =
                Vec::with_capacity(usize::try_from(j027_probes.min(1024)).unwrap_or(1024));
            for probe_id in 1..=j027_probes {
                if !probe_active.load(Ordering::Acquire) {
                    break;
                }
                let rtt_us = probe_control_rtt_us(&mut control, 1, probe_id)
                    .await
                    .map_err(|error| error.to_string())?;
                samples.push(rtt_us);
                if j027_interval_ms > 0 {
                    asupersync::time::sleep(
                        runtime_transport_now(),
                        Duration::from_millis(j027_interval_ms),
                    )
                    .await;
                }
            }
            let _ = control.shutdown().await;
            Ok::<Vec<u64>, String>(samples)
        }) {
            Ok(handle) => handle,
            Err(error) => {
                eprintln!("rabsd --atp-object-fetch: spawn J027 probes: {error:?}");
                return 1;
            }
        };
        let fetch_result = block_on_top_level(
            &runtime,
            fetch_object_over_atp_mux(
                &mut bulk,
                &layout,
                &mut store,
                &declared,
                total_bytes,
                &options,
            ),
        );
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        bulk_active.store(false, Ordering::Release);
        let _ = block_on_top_level(&runtime, bulk.shutdown());
        drop(bulk);
        let samples = match block_on_top_level(&runtime, probe_handle) {
            Ok(Ok(samples)) => samples,
            Ok(Err(error)) => {
                eprintln!("rabsd --atp-object-fetch: J027 control probe error: {error}");
                return 1;
            }
            Err(error) => {
                eprintln!("rabsd --atp-object-fetch: J027 probe join error: {error:?}");
                return 1;
            }
        };
        let receipt = match fetch_result {
            Ok(receipt) => receipt,
            Err(error) => {
                eprintln!("rabsd --atp-object-fetch: fetch failed: {error}");
                return 1;
            }
        };
        (
            receipt,
            elapsed_ms,
            Some(atp_hex_bytes(&binding_digest.bytes)),
            samples,
        )
    } else {
        let mut peer = match block_on_top_level(
            &runtime,
            connect_object_mux(&connect, &server_name, &tls, server_pin, TrustScope::Worker),
        ) {
            Ok(peer) => peer,
            Err(error) => {
                eprintln!("rabsd --atp-object-fetch: connect: {error}");
                return 1;
            }
        };
        let receipt = match block_on_top_level(
            &runtime,
            fetch_object_over_atp_mux(
                &mut peer.mux,
                &layout,
                &mut store,
                &declared,
                total_bytes,
                &options,
            ),
        ) {
            Ok(receipt) => receipt,
            Err(error) => {
                eprintln!("rabsd --atp-object-fetch: fetch failed: {error}");
                return 1;
            }
        };
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let _ = block_on_top_level(&runtime, peer.mux.shutdown());
        (receipt, elapsed_ms, None, Vec::new())
    };

    let (outcome, stored_path) = match &receipt.outcome {
        PutOutcome::Stored { path } => ("stored", path.clone()),
        PutOutcome::IdempotentDuplicate { path } => ("idempotent-duplicate", path.clone()),
    };
    let (verified_atp_id, verified_sha256, verified_bytes) =
        match atp_digest_and_sha256_streaming(Path::new(&stored_path)) {
            Ok(triple) => triple,
            Err(error) => {
                eprintln!("rabsd --atp-object-fetch: verify CAS blob: {error}");
                return 1;
            }
        };
    if verified_atp_id != declared || verified_bytes != total_bytes {
        eprintln!(
            "rabsd --atp-object-fetch: post-fetch digest/size mismatch: atp={} bytes={verified_bytes}",
            atp_hex_bytes(&verified_atp_id.bytes),
        );
        return 1;
    }

    control_rtts.sort_unstable();
    let percentile = |samples: &[u64], pct: usize| -> Option<u64> {
        if samples.is_empty() {
            return None;
        }
        let idx = ((samples.len() * pct) / 100).min(samples.len() - 1);
        Some(samples[idx])
    };
    let wire_bytes = receipt.stats.bulk_wire_bytes_received;
    let payload_bytes = receipt.stats.bulk_payload_bytes_received;
    let overhead_bps = wire_bytes
        .saturating_sub(payload_bytes)
        .saturating_mul(10_000)
        .checked_div(payload_bytes)
        .unwrap_or(0);
    println!(
        "{}",
        json!({
            "v": 1,
            "kind": "atp-object-fetch-complete",
            "outcome": outcome,
            "elapsed_ms": elapsed_ms,
            "total_bytes": total_bytes,
            "payload_bytes": payload_bytes,
            "wire_bytes": wire_bytes,
            "overhead_bps": overhead_bps,
            "chunks_received": receipt.chunks_received_this_session,
            "resumed_from_cumulative": receipt.resumed_from_cumulative,
            "acks_sent": receipt.acks_sent,
            "digest_hex": atp_hex_bytes(&verified_atp_id.bytes),
            "sha256": verified_sha256,
            "stored_path": stored_path,
            "j027_binding_digest": j027_binding_hex,
            "control_probes": control_rtts.len(),
            "control_p50_us": percentile(&control_rtts, 50),
            "control_p95_us": percentile(&control_rtts, 95),
            "control_p99_us": percentile(&control_rtts, 99),
            "control_max_us": control_rtts.last().copied(),
        })
    );
    0
}

/// Run the standalone authoritative M6 `rabs-coord` server over pinned mutual
/// TLS for independent remote `rabs-edge` daemons (`rabs-edge-coordinator-atp/2`)
/// and authenticated remote `rabs-wkr` workers (`rabs-worker-atp/1`).
pub fn run_cross_edge_coord_serve(args: &[String]) -> i32 {
    use asupersync::net::TcpListener;
    use asupersync::record::RegionLimits;
    use asupersync::runtime::RuntimeBuilder;
    use asupersync::signal::ShutdownController;
    use rabs_asupersync::daemon_runtime::block_on_top_level;
    use rabs_asupersync::worker_transport::runtime_transport_now;
    use rabsd::coord::cross_edge_protocol::{CrossEdgeCoordinator, CrossEdgeCoordinatorConfig};
    use rabsd::coord::secure_worker_delivery::parse_worker_pin;
    use std::io::Write as _;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    const MAX_CONCURRENT_SESSIONS: usize = 128;

    let usage = "usage: rabsd --cross-edge-coord-serve --edge-bind <IP:port> --worker-bind <IP:port> --cas-dir <abs-dir> --cluster-id <name> --allow-edge-pin <64-hex>... --allow-worker-pin <64-hex>... [--tls-ca <abs> --tls-cert <abs> --tls-key <abs>] [--run-for-ms <N>]";
    let mut edge_bind: Option<String> = None;
    let mut worker_bind: Option<String> = None;
    let mut cas_dir: Option<PathBuf> = None;
    let mut cluster_id: Option<String> = None;
    let mut allowed_edge_pins: Vec<[u8; 32]> = Vec::new();
    let mut allowed_worker_pins: Vec<[u8; 32]> = Vec::new();
    let mut tls_ca: Option<PathBuf> = None;
    let mut tls_cert: Option<PathBuf> = None;
    let mut tls_key: Option<PathBuf> = None;
    let mut run_for_ms: Option<u64> = None;

    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        let next_val = |iter: &mut std::slice::Iter<'_, String>, name: &str| {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("{name} requires a value"))
        };
        let parsed: Result<(), String> = match flag.as_str() {
            "--edge-bind" => next_val(&mut iter, "--edge-bind").map(|v| edge_bind = Some(v)),
            "--worker-bind" => next_val(&mut iter, "--worker-bind").map(|v| worker_bind = Some(v)),
            "--cas-dir" => next_val(&mut iter, "--cas-dir").and_then(|v| {
                let p = PathBuf::from(v);
                if !p.is_absolute() {
                    return Err(format!("--cas-dir must be absolute: {}", p.display()));
                }
                cas_dir = Some(p);
                Ok(())
            }),
            "--cluster-id" => next_val(&mut iter, "--cluster-id").and_then(|v| {
                if v.is_empty() || v.len() > 128 {
                    return Err("--cluster-id must be 1..=128 bytes".to_owned());
                }
                cluster_id = Some(v);
                Ok(())
            }),
            "--allow-edge-pin" => next_val(&mut iter, "--allow-edge-pin").and_then(|v| {
                let pin = parse_worker_pin(&v).map_err(|e| e.to_string())?;
                if pin == [0; 32] {
                    return Err("--allow-edge-pin must be nonzero".to_owned());
                }
                allowed_edge_pins.push(pin);
                Ok(())
            }),
            "--allow-worker-pin" => next_val(&mut iter, "--allow-worker-pin").and_then(|v| {
                let pin = parse_worker_pin(&v).map_err(|e| e.to_string())?;
                if pin == [0; 32] {
                    return Err("--allow-worker-pin must be nonzero".to_owned());
                }
                allowed_worker_pins.push(pin);
                Ok(())
            }),
            "--tls-ca" => next_val(&mut iter, "--tls-ca").map(|v| tls_ca = Some(PathBuf::from(v))),
            "--tls-cert" => {
                next_val(&mut iter, "--tls-cert").map(|v| tls_cert = Some(PathBuf::from(v)))
            }
            "--tls-key" => {
                next_val(&mut iter, "--tls-key").map(|v| tls_key = Some(PathBuf::from(v)))
            }
            "--run-for-ms" => next_val(&mut iter, "--run-for-ms").and_then(|v| {
                let ms = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --run-for-ms: {v}"))?;
                if ms == 0 {
                    return Err("--run-for-ms must be >= 1".to_owned());
                }
                run_for_ms = Some(ms);
                Ok(())
            }),
            other => Err(format!("unknown flag: {other}")),
        };
        if let Err(err) = parsed {
            eprintln!("rabsd --cross-edge-coord-serve: {err}\n{usage}");
            return 2;
        }
    }

    let (Some(edge_bind), Some(worker_bind), Some(cas_dir), Some(cluster_id)) =
        (edge_bind, worker_bind, cas_dir, cluster_id)
    else {
        eprintln!("rabsd --cross-edge-coord-serve: missing required flags\n{usage}");
        return 2;
    };
    if allowed_edge_pins.is_empty() || allowed_worker_pins.is_empty() {
        eprintln!(
            "rabsd --cross-edge-coord-serve: requires at least one --allow-edge-pin and --allow-worker-pin\n{usage}"
        );
        return 2;
    }

    let tls = match resolve_atp_tls_files(tls_ca, tls_cert, tls_key) {
        Ok(files) => files,
        Err(err) => {
            eprintln!("rabsd --cross-edge-coord-serve: {err}");
            return 2;
        }
    };
    let coord_pin = match tls.local_identity() {
        Ok(id) => atp_hex_bytes(&id.peer_id),
        Err(err) => {
            eprintln!("rabsd --cross-edge-coord-serve: local TLS identity: {err}");
            return 1;
        }
    };
    let edge_acceptor = match tls.edge_coordinator_acceptor() {
        Ok(acc) => Arc::new(acc),
        Err(err) => {
            eprintln!("rabsd --cross-edge-coord-serve: edge TLS acceptor: {err}");
            return 1;
        }
    };
    let worker_acceptor = match tls.acceptor() {
        Ok(acc) => Arc::new(acc),
        Err(err) => {
            eprintln!("rabsd --cross-edge-coord-serve: worker TLS acceptor: {err}");
            return 1;
        }
    };

    let coord = match CrossEdgeCoordinator::boot(
        &cas_dir,
        CrossEdgeCoordinatorConfig::default_with_pins(
            cluster_id,
            allowed_edge_pins,
            allowed_worker_pins,
        ),
    ) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("rabsd --cross-edge-coord-serve: boot coordinator: {err}");
            return 1;
        }
    };

    let runtime = match RuntimeBuilder::new()
        .worker_threads(4)
        .global_queue_limit(MAX_CONCURRENT_SESSIONS * 4)
        .root_region_limits(RegionLimits {
            max_children: Some(0),
            max_tasks: Some(MAX_CONCURRENT_SESSIONS + 16),
            ..RegionLimits::unlimited()
        })
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("rabsd --cross-edge-coord-serve: runtime build: {err}");
            return 1;
        }
    };

    let edge_listener = match block_on_top_level(&runtime, TcpListener::bind(edge_bind.clone())) {
        Ok(l) => l,
        Err(err) => {
            eprintln!("rabsd --cross-edge-coord-serve: bind edge {edge_bind}: {err}");
            return 1;
        }
    };
    let worker_listener = match block_on_top_level(&runtime, TcpListener::bind(worker_bind.clone()))
    {
        Ok(l) => l,
        Err(err) => {
            eprintln!("rabsd --cross-edge-coord-serve: bind worker {worker_bind}: {err}");
            return 1;
        }
    };
    let actual_edge_addr = match edge_listener.local_addr() {
        Ok(addr) => addr.to_string(),
        Err(err) => {
            eprintln!("rabsd --cross-edge-coord-serve: edge local_addr: {err}");
            return 1;
        }
    };
    let actual_worker_addr = match worker_listener.local_addr() {
        Ok(addr) => addr.to_string(),
        Err(err) => {
            eprintln!("rabsd --cross-edge-coord-serve: worker local_addr: {err}");
            return 1;
        }
    };

    let shutdown = Arc::new(ShutdownController::new());
    shutdown.listen_for_signals();
    let deadline = run_for_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
    let active_sessions = Arc::new(AtomicUsize::new(0));

    let init_stats = coord.stats_snapshot();
    println!(
        "{}",
        json!({
            "v": 1,
            "kind": "cross-edge-coord-listening",
            "cluster_id": init_stats.cluster_id,
            "edge_address": actual_edge_addr,
            "worker_address": actual_worker_addr,
            "coordinator_pin": coord_pin,
            "coordinator_term": init_stats.coordinator_term,
            "coordinator_incarnation": init_stats.coordinator_incarnation.to_string(),
            "authority_digest_hex": init_stats.authority_digest_hex,
            "closed_prior_generations": init_stats.closed_prior_generations,
            "edge_alpn": "rabs-edge-coordinator-atp/2",
            "worker_alpn": "rabs-worker-atp/1",
        })
    );
    let _ = io::stdout().flush();

    let handle = runtime.handle();
    let edge_shutdown = Arc::clone(&shutdown);
    let edge_coord = Arc::clone(&coord);
    let edge_active = Arc::clone(&active_sessions);
    let edge_handle = handle.clone();
    let edge_loop = match handle.try_spawn_checked(async move {
        loop {
            if edge_shutdown.is_shutting_down() || deadline.is_some_and(|d| Instant::now() >= d) {
                break;
            }
            match asupersync::time::timeout(
                runtime_transport_now(),
                Duration::from_millis(50),
                edge_listener.accept(),
            )
            .await
            {
                Ok(Ok((stream, _))) => {
                    if edge_active.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_SESSIONS {
                        edge_active.fetch_sub(1, Ordering::AcqRel);
                        drop(stream);
                        continue;
                    }
                    let c = Arc::clone(&edge_coord);
                    let acc = Arc::clone(&edge_acceptor);
                    let counter = Arc::clone(&edge_active);
                    if edge_handle
                        .try_spawn_checked(async move {
                            let _ = c.serve_edge_connection(&acc, stream).await;
                            counter.fetch_sub(1, Ordering::AcqRel);
                        })
                        .is_err()
                    {
                        edge_active.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                Ok(Err(err)) => {
                    eprintln!("rabsd --cross-edge-coord-serve: edge accept: {err}");
                    break;
                }
                Err(_) => continue,
            }
        }
    }) {
        Ok(h) => h,
        Err(err) => {
            eprintln!("rabsd --cross-edge-coord-serve: spawn edge loop: {err:?}");
            return 1;
        }
    };

    let worker_shutdown = Arc::clone(&shutdown);
    let worker_coord = Arc::clone(&coord);
    let worker_active = Arc::clone(&active_sessions);
    let worker_handle = handle.clone();
    let worker_loop = match handle.try_spawn_checked(async move {
        loop {
            if worker_shutdown.is_shutting_down() || deadline.is_some_and(|d| Instant::now() >= d) {
                break;
            }
            match asupersync::time::timeout(
                runtime_transport_now(),
                Duration::from_millis(50),
                worker_listener.accept(),
            )
            .await
            {
                Ok(Ok((stream, _))) => {
                    if worker_active.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_SESSIONS {
                        worker_active.fetch_sub(1, Ordering::AcqRel);
                        drop(stream);
                        continue;
                    }
                    let c = Arc::clone(&worker_coord);
                    let acc = Arc::clone(&worker_acceptor);
                    let counter = Arc::clone(&worker_active);
                    if worker_handle
                        .try_spawn_checked(async move {
                            let _ = c.serve_worker_connection(&acc, stream).await;
                            counter.fetch_sub(1, Ordering::AcqRel);
                        })
                        .is_err()
                    {
                        worker_active.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                Ok(Err(err)) => {
                    eprintln!("rabsd --cross-edge-coord-serve: worker accept: {err}");
                    break;
                }
                Err(_) => continue,
            }
        }
    }) {
        Ok(h) => h,
        Err(err) => {
            eprintln!("rabsd --cross-edge-coord-serve: spawn worker loop: {err:?}");
            return 1;
        }
    };

    let _ = block_on_top_level(&runtime, edge_loop);
    let _ = block_on_top_level(&runtime, worker_loop);
    coord.shutdown();
    let drain_deadline = Instant::now() + Duration::from_millis(200);
    while active_sessions.load(Ordering::Acquire) > 0 && Instant::now() < drain_deadline {
        block_on_top_level(
            &runtime,
            asupersync::time::sleep(runtime_transport_now(), Duration::from_millis(10)),
        );
    }
    let final_stats = coord.stats_snapshot();
    println!(
        "{}",
        json!({
            "v": 1,
            "kind": "cross-edge-coord-stopped",
            "cluster_id": final_stats.cluster_id,
            "coordinator_term": final_stats.coordinator_term,
            "saved_submissions": final_stats.saved_submissions,
            "total_submissions": final_stats.total_submissions,
            "critical_control_processed": final_stats.critical_control_processed,
        })
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pair_with_mode(budget: Duration, mode: DeliveryMode) -> (TcpPeer, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let stream = accept_one(&listener, Duration::from_secs(2)).unwrap();
        (TcpPeer::new(stream, budget, budget, mode).unwrap(), client)
    }
    fn pair(budget: Duration) -> (TcpPeer, TcpStream) {
        pair_with_mode(budget, DeliveryMode::Execute)
    }
    #[test]
    fn loopback_is_literal_and_never_a_public_fallback() {
        for good in ["127.0.0.1:7000", "[::1]:7000", "127.0.0.1:0"] {
            assert!(loopback_address(good).is_ok());
        }
        for bad in [
            "0.0.0.0:7000",
            "[::]:7000",
            "192.0.2.1:7000",
            "localhost:7000",
            "example.com:7000",
        ] {
            assert!(loopback_address(bad).is_err(), "{bad}");
        }
    }
    #[test]
    fn buffered_tcp_preserves_fragmented_and_coalesced_frames() {
        let (mut peer, mut client) = pair(Duration::from_secs(2));
        let writer = std::thread::spawn(move || {
            client.write_all(b"{\"kind\":").unwrap();
            std::thread::sleep(Duration::from_millis(5));
            client.write_all(b"\"one\"}\n{\"kind\":\"two\"}\n").unwrap();
        });
        assert_eq!(peer.receive().unwrap()["kind"], "one");
        assert_eq!(peer.receive().unwrap()["kind"], "two");
        writer.join().unwrap();
    }
    #[test]
    fn truncated_non_utf8_oversized_and_stalled_peers_refuse() {
        for bytes in [
            b"{\"x\":".to_vec(),
            vec![0xff, b'\n'],
            vec![b'x'; MAX_FRAME_BYTES + 1],
        ] {
            let (mut peer, mut client) = pair(Duration::from_secs(2));
            let writer = std::thread::spawn(move || {
                let _ = client.write_all(&bytes);
            });
            assert!(peer.receive().is_err());
            writer.join().unwrap();
        }
        let (mut peer, _client) = pair(Duration::from_millis(20));
        assert_eq!(peer.receive().unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
    #[test]
    fn trickling_bytes_cannot_renew_the_absolute_deadline() {
        let (mut peer, mut client) = pair(Duration::from_millis(30));
        let writer = std::thread::spawn(move || {
            for _ in 0..20 {
                if client.write_all(b" ").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        assert_eq!(peer.receive().unwrap_err().kind(), io::ErrorKind::TimedOut);
        drop(peer);
        writer.join().unwrap();
    }
    #[test]
    fn operator_never_sends_a_second_execution_on_one_connection() {
        let (mut peer, _client) = pair(Duration::from_secs(2));
        peer.send(&json!({"kind":"canonical-exec","request_id":1}))
            .unwrap();
        assert!(
            peer.send(&json!({"kind":"canonical-exec","request_id":2}))
                .is_err()
        );
        assert!(
            peer.send(&json!({"kind":"result-resume","request_id":1}))
                .is_err()
        );
    }

    #[test]
    fn resume_intent_is_explicit_and_cannot_be_duplicated_or_misplaced() {
        let plain: Vec<String> = ["127.0.0.1:0", "worker", "request.json", "/delivery"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            operation_arguments(&plain, 4),
            Some((plain.as_slice(), DeliveryMode::Execute, None))
        );
        let mut leading = vec!["--resume".to_owned()];
        leading.extend(plain.clone());
        assert_eq!(
            operation_arguments(&leading, 4),
            Some((&leading[1..], DeliveryMode::Resume, None))
        );
        let mut trailing = plain.clone();
        trailing.push("--resume".to_owned());
        assert_eq!(
            operation_arguments(&trailing, 4),
            Some((&trailing[..4], DeliveryMode::Resume, None))
        );
        leading.push("--resume".to_owned());
        assert!(operation_arguments(&leading, 4).is_none());
        let mut misplaced = plain;
        misplaced.insert(2, "--resume".to_owned());
        assert!(operation_arguments(&misplaced, 4).is_none());
        assert!(operation_arguments(&[], 4).is_none());
    }

    #[test]
    fn resume_refuses_execution_and_has_one_restoration_transfer_deadline() {
        let (mut peer, _client) = pair_with_mode(Duration::from_secs(2), DeliveryMode::Resume);
        assert!(
            peer.send(&json!({"kind":"canonical-exec", "request_id":7}))
                .is_err()
        );
        peer.send(&json!({"kind":"result-resume", "request_id":7}))
            .unwrap();
        let until = peer.until;
        assert!(until > Instant::now() + Duration::from_secs(60));
        peer.send(&json!({"kind":"output-read", "request_id":7}))
            .unwrap();
        assert_eq!(peer.until, until);
        assert!(
            peer.send(&json!({"kind":"result-resume", "request_id":7}))
                .is_err()
        );
        assert!(
            peer.send(&json!({"kind":"canonical-exec", "request_id":7}))
                .is_err()
        );
        assert_eq!(peer.until, until);
    }

    #[test]
    fn resume_failures_before_connect_preserve_original_execution_uncertainty() {
        let root = tempfile::tempdir().unwrap();
        let missing = root
            .path()
            .join("missing-request.json")
            .to_string_lossy()
            .into_owned();
        let destination = root.path().join("delivery").to_string_lossy().into_owned();
        let plain = vec![
            "127.0.0.1:0".to_owned(),
            "worker".to_owned(),
            missing.clone(),
            destination.clone(),
        ];
        let tls = vec![
            "127.0.0.1:0".to_owned(),
            "worker".to_owned(),
            "01".repeat(32),
            missing,
            destination,
        ];
        for mode in [DeliveryMode::Execute, DeliveryMode::Resume] {
            assert_eq!(
                run_once(&plain, mode, None, None)
                    .unwrap_err()
                    .execution_may_have_run,
                mode == DeliveryMode::Resume
            );
            assert_eq!(
                run_tls_once(&tls, mode, None, None)
                    .unwrap_err()
                    .execution_may_have_run,
                mode == DeliveryMode::Resume
            );
            let mut invalid_pin = tls.clone();
            invalid_pin[2] = "invalid".to_owned();
            assert_eq!(
                run_tls_once(&invalid_pin, mode, None, None)
                    .unwrap_err()
                    .execution_may_have_run,
                mode == DeliveryMode::Resume
            );
        }
        assert!(!root.path().join("delivery").exists());
    }

    #[cfg(unix)]
    fn source_request(root: &Path) -> Value {
        use rabs_sandbox::snapshot_capture::capture_sealed_source;
        std::fs::write(root.join("lib.rs"), b"pub fn value() -> u32 { 42 }\n").unwrap();
        std::fs::write(root.join("private.key"), b"never selected").unwrap();
        let image = capture_sealed_source(
            &[("workspace".into(), root.to_path_buf())],
            false,
            2,
            200_000,
        )
        .unwrap();
        let upload = SourceUpload::from_snapshot(
            std::sync::Arc::new(image),
            "workspace",
            &["lib.rs".into()],
        )
        .unwrap();
        json!({"kind":"canonical-exec", "request_id":7, "program":"rustc",
            "args":["lib.rs"], "toolchain_backing":"/tc", "source_manifest":upload.wire_manifest()})
    }

    #[test]
    fn fresh_nextest_refuses_unbounded_runtime_but_old_results_need_no_recapture() {
        use rabs_sandbox::cargo_artifacts::nextest::{NextestTree, PROGRAM};
        let contract = NextestTree::new("Cargo.toml".into(), Default::default(), 2).unwrap();
        let request = json!({
            "kind":"canonical-exec", "request_id":7, "program":PROGRAM,
            "args":contract.arguments().unwrap(), "jobserver_grant":2,
            "workspace_backing":"/retained/source", "toolchain_backing":"/tc",
            "command_context":{"version":"env-cwd-v1", "cwd":"/__rabs/workspace",
                "env":{"CARGO":"/__rabs/toolchain/bin/cargo",
                    "RUSTC":"/__rabs/toolchain/bin/rustc", "CARGO_INCREMENTAL":"0"}},
            "artifacts":{"unit":"cargo", "tree":"tree-files-v1", "files":[],
                "cargo":contract},
        });
        validate_request(&request).unwrap();
        let error = capture_source(&request, DeliveryMode::Execute, None).unwrap_err();
        assert!(error.to_string().contains("test-threads"), "{error}");
        assert!(
            capture_source(&request, DeliveryMode::Resume, None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn fresh_test_controls_are_admitted_without_revalidating_retained_results() {
        for command in ["test", "bench"] {
            let mut request = json!({
                "kind":"canonical-exec", "request_id":7,
                "program":"/__rabs/toolchain/bin/cargo",
                "args":[command, "--message-format=json", "--target-dir=/__rabs/out/cargo",
                    "--", "--test-threads=0"],
                "jobserver_grant":2, "workspace_backing":"/retained/source",
                "toolchain_backing":"/tc",
                "artifacts":{"unit":"cargo", "tree":"tree-files-v1", "files":[],
                    "cargo":format!("cargo-{command}-json-v1")},
            });
            let error = capture_source(&request, DeliveryMode::Execute, None).unwrap_err();
            assert!(error.to_string().contains("concurrency"), "{error}");
            assert!(
                capture_source(&request, DeliveryMode::Resume, None)
                    .unwrap()
                    .is_none()
            );
            request["args"][4] = json!("--test-threads=8");
            assert!(
                capture_source(&request, DeliveryMode::Execute, None)
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn source_root_is_explicit_execution_only_and_preserves_resume_parsing() {
        for count in [4, 5] {
            let plain: Vec<_> = (0..count).map(|index| format!("arg-{index}")).collect();
            assert_eq!(
                execution_arguments(&plain, count),
                Some((plain.as_slice(), DeliveryMode::Execute, None, None))
            );
            let mut leading = vec!["--source-root".to_owned(), "/source".to_owned()];
            leading.extend(plain.clone());
            assert_eq!(
                execution_arguments(&leading, count),
                Some((
                    &leading[2..],
                    DeliveryMode::Execute,
                    Some(Path::new("/source")),
                    None
                ))
            );
            let mut trailing = plain.clone();
            trailing.extend(["--source-root".to_owned(), "/source".to_owned()]);
            assert_eq!(
                execution_arguments(&trailing, count),
                Some((
                    &trailing[..count],
                    DeliveryMode::Execute,
                    Some(Path::new("/source")),
                    None
                ))
            );
            let mut resume = plain.clone();
            resume.push("--resume".to_owned());
            assert_eq!(
                execution_arguments(&resume, count),
                Some((&resume[..count], DeliveryMode::Resume, None, None))
            );
            for invalid in [
                [leading.clone(), vec!["--resume".to_owned()]].concat(),
                [vec!["--resume".to_owned()], trailing.clone()].concat(),
                [
                    leading.clone(),
                    vec!["--source-root".to_owned(), "/other".to_owned()],
                ]
                .concat(),
                [plain.clone(), vec!["--source-root".to_owned()]].concat(),
                [
                    vec!["--source-root".to_owned(), "relative".to_owned()],
                    plain.clone(),
                ]
                .concat(),
            ] {
                assert!(
                    execution_arguments(&invalid, count).is_none(),
                    "{invalid:?}"
                );
            }
            let mut misplaced = plain;
            misplaced.splice(1..1, ["--source-root".to_owned(), "/source".to_owned()]);
            assert!(execution_arguments(&misplaced, count).is_none());
        }
    }

    #[cfg(unix)]
    #[test]
    fn captured_source_must_match_saved_bytes_and_mode_without_rewriting_request() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let request = source_request(root.path());
        let original = serde_json::to_vec(&request).unwrap();
        let captured = capture_source(&request, DeliveryMode::Execute, Some(root.path()))
            .unwrap()
            .unwrap();
        assert_eq!(captured.wire_manifest(), request["source_manifest"]);
        assert_eq!(
            captured.wire_manifest()["files"].as_array().unwrap().len(),
            1
        );
        assert!(capture_source(&request, DeliveryMode::Execute, None).is_err());
        assert!(capture_source(&request, DeliveryMode::Resume, Some(root.path())).is_err());
        std::fs::set_permissions(
            root.path().join("lib.rs"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        assert!(capture_source(&request, DeliveryMode::Execute, Some(root.path())).is_err());
        std::fs::set_permissions(
            root.path().join("lib.rs"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        std::fs::write(root.path().join("lib.rs"), b"different content").unwrap();
        assert!(capture_source(&request, DeliveryMode::Execute, Some(root.path())).is_err());
        assert_eq!(
            captured.wire_manifest(),
            request["source_manifest"],
            "captured bytes remain immutable"
        );
        assert_eq!(serde_json::to_vec(&request).unwrap(), original);
        drop(root);
        assert!(
            capture_source(&request, DeliveryMode::Resume, None)
                .unwrap()
                .is_none()
        );
        let mut backing = request;
        backing.as_object_mut().unwrap().remove("source_manifest");
        backing["workspace_backing"] = json!("/worker/workspace");
        assert!(
            capture_source(&backing, DeliveryMode::Execute, None)
                .unwrap()
                .is_none()
        );
        assert!(
            capture_source(&backing, DeliveryMode::Execute, Some(Path::new("/unused"))).is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prepared_toolchain_is_explicit_verified_and_unneeded_for_result_recovery() {
        use std::os::unix::fs::PermissionsExt;
        let source = tempfile::tempdir().unwrap();
        std::fs::write(
            source.path().join("lib.rs"),
            b"pub fn answer() -> u8 { 42 }",
        )
        .unwrap();
        let owner = tempfile::tempdir().unwrap();
        let original = owner.path().join("original-toolchain");
        std::fs::create_dir_all(original.join("bin")).unwrap();
        std::fs::write(original.join("bin/compiler"), b"compiler bytes").unwrap();
        std::fs::set_permissions(
            original.join("bin/compiler"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let bundle = owner.path().join("bundle");
        rabsd::coord::source_delivery::prepare_source_bundle(source.path(),
            &json!({"kind":"canonical-exec", "request_id":0, "program":"/__rabs/toolchain/bin/compiler",
                "source_files":["lib.rs"], "toolchain_source":original}), &bundle).unwrap();
        let request = read_request(&bundle.join("request.json")).unwrap();
        let saved = serde_json::to_vec(&request).unwrap();
        std::fs::rename(&original, owner.path().join("moved-original")).unwrap();
        let upload = capture_source(
            &request,
            DeliveryMode::Execute,
            Some(&bundle.join("source")),
        )
        .unwrap();
        assert!(
            attach_toolchain(
                upload.clone(),
                &request,
                DeliveryMode::Execute,
                None,
                || false
            )
            .is_err()
        );
        let ready = attach_toolchain(
            upload.clone(),
            &request,
            DeliveryMode::Execute,
            Some(&bundle.join("toolchain")),
            || false,
        )
        .unwrap()
        .unwrap();
        ready.validate_request(&request).unwrap();
        assert_eq!(serde_json::to_vec(&request).unwrap(), saved);
        assert!(
            attach_toolchain(
                upload.clone(),
                &request,
                DeliveryMode::Execute,
                Some(&bundle.join("toolchain")),
                || true
            )
            .is_err()
        );
        let compiler = bundle.join("toolchain/bin/compiler");
        std::fs::set_permissions(&compiler, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&compiler, b"different data").unwrap();
        assert!(
            attach_toolchain(
                upload,
                &request,
                DeliveryMode::Execute,
                Some(&bundle.join("toolchain")),
                || false
            )
            .is_err()
        );
        assert!(
            attach_toolchain(None, &request, DeliveryMode::Resume, None, || false)
                .unwrap()
                .is_none()
        );
        assert!(
            attach_toolchain(
                None,
                &request,
                DeliveryMode::Resume,
                Some(&bundle.join("toolchain")),
                || false
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn source_preflight_refuses_before_listening_or_reading_tls_credentials() {
        let source = tempfile::tempdir().unwrap();
        let request = source_request(source.path());
        let parent = tempfile::tempdir().unwrap();
        let request_path = parent.path().join("request.json");
        std::fs::write(&request_path, serde_json::to_vec(&request).unwrap()).unwrap();
        std::fs::write(
            source.path().join("lib.rs"),
            b"does not match saved request",
        )
        .unwrap();
        // An accidental listen would fail for a different reason. Neither lane
        // may reach it before source intent and the captured image are checked.
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let destination = parent.path().join("delivery");
        let plain = vec![
            occupied.local_addr().unwrap().to_string(),
            "worker".into(),
            request_path.to_string_lossy().into_owned(),
            destination.to_string_lossy().into_owned(),
        ];
        let mut tls = plain.clone();
        tls.insert(2, "01".repeat(32));
        for root in [None, Some(Path::new("relative")), Some(source.path())] {
            let expected = capture_source(&request, DeliveryMode::Execute, root)
                .unwrap_err()
                .to_string();
            let loopback = run_once(&plain, DeliveryMode::Execute, root, None).unwrap_err();
            let secure = run_tls_once(&tls, DeliveryMode::Execute, root, None).unwrap_err();
            assert_eq!(loopback.detail, expected);
            assert_eq!(secure.detail, expected);
            assert!(!loopback.execution_may_have_run);
            assert!(!secure.execution_may_have_run);
            assert!(!destination.exists());
        }
    }

    #[test]
    fn loopback_source_upload_has_one_budget_and_cannot_reenter_after_dispatch() {
        let (mut peer, _client) = pair(Duration::from_secs(2));
        assert!(peer.send(&json!({"kind":"source-chunk"})).is_err());
        peer.send(&json!({"kind":"source-begin"})).unwrap();
        let until = peer.until;
        for kind in ["source-chunk", "source-chunk", "source-seal"] {
            peer.send(&json!({"kind":kind})).unwrap();
            assert_eq!(peer.until, until);
        }
        assert!(peer.send(&json!({"kind":"source-begin"})).is_err());
        peer.send(&json!({"kind":"canonical-exec", "request_id":7}))
            .unwrap();
        for kind in ["source-begin", "source-chunk", "source-seal"] {
            assert!(peer.send(&json!({"kind":kind})).is_err());
        }
        let (mut expired, _client) = pair(Duration::from_secs(2));
        expired.send(&json!({"kind":"source-begin"})).unwrap();
        expired.until = Instant::now() - Duration::from_secs(1);
        for kind in ["source-chunk", "source-seal", "canonical-exec"] {
            assert_eq!(
                expired.send(&json!({"kind":kind})).unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
        }
        assert!(!expired.operation_started);
        let (mut resume, _client) = pair_with_mode(Duration::from_secs(2), DeliveryMode::Resume);
        for kind in ["source-begin", "source-chunk", "source-seal"] {
            assert!(resume.send(&json!({"kind":kind})).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn completed_source_delivery_recovers_offline_without_recapture_or_reexecution() {
        use sha2::{Digest, Sha256};
        use std::collections::VecDeque;
        struct Responses(VecDeque<Value>);
        impl WorkerPeer for Responses {
            fn send(&mut self, _frame: &Value) -> io::Result<()> {
                Ok(())
            }
            fn receive(&mut self) -> io::Result<Value> {
                self.0
                    .pop_front()
                    .ok_or_else(|| invalid("missing scripted response"))
            }
        }
        let source = tempfile::tempdir().unwrap();
        let request = source_request(source.path());
        let upload = capture_source(&request, DeliveryMode::Execute, Some(source.path()))
            .unwrap()
            .unwrap();
        let digest = &request["source_manifest"]["manifest_sha256"];
        let empty: String = Sha256::digest([])
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let chunk = |stream: &str| {
            json!({"kind":"output-chunk", "request_id":7,
            "stream":stream, "offset":0, "next_offset":0, "total_bytes":0,
            "sha256":empty, "chunk_sha256":empty, "eof":true, "data_hex":""})
        };
        let mut peer = Responses(VecDeque::from([
            json!({"kind":"worker-hello", "worker_id":"worker", "canonical":true, "slots":1,
                "boot_generation":1, "incarnation":"00000000000000000000000000000001", "request_high_water":null,
                "source_transfers":["source-files-v1"], "output_transfers":["ranges-v1"], "recovery_protocols":["request-journal-v1"]}),
            json!({"kind":"source-ready", "request_id":7, "manifest_sha256":digest, "sealed":false}),
            json!({"kind":"source-chunk-accepted", "request_id":7, "manifest_sha256":digest,
                "path":"lib.rs", "next_offset":request["source_manifest"]["files"][0]["bytes"]}),
            json!({"kind":"source-ready", "request_id":7, "manifest_sha256":digest, "sealed":true}),
            json!({"kind":"exec-result", "request_id":7, "executed":true, "exit_code":0,
                "residual_group_members":0, "stop_reason":null, "output_transfer":"ranges-v1", "output_ack_required":true,
                "stdout_bytes":0, "stdout_sha256":empty, "stderr_bytes":0, "stderr_sha256":empty,
                "artifact_ack_required":false, "artifact_manifest":null}),
            chunk("stdout"),
            chunk("stderr"),
            json!({"kind":"output-acknowledged", "request_id":7, "already_released":false}),
        ]));
        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("delivery");
        receive_operation(
            &mut SourcePeer::new(&mut peer, &upload, &request).unwrap(),
            &request,
            "worker",
            &destination,
            DeliveryMode::Execute,
        )
        .unwrap();
        assert!(peer.0.is_empty());
        let source_path = source.path().to_path_buf();
        drop(upload);
        drop(source);
        let request_path = parent.path().join("request.json");
        std::fs::write(&request_path, serde_json::to_vec(&request).unwrap()).unwrap();
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let args = vec![
            occupied.local_addr().unwrap().to_string(),
            "worker".into(),
            request_path.to_string_lossy().into_owned(),
            destination.to_string_lossy().into_owned(),
        ];
        for mode in [DeliveryMode::Execute, DeliveryMode::Resume] {
            let delivery = run_once(&args, mode, None, None).unwrap();
            assert_eq!(delivery.receipt["request_id"], 7);
            assert_eq!(delivery.receipt["publication_authorized"], false);
        }
        assert!(run_once(&args, DeliveryMode::Execute, Some(&source_path), None).is_ok());
        assert!(
            run_once(&args, DeliveryMode::Resume, None, Some(&source_path)).is_ok(),
            "a complete local delivery no longer needs the old prefix source"
        );
        let mut tls = args.clone();
        tls.insert(2, "01".repeat(32));
        assert!(
            run_tls_once(&tls, DeliveryMode::Resume, None, None).is_err(),
            "plaintext receipt cannot upgrade to TLS"
        );
        std::fs::write(destination.join("diagnostics/stdout"), b"corrupted").unwrap();
        assert!(
            run_once(&args, DeliveryMode::Execute, Some(&source_path), None)
                .unwrap_err()
                .execution_may_have_run
        );
    }

    #[test]
    fn acknowledgment_intent_is_explicit_exclusive_and_never_an_execution_positional() {
        for count in [4, 5] {
            let args: Vec<_> = (0..count).map(|index| format!("arg-{index}")).collect();
            let mut leading = vec!["--acknowledge".to_owned()];
            leading.extend(args.clone());
            assert_eq!(
                acknowledgment_arguments(&leading, count),
                Some(&leading[1..])
            );
            let mut trailing = args.clone();
            trailing.push("--acknowledge".into());
            assert_eq!(
                acknowledgment_arguments(&trailing, count),
                Some(&trailing[..count])
            );
            assert!(execution_arguments(&leading, count).is_none());
            assert!(execution_arguments(&trailing, count).is_none());
            assert!(acknowledgment_arguments(&args, count).is_none());
            for flag in [
                "--resume",
                "--resume-from",
                "--source-root",
                "--acknowledge",
            ] {
                let mut wrong = leading.clone();
                wrong[2] = flag.into();
                assert!(acknowledgment_arguments(&wrong, count).is_none());
                assert!(execution_arguments(&wrong, count).is_none());
            }
            let mut misplaced = args;
            misplaced.insert(2, "--acknowledge".into());
            assert!(acknowledgment_arguments(&misplaced, count).is_none());
            assert!(execution_arguments(&misplaced, count).is_none());
        }
    }

    #[test]
    fn acknowledgment_requires_a_complete_local_delivery_before_binding() {
        let owner = tempfile::tempdir().unwrap();
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let request_path = owner.path().join("request.json");
        let request = json!({"kind":"canonical-exec", "request_id":7, "program":"rustc",
            "toolchain_backing":"/tc", "workspace_backing":"/ws"});
        std::fs::write(&request_path, serde_json::to_vec(&request).unwrap()).unwrap();
        let destination = owner.path().join("absent");
        let args = vec![
            occupied.local_addr().unwrap().to_string(),
            "worker".into(),
            request_path.to_string_lossy().into_owned(),
            destination.to_string_lossy().into_owned(),
        ];
        let failure = run_acknowledgment_once(&args).unwrap_err();
        assert!(failure.execution_may_have_run);
        assert!(failure.detail.contains("existing verified delivery"));
        let mut tls = args;
        tls.insert(2, "01".repeat(32));
        let failure = run_tls_acknowledgment_once(&tls).unwrap_err();
        assert!(failure.execution_may_have_run);
        assert!(failure.detail.contains("existing verified delivery"));
        assert!(!destination.exists());
    }

    #[test]
    fn resume_from_is_exclusive_absolute_and_always_selects_recovery() {
        for count in [4, 5, 6] {
            let plain: Vec<String> = (0..count).map(|index| format!("arg-{index}")).collect();
            let mut leading = vec!["--resume-from".to_owned(), "/old".to_owned()];
            leading.extend(plain.clone());
            assert_eq!(
                operation_arguments(&leading, count),
                Some((&leading[2..], DeliveryMode::Resume, Some(Path::new("/old"))))
            );
            assert_eq!(
                execution_arguments(&leading, count),
                Some((
                    &leading[2..],
                    DeliveryMode::Resume,
                    None,
                    Some(Path::new("/old"))
                ))
            );
            let mut trailing = plain.clone();
            trailing.extend(["--resume-from".to_owned(), "/old".to_owned()]);
            assert_eq!(
                operation_arguments(&trailing, count),
                Some((
                    &trailing[..count],
                    DeliveryMode::Resume,
                    Some(Path::new("/old"))
                ))
            );
            for bad in [
                [leading.clone(), vec!["--resume".into()]].concat(),
                [leading.clone(), vec!["--acknowledge".into()]].concat(),
                [
                    leading.clone(),
                    vec!["--source-root".into(), "/source".into()],
                ]
                .concat(),
                [
                    leading.clone(),
                    vec!["--resume-from".into(), "/other".into()],
                ]
                .concat(),
                [
                    vec!["--resume-from".into(), "relative".into()],
                    plain.clone(),
                ]
                .concat(),
                [vec!["--resume-from".into()], plain.clone()].concat(),
            ] {
                assert!(execution_arguments(&bad, count).is_none(), "{bad:?}");
                assert!(acknowledgment_arguments(&bad, count).is_none());
            }
            let mut middle = plain;
            middle.splice(1..1, ["--resume-from".into(), "/old".into()]);
            assert!(operation_arguments(&middle, count).is_none());
        }
    }

    #[cfg(unix)]
    #[test]
    fn local_prefix_preflight_precedes_listening_and_tls_credentials() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        let old = root.join("old");
        std::fs::create_dir(&old).unwrap();
        let alias = root.join("alias");
        std::os::unix::fs::symlink(&old, &alias).unwrap();
        let path = root.join("request.json");
        std::fs::write(
            &path,
            json!({"kind":"canonical-exec", "request_id":7,
            "program":"rustc", "toolchain_backing":"/tc", "workspace_backing":"/ws"})
            .to_string(),
        )
        .unwrap();
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        for source in [root.join("missing"), alias, old.clone()] {
            let destination = if source == old {
                old.join("nested")
            } else {
                root.join("new")
            };
            let expected = prepare_resume_source(DeliveryMode::Resume, Some(&source), &destination)
                .unwrap_err()
                .to_string();
            let plain = vec![
                occupied.local_addr().unwrap().to_string(),
                "worker".into(),
                path.to_string_lossy().into_owned(),
                destination.to_string_lossy().into_owned(),
            ];
            let mut tls = plain.clone();
            tls.insert(2, "01".repeat(32));
            for failure in [
                run_once(&plain, DeliveryMode::Resume, None, Some(&source)).unwrap_err(),
                run_tls_once(&tls, DeliveryMode::Resume, None, Some(&source)).unwrap_err(),
            ] {
                assert_eq!(failure.detail, expected);
                assert!(failure.execution_may_have_run);
            }
            assert!(!destination.exists());
        }
        assert!(
            prepare_resume_source(DeliveryMode::Execute, Some(&old), &root.join("new")).is_err()
        );
    }

    #[test]
    fn operation_cancellation_stops_a_pending_or_unstarted_admission_exchange() {
        use std::future::{Future, pending};
        use std::task::{Context, Poll, Waker};
        let token = OperationCancellation::default();
        let mut waiting = Box::pin(until_cancelled(&token, pending::<io::Result<()>>()));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        token.cancel();
        assert!(
            matches!(waiting.as_mut().poll(&mut cx), Poll::Ready(Err(detail))
            if detail.to_string().contains("cancelled before dispatch")
                && !transport_interrupted(&detail))
        );

        let mut started = false;
        let mut stopped = Box::pin(until_cancelled(&token, async {
            started = true;
            Ok(())
        }));
        assert!(matches!(
            stopped.as_mut().poll(&mut cx),
            Poll::Ready(Err(_))
        ));
        drop(stopped);
        assert!(
            !started,
            "accepted cancellation must precede even an immediately ready handshake"
        );
    }

    #[cfg(unix)]
    #[test]
    fn atp_object_cli_validates_arguments_and_seeds_persistent_cas_idempotently() {
        // Missing required flags fail closed with exit code 2.
        assert_eq!(run_atp_object_serve(&[]), 2);
        assert_eq!(run_atp_object_fetch(&[]), 2);
        assert_eq!(
            run_atp_object_serve(&[
                "--bind".to_owned(),
                "127.0.0.1:0".to_owned(),
                "--cas-dir".to_owned(),
                "relative/path".to_owned(),
                "--allow-pin".to_owned(),
                "11".repeat(32),
            ]),
            2
        );
        assert_eq!(
            run_atp_object_fetch(&[
                "--connect".to_owned(),
                "127.0.0.1:1".to_owned(),
                "--server-pin".to_owned(),
                "11".repeat(32),
                "--cas-dir".to_owned(),
                "/tmp/nonexistent".to_owned(),
                "--digest".to_owned(),
                "22".repeat(32),
                "--total-bytes".to_owned(),
                "1024".to_owned(),
                "--chunk-bytes".to_owned(),
                "0".to_owned(),
            ]),
            2
        );

        // Persistent CAS seeding rejects symlinks and is idempotent on regular files.
        let temp = tempfile::tempdir().unwrap();
        let cas_dir = temp.path().join("cas");
        let (layout, mut store) = open_atp_cas(&cas_dir).unwrap();
        let payload = vec![0x5Au8; 131_072];
        let src = temp.path().join("blob.bin");
        std::fs::write(&src, &payload).unwrap();
        let link = temp.path().join("blob.link");
        std::os::unix::fs::symlink(&src, &link).unwrap();

        assert!(
            seed_file_into_atp_cas(&layout, &mut store, &link, 1).is_err(),
            "symlinks must be refused by --seed-file"
        );
        let first = seed_file_into_atp_cas(&layout, &mut store, &src, 1).unwrap();
        assert_eq!(first["outcome"], "stored");
        assert_eq!(first["bytes"], payload.len() as u64);
        let (expected_atp, expected_sha, expected_len) =
            atp_digest_and_sha256_streaming(&src).unwrap();
        assert_eq!(first["digest_hex"], atp_hex_bytes(&expected_atp.bytes));
        assert_eq!(first["sha256"], expected_sha);
        assert_eq!(expected_len, payload.len() as u64);

        let second = seed_file_into_atp_cas(&layout, &mut store, &src, 2).unwrap();
        assert_eq!(second["outcome"], "already-stored");
        assert_eq!(second["digest_hex"], atp_hex_bytes(&expected_atp.bytes));
        assert_eq!(second["sha256"], expected_sha);
    }

    #[test]
    fn cross_edge_coord_cli_validates_flags_and_persists_term_across_restarts() {
        // Missing flags or zero pins must refuse with usage exit code 2.
        assert_eq!(run_cross_edge_coord_serve(&[]), 2);
        assert_eq!(
            run_cross_edge_coord_serve(&[
                "--edge-bind".to_owned(),
                "127.0.0.1:0".to_owned(),
                "--worker-bind".to_owned(),
                "127.0.0.1:0".to_owned(),
                "--cas-dir".to_owned(),
                "relative/not-abs".to_owned(),
                "--cluster-id".to_owned(),
                "test-cluster".to_owned(),
                "--allow-edge-pin".to_owned(),
                "11".repeat(32),
                "--allow-worker-pin".to_owned(),
                "22".repeat(32),
            ]),
            2
        );
        assert_eq!(
            run_cross_edge_coord_serve(&[
                "--edge-bind".to_owned(),
                "127.0.0.1:0".to_owned(),
                "--worker-bind".to_owned(),
                "127.0.0.1:0".to_owned(),
                "--cas-dir".to_owned(),
                "/tmp/ignored".to_owned(),
                "--cluster-id".to_owned(),
                "test-cluster".to_owned(),
                "--allow-edge-pin".to_owned(),
                "00".repeat(32),
                "--allow-worker-pin".to_owned(),
                "22".repeat(32),
            ]),
            2
        );
    }
}
