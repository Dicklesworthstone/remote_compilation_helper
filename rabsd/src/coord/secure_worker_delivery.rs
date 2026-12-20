//! One-shot authenticated worker delivery over the existing native TLS/ATP lane.
//!
//! This composes the real session-admission policy with the SAME files-v1 and
//! ranges-v1 receiver used by the loopback operator. An operator-provided SPKI
//! expectation is checked against TLS evidence, never learned from a hello.
//! One exact operation may be sent, once, after admission. Explicit result
//! recovery retrieves sealed bytes; it cannot dispatch or retry execution.
//! Pinned identities and worker boot/incarnation fences persist across operator
//! processes. This is not a fleet scheduler, cache publication, key-rotation
//! service, or automatic reconnect loop.
//!
//! The synchronous entry point runs on a dedicated operator thread. It drives
//! native async I/O with a current-thread Runtime and performs filesystem work
//! outside that reactor. Do not call it from a running async task.

use super::delivery_ack::PendingAcknowledgment;
use super::source_delivery::SourceUpload;
use super::worker_delivery::{
    ArtifactByteCache, DEFAULT_ARTIFACT_CACHE_BYTES, DEFAULT_ARTIFACT_CACHE_ENTRIES, Delivery,
    DeliveryFailure, DeliveryMode, EncodedWorkerFrame, MAX_ARTIFACT_CACHE_BYTES,
    MAX_ARTIFACT_CACHE_ENTRIES, NegotiatedDependencyContext, RESULT_RETENTION, ResumePeer,
    ResumeSource, SealedResult, WorkerAuthentication, WorkerPeer, receive_operation,
    supports_result_retention, transport_interrupted, validate_request, worker_transport_error,
};
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use asupersync::runtime::Runtime;
use rabs_asupersync::worker_transport::{ATP_WIRE_VERSION, AuthenticatedPeer, MAX_JSON_RECORD};
use rabs_protocol::capability_tokens::{CapabilityKind, mint};
use rabs_protocol::envelope::DEFAULT_LIMITS;
use rabs_protocol::identity_store::{IdentityStore, TransportIdentity, TrustScope};
use rabs_protocol::version_negotiation::{VersionHello, VersionRange};
use rabs_protocol::worker_fence::WorkerSessionOffer;
use rabs_protocol::worker_session::{CoordinatorSession, SessionPolicy, WorkerHelloClaims};
use rabs_protocol::worker_standby;
use rabs_sandbox::dependency_context::DependencyExecutionMode;
use rabs_sandbox::toolchain_transfer::TOOLCHAIN_UPLOAD_BUDGET;
use serde_json::{Value, json};
use std::ffi::OsStr;
use std::fs::File;
use std::future::{Future, poll_fn};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

mod admission;
mod cancellation;
mod interrupt;
mod lease;
mod preview;
use admission::AdmittedWorkerSession;
pub use admission::PinnedWorkerAdmission;
pub use cancellation::OperationCancellation;
pub use preview::WorkerOutputObserver;

/// A caller may bind an authenticated worker to its own live coordinator before
/// any source bytes or execution request leave this process. The durable pin
/// admission below is transport fencing, not action or publication authority.
/// Returning an error prevents the session grant, upload and dispatch entirely.
pub type WorkerAdmissionHook =
    Box<dyn FnOnce(&WorkerSessionOffer) -> io::Result<()> + Send + 'static>;

/// Negotiation tag for the dependency execution extension. Keeping the
/// transport selector here lets older workers refuse safely before upload.
#[cfg(test)]
use rabs_sandbox::dependency_context::DEPENDENCY_CONTEXT_VERSION;

const ADMISSION_BUDGET: Duration = Duration::from_secs(10);
const TRANSFER_BUDGET: Duration = Duration::from_secs(5 * 60);
const ACK_BUDGET: Duration = Duration::from_secs(10);
const MAX_EXECUTION_MS: u64 = 30 * 60 * 1000;
const RECORD_READ_BYTES: usize = 4096;

#[derive(Debug)]
struct ArtifactCacheConfiguration {
    parent: PathBuf,
    bytes: u64,
    entries: usize,
}

/// Parse local policy without reading process state or touching storage. A
/// supplied limit without a directory is a configuration error, not enablement.
fn parse_artifact_cache_configuration(
    directory: Option<&OsStr>,
    bytes: Option<&OsStr>,
    entries: Option<&OsStr>,
) -> io::Result<Option<ArtifactCacheConfiguration>> {
    let error = |message| io::Error::new(io::ErrorKind::InvalidInput, message);
    let Some(directory) = directory else {
        return if bytes.is_some() || entries.is_some() {
            Err(error(
                "RABS_ARTIFACT_CACHE_BYTES and RABS_ARTIFACT_CACHE_ENTRIES require RABS_ARTIFACT_CACHE_DIR",
            ))
        } else {
            Ok(None)
        };
    };
    let parent = Path::new(directory);
    if directory.is_empty()
        || directory.as_encoded_bytes().contains(&0)
        || !parent.is_absolute()
        || parent.file_name().is_none()
        || !parent
            .components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
    {
        return Err(error(
            "RABS_ARTIFACT_CACHE_DIR must be a named absolute directory without parent traversal",
        ));
    }
    let decimal = |name: &str, value: Option<&OsStr>, default: u64, maximum: u64| {
        let Some(value) = value else {
            return Ok(default);
        };
        value
            .to_str()
            .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| (1..=maximum).contains(value))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{name} must be a decimal integer between 1 and {maximum}"),
                )
            })
    };
    let bytes = decimal(
        "RABS_ARTIFACT_CACHE_BYTES",
        bytes,
        DEFAULT_ARTIFACT_CACHE_BYTES,
        MAX_ARTIFACT_CACHE_BYTES,
    )?;
    let entries = usize::try_from(decimal(
        "RABS_ARTIFACT_CACHE_ENTRIES",
        entries,
        DEFAULT_ARTIFACT_CACHE_ENTRIES as u64,
        MAX_ARTIFACT_CACHE_ENTRIES as u64,
    )?)
    .map_err(|_| error("RABS_ARTIFACT_CACHE_ENTRIES exceeds this platform's entry limit"))?;
    Ok(Some(ArtifactCacheConfiguration {
        parent: parent.to_path_buf(),
        bytes,
        entries,
    }))
}

impl ArtifactCacheConfiguration {
    fn open(&self) -> Option<Arc<ArtifactByteCache>> {
        match ArtifactByteCache::open(&self.parent, self.bytes, self.entries) {
            Ok(cache) => Some(Arc::new(cache)),
            Err(error) => {
                // One setup diagnostic per delivery. The existing parent is
                // never created or chmodded; unavailable optional storage
                // cannot prevent an otherwise valid verified transfer.
                crate::edge::server::report_log_line(
                    &json!({"kind":"artifact-byte-cache-unavailable", "disposition":"cold", "detail":error.to_string()})
                        .to_string(),
                );
                None
            }
        }
    }
}

fn configured_artifact_byte_cache() -> io::Result<Option<Arc<ArtifactByteCache>>> {
    let directory = std::env::var_os("RABS_ARTIFACT_CACHE_DIR");
    let bytes = std::env::var_os("RABS_ARTIFACT_CACHE_BYTES");
    let entries = std::env::var_os("RABS_ARTIFACT_CACHE_ENTRIES");
    Ok(parse_artifact_cache_configuration(
        directory.as_deref(),
        bytes.as_deref(),
        entries.as_deref(),
    )?
    .and_then(|configuration| configuration.open()))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn require(condition: bool, message: &str) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(invalid(message))
    }
}

/// Advisory compatibility for a TLS-authenticated idle worker. The caller must
/// retain the original trusted hello; this pure check creates no session, lease
/// or source authority. Actual execution repeats it before its challenge.
pub(crate) fn validate_authenticated_worker_execution_capabilities(
    hello: &Value,
    request: &Value,
) -> io::Result<Option<NegotiatedDependencyContext>> {
    let context = super::worker_delivery::validate_worker_execution_capabilities(hello, request)?;
    // A worker journal alone cannot deliver a sealed archive after a lost
    // connection. Require result-only recovery before ranking or admission.
    if context.is_some_and(|selected| selected.mode == DependencyExecutionMode::Rlib) {
        require(
            supports_result_retention(hello),
            "authenticated archive execution requires durable result recovery",
        )?;
    }
    require(
        hello
            .get("slots")
            .and_then(Value::as_u64)
            .and_then(|slots| u32::try_from(slots).ok())
            .is_some_and(|slots| slots > 0),
        "invalid worker slots",
    )?;
    require(
        hello["execution_leases"]
            .as_array()
            .is_some_and(|versions| {
                versions.iter().any(|version| {
                    version == rabs_protocol::lease_semantics::REQUEST_EXECUTION_LEASE_VERSION
                })
            }),
        "authenticated execution requires renewable worker execution leases",
    )?;
    if request.get("source_manifest").is_some() {
        require(
            hello["source_transfers"]
                .as_array()
                .is_some_and(|versions| {
                    versions
                        .iter()
                        .any(|version| version == rabs_sandbox::source_transfer::SOURCE_TRANSFER)
                }),
            "worker does not support source-files-v1",
        )?;
    }
    Ok(context)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Explicit public-key pin, not a worker label or a certificate serial number.
/// The all-zero sentinel and noncanonical encodings are rejected before listen.
pub fn parse_worker_pin(value: &str) -> io::Result<[u8; 32]> {
    require(
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "expected 64 lowercase hex digits for worker SPKI SHA-256",
    )?;
    let mut pin = [0; 32];
    for (slot, pair) in pin.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
        let digit = |byte: u8| {
            if byte <= b'9' {
                byte - b'0'
            } else {
                byte - b'a' + 10
            }
        };
        *slot = digit(pair[0]) * 16 + digit(pair[1]);
    }
    require(pin != [0; 32], "zero worker SPKI pin")?;
    Ok(pin)
}

fn versions(hello: &Value) -> io::Result<VersionHello> {
    let range = |field: &str, minimum: u32| -> io::Result<VersionRange> {
        let read = |key: &str| -> io::Result<u32> {
            hello
                .get(field)
                .and_then(|value| value.get(key))
                .and_then(Value::as_u64)
                .and_then(|value| u32::try_from(value).ok())
                .filter(|value| *value >= minimum)
                .ok_or_else(|| invalid(format!("invalid {field}.{key}")))
        };
        let minimum_compatible = read("minimum_compatible")?;
        let current = read("current")?;
        require(minimum_compatible <= current, "inverted version range")?;
        Ok(VersionRange {
            minimum_compatible,
            current,
        })
    };
    Ok(VersionHello {
        // ATP's concrete wire protocol starts at zero. RABS application
        // versions start at one; their domains must not share a positivity
        // check or the worker cannot truthfully negotiate RABS/1 over ATP/0.
        transport: range("transport", 0)?,
        application: range("application", 1)?,
    })
}

fn challenge_ids() -> io::Result<[u64; 3]> {
    let mut bytes = [0; 24];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let mut ids = [0; 3];
    for (id, chunk) in ids.iter_mut().zip(bytes.as_chunks::<8>().0) {
        // `as_chunks::<8>` proves the width without a fallible conversion.
        *id = u64::from_be_bytes(*chunk);
    }
    require(ids.iter().all(|id| *id != 0), "zero challenge identity")?;
    Ok(ids)
}

/// The adapter's identity evidence is supplied only by accept_peer. Tests inject
/// a trusted transport boundary; no deserializer can construct it from a frame.
struct AdmittedPeer<P> {
    session: Option<AdmittedWorkerSession>,
    admission: Arc<PinnedWorkerAdmission>,
    inner: P,
    identity: TransportIdentity,
    identities: IdentityStore,
    expected_operation: Value,
    mode: DeliveryMode,
    ids: [u64; 3],
    hello_read: bool,
    negotiation_started: bool,
    proof: Option<WorkerAuthentication>,
    operation_sent: bool,
    metadata_prefetch: bool,
    source: Option<SourceUpload>,
    on_admitted: Option<WorkerAdmissionHook>,
    live_continuation: Option<SealedResult>,
}

impl<P: WorkerPeer> AdmittedPeer<P> {
    fn new(
        inner: P,
        identity: TransportIdentity,
        expected: [u8; 32],
        request: &Value,
        ids: [u64; 3],
        mode: DeliveryMode,
        admission: Arc<PinnedWorkerAdmission>,
    ) -> io::Result<Self> {
        validate_request(request)?;
        let expected_operation = mode.frame(request);
        require(
            serde_json::to_vec(&expected_operation)?.len() <= MAX_JSON_RECORD,
            "operation exceeds ATP limit",
        )?;
        require(
            expected != [0; 32]
                && identity.peer_id == expected
                && identity.fingerprint == expected
                && admission.pin() == expected,
            "authenticated worker key does not match configured SPKI pin",
        )?;
        require(
            ids.iter().all(|id| *id != 0),
            "invalid session challenge identities",
        )?;
        // The persistent admission capability already checked the pinned key
        // against this worker name's history. Reconstruct its immutable role
        // binding; neither the TLS peer nor its hello can select another key.
        let mut identities = IdentityStore::default();
        identities
            .create(expected, expected, TrustScope::Worker, 1)
            .map_err(|error| invalid(format!("worker identity admission: {error:?}")))?;
        Ok(Self {
            session: None,
            admission,
            inner,
            identity,
            identities,
            expected_operation,
            mode,
            ids,
            hello_read: false,
            negotiation_started: false,
            proof: None,
            operation_sent: false,
            metadata_prefetch: false,
            source: None,
            on_admitted: None,
            live_continuation: None,
        })
    }

    /// Upload permission is local intent bound to the complete saved request,
    /// not a capability that the worker can request by adding hello fields.
    fn with_source(mut self, upload: &SourceUpload) -> io::Result<Self> {
        require(
            self.mode == DeliveryMode::Execute
                && !self.hello_read
                && !self.negotiation_started
                && self.source.is_none(),
            "source upload requires a fresh execution session",
        )?;
        upload.validate_request(&self.expected_operation)?;
        self.source = Some(upload.clone());
        Ok(self)
    }

    fn with_admission_hook(mut self, hook: Option<WorkerAdmissionHook>) -> Self {
        self.on_admitted = hook;
        self
    }

    fn with_live_continuation(mut self, continuation: Option<SealedResult>) -> Self {
        self.live_continuation = continuation;
        self
    }
}

impl<P: WorkerPeer> WorkerPeer for AdmittedPeer<P> {
    fn checkpoint(&mut self) -> io::Result<()> {
        self.inner.checkpoint()
    }

    fn artifact_byte_cache(&self) -> Option<&ArtifactByteCache> {
        self.inner.artifact_byte_cache()
    }

    fn transfer_deadline(&self) -> Option<Instant> {
        self.inner.transfer_deadline()
    }

    fn live_continuation(&self) -> Option<&SealedResult> {
        self.live_continuation.as_ref()
    }

    fn negotiate(&mut self, hello: &Value, grant: &Value) -> io::Result<()> {
        require(
            self.hello_read && !self.negotiation_started,
            "session admission cannot be repeated",
        )?;
        self.negotiation_started = true; // a failed exchange never retries admission
        require(
            self.mode == DeliveryMode::Execute || self.on_admitted.is_none(),
            "live worker admission hook requires new execution",
        )?;
        let peer = hex(&self.identity.peer_id);
        require(
            hello["kind"] == "worker-hello" && hello["peer_id"].as_str() == Some(peer.as_str()),
            "worker hello does not name the authenticated peer",
        )?;
        let dependency_context = match self.mode {
            DeliveryMode::Execute => validate_authenticated_worker_execution_capabilities(
                hello,
                &self.expected_operation,
            )?,
            DeliveryMode::Resume => None,
        };
        let slots = hello
            .get("slots")
            .and_then(Value::as_u64)
            .and_then(|slots| u32::try_from(slots).ok())
            .filter(|slots| *slots > 0)
            .ok_or_else(|| invalid("invalid worker slots"))?;
        require(
            grant["kind"] == "session-ok"
                && grant["output_transfer"] == "ranges-v1"
                && grant["recovery_protocol"] == "request-journal-v1",
            "invalid delivery session selection",
        )?;
        let metadata_prefetch = match grant.get("metadata_prefetch") {
            None => false,
            Some(version) => {
                let artifacts = &self.expected_operation["artifacts"];
                require(
                    self.mode == DeliveryMode::Execute
                        && version == rabs_protocol::metadata_prefetch::VERSION
                        && grant["artifact_transfer"] == "files-v1"
                        && hello["metadata_prefetches"]
                            .as_array()
                            .is_some_and(|versions| {
                                versions.iter().any(|version| {
                                    version == rabs_protocol::metadata_prefetch::VERSION
                                })
                            })
                        && artifacts.get("tree").is_none()
                        && artifacts["files"].as_array().is_some_and(|files| {
                            rabs_protocol::metadata_prefetch::candidate(
                                files.iter().filter_map(Value::as_str),
                            )
                            .is_some()
                        }),
                    "metadata prefetch was not authorized by this execution session",
                )?;
                true
            }
        };
        if self.mode == DeliveryMode::Resume
            || dependency_context
                .is_some_and(|selected| selected.mode == DependencyExecutionMode::Rlib)
        {
            require(
                grant["result_retention"] == RESULT_RETENTION && supports_result_retention(hello),
                "archive execution or resume requires negotiated durable result retention",
            )?;
        }
        // Unknown request fields are compatible with older canonical workers.
        // A dependency context changes mounts, argv and environment, so sending
        // one without an explicit negotiated selection could execute different
        // code. Refuse before the challenge, input upload or live action hook.
        require(
            match (
                grant.get("dependency_context"),
                grant.get("dependency_execution_mode"),
            ) {
                (None, None) => true,
                (Some(context), Some(mode)) => dependency_context.is_some_and(|selected| {
                    context == selected.version && mode == selected.mode.as_str()
                }),
                _ => false,
            },
            "dependency context was not authorized by this execution session",
        )?;
        // Refuse an old worker before challenge, source upload or dispatch.
        // The ephemeral grant binds the unchanged journal request and this boot.
        let execution_lease = if self.mode == DeliveryMode::Execute {
            Some(lease::grant(
                hello,
                &self.expected_operation,
                self.ids[0],
                self.ids[2],
            )?)
        } else {
            None
        };
        // Decide source authority before sending the challenge. A source-backed
        // execution without captured bytes must not become a remote admission.
        // Resume retains the original manifest but never uploads it again.
        let mut grant = if let Some(upload) = &self.source {
            upload.grant(hello, grant)?
        } else {
            require(
                self.mode == DeliveryMode::Resume
                    || self.expected_operation.get("source_manifest").is_none(),
                "source-backed execution requires a captured source upload",
            )?;
            require(
                grant.get("source_transfer").is_none()
                    && grant.get("toolchain_transfer").is_none()
                    && grant.get("toolchain_reuse").is_none()
                    && grant.get("toolchain_file_reuse").is_none()
                    && grant.get("toolchain_prefix_reuse").is_none(),
                "input transfer was not authorized by this operator session",
            )?;
            grant.clone()
        };
        let [session_id, operation_id, token_id] = self.ids;
        // Retain the worker's existing S5 admission vocabulary. This is a
        // handshake token, not a steady-state execution lease. The adapter below
        // narrows ALL sends to the complete operator-selected operation. A
        // recovery session cannot use its handshake token to execute anything.
        let scope = format!("canonical-probes:{peer}");
        let token = mint(
            token_id,
            CapabilityKind::ExecuteAction,
            session_id,
            operation_id,
            &scope,
            2,
        )
        .map_err(|error| invalid(format!("session token: {error:?}")))?;
        let claims = WorkerHelloClaims {
            versions: versions(hello)?,
            claimed_peer: self.identity.peer_id,
            session_id,
            operation_id,
            token: token.clone(),
            canonical_namespace: hello.get("canonical").and_then(Value::as_bool) == Some(true),
            slots,
        };
        let ours = VersionHello {
            transport: VersionRange {
                minimum_compatible: ATP_WIRE_VERSION,
                current: ATP_WIRE_VERSION,
            },
            application: VersionRange {
                minimum_compatible: 1,
                current: 1,
            },
        };
        let admitted = CoordinatorSession::admit_hello(
            &self.identities,
            &self.identity,
            &claims,
            &SessionPolicy {
                ours,
                revoked_token_ids: &[],
                current_seq: 1,
                required_capability: CapabilityKind::ExecuteAction,
                require_canonical: self.mode == DeliveryMode::Execute
                    && dependency_context
                        .is_none_or(|selected| selected.mode.requires_canonical_namespace()),
                limits: DEFAULT_LIMITS,
                max_sequence_buffer: 1,
            },
        )
        .map_err(|error| invalid(format!("worker session refused: {error:?}")))?;
        require(
            admitted.grant().scope == TrustScope::Worker,
            "identity lacks worker role",
        )?;
        self.inner.send(&json!({
            "kind":"session-challenge", "session_id":session_id, "operation_id":operation_id,
            "token_id":token_id, "capability":token.kind.tag(), "scope":scope,
            "expires_seq":token.expires_seq,
        }))?;
        let response = self.inner.receive()?;
        require(
            response["kind"] == "worker-auth"
                && response["peer_id"].as_str() == Some(peer.as_str())
                && response["session_id"].as_u64() == Some(session_id)
                && response["operation_id"].as_u64() == Some(operation_id)
                && response["token_id"].as_u64() == Some(token_id),
            "worker challenge response mismatch",
        )?;
        let session = self.admission.admit(&self.identity, hello)?;
        if let Some(on_admitted) = self.on_admitted.take() {
            // This is the only boundary that exposes the actual TLS-pinned,
            // challenge-proven and durably fenced worker to a live action.
            // On refusal, dropping the session releases transport admission;
            // no grant, source upload or execution has been sent.
            on_admitted(session.offer())?;
        }
        self.session = Some(session);
        grant["session_id"] = json!(session_id);
        grant["transport"] = json!(admitted.grant().transport_version);
        grant["application"] = json!(admitted.grant().application_version);
        grant["publication"] = json!("disabled");
        // No arbitrary session continuation: sealed-result retrieval is the
        // separately negotiated result_retention protocol on a NEW session.
        grant["resume"] = json!("unsupported");
        if let Some(lease) = execution_lease {
            grant["execution_lease"] = lease;
        }
        if let Some(selected) = dependency_context {
            grant["dependency_context"] = json!(selected.version);
            grant["dependency_execution_mode"] = json!(selected.mode.as_str());
        }
        if self.mode == DeliveryMode::Execute
            && hello["output_previews"]
                .as_array()
                .is_some_and(|versions| versions.iter().any(|version| version == preview::VERSION))
        {
            grant["output_preview"] = json!(preview::VERSION);
        }
        self.inner.send(&grant)?;
        // Only now is the TLS-pinned identity's challenge complete. Keep source
        // frames inside this negotiation frontier: the public adapter never
        // allows arbitrary source writes, and a failed seal cannot dispatch.
        if let Some(upload) = &self.source {
            upload.transmit_with_prefix(
                &mut self.inner,
                &self.expected_operation,
                grant.get("toolchain_reuse").is_some_and(|value| {
                    value == rabs_sandbox::toolchain_transfer::TOOLCHAIN_REUSE_VERSION
                }),
                grant.get("toolchain_file_reuse").is_some_and(|value| {
                    value == rabs_sandbox::toolchain_transfer::TOOLCHAIN_FILE_REUSE_VERSION
                }),
                grant.get("toolchain_prefix_reuse").is_some_and(|value| {
                    value == rabs_sandbox::toolchain_transfer::TOOLCHAIN_PREFIX_REUSE_VERSION
                }),
            )?;
        }
        self.proof = Some(WorkerAuthentication {
            spki_sha256: self.identity.fingerprint,
            session_id,
            identity_generation: admitted.grant().binding.generation,
        });
        self.metadata_prefetch = metadata_prefetch;
        Ok(())
    }

    fn authentication(&self) -> Option<WorkerAuthentication> {
        self.proof
    }

    fn send(&mut self, frame: &Value) -> io::Result<()> {
        require(
            self.proof.is_some(),
            "execution/delivery before authenticated admission",
        )?;
        match frame["kind"].as_str() {
            Some("canonical-exec" | "result-resume") => {
                require(
                    !self.operation_sent && frame == &self.expected_operation,
                    "only the exact selected operation may be sent, once",
                )?;
                self.operation_sent = true; // burn before any possibly partial write
            }
            Some("request-status") => {
                // Metadata-only confirmation after a lost final acceptance
                // response. Never query another admission or widen execution.
                require(
                    self.mode == DeliveryMode::Resume
                        && self.operation_sent
                        && frame
                            == &json!({"kind":"request-status", "request_id":self.expected_operation["request_id"]}),
                    "status query does not own this recovery operation",
                )?;
            }
            Some("output-read" | "artifact-read" | "output-ack" | "artifact-ack") => {
                require(
                    self.operation_sent
                        && frame["request_id"] == self.expected_operation["request_id"],
                    "delivery request does not own this operation",
                )?;
            }
            _ => {
                return Err(invalid(
                    "unsupported coordinator operation on delivery session",
                ));
            }
        }
        self.inner.send(frame)
    }

    fn receive(&mut self) -> io::Result<Value> {
        if self.proof.is_none() {
            require(!self.hello_read, "worker frame before session admission")?;
            self.hello_read = true;
            let hello = self.inner.receive()?;
            require(
                hello["kind"] == "worker-hello",
                "expected authenticated worker hello",
            )?;
            return Ok(hello);
        }
        require(self.operation_sent, "unsolicited worker result")?;
        let frame = self.inner.receive()?;
        if frame["kind"] == "metadata-prefetch" {
            require(
                self.metadata_prefetch
                    && self.mode == DeliveryMode::Execute
                    && frame["request_id"] == self.expected_operation["request_id"]
                    && frame["version"] == rabs_protocol::metadata_prefetch::VERSION
                    && frame["publication_authorized"] == false,
                "metadata prefetch does not own this authenticated execution",
            )?;
            // This adapter proves only the operation boundary. The ordinary
            // receiver still checks every bounded chunk and the final manifest.
            return Ok(frame);
        }
        if frame["kind"] == "exec-result" {
            self.metadata_prefetch = false;
        }
        require(
            matches!(
                frame["kind"].as_str(),
                Some(
                    "exec-result"
                        | "heartbeat"
                        | "error"
                        | "output-chunk"
                        | "artifact-chunk"
                        | "output-acknowledged"
                        | "artifact-acknowledged"
                )
            ) || (self.mode == DeliveryMode::Resume
                && frame["kind"] == "request-status"
                && frame["request_id"] == self.expected_operation["request_id"]),
            "worker frame forbidden on delivery session; publication is coordinator-only",
        )?;
        Ok(frame)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Admission,
    SourceUpload,
    ToolchainUpload,
    Execution,
    Transfer,
    Acknowledgment,
}

/// Decode one record while retaining any coalesced tail on the connection.
/// Only the new bytes are scanned after each read; fragmented input cannot
/// force repeated scans of the whole prefix. The caller's timeout covers this
/// entire future, including cooperative yields and JSON decoding.
async fn read_record<S: AsyncRead + Unpin>(
    stream: &mut S,
    buffered: &mut Vec<u8>,
) -> io::Result<Value> {
    let mut scanned = 0;
    let mut reads = 0;
    let mut chunk = [0_u8; RECORD_READ_BYTES];
    loop {
        if let Some(offset) = buffered[scanned..].iter().position(|byte| *byte == b'\n') {
            let end = scanned + offset;
            require(end <= MAX_JSON_RECORD, "worker record exceeds ATP limit")?;
            let value = serde_json::from_slice(&buffered[..end])
                .map_err(|error| invalid(error.to_string()))?;
            buffered.drain(..=end);
            return Ok(value);
        }
        require(
            buffered.len() <= MAX_JSON_RECORD,
            "worker record exceeds ATP limit",
        )?;
        scanned = buffered.len();
        // One extra byte admits the terminator at the exact record limit, not
        // an unbounded overshoot followed by a late size check.
        let capacity = chunk.len().min(MAX_JSON_RECORD + 1 - buffered.len());
        let count = stream
            .read(&mut chunk[..capacity])
            .await
            .map_err(worker_transport_error)?;
        if count == 0 {
            return Err(worker_transport_error(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "worker record incomplete",
            )));
        }
        buffered.extend_from_slice(&chunk[..count]);
        reads += 1;
        if reads == 32 {
            // An always-ready peer still yields to cancellation and timers.
            let mut yielded = false;
            std::future::poll_fn(|cx| {
                if yielded {
                    std::task::Poll::Ready(())
                } else {
                    yielded = true;
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                }
            })
            .await;
            reads = 0;
        }
    }
}

/// The original authenticated stream and its unconsumed bytes remain on the
/// listener's runtime until an operation claims this connection. Preparing or
/// heartbeating it never creates a session, boot fence, token or execution lease.
pub(crate) struct StandbyPeer {
    peer: AuthenticatedPeer,
    state: StandbyState,
}

/// CPU pressure reported by one authenticated idle connection. Receipt time is
/// coordinator-local; neither the sample nor its CPU count grants capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StandbyLoad {
    load_x100: u64,
    slots: u64,
    received: Instant,
}

impl StandbyLoad {
    pub(crate) fn observe(hello: &Value, value: &Value, received: Instant) -> Option<Self> {
        let slots = hello["slots"].as_u64()?;
        if slots == 0 || slots > u64::from(u32::MAX) {
            return None;
        }
        Some(Self {
            load_x100: value.as_u64()?,
            slots,
            received,
        })
    }

    pub(crate) fn fresh_at(self, now: Instant) -> bool {
        now.checked_duration_since(self.received)
            .is_some_and(|age| age <= worker_standby::LOAD_MAX_AGE)
    }

    pub(crate) fn compare(self, other: Self) -> std::cmp::Ordering {
        (u128::from(self.load_x100) * u128::from(other.slots))
            .cmp(&(u128::from(other.load_x100) * u128::from(self.slots)))
    }

    /// Normalized CPU utilization in permille (`0..=1000`), derived from
    /// `load_x100 / slots`.
    pub(crate) fn cpu_utilization_permille(self) -> u16 {
        let permille = u128::from(self.load_x100)
            .saturating_mul(10)
            .checked_div(u128::from(self.slots.max(1)))
            .unwrap_or(1_000)
            .min(1_000);
        u16::try_from(permille).unwrap_or(1_000)
    }

    /// Normalized excess queue-depth proxy (tenths of a slot above 100%
    /// capacity), invariant across heterogeneous workers with equal normalized
    /// pressure (`load_x100 / slots`).
    pub(crate) fn queue_depth_proxy(self) -> u32 {
        let capacity_x100 = u128::from(self.slots.max(1)) * 100;
        let excess = u128::from(self.load_x100).saturating_sub(capacity_x100);
        let normalized = excess.saturating_mul(10) / capacity_x100;
        u32::try_from(normalized).unwrap_or(u32::MAX)
    }
}

/// One authenticated, coordinator-timestamped pressure sample. Every facet
/// remains independently optional; a failed probe cannot erase another one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StandbyPressure {
    pub(crate) cpu: Option<StandbyLoad>,
    pub(crate) free_disk_bytes: Option<u64>,
    pub(crate) memory_available_bytes: Option<u64>,
    pub(crate) memory_psi_permille: Option<u16>,
    pub(crate) io_psi_permille: Option<u16>,
    received: Instant,
}

impl StandbyPressure {
    pub(crate) fn observe(hello: &Value, record: &Value, received: Instant) -> Option<Self> {
        let cpu = StandbyLoad::observe(hello, &record["load_x100"], received);
        let bytes = |name: &str| {
            record[name]
                .as_u64()
                .and_then(|mib| mib.checked_mul(1 << 20))
        };
        let psi = |name: &str| {
            record[name]
                .as_u64()
                .filter(|value| *value <= 1_000)
                .and_then(|value| u16::try_from(value).ok())
        };
        let free_disk_bytes = bytes("free_disk_mib");
        let memory_available_bytes = bytes("memory_available_mib");
        let memory_psi_permille = psi("memory_psi_permille");
        let io_psi_permille = psi("io_psi_permille");
        (cpu.is_some()
            || free_disk_bytes.is_some()
            || memory_available_bytes.is_some()
            || memory_psi_permille.is_some()
            || io_psi_permille.is_some())
        .then_some(Self {
            cpu,
            free_disk_bytes,
            memory_available_bytes,
            memory_psi_permille,
            io_psi_permille,
            received,
        })
    }

    pub(crate) fn fresh_at(self, now: Instant) -> Option<Self> {
        now.checked_duration_since(self.received)
            .filter(|age| *age <= worker_standby::LOAD_MAX_AGE)
            .map(|_| self)
    }

    pub(crate) fn fresh_disk_bytes(self, now: Instant) -> Option<u64> {
        self.fresh_at(now).and_then(|sample| sample.free_disk_bytes)
    }

    pub(crate) fn fresh_memory_bytes(self, now: Instant) -> Option<u64> {
        self.fresh_at(now)
            .and_then(|sample| sample.memory_available_bytes)
    }

    /// The worst observed recent stall fraction; missing probes stay unknown.
    pub(crate) fn stall_permille(self) -> Option<u16> {
        self.memory_psi_permille.max(self.io_psi_permille)
    }
}

struct StandbyState {
    hello: Value,
    buffered: Vec<u8>,
    supported: bool,
    load: Option<StandbyPressure>,
    completed_heartbeats: u64,
    next_ping: Instant,
    failed: bool,
}

async fn write_standby_record<S: AsyncWrite + Unpin>(
    stream: &mut S,
    frame: &Value,
) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(frame)?;
    require(
        bytes.len() <= MAX_JSON_RECORD,
        "standby record exceeds ATP limit",
    )?;
    bytes.push(b'\n');
    stream
        .write_all(&bytes)
        .await
        .map_err(worker_transport_error)?;
    stream.flush().await.map_err(worker_transport_error)
}

async fn prepare_standby_records<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    identity: TransportIdentity,
    expected_worker: &str,
    pin: [u8; 32],
) -> io::Result<StandbyState> {
    require(
        pin != [0; 32] && identity.peer_id == pin && identity.fingerprint == pin,
        "authenticated standby worker key does not match configured SPKI pin",
    )?;
    require(!expected_worker.is_empty(), "empty expected standby worker")?;
    asupersync::time::timeout(asupersync::time::wall_now(), ADMISSION_BUDGET, async {
        let mut buffered = Vec::new();
        let hello = read_record(stream, &mut buffered).await?;
        let received = Instant::now();
        require(
            hello["kind"] == "worker-hello"
                && hello["worker_id"].as_str() == Some(expected_worker)
                && hello["peer_id"].as_str() == Some(hex(&identity.peer_id).as_str()),
            "standby hello does not name the configured authenticated worker",
        )?;
        let supported = match hello.get("standby_protocols") {
            None => false,
            Some(value) => {
                let protocols = value
                    .as_array()
                    .ok_or_else(|| invalid("invalid standby protocols"))?;
                require(
                    protocols.iter().all(Value::is_string),
                    "invalid standby protocols",
                )?;
                protocols
                    .iter()
                    .any(|value| value == worker_standby::VERSION)
            }
        };
        if supported {
            write_standby_record(
                stream,
                &json!({
                    "kind":"standby-ready", "version":worker_standby::VERSION,
                }),
            )
            .await?;
        }
        let load = if supported {
            StandbyPressure::observe(&hello, &hello, received)
        } else {
            None
        };
        Ok(StandbyState {
            hello,
            buffered,
            supported,
            load,
            completed_heartbeats: 0,
            next_ping: Instant::now() + worker_standby::HEARTBEAT_INTERVAL,
            failed: false,
        })
    })
    .await
    .map_err(|_| {
        worker_transport_error(io::Error::new(
            io::ErrorKind::TimedOut,
            "worker standby hello deadline",
        ))
    })?
}

/// Read the ordinary hello under a finite budget and select standby only when
/// explicitly advertised. A legacy peer may be assigned immediately, but cannot
/// be parked. The configured pin and TLS-derived peer identity precede any reply.
pub(crate) async fn prepare_standby(
    mut peer: AuthenticatedPeer,
    expected_worker: &str,
    pin: [u8; 32],
) -> io::Result<StandbyPeer> {
    let state =
        prepare_standby_records(&mut peer.stream, peer.identity, expected_worker, pin).await?;
    Ok(StandbyPeer { peer, state })
}

fn standby_cancelled() -> io::Error {
    io::Error::new(
        io::ErrorKind::Interrupted,
        "worker standby stopped before assignment",
    )
}

impl StandbyState {
    async fn wait_for_work<
        S: AsyncRead + AsyncWrite + Unpin,
        F: Future<Output = ()>,
        U: FnMut(Option<StandbyPressure>),
    >(
        &mut self,
        stream: &mut S,
        work: F,
        shutdown: OperationCancellation,
        mut on_load: U,
    ) -> io::Result<()> {
        require(
            self.supported && !self.failed,
            "worker connection cannot enter standby",
        )?;
        let mut work = pin!(work);
        let mut stopped = pin!(shutdown.cancelled());
        loop {
            enum Wake {
                Work,
                Ping,
                Record(io::Result<Value>),
            }
            let wake = {
                let mut reading = pin!(read_record(stream, &mut self.buffered));
                let mut heartbeat = pin!(asupersync::time::sleep(
                    asupersync::time::wall_now(),
                    self.next_ping.saturating_duration_since(Instant::now()),
                ));
                poll_fn(|cx| {
                    if stopped.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Err(standby_cancelled()));
                    }
                    // Assignment already ready must not incur another round
                    // trip. Partial inbound bytes stay owned by the same stream
                    // and reader, including their original ATP frame deadline.
                    if work.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Ok(Wake::Work));
                    }
                    if let Poll::Ready(record) = reading.as_mut().poll(cx) {
                        return Poll::Ready(Ok(Wake::Record(record)));
                    }
                    if heartbeat.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Ok(Wake::Ping));
                    }
                    Poll::Pending
                })
                .await?
            };
            match wake {
                Wake::Work => return Ok(()),
                Wake::Record(record) => {
                    record?;
                    return Err(invalid("unsolicited worker record during standby"));
                }
                Wake::Ping => {}
            }
            let sequence = self
                .completed_heartbeats
                .checked_add(1)
                .ok_or_else(|| invalid("worker standby sequence exhausted"))?;
            let next_ping = Instant::now() + worker_standby::HEARTBEAT_INTERVAL;
            // Burning the exchange before the first possible write also fences
            // callers that drop this future while a ping or pong is partial.
            // Only a complete matching pong makes this peer promotable again.
            self.failed = true;
            let mut exchange = pin!(asupersync::time::timeout(
                asupersync::time::wall_now(),
                worker_standby::PONG_TIMEOUT,
                async {
                    let disk_requested = self.hello["standby_disk_pressure_v1"] == true;
                    let resources_requested = self.hello["standby_resource_pressure_v1"] == true;
                    let mut ping = json!({
                        "kind":"standby-ping", "version":worker_standby::VERSION,
                        "sequence":sequence,
                    });
                    if disk_requested {
                        ping["report_free_disk_mib"] = json!(true);
                    }
                    if resources_requested {
                        ping["report_resource_pressure_v1"] = json!(true);
                    }
                    write_standby_record(stream, &ping).await?;
                    let pong = read_record(stream, &mut self.buffered).await?;
                    require(
                        pong.as_object().is_some_and(|fields| {
                            fields.len() >= 3
                                && fields.keys().all(|key| {
                                    matches!(
                                        key.as_str(),
                                        "kind" | "version" | "sequence" | "load_x100"
                                    ) || (disk_requested && key == "free_disk_mib")
                                        || (resources_requested
                                            && matches!(
                                                key.as_str(),
                                                "memory_available_mib"
                                                    | "memory_psi_permille"
                                                    | "io_psi_permille"
                                            ))
                                })
                        }) && pong["kind"] == "standby-pong"
                            && pong["version"] == worker_standby::VERSION
                            && pong["sequence"].as_u64() == Some(sequence),
                        "invalid worker standby pong",
                    )?;
                    Ok(StandbyPressure::observe(&self.hello, &pong, Instant::now()))
                },
            ));
            // After a ping starts, consume its exact pong before assignment.
            // Dropping a partial write/read on shutdown only closes this peer;
            // it can never hand an unfinished exchange to session admission.
            let load = poll_fn(|cx| {
                if stopped.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(standby_cancelled()));
                }
                exchange.as_mut().poll(cx).map(|result| {
                    result.map_err(|_| {
                        worker_transport_error(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "worker standby pong deadline",
                        ))
                    })?
                })
            })
            .await?;
            self.completed_heartbeats = sequence;
            self.next_ping = next_ping;
            self.failed = false;
            self.load = load;
            on_load(load);
        }
    }
}

impl StandbyPeer {
    /// Original TLS-pinned hello for advisory placement only. It does not confer
    /// durable worker admission, a request id, a session or execution authority.
    pub(crate) fn scheduling_hello(&self) -> &Value {
        &self.state.hello
    }

    pub(crate) fn scheduling_load(&self) -> Option<StandbyPressure> {
        self.state.load
    }

    /// Whether the hello explicitly selected the optional idle exchange.
    pub(crate) fn supported(&self) -> bool {
        self.state.supported
    }

    /// Diagnostic evidence of complete round trips, never admission authority.
    pub(crate) fn completed_heartbeats(&self) -> u64 {
        self.state.completed_heartbeats
    }

    /// Await assignment with bounded heartbeats, peer EOF detection and shutdown.
    pub(crate) async fn wait_for_work<F: Future<Output = ()>, U: FnMut(Option<StandbyPressure>)>(
        &mut self,
        work: F,
        shutdown: OperationCancellation,
        on_load: U,
    ) -> io::Result<()> {
        let result = self
            .state
            .wait_for_work(&mut self.peer.stream, work, shutdown, on_load)
            .await;
        self.state.failed |= result.is_err();
        result
    }
}

/// One operator owns this runtime and stream; block_on is never nested. Absolute
/// phase deadlines survive fragmented reads, telemetry and repeated range reads.
struct RecordPeer<'a, S> {
    runtime: &'a Runtime,
    stream: S,
    buffered: Vec<u8>,
    until: Instant,
    absolute_deadline: Option<Instant>,
    execution_budget: Duration,
    phase: Phase,
    failed: bool,
    handshake_complete: bool,
    artifact_byte_cache: Option<Arc<ArtifactByteCache>>,
}

impl<'a, S> RecordPeer<'a, S> {
    fn new(runtime: &'a Runtime, stream: S, request: &Value) -> Self {
        let millis = request
            .get("timeout_ms")
            .and_then(Value::as_u64)
            .unwrap_or(MAX_EXECUTION_MS)
            .min(MAX_EXECUTION_MS);
        Self {
            runtime,
            stream,
            buffered: Vec::new(),
            until: Instant::now() + ADMISSION_BUDGET,
            absolute_deadline: None,
            execution_budget: Duration::from_millis(millis) + Duration::from_secs(60),
            phase: Phase::Admission,
            failed: false,
            handshake_complete: true,
            artifact_byte_cache: None,
        }
    }

    fn with_handshake_complete(mut self, complete: bool) -> Self {
        self.handshake_complete = complete;
        self
    }

    fn with_artifact_byte_cache(mut self, cache: Option<Arc<ArtifactByteCache>>) -> Self {
        self.artifact_byte_cache = cache;
        self
    }

    /// Replay only the consumed hello into the ordinary admission reader. Its
    /// unconsumed tail and the underlying ATP decoder stay on this connection.
    /// Keeping the initial record in the existing buffer also preserves the
    /// operator's cancellation-aware read path.
    fn with_initial_record(mut self, hello: &Value, buffered: Vec<u8>) -> io::Result<Self> {
        let mut initial = serde_json::to_vec(hello)?;
        require(
            initial.len() <= MAX_JSON_RECORD,
            "worker hello exceeds ATP limit",
        )?;
        initial.push(b'\n');
        initial.extend(buffered);
        self.buffered = initial;
        Ok(self)
    }

    /// A live continuation borrows the original execution's transfer budget.
    /// Every later phase, including release ACKs, stays below that ceiling.
    fn before(mut self, deadline: Instant) -> Self {
        self.absolute_deadline = Some(deadline);
        self.until = self.until.min(deadline);
        self
    }

    fn deadline(&self) -> Instant {
        self.absolute_deadline
            .map_or(self.until, |deadline| self.until.min(deadline))
    }

    fn set_phase_deadline(&mut self, budget: Duration) {
        self.until = Instant::now() + budget;
        self.until = self.deadline();
    }

    fn remaining(&self) -> io::Result<Duration> {
        if self.failed {
            return Err(invalid("worker connection failed; no retry"));
        }
        self.deadline()
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "worker phase deadline exceeded")
            })
    }

    fn begin_frame(&mut self, kind: Option<&str>) -> io::Result<()> {
        // Expiration is checked before a phase transition can grant new time.
        self.remaining()?;
        match kind {
            Some("source-begin") => {
                require(self.phase == Phase::Admission, "duplicate source upload")?;
                self.phase = Phase::SourceUpload;
                self.set_phase_deadline(TRANSFER_BUDGET);
            }
            Some("source-chunk" | "source-seal") => {
                require(
                    self.phase == Phase::SourceUpload,
                    "source frame outside upload",
                )?;
                // Every chunk and the seal share the original upload budget.
            }
            Some("toolchain-begin") => {
                require(
                    self.phase == Phase::SourceUpload,
                    "toolchain transfer requires prior source upload",
                )?;
                self.phase = Phase::ToolchainUpload;
                self.set_phase_deadline(TOOLCHAIN_UPLOAD_BUDGET);
            }
            Some(
                "toolchain-file-manifest"
                | "toolchain-file-manifest-seal"
                | "toolchain-entry"
                | "toolchain-chunk"
                | "toolchain-seal",
            ) => {
                require(
                    self.phase == Phase::ToolchainUpload,
                    "toolchain frame outside upload",
                )?;
                // File manifests, directory declarations, chunks and sealing
                // share one absolute budget, independent of execution time.
            }
            Some("canonical-exec") => {
                require(
                    matches!(
                        self.phase,
                        Phase::Admission | Phase::SourceUpload | Phase::ToolchainUpload
                    ),
                    "duplicate execution dispatch",
                )?;
                self.phase = Phase::Execution;
                self.set_phase_deadline(self.execution_budget);
            }
            Some("result-resume") => {
                require(
                    self.phase == Phase::Admission,
                    "duplicate recovery dispatch",
                )?;
                // Restoring the spool and downloading it share one finite
                // budget. Receiving exec-result must NOT restart that budget.
                self.phase = Phase::Transfer;
                self.set_phase_deadline(TRANSFER_BUDGET);
            }
            Some("output-ack" | "artifact-ack") if self.phase == Phase::Transfer => {
                self.phase = Phase::Acknowledgment;
                self.set_phase_deadline(ACK_BUDGET);
            }
            _ => {}
        }
        Ok(())
    }

    fn outbound(&mut self, frame: EncodedWorkerFrame<'_>) -> io::Result<Vec<u8>> {
        self.remaining()?;
        require(
            frame.encoded_len() <= MAX_JSON_RECORD + 1,
            "worker record exceeds ATP limit",
        )?;
        let kind = frame.value()["kind"].as_str();
        let (class, operation) =
            rabs_asupersync::worker_transport::classify_worker_record_for_zero_rtt(
                kind.unwrap_or(""),
            );
        rabs_asupersync::worker_transport::enforce_zero_rtt_policy(
            self.handshake_complete,
            class,
            operation,
        )
        .map_err(|refusal| invalid(refusal.to_string()))?;
        self.begin_frame(kind)?;
        Ok(frame.into_bytes())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WorkerPeer for RecordPeer<'_, S> {
    fn checkpoint(&mut self) -> io::Result<()> {
        let result = self.remaining().map(|_| ());
        self.failed |= result.is_err();
        result
    }

    fn artifact_byte_cache(&self) -> Option<&ArtifactByteCache> {
        self.artifact_byte_cache.as_deref()
    }

    fn transfer_deadline(&self) -> Option<Instant> {
        (self.phase == Phase::Transfer).then(|| self.deadline())
    }

    fn send(&mut self, frame: &Value) -> io::Result<()> {
        self.remaining()?;
        self.send_encoded(EncodedWorkerFrame::new(frame)?)
    }

    fn send_encoded(&mut self, frame: EncodedWorkerFrame<'_>) -> io::Result<()> {
        let bytes = self.outbound(frame)?;
        let budget = self.remaining()?;
        let stream = &mut self.stream;
        let result = rabs_asupersync::daemon_runtime::block_on_top_level(self.runtime, async {
            asupersync::time::timeout(asupersync::time::wall_now(), budget, async {
                stream
                    .write_all(&bytes)
                    .await
                    .map_err(worker_transport_error)?;
                stream.flush().await.map_err(worker_transport_error)
            })
            .await
            .map_err(|_| {
                worker_transport_error(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "worker write deadline",
                ))
            })?
        });
        self.failed |= result.is_err();
        result
    }

    fn receive(&mut self) -> io::Result<Value> {
        let budget = self.remaining()?;
        let stream = &mut self.stream;
        let buffered = &mut self.buffered;
        let result = rabs_asupersync::daemon_runtime::block_on_top_level(self.runtime, async {
            asupersync::time::timeout(
                asupersync::time::wall_now(),
                budget,
                read_record(stream, buffered),
            )
            .await
            .map_err(|_| {
                worker_transport_error(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "worker read deadline",
                ))
            })?
        });
        self.failed |= result.is_err();
        // JSON parsing and immediately-ready buffered reads must not let a late
        // result escape its absolute deadline and obtain a fresh transfer budget.
        if result.is_ok()
            && let Err(error) = self.remaining()
        {
            self.failed = true;
            return Err(error);
        }
        if let Ok(value) = &result
            && self.phase == Phase::Execution
            && value["kind"] == "exec-result"
        {
            self.phase = Phase::Transfer;
            self.set_phase_deadline(TRANSFER_BUDGET);
        }
        result
    }
}

/// Receive one exact new command over a stream returned by native mutual-TLS
/// admission. Recovery is never selected implicitly after an execution error.
pub fn receive_authenticated(
    runtime: &Runtime,
    peer: AuthenticatedPeer,
    admission: PinnedWorkerAdmission,
    request: &Value,
    destination: &Path,
) -> Result<Delivery, DeliveryFailure> {
    receive_authenticated_operation(
        runtime,
        peer,
        admission,
        request,
        destination,
        DeliveryMode::Execute,
        None,
    )
}

/// Perform one locally selected operation under a fresh mutually authenticated
/// session. Resume binds the COMPLETE original canonical-exec request, but only
/// sends result-resume. Pin/admission/retention failures never authorize execution
/// or plaintext fallback. In recovery mode even pre-admission errors preserve
/// uncertainty about the original run. Only the shared byte verifier can finalize
/// the new delivery directory and acknowledge remote captures.
/// Optional local prefixes are resume-only hints, not authentication or result
/// evidence. Every copied byte is hashed against the newly resumed result.
pub fn receive_authenticated_operation(
    runtime: &Runtime,
    peer: AuthenticatedPeer,
    admission: PinnedWorkerAdmission,
    request: &Value,
    destination: &Path,
    mode: DeliveryMode,
    resume_source: Option<&ResumeSource>,
) -> Result<Delivery, DeliveryFailure> {
    let failure = |error: io::Error| DeliveryFailure {
        directory: destination.to_path_buf(),
        execution_may_have_run: mode == DeliveryMode::Resume,
        transport_interrupted: transport_interrupted(&error),
        sealed_result: None,
        detail: error.to_string(),
    };
    if asupersync::cx::Cx::current().is_some() {
        return Err(failure(invalid(
            "authenticated delivery requires an operator thread, not nested block_on",
        )));
    }
    if let Some(source) = resume_source {
        require(
            mode == DeliveryMode::Resume,
            "local output prefixes require explicit resume",
        )
        .map_err(&failure)?;
        source.validate_destination(destination).map_err(&failure)?;
    }
    // Keep this private owner alive until the admitted peer and its transport
    // have both dropped. No caller can clone the consumed admission capability.
    let cache = configured_artifact_byte_cache().map_err(&failure)?;
    let admission = Arc::new(admission);
    let expected_worker = admission.worker().to_owned();
    let handshake_complete = peer.stream.is_handshake_complete();
    let raw = interrupt::OperatorPeer::new(
        RecordPeer::new(runtime, peer.stream, request)
            .with_handshake_complete(handshake_complete)
            .with_artifact_byte_cache(cache),
    )
    .map_err(&failure)?;
    let mut admitted = AdmittedPeer::new(
        raw,
        peer.identity,
        admission.pin(),
        request,
        challenge_ids().map_err(&failure)?,
        mode,
        Arc::clone(&admission),
    )
    .map_err(failure)?;
    match resume_source {
        Some(source) => receive_operation(
            &mut ResumePeer::new(&mut admitted, source),
            request,
            &expected_worker,
            destination,
            mode,
        ),
        None => receive_operation(&mut admitted, request, &expected_worker, destination, mode),
    }
}

/// Reconcile a previously verified local delivery through the same native TLS
/// key binding, session challenge and absolute-deadline adapter as result resume.
/// The proof carries the exact request and original trust policy. No ranges,
/// source bytes or compiler request are sent, and no local files are replaced.
pub fn acknowledge_authenticated(
    runtime: &Runtime,
    peer: AuthenticatedPeer,
    admission: PinnedWorkerAdmission,
    pending: PendingAcknowledgment,
) -> Result<Delivery, DeliveryFailure> {
    let directory = pending.directory().to_path_buf();
    let failure = |error: io::Error| DeliveryFailure {
        directory: directory.clone(),
        execution_may_have_run: true,
        transport_interrupted: transport_interrupted(&error),
        sealed_result: None,
        detail: error.to_string(),
    };
    if asupersync::cx::Cx::current().is_some() {
        return Err(failure(invalid(
            "authenticated acknowledgment requires an operator thread",
        )));
    }
    let admission = Arc::new(admission);
    let handshake_complete = peer.stream.is_handshake_complete();
    let raw = interrupt::OperatorPeer::new(
        RecordPeer::new(runtime, peer.stream, pending.request())
            .with_handshake_complete(handshake_complete),
    )
    .map_err(&failure)?;
    let mut admitted = AdmittedPeer::new(
        raw,
        peer.identity,
        admission.pin(),
        pending.request(),
        challenge_ids().map_err(&failure)?,
        DeliveryMode::Resume,
        Arc::clone(&admission),
    )
    .map_err(failure)?;
    pending.acknowledge(&mut admitted)
}

/// Reconcile an already verified result for one daemon operation. Cancellation
/// is local to this acknowledgment exchange; no compiler can be started or
/// stopped, and absence of remote bytes is not mistaken for acceptance.
pub fn acknowledge_authenticated_controlled(
    runtime: &Runtime,
    peer: AuthenticatedPeer,
    admission: PinnedWorkerAdmission,
    pending: PendingAcknowledgment,
    cancellation: OperationCancellation,
) -> Result<Delivery, DeliveryFailure> {
    let directory = pending.directory().to_path_buf();
    let failure = |error: io::Error| DeliveryFailure {
        directory: directory.clone(),
        execution_may_have_run: true,
        transport_interrupted: transport_interrupted(&error),
        sealed_result: None,
        detail: error.to_string(),
    };
    if asupersync::cx::Cx::current().is_some() {
        return Err(failure(invalid(
            "authenticated acknowledgment requires a dedicated thread",
        )));
    }
    let admission = Arc::new(admission);
    let handshake_complete = peer.stream.is_handshake_complete();
    let raw = interrupt::OperatorPeer::with_interrupts(
        RecordPeer::new(runtime, peer.stream, pending.request())
            .with_handshake_complete(handshake_complete),
        interrupt::OperationInterrupts::new(cancellation),
    );
    let mut admitted = AdmittedPeer::new(
        raw,
        peer.identity,
        admission.pin(),
        pending.request(),
        challenge_ids().map_err(&failure)?,
        DeliveryMode::Resume,
        Arc::clone(&admission),
    )
    .map_err(failure)?;
    pending.acknowledge(&mut admitted)
}

/// Upload an explicitly approved immutable source projection after native TLS
/// admission, execute the exact request once, then verify the ordinary delivery.
/// A changed checkout cannot alter the retained snapshot or request identity.
/// This entry point never resumes, retries, publishes, or selects plaintext.
pub fn receive_authenticated_source(
    runtime: &Runtime,
    peer: AuthenticatedPeer,
    admission: PinnedWorkerAdmission,
    request: &Value,
    destination: &Path,
    upload: &SourceUpload,
) -> Result<Delivery, DeliveryFailure> {
    let failure = |error: io::Error| DeliveryFailure {
        directory: destination.to_path_buf(),
        execution_may_have_run: false,
        transport_interrupted: transport_interrupted(&error),
        sealed_result: None,
        detail: error.to_string(),
    };
    if asupersync::cx::Cx::current().is_some() {
        return Err(failure(invalid(
            "authenticated delivery requires an operator thread, not nested block_on",
        )));
    }
    upload.validate_request(request).map_err(&failure)?;
    let cache = configured_artifact_byte_cache().map_err(&failure)?;
    let admission = Arc::new(admission);
    let expected_worker = admission.worker().to_owned();
    let handshake_complete = peer.stream.is_handshake_complete();
    let raw = interrupt::OperatorPeer::new(
        RecordPeer::new(runtime, peer.stream, request)
            .with_handshake_complete(handshake_complete)
            .with_artifact_byte_cache(cache),
    )
    .map_err(&failure)?;
    let mut admitted = AdmittedPeer::new(
        raw,
        peer.identity,
        admission.pin(),
        request,
        challenge_ids().map_err(&failure)?,
        DeliveryMode::Execute,
        Arc::clone(&admission),
    )
    .and_then(|admitted| admitted.with_source(upload))
    .map_err(failure)?;
    receive_operation(
        &mut admitted,
        request,
        &expected_worker,
        destination,
        DeliveryMode::Execute,
    )
}

/// Execute or reconcile one daemon-owned operation with its own cancellation
/// intent. No process signal handler is installed. Call only from a dedicated
/// blocking thread; the owned runtime cannot nest inside the daemon reactor.
/// A cancellation after dispatch sends one exact cancel and drains the ordinary
/// verified delivery. Repeated cancellation never abandons that cleanup.
#[allow(clippy::too_many_arguments)]
pub fn receive_authenticated_controlled(
    runtime: &Runtime,
    peer: AuthenticatedPeer,
    admission: PinnedWorkerAdmission,
    request: &Value,
    destination: &Path,
    mode: DeliveryMode,
    upload: Option<&SourceUpload>,
    resume_source: Option<&ResumeSource>,
    cancellation: OperationCancellation,
) -> Result<Delivery, DeliveryFailure> {
    receive_authenticated_observed(
        runtime,
        peer,
        admission,
        request,
        destination,
        mode,
        upload,
        resume_source,
        cancellation,
        None,
    )
}

/// The optional observer receives bounded live tails. It has no access
/// to the transport, cancellation, result retention or verified delivery state.
#[allow(clippy::too_many_arguments)]
pub fn receive_authenticated_observed(
    runtime: &Runtime,
    peer: AuthenticatedPeer,
    admission: PinnedWorkerAdmission,
    request: &Value,
    destination: &Path,
    mode: DeliveryMode,
    upload: Option<&SourceUpload>,
    resume_source: Option<&ResumeSource>,
    cancellation: OperationCancellation,
    observer: Option<WorkerOutputObserver>,
) -> Result<Delivery, DeliveryFailure> {
    receive_authenticated_with_admission(
        runtime,
        peer,
        admission,
        request,
        destination,
        mode,
        upload,
        resume_source,
        cancellation,
        observer,
        None,
    )
}

/// Extend authenticated delivery with the caller's live-action admission. The
/// hook receives only authenticated identity evidence; it cannot write transport
/// frames or grant publication. Existing operator delivery uses no hook.
#[allow(clippy::too_many_arguments)]
pub fn receive_authenticated_with_admission(
    runtime: &Runtime,
    peer: AuthenticatedPeer,
    admission: PinnedWorkerAdmission,
    request: &Value,
    destination: &Path,
    mode: DeliveryMode,
    upload: Option<&SourceUpload>,
    resume_source: Option<&ResumeSource>,
    cancellation: OperationCancellation,
    observer: Option<WorkerOutputObserver>,
    on_admitted: Option<WorkerAdmissionHook>,
) -> Result<Delivery, DeliveryFailure> {
    receive_authenticated_inner(
        runtime,
        peer,
        Arc::new(admission),
        request,
        destination,
        mode,
        upload,
        resume_source,
        cancellation,
        observer,
        on_admitted,
        None,
        None,
    )
}

/// Promote an idle authenticated peer on its original owning runtime. The
/// complete prefetched hello passes through the ordinary capability and session
/// checks, under a fresh admission budget. Continuation remains result-only and
/// retains the original sealed result's deadline and identity restrictions.
/// The transport retains this owner between requests and serializes delivery
/// through its exclusive reservation. Public operator APIs consume their owner.
#[allow(clippy::too_many_arguments)]
pub(crate) fn receive_standby_with_admission(
    runtime: &Runtime,
    peer: StandbyPeer,
    admission: Arc<PinnedWorkerAdmission>,
    request: &Value,
    destination: &Path,
    upload: Option<&SourceUpload>,
    resume_source: Option<&ResumeSource>,
    cancellation: OperationCancellation,
    on_admitted: Option<WorkerAdmissionHook>,
    continuation: Option<SealedResult>,
) -> Result<Delivery, DeliveryFailure> {
    let mode = if continuation.is_some() {
        DeliveryMode::Resume
    } else {
        DeliveryMode::Execute
    };
    if peer.state.failed {
        return Err(DeliveryFailure {
            directory: destination.to_path_buf(),
            execution_may_have_run: mode == DeliveryMode::Resume,
            transport_interrupted: false,
            sealed_result: None,
            detail: "failed standby connection cannot enter session admission".into(),
        });
    }
    receive_authenticated_inner(
        runtime,
        peer.peer,
        admission,
        request,
        destination,
        mode,
        upload,
        resume_source,
        cancellation,
        None,
        on_admitted,
        continuation,
        Some((peer.state.hello, peer.state.buffered)),
    )
}

#[allow(clippy::too_many_arguments)]
fn receive_authenticated_inner(
    runtime: &Runtime,
    peer: AuthenticatedPeer,
    admission: Arc<PinnedWorkerAdmission>,
    request: &Value,
    destination: &Path,
    mode: DeliveryMode,
    upload: Option<&SourceUpload>,
    resume_source: Option<&ResumeSource>,
    cancellation: OperationCancellation,
    observer: Option<WorkerOutputObserver>,
    on_admitted: Option<WorkerAdmissionHook>,
    live_continuation: Option<SealedResult>,
    initial_record: Option<(Value, Vec<u8>)>,
) -> Result<Delivery, DeliveryFailure> {
    let failure = |error: io::Error| DeliveryFailure {
        directory: destination.to_path_buf(),
        execution_may_have_run: mode == DeliveryMode::Resume,
        transport_interrupted: transport_interrupted(&error),
        sealed_result: None,
        detail: error.to_string(),
    };
    if asupersync::cx::Cx::current().is_some() {
        return Err(failure(invalid(
            "authenticated delivery requires a dedicated thread",
        )));
    }
    require(
        mode == DeliveryMode::Execute || on_admitted.is_none(),
        "live worker admission hook requires new execution",
    )
    .map_err(&failure)?;
    require(
        upload.is_none() || (mode == DeliveryMode::Execute && resume_source.is_none()),
        "source upload cannot accompany result recovery",
    )
    .map_err(&failure)?;
    if let Some(continuation) = &live_continuation {
        require(
            mode == DeliveryMode::Resume
                && upload.is_none()
                && on_admitted.is_none()
                && observer.is_none(),
            "live result continuation requires an isolated result-only transfer",
        )
        .map_err(&failure)?;
        continuation.verify_request(request).map_err(&failure)?;
        if Instant::now() >= continuation.deadline() {
            return Err(failure(io::Error::new(
                io::ErrorKind::TimedOut,
                "original live result transfer deadline exceeded",
            )));
        }
    }
    if let Some(upload) = upload {
        upload.validate_request(request).map_err(&failure)?;
    }
    if let Some(source) = resume_source {
        require(
            mode == DeliveryMode::Resume,
            "local prefixes require explicit resume",
        )
        .map_err(&failure)?;
        source.validate_destination(destination).map_err(&failure)?;
    }
    let expected_worker = admission.worker().to_owned();
    let cache = configured_artifact_byte_cache().map_err(&failure)?;
    let mut records =
        RecordPeer::new(runtime, peer.stream, request).with_artifact_byte_cache(cache);
    if let Some((hello, buffered)) = initial_record {
        records = records
            .with_initial_record(&hello, buffered)
            .map_err(&failure)?;
    }
    if let Some(continuation) = &live_continuation {
        records = records.before(continuation.deadline());
    }
    let raw = interrupt::OperatorPeer::with_interrupts(
        records,
        interrupt::OperationInterrupts::new(cancellation),
    )
    .with_preview_observer(if mode == DeliveryMode::Execute {
        observer
    } else {
        None
    });
    let mut admitted = AdmittedPeer::new(
        raw,
        peer.identity,
        admission.pin(),
        request,
        challenge_ids().map_err(&failure)?,
        mode,
        Arc::clone(&admission),
    )
    .map_err(&failure)?
    .with_admission_hook(on_admitted)
    .with_live_continuation(live_continuation);
    if let Some(upload) = upload {
        admitted = admitted.with_source(upload).map_err(&failure)?;
    }
    match resume_source {
        Some(source) => receive_operation(
            &mut ResumePeer::new(&mut admitted, source),
            request,
            &expected_worker,
            destination,
            mode,
        ),
        None => receive_operation(&mut admitted, request, &expected_worker, destination, mode),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rabs_sandbox::dependency_context::DependencyExecutionHost;
    use std::collections::VecDeque;

    #[cfg(target_os = "linux")]
    #[test]
    fn stalled_cache_notice_preserves_cold_delivery_fallback() {
        crate::controlled_output::with_stalled_stderr(
            concat!(
                module_path!(),
                "::stalled_cache_notice_preserves_cold_delivery_fallback"
            ),
            || {
                let root = crate::test_util::private_tempdir();
                let unavailable = root.path().join("missing-cache-parent");
                let sentinel = root.path().join("unrelated-result");
                std::fs::write(&sentinel, b"untouched").unwrap();
                let configuration = ArtifactCacheConfiguration {
                    parent: unavailable.clone(),
                    bytes: DEFAULT_ARTIFACT_CACHE_BYTES,
                    entries: DEFAULT_ARTIFACT_CACHE_ENTRIES,
                };
                assert!(
                    configuration.open().is_none(),
                    "cold delivery remains available"
                );
                assert!(!unavailable.exists(), "optional parent is never created");
                assert_eq!(std::fs::read(sentinel).unwrap(), b"untouched");
            },
        );
    }

    #[test]
    fn artifact_cache_configuration_is_explicit_and_uses_shared_core_limits() {
        assert!(
            parse_artifact_cache_configuration(None, None, None)
                .unwrap()
                .is_none()
        );
        for (bytes, entries) in [(Some("1"), None), (None, Some("1")), (Some("1"), Some("1"))] {
            let error = parse_artifact_cache_configuration(
                None,
                bytes.map(OsStr::new),
                entries.map(OsStr::new),
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(
                error
                    .to_string()
                    .contains("require RABS_ARTIFACT_CACHE_DIR")
            );
        }
        let directory = OsStr::new("/private/rabs-artifacts");
        let defaults = parse_artifact_cache_configuration(Some(directory), None, None)
            .unwrap()
            .unwrap();
        assert_eq!(defaults.parent, Path::new(directory));
        assert_eq!(defaults.bytes, DEFAULT_ARTIFACT_CACHE_BYTES);
        assert_eq!(defaults.entries, DEFAULT_ARTIFACT_CACHE_ENTRIES);
        for (bytes, entries) in [
            (1, 1),
            (MAX_ARTIFACT_CACHE_BYTES, MAX_ARTIFACT_CACHE_ENTRIES),
        ] {
            let bytes_value = bytes.to_string();
            let entries_value = entries.to_string();
            let parsed = parse_artifact_cache_configuration(
                Some(directory),
                Some(OsStr::new(&bytes_value)),
                Some(OsStr::new(&entries_value)),
            )
            .unwrap()
            .unwrap();
            assert_eq!(parsed.bytes, bytes);
            assert_eq!(parsed.entries, entries);
        }
    }

    #[test]
    fn artifact_cache_configuration_refuses_malformed_paths_and_numeric_policy() {
        for directory in [
            "",
            "relative/cache",
            "/",
            "/tmp/../cache",
            "/tmp/cache\0suffix",
        ] {
            let error = parse_artifact_cache_configuration(Some(OsStr::new(directory)), None, None)
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(error.to_string().contains("RABS_ARTIFACT_CACHE_DIR"));
        }
        let directory = Some(OsStr::new("/private/rabs-artifacts"));
        for value in [
            "",
            "0",
            "-1",
            "+1",
            " 1",
            "1 ",
            "1GiB",
            "1.5",
            "18446744073709551616",
        ] {
            for (bytes, entries, name) in [
                (Some(OsStr::new(value)), None, "RABS_ARTIFACT_CACHE_BYTES"),
                (None, Some(OsStr::new(value)), "RABS_ARTIFACT_CACHE_ENTRIES"),
            ] {
                let error =
                    parse_artifact_cache_configuration(directory, bytes, entries).unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                assert!(error.to_string().contains(name), "{value:?}: {error}");
            }
        }
        let too_many_bytes = (MAX_ARTIFACT_CACHE_BYTES + 1).to_string();
        let too_many_entries = (MAX_ARTIFACT_CACHE_ENTRIES + 1).to_string();
        assert!(
            parse_artifact_cache_configuration(directory, Some(OsStr::new(&too_many_bytes)), None)
                .is_err()
        );
        assert!(
            parse_artifact_cache_configuration(
                directory,
                None,
                Some(OsStr::new(&too_many_entries))
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn artifact_cache_configuration_refuses_non_utf8_limits_without_mutating_environment() {
        use std::os::unix::ffi::OsStringExt;
        let value = std::ffi::OsString::from_vec(vec![b'1', 0xff]);
        let directory = Some(OsStr::new("/private/rabs-artifacts"));
        assert!(parse_artifact_cache_configuration(directory, Some(&value), None).is_err());
        assert!(parse_artifact_cache_configuration(directory, None, Some(&value)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn artifact_cache_storage_failure_is_cold_and_never_creates_or_chmods_a_parent() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let missing = root.path().join("missing");
        let missing_config =
            parse_artifact_cache_configuration(Some(missing.as_os_str()), None, None)
                .unwrap()
                .unwrap();
        assert!(missing_config.open().is_none());
        assert!(!missing.exists());

        let public = root.path().join("public");
        std::fs::create_dir(&public).unwrap();
        std::fs::set_permissions(&public, std::fs::Permissions::from_mode(0o755)).unwrap();
        let public_config =
            parse_artifact_cache_configuration(Some(public.as_os_str()), None, None)
                .unwrap()
                .unwrap();
        assert!(public_config.open().is_none());
        assert_eq!(
            std::fs::metadata(&public).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(std::fs::read_dir(&public).unwrap().count(), 0);

        let configured =
            parse_artifact_cache_configuration(Some(root.path().as_os_str()), None, None)
                .unwrap()
                .unwrap();
        let cache = configured
            .open()
            .expect("ordinary private parent enables cache");
        assert_eq!(cache.root(), root.path().join("artifact-bytes-v1"));
        assert_eq!(
            std::fs::metadata(cache.root())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[derive(Default)]
    struct Script {
        state: Option<tempfile::TempDir>,
        replies: VecDeque<Value>,
        sent: Vec<Value>,
        fail_execution: bool,
        interrupt_toolchain_ready: bool,
        admission_observed: Option<Arc<std::sync::atomic::AtomicBool>>,
    }
    impl WorkerPeer for Script {
        fn send(&mut self, frame: &Value) -> io::Result<()> {
            if frame["kind"] != "session-challenge"
                && let Some(observed) = &self.admission_observed
            {
                assert!(
                    observed.load(std::sync::atomic::Ordering::SeqCst),
                    "grant, input transfer or execution preceded live admission"
                );
            }
            self.sent.push(frame.clone());
            if self.fail_execution
                && matches!(
                    frame["kind"].as_str(),
                    Some("canonical-exec" | "result-resume")
                )
            {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "partial operation write",
                ));
            }
            Ok(())
        }
        fn receive(&mut self) -> io::Result<Value> {
            let reply = self
                .replies
                .pop_front()
                .ok_or_else(|| invalid("missing scripted response"))?;
            if self.interrupt_toolchain_ready && reply["kind"] == "toolchain-ready" {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "cancelled toolchain lookup",
                ));
            }
            Ok(reply)
        }
    }
    fn request() -> Value {
        json!({"kind":"canonical-exec", "request_id":7, "program":"rustc", "args":["lib.rs"],
            "toolchain_backing":"/tc", "workspace_backing":"/ws", "artifacts":{"unit":"dep","files":["a"]}})
    }
    fn hello() -> Value {
        json!({"kind":"worker-hello", "worker_id":"worker", "peer_id":hex(&[1; 32]), "canonical":true, "slots":4,
            "boot_generation":1, "incarnation":"00000000000000000000000000000001",
            "execution_leases":["request-renewal-v1"],
            "dependency_execution_hosts":[DependencyExecutionHost::LinuxX86_64.as_str()],
            "recovery_protocols":["request-journal-v1"], "output_transfers":["ranges-v1"],
            "artifact_transfers":["files-v1"],
            "transport":{"minimum_compatible":0,"current":0},
            "application":{"minimum_compatible":1,"current":1}})
    }
    fn response() -> Value {
        json!({"kind":"worker-auth", "session_id":10, "operation_id":20, "token_id":30, "peer_id":hex(&[1; 32])})
    }
    fn grant() -> Value {
        json!({"kind":"session-ok", "output_transfer":"ranges-v1",
            "artifact_transfer":"files-v1", "recovery_protocol":"request-journal-v1"})
    }
    fn with_admission(mut script: Script) -> (Script, Arc<PinnedWorkerAdmission>) {
        let root = script
            .state
            .take()
            .unwrap_or_else(|| tempfile::tempdir().unwrap());
        let admission =
            Arc::new(PinnedWorkerAdmission::open(root.path(), "worker", [1; 32]).unwrap());
        script.state = Some(root);
        (script, admission)
    }
    fn peer_with_mode(hello: Value, response: Value, mode: DeliveryMode) -> AdmittedPeer<Script> {
        let inner = Script {
            replies: VecDeque::from([hello, response]),
            ..Script::default()
        };
        let (inner, admission) = with_admission(inner);
        AdmittedPeer::new(
            inner,
            TransportIdentity {
                peer_id: [1; 32],
                fingerprint: [1; 32],
            },
            [1; 32],
            &request(),
            [10, 20, 30],
            mode,
            admission,
        )
        .unwrap()
    }
    fn peer(hello: Value, response: Value) -> AdmittedPeer<Script> {
        peer_with_mode(hello, response, DeliveryMode::Execute)
    }

    #[test]
    fn authenticated_capability_projection_requires_source_and_lease_protocols() {
        let projection = json!({
            "source_manifest":null,
            "artifacts":{"files":["libdep.rmeta"]}
        });
        let mut offered = hello();
        offered["source_transfers"] = json!([rabs_sandbox::source_transfer::SOURCE_TRANSFER]);
        validate_authenticated_worker_execution_capabilities(&offered, &projection).unwrap();
        for (field, incompatible) in [
            ("execution_leases", json!(["request-renewal-v0"])),
            ("execution_leases", Value::Null),
            ("source_transfers", json!(["source-files-v0"])),
            ("source_transfers", json!("source-files-v1")),
            ("slots", json!(u64::from(u32::MAX) + 1)),
        ] {
            let mut alternative = offered.clone();
            alternative[field] = incompatible;
            assert!(
                validate_authenticated_worker_execution_capabilities(&alternative, &projection)
                    .is_err(),
                "{field}"
            );
        }
        // Only a source-backed execution requires source upload support.
        offered.as_object_mut().unwrap().remove("source_transfers");
        validate_authenticated_worker_execution_capabilities(&offered, &json!({})).unwrap();
        assert!(
            validate_authenticated_worker_execution_capabilities(&offered, &projection).is_err()
        );
    }

    #[test]
    fn authenticated_capability_match_does_not_complete_session_admission() {
        let offered = hello();
        validate_authenticated_worker_execution_capabilities(&offered, &request()).unwrap();
        let mut wrong_response = response();
        wrong_response["session_id"] = json!(999);
        let mut candidate = peer(offered, wrong_response);
        let offered = candidate.receive().unwrap();
        assert!(candidate.negotiate(&offered, &grant()).is_err());
        assert!(candidate.authentication().is_none());
        assert_eq!(candidate.inner.sent.len(), 1);
        assert_eq!(candidate.inner.sent[0]["kind"], "session-challenge");
        assert!(candidate.send(&request()).is_err());
    }

    #[test]
    fn metadata_prefetch_passes_authenticated_admission_only_during_its_selected_execution() {
        for variant in ["selected", "unselected", "wrong-request", "terminal"] {
            let mut request = request();
            request["artifacts"]["files"] = json!(["libdep.rmeta"]);
            let mut offered = hello();
            offered["metadata_prefetches"] = json!([rabs_protocol::metadata_prefetch::VERSION]);
            let (inner, admission) = with_admission(Script {
                replies: VecDeque::from([offered, response()]),
                ..Script::default()
            });
            let mut peer = AdmittedPeer::new(
                inner,
                TransportIdentity {
                    peer_id: [1; 32],
                    fingerprint: [1; 32],
                },
                [1; 32],
                &request,
                [10, 20, 30],
                DeliveryMode::Execute,
                admission,
            )
            .unwrap();
            let hello = peer.receive().unwrap();
            let mut grant = grant();
            if variant != "unselected" {
                grant["metadata_prefetch"] = json!(rabs_protocol::metadata_prefetch::VERSION);
            }
            peer.negotiate(&hello, &grant).unwrap();
            assert_eq!(
                peer.inner.sent[1].get("metadata_prefetch"),
                grant.get("metadata_prefetch")
            );
            peer.send(&request).unwrap();
            if variant == "terminal" {
                peer.inner
                    .replies
                    .push_back(json!({"kind":"exec-result", "request_id":7}));
                assert_eq!(peer.receive().unwrap()["kind"], "exec-result");
            }
            peer.inner
                .replies
                .push_back(json!({"kind":"metadata-prefetch",
                "version":rabs_protocol::metadata_prefetch::VERSION,
                "request_id":if variant == "wrong-request" { 8 } else { 7 },
                "publication_authorized":false}));
            assert_eq!(peer.receive().is_ok(), variant == "selected", "{variant}");
        }
    }

    #[test]
    fn metadata_prefetch_selection_refuses_unadvertised_or_ineligible_execution_before_challenge() {
        for variant in ["unadvertised", "wrong-version", "no-metadata", "tree"] {
            let mut request = request();
            if variant != "no-metadata" {
                request["artifacts"]["files"] = json!(["libdep.rmeta"]);
            }
            if variant == "tree" {
                request["artifacts"]["tree"] = json!("tree-files-v1");
            }
            let mut offered = hello();
            if variant != "unadvertised" {
                offered["metadata_prefetches"] = json!([rabs_protocol::metadata_prefetch::VERSION]);
            }
            let (inner, admission) = with_admission(Script {
                replies: VecDeque::from([offered, response()]),
                ..Script::default()
            });
            let mut peer = AdmittedPeer::new(
                inner,
                TransportIdentity {
                    peer_id: [1; 32],
                    fingerprint: [1; 32],
                },
                [1; 32],
                &request,
                [10, 20, 30],
                DeliveryMode::Execute,
                admission,
            )
            .unwrap();
            let hello = peer.receive().unwrap();
            let mut grant = grant();
            grant["metadata_prefetch"] = json!(if variant == "wrong-version" {
                "rmeta-prefetch-v2"
            } else {
                rabs_protocol::metadata_prefetch::VERSION
            });
            assert!(peer.negotiate(&hello, &grant).is_err(), "{variant}");
            assert!(peer.inner.sent.is_empty(), "{variant}");
        }
    }

    #[test]
    fn pin_is_explicit_and_identity_must_be_transport_proven() {
        assert_eq!(parse_worker_pin(&"01".repeat(32)).unwrap(), [1; 32]);
        for value in [
            "00".repeat(32),
            "AA".repeat(32),
            "01".repeat(31),
            "xyz".to_owned(),
        ] {
            assert!(parse_worker_pin(&value).is_err());
        }
        for identity in [
            TransportIdentity {
                peer_id: [2; 32],
                fingerprint: [1; 32],
            },
            TransportIdentity {
                peer_id: [1; 32],
                fingerprint: [2; 32],
            },
        ] {
            let (inner, admission) = with_admission(Script::default());
            assert!(
                AdmittedPeer::new(
                    inner,
                    identity,
                    [1; 32],
                    &request(),
                    [10, 20, 30],
                    DeliveryMode::Execute,
                    admission,
                )
                .is_err()
            );
        }
        let mut forged = hello();
        forged["peer_id"] = json!(hex(&[2; 32]));
        forged["transport_authenticated"] = json!(true);
        let mut peer = peer(forged, response());
        let hello = peer.receive().unwrap();
        assert!(peer.negotiate(&hello, &grant()).is_err());
        assert!(peer.inner.sent.is_empty());
        assert!(peer.authentication().is_none());
        assert!(peer.send(&request()).is_err());
    }

    #[test]
    fn native_worker_negotiates_actual_atp_zero_with_rabs_one() {
        let mut peer = peer(hello(), response());
        let offered = peer.receive().unwrap();
        peer.negotiate(&offered, &grant()).unwrap();
        assert!(peer.authentication().is_some());
        assert_eq!(peer.inner.sent.len(), 2);
        assert_eq!(peer.inner.sent[0]["kind"], "session-challenge");
        assert_eq!(peer.inner.sent[1]["kind"], "session-ok");
        assert_eq!(peer.inner.sent[1]["transport"], 0);
        assert_eq!(peer.inner.sent[1]["application"], 1);
    }

    #[test]
    fn malformed_or_unsupported_atp_versions_refuse_before_challenge() {
        for range in [
            json!({"minimum_compatible":1,"current":1}),
            json!({"minimum_compatible":1,"current":0}),
            json!({"minimum_compatible":0,"current":4294967296_u64}),
            json!({"minimum_compatible":-1,"current":0}),
            json!({"minimum_compatible":0,"current":0.5}),
            json!({"minimum_compatible":0}),
            Value::Null,
        ] {
            let mut offered = hello();
            offered["transport"] = range;
            let mut peer = peer(offered, response());
            let offered = peer.receive().unwrap();
            assert!(peer.negotiate(&offered, &grant()).is_err());
            assert!(peer.inner.sent.is_empty());
            assert!(peer.authentication().is_none());
        }
    }

    #[test]
    fn malformed_or_incompatible_versions_refuse_before_challenge() {
        for range in [
            json!({"minimum_compatible":2,"current":2}),
            json!({"minimum_compatible":2,"current":1}),
            json!({"minimum_compatible":1,"current":4294967296_u64}),
            json!({"minimum_compatible":0,"current":1}),
            Value::Null,
        ] {
            let mut hello = hello();
            hello["application"] = range;
            let mut peer = peer(hello, response());
            let hello = peer.receive().unwrap();
            assert!(peer.negotiate(&hello, &grant()).is_err());
            assert!(peer.inner.sent.is_empty());
        }
    }

    #[test]
    fn execution_requires_lease_capability_before_challenge() {
        for capability in [
            None,
            Some(Value::Null),
            Some(json!("request-renewal-v1")),
            Some(json!([])),
            Some(json!(["request-renewal-v2"])),
        ] {
            let mut offered = hello();
            match capability {
                Some(value) => offered["execution_leases"] = value,
                None => {
                    offered.as_object_mut().unwrap().remove("execution_leases");
                }
            }
            let mut peer = peer(offered, response());
            let offered = peer.receive().unwrap();
            let error = peer.negotiate(&offered, &grant()).unwrap_err();
            assert!(error.to_string().contains("execution leases"));
            assert!(peer.inner.sent.is_empty(), "refusal must precede challenge");
            assert!(peer.authentication().is_none());
            assert!(peer.send(&request()).is_err());
            assert!(peer.negotiate(&offered, &grant()).is_err());
        }
    }

    #[test]
    fn execution_lease_binds_exact_request_without_mutating_dispatch() {
        use sha2::{Digest, Sha256};

        for request_id in [0, 7] {
            let mut selected = request();
            selected["request_id"] = json!(request_id);
            selected["extension"] = json!({"preserve":["opaque", 17]});
            let original_bytes = serde_json::to_vec(&selected).unwrap();
            let (inner, admission) = with_admission(Script {
                replies: VecDeque::from([hello(), response()]),
                ..Script::default()
            });
            let mut peer = AdmittedPeer::new(
                inner,
                TransportIdentity {
                    peer_id: [1; 32],
                    fingerprint: [1; 32],
                },
                [1; 32],
                &selected,
                [10, 20, 30],
                DeliveryMode::Execute,
                admission,
            )
            .unwrap();
            let offered = peer.receive().unwrap();
            peer.negotiate(&offered, &grant()).unwrap();
            assert_eq!(
                peer.inner.sent[1]["execution_lease"],
                json!({
                    "version":"request-renewal-v1", "session_id":10, "lease_id":30,
                    "request_id":request_id, "request_sha256":hex(&Sha256::digest(&original_bytes)),
                    "boot_generation":1, "incarnation":"00000000000000000000000000000001",
                    "ttl_ms":30000,
                })
            );
            let mut changed = selected.clone();
            changed["extension"]["preserve"] = json!(["changed", 17]);
            assert!(peer.send(&changed).is_err());
            assert!(
                peer.send_encoded(EncodedWorkerFrame::new(&changed).unwrap())
                    .is_err(),
                "pre-encoding cannot bypass the selected-operation binding"
            );
            peer.send(&selected).unwrap();
            assert_eq!(peer.inner.sent[2], selected);
            assert_eq!(
                serde_json::to_vec(&peer.inner.sent[2]).unwrap(),
                original_bytes
            );
            assert_eq!(serde_json::to_vec(&selected).unwrap(), original_bytes);
            assert!(peer.inner.sent[2].get("execution_lease").is_none());
            assert!(peer.send(&selected).is_err());
            assert!(
                peer.send_encoded(EncodedWorkerFrame::new(&selected).unwrap())
                    .is_err(),
                "pre-encoding cannot dispatch the selected operation twice"
            );
        }
    }

    #[test]
    fn challenge_binds_session_operation_token_and_peer_before_any_execution() {
        for field in ["session_id", "operation_id", "token_id", "peer_id", "kind"] {
            let mut response = response();
            response[field] = json!(999);
            let mut peer = peer(hello(), response);
            let hello = peer.receive().unwrap();
            assert!(peer.negotiate(&hello, &grant()).is_err(), "{field}");
            assert_eq!(peer.inner.sent.len(), 1);
            assert_eq!(peer.inner.sent[0]["kind"], "session-challenge");
            assert!(peer.send(&request()).is_err());
            assert!(
                peer.negotiate(&hello, &grant()).is_err(),
                "no handshake retry"
            );
            assert!(peer.authentication().is_none());
        }
    }

    #[test]
    fn successful_admission_preserves_transfer_selection_and_limits_dispatch() {
        let mut peer = peer(hello(), response());
        assert!(peer.send(&request()).is_err());
        let hello = peer.receive().unwrap();
        peer.negotiate(&hello, &grant()).unwrap();
        let proof = peer.authentication().unwrap();
        assert_eq!(proof.spki_sha256, [1; 32]);
        assert_eq!(proof.session_id, 10);
        assert_eq!(proof.identity_generation, 1);
        assert_eq!(peer.inner.sent[1]["artifact_transfer"], "files-v1");
        assert_eq!(peer.inner.sent[1]["publication"], "disabled");
        assert_eq!(peer.inner.sent[1]["resume"], "unsupported");
        let mut wrong = request();
        wrong["artifacts"]["files"] = json!(["other"]);
        assert!(peer.send(&wrong).is_err());
        assert!(peer.send(&DeliveryMode::Resume.frame(&request())).is_err());
        peer.send(&request()).unwrap();
        assert!(peer.send(&request()).is_err());
        assert!(peer.send(&json!({"kind":"commit","request_id":7})).is_err());
        assert!(
            peer.send(&json!({"kind":"artifact-read","request_id":8}))
                .is_err()
        );
        assert_eq!(
            peer.inner
                .sent
                .iter()
                .filter(|frame| frame["kind"] == "canonical-exec")
                .count(),
            1
        );
        peer.inner
            .replies
            .push_back(json!({"kind":"commit","request_id":7}));
        assert!(peer.receive().is_err());
    }

    #[test]
    fn partial_execution_write_is_never_retried() {
        let mut peer = peer(hello(), response());
        let hello = peer.receive().unwrap();
        peer.negotiate(&hello, &grant()).unwrap();
        peer.inner.fail_execution = true;
        assert!(peer.send(&request()).is_err());
        peer.inner.fail_execution = false;
        assert!(peer.send(&request()).is_err());
        assert_eq!(
            peer.inner
                .sent
                .iter()
                .filter(|frame| frame["kind"] == "canonical-exec")
                .count(),
            1
        );
    }

    fn recovery_hello() -> Value {
        let mut hello = hello();
        hello.as_object_mut().unwrap().remove("execution_leases");
        hello["worker_id"] = json!("worker");
        hello["boot_generation"] = json!(2);
        hello["incarnation"] = json!("00000000000000000000000000000002");
        hello["request_high_water"] = json!(7);
        hello["recovery_protocols"] = json!(["request-journal-v1"]);
        hello["result_retentions"] = json!(["durable-result-v1"]);
        hello["output_transfers"] = json!(["ranges-v1"]);
        hello["artifact_transfers"] = json!(["files-v1"]);
        hello
    }

    #[test]
    fn result_recovery_cannot_mint_live_action_admission() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let callback_calls = Arc::clone(&calls);
        let mut peer = peer_with_mode(recovery_hello(), response(), DeliveryMode::Resume)
            .with_admission_hook(Some(Box::new(move |_| {
                callback_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })));
        let offered = peer.receive().unwrap();
        let mut selected = grant();
        selected["result_retention"] = json!("durable-result-v1");
        let error = peer.negotiate(&offered, &selected).unwrap_err();
        assert!(error.to_string().contains("requires new execution"));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(peer.inner.sent.is_empty());
        assert!(peer.authentication().is_none());
        assert!(peer.send(&DeliveryMode::Resume.frame(&request())).is_err());
        assert!(peer.send(&request()).is_err());
        assert!(peer.inner.sent.is_empty());
    }

    #[test]
    fn resume_requires_retention_before_challenge_and_never_downgrades() {
        for missing_hello in [false, true] {
            let mut hello = recovery_hello();
            let mut grant = grant();
            if missing_hello {
                hello["result_retentions"] = json!([]);
                grant["result_retention"] = json!("durable-result-v1");
            }
            let mut peer = peer_with_mode(hello, response(), DeliveryMode::Resume);
            let hello = peer.receive().unwrap();
            assert!(peer.negotiate(&hello, &grant).is_err());
            assert!(peer.inner.sent.is_empty());
            assert!(peer.send(&request()).is_err());
            assert!(peer.send(&DeliveryMode::Resume.frame(&request())).is_err());
        }
    }

    #[test]
    fn resume_binds_complete_request_and_burns_dispatch_before_partial_write() {
        let mut offered = recovery_hello();
        offered["canonical"] = json!(false);
        offered["dependency_execution_modes"] = json!([]);
        let mut peer = peer_with_mode(offered, response(), DeliveryMode::Resume);
        let hello = peer.receive().unwrap();
        let mut grant = grant();
        grant["result_retention"] = json!("durable-result-v1");
        peer.negotiate(&hello, &grant).unwrap();
        assert!(peer.inner.sent[1].get("execution_lease").is_none());
        assert!(
            peer.inner.sent[1]
                .get("dependency_execution_mode")
                .is_none()
        );
        assert!(peer.send(&request()).is_err());
        let dispatch = DeliveryMode::Resume.frame(&request());
        for field in [
            "program",
            "args",
            "artifacts",
            "workspace_backing",
            "toolchain_backing",
        ] {
            let mut changed = dispatch.clone();
            changed["request"][field] = json!("different");
            assert!(peer.send(&changed).is_err(), "{field}");
        }
        let mut changed = dispatch.clone();
        changed["request_id"] = json!(8);
        assert!(peer.send(&changed).is_err());
        peer.inner.fail_execution = true;
        assert!(peer.send(&dispatch).is_err());
        peer.inner.fail_execution = false;
        assert!(peer.send(&dispatch).is_err());
        assert!(peer.send(&request()).is_err());
        assert_eq!(
            peer.inner
                .sent
                .iter()
                .filter(|v| v["kind"] == "result-resume")
                .count(),
            1
        );
        assert!(
            !peer
                .inner
                .sent
                .iter()
                .any(|v| v["kind"] == "canonical-exec")
        );
    }

    fn resumed_peer() -> (AdmittedPeer<Script>, Value) {
        use sha2::{Digest, Sha256};
        let hash = |bytes: &[u8]| hex(&Sha256::digest(bytes));
        let bytes = b"A\0\xffB";
        let mut request = request();
        request.as_object_mut().unwrap().remove("artifacts");
        let result = json!({"kind":"exec-result", "request_id":7, "executed":true,
            "resumed":true, "exit_code":0, "residual_group_members":0, "stop_reason":null,
            "result_retention":"durable-result-v1", "retained_result_sha256":"07".repeat(32),
            "output_transfer":"ranges-v1", "output_ack_required":true,
            "stdout_bytes":bytes.len(), "stdout_sha256":hash(bytes),
            "stderr_bytes":0, "stderr_sha256":hash(b""),
            "artifact_ack_required":false, "artifact_manifest":null});
        let chunk = |stream: &str, bytes: &[u8]| {
            json!({"kind":"output-chunk", "request_id":7,
            "stream":stream, "offset":0, "next_offset":bytes.len(), "total_bytes":bytes.len(),
            "sha256":hash(bytes), "chunk_sha256":hash(bytes), "eof":true, "data_hex":hex(bytes)})
        };
        let inner = Script {
            replies: VecDeque::from([
                recovery_hello(),
                response(),
                result,
                chunk("stdout", bytes),
                chunk("stderr", b""),
                json!({"kind":"output-acknowledged", "request_id":7, "already_released":false}),
            ]),
            ..Script::default()
        };
        let (inner, admission) = with_admission(inner);
        let peer = AdmittedPeer::new(
            inner,
            TransportIdentity {
                peer_id: [1; 32],
                fingerprint: [1; 32],
            },
            [1; 32],
            &request,
            [10, 20, 30],
            DeliveryMode::Resume,
            admission,
        )
        .unwrap();
        (peer, request)
    }

    #[test]
    fn authenticated_resume_uses_shared_byte_verifier_and_survives_ack_loss() {
        for lose_ack in [false, true] {
            let parent = tempfile::tempdir().unwrap();
            let destination = parent.path().join("recovered");
            let (mut peer, request) = resumed_peer();
            if lose_ack {
                peer.inner.replies.pop_back();
            }
            let delivery = receive_operation(
                &mut peer,
                &request,
                "worker",
                &destination,
                DeliveryMode::Resume,
            )
            .unwrap();
            assert_eq!(delivery.acknowledgments_confirmed, !lose_ack);
            assert_eq!(delivery.receipt["resumed"], true);
            assert_eq!(delivery.receipt["transport_authenticated"], true);
            assert_eq!(delivery.receipt["worker_spki_sha256"], hex(&[1; 32]));
            assert_eq!(delivery.receipt["publication_authorized"], false);
            assert!(delivery.receipt["execution_boot_generation"].is_null());
            assert_eq!(
                std::fs::read(destination.join("diagnostics/stdout")).unwrap(),
                b"A\0\xffB"
            );
            assert!(destination.join("delivery.json").is_file());
            assert!(
                !peer
                    .inner
                    .sent
                    .iter()
                    .any(|v| v["kind"] == "canonical-exec")
            );
            assert_eq!(
                peer.inner
                    .sent
                    .iter()
                    .filter(|v| v["kind"] == "result-resume")
                    .count(),
                1
            );
        }
    }

    #[test]
    fn unavailable_or_unresumed_result_never_authorizes_reexecution_or_ack() {
        for unavailable in [false, true] {
            let parent = tempfile::tempdir().unwrap();
            let destination = parent.path().join("refused");
            let (mut peer, request) = resumed_peer();
            if unavailable {
                peer.inner.replies[2] =
                    json!({"kind":"error", "request_id":7, "error":"result unavailable"});
            } else {
                peer.inner.replies[2]["resumed"] = json!(false);
            }
            let failure = receive_operation(
                &mut peer,
                &request,
                "worker",
                &destination,
                DeliveryMode::Resume,
            )
            .unwrap_err();
            assert!(failure.execution_may_have_run);
            assert!(!destination.join("delivery.json").exists());
            assert_eq!(peer.inner.sent.len(), 3); // challenge, grant, retrieval only
            assert_eq!(peer.inner.sent[2]["kind"], "result-resume");
        }
    }

    #[cfg(unix)]
    fn source_fixture(root: &Path) -> (SourceUpload, Value, Script, Vec<u8>) {
        use rabs_sandbox::snapshot_capture::capture_sealed_source;
        use rabs_sandbox::source_transfer::MAX_SOURCE_CHUNK;
        use std::sync::Arc;

        let bytes: Vec<u8> = (0..MAX_SOURCE_CHUNK + 17)
            .map(|i| (i % 251) as u8)
            .collect();
        std::fs::write(root.join("lib.rs"), &bytes).unwrap();
        std::fs::write(root.join("private.key"), b"not approved for upload").unwrap();
        let image = capture_sealed_source(
            &[("workspace".into(), root.to_path_buf())],
            false,
            2,
            200_000,
        )
        .unwrap();
        let upload =
            SourceUpload::from_snapshot(Arc::new(image), "workspace", &["lib.rs".into()]).unwrap();
        let (peer, mut request) = resumed_peer();
        request.as_object_mut().unwrap().remove("workspace_backing");
        request["source_manifest"] = upload.wire_manifest();
        let manifest = &request["source_manifest"]["manifest_sha256"];
        let mut script = peer.inner;
        script.replies[0]["request_high_water"] = Value::Null;
        script.replies[0]["execution_leases"] = json!(["request-renewal-v1"]);
        script.replies[0]["source_transfers"] = json!(["source-files-v1"]);
        script.replies[2].as_object_mut().unwrap().remove("resumed");
        script.replies.insert(
            2,
            json!({"kind":"source-ready", "request_id":7,
            "manifest_sha256":manifest, "sealed":false}),
        );
        for (index, next) in [MAX_SOURCE_CHUNK, bytes.len()].into_iter().enumerate() {
            script.replies.insert(
                3 + index,
                json!({"kind":"source-chunk-accepted",
                "request_id":7, "manifest_sha256":manifest, "path":"lib.rs", "next_offset":next}),
            );
        }
        script.replies.insert(
            5,
            json!({"kind":"source-ready", "request_id":7,
            "manifest_sha256":manifest, "sealed":true}),
        );
        (upload, request, script, bytes)
    }

    #[cfg(unix)]
    fn source_admission(script: Script, request: &Value) -> AdmittedPeer<Script> {
        let (script, admission) = with_admission(script);
        AdmittedPeer::new(
            script,
            TransportIdentity {
                peer_id: [1; 32],
                fingerprint: [1; 32],
            },
            [1; 32],
            request,
            [10, 20, 30],
            DeliveryMode::Execute,
            admission,
        )
        .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn live_admission_observes_the_actual_worker_before_grant_or_source_bytes() {
        use rabs_protocol::generation::{WorkerBootGeneration, WorkerIncarnationId};
        use rabs_protocol::wire_time::PeerId;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let source = tempfile::tempdir().unwrap();
        let (upload, request, mut script, _) = source_fixture(source.path());
        let observed = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let actual = Arc::new(Mutex::new(None));
        script.admission_observed = Some(Arc::clone(&observed));
        let callback_observed = Arc::clone(&observed);
        let callback_calls = Arc::clone(&calls);
        let callback_actual = Arc::clone(&actual);
        let mut peer = source_admission(script, &request)
            .with_source(&upload)
            .unwrap()
            .with_admission_hook(Some(Box::new(move |offer| {
                *callback_actual.lock().unwrap() = Some(offer.clone());
                callback_calls.fetch_add(1, Ordering::SeqCst);
                callback_observed.store(true, Ordering::SeqCst);
                Ok(())
            })));
        let offered = peer.receive().unwrap();
        peer.negotiate(&offered, &grant()).unwrap();
        assert_eq!(
            *actual.lock().unwrap(),
            Some(WorkerSessionOffer {
                worker_peer_id: PeerId(hex(&[1; 32])),
                boot_generation: WorkerBootGeneration(2),
                incarnation: WorkerIncarnationId(2),
                reenrollment_proof: None,
            })
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(peer.authentication().is_some());
        assert!(
            peer.inner
                .sent
                .iter()
                .any(|frame| frame["kind"] == "source-begin")
        );
        assert!(
            !peer
                .inner
                .sent
                .iter()
                .any(|frame| frame["kind"] == "canonical-exec")
        );
        assert!(peer.negotiate(&offered, &grant()).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        peer.send(&request).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn live_admission_refusal_never_uploads_or_dispatches_and_releases_transport_session() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let source = tempfile::tempdir().unwrap();
        let (upload, request, script, _) = source_fixture(source.path());
        let offered = script.replies[0].clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let callback_calls = Arc::clone(&calls);
        let mut peer = source_admission(script, &request)
            .with_source(&upload)
            .unwrap()
            .with_admission_hook(Some(Box::new(move |_| {
                callback_calls.fetch_add(1, Ordering::SeqCst);
                Err(io::Error::other("live action lease was superseded"))
            })));
        let delivery = tempfile::tempdir().unwrap();
        let error = receive_operation(
            &mut peer,
            &request,
            "worker",
            &delivery.path().join("private-delivery"),
            DeliveryMode::Execute,
        )
        .unwrap_err();
        assert!(!error.execution_may_have_run);
        assert!(!error.transport_interrupted);
        assert!(error.detail.contains("live action lease was superseded"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(peer.authentication().is_none());
        assert!(peer.send(&request).is_err());
        assert_eq!(
            peer.inner
                .sent
                .iter()
                .map(|frame| frame["kind"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["session-challenge"]
        );
        assert!(peer.negotiate(&offered, &grant()).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // The failed live action must not strand a durable transport session
        // that prevents the next request from using this worker incarnation.
        drop(peer.admission.admit(&peer.identity, &offered).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn unproven_or_stale_worker_never_reaches_the_live_admission_callback() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        for case in 0..4 {
            let source = tempfile::tempdir().unwrap();
            let (upload, request, mut script, _) = source_fixture(source.path());
            match case {
                0 => script.replies[0]["peer_id"] = json!(hex(&[2; 32])),
                1 => script.replies[1]["token_id"] = json!(999),
                2 => script.replies[0]["source_transfers"] = json!([]),
                _ => {}
            }
            let calls = Arc::new(AtomicUsize::new(0));
            let callback_calls = Arc::clone(&calls);
            let mut peer = source_admission(script, &request)
                .with_source(&upload)
                .unwrap()
                .with_admission_hook(Some(Box::new(move |_| {
                    callback_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })));
            if case == 3 {
                let mut newer = recovery_hello();
                newer["boot_generation"] = json!(4);
                newer["incarnation"] = json!("00000000000000000000000000000004");
                drop(peer.admission.admit(&peer.identity, &newer).unwrap());
            }
            let offered = peer.receive().unwrap();
            assert!(peer.negotiate(&offered, &grant()).is_err(), "case {case}");
            assert_eq!(calls.load(Ordering::SeqCst), 0, "case {case}");
            assert!(
                peer.inner
                    .sent
                    .iter()
                    .all(|frame| frame["kind"] == "session-challenge")
            );
            assert!(peer.send(&request).is_err());
        }
    }

    #[cfg(target_os = "linux")]
    fn toolchain_fixture(root: &Path, warm: bool) -> (SourceUpload, Value, Script) {
        use super::super::worker_delivery::toolchain_identity_value;
        use rabs_sandbox::toolchain_dataset::{
            TOOLCHAIN_DATASET_VERSION, ToolchainLimits, capture_toolchain,
        };
        use rabs_sandbox::toolchain_transfer::{
            MAX_TOOLCHAIN_CHUNK, TOOLCHAIN_TRANSFER_VERSION, ToolchainEntryKind,
        };
        use std::os::unix::fs::PermissionsExt;

        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (upload, mut request, mut script, _) = source_fixture(root);
        let original = root.join("compiler-input");
        std::fs::create_dir(&original).unwrap();
        std::fs::write(original.join("rustc"), b"transport fixture bytes").unwrap();
        std::fs::set_permissions(
            original.join("rustc"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let prepared = capture_toolchain(
            &original,
            &root.join("compiler-retained"),
            None,
            &ToolchainLimits::default(),
            || false,
        )
        .unwrap();
        request.as_object_mut().unwrap().remove("toolchain_backing");
        request["toolchain_transfer"] = json!(TOOLCHAIN_TRANSFER_VERSION);
        request["toolchain_identity"] = toolchain_identity_value(prepared.identity());
        script.replies[0]["toolchain_transfers"] = json!([TOOLCHAIN_TRANSFER_VERSION]);
        script.replies[0]["toolchain_datasets"] = json!([TOOLCHAIN_DATASET_VERSION]);
        let sha256 = hex(&prepared.identity().sha256);
        let ready = |sealed| {
            json!({"kind":"toolchain-ready", "request_id":7,
            "sha256":sha256, "sealed":sealed})
        };
        // Scripted acknowledgments exercise authenticated coordinator dispatch;
        // the source_delivery tests separately use a real ToolchainReceiver.
        let mut replies = vec![ready(warm)];
        if !warm {
            for entry in prepared.entries().unwrap() {
                replies.push(json!({"kind":"toolchain-entry-accepted", "request_id":7,
                    "sha256":sha256, "path":entry.path}));
                if let ToolchainEntryKind::File { bytes, .. } = entry.kind {
                    let mut offset = 0;
                    while offset < bytes {
                        offset = (offset + MAX_TOOLCHAIN_CHUNK as u64).min(bytes);
                        replies.push(json!({"kind":"toolchain-chunk-accepted", "request_id":7,
                            "sha256":sha256, "path":entry.path, "next_offset":offset}));
                    }
                }
            }
            replies.push(ready(true));
        }
        for (index, reply) in replies.into_iter().enumerate() {
            script.replies.insert(6 + index, reply);
        }
        (
            upload.with_toolchain(prepared, &request).unwrap(),
            request,
            script,
        )
    }

    #[cfg(target_os = "linux")]
    fn file_reuse_toolchain_fixture(
        root: &Path,
        whole_warm: bool,
        files_warm: bool,
    ) -> (SourceUpload, Value, Script) {
        use rabs_sandbox::toolchain_transfer::{
            TOOLCHAIN_FILE_REUSE_VERSION, TOOLCHAIN_REUSE_VERSION,
        };
        let (upload, request, mut script) = toolchain_fixture(root, whole_warm);
        script.replies[0]["toolchain_file_reuses"] = json!([TOOLCHAIN_FILE_REUSE_VERSION]);
        if whole_warm {
            script.replies[0]["toolchain_reuses"] = json!([TOOLCHAIN_REUSE_VERSION]);
        } else {
            if files_warm {
                script
                    .replies
                    .retain(|reply| reply["kind"] != "toolchain-chunk-accepted");
            }
            let identity = &request["toolchain_identity"];
            script.replies.insert(
                7,
                json!({"kind":"toolchain-file-manifest-accepted", "request_id":7,
                "sha256":identity["sha256"], "next_offset":1,
                "missing":if files_warm {json!([])} else {json!(["rustc"])}}),
            );
            script.replies.insert(
                8,
                json!({"kind":"toolchain-file-manifest-ready", "request_id":7,
                "sha256":identity["sha256"], "files":identity["files"], "bytes":identity["bytes"]}),
            );
        }
        (upload, request, script)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dependency_execution_requires_explicit_selection_before_live_admission_or_upload() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        for case in 0..4 {
            let root = tempfile::tempdir().unwrap();
            let (upload, mut request, mut script) = toolchain_fixture(root.path(), false);
            request["dependency_context"] = json!({
                "version": DEPENDENCY_CONTEXT_VERSION,
                "execution_mode":"metadata",
                "source_root":"/ws", "cwd":"/ws", "toolchain_root":"/tc",
                "compiler":"/tc/rustc", "out_dir":"/out", "env":[], "dependency_dirs":[],
                "runtime_cohort_sha256":"ab".repeat(32)
            });
            request["dependency_execution_host"] =
                json!(DependencyExecutionHost::LinuxX86_64.as_str());
            request["program"] = json!("/tc/rustc");
            request["artifacts"] = json!({"unit":"dep", "files":["a"]});
            match case {
                0 => {}
                1 => script.replies[0]["dependency_contexts"] = json!(["dependency-exec-v0"]),
                2 => {
                    script.replies[0]["dependency_contexts"] = json!([DEPENDENCY_CONTEXT_VERSION]);
                    request["dependency_context"]["version"] = json!("dependency-exec-v999");
                }
                _ => {
                    script.replies[0]["dependency_contexts"] = json!([DEPENDENCY_CONTEXT_VERSION]);
                    script.replies[0]["dependency_execution_modes"] = json!(["metadata"]);
                }
            }
            let calls = Arc::new(AtomicUsize::new(0));
            let callback_calls = Arc::clone(&calls);
            let mut peer = source_admission(script, &request)
                .with_source(&upload)
                .unwrap()
                .with_admission_hook(Some(Box::new(move |_| {
                    callback_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })));
            let offered = peer.receive().unwrap();
            let outcome = peer.negotiate(&offered, &grant());
            if case < 3 {
                assert!(outcome.is_err(), "case {case}");
                assert!(peer.inner.sent.is_empty(), "case {case}");
                assert_eq!(calls.load(Ordering::SeqCst), 0, "case {case}");
                assert!(peer.send(&request).is_err());
            } else {
                outcome.unwrap();
                assert_eq!(calls.load(Ordering::SeqCst), 1);
                assert_eq!(peer.inner.sent[1]["kind"], "session-ok");
                assert_eq!(
                    peer.inner.sent[1]["dependency_context"],
                    DEPENDENCY_CONTEXT_VERSION
                );
                assert_eq!(peer.inner.sent[1]["dependency_execution_mode"], "metadata");
                assert!(
                    peer.inner
                        .sent
                        .iter()
                        .any(|frame| frame["kind"] == "source-begin")
                );
                peer.send(&request).unwrap();
                assert_eq!(peer.inner.sent.last().unwrap(), &request);
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn archive_recovery_must_be_offered_and_selected_before_the_challenge() {
        let mut operation = request();
        operation["dependency_context"] = json!({
            "version":DEPENDENCY_CONTEXT_VERSION, "execution_mode":"rlib"
        });
        operation["dependency_execution_host"] =
            json!(DependencyExecutionHost::LinuxX86_64.as_str());
        for (advertised, selected) in [
            (None, Some(RESULT_RETENTION)),
            (Some("durable-result-v2"), Some(RESULT_RETENTION)),
            (Some(RESULT_RETENTION), None),
            (Some(RESULT_RETENTION), Some("durable-result-v2")),
        ] {
            let mut offered = hello();
            offered["dependency_contexts"] = json!([DEPENDENCY_CONTEXT_VERSION]);
            offered["dependency_execution_modes"] = json!(["rlib"]);
            if let Some(version) = advertised {
                offered["result_retentions"] = json!([version]);
            }
            let mut selection = grant();
            if let Some(version) = selected {
                selection["result_retention"] = json!(version);
            }
            let script = Script {
                replies: VecDeque::from([offered, response()]),
                ..Script::default()
            };
            let mut peer = source_admission(script, &operation);
            let offered = peer.receive().unwrap();
            let error = peer.negotiate(&offered, &selection).unwrap_err();
            assert!(error.to_string().contains("durable result"), "{error}");
            assert!(peer.authentication().is_none());
            assert!(peer.send(&operation).is_err());
            assert!(peer.inner.sent.is_empty());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn archive_only_worker_admission_requires_the_exact_measured_profile() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        for (requested, advertised, canonical, accepted) in [
            ("rlib", json!(["rlib"]), false, true),
            ("metadata", json!(["metadata"]), false, false),
            ("rlib", json!(["metadata"]), true, false),
            ("metadata", json!(["rlib"]), true, false),
            ("future", json!(["future"]), true, false),
            ("rlib", Value::Null, false, false),
            ("rlib", json!("rlib"), false, false),
            ("rlib", json!(["metadata", "rlib"]), true, true),
        ] {
            let root = tempfile::tempdir().unwrap();
            let (upload, mut request, mut script) = toolchain_fixture(root.path(), false);
            request["dependency_context"] = json!({
                "version":DEPENDENCY_CONTEXT_VERSION, "execution_mode":requested,
                "source_root":"/ws", "cwd":"/ws", "toolchain_root":"/tc",
                "compiler":"/tc/rustc", "out_dir":"/out", "env":[], "dependency_dirs":[],
                "runtime_cohort_sha256":"ab".repeat(32)
            });
            request["dependency_execution_host"] =
                json!(DependencyExecutionHost::LinuxX86_64.as_str());
            request["program"] = json!("/tc/rustc");
            request["artifacts"] = json!({"unit":"dep", "files":["a"]});
            script.replies[0]["canonical"] = json!(canonical);
            script.replies[0]["dependency_contexts"] = json!([DEPENDENCY_CONTEXT_VERSION]);
            script.replies[0]["dependency_execution_modes"] = advertised.clone();
            script.replies[0]["result_retentions"] = json!([RESULT_RETENTION]);
            let calls = Arc::new(AtomicUsize::new(0));
            let callback_calls = Arc::clone(&calls);
            let mut peer = source_admission(script, &request)
                .with_source(&upload)
                .unwrap()
                .with_admission_hook(Some(Box::new(move |_| {
                    callback_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })));
            let offered = peer.receive().unwrap();
            let mut selection = grant();
            selection["result_retention"] = json!(RESULT_RETENTION);
            let outcome = peer.negotiate(&offered, &selection);
            assert_eq!(
                outcome.is_ok(),
                accepted,
                "requested={requested}, advertised={advertised}, canonical={canonical}: {outcome:?}"
            );
            assert_eq!(calls.load(Ordering::SeqCst), usize::from(accepted));
            if accepted {
                assert_eq!(peer.inner.sent[1]["dependency_execution_mode"], requested);
                assert_eq!(peer.inner.sent[1]["result_retention"], RESULT_RETENTION);
                assert_eq!(
                    peer.inner.sent[1]["dependency_context"],
                    DEPENDENCY_CONTEXT_VERSION
                );
                peer.send(&request).unwrap();
                assert_eq!(peer.inner.sent.last().unwrap(), &request);
            } else {
                assert!(
                    peer.inner.sent.is_empty(),
                    "refusal must precede challenge and upload"
                );
                assert!(peer.send(&request).is_err());
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn canonical_dependency_authenticated_grant_retains_the_requested_path_policy() {
        use rabs_sandbox::dependency_context::CANONICAL_DEPENDENCY_CONTEXT_VERSION;
        use std::sync::atomic::{AtomicUsize, Ordering};

        for (offered_version, grant_version, accepted) in [
            (CANONICAL_DEPENDENCY_CONTEXT_VERSION, None, true),
            (
                CANONICAL_DEPENDENCY_CONTEXT_VERSION,
                Some(CANONICAL_DEPENDENCY_CONTEXT_VERSION),
                true,
            ),
            (DEPENDENCY_CONTEXT_VERSION, None, false),
            (
                CANONICAL_DEPENDENCY_CONTEXT_VERSION,
                Some(DEPENDENCY_CONTEXT_VERSION),
                false,
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            let (upload, mut request, mut script) = toolchain_fixture(root.path(), false);
            request["dependency_context"] = json!({
                "version":CANONICAL_DEPENDENCY_CONTEXT_VERSION, "execution_mode":"metadata"
            });
            request["dependency_execution_host"] =
                json!(DependencyExecutionHost::LinuxX86_64.as_str());
            request["artifacts"] = json!({"unit":"dep", "files":["a"]});
            script.replies[0]["dependency_contexts"] = json!([offered_version]);
            script.replies[0]["dependency_execution_modes"] = json!(["metadata"]);
            let mut grant = grant();
            if let Some(version) = grant_version {
                grant["dependency_context"] = json!(version);
                grant["dependency_execution_mode"] = json!("metadata");
            }
            let calls = Arc::new(AtomicUsize::new(0));
            let observed_calls = Arc::clone(&calls);
            let mut peer = source_admission(script, &request)
                .with_source(&upload)
                .unwrap()
                .with_admission_hook(Some(Box::new(move |_| {
                    observed_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })));
            let hello = peer.receive().unwrap();
            let result = peer.negotiate(&hello, &grant);
            assert_eq!(
                result.is_ok(),
                accepted,
                "offered={offered_version} selected={grant_version:?}: {result:?}"
            );
            assert_eq!(calls.load(Ordering::SeqCst), usize::from(accepted));
            if accepted {
                assert_eq!(
                    peer.inner.sent[1]["dependency_context"],
                    CANONICAL_DEPENDENCY_CONTEXT_VERSION
                );
                assert_eq!(peer.inner.sent[1]["dependency_execution_mode"], "metadata");
                assert!(
                    peer.inner
                        .sent
                        .iter()
                        .any(|frame| frame["kind"] == "source-begin")
                );
                peer.send(&request).unwrap();
                assert_eq!(peer.inner.sent.last().unwrap(), &request);
            } else {
                assert!(
                    peer.inner.sent.is_empty(),
                    "refuse before challenge or upload"
                );
                assert!(peer.send(&request).is_err());
            }
        }
    }

    #[test]
    fn unsolicited_dependency_mode_grants_cannot_relax_canonical_admission() {
        for selection in [
            json!({"dependency_execution_mode":"rlib"}),
            json!({"dependency_context":DEPENDENCY_CONTEXT_VERSION}),
            json!({"dependency_context":DEPENDENCY_CONTEXT_VERSION,
                   "dependency_execution_mode":"rlib"}),
        ] {
            let mut peer = peer(hello(), response());
            let offered = peer.receive().unwrap();
            let mut selected = grant();
            selected
                .as_object_mut()
                .unwrap()
                .extend(selection.as_object().unwrap().clone());
            assert!(peer.negotiate(&offered, &selected).is_err());
            assert!(peer.inner.sent.is_empty());
            assert!(peer.send(&request()).is_err());
        }
    }

    #[test]
    fn unsolicited_toolchain_reuse_grants_require_retained_input_ownership_before_challenge() {
        use rabs_sandbox::toolchain_transfer::{
            TOOLCHAIN_FILE_REUSE_VERSION, TOOLCHAIN_PREFIX_REUSE_VERSION, TOOLCHAIN_REUSE_VERSION,
            TOOLCHAIN_TRANSFER_VERSION,
        };
        for (field, version) in [
            ("toolchain_transfer", TOOLCHAIN_TRANSFER_VERSION),
            ("toolchain_reuse", TOOLCHAIN_REUSE_VERSION),
            ("toolchain_file_reuse", TOOLCHAIN_FILE_REUSE_VERSION),
            ("toolchain_prefix_reuse", TOOLCHAIN_PREFIX_REUSE_VERSION),
        ] {
            let mut offered = hello();
            offered["toolchain_transfers"] = json!([TOOLCHAIN_TRANSFER_VERSION]);
            offered["toolchain_reuses"] = json!([TOOLCHAIN_REUSE_VERSION]);
            offered["toolchain_file_reuses"] = json!([TOOLCHAIN_FILE_REUSE_VERSION]);
            offered["toolchain_prefix_reuses"] = json!([TOOLCHAIN_PREFIX_REUSE_VERSION]);
            let mut peer = peer(offered, response());
            let offered = peer.receive().unwrap();
            let mut selected = grant();
            selected[field] = json!(version);
            assert!(peer.negotiate(&offered, &selected).is_err(), "{field}");
            assert!(peer.inner.sent.is_empty());
            assert!(peer.authentication().is_none());
            assert!(peer.send(&request()).is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn authenticated_toolchain_reuse_uses_the_actual_grant_and_preserves_exact_execution() {
        use rabs_sandbox::toolchain_transfer::TOOLCHAIN_REUSE_VERSION;
        use sha2::{Digest, Sha256};

        for (advertised, warm) in [(false, false), (true, false), (true, true)] {
            let root = tempfile::tempdir().unwrap();
            let (upload, request, mut script) = toolchain_fixture(root.path(), warm);
            if advertised {
                script.replies[0]["toolchain_reuses"] = json!([TOOLCHAIN_REUSE_VERSION]);
            }
            let original = serde_json::to_vec(&request).unwrap();
            let mut peer = source_admission(script, &request)
                .with_source(&upload)
                .unwrap();
            let destination = root.path().join("delivery");
            let delivery = receive_operation(
                &mut peer,
                &request,
                "worker",
                &destination,
                DeliveryMode::Execute,
            )
            .unwrap();
            assert!(delivery.acknowledgments_confirmed);
            assert!(peer.inner.replies.is_empty());
            let sent = &peer.inner.sent;
            assert_eq!(sent[1].get("toolchain_reuse").is_some(), advertised);
            if advertised {
                assert_eq!(sent[1]["toolchain_reuse"], TOOLCHAIN_REUSE_VERSION);
            }
            assert_eq!(
                sent[1]["execution_lease"]["request_sha256"],
                hex(&Sha256::digest(&original))
            );
            assert_eq!(sent[5]["kind"], "source-seal");
            assert_eq!(sent[6]["kind"], "toolchain-begin");
            assert_eq!(sent[6].as_object().unwrap().len(), 4);
            assert_eq!(sent[6]["identity"], request["toolchain_identity"]);
            let executions: Vec<_> = sent
                .iter()
                .filter(|frame| frame["kind"] == "canonical-exec")
                .collect();
            assert_eq!(executions, vec![&request]);
            assert_eq!(serde_json::to_vec(&request).unwrap(), original);
            if warm {
                assert_eq!(sent[7], request);
                assert!(sent.iter().all(|frame| !matches!(
                    frame["kind"].as_str(),
                    Some("toolchain-entry" | "toolchain-chunk" | "toolchain-seal")
                )));
            } else {
                assert!(sent.iter().any(|frame| frame["kind"] == "toolchain-chunk"));
                let execution = sent
                    .iter()
                    .position(|frame| frame["kind"] == "canonical-exec")
                    .unwrap();
                assert_eq!(sent[execution - 1]["kind"], "toolchain-seal");
            }
            assert!(peer.send(&request).is_err(), "execution cannot be repeated");
            let mut changed = request.clone();
            changed["toolchain_identity"]["sha256"] = json!("ab".repeat(32));
            assert!(peer.send(&changed).is_err());
            assert_eq!(delivery.receipt["publication_authorized"], false);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn authenticated_file_reuse_keeps_manifest_exchange_inside_admission_and_exact_execution() {
        use rabs_sandbox::toolchain_transfer::TOOLCHAIN_FILE_REUSE_VERSION;
        use sha2::{Digest, Sha256};

        // The trusted-transport fixture scripts worker ACKs; the sender tests
        // separately exercise actual receiver checkpoint/import and final hash.
        for (whole_warm, files_warm) in [(false, false), (false, true), (true, true)] {
            let root = tempfile::tempdir().unwrap();
            let (upload, request, script) =
                file_reuse_toolchain_fixture(root.path(), whole_warm, files_warm);
            let original = serde_json::to_vec(&request).unwrap();
            let mut peer = source_admission(script, &request)
                .with_source(&upload)
                .unwrap();
            let delivery = receive_operation(
                &mut peer,
                &request,
                "worker",
                &root.path().join("delivery"),
                DeliveryMode::Execute,
            )
            .unwrap();
            assert!(delivery.acknowledgments_confirmed);
            assert!(peer.inner.replies.is_empty());
            let sent = &peer.inner.sent;
            assert_eq!(
                sent[1]["toolchain_file_reuse"],
                TOOLCHAIN_FILE_REUSE_VERSION
            );
            assert_eq!(
                sent[1]["execution_lease"]["request_sha256"],
                hex(&Sha256::digest(&original))
            );
            assert_eq!(sent[6]["kind"], "toolchain-begin");
            let manifests = sent
                .iter()
                .filter(|frame| frame["kind"] == "toolchain-file-manifest")
                .collect::<Vec<_>>();
            if whole_warm {
                assert!(manifests.is_empty());
                assert_eq!(sent[7], request);
            } else {
                assert_eq!(manifests.len(), 1);
                assert_eq!(manifests[0]["offset"], 0);
                assert_eq!(
                    manifests[0]["sha256"],
                    request["toolchain_identity"]["sha256"]
                );
                assert_eq!(
                    manifests[0]["files"],
                    json!([{"path":"rustc", "bytes":23,
                    "executable":true, "sha256":hex(&Sha256::digest(b"transport fixture bytes"))}])
                );
                assert_eq!(sent[8]["kind"], "toolchain-file-manifest-seal");
                let execution = sent
                    .iter()
                    .position(|frame| frame["kind"] == "canonical-exec")
                    .unwrap();
                assert_eq!(sent[execution - 1]["kind"], "toolchain-seal");
                assert_eq!(
                    sent.iter().any(|frame| frame["kind"] == "toolchain-chunk"),
                    !files_warm
                );
            }
            assert_eq!(
                sent.iter()
                    .filter(|frame| frame["kind"] == "canonical-exec")
                    .collect::<Vec<_>>(),
                vec![&request]
            );
            assert_eq!(serde_json::to_vec(&request).unwrap(), original);
            assert!(peer.send(&request).is_err());
            assert_eq!(delivery.receipt["publication_authorized"], false);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_authenticated_file_manifest_exchange_never_dispatches_or_retries() {
        for case in 0..6 {
            let root = tempfile::tempdir().unwrap();
            let (upload, request, mut script) =
                file_reuse_toolchain_fixture(root.path(), false, false);
            match case {
                0 => script.replies[7]["sha256"] = json!("ab".repeat(32)),
                1 => script.replies[7]["next_offset"] = json!(0),
                2 => script.replies[7]["missing"] = json!(["foreign"]),
                3 => script.replies[8]["files"] = json!(2),
                4 => script.replies[8]["bytes"] = json!(0),
                _ => script.replies.truncate(7),
            }
            let mut peer = source_admission(script, &request)
                .with_source(&upload)
                .unwrap();
            let failure = receive_operation(
                &mut peer,
                &request,
                "worker",
                &root.path().join("delivery"),
                DeliveryMode::Execute,
            )
            .unwrap_err();
            assert!(!failure.execution_may_have_run, "case {case}: {failure}");
            assert!(peer.authentication().is_none());
            assert!(peer.inner.sent.iter().all(|frame| !matches!(
                frame["kind"].as_str(),
                Some("toolchain-entry" | "toolchain-chunk" | "toolchain-seal" | "canonical-exec")
            )));
            assert!(peer.send(&request).is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unselected_invalid_or_cancelled_warm_toolchain_reply_never_dispatches_or_retries() {
        use rabs_sandbox::toolchain_transfer::TOOLCHAIN_REUSE_VERSION;

        for case in 0..7 {
            let root = tempfile::tempdir().unwrap();
            let (upload, request, mut script) = toolchain_fixture(root.path(), true);
            if case != 0 {
                script.replies[0]["toolchain_reuses"] = json!([TOOLCHAIN_REUSE_VERSION]);
            }
            match case {
                0 => {}
                1 => script.replies[6]["request_id"] = json!(8),
                2 => script.replies[6]["sha256"] = json!("ab".repeat(32)),
                3 => script.replies[6]["extra"] = json!(true),
                4 => script.replies[6]["sealed"] = json!("true"),
                5 => script.replies.truncate(6),
                _ => script.interrupt_toolchain_ready = true,
            }
            let mut peer = source_admission(script, &request)
                .with_source(&upload)
                .unwrap();
            let destination = root.path().join("delivery");
            let failure = receive_operation(
                &mut peer,
                &request,
                "worker",
                &destination,
                DeliveryMode::Execute,
            )
            .unwrap_err();
            assert!(!failure.execution_may_have_run, "case {case}: {failure}");
            assert!(peer.authentication().is_none());
            assert_eq!(peer.inner.sent.last().unwrap()["kind"], "toolchain-begin");
            assert!(peer.inner.sent.iter().all(|frame| !matches!(
                frame["kind"].as_str(),
                Some("toolchain-entry" | "toolchain-chunk" | "toolchain-seal" | "canonical-exec")
            )));
            assert!(peer.send(&request).is_err());
            assert!(peer.negotiate(&recovery_hello(), &grant()).is_err());
            assert!(!destination.join("delivery.json").exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn authenticated_source_upload_precedes_execution_and_verified_delivery() {
        use rabs_sandbox::source_transfer::MAX_SOURCE_CHUNK;
        use sha2::{Digest, Sha256};

        let source = tempfile::tempdir().unwrap();
        let (upload, request, script, bytes) = source_fixture(source.path());
        std::fs::write(source.path().join("lib.rs"), b"changed after capture").unwrap();
        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("delivery");
        let mut peer = source_admission(script, &request)
            .with_source(&upload)
            .unwrap();
        let delivery = receive_operation(
            &mut peer,
            &request,
            "worker",
            &destination,
            DeliveryMode::Execute,
        )
        .unwrap();
        assert!(delivery.acknowledgments_confirmed);
        assert!(peer.inner.replies.is_empty());
        let sent = &peer.inner.sent;
        assert_eq!(sent[0]["kind"], "session-challenge");
        assert_eq!(sent[1]["kind"], "session-ok");
        assert_eq!(sent[1]["source_transfer"], "source-files-v1");
        assert_eq!(sent[1]["publication"], "disabled");
        assert_eq!(
            sent[1]["execution_lease"]["request_sha256"],
            hex(&Sha256::digest(serde_json::to_vec(&request).unwrap()))
        );
        assert_eq!(sent[2]["kind"], "source-begin");
        for (index, chunk) in bytes.chunks(MAX_SOURCE_CHUNK).enumerate() {
            assert_eq!(sent[3 + index]["kind"], "source-chunk");
            assert_eq!(sent[3 + index]["path"], "lib.rs");
            assert_eq!(sent[3 + index]["data_hex"], hex(chunk));
            assert_eq!(sent[3 + index]["chunk_sha256"], hex(&Sha256::digest(chunk)));
        }
        assert_eq!(sent[5]["kind"], "source-seal");
        assert_eq!(sent[6], request);
        assert_eq!(delivery.receipt["transport_authenticated"], true);
        assert_eq!(delivery.receipt["worker_spki_sha256"], hex(&[1; 32]));
        assert_eq!(delivery.receipt["publication_authorized"], false);
        assert_eq!(
            std::fs::read(destination.join("diagnostics/stdout")).unwrap(),
            b"A\0\xffB"
        );
        assert!(peer.send(&request).is_err());
        assert!(
            peer.send(&json!({"kind":"source-begin", "request_id":7}))
                .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn source_bytes_never_cross_failed_identity_capability_or_challenge_admission() {
        let source = tempfile::tempdir().unwrap();
        for case in 0..5 {
            let (upload, request, mut script, _) = source_fixture(source.path());
            match case {
                0 => script.replies[0]["peer_id"] = json!(hex(&[2; 32])),
                1 => script.replies[0]["source_transfers"] = json!([]),
                2 => script.replies[1]["token_id"] = json!(999),
                3 => script.replies[0]["application"] = json!({"minimum_compatible":2,"current":2}),
                _ => script.replies[0]["execution_leases"] = json!([]),
            }
            let mut peer = source_admission(script, &request)
                .with_source(&upload)
                .unwrap();
            let hello = peer.receive().unwrap();
            assert!(peer.negotiate(&hello, &grant()).is_err(), "case {case}");
            assert!(peer.authentication().is_none());
            assert!(peer.send(&request).is_err());
            assert!(
                peer.inner
                    .sent
                    .iter()
                    .all(|frame| frame["kind"] == "session-challenge")
            );
            if case == 4 {
                assert!(peer.inner.sent.is_empty());
            }
            assert!(peer.negotiate(&hello, &grant()).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn durable_refusal_prevents_grant_source_upload_and_execution() {
        let source = tempfile::tempdir().unwrap();
        let (upload, request, script, _) = source_fixture(source.path());
        let mut peer = source_admission(script, &request)
            .with_source(&upload)
            .unwrap();
        let mut newer = recovery_hello();
        newer["boot_generation"] = json!(4);
        newer["incarnation"] = json!("00000000000000000000000000000004");
        drop(peer.admission.admit(&peer.identity, &newer).unwrap());
        let offered = peer.receive().unwrap();
        let error = peer.negotiate(&offered, &grant()).unwrap_err();
        assert!(error.to_string().contains("RejectStaleBootGeneration"));
        assert!(peer.authentication().is_none());
        assert!(peer.send(&request).is_err());
        assert_eq!(peer.inner.sent.len(), 1);
        assert_eq!(peer.inner.sent[0]["kind"], "session-challenge");
    }

    #[cfg(unix)]
    #[test]
    fn corrupted_or_lost_source_acceptance_cannot_dispatch_or_retry() {
        let source = tempfile::tempdir().unwrap();
        for case in 0..7 {
            let (upload, request, mut script, _) = source_fixture(source.path());
            match case {
                0 => script.replies[2]["sealed"] = json!(true),
                1 => script.replies[2]["request_id"] = json!(8),
                2 => script.replies[3]["next_offset"] = json!(0),
                3 => script.replies[4]["path"] = json!("private.key"),
                4 => script.replies[5]["manifest_sha256"] = json!("00".repeat(32)),
                5 => script.replies[5]["sealed"] = json!(false),
                _ => script.replies.truncate(5),
            }
            let parent = tempfile::tempdir().unwrap();
            let destination = parent.path().join("delivery");
            let mut peer = source_admission(script, &request)
                .with_source(&upload)
                .unwrap();
            let failure = receive_operation(
                &mut peer,
                &request,
                "worker",
                &destination,
                DeliveryMode::Execute,
            )
            .unwrap_err();
            assert!(!failure.execution_may_have_run, "case {case}: {failure}");
            assert!(peer.authentication().is_none());
            assert!(!peer.inner.sent.iter().any(|frame| {
                matches!(
                    frame["kind"].as_str(),
                    Some("canonical-exec" | "output-ack" | "artifact-ack")
                )
            }));
            assert!(!destination.join("delivery.json").exists());
            assert!(peer.send(&request).is_err());
            assert!(peer.negotiate(&recovery_hello(), &grant()).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn source_upload_is_explicit_and_never_attached_to_recovery() {
        let source = tempfile::tempdir().unwrap();
        let (upload, request, script, _) = source_fixture(source.path());
        let mut peer = source_admission(script, &request);
        let hello = peer.receive().unwrap();
        assert!(peer.negotiate(&hello, &grant()).is_err());
        assert!(peer.inner.sent.is_empty());
        assert!(peer.send(&request).is_err());
        assert!(
            peer.with_source(&upload).is_err(),
            "no late upload authorization"
        );
        let (resumed, _) = resumed_peer();
        assert!(resumed.with_source(&upload).is_err());
        assert!(
            source_admission(Script::default(), &self::request())
                .with_source(&upload)
                .is_err(),
            "upload cannot replace the selected workspace"
        );
    }

    #[test]
    fn upload_chunks_and_seal_share_one_absolute_deadline() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        let mut peer = RecordPeer::new(&runtime, (), &request());
        assert!(peer.begin_frame(Some("source-chunk")).is_err());
        peer.begin_frame(Some("source-begin")).unwrap();
        let until = peer.until;
        for kind in ["source-chunk", "source-chunk", "source-seal"] {
            peer.begin_frame(Some(kind)).unwrap();
            assert_eq!(peer.until, until, "{kind} must not renew the upload budget");
        }
        assert!(peer.begin_frame(Some("source-begin")).is_err());
        assert!(peer.begin_frame(Some("result-resume")).is_err());
        peer.begin_frame(Some("canonical-exec")).unwrap();
        assert!(peer.phase == Phase::Execution);
        assert!(peer.begin_frame(Some("source-chunk")).is_err());
        assert!(peer.begin_frame(Some("canonical-exec")).is_err());
    }

    #[test]
    fn expired_or_failed_upload_cannot_refresh_itself_into_execution() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        for failed in [false, true] {
            let mut peer = RecordPeer::new(&runtime, (), &request());
            peer.begin_frame(Some("source-begin")).unwrap();
            if failed {
                peer.failed = true;
            } else {
                peer.until = Instant::now() - Duration::from_secs(1);
            }
            let until = peer.until;
            for kind in [
                "source-begin",
                "source-chunk",
                "source-seal",
                "toolchain-begin",
                "canonical-exec",
                "result-resume",
            ] {
                assert!(peer.begin_frame(Some(kind)).is_err(), "{kind}");
                assert!(peer.phase == Phase::SourceUpload);
                assert_eq!(peer.until, until);
            }
        }
    }

    #[test]
    fn toolchain_records_share_one_absolute_input_budget_without_widening_execution() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        let mut peer = RecordPeer::new(&runtime, (), &request());
        let execution_budget = peer.execution_budget;
        assert!(peer.begin_frame(Some("toolchain-begin")).is_err());
        assert!(peer.begin_frame(Some("toolchain-file-manifest")).is_err());
        assert!(
            peer.begin_frame(Some("toolchain-file-manifest-seal"))
                .is_err()
        );
        peer.begin_frame(Some("source-begin")).unwrap();
        peer.begin_frame(Some("source-seal")).unwrap();
        let before = Instant::now();
        peer.begin_frame(Some("toolchain-begin")).unwrap();
        let until = peer.until;
        assert!(until >= before + TOOLCHAIN_UPLOAD_BUDGET);
        for kind in [
            "toolchain-file-manifest",
            "toolchain-file-manifest-seal",
            "toolchain-entry",
            "toolchain-chunk",
            "toolchain-seal",
        ] {
            peer.begin_frame(Some(kind)).unwrap();
            assert_eq!(peer.until, until);
        }
        for kind in [
            "toolchain-begin",
            "source-begin",
            "source-chunk",
            "source-seal",
            "result-resume",
        ] {
            assert!(peer.begin_frame(Some(kind)).is_err());
        }
        assert_eq!(peer.execution_budget, execution_budget);
        peer.until = Instant::now() - Duration::from_millis(1);
        for kind in [
            "toolchain-file-manifest",
            "toolchain-file-manifest-seal",
            "toolchain-entry",
            "toolchain-chunk",
            "toolchain-seal",
            "canonical-exec",
        ] {
            assert!(peer.begin_frame(Some(kind)).is_err());
            assert!(peer.phase == Phase::ToolchainUpload);
        }
    }

    struct RecordWire {
        input: VecDeque<u8>,
        fragment: usize,
        reads: usize,
        written: Vec<u8>,
    }

    impl RecordWire {
        fn new(input: Vec<u8>, fragment: usize) -> Self {
            assert!(fragment > 0);
            Self {
                input: input.into(),
                fragment,
                reads: 0,
                written: Vec::new(),
            }
        }
    }

    impl AsyncRead for RecordWire {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buffer: &mut asupersync::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            let this = self.get_mut();
            this.reads += 1;
            let count = buffer.remaining().min(this.fragment).min(this.input.len());
            let bytes: Vec<_> = this.input.drain(..count).collect();
            buffer.put_slice(&bytes);
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for RecordWire {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            bytes: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            self.get_mut().written.extend_from_slice(bytes);
            std::task::Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn standby_hello() -> Value {
        let mut hello = hello();
        hello["standby_protocols"] = json!([worker_standby::VERSION]);
        hello
    }

    fn standby_identity() -> TransportIdentity {
        TransportIdentity {
            peer_id: [1; 32],
            fingerprint: [1; 32],
        }
    }

    #[test]
    fn standby_load_uses_receipt_age_exact_ratios_and_unknown_data() {
        let now = Instant::now();
        let observed = StandbyLoad::observe(&json!({"slots":4}), &json!(200), now).unwrap();
        let equal = StandbyLoad::observe(&json!({"slots":1}), &json!(50), now).unwrap();
        assert_eq!(observed.compare(equal), std::cmp::Ordering::Equal);
        let enormous =
            StandbyLoad::observe(&json!({"slots":u32::MAX}), &json!(u64::MAX), now).unwrap();
        assert_eq!(observed.compare(enormous), std::cmp::Ordering::Less);
        assert_eq!(enormous.compare(observed), std::cmp::Ordering::Greater);
        assert!(observed.fresh_at(now + worker_standby::LOAD_MAX_AGE));
        assert!(!observed.fresh_at(now + worker_standby::LOAD_MAX_AGE + Duration::from_nanos(1)));
        assert!(!observed.fresh_at(now - Duration::from_nanos(1)));
        for slots in [Value::Null, json!(0), json!(-1), json!(u64::MAX)] {
            assert!(StandbyLoad::observe(&json!({"slots":slots}), &json!(0), now).is_none());
        }
        for sample in [Value::Null, json!(-1), json!("unknown"), json!(0.5)] {
            assert!(StandbyLoad::observe(&json!({"slots":4}), &sample, now).is_none());
        }
    }

    #[test]
    fn standby_negotiation_checks_transport_identity_and_claims_before_any_reply() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        for case in [
            "zero-pin",
            "peer-id",
            "fingerprint",
            "worker-name",
            "hello-peer",
            "protocol-type",
        ] {
            let mut identity = standby_identity();
            let mut pin = [1; 32];
            let mut offered = standby_hello();
            match case {
                "zero-pin" => pin = [0; 32],
                "peer-id" => identity.peer_id = [2; 32],
                "fingerprint" => identity.fingerprint = [2; 32],
                "worker-name" => offered["worker_id"] = json!("other-worker"),
                "hello-peer" => offered["peer_id"] = json!(hex(&[2; 32])),
                _ => offered["standby_protocols"] = json!(worker_standby::VERSION),
            }
            let mut wire = RecordWire::new(format!("{offered}\n").into_bytes(), RECORD_READ_BYTES);
            let result = rabs_asupersync::daemon_runtime::block_on_top_level(
                &runtime,
                prepare_standby_records(&mut wire, identity, "worker", pin),
            );
            assert!(result.is_err(), "{case}");
            assert!(wire.written.is_empty(), "{case}");
            if matches!(case, "zero-pin" | "peer-id" | "fingerprint") {
                assert_eq!(wire.reads, 0, "{case}");
            }
        }
    }

    #[test]
    fn standby_prepare_preserves_legacy_hello_and_coalesced_admission_bytes() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        let mut earlier = hello();
        earlier["standby_protocols"] = json!(["worker-standby-v1"]);
        earlier["load_x100"] = json!(0);
        for offered in [hello(), earlier, standby_hello()] {
            let supported = offered["standby_protocols"]
                .as_array()
                .is_some_and(|versions| {
                    versions
                        .iter()
                        .any(|version| version == worker_standby::VERSION)
                });
            let tail = format!("{}\n", response());
            let mut wire =
                RecordWire::new(format!("{offered}\n{tail}").into_bytes(), RECORD_READ_BYTES);
            let prepared = rabs_asupersync::daemon_runtime::block_on_top_level(
                &runtime,
                prepare_standby_records(&mut wire, standby_identity(), "worker", [1; 32]),
            )
            .unwrap();
            assert_eq!(prepared.hello, offered);
            assert_eq!(prepared.supported, supported);
            assert_eq!(prepared.completed_heartbeats, 0);
            assert_eq!(prepared.buffered, tail.as_bytes());
            if supported {
                assert_eq!(
                    serde_json::from_slice::<Value>(&wire.written).unwrap(),
                    json!({"kind":"standby-ready", "version":worker_standby::VERSION})
                );
            } else {
                assert!(wire.written.is_empty());
                assert!(prepared.load.is_none());
            }
        }
    }

    /// A worker becomes assignable during the ping write, before its pong has
    /// been read. This exercises the promotion race without wall-clock sleeps.
    struct StandbyWire {
        wire: RecordWire,
        after_ping: Option<Vec<u8>>,
        assignment: OperationCancellation,
        sent: Arc<std::sync::Mutex<Vec<Value>>>,
    }

    impl AsyncRead for StandbyWire {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buffer: &mut asupersync::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.wire.input.is_empty() {
                return Poll::Pending;
            }
            std::pin::Pin::new(&mut this.wire).poll_read(cx, buffer)
        }
    }

    impl AsyncWrite for StandbyWire {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            let frame = serde_json::from_slice::<Value>(bytes).unwrap();
            if frame["kind"] == "standby-ping" {
                this.wire.input.extend(this.after_ping.take().unwrap());
                this.assignment.cancel();
            }
            this.sent.lock().unwrap().push(frame);
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn standby_assignment_finishes_pong_and_preserves_the_original_admission_path() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        let mut offered = standby_hello();
        offered["load_x100"] = json!(1200);
        offered["free_disk_mib"] = json!(2048);
        offered["memory_available_mib"] = json!(8192);
        offered["memory_psi_permille"] = json!(0);
        offered["standby_disk_pressure_v1"] = json!(true);
        offered["standby_resource_pressure_v1"] = json!(true);
        let pong = json!({
            "kind":"standby-pong", "version":worker_standby::VERSION,
            "sequence":1, "load_x100":125, "free_disk_mib":16,
            "memory_available_mib":2048, "memory_psi_permille":125,
            "io_psi_permille":30,
        });
        let assignment = OperationCancellation::new();
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut wire = StandbyWire {
            wire: RecordWire::new(format!("{offered}\n").into_bytes(), RECORD_READ_BYTES),
            after_ping: Some(format!("{pong}\n{}\n", response()).into_bytes()),
            assignment: assignment.clone(),
            sent: Arc::clone(&sent),
        };
        let mut prepared = rabs_asupersync::daemon_runtime::block_on_top_level(
            &runtime,
            prepare_standby_records(&mut wire, standby_identity(), "worker", [1; 32]),
        )
        .unwrap();
        assert_eq!(prepared.load.unwrap().cpu.unwrap().load_x100, 1200);
        let mut observed_loads = Vec::new();
        prepared.next_ping = Instant::now();
        rabs_asupersync::daemon_runtime::block_on_top_level(
            &runtime,
            prepared.wait_for_work(
                &mut wire,
                assignment.cancelled(),
                OperationCancellation::new(),
                |load| observed_loads.push(load),
            ),
        )
        .unwrap();
        assert_eq!(prepared.completed_heartbeats, 1);
        assert_eq!(observed_loads, vec![prepared.load]);
        assert_eq!(prepared.load.unwrap().cpu.unwrap().load_x100, 125);
        assert_eq!(
            prepared.load.unwrap().fresh_disk_bytes(Instant::now()),
            Some(16 << 20)
        );
        assert_eq!(sent.lock().unwrap()[1]["report_free_disk_mib"], true);
        assert_eq!(sent.lock().unwrap()[1]["report_resource_pressure_v1"], true);
        assert_eq!(
            prepared.load.unwrap().fresh_memory_bytes(Instant::now()),
            Some(2048 << 20)
        );
        assert_eq!(prepared.load.unwrap().memory_psi_permille, Some(125));
        assert_eq!(prepared.load.unwrap().io_psi_permille, Some(30));
        assert!(prepared.load.unwrap().cpu.unwrap().fresh_at(Instant::now()));
        assert_eq!(prepared.buffered, format!("{}\n", response()).as_bytes());
        assert_eq!(
            sent.lock()
                .unwrap()
                .iter()
                .map(|frame| frame["kind"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["standby-ready", "standby-ping"]
        );

        let request = request();
        let raw = RecordPeer::new(&runtime, wire, &request)
            .with_initial_record(&prepared.hello, prepared.buffered)
            .unwrap();
        let raw = interrupt::OperatorPeer::with_interrupts(
            raw,
            interrupt::OperationInterrupts::new(OperationCancellation::new()),
        );
        let (_owner, admission) = with_admission(Script::default());
        let mut peer = AdmittedPeer::new(
            raw,
            standby_identity(),
            [1; 32],
            &request,
            [10, 20, 30],
            DeliveryMode::Execute,
            admission,
        )
        .unwrap();
        assert!(peer.authentication().is_none());
        assert!(peer.send(&request).is_err());
        let consumed = peer.receive().unwrap();
        assert_eq!(consumed, offered);
        peer.negotiate(&consumed, &grant()).unwrap();
        assert_eq!(peer.authentication().unwrap().session_id, 10);
        peer.send(&request).unwrap();
        assert!(peer.send(&request).is_err());
        assert_eq!(
            sent.lock()
                .unwrap()
                .iter()
                .map(|frame| frame["kind"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "standby-ready",
                "standby-ping",
                "session-challenge",
                "session-ok",
                "canonical-exec"
            ]
        );
    }

    #[test]
    fn standby_resource_observations_validate_and_expire_independently() {
        let now = Instant::now();
        let hello = json!({"slots":4});
        let sample = StandbyPressure::observe(
            &hello,
            &json!({
                "load_x100":"unavailable", "free_disk_mib":16,
                "memory_available_mib":4096, "memory_psi_permille":1001,
                "io_psi_permille":30,
            }),
            now,
        )
        .unwrap();
        assert!(sample.cpu.is_none());
        assert_eq!(sample.free_disk_bytes, Some(16 << 20));
        assert_eq!(sample.memory_available_bytes, Some(4096 << 20));
        assert_eq!(sample.memory_psi_permille, None);
        assert_eq!(sample.io_psi_permille, Some(30));
        assert_eq!(sample.stall_permille(), Some(30));
        let expires = now + worker_standby::LOAD_MAX_AGE;
        assert!(sample.fresh_at(expires).is_some());
        assert!(sample.fresh_at(now - Duration::from_nanos(1)).is_none());
        assert!(sample.fresh_at(expires + Duration::from_nanos(1)).is_none());
        assert_eq!(sample.fresh_memory_bytes(expires), Some(4096 << 20));
        assert_eq!(
            sample.fresh_memory_bytes(expires + Duration::from_nanos(1)),
            None
        );
        for invalid in [Value::Null, json!("unknown"), json!(-1), json!(u64::MAX)] {
            let partial = StandbyPressure::observe(
                &hello,
                &json!({
                    "memory_available_mib":invalid, "memory_psi_permille":125,
                    "io_psi_permille":invalid,
                }),
                now,
            )
            .unwrap();
            assert_eq!(partial.memory_available_bytes, None);
            assert_eq!(partial.memory_psi_permille, Some(125));
            assert_eq!(partial.io_psi_permille, None);
            assert_eq!(partial.stall_permille(), Some(125));
        }
        assert!(StandbyPressure::observe(&hello, &json!({}), now).is_none());
        let idle = StandbyPressure::observe(
            &hello,
            &json!({"memory_available_mib":0, "memory_psi_permille":0}),
            now,
        )
        .unwrap();
        assert_eq!(idle.fresh_memory_bytes(now), Some(0));
        assert_eq!(idle.stall_permille(), Some(0));
    }

    #[test]
    fn standby_unknown_pressure_clears_previous_load_without_blocking_assignment() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        for sample in [
            None,
            Some(Value::Null),
            Some(json!("unknown")),
            Some(json!(-1)),
        ] {
            let mut offered = standby_hello();
            offered["load_x100"] = json!(500);
            offered["memory_available_mib"] = json!(4096);
            offered["memory_psi_permille"] = json!(125);
            offered["standby_resource_pressure_v1"] = json!(true);
            let mut pong = json!({
                "kind":"standby-pong", "version":worker_standby::VERSION, "sequence":1,
            });
            if let Some(sample) = sample {
                pong["load_x100"] = sample;
            }
            let assignment = OperationCancellation::new();
            let mut wire = StandbyWire {
                wire: RecordWire::new(format!("{offered}\n").into_bytes(), RECORD_READ_BYTES),
                after_ping: Some(format!("{pong}\n").into_bytes()),
                assignment: assignment.clone(),
                sent: Arc::new(std::sync::Mutex::new(Vec::new())),
            };
            let mut prepared = rabs_asupersync::daemon_runtime::block_on_top_level(
                &runtime,
                prepare_standby_records(&mut wire, standby_identity(), "worker", [1; 32]),
            )
            .unwrap();
            assert!(prepared.load.is_some());
            prepared.next_ping = Instant::now();
            let mut observed = Vec::new();
            rabs_asupersync::daemon_runtime::block_on_top_level(
                &runtime,
                prepared.wait_for_work(
                    &mut wire,
                    assignment.cancelled(),
                    OperationCancellation::new(),
                    |load| observed.push(load),
                ),
            )
            .unwrap();
            assert_eq!(prepared.completed_heartbeats, 1);
            assert!(prepared.load.is_none());
            assert_eq!(observed, vec![None]);
            assert!(!prepared.failed);
        }
    }

    #[test]
    fn standby_assignment_cannot_skip_an_invalid_pong() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        for pong in [
            json!({"kind":"standby-pong", "version":worker_standby::VERSION, "sequence":0}),
            json!({"kind":"standby-pong", "version":worker_standby::VERSION, "sequence":2}),
            json!({"kind":"standby-pong", "version":"other", "sequence":1}),
            json!({"kind":"worker-auth", "version":worker_standby::VERSION, "sequence":1}),
            json!({"kind":"standby-pong", "version":worker_standby::VERSION, "sequence":1, "request_id":7}),
            json!({"kind":"standby-pong", "version":worker_standby::VERSION, "sequence":1, "free_disk_mib":0}),
            json!({"kind":"standby-pong", "version":worker_standby::VERSION, "sequence":1, "memory_available_mib":4096}),
            json!({"kind":"standby-pong", "version":worker_standby::VERSION, "sequence":1, "memory_psi_permille":0}),
            json!({"kind":"standby-pong", "version":worker_standby::VERSION, "sequence":1, "io_psi_permille":0}),
        ] {
            let assignment = OperationCancellation::new();
            let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
            let mut wire = StandbyWire {
                wire: RecordWire::new(
                    format!("{}\n", standby_hello()).into_bytes(),
                    RECORD_READ_BYTES,
                ),
                after_ping: Some(format!("{pong}\n").into_bytes()),
                assignment: assignment.clone(),
                sent: Arc::clone(&sent),
            };
            let mut prepared = rabs_asupersync::daemon_runtime::block_on_top_level(
                &runtime,
                prepare_standby_records(&mut wire, standby_identity(), "worker", [1; 32]),
            )
            .unwrap();
            prepared.next_ping = Instant::now();
            let failure = rabs_asupersync::daemon_runtime::block_on_top_level(
                &runtime,
                prepared.wait_for_work(
                    &mut wire,
                    assignment.cancelled(),
                    OperationCancellation::new(),
                    |_| panic!("an invalid pong must not publish pressure"),
                ),
            )
            .unwrap_err();
            assert_eq!(failure.kind(), io::ErrorKind::InvalidData, "{pong}");
            assert_eq!(prepared.completed_heartbeats, 0);
            assert_eq!(sent.lock().unwrap().len(), 2);
        }
    }

    #[test]
    fn standby_idle_detects_eof_and_unsolicited_records_and_stop_precedes_assignment() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        for (tail, kind) in [
            ("", io::ErrorKind::UnexpectedEof),
            ("{}\n", io::ErrorKind::InvalidData),
        ] {
            let mut wire = RecordWire::new(
                format!("{}\n{tail}", standby_hello()).into_bytes(),
                RECORD_READ_BYTES,
            );
            let mut prepared = rabs_asupersync::daemon_runtime::block_on_top_level(
                &runtime,
                prepare_standby_records(&mut wire, standby_identity(), "worker", [1; 32]),
            )
            .unwrap();
            let failure = rabs_asupersync::daemon_runtime::block_on_top_level(
                &runtime,
                prepared.wait_for_work(
                    &mut wire,
                    std::future::pending(),
                    OperationCancellation::new(),
                    |_| panic!("an unsolicited record must not publish pressure"),
                ),
            )
            .unwrap_err();
            assert_eq!(failure.kind(), kind);
            assert_eq!(prepared.completed_heartbeats, 0);
        }
        let mut wire = RecordWire::new(
            format!("{}\n", standby_hello()).into_bytes(),
            RECORD_READ_BYTES,
        );
        let mut prepared = rabs_asupersync::daemon_runtime::block_on_top_level(
            &runtime,
            prepare_standby_records(&mut wire, standby_identity(), "worker", [1; 32]),
        )
        .unwrap();
        let reads = wire.reads;
        let stop = OperationCancellation::new();
        stop.cancel();
        let failure = rabs_asupersync::daemon_runtime::block_on_top_level(
            &runtime,
            prepared.wait_for_work(&mut wire, std::future::ready(()), stop, |_| {
                panic!("stopped standby must not publish pressure")
            }),
        )
        .unwrap_err();
        assert_eq!(failure.kind(), io::ErrorKind::Interrupted);
        assert_eq!(wire.reads, reads);
        assert_eq!(prepared.completed_heartbeats, 0);
    }

    #[cfg(unix)]
    #[test]
    fn native_disconnect_evidence_preserves_the_source_and_execution_frontiers() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        for case in 0..5 {
            let root = tempfile::tempdir().unwrap();
            let (upload, request, mut script, _) = source_fixture(root.path());
            match case {
                0 => script.replies.truncate(2),     // Source begin has no reply.
                1 => script.replies.truncate(5),     // Source seal has no reply.
                2 | 3 => script.replies.truncate(6), // Execute has no result.
                _ => script.replies[7]["data_hex"] = json!("4200ff42"),
            }
            let mut bytes = script
                .replies
                .iter()
                .map(|frame| format!("{frame}\n"))
                .collect::<String>()
                .into_bytes();
            if case == 3 {
                bytes.extend_from_slice(b"{invalid-json}\n");
            }
            let (_script, admission) = with_admission(script);
            let raw = RecordPeer::new(&runtime, RecordWire::new(bytes, 97), &request);
            let mut peer = AdmittedPeer::new(
                raw,
                TransportIdentity {
                    peer_id: [1; 32],
                    fingerprint: [1; 32],
                },
                [1; 32],
                &request,
                [10, 20, 30],
                DeliveryMode::Execute,
                admission,
            )
            .unwrap()
            .with_source(&upload)
            .unwrap();
            let destination = root.path().join("delivery");
            let failure = receive_operation(
                &mut peer,
                &request,
                "worker",
                &destination,
                DeliveryMode::Execute,
            )
            .unwrap_err();
            assert_eq!(
                failure.transport_interrupted,
                case < 3,
                "case {case}: {failure}"
            );
            assert_eq!(
                failure.execution_may_have_run,
                case >= 2,
                "case {case}: {failure}"
            );
            assert!(!destination.join("delivery.json").exists());
            let sent = peer
                .inner
                .stream
                .written
                .split(|byte| *byte == b'\n')
                .filter(|line| !line.is_empty())
                .map(|line| serde_json::from_slice::<Value>(line).unwrap())
                .collect::<Vec<_>>();
            let executions = sent
                .iter()
                .filter(|frame| frame["kind"] == "canonical-exec")
                .collect::<Vec<_>>();
            assert_eq!(executions.len(), usize::from(case >= 2));
            if let Some(execution) = executions.first() {
                assert_eq!(**execution, request);
            }
            assert!(!sent.iter().any(|frame| matches!(
                frame["kind"].as_str(),
                Some("result-resume" | "output-ack" | "artifact-ack")
            )));
            assert!(
                peer.send(&request).is_err(),
                "an existing connection never retries"
            );
        }
    }

    #[test]
    fn native_ack_disconnect_is_distinct_from_a_malformed_acknowledgment() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        for malformed in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let (fixture, request) = resumed_peer();
            let mut script = fixture.inner;
            drop(fixture.admission);
            if malformed {
                script.replies.back_mut().unwrap()["request_id"] = json!(8);
            } else {
                script.replies.pop_back();
            }
            let bytes = script
                .replies
                .iter()
                .map(|frame| format!("{frame}\n"))
                .collect::<String>()
                .into_bytes();
            let (_script, admission) = with_admission(script);
            let mut peer = AdmittedPeer::new(
                RecordPeer::new(&runtime, RecordWire::new(bytes, 23), &request),
                TransportIdentity {
                    peer_id: [1; 32],
                    fingerprint: [1; 32],
                },
                [1; 32],
                &request,
                [10, 20, 30],
                DeliveryMode::Resume,
                admission,
            )
            .unwrap();
            let destination = root.path().join("delivery");
            let delivery = receive_operation(
                &mut peer,
                &request,
                "worker",
                &destination,
                DeliveryMode::Resume,
            )
            .unwrap();
            assert!(!delivery.acknowledgments_confirmed);
            assert_eq!(delivery.acknowledgment_interrupted, !malformed);
            assert_eq!(delivery.to_json()["acknowledgment_interrupted"], !malformed);
            assert_eq!(
                std::fs::read(destination.join("diagnostics/stdout")).unwrap(),
                b"A\0\xffB"
            );
            assert!(destination.join("delivery.json").is_file());
            let sent = peer
                .inner
                .stream
                .written
                .split(|byte| *byte == b'\n')
                .filter(|line| !line.is_empty())
                .map(|line| serde_json::from_slice::<Value>(line).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(
                sent.iter()
                    .filter(|frame| frame["kind"] == "result-resume")
                    .count(),
                1
            );
            assert_eq!(
                sent.iter()
                    .filter(|frame| frame["kind"] == "output-ack")
                    .count(),
                1
            );
            assert!(!sent.iter().any(|frame| frame["kind"] == "canonical-exec"));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_toolchain_disconnect_never_marks_compiler_dispatch_possible() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let (upload, request, mut script) = toolchain_fixture(root.path(), true);
        script.replies[0]["toolchain_reuses"] =
            json!([rabs_sandbox::toolchain_transfer::TOOLCHAIN_REUSE_VERSION,]);
        script.replies.truncate(6); // Source sealed; toolchain begin gets EOF.
        let bytes = script
            .replies
            .iter()
            .map(|frame| format!("{frame}\n"))
            .collect::<String>()
            .into_bytes();
        let (_script, admission) = with_admission(script);
        let mut peer = AdmittedPeer::new(
            RecordPeer::new(&runtime, RecordWire::new(bytes, 97), &request),
            TransportIdentity {
                peer_id: [1; 32],
                fingerprint: [1; 32],
            },
            [1; 32],
            &request,
            [10, 20, 30],
            DeliveryMode::Execute,
            admission,
        )
        .unwrap()
        .with_source(&upload)
        .unwrap();
        let failure = receive_operation(
            &mut peer,
            &request,
            "worker",
            &root.path().join("delivery"),
            DeliveryMode::Execute,
        )
        .unwrap_err();
        assert!(failure.transport_interrupted);
        assert!(!failure.execution_may_have_run);
        assert!(peer.authentication().is_none());
        let sent = peer
            .inner
            .stream
            .written
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(sent.last().unwrap()["kind"], "toolchain-begin");
        assert!(!sent.iter().any(|frame| frame["kind"] == "canonical-exec"));
    }

    #[test]
    fn encoded_upload_records_keep_exact_wire_bytes_phase_limits_and_deadlines() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        let mut peer = RecordPeer::new(&runtime, RecordWire::new(Vec::new(), 97), &request());
        let chunk = json!({"kind":"toolchain-chunk", "request_id":7,
            "path":"lib/quoted\"雪", "data_hex":"00ff".repeat(32_768)});
        assert!(
            peer.send_encoded(EncodedWorkerFrame::new(&chunk).unwrap())
                .is_err(),
            "encoded payloads still require their upload phase"
        );
        assert!(peer.stream.written.is_empty());

        let source = json!({"kind":"source-begin", "request_id":7});
        let toolchain = json!({"kind":"toolchain-begin", "request_id":7});
        for frame in [&source, &toolchain] {
            peer.send_encoded(EncodedWorkerFrame::new(frame).unwrap())
                .unwrap();
        }
        let until = peer.until;
        peer.send_encoded(EncodedWorkerFrame::new(&chunk).unwrap())
            .unwrap();
        assert_eq!(
            peer.until, until,
            "an encoded chunk cannot renew its budget"
        );
        assert_eq!(
            peer.stream.written,
            format!("{source}\n{toolchain}\n{chunk}\n").into_bytes()
        );

        let mut exact = json!({"kind":"toolchain-chunk", "data_hex":""});
        let overhead = serde_json::to_vec(&exact).unwrap().len();
        exact["data_hex"] = json!("0".repeat(MAX_JSON_RECORD - overhead));
        let encoded = EncodedWorkerFrame::new(&exact).unwrap();
        assert_eq!(encoded.encoded_len(), MAX_JSON_RECORD + 1);
        let before_exact = peer.stream.written.len();
        peer.send_encoded(encoded).unwrap();
        assert_eq!(
            peer.stream.written.len() - before_exact,
            MAX_JSON_RECORD + 1
        );
        assert_eq!(peer.until, until);

        let written = peer.stream.written.len();
        let oversized = json!({"kind":"toolchain-chunk", "data_hex":"0".repeat(MAX_JSON_RECORD)});
        assert!(
            peer.send_encoded(EncodedWorkerFrame::new(&oversized).unwrap())
                .is_err()
        );
        assert_eq!(peer.stream.written.len(), written);
        assert!(peer.phase == Phase::ToolchainUpload);
        assert_eq!(peer.until, until);

        peer.until = Instant::now() - Duration::from_secs(1);
        let expired = peer.until;
        assert!(
            peer.send_encoded(EncodedWorkerFrame::new(&request()).unwrap())
                .is_err(),
            "expired upload cannot obtain execution time through an encoded record"
        );
        assert_eq!(peer.stream.written.len(), written);
        assert!(peer.phase == Phase::ToolchainUpload);
        assert_eq!(peer.until, expired);
    }

    #[test]
    fn large_native_records_use_bounded_chunk_reads_not_one_poll_per_byte() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        let value = json!({"kind":"output-chunk", "data_hex":"ab".repeat(65_536)});
        let bytes = format!("{value}\n").into_bytes();
        let expected_reads = bytes.len().div_ceil(RECORD_READ_BYTES);
        let mut peer = RecordPeer::new(
            &runtime,
            RecordWire::new(bytes, RECORD_READ_BYTES),
            &request(),
        );
        assert_eq!(peer.receive().unwrap(), value);
        assert_eq!(peer.stream.reads, expected_reads);
        assert!(peer.buffered.is_empty());
        assert!(peer.stream.written.is_empty());
    }

    #[test]
    fn native_record_buffer_preserves_coalesced_frames_and_fragmented_utf8() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        let values = [
            json!({"kind":"heartbeat", "label":"雪🦀\nquoted"}),
            json!([1, 2]),
            json!({"ok":true}),
        ];
        let bytes = values
            .iter()
            .map(|value| format!("{value}\n"))
            .collect::<String>()
            .into_bytes();
        for fragment in [1, 7, RECORD_READ_BYTES] {
            let mut peer = RecordPeer::new(
                &runtime,
                RecordWire::new(bytes.clone(), fragment),
                &request(),
            );
            for value in &values {
                assert_eq!(peer.receive().unwrap(), *value);
            }
            assert!(peer.buffered.is_empty());
            assert!(peer.stream.input.is_empty());
            if fragment == RECORD_READ_BYTES {
                assert_eq!(
                    peer.stream.reads, 1,
                    "coalesced tails should not cause another stream read"
                );
            }
        }
    }

    #[test]
    fn invalid_or_truncated_native_record_poisons_buffered_continuation() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        for (bytes, expected) in [
            (
                b"{bad}\n{\"kind\":\"exec-result\"}\n".to_vec(),
                io::ErrorKind::InvalidData,
            ),
            (b"\xff\n{}\n".to_vec(), io::ErrorKind::InvalidData),
            (b"{\"kind\":".to_vec(), io::ErrorKind::UnexpectedEof),
            (Vec::new(), io::ErrorKind::UnexpectedEof),
        ] {
            let mut peer = RecordPeer::new(
                &runtime,
                RecordWire::new(bytes, RECORD_READ_BYTES),
                &request(),
            );
            let failure = peer.receive().unwrap_err();
            assert_eq!(failure.kind(), expected);
            assert_eq!(
                transport_interrupted(&failure),
                expected == io::ErrorKind::UnexpectedEof
            );
            assert!(peer.failed);
            let reads = peer.stream.reads;
            assert!(peer.receive().unwrap_err().to_string().contains("no retry"));
            assert_eq!(peer.stream.reads, reads);
            assert!(peer.send(&request()).is_err());
            assert!(peer.stream.written.is_empty());
        }
    }

    #[test]
    fn native_record_exact_limit_is_accepted_and_oversize_is_terminal() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        for extra in [0, 1] {
            let value = "x".repeat(MAX_JSON_RECORD - 2 + extra);
            let bytes = format!("\"{value}\"\n").into_bytes();
            let mut peer = RecordPeer::new(
                &runtime,
                RecordWire::new(bytes, RECORD_READ_BYTES),
                &request(),
            );
            let result = peer.receive();
            if extra == 0 {
                assert_eq!(result.unwrap(), json!(value));
                assert!(peer.buffered.is_empty());
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
                assert!(peer.failed);
                assert!(peer.buffered.len() <= MAX_JSON_RECORD + 1);
                assert!(peer.receive().is_err());
            }
        }
    }

    #[test]
    fn buffered_execution_result_cannot_refresh_an_expired_phase() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        let bytes = b"{\"kind\":\"heartbeat\"}\n{\"kind\":\"exec-result\"}\n".to_vec();
        let mut peer = RecordPeer::new(
            &runtime,
            RecordWire::new(bytes, RECORD_READ_BYTES),
            &request(),
        );
        peer.begin_frame(Some("canonical-exec")).unwrap();
        assert_eq!(peer.receive().unwrap()["kind"], "heartbeat");
        assert!(!peer.buffered.is_empty());
        let reads = peer.stream.reads;
        peer.until = Instant::now() - Duration::from_secs(1);
        let expired = peer.until;
        assert_eq!(peer.receive().unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(peer.phase == Phase::Execution);
        assert_eq!(peer.until, expired);
        assert_eq!(peer.stream.reads, reads);
        assert!(peer.begin_frame(Some("result-resume")).is_err());
    }

    #[test]
    fn buffered_results_preserve_recovery_and_shared_ack_deadlines() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        let bytes =
            b"{\"kind\":\"exec-result\",\"resumed\":true}\n{\"kind\":\"output-acknowledged\"}\n"
                .to_vec();
        let mut peer = RecordPeer::new(
            &runtime,
            RecordWire::new(bytes, RECORD_READ_BYTES),
            &request(),
        );
        peer.begin_frame(Some("result-resume")).unwrap();
        let transfer_until = peer.until;
        assert_eq!(peer.receive().unwrap()["kind"], "exec-result");
        assert_eq!(
            peer.until, transfer_until,
            "resume cannot renew its transfer budget"
        );
        assert!(peer.phase == Phase::Transfer);
        peer.begin_frame(Some("output-ack")).unwrap();
        let ack_until = peer.until;
        assert_eq!(peer.receive().unwrap()["kind"], "output-acknowledged");
        peer.begin_frame(Some("artifact-ack")).unwrap();
        assert_eq!(peer.until, ack_until);
        assert!(peer.phase == Phase::Acknowledgment);
        assert_eq!(peer.stream.reads, 1);
    }

    #[test]
    fn live_continuation_cannot_refresh_the_original_transfer_deadline() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        let bytes =
            b"{\"kind\":\"exec-result\",\"resumed\":true}\n{\"kind\":\"output-acknowledged\"}\n"
                .to_vec();
        let original = Instant::now() + Duration::from_secs(5);
        let mut peer = RecordPeer::new(
            &runtime,
            RecordWire::new(bytes, RECORD_READ_BYTES),
            &request(),
        )
        .before(original);
        assert_eq!(peer.until, original);
        assert!(peer.transfer_deadline().is_none());
        peer.begin_frame(Some("result-resume")).unwrap();
        assert_eq!(peer.transfer_deadline(), Some(original));
        assert_eq!(peer.receive().unwrap()["kind"], "exec-result");
        assert_eq!(peer.until, original);
        peer.begin_frame(Some("output-ack")).unwrap();
        assert_eq!(peer.until, original);
        assert_eq!(peer.receive().unwrap()["kind"], "output-acknowledged");
        peer.begin_frame(Some("artifact-ack")).unwrap();
        assert_eq!(peer.until, original);
        assert_eq!(peer.stream.reads, 1);
    }

    #[test]
    fn expired_live_continuation_refuses_buffered_results_and_release_frames() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        let bytes =
            b"{\"kind\":\"heartbeat\"}\n{\"kind\":\"exec-result\",\"resumed\":true}\n".to_vec();
        let mut peer = RecordPeer::new(
            &runtime,
            RecordWire::new(bytes, RECORD_READ_BYTES),
            &request(),
        )
        .before(Instant::now() + Duration::from_secs(30));
        peer.begin_frame(Some("result-resume")).unwrap();
        assert_eq!(peer.receive().unwrap()["kind"], "heartbeat");
        assert!(!peer.buffered.is_empty());
        let reads = peer.stream.reads;
        // Advancing the phase budget cannot outlive the original execution's
        // independent ceiling. The coalesced result is already in memory.
        peer.until = Instant::now() + TRANSFER_BUDGET;
        peer.absolute_deadline = Some(Instant::now() - Duration::from_secs(1));
        assert_eq!(peer.receive().unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(peer.stream.reads, reads);
        assert!(peer.begin_frame(Some("output-ack")).is_err());
        assert!(peer.phase == Phase::Transfer);
        assert!(peer.stream.written.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn authenticated_acknowledgment_uses_the_same_pinned_challenge_without_range_reads() {
        use super::super::delivery_recovery::DeliveryTrust;
        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("delivery");
        let (mut original_peer, request) = resumed_peer();
        original_peer.inner.replies.pop_back(); // Lost original acceptance reply.
        let original = receive_operation(
            &mut original_peer,
            &request,
            "worker",
            &destination,
            DeliveryMode::Resume,
        )
        .unwrap();
        assert!(!original.acknowledgments_confirmed);
        let marker = std::fs::read(destination.join("delivery.json")).unwrap();
        let pending = PendingAcknowledgment::verify(
            &request,
            "worker",
            &destination,
            DeliveryTrust::PinnedWorker([1; 32]),
        )
        .unwrap();
        let (mut peer, _) = resumed_peer();
        peer.inner.replies.remove(4);
        peer.inner.replies.remove(3); // No output chunks needed.
        let delivered = pending.acknowledge(&mut peer).unwrap();
        assert!(delivered.acknowledgments_confirmed);
        assert_eq!(delivered.receipt, original.receipt);
        assert_eq!(
            std::fs::read(destination.join("delivery.json")).unwrap(),
            marker
        );
        assert_eq!(
            peer.inner
                .sent
                .iter()
                .map(|frame| frame["kind"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "session-challenge",
                "session-ok",
                "result-resume",
                "output-ack"
            ]
        );
        assert!(peer.inner.replies.is_empty());
    }

    #[test]
    fn authenticated_status_queries_are_metadata_only_and_bound_to_selected_recovery() {
        let status = json!({"kind":"request-status", "request_id":7});
        for mode in [DeliveryMode::Execute, DeliveryMode::Resume] {
            let mut offered = recovery_hello();
            if mode == DeliveryMode::Execute {
                offered["execution_leases"] = json!(["request-renewal-v1"]);
            }
            let mut peer = peer_with_mode(offered, response(), mode);
            assert!(peer.send(&status).is_err());
            let hello = peer.receive().unwrap();
            let mut grant = grant();
            grant["result_retention"] = json!("durable-result-v1");
            peer.negotiate(&hello, &grant).unwrap();
            assert!(peer.send(&status).is_err());
            peer.send(&mode.frame(&request())).unwrap();
            assert_eq!(peer.send(&status).is_ok(), mode == DeliveryMode::Resume);
            for changed in [
                json!({"kind":"request-status", "request_id":8}),
                json!({"kind":"request-status", "request_id":7, "execute":true}),
            ] {
                assert!(peer.send(&changed).is_err());
            }
            if mode == DeliveryMode::Resume {
                peer.inner.replies.push_back(status.clone());
                assert_eq!(peer.receive().unwrap(), status);
                peer.inner
                    .replies
                    .push_back(json!({"kind":"request-status", "request_id":8}));
                assert!(peer.receive().is_err());
                assert!(peer.send(&request()).is_err());
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn authenticated_prefix_reuse_preserves_pinned_provenance_and_exact_recovery() {
        use std::os::unix::fs::MetadataExt;
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        let old = root.join("old");
        std::fs::create_dir_all(old.join("diagnostics")).unwrap();
        std::fs::write(old.join("diagnostics/stdout"), b"A\0\xffB").unwrap();
        // A candidate marker is never parsed as provenance or completion proof.
        std::fs::write(old.join("delivery.json"), b"untrusted marker").unwrap();
        let original = std::fs::metadata(old.join("diagnostics/stdout")).unwrap();
        let source = ResumeSource::open(&old).unwrap();
        let destination = root.join("new");
        let (mut peer, request) = resumed_peer();
        peer.inner.replies.remove(3); // Complete local stdout must avoid its range request.
        let delivery = receive_operation(
            &mut ResumePeer::new(&mut peer, &source),
            &request,
            "worker",
            &destination,
            DeliveryMode::Resume,
        )
        .unwrap();
        assert!(delivery.acknowledgments_confirmed);
        assert_eq!(delivery.receipt["transport_authenticated"], true);
        assert_eq!(delivery.receipt["worker_spki_sha256"], hex(&[1; 32]));
        assert_eq!(delivery.receipt["authenticated_session_id"], 10);
        assert_eq!(delivery.receipt["publication_authorized"], false);
        assert!(peer.inner.replies.is_empty());
        assert_eq!(peer.inner.sent[2], DeliveryMode::Resume.frame(&request));
        assert!(
            peer.inner
                .sent
                .iter()
                .all(|frame| frame["kind"] != "canonical-exec")
        );
        assert!(
            peer.inner
                .sent
                .iter()
                .all(|frame| !(frame["kind"] == "output-read" && frame["stream"] == "stdout"))
        );
        assert_eq!(
            std::fs::read(old.join("delivery.json")).unwrap(),
            b"untrusted marker"
        );
        assert_ne!(
            original.ino(),
            std::fs::metadata(destination.join("diagnostics/stdout"))
                .unwrap()
                .ino()
        );
    }

    #[cfg(unix)]
    #[test]
    fn local_prefixes_cannot_bypass_authenticated_admission_or_complete_hashes() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        let old = root.join("old");
        std::fs::create_dir_all(old.join("diagnostics")).unwrap();
        std::fs::write(old.join("diagnostics/stdout"), b"evil").unwrap();
        let source = ResumeSource::open(&old).unwrap();
        for wrong_identity in [false, true] {
            let destination = root.join(if wrong_identity { "foreign" } else { "corrupt" });
            let (mut peer, request) = resumed_peer();
            if wrong_identity {
                peer.inner.replies[0]["peer_id"] = json!(hex(&[2; 32]));
            }
            let error = receive_operation(
                &mut ResumePeer::new(&mut peer, &source),
                &request,
                "worker",
                &destination,
                DeliveryMode::Resume,
            )
            .unwrap_err();
            assert!(error.execution_may_have_run);
            assert!(error.detail.contains(if wrong_identity {
                "authenticated peer"
            } else {
                "complete file digest"
            }));
            assert!(peer.inner.sent.iter().all(|frame| !matches!(
                frame["kind"].as_str(),
                Some("canonical-exec" | "output-ack" | "artifact-ack")
            )));
            if wrong_identity {
                assert!(peer.inner.sent.is_empty());
            }
            assert!(!destination.join("delivery.json").exists());
        }
        assert_eq!(
            std::fs::read(old.join("diagnostics/stdout")).unwrap(),
            b"evil"
        );
    }
}
