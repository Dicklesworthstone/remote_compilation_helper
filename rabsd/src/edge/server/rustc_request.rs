//! The `rustc-request` frame (bd-14t4j / bd-k52xe): the wrapper's live
//! request, and the only frame whose answer may let a wrapper skip rustc.
//!
//! Request: `{"kind":"rustc-request","argv":[…],"cwd":"…","env":[["K","V"],…]}`
//! where `argv[0]` is the real compiler. Replies:
//!
//! - `{"kind":"rustc-decision","decision":"hit",…}` — every gate passes and
//!   the complete output plan is prepared, but NOTHING is written yet. A
//!   wrapper that still wants the hit answers `{"kind":"rustc-accept"}`
//!   and from then on waits for the install instead of running rustc; one
//!   that gave up simply closes, and no write ever happens. The install
//!   answer is `{"decision":"served","stderr_hex":…,
//!   "compiler_skip_authorized":true}` (replay and exit 0) or
//!   `{"decision":"serve-failed",…}` (the synchronous install returned; no
//!   writer remains, so the compiler may run if metadata was never exposed).
//!   Protocol-1 peers may receive an identity-bound `rustc-metadata` prefix
//!   after the committed metadata is installed and before bulk staging. They
//!   flush it before `rustc-metadata-ack`; the final `served` carries only the
//!   remaining stderr. Any subsequent failure prohibits local compilation;
//! - `{"kind":"rustc-decision","decision":"execute","attempt":…,"env":[…]}`
//!   — run the compiler with EXACTLY `env` as an admitted attempt, then send
//!   `{"kind":"rustc-complete","capture_protocol":1,…}` while retaining the
//!   output paths. A `rustc-captured` receipt names the immutable candidate;
//!   only its matching `rustc-capture-ack` permits coordinator publication;
//! - `{"kind":"rustc-decision","decision":"wait",…}` — only for requests
//!   with `wait_for_inflight: true`: another subscriber owns the dispatch.
//!   No writer or execution was admitted here. The wrapper may retry the
//!   identical request on this connection under its own bounded backoff.
//!   Each retry reobserves inputs and rechecks every serving/sampling gate;
//! - `{"kind":"rustc-decision","decision":"preparing",…}` — also only
//!   with `wait_for_inflight: true`: shared input facts or the complete
//!   remote toolchain image are warming. There is no action identity or
//!   execution/install ownership yet. Retrying
//!   allows the FIRST cold build to populate the cache instead of requiring
//!   throwaway builds. Preparation and keyed waits share the wrapper's one
//!   deadline and retry quota. Older wrappers can decline before any writes;
//! - anything else — run the compiler as if RABS were absent.
//!
//! Requests outside the live class keep the shadow plane's observation, so
//! turning the lane on never loses the existing shadow evidence.

use crate::coord::live_dependency::canonical::CanonicalPaths;
use crate::coord::live_dependency::native_archive::{
    NativeAttempt, NativeCapturedAttempt, NativeDecision, NativePendingServe, NativePreparer,
    PreparationResult,
};
use crate::coord::live_dependency::native_link::{
    NativeLinkAttempt, NativeLinkCapturedAttempt, NativeLinkDecision, NativeLinkPendingServe,
    NativeLinkRequest, PreparedNativeLink,
};
use crate::coord::live_dependency::remote::{
    PendingRemote, PendingSharedRemote, RemoteDependencies, SharedRemoteExecutions,
};
use crate::coord::live_dependency::{
    CapturedLocalAttempt, CompletionOutcome, CompletionReport, InstallResult, KnownOutput,
    LiveDecision, LiveDependencyLane, LiveDependencyRequest, LocalAttempt, MAX_TRANSCRIPT_BYTES,
    PendingServe,
};
use crate::edge::live_facts::{FactsMiss, GENERATED_ROOT, LiveFacts};
use rabs_cas::metadata_store::digest_key;
use rabs_cas::rollout_config::FleetRolloutStore;
use rabs_key::build_script_directives::bind_rustc_environment;
use rabs_key::live_dependency::workspace_dependency_cache::{self, CommittedDependencyPolicy};
use rabs_key::live_dependency::{
    ExternFact, LiveRustcRequest, PlannedExtern, constructed_environment,
};
use rabs_protocol::descriptor::ActionClass;
use rabs_protocol::input_evidence::{
    ActionInputManifest, INPUT_EVIDENCE_SCHEMA_VERSION, InputFileType, PositiveInput,
};
use rabs_protocol::raw_bytes::RawBytes;
use rabs_protocol::result_identity::ObjectId;
use rabs_protocol::rolling_upgrade::{
    DaemonDecisionAction, DaemonRoutingContext, evaluate_daemon_routing, parse_action_class_token,
    parse_trust_tier_token,
};
use rabs_protocol::serving::TrustEvidenceTier;
use rabs_sandbox::generated_source::GeneratedSource;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[path = "admission_preflight.rs"]
mod admission_preflight;
#[path = "build_script_reuse.rs"]
mod build_script_reuse;
#[path = "directory_source.rs"]
mod directory_source;
#[path = "input_preparation.rs"]
mod input_preparation;

/// Largest completion frame: a bounded transcript in hex plus envelope.
pub(super) const MAX_COMPLETION_FRAME_BYTES: usize = 2 * MAX_TRANSCRIPT_BYTES + 64 * 1024;
const MAX_ARGS: usize = 4096;
const MAX_ENV: usize = 4096;

/// The edge half of the live dependency lane: observation state plus the
/// coordinator capability that decides and publishes.
#[derive(Debug)]
pub struct LiveEdge {
    lane: LiveDependencyLane,
    pub(super) facts: Arc<LiveFacts>,
    reuse_empty_out_dir: bool,
    remote: Option<Arc<RemoteDependencies>>,
    shared_executions: Option<Arc<SharedRemoteExecutions>>,
    canonical: Option<Arc<CanonicalPaths>>,
    native_preparer: NativePreparer,
    rollout: Option<Arc<FleetRolloutStore>>,
    #[cfg(test)]
    pub(super) publication_pause: Option<PublicationPause>,
}

/// Pause one fixture's actual publication after its matching capture ACK.
/// No result or authority is substituted; releasing the gate continues through
/// the ordinary captured-result publication and verification checks.
#[cfg(test)]
#[derive(Debug)]
pub(super) struct PublicationPause {
    pub(super) reached: std::sync::mpsc::Sender<()>,
    pub(super) release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

#[cfg(test)]
impl PublicationPause {
    fn wait(&self) {
        self.reached.send(()).expect("publication observer present");
        self.release
            .lock()
            .expect("publication gate not poisoned")
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("publication gate released within fixture budget");
    }
}

impl LiveEdge {
    /// Bind observation state to a coordinator lane.
    #[must_use]
    pub fn new(lane: LiveDependencyLane) -> Self {
        Self {
            lane,
            facts: LiveFacts::new(),
            reuse_empty_out_dir: build_script_reuse::enabled(),
            remote: None,
            shared_executions: None,
            canonical: None,
            native_preparer: NativePreparer::default(),
            rollout: None,
            #[cfg(test)]
            publication_pause: None,
        }
    }

    /// Only the prepared canonical driver may bind this capability. The
    /// ordinary serving socket never derives it from client-supplied fields.
    pub(crate) fn canonical(lane: LiveDependencyLane, paths: Arc<CanonicalPaths>) -> Self {
        Self {
            lane,
            facts: LiveFacts::new(),
            reuse_empty_out_dir: false,
            remote: None,
            shared_executions: None,
            canonical: Some(paths),
            native_preparer: NativePreparer::default(),
            rollout: None,
            #[cfg(test)]
            publication_pause: None,
        }
    }

    /// Observation and path capabilities stay operation-private while the
    /// service's exact remote pool owns placement and admission across edges.
    /// An explicit `None` never consults environment or wrapper configuration.
    pub(crate) fn canonical_shared(
        lane: LiveDependencyLane,
        paths: Arc<CanonicalPaths>,
        remote: Option<Arc<RemoteDependencies>>,
        executions: Option<Arc<SharedRemoteExecutions>>,
    ) -> Self {
        let mut live = Self::canonical(lane, paths);
        if let Some(pool) = remote.as_ref() {
            pool.attach_speculation_pressure_sink(live.lane.coord_weak());
            let _ = pool.sync_speculation_pressure(live.lane.coord());
        }
        live.remote = remote;
        live.shared_executions = executions;
        live
    }

    fn physical_path(&self, path: &str) -> Result<PathBuf, String> {
        match &self.canonical {
            Some(paths) => paths.physical(Path::new(path)),
            None => Ok(PathBuf::from(path)),
        }
    }

    /// An operator-configured worker pool may execute the dependency units of
    /// this local Cargo operation. Its context is keyed separately from both
    /// ordinary remote work and local canonical execution. Project environment
    /// and wrapper frames cannot create this pool or select its TLS identity.
    pub(crate) fn canonical_configured(
        lane: LiveDependencyLane,
        paths: Arc<CanonicalPaths>,
        state: &Path,
    ) -> Result<Self, String> {
        let remote = RemoteDependencies::from_canonical_environment(state)
            .map_err(|error| error.to_string())?;
        let mut live = Self::canonical_shared(lane, paths, remote, None);
        live.rollout = Some(Arc::new(FleetRolloutStore::new(state)));
        Ok(live)
    }
}

impl LiveEdge {
    /// The serving socket owns its actual remote configuration. Tests and
    /// explicit local lanes use new(), which performs no environment lookup.
    pub(super) fn remote_configuration(&self) -> Option<&Value> {
        self.remote.as_ref().map(|remote| remote.configuration())
    }

    /// The edge must allow every configured worker to execute independently.
    /// A local-only daemon owns no remote execution capacity.
    pub(super) fn remote_worker_count(&self) -> usize {
        self.remote
            .as_ref()
            .map_or(0, |remote| remote.worker_count())
    }

    /// Worst fresh worker PSI stall permille from connected standby workers, if any.
    pub(super) fn worker_stall_permille(&self) -> Option<u16> {
        self.remote
            .as_ref()
            .and_then(|remote| remote.worst_fresh_stall_permille(std::time::Instant::now()))
    }

    pub(super) fn configured(lane: LiveDependencyLane, state: &Path) -> Result<Self, String> {
        let mut live = Self::new(lane);
        let remote =
            RemoteDependencies::from_environment(state).map_err(|error| error.to_string())?;
        if let Some(pool) = remote.as_ref() {
            pool.attach_speculation_pressure_sink(live.lane.coord_weak());
            let _ = pool.sync_speculation_pressure(live.lane.coord());
        }
        live.remote = remote;
        live.rollout = Some(Arc::new(FleetRolloutStore::new(state)));
        Ok(live)
    }
}

/// What the connection must do next.
pub(super) enum Decided {
    /// Write this reply and continue.
    Reply(String),
    /// Write this reply, then wait for the subscriber's completion frame.
    Execute {
        reply: String,
        attempt: Box<CompletionAttempt>,
    },
    /// Write this reply, then install only if the subscriber accepts.
    Hit {
        reply: String,
        pending: PendingResult,
        metadata: bool,
    },
    /// Offer private worker execution, then obtain fresh install consent.
    Remote {
        reply: String,
        pending: Box<PendingRemote>,
    },
    /// Join service-owned execution, retaining this caller's independent
    /// cancellation interest and manifest-specific installation consent.
    SharedRemote {
        reply: String,
        pending: Box<PendingSharedRemote>,
    },
    /// Not eligible: answer through the shadow plane.
    Shadow(crate::edge::shadow::ConsultObservation),
}

/// Both admitted classes retain the same transport custody and publication
/// lifecycle. A new native frame cannot introduce another completion protocol.
pub(super) enum CompletionAttempt {
    Rustc(Box<LocalAttempt>),
    Native(Box<NativeAttempt>),
    NativeLink(Box<NativeLinkAttempt>),
}

impl CompletionAttempt {
    pub(super) fn action_key(&self) -> &rabs_protocol::result_identity::TypedDigest {
        match self {
            Self::Rustc(attempt) => attempt.action_key(),
            Self::Native(attempt) => attempt.action_key(),
            Self::NativeLink(attempt) => attempt.action_key(),
        }
    }
    pub(super) fn attempt_hex(&self) -> String {
        match self {
            Self::Rustc(attempt) => attempt.attempt_hex(),
            Self::Native(attempt) => attempt.attempt_hex(),
            Self::NativeLink(attempt) => attempt.attempt_hex(),
        }
    }
    #[cfg(test)]
    pub(super) fn execution_env(&self) -> &[(String, String)] {
        match self {
            Self::Rustc(attempt) => attempt.execution_env(),
            Self::Native(attempt) => attempt.execution_env(),
            Self::NativeLink(attempt) => attempt.execution_env(),
        }
    }
    fn capture(self, report: &CompletionReport) -> Result<CapturedAttempt, String> {
        match self {
            Self::Rustc(attempt) => attempt
                .capture(report)
                .map(|c| CapturedAttempt::Rustc(Box::new(c))),
            Self::Native(attempt) => attempt
                .capture(report)
                .map(|c| CapturedAttempt::Native(Box::new(c))),
            Self::NativeLink(attempt) => attempt
                .capture(report)
                .map(|c| CapturedAttempt::NativeLink(Box::new(c))),
        }
    }
    #[cfg(test)]
    pub(super) fn complete(
        self,
        report: &CompletionReport,
    ) -> (CompletionOutcome, Vec<KnownOutput>) {
        match self.capture(report) {
            Ok(captured) => captured.publish(),
            Err(reason) => (CompletionOutcome::NotPublished(reason), Vec::new()),
        }
    }
}

enum CapturedAttempt {
    Rustc(Box<CapturedLocalAttempt>),
    Native(Box<NativeCapturedAttempt>),
    NativeLink(Box<NativeLinkCapturedAttempt>),
}

impl CapturedAttempt {
    fn attempt_hex(&self) -> String {
        match self {
            Self::Rustc(attempt) => attempt.attempt_hex(),
            Self::Native(attempt) => attempt.attempt_hex(),
            Self::NativeLink(attempt) => attempt.attempt_hex(),
        }
    }
    fn manifest_key(&self) -> &str {
        match self {
            Self::Rustc(attempt) => attempt.manifest_key(),
            Self::Native(attempt) => attempt.manifest_key(),
            Self::NativeLink(attempt) => attempt.manifest_key(),
        }
    }
    fn publish(self) -> (CompletionOutcome, Vec<KnownOutput>) {
        match self {
            Self::Rustc(attempt) => attempt.publish(),
            Self::Native(attempt) => attempt.publish(),
            Self::NativeLink(attempt) => attempt.publish(),
        }
    }
}

pub(super) enum PendingResult {
    Rustc(Box<PendingServe>),
    Native(Box<NativePendingServe>),
    NativeLink(Box<NativeLinkPendingServe>),
}

impl PendingResult {
    pub(super) fn action_key(&self) -> &rabs_protocol::result_identity::TypedDigest {
        match self {
            Self::Rustc(pending) => pending.action_key(),
            Self::Native(pending) => pending.action_key(),
            Self::NativeLink(pending) => pending.action_key(),
        }
    }
    pub(super) fn manifest_key(&self) -> &str {
        match self {
            Self::Rustc(pending) => pending.manifest_key(),
            Self::Native(pending) => pending.manifest_key(),
            Self::NativeLink(pending) => pending.manifest_key(),
        }
    }
    fn install(self) -> InstallResult {
        match self {
            Self::Rustc(pending) => pending.install(),
            Self::Native(pending) => pending.install(),
            Self::NativeLink(pending) => pending.install(),
        }
    }
    fn install_with_metadata(
        self,
        callback: impl FnMut(&[u8]) -> Result<(), String>,
    ) -> InstallResult {
        match self {
            Self::Rustc(pending) => pending.install_with_metadata(callback),
            Self::Native(_) | Self::NativeLink(_) => {
                InstallResult::Declined("native actions have no metadata prefix".into())
            }
        }
    }
}

fn pass_through(reason: &str) -> String {
    json!({
        "kind": "rustc-decision", "decision": "pass-through", "reason": reason,
        "compiler_skip_authorized": false,
    })
    .to_string()
}

/// A pending observation is not an action key or a reserved dispatch. Keep
/// this vocabulary separate from coordinator decisions: readiness cannot
/// acquire execution, publication or output-install authority.
#[derive(Clone, Copy)]
enum PendingFacts {
    Toolchain,
    Package,
    Dependencies,
    RemoteToolchain,
    NativeArchive,
}

impl PendingFacts {
    const fn reason(self) -> &'static str {
        match self {
            Self::Toolchain => "toolchain-facts-pending",
            Self::Package => "package-facts-pending",
            Self::Dependencies => "dependency-facts-pending",
            Self::RemoteToolchain => "remote-toolchain-pending",
            Self::NativeArchive => "native-archive-facts-pending",
        }
    }
}

fn preparing(unit: &str, facts: PendingFacts) -> Decided {
    let reason = facts.reason();
    log("preparing", &[("crate", unit), ("reason", reason)]);
    // Returning Reply releases the blocking lane. The existing bounded
    // warmer owns the observation; this connection retains no waiter task,
    // action reservation or writable output. Its next request reobserves
    // everything through decide, rather than adopting a stale descriptor.
    Decided::Reply(
        json!({
            "kind": "rustc-decision", "decision": "preparing", "reason": reason,
            "compiler_skip_authorized": false, "materialization_started": false,
        })
        .to_string(),
    )
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

fn log(decision: &str, fields: &[(&str, &str)]) {
    let mut pairs = vec![("decision", decision)];
    pairs.extend_from_slice(fields);
    super::log_line("rabsd-live-dependency", &pairs);
}

/// The unit's `--crate-name`, so every request decision says which crate
/// it answered. Cargo compiles many units at once; a key alone cannot
/// explain which dependency missed or why (`rch why` needs both).
fn crate_name(argv: &[String]) -> &str {
    argv.iter()
        .enumerate()
        .find_map(|(at, arg)| {
            arg.strip_prefix("--crate-name=").or_else(|| {
                (arg == "--crate-name")
                    .then(|| argv.get(at + 1).map(String::as_str))
                    .flatten()
            })
        })
        .unwrap_or("?")
}

struct Parsed {
    argv: Vec<String>,
    cwd: String,
    env: Vec<(String, String)>,
}

fn parse_request(value: &Value) -> Option<Parsed> {
    let argv: Vec<String> = value
        .get("argv")?
        .as_array()?
        .iter()
        .map(|arg| arg.as_str().map(str::to_owned))
        .collect::<Option<_>>()?;
    let cwd = value.get("cwd")?.as_str()?.to_owned();
    let env: Vec<(String, String)> = value
        .get("env")?
        .as_array()?
        .iter()
        .map(|pair| {
            let pair = pair.as_array()?;
            match pair.as_slice() {
                [name, value] => Some((name.as_str()?.to_owned(), value.as_str()?.to_owned())),
                _ => None,
            }
        })
        .collect::<Option<_>>()?;
    (!argv.is_empty() && argv.len() <= MAX_ARGS && env.len() <= MAX_ENV).then_some(Parsed {
        argv,
        cwd,
        env,
    })
}

fn observation(parsed: &Parsed) -> crate::edge::shadow::ConsultObservation {
    crate::edge::shadow::ConsultObservation {
        argv: parsed.argv.clone(),
        cwd: parsed.cwd.clone(),
        env_names: parsed
            .env
            .iter()
            .map(|(name, _)| name.clone())
            .filter(|name| name.starts_with("CARGO") || name.starts_with("RUSTC"))
            .collect(),
    }
}

/// The shadow observation of a request (the same names-only projection a
/// `consult` frame carries), for a daemon whose live lane is off.
pub(super) fn shadow_observation(value: &Value) -> Option<crate::edge::shadow::ConsultObservation> {
    parse_request(value).map(|parsed| observation(&parsed))
}

fn rollout_pass_through(
    reason: &str,
    mode: &str,
    revision: u64,
    quarantined: bool,
    remote_required_refused: bool,
) -> String {
    json!({
        "kind": "rustc-decision",
        "decision": "pass-through",
        "reason": reason,
        "compiler_skip_authorized": false,
        "rollout_mode": mode,
        "rollout_revision": revision,
        "quarantined": quarantined,
        "remote_required_refused": remote_required_refused,
    })
    .to_string()
}

fn infer_rollout_repo(request: &Value, parsed: &Parsed) -> String {
    if let Some(repo) = request
        .get("repo")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        return repo.to_owned();
    }
    if let Some((_, val)) = parsed
        .env
        .iter()
        .find(|(k, v)| k == "RABS_ROLLOUT_REPO" && !v.trim().is_empty())
    {
        return val.clone();
    }
    Path::new(&parsed.cwd)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_owned()
}

fn enforce_rollout_policy(
    live: &LiveEdge,
    request: &Value,
    parsed: &Parsed,
    default_class: ActionClass,
    unit: &str,
    remote_available: bool,
) -> Option<Decided> {
    let store = live.rollout.as_ref()?;
    enforce_rollout_policy_with_store(
        store,
        request,
        parsed,
        default_class,
        unit,
        remote_available,
    )
}

/// Enforce persisted R012 rollout policy on `rustc-request` / `native-request`
/// frames even when the live dependency serving lane is disabled, so `off`,
/// targeted quarantines, `require-remote`, and fail-closed malformed configs
/// govern every running `rabsd` instance uniformly.
pub(super) fn enforce_rollout_policy_without_live(
    store: &FleetRolloutStore,
    request: &Value,
) -> Option<Decided> {
    let parsed = parse_request(request)?;
    let default_class = if request.get("kind").and_then(Value::as_str) == Some("native-request") {
        ActionClass::NativeCompileC
    } else {
        ActionClass::RustcDependencyCompile
    };
    let unit = crate_name(&parsed.argv);
    enforce_rollout_policy_with_store(store, request, &parsed, default_class, unit, false)
}

fn enforce_rollout_policy_with_store(
    store: &FleetRolloutStore,
    request: &Value,
    parsed: &Parsed,
    default_class: ActionClass,
    unit: &str,
    remote_available: bool,
) -> Option<Decided> {
    let cfg = match store.load_optional() {
        Ok(Some(cfg)) => cfg,
        Ok(None) => return None,
        Err(err) => {
            log(
                "rollout-config-malformed",
                &[("crate", unit), ("detail", &err.to_string())],
            );
            return Some(Decided::Reply(rollout_pass_through(
                "rollout-config-malformed",
                "malformed",
                0,
                true,
                false,
            )));
        }
    };
    let repo = infer_rollout_repo(request, parsed);
    let worker_id = request
        .get("worker_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let trust_tier = request
        .get("trust_tier")
        .and_then(Value::as_str)
        .and_then(parse_trust_tier_token)
        .unwrap_or(TrustEvidenceTier::ReproducibleCrossWorker);
    let action_class = request
        .get("action_class")
        .and_then(Value::as_str)
        .and_then(parse_action_class_token)
        .unwrap_or(default_class);
    let crate_opt = (unit != "?").then_some(unit);
    let decision = evaluate_daemon_routing(
        &cfg,
        &DaemonRoutingContext {
            repo: &repo,
            action_class,
            worker_id,
            trust_tier,
            crate_name: crate_opt,
            remote_worker_available: remote_available,
        },
    );
    let rev_str = decision.config_revision.to_string();
    match decision.decision_action {
        DaemonDecisionAction::ServeOrExecute => None,
        DaemonDecisionAction::PassThroughStock => {
            log(
                "rollout-pass-through",
                &[
                    ("crate", unit),
                    ("mode", decision.effective_mode.as_str()),
                    ("revision", &rev_str),
                    ("reason", &decision.reason),
                ],
            );
            Some(Decided::Reply(rollout_pass_through(
                &decision.reason,
                decision.effective_mode.as_str(),
                decision.config_revision,
                decision.quarantined,
                false,
            )))
        }
        DaemonDecisionAction::RecordOnly | DaemonDecisionAction::ShadowOnly => {
            log(
                "rollout-shadow",
                &[
                    ("crate", unit),
                    ("mode", decision.effective_mode.as_str()),
                    ("revision", &rev_str),
                    ("reason", &decision.reason),
                ],
            );
            Some(Decided::Shadow(observation(parsed)))
        }
        DaemonDecisionAction::RefuseRemoteRequired => {
            log(
                "rollout-require-remote-refused",
                &[
                    ("crate", unit),
                    ("mode", decision.effective_mode.as_str()),
                    ("revision", &rev_str),
                ],
            );
            Some(Decided::Reply(rollout_pass_through(
                &decision.reason,
                decision.effective_mode.as_str(),
                decision.config_revision,
                false,
                true,
            )))
        }
    }
}

/// Decide one request (blocking: observation, hashing, coordinator SQL).
pub(super) fn decide(live: &LiveEdge, request: &Value) -> Decided {
    if request.get("kind").and_then(Value::as_str) == Some("native-request") {
        return decide_native(live, request);
    }
    let Some(parsed) = parse_request(request) else {
        return Decided::Reply(pass_through("malformed-request"));
    };
    let unit = crate_name(&parsed.argv);
    let may_wait = request.get("wait_for_inflight").and_then(Value::as_bool) == Some(true);
    // Every refusal below is logged with its reason: an unexplained miss is
    // indistinguishable from a lane that never saw the request.
    let refuse = |reason: &str| {
        log("pass-through", &[("crate", unit), ("reason", reason)]);
        Decided::Reply(pass_through(reason))
    };
    // Compiler probes and primary packages cannot be admitted, even once
    // the sysroot is warm. Do not delay Cargo (or occupy a warmer) for them.
    // Passing preflight grants no authority: the observed-host planner below
    // still checks the entire source/output class and all serving gates.
    let candidate = LiveRustcRequest {
        argv: &parsed.argv,
        cwd: &parsed.cwd,
        env: &parsed.env,
    };
    let remote_requested =
        live.remote.is_some() && request.get("remote_protocol").and_then(Value::as_u64) == Some(1);
    let workspace_requested = remote_requested
        && live
            .canonical
            .as_ref()
            .is_some_and(|paths| paths.workspace_request(candidate));
    let default_class = if workspace_requested {
        ActionClass::RustcWorkspaceCompile
    } else {
        ActionClass::RustcDependencyCompile
    };
    if let Some(gated) = enforce_rollout_policy(
        live,
        request,
        &parsed,
        default_class,
        unit,
        remote_requested || live.remote_worker_count() > 0,
    ) {
        return gated;
    }
    // Project executors can connect to this operation-visible endpoint. Their
    // local completion claims cannot populate or serve the cache. A configured
    // worker protocol may proceed toward independent closed execution; without
    // it, ordinary Cargo compilation continues without even warming facts.
    let local_capture = live
        .canonical
        .as_ref()
        .map_or(Ok(()), |paths| paths.require_local_capture());
    if !remote_requested && let Err(reason) = &local_capture {
        return refuse(reason);
    }
    let rejection = if workspace_requested {
        admission_preflight::workspace_rejection(candidate)
    } else if remote_requested && live.canonical.is_some() {
        admission_preflight::canonical_remote_rejection(candidate)
    } else if remote_requested {
        admission_preflight::remote_rejection(candidate)
    } else {
        admission_preflight::rejection(candidate)
    };
    if let Some(refusal) = rejection {
        log(
            "shadow",
            &[
                ("crate", unit),
                ("reason", refusal.code()),
                ("detail", &refusal.to_string()),
            ],
        );
        return Decided::Shadow(observation(&parsed));
    }
    let constructed = constructed_environment(&parsed.env);
    let physical_compiler = match live.physical_path(&parsed.argv[0]) {
        Ok(path) => path,
        Err(reason) => return refuse(&reason),
    };
    let probe_environment = match &live.canonical {
        Some(paths) => match paths.probe_environment(&constructed) {
            Ok(environment) => environment,
            Err(reason) => return refuse(&reason),
        },
        None => constructed,
    };
    let toolchain = match live.facts.toolchain(&physical_compiler, &probe_environment) {
        Ok(toolchain) => toolchain,
        Err(FactsMiss::Pending) => {
            log(
                "toolchain-warming",
                &[("crate", unit), ("compiler", &parsed.argv[0])],
            );
            if may_wait {
                return preparing(unit, PendingFacts::Toolchain);
            }
            return Decided::Shadow(observation(&parsed));
        }
        Err(FactsMiss::Refused(reason)) => {
            log(
                "shadow",
                &[
                    ("crate", unit),
                    ("reason", "toolchain-refused"),
                    ("detail", &reason),
                ],
            );
            return Decided::Shadow(observation(&parsed));
        }
    };
    let Some(host) = toolchain.host_triple().map(str::to_owned) else {
        log(
            "shadow",
            &[("crate", unit), ("reason", "toolchain-host-unknown")],
        );
        return Decided::Shadow(observation(&parsed));
    };
    let planning_request = LiveRustcRequest {
        argv: &parsed.argv,
        cwd: &parsed.cwd,
        env: &parsed.env,
    };
    let planned = match &live.canonical {
        Some(paths) if workspace_requested => {
            rabs_key::live_dependency::plan_canonical_workspace_execution(planning_request, &host)
                .and_then(|plan| {
                    paths
                        .require_workspace_execution(&plan)
                        .map_err(rabs_key::live_dependency::LiveRefusal::Facts)?;
                    Ok(plan)
                })
        }
        Some(paths) => directory_source::plan_canonical_dependency_action(
            planning_request,
            &host,
            paths,
            remote_requested,
        ),
        None => directory_source::plan_dependency_action(planning_request, &host),
    };
    let mut plan = match planned {
        Ok(plan) => plan,
        Err(refusal) => {
            // Out of class (workspace members, build scripts, ...): the
            // reason code is the `rch why`-grade explanation; the detail
            // names the exact argument or variable that put it there.
            log(
                "shadow",
                &[
                    ("crate", unit),
                    ("reason", refusal.code()),
                    ("detail", &refusal.to_string()),
                ],
            );
            return Decided::Shadow(observation(&parsed));
        }
    };
    // Keep the original observation through the entire request lifecycle.
    // Later cache refreshes must not substitute another toolchain generation
    // after this invocation has been keyed or its compiler has started.
    let toolchain_guard = match live.facts.toolchain_guard(&physical_compiler, &toolchain) {
        Ok(guard) => guard,
        Err(FactsMiss::Pending) if may_wait => return preparing(unit, PendingFacts::Toolchain),
        Err(miss) => return refuse(&miss.to_string()),
    };
    let physical_plan = match &live.canonical {
        Some(paths) => match paths.project_plan(&plan) {
            Ok(physical) => physical,
            Err(reason) => return refuse(&reason),
        },
        None => plan.clone(),
    };
    let (package, dependencies) = match input_preparation::observe(
        &live.facts,
        &plan,
        &physical_plan,
        live.canonical.as_deref(),
        may_wait,
    ) {
        Ok(observed) => observed,
        Err(input_preparation::InputMiss::PackageAndDependenciesPending) => {
            log(
                "preparing",
                &[
                    ("crate", unit),
                    ("reason", PendingFacts::Dependencies.reason()),
                ],
            );
            return preparing(unit, PendingFacts::Package);
        }
        Err(input_preparation::InputMiss::Package(FactsMiss::Pending)) if may_wait => {
            return preparing(unit, PendingFacts::Package);
        }
        Err(input_preparation::InputMiss::Dependencies(FactsMiss::Pending)) if may_wait => {
            return preparing(unit, PendingFacts::Dependencies);
        }
        Err(input_preparation::InputMiss::Package(miss)) => {
            log(
                "pass-through",
                &[
                    ("crate", unit),
                    ("package", &plan.package_root),
                    ("source", &plan.source_root),
                    ("reason", &miss.to_string()),
                ],
            );
            return Decided::Reply(pass_through(&miss.to_string()));
        }
        Err(input_preparation::InputMiss::Dependencies(miss)) => {
            return refuse(&miss.to_string());
        }
    };
    if let Err(reason) = package.verify_generated_disjoint(&physical_plan) {
        return refuse(&reason);
    }
    // dependency-env-v3 for the local lane: key ambient variables only when
    // this package's captured sources name them, so agent sessions that
    // differ in terminal/SSH/multiplexer/Cargo-config variables share keys.
    // Unnamed tracked reads still refuse publication after execution. The
    // remote lane keeps its exact environment contract.
    if !remote_requested {
        plan.narrow_to_source_env_reads(&package.source_env_reads);
    }
    // This record comes from the generated-tree capture, never a wire field.
    // Keying below binds these same bytes; PackageFacts revalidates the run
    // record and generated inputs before serving and after execution.
    if let Err(reason) = bind_rustc_environment(
        &mut plan,
        package.build_script_output.as_deref(),
        &parsed.env,
    ) {
        return refuse(&reason.to_string());
    }
    let mut inputs = ActionInputManifest {
        schema_version: INPUT_EVIDENCE_SCHEMA_VERSION,
        directory_enumerations: match package.generated_directory_enumerations(&plan) {
            Ok(enumerations) => enumerations,
            Err(reason) => return refuse(&reason),
        },
        inputs: package
            .files
            .iter()
            .map(|(relative, object, executable)| PositiveInput {
                virtual_path: RawBytes::new(plan.input_virtual_path(relative).into_bytes()),
                object: ObjectId(object.clone()),
                file_type: InputFileType::Regular,
                executable: *executable,
                symlink_resolution: Vec::new(),
            })
            .collect(),
        ..ActionInputManifest::default()
    };
    inputs.inputs.extend(
        package
            .generated_files
            .iter()
            .map(|(relative, object, executable)| PositiveInput {
                virtual_path: RawBytes::new(
                    plan.generated_input_virtual_path(relative).into_bytes(),
                ),
                object: ObjectId(object.clone()),
                file_type: InputFileType::Regular,
                executable: *executable,
                symlink_resolution: Vec::new(),
            }),
    );
    if workspace_requested {
        match package.source_directory_enumerations(&plan) {
            Ok(enumerations) => inputs.directory_enumerations.extend(enumerations),
            Err(reason) => return refuse(&reason),
        }
    }
    if let Err(reason) = package.append_native_inputs(&plan, &mut inputs) {
        return refuse(&reason);
    }
    let mut externs = Vec::new();
    for planned in &plan.externs {
        if let PlannedExtern::File { path, .. } = planned {
            let physical_path = match live.physical_path(path) {
                Ok(path) => path,
                Err(reason) => return refuse(&reason),
            };
            match live.facts.file_digest(&physical_path) {
                Ok(digest) => externs.push(ExternFact {
                    path: path.clone(),
                    content_digest: digest,
                }),
                Err(error) => return refuse(&format!("extern-unreadable: {error}")),
            }
        }
    }
    // Observations retain physical paths; keys and the worker context use only
    // Cargo's namespace-visible names, never this operation's backing roots.
    let key_directories = if let Some(paths) = &live.canonical {
        match paths.dependency_facts(&dependencies.directories) {
            Ok(directories) => directories,
            Err(reason) => return refuse(&reason),
        }
    } else {
        dependencies.directories.clone()
    };
    // Qualification happens only after complete source and candidate capture.
    // A refusal keeps the original fresh workspace plan, before any action or
    // worker attempt exists. The captured full-workspace image is identical for
    // both profiles; its class label never supplies cache authority by itself.
    // Qualification belongs to this selected, independently isolated action.
    // Other project executors in the operation do not veto remote cache use;
    // the operation-wide local-completion refusal is preserved below through
    // unavailable workers, warming, and every remote failure/fallback path.
    let mut committed_workspace_inputs = None;
    if workspace_requested
        && let Some(paths) = &live.canonical
        && let Ok(candidate) =
            rabs_key::live_dependency::workspace_cache::plan_closed_workspace_library(&plan)
        && paths.require_workspace_closed_library(&candidate).is_ok()
        && rabs_key::live_dependency::workspace_cache::remote_closed_workspace_library_shape(
            &candidate,
            &key_directories,
            rabs_sandbox::layout::TOOLCHAIN,
        )
        .is_ok()
    {
        plan = candidate;
    }
    if workspace_requested
        && plan.source_kind
            == rabs_key::live_dependency::DependencySourceKind::WorkspaceExecutionOnly
        && let Some(paths) = &live.canonical
    {
        // Keep existing identities whenever their narrower producer policy
        // suffices. Only the new DAG classes may consume immutable non-leaves;
        // every candidate must still belong to this operation's installation.
        for policy in [
            CommittedDependencyPolicy::WorkspaceRlib,
            CommittedDependencyPolicy::WorkspaceMetadata,
            CommittedDependencyPolicy::MixedWorkspaceRlib,
            CommittedDependencyPolicy::MixedWorkspaceMetadata,
            CommittedDependencyPolicy::WorkspaceDagRlib,
            CommittedDependencyPolicy::WorkspaceDagMetadata,
            CommittedDependencyPolicy::WorkspaceTerminalLeafMetadata,
            CommittedDependencyPolicy::WorkspaceTerminalMetadata,
            CommittedDependencyPolicy::GeneratedWorkspaceTerminalLeafMetadata,
            CommittedDependencyPolicy::GeneratedWorkspaceTerminalMetadata,
            CommittedDependencyPolicy::NativeWorkspaceTerminalLeafMetadata,
            CommittedDependencyPolicy::NativeWorkspaceTerminalMetadata,
            CommittedDependencyPolicy::GeneratedWorkspaceDagRlib,
            CommittedDependencyPolicy::GeneratedWorkspaceDagMetadata,
            CommittedDependencyPolicy::NativeGeneratedWorkspaceDagRlib,
            CommittedDependencyPolicy::NativeGeneratedWorkspaceDagMetadata,
            CommittedDependencyPolicy::PropagatedNativeWorkspaceDagMetadata,
            CommittedDependencyPolicy::PropagatedNativeWorkspaceDagRlib,
        ] {
            let candidate = match policy {
                CommittedDependencyPolicy::WorkspaceRlib => {
                    workspace_dependency_cache::plan_committed_workspace_rlib(&plan)
                }
                CommittedDependencyPolicy::WorkspaceMetadata => {
                    workspace_dependency_cache::plan_committed_workspace_metadata(&plan)
                }
                CommittedDependencyPolicy::GeneratedWorkspaceDagRlib
                | CommittedDependencyPolicy::GeneratedWorkspaceDagMetadata
                | CommittedDependencyPolicy::NativeGeneratedWorkspaceDagRlib
                | CommittedDependencyPolicy::NativeGeneratedWorkspaceDagMetadata => {
                    workspace_dependency_cache::plan_generated_workspace_dag_library(&plan)
                }
                CommittedDependencyPolicy::PropagatedNativeWorkspaceDagMetadata => {
                    workspace_dependency_cache::plan_propagated_native_workspace_dag_metadata(&plan)
                }
                CommittedDependencyPolicy::PropagatedNativeWorkspaceDagRlib => {
                    workspace_dependency_cache::plan_propagated_native_workspace_dag_rlib(&plan)
                }
                CommittedDependencyPolicy::WorkspaceTerminalLeafMetadata
                | CommittedDependencyPolicy::WorkspaceTerminalMetadata => {
                    workspace_dependency_cache::plan_terminal_workspace_metadata(&plan)
                }
                CommittedDependencyPolicy::GeneratedWorkspaceTerminalLeafMetadata
                | CommittedDependencyPolicy::GeneratedWorkspaceTerminalMetadata => {
                    workspace_dependency_cache::plan_generated_terminal_workspace_metadata(&plan)
                }
                CommittedDependencyPolicy::NativeWorkspaceTerminalLeafMetadata
                | CommittedDependencyPolicy::NativeWorkspaceTerminalMetadata => {
                    workspace_dependency_cache::plan_native_terminal_workspace_metadata(&plan)
                }
                _ => workspace_dependency_cache::plan_mixed_workspace_library(&plan),
            };
            let Ok(candidate) = candidate else { continue };
            if paths
                .require_committed_dependency_library(&candidate, policy)
                .is_err()
            {
                continue;
            }
            let Ok(committed) =
                live.lane
                    .committed_inputs(paths, Arc::clone(&dependencies), policy)
            else {
                continue;
            };
            if workspace_dependency_cache::remote_committed_dependency_shape(
                &candidate,
                policy,
                &key_directories,
                committed.dependencies(),
                rabs_sandbox::layout::TOOLCHAIN,
            )
            .is_err()
            {
                continue;
            }
            plan = candidate;
            committed_workspace_inputs = Some(committed);
            break;
        }
    }
    if !workspace_requested
        && request.get("remote_protocol").and_then(Value::as_u64) == Some(1)
        && live.remote.is_some()
        && let Some(paths) = &live.canonical
    {
        // External source origin is unchanged. A separate remote policy binds
        // complete committed ancestry into its descriptor; a local key or a
        // generic remote dependency publication cannot inherit that authority.
        for policy in [
            CommittedDependencyPolicy::ImmutableDagRlib,
            CommittedDependencyPolicy::ImmutableDagMetadata,
            CommittedDependencyPolicy::GeneratedImmutableDagRlib,
            CommittedDependencyPolicy::GeneratedImmutableDagMetadata,
        ] {
            if paths
                .require_committed_dependency_library(&plan, policy)
                .is_err()
            {
                continue;
            }
            let Ok(committed) =
                live.lane
                    .committed_inputs(paths, Arc::clone(&dependencies), policy)
            else {
                continue;
            };
            if workspace_dependency_cache::remote_committed_dependency_shape(
                &plan,
                policy,
                &key_directories,
                committed.dependencies(),
                rabs_sandbox::layout::TOOLCHAIN,
            )
            .is_err()
            {
                continue;
            }
            committed_workspace_inputs = Some(committed);
            break;
        }
    }
    let key_result = if workspace_requested {
        Err(rabs_key::live_dependency::LiveRefusal::Facts("workspace units require their independently isolated worker profile and cannot use local dependency cache authority".into()))
    } else if let Err(reason) = local_capture {
        // Keep a refusal, not a usable local key, across every remote warming,
        // keying, worker-unavailable and execution-refusal fallback below.
        Err(rabs_key::live_dependency::LiveRefusal::Facts(reason))
    } else if live.canonical.is_some() {
        rabs_key::live_dependency::canonical_cargo_dependency_key(
            &plan,
            &toolchain,
            &externs,
            &key_directories,
            package.build_script_output.as_deref(),
            &inputs,
        )
    } else {
        build_script_reuse::key(
            &mut plan,
            &toolchain,
            &externs,
            &key_directories,
            &package,
            &inputs,
            live.reuse_empty_out_dir,
        )
    };
    // Older wrappers keep the existing local protocol. A remote descriptor
    // can only be selected alongside this distinct accepted-execution path.
    // The local key may deliberately refuse a mode (canonical archive codegen)
    // that the isolated worker can execute. Keep that refusal until remote
    // keying completes; never manufacture a local key for worker-only work.
    let mut remote_toolchain_pending = false;
    let remote = if request.get("remote_protocol").and_then(Value::as_u64) == Some(1) {
        live.remote.as_ref().and_then(|remote| {
            if plan.generated_root.is_some() {
                let generated_paths = package
                    .generated_files
                    .iter()
                    .map(|(path, _, _)| path.clone())
                    .collect::<Vec<_>>();
                // Use the transfer's exact projection before offering remote
                // execution. Unsupported generated layouts retain the local
                // key and protocol; no remote acceptance has happened yet.
                if let Err(reason) = GeneratedSource::from_snapshot(
                    Arc::clone(&package.snapshot),
                    GENERATED_ROOT,
                    &generated_paths,
                ) {
                    log(
                        "remote-ineligible",
                        &[("crate", unit), ("reason", &reason.to_string())],
                    );
                    return None;
                }
            }
            match remote.key(
                &plan,
                &toolchain,
                &toolchain_guard,
                &key_directories,
                &inputs,
                package.build_script_output.as_deref(),
                &parsed.argv,
                live.canonical.as_deref(),
                committed_workspace_inputs.clone(),
            ) {
                Ok(Some((remote_key, invocation))) => {
                    Some((remote_key, Arc::clone(remote), invocation))
                }
                Ok(None) => {
                    remote_toolchain_pending = true;
                    if !may_wait {
                        log(
                            "remote-ineligible",
                            &[
                                ("crate", unit),
                                ("reason", "complete remote toolchain capture is warming"),
                            ],
                        );
                    }
                    None
                }
                Err(reason) => {
                    log("remote-ineligible", &[("crate", unit), ("reason", &reason)]);
                    None
                }
            }
        })
    } else {
        None
    };
    if remote_toolchain_pending && may_wait {
        // No lane has been consulted and the original local key was not
        // replaced. Retrying reobserves all inputs before remote admission.
        return preparing(unit, PendingFacts::RemoteToolchain);
    }
    let (key, remote) = match remote {
        Some((key, remote, invocation)) => (key, Some((remote, invocation))),
        None => match key_result {
            Ok(key) => (key, None),
            Err(refusal) => {
                log(
                    "pass-through",
                    &[
                        ("crate", unit),
                        ("reason", refusal.code()),
                        ("detail", &refusal.to_string()),
                    ],
                );
                return Decided::Reply(pass_through(refusal.code()));
            }
        },
    };
    let key_text = digest_key(&key.action_key);
    let admitted = LiveDependencyRequest {
        key,
        plan,
        inputs,
        package,
        dependencies,
        toolchain: toolchain_guard,
        externs: externs
            .into_iter()
            .map(|fact| (fact.path, fact.content_digest))
            .collect(),
        canonical_paths: live.canonical.clone(),
    };
    let decision = match remote {
        Some((remote, invocation)) => {
            live.lane
                .decide_remote(admitted, remote, invocation, live.shared_executions.clone())
        }
        None => live.lane.decide(admitted),
    };
    decision_reply(
        decision,
        &key_text,
        unit,
        may_wait,
        request.get("metadata_protocol").and_then(Value::as_u64) == Some(1),
    )
}

fn decide_native(live: &LiveEdge, request: &Value) -> Decided {
    use rabs_key::native_archive::{NativeArchiveRequest, plan_native_archive};
    use rabs_key::native_compile::{
        NativeCompileLanguage, NativeCompileRequest, plan_native_compile,
    };

    let refuse = |reason: &str| Decided::Reply(pass_through(reason));
    // The first native protocol explicitly acknowledges archive exposure.
    // Legacy wrappers would treat a settled cqD install failure as permission
    // to append the same members again, so they cannot enter this lane.
    if request.get("native_protocol").and_then(Value::as_u64) != Some(1) {
        return refuse("native-protocol-required");
    }
    let tool = request.get("tool").and_then(Value::as_str);
    let unit = match tool {
        Some("ar") => "native-ar",
        Some("cc") => "native-c",
        Some("cxx") => "native-cxx",
        Some("link") => "native-link",
        _ => return refuse("unsupported native tool"),
    };
    let Some(parsed) = parse_request(request) else {
        return refuse("malformed native request");
    };
    let native_class = match tool {
        Some("ar") => ActionClass::NativeArchive,
        Some("cc") => ActionClass::NativeCompileC,
        Some("cxx") => ActionClass::NativeCompileCxx,
        Some("link") => ActionClass::Link,
        _ => return refuse("unsupported native tool"),
    };
    if let Some(gated) = enforce_rollout_policy(
        live,
        request,
        &parsed,
        native_class,
        unit,
        live.remote_worker_count() > 0,
    ) {
        return gated;
    }
    let may_wait = request.get("wait_for_inflight").and_then(Value::as_bool) == Some(true);
    if tool == Some("link") {
        let prepared = match PreparedNativeLink::prepare(NativeLinkRequest {
            argv: &parsed.argv,
            cwd: &parsed.cwd,
            env: &parsed.env,
            canonical_paths: live.canonical.clone(),
        }) {
            Ok(p) => Arc::new(p),
            Err(reason) => return refuse(&reason),
        };
        let key = digest_key(&prepared.action_key);
        return match live.lane.decide_native_link(prepared) {
            NativeLinkDecision::Hit(pending) => {
                log("hit", &[("crate", unit), ("key", &key)]);
                Decided::Hit {
                    reply: json!({"kind":"rustc-decision", "decision":"hit", "action_key":key,
                        "capture_protocol":1, "compiler_skip_authorized":false})
                    .to_string(),
                    pending: PendingResult::NativeLink(Box::new(pending)),
                    metadata: false,
                }
            }
            NativeLinkDecision::Execute(attempt) => {
                log("execute", &[("crate", unit), ("key", &key)]);
                let reply = json!({"kind":"rustc-decision", "decision":"execute", "action_key":key,
                    "attempt":attempt.attempt_hex(), "env":attempt.execution_env(),
                    "capture_protocol":1, "compiler_skip_authorized":false})
                .to_string();
                Decided::Execute {
                    reply,
                    attempt: Box::new(CompletionAttempt::NativeLink(Box::new(attempt))),
                }
            }
            NativeLinkDecision::InFlight if may_wait => Decided::Reply(
                json!({
                    "kind":"rustc-decision", "decision":"wait", "action_key":key, "reason":"in-flight",
                    "compiler_skip_authorized":false, "materialization_started":false,
                })
                .to_string(),
            ),
            NativeLinkDecision::InFlight => refuse("native link is already in flight"),
            NativeLinkDecision::PassThrough(reason) => {
                log(
                    "pass-through",
                    &[("crate", unit), ("key", &key), ("reason", &reason)],
                );
                refuse(&reason)
            }
        };
    }
    let Some(paths) = &live.canonical else {
        return refuse("native action needs a prepared Cargo operation");
    };
    let preparation = if tool == Some("ar") {
        if paths.native_archive_tool().is_none() {
            return refuse("native archiver was not selected by the operation");
        }
        let plan = match plan_native_archive(NativeArchiveRequest {
            argv: &parsed.argv,
            cwd: &parsed.cwd,
            env: &parsed.env,
        }) {
            Ok(plan) => plan,
            Err(reason) => return refuse(&reason.to_string()),
        };
        live.native_preparer.prepare(plan, Arc::clone(paths))
    } else {
        let language = if tool == Some("cc") {
            NativeCompileLanguage::C
        } else {
            NativeCompileLanguage::Cxx
        };
        if paths.native_compile_tool(language).is_none() {
            return refuse("native compiler was not selected by the operation");
        }
        let plan = match plan_native_compile(NativeCompileRequest {
            argv: &parsed.argv,
            cwd: &parsed.cwd,
            env: &parsed.env,
        }) {
            Ok(plan) if plan.language == language => plan,
            Ok(_) => return refuse("native wrapper language differs from the selected compiler"),
            Err(reason) => return refuse(&reason.to_string()),
        };
        live.native_preparer
            .prepare_compile(plan, Arc::clone(paths))
    };
    let prepared = match preparation {
        PreparationResult::Ready(prepared) => prepared,
        PreparationResult::Pending if may_wait => {
            return preparing(unit, PendingFacts::NativeArchive);
        }
        PreparationResult::Pending => return refuse("native action facts pending"),
        PreparationResult::Refused(reason) => return refuse(&reason),
    };
    let key = digest_key(&prepared.key.action_key);
    // Unlike ordinary local compiler capture, native publication validates
    // the entire result against daemon-owned closed execution. Project code
    // cannot turn its own completion report into trusted native evidence.
    match live.lane.decide_native_archive(prepared) {
        NativeDecision::Hit(pending) => {
            log("hit", &[("crate", unit), ("key", &key)]);
            Decided::Hit {
                reply: json!({"kind":"rustc-decision", "decision":"hit", "action_key":key,
                    "capture_protocol":1, "compiler_skip_authorized":false})
                .to_string(),
                pending: PendingResult::Native(Box::new(pending)),
                metadata: false,
            }
        }
        NativeDecision::Execute(attempt) => {
            log("execute", &[("crate", unit), ("key", &key)]);
            let reply = json!({"kind":"rustc-decision", "decision":"execute", "action_key":key,
                "attempt":attempt.attempt_hex(), "env":attempt.execution_env(), "capture_protocol":1,
                "compiler_skip_authorized":false}).to_string();
            Decided::Execute {
                reply,
                attempt: Box::new(CompletionAttempt::Native(Box::new(attempt))),
            }
        }
        NativeDecision::InFlight if may_wait => Decided::Reply(
            json!({
                "kind":"rustc-decision", "decision":"wait", "action_key":key, "reason":"in-flight",
                "compiler_skip_authorized":false, "materialization_started":false,
            })
            .to_string(),
        ),
        NativeDecision::InFlight => refuse("native action is already in flight"),
        NativeDecision::PassThrough(reason) => {
            log(
                "pass-through",
                &[("crate", unit), ("key", &key), ("reason", &reason)],
            );
            refuse(&reason)
        }
    }
}

fn decision_reply(
    decision: LiveDecision,
    key_text: &str,
    unit: &str,
    wait_for_inflight: bool,
    metadata: bool,
) -> Decided {
    match decision {
        LiveDecision::Hit(pending) => {
            log("hit", &[("crate", unit), ("key", key_text)]);
            let metadata = metadata && pending.supports_metadata();
            let mut reply = json!({
                "kind": "rustc-decision", "decision": "hit",
                "action_key": key_text, "capture_protocol": 1,
                "compiler_skip_authorized": false,
            });
            if metadata {
                reply["metadata_protocol"] = json!(1);
                reply["manifest_key"] = json!(pending.manifest_key());
            }
            Decided::Hit {
                reply: reply.to_string(),
                pending: PendingResult::Rustc(Box::new(pending)),
                metadata,
            }
        }
        LiveDecision::Remote(pending) => {
            log("remote-offer", &[("crate", unit), ("key", key_text)]);
            Decided::Remote {
                reply: json!({
                    "kind":"rustc-decision", "decision":"remote", "remote_protocol":1,
                    "action_key":key_text, "capture_protocol":1,
                    "compiler_skip_authorized":false,
                })
                .to_string(),
                pending: Box::new(pending),
            }
        }
        LiveDecision::SharedRemote(pending) => {
            log("shared-remote-offer", &[("crate", unit), ("key", key_text)]);
            Decided::SharedRemote {
                reply: json!({
                    "kind":"rustc-decision", "decision":"remote", "remote_protocol":1,
                    "action_key":key_text, "capture_protocol":1,
                    "compiler_skip_authorized":false,
                })
                .to_string(),
                pending: Box::new(pending),
            }
        }
        LiveDecision::Execute(attempt) => {
            log(
                "execute",
                &[
                    ("crate", unit),
                    ("key", key_text),
                    ("attempt", &attempt.attempt_hex()),
                ],
            );
            let reply = json!({
                "kind": "rustc-decision", "decision": "execute",
                "action_key": key_text, "attempt": attempt.attempt_hex(),
                "env": attempt.execution_env(), "capture_protocol": 1,
                "compiler_skip_authorized": false,
            })
            .to_string();
            Decided::Execute {
                reply,
                attempt: Box::new(CompletionAttempt::Rustc(Box::new(attempt))),
            }
        }
        LiveDecision::InFlight if wait_for_inflight => {
            log("wait", &[("crate", unit), ("key", key_text)]);
            // Reply releases the blocking lane immediately. No waiter task,
            // actor, or output ownership is retained: the existing connection
            // quota bounds retries, and every retry passes through decide.
            Decided::Reply(
                json!({
                    "kind": "rustc-decision", "decision": "wait",
                    "action_key": key_text, "reason": "in-flight",
                    "compiler_skip_authorized": false, "materialization_started": false,
                })
                .to_string(),
            )
        }
        LiveDecision::InFlight => {
            // Older wrappers do not understand wait. Keep their old healthy
            // pass-through behavior instead of tripping their circuit breaker.
            Decided::Reply(pass_through(
                "in-flight: another subscriber is executing this action",
            ))
        }
        LiveDecision::PassThrough(reason) => {
            log(
                "pass-through",
                &[("crate", unit), ("key", key_text), ("reason", &reason)],
            );
            Decided::Reply(pass_through(&reason))
        }
    }
}

/// Install an accepted hit (blocking). Only `served` authorizes skipping
/// the compiler; every other answer is given after the synchronous install
/// returned, so no writer remains behind it. Metadata exposure additionally
/// prohibits fallback even when the writer has returned.
pub(super) fn install(live: &LiveEdge, pending: PendingResult) -> String {
    let key_text = digest_key(pending.action_key());
    installed_reply(live, &key_text, pending.install())
}

pub(super) fn install_with_metadata(
    live: &LiveEdge,
    pending: PendingResult,
    callback: impl FnMut(&[u8]) -> Result<(), String>,
) -> String {
    let key_text = digest_key(pending.action_key());
    installed_reply(live, &key_text, pending.install_with_metadata(callback))
}

fn installed_reply(live: &LiveEdge, key_text: &str, result: InstallResult) -> String {
    match result {
        InstallResult::Served {
            transcript,
            installed,
        } => {
            for output in installed {
                live.facts.remember(&output.path, output.sig, output.digest);
            }
            log("served", &[("key", key_text)]);
            json!({
                "kind": "rustc-decision", "decision": "served",
                "action_key": key_text, "stderr_hex": hex(&transcript),
                "compiler_skip_authorized": true,
            })
            .to_string()
        }
        InstallResult::ServedWithStdout {
            stdout,
            transcript,
            installed,
        } => {
            for output in installed {
                live.facts.remember(&output.path, output.sig, output.digest);
            }
            log("served", &[("key", key_text)]);
            let mut reply = json!({
                "kind": "rustc-decision", "decision": "served",
                "action_key": key_text, "stderr_hex": hex(&transcript),
                "compiler_skip_authorized": true,
            });
            if !stdout.is_empty() {
                reply["stdout_hex"] = json!(hex(&stdout));
            }
            reply.to_string()
        }
        InstallResult::Declined(reason) | InstallResult::Fault(reason) => {
            log("serve-failed", &[("key", key_text), ("reason", &reason)]);
            json!({
                "kind": "rustc-decision", "decision": "serve-failed",
                "action_key": key_text, "reason": reason,
                "compiler_skip_authorized": false, "writer_returned": true,
            })
            .to_string()
        }
        InstallResult::ExposedFault(reason) => {
            log("serve-failed", &[("key", key_text), ("reason", &reason)]);
            json!({
                "kind":"rustc-decision", "decision":"serve-failed",
                "action_key":key_text, "reason":reason,
                "compiler_skip_authorized":false, "writer_returned":true,
                "metadata_exposed":true,
            })
            .to_string()
        }
        InstallResult::OutputExposedFault(reason) => {
            log("serve-failed", &[("key", key_text), ("reason", &reason)]);
            json!({
                "kind":"rustc-decision", "decision":"serve-failed",
                "action_key":key_text, "reason":reason,
                "compiler_skip_authorized":false, "writer_returned":true,
                "output_exposed":true,
            })
            .to_string()
        }
    }
}

/// The version is required: an older wrapper that sends a report and exits
/// never supplies output custody, so its completion cannot even be captured.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CompletionFrame {
    kind: String,
    capture_protocol: u32,
    attempt: String,
    exit_code: Value,
    signal: Value,
    stdout_hex: String,
    stderr_hex: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureAck {
    kind: String,
    attempt: String,
    capture: String,
}

fn completion_report(frame: &[u8], attempt: &str) -> Option<CompletionReport> {
    let value: CompletionFrame = serde_json::from_slice(frame).ok()?;
    if value.kind != "rustc-complete"
        || value.capture_protocol != 1
        || value.attempt != attempt
        || value
            .stdout_hex
            .len()
            .saturating_add(value.stderr_hex.len())
            > 2 * MAX_TRANSCRIPT_BYTES
    {
        return None;
    }
    let code = |value: &Value| -> Option<Option<i32>> {
        match value {
            Value::Null => Some(None),
            number => Some(Some(i32::try_from(number.as_i64()?).ok()?)),
        }
    };
    Some(CompletionReport {
        exit_code: code(&value.exit_code)?,
        signal: code(&value.signal)?,
        stdout: unhex(&value.stdout_hex)?,
        stderr: unhex(&value.stderr_hex)?,
    })
}

fn capture_ack(frame: &[u8], attempt: &str, capture: &str) -> Option<CaptureAck> {
    // Decode the raw frame directly. Parsing via Value first would silently
    // collapse duplicate identity/authority fields before validation.
    let ack: CaptureAck = serde_json::from_slice(frame).ok()?;
    (ack.kind == "rustc-capture-ack" && ack.attempt == attempt && ack.capture == capture)
        .then_some(ack)
}

fn completion_not_published(key_text: &str, detail: &str) -> String {
    log("not-published", &[("key", key_text), ("detail", detail)]);
    json!({
        "kind": "rustc-completion", "outcome": "not-published", "detail": detail,
        "publication_authorized": false,
    })
    .to_string()
}

/// No CAS lock or worker thread is retained while waiting for the wrapper.
/// The caller keeps its completion capacity reservation across this bounded
/// exchange. A lost, truncated, malformed or expired ACK is non-publication.
async fn acknowledge_capture(
    stream: &mut super::EdgeStream,
    attempt: &str,
    capture: &str,
) -> Option<CaptureAck> {
    let receipt = json!({
        "kind": "rustc-captured", "capture_protocol": 1,
        "attempt": attempt, "capture": capture, "publication_authorized": false,
    })
    .to_string();
    if !super::write_frame(stream, &receipt).await {
        return None;
    }
    // The existing absolute frame budget bounds the complete ACK, not each
    // trickled byte. The wrapper's own deadline covers report + receipt + ACK.
    capture_ack(&super::read_frame(stream).await?, attempt, capture)
}

/// Two-phase completion on the actual admitted session. Preparation copies
/// every output into private read-only stages before requesting
/// acknowledgment, so Cargo waits for copies only; publication makes those
/// stages durable CAS objects and never rereads the target paths.
pub(super) async fn complete_on_lane(
    lane: &super::Limit,
    live: Arc<LiveEdge>,
    attempt: Box<CompletionAttempt>,
    frame: Vec<u8>,
    stream: &mut super::EdgeStream,
) -> String {
    let key_text = digest_key(attempt.action_key());
    // Reserve ONCE for capture -> acknowledgment -> publication/cleanup.
    // A fresh burst must not steal the publication slot after we told Cargo
    // that its outputs were captured. This permit grants capacity only: the
    // exact acknowledgment and every coordinator publication gate still apply.
    let Some(reservation) = lane.acquire() else {
        return completion_not_published(&key_text, &super::WorkError::Saturated.to_string());
    };
    let prepared = match reservation.stage(move || {
        let report = completion_report(&frame, &attempt.attempt_hex())
            .ok_or_else(|| "malformed or unversioned completion".to_owned())?;
        (*attempt).capture(&report)
    }) {
        Ok(mut work) => work.wait().await.map_err(|error| error.to_string()),
        Err(error) => Err(error.to_string()),
    };
    let (prepared, reservation) = match prepared {
        Ok(result) => result,
        Err(detail) => return completion_not_published(&key_text, &detail),
    };
    let captured = match prepared {
        Ok(captured) => captured,
        Err(detail) => return completion_not_published(&key_text, &detail),
    };
    let attempt_hex = captured.attempt_hex();
    let ack = acknowledge_capture(stream, &attempt_hex, captured.manifest_key()).await;
    // Capture's worker has been joined; acknowledgment held no thread or CAS
    // lock. Consume the same non-clone reservation, never race a second acquire.
    let finished_key = key_text.clone();
    let finished = reservation.finish(move || {
        let Some(ack) = ack else {
            drop(captured);
            return completion_not_published(&finished_key, "output capture was not acknowledged");
        };
        // Recheck against the retained candidate, not values from a new
        // request or a mutable source path. Publication consumes this owner.
        if ack.attempt != captured.attempt_hex() || ack.capture != captured.manifest_key() {
            drop(captured);
            return completion_not_published(&finished_key, "capture identity mismatch");
        }
        #[cfg(test)]
        if let Some(pause) = &live.publication_pause {
            pause.wait();
        }
        let manifest_key = captured.manifest_key().to_owned();
        let (outcome, known) = captured.publish();
        for output in known {
            live.facts.remember(&output.path, output.sig, output.digest);
        }
        let detail = match &outcome {
            crate::coord::live_dependency::CompletionOutcome::NotPublished(reason)
            | crate::coord::live_dependency::CompletionOutcome::Refused(reason) => reason.clone(),
            _ => String::new(),
        };
        log(
            outcome.label(),
            &[("key", &finished_key), ("detail", &detail)],
        );
        json!({
            "kind": "rustc-completion", "outcome": outcome.label(), "detail": detail,
            "action_key": finished_key, "manifest_key": manifest_key,
        })
        .to_string()
    });
    match finished {
        // A panic here may follow a committed pointer. Do not report a
        // fabricated non-publication or permit another compiler execution.
        Ok(mut work) => work.wait().await.unwrap_or_else(|error| {
            json!({
                "kind": "rustc-completion", "outcome": "unconfirmed",
                "detail": error.to_string(), "reexecute": false,
            })
            .to_string()
        }),
        Err(error) => completion_not_published(&key_text, &error.to_string()),
    }
}

#[cfg(test)]
mod completion_capture_tests {
    use super::*;

    #[test]
    fn native_archive_requires_output_exposure_aware_protocol_before_admission() {
        let live = LiveEdge::new(LiveDependencyLane::new(Arc::new(
            crate::coord::live::CoordLive::new(),
        )));
        let request = json!({"kind":"native-request", "tool":"ar", "argv":["/__rabs/toolchain/bin/ar"],
            "cwd":"/__rabs/workspace", "env":[]});
        for protocol in [
            None,
            Some(json!(0)),
            Some(json!(2)),
            Some(json!("1")),
            Some(json!(1.0)),
            Some(json!(true)),
        ] {
            let mut frame = request.clone();
            if let Some(protocol) = protocol {
                frame["native_protocol"] = protocol;
            }
            let Decided::Reply(reply) = decide(&live, &frame) else {
                panic!("legacy native peer acquired work");
            };
            let reply: Value = serde_json::from_str(&reply).unwrap();
            assert_eq!(reply["reason"], "native-protocol-required");
            assert_eq!(reply["compiler_skip_authorized"], false);
        }
        let mut modern = request;
        modern["native_protocol"] = json!(1);
        let Decided::Reply(reply) = decide(&live, &modern) else {
            panic!("ordinary edge acquired native work");
        };
        assert!(reply.contains("prepared Cargo operation"));
    }

    #[test]
    fn native_archive_installed_failure_never_advertises_safe_fallback() {
        let live = LiveEdge::new(LiveDependencyLane::new(Arc::new(
            crate::coord::live::CoordLive::new(),
        )));
        let reply: Value = serde_json::from_str(&installed_reply(
            &live,
            "native-action",
            InstallResult::OutputExposedFault("archive already installed".into()),
        ))
        .unwrap();
        assert_eq!(reply["decision"], "serve-failed");
        assert_eq!(reply["writer_returned"], true);
        assert_eq!(reply["output_exposed"], true);
        assert_eq!(reply["compiler_skip_authorized"], false);
        assert!(reply.get("metadata_exposed").is_none());
    }

    #[test]
    fn native_link_request_cold_commit_verify_and_warm_hit_replays_stdout_and_stderr() {
        use crate::janitor::store::mount_and_reconcile;
        use std::process::{Command, Stdio};

        if !Path::new("/usr/bin/cc").is_file() {
            return;
        }
        let cas_dir = crate::test_util::private_tempdir();
        let cas = Arc::new(mount_and_reconcile(cas_dir.path()).expect("mount cas"));
        let coord = Arc::new(crate::coord::live::CoordLive::with_cas(cas));
        coord.acquire_boot_authority("m5-uds-link-test").unwrap();
        coord.mark_up();
        let live = LiveEdge::new(LiveDependencyLane::new(coord));

        let make_wt = || {
            let wt = crate::test_util::private_tempdir();
            std::fs::write(
                wt.path().join("hello.c"),
                "#include <stdio.h>\nint main(void) { puts(\"m5-uds-ok\"); return 0; }\n",
            )
            .unwrap();
            let cc = Command::new("/usr/bin/cc")
                .args(["-O0", "-g0", "-c", "hello.c", "-o", "hello.o"])
                .current_dir(wt.path())
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("LC_ALL", "C")
                .env("SOURCE_DATE_EPOCH", "1700000000")
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(cc.status.success());
            wt
        };

        let link_frame = |wt: &Path| {
            json!({
                "kind": "native-request",
                "native_protocol": 1,
                "tool": "link",
                "argv": ["/usr/bin/cc", "-Wl,--build-id=none", "hello.o", "-o", "hello_bin"],
                "cwd": wt.to_str().unwrap(),
                "env": [
                    ["PATH", "/usr/bin:/bin"],
                    ["LC_ALL", "C"],
                    ["SOURCE_DATE_EPOCH", "1700000000"]
                ],
                "wait_for_inflight": true,
            })
        };

        // Run #1 (cold commit) + Runs #2 and #3 (2 independent verification
        // samples satisfying LIVE_SAMPLING_POLICY min_samples=2) in fresh worktrees.
        for _ in 0..3 {
            let wt = make_wt();
            let Decided::Execute { attempt, .. } = decide(&live, &link_frame(wt.path())) else {
                panic!("expected Execute for cold/verify link");
            };
            let out = Command::new("/usr/bin/cc")
                .args(["-Wl,--build-id=none", "hello.o", "-o", "hello_bin"])
                .current_dir(wt.path())
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("LC_ALL", "C")
                .env("SOURCE_DATE_EPOCH", "1700000000")
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(out.status.success());
            let (outcome, _) = attempt.complete(&CompletionReport {
                exit_code: Some(0),
                signal: None,
                stdout: b"linker-stdout-line\n".to_vec(),
                stderr: b"linker-warning-line\n".to_vec(),
            });
            assert!(matches!(
                outcome,
                CompletionOutcome::Committed | CompletionOutcome::Verified
            ));
        }

        // Run #4 in a 4th fresh worktree earns a verified CAS HIT with stdout_hex + stderr_hex!
        let wt4 = make_wt();
        let Decided::Hit { pending, .. } = decide(&live, &link_frame(wt4.path())) else {
            panic!("expected Hit in 4th fresh worktree");
        };
        let reply: Value = serde_json::from_str(&install(&live, pending)).unwrap();
        assert_eq!(reply["decision"], "served");
        assert_eq!(reply["compiler_skip_authorized"], true);
        assert_eq!(reply["stdout_hex"], hex(b"linker-stdout-line\n"));
        assert_eq!(reply["stderr_hex"], hex(b"linker-warning-line\n"));

        let run = Command::new(wt4.path().join("hello_bin")).output().unwrap();
        assert!(run.status.success());
        assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "m5-uds-ok");
    }

    #[test]
    fn completion_requires_version_exact_identity_and_bounded_valid_hex() {
        let report = json!({
            "kind": "rustc-complete", "capture_protocol": 1, "attempt": "attempt-a",
            "exit_code": 0, "signal": null, "stdout_hex": "", "stderr_hex": "0aff",
        });
        let encoded = report.to_string();
        assert_eq!(
            completion_report(encoded.as_bytes(), "attempt-a")
                .unwrap()
                .stderr,
            [10, 255]
        );
        assert!(completion_report(encoded.as_bytes(), "another-attempt").is_none());
        let mut old_wrapper = report.clone();
        old_wrapper
            .as_object_mut()
            .unwrap()
            .remove("capture_protocol");
        assert!(completion_report(old_wrapper.to_string().as_bytes(), "attempt-a").is_none());
        for (field, bad) in [
            ("capture_protocol", json!(2)),
            ("capture_protocol", json!("1")),
            ("exit_code", json!(2147483648_i64)),
            ("signal", json!(1.5)),
            ("stderr_hex", json!("+0")),
            ("stderr_hex", json!("f")),
            ("stderr_hex", json!("gg")),
            ("stdout_hex", json!("00".repeat(MAX_TRANSCRIPT_BYTES + 1))),
        ] {
            let mut changed = report.clone();
            changed[field] = bad;
            assert!(completion_report(changed.to_string().as_bytes(), "attempt-a").is_none());
        }
        let duplicate = encoded.replacen("{", "{\"attempt\":\"attempt-a\",", 1);
        assert!(completion_report(duplicate.as_bytes(), "attempt-a").is_none());
    }

    #[test]
    fn capture_ack_rejects_mismatched_duplicate_or_invented_authority_fields() {
        let good = br#"{"kind":"rustc-capture-ack","attempt":"a","capture":"c"}"#;
        assert!(capture_ack(good, "a", "c").is_some());
        assert!(capture_ack(good, "different", "c").is_none());
        assert!(capture_ack(good, "a", "different").is_none());
        for frame in [
            br#"{"kind":"rustc-complete","attempt":"a","capture":"c"}"#.as_slice(),
            br#"{"kind":"rustc-capture-ack","attempt":"a","capture":"c","capture":"c"}"#,
            br#"{"kind":"rustc-capture-ack","attempt":"a","capture":"c","publish":true}"#,
            br#"{"kind":"rustc-capture-ack","attempt":"a"}"#,
            br#"{"kind":"rustc-capture-ack","attempt":"a","capture":null}"#,
        ] {
            assert!(capture_ack(frame, "a", "c").is_none());
        }
    }

    #[test]
    fn actual_capture_socket_requires_the_matching_post_capture_ack() {
        use std::io::{BufRead, BufReader, Write};
        use std::time::Duration;
        for reply in [
            Some("{\"kind\":\"rustc-capture-ack\",\"attempt\":\"a\",\"capture\":\"c\"}\n"),
            Some("{\"kind\":\"rustc-capture-ack\",\"attempt\":\"a\",\"capture\":\"other\"}\n"),
            Some("{\"kind\":\"rustc-capture-ack\",\"attempt\":\"a\",\"capture\":\"c\"}"),
            None,
        ] {
            let dir = crate::test_util::private_tempdir();
            let path = dir.path().join("capture.sock");
            let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
                .build()
                .unwrap();
            let acknowledged =
                rabs_asupersync::daemon_runtime::block_on_top_level(&runtime, async {
                    let listener = asupersync::net::unix::UnixListener::bind(&path)
                        .await
                        .unwrap();
                    let peer = std::thread::spawn(move || {
                        let socket = std::os::unix::net::UnixStream::connect(path).unwrap();
                        socket
                            .set_read_timeout(Some(Duration::from_secs(5)))
                            .unwrap();
                        let mut socket = BufReader::new(socket);
                        let mut line = String::new();
                        socket.read_line(&mut line).unwrap();
                        let receipt: Value = serde_json::from_str(&line).unwrap();
                        assert_eq!(receipt["kind"], "rustc-captured");
                        assert_eq!(receipt["attempt"], "a");
                        assert_eq!(receipt["capture"], "c");
                        assert_eq!(receipt["publication_authorized"], false);
                        if let Some(reply) = reply {
                            socket.get_mut().write_all(reply.as_bytes()).unwrap();
                        }
                    });
                    let (socket, _) = listener.accept().await.unwrap();
                    let mut socket = super::super::EdgeStream::with_capacity(
                        super::super::FRAME_READ_BUFFER_BYTES,
                        socket,
                    );
                    let acknowledged = acknowledge_capture(&mut socket, "a", "c").await.is_some();
                    peer.join().unwrap();
                    acknowledged
                });
            assert_eq!(
                acknowledged,
                reply.is_some_and(|reply| reply.ends_with('\n') && !reply.contains("other"))
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shared_edge_paths() -> Arc<CanonicalPaths> {
        use std::os::unix::fs::DirBuilderExt;

        let owner = Arc::new(crate::test_util::private_tempdir());
        let mappings = [
            "/__rabs/workspace",
            "/__rabs/cargo-home",
            "/__rabs/toolchain",
            "/__rabs/out/cargo",
            "/__rabs/home",
        ]
        .into_iter()
        .enumerate()
        .map(|(index, visible)| {
            let backing = owner.path().join(index.to_string());
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&backing)
                .unwrap();
            (PathBuf::from(visible), backing)
        })
        .collect();
        CanonicalPaths::new(owner, mappings)
            .unwrap()
            .require_closed_dependency_execution()
            .unwrap()
    }

    fn shared_edge_tls() -> (
        tempfile::TempDir,
        rabs_asupersync::worker_transport::TlsFiles,
    ) {
        // Public fixture-only PEM pair from Asupersync revision
        // 78b64636e99fea4ea2d868096576021dd3b8e519, tests/fixtures/tls/server.{crt,key}.
        // This test loads the real listener configuration and proves ownership;
        // it does not connect a worker or claim mutual-TLS handshake coverage.
        const CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----
MIIDfTCCAmWgAwIBAgIUMZzMJ3NK/wivEV0AwjZDNkssbEswDQYJKoZIhvcNAQEL
BQAwWTELMAkGA1UEBhMCVVMxDTALBgNVBAgMBFRlc3QxDTALBgNVBAcMBFRlc3Qx
GDAWBgNVBAoMD0FzdXBlclN5bmMgVGVzdDESMBAGA1UEAwwJbG9jYWxob3N0MB4X
DTI2MDQxNzE1MzU0OVoXDTI3MDQxNzE1MzU0OVowWTELMAkGA1UEBhMCVVMxDTAL
BgNVBAgMBFRlc3QxDTALBgNVBAcMBFRlc3QxGDAWBgNVBAoMD0FzdXBlclN5bmMg
VGVzdDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A
MIIBCgKCAQEA03m4ymChRuwkz/8f4NmC3bV9ULUgokYvES6txVgT/AfiVi6UvjXq
gRiPuYaApQHd2p++QjbajOtzSyF2jA4ppV+38Fp9p5oZ8I/lQjKNf5iHB8avfR4u
JHI657nVLkaZEzEDtUppbyNqGvImLiPl988IVE7GvKv0wsqILDNMzHZ0rRyCN8X3
EPNieyLQLHktFyS/mgMo9gOhSFScIvqDugFn8Jnughjf1pA0sKP+MkPqNhOqb5Z7
80J3CY7eWpSjAce/4lhVil5Shw1GGgcF/akUOhW/NPSpSXakMDziMppE3vdiuq3x
CuUo3RjxLTEDMZMNenmxzkJrl6qFbDwwrQIDAQABoz0wOzAaBgNVHREEEzARggls
b2NhbGhvc3SHBH8AAAEwHQYDVR0OBBYEFNd3Kvfz9xQK6XoMh+x6NQ4ic/1pMA0G
CSqGSIb3DQEBCwUAA4IBAQBNe7cm2OHxsDazdxpM5cdmm0SNJyylB7PA/UiW5U77
FAdLCY7ZLTPea2JtwvYd5CEsIwxoFMVVUvVob+XZ/z6gmEOR/uoU35ZYQRr33mra
4j4QQN/DCwLJZcphPBG3pOJ/YJnfH/eK27rPedBBnW4ToqUkpvLJ/6JFwVZqfg1t
64y7WiDWjrsPcSAu8IyarftzYcS3oburaCIVIwmBCsXiqBE8JQnR+ugWFDRpcFm2
EbIZ9RGthziUAqaMII0tLrtmtqfo3WGYk2U6vCFBjPPELt1xdXc4XdKd9NGKdsZg
H9r88mCrkoRF5+i212Whkr3HEgmespDlar+lXr9CdYA8
-----END CERTIFICATE-----
";
        const PRIVATE_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDTebjKYKFG7CTP
/x/g2YLdtX1QtSCiRi8RLq3FWBP8B+JWLpS+NeqBGI+5hoClAd3an75CNtqM63NL
IXaMDimlX7fwWn2nmhnwj+VCMo1/mIcHxq99Hi4kcjrnudUuRpkTMQO1SmlvI2oa
8iYuI+X3zwhUTsa8q/TCyogsM0zMdnStHII3xfcQ82J7ItAseS0XJL+aAyj2A6FI
VJwi+oO6AWfwme6CGN/WkDSwo/4yQ+o2E6pvlnvzQncJjt5alKMBx7/iWFWKXlKH
DUYaBwX9qRQ6Fb809KlJdqQwPOIymkTe92K6rfEK5SjdGPEtMQMxkw16ebHOQmuX
qoVsPDCtAgMBAAECggEAA4HuVbT6l9GM3sJNhg41hHXhKTiH3Qkq+K78hNxsIG8F
Cwbkwq7kP9XndF1Nvu7j/h9OKYz9XP7+v41DiRknCa4nv93QXbpJmdrZI5rxC9+8
xZ0/BeU9QK+AWJ2VcpoLKe1TMWuVihldRiskBPnlc5HEgpl35GM5wQ1Y6trC+FUq
6i6rfk7byVp87hsJXwPnwD+JKGQHX8TK9VLOt2I0DTdPPfTn9OwWpuMXYn5M6mdv
WT5fqa0feOil/fJAzSiP74GEpEjuXF7SQQoK7wcFyuuANnpGlSmtxek8bSmkBdfE
rlvVw6asVdwKH9nJ410ZhME6NOUXGn+qQg4ru1NXBQKBgQDzxz843wkRr2mp3XEj
dIqIwY8OJ+N5VzphftHkJlAAkG7oiu3+v+2nlgKSTRBaujbMwbJ8/V1/UjuNCrMl
DYo+lBeI28ic2+z2QH3wWJoPp83wLrplW/IB+EU3E/v39u1QEvhzswf3yu93g3yf
ZaO9vqE0iLcUXxGEaRqhVCHZBwKBgQDeE+MD4E8gNW7OYPCt4kJNoVoDa7iWd+M4
OTKivvswooolmty1KCJe4bP1YvG/F+FeS7Og1aiVd8jDO1Ooe5YHJnURJ6Ist5W3
r8Njolk4w0ygKduwpdfOReLr9OhRvm7kwJHdBD+Hm7h2u9bJnlchr4fgc7EwBMt0
jdfFmKy/qwKBgQCQSoQSXnmYvTIWuBrKeKWzEpZhM50B6m6E3LLRjxfVbagn/mum
WOYLRtBY1kJy4TukcJX8Q19/CCZ1cjrdGKmWJsPTXvvcVJRqoXupslfmIlXT72Sm
sAiLv+8ADdUbTU3kEoZ6vSJfOgAJxosSMe/8VIRIew+agDb3H9sCWLD8KwKBgQDG
bAZeJEEOii9i/oKNGqgbLJt8ivb2mk/OoGx5tSJCpjfAucmRozZyiD9+dNWC5Bdd
ZU4t2jkys0ASECQDWckGwnm+xibExZNj+AsgLqKBcR45zKyZ/NQBXbgPE1ewEfKL
OPQbAfyxcZUzoUmcA3negzNofHZIbUBL96Be0Lco2QKBgFJ6j9+xMwsseuXcMS7Z
9L2bHZBRM2wWT8X/Q9Vb7NUQszwGOW66CAYj7FwYLQopwn1c0WILapNDKMMynpMQ
w4A6Ocebs4nRz++9jSWop0dGQk+1rOMAGJSsHFR3c4doTmDkrjDRes/KixqxcKms
LLP5zfllg2HIttG0BDm4D3jF
-----END PRIVATE KEY-----
";
        let root = crate::test_util::private_tempdir();
        let certificate = root.path().join("fixture.pem");
        let private_key = root.path().join("fixture.key");
        std::fs::write(&certificate, CERTIFICATE).unwrap();
        std::fs::write(&private_key, PRIVATE_KEY).unwrap();
        let tls = rabs_asupersync::worker_transport::TlsFiles {
            ca: certificate.clone(),
            certificate,
            private_key,
        };
        tls.acceptor()
            .expect("fixture must load the production TLS acceptor");
        (root, tls)
    }

    #[test]
    fn canonical_edges_share_service_pool_without_environment_or_request_override() {
        use super::super::{CanonicalActivity, CanonicalBinding, CanonicalRemote};
        use crate::coord::live::CoordLive;

        const CHILD: &str = "RABS_TEST_SHARED_CANONICAL_EDGE";
        const TEST: &str = "edge::server::rustc_request::tests::canonical_edges_share_service_pool_without_environment_or_request_override";
        const COMPLETE: &str = "shared-canonical-edge-ownership-verified";
        if std::env::var_os(CHILD).is_none() {
            // Configure the actual environment reader in a private subprocess;
            // never mutate this parallel test harness's process environment.
            let (_tls_owner, tls) = shared_edge_tls();
            let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = reserved.local_addr().unwrap();
            let pin: String = tls
                .local_identity()
                .unwrap()
                .fingerprint
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args(["--exact", TEST, "--nocapture"])
                .env_clear()
                .env(CHILD, "1")
                .env(
                    "RABS_DEPENDENCY_WORKERS_JSON",
                    json!([{
                        "listen":address.to_string(),
                        "worker_id":"service-worker",
                        "worker_spki_sha256":pin,
                    }])
                    .to_string(),
                )
                .env("RABS_COORD_TLS_CA", &tls.ca)
                .env("RABS_COORD_TLS_CERT", &tls.certificate)
                .env("RABS_COORD_TLS_KEY", &tls.private_key);
            drop(reserved);
            let result = command.output().unwrap();
            assert!(
                result.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            );
            assert!(
                String::from_utf8_lossy(&result.stdout).contains(COMPLETE),
                "the child must run and complete this test, not an empty filter"
            );
            return;
        }

        let state = crate::test_util::private_tempdir();
        let pool = RemoteDependencies::from_canonical_environment(state.path())
            .unwrap()
            .unwrap();
        let coord = Arc::new(CoordLive::new());
        let binding = |remote| CanonicalBinding {
            paths: shared_edge_paths(),
            activity: CanonicalActivity::new(),
            remote,
        };
        let executions = SharedRemoteExecutions::new(pool.worker_count());
        let first_binding = binding(CanonicalRemote::Shared {
            remote: Some(Arc::clone(&pool)),
            executions: Some(Arc::clone(&executions)),
        });
        let second_binding = binding(CanonicalRemote::Shared {
            remote: Some(Arc::clone(&pool)),
            executions: Some(Arc::clone(&executions)),
        });
        let first_state = state.path().join("first-operation-shadow");
        let second_state = state.path().join("second-operation-shadow");
        let first = first_binding
            .live_edge(LiveDependencyLane::new(Arc::clone(&coord)), &first_state)
            .unwrap();
        let second = second_binding
            .live_edge(LiveDependencyLane::new(Arc::clone(&coord)), &second_state)
            .unwrap();
        // Sharing the exact owner also shares its pending-action map, worker
        // occupancy/cooldown and durable-admission transports. A separately
        // parsed equivalent JSON configuration would have different ownership.
        assert!(Arc::ptr_eq(first.remote.as_ref().unwrap(), &pool));
        assert!(Arc::ptr_eq(second.remote.as_ref().unwrap(), &pool));
        assert!(Arc::ptr_eq(
            first.shared_executions.as_ref().unwrap(),
            &executions
        ));
        assert!(Arc::ptr_eq(
            second.shared_executions.as_ref().unwrap(),
            &executions
        ));
        assert_eq!(first.remote_worker_count(), 1);
        assert_eq!(second.remote_configuration(), first.remote_configuration());
        assert!(!Arc::ptr_eq(&first.facts, &second.facts));
        assert!(!Arc::ptr_eq(
            first.canonical.as_ref().unwrap(),
            second.canonical.as_ref().unwrap()
        ));
        assert!(!first_state.exists());
        assert!(!second_state.exists());
        first_binding
            .activity
            .seal_and_wait(std::time::Duration::ZERO, || false)
            .unwrap();
        assert!(first_binding.activity.admit().is_none());
        let other_session = second_binding.activity.admit().unwrap();
        assert_eq!(second_binding.activity.active_sessions(), 1);
        drop(other_session);

        // A service that selected local-only remains local-only even though
        // valid operator worker variables are present in this process.
        let local_state = state.path().join("local-operation-shadow");
        let local = binding(CanonicalRemote::Shared {
            remote: None,
            executions: None,
        })
        .live_edge(LiveDependencyLane::new(Arc::clone(&coord)), &local_state)
        .unwrap();
        assert_eq!(local.remote_worker_count(), 0);
        assert!(local.remote_configuration().is_none());
        assert!(local.shared_executions.is_none());
        for remote_protocol in [Value::Null, json!(1)] {
            let request = json!({
                "kind":"rustc-request", "remote_protocol":remote_protocol,
                "argv":["/__rabs/toolchain/bin/rustc", "--crate-name=leaf"],
                "cwd":"/__rabs/cargo-home/registry/src/index/leaf-1.0.0",
                "env":[["RABS_DEPENDENCY_WORKERS_JSON", "[{\"worker_id\":\"project-worker\"}]"]],
                "workers":[{"worker_id":"project-worker", "listen":"127.0.0.1:19082"}],
                "dependency_worker":{"worker_id":"project-worker"},
                "local_capture_allowed":true,
            });
            let Decided::Reply(reply) = decide(&local, &request) else {
                panic!("project frame cannot obtain an executor or start input preparation");
            };
            let reply: Value = serde_json::from_str(&reply).unwrap();
            assert_eq!(reply["decision"], "pass-through");
            assert_eq!(
                reply["reason"],
                "canonical-project-executors-require-isolated-dependency-execution"
            );
            assert_eq!(reply["compiler_skip_authorized"], false);
            assert!(local.remote_configuration().is_none());
        }
        assert!(!local_state.exists());

        // Standalone canonical operation behavior remains explicit: its own
        // binding reads operator configuration once and owns a separate pool.
        // Join the service listener before a new owner binds the same endpoint;
        // retained Arc/configuration identity remains observable after shutdown.
        executions.shutdown().unwrap();
        pool.shutdown().unwrap();
        let standalone_state = state.path().join("standalone-shadow");
        let standalone = binding(CanonicalRemote::FromEnvironment)
            .live_edge(LiveDependencyLane::new(coord), &standalone_state)
            .unwrap();
        assert_eq!(
            standalone.remote_configuration(),
            first.remote_configuration()
        );
        assert!(!Arc::ptr_eq(standalone.remote.as_ref().unwrap(), &pool));
        assert!(standalone_state.join("dependency-workers").is_dir());
        standalone.remote.as_ref().unwrap().shutdown().unwrap();
        println!("{COMPLETE}");
    }

    #[test]
    fn project_code_cannot_enable_local_capture_by_claiming_a_remote_protocol() {
        use crate::coord::live::CoordLive;
        use std::os::unix::fs::DirBuilderExt;

        let owner = Arc::new(crate::test_util::private_tempdir());
        let roots = [
            "/__rabs/workspace",
            "/__rabs/cargo-home",
            "/__rabs/toolchain",
            "/__rabs/out/cargo",
            "/__rabs/home",
        ];
        let mappings = roots
            .iter()
            .enumerate()
            .map(|(index, visible)| {
                let backing = owner.path().join(index.to_string());
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&backing)
                    .unwrap();
                (PathBuf::from(visible), backing)
            })
            .collect();
        let paths = CanonicalPaths::new(Arc::clone(&owner), mappings)
            .unwrap()
            .require_closed_dependency_execution()
            .unwrap();
        // A genuine coordinator with no worker (or CAS) configured. Neither
        // source nor compiler exists: this denial must precede observation.
        let coord = Arc::new(CoordLive::new());
        let live = LiveEdge::canonical(LiveDependencyLane::new(coord), paths);
        for protocol in [Value::Null, json!(0), json!(1), json!(2)] {
            let request = json!({
                "kind":"rustc-request", "remote_protocol":protocol,
                "wait_for_inflight":true,
                "argv":["/__rabs/toolchain/bin/rustc", "--crate-name=leaf"],
                "cwd":"/__rabs/cargo-home/registry/src/index/leaf-1.0.0",
                "env":[], "local_capture_allowed":true, "canonical_project_executors":false,
            });
            let Decided::Reply(reply) = decide(&live, &request) else {
                panic!("project executor must not obtain a local attempt, hit or warming task");
            };
            let reply: Value = serde_json::from_str(&reply).unwrap();
            assert_eq!(reply["decision"], "pass-through");
            assert_eq!(
                reply["reason"],
                "canonical-project-executors-require-isolated-dependency-execution"
            );
            assert_eq!(reply["compiler_skip_authorized"], false);
            for absent in ["attempt", "action_key", "env"] {
                assert!(reply.get(absent).is_none(), "{reply}");
            }
        }
        for index in 0..roots.len() {
            assert_eq!(
                std::fs::read_dir(owner.path().join(index.to_string()))
                    .unwrap()
                    .count(),
                0
            );
        }
    }

    #[test]
    fn preparing_facts_has_neither_action_identity_nor_execution_or_install_authority() {
        for (facts, reason) in [
            (PendingFacts::Toolchain, "toolchain-facts-pending"),
            (PendingFacts::Package, "package-facts-pending"),
            (PendingFacts::Dependencies, "dependency-facts-pending"),
            (PendingFacts::RemoteToolchain, "remote-toolchain-pending"),
        ] {
            let Decided::Reply(reply) = preparing("leaf", facts) else {
                panic!("preparation must release the request lane without ownership");
            };
            let reply: Value = serde_json::from_str(&reply).unwrap();
            assert_eq!(reply["kind"], "rustc-decision");
            assert_eq!(reply["decision"], "preparing");
            assert_eq!(reply["reason"], reason);
            assert_eq!(reply["compiler_skip_authorized"], false);
            assert_eq!(reply["materialization_started"], false);
            for absent in ["action_key", "attempt", "env"] {
                assert!(
                    reply.get(absent).is_none(),
                    "{absent} is not a readiness fact"
                );
            }
        }
    }

    #[test]
    fn request_parsing_is_strict_and_hex_round_trips() {
        let good = json!({
            "kind": "rustc-request", "argv": ["/t/bin/rustc", "--crate-name", "x"],
            "cwd": "/w", "env": [["HOME", "/h"], ["CARGO_PKG_NAME", "x"]],
        });
        let parsed = parse_request(&good).unwrap();
        assert_eq!(parsed.env.len(), 2);
        assert_eq!(observation(&parsed).env_names, vec!["CARGO_PKG_NAME"]);
        for bad in [
            json!({"argv": [], "cwd": "/w", "env": []}),
            json!({"argv": ["/r", 7], "cwd": "/w", "env": []}),
            json!({"argv": ["/r"], "cwd": "/w", "env": [["ONLY_NAME"]]}),
            json!({"argv": ["/r"], "env": []}),
        ] {
            assert!(parse_request(&bad).is_none(), "{bad}");
        }
        let bytes = b"{\"artifact\":\"/x\"}\n\xff".to_vec();
        assert_eq!(unhex(&hex(&bytes)).unwrap(), bytes);
        assert!(unhex("abc").is_none());
        assert!(unhex("zz").is_none());
    }

    #[test]
    fn decisions_name_the_crate_in_either_argv_spelling() {
        let argv = |args: &[&str]| args.iter().map(|&arg| arg.to_owned()).collect::<Vec<_>>();
        assert_eq!(
            crate_name(&argv(&[
                "/r",
                "--crate-name",
                "serde_json",
                "--edition=2021"
            ])),
            "serde_json"
        );
        assert_eq!(crate_name(&argv(&["/r", "--crate-name=itoa"])), "itoa");
        // Malformed or probe invocations still log, with an explicit unknown.
        assert_eq!(crate_name(&argv(&["/r", "--crate-name"])), "?");
        assert_eq!(crate_name(&argv(&["/r", "-vV"])), "?");
    }

    #[test]
    fn in_flight_is_a_non_owning_retry_not_a_hit_or_execution() {
        let Decided::Reply(reply) =
            decision_reply(LiveDecision::InFlight, "key", "leaf", true, false)
        else {
            panic!("a follower must not retain an attempt or install capability");
        };
        let reply: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(reply["kind"], "rustc-decision");
        assert_eq!(reply["decision"], "wait");
        assert_eq!(reply["action_key"], "key");
        assert_eq!(reply["compiler_skip_authorized"], false);
        assert_eq!(reply["materialization_started"], false);
        assert!(reply.get("attempt").is_none());
        assert!(reply.get("env").is_none());
    }

    #[test]
    fn only_opted_in_contention_waits_and_faults_remain_pass_through() {
        for (decision, opted_in) in [
            (LiveDecision::InFlight, false),
            (LiveDecision::PassThrough("store unavailable".into()), true),
        ] {
            let Decided::Reply(reply) = decision_reply(decision, "key", "leaf", opted_in, false)
            else {
                panic!("no execution or output ownership on refusal");
            };
            let reply: Value = serde_json::from_str(&reply).unwrap();
            assert_eq!(reply["decision"], "pass-through");
            assert_eq!(reply["compiler_skip_authorized"], false);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn captured_run_record_controls_live_environment_not_request_fields() {
        use crate::coord::live::CoordLive;
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, Instant};

        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        let cargo = root.join("cargo");
        let package = cargo.join("registry/src/fixture-index/demo-1.0.0");
        let generated = root.join("build/demo/out");
        let output = root.join("target/deps");
        let toolchain = root.join("toolchain");
        let compiler = toolchain.join("bin/rustc");
        for directory in [
            package.clone(),
            generated.clone(),
            output.clone(),
            toolchain.join("bin"),
            toolchain.join("lib/rustlib/x86_64-unknown-linux-gnu/lib"),
        ] {
            std::fs::create_dir_all(directory).unwrap();
        }
        std::fs::write(
            package.join("lib.rs"),
            b"pub const LABEL: &str = env!(\"BUILD_LABEL\");\n",
        )
        .unwrap();
        std::fs::write(
            generated.parent().unwrap().join("root-output"),
            generated.to_str().unwrap(),
        )
        .unwrap();
        std::fs::write(
            generated.parent().unwrap().join("output"),
            b"cargo::rustc-env=BUILD_LABEL=pinned\n",
        )
        .unwrap();
        // Only identity probes are scripted. No fake compile or publication is
        // credited here: the assertion exercises the real live admission path.
        std::fs::write(
            &compiler,
            concat!(
                "#!/bin/sh\ncase \"$1\" in\n",
                "-vV) printf 'rustc fixture\\nhost: x86_64-unknown-linux-gnu\\n';;\n",
                "--print) bin=${0%/*}; printf '%s\\n' \"${bin%/*}\";;\n",
                "*) exit 99;;\nesac\n",
            ),
        )
        .unwrap();
        std::fs::set_permissions(&compiler, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut request = json!({
            "kind":"rustc-request",
            "argv":[compiler.to_str().unwrap(), "--crate-name=demo", "--crate-type=lib",
                "--emit=metadata,dep-info", "--out-dir", output.to_str().unwrap(),
                "--cap-lints=allow", "--error-format=json", package.join("lib.rs").to_str().unwrap()],
            "cwd":package.to_str().unwrap(),
            "env":[["CARGO_HOME", cargo.to_str().unwrap()],
                ["CARGO_MANIFEST_DIR", package.to_str().unwrap()], ["CARGO_PKG_NAME", "demo"],
                ["OUT_DIR", generated.to_str().unwrap()], ["BUILD_LABEL", "pinned"],
                ["UNDECLARED", "ambient"]],
        });
        let cas = Arc::new(crate::janitor::store::mount_and_reconcile(&root.join("cas")).unwrap());
        let coord = Arc::new(CoordLive::with_cas(cas));
        coord
            .acquire_boot_authority("build-script-environment-fixture")
            .unwrap();
        coord.mark_up();
        let live = LiveEdge::new(LiveDependencyLane::new(coord));
        let env = constructed_environment(&parse_request(&request).unwrap().env);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match live.facts.toolchain(&compiler, &env) {
                Ok(_) => break,
                Err(FactsMiss::Pending) => {
                    assert!(Instant::now() < deadline, "fixture toolchain did not warm");
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("fixture toolchain: {error}"),
            }
        }
        let Decided::Execute { reply, attempt } = decide(&live, &request) else {
            panic!("a captured custom rustc-env must reach live execution admission");
        };
        assert!(
            attempt
                .execution_env()
                .contains(&("BUILD_LABEL".into(), "pinned".into()))
        );
        assert!(
            attempt
                .execution_env()
                .contains(&("UNDECLARED".into(), "ambient".into()))
        );
        let reply: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(reply["compiler_skip_authorized"], false);
        drop(attempt);
        request["env"][4][1] = json!("stale");
        request["build_script_output"] = json!("cargo::rustc-env=BUILD_LABEL=stale\n");
        let Decided::Reply(reply) = decide(&live, &request) else {
            panic!("wire fields cannot replace the captured run record");
        };
        let reply: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(reply["decision"], "pass-through");
        assert!(
            reply["reason"]
                .as_str()
                .unwrap()
                .contains("LIVE_DEP_REFUSED_ENV")
        );
        assert_eq!(std::fs::read_dir(output).unwrap().count(), 0);
    }
}
