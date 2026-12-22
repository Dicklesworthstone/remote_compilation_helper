//! The live registry and Git dependency lane (bd-14t4j / bd-k52xe): the first
//! production caller of `submit_action` → dispatch → `commit_offer`, and the
//! first path on which a verified cache answer may replace a compiler run.
//!
//! ## Roles
//!
//! The edge observes a wrapper request and computes its exact key
//! (`rabs_key::live_dependency`). This lane then either
//!
//! - **serves**: the committed result passes the coordinator's serving gate
//!   AND the live evidence/sampling floor, its canonical transcript is bound
//!   to the committed observable digest, and every declared output was
//!   installed through the existing verified materializer; or
//! - **executes privately**: the action is submitted to the ONE coordinator
//!   actor registry, a durable generation/attempt/lease is admitted for the
//!   edge host's local executor, and the subscriber's own compiler run IS
//!   that attempt. Its outputs are harvested, uploaded, and offered through
//!   the coordinator-only publication gate. A first offer commits; a
//!   matching later offer appends verification evidence (the trust ladder
//!   the sampling floor counts); a different result quarantines the action.
//!
//! Nothing here creates a second state machine: actor, attempt, lease,
//! publication, serving and sampling are the existing ones.
//!
//! ## Local executor
//!
//! The edge host is admitted as a worker (`edge-local:<host>`, boot
//! generation = coordinator term, incarnation = coordinator incarnation).
//! Its attempts run unsandboxed in the subscriber's own target tree, which
//! is exactly what the key's isolation component states. Evidence from it
//! is `ReproducibleSameWorker` at best.

use crate::coord::action_actor::{JoinRequest, SubscriptionRequirements};
use crate::coord::live::{
    ActionSubmission, CoordLive, ExpectedOutputs, ServeError, ServeMode, ServeOutcome,
    SubmissionRefusal, load_manifest, read_live_object, store_blob_with_compression_policy,
    store_small_blobs_packed,
};
use crate::edge::live_facts::{
    DependencyFacts, FileSig, GENERATED_ROOT, PACKAGE_ROOT, PackageFacts, ToolchainGuard,
    digest_stable, native_snapshot_root, read_stable,
};
use rabs_action::state_machines::AttemptState;
use rabs_cas::blob_store::{DurabilityPolicy, PutLimits, put_if_absent};
use rabs_cas::compression_policy::{CpuPressure, MIN_COMPRESS_BYTES, ObjectClass};
use rabs_cas::digest_set::{DigestRequest, digest_set};
use rabs_cas::manifest_codec::encode_manifest_v1;
use rabs_cas::metadata_store::{ActionEntryRow, RabsMetadataStore, SqlValue, digest_key};
use rabs_cas::publication::{
    OfferPreparedActionResult, PublicationOutcome, observable_result_digest_v1,
};
use rabs_key::live_dependency::workspace_dependency_cache::{
    CommittedDependencyPolicy, committed_dependency_descriptor_policy,
    uses_committed_dependency_namespace,
};
use rabs_key::live_dependency::{
    DependencyActionPlan, DependencySourceKind, LiveDependencyKey,
    canonicalize_compiler_transcript, canonicalize_placements, check_dependency_cache_read_closure,
    dep_info_closure_violation, metadata_replay_prefix_len, render_compiler_transcript,
};
use rabs_key::output_declarations::OutputClass;
use rabs_key::typed_digest::compute;
use rabs_protocol::descriptor::SubscriberKind;
use rabs_protocol::durable_ids::BuildOperationId;
use rabs_protocol::generation::{AttemptAuthority, WorkerBootGeneration, WorkerIncarnationId};
use rabs_protocol::input_evidence::ActionInputManifest;
use rabs_protocol::raw_bytes::RawBytes;
use rabs_protocol::result_identity::{
    AttemptEvidenceBundle, CanonicalActionResultManifest, LogicalOutput, ObjectId, OutputRole,
    ResultKind, TypedDigest,
};
use rabs_protocol::wire_time::PeerId;
use rabs_protocol::worker_fence::WorkerSessionOffer;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub mod canonical;
pub(crate) mod native_archive;
pub mod native_link;
pub mod remote;
pub(crate) use remote::QualifiedImmutableDependencyLeaf;

mod capture_pins;
mod output_capture;
pub(crate) mod shared_work;
use capture_pins::CapturePins;

/// Decision-receipt kind binding an action key to its canonical
/// transcript object. The binding is verified against the committed
/// observable digest on every read; it is an index, never authority.
pub const LIVE_TRANSCRIPT_RECEIPT: &str = "rabs-live-transcript-v1";
/// Execution lease for one local compile (a duration on the coordinator
/// clock). Dependency compiles are minutes at worst.
const LOCAL_LEASE_TTL_MS: u64 = 4 * 60 * 60 * 1000;
/// Largest output file the lane harvests.
const MAX_OUTPUT_BYTES: u64 = 1024 * 1024 * 1024;
/// Largest stderr transcript the lane publishes (registry dependencies run
/// with capped lints; a large transcript is not this class).
pub const MAX_TRANSCRIPT_BYTES: usize = 1024 * 1024;
/// Borrowed acknowledgment of metadata bytes forwarded during installation.
type MetadataReadyCallback<'a> = &'a mut dyn FnMut(&[u8]) -> Result<(), String>;
/// Encoding tag of the persisted bundle-root bytes. Not `raw`: the file's
/// content id is the derived bundle-root digest, not an ATP object id.
const BUNDLE_ROOT_ENCODING: &str = "artifact-bundle-root-v1";

/// Everything the edge observed and keyed for one request.
#[derive(Debug, Clone)]
pub struct LiveDependencyRequest {
    /// The exact key and its descriptor.
    pub key: LiveDependencyKey,
    /// The planned invocation.
    pub plan: DependencyActionPlan,
    /// The complete package input manifest the key covers.
    pub inputs: ActionInputManifest,
    /// The sealed package bytes and member identities.
    pub package: Arc<PackageFacts>,
    /// Exact dependency candidate inventory and identities.
    pub dependencies: Arc<DependencyFacts>,
    /// The toolchain observation used for this request's key, not a later memo.
    pub toolchain: ToolchainGuard,
    /// `(path, digest)` of every extern the key covers.
    pub externs: Vec<(String, TypedDigest)>,
    /// Driver-owned namespace/backing capability. Ordinary wrapper requests
    /// cannot construct it. Remote requests carry only the logical context;
    /// this owner remains on the coordinator for observation and installation.
    pub canonical_paths: Option<Arc<canonical::CanonicalPaths>>,
}

impl LiveDependencyRequest {
    fn is_execution_only(&self) -> bool {
        self.plan.source_kind == DependencySourceKind::WorkspaceExecutionOnly
    }

    fn verify_read_closure(&self) -> Result<(), String> {
        if committed_dependency_descriptor_policy(&self.key.descriptor).is_some()
            || uses_committed_dependency_namespace(&self.key.descriptor)
        {
            return Err(
                "committed dependencies require their retained isolated remote proof".into(),
            );
        }
        if self.plan.source_kind.is_workspace() {
            return Err(
                "workspace actions require an independently isolated remote compiler".into(),
            );
        }
        if self.plan.canonical_cargo != self.canonical_paths.is_some() {
            return Err("canonical compiler plan lacks its retained driver capability".into());
        }
        if let Some(paths) = &self.canonical_paths {
            paths.require_local_capture()?;
            if self.plan.generated_root.is_some()
                || !self.plan.native_roots.is_empty()
                || self
                    .plan
                    .execution_env
                    .iter()
                    .any(|(name, _)| name == "OUT_DIR")
            {
                return Err(
                    "canonical-generated-inputs-require-isolated-dependency-execution".into(),
                );
            }
        }
        check_dependency_cache_read_closure(&self.plan.invocation)
            .map_err(|refusal| refusal.to_string())?;
        self.verify_output_contract()
    }

    /// Remote archive authority comes only from the retained, internally
    /// constructed validation owner. A caller-supplied descriptor or remote
    /// policy string alone can never relax the unsandboxed local guard.
    fn verify_enforced_read_closure(
        &self,
        remote: Option<&remote::RemoteValidation>,
    ) -> Result<(), String> {
        if self.plan.canonical_cargo != self.canonical_paths.is_some() {
            return Err("canonical compiler plan lacks its retained driver capability".into());
        }
        match remote {
            Some(remote) => remote.verify_read_closure(self),
            None => self.verify_read_closure(),
        }
    }

    fn verify_output_contract(&self) -> Result<(), String> {
        let expected = if self.plan.source_kind.is_workspace() {
            rabs_key::output_derivation::derive_workspace_output_declarations(
                &self.plan.invocation,
                &self.plan.host_triple,
            )
        } else {
            rabs_key::output_derivation::derive_dependency_output_declarations(
                &self.plan.invocation,
                &self.plan.host_triple,
            )
        }
        .map_err(|error| error.to_string())?;
        if expected.canonical_bytes() != self.plan.outputs.canonical_bytes() {
            return Err(
                "LIVE_DEP_OUTPUTS: declared outputs differ from the compiler invocation".into(),
            );
        }
        Ok(())
    }

    fn verify_toolchain(&self) -> Result<(), String> {
        let physical = self.io_plan()?;
        self.toolchain
            .verify_unchanged(Path::new(&physical.compiler))
    }

    /// Bind rustc's binary dep-info to the retained keyed inventory. Neither a
    /// wrapper-reported path nor an existing file can supply this authority.
    /// Dependency placement is projected back only through this action's plan;
    /// canonical namespaces additionally require their retained driver mapping.
    fn contains_binary_input(&self, virtual_path: &str) -> bool {
        if !self.plan.records_binary_dependencies() {
            return false;
        }
        let logical = self
            .plan
            .placement_mappings()
            .into_iter()
            .find_map(|(real, virtual_root)| {
                virtual_path
                    .strip_prefix(&format!("{virtual_root}/"))
                    .map(|relative| format!("{real}/{relative}"))
            })
            .unwrap_or_else(|| virtual_path.to_owned());
        let physical = match &self.canonical_paths {
            Some(paths) => match paths.physical(Path::new(&logical)) {
                Ok(path) => path,
                Err(_) => return false,
            },
            None => PathBuf::from(logical),
        };
        self.toolchain.contains_sysroot_file(&physical)
            || self.dependencies.directories.iter().any(|directory| {
                directory
                    .artifacts
                    .iter()
                    .any(|artifact| Path::new(&artifact.path) == physical)
            })
    }

    fn io_plan(&self) -> Result<std::borrow::Cow<'_, DependencyActionPlan>, String> {
        match &self.canonical_paths {
            Some(paths) => paths.project_plan(&self.plan).map(std::borrow::Cow::Owned),
            None => Ok(std::borrow::Cow::Borrowed(&self.plan)),
        }
    }

    fn output_directory(&self) -> Result<PathBuf, String> {
        match &self.canonical_paths {
            Some(paths) => paths.physical(Path::new(&self.plan.out_dir)),
            None => Ok(PathBuf::from(&self.plan.out_dir)),
        }
    }

    fn installation_outputs(&self) -> Result<ExpectedOutputs, String> {
        match &self.canonical_paths {
            Some(paths) => Ok(ExpectedOutputs::CanonicalCargo {
                paths: self.plan.output_names().into_iter().collect(),
                working_directory: self.plan.cwd.as_bytes().to_vec(),
                mappings: paths.output_mappings()?,
            }),
            None => Ok(expected_outputs(&self.plan)),
        }
    }

    fn verify_package(&self) -> Result<(), String> {
        let physical = self.io_plan()?;
        self.package
            .verify_unchanged(Path::new(&physical.source_root))?;
        self.package.verify_generated_disjoint(&physical)
    }

    fn verify_canonical_surface(
        &self,
        surface: rabs_sandbox::leak_scanner::Surface,
        bytes: &[u8],
    ) -> Result<(), String> {
        match &self.canonical_paths {
            Some(paths) => {
                let roots = paths.backing_roots();
                let (first, rest) = roots
                    .split_first()
                    .ok_or("missing canonical backing roots")?;
                verify_canonical_surface_free_of_roots(surface, bytes, first, rest)
            }
            None => verify_canonical_surface_free_of_staging_roots(surface, bytes, &self.plan),
        }
    }
}

/// One output now present in the subscriber's out-dir with known bytes.
#[derive(Debug, Clone)]
pub struct KnownOutput {
    /// Absolute path.
    pub path: PathBuf,
    /// Identity observed after the bytes were established.
    pub sig: FileSig,
    /// CAS object id of the bytes.
    pub digest: TypedDigest,
}

impl KnownOutput {
    /// A digest established by a stable read is still valid only for the
    /// same regular file generation at this subscriber's destination.
    fn verify_generation(&self) -> Result<(), String> {
        let metadata = std::fs::symlink_metadata(&self.path)
            .map_err(|error| format!("installed output {}: {error}", self.path.display()))?;
        if !metadata.is_file() || FileSig::of(&metadata) != self.sig {
            return Err(format!(
                "installed output {} changed during delivery",
                self.path.display()
            ));
        }
        Ok(())
    }
}

/// The materializer has returned, so another writer may already have replaced
/// an output. A fresh metadata signature alone cannot be paired with the old
/// committed digest: doing so would poison the edge's file-digest memo and key
/// a later compiler invocation against bytes it never received. Establish both
/// through the same stable read, or refuse this hit without publishing a memo.
fn known_installed_output(path: &Path, expected: &TypedDigest) -> Result<KnownOutput, String> {
    let (sig, digest) = digest_stable(path)
        .map_err(|error| format!("installed output {}: {error}", path.display()))?;
    if &digest != expected {
        return Err(format!(
            "installed output {} no longer matches its committed object",
            path.display()
        ));
    }
    Ok(KnownOutput {
        path: path.to_path_buf(),
        sig,
        digest,
    })
}

/// After early notification, Cargo may already be compiling against the
/// installed metadata. Require that exact generation through tail delivery.
fn output_after_metadata(
    path: &Path,
    expected: &TypedDigest,
    head: &[KnownOutput],
) -> Result<KnownOutput, String> {
    if let Some(known) = head.iter().find(|output| output.path == path) {
        if &known.digest != expected {
            return Err("installed metadata does not match the terminal manifest".into());
        }
        known.verify_generation()?;
        return Ok(known.clone());
    }
    known_installed_output(path, expected)
}

fn committed_output<'a>(
    manifest: &'a CanonicalActionResultManifest,
    path: &Path,
) -> Result<&'a LogicalOutput, String> {
    path.file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| {
            manifest
                .logical_outputs
                .iter()
                .find(|output| output.virtual_path.as_bytes() == name.as_bytes())
        })
        .ok_or_else(|| "installed output is not in the manifest".into())
}

/// Exact notification readiness shared by cached and freshly published results.
/// The coordinator's adapter has already re-read each dep-info file against its
/// subscriber derivation (or canonical Cargo identity) under the full destination
/// reservation. Metadata also needs its exact committed, nonempty bytes here.
fn verify_metadata_head(
    plan: &DependencyActionPlan,
    manifest: &CanonicalActionResultManifest,
    files: &[PathBuf],
) -> Result<Vec<KnownOutput>, String> {
    let expected_head: std::collections::BTreeMap<_, _> = plan
        .outputs
        .declarations
        .iter()
        .filter(|output| {
            matches!(
                output.class,
                OutputClass::ProvisionalMetadata | OutputClass::DepInfo
            )
        })
        .map(|output| (output.virtual_path.as_bytes(), output_role(output.class)))
        .collect();
    let mut verified = Vec::new();
    let mut installed_head = std::collections::BTreeMap::new();
    for path in files {
        let committed = committed_output(manifest, path)?;
        if expected_head.get(committed.virtual_path.as_bytes()) != Some(&committed.role) {
            return Err("metadata phase installed an undeclared head role".into());
        }
        if committed.role == OutputRole::ProvisionalMetadata {
            let installed = known_installed_output(path, &committed.object.0)?;
            if installed.sig.size() == 0 {
                return Err("zero-length metadata cannot authorize compiler notification".into());
            }
            verified.push(installed);
        }
        installed_head.insert(committed.virtual_path.as_bytes(), committed.role);
    }
    if installed_head != expected_head || files.len() != expected_head.len() {
        return Err("metadata notification head outputs are not all installed".into());
    }
    Ok(verified)
}

/// Register only physically installed nonempty metadata of an eligible
/// published producer. External leaves also require retained remote proof.
fn remember_committed_metadata(
    coord: &Arc<CoordLive>,
    request: &LiveDependencyRequest,
    manifest: &CanonicalActionResultManifest,
    manifest_key: &str,
    installed: &[KnownOutput],
    remote: Option<&remote::RemoteValidation>,
) -> Result<(), String> {
    let Some(paths) = &request.canonical_paths else {
        return if request.plan.source_kind.is_workspace() {
            Err("missing canonical installation owner".into())
        } else {
            Ok(())
        };
    };
    paths.remember_committed_outputs(coord, request, manifest, manifest_key, installed, remote)
}

fn remember_committed_installation(
    coord: &Arc<CoordLive>,
    request: &LiveDependencyRequest,
    manifest: &CanonicalActionResultManifest,
    manifest_key: &str,
    result: &InstallResult,
    remote: Option<&remote::RemoteValidation>,
) -> Result<(), String> {
    if let InstallResult::Served { installed, .. }
    | InstallResult::ServedWithStdout { installed, .. } = result
        && let Some(paths) = &request.canonical_paths
    {
        paths.remember_committed_outputs(
            coord,
            request,
            manifest,
            manifest_key,
            installed,
            remote,
        )?;
    }
    Ok(())
}

/// The lane's answer to one request.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum LiveDecision {
    /// Every gate passes and the complete output plan is prepared; nothing
    /// is written until the subscriber commits to waiting for the install
    /// (so a subscriber that gave up can never race a delayed writer).
    Hit(PendingServe),
    /// Run the compiler as this admitted attempt, then complete it.
    Execute(LocalAttempt),
    /// Reserved private worker execution, awaiting subscriber acceptance.
    Remote(remote::PendingRemote),
    /// One service-owned private execution shared by independently consenting
    /// subscribers. The offer itself grants no destination write authority.
    SharedRemote(remote::PendingSharedRemote),
    /// Another subscriber owns this action's dispatch. No execution or
    /// destination writer was admitted for this request. A bounded follower
    /// may resubmit its original request; the edge must reobserve its inputs
    /// and all serving gates rather than treating leader completion as a hit.
    InFlight,
    /// Run the compiler unobserved (reason code).
    PassThrough(String),
}

/// A previewed hit awaiting the subscriber's acceptance.
#[derive(Debug)]
pub struct PendingServe {
    coord: Arc<CoordLive>,
    request: LiveDependencyRequest,
    manifest: CanonicalActionResultManifest,
    manifest_key: String,
    canonical_transcript: Vec<u8>,
    transcript_id: TypedDigest,
    remote_validation: Option<remote::RemoteValidation>,
}

/// The result of installing an accepted hit.
#[derive(Debug)]
pub enum InstallResult {
    /// Every declared output is installed and verified; replay the
    /// transcript and skip the compiler.
    Served {
        /// Exact stderr bytes for this subscriber's out-dir.
        transcript: Vec<u8>,
        /// Installed outputs (dep-info excluded: it is derived).
        installed: Vec<KnownOutput>,
    },
    /// Every declared output is installed and verified; replay BOTH stdout and
    /// stderr byte-identically and skip the tool (used by exact final links).
    ServedWithStdout {
        /// Exact stdout bytes for this subscriber.
        stdout: Vec<u8>,
        /// Exact stderr bytes for this subscriber.
        transcript: Vec<u8>,
        /// Installed outputs.
        installed: Vec<KnownOutput>,
    },
    /// A gate changed between preview and install; nothing was written.
    Declined(String),
    /// The synchronous install failed. It has returned, so no writer
    /// remains; the caller may run the compiler over the target tree.
    Fault(String),
    /// Metadata was installed for early notification. Cargo may have started
    /// consumers, so even a settled writer must never authorize local fallback.
    ExposedFault(String),
    /// A native archive was installed. Retrying a quick-append invocation
    /// would append its members again, so settled output exposure is terminal.
    OutputExposedFault(String),
}

fn install_fault(reason: String, metadata_exposed: bool) -> InstallResult {
    if metadata_exposed {
        InstallResult::ExposedFault(reason)
    } else {
        InstallResult::Fault(reason)
    }
}

/// Finish only after the synchronous materializer and output verification have
/// returned. Recheck the SAME package/generated-input observations used for
/// keying, not a refreshed memo. A local hit has no RemoteValidation to do this
/// for it. Dependency observations exclude this action's exact declared output
/// names, so its own writes are permitted without accepting changed inputs.
fn finish_installation(
    dependencies: &DependencyFacts,
    package: &PackageFacts,
    plan: &DependencyActionPlan,
    transcript: Vec<u8>,
    installed: Vec<KnownOutput>,
) -> InstallResult {
    if let Err(reason) = package
        .verify_unchanged(Path::new(&plan.source_root))
        .and_then(|()| package.verify_generated_disjoint(plan))
    {
        // Writes have finished: this is a settled failure, not an unwritten
        // decline. Return neither the transcript nor known-output identities
        // under the stale key. Never undo outputs another writer may now own.
        return InstallResult::Fault(format!(
            "package inputs changed during installation: {reason}"
        ));
    }
    if let Err(reason) = dependencies.verify_unchanged() {
        return InstallResult::Fault(format!(
            "dependency inputs changed during installation: {reason}"
        ));
    }
    for output in &installed {
        if let Err(reason) = output.verify_generation() {
            return InstallResult::Fault(reason);
        }
    }
    InstallResult::Served {
        transcript,
        installed,
    }
}

impl PendingServe {
    /// The exact action key.
    #[must_use]
    pub fn action_key(&self) -> &TypedDigest {
        &self.request.key.action_key
    }

    /// Exact committed result captured with the preview's bound transcript.
    #[must_use]
    pub fn manifest_key(&self) -> &str {
        &self.manifest_key
    }

    /// Terminal check outputs are delivered only as a complete result. Their
    /// required metadata file may be empty and never starts a dependent unit.
    #[must_use]
    pub fn supports_metadata(&self) -> bool {
        self.request.plan.source_kind != DependencySourceKind::WorkspaceTerminalMetadata
    }

    fn verify_inputs(&self) -> Result<(), String> {
        self.request
            .verify_enforced_read_closure(self.remote_validation.as_ref())?;
        if let Some(validation) = &self.remote_validation {
            validation.verify(&self.request)?;
        }
        self.request.verify_toolchain()?;
        self.request.verify_package()?;
        self.request.dependencies.verify_unchanged()?;
        self.verify_transcript()
    }

    /// Preview retains verified bytes, but not permanent permission to replay
    /// them. Recheck the binding and logical quarantine at each delivery
    /// frontier, including after private output staging released the store.
    fn verify_transcript(&self) -> Result<(), String> {
        let cas = self.coord.live_cas().ok_or("no CAS mounted")?;
        let mut store = cas.store().lock().map_err(|_| "store lock poisoned")?;
        if bound_transcript_id(&mut *store, &self.manifest).as_ref() != Some(&self.transcript_id) {
            return Err("committed compiler transcript is unavailable or quarantined".into());
        }
        Ok(())
    }

    /// Install the complete result before replaying any stderr.
    #[must_use]
    pub fn install(self) -> InstallResult {
        self.install_inner(None)
    }

    /// Deliver the exact metadata transcript prefix once its committed files
    /// are verified in place. The callback must acknowledge forwarding those
    /// bytes before returning; the terminal transcript contains only the suffix.
    /// A callback error or any later failure permanently prohibits fallback.
    #[must_use]
    pub fn install_with_metadata(
        self,
        mut metadata_ready: impl FnMut(&[u8]) -> Result<(), String>,
    ) -> InstallResult {
        self.install_inner(Some(&mut metadata_ready))
    }

    fn install_inner(self, mut metadata_ready: Option<MetadataReadyCallback<'_>>) -> InstallResult {
        if let Err(reason) = self.verify_inputs() {
            return InstallResult::Declined(reason);
        }
        let expected = match self.request.installation_outputs() {
            Ok(expected) => expected,
            Err(reason) => return InstallResult::Declined(reason),
        };
        let physical = match self.request.io_plan() {
            Ok(physical) => physical,
            Err(reason) => return InstallResult::Declined(reason),
        };
        let transcript = render_compiler_transcript(&self.canonical_transcript, &self.request.plan);
        let prefix_len = if metadata_ready.is_some() {
            match metadata_replay_prefix_len(&transcript, &self.request.plan) {
                Ok(prefix) => prefix,
                Err(reason) => return InstallResult::Declined(reason.into()),
            }
        } else {
            None
        };
        let mut metadata_exposed = false;
        let mut verified_head = Vec::new();
        let outcome = {
            let mut notify = |files: &[PathBuf]| -> Result<(), String> {
                // Sticky before any verification or callback: the coordinator
                // has already made metadata visible in the target namespace.
                metadata_exposed = true;
                self.verify_inputs()?;
                verified_head = verify_metadata_head(&self.request.plan, &self.manifest, files)?;
                // Recheck the original observations after reading every head
                // file; no refreshed memo can bless a changed package/input.
                self.verify_inputs()?;
                remember_committed_metadata(
                    &self.coord,
                    &self.request,
                    &self.manifest,
                    &self.manifest_key,
                    &verified_head,
                    self.remote_validation.as_ref(),
                )?;
                self.verify_transcript()?;
                for output in &verified_head {
                    output.verify_generation()?;
                }
                let callback = metadata_ready.as_mut().ok_or("missing metadata receiver")?;
                callback(&transcript[..prefix_len.ok_or("missing metadata prefix")?])
            };
            self.coord.serve_cached_result(
                &self.request.key.action_key,
                &self.manifest_key,
                Path::new(&physical.out_dir),
                &expected,
                now_micros(),
                if prefix_len.is_some() {
                    Some(&mut notify)
                } else {
                    None
                },
            )
        };
        match outcome {
            Ok(ServeOutcome::Served { files }) => {
                let mut installed = Vec::with_capacity(files.len());
                for path in &files {
                    let committed = match committed_output(&self.manifest, path) {
                        Ok(output) => output,
                        Err(reason) => return install_fault(reason, metadata_exposed),
                    };
                    if committed.role == OutputRole::DepInfo {
                        continue;
                    };
                    match output_after_metadata(path, &committed.object.0, &verified_head) {
                        Ok(output) => installed.push(output),
                        Err(reason) => return install_fault(reason, metadata_exposed),
                    }
                }
                // The synchronous writer has returned. A toolchain update
                // during installation cannot authorize a skip under the old
                // key; report a settled failure, never uncertain fallback.
                if let Err(reason) = self.request.verify_toolchain() {
                    return install_fault(reason, metadata_exposed);
                }
                if let Some(validation) = &self.remote_validation
                    && let Err(reason) = validation.verify(&self.request)
                {
                    return install_fault(reason, metadata_exposed);
                }
                if let Err(reason) = self.verify_transcript() {
                    return install_fault(reason, metadata_exposed);
                }
                let result = finish_installation(
                    &self.request.dependencies,
                    &self.request.package,
                    &physical,
                    transcript[if metadata_exposed {
                        prefix_len.unwrap_or(0)
                    } else {
                        0
                    }..]
                        .to_vec(),
                    installed,
                );
                if let Err(reason) = remember_committed_installation(
                    &self.coord,
                    &self.request,
                    &self.manifest,
                    &self.manifest_key,
                    &result,
                    self.remote_validation.as_ref(),
                ) {
                    return install_fault(reason, metadata_exposed);
                }
                // Input verification and producer registration can perform
                // more I/O. Check again at the actual transcript return edge.
                if let Err(reason) = self.verify_transcript() {
                    return install_fault(reason, metadata_exposed);
                }
                match result {
                    InstallResult::Fault(reason) => install_fault(reason, metadata_exposed),
                    result => result,
                }
            }
            Ok(other) if metadata_exposed => InstallResult::ExposedFault(format!("{other:?}")),
            Ok(other) => InstallResult::Declined(format!("{other:?}")),
            Err(error) => {
                metadata_exposed |= matches!(error, ServeError::MetadataExposed { .. });
                install_fault(error.to_string(), metadata_exposed)
            }
        }
    }
}

fn expected_outputs(plan: &DependencyActionPlan) -> ExpectedOutputs {
    ExpectedOutputs::WithDepInfo {
        paths: plan.output_names().into_iter().collect::<BTreeSet<_>>(),
        mappings: plan
            .placement_mappings()
            .into_iter()
            .filter(|(real, _)| real == &plan.out_dir || plan.records_binary_dependencies())
            .map(|(real, canonical)| (canonical.into_bytes(), real.into_bytes()))
            .collect(),
    }
}

fn mappings_for_plan(plan: &DependencyActionPlan) -> Vec<(String, String)> {
    let mut mappings = vec![(PACKAGE_ROOT.to_owned(), plan.source_virtual_root())];
    if plan.generated_root.is_some() {
        mappings.push((GENERATED_ROOT.to_owned(), plan.generated_virtual_root()));
    }
    for index in 0..plan.native_roots.len() {
        mappings.push((
            native_snapshot_root(index),
            plan.native_input_virtual_root(index),
        ));
    }
    mappings
}

/// What happened to a completed local attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompletionOutcome {
    /// First result for this key.
    Committed,
    /// Matched the committed result; verification evidence appended.
    Verified,
    /// Diverged from the committed result; the action is quarantined.
    Quarantined,
    /// Nothing was offered (reason).
    NotPublished(String),
    /// The offer was refused by the publication gate (reason).
    Refused(String),
}

impl CompletionOutcome {
    /// Stable label for receipts.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::Verified => "verified",
            Self::Quarantined => "quarantined",
            Self::NotPublished(_) => "not-published",
            Self::Refused(_) => "refused",
        }
    }
}

/// The subscriber's report of the compiler process it ran.
#[derive(Debug, Clone)]
pub struct CompletionReport {
    /// Exit code for a normal exit.
    pub exit_code: Option<i32>,
    /// Terminating signal, if any.
    pub signal: Option<i32>,
    /// Everything the compiler wrote to stdout.
    pub stdout: Vec<u8>,
    /// Everything the compiler wrote to stderr.
    pub stderr: Vec<u8>,
}

/// A complete immutable result, not yet an action publication. Capture has
/// finished ALL reads from the subscriber's input/output tree. The opaque
/// owner keeps the attempt alive without a store lock or blocking-lane permit.
/// Dropping it settles the attempt without publishing, including on disconnect.
#[derive(Debug)]
pub struct CapturedLocalAttempt {
    attempt: ExecutionAttempt,
    result: CapturedLocalResult,
}

#[derive(Debug)]
struct CapturedLocalResult {
    offer: OfferPreparedActionResult,
    transcript: ObjectId,
    manifest_key: String,
    known: Vec<KnownOutput>,
    // Pins every stored capture object through publication.
    pins: CapturePins,
    // Copies the CAS does not hold yet; `store_staged` makes them durable.
    staged: Vec<StagedCaptureObject>,
}

/// One capture object held privately until publication (bd-lxmfd). Cargo is
/// released by the custody receipt, so only copying belongs before it: the
/// fsyncs, location rows and pins happen in `store_staged` after the ACK, and
/// a capture that is never acknowledged leaves nothing in the CAS.
#[derive(Debug)]
enum StagedCaptureObject {
    Output(Box<output_capture::StagedCapture>),
    Bytes(Vec<u8>),
    Metadata { bytes: Vec<u8>, class: ObjectClass },
    BundleRoot(Vec<LogicalOutput>),
}

impl CapturedLocalResult {
    /// Make every staged object durable and pinned before publication. Small
    /// replay metadata shares a bounded pack; larger metadata uses compression.
    /// Publication re-verifies the complete durable closure afterward.
    fn store_staged(&mut self, cas: &crate::janitor::store::LiveCas) -> Result<(), String> {
        let mut small_metadata = Vec::new();
        for object in std::mem::take(&mut self.staged) {
            match object {
                StagedCaptureObject::Output(capture) => {
                    output_capture::publish_output(cas, &capture, &mut self.pins)?;
                }
                StagedCaptureObject::Bytes(bytes) => {
                    put_bytes(cas, &bytes, &mut self.pins)?;
                }
                StagedCaptureObject::Metadata { bytes, class } => {
                    if (bytes.len() as u64) < MIN_COMPRESS_BYTES {
                        small_metadata.push(bytes);
                    } else {
                        put_metadata(cas, &bytes, class, &mut self.pins)?;
                    }
                }
                StagedCaptureObject::BundleRoot(outputs) => {
                    put_bundle_root(cas, &outputs, &mut self.pins)?;
                }
            }
        }
        put_small_metadata(cas, &small_metadata, &mut self.pins)?;
        if let Some(snapshot) = &self.offer.evidence.incremental_snapshot {
            let mut store = cas.store().lock().map_err(|_| "store lock poisoned")?;
            let durable = store
                .object_durably_located(&snapshot.0)
                .map_err(|error| format!("check incremental snapshot: {error:?}"))?;
            if !durable {
                return Err("incremental snapshot manifest is not durably located in CAS".into());
            }
            self.pins.protect(&mut *store, &snapshot.0)?;
        }
        Ok(())
    }
}

/// Stage bytes for publication, returning the identity they will be stored under.
fn stage_bytes(staged: &mut Vec<StagedCaptureObject>, bytes: Vec<u8>) -> Result<ObjectId, String> {
    let id = object_id(&bytes)?;
    staged.push(StagedCaptureObject::Bytes(bytes));
    Ok(ObjectId(id))
}

/// Only manifests and transcripts use encoded storage: their live readers
/// verify decoded logical bytes. Artifact and evidence readers retain their
/// existing raw representation contract.
fn stage_metadata(
    staged: &mut Vec<StagedCaptureObject>,
    bytes: Vec<u8>,
    class: ObjectClass,
) -> Result<ObjectId, String> {
    let id = object_id(&bytes)?;
    staged.push(StagedCaptureObject::Metadata { bytes, class });
    Ok(ObjectId(id))
}

impl CapturedLocalAttempt {
    /// Action whose exact outputs were captured.
    #[must_use]
    pub fn action_key(&self) -> &TypedDigest {
        self.attempt.action_key()
    }

    /// Admitted execution identity, never supplied by the completion report.
    #[must_use]
    pub fn attempt_hex(&self) -> String {
        self.attempt.attempt_hex()
    }

    /// Content identity of the captured canonical result manifest. The CAS
    /// stores it, durably, only when [`Self::publish`] runs after the ACK.
    #[must_use]
    pub fn manifest_key(&self) -> &str {
        &self.result.manifest_key
    }

    /// Publish the captured CAS objects through the existing coordinator gate.
    /// This performs no reads from the subscriber's mutable target or inputs.
    /// The transport must obtain the capture acknowledgment before calling it.
    pub fn publish(mut self) -> (CompletionOutcome, Vec<KnownOutput>) {
        let result = self.attempt.publish_captured(self.result);
        self.attempt.settle();
        match result {
            Ok(outcome) => outcome,
            Err(reason) => (CompletionOutcome::NotPublished(reason), Vec::new()),
        }
    }
}

/// Coordinator-side handle for the live dependency lane.
#[derive(Debug, Clone)]
pub struct LiveDependencyLane {
    coord: Arc<CoordLive>,
    worker: Arc<Mutex<Option<WorkerSessionOffer>>>,
}

static OPERATION_SERIAL: AtomicU64 = AtomicU64::new(1);

fn now_micros() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_micros()),
    )
    .unwrap_or(i64::MAX)
}

fn host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "localhost".to_owned())
}

fn object_id(bytes: &[u8]) -> Result<TypedDigest, String> {
    digest_set(bytes, DigestRequest::default(), None)
        .map(|digests| digests.atp_content_id)
        .map_err(|error| format!("digest: {error:?}"))
}

/// Durably store and pin one object under the same per-object store lock.
fn put_bytes(
    cas: &crate::janitor::store::LiveCas,
    bytes: &[u8],
    pins: &mut CapturePins,
) -> Result<ObjectId, String> {
    let id = object_id(bytes)?;
    let mut store = cas.store().lock().map_err(|_| "store lock poisoned")?;
    pins.protect(&mut *store, &id)?;
    put_if_absent(
        cas.layout(),
        &mut *store,
        &id,
        &mut &bytes[..],
        PutLimits {
            max_logical_bytes: Some(bytes.len() as u64),
            expected_size: Some(bytes.len() as u64),
        },
        DurabilityPolicy::FULL,
    )
    .map_err(|error| format!("put: {error:?}"))?;
    Ok(ObjectId(id))
}

/// Pack newly captured small replay objects only after custody acknowledgment.
/// Reuse verified durable copies instead of repeatedly putting a shared empty
/// transcript into every result's pack: one live common member must not retain
/// an ever-growing family of otherwise obsolete backing files.
fn put_small_metadata(
    cas: &crate::janitor::store::LiveCas,
    metadata: &[Vec<u8>],
    pins: &mut CapturePins,
) -> Result<(), String> {
    if metadata.is_empty() {
        return Ok(());
    }
    let mut store = cas.store().lock().map_err(|_| "store lock poisoned")?;
    let mut pending = Vec::new();
    let mut seen = BTreeSet::new();
    for bytes in metadata {
        let id = object_id(bytes)?;
        if !seen.insert(digest_key(&id)) {
            continue;
        }
        pins.protect(&mut *store, &id)?;
        let locations = store
            .object_locations(&id)
            .map_err(|error| format!("metadata locations: {error:?}"))?;
        if locations.is_empty() {
            // Pack validation (`validate_pack_ranges`) intentionally prohibits
            // zero-length pack members (`PackError::EmptyMember`), and storing
            // empty blobs raw also prevents a shared empty transcript from
            // pinning unrelated action backing packs during GC.
            if bytes.is_empty() {
                put_if_absent(
                    cas.layout(),
                    &mut *store,
                    &id,
                    &mut bytes.as_slice(),
                    PutLimits {
                        max_logical_bytes: Some(0),
                        expected_size: Some(0),
                    },
                    DurabilityPolicy::FULL,
                )
                .map_err(|error| format!("put empty small metadata: {error:?}"))?;
            } else {
                pending.push((id, bytes.as_slice()));
            }
            continue;
        }
        // The reader chooses among all nonquarantined copies. Only when all
        // are durable can its successful read prove we may reuse the result
        // without introducing a new durable representation.
        if locations.iter().all(|(_, _, durable)| *durable)
            && read_live_object(&mut *store, &id, bytes.len() as u64)
                .map_err(|error| format!("read metadata: {error:?}"))?
                .as_deref()
                == Some(bytes.as_slice())
        {
            continue;
        }
        // Existing but unavailable/volatile copies do not justify another
        // pack. Repair with the ordinary independently verified raw writer.
        put_if_absent(
            cas.layout(),
            &mut *store,
            &id,
            &mut bytes.as_slice(),
            PutLimits {
                max_logical_bytes: Some(bytes.len() as u64),
                expected_size: Some(bytes.len() as u64),
            },
            DurabilityPolicy::FULL,
        )
        .map_err(|error| format!("repair small metadata: {error:?}"))?;
    }
    if pending.len() > 1 {
        // The store lock spans both pack publication and all member locations.
        // Capture pins protect members; their current backing dependency is
        // part of every GC snapshot before this lock can be released.
        store_small_blobs_packed(cas.layout(), &mut *store, &pending, DurabilityPolicy::FULL)
            .map_err(|error| format!("pack small metadata: {error:?}"))?;
    } else if let Some((id, bytes)) = pending.pop() {
        put_if_absent(
            cas.layout(),
            &mut *store,
            &id,
            &mut &bytes[..],
            PutLimits {
                max_logical_bytes: Some(bytes.len() as u64),
                expected_size: Some(bytes.len() as u64),
            },
            DurabilityPolicy::FULL,
        )
        .map_err(|error| format!("put small metadata: {error:?}"))?;
    }
    Ok(())
}

/// Publish replay metadata through the existing compression policy, under
/// the same logical-object pin as a raw capture. Compression happens only
/// after custody acknowledgment and never changes publication identity.
fn put_metadata(
    cas: &crate::janitor::store::LiveCas,
    bytes: &[u8],
    class: ObjectClass,
    pins: &mut CapturePins,
) -> Result<(), String> {
    let id = object_id(bytes)?;
    let mut store = cas.store().lock().map_err(|_| "store lock poisoned")?;
    pins.protect(&mut *store, &id)?;
    // This foreground completion path has no local pressure sample. Use the
    // conservative fast profile rather than assuming an idle coordinator.
    store_blob_with_compression_policy(
        cas.layout(),
        &mut *store,
        &id,
        class,
        CpuPressure::Elevated,
        bytes,
        DurabilityPolicy::FULL,
        None,
    )
    .map_err(|error| format!("put metadata: {error:?}"))?;
    Ok(())
}

/// Persist the canonical bundle-root bytes so the derived root is a
/// durably located object with real bytes behind it (publication requires
/// the complete closure, including the root, to be durable).
fn put_bundle_root(
    cas: &crate::janitor::store::LiveCas,
    outputs: &[LogicalOutput],
    pins: &mut CapturePins,
) -> Result<(), String> {
    use std::io::Write;
    let bytes = rabs_key::logical_output_map::bundle_root_bytes(outputs)
        .ok_or("an empty output map has no bundle root")?;
    let root = rabs_key::logical_output_map::compute_bundle_root(outputs)
        .ok_or("an empty output map has no bundle root")?;
    // Held through the write and the location record: a concurrent
    // completion of the same result must not race the staging name.
    let mut store = cas.store().lock().map_err(|_| "store lock poisoned")?;
    pins.protect(&mut *store, &root.0)?;
    if store
        .object_durably_located(&root.0)
        .map_err(|error| format!("{error:?}"))?
    {
        return Ok(());
    }
    let directory = cas.layout().root().join("bundle-roots");
    std::fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
    let hex: String = root
        .0
        .bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let final_path = directory.join(format!("{hex}.{BUNDLE_ROOT_ENCODING}"));
    let staging = directory.join(format!("{hex}.{}.staging", std::process::id()));
    {
        let mut file = std::fs::File::create(&staging).map_err(|error| error.to_string())?;
        file.write_all(&bytes).map_err(|error| error.to_string())?;
        file.sync_all().map_err(|error| error.to_string())?;
    }
    std::fs::rename(&staging, &final_path).map_err(|error| error.to_string())?;
    std::fs::File::open(&directory)
        .and_then(|dir| dir.sync_all())
        .map_err(|error| error.to_string())?;
    let path = final_path.to_str().ok_or("non-UTF-8 CAS root")?;
    store
        .record_object_location(
            &root.0,
            bytes.len() as u64,
            path,
            None,
            BUNDLE_ROOT_ENCODING,
            true,
        )
        .map_err(|error| format!("{error:?}"))
}

fn output_role(class: OutputClass) -> OutputRole {
    match class {
        OutputClass::DepInfo => OutputRole::DepInfo,
        OutputClass::ProvisionalMetadata => OutputRole::ProvisionalMetadata,
        _ => OutputRole::Materializable,
    }
}

/// Resolve the transcript index only while it agrees with the committed
/// observable identity and the logical object has no unresolved quarantine.
/// Physical replica selection cannot release a logical quarantine.
pub(super) fn bound_transcript_id(
    store: &mut dyn RabsMetadataStore,
    manifest: &CanonicalActionResultManifest,
) -> Option<TypedDigest> {
    let rows = store
        .query(
            "SELECT decision FROM decision_receipts WHERE kind = ?1 AND subject = ?2 AND seq = 0",
            &[
                SqlValue::Text(LIVE_TRANSCRIPT_RECEIPT.to_owned()),
                SqlValue::Text(digest_key(&manifest.action_key)),
            ],
        )
        .ok()?;
    let [row] = rows.as_slice() else {
        return None;
    };
    let [SqlValue::Text(object_key)] = row.as_slice() else {
        return None;
    };
    let hex = object_key
        .strip_prefix(rabs_cas::digest_set::ATP_OBJECT_CONTENT_DOMAIN)?
        .strip_prefix(':')?;
    if hex.len() != 64 {
        return None;
    }
    let mut bytes = [0_u8; 32];
    for (index, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(hex.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    let id = TypedDigest {
        algorithm: rabs_protocol::result_identity::DigestAlgorithm::Sha256V1,
        domain: rabs_cas::digest_set::ATP_OBJECT_CONTENT_DOMAIN,
        bytes,
    };
    if observable_result_digest_v1(manifest, &id) != manifest.observable_result_digest {
        return None;
    }
    if !store
        .query(
            "SELECT 1 FROM quarantines WHERE scope = 'logical-object' AND subject = ?1 LIMIT 1",
            &[SqlValue::Text(digest_key(&id))],
        )
        .ok()?
        .is_empty()
    {
        return None;
    }
    Some(id)
}

/// Load only a byte-verified replica of the committed transcript. A corrupt
/// copy is durably excluded before trying another; metadata failures refuse
/// replay rather than forgetting quarantine or returning unverified bytes.
fn load_bound_transcript(
    store: &mut dyn RabsMetadataStore,
    manifest: &CanonicalActionResultManifest,
) -> Option<(TypedDigest, Vec<u8>)> {
    let id = bound_transcript_id(store, manifest)?;
    let transcript = read_live_object(store, &id, MAX_TRANSCRIPT_BYTES as u64).ok()??;
    Some((id, transcript))
}

fn verify_canonical_surface_free_of_staging_roots(
    surface: rabs_sandbox::leak_scanner::Surface,
    bytes: &[u8],
    plan: &DependencyActionPlan,
) -> Result<(), String> {
    verify_canonical_surface_free_of_roots(surface, bytes, &plan.out_dir, &plan.dependency_dirs)
}

fn verify_canonical_surface_free_of_roots(
    surface: rabs_sandbox::leak_scanner::Surface,
    bytes: &[u8],
    out_dir: &str,
    dependency_dirs: &[String],
) -> Result<(), String> {
    let hidden = rabs_sandbox::leak_scanner::HiddenWorld {
        worktree_roots: Vec::new(),
        user_homes: Vec::new(),
        staging_roots: std::iter::once(out_dir.to_owned())
            .chain(
                dependency_dirs
                    .iter()
                    .filter(|root| root.as_str() != out_dir)
                    .cloned(),
            )
            .collect(),
        identities: Vec::new(),
        secret_backing_roots: Vec::new(),
    };
    let findings = rabs_sandbox::leak_scanner::scan_surface(surface, bytes, &hidden, true);
    match rabs_sandbox::leak_scanner::disposition(&findings) {
        rabs_sandbox::leak_scanner::ScanDisposition::CanonicalAuthorityHolds => Ok(()),
        other => Err(format!(
            "leak scanner refused {surface:?} after placement canonicalization: {other:?}"
        )),
    }
}

impl LiveDependencyLane {
    /// Qualify exact observed candidates against this operation's installations
    /// and the coordinator's current committed producer lineage.
    pub(crate) fn committed_inputs(
        &self,
        paths: &Arc<canonical::CanonicalPaths>,
        dependencies: Arc<DependencyFacts>,
        policy: CommittedDependencyPolicy,
    ) -> Result<Arc<canonical::CommittedWorkspaceInputs>, String> {
        paths.capture_committed_inputs(&self.coord, dependencies, policy)
    }

    /// The lane over a live coordinator.
    #[must_use]
    pub fn new(coord: Arc<CoordLive>) -> Self {
        Self {
            coord,
            worker: Arc::new(Mutex::new(None)),
        }
    }

    /// Borrow the owning coordinator for live pressure/policy updates.
    #[must_use]
    pub(crate) fn coord(&self) -> &CoordLive {
        &self.coord
    }

    /// Weak coordinator handle for background standby worker pressure observers.
    #[must_use]
    pub(crate) fn coord_weak(&self) -> std::sync::Weak<CoordLive> {
        Arc::downgrade(&self.coord)
    }

    /// Admit (once per coordinator incarnation) the edge host's local
    /// executor as a worker session.
    fn local_worker(&self) -> Result<WorkerSessionOffer, String> {
        let authority = self.coord.authority().ok_or("no coordinator authority")?;
        let mut slot = self.worker.lock().map_err(|_| "worker slot poisoned")?;
        if let Some(offer) = slot.as_ref()
            && offer.boot_generation == WorkerBootGeneration(authority.term)
        {
            return Ok(offer.clone());
        }
        let offer = WorkerSessionOffer {
            worker_peer_id: PeerId(format!("edge-local:{}", host_name())),
            boot_generation: WorkerBootGeneration(authority.term),
            incarnation: WorkerIncarnationId(authority.incarnation_id.0),
            reenrollment_proof: None,
        };
        let (admission, started) = self.coord.admit_worker_session(&offer)?;
        if started.is_none() {
            return Err(format!("local executor not admitted: {admission:?}"));
        }
        *slot = Some(offer.clone());
        Ok(offer)
    }

    /// Preview a hit if a verified, replayable result exists; otherwise
    /// admit one private execution or report its existing dispatch owner.
    /// In-flight is not a cache hit: followers retry through this same preview
    /// and sampling gate, including any additional private verification run.
    #[must_use]
    pub fn decide(&self, request: LiveDependencyRequest) -> LiveDecision {
        if let Err(reason) = request
            .verify_read_closure()
            .and_then(|()| request.verify_toolchain())
        {
            return LiveDecision::PassThrough(reason);
        }
        let request = match self.preview(request, None) {
            Ok(Ok(pending)) => return LiveDecision::Hit(pending),
            Ok(Err(request)) => request,
            // Preview writes no target file, so the compiler may run; it
            // runs unobserved (this request offers no evidence).
            Err(reason) => return LiveDecision::PassThrough(format!("serve-fault: {reason}")),
        };
        match self.begin_execution(request) {
            Ok(Some(attempt)) => LiveDecision::Execute(attempt),
            Ok(None) => LiveDecision::InFlight,
            Err(reason) => LiveDecision::PassThrough(reason),
        }
    }

    /// `Ok(Ok(_))` = servable now; `Ok(Err(request))` = execute privately.
    fn preview(
        &self,
        request: LiveDependencyRequest,
        remote_validation: Option<&remote::RemoteValidation>,
    ) -> Result<Result<PendingServe, LiveDependencyRequest>, String> {
        // An execution-only descriptor coordinates one fresh compiler run. It
        // never authorizes looking up another request's result, even if a
        // stale or externally inserted publication happens to name this key.
        if request.is_execution_only() {
            return Err("workspace execution-only results cannot be previewed".into());
        }
        // Retained codegen publications from an older daemon are immutable
        // history, not current serving authority. Check before any lookup.
        request.verify_enforced_read_closure(remote_validation)?;
        let cas = self.coord.live_cas().ok_or("no CAS mounted")?;
        let key = request.key.action_key.clone();
        let loaded = {
            let mut store = cas.store().lock().map_err(|_| "store lock poisoned")?;
            match store
                .published_manifest_key(&key)
                .map_err(|error| format!("{error:?}"))?
            {
                None => None,
                Some(manifest_key) => {
                    load_manifest(&mut *store, &manifest_key).and_then(|manifest| {
                        load_bound_transcript(&mut *store, &manifest)
                            .map(|(id, transcript)| (manifest_key, manifest, id, transcript))
                    })
                }
            }
        };
        let Some((manifest_key, manifest, transcript_id, canonical_transcript)) = loaded else {
            return Ok(Err(request));
        };
        let expected = request.installation_outputs()?;
        let physical_outputs = request.output_directory()?;
        match self.coord.serve_for_subscriber(
            &key,
            &physical_outputs,
            &expected,
            now_micros(),
            ServeMode::Preview,
        ) {
            Ok(ServeOutcome::Servable) => Ok(Ok(PendingServe {
                coord: Arc::clone(&self.coord),
                request,
                manifest,
                manifest_key,
                canonical_transcript,
                transcript_id,
                remote_validation: remote_validation.cloned(),
            })),
            Ok(_) => Ok(Err(request)),
            Err(error) => Err(error.to_string()),
        }
    }

    fn begin_execution(
        &self,
        request: LiveDependencyRequest,
    ) -> Result<Option<LocalAttempt>, String> {
        let worker = self.local_worker()?;
        self.begin_execution_on(request, &worker, None)
            .map(|attempt| attempt.map(LocalAttempt))
    }

    /// Share singleflight and publication authority without substituting the
    /// edge-local executor for an authenticated remote worker.
    fn begin_execution_on(
        &self,
        request: LiveDependencyRequest,
        worker: &WorkerSessionOffer,
        remote_validation: Option<remote::RemoteValidation>,
    ) -> Result<Option<ExecutionAttempt>, String> {
        request.verify_enforced_read_closure(remote_validation.as_ref())?;
        let key = request.key.action_key.clone();
        let refusal = |error: SubmissionRefusal| format!("submission: {error:?}");
        if self.coord.submitted_actor(&key).map_err(refusal)?.is_some() {
            return Ok(None);
        }
        {
            let cas = self.coord.live_cas().ok_or("no CAS mounted")?;
            let mut store = cas.store().lock().map_err(|_| "store lock poisoned")?;
            store
                .upsert_action_entry(&ActionEntryRow {
                    action_key: key.clone(),
                    key_epoch: request.key.descriptor.key_epoch,
                    projection_epoch: request.key.descriptor.projection_epoch,
                })
                .map_err(|error| format!("action entry: {error:?}"))?;
        }
        let mappings = mappings_for_plan(&request.plan);
        let evidence = request
            .package
            .native
            .iter()
            .enumerate()
            .map(|(index, native)| {
                (
                    request.plan.native_record_virtual_path(index),
                    native.build_script_output.clone(),
                )
            })
            .collect::<Vec<_>>();
        let submission = ActionSubmission::from_snapshot_with_evidence(
            request.key.descriptor.clone(),
            &request.inputs,
            Arc::clone(&request.package.snapshot),
            &mappings,
            &evidence,
        )
        .map_err(refusal)?;
        if submission.key() != key {
            return Err("submission key differs from the edge key".into());
        }
        let join = JoinRequest {
            operation: BuildOperationId(u128::from(
                OPERATION_SERIAL.fetch_add(1, Ordering::Relaxed),
            )),
            kind: SubscriberKind::ForegroundAgent,
            queue_priority: 200,
            deadline_unix_micros: None,
            presentation: compute(
                "rabs.live-dependency.presentation.v1",
                request.plan.out_dir.as_bytes(),
            ),
            requirements: SubscriptionRequirements::unrestricted(),
        };
        self.coord
            .submit_action(submission, join, now_micros(), 0)
            .map_err(refusal)?;
        let Some(serial) = self.coord.claim_submitted_dispatch(&key).map_err(refusal)? else {
            // The atomic dispatch claim, not the optimistic lookup above,
            // arbitrates concurrent requests. Losing it means wait, not a
            // second unobserved compiler run in another subscriber's tree.
            return Ok(None);
        };
        let mut attempt = ExecutionAttempt {
            coord: Arc::clone(&self.coord),
            key,
            serial,
            authority: None,
            request,
            remote_validation,
            incremental_snapshot: None,
            retry_ready: false,
            settled: false,
        };
        let authority = self
            .coord
            .begin_claimed_dispatch(&attempt.key, serial, worker, LOCAL_LEASE_TTL_MS)
            .map_err(refusal)?;
        attempt.authority = Some(authority);
        for state in [
            AttemptState::LeaseAccepted,
            AttemptState::AwaitingInputs,
            AttemptState::Materializing,
            AttemptState::Running,
        ] {
            attempt.advance(state)?;
        }
        Ok(Some(attempt))
    }
}

/// One admitted local execution. Dropping it unsettled drains and
/// finishes the attempt WITHOUT publication. Capturing consumes this owner
/// and retains it until the result is published or abandoned.
#[derive(Debug)]
pub struct LocalAttempt(ExecutionAttempt);

/// A coordinator-owned action attempt bound to its actual admitted executor.
#[derive(Debug)]
struct ExecutionAttempt {
    coord: Arc<CoordLive>,
    key: TypedDigest,
    serial: u64,
    authority: Option<AttemptAuthority>,
    request: LiveDependencyRequest,
    remote_validation: Option<remote::RemoteValidation>,
    /// Optional auxiliary portable incremental snapshot manifest stored in CAS
    /// (invariant I4: attempt evidence only, never part of `ActionKey` or
    /// `CanonicalActionResultManifest`).
    incremental_snapshot: Option<ObjectId>,
    /// The retained authority names a finished, durably fenced attempt. Its
    /// generation/dispatch claim survive until a Retry is admitted or settled.
    retry_ready: bool,
    settled: bool,
}

/// Complete the observed drain and durably retire its dispatch without needing
/// a publication decision. The exact admitted claim is checked at every step.
pub(super) fn settle_completed_dispatch(
    coord: &CoordLive,
    key: &TypedDigest,
    serial: u64,
    authority: &AttemptAuthority,
) -> Result<(), SubmissionRefusal> {
    coord.advance_started_dispatch(key, serial, authority, AttemptState::Draining)?;
    coord.advance_started_dispatch(key, serial, authority, AttemptState::Finished)?;
    settle_finished_dispatch(coord, key, serial, authority)
}

/// A retry-ready owner has already fenced and finished its prior attempt. When
/// no alternate starts, retire that exact generation without replaying drain.
pub(super) fn settle_finished_dispatch(
    coord: &CoordLive,
    key: &TypedDigest,
    serial: u64,
    authority: &AttemptAuthority,
) -> Result<(), SubmissionRefusal> {
    coord.complete_started_dispatch(key, serial, authority)?;
    if !coord.retire_finished_action(key)? {
        return Err(SubmissionRefusal::StaleDispatch);
    }
    Ok(())
}

impl LocalAttempt {
    #[must_use]
    pub fn execution_env(&self) -> &[(String, String)] {
        self.0.execution_env()
    }

    #[must_use]
    pub fn attempt_hex(&self) -> String {
        self.0.attempt_hex()
    }

    #[must_use]
    pub fn action_key(&self) -> &TypedDigest {
        self.0.action_key()
    }

    /// Attach an already-captured quiescent portable incremental snapshot
    /// manifest (`ObjectId` durably located in CAS) as auxiliary attempt
    /// evidence (invariant I4: never affects `ActionKey` or canonical result
    /// manifest identity).
    pub fn attach_incremental_snapshot(&mut self, snapshot_manifest: ObjectId) {
        self.0.incremental_snapshot = Some(snapshot_manifest);
    }

    /// Complete a local execution without a transport handoff.
    pub fn complete(self, report: &CompletionReport) -> (CompletionOutcome, Vec<KnownOutput>) {
        match self.capture(report) {
            Ok(captured) => captured.publish(),
            Err(reason) => (CompletionOutcome::NotPublished(reason), Vec::new()),
        }
    }

    /// Capture caller-owned outputs before acknowledging their custody.
    pub fn capture(self, report: &CompletionReport) -> Result<CapturedLocalAttempt, String> {
        let attempt = self.0;
        let outputs = attempt.request.output_directory()?;
        let result = attempt.capture_result(report, &outputs, None)?;
        Ok(CapturedLocalAttempt { attempt, result })
    }
}

impl ExecutionAttempt {
    /// The constructed environment the compiler must run with.
    #[must_use]
    pub fn execution_env(&self) -> &[(String, String)] {
        &self.request.plan.execution_env
    }

    /// The admitted attempt id (hex), for receipts.
    #[must_use]
    pub fn attempt_hex(&self) -> String {
        self.authority
            .as_ref()
            .map(|authority| format!("{:032x}", authority.attempt_id.0))
            .unwrap_or_default()
    }

    /// The exact action key.
    #[must_use]
    pub fn action_key(&self) -> &TypedDigest {
        &self.key
    }

    fn advance(&self, state: AttemptState) -> Result<(), String> {
        let authority = self.authority.as_ref().ok_or("attempt not admitted")?;
        self.coord
            .advance_started_dispatch(&self.key, self.serial, authority, state)
            .map_err(|error| format!("attempt {state:?}: {error:?}"))
    }

    /// Called only for an actual returned transport failure proving that no
    /// execution request may have reached the worker, never for uncertain
    /// execution, compiler failure, cancellation, or inferred diagnostic text.
    /// The remote owner must then CHECK release of its exact worker session
    /// before dropping that worker reservation and selecting another worker.
    fn prepare_retry(&mut self) -> Result<(), String> {
        if self.settled || self.retry_ready {
            return Err("execution is not an active retry candidate".into());
        }
        let authority = self.authority.as_ref().ok_or("attempt not admitted")?;
        let result = self
            .coord
            .prepare_retry_dispatch(&self.key, self.serial, authority);
        if let Err(error) = result {
            // Failed retirement is not permission to invent a new producer or
            // let Drop silently claim that the old authority was fenced.
            self.abandon();
            return Err(format!("retry retirement: {error:?}"));
        }
        self.retry_ready = true;
        Ok(())
    }

    /// A rejected replacement has not changed the already-fenced owner. The
    /// remote session must also be checked released before treating it settled.
    fn retry_is_settleable(&self) -> bool {
        self.retry_ready && !self.settled
    }

    /// Continue this owner only after the alternate's pinned authentication and
    /// exact session admission. Retain the original request and input witnesses;
    /// fresh observations cannot silently substitute a different action here.
    fn retry_on(&mut self, worker: &WorkerSessionOffer) -> Result<(), String> {
        if self.settled || !self.retry_ready {
            return Err("execution has no retired attempt eligible for retry".into());
        }
        self.request
            .verify_enforced_read_closure(self.remote_validation.as_ref())?;
        self.request.verify_toolchain()?;
        self.request.verify_package()?;
        self.request.dependencies.verify_unchanged()?;
        if let Some(validation) = &self.remote_validation {
            validation.verify(&self.request)?;
        }
        let previous = self.authority.as_ref().ok_or("attempt not admitted")?;
        let authority = self
            .coord
            .begin_retry_dispatch(&self.key, self.serial, previous, worker, LOCAL_LEASE_TTL_MS)
            .map_err(|error| format!("retry admission: {error:?}"))?;
        self.authority = Some(authority);
        self.retry_ready = false;
        for state in [
            AttemptState::LeaseAccepted,
            AttemptState::AwaitingInputs,
            AttemptState::Materializing,
            AttemptState::Running,
        ] {
            self.advance(state)?;
        }
        Ok(())
    }

    /// Execution may still be running remotely. Preserve the abandoned claim
    /// for reconciliation; neither Drop nor caller fallback can invent a drain.
    fn abandon(&mut self) {
        if !self.settled {
            self.settled = true;
            self.coord.release_dispatch_claim(&self.key, self.serial);
        }
    }

    /// Drain → Finished → complete the dispatch → retire the flight, so
    /// the next request for this key can submit a fresh attempt.
    fn settle(&mut self) {
        let _ = self.settle_checked();
    }

    /// A request-owned result may outlive its completed worker lease, but only
    /// after the action was durably retired. This prevents a successful private
    /// result from leaving the next identical request waiting on a dead flight.
    fn settle_checked(&mut self) -> Result<(), String> {
        if self.settled {
            return Ok(());
        }
        self.settled = true;
        let Some(authority) = self.authority.as_ref() else {
            self.coord.release_dispatch_claim(&self.key, self.serial);
            return Err("execution has no admitted authority to retire".into());
        };
        let finished = if self.retry_ready {
            // No replacement was started (no alternate, cancellation, or a
            // refusal). The old attempt is already Finished; retire this same
            // generation instead of trying to transition it through drain twice.
            settle_finished_dispatch(&self.coord, &self.key, self.serial, authority)
        } else {
            settle_completed_dispatch(&self.coord, &self.key, self.serial, authority)
        };
        if finished.is_err() {
            // Leave the reconciliation-required state rather than guess.
            self.coord.release_dispatch_claim(&self.key, self.serial);
        }
        finished.map_err(|error| format!("execution retirement: {error:?}"))
    }

    #[allow(clippy::too_many_lines)]
    fn capture_result(
        &self,
        report: &CompletionReport,
        physical_outputs: &Path,
        remote_receipt: Option<&serde_json::Value>,
    ) -> Result<CapturedLocalResult, String> {
        if self.request.plan.source_kind.is_workspace()
            && (remote_receipt.is_none() || self.remote_validation.is_none())
        {
            return Err("workspace results require authenticated remote capture".into());
        }
        self.request
            .verify_enforced_read_closure(self.remote_validation.as_ref())?;
        self.advance(AttemptState::ProcessExited)?;
        if report.signal.is_some() || report.exit_code != Some(0) {
            return Err(format!(
                "compiler exit {:?} signal {:?}",
                report.exit_code, report.signal
            ));
        }
        if !report.stdout.is_empty() {
            return Err("compiler wrote to stdout".into());
        }
        if report.stderr.len() > MAX_TRANSCRIPT_BYTES {
            return Err("transcript exceeds the class bound".into());
        }
        self.request.verify_toolchain()?;
        let plan = &self.request.plan;
        self.request.verify_package()?;
        self.request.dependencies.verify_unchanged()?;
        let committed_ancestors = match &self.remote_validation {
            Some(validation) => validation.committed_ancestors(&self.request)?,
            None if CommittedDependencyPolicy::from_source_kind(plan.source_kind).is_some()
                || committed_dependency_descriptor_policy(&self.request.key.descriptor)
                    .is_some()
                || uses_committed_dependency_namespace(&self.request.key.descriptor) =>
            {
                return Err(
                    "committed dependency capture has no remote producer capability".into(),
                );
            }
            None => Vec::new(),
        };
        let input_roots = mappings_for_plan(plan);
        let transcript = canonicalize_compiler_transcript(&report.stderr, plan)?;
        self.request.verify_canonical_surface(
            rabs_sandbox::leak_scanner::Surface::CompilerEvents,
            &transcript,
        )?;
        let cas = self.coord.live_cas().ok_or("no CAS mounted")?;
        let authority = self.authority.clone().ok_or("attempt not admitted")?;
        let pins = CapturePins::new(Arc::clone(cas), &authority);
        let mut staged = Vec::new();
        let mut logical_outputs = Vec::with_capacity(plan.outputs.declarations.len());
        let mut known = Vec::new();
        // Lock order is submissions -> store: never advance while holding
        // the store. Each output is copied privately before the next is read.
        self.advance(AttemptState::HarvestingOutputs)?;
        self.advance(AttemptState::UploadingOutputs)?;
        // Keep only signatures and CAS identities, not a Vec containing every
        // complete rlib/rmeta. Native outputs stream through private staging
        // outside the metadata lock. Dep-info still needs the existing bounded
        // parse/placement rewrite; its bytes are released after that one put.
        let mut harvested = Vec::new();
        for declaration in &plan.outputs.declarations {
            let path = physical_outputs.join(&declaration.virtual_path);
            let (sig, object) = if declaration.class == OutputClass::DepInfo {
                let (sig, raw) = read_stable(&path, MAX_OUTPUT_BYTES)
                    .map_err(|error| format!("output {}: {error}", declaration.virtual_path))?;
                if let Some(violation) = dep_info_closure_violation(plan, &raw, |virtual_path| {
                    input_roots.iter().any(|(logical, visible)| {
                        virtual_path.strip_prefix(&format!("{visible}/")).is_some_and(|relative| {
                            self.request.package.snapshot.manifest(logical).is_some_and(|manifest| {
                                matches!(manifest.members.get(relative), Some(rabs_sandbox::snapshot_capture::MemberKind::Regular { .. }))
                            })
                        })
                    }) || self.request.contains_binary_input(virtual_path)
                }) {
                    return Err(format!("closure: {violation}"));
                }
                let bytes = canonicalize_placements(&raw, plan)?;
                self.request.verify_canonical_surface(
                    rabs_sandbox::leak_scanner::Surface::DepInfo,
                    &bytes,
                )?;
                (sig, stage_bytes(&mut staged, bytes)?)
            } else {
                let capture = output_capture::stage_output(cas, &path, MAX_OUTPUT_BYTES)?;
                let captured = capture.known();
                let object = ObjectId(captured.digest.clone());
                let sig = captured.sig;
                staged.push(StagedCaptureObject::Output(Box::new(capture)));
                // Private delivery inode signatures do not describe Cargo's
                // target files. Remember only after a remote install finishes.
                if remote_receipt.is_none() {
                    known.push(captured);
                }
                (sig, object)
            };
            harvested.push((path, sig));
            logical_outputs.push(LogicalOutput {
                role: output_role(declaration.class),
                virtual_path: RawBytes::new(declaration.virtual_path.as_bytes().to_vec()),
                object,
            });
        }
        // Streaming a later artifact must not silently accept a replacement
        // of an earlier output. This check retains the original identities,
        // including dep-info, without rereading or retaining the artifact bytes.
        for (path, sig) in &harvested {
            let metadata = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
            if !metadata.is_file() || FileSig::of(&metadata) != *sig {
                return Err(format!("output {} changed during capture", path.display()));
            }
        }
        // The complete capture must be from one stable input generation, not
        // just start with one. After this barrier publication uses CAS only.
        self.request.verify_package()?;
        self.request.dependencies.verify_unchanged()?;
        self.request.verify_toolchain()?;
        // Nothing below touches the CAS: evidence objects are staged with the
        // outputs and stored by `store_staged` after the custody ACK, each put
        // taking the store lock for itself only, its pin protecting the object
        // until commit. The commit transaction re-verifies the durable closure.
        let (transcript_id, evidence_parts) = {
            staged.push(StagedCaptureObject::BundleRoot(logical_outputs.clone()));
            let transcript_id = stage_metadata(&mut staged, transcript, ObjectClass::Source)?;
            let hex =
                |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
            let snapshot = serde_json::to_vec(&serde_json::json!({
                "kind": "rabs-live-dependency-snapshot-v1",
                "package_root": plan.package_root,
                "source_root": plan.source_root,
                "source_kind": plan.source_kind.as_str(),
                "generated_root": plan.generated_root,
                "build_script_output": self.request.package.build_script_output,
                "package_closure_sha256": hex(&self.request.package.snapshot.closure_digest()),
                "input_manifest": digest_key(&self.request.key.descriptor.action_inputs),
            }))
            .map_err(|error| error.to_string())?;
            let directories = match &self.request.canonical_paths {
                Some(paths) => paths.dependency_facts(&self.request.dependencies.directories)?,
                None => self.request.dependencies.directories.clone(),
            };
            let observed = serde_json::to_vec(&serde_json::json!({
                "kind": "rabs-live-dependency-observed-inputs-v2",
                "externs": self.request.externs.iter()
                    .map(|(path, digest)| serde_json::json!([path, digest_key(digest)]))
                    .collect::<Vec<_>>(),
                "dependency_directories": directories.iter().map(|directory| {
                    serde_json::json!({
                        "path": directory.path,
                        "artifacts": directory.artifacts.iter().map(|artifact| serde_json::json!([artifact.path, digest_key(&artifact.content_digest)])).collect::<Vec<_>>(),
                    })
                }).collect::<Vec<_>>(),
                "compiler": plan.compiler,
                "committed_workspace_ancestors": committed_ancestors.iter().map(|ancestor| {
                    serde_json::json!({
                        "producer": digest_key(&ancestor.producer_action_key),
                        "role": format!("{:?}", ancestor.role),
                        "path": ancestor.virtual_path.escaped(),
                        "object": digest_key(&ancestor.consumed_object.0),
                    })
                }).collect::<Vec<_>>(),
                "out_dir": plan.out_dir,
            }))
            .map_err(|error| error.to_string())?;
            let process = serde_json::to_vec(&serde_json::json!({
                "kind": "rabs-live-dependency-process-v1",
                "exit_code": report.exit_code,
                "stderr_bytes": report.stderr.len(),
                "stderr": digest_key(&object_id(&report.stderr)?),
                "stdout_bytes": report.stdout.len(),
                "remote_delivery": remote_receipt,
            }))
            .map_err(|error| error.to_string())?;
            let provenance = serde_json::to_vec(&serde_json::json!({
                "kind": "rabs-live-dependency-provenance-v1",
                "attempt": format!("{:032x}", authority.attempt_id.0),
                "generation": format!("{:032x}", authority.action_generation.generation_id.0),
                "worker": authority.worker_peer_id.0,
                "finished_unix_micros": now_micros(),
                "rabsd_version": env!("CARGO_PKG_VERSION"),
            }))
            .map_err(|error| error.to_string())?;
            let parts = [
                stage_bytes(&mut staged, snapshot)?,
                stage_bytes(&mut staged, observed)?,
                stage_bytes(&mut staged, process)?,
                stage_bytes(&mut staged, provenance)?,
            ];
            (transcript_id, parts)
        };
        self.advance(AttemptState::VerifyingOutputs)?;

        let declared: Vec<(OutputRole, RawBytes)> = logical_outputs
            .iter()
            .map(|output| (output.role, output.virtual_path.clone()))
            .collect();
        let manifest = CanonicalActionResultManifest {
            action_key: self.key.clone(),
            canonical_descriptor_digest: self.request.key.descriptor_digest.clone(),
            key_epoch: self.request.key.descriptor.key_epoch,
            projection_epoch: self.request.key.descriptor.projection_epoch,
            result_kind: ResultKind::Success,
            artifact_bundle_root: None,
            logical_outputs,
            semantic_result_digest: self.request.key.descriptor_digest.clone(),
            observable_result_digest: self.request.key.descriptor_digest.clone(),
        };
        let evidence = |manifest_id: &ObjectId| AttemptEvidenceBundle {
            action_key: self.key.clone(),
            canonical_result_manifest_id: manifest_id.clone(),
            execution_snapshot_root: evidence_parts[0].clone(),
            observed_input_report: evidence_parts[1].clone(),
            raw_process_and_event_evidence: evidence_parts[2].clone(),
            provenance_receipt: evidence_parts[3].clone(),
            incremental_snapshot: self.incremental_snapshot.clone(),
        };
        // Two passes: stamping fixes the manifest bytes, whose content id
        // the evidence bundle and the offer must then name.
        let stamped = OfferPreparedActionResult::build(
            authority.clone(),
            manifest,
            transcript_id.clone(),
            evidence(&transcript_id),
            transcript_id.clone(),
            transcript_id.0.clone(),
            &declared,
            committed_ancestors.clone(),
        )
        .map_err(|error| format!("offer: {error:?}"))?;
        let manifest_bytes = encode_manifest_v1(&stamped.manifest);
        let evidence_bytes = |manifest_id: &ObjectId| -> Result<Vec<u8>, String> {
            let bundle = evidence(manifest_id);
            let mut value = serde_json::json!({
                "kind": "rabs-attempt-evidence-bundle-v1",
                "action_key": digest_key(&bundle.action_key),
                "manifest": digest_key(&bundle.canonical_result_manifest_id.0),
                "snapshot": digest_key(&bundle.execution_snapshot_root.0),
                "observed_inputs": digest_key(&bundle.observed_input_report.0),
                "process": digest_key(&bundle.raw_process_and_event_evidence.0),
                "provenance": digest_key(&bundle.provenance_receipt.0),
            });
            if let Some(snapshot) = &bundle.incremental_snapshot {
                value["incremental_snapshot"] = serde_json::json!(digest_key(&snapshot.0));
            }
            serde_json::to_vec(&value).map_err(|error| error.to_string())
        };
        let manifest_id =
            stage_metadata(&mut staged, manifest_bytes.clone(), ObjectClass::DepInfo)?;
        let evidence_id = stage_bytes(&mut staged, evidence_bytes(&manifest_id)?)?;
        let offer = OfferPreparedActionResult::build(
            authority,
            stamped.manifest,
            manifest_id.clone(),
            evidence(&manifest_id),
            evidence_id,
            transcript_id.0.clone(),
            &declared,
            committed_ancestors,
        )
        .map_err(|error| format!("offer: {error:?}"))?;
        if encode_manifest_v1(&offer.manifest) != manifest_bytes {
            return Err("re-stamping changed the manifest bytes".into());
        }
        self.advance(AttemptState::PreparedResultOffered)?;
        Ok(CapturedLocalResult {
            offer,
            transcript: transcript_id,
            manifest_key: digest_key(&manifest_id.0),
            known,
            pins,
            staged,
        })
    }

    /// Store a capture's staged objects in this attempt's CAS. Publication
    /// does this itself; a consumer that reads the objects without
    /// publishing (request-owned delivery) must call it first.
    fn store_captured(&self, captured: &mut CapturedLocalResult) -> Result<(), String> {
        let cas = self.coord.live_cas().ok_or("no CAS mounted")?;
        captured.store_staged(cas)
    }

    fn publish_captured(
        &self,
        mut captured: CapturedLocalResult,
    ) -> Result<(CompletionOutcome, Vec<KnownOutput>), String> {
        if self.request.is_execution_only() {
            return Err("workspace execution-only results cannot be published".into());
        }
        self.request
            .verify_enforced_read_closure(self.remote_validation.as_ref())?;
        self.store_captured(&mut captured)?;
        let CapturedLocalResult {
            offer,
            transcript,
            known,
            // Keep the owner through commit AND transcript indexing. The
            // publication/evidence pins are independent of these capture pins.
            pins: _pins,
            ..
        } = captured;
        let cas = self.coord.live_cas().ok_or("no CAS mounted")?;
        let outcome = match self
            .coord
            .commit_offer(&offer, &self.request.key.descriptor_digest)
        {
            Ok(PublicationOutcome::Committed(_)) => {
                self.advance(AttemptState::AcceptedAsWinner)?;
                CompletionOutcome::Committed
            }
            Ok(PublicationOutcome::IdempotentEvidenceAppended) => {
                self.advance(AttemptState::RejectedAsDuplicate)?;
                CompletionOutcome::Verified
            }
            Ok(PublicationOutcome::Quarantined(_)) => {
                self.advance(AttemptState::RejectedAsDivergent)?;
                return Ok((CompletionOutcome::Quarantined, known));
            }
            Err(refusal) => {
                self.advance(AttemptState::RejectedAsStale)?;
                return Ok((CompletionOutcome::Refused(refusal.to_string()), known));
            }
        };
        // Index the transcript for replay. Identical re-records are
        // idempotent; the binding is re-verified on every serve.
        let mut store = cas.store().lock().map_err(|_| "store lock poisoned")?;
        let _ = store.record_decision_receipt(
            LIVE_TRANSCRIPT_RECEIPT,
            &digest_key(&self.key),
            0,
            &digest_key(&transcript.0),
            "canonical stderr transcript of the committed live dependency result",
        );
        Ok((outcome, known))
    }
}

impl Drop for ExecutionAttempt {
    fn drop(&mut self) {
        self.settle();
    }
}

#[cfg(test)]
mod installed_output_tests {
    use super::*;
    use crate::edge::live_facts::LiveFacts;
    use crate::janitor::store::{LiveCas, mount_and_reconcile};
    use rabs_cas::materialization::{
        MaterializationMode, PlannedActionOutput, materialize_action_outputs_prepared,
    };
    use rabs_key::live_dependency::{LiveRustcRequest, plan_dependency_action};

    struct SharedDirectoryInstall {
        _directory: tempfile::TempDir,
        input: PathBuf,
        dependencies: Arc<DependencyFacts>,
        package: Arc<PackageFacts>,
        plan: DependencyActionPlan,
        cas: LiveCas,
        outputs: Vec<PlannedActionOutput>,
    }

    impl SharedDirectoryInstall {
        fn new() -> Self {
            Self::with_generated(None)
        }

        fn with_generated(populated: Option<bool>) -> Self {
            let directory = crate::test_util::private_tempdir();
            let cargo = directory.path().join("cargo");
            let package = cargo.join("registry/src/install-index/consumer-1.0.0");
            let out = directory.path().join("target/debug/deps");
            std::fs::create_dir_all(&package).unwrap();
            std::fs::create_dir_all(&out).unwrap();
            std::fs::write(package.join("lib.rs"), b"pub const VALUE: u32 = 17;").unwrap();
            let generated = populated.map(|populated| {
                let root = directory
                    .path()
                    .join("target/debug/build/consumer-unit/out");
                std::fs::create_dir_all(&root).unwrap();
                if populated {
                    std::fs::write(root.join("value.rs"), b"pub const GENERATED: u32 = 17;")
                        .unwrap();
                }
                let unit = root.parent().unwrap();
                std::fs::write(unit.join("output"), b"cargo::rustc-cfg=generated\n").unwrap();
                std::fs::write(unit.join("root-output"), root.to_str().unwrap()).unwrap();
                root
            });
            let input = out.join("libupstream.rmeta");
            std::fs::write(&input, b"retained upstream metadata").unwrap();
            // Old outputs already present are excluded by the plan, just as
            // their replacements will be after verified materialization.
            std::fs::write(out.join("libconsumer.rmeta"), b"previous output").unwrap();
            let argv = vec![
                "/toolchain/bin/rustc".into(),
                package.join("lib.rs").to_str().unwrap().into(),
                "--crate-name=consumer".into(),
                "--crate-type=lib".into(),
                "--emit=dep-info,metadata".into(),
                "--cap-lints=allow".into(),
                "--error-format=json".into(),
                format!("--out-dir={}", out.display()),
                "-L".into(),
                format!("dependency={}", out.display()),
                "--extern".into(),
                format!("upstream={}", input.display()),
            ];
            let mut env = vec![
                ("CARGO_HOME".into(), cargo.to_str().unwrap().into()),
                (
                    "CARGO_MANIFEST_DIR".into(),
                    package.to_str().unwrap().into(),
                ),
                ("CARGO_PKG_NAME".into(), "consumer".into()),
            ];
            if let Some(root) = &generated {
                env.push(("OUT_DIR".into(), root.to_str().unwrap().into()));
            }
            let plan = plan_dependency_action(
                LiveRustcRequest {
                    argv: &argv,
                    cwd: package.to_str().unwrap(),
                    env: &env,
                },
                "x86_64-unknown-linux-gnu",
            )
            .unwrap();
            let facts = LiveFacts::new();
            let dependencies = facts.dependencies(&plan).unwrap();
            let package = facts
                .package(&package, plan.source_kind, generated.as_deref())
                .unwrap();
            assert_eq!(dependencies.directories[0].artifacts.len(), 1);
            let cas = mount_and_reconcile(&directory.path().join("cas")).unwrap();
            let outputs = plan
                .outputs
                .declarations
                .iter()
                .map(|declaration| {
                    let bytes = if declaration.class == OutputClass::DepInfo {
                        b"libconsumer.rmeta: lib.rs\n".as_slice()
                    } else {
                        b"verified replacement metadata".as_slice()
                    };
                    let object = object_id(bytes).unwrap();
                    let mut store = cas.store().lock().unwrap();
                    put_if_absent(
                        cas.layout(),
                        &mut *store,
                        &object,
                        &mut &bytes[..],
                        PutLimits::default(),
                        DurabilityPolicy::FULL,
                    )
                    .unwrap();
                    PlannedActionOutput {
                        role: output_role(declaration.class),
                        virtual_path: RawBytes::new(declaration.virtual_path.as_bytes().to_vec()),
                        object,
                        destination: out.join(&declaration.virtual_path),
                    }
                })
                .collect();
            Self {
                _directory: directory,
                input,
                dependencies,
                package,
                plan,
                cas,
                outputs,
            }
        }

        fn install(&self, during_tail: impl Fn()) -> InstallResult {
            self.package
                .verify_unchanged(Path::new(&self.plan.source_root))
                .unwrap();
            self.package.verify_generated_disjoint(&self.plan).unwrap();
            self.dependencies.verify_unchanged().unwrap();
            let mut store = self.cas.store().lock().unwrap();
            let receipt = materialize_action_outputs_prepared(
                &mut *store,
                &self.outputs,
                MaterializationMode::PrivateCopy,
                std::time::SystemTime::now(),
                &|output, _| {
                    if output.role == OutputRole::DepInfo {
                        // The actual materializer has installed metadata and
                        // is still preparing dep-info. Change inputs inside
                        // this interval without timing-dependent threads.
                        assert_eq!(
                            std::fs::read(self.input.with_file_name("libconsumer.rmeta")).unwrap(),
                            b"verified replacement metadata"
                        );
                        during_tail();
                    }
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(receipt.installed.len(), 2);
            drop(store);
            let installed = self
                .outputs
                .iter()
                .filter(|output| output.role != OutputRole::DepInfo)
                .map(|output| known_installed_output(&output.destination, &output.object).unwrap())
                .collect();
            finish_installation(
                &self.dependencies,
                &self.package,
                &self.plan,
                b"compiler transcript\n".to_vec(),
                installed,
            )
        }
    }

    #[test]
    fn a_common_small_metadata_object_is_not_repacked_with_each_new_result() {
        let directory = crate::test_util::private_tempdir();
        let cas = Arc::new(mount_and_reconcile(directory.path()).unwrap());
        let authority = rabs_cas::test_support::sample_offer().authority;
        let mut pins = CapturePins::new(Arc::clone(&cas), &authority);
        let common = b"shared small compiler metadata\n".to_vec();
        let empty = Vec::new();
        let first = b"first small manifest".to_vec();
        let second = b"second small manifest".to_vec();
        put_small_metadata(
            &cas,
            &[empty.clone(), common.clone(), first.clone()],
            &mut pins,
        )
        .unwrap();
        let common_id = object_id(&common).unwrap();
        let empty_id = object_id(&empty).unwrap();
        let original = cas
            .store()
            .lock()
            .unwrap()
            .object_locations(&common_id)
            .unwrap();
        assert_eq!(original.len(), 1);
        assert_eq!(original[0].1, rabs_cas::pack::PACK_PROFILE_V1);
        // Zero-length blobs are stored raw (never packed, honoring PackError::EmptyMember).
        let empty_locations = cas
            .store()
            .lock()
            .unwrap()
            .object_locations(&empty_id)
            .unwrap();
        assert_eq!(empty_locations.len(), 1);
        assert_eq!(empty_locations[0].1, rabs_cas::blob_store::RAW_PROFILE_V1);
        put_small_metadata(
            &cas,
            &[empty.clone(), common.clone(), second.clone()],
            &mut pins,
        )
        .unwrap();
        let mut store = cas.store().lock().unwrap();
        assert_eq!(store.object_locations(&common_id).unwrap(), original);
        assert_eq!(store.object_locations(&empty_id).unwrap(), empty_locations);
        let new_locations = store
            .object_locations(&object_id(&second).unwrap())
            .unwrap();
        assert_eq!(new_locations.len(), 1);
        assert_eq!(new_locations[0].1, rabs_cas::blob_store::RAW_PROFILE_V1);
        let pack_members = store
            .reconciliation_scan()
            .unwrap()
            .into_iter()
            .filter(|row| row.encoding == rabs_cas::pack::PACK_PROFILE_V1)
            .count();
        assert_eq!(
            pack_members, 2,
            "shared metadata must not accumulate backing packs"
        );
        for bytes in [&empty, &common, &first, &second] {
            assert_eq!(
                read_live_object(&mut *store, &object_id(bytes).unwrap(), bytes.len() as u64)
                    .unwrap(),
                Some(bytes.to_vec())
            );
        }
    }

    #[test]
    fn a_scrub_checks_a_published_bundle_root_against_its_own_digest() {
        use rabs_cas::materialization::{
            ScrubBatchReport, ScrubLimits, inspect_quarantine, scrub_and_repair_batch,
        };
        use rabs_cas::metadata_store::QuarantineScope;

        fn scrub(store: &mut dyn RabsMetadataStore, root: &Path, seq: u64) -> ScrubBatchReport {
            let limits = ScrubLimits {
                max_objects: 16,
                max_replicas: 4,
                max_bytes: 1 << 20,
            };
            scrub_and_repair_batch(store, root, seq, None, limits, &|| true).unwrap()
        }

        let directory = crate::test_util::private_tempdir();
        let cas = Arc::new(mount_and_reconcile(directory.path()).unwrap());
        let authority = rabs_cas::test_support::sample_offer().authority;
        let mut pins = CapturePins::new(Arc::clone(&cas), &authority);
        let outputs = [
            LogicalOutput {
                role: OutputRole::Materializable,
                virtual_path: RawBytes::from(&b"libleaf.rmeta"[..]),
                object: ObjectId(object_id(b"leaf metadata").unwrap()),
            },
            LogicalOutput {
                role: OutputRole::DepInfo,
                virtual_path: RawBytes::from(&b"leaf.d"[..]),
                object: ObjectId(object_id(b"leaf dep-info").unwrap()),
            },
        ];
        put_bundle_root(&cas, &outputs, &mut pins).unwrap();
        let root = rabs_key::logical_output_map::compute_bundle_root(&outputs)
            .unwrap()
            .0;
        let key = digest_key(&root);
        let mut store = cas.store().lock().unwrap();
        let locations = store.object_locations(&root).unwrap();
        assert_eq!(locations.len(), 1);
        let path = locations[0].0.clone();

        let healthy = scrub(&mut *store, directory.path(), 1);
        assert_eq!(healthy.scrub.scanned_locations, 1);
        assert_eq!(healthy.scrub.healthy_locations, 1);
        assert_eq!(healthy.deferred_objects, 0);
        assert!(healthy.scrub.quarantined_locations.is_empty());
        assert!(healthy.scrub.escalated_logical_objects.is_empty());
        assert!(store.object_durably_located(&root).unwrap());

        // One changed byte is caught, and the damaged file cannot lift its hold.
        let original = std::fs::read(&path).unwrap();
        let mut damaged = original.clone();
        *damaged.last_mut().unwrap() ^= 1;
        std::fs::write(&path, &damaged).unwrap();
        let caught = scrub(&mut *store, directory.path(), 10);
        assert_eq!(caught.scrub.healthy_locations, 0);
        assert_eq!(
            caught.scrub.quarantined_locations,
            std::slice::from_ref(&path)
        );
        assert_eq!(
            caught.scrub.escalated_logical_objects,
            std::slice::from_ref(&key)
        );
        assert!(!store.object_durably_located(&root).unwrap());
        assert!(
            store
                .verify_quarantine_repair(QuarantineScope::Location, &path)
                .is_err()
        );

        // The right bytes release the location. The next scrub then lifts the
        // hold on the object. This also clears the holds that older versions
        // put on healthy roots.
        std::fs::write(&path, &original).unwrap();
        let repair = store
            .verify_quarantine_repair(QuarantineScope::Location, &path)
            .unwrap();
        assert!(
            store
                .release_quarantine_with_receipt(QuarantineScope::Location, &path, &repair, 20)
                .unwrap()
        );
        let repaired = scrub(&mut *store, directory.path(), 30);
        assert_eq!(repaired.scrub.healthy_locations, 1);
        assert_eq!(repaired.deferred_objects, 0);
        for (scope, subject) in [
            (QuarantineScope::Location, path.as_str()),
            (QuarantineScope::LogicalObject, key.as_str()),
        ] {
            assert!(
                inspect_quarantine(&mut *store, scope, subject)
                    .unwrap()
                    .is_none(),
                "{scope:?} is still held"
            );
        }
        assert!(store.object_durably_located(&root).unwrap());
    }

    #[test]
    fn staged_large_manifest_uses_encoded_storage_and_loads_exactly() {
        use rabs_cas::compression_policy::MIN_COMPRESS_BYTES;
        use rabs_cas::test_support::{sample_evidence, sample_offer};

        // Exercise the actual staged-capture storage path with a large valid
        // manifest. Authority/output identities are explicit test fixtures;
        // this case does not publish an action or execute a compiler.
        let directory = crate::test_util::private_tempdir();
        let cas = Arc::new(mount_and_reconcile(directory.path()).unwrap());
        let base = sample_offer();
        let mut manifest = base.manifest.clone();
        let object = ObjectId(object_id(b"manifest storage fixture output").unwrap());
        manifest.logical_outputs = (0..48)
            .map(|index| LogicalOutput {
                role: OutputRole::Materializable,
                virtual_path: RawBytes::new(
                    format!("out/generated_metadata_{index:02}.rmeta").into_bytes(),
                ),
                object: object.clone(),
            })
            .collect();
        manifest.artifact_bundle_root =
            rabs_key::logical_output_map::compute_bundle_root(&manifest.logical_outputs);
        let declared: Vec<_> = manifest
            .logical_outputs
            .iter()
            .map(|output| (output.role, output.virtual_path.clone()))
            .collect();
        let build = |id: ObjectId| {
            OfferPreparedActionResult::build(
                base.authority.clone(),
                manifest.clone(),
                id.clone(),
                sample_evidence(&id),
                base.evidence_id.clone(),
                base.canonical_observations.clone(),
                &declared,
                Vec::new(),
            )
            .unwrap()
        };
        let expected = build(base.manifest_id.clone()).manifest;
        let bytes = encode_manifest_v1(&expected);
        assert!(bytes.len() as u64 > MIN_COMPRESS_BYTES);
        let mut staged = Vec::new();
        let id = stage_metadata(&mut staged, bytes.clone(), ObjectClass::DepInfo).unwrap();
        assert_eq!(id.0, object_id(&bytes).unwrap());
        let manifest_key = digest_key(&id.0);
        let mut captured = CapturedLocalResult {
            offer: build(id.clone()),
            transcript: ObjectId(base.canonical_observations.clone()),
            manifest_key: manifest_key.clone(),
            known: Vec::new(),
            pins: CapturePins::new(Arc::clone(&cas), &base.authority),
            staged,
        };
        assert!(
            cas.store()
                .lock()
                .unwrap()
                .object_locations(&id.0)
                .unwrap()
                .is_empty()
        );
        captured.store_staged(&cas).unwrap();
        assert!(captured.staged.is_empty());
        let mut store = cas.store().lock().unwrap();
        let locations = store.object_locations(&id.0).unwrap();
        assert_eq!(locations.len(), 1);
        assert_eq!(locations[0].1, crate::coord::live::DEFLATE_PROFILE_V1);
        assert!(locations[0].2);
        assert!(std::fs::metadata(&locations[0].0).unwrap().len() < bytes.len() as u64);
        assert_eq!(load_manifest(&mut *store, &manifest_key), Some(expected));
        assert_eq!(
            read_live_object(&mut *store, &id.0, bytes.len() as u64).unwrap(),
            Some(bytes)
        );
    }

    #[test]
    fn valid_expanded_transcript_over_reader_bound_is_not_quarantined() {
        let fixture = SharedDirectoryInstall::new();
        let mut plan = fixture.plan.clone();
        plan.out_dir = "/o".into();
        let metadata = plan
            .outputs
            .declarations
            .iter()
            .find(|output| output.class == OutputClass::ProvisionalMetadata)
            .unwrap();
        let event = format!(
            "{{\"$message_type\":\"artifact\",\"artifact\":\"/o/{}\",\"emit\":\"metadata\"}}\n",
            metadata.virtual_path,
        );
        let raw = event.as_bytes().repeat(MAX_TRANSCRIPT_BYTES / event.len());
        let canonical = canonicalize_compiler_transcript(&raw, &plan).unwrap();
        assert!(raw.len() <= MAX_TRANSCRIPT_BYTES);
        assert!(canonical.len() > MAX_TRANSCRIPT_BYTES);
        let transcript = object_id(&canonical).unwrap();
        // Direct reader fixture: the actual canonicalizer can expand accepted
        // raw bytes. A fully verified CAS object beyond this reader's bound
        // must remain eligible for a reader with a larger limit.
        let key = compute(
            rabs_key::typed_digest::DOMAIN_ACTION_KEY,
            b"bound-transcript-reader-fixture",
        );
        let descriptor = compute(
            rabs_key::typed_digest::DOMAIN_DESCRIPTOR,
            b"bound-transcript-reader-fixture",
        );
        let mut manifest = CanonicalActionResultManifest {
            action_key: key,
            canonical_descriptor_digest: descriptor.clone(),
            key_epoch: 1,
            projection_epoch: 1,
            result_kind: ResultKind::Success,
            artifact_bundle_root: None,
            logical_outputs: Vec::new(),
            semantic_result_digest: descriptor.clone(),
            observable_result_digest: descriptor,
        };
        manifest.semantic_result_digest =
            rabs_cas::publication::semantic_result_digest_v1(&manifest);
        manifest.observable_result_digest = observable_result_digest_v1(&manifest, &transcript);
        let mut store = fixture.cas.store().lock().unwrap();
        put_if_absent(
            fixture.cas.layout(),
            &mut *store,
            &transcript,
            &mut canonical.as_slice(),
            PutLimits::default(),
            DurabilityPolicy::FULL,
        )
        .unwrap();
        store
            .record_decision_receipt(
                LIVE_TRANSCRIPT_RECEIPT,
                &digest_key(&manifest.action_key),
                0,
                &digest_key(&transcript),
                "bound transcript reader fixture",
            )
            .unwrap();
        assert_eq!(
            bound_transcript_id(&mut *store, &manifest),
            Some(transcript.clone())
        );
        let locations = store.object_locations(&transcript).unwrap();
        assert_eq!(locations.len(), 1);
        assert_eq!(std::fs::read(&locations[0].0).unwrap(), canonical);
        assert!(load_bound_transcript(&mut *store, &manifest).is_none());
        assert_eq!(store.object_locations(&transcript).unwrap(), locations);
    }

    #[test]
    fn materialized_owned_outputs_preserve_shared_dependency_installation() {
        let fixture = SharedDirectoryInstall::new();
        let InstallResult::Served {
            transcript,
            installed,
        } = fixture.install(|| {})
        else {
            panic!("this action's own declared writes must remain servable");
        };
        assert_eq!(transcript, b"compiler transcript\n");
        assert_eq!(installed.len(), 1);
        assert_eq!(
            std::fs::read(&fixture.input).unwrap(),
            b"retained upstream metadata"
        );
        assert_eq!(
            std::fs::read(&installed[0].path).unwrap(),
            b"verified replacement metadata"
        );
    }

    #[test]
    fn dependency_mutation_during_materialization_cannot_return_served() {
        for change_existing in [true, false] {
            let fixture = SharedDirectoryInstall::new();
            let result = fixture.install(|| {
                let path = if change_existing {
                    fixture.input.clone()
                } else {
                    fixture.input.with_file_name("libnew_candidate.rmeta")
                };
                std::fs::write(path, b"dependency changed during installation").unwrap();
            });
            assert!(
                matches!(result, InstallResult::Fault(ref reason)
                    if reason.contains("dependency inputs changed during installation")),
                "completed writes with changed inputs must fail, never decline as unwritten or serve: {result:?}"
            );
            // The copy completed; rejection means no transcript replay or
            // known-output memo is returned under the stale dependency key.
            assert!(
                fixture
                    .outputs
                    .iter()
                    .all(|output| output.destination.is_file())
            );
        }
    }

    #[test]
    fn unchanged_generated_inputs_remain_servable_after_materialization() {
        for populated in [false, true] {
            let fixture = SharedDirectoryInstall::with_generated(Some(populated));
            let InstallResult::Served {
                transcript,
                installed,
            } = fixture.install(|| {})
            else {
                panic!("unchanged generated inputs must remain servable: {populated}");
            };
            assert_eq!(transcript, b"compiler transcript\n");
            assert_eq!(installed.len(), 1);
            assert_eq!(
                fixture.package.generated_files.len(),
                usize::from(populated)
            );
        }
    }

    fn assert_package_installation_fault(fixture: &SharedDirectoryInstall, result: InstallResult) {
        assert!(
            matches!(result, InstallResult::Fault(ref reason)
                if reason.starts_with("package inputs changed during installation:")),
            "changed package inputs cannot return a transcript or known-output memo: {result:?}"
        );
        // The synchronous materializer completed. Neither rollback nor an
        // unwritten-decline claim is permitted after this frontier.
        assert!(
            fixture
                .outputs
                .iter()
                .all(|output| output.destination.is_file())
        );
        assert_eq!(
            std::fs::read(fixture.input.with_file_name("libconsumer.rmeta")).unwrap(),
            b"verified replacement metadata",
        );
        // Isolate the missing package fence: the existing dependency-only
        // completion gate still accepts these same dependency observations.
        fixture.dependencies.verify_unchanged().unwrap();
    }

    #[test]
    fn package_mutation_during_materialization_cannot_return_served() {
        for mutation in ["rewrite", "added", "removed", "same-bytes-replaced"] {
            let fixture = SharedDirectoryInstall::new();
            let source = Path::new(&fixture.plan.source_root);
            let result = fixture.install(|| match mutation {
                "rewrite" => {
                    std::fs::write(source.join("lib.rs"), b"pub const VALUE: u32 = 99;").unwrap();
                }
                "added" => {
                    std::fs::write(source.join("introduced.rs"), b"new input").unwrap();
                }
                "removed" => {
                    std::fs::rename(
                        source.join("lib.rs"),
                        fixture._directory.path().join("retained-source"),
                    )
                    .unwrap();
                }
                "same-bytes-replaced" => {
                    let replacement = fixture._directory.path().join("replacement-source");
                    std::fs::write(&replacement, std::fs::read(source.join("lib.rs")).unwrap())
                        .unwrap();
                    std::fs::rename(
                        source.join("lib.rs"),
                        fixture._directory.path().join("old-source"),
                    )
                    .unwrap();
                    std::fs::rename(replacement, source.join("lib.rs")).unwrap();
                }
                _ => unreachable!(),
            });
            assert_package_installation_fault(&fixture, result);
        }
    }

    #[test]
    fn generated_inputs_and_cargo_records_changed_during_installation_cannot_return_served() {
        for mutation in ["generated", "added", "removed", "stdout", "root-output"] {
            let fixture = SharedDirectoryInstall::with_generated(Some(mutation != "added"));
            let generated = Path::new(fixture.plan.generated_root.as_ref().unwrap());
            let result = fixture.install(|| match mutation {
                "generated" => {
                    std::fs::write(generated.join("value.rs"), b"changed generated input").unwrap();
                }
                "added" => {
                    std::fs::write(generated.join("introduced.rs"), b"formerly absent input")
                        .unwrap();
                }
                "removed" => {
                    std::fs::rename(
                        generated.join("value.rs"),
                        fixture._directory.path().join("retained-generated-input"),
                    )
                    .unwrap();
                }
                "stdout" => {
                    std::fs::write(
                        generated.parent().unwrap().join("output"),
                        b"cargo::rustc-cfg=changed\n",
                    )
                    .unwrap();
                }
                "root-output" => {
                    std::fs::write(
                        generated.parent().unwrap().join("root-output"),
                        b"/another/generated/root",
                    )
                    .unwrap();
                }
                _ => unreachable!(),
            });
            assert_package_installation_fault(&fixture, result);
        }
    }

    #[test]
    fn installed_output_digest_and_signature_describe_the_same_bytes() {
        let dir = crate::test_util::private_tempdir();
        let path = dir.path().join("libfoo.rlib");
        for bytes in [b"".as_slice(), b"compiler output\0\xff\n".as_slice()] {
            std::fs::write(&path, bytes).unwrap();
            let expected = object_id(bytes).unwrap();
            let known = known_installed_output(&path, &expected).unwrap();
            assert_eq!(known.path, path);
            assert_eq!(known.digest, expected);
            assert_eq!(
                known.sig,
                FileSig::of(&std::fs::symlink_metadata(&path).unwrap())
            );
        }
    }

    #[test]
    fn exposed_metadata_keeps_its_exact_generation_until_terminal_delivery() {
        let dir = crate::test_util::private_tempdir();
        let path = dir.path().join("libfoo.rmeta");
        std::fs::write(&path, b"metadata").unwrap();
        let expected = object_id(b"metadata").unwrap();
        let known = known_installed_output(&path, &expected).unwrap();
        let head = std::slice::from_ref(&known);
        assert_eq!(
            output_after_metadata(&path, &expected, head).unwrap().sig,
            known.sig
        );
        assert!(output_after_metadata(&path, &object_id(b"other").unwrap(), head).is_err());

        // An identical independent replacement could pass a fresh hash, but
        // Cargo's early notification concerned the original installed inode.
        let replacement = dir.path().join("replacement");
        std::fs::write(&replacement, b"metadata").unwrap();
        std::fs::rename(replacement, &path).unwrap();
        assert!(known.verify_generation().is_err());
        assert!(output_after_metadata(&path, &expected, head).is_err());
        assert!(output_after_metadata(&path, &expected, &[]).is_ok());
    }

    #[test]
    fn replacement_after_materialization_cannot_seed_the_old_digest() {
        let dir = crate::test_util::private_tempdir();
        let path = dir.path().join("libfoo.rlib");
        std::fs::write(&path, b"original").unwrap();
        let expected = object_id(b"original").unwrap();
        // Same length, different inode/bytes after materialization returned.
        let replacement = dir.path().join("replacement");
        std::fs::write(&replacement, b"replaced").unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        assert!(known_installed_output(&path, &expected).is_err());
        assert!(known_installed_output(&path, &object_id(b"replaced").unwrap()).is_ok());
    }

    #[test]
    fn in_place_write_after_materialization_cannot_seed_the_old_digest() {
        let dir = crate::test_util::private_tempdir();
        let path = dir.path().join("libfoo.rmeta");
        std::fs::write(&path, b"original").unwrap();
        let expected = object_id(b"original").unwrap();
        std::fs::write(&path, b"mutated!").unwrap();
        assert!(known_installed_output(&path, &expected).is_err());
        let actual = object_id(b"mutated!").unwrap();
        assert_eq!(
            known_installed_output(&path, &actual).unwrap().digest,
            actual
        );
    }

    #[test]
    fn vanished_and_non_regular_outputs_refuse_instead_of_becoming_served() {
        let dir = crate::test_util::private_tempdir();
        let path = dir.path().join("libfoo.rlib");
        std::fs::write(&path, b"output").unwrap();
        let expected = object_id(b"output").unwrap();
        let retained = dir.path().join("retained-output");
        std::fs::rename(&path, &retained).unwrap();
        assert!(known_installed_output(&path, &expected).is_err());
        std::fs::create_dir(&path).unwrap();
        assert!(known_installed_output(&path, &expected).is_err());
        #[cfg(unix)]
        {
            let alias = dir.path().join("linked-output");
            std::os::unix::fs::symlink(&retained, &alias).unwrap();
            assert!(known_installed_output(&alias, &expected).is_err());
        }
    }

    #[test]
    fn canonical_surface_leak_scanner_refuses_residual_staging_roots() {
        let out_dir = "/tmp/agent-a/target/debug/deps";
        let dep_dirs = vec![
            out_dir.to_owned(),
            "/tmp/agent-a/target/debug/build/pkg/out".to_owned(),
        ];
        assert!(
            verify_canonical_surface_free_of_roots(
                rabs_sandbox::leak_scanner::Surface::DepInfo,
                b"/__rabs/out/libfoo.d: /__rabs/pkg/src/lib.rs\n",
                out_dir,
                &dep_dirs,
            )
            .is_ok()
        );
        let leaked_out = verify_canonical_surface_free_of_roots(
            rabs_sandbox::leak_scanner::Surface::DepInfo,
            b"/tmp/agent-a/target/debug/deps/libfoo.d: /__rabs/pkg/src/lib.rs\n",
            out_dir,
            &dep_dirs,
        );
        assert!(leaked_out.is_err());
        let leaked_dep = verify_canonical_surface_free_of_roots(
            rabs_sandbox::leak_scanner::Surface::CompilerEvents,
            b"note: searched /tmp/agent-a/target/debug/build/pkg/out\n",
            out_dir,
            &dep_dirs,
        );
        assert!(leaked_dep.is_err());
    }
}
