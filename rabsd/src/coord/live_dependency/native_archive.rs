//! The first served native action: an exact deterministic ordinary archive.
//!
//! Only a prepared Cargo operation can select the captured archiver. Its
//! existing coordinator owns dispatch, leases, result publication, sampling,
//! quarantine and installation. The wrapper keeps the original invocation and
//! follows the same capture/acknowledgment protocol as a Rust compiler.
//! Bounded C/C++ compilation shares this lifecycle, with a separately keyed
//! complete source inventory and compiler namespace. Build-script result replay
//! and parent publication are never inferred from either native action.

use super::*;
use rabs_key::native_archive::{
    DOMAIN_NATIVE_ARCHIVE_TOOLCHAIN, NativeArchiveKey, NativeArchivePlan, native_archive_key,
};
use rabs_protocol::input_evidence::{INPUT_EVIDENCE_SCHEMA_VERSION, InputFileType, PositiveInput};
use rabs_sandbox::loader_directories::{LoaderDirectoryWitness, observe_loader_directories};
use rabs_sandbox::runtime_cohort::observe_runtime_cohort;
use rabs_sandbox::runtime_cohort::{RetainedRuntime, retain_runtime_cohort};
use rabs_sandbox::snapshot_capture::{SealedSourceSnapshot, capture_sealed_source_cancellable};
use std::collections::{BTreeMap, VecDeque};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::atomic::AtomicBool;
use std::thread::JoinHandle;

mod compile;

const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_PREPARATIONS: usize = 4;
const MAX_WARMING: usize = 2;
const SNAPSHOT_ROOTS: [(&str, &str); 3] = [
    ("workspace", "/__rabs/workspace"),
    ("cargo-home", "/__rabs/cargo-home"),
    ("native-output", "/__rabs/out/cargo"),
];

fn error(detail: impl std::fmt::Debug) -> String {
    format!("native-archive: {detail:?}")
}

fn checkpoint(stopped: &AtomicBool) -> Result<(), String> {
    if stopped.load(Ordering::Acquire) {
        Err(error("preparation cancelled"))
    } else {
        Ok(())
    }
}

fn absent(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(error("archive destination already exists")),
        Err(cause) => Err(error(cause)),
    }
}

/// Only ordinary ELF relocatables are admitted. LTO objects may make GNU ar
/// discover an external plugin even without an explicit plugin argument.
pub(super) fn ordinary_object(bytes: &[u8]) -> bool {
    bytes.len() >= 20
        && &bytes[..4] == b"\x7fELF"
        && matches!(bytes[4], 1 | 2)
        && match bytes[5] {
            1 => bytes[16..18] == [1, 0],
            2 => bytes[16..18] == [0, 1],
            _ => false,
        }
        && !bytes.windows(9).any(|part| part == b".gnu.lto_")
        && !bytes.windows(7).any(|part| part == b".llvmbc")
}

#[derive(Debug)]
struct InputGeneration {
    visible: String,
    physical: PathBuf,
    signature: FileSig,
}

/// A retained immutable input projection and all observations used for its
/// exact key. Fresh pathname observations never replace these generations.
pub(crate) struct PreparedArchive {
    pub(crate) plan: NativeArchivePlan,
    pub(crate) key: NativeArchiveKey,
    paths: Arc<canonical::CanonicalPaths>,
    inputs: ActionInputManifest,
    snapshot: Arc<SealedSourceSnapshot>,
    mappings: Vec<(String, String)>,
    generations: Vec<InputGeneration>,
    physical_tool: PathBuf,
    physical_output: PathBuf,
    physical_directory: PathBuf,
    toolchain_root: PathBuf,
    loader: Vec<PathBuf>,
    empty_loader: LoaderDirectoryWitness,
    runtime: TypedDigest,
    retained_runtime: RetainedRuntime,
    private_inputs: tempfile::TempDir,
    input_backings: Vec<rabs_sandbox::canonical_namespace::Bind>,
    cleanup_failed: Arc<AtomicBool>,
    verifier_unsettled: AtomicBool,
    compile: Option<compile::CompileInventory>,
}

impl std::fmt::Debug for PreparedArchive {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PreparedArchive")
            .field("plan", &self.plan)
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl PreparedArchive {
    fn evidence_kind(&self, part: &str) -> String {
        let family = if self.compile.is_some() {
            "native-compile"
        } else {
            "native-archive"
        };
        format!("rabs-{family}-{part}-v1")
    }

    fn image(
        paths: &canonical::CanonicalPaths,
    ) -> Result<&rabs_sandbox::toolchain_dataset::PreparedToolchain, String> {
        if let Some(retained) = paths.retained_toolchain() {
            Ok(retained.image())
        } else {
            paths
                .captured_toolchain()
                .map(Arc::as_ref)
                .ok_or_else(|| error("operation has no captured toolchain"))
        }
    }

    fn prepare(
        plan: NativeArchivePlan,
        paths: Arc<canonical::CanonicalPaths>,
        stopped: &AtomicBool,
        cleanup_failed: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        checkpoint(stopped)?;
        if paths.native_archive_tool() != Some(plan.tool.as_str()) {
            return Err(error("archiver differs from the operation-selected tool"));
        }
        let image = Self::image(&paths)?;
        image
            .verify_retained_generation(|| stopped.load(Ordering::Acquire))
            .map_err(error)?;
        #[cfg(target_os = "linux")]
        paths
            .verify_captured_toolchain(&|| stopped.load(Ordering::Acquire))
            .map_err(error)?;
        let toolchain_root = paths.physical(Path::new("/__rabs/toolchain"))?;
        if image.root() != toolchain_root {
            return Err(error("toolchain image differs from the retained mount"));
        }
        let physical_tool = paths.physical(Path::new(&plan.tool))?;
        let tool_meta = std::fs::symlink_metadata(&physical_tool).map_err(error)?;
        if !tool_meta.is_file() || tool_meta.mode() & 0o111 == 0 {
            return Err(error("captured archiver is not an ordinary executable"));
        }
        let physical_output = paths.physical(Path::new(&plan.output))?;
        let physical_directory = paths.physical(Path::new(&plan.output_dir))?;
        if !std::fs::symlink_metadata(&physical_directory)
            .map_err(error)?
            .is_dir()
        {
            return Err(error(
                "archive parent is not an existing ordinary directory",
            ));
        }
        absent(&physical_output)?;
        let mut loader = Vec::new();
        let mut empty = Vec::new();
        if let Some((_, value)) = plan.env.iter().find(|(name, _)| name == "LD_LIBRARY_PATH")
            && !value.is_empty()
        {
            for entry in value.split(':') {
                let physical = paths.physical(Path::new(entry))?;
                if !Path::new(entry).starts_with("/__rabs/toolchain") {
                    empty.push(
                        physical
                            .to_str()
                            .ok_or_else(|| error("non-Unicode loader path"))?
                            .to_owned(),
                    );
                }
                loader.push(physical);
            }
        }
        let empty_loader = observe_loader_directories(&empty, || stopped.load(Ordering::Acquire))
            .map_err(error)?;
        let runtime = observe_runtime_cohort(
            &physical_tool,
            &toolchain_root,
            &loader,
            &physical_directory,
        )
        .map_err(error)?;
        checkpoint(stopped)?;

        // Copy only the explicit input files. The private source image is a
        // sparse projection, never a whole mutable OUT_DIR that would change
        // merely because this action creates its declared archive.
        // The runtime is retained in this folder too, and that refuses a folder
        // the group can write, as umask 002 would make it.
        let staging = tempfile::Builder::new()
            .prefix("rabs-native-inputs-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(paths.operation_owner().path())
            .map_err(error)?;
        let mut roots = BTreeMap::<String, PathBuf>::new();
        let mut generations = Vec::new();
        let mut inputs = ActionInputManifest {
            schema_version: INPUT_EVIDENCE_SCHEMA_VERSION,
            ..Default::default()
        };
        let mut total = 0_u64;
        let mut distinct = BTreeSet::new();
        let mut input_backings = Vec::new();
        for visible in &plan.inputs {
            if !distinct.insert(visible.clone()) {
                continue;
            }
            checkpoint(stopped)?;
            let physical = paths.physical(Path::new(visible))?;
            let (signature, bytes) = read_stable(&physical, MAX_INPUT_BYTES).map_err(error)?;
            total = total
                .checked_add(bytes.len() as u64)
                .filter(|total| *total <= MAX_INPUT_BYTES)
                .ok_or_else(|| error("native inputs exceed the capture bound"))?;
            if !ordinary_object(&bytes) {
                return Err(error("input is not an ordinary non-LTO ELF relocatable"));
            }
            let (root, relative) = SNAPSHOT_ROOTS
                .iter()
                .find_map(|(root, prefix)| {
                    visible
                        .strip_prefix(prefix)
                        .and_then(|suffix| suffix.strip_prefix('/'))
                        .map(|relative| (*root, relative))
                })
                .ok_or_else(|| error("native input is outside captured namespaces"))?;
            let backing = roots
                .entry(root.to_owned())
                .or_insert_with(|| staging.path().join(root));
            let destination = backing.join(relative);
            std::fs::create_dir_all(
                destination
                    .parent()
                    .ok_or_else(|| error("input has no parent"))?,
            )
            .map_err(error)?;
            std::fs::write(&destination, &bytes).map_err(error)?;
            let executable =
                std::fs::symlink_metadata(&physical).map_err(error)?.mode() & 0o111 != 0;
            std::fs::set_permissions(
                &destination,
                std::fs::Permissions::from_mode(if executable { 0o700 } else { 0o600 }),
            )
            .map_err(error)?;
            input_backings.push(rabs_sandbox::canonical_namespace::Bind::new(
                &destination,
                visible,
            ));
            inputs.inputs.push(PositiveInput {
                virtual_path: RawBytes::new(visible.as_bytes().to_vec()),
                object: ObjectId(object_id(&bytes)?),
                file_type: InputFileType::Regular,
                executable,
                symlink_resolution: Vec::new(),
            });
            generations.push(InputGeneration {
                visible: visible.clone(),
                physical,
                signature,
            });
        }
        inputs.inputs.sort_by(|left, right| {
            left.virtual_path
                .as_bytes()
                .cmp(right.virtual_path.as_bytes())
        });
        let mappings = SNAPSHOT_ROOTS
            .iter()
            .filter(|(root, _)| roots.contains_key(*root))
            .map(|(root, visible)| ((*root).to_owned(), (*visible).to_owned()))
            .collect();
        let snapshot = Arc::new(
            capture_sealed_source_cancellable(
                &roots.into_iter().collect::<Vec<_>>(),
                false,
                1,
                MAX_INPUT_BYTES,
                || stopped.load(Ordering::Acquire),
            )
            .map_err(error)?,
        );
        let retained_runtime = retain_runtime_cohort(
            &physical_tool,
            &toolchain_root,
            &loader,
            &physical_directory,
            staging.path(),
            || stopped.load(Ordering::Acquire),
        )
        .map_err(error)?;
        if retained_runtime.cohort() != &runtime {
            return Err(error("runtime changed during capture"));
        }
        let mut identity = rabs_key::canonical::CanonicalEncoder::new();
        identity
            .bytes(&image.identity().sha256)
            .u64(image.identity().files)
            .u64(image.identity().bytes);
        let toolchain = compute(DOMAIN_NATIVE_ARCHIVE_TOOLCHAIN, &identity.finish());
        let key = native_archive_key(&plan, &inputs, &toolchain, &runtime).map_err(error)?;
        let observed = Self {
            plan,
            key,
            paths,
            inputs,
            snapshot,
            mappings,
            generations,
            physical_tool,
            physical_output,
            physical_directory,
            toolchain_root,
            loader,
            empty_loader,
            runtime,
            retained_runtime,
            private_inputs: staging,
            input_backings,
            cleanup_failed,
            verifier_unsettled: AtomicBool::new(false),
            compile: None,
        };
        observed.verify(true)?;
        checkpoint(stopped)?;
        Ok(observed)
    }

    fn verify(&self, require_absent: bool) -> Result<(), String> {
        if self.cleanup_failed.load(Ordering::Acquire) {
            return Err(error(
                "native verifier cleanup is unconfirmed for this operation",
            ));
        }
        let selected = match &self.compile {
            Some(compile) => self.paths.native_compile_tool(compile.plan.language),
            None => self.paths.native_archive_tool(),
        };
        if selected != Some(self.plan.tool.as_str())
            || self.paths.physical(Path::new(&self.plan.tool))? != self.physical_tool
            || self.paths.physical(Path::new(&self.plan.output))? != self.physical_output
            || self.paths.physical(Path::new(&self.plan.output_dir))? != self.physical_directory
        {
            return Err(error("retained native path capability changed"));
        }
        Self::image(&self.paths)?
            .verify_retained_generation(|| false)
            .map_err(error)?;
        #[cfg(target_os = "linux")]
        self.paths
            .verify_captured_toolchain(&|| false)
            .map_err(error)?;
        for input in &self.generations {
            if self.paths.physical(Path::new(&input.visible))? != input.physical {
                return Err(error("native input mapping changed"));
            }
            let metadata = std::fs::symlink_metadata(&input.physical).map_err(error)?;
            if !metadata.is_file() || FileSig::of(&metadata) != input.signature {
                return Err(error("native input changed after capture"));
            }
        }
        if let Some(compile) = &self.compile {
            compile.verify(&self.paths, require_absent)?;
        }
        self.empty_loader.verify_absence(|| false).map_err(error)?;
        if require_absent {
            absent(&self.physical_output)?;
        }
        Ok(())
    }

    fn verify_runtime(&self) -> Result<(), String> {
        self.verify(false)?;
        let observed = observe_runtime_cohort(
            &self.physical_tool,
            &self.toolchain_root,
            &self.loader,
            &self.physical_directory,
        )
        .map_err(error)?;
        if observed != self.runtime {
            return Err(error("host runtime changed after keying"));
        }
        self.verify(false)
    }

    fn expected(&self) -> ExpectedOutputs {
        ExpectedOutputs::NewExactly(BTreeSet::from([self.plan.output_name.clone()]))
    }

    fn verify_private_inputs(&self) -> Result<(), String> {
        for bind in &self.input_backings {
            let input = self
                .inputs
                .inputs
                .iter()
                .find(|input| {
                    input.virtual_path.as_bytes() == bind.visible.as_os_str().as_encoded_bytes()
                })
                .ok_or_else(|| error("private object has no keyed input"))?;
            let metadata = std::fs::symlink_metadata(&bind.backing).map_err(error)?;
            if !metadata.is_file()
                || metadata.len() > MAX_INPUT_BYTES
                || (metadata.mode() & 0o111 != 0) != input.executable
            {
                return Err(error("private object generation changed"));
            }
            if let Some(compile) = &self.compile {
                compile.verify_private_input(&bind.visible, &metadata)?;
            }
            let (signature, digest) = digest_stable(&bind.backing).map_err(error)?;
            if signature != FileSig::of(&metadata) {
                return Err(error("private object changed during metadata verification"));
            }
            if digest != input.object.0 {
                return Err(error("private object differs from the keyed bytes"));
            }
        }
        Ok(())
    }

    /// A project executor can forge wrapper frames. Publication therefore
    /// requires an independently owned, closed native execution, including its
    /// complete archive index and transcript. This never exempts a local
    /// wrapper report from CanonicalPaths::require_local_capture.
    fn independently_verify(
        self: &Arc<Self>,
        report: &CompletionReport,
        archive: &TypedDigest,
    ) -> Result<(), String> {
        use rabs_asupersync::process_groups::ManagedProcessGroup;
        use rabs_asupersync::region_tree::Attribution;
        use rabs_asupersync::stream_drain::DrainLimits;
        use rabs_sandbox::canonical_namespace::command_for;
        use rabs_sandbox::dependency_context::native_archive::{
            NativeArchiveInvocation, build_native_archive_argv,
        };
        use rabs_sandbox::dependency_context::{
            DependencyExecutionMode, DependencyIsolationSupport,
        };
        use std::process::Stdio;
        use std::time::{Duration, Instant};

        let owner = tempfile::Builder::new()
            .prefix("proof-")
            .tempdir_in(self.private_inputs.path())
            .map_err(error)?;
        let output = owner.path().join("output");
        let home = owner.path().join("home");
        std::fs::create_dir(&output).map_err(error)?;
        std::fs::create_dir(&home).map_err(error)?;
        self.retained_runtime
            .verify_on_filesystem(&output, || false)
            .map_err(error)?;
        self.verify_runtime()?;
        self.verify_private_inputs()?;
        let support = DependencyIsolationSupport::probe(DependencyExecutionMode::Rlib);
        let launch = if let Some(compile) = &self.compile {
            use rabs_sandbox::dependency_context::native_compile::{
                NativeCompileInvocation, build_native_compile_argv,
            };
            build_native_compile_argv(
                &NativeCompileInvocation {
                    argv: &self.plan.argv,
                    cwd: &self.plan.cwd,
                    env: &self.plan.env,
                    source: &compile.plan.source,
                    output: &self.plan.output,
                    directories: &compile.directory_paths(),
                },
                &self.input_backings,
                &self.toolchain_root,
                &output,
                &home,
                &self.retained_runtime,
                &support,
            )
        } else {
            build_native_archive_argv(
                &NativeArchiveInvocation {
                    argv: &self.plan.argv,
                    cwd: &self.plan.cwd,
                    env: &self.plan.env,
                    output: &self.plan.output,
                    inputs: &self.plan.inputs,
                },
                &self.input_backings,
                &self.toolchain_root,
                &output,
                &home,
                &self.retained_runtime,
                &support,
            )
        }
        .map_err(error)?;
        let mut command = command_for(&launch);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let process = match ManagedProcessGroup::spawn_command(command, Attribution::default()) {
            Ok(process) => process,
            Err(cause) => {
                // Formation failure may follow a successful spawn. The
                // supervisor attempts cleanup, but returns no verified-empty
                // group receipt on this path. Preserve every backing owner.
                self.retain_unconfirmed_verifier(owner);
                return Err(error(format!(
                    "closed archiver spawn cleanup unconfirmed: {cause}"
                )));
            }
        };
        let group = process.pgid();
        let start = Instant::now();
        let mut expired = false;
        let mut oversized = false;
        let produced = output.join(&self.plan.output_name);
        let drained = process.wait_with_bounded_drain_budget(
            &DrainLimits::new(owner.path().join("drain")),
            MAX_TRANSCRIPT_BYTES as u64,
            || {
                expired |= start.elapsed() >= Duration::from_secs(15);
                oversized |= std::fs::symlink_metadata(&produced)
                    .is_ok_and(|metadata| metadata.len() > MAX_ARCHIVE_BYTES);
                expired || oversized
            },
        );
        let resolved = match &drained {
            Ok(output) => output.residual_group_members == 0,
            Err(_) => rabs_asupersync::process_groups::members_from_proc(group)
                .is_ok_and(|members| members.is_empty()),
        };
        if !resolved {
            self.retain_unconfirmed_verifier(owner);
            return Err(error("closed archiver process-group cleanup unconfirmed"));
        }
        let drained = drained.map_err(error)?;
        if expired
            || oversized
            || drained.residual_group_members != 0
            || !drained.status.success()
            || drained.stdout.total_bytes() != 0
            || drained.stderr.resident() != report.stderr
            || drained.stderr.total_bytes() != report.stderr.len() as u64
        {
            return Err(error(
                "closed archiver execution or transcript differs from the wrapper result",
            ));
        }
        self.retained_runtime
            .verify_on_filesystem(&output, || false)
            .map_err(error)?;
        self.verify_private_inputs()?;
        self.verify_runtime()?;
        if std::fs::symlink_metadata(&produced).map_err(error)?.len() > MAX_ARCHIVE_BYTES {
            return Err(error("independent archive exceeds capture bound"));
        }
        let (_, actual) = digest_stable(&produced).map_err(error)?;
        if &actual != archive {
            return Err(error("archive differs from independent closed execution"));
        }
        Ok(())
    }

    /// Uncertain cleanup is not a completed attempt. Retain the exact input,
    /// runtime, SDK and writable proof owners for the service lifetime, and refuse
    /// further native work for this operation so repeated requests cannot
    /// accumulate unbounded unresolved verifiers. The caller's original
    /// archive is never a writable mount in this private execution.
    fn retain_unconfirmed_verifier(self: &Arc<Self>, owner: tempfile::TempDir) {
        self.verifier_unsettled.store(true, Ordering::Release);
        self.cleanup_failed.store(true, Ordering::Release);
        std::mem::forget(owner);
        std::mem::forget(Arc::clone(self));
    }
}

#[derive(Debug)]
enum PreparationState {
    Warming {
        stopped: Arc<AtomicBool>,
        thread: JoinHandle<Result<Arc<PreparedArchive>, String>>,
    },
    Ready(Arc<PreparedArchive>),
    Refused(String),
}

#[derive(Debug)]
struct Preparation {
    request: String,
    state: PreparationState,
}

/// Operation-owned bounded warming. Dropping the edge cancels and joins every
/// unfinished observer; there is no detached filesystem work after teardown.
#[derive(Debug, Default)]
pub(crate) struct NativePreparer {
    entries: Mutex<VecDeque<Preparation>>,
    cleanup_failed: Arc<AtomicBool>,
}

pub(crate) enum PreparationResult {
    Pending,
    Ready(Arc<PreparedArchive>),
    Refused(String),
}

impl NativePreparer {
    pub(crate) fn prepare(
        &self,
        plan: NativeArchivePlan,
        paths: Arc<canonical::CanonicalPaths>,
    ) -> PreparationResult {
        let request = format!("archive:{:?}:{:?}:{:?}", plan.argv, plan.cwd, plan.env);
        self.prepare_with(request, paths, move |paths, stopped, cleanup_failed| {
            PreparedArchive::prepare(plan, paths, stopped, cleanup_failed)
        })
    }

    pub(crate) fn prepare_compile(
        &self,
        plan: rabs_key::native_compile::NativeCompilePlan,
        paths: Arc<canonical::CanonicalPaths>,
    ) -> PreparationResult {
        let request = format!("compile:{:?}:{:?}:{:?}", plan.argv, plan.cwd, plan.env);
        self.prepare_with(request, paths, move |paths, stopped, cleanup_failed| {
            PreparedArchive::prepare_compile(plan, paths, stopped, cleanup_failed)
        })
    }

    fn prepare_with(
        &self,
        request: String,
        paths: Arc<canonical::CanonicalPaths>,
        prepare: impl FnOnce(
            Arc<canonical::CanonicalPaths>,
            &AtomicBool,
            Arc<AtomicBool>,
        ) -> Result<PreparedArchive, String>
        + Send
        + 'static,
    ) -> PreparationResult {
        if self.cleanup_failed.load(Ordering::Acquire) {
            return PreparationResult::Refused(error(
                "native verifier cleanup is unconfirmed for this operation",
            ));
        }
        let request = format!("{:p}:{request}", Arc::as_ptr(&paths));
        let Ok(mut entries) = self.entries.lock() else {
            return PreparationResult::Refused(error("preparer poisoned"));
        };
        if let Some(index) = entries.iter().position(|entry| entry.request == request) {
            let mut entry = entries.remove(index).expect("located preparation");
            if matches!(&entry.state, PreparationState::Warming { thread, .. } if thread.is_finished())
            {
                let PreparationState::Warming { thread, .. } = entry.state else {
                    unreachable!()
                };
                entry.state = match thread.join() {
                    Ok(Ok(prepared)) => PreparationState::Ready(prepared),
                    Ok(Err(reason)) => PreparationState::Refused(reason),
                    Err(_) => PreparationState::Refused(error("preparation panicked")),
                };
            }
            let result = match &entry.state {
                PreparationState::Warming { .. } => PreparationResult::Pending,
                PreparationState::Ready(prepared) => match prepared.verify(true) {
                    Ok(()) => PreparationResult::Ready(Arc::clone(prepared)),
                    Err(reason) => PreparationResult::Refused(reason),
                },
                PreparationState::Refused(reason) => PreparationResult::Refused(reason.clone()),
            };
            // A stale input generation is not a permanent refusal. The next
            // invocation can capture its new bytes, but this caller falls open.
            if !matches!(&result, PreparationResult::Refused(_)) {
                entries.push_back(entry);
            }
            return result;
        }
        if entries
            .iter()
            .filter(|entry| matches!(&entry.state, PreparationState::Warming { .. }))
            .count()
            >= MAX_WARMING
        {
            return PreparationResult::Pending;
        }
        if entries.len() >= MAX_PREPARATIONS {
            if let Some(index) = entries
                .iter()
                .position(|entry| !matches!(&entry.state, PreparationState::Warming { .. }))
            {
                entries.remove(index);
            } else {
                return PreparationResult::Pending;
            }
        }
        let stopped = Arc::new(AtomicBool::new(false));
        let cancellation = Arc::clone(&stopped);
        let cleanup_failed = Arc::clone(&self.cleanup_failed);
        let thread = match std::thread::Builder::new()
            .name("rabs-native-facts".into())
            .spawn(move || prepare(paths, &cancellation, cleanup_failed).map(Arc::new))
        {
            Ok(thread) => thread,
            Err(cause) => return PreparationResult::Refused(error(cause)),
        };
        entries.push_back(Preparation {
            request,
            state: PreparationState::Warming { stopped, thread },
        });
        PreparationResult::Pending
    }
}

impl Drop for NativePreparer {
    fn drop(&mut self) {
        let entries = self
            .entries
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for entry in entries.iter() {
            if let PreparationState::Warming { stopped, .. } = &entry.state {
                stopped.store(true, Ordering::Release);
            }
        }
        for entry in entries.drain(..) {
            if let PreparationState::Warming { thread, .. } = entry.state {
                let _ = thread.join();
            }
        }
    }
}

pub(crate) enum NativeDecision {
    Hit(NativePendingServe),
    Execute(NativeAttempt),
    InFlight,
    PassThrough(String),
}

#[derive(Debug)]
pub(crate) struct NativeAttempt {
    coord: Arc<CoordLive>,
    request: Arc<PreparedArchive>,
    serial: u64,
    authority: Option<AttemptAuthority>,
    settled: bool,
}

impl LiveDependencyLane {
    pub(crate) fn decide_native_archive(&self, request: Arc<PreparedArchive>) -> NativeDecision {
        match self.native_decide(request) {
            Ok(decision) => decision,
            Err(reason) => NativeDecision::PassThrough(reason),
        }
    }

    fn native_decide(&self, request: Arc<PreparedArchive>) -> Result<NativeDecision, String> {
        request.verify(true)?;
        let cas = self
            .coord
            .live_cas()
            .ok_or_else(|| error("no CAS mounted"))?;
        let loaded = {
            let mut store = cas.store().lock().map_err(|_| error("store poisoned"))?;
            store
                .published_manifest_key(&request.key.action_key)
                .map_err(error)?
                .and_then(|manifest_key| {
                    load_manifest(&mut *store, &manifest_key).and_then(|manifest| {
                        load_bound_transcript(&mut *store, &manifest).map(
                            |(transcript_id, transcript)| {
                                (manifest_key, manifest, transcript_id, transcript)
                            },
                        )
                    })
                })
        };
        if let Some((manifest_key, manifest, transcript_id, transcript)) = loaded
            && matches!(
                self.coord.serve_for_subscriber(
                    &request.key.action_key,
                    &request.physical_directory,
                    &request.expected(),
                    now_micros(),
                    ServeMode::Preview
                ),
                Ok(ServeOutcome::Servable)
            )
        {
            return Ok(NativeDecision::Hit(NativePendingServe {
                coord: Arc::clone(&self.coord),
                request,
                manifest_key,
                manifest,
                transcript_id,
                transcript,
            }));
        }
        let key = request.key.action_key.clone();
        if self.coord.submitted_actor(&key).map_err(error)?.is_some() {
            return Ok(NativeDecision::InFlight);
        }
        let worker = self.local_worker()?;
        {
            let mut store = cas.store().lock().map_err(|_| error("store poisoned"))?;
            store
                .upsert_action_entry(&ActionEntryRow {
                    action_key: key.clone(),
                    key_epoch: request.key.descriptor.key_epoch,
                    projection_epoch: request.key.descriptor.projection_epoch,
                })
                .map_err(error)?;
        }
        let submission = ActionSubmission::from_snapshot(
            request.key.descriptor.clone(),
            &request.inputs,
            Arc::clone(&request.snapshot),
            &request.mappings,
        )
        .map_err(error)?;
        if submission.key() != key {
            return Err(error("submission differs from archive key"));
        }
        let join = JoinRequest {
            operation: BuildOperationId(u128::from(
                OPERATION_SERIAL.fetch_add(1, Ordering::Relaxed),
            )),
            kind: SubscriberKind::ForegroundAgent,
            queue_priority: 200,
            deadline_unix_micros: None,
            presentation: compute(
                if request.compile.is_some() {
                    "rabs.native-compile.presentation.v1"
                } else {
                    "rabs.native-archive.presentation.v1"
                },
                request.plan.output.as_bytes(),
            ),
            requirements: SubscriptionRequirements::unrestricted(),
        };
        self.coord
            .submit_action(submission, join, now_micros(), 0)
            .map_err(error)?;
        let Some(serial) = self.coord.claim_submitted_dispatch(&key).map_err(error)? else {
            return Ok(NativeDecision::InFlight);
        };
        let mut attempt = NativeAttempt {
            coord: Arc::clone(&self.coord),
            request,
            serial,
            authority: None,
            settled: false,
        };
        attempt.authority = Some(
            self.coord
                .begin_claimed_dispatch(&key, serial, &worker, LOCAL_LEASE_TTL_MS)
                .map_err(error)?,
        );
        for state in [
            AttemptState::LeaseAccepted,
            AttemptState::AwaitingInputs,
            AttemptState::Materializing,
            AttemptState::Running,
        ] {
            attempt.advance(state)?;
        }
        Ok(NativeDecision::Execute(attempt))
    }
}

impl NativeAttempt {
    pub(crate) fn execution_env(&self) -> &[(String, String)] {
        &self.request.plan.env
    }
    pub(crate) fn action_key(&self) -> &TypedDigest {
        &self.request.key.action_key
    }
    pub(crate) fn attempt_hex(&self) -> String {
        self.authority
            .as_ref()
            .map(|authority| format!("{:032x}", authority.attempt_id.0))
            .unwrap_or_default()
    }

    fn advance(&self, state: AttemptState) -> Result<(), String> {
        self.coord
            .advance_started_dispatch(
                self.action_key(),
                self.serial,
                self.authority
                    .as_ref()
                    .ok_or_else(|| error("attempt not admitted"))?,
                state,
            )
            .map_err(error)
    }

    fn settle(&mut self) {
        if self.settled {
            return;
        }
        self.settled = true;
        if self.request.verifier_unsettled.load(Ordering::Acquire) {
            // Match the existing execution owner's abandon contract: preserve
            // the actor/lease for reconciliation instead of inventing Finished.
            self.coord
                .release_dispatch_claim(self.action_key(), self.serial);
            return;
        }
        let settled = self.authority.as_ref().is_some_and(|authority| {
            settle_completed_dispatch(&self.coord, self.action_key(), self.serial, authority)
                .is_ok()
        });
        if !settled {
            self.coord
                .release_dispatch_claim(self.action_key(), self.serial);
        }
    }

    pub(crate) fn capture(
        self,
        report: &CompletionReport,
    ) -> Result<NativeCapturedAttempt, String> {
        self.advance(AttemptState::ProcessExited)?;
        if report.exit_code != Some(0)
            || report.signal.is_some()
            || !report.stdout.is_empty()
            || report.stderr.len() > MAX_TRANSCRIPT_BYTES
        {
            return Err(error("unsuccessful or unsupported archiver transcript"));
        }
        self.request.verify_runtime()?;
        self.advance(AttemptState::HarvestingOutputs)?;
        self.advance(AttemptState::UploadingOutputs)?;
        let cas = self
            .coord
            .live_cas()
            .ok_or_else(|| error("no CAS mounted"))?;
        let capture =
            output_capture::stage_output(cas, &self.request.physical_output, MAX_ARCHIVE_BYTES)?;
        if self.request.compile.is_some() {
            capture.require_ordinary_object()?;
        } else {
            capture.require_closed_archive()?;
        }
        let known = capture.known();
        // Full independent bytes close both a racing prior archive and a
        // forged wrapper/index. No client completion is execution authority.
        self.request.independently_verify(report, &known.digest)?;
        known.verify_generation()?;
        self.request.verify_runtime()?;
        let authority = self
            .authority
            .clone()
            .ok_or_else(|| error("attempt not admitted"))?;
        let pins = CapturePins::new(Arc::clone(cas), &authority);
        let mut staged = vec![StagedCaptureObject::Output(Box::new(capture))];
        let outputs = vec![LogicalOutput {
            role: OutputRole::Materializable,
            virtual_path: RawBytes::new(self.request.plan.output_name.as_bytes().to_vec()),
            object: ObjectId(known.digest.clone()),
        }];
        staged.push(StagedCaptureObject::BundleRoot(outputs.clone()));
        let transcript = stage_metadata(&mut staged, report.stderr.clone(), ObjectClass::Source)?;
        let json_bytes = |value: serde_json::Value| serde_json::to_vec(&value).map_err(error);
        let mut process_evidence = serde_json::json!({
            "kind":self.request.evidence_kind("closed-process"), "exit_code":0,
            "independently_verified":true, "stdout_bytes":0,
            "stderr":digest_key(&transcript.0),
        });
        process_evidence[if self.request.compile.is_some() {
            "object"
        } else {
            "archive"
        }] = serde_json::json!(digest_key(&known.digest));
        let evidence_parts = [
            stage_bytes(
                &mut staged,
                json_bytes(serde_json::json!({
                    "kind":self.request.evidence_kind("snapshot"),
                    "input_manifest":digest_key(&self.request.key.descriptor.action_inputs),
                    "snapshot_sha256":self.request.snapshot.closure_digest().iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
                    "mappings":self.request.mappings,
                }))?,
            )?,
            stage_bytes(
                &mut staged,
                json_bytes({
                    let mut obj = serde_json::json!({
                        "kind":self.request.evidence_kind("inputs"),
                        "tool":self.request.plan.tool,
                        "inputs":self.request.inputs.inputs.iter().map(|input| serde_json::json!({
                            "path":input.virtual_path.escaped(), "object":digest_key(&input.object.0),
                        })).collect::<Vec<_>>(),
                        "runtime":digest_key(&self.request.runtime),
                    });
                    if let Some(compile) = &self.request.compile {
                        obj["header_closure"] =
                            serde_json::json!(digest_key(&compile.header_closure.closure_digest()));
                        obj["header_closure_record"] =
                            serde_json::json!(digest_key(&compile.header_closure.record_digest()));
                        obj["header_count"] =
                            serde_json::json!(compile.header_closure.entries().len());
                    }
                    obj
                })?,
            )?,
            stage_bytes(&mut staged, json_bytes(process_evidence)?)?,
            stage_bytes(
                &mut staged,
                json_bytes(serde_json::json!({
                    "kind":self.request.evidence_kind("provenance"),
                    "attempt":self.attempt_hex(),
                    "generation":format!("{:032x}", authority.action_generation.generation_id.0),
                    "worker":authority.worker_peer_id.0, "finished_unix_micros":now_micros(),
                    "rabsd_version":env!("CARGO_PKG_VERSION"),
                }))?,
            )?,
        ];
        self.advance(AttemptState::VerifyingOutputs)?;
        let declared = outputs
            .iter()
            .map(|output| (output.role, output.virtual_path.clone()))
            .collect::<Vec<_>>();
        let manifest = CanonicalActionResultManifest {
            action_key: self.action_key().clone(),
            canonical_descriptor_digest: self.request.key.descriptor_digest.clone(),
            key_epoch: self.request.key.descriptor.key_epoch,
            projection_epoch: self.request.key.descriptor.projection_epoch,
            result_kind: ResultKind::Success,
            artifact_bundle_root: None,
            logical_outputs: outputs,
            semantic_result_digest: self.request.key.descriptor_digest.clone(),
            observable_result_digest: self.request.key.descriptor_digest.clone(),
        };
        let evidence = |manifest_id: &ObjectId| AttemptEvidenceBundle {
            action_key: self.action_key().clone(),
            canonical_result_manifest_id: manifest_id.clone(),
            execution_snapshot_root: evidence_parts[0].clone(),
            observed_input_report: evidence_parts[1].clone(),
            raw_process_and_event_evidence: evidence_parts[2].clone(),
            provenance_receipt: evidence_parts[3].clone(),
            incremental_snapshot: None,
        };
        let stamped = OfferPreparedActionResult::build(
            authority.clone(),
            manifest,
            transcript.clone(),
            evidence(&transcript),
            transcript.clone(),
            transcript.0.clone(),
            &declared,
            Vec::new(),
        )
        .map_err(error)?;
        let manifest_bytes = encode_manifest_v1(&stamped.manifest);
        let manifest_id =
            stage_metadata(&mut staged, manifest_bytes.clone(), ObjectClass::DepInfo)?;
        let bundle = evidence(&manifest_id);
        let evidence_id = stage_bytes(
            &mut staged,
            json_bytes(serde_json::json!({
                "kind":"rabs-attempt-evidence-bundle-v1", "action_key":digest_key(&bundle.action_key),
                "manifest":digest_key(&bundle.canonical_result_manifest_id.0), "snapshot":digest_key(&bundle.execution_snapshot_root.0),
                "observed_inputs":digest_key(&bundle.observed_input_report.0), "process":digest_key(&bundle.raw_process_and_event_evidence.0),
                "provenance":digest_key(&bundle.provenance_receipt.0),
            }))?,
        )?;
        let offer = OfferPreparedActionResult::build(
            authority,
            stamped.manifest,
            manifest_id.clone(),
            evidence(&manifest_id),
            evidence_id,
            transcript.0.clone(),
            &declared,
            Vec::new(),
        )
        .map_err(error)?;
        if encode_manifest_v1(&offer.manifest) != manifest_bytes {
            return Err(error("manifest changed during stamping"));
        }
        self.advance(AttemptState::PreparedResultOffered)?;
        Ok(NativeCapturedAttempt {
            attempt: self,
            result: CapturedLocalResult {
                offer,
                transcript,
                manifest_key: digest_key(&manifest_id.0),
                known: vec![known],
                pins,
                staged,
            },
        })
    }

    fn publish_captured(
        &self,
        mut captured: CapturedLocalResult,
    ) -> Result<(CompletionOutcome, Vec<KnownOutput>), String> {
        let cas = self
            .coord
            .live_cas()
            .ok_or_else(|| error("no CAS mounted"))?;
        // This frontier is after the custody ACK. Only the retained immutable
        // candidate is consumed; the caller is free to mutate its target tree.
        captured.store_staged(cas)?;
        let CapturedLocalResult {
            offer,
            transcript,
            known,
            pins: _pins,
            ..
        } = captured;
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
            Err(reason) => {
                self.advance(AttemptState::RejectedAsStale)?;
                return Ok((CompletionOutcome::Refused(reason.to_string()), known));
            }
        };
        let mut store = cas.store().lock().map_err(|_| error("store poisoned"))?;
        store
            .record_decision_receipt(
                LIVE_TRANSCRIPT_RECEIPT,
                &digest_key(self.action_key()),
                0,
                &digest_key(&transcript.0),
                "independently verified native archive stderr",
            )
            .map_err(error)?;
        Ok((outcome, known))
    }
}

impl Drop for NativeAttempt {
    fn drop(&mut self) {
        self.settle();
    }
}

#[derive(Debug)]
pub(crate) struct NativeCapturedAttempt {
    attempt: NativeAttempt,
    result: CapturedLocalResult,
}

impl NativeCapturedAttempt {
    pub(crate) fn attempt_hex(&self) -> String {
        self.attempt.attempt_hex()
    }
    pub(crate) fn manifest_key(&self) -> &str {
        &self.result.manifest_key
    }
    pub(crate) fn publish(mut self) -> (CompletionOutcome, Vec<KnownOutput>) {
        let result = self.attempt.publish_captured(self.result);
        self.attempt.settle();
        result.unwrap_or_else(|reason| (CompletionOutcome::NotPublished(reason), Vec::new()))
    }
}

#[derive(Debug)]
pub(crate) struct NativePendingServe {
    coord: Arc<CoordLive>,
    request: Arc<PreparedArchive>,
    manifest_key: String,
    manifest: CanonicalActionResultManifest,
    transcript_id: TypedDigest,
    transcript: Vec<u8>,
}

impl NativePendingServe {
    pub(crate) fn action_key(&self) -> &TypedDigest {
        &self.request.key.action_key
    }
    pub(crate) fn manifest_key(&self) -> &str {
        &self.manifest_key
    }
    fn verify_transcript(&self) -> Result<(), String> {
        let cas = self
            .coord
            .live_cas()
            .ok_or_else(|| error("no CAS mounted"))?;
        let mut store = cas.store().lock().map_err(|_| error("store poisoned"))?;
        if bound_transcript_id(&mut *store, &self.manifest).as_ref() != Some(&self.transcript_id) {
            return Err(error(
                "native archive transcript unavailable or quarantined",
            ));
        }
        Ok(())
    }

    pub(crate) fn install(self) -> InstallResult {
        if let Err(reason) = self
            .request
            .verify(true)
            .and_then(|()| self.request.verify_runtime())
            .and_then(|()| self.verify_transcript())
        {
            return InstallResult::Declined(reason);
        }
        match self.coord.serve_cached_result(
            self.action_key(),
            &self.manifest_key,
            &self.request.physical_directory,
            &self.request.expected(),
            now_micros(),
            None,
        ) {
            Ok(ServeOutcome::Served { files }) => {
                let verified = (|| -> Result<Vec<KnownOutput>, String> {
                    if files != vec![self.request.physical_output.clone()] {
                        return Err(error("installed archive set differs"));
                    }
                    let committed = committed_output(&self.manifest, &files[0])?;
                    let installed = known_installed_output(&files[0], &committed.object.0)?;
                    self.request.verify_runtime()?;
                    self.verify_transcript()?;
                    installed.verify_generation()?;
                    Ok(vec![installed])
                })();
                match verified {
                    Ok(installed) => InstallResult::Served {
                        transcript: self.transcript,
                        installed,
                    },
                    Err(reason) => InstallResult::OutputExposedFault(reason),
                }
            }
            Ok(other) => InstallResult::Declined(format!("{other:?}")),
            Err(reason) => native_install_failure(reason),
        }
    }
}

pub(super) fn native_install_failure_pub(reason: ServeError) -> InstallResult {
    native_install_failure(reason)
}

/// Native quick append cannot be retried once any cached archive is visible.
/// Preserve the materializer's explicit installed prefix instead of treating
/// a settled writer as proof that repeating the original operation is safe.
fn native_install_failure(reason: ServeError) -> InstallResult {
    let exposed = match &reason {
        ServeError::Materialize(failure) => !failure.installed.is_empty(),
        ServeError::MetadataExposed { .. } => true,
        ServeError::CoordinatorUnavailable
        | ServeError::NoStore
        | ServeError::StoreUnavailable
        | ServeError::Store(_)
        | ServeError::UnsafeVirtualPath { .. }
        | ServeError::DestinationConflict { .. }
        | ServeError::Preparation { .. } => false,
    };
    if exposed {
        InstallResult::OutputExposedFault(reason.to_string())
    } else {
        InstallResult::Fault(reason.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::janitor::store::{LiveCas, mount_and_reconcile};
    use rabs_key::native_archive::{NativeArchiveRequest, plan_native_archive};
    use rabs_sandbox::dependency_context::{DependencyExecutionMode, DependencyIsolationSupport};
    use rabs_sandbox::toolchain_dataset::{ToolchainLimits, capture_toolchain};
    use std::process::{Command, Stdio};

    const TOOL: &str = "/__rabs/toolchain/bin/ar";
    const OUTPUT: &str = "/__rabs/out/cargo/debug/build/native/out/libnative.a";
    const FIRST: &str = "/__rabs/out/cargo/debug/build/native/out/first.o";
    const SECOND: &str = "/__rabs/workspace/second.o";

    #[test]
    fn native_archive_install_failure_preserves_output_exposure_frontier() {
        use rabs_cas::materialization::{
            ActionMaterializeFailure, MaterializeError, OutputMaterialized,
        };

        let failure = |installed| {
            ServeError::Materialize(ActionMaterializeFailure {
                installed,
                error: MaterializeError::Io {
                    step: "native-fixture",
                    error: "installation interrupted".into(),
                },
            })
        };
        assert!(matches!(
            native_install_failure(failure(Vec::new())),
            InstallResult::Fault(_)
        ));
        let installed = vec![OutputMaterialized {
            role: OutputRole::Materializable,
            virtual_path: RawBytes::from("libnative.a"),
            destination: PathBuf::from(OUTPUT),
            bytes: 128,
            nanos: 1,
        }];
        assert!(matches!(
            native_install_failure(failure(installed)),
            InstallResult::OutputExposedFault(_)
        ));
        assert!(matches!(
            native_install_failure(ServeError::CoordinatorUnavailable),
            InstallResult::Fault(_)
        ));
    }

    struct Fixture {
        owner: Arc<tempfile::TempDir>,
        paths: Arc<canonical::CanonicalPaths>,
        coord: Arc<CoordLive>,
        cas: Arc<LiveCas>,
        lane: LiveDependencyLane,
    }

    fn checked(command: &mut Command) -> std::process::Output {
        let output = command
            .output()
            .expect("native fixture executable is available");
        assert!(
            output.status.success(),
            "native fixture command failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    impl Fixture {
        fn new() -> Self {
            use std::os::unix::fs::DirBuilderExt as _;

            let source = crate::test_util::private_tempdir();
            std::fs::create_dir(source.path().join("bin")).unwrap();
            let archiver = std::fs::canonicalize("/usr/bin/ar").unwrap();
            std::fs::copy(archiver, source.path().join("bin/ar")).unwrap();
            let owner = Arc::new(crate::test_util::private_tempdir());
            let image = Arc::new(
                capture_toolchain(
                    source.path(),
                    &owner.path().join("toolchain"),
                    None,
                    &ToolchainLimits::default(),
                    || false,
                )
                .unwrap(),
            );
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
                    let backing = if *visible == "/__rabs/toolchain" {
                        image.root().to_owned()
                    } else {
                        let path = owner.path().join(format!("root-{index}"));
                        std::fs::DirBuilder::new()
                            .mode(0o700)
                            .create(&path)
                            .unwrap();
                        path
                    };
                    (PathBuf::from(visible), backing)
                })
                .collect();
            let paths = canonical::CanonicalPaths::new(Arc::clone(&owner), mappings)
                .unwrap()
                .with_captured_toolchain(Some(image))
                .unwrap()
                .with_native_archive_tool(TOOL)
                .unwrap()
                .require_closed_dependency_execution()
                .unwrap();
            assert!(
                paths.require_local_capture().is_err(),
                "project execution must keep local capture forbidden"
            );
            for (visible, symbol, number) in [(FIRST, "first", 17), (SECOND, "second", 25)] {
                let object = paths.physical(Path::new(visible)).unwrap();
                std::fs::create_dir_all(object.parent().unwrap()).unwrap();
                let source = owner.path().join(format!("{symbol}.c"));
                std::fs::write(
                    &source,
                    format!("int {symbol}(void) {{ return {number}; }}\n"),
                )
                .unwrap();
                checked(
                    Command::new("cc")
                        .args(["-c", "-fno-lto"])
                        .arg(&source)
                        .arg("-o")
                        .arg(&object),
                );
            }
            let cas = Arc::new(mount_and_reconcile(&owner.path().join("cas")).unwrap());
            let coord = Arc::new(CoordLive::with_cas(Arc::clone(&cas)));
            coord
                .acquire_boot_authority("native-archive-fixture")
                .unwrap();
            coord.mark_up();
            let lane = LiveDependencyLane::new(Arc::clone(&coord));
            Self {
                owner,
                paths,
                coord,
                cas,
                lane,
            }
        }

        fn prepared(&self) -> Arc<PreparedArchive> {
            let argv = [TOOL, "crsD", OUTPUT, FIRST, SECOND].map(str::to_owned);
            let env = vec![("LC_ALL".to_owned(), "C".to_owned())];
            let plan = plan_native_archive(NativeArchiveRequest {
                argv: &argv,
                cwd: "/__rabs/workspace",
                env: &env,
            })
            .unwrap();
            Arc::new(
                PreparedArchive::prepare(
                    plan,
                    Arc::clone(&self.paths),
                    &AtomicBool::new(false),
                    Arc::new(AtomicBool::new(false)),
                )
                .unwrap(),
            )
        }

        fn stock(&self) -> CompletionReport {
            let output = checked(
                Command::new(self.paths.physical(Path::new(TOOL)).unwrap())
                    .env_clear()
                    .env("LC_ALL", "C")
                    .stdin(Stdio::null())
                    .arg("crsD")
                    .arg(self.paths.physical(Path::new(OUTPUT)).unwrap())
                    .arg(self.paths.physical(Path::new(FIRST)).unwrap())
                    .arg(self.paths.physical(Path::new(SECOND)).unwrap()),
            );
            CompletionReport {
                exit_code: output.status.code(),
                signal: None,
                stdout: output.stdout,
                stderr: output.stderr,
            }
        }

        fn execute(&self, request: Arc<PreparedArchive>) -> NativeAttempt {
            match self.lane.decide_native_archive(request) {
                NativeDecision::Execute(attempt) => attempt,
                NativeDecision::PassThrough(reason) => {
                    panic!("native fixture was refused: {reason}")
                }
                _ => panic!("native fixture needs an independent admitted execution"),
            }
        }

        fn move_output(&self, name: &str) {
            std::fs::rename(
                self.paths.physical(Path::new(OUTPUT)).unwrap(),
                self.owner.path().join(name),
            )
            .unwrap();
        }

        fn published(&self, request: &PreparedArchive) -> Option<String> {
            self.cas
                .store()
                .lock()
                .unwrap()
                .published_manifest_key(&request.key.action_key)
                .unwrap()
        }
    }

    #[test]
    fn native_archive_retains_exact_sparse_inputs_and_rejects_changed_generations() {
        let fixture = Fixture::new();
        let request = fixture.prepared();
        assert_eq!(request.mappings.len(), 2);
        // Private on every host, whatever the umask is.
        let private = std::fs::metadata(request.private_inputs.path()).unwrap();
        assert_eq!(private.mode() & 0o777, 0o700);
        let submitted = ActionSubmission::from_snapshot(
            request.key.descriptor.clone(),
            &request.inputs,
            Arc::clone(&request.snapshot),
            &request.mappings,
        )
        .unwrap();
        assert_eq!(submitted.key(), request.key.action_key);
        let attempt = fixture.execute(Arc::clone(&request));
        let report = fixture.stock();
        std::fs::write(
            fixture.paths.physical(Path::new(FIRST)).unwrap(),
            b"changed after dispatch",
        )
        .unwrap();
        assert!(
            attempt
                .capture(&report)
                .unwrap_err()
                .contains("input changed")
        );
        assert!(fixture.published(&request).is_none());
        assert!(
            fixture
                .coord
                .submitted_actor(&request.key.action_key)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn native_archive_closed_proof_rejects_forged_symbol_index_and_racing_members() {
        if !DependencyIsolationSupport::probe(DependencyExecutionMode::Rlib).is_supported() {
            eprintln!(
                "native archive closed proof unavailable: host cannot create the required namespace"
            );
            return;
        }
        for forged_index in [true, false] {
            let fixture = Fixture::new();
            let request = fixture.prepared();
            let attempt = fixture.execute(Arc::clone(&request));
            if !forged_index {
                // This archive appears after fresh-output admission. Its extra
                // ordinary object would survive an rcsD update without proof.
                let extra = fixture.owner.path().join("unkeyed.o");
                std::fs::copy(fixture.paths.physical(Path::new(FIRST)).unwrap(), &extra).unwrap();
                checked(
                    Command::new(fixture.paths.physical(Path::new(TOOL)).unwrap())
                        .arg("crsD")
                        .arg(fixture.paths.physical(Path::new(OUTPUT)).unwrap())
                        .arg(extra),
                );
            }
            let report = fixture.stock();
            if forged_index {
                let path = fixture.paths.physical(Path::new(OUTPUT)).unwrap();
                let mut bytes = std::fs::read(&path).unwrap();
                assert_eq!(&bytes[..8], b"!<arch>\n");
                assert_eq!(&bytes[8..10], b"/ ");
                assert_eq!(u32::from_be_bytes(bytes[68..72].try_into().unwrap()), 2);
                let first = bytes[72..76].to_vec();
                let second = bytes[76..80].to_vec();
                bytes[72..76].copy_from_slice(&second);
                bytes[76..80].copy_from_slice(&first);
                std::fs::write(path, bytes).unwrap();
            }
            let reason = attempt.capture(&report).unwrap_err();
            assert!(reason.contains("independent closed execution"), "{reason}");
            assert!(fixture.published(&request).is_none());
            assert!(
                fixture
                    .coord
                    .submitted_actor(&request.key.action_key)
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn native_archive_actual_cold_capture_publication_and_sampled_hit_match_stock() {
        if !DependencyIsolationSupport::probe(DependencyExecutionMode::Rlib).is_supported() {
            eprintln!(
                "native archive cold/hit proof unavailable: host cannot create the required namespace"
            );
            return;
        }
        let fixture = Fixture::new();
        let request = fixture.prepared();
        let mut stock = None;
        for (index, outcome) in [
            CompletionOutcome::Committed,
            CompletionOutcome::Verified,
            CompletionOutcome::Verified,
        ]
        .into_iter()
        .enumerate()
        {
            let attempt = fixture.execute(Arc::clone(&request));
            let report = fixture.stock();
            let bytes = std::fs::read(&request.physical_output).unwrap();
            assert!(stock.as_ref().is_none_or(|expected| expected == &bytes));
            stock = Some(bytes);
            let captured = attempt.capture(&report).unwrap();
            assert!(
                fixture
                    .coord
                    .submitted_actor(&request.key.action_key)
                    .unwrap()
                    .is_some()
            );
            // Custody owns private bytes. The source target may disappear as
            // soon as the wrapper acknowledges, before the durable commit.
            fixture.move_output(&format!("original-{index}.a"));
            assert_eq!(captured.publish().0, outcome);
            assert!(
                fixture
                    .coord
                    .submitted_actor(&request.key.action_key)
                    .unwrap()
                    .is_none()
            );
        }
        assert!(fixture.published(&request).is_some());
        let pending = match fixture.lane.decide_native_archive(Arc::clone(&request)) {
            NativeDecision::Hit(pending) => pending,
            NativeDecision::PassThrough(reason) => panic!("qualified native hit refused: {reason}"),
            _ => panic!("three independently validated executions must qualify native replay"),
        };
        assert!(
            !request.physical_output.exists(),
            "preview cannot install without consent"
        );
        match pending.install() {
            InstallResult::Served {
                transcript,
                installed,
            } => {
                assert!(transcript.is_empty());
                assert_eq!(installed.len(), 1);
                assert_eq!(installed[0].path, request.physical_output);
            }
            other => panic!("native hit failed: {other:?}"),
        }
        assert_eq!(
            std::fs::read(&request.physical_output).unwrap(),
            stock.unwrap()
        );
        let consumer = fixture.owner.path().join("consumer.c");
        std::fs::write(&consumer, b"int first(void); int second(void); int main(void) { return first()+second()==42 ? 0 : 1; }\n").unwrap();
        let executable = fixture.owner.path().join("consumer");
        checked(
            Command::new("cc")
                .arg(consumer)
                .arg(&request.physical_output)
                .arg("-o")
                .arg(&executable),
        );
        checked(&mut Command::new(executable));

        // A new authority frontier between preview and acceptance cannot
        // inherit the old coordinator's right to write this target.
        fixture.move_output("installed.a");
        let pending = match fixture.lane.decide_native_archive(Arc::clone(&request)) {
            NativeDecision::Hit(pending) => pending,
            _ => panic!("qualified native action should remain previewable"),
        };
        fixture.coord.mark_down();
        assert!(!matches!(pending.install(), InstallResult::Served { .. }));
        assert!(!request.physical_output.exists());
    }
}
