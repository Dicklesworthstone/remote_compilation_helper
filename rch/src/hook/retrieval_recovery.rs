//! Durable source ownership and identity-bound collection. Never replays a command.
use super::super::artifact_patterns::build_system::{BuildSystemOutputDiscovery, merge_patterns};
use super::super::artifact_patterns::direct_compiler::{
    GoCompilationOnly, GoCoverageCapture, NativeOutputContract, NativeOutputPlatform,
    native_output_contract,
};
use super::super::artifact_patterns::{
    cargo_bins, cargo_retrieval_exclusions_apply, cargo_retrieval_patterns,
};
use super::super::cargo_output_contract::{
    CargoCallerPaths, CargoOutputCapture, CargoOutputContract,
};
use super::*;
use crate::hook::ssh::RemoteSourceAuthorityLock;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};

#[cfg(unix)]
#[path = "publication_copy.rs"]
mod publication_copy;
#[cfg(unix)]
use publication_copy::prepare_output_temporary;

#[path = "publication_runtime.rs"]
mod publication_runtime;
use publication_runtime::PublicationPoint;
#[path = "publication_journal.rs"]
mod publication_journal;
#[path = "publication_state.rs"]
mod publication_state;
use publication_state::{decode_recipe_value, decode_recipe_value_for_override};
#[cfg(all(test, unix))]
#[path = "publication_runtime_tests.rs"]
mod publication_runtime_tests;

#[path = "recovery_completion.rs"]
mod recovery_completion;
pub(crate) use recovery_completion::{daemon_absence_is_conclusive, unix_ms_now};
#[cfg(unix)]
#[path = "recovery_custody.rs"]
mod recovery_custody;
#[cfg(unix)]
pub(in crate::hook) use recovery_custody::completed_custody_release;
#[path = "recovery_owner.rs"]
pub(in crate::hook) mod recovery_owner;
#[cfg(unix)]
#[path = "result_inspection.rs"]
pub(in crate::hook) mod result_inspection;
#[cfg(unix)]
pub(crate) use result_inspection::inspect_result;
#[path = "result_recovery.rs"]
mod result_recovery;

/// The publication journal seals this whole field. A path-only reader must
/// reject an explicit package selection instead of publishing without it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum CallerJsonPolicy {
    PackagesV1 {
        root: PathBuf,
        packages: BTreeSet<String>,
    },
    #[serde(untagged)]
    Root(PathBuf),
}

impl CallerJsonPolicy {
    fn root(&self) -> &Path {
        match self {
            Self::Root(root) | Self::PackagesV1 { root, .. } => root,
        }
    }

    fn packages(&self) -> Option<&BTreeSet<String>> {
        match self {
            Self::PackagesV1 { packages, .. } => Some(packages),
            Self::Root(_) => None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct RecoveryRecipe {
    version: u32,
    wrapper_id: String,
    build_id: u64,
    worker: WorkerConfig,
    identity: String,
    completion: String,
    source_roots: Vec<String>,
    /// Current admissions record this before any worker request. Legacy
    /// journals discover one exact registry and persist it before recovery
    /// mutates a claim, pair, source tree, or cancellation receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_authority_namespace: Option<SourceAuthorityNamespace>,
    /// Version 3 is a source-only admission. Older readers must refuse it,
    /// rather than canceling successful preparation as an unstarted build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_sync: Option<SourceSyncState>,
    pair: Option<(String, String)>,
    retire_root: Option<String>,
    /// An owned source pair retires by moving to this exact sibling. Persist
    /// both names before acquisition so recovery never invents new authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retained_root: Option<String>,
    /// True acknowledges a durable retained tree. False records preparation
    /// that never materialized source; it is not a retained-source receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retained_materialized: Option<bool>,
    transfer: TransferConfig,
    /// Created and synchronized before the first retrieval writes. Old stages
    /// without this evidence are never adopted for automatic reclamation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    staging_ownership: Option<StagingOwnership>,
    /// Keep the small owned root and marker after payload reclamation. This
    /// durable tombstone makes later retries leave newly added bytes alone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    staging_released: bool,
    project_root: PathBuf,
    /// An explicit caller-owned result root is pinned before admission. Recovery
    /// may deliver only into that same directory, never a replacement at its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result_destination: Option<JobResultDestination>,
    /// Optional receipt, recorded atomically with failed delivery. It is never
    /// permission to skip a worker probe, publish elsewhere or repeat a job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    abandoned_result_destination_v1: Option<LostDestination>,
    /// Declared before worker mutation. A complete, same-plan receipt is
    /// required before execution; recovery never repeats output preparation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fresh_job_results: Option<crate::hook::fresh_job_results::Preparation>,
    kind: Option<CompilationKind>,
    expected_triple: String,
    pinned_triple: Option<String>,
    allow_foreign: bool,
    package_archive: bool,
    /// The command is a `cargo run` (bd-l6y0x): its program already returned
    /// its exit status on the worker, so a foreign-platform executable left
    /// there is not a delivery failure. Older journals keep the rejection.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    program_run: bool,
    /// The job's owner does not need its outputs (bd-d4out). Written only after
    /// the command has ended. Every later recovery, also the daemon's own,
    /// then settles the job without copying anything.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    outputs_given_up: bool,
    /// Persisted before execution: a successful captured build cannot publish
    /// until its complete, same-attempt Cargo receipt supplies the output set.
    #[serde(default)]
    cargo_output_capture: Option<CargoOutputCapture>,
    /// The completed graph extends the existing artifact policy with named
    /// files, never recursive authority over an arbitrary build directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    build_system_output_capture: Option<BuildSystemOutputCapture>,
    /// A running Go test can publish coverage even when its exit is nonzero.
    /// Persist same-attempt presence before collecting; absence never selects
    /// an old file still present in the worker source tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    go_coverage_capture: Option<GoCoverageCapture>,
    /// Compiler-observed selection promises no executable. This is explicit
    /// authority to finish without retrieval, not an empty file-output glob.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    go_compilation_only: Option<GoCompilationOnly>,
    /// A required source-qualified dependency phase must be accepted before
    /// execution. Recovery retains this binding but never reconstructs a
    /// source receipt from post-workload files or ordinary delivery success.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prepared_dependencies: Option<PreparedDependencyRequirement>,
    /// Complete same-attempt stdout retained outside disposable staging trees.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cargo_stdout: Option<RetainedCargoStdout>,
    /// Complete diagnostics retained before retirement can remove the log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cargo_stderr: Option<RetainedCargoStderr>,
    /// Older attempts did not retain the supervisor's nonce. Never guess it
    /// from a compiler-controlled line of stderr.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cargo_diagnostic_filter: Option<Box<crate::transfer::CargoDiagnosticFilter>>,
    /// Persist the caller's output contract before execution so detached
    /// recovery cannot downgrade it to ordinary glob-only Cargo delivery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    caller_json_policy: Option<CallerJsonPolicy>,
    /// Selected source namespace used to project Cargo manifest/source paths.
    /// Execution and output phases keep `project_root` as the invocation cwd.
    /// Missing in legacy journals, whose source root was their invocation root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    caller_json_local_source_root: Option<PathBuf>,
    /// Persist the first caller-visible paths and bytes before worker release.
    /// Recovery must not project a later build's shared target files instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    caller_delivery: Option<RetainedCargoDelivery>,
    phases: Vec<RecoveryPhase>,
    exit_code: Option<i32>,
    returned: Option<i32>,
    /// Optional, independently versioned observation. Recovery never uses
    /// this to authorize publication, retirement or another execution. Keep
    /// an unknown version intact when updating the surrounding v2 recipe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    initial_job_delivery: Option<serde_json::Value>,
    /// Daemon accounting may have completed earlier through cancellation.
    /// Preserve its outcome independently of command and artifact delivery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    daemon_exit_code: Option<i32>,
    /// The daemon had no record of a long-dead build when its recovery
    /// settled, so it held no reservation to release (bd-ey7fr).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    daemon_record_absent: bool,
    #[serde(default)]
    prepared: bool,
    #[serde(default)]
    execution_started: bool,
    #[serde(default)]
    preparation_cancelled: bool,
    /// Cancellation is not settled by a local terminal acknowledgement. False
    /// is persisted before worker cancellation; true follows an exact worker
    /// receipt under its activity and metadata locks. None also covers legacy
    /// preparation cancellations, which still need that reconciliation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_cancellation_settled: Option<bool>,
    #[serde(default)]
    sources_released: bool,
    #[serde(default)]
    tree_retired: bool,
    #[serde(default)]
    pair_released: bool,
    #[serde(default)]
    retired: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceSyncState {
    /// Persisted before source acquisition; the completion checkpoint must
    /// cover this exact local-to-worker closure under the original grant.
    report: SourceSyncReport,
    uploads_complete: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildSystemOutputCapture {
    command: String,
    resolved: bool,
    graph_available: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedDependencyRequirement {
    request_digest: String,
    source_content_root: String,
    command_sha256: String,
    source_root: String,
    project_relative: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    preparation_relative: Option<String>,
    attestation_digest: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct StagingOwnership {
    base: PathBuf,
    base_device: u64,
    base_inode: u64,
    stage_device: u64,
    stage_inode: u64,
    marker: String,
}

/// The caller's explicit result root, captured before any remote admission.
/// Resolve an intentional root alias once; descendants remain relative and
/// cannot redirect publication outside this exact directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JobResultDestination {
    root: PathBuf,
    device: u64,
    inode: u64,
    owner: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum LostDestination {
    Missing,
    DeviceChanged,
}

impl JobResultDestination {
    #[cfg(not(unix))]
    fn loss(&self) -> Option<LostDestination> {
        None
    }

    /// Diagnose only the two cases in which an operator may elect to give up
    /// delivery. This is deliberately separate from publication verification.
    /// A missing ancestor, symlink, permission problem or an inconclusive
    /// observation must never be treated as evidence of a lost destination.
    #[cfg(unix)]
    fn loss(&self) -> Option<LostDestination> {
        use std::os::unix::fs::MetadataExt;
        if self.owner != rustix::process::geteuid().as_raw() {
            return None;
        }
        match std::fs::symlink_metadata(&self.root) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let parent = self.root.parent()?;
                let metadata = std::fs::symlink_metadata(parent).ok()?;
                (metadata.is_dir()
                    && metadata.dev() == self.device
                    && parent.canonicalize().ok()? == parent)
                    .then_some(LostDestination::Missing)
            }
            Ok(metadata) if metadata.dev() != self.device => (metadata.is_dir()
                && metadata.ino() == self.inode
                && metadata.uid() == self.owner
                && metadata.mode() & 0o022 == 0
                && self.root.canonicalize().ok()? == self.root)
                .then_some(LostDestination::DeviceChanged),
            _ => None,
        }
    }

    pub(crate) fn resolve(root: &Path) -> anyhow::Result<Self> {
        anyhow::ensure!(
            root.is_absolute()
                && !root
                    .components()
                    .any(|part| { matches!(part, std::path::Component::ParentDir) })
                && root
                    .to_str()
                    .is_some_and(|path| !path.chars().any(char::is_control)),
            "--result-dest requires an absolute directory without traversal or control characters"
        );
        let root = root.canonicalize().with_context(|| {
            format!(
                "--result-dest must name an existing directory: {}",
                root.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = std::fs::symlink_metadata(&root)?;
            // `verify` speaks of a change since the folder was accepted. Here
            // the caller has just named it, and a plain `mkdir` under umask 002
            // makes one that the group can write.
            anyhow::ensure!(
                metadata.is_dir(),
                "--result-dest must name a directory: {}",
                root.display()
            );
            anyhow::ensure!(
                metadata.mode() & 0o022 == 0,
                "--result-dest must not be writable by the group or others, but {} has mode {:04o}; \
                 run `chmod go-w` on it, or create it with `mkdir -m 700`",
                root.display(),
                metadata.mode() & 0o7777
            );
            let destination = Self {
                root,
                device: metadata.dev(),
                inode: metadata.ino(),
                owner: metadata.uid(),
            };
            destination.verify()?;
            Ok(destination)
        }
        #[cfg(not(unix))]
        anyhow::bail!("--result-dest requires Unix directory identity support")
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    fn validate_contract(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.root.is_absolute()
                && self.root.components().all(|part| {
                    matches!(
                        part,
                        std::path::Component::RootDir | std::path::Component::Normal(_)
                    )
                })
                && self
                    .root
                    .to_str()
                    .is_some_and(|path| !path.chars().any(char::is_control)),
            "mapped result root has an invalid persisted path"
        );
        Ok(())
    }

    pub(crate) fn verify(&self) -> anyhow::Result<()> {
        self.validate_contract()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = std::fs::symlink_metadata(&self.root)
                .context("mapped result root disappeared; original destination retained")?;
            anyhow::ensure!(
                metadata.is_dir()
                    && !metadata.file_type().is_symlink()
                    && metadata.dev() == self.device
                    && metadata.ino() == self.inode
                    && metadata.uid() == self.owner
                    && self.owner == rustix::process::geteuid().as_raw()
                    && metadata.mode() & 0o022 == 0
                    && self.root.canonicalize()? == self.root,
                "mapped result root identity, ownership or permissions changed; refusing publication into {}",
                self.root.display()
            );
            Ok(())
        }
        #[cfg(not(unix))]
        anyhow::bail!("mapped results require Unix directory identity support")
    }

    /// Source and control files must never become declared output authority.
    pub(crate) fn verify_separate_from(&self, protected: &Path) -> anyhow::Result<()> {
        self.verify()?;
        let protected = output_lock_root_identity(protected)?;
        anyhow::ensure!(
            !self.root.starts_with(&protected) && !protected.starts_with(&self.root),
            "--result-dest overlaps source, lease or retrieval state: {}",
            protected.display()
        );
        Ok(())
    }

    /// Protect every local source authority, including workspace metadata
    /// outside the invocation directory. Checking cwd alone would let mapped
    /// results replace inputs transferred from a sibling workspace owner.
    pub(crate) fn verify_source_roots<'a>(
        &self,
        source_roots: impl IntoIterator<Item = &'a Path>,
    ) -> anyhow::Result<()> {
        self.verify()?;
        for root in source_roots {
            self.verify_separate_from(root)?;
        }
        Ok(())
    }
}

#[cfg(unix)]
const STAGING_OWNERSHIP_MARKER: &str = ".rch-staging-ownership";

#[cfg(unix)]
struct HeldRetrievalStage {
    base: File,
    stage: File,
    evidence: StagingOwnership,
    identity: String,
    phase_count: usize,
}

#[cfg(unix)]
impl HeldRetrievalStage {
    fn directory_flags() -> rustix::fs::OFlags {
        use rustix::fs::OFlags;
        OFlags::RDONLY
            | OFlags::DIRECTORY
            | OFlags::CLOEXEC
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::NOCTTY
    }

    /// The caller just created this empty directory exclusively. Merely
    /// finding a directory (even an empty one) never grants this authority.
    fn record_created(
        base: File,
        stage: File,
        root: &Path,
        recipe: &RecoveryRecipe,
    ) -> anyhow::Result<Self> {
        use rustix::fs::{Mode, OFlags};
        use std::os::unix::fs::MetadataExt;
        let base_metadata = base.metadata()?;
        let stage_metadata = stage.metadata()?;
        let evidence = StagingOwnership {
            base: root.to_owned(),
            base_device: base_metadata.dev(),
            base_inode: base_metadata.ino(),
            stage_device: stage_metadata.dev(),
            stage_inode: stage_metadata.ino(),
            marker: format!(
                "{}:{}:{}:{}",
                recipe.wrapper_id,
                recipe.build_id,
                recipe.identity,
                uuid::Uuid::new_v4().simple()
            ),
        };
        let held = Self {
            base,
            stage,
            evidence,
            identity: recipe.identity.clone(),
            phase_count: recipe.phases.len(),
        };
        held.verify_names()?;
        let mut entries = rustix::fs::Dir::read_from(&held.stage)?;
        entries.rewind();
        while let Some(entry) = entries.read() {
            let entry = entry?;
            anyhow::ensure!(
                matches!(entry.file_name().to_bytes(), b"." | b".."),
                "new retrieval staging directory is not empty; existing bytes retained"
            );
        }
        let mut marker = File::from(rustix::fs::openat(
            &held.stage,
            STAGING_OWNERSHIP_MARKER,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )?);
        marker.write_all(held.evidence.marker.as_bytes())?;
        marker.sync_all()?;
        held.stage.sync_all()?;
        held.base.sync_all()?;
        held.verify_empty()?;
        Ok(held)
    }

    fn open(recipe: &RecoveryRecipe, evidence: &StagingOwnership) -> anyhow::Result<Self> {
        use rustix::fs::Mode;
        let base = File::from(rustix::fs::open(
            &evidence.base,
            Self::directory_flags(),
            Mode::empty(),
        )?);
        let stage = File::from(rustix::fs::openat(
            &base,
            recipe.identity.as_str(),
            Self::directory_flags(),
            Mode::empty(),
        )?);
        let held = Self {
            base,
            stage,
            evidence: evidence.clone(),
            identity: recipe.identity.clone(),
            phase_count: recipe.phases.len(),
        };
        held.verify()?;
        Ok(held)
    }

    fn verify_names(&self) -> anyhow::Result<()> {
        use rustix::fs::Mode;
        use std::os::unix::fs::MetadataExt;
        let base = self.base.metadata()?;
        let named_base = std::fs::symlink_metadata(&self.evidence.base)?;
        let stage = self.stage.metadata()?;
        let named_stage = File::from(rustix::fs::openat(
            &self.base,
            self.identity.as_str(),
            Self::directory_flags(),
            Mode::empty(),
        )?)
        .metadata()?;
        let uid = rustix::process::geteuid().as_raw();
        anyhow::ensure!(
            base.is_dir()
                && named_base.is_dir()
                && stage.is_dir()
                && named_stage.is_dir()
                && base.ino() == self.evidence.base_inode
                && named_base.dev() == base.dev()
                && named_base.ino() == self.evidence.base_inode
                && stage.ino() == self.evidence.stage_inode
                && named_stage.dev() == stage.dev()
                && named_stage.ino() == self.evidence.stage_inode
                && publication_journal::devices_match(
                    [self.evidence.base_device, self.evidence.stage_device],
                    [base.dev(), stage.dev()],
                )
                && base.uid() == uid
                && named_base.uid() == uid
                && stage.uid() == uid
                && base.mode() & 0o022 == 0
                && named_base.mode() & 0o022 == 0
                && stage.mode() & 0o077 == 0,
            "retired retrieval stage is not its original directory; all replacement bytes retained"
        );
        Ok(())
    }

    fn verify(&self) -> anyhow::Result<()> {
        use rustix::fs::{Mode, OFlags};
        use std::os::unix::fs::MetadataExt;
        self.verify_names()?;
        let marker = File::from(rustix::fs::openat(
            &self.stage,
            STAGING_OWNERSHIP_MARKER,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )?);
        let metadata = marker.metadata()?;
        anyhow::ensure!(
            metadata.is_file()
                && metadata.nlink() == 1
                && metadata.uid() == rustix::process::geteuid().as_raw()
                && metadata.mode() & 0o077 == 0
                && metadata.len() == self.evidence.marker.len() as u64,
            "retrieval staging ownership marker changed; all staging retained"
        );
        let mut contents = Vec::new();
        marker
            .take(self.evidence.marker.len() as u64 + 1)
            .read_to_end(&mut contents)?;
        anyhow::ensure!(
            contents == self.evidence.marker.as_bytes(),
            "retrieval staging ownership marker changed; all staging retained"
        );
        self.verify_names()
    }

    /// Fresh-stage handoff must still contain only the exact private marker.
    /// A concurrent writer cannot turn an empty preparation into adopted data.
    fn verify_empty(&self) -> anyhow::Result<()> {
        self.verify()?;
        let mut entries = rustix::fs::Dir::read_from(&self.stage)?;
        entries.rewind();
        while let Some(entry) = entries.read() {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            anyhow::ensure!(
                matches!(name, b"." | b"..") || name == STAGING_OWNERSHIP_MARKER.as_bytes(),
                "prepared retrieval staging is no longer empty; retained entries were not changed"
            );
        }
        self.verify()
    }

    fn release_payloads(
        &self,
        observe: &mut impl FnMut(&Path) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        self.verify()?;
        self.release_directory(&self.stage, Path::new(""), observe)?;
        // The root and marker stay live even if this sync or the subsequent
        // journal tombstone fails. A retry cannot mistake a reused inode for
        // this stage, and never needs a path-based recursive remove.
        self.stage.sync_all()?;
        self.verify_empty()
    }

    fn release_directory(
        &self,
        directory: &File,
        relative: &Path,
        observe: &mut impl FnMut(&Path) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        use rustix::fs::{AtFlags, FileType, Mode};
        use std::os::unix::ffi::OsStrExt;
        anyhow::ensure!(
            relative.components().count() < 256,
            "retrieval staging nesting exceeds release bound; remaining bytes retained"
        );
        let stage_device = rustix::fs::fstat(&self.stage)?.st_dev;
        let mut entries = rustix::fs::Dir::read_from(directory)?;
        entries.rewind();
        while let Some(entry) = entries.read() {
            let entry = entry?;
            let bytes = entry.file_name().to_bytes();
            if matches!(bytes, b"." | b"..")
                || (relative.as_os_str().is_empty() && bytes == STAGING_OWNERSHIP_MARKER.as_bytes())
            {
                continue;
            }
            let name = std::ffi::OsStr::from_bytes(bytes);
            if relative.as_os_str().is_empty() {
                anyhow::ensure!(
                    name.to_str()
                        .and_then(|name| name.parse::<usize>().ok())
                        .is_some_and(|index| index < self.phase_count
                            && index.to_string().as_bytes() == bytes),
                    "unrecognized retrieval staging entry; remaining bytes retained"
                );
            }
            let path = relative.join(name);
            self.verify()?;
            let initial = rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)?;
            anyhow::ensure!(
                initial.st_dev == stage_device,
                "retrieval staging crossed a filesystem boundary; remaining bytes retained"
            );
            let kind = FileType::from_raw_mode(initial.st_mode);
            anyhow::ensure!(
                matches!(
                    kind,
                    FileType::Directory | FileType::RegularFile | FileType::Symlink
                ),
                "unexpected retrieval staging entry; remaining bytes retained"
            );
            observe(&path)?;
            let same = |actual: &rustix::fs::Stat| {
                anyhow::ensure!(
                    initial.st_dev == actual.st_dev
                        && initial.st_ino == actual.st_ino
                        && FileType::from_raw_mode(actual.st_mode) == kind,
                    "retrieval staging entry changed during release; replacement bytes retained"
                );
                Ok::<(), anyhow::Error>(())
            };
            if kind == FileType::Directory {
                let child = File::from(rustix::fs::openat(
                    directory,
                    name,
                    Self::directory_flags(),
                    Mode::empty(),
                )?);
                same(&rustix::fs::fstat(&child)?)?;
                self.release_directory(&child, &path, observe)?;
                child.sync_all()?;
                self.verify()?;
                same(&rustix::fs::statat(
                    directory,
                    name,
                    AtFlags::SYMLINK_NOFOLLOW,
                )?)?;
                rustix::fs::unlinkat(directory, name, AtFlags::REMOVEDIR)?;
            } else {
                self.verify()?;
                same(&rustix::fs::statat(
                    directory,
                    name,
                    AtFlags::SYMLINK_NOFOLLOW,
                )?)?;
                rustix::fs::unlinkat(directory, name, AtFlags::empty())?;
            }
        }
        directory.sync_all()?;
        self.verify()
    }
}

/// Decision taken by the original dispatcher. The attempt nonce binds this
/// small observation to the surrounding recipe, including across readmission.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InitialJobDelivery<'a> {
    version: u8,
    attempt_id: &'a str,
    payload_exit_code: i32,
    result_count: usize,
    collection_failed: bool,
    terminal: bool,
}

/// The complete command that ends a job without its outputs, for a message that
/// has only the job's journal. `None` if this version cannot read the record.
pub(crate) fn command_without_outputs(recipe: &serde_json::Value) -> Option<String> {
    let recipe = publication_state::decode_without_progress(recipe.clone()).ok()?;
    Some(recipe.without_outputs_command())
}

/// A dead wrapper need not have written an initial job result. Show the
/// separate decision only on its own acknowledged, failed delivery.
pub(crate) fn abandoned_result_destination(lease: &DurableJobLease) -> Option<&'static str> {
    let recipe = lease.recovery.as_ref()?;
    let reason =
        LostDestination::deserialize(recipe.get("abandoned_result_destination_v1")?).ok()?;
    if !lease.has_supported_schema()
        || !lease.terminal_acknowledged
        || lease.state != rch_common::job_identity::JobLifecycleState::Finished
        || lease.exit_code != Some(EXIT_ARTIFACT_TRANSFER_FAILED)
        || recipe["version"] != 2
        || recipe["kind"] != "job"
        || recipe["wrapper_id"].as_str()? != lease.identity.local_wrapper_id
        || recipe["build_id"].as_u64()? != lease.identity.remote_build_id?
        || recipe["worker"]["id"].as_str()? != lease.worker_id.as_deref()?
        || recipe["returned"] != EXIT_ARTIFACT_TRANSFER_FAILED
        || recipe["retired"] != true
        || !recipe["result_destination"].is_object()
        || !recipe["phases"]
            .as_array()?
            .iter()
            .any(|phase| phase["complete"] == false)
    {
        return None;
    }
    Some(match reason {
        LostDestination::Missing => "missing",
        LostDestination::DeviceChanged => "device_changed",
    })
}

/// Read only the small decision and existing phase checkpoints. In particular
/// this never opens a publication journal, reads outputs, or grants recovery.
/// Missing or contradictory observations remain unknown, including old 102s.
pub(crate) fn retained_job_result(lease: &DurableJobLease) -> Option<serde_json::Value> {
    use rch_common::job_identity::JobLifecycleState;

    let recipe = lease.recovery.as_ref()?;
    let initial = InitialJobDelivery::deserialize(recipe.get("initial_job_delivery")?).ok()?;
    let build = lease.identity.remote_build_id?;
    let worker = lease.worker_id.as_deref()?;
    let phases = recipe.get("phases")?.as_array()?;
    let payload = initial.payload_exit_code;
    if !lease.has_supported_schema()
        || !rch_common::job_identity::canonical_wrapper(&lease.identity.local_wrapper_id)
        || !matches!(
            lease.state,
            JobLifecycleState::Running | JobLifecycleState::Abandoned | JobLifecycleState::Finished
        )
        || (lease.terminal_acknowledged && lease.state != JobLifecycleState::Finished)
        || super::super::selection_is_pending(lease)
        || super::super::ResourceRefusal::from_phase(&lease.phase).is_some()
        || build == 0
        || build >= (1_u64 << 63)
        || worker.trim().is_empty()
        || recipe["version"] != 2
        || recipe["kind"] != "job"
        || recipe["wrapper_id"].as_str()? != lease.identity.local_wrapper_id
        || recipe["worker"]["id"].as_str()? != worker
        || recipe["build_id"].as_u64()? != build
        || !recipe["source_sync"].is_null()
        || !recipe["source_cancellation_settled"].is_null()
        || recipe["preparation_cancelled"].as_bool()?
        || !recipe["prepared"].as_bool()?
        || !recipe["execution_started"].as_bool()?
        || initial.version != 1
        || initial.attempt_id.is_empty()
        || !(0..=255).contains(&payload)
        || recipe["identity"].as_str()? != initial.attempt_id
        || recipe["exit_code"].as_i64()? != i64::from(payload)
        || initial.result_count != phases.len()
    {
        return None;
    }

    let mut complete = true;
    for phase in phases {
        let dir = phase["result_dir"].as_str()?;
        let published = phase["complete"].as_bool()?;
        let missing = &phase["missing_result"];
        if dir.is_empty()
            || phase["name"].as_str()?.strip_prefix("result:")? != dir
            || (published && !phase["pending"].is_null())
            || (!missing.is_null()
                && (published
                    || missing["command_exit"].as_i64()? != i64::from(payload)
                    || missing["directory"].as_str()? != dir
                    || missing["remote_root"].as_str()? != phase["remote"].as_str()?))
        {
            return None;
        }
        complete &= published;
    }
    let returned = Option::<i32>::deserialize(recipe.get("returned")?).ok()?;
    let retired = recipe["retired"].as_bool()?;
    let daemon_exit = recipe
        .get("daemon_exit_code")
        .map(i32::deserialize)
        .transpose()
        .ok()?;
    let daemon_absent = recipe
        .get("daemon_record_absent")
        .map(bool::deserialize)
        .transpose()
        .ok()?
        .unwrap_or(false);
    if (retired
        && (returned.is_none()
            || !rch_common::job_identity::source_recovery_resources_retired(recipe)))
        || (lease.terminal_acknowledged && (!retired || lease.exit_code != returned))
        || (daemon_absent && (!retired || daemon_exit.is_some()))
        || (daemon_exit.is_some() && !retired)
    {
        return None;
    }
    let success = if phases.is_empty() {
        "not_requested"
    } else {
        "delivered"
    };
    let original = match (initial.collection_failed, initial.terminal) {
        (false, true) if complete && returned == Some(payload) => success,
        (true, false) if !phases.is_empty() => "pending",
        (true, true) if !complete && returned == Some(EXIT_ARTIFACT_TRANSFER_FAILED) => {
            "collection_error"
        }
        _ => return None,
    };
    // A resumed job can publish all outputs even when its payload exited 102.
    // Only the publication checkpoints distinguish that from a terminal loss.
    let current = match returned {
        None if !initial.terminal => "pending",
        Some(code) if complete && code == payload => success,
        Some(EXIT_ARTIFACT_TRANSFER_FAILED) if !complete => "collection_error",
        _ => return None,
    };
    let initial_exit = if initial.collection_failed {
        EXIT_ARTIFACT_TRANSFER_FAILED
    } else {
        payload
    };
    if lease
        .exit_code
        .is_some_and(|code| code != initial_exit && Some(code) != returned)
    {
        return None;
    }
    Some(serde_json::json!({
        "version": 1,
        "payload_exit_code": payload,
        "initial_exit_code": initial_exit,
        "initial_delivery": original,
        "delivery": current,
        "daemon_exit_code": daemon_exit,
    }))
}

impl RecoveryRecipe {
    fn lost_result_destination(&self) -> Option<LostDestination> {
        if !self.prepared
            || !self.execution_started
            || self.preparation_cancelled
            || self.source_cancellation_settled.is_some()
            || self.sources_released
            || self.retired
            || self.returned.is_some()
            || self.outputs_given_up
            || !self
                .phases
                .iter()
                .any(|phase| !phase.complete && phase.missing_result.is_none())
        {
            return None;
        }
        self.validate_result_destination_contract().ok()?;
        self.result_destination.as_ref()?.loss()
    }

    fn validate_operation(&self) -> anyhow::Result<()> {
        if self.abandoned_result_destination_v1.is_some() {
            anyhow::ensure!(
                self.result_destination.is_some()
                    && self.kind == Some(CompilationKind::Job)
                    && self.execution_started
                    && !self.preparation_cancelled
                    && self.exit_code.is_some()
                    && self.returned == Some(EXIT_ARTIFACT_TRANSFER_FAILED)
                    && self.phases.iter().any(|phase| !phase.complete),
                "abandoned destination contradicts the recorded job delivery"
            );
        }
        let Some(sync) = &self.source_sync else {
            anyhow::ensure!(self.version == 2, "unsupported recovery operation version");
            return Ok(());
        };
        anyhow::ensure!(
            self.version == 3
                && self.source_authority_namespace == Some(SourceAuthorityNamespace::Current)
                && !WorkerPlatform::from_worker(&self.worker).is_windows()
                && !self.prepared
                && !self.execution_started
                && self.exit_code.is_none()
                && self.kind.is_none()
                && self.expected_triple.is_empty()
                && self.pinned_triple.is_none()
                && !self.allow_foreign
                && !self.package_archive
                && !self.program_run
                && self.pair.is_none()
                && self.retire_root.is_none()
                && self.retained_root.is_none()
                && self.retained_materialized.is_none()
                && self.staging_ownership.is_none()
                && !self.staging_released
                && self.result_destination.is_none()
                && self.fresh_job_results.is_none()
                && self.cargo_output_capture.is_none()
                && self.build_system_output_capture.is_none()
                && self.go_coverage_capture.is_none()
                && self.go_compilation_only.is_none()
                && self.prepared_dependencies.is_none()
                && self.cargo_stdout.is_none()
                && self.cargo_stderr.is_none()
                && self.cargo_diagnostic_filter.is_none()
                && self.caller_json_policy.is_none()
                && self.caller_json_local_source_root.is_none()
                && self.caller_delivery.is_none()
                && self.phases.is_empty(),
            "source-only recovery contradicts its admitted operation or owns execution/output state"
        );
        super::super::ssh::validate_source_authority_intent(&self.source_roots, &self.identity)?;
        let mut local_roots = BTreeSet::new();
        let mut remote_roots = BTreeSet::new();
        for root in &sync.report.roots {
            anyhow::ensure!(
                root.local_root.is_absolute()
                    && root.local_root.components().all(|part| matches!(
                        part,
                        std::path::Component::RootDir | std::path::Component::Normal(_)
                    ))
                    && !root
                        .local_root
                        .to_string_lossy()
                        .chars()
                        .any(char::is_control)
                    && matches!(root.mode.as_str(), "full" | "workspace_metadata")
                    && local_roots.insert(root.local_root.clone())
                    && remote_roots.insert(root.remote_root.clone()),
                "source-only closure has invalid, duplicate, or ambiguous roots"
            );
        }
        anyhow::ensure!(
            !sync.report.roots.is_empty()
                && remote_roots.len() == self.source_roots.len()
                && remote_roots == self.source_roots.iter().cloned().collect()
                && sync.report.roots.iter().any(|root| {
                    root.mode == "full" && self.project_root.starts_with(&root.local_root)
                }),
            "source-only closure does not exactly cover its admitted grant and invocation root"
        );
        if sync.uploads_complete {
            anyhow::ensure!(
                !self.preparation_cancelled
                    && self.source_cancellation_settled.is_none()
                    && !self.tree_retired
                    && !self.pair_released
                    && self.returned.is_none_or(|exit| exit == 0)
                    && (self.returned.is_none() || self.sources_released)
                    && (!self.retired || (self.sources_released && self.returned == Some(0))),
                "completed source-only preparation contradicts release, cancellation, or retirement"
            );
        } else {
            anyhow::ensure!(
                self.returned.is_none_or(|exit| exit != 0)
                    && (self.preparation_cancelled
                        || (self.returned.is_none()
                            && self.source_cancellation_settled.is_none()
                            && !self.sources_released
                            && !self.tree_retired
                            && !self.pair_released
                            && !self.retired))
                    && (!self.retired
                        || (self.source_resources_retired()
                            && self.returned.is_some_and(|exit| exit != 0)
                            && self.source_cancellation_settled == Some(true))),
                "incomplete source-only preparation cannot acknowledge success or release without cancellation"
            );
        }
        Ok(())
    }

    fn source_sync_complete(&self) -> bool {
        self.source_sync
            .as_ref()
            .is_some_and(|sync| sync.uploads_complete)
    }

    pub(super) fn validate_fresh_job_results_contract(&self) -> anyhow::Result<()> {
        let Some(preparation) = &self.fresh_job_results else {
            return Ok(());
        };
        let request = &preparation.request;
        request.validate().map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            self.prepared
                && self.kind == Some(CompilationKind::Job)
                && self.source_authority_namespace == Some(SourceAuthorityNamespace::Current)
                && self.source_roots.contains(&request.source_root)
                && self.source_roots.contains(&request.retention_root)
                && rch_common::declared_os(&self.worker.tags).is_none_or(|os| os == "linux")
                && self.phases.len() == request.result_dirs.len(),
            "fresh result preparation contradicts its admitted job and source grant"
        );
        for (phase, relative) in self.phases.iter().zip(&request.result_dirs) {
            let directory = phase
                .result_dir
                .as_deref()
                .context("fresh result preparation cannot replace a compiler artifact phase")?;
            let normalized =
                crate::hook::normalize_repository_relative_path("--result-dir", directory)?;
            anyhow::ensure!(
                normalized == directory
                    && phase.name == format!("result:{}", directory.display())
                    && !crate::transfer::is_internal_transfer_data(directory)
                    && Path::new(&phase.remote).join(directory)
                        == Path::new(&request.source_root).join(relative)
                    && !phase.custom_target
                    && !phase.output_gate
                    && phase.patterns.is_empty()
                    && phase.cargo_outputs.is_none()
                    && phase.native_outputs.is_none(),
                "fresh result preparation differs from the admitted result directories"
            );
        }
        if let Some(receipt) = &preparation.receipt {
            receipt.validate_for(request).map_err(anyhow::Error::msg)?;
        }
        anyhow::ensure!(
            !self.execution_started || preparation.receipt.is_some(),
            "fresh result execution has no confirmed preparation receipt"
        );
        Ok(())
    }

    fn validate_result_destination_contract(&self) -> anyhow::Result<()> {
        let Some(destination) = &self.result_destination else {
            return Ok(());
        };
        destination.validate_contract()?;
        anyhow::ensure!(
            self.prepared
                && self.kind == Some(CompilationKind::Job)
                && !self.phases.is_empty()
                && !WorkerPlatform::from_worker(&self.worker).is_windows(),
            "mapped result destination requires a prepared Unix job with declared results"
        );
        self.validate_job_result_phases(destination.root())
    }

    fn validate_job_result_phases(&self, root: &Path) -> anyhow::Result<()> {
        let mut directories: Vec<&Path> = Vec::new();
        for phase in &self.phases {
            let directory = phase
                .result_dir
                .as_deref()
                .context("mapped result destination cannot change an artifact publication phase")?;
            let normalized =
                crate::hook::normalize_repository_relative_path("--result-dir", directory)?;
            anyhow::ensure!(
                normalized == directory
                    && !crate::transfer::is_internal_transfer_data(directory)
                    && phase.name == format!("result:{}", directory.display())
                    && phase.local == root
                    && Path::new(&phase.remote).is_absolute()
                    && !phase.remote.chars().any(char::is_control)
                    && !Path::new(&phase.remote)
                        .components()
                        .any(|part| { matches!(part, std::path::Component::ParentDir) })
                    && !phase.custom_target
                    && !phase.output_gate
                    && phase.patterns.is_empty()
                    && phase.cargo_outputs.is_none()
                    && phase.native_outputs.is_none(),
                "mapped result phase contradicts its admitted source/destination contract"
            );
            anyhow::ensure!(
                directories.iter().all(|prior| {
                    !directory.starts_with(prior) && !prior.starts_with(directory)
                }),
                "mapped result directories overlap"
            );
            for relative in phase
                .baseline
                .keys()
                .chain(phase.published.keys())
                .chain(phase.pending.as_ref().map(|(relative, _)| relative))
            {
                validate_result_member(directory, relative)?;
            }
            directories.push(directory);
        }
        Ok(())
    }

    fn validate_cargo_retrieval_policy(&self) -> anyhow::Result<()> {
        self.transfer
            .validate_cargo_retrieval_exclude_dirs()
            .map_err(anyhow::Error::msg)?;
        if !self.prepared {
            return Ok(());
        }
        let capture_baseline = self
            .cargo_output_capture
            .as_ref()
            .and_then(CargoOutputCapture::retrieval_baseline);
        let automatic_complete_outputs = self
            .cargo_output_capture
            .as_ref()
            .is_some_and(CargoOutputCapture::automatic_complete_outputs);
        if !cargo_retrieval_exclusions_apply(self.kind) {
            anyhow::ensure!(
                capture_baseline.is_none() && !automatic_complete_outputs,
                "Cargo retrieval capture belongs to an unrelated command"
            );
            return Ok(());
        }
        if self.transfer.cargo_retrieval_exclude_dirs.is_empty() && !automatic_complete_outputs {
            anyhow::ensure!(
                capture_baseline.is_none(),
                "Cargo retrieval capture lost its admitted exclusions"
            );
            return Ok(());
        }
        if automatic_complete_outputs {
            anyhow::ensure!(
                self.transfer.cargo_retrieval_exclude_dirs.is_empty()
                    && self.kind == Some(CompilationKind::CargoBuild),
                "automatic Cargo output capture contradicts its admitted build policy"
            );
        }
        anyhow::ensure!(
            self.cargo_output_capture
                .as_ref()
                .is_some_and(CargoOutputCapture::supports_retrieval_exclusions),
            "Cargo delivery requires a supported complete Cargo output capture"
        );
        let mut phases = self
            .phases
            .iter()
            .filter(|phase| phase.custom_target && !phase.patterns.is_empty());
        let phase = phases
            .next()
            .context("complete Cargo delivery lost its target phase")?;
        let baseline = capture_baseline.context("Cargo delivery lacks complete output capture")?;
        let required = phase.cargo_outputs.as_ref().map(|outputs| {
            outputs
                .required_files
                .union(&outputs.required_directories)
                .cloned()
                .collect()
        });
        let expected = cargo_retrieval_patterns(baseline, &self.transfer, required.as_ref())?;
        anyhow::ensure!(
            phases.next().is_none()
                && phase.output_gate
                && phase.result_dir.is_none()
                && phase.native_outputs.is_none()
                && !WorkerPlatform::from_worker(&self.worker).is_windows()
                && phase.patterns.ends_with(&expected),
            "Cargo delivery contradicts its admitted target selection"
        );
        // Once exact priority rules are installed, none may override a
        // configured exclusion. Recovery validates this before any transfer.
        cargo_retrieval_patterns(&phase.patterns, &self.transfer, None)?;
        Ok(())
    }

    fn go_output_phase(&self) -> anyhow::Result<&RecoveryPhase> {
        let mut phases = self.phases.iter().filter(|phase| phase.name == "project");
        let phase = phases
            .next()
            .context("Go execution has no project output phase")?;
        let contract = phase
            .native_outputs
            .as_ref()
            .context("Go execution requires its discovered executable output")?;
        anyhow::ensure!(
            phases.next().is_none()
                && contract.required_files.len() == 1
                && phase.patterns == contract.patterns()?
                && phase.local == self.project_root
                && phase.result_dir.is_none()
                && !phase.custom_target
                && phase.cargo_outputs.is_none()
                && !self.phases.iter().any(|phase| phase.custom_target)
                && !WorkerPlatform::from_worker(&self.worker).is_windows(),
            "Go execution requires exactly one bound project executable"
        );
        Ok(phase)
    }

    fn validate_go_compilation_only(&self) -> anyhow::Result<()> {
        let Some(compilation) = &self.go_compilation_only else {
            return Ok(());
        };
        compilation.validate()?;
        anyhow::ensure!(
            self.prepared
                && self.kind == Some(CompilationKind::GoBuild)
                && self.phases.is_empty()
                && self.go_coverage_capture.is_none()
                && self.cargo_output_capture.is_none()
                && self.build_system_output_capture.is_none()
                && self.result_destination.is_none()
                && self.fresh_job_results.is_none()
                && !WorkerPlatform::from_worker(&self.worker).is_windows(),
            "Go compilation-only execution conflicts with a file-output contract"
        );
        Ok(())
    }

    fn validate_go_delivery(&self, returned: Option<i32>) -> anyhow::Result<()> {
        self.validate_go_compilation_only()?;
        if self.kind == Some(CompilationKind::GoBuild) {
            if self.go_compilation_only.is_some() {
                anyhow::ensure!(
                    returned != Some(0) || (self.execution_started && self.exit_code == Some(0)),
                    "Go compilation-only success requires a completed execution"
                );
                return Ok(());
            }
            if returned == Some(0) {
                let phase = self.go_output_phase()?;
                anyhow::ensure!(
                    self.execution_started && self.exit_code == Some(0) && phase.complete,
                    "Go success requires a completed execution and its published output"
                );
                publication_state::validate_sealed_phase(phase)?;
            } else if self.execution_started {
                self.go_output_phase()?;
            }
        }
        Ok(())
    }

    fn validate_go_coverage_contract(&self) -> anyhow::Result<()> {
        let Some(capture) = &self.go_coverage_capture else {
            return Ok(());
        };
        capture.validate(self.exit_code)?;
        anyhow::ensure!(
            self.prepared
                && self.kind == Some(CompilationKind::GoBuild)
                && self.cargo_output_capture.is_none()
                && self.build_system_output_capture.is_none(),
            "Go coverage cannot replace another output contract"
        );
        let phase = self.go_output_phase()?;
        anyhow::ensure!(
            ((capture.present().is_none() && capture.rejection().is_none())
                || self.execution_started)
                && (capture.rejection().is_none()
                    || self
                        .returned
                        .is_none_or(|exit| exit == EXIT_ARTIFACT_TRANSFER_FAILED))
                && (capture.present() == Some(true)
                    || (!phase.complete && phase.pending.is_none() && phase.published.is_empty())),
            "Go coverage publication lacks confirmed fresh report evidence"
        );
        Ok(())
    }

    fn caller_local_source_root(&self) -> &Path {
        self.caller_json_local_source_root
            .as_deref()
            .unwrap_or(&self.project_root)
    }

    fn source_resources_retired(&self) -> bool {
        (self.source_roots.is_empty() || self.sources_released)
            && (self.pair.is_none() || self.pair_released)
            && (self.retire_root.is_none() || self.tree_retired)
    }

    /// A successful delivery no longer needs the disposable local payloads.
    /// Required caller JSON must already have its retained first reply.
    fn successful_delivery_complete(&self) -> bool {
        self.exit_code == Some(0)
            && self.returned == Some(0)
            && !self.phases.is_empty()
            && self.phases.iter().all(|phase| {
                phase.complete && phase.pending.is_none() && phase.missing_result.is_none()
            })
            && (self.caller_json_policy.is_none() || self.caller_delivery.is_some())
    }

    fn retain_failed_delivery_evidence(&self) -> bool {
        self.abandoned_result_destination_v1.is_some()
            || result_recovery::has_missing_results(self)
            || (self.go_coverage_capture.as_ref().is_some_and(|capture| {
                capture.present() == Some(true) || capture.rejection().is_some()
            }) && self
                .phases
                .iter()
                .any(|phase| phase.name == "project" && !phase.complete))
            || (self.exit_code == Some(0)
                && self
                    .build_system_output_capture
                    .as_ref()
                    .is_some_and(|capture| !capture.resolved))
            || (self.exit_code == Some(0)
                && self
                    .phases
                    .iter()
                    .any(|phase| phase.native_outputs.is_some() && !phase.complete))
            || (self.cargo_output_capture.is_some()
                && self.exit_code == Some(0)
                && self
                    .phases
                    .iter()
                    .any(|phase| phase.output_gate && !phase.complete))
            || (self.exit_code == Some(0)
                && self.returned == Some(EXIT_ARTIFACT_TRANSFER_FAILED)
                && self.phases.iter().any(|phase| !phase.complete))
    }

    fn retain_staging_evidence(&self) -> bool {
        // A half-finished copy of outputs that nobody needs is no evidence.
        !self.outputs_given_up
            && ((self.retained_root.is_some() && !self.successful_delivery_complete())
                || self.retain_failed_delivery_evidence())
    }

    fn staging_release_pending(&self) -> bool {
        cfg!(unix)
            && self.staging_ownership.is_some()
            && !self.staging_released
            && !self.retain_staging_evidence()
    }

    /// The declared result directories that have not come back.
    fn undelivered_result_dirs(&self) -> impl Iterator<Item = &PathBuf> {
        self.phases
            .iter()
            .filter(|phase| !phase.complete && phase.missing_result.is_none())
            .filter_map(|phase| phase.result_dir.as_ref())
    }

    /// The complete command that ends this job without its outputs. A result
    /// folder that is provably lost has its own command (bd-lvm60): it records
    /// that loss and keeps what was staged.
    fn without_outputs_command(&self) -> String {
        if self.lost_result_destination().is_some() {
            return format!(
                "rch jobs recover {} --abandon-lost-results",
                self.wrapper_id
            );
        }
        let mut command = String::from("rch jobs recover --without-outputs ");
        for directory in self.undelivered_result_dirs() {
            command.push_str("--without-result-dir ");
            command.push_str(&shell_escape::escape(directory.to_string_lossy()));
            command.push(' ');
        }
        command + &self.wrapper_id
    }

    /// What a job ends with whose outputs nobody needs. Whatever did not come
    /// back is still a missing delivery. Only a command that owed nothing more
    /// ends with its own status; the journal keeps that status in any case.
    fn exit_without_outputs(&self, command_exit: i32) -> i32 {
        // As in normal recovery, a failed command owes only its declared
        // result directories and a coverage report that it did write. Nobody
        // may have looked yet whether it wrote one.
        let coverage = self
            .go_coverage_capture
            .as_ref()
            .is_some_and(|capture| capture.present() != Some(false));
        let undelivered = self.phases.iter().any(|phase| {
            !phase.complete
                && (command_exit == 0
                    || phase.result_dir.is_some()
                    || (coverage && phase.name == "project"))
        });
        if undelivered {
            EXIT_ARTIFACT_TRANSFER_FAILED
        } else {
            command_exit
        }
    }
}

/// Remote execution and source retirement are already accounted for. A local
/// cleanup error retains this invocation without accusing the worker of an
/// unobservable process or authorizing another execution of its command.
#[derive(Debug, thiserror::Error)]
#[error(
    "local staging retirement remains pending; run rch jobs recover {wrapper_id}; command must not be replayed"
)]
pub(in crate::hook) struct LocalRetirementPending {
    wrapper_id: String,
}

/// Readmission and acknowledgement use raw lease snapshots while holding the
/// writer mutex. Reuse the collector's exact retention policy without reading
/// the journal again or treating an intentionally retained failed/legacy stage
/// as unfinished cleanup. Malformed owned-stage evidence remains recoverable.
pub(in crate::hook) fn ensure_local_retirement_complete(
    lease: &DurableJobLease,
    ownership: Option<&recovery_owner::RecoveryOwnership>,
) -> anyhow::Result<()> {
    let Some(value) = lease.recovery.as_ref().filter(|value| {
        value.get("version").and_then(serde_json::Value::as_u64) == Some(3)
            || value.get("source_sync").is_some_and(|sync| !sync.is_null())
            || value
                .get("staging_ownership")
                .is_some_and(|ownership| !ownership.is_null())
            || value
                .get("phases")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|phases| {
                    phases.iter().any(|phase| {
                        phase
                            .get("publication_journal")
                            .is_some_and(|journal| !journal.is_null())
                    })
                })
    }) else {
        return Ok(());
    };
    let pending = || LocalRetirementPending {
        wrapper_id: lease.identity.local_wrapper_id.clone(),
    };
    let recipe = decode_recipe_value(value.clone(), ownership).with_context(pending)?;
    if recipe.version == 3 || recipe.source_sync.is_some() {
        recipe.validate_operation()?;
        anyhow::ensure!(
            recipe.wrapper_id == lease.identity.local_wrapper_id
                && recipe.build_id > 0
                && Some(recipe.build_id) == lease.identity.remote_build_id
                && lease.worker_id.as_deref() == Some(recipe.worker.id.as_str()),
            "source-only terminal evidence has a different admission identity"
        );
    }
    anyhow::ensure!(!recipe.staging_release_pending(), pending());
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
struct RetainedCargoStdout {
    path: PathBuf,
    blake3: String,
    bytes: u64,
    remote_root: PathBuf,
    // Ordinary artifact evidence does not observe the physical source root.
    // Old caller-JSON receipts deserialize their existing path as Some(path).
    #[serde(default)]
    remote_project_root: Option<PathBuf>,
    exit_code: i32,
}

#[derive(Clone, Serialize, Deserialize)]
struct RetainedCargoStderr {
    path: PathBuf,
    blake3: String,
    bytes: u64,
    exit_code: i32,
}

impl RetainedCargoStderr {
    fn read(&self) -> anyhow::Result<Vec<u8>> {
        let limit = super::super::cargo_output_contract::MAX_CARGO_OUTPUT_RECEIPT_BYTES;
        anyhow::ensure!(
            self.bytes <= limit as u64,
            "retained Cargo stderr exceeds its bound"
        );
        let metadata = std::fs::symlink_metadata(&self.path)?;
        anyhow::ensure!(
            metadata.is_file() && !metadata.file_type().is_symlink(),
            "retained Cargo stderr is not a regular file"
        );
        let mut file = File::open(&self.path)?.take(limit as u64 + 1);
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        anyhow::ensure!(
            bytes.len() as u64 == self.bytes
                && blake3::hash(&bytes).to_hex().to_string() == self.blake3,
            "retained Cargo stderr failed its exact byte binding"
        );
        Ok(bytes)
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct RetainedCargoDelivery {
    path: PathBuf,
    blake3: String,
    bytes: u64,
    producer_blake3: String,
    output_root: PathBuf,
    files: BTreeMap<PathBuf, String>,
}

impl RetainedCargoDelivery {
    fn read(&self, producer: &RetainedCargoStdout) -> anyhow::Result<Vec<u8>> {
        // Re-read the real producer too. A stored hash string alone cannot
        // replace the immutable same-attempt receipt that authorized delivery.
        producer.read()?;
        anyhow::ensure!(
            self.producer_blake3 == producer.blake3 && producer.exit_code == 0,
            "caller Cargo delivery contradicts its producer receipt"
        );
        let limit = super::super::cargo_output_contract::MAX_CARGO_OUTPUT_RECEIPT_BYTES
            .checked_mul(2)
            .context("caller Cargo JSON size limit overflow")?;
        anyhow::ensure!(
            self.bytes <= limit as u64,
            "retained caller Cargo JSON exceeds its bound"
        );
        let metadata = std::fs::symlink_metadata(&self.path)?;
        anyhow::ensure!(
            metadata.is_file() && !metadata.file_type().is_symlink(),
            "retained caller Cargo JSON is not a regular file"
        );
        let mut file = File::open(&self.path)?.take(limit as u64 + 1);
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        anyhow::ensure!(
            bytes.len() as u64 == self.bytes
                && blake3::hash(&bytes).to_hex().to_string() == self.blake3,
            "retained caller Cargo JSON failed its exact byte binding"
        );
        CargoOutputContract {
            required_files: self.files.keys().cloned().collect(),
            ..Default::default()
        }
        .verify_staged(&self.output_root)?;
        for (relative, expected) in &self.files {
            anyhow::ensure!(
                fingerprint(&self.output_root.join(relative))?.as_ref() == Some(expected),
                "retained caller Cargo output changed: {}",
                relative.display()
            );
        }
        Ok(bytes)
    }
}

fn retain_cargo_bytes(wrapper: &str, label: &str, bytes: &[u8]) -> anyhow::Result<PathBuf> {
    let path =
        default_job_lease_directory().join(format!("{wrapper}.{label}-{}", uuid::Uuid::new_v4()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    File::open(
        path.parent()
            .context("retained Cargo bytes have no parent")?,
    )?
    .sync_all()?;
    Ok(path)
}

impl RetainedCargoStdout {
    fn read(&self) -> anyhow::Result<Vec<u8>> {
        let limit = super::super::cargo_output_contract::MAX_CARGO_OUTPUT_RECEIPT_BYTES;
        anyhow::ensure!(
            self.bytes <= limit as u64,
            "retained Cargo stdout exceeds its receipt bound"
        );
        let metadata = std::fs::symlink_metadata(&self.path)
            .context("retained Cargo stdout producer metadata is unavailable")?;
        anyhow::ensure!(
            metadata.is_file() && !metadata.file_type().is_symlink(),
            "retained Cargo stdout is not a regular file"
        );
        // The pathname check alone races a symlink/FIFO replacement. On Unix,
        // open the leaf without following it or blocking on a special file.
        #[cfg(unix)]
        let file = {
            use rustix::fs::{Mode, OFlags};
            File::from(rustix::fs::open(
                &self.path,
                OFlags::RDONLY
                    | OFlags::CLOEXEC
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::NOCTTY,
                Mode::empty(),
            )?)
        };
        #[cfg(not(unix))]
        let file = File::open(&self.path)?;
        anyhow::ensure!(
            file.metadata()?.is_file(),
            "retained Cargo stdout is not a regular file"
        );
        let mut file = file.take(limit as u64 + 1);
        let mut stdout = Vec::new();
        file.read_to_end(&mut stdout)?;
        anyhow::ensure!(
            stdout.len() as u64 == self.bytes
                && blake3::hash(&stdout).to_hex().to_string() == self.blake3,
            "retained Cargo stdout bytes failed their exact invocation binding"
        );
        Ok(stdout)
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct RecoveryPhase {
    name: String,
    local: PathBuf,
    remote: String,
    patterns: Vec<String>,
    result_dir: Option<PathBuf>,
    custom_target: bool,
    output_gate: bool,
    #[serde(default)]
    cargo_outputs: Option<CargoOutputContract>,
    /// Exact native-driver files, known before execution and independent of
    /// Cargo's target directory or target-root output gate.
    #[serde(default)]
    native_outputs: Option<NativeOutputContract>,
    /// Predecessors observed under the publication lock. A pending rename
    /// keeps its predecessor until the published checkpoint is durable.
    baseline: BTreeMap<PathBuf, String>,
    published: BTreeMap<PathBuf, String>,
    #[serde(default)]
    pending: Option<(PathBuf, String)>,
    /// Progress lives beside the lease. Inline maps remain the complete runtime
    /// view, but compact storage omits them whenever this reference is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    publication_journal: Option<publication_journal::JournalRef>,
    /// See [`hash_returning_sources`]. Empty for exact outputs.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    uploaded: BTreeMap<PathBuf, UploadedFile>,
    complete: bool,
    /// A failed delivery is terminal evidence, not a completed publication.
    #[serde(default)]
    missing_result: Option<result_recovery::MissingResult>,
}

pub(crate) struct RecoverySession {
    recipe: RecoveryRecipe,
    writer: DurableLeaseWriter,
}

/// An immutable, complete receipt cannot satisfy this invocation's contract.
/// Keep this separate from local journal I/O, which a collector may retry.
#[derive(Debug, thiserror::Error)]
#[error("invalid Cargo executable evidence: {0:#}")]
pub(super) struct CargoOutputContractRejected(anyhow::Error);

/// A completed immutable log cannot establish a usable coverage report.
/// Retain the evidence and finish delivery as failed; retrying this receipt
/// cannot repair it. Transport and local journal errors remain retryable.
#[derive(Debug, thiserror::Error)]
#[error("invalid Go coverage evidence: {0:#}")]
pub(super) struct GoCoverageEvidenceRejected(anyhow::Error);

/// Apply publication's existing-leaf rule without reading predecessor bytes.
fn existing_output_metadata(path: &Path) -> anyhow::Result<Option<std::fs::Metadata>> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    anyhow::ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "output is not a regular file: {}",
        path.display()
    );
    Ok(Some(metadata))
}

fn fingerprint(path: &Path) -> anyhow::Result<Option<String>> {
    if existing_output_metadata(path)?.is_none() {
        return Ok(None);
    }
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut bytes = [0u8; 65536];
    loop {
        publication_runtime::checkpoint()?;
        let count = file.read(&mut bytes)?;
        if count == 0 {
            break;
        }
        hasher.update(&bytes[..count]);
    }
    Ok(Some(hasher.finalize().to_hex().to_string()))
}

/// What a build got of a file that will come back.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct UploadedFile {
    pub(crate) hash: String,
    /// The build got the version of a commit, and the local one was another
    /// from the start.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) differed_here: bool,
}

/// Hash the local files that go up with the sources and that `patterns` bring
/// back even if the build never touches them, such as a script in `bin/`
/// (bd-iv12j). Read them right before the upload.
///
/// The list is stored with the job and written again with every heartbeat, so
/// it is bounded. Files beyond the bounds are replaced by the returned copy.
pub(crate) fn hash_returning_sources(
    pipeline: &TransferPipeline,
    root: &Path,
    patterns: &[String],
) -> anyhow::Result<BTreeMap<PathBuf, UploadedFile>> {
    const MAX_FILES: usize = 1024;
    let mut bytes_left: u64 = 256 * 1024 * 1024;
    let mut hashes = BTreeMap::new();
    for relative in pipeline.uploaded_files_a_retrieval_returns(patterns, MAX_FILES)? {
        let path = root.join(&relative);
        let Some(metadata) = existing_output_metadata(&path)? else {
            continue;
        };
        let Some(rest) = bytes_left.checked_sub(metadata.len()) else {
            continue;
        };
        bytes_left = rest;
        if let Some(hash) = fingerprint(&path)? {
            hashes.insert(
                relative,
                UploadedFile {
                    hash,
                    differed_here: false,
                },
            );
        }
    }
    Ok(hashes)
}

/// Whether `local` has changes that the upload did not have, while the build
/// left its own copy, `returned`, alone. A log that the shell or `tee` still
/// writes here counts too: it went up unfinished, so what comes back is only
/// its beginning.
fn has_newer_changes(
    local: &Path,
    local_hash: Option<&str>,
    returned: &Path,
    returned_hash: &str,
    uploaded: &UploadedFile,
) -> anyhow::Result<bool> {
    match local_hash {
        Some(local_hash) if local_hash != uploaded.hash && local_hash != returned_hash => {
            Ok(returned_hash == uploaded.hash
                || (!uploaded.differed_here && continues(local, returned)?))
        }
        _ => Ok(false),
    }
}

/// Give `destination` the time that a new copy of `source` would have. False
/// if that is not possible, or if a new copy would have other permissions.
fn renew_in_place(destination: &Path, source: &Path) -> bool {
    let renew = || -> std::io::Result<bool> {
        let file = File::open(destination)?;
        if file.metadata()?.permissions() != std::fs::metadata(source)?.permissions() {
            return Ok(false);
        }
        file.set_modified(std::time::SystemTime::now())?;
        Ok(true)
    };
    renew().unwrap_or(false)
}

/// Whether `file` starts with all of `beginning`, which is not empty.
fn continues(file: &Path, beginning: &Path) -> anyhow::Result<bool> {
    let mut file = File::open(file)?;
    let mut beginning = File::open(beginning)?;
    let mut actual = [0u8; 16384];
    let mut expected = [0u8; 16384];
    let mut compared = false;
    loop {
        publication_runtime::checkpoint()?;
        let count = beginning.read(&mut expected)?;
        if count == 0 {
            return Ok(compared);
        }
        compared = true;
        match file.read_exact(&mut actual[..count]) {
            Ok(()) if actual[..count] == expected[..count] => {}
            Ok(()) => return Ok(false),
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(error) => return Err(error.into()),
        }
    }
}

/// The caller may choose a symlinked root, but descendants must not redirect
/// either normal publication or a journaled pending output outside that root.
fn validate_output_ancestors(root: &Path, relative: &Path) -> anyhow::Result<()> {
    anyhow::ensure!(
        !relative.as_os_str().is_empty()
            && relative
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_))),
        "output publication requires a root-relative file path"
    );
    let destination = root.join(relative);
    let mut ancestor = destination.parent();
    while let Some(path) = ancestor {
        if path == root {
            break;
        }
        anyhow::ensure!(
            path.starts_with(root),
            "output ancestor escaped its phase root"
        );
        match std::fs::symlink_metadata(path) {
            Ok(metadata) => {
                anyhow::ensure!(
                    !metadata.file_type().is_symlink(),
                    "output ancestor is a symlink: {}",
                    path.display()
                );
                anyhow::ensure!(
                    metadata.is_dir(),
                    "output ancestor is not a directory: {}",
                    path.display()
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("inspect output ancestor {}", path.display()));
            }
        }
        ancestor = path.parent();
    }
    Ok(())
}

fn validate_result_member(directory: &Path, relative: &Path) -> anyhow::Result<()> {
    anyhow::ensure!(
        relative.starts_with(directory)
            && relative != directory
            && relative
                .components()
                .all(|part| { matches!(part, std::path::Component::Normal(_)) })
            && !crate::transfer::is_internal_transfer_data(relative),
        "mapped result output is outside its declared directory: {}",
        relative.display()
    );
    Ok(())
}

fn copy_published_output(
    source_path: &Path,
    destination: &Path,
    expected: &str,
) -> anyhow::Result<File> {
    let mut source = File::open(source_path)?;
    let metadata = source.metadata()?;
    anyhow::ensure!(
        metadata.is_file(),
        "published Cargo output is not a regular file"
    );
    let length = metadata.len();
    let bound = length
        .checked_add(1)
        .context("published Cargo output length overflow")?;
    std::fs::create_dir_all(
        destination
            .parent()
            .context("caller Cargo output has no parent")?,
    )?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut copy = options.open(destination)?;
    let mut hasher = blake3::Hasher::new();
    let mut buffer = [0u8; 65536];
    let mut count_total = 0u64;
    let mut reader = (&mut source).take(bound);
    loop {
        publication_runtime::checkpoint()?;
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        count_total += count as u64;
        hasher.update(&buffer[..count]);
        copy.write_all(&buffer[..count])?;
    }
    anyhow::ensure!(
        count_total == length && hasher.finalize().to_hex().to_string() == expected,
        "published Cargo output changed before stdout delivery: {}",
        source_path.display()
    );
    copy.sync_all()?;
    copy.set_permissions(metadata.permissions())?;
    copy.sync_all()?;
    Ok(copy)
}

/// Keep the original directory and file alive through checkpoint publication.
/// Names are only accepted when they still identify these held descriptors.
struct PreparedOutput {
    file: File,
    directory: File,
    parent: PathBuf,
    temporary: PathBuf,
    expected_hash: String,
    length: u64,
    #[cfg(unix)]
    mode: u32,
}

impl PreparedOutput {
    fn existing(directory: File, temporary: &Path, expected: &str) -> anyhow::Result<Self> {
        #[cfg(unix)]
        let file = {
            use rustix::fs::{Mode, OFlags};
            use std::os::fd::AsFd;
            File::from(rustix::fs::openat(
                directory.as_fd(),
                temporary
                    .file_name()
                    .context("output temporary has no name")?,
                OFlags::RDONLY
                    | OFlags::CLOEXEC
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::NOCTTY,
                Mode::empty(),
            )?)
        };
        #[cfg(not(unix))]
        let file = File::open(temporary)?;
        let metadata = file.metadata()?;
        anyhow::ensure!(
            metadata.is_file(),
            "retained temporary is not a regular file"
        );
        let prepared = Self::hold(file, directory, temporary, expected)?;
        prepared.file.sync_all()?;
        Ok(prepared)
    }

    fn hold(file: File, directory: File, temporary: &Path, expected: &str) -> anyhow::Result<Self> {
        let length = file.metadata()?.len();
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::MetadataExt;
            file.metadata()?.mode() & 0o7777
        };
        let prepared = Self {
            file,
            directory,
            parent: temporary
                .parent()
                .context("output temporary has no parent")?
                .to_owned(),
            temporary: temporary.to_owned(),
            expected_hash: expected.to_owned(),
            length,
            #[cfg(unix)]
            mode,
        };
        prepared.verify_name(temporary)?;
        if let Err(error) = prepared.verify_content() {
            if error.is::<publication_runtime::PublicationCancelled>() {
                // A cancelled full-byte check must retain its private copy,
                // with the same best-effort salvage as interrupted writes.
                let _ = prepared.file.sync_all();
                let _ = prepared.directory.sync_all();
            }
            return Err(error);
        }
        Ok(prepared)
    }

    fn verify_content(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.file.metadata()?.len() == self.length,
            "prepared output length changed"
        );
        let bound = self
            .length
            .checked_add(1)
            .context("temporary output length overflow")?;
        let mut hasher = blake3::Hasher::new();
        let mut buffer = [0u8; 65536];
        let mut offset = 0u64;
        #[cfg(not(unix))]
        let mut reader = {
            use std::io::{Seek, SeekFrom};
            let mut reader = self.file.try_clone()?;
            reader.seek(SeekFrom::Start(0))?;
            reader
        };
        while offset < bound {
            publication_runtime::checkpoint()?;
            let size = (bound - offset).min(buffer.len() as u64) as usize;
            #[cfg(unix)]
            let count = {
                use std::os::unix::fs::FileExt;
                // Cloned file handles share their cursor. Positional reads
                // always hash the held bytes from zero without moving it.
                self.file.read_at(&mut buffer[..size], offset)?
            };
            #[cfg(not(unix))]
            let count = reader.read(&mut buffer[..size])?;
            if count == 0 {
                break;
            }
            hasher.update(&buffer[..count]);
            offset += count as u64;
        }
        anyhow::ensure!(
            offset == self.length
                && self.file.metadata()?.len() == self.length
                && hasher.finalize().to_hex().as_str() == self.expected_hash,
            "prepared output bytes changed: {}; publication unverified",
            self.temporary.display()
        );
        Ok(())
    }

    fn verify_name(&self, path: &Path) -> anyhow::Result<()> {
        anyhow::ensure!(
            path.parent() == Some(self.parent.as_path()),
            "output publication parent changed"
        );
        anyhow::ensure!(
            self.file.metadata()?.is_file(),
            "prepared output is not a regular file"
        );
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, OFlags};
            use std::os::fd::AsFd;
            use std::os::unix::fs::MetadataExt;
            let held_directory = self.directory.metadata()?;
            // The caller may choose a symlinked output root; compare its
            // physical referent with the directory held before preparation.
            let named_directory = std::fs::metadata(&self.parent)?;
            anyhow::ensure!(
                held_directory.is_dir()
                    && named_directory.is_dir()
                    && held_directory.dev() == named_directory.dev()
                    && held_directory.ino() == named_directory.ino(),
                "output publication directory changed"
            );
            let named = File::from(rustix::fs::openat(
                self.directory.as_fd(),
                path.file_name().context("output publication has no name")?,
                OFlags::RDONLY
                    | OFlags::CLOEXEC
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::NOCTTY,
                Mode::empty(),
            )?);
            let held = self.file.metadata()?;
            let named = named.metadata()?;
            anyhow::ensure!(
                held.is_file()
                    && named.is_file()
                    && held.dev() == named.dev()
                    && held.ino() == named.ino()
                    && held.nlink() == 1
                    && named.nlink() == 1
                    && held.mode() & 0o7777 == self.mode
                    && named.mode() & 0o7777 == self.mode,
                "prepared output identity, permissions or links changed"
            );
        }
        Ok(())
    }

    fn publish(&self, destination: &Path) -> anyhow::Result<()> {
        self.verify_name(&self.temporary)?;
        self.verify_content()?;
        publication_runtime::checkpoint()?;
        anyhow::ensure!(
            destination.parent() == Some(self.parent.as_path()),
            "output destination parent changed"
        );
        #[cfg(unix)]
        {
            use std::os::fd::AsFd;
            rustix::fs::renameat(
                self.directory.as_fd(),
                self.temporary
                    .file_name()
                    .context("output temporary has no name")?,
                self.directory.as_fd(),
                destination
                    .file_name()
                    .context("output destination has no name")?,
            )?;
        }
        #[cfg(not(unix))]
        std::fs::rename(&self.temporary, destination)?;
        self.verify_name(destination)?;
        self.directory.sync_all()?;
        self.verify_name(destination)?;
        self.verify_content()
    }
}

/// A failed pending checkpoint can leave this wrapper's unjournaled copy.
/// Reuse only the exact staged bytes and permissions; never truncate a prior
/// temporary file or discard a conflicting/partial copy to force a retry.
#[cfg(not(unix))]
fn prepare_output_temporary(
    source: &Path,
    temporary: &Path,
    expected: &str,
) -> anyhow::Result<PreparedOutput> {
    let parent = temporary
        .parent()
        .context("output temporary has no parent")?;
    std::fs::create_dir_all(parent)?;
    let directory = File::open(parent)?;
    anyhow::ensure!(
        directory.metadata()?.is_dir(),
        "output parent is not a directory"
    );
    match std::fs::symlink_metadata(temporary) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let file = copy_published_output(source, temporary, expected)?;
            PreparedOutput::hold(file, directory, temporary, expected)
        }
        Err(error) => Err(error.into()),
        Ok(metadata) => {
            anyhow::ensure!(
                metadata.is_file() && !metadata.file_type().is_symlink(),
                "retained output temporary is not a regular file: {}",
                temporary.display()
            );
            let source_metadata = std::fs::symlink_metadata(source)?;
            anyhow::ensure!(
                source_metadata.is_file(),
                "staged output is not a regular file"
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                anyhow::ensure!(
                    metadata.nlink() == 1
                        && metadata.mode() & 0o7777 == source_metadata.mode() & 0o7777,
                    "retained output temporary permissions or links changed: {}",
                    temporary.display()
                );
            }
            #[cfg(not(unix))]
            anyhow::ensure!(
                metadata.permissions().readonly() == source_metadata.permissions().readonly(),
                "retained output temporary permissions changed"
            );
            let prepared = PreparedOutput::existing(directory, temporary, expected)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                anyhow::ensure!(
                    prepared.mode == source_metadata.mode() & 0o7777,
                    "held retained temporary permissions differ from staged output"
                );
            }
            Ok(prepared)
        }
    }
}

// Unix publication reads the stage through `staged_inventory` instead.
#[cfg(any(not(unix), test))]
fn regular_files(root: &Path) -> anyhow::Result<Vec<PathBuf>> {
    fn visit(root: &Path, directory: &Path, files: &mut Vec<PathBuf>) -> anyhow::Result<()> {
        if !directory.exists() {
            return Ok(());
        }
        for entry in std::fs::read_dir(directory)? {
            publication_runtime::checkpoint()?;
            let entry = entry?;
            let kind = entry.file_type()?;
            anyhow::ensure!(
                !kind.is_symlink(),
                "symlink in recovery output: {}",
                entry.path().display()
            );
            if kind.is_dir() {
                visit(root, &entry.path(), files)?;
            } else if kind.is_file() {
                files.push(entry.path().strip_prefix(root)?.to_owned());
            } else {
                anyhow::bail!("non-regular recovery output: {}", entry.path().display());
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    visit(root, root, &mut files)?;
    files.sort();
    Ok(files)
}

/// How long a publication waits for another wrapper's publication into the
/// same local output root. Large artifact sets can take minutes to publish;
/// the bound turns a wedged holder into an error without blocking the executor.
const OUTPUT_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(600);

/// Different spellings of one output directory must share publication
/// ownership. Resolve existing prefixes without creating a fresh target tree;
/// missing suffixes keep the same identity after another job creates them.
/// Resolve a symlink before applying a following `..`, as the filesystem does.
fn output_lock_root_identity(root: &Path) -> anyhow::Result<PathBuf> {
    Ok(output_root_identity_and_existing_prefix(root)?.0)
}

fn output_root_identity_and_existing_prefix(root: &Path) -> anyhow::Result<(PathBuf, PathBuf)> {
    use std::path::Component;

    let absolute = if root.is_absolute() {
        root.to_owned()
    } else {
        std::env::current_dir()?.join(root)
    };
    let mut resolved = PathBuf::new();
    let mut existing = PathBuf::new();
    let mut missing_suffix = false;
    for component in absolute.components() {
        match component {
            Component::Prefix(_) => anyhow::bail!(
                "output publication requires a Unix directory path: {}",
                root.display()
            ),
            Component::RootDir => {
                resolved.push(component.as_os_str());
                existing.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
                if missing_suffix && resolved.exists() {
                    let canonical = std::fs::canonicalize(&resolved)?;
                    anyhow::ensure!(
                        std::fs::metadata(&canonical)?.is_dir(),
                        "output publication root has a non-directory component: {}",
                        resolved.display()
                    );
                    resolved = canonical;
                    existing = resolved.clone();
                    missing_suffix = false;
                } else if !missing_suffix {
                    existing = resolved.clone();
                }
            }
            Component::Normal(name) => {
                resolved.push(name);
                match std::fs::canonicalize(&resolved) {
                    Ok(canonical) => {
                        anyhow::ensure!(
                            std::fs::metadata(&canonical)?.is_dir(),
                            "output publication root has a non-directory component: {}",
                            resolved.display()
                        );
                        resolved = canonical;
                        existing = resolved.clone();
                        missing_suffix = false;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        // A missing directory is allowed, but a dangling
                        // symlink is not an ordinary missing suffix: treating
                        // it as one would assign a different lock from its
                        // eventual target when that target appears.
                        match std::fs::symlink_metadata(&resolved) {
                            Err(missing) if missing.kind() == std::io::ErrorKind::NotFound => {
                                missing_suffix = true;
                            }
                            Ok(_) => {
                                return Err(error).with_context(|| {
                                    format!(
                                        "cannot resolve existing output root entry {}",
                                        resolved.display()
                                    )
                                });
                            }
                            Err(error) => return Err(error.into()),
                        }
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
    }
    anyhow::ensure!(
        !existing.as_os_str().is_empty(),
        "output publication root has no existing ancestor directory: {}",
        root.display()
    );
    Ok((resolved, existing))
}

/// Exclusive ownership of one local output root for the duration of a single
/// phase publication. It is deliberately NOT held across the remote build:
/// dispatchers share one CARGO_TARGET_DIR (and run concurrent jobs in one
/// project), and a job-long lock failed every overlapping build outright.
/// Exclusive output-root flock guard.
///
/// Explicitly unlocks on drop (`flock(LOCK_UN)`) so a concurrent `fork()` in
/// another thread (whose `O_CLOEXEC` copy of the open file description stays
/// open until `execve()` finishes) cannot keep the output lock held after the
/// publication worker drops its handle.
pub(super) struct OutputRootLock(File);

impl Drop for OutputRootLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

async fn lock_output_root(root: &Path) -> anyhow::Result<OutputRootLock> {
    let identity = output_lock_root_identity(root)?;
    let directory = default_job_lease_directory().join("output-locks");
    std::fs::create_dir_all(&directory)?;
    let name = blake3::hash(identity.as_os_str().as_encoded_bytes())
        .to_hex()
        .to_string();
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(directory.join(name))?;
    let deadline = tokio::time::Instant::now() + OUTPUT_LOCK_WAIT;
    loop {
        match file.try_lock() {
            Ok(()) => {
                let lock = OutputRootLock(file);
                anyhow::ensure!(
                    output_lock_root_identity(root)? == identity,
                    "output root changed while waiting for publication ownership: {}; journal retained",
                    root.display()
                );
                return Ok(lock);
            }
            Err(std::fs::TryLockError::WouldBlock) if tokio::time::Instant::now() < deadline => {
                // The CLI uses a current-thread runtime. Blocking here stalls
                // heartbeats and prevents the caller's recovery deadline or
                // cancellation from being polled for the whole lock budget.
                // No output or journal has been touched while waiting, so a
                // dropped waiter can safely retry this exact publication.
                let next_poll = tokio::time::Instant::now() + std::time::Duration::from_millis(100);
                tokio::time::sleep_until(next_poll.min(deadline)).await;
            }
            Err(error) => anyhow::bail!(
                "output publication into {} is held by another wrapper: {error}",
                root.display()
            ),
        }
    }
}

fn validate_retained_source_intent(
    source_roots: &[String],
    pair: Option<&(String, String)>,
    retire_root: Option<&str>,
    retained_root: Option<&str>,
    identity: &str,
) -> anyhow::Result<()> {
    let Some(retained) = retained_root else {
        return Ok(());
    };
    let root = retire_root.context("retained source intent has no original source root")?;
    anyhow::ensure!(
        identity.len() == 32
            && identity
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "retained source identity must be 32 lowercase hexadecimal characters"
    );
    anyhow::ensure!(
        retained == format!("{root}.retained-{identity}")
            && source_roots.iter().any(|path| path == root)
            && source_roots.iter().any(|path| path == retained)
            && pair.is_some_and(|(pair_root, token)| pair_root == root && token == identity),
        "retained source intent must bind the exact pair and both sibling authorities"
    );
    super::super::ssh::validate_source_authority_intent(
        &[root.to_owned(), retained.to_owned()],
        identity,
    )
}

/// Where the worker records that this build's command ended. The launch script
/// creates this directory first, so it must exist or be creatable on that
/// worker. `transfer.remote_base` is the worker's own base only for isolated
/// sources; an in-place build still carries the dispatcher's global one, and a
/// Mac without `/data` then stopped before the command started (bd-0in6f).
/// Recovery reads the path from the recipe and never derives it again.
fn completion_receipt_path(
    worker: &WorkerConfig,
    transfer: &TransferConfig,
    build_id: u64,
    identity: &str,
) -> String {
    let base = worker
        .remote_base
        .as_deref()
        .unwrap_or(&transfer.remote_base);
    format!(
        "{}/recovery-{build_id}-{identity}.done",
        base.trim_end_matches('/')
    )
}

impl RecoverySession {
    /// Save the recovery identity before even a queued remote grant can exist.
    /// Until `starting_execution` is durable, recovery can drain transfers and
    /// cancel this exact preparation without replaying a compiler command.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn begin(
        writer: &DurableLeaseWriter,
        worker: &WorkerConfig,
        source_roots: Vec<String>,
        pair: Option<(String, String)>,
        retire_root: Option<String>,
        retained_root: Option<String>,
        transfer: TransferConfig,
        project_root: PathBuf,
        identity: String,
    ) -> anyhow::Result<()> {
        let lease = writer.snapshot();
        let build_id = lease
            .identity
            .remote_build_id
            .context("source ownership requires admitted build identity")?;
        anyhow::ensure!(
            lease.worker_id.as_deref() == Some(worker.id.as_str()) && lease.recovery.is_none(),
            "source ownership requires a fresh admitted lease; recover the previous attempt first"
        );
        super::super::ssh::validate_source_authority_intent(&source_roots, &identity)?;
        validate_retained_source_intent(
            &source_roots,
            pair.as_ref(),
            retire_root.as_deref(),
            retained_root.as_deref(),
            &identity,
        )?;
        let completion = completion_receipt_path(worker, &transfer, build_id, &identity);
        let recipe = RecoveryRecipe {
            version: 2,
            wrapper_id: lease.identity.local_wrapper_id,
            build_id,
            worker: worker.clone(),
            identity,
            completion,
            source_roots,
            source_authority_namespace: Some(SourceAuthorityNamespace::Current),
            source_sync: None,
            pair,
            retire_root,
            retained_root,
            retained_materialized: None,
            transfer,
            staging_ownership: None,
            staging_released: false,
            project_root,
            result_destination: None,
            abandoned_result_destination_v1: None,
            fresh_job_results: None,
            kind: None,
            expected_triple: String::new(),
            pinned_triple: None,
            allow_foreign: false,
            package_archive: false,
            program_run: false,
            outputs_given_up: false,
            cargo_output_capture: None,
            build_system_output_capture: None,
            go_coverage_capture: None,
            go_compilation_only: None,
            prepared_dependencies: None,
            cargo_stdout: None,
            cargo_stderr: None,
            cargo_diagnostic_filter: None,
            caller_json_policy: None,
            caller_json_local_source_root: None,
            caller_delivery: None,
            phases: Vec::new(),
            exit_code: None,
            returned: None,
            initial_job_delivery: None,
            daemon_exit_code: None,
            daemon_record_absent: false,
            prepared: false,
            execution_started: false,
            preparation_cancelled: false,
            source_cancellation_settled: None,
            sources_released: false,
            tree_retired: false,
            pair_released: false,
            retired: false,
        };
        writer.set_recovery(recipe.storage_value()?)
    }

    /// Distinguish preparation from execution before any source grant exists.
    /// The immutable report is also the exact granted root set: source-only
    /// work receives no target, output, retirement, or pair authority.
    pub(in crate::hook) fn require_source_sync(
        writer: &DurableLeaseWriter,
        report: SourceSyncReport,
    ) -> anyhow::Result<Self> {
        let mut recipe = load_recipe(writer)?;
        anyhow::ensure!(
            recipe.version == 2
                && recipe.source_sync.is_none()
                && !recipe.preparation_cancelled
                && recipe.returned.is_none()
                && !recipe.sources_released
                && !recipe.tree_retired
                && !recipe.pair_released
                && !recipe.retired,
            "source-only operation requires a fresh admitted preparation"
        );
        recipe.version = 3;
        recipe.source_sync = Some(SourceSyncState {
            report,
            uploads_complete: false,
        });
        recipe.validate_operation()?;
        let session = Self {
            recipe,
            writer: writer.clone(),
        };
        session.persist()?;
        Ok(session)
    }

    /// Called only after all admitted upload futures have settled while the
    /// original source guard is still live. A subset or changed mapping may
    /// never become a successful source-only receipt.
    pub(in crate::hook) fn source_sync_uploaded(
        &mut self,
        report: &SourceSyncReport,
    ) -> anyhow::Result<()> {
        self.recipe.validate_operation()?;
        let sync = self
            .recipe
            .source_sync
            .as_ref()
            .context("no source-only admission")?;
        anyhow::ensure!(
            !sync.uploads_complete
                && !self.recipe.preparation_cancelled
                && self.recipe.returned.is_none()
                && &sync.report == report,
            "source-only upload completion does not match the original required closure"
        );
        let mut next = self.recipe.clone();
        next.source_sync
            .as_mut()
            .expect("validated source-only admission")
            .uploads_complete = true;
        self.persist_next_recipe(next)
    }

    async fn finish_source_sync(&mut self) -> anyhow::Result<()> {
        self.finish_source_sync_with(async |worker, roots, identity, namespace| {
            if !super::super::ssh::remote_source_authority_was_released(
                worker, roots, identity, namespace,
            )
            .await?
            {
                // Recovery reattaches only the identical live intent. It may
                // not acquire a fresh grant or reopen prepared source paths.
                let guard = super::super::ssh::recover_remote_source_authority_lock(
                    worker, roots, None, identity, namespace,
                )
                .await?;
                guard.release().await?;
            }
            Ok(())
        })
        .await
    }

    async fn finish_source_sync_with(
        &mut self,
        mut release: impl AsyncFnMut(
            &WorkerConfig,
            &[String],
            &str,
            SourceAuthorityNamespace,
        ) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        self.recipe.validate_operation()?;
        anyhow::ensure!(
            self.recipe.source_sync_complete(),
            "source-only preparation is not complete; cancellation must drain partial uploads"
        );
        if !self.recipe.sources_released {
            release(
                &self.recipe.worker,
                &self.recipe.source_roots,
                &self.recipe.identity,
                SourceAuthorityNamespace::Current,
            )
            .await?;
            self.sources_released()?;
        }
        self.returned(0)?;
        self.retired()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare(
        writer: &DurableLeaseWriter,
        worker: &WorkerConfig,
        pipeline: &TransferPipeline,
        source_roots: Vec<String>,
        pair: Option<(String, String)>,
        retire_root: Option<String>,
        retained_root: Option<String>,
        transfer: TransferConfig,
        project_root: PathBuf,
        target: Option<&Path>,
        kind: Option<CompilationKind>,
        command: &str,
        result_dirs: &[PathBuf],
        identity: String,
    ) -> anyhow::Result<Self> {
        // Persist the output contract, not runtime-test policy: recovery is
        // collection-only and has no command to reparse after the wrapper dies.
        // The phase patterns below take the command's OWN kind, exactly as the
        // live retrieval does: from the delivery kind they lose the build-only
        // test/bench carve-out, and publication then skipped the very
        // executables the live retrieval fetched (bd-b7lot, seen live).
        let delivery_kind = artifact_delivery_kind(kind, Some(command));
        let lease = writer.snapshot();
        let intent = decode_recipe_value(
            lease
                .recovery
                .clone()
                .context("output preparation requires the persisted source intent")?,
            writer.recovery_ownership.as_deref(),
        )?;
        anyhow::ensure!(
            intent.version == 2
                && intent.source_sync.is_none()
                && intent.identity == identity
                && intent.source_authority_namespace == Some(SourceAuthorityNamespace::Current)
                && intent.wrapper_id == lease.identity.local_wrapper_id
                && Some(intent.build_id) == lease.identity.remote_build_id
                && intent.worker.id == worker.id
                && intent.source_roots == source_roots
                && intent.pair == pair
                && intent.retire_root == retire_root
                && intent.retained_root == retained_root
                && intent.retained_materialized.is_none()
                && !intent.tree_retired
                && !intent.execution_started
                && !intent.preparation_cancelled
                && !intent.retired,
            "output preparation cannot replace another source ownership intent"
        );
        let build_id = lease
            .identity
            .remote_build_id
            .context("recovery requires admitted build identity")?;
        let completion = completion_receipt_path(worker, &transfer, build_id, &identity);
        let mut phases = Vec::new();
        let native_outputs = (!WorkerPlatform::from_worker(worker).is_windows())
            .then(|| native_output_contract(kind, command, NativeOutputPlatform::Posix))
            .flatten();
        let project_patterns = match &native_outputs {
            Some(contract) => contract.patterns()?,
            None => get_project_artifact_patterns(kind, Some(command), target.is_some()),
        };
        // Implicit Go executable names are resolved before execution. Retain
        // the project destination now, even though no glob can yet authorize
        // a file. The execution gate requires the exact discovered contract.
        let pending_go_output = delivery_kind == Some(CompilationKind::GoBuild);
        let native_project_outputs = native_outputs.is_some() || pending_go_output;
        if !project_patterns.is_empty() || pending_go_output {
            phases.push(RecoveryPhase {
                name: "project".into(),
                local: project_root.clone(),
                remote: pipeline.remote_path(),
                patterns: project_patterns,
                result_dir: None,
                custom_target: false,
                output_gate: target.is_none(),
                cargo_outputs: None,
                native_outputs,
                baseline: BTreeMap::new(),
                published: BTreeMap::new(),
                pending: None,
                publication_journal: None,
                complete: false,
                uploaded: BTreeMap::new(),
                missing_result: None,
            });
        }
        if let Some(target) = target.filter(|_| !native_project_outputs) {
            let patterns = get_custom_target_artifact_patterns(kind, Some(command));
            if !patterns.is_empty() {
                phases.push(RecoveryPhase {
                    name: "target".into(),
                    local: target.to_owned(),
                    remote: pipeline.remote_cargo_target_dir(),
                    patterns,
                    result_dir: None,
                    custom_target: true,
                    output_gate: true,
                    cargo_outputs: None,
                    native_outputs: None,
                    baseline: BTreeMap::new(),
                    published: BTreeMap::new(),
                    pending: None,
                    publication_journal: None,
                    complete: false,
                    uploaded: BTreeMap::new(),
                    missing_result: None,
                });
            }
        }
        for dir in result_dirs {
            phases.push(RecoveryPhase {
                name: format!("result:{}", dir.display()),
                local: project_root.clone(),
                remote: pipeline.remote_path(),
                patterns: Vec::new(),
                result_dir: Some(dir.clone()),
                custom_target: false,
                output_gate: false,
                cargo_outputs: None,
                native_outputs: None,
                baseline: BTreeMap::new(),
                published: BTreeMap::new(),
                pending: None,
                publication_journal: None,
                complete: false,
                uploaded: BTreeMap::new(),
                missing_result: None,
            });
        }
        // No destination ownership is acquired during the remote build. An
        // eager glob/hash pass over a reused local target is both obsolete by
        // publication time and expensive to carry through every checkpoint.
        // Observe only the admitted staged set under the publication lock,
        // before its first write. Old journals still resolve pending renames
        // against their original predecessor before any baseline is refreshed.
        let target_baseline = phases
            .iter()
            .find(|phase| phase.custom_target)
            .map(|phase| phase.patterns.as_slice())
            .unwrap_or(&[]);
        let restricted = cargo_retrieval_exclusions_apply(delivery_kind);
        let excluded_directories: &[String] = if restricted {
            &transfer.cargo_retrieval_exclude_dirs
        } else {
            &[]
        };
        // Complete default-output proof uses the Unix publication contract.
        // Preserve Windows' existing named-capture lane until its transfer
        // supports that proof. Explicit exclusions still require the complete
        // contract and are refused by validation on Windows.
        let cargo_output_capture = if WorkerPlatform::from_worker(worker).is_windows()
            && excluded_directories.is_empty()
        {
            CargoOutputCapture::for_command(kind, command)
        } else {
            CargoOutputCapture::for_retrieval_policy(
                kind,
                command,
                target_baseline,
                excluded_directories,
            )?
        };
        for phase in phases
            .iter_mut()
            .filter(|phase| restricted && phase.custom_target)
        {
            phase.patterns = cargo_retrieval_patterns(&phase.patterns, &transfer, None)?;
        }
        anyhow::ensure!(
            cargo_output_capture.is_none()
                || phases.iter().filter(|phase| phase.output_gate).count() == 1,
            "captured Cargo execution requires exactly one artifact output root"
        );
        let pinned_triple = explicit_target_triple_for_command(command);
        let recipe = RecoveryRecipe {
            version: 2,
            wrapper_id: lease.identity.local_wrapper_id,
            build_id,
            worker: worker.clone(),
            identity,
            completion,
            source_roots,
            source_authority_namespace: Some(SourceAuthorityNamespace::Current),
            source_sync: None,
            pair,
            retire_root,
            retained_root,
            retained_materialized: None,
            transfer,
            staging_ownership: None,
            staging_released: false,
            project_root,
            result_destination: None,
            abandoned_result_destination_v1: None,
            fresh_job_results: None,
            kind: delivery_kind,
            expected_triple: pinned_triple
                .clone()
                .unwrap_or_else(default_host_target_triple),
            pinned_triple,
            allow_foreign: foreign_artifact_gate_disabled(),
            package_archive: sync_back_verified_zero_package_archives(Some(0), command),
            program_run: rch_common::patterns::is_cargo_run_invocation(command),
            outputs_given_up: false,
            cargo_output_capture,
            build_system_output_capture: (!WorkerPlatform::from_worker(worker).is_windows())
                .then(|| BuildSystemOutputDiscovery::for_command(kind, command))
                .flatten()
                .map(|_| BuildSystemOutputCapture {
                    command: command.to_owned(),
                    resolved: false,
                    graph_available: false,
                }),
            go_coverage_capture: None,
            go_compilation_only: None,
            prepared_dependencies: None,
            cargo_stdout: None,
            cargo_stderr: None,
            cargo_diagnostic_filter: None,
            caller_json_policy: None,
            caller_json_local_source_root: None,
            caller_delivery: None,
            phases,
            exit_code: None,
            returned: None,
            initial_job_delivery: None,
            daemon_exit_code: None,
            daemon_record_absent: false,
            prepared: true,
            execution_started: false,
            preparation_cancelled: false,
            source_cancellation_settled: None,
            sources_released: false,
            tree_retired: false,
            pair_released: false,
            retired: false,
        };
        let session = Self {
            recipe,
            writer: writer.clone(),
        };
        session.recipe.validate_cargo_retrieval_policy()?;
        session.persist()?;
        Ok(session)
    }

    pub(crate) fn require_fresh_job_results(
        &mut self,
        request: &rch_common::job_results::JobResultsPreparationRequest,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.recipe.fresh_job_results.is_none()
                && !self.recipe.execution_started
                && !self.recipe.preparation_cancelled
                && !self.recipe.sources_released
                && !self.recipe.retired,
            "fresh result preparation requires an unconsumed source grant"
        );
        let mut next = self.recipe.clone();
        next.fresh_job_results = Some(crate::hook::fresh_job_results::Preparation {
            request: request.clone(),
            receipt: None,
        });
        next.validate_fresh_job_results_contract()?;
        self.persist_next_recipe(next)
    }

    pub(crate) fn accept_fresh_job_results(
        &mut self,
        receipt: &rch_common::job_results::JobResultsPreparationResponse,
    ) -> anyhow::Result<()> {
        let pending = self
            .recipe
            .fresh_job_results
            .as_ref()
            .context("fresh result receipt has no persisted preparation intent")?;
        anyhow::ensure!(
            pending.receipt.is_none()
                && !self.recipe.execution_started
                && !self.recipe.preparation_cancelled
                && !self.recipe.sources_released
                && !self.recipe.retired,
            "fresh result receipt cannot replace a prior receipt or execution"
        );
        receipt
            .validate_for(&pending.request)
            .map_err(anyhow::Error::msg)?;
        let mut next = self.recipe.clone();
        next.fresh_job_results
            .as_mut()
            .expect("checked pending preparation")
            .receipt = Some(receipt.clone());
        next.validate_fresh_job_results_contract()?;
        self.persist_next_recipe(next)
    }

    /// Bind the caller's previously resolved root before execution. The
    /// ordinary staged publisher and its failure/recovery state machine stay
    /// authoritative; rsync never writes directly into the declared root.
    pub(crate) fn set_result_destination(
        &mut self,
        destination: &JobResultDestination,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.recipe.prepared
                && self.recipe.result_destination.is_none()
                && !self.recipe.execution_started
                && !self.recipe.preparation_cancelled
                && !self.recipe.sources_released
                && !self.recipe.pair_released
                && !self.recipe.tree_retired
                && !self.recipe.retired
                && self.recipe.exit_code.is_none()
                && self.recipe.returned.is_none()
                && self.recipe.phases.iter().all(|phase| {
                    !phase.complete
                        && phase.baseline.is_empty()
                        && phase.published.is_empty()
                        && phase.pending.is_none()
                        && phase.missing_result.is_none()
                }),
            "result destination must be bound before execution or publication"
        );
        destination.verify_separate_from(&self.recipe.project_root)?;
        destination.verify_separate_from(&default_job_lease_directory())?;
        destination.verify_separate_from(
            self.writer
                .path
                .parent()
                .context("job lease has no parent")?,
        )?;
        destination.verify_separate_from(
            self.stage(0)
                .parent()
                .context("retrieval stage has no owner root")?,
        )?;
        let mut next = self.recipe.clone();
        next.result_destination = Some(destination.clone());
        for phase in &mut next.phases {
            phase.local = destination.root.clone();
        }
        next.validate_result_destination_contract()?;
        self.persist_next_recipe(next)
    }

    fn verify_result_destination(&self) -> anyhow::Result<()> {
        let Some(destination) = &self.recipe.result_destination else {
            return Ok(());
        };
        let verified = destination.verify();
        if self.recipe.exit_code.is_none() {
            return verified;
        }
        // Such a folder may never be the recorded one again (bd-lvm60).
        verified.with_context(|| {
            format!(
                "the outputs of this job cannot be copied to its result folder. If nobody needs \
                 them, `{}` ends the job without them",
                self.recipe.without_outputs_command()
            )
        })
    }

    fn persist(&self) -> anyhow::Result<()> {
        self.recipe.validate_operation()?;
        self.writer.set_recovery(self.recipe.storage_value()?)
    }
    /// A failed journal publication must not install a successful lifecycle
    /// boundary in this session. Same-session retries use these exact flags.
    fn persist_next_recipe(&mut self, next_recipe: RecoveryRecipe) -> anyhow::Result<()> {
        next_recipe.validate_operation()?;
        self.writer.set_recovery(next_recipe.storage_value()?)?;
        self.recipe = next_recipe;
        Ok(())
    }
    /// Output checkpoints touch only one phase. Keep their undo state small,
    /// but restore the last acknowledged session state on publication failure.
    /// Post-rename sync errors still require durable-state reconciliation.
    fn persist_pending_output(
        &mut self,
        index: usize,
        pending: Option<(PathBuf, String)>,
    ) -> anyhow::Result<()> {
        if self.recipe.phases[index].publication_journal.is_some() {
            return self.append_publication_intent(index, pending);
        }
        let previous = std::mem::replace(&mut self.recipe.phases[index].pending, pending);
        if let Err(error) = self.persist() {
            self.recipe.phases[index].pending = previous;
            return Err(error);
        }
        Ok(())
    }

    fn persist_published_output(
        &mut self,
        index: usize,
        relative: PathBuf,
        hash: String,
    ) -> anyhow::Result<()> {
        if self.recipe.phases[index].publication_journal.is_some() {
            return self.append_publication_commit(index, relative, hash);
        }
        let phase = &mut self.recipe.phases[index];
        let previous_hash = phase.published.insert(relative.clone(), hash);
        let previous_pending = phase.pending.take();
        // A published receipt replaces the need to remember its predecessor.
        // Retire both in the SAME durable checkpoint, never before the rename
        // has been verified. A failed checkpoint restores all three fields.
        let previous_baseline = phase.baseline.remove(&relative);
        if let Err(error) = self.persist() {
            let phase = &mut self.recipe.phases[index];
            match previous_hash {
                Some(hash) => {
                    phase.published.insert(relative.clone(), hash);
                }
                None => {
                    phase.published.remove(&relative);
                }
            }
            if let Some(hash) = previous_baseline {
                phase.baseline.insert(relative, hash);
            }
            phase.pending = previous_pending;
            return Err(error);
        }
        Ok(())
    }

    /// Compact old preparation-wide baselines only after pending recovery and
    /// complete stage/policy validation, under the same publication lock.
    /// Keep the discarded entries as undo state until the refreshed baseline
    /// is durable. This removes obsolete hashes, not output files or receipts.
    fn persist_publication_baseline(
        &mut self,
        index: usize,
        files: &[PathBuf],
    ) -> anyhow::Result<()> {
        let phase = &mut self.recipe.phases[index];
        anyhow::ensure!(
            phase.pending.is_none(),
            "pending output must be reconciled before baseline compaction"
        );
        let selected: BTreeSet<_> = files.iter().collect();
        let mut discarded = BTreeMap::new();
        for (relative, hash) in std::mem::take(&mut phase.baseline) {
            if selected.contains(&relative) && !phase.published.contains_key(&relative) {
                phase.baseline.insert(relative, hash);
            } else {
                discarded.insert(relative, hash);
            }
        }
        if let Err(error) = self.persist_output_baseline(index, files) {
            // The inner transaction restored selected entries (or made no
            // changes on an inspection/cancellation failure). Restore the
            // pruned entries too, so the borrowed session keeps one epoch.
            self.recipe.phases[index].baseline.extend(discarded);
            return Err(error);
        }
        Ok(())
    }

    fn persist_output_baseline(&mut self, index: usize, files: &[PathBuf]) -> anyhow::Result<()> {
        // A failed fingerprint must not leave half of a new baseline installed.
        // Observe every path before changing any entry, then retain only the
        // entries actually changed as the undo state for a failed publication.
        let phase = &self.recipe.phases[index];
        let mut observations = Vec::new();
        for relative in files {
            publication_runtime::checkpoint()?;
            if !phase.published.contains_key(relative) {
                validate_output_ancestors(&phase.local, relative)?;
                observations.push((relative.clone(), fingerprint(&phase.local.join(relative))?));
            }
        }
        let phase = &mut self.recipe.phases[index];
        let mut previous = Vec::new();
        for (relative, hash) in observations {
            if phase.baseline.get(&relative) == hash.as_ref() {
                continue;
            }
            let old = match hash {
                Some(hash) => phase.baseline.insert(relative.clone(), hash),
                None => phase.baseline.remove(&relative),
            };
            previous.push((relative, old));
        }
        // A journaled Pending record retains its exact predecessor. Untouched
        // observations belong only to this locked publication epoch; recovery
        // refreshes them after settling the one pending rename.
        if self.recipe.phases[index].publication_journal.is_some() {
            return Ok(());
        }
        if let Err(error) = self.persist() {
            let phase = &mut self.recipe.phases[index];
            for (relative, hash) in previous.into_iter().rev() {
                match hash {
                    Some(hash) => {
                        phase.baseline.insert(relative, hash);
                    }
                    None => {
                        phase.baseline.remove(&relative);
                    }
                }
            }
            return Err(error);
        }
        Ok(())
    }
    pub(crate) fn needs_cargo_artifact_evidence(&self) -> bool {
        self.recipe.cargo_output_capture.is_some()
            && self
                .recipe
                .phases
                .iter()
                .any(|phase| phase.output_gate && phase.cargo_outputs.is_none())
    }

    /// Attach what an ordinary command does not capture: the library of a
    /// package. The recipe was prepared without knowing that the caller asked
    /// for Cargo's JSON with its own paths.
    pub(in crate::hook) fn capture_for_caller_json(
        &mut self,
        kind: Option<CompilationKind>,
        command: &str,
    ) -> anyhow::Result<()> {
        if self.recipe.cargo_output_capture.is_some() {
            return Ok(());
        }
        anyhow::ensure!(
            !self.recipe.execution_started
                && self
                    .recipe
                    .phases
                    .iter()
                    .filter(|phase| phase.output_gate)
                    .count()
                    == 1,
            "caller Cargo JSON requires a fresh build with exactly one artifact output root"
        );
        let mut next_recipe = self.recipe.clone();
        next_recipe.cargo_output_capture = Some(
            CargoOutputCapture::for_caller_json(kind, command)
                .context("caller Cargo JSON does not support this command")?,
        );
        self.persist_next_recipe(next_recipe)
    }

    pub(crate) fn request_caller_json(
        &mut self,
        pipeline: &TransferPipeline,
        remote_project_root: &Path,
        local_source_root: &Path,
        packages: BTreeSet<String>,
    ) -> anyhow::Result<()> {
        let canonical_local_source_root = local_source_root.canonicalize()?;
        anyhow::ensure!(
            !self.recipe.execution_started
                && self.recipe.exit_code.is_none()
                && self
                    .recipe
                    .cargo_output_capture
                    .as_ref()
                    .is_some_and(CargoOutputCapture::caller_json_supported)
                && remote_project_root.is_absolute()
                && !remote_project_root
                    .to_string_lossy()
                    .chars()
                    .any(char::is_control)
                && local_source_root.is_absolute()
                && !local_source_root
                    .to_string_lossy()
                    .chars()
                    .any(char::is_control)
                && self
                    .recipe
                    .project_root
                    .canonicalize()?
                    .starts_with(&canonical_local_source_root),
            "caller Cargo JSON requires a fresh admitted named-binary contract"
        );
        let mut next_recipe = self.recipe.clone();
        let root = remote_project_root.to_owned();
        next_recipe.caller_json_policy = Some(if packages.is_empty() {
            CallerJsonPolicy::Root(root)
        } else {
            CallerJsonPolicy::PackagesV1 { root, packages }
        });
        next_recipe.cargo_diagnostic_filter = Some(Box::new(pipeline.cargo_diagnostic_filter()?));
        next_recipe.caller_json_local_source_root = Some(local_source_root.to_owned());
        self.persist_next_recipe(next_recipe)
    }

    /// Live collection and detached recovery share this exact entry point.
    pub(crate) fn install_complete_cargo_evidence(
        &mut self,
        evidence: &crate::transfer::CargoArtifactEvidence,
    ) -> anyhow::Result<()> {
        if self.recipe.caller_json_policy.is_some() {
            anyhow::ensure!(
                evidence.remote_project_root.is_some(),
                "caller Cargo JSON has no verified source root"
            );
        }
        // Preserve complete producer bytes for normal machine consumers too.
        // The optional physical source root is observed only by caller JSON;
        // neither retention nor recovery may invent it for ordinary builds.
        self.retain_cargo_stdout(
            &evidence.stdout,
            &evidence.remote_root,
            evidence.remote_project_root.as_deref(),
            0,
        )?;
        self.install_cargo_artifact_evidence(&evidence.stdout, &evidence.remote_root)
    }

    /// Return only the original completed invocation's retained producer bytes.
    /// A missing old receipt allows worker collection; a corrupt present receipt
    /// is an error, never permission to replace it with a new baseline.
    fn retained_cargo_artifact_evidence(
        &self,
    ) -> anyhow::Result<Option<crate::transfer::CargoArtifactEvidence>> {
        let Some(receipt) = self.recipe.cargo_stdout.as_ref() else {
            return Ok(None);
        };
        anyhow::ensure!(
            self.recipe.execution_started
                && self.recipe.exit_code == Some(0)
                && receipt.exit_code == 0
                && self.recipe.cargo_output_capture.is_some(),
            "retained Cargo artifact evidence contradicts the admitted completion"
        );
        Ok(Some(crate::transfer::CargoArtifactEvidence {
            stdout: receipt.read()?,
            remote_root: receipt.remote_root.clone(),
            remote_project_root: receipt.remote_project_root.clone(),
        }))
    }
    pub(crate) fn cargo_artifact_remote_root(&self) -> Option<&str> {
        self.recipe.cargo_output_capture.as_ref()?;
        self.recipe
            .phases
            .iter()
            .find(|phase| phase.output_gate)
            .map(|phase| phase.remote.as_str())
    }
    pub(in crate::hook) fn cargo_output_capture(&self) -> Option<&CargoOutputCapture> {
        self.recipe.cargo_output_capture.as_ref()
    }

    pub(super) fn cargo_output_contract(
        &self,
        custom_target: bool,
    ) -> Option<&CargoOutputContract> {
        self.recipe
            .phases
            .iter()
            .find(|phase| phase.output_gate && phase.custom_target == custom_target)
            .and_then(|phase| phase.cargo_outputs.as_ref())
    }

    /// Complete Cargo evidence authorizes the selected binary executables that
    /// this exact invocation emitted. Persist the contract and transfer policy
    /// together, before either live collection or detached recovery begins.
    pub(crate) fn install_cargo_artifact_evidence(
        &mut self,
        stdout: &[u8],
        canonical_remote_root: &Path,
    ) -> anyhow::Result<()> {
        let prepared = (|| -> anyhow::Result<_> {
            anyhow::ensure!(
                self.recipe.execution_started && self.recipe.exit_code == Some(0),
                "Cargo output evidence requires a successful admitted execution"
            );
            let capture = self
                .recipe
                .cargo_output_capture
                .as_ref()
                .context("this execution did not request Cargo output evidence")?;
            let configured_root = self
                .cargo_artifact_remote_root()
                .context("captured Cargo execution has no artifact output root")?;
            // The transport proved this exact configured path resolves to the
            // canonical root. Cargo can report either spelling (or both); no
            // unrelated suffix/prefix inference can authorize an output.
            let output_roots = [Path::new(configured_root), canonical_remote_root];
            let contract = if let Some(policy) = &self.recipe.caller_json_policy {
                let receipt = self.recipe.cargo_stdout.as_ref().context("caller Cargo output requires complete retained producer evidence before publication")?;
                anyhow::ensure!(receipt.exit_code == 0 && receipt.blake3 == blake3::hash(stdout).to_hex().to_string(), "caller Cargo output contradicts its retained producer receipt");
                let source_root = self.recipe.caller_local_source_root().canonicalize()?;
                let metadata = capture.validate_caller_metadata(
                    stdout,
                    &output_roots,
                    &[policy.root(), receipt.remote_project_root.as_deref()
                        .context("caller Cargo output has no retained verified source root")?],
                    &source_root,
                    policy.packages(),
                )?;
                let mut contract = metadata.contract;
                for relative in metadata.files {
                    if relative.extension().is_some_and(|extension| extension == "dSYM") {
                        contract.required_directories.insert(relative);
                    } else {
                        contract.required_files.insert(relative);
                    }
                }
                contract
            } else {
                capture.parse_receipt_with_roots(stdout, &output_roots)?
            };
            let index = self
                .recipe
                .phases
                .iter()
                .position(|phase| phase.output_gate)
                .context("captured Cargo execution has no artifact output root")?;
            let phase = &self.recipe.phases[index];
            if phase.custom_target {
                let required = contract
                    .required_files
                    .union(&contract.required_directories)
                    .cloned()
                    .collect();
                cargo_retrieval_patterns(
                    &phase.patterns,
                    &self.recipe.transfer,
                    Some(&required),
                )?;
            }
            if let Some(existing) = &phase.cargo_outputs {
                anyhow::ensure!(
                    existing == &contract,
                    "Cargo output evidence contradicts the persisted required output set"
                );
                return Ok(None);
            }
            anyhow::ensure!(
                !phase.complete && phase.pending.is_none() && phase.published.is_empty(),
                "Cargo output evidence must precede every artifact publication"
            );
            let mut exact_patterns = Vec::new();
            let baseline_filters = capture.retrieval_baseline()
                .map(crate::transfer::ArtifactFilters::from_patterns).transpose()?;
            for (relative, directory) in contract
                .required_files
                .iter()
                .map(|path| (path, false))
                .chain(contract.required_directories.iter().map(|path| (path, true)))
            {
                // A project-root collection must never promote a source file
                // through the priority include below. With a custom Cargo
                // target, the phase root already is the designated output
                // tree; otherwise outputs must remain beneath target/.
                anyhow::ensure!(
                    phase.custom_target
                        || (relative.starts_with("target") && relative.components().count() > 1),
                    "Cargo output is outside the project's target tree: {}",
                    relative.display()
                );
                let name = relative.to_str().context("non-UTF-8 Cargo output path")?;
                if !directory && baseline_filters.as_ref().is_some_and(|filters| filters.selects(name)) {
                    // Full builds can contain thousands of library outputs.
                    // Their existing include already selects them; retain
                    // required-file validation without expanding rsync argv
                    // or overriding a local .rchignore directory rule.
                    continue;
                }
                let mut literal = String::with_capacity(name.len());
                for character in name.chars() {
                    if matches!(character, '\\' | '*' | '?' | '[' | ']') {
                        literal.push('\\');
                    }
                    literal.push(character);
                }
                exact_patterns.push(format!("+ {literal}"));
                if directory {
                    // A bundle's root alone is not its deliverable. Preserve
                    // every descendant, then validate the complete staged tree.
                    exact_patterns.push(format!("+ {literal}/**"));
                }
            }
            exact_patterns.extend(phase.patterns.iter().cloned());
            Ok(Some((index, contract, exact_patterns)))
        })()
        .map_err(CargoOutputContractRejected)?;
        let Some((index, contract, patterns)) = prepared else {
            return Ok(());
        };
        let mut next_recipe = self.recipe.clone();
        let phase = &mut next_recipe.phases[index];
        phase.patterns = patterns;
        phase.cargo_outputs = Some(contract);
        self.writer.set_recovery(next_recipe.storage_value()?)?;
        self.recipe = next_recipe;
        Ok(())
    }
    pub(crate) fn cargo_artifact_patterns(&self, name: &str) -> anyhow::Result<Vec<String>> {
        self.recipe
            .phases
            .iter()
            .find(|phase| phase.name == name)
            .map(|phase| phase.patterns.clone())
            .context("missing retrieval phase")
    }

    /// Preserve the exact producer log before any retirement can remove the
    /// supervisor's copy. A failed write stays retained; a recovery collector
    /// can create a fresh uniquely named copy without overwriting that evidence.
    pub(crate) fn retain_cargo_stdout<'a>(
        &mut self,
        stdout: &[u8],
        remote_root: &Path,
        remote_project_root: impl Into<Option<&'a Path>>,
        exit_code: i32,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.recipe.execution_started
                && self.recipe.exit_code == Some(exit_code)
                && self.recipe.cargo_output_capture.is_some(),
            "Cargo stdout requires this admitted invocation's exact completion"
        );
        let remote_project_root = remote_project_root.into();
        anyhow::ensure!(
            self.recipe.caller_json_policy.is_none() || remote_project_root.is_some(),
            "caller Cargo stdout has no observed source root"
        );
        anyhow::ensure!(
            stdout.len() <= super::super::cargo_output_contract::MAX_CARGO_OUTPUT_RECEIPT_BYTES,
            "Cargo stdout exceeds the complete-receipt limit"
        );
        let digest = blake3::hash(stdout).to_hex().to_string();
        if let Some(receipt) = &self.recipe.cargo_stdout {
            anyhow::ensure!(
                receipt.blake3 == digest
                    && receipt.bytes == stdout.len() as u64
                    && receipt.remote_root == remote_root
                    && receipt.remote_project_root.as_deref() == remote_project_root
                    && receipt.exit_code == exit_code
                    && receipt.read()? == stdout,
                "retained Cargo stdout contradicts the completed invocation"
            );
            return Ok(());
        }
        let path = retain_cargo_bytes(&self.recipe.wrapper_id, "cargo-stdout", stdout)?;
        let mut next_recipe = self.recipe.clone();
        next_recipe.cargo_stdout = Some(RetainedCargoStdout {
            path,
            blake3: digest,
            bytes: stdout.len() as u64,
            remote_root: remote_root.to_owned(),
            remote_project_root: remote_project_root.map(Path::to_path_buf),
            exit_code,
        });
        self.writer.set_recovery(next_recipe.storage_value()?)?;
        self.recipe = next_recipe;
        Ok(())
    }

    /// Retain the completed command's diagnostics before deciding whether
    /// delivery can retire. Success stdout requires publication of the build
    /// outputs and is handled separately by caller_cargo_json.
    pub(super) async fn collect_caller_diagnostics(
        &mut self,
        pipeline: &TransferPipeline,
        worker: &WorkerConfig,
        source: &str,
        exit: i32,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        self.collect_cargo_stderr(pipeline, worker)
            .await
            .context("collect Cargo stderr")?;
        if exit == 0 {
            return Ok(None);
        }
        self.collect_failed_cargo_stdout(pipeline, worker, source, exit)
            .await
            .context("collect failed Cargo stdout")?;
        self.failed_cargo_stdout().map(Some)
    }

    async fn collect_failed_cargo_stdout(
        &mut self,
        pipeline: &TransferPipeline,
        worker: &WorkerConfig,
        source: &str,
        exit: i32,
    ) -> anyhow::Result<()> {
        // Failed Cargo need not create a target tree. Use the executed
        // source root for physical-path proof and retain this attempt's bytes.
        let evidence = pipeline
            .clone()
            .with_remote_path_override(source)
            .read_cargo_stdout_evidence(worker, source, exit)
            .await?;
        self.retain_cargo_stdout(
            &evidence.stdout,
            &evidence.remote_root,
            evidence
                .remote_project_root
                .as_deref()
                .context("caller Cargo JSON has no verified source root")?,
            exit,
        )
    }

    pub(crate) async fn collect_cargo_stderr(
        &mut self,
        pipeline: &TransferPipeline,
        worker: &WorkerConfig,
    ) -> anyhow::Result<()> {
        let Some(policy) = &self.recipe.caller_json_policy else {
            return Ok(());
        };
        let exit = self
            .recipe
            .exit_code
            .context("Cargo diagnostics have no exact completion")?;
        if let Some(receipt) = self.recipe.cargo_stderr.as_ref() {
            anyhow::ensure!(
                receipt.exit_code == exit,
                "Cargo stderr contradicts its completion"
            );
            receipt.read()?;
            return Ok(());
        }
        anyhow::ensure!(
            self.recipe.execution_started,
            "Cargo stderr has no admitted invocation"
        );
        let bytes = pipeline
            .clone()
            .with_remote_path_override(
                policy
                    .root()
                    .to_str()
                    .context("persisted Cargo source root is not UTF-8")?,
            )
            .read_cargo_stderr_evidence(worker, exit)
            .await?;
        self.retain_cargo_stderr(&bytes, exit)
    }

    fn retain_cargo_stderr(&mut self, bytes: &[u8], exit: i32) -> anyhow::Result<()> {
        let path = retain_cargo_bytes(&self.recipe.wrapper_id, "cargo-stderr", bytes)?;
        let receipt = RetainedCargoStderr {
            path,
            blake3: blake3::hash(bytes).to_hex().to_string(),
            bytes: bytes.len() as u64,
            exit_code: exit,
        };
        receipt.read()?;
        let mut next_recipe = self.recipe.clone();
        next_recipe.cargo_stderr = Some(receipt);
        self.writer.set_recovery(next_recipe.storage_value()?)?;
        self.recipe = next_recipe;
        Ok(())
    }

    /// A success record may reach compiler stdout only after actual delivery.
    /// Copy the original staged bytes against their publication fingerprints.
    /// A later build may already own the shared target; it cannot substitute
    /// its outputs for this invocation's first caller delivery.
    pub(crate) async fn caller_cargo_json(&mut self) -> anyhow::Result<Vec<u8>> {
        anyhow::ensure!(
            self.recipe.returned == Some(0) && self.recipe.exit_code == Some(0),
            "caller Cargo JSON requires successful compilation and artifact delivery"
        );
        let receipt = self
            .recipe
            .cargo_stdout
            .as_ref()
            .context("complete retained Cargo stdout is unavailable")?;
        anyhow::ensure!(
            receipt.exit_code == 0,
            "retained Cargo stdout failed its invocation binding"
        );
        if let Some(delivery) = self.recipe.caller_delivery.as_ref() {
            return delivery.read(receipt);
        }
        let policy = self
            .recipe
            .caller_json_policy
            .as_ref()
            .context("caller Cargo JSON has no persisted source policy")?;
        let remote_project_root = policy.root();
        let stdout = receipt.read()?;
        let (index, phase) = self
            .recipe
            .phases
            .iter()
            .enumerate()
            .find(|(_, phase)| phase.output_gate)
            .context("caller Cargo JSON has no output phase")?;
        anyhow::ensure!(
            phase.complete && phase.pending.is_none(),
            "caller Cargo JSON output phase is incomplete"
        );
        let _publication = lock_output_root(&phase.local).await?;
        let local_root = phase.local.canonicalize()?;
        let stage = self.stage(index);
        let delivery_source = match std::fs::symlink_metadata(&stage) {
            Ok(_) => stage,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // Older ordinary jobs removed staging at phase completion.
                // Only actual absence permits their shared-output fallback;
                // dangling ancestors or a present invalid stage fail closed.
                let (resolved, existing) = output_root_identity_and_existing_prefix(&stage)?;
                anyhow::ensure!(
                    resolved != existing,
                    "caller Cargo staging appeared while selecting delivery inputs"
                );
                local_root.clone()
            }
            Err(error) => return Err(error).context("inspect caller Cargo staging"),
        };
        phase
            .cargo_outputs
            .as_ref()
            .context("caller Cargo JSON has no output contract")?
            .verify_staged(&delivery_source)?;
        let source_root = self.recipe.caller_local_source_root().canonicalize()?;
        let capture = self
            .recipe
            .cargo_output_capture
            .as_ref()
            .context("caller Cargo JSON has no capture policy")?;
        // Other builds can legitimately replace shared outputs before or after
        // this lock is acquired. Give this invocation independent copies of
        // its staged inputs before advertising paths to an installer.
        let caller_parent = if phase.custom_target {
            local_root.clone()
        } else {
            local_root.join("target").canonicalize()?
        };
        anyhow::ensure!(
            caller_parent.starts_with(&local_root),
            "caller Cargo target root escapes its verified output phase"
        );
        // Removed again unless the copy is complete. On a full disk every later
        // recovery would otherwise add a partial copy that no record names.
        let unfinished = tempfile::Builder::new()
            .prefix(&format!(".rch-delivered-{}-", self.recipe.wrapper_id))
            .tempdir_in(&caller_parent)?;
        let caller_root = unfinished.path().to_owned();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&caller_root, std::fs::Permissions::from_mode(0o700))?;
        }
        let binding = serde_json::json!({
            "path": receipt.path,
            "blake3": receipt.blake3,
            "wrapper_id": self.recipe.wrapper_id,
            "build_id": self.recipe.build_id,
            "published_output_root": local_root,
            "caller_output_root": caller_root,
            "remote_project_root": receipt.remote_project_root,
            "stderr": self.recipe.cargo_stderr.as_ref()
                .context("caller Cargo delivery has no retained complete diagnostics")?,
        });
        let roots = [Path::new(&phase.remote), receipt.remote_root.as_path()];
        let source_roots = [
            remote_project_root,
            receipt
                .remote_project_root
                .as_deref()
                .context("caller Cargo delivery has no retained verified source root")?,
        ];
        let projected = capture.caller_json(
            &stdout,
            &CargoCallerPaths {
                remote_output_roots: &roots,
                local_output_root: &caller_root,
                remote_project_roots: &source_roots,
                local_project_root: &source_root,
                packages: policy.packages(),
                published: &phase.published,
                receipt_binding: &binding,
            },
        )?;
        CargoOutputContract {
            required_files: projected.files.clone(),
            ..Default::default()
        }
        .verify_staged(&delivery_source)?;
        for relative in &projected.files {
            let expected = phase
                .published
                .get(relative)
                .context("caller Cargo filename lacks a publication fingerprint")?;
            copy_published_output(
                &delivery_source.join(relative),
                &caller_root.join(relative),
                expected,
            )?;
        }
        File::open(&caller_root)?.sync_all()?;
        File::open(&caller_parent)?.sync_all()?;
        CargoOutputContract {
            required_files: projected.files.clone(),
            ..Default::default()
        }
        .verify_staged(&caller_root)?;
        let limit = super::super::cargo_output_contract::MAX_CARGO_OUTPUT_RECEIPT_BYTES
            .checked_mul(2)
            .context("caller Cargo JSON size limit overflow")?;
        anyhow::ensure!(
            projected.stdout.len() <= limit,
            "projected caller Cargo JSON exceeds its bound"
        );
        let path =
            retain_cargo_bytes(&self.recipe.wrapper_id, "cargo-delivery", &projected.stdout)?;
        let mut files = BTreeMap::new();
        for relative in &projected.files {
            files.insert(
                relative.clone(),
                phase
                    .published
                    .get(relative)
                    .context("caller Cargo output lacks its publication fingerprint")?
                    .clone(),
            );
        }
        let delivery = RetainedCargoDelivery {
            path,
            blake3: blake3::hash(&projected.stdout).to_hex().to_string(),
            bytes: projected.stdout.len() as u64,
            producer_blake3: receipt.blake3.clone(),
            output_root: caller_root,
            files,
        };
        delivery.read(receipt)?;
        let mut next_recipe = self.recipe.clone();
        next_recipe.caller_delivery = Some(delivery);
        // Kept from here on: a failed write can still have reached the journal.
        let _ = unfinished.keep();
        self.writer.set_recovery(next_recipe.storage_value()?)?;
        self.recipe = next_recipe;
        Ok(projected.stdout)
    }

    async fn prepare_caller_delivery(&mut self) -> anyhow::Result<()> {
        if self.recipe.caller_json_policy.is_some()
            && self.recipe.returned == Some(0)
            && !self.recipe.outputs_given_up
        {
            self.caller_cargo_json().await?;
        }
        Ok(())
    }

    pub(crate) fn failed_cargo_stdout(&self) -> anyhow::Result<Vec<u8>> {
        let receipt = self
            .recipe
            .cargo_stdout
            .as_ref()
            .context("complete failed Cargo stdout is unavailable")?;
        anyhow::ensure!(
            receipt.exit_code != 0 && self.recipe.exit_code == Some(receipt.exit_code),
            "failed Cargo stdout requires the exact nonzero completion"
        );
        let stdout = receipt.read()?;
        // Telemetry follows the real workload's terminal output and is not
        // part of Cargo stdout. Keep every preceding byte, including failures.
        let marker = format!("\n{}\n", rch_telemetry::protocol::PIGGYBACK_MARKER);
        let end = if stdout.starts_with(&marker.as_bytes()[1..]) {
            0
        } else {
            stdout
                .windows(marker.len())
                .position(|window| window == marker.as_bytes())
                .map_or(stdout.len(), |index| index + 1)
        };
        Ok(stdout[..end].to_vec())
    }
    pub(crate) fn has_native_output_contract(&self) -> bool {
        self.recipe
            .phases
            .iter()
            .any(|phase| phase.native_outputs.is_some())
    }

    pub(crate) fn has_project_output_contract(&self) -> bool {
        self.has_native_output_contract()
            || self
                .recipe
                .build_system_output_capture
                .as_ref()
                .is_some_and(|capture| capture.resolved && capture.graph_available)
    }

    /// Resolve after successful execution: Ninja may have regenerated its
    /// manifest during the build. Detached recovery repeats only this read-only
    /// query, never a build, and checkpoints the selection before publication.
    pub(crate) async fn collect_build_system_outputs(
        &mut self,
        pipeline: &TransferPipeline,
        worker: &WorkerConfig,
    ) -> anyhow::Result<()> {
        let Some(capture) = self.recipe.build_system_output_capture.as_ref() else {
            return Ok(());
        };
        if capture.resolved || self.recipe.exit_code != Some(0) {
            return Ok(());
        }
        let discovery = BuildSystemOutputDiscovery::for_command(self.recipe.kind, &capture.command)
            .context("persisted build output discovery is invalid")?;
        let remote = self
            .recipe
            .phases
            .iter()
            .find(|phase| phase.name == "project")
            .context("build output discovery has no project phase")?
            .remote
            .clone();
        let query_pipeline = pipeline.clone().with_remote_path_override(remote);
        let listing = query_pipeline
            .discover_build_system_outputs(worker, discovery.query())
            .await?;
        if let Some(listing) = listing.as_deref() {
            // Validate the authoritative inventory before attempting optional
            // scope evidence. Its own errors must still retain unresolved
            // publication authority.
            discovery.resolve(listing)?;
            let scoped: anyhow::Result<Option<Vec<String>>> = async {
                let Some(query) = discovery.selection_query() else {
                    return Ok(None);
                };
                let Some(graph) = query_pipeline
                    .discover_build_system_outputs(worker, query)
                    .await?
                else {
                    return Ok(None);
                };
                let Some(query) = discovery.scope_query(listing, &graph)? else {
                    return Ok(None);
                };
                let Some(scope) = query_pipeline
                    .discover_build_system_outputs(worker, &query)
                    .await?
                else {
                    return Ok(None);
                };
                discovery
                    .resolve_with_scope(listing, &graph, &scope)
                    .map(Some)
            }
            .await;
            match scoped {
                Ok(Some(patterns)) => return self.install_build_system_outputs(Some(patterns)),
                Ok(None) => {}
                Err(error) => {
                    debug!(%error, "Retaining established build outputs after optional Ninja scope probe");
                }
            }
        }
        self.complete_build_system_output_query(&discovery, Ok(listing))
    }

    fn complete_build_system_output_query(
        &mut self,
        discovery: &BuildSystemOutputDiscovery,
        listing: anyhow::Result<Option<Vec<u8>>>,
    ) -> anyhow::Result<()> {
        let listing = listing?;
        let patterns = listing
            .as_deref()
            .map(|listing| discovery.resolve(listing))
            .transpose()?;
        self.install_build_system_outputs(patterns)
    }

    fn install_build_system_outputs(
        &mut self,
        patterns: Option<Vec<String>>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.recipe.execution_started
                && self.recipe.exit_code == Some(0)
                && !self.recipe.sources_released
                && !self.recipe.retired,
            "build output graph requires a completed owned execution"
        );
        let mut next = self.recipe.clone();
        let capture = next
            .build_system_output_capture
            .as_mut()
            .context("build output graph was not requested before execution")?;
        anyhow::ensure!(!capture.resolved, "build output graph is already bound");
        anyhow::ensure!(
            next.phases
                .iter()
                .filter(|phase| phase.result_dir.is_none())
                .all(|phase| !phase.complete
                    && phase.pending.is_none()
                    && phase.published.is_empty()),
            "build output graph cannot change after publication begins"
        );
        capture.resolved = true;
        capture.graph_available = patterns.is_some();
        if let Some(patterns) = patterns {
            let phase = next
                .phases
                .iter_mut()
                .find(|phase| phase.name == "project")
                .context("build output graph has no project phase")?;
            anyhow::ensure!(
                phase.native_outputs.is_none()
                    && phase.cargo_outputs.is_none()
                    && !phase.custom_target,
                "build output graph cannot replace another output contract"
            );
            // Ninja omits some compiler side effects and configure-time
            // headers. Preserve the prior policy while adding only the
            // graph's named files and excluding worker regeneration files.
            phase.patterns = merge_patterns(&phase.patterns, &patterns);
            phase.complete = phase.patterns.is_empty();
            // The graph's paths are relative to the invocation/project root,
            // including explicit target/ names. Cargo's ambient target setting
            // must not move these files into another local directory.
            // Staging paths use phase ordinals. Reports may already have
            // staged bytes or a pending publication from an earlier failed
            // graph query, so retire the unrelated target phase in place.
            for phase in next.phases.iter_mut().filter(|phase| phase.custom_target) {
                phase.patterns.clear();
                phase.complete = true;
            }
        }
        self.persist_next_recipe(next)
    }

    /// Bind the one executable selected by Go's package/output preflight.
    /// An explicit -o is already in the recipe and must agree exactly; an
    /// implicit name may fill only its still-empty project publication phase.
    /// Recovery retains this file contract without querying or rerunning Go.
    pub(crate) fn require_go_outputs(
        &mut self,
        contract: NativeOutputContract,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.recipe.kind == Some(CompilationKind::GoBuild)
                && self.recipe.prepared
                && !self.recipe.execution_started
                && !self.recipe.preparation_cancelled
                && self.recipe.exit_code.is_none()
                && !self.recipe.sources_released
                && !self.recipe.retired
                && self.recipe.go_compilation_only.is_none()
                && !self.recipe.phases.iter().any(|phase| phase.custom_target)
                && contract.required_files.len() == 1,
            "Go output binding requires an unconsumed project-output session"
        );
        let patterns = contract.patterns()?;
        let mut next = self.recipe.clone();
        let phase = next
            .phases
            .iter_mut()
            .find(|phase| phase.name == "project")
            .context("Go output binding has no project publication phase")?;
        anyhow::ensure!(
            phase.cargo_outputs.is_none()
                && !phase.complete
                && phase.pending.is_none()
                && phase.published.is_empty()
                && phase.baseline.is_empty(),
            "Go output binding cannot replace consumed publication state"
        );
        if let Some(existing) = &phase.native_outputs {
            anyhow::ensure!(
                existing == &contract && phase.patterns == patterns,
                "Go discovery differs from its already bound executable output"
            );
            return self.recipe.go_output_phase().map(|_| ());
        }
        anyhow::ensure!(
            phase.patterns.is_empty(),
            "Go output binding cannot replace an existing artifact selection"
        );
        phase.patterns = patterns;
        phase.native_outputs = Some(contract);
        next.go_output_phase()?;
        self.persist_next_recipe(next)
    }

    /// Bind a compiler-observed build which creates no project file. The
    /// initial empty phase is only a placeholder: consume it before execution
    /// and persist the observation, so recovery never guesses or reruns Go.
    pub(crate) fn require_go_compilation_only(
        &mut self,
        compilation: GoCompilationOnly,
    ) -> anyhow::Result<()> {
        compilation.validate()?;
        anyhow::ensure!(
            self.recipe.kind == Some(CompilationKind::GoBuild)
                && self.recipe.prepared
                && !self.recipe.execution_started
                && !self.recipe.preparation_cancelled
                && self.recipe.exit_code.is_none()
                && !self.recipe.sources_released
                && !self.recipe.retired,
            "Go compilation-only binding requires an unconsumed prepared session"
        );
        if let Some(existing) = &self.recipe.go_compilation_only {
            anyhow::ensure!(
                existing == &compilation,
                "Go compilation-only selection changed after admission"
            );
            return self.recipe.validate_go_compilation_only();
        }
        let [phase] = self.recipe.phases.as_slice() else {
            anyhow::bail!("Go compilation-only binding requires one empty project phase");
        };
        anyhow::ensure!(
            phase.name == "project"
                && phase.local == self.recipe.project_root
                && phase.result_dir.is_none()
                && !phase.custom_target
                && !phase.complete
                && phase.patterns.is_empty()
                && phase.native_outputs.is_none()
                && phase.cargo_outputs.is_none()
                && phase.pending.is_none()
                && phase.published.is_empty()
                && phase.baseline.is_empty()
                && phase.publication_journal.is_none()
                && phase.missing_result.is_none(),
            "Go compilation-only binding cannot replace an existing output selection"
        );
        let mut next = self.recipe.clone();
        next.phases.clear();
        next.go_compilation_only = Some(compilation);
        next.validate_go_compilation_only()?;
        self.persist_next_recipe(next)
    }

    pub(crate) fn require_go_coverage(&mut self, capture: GoCoverageCapture) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.recipe.prepared
                && !self.recipe.execution_started
                && !self.recipe.preparation_cancelled
                && self.recipe.exit_code.is_none()
                && !self.recipe.sources_released
                && !self.recipe.retired
                && capture.present().is_none()
                && capture.rejection().is_none()
                && self
                    .recipe
                    .go_coverage_capture
                    .as_ref()
                    .is_none_or(|previous| previous == &capture),
            "Go coverage binding requires an unconsumed output session"
        );
        let mut next = self.recipe.clone();
        next.go_coverage_capture = Some(capture);
        next.validate_go_coverage_contract()?;
        self.persist_next_recipe(next)
    }

    fn accept_go_coverage(&mut self, stderr: &[u8]) -> anyhow::Result<bool> {
        if let Some(reason) = self
            .recipe
            .go_coverage_capture
            .as_ref()
            .and_then(GoCoverageCapture::rejection)
        {
            return Err(GoCoverageEvidenceRejected(anyhow::anyhow!(reason.to_owned())).into());
        }
        let exit = self
            .recipe
            .exit_code
            .context("Go coverage has no confirmed completion")?;
        let mut next = self.recipe.clone();
        let capture = next
            .go_coverage_capture
            .as_mut()
            .context("Go coverage was not admitted")?;
        if let Err(error) = capture.accept(stderr, exit) {
            return self.reject_go_coverage(error);
        }
        let present = capture
            .present()
            .context("Go coverage outcome remains unknown")?;
        next.validate_go_coverage_contract()?;
        self.persist_next_recipe(next)?;
        Ok(present)
    }

    fn reject_go_coverage(&mut self, error: anyhow::Error) -> anyhow::Result<bool> {
        let exit = self
            .recipe
            .exit_code
            .context("Go coverage has no confirmed completion")?;
        let mut next = self.recipe.clone();
        next.go_coverage_capture
            .as_mut()
            .context("Go coverage was not admitted")?
            .reject(exit, &format!("{error:#}"))?;
        next.validate_go_coverage_contract()?;
        self.persist_next_recipe(next)?;
        Err(GoCoverageEvidenceRejected(error).into())
    }

    pub(crate) async fn collect_go_coverage(
        &mut self,
        pipeline: &TransferPipeline,
        worker: &WorkerConfig,
    ) -> anyhow::Result<bool> {
        let Some(capture) = &self.recipe.go_coverage_capture else {
            return Ok(false);
        };
        if let Some(reason) = capture.rejection() {
            self.recipe.validate_go_coverage_contract()?;
            return Err(GoCoverageEvidenceRejected(anyhow::anyhow!(reason.to_owned())).into());
        }
        if let Some(present) = capture.present() {
            self.recipe.validate_go_coverage_contract()?;
            return Ok(present);
        }
        let exit = self
            .recipe
            .exit_code
            .context("Go coverage has no confirmed completion")?;
        let remote = self
            .recipe
            .phases
            .iter()
            .find(|phase| phase.name == "project")
            .context("Go coverage has no executed source root")?
            .remote
            .clone();
        let stderr = match pipeline
            .clone()
            .with_remote_path_override(remote)
            .read_cargo_stderr_evidence(worker, exit)
            .await
        {
            Ok(stderr) => stderr,
            Err(error) if error.is::<crate::transfer::CargoArtifactEvidenceRejected>() => {
                return self.reject_go_coverage(error);
            }
            Err(error) => return Err(error),
        };
        self.accept_go_coverage(&stderr)
    }

    /// Do not undo local edits to these uploaded files, see
    /// [`hash_returning_sources`]. Exact outputs are always delivered, so call
    /// this after the output contracts are known.
    pub(crate) fn keep_edits_to(
        &mut self,
        uploaded: BTreeMap<PathBuf, UploadedFile>,
    ) -> anyhow::Result<()> {
        let mut next = self.recipe.clone();
        let project = next
            .phases
            .iter_mut()
            .find(|phase| phase.name == "project" && phase.native_outputs.is_none());
        match project {
            Some(phase) if !uploaded.is_empty() => {
                phase.uploaded = uploaded;
                self.persist_next_recipe(next)
            }
            _ => Ok(()),
        }
    }

    /// Install compiler-resolved Rust/C/C++ outputs before execution. Replacing
    /// broad fallback globs makes every native output and sidecar mandatory,
    /// even if Cargo target settings are present in the caller's environment.
    pub(crate) fn require_native_outputs(
        &mut self,
        contract: NativeOutputContract,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            matches!(
                self.recipe.kind,
                Some(
                    CompilationKind::Rustc
                        | CompilationKind::Gcc
                        | CompilationKind::Gpp
                        | CompilationKind::Clang
                        | CompilationKind::Clangpp
                )
            ) && self.recipe.prepared
                && !self.recipe.execution_started
                && !self.recipe.preparation_cancelled
                && self.recipe.exit_code.is_none()
                && !self.recipe.sources_released
                && !self.recipe.retired
                && self.recipe.phases.iter().all(|phase| !phase.complete
                    && phase.pending.is_none()
                    && phase.published.is_empty()),
            "native output discovery requires an unconsumed project-output session"
        );
        let patterns = contract.patterns()?;
        let mut next = self.recipe.clone();
        let phase = next
            .phases
            .iter_mut()
            .find(|phase| phase.name == "project")
            .context("native output discovery has no project publication phase")?;
        anyhow::ensure!(
            phase.native_outputs.is_none()
                && phase.cargo_outputs.is_none()
                && !phase.complete
                && phase.pending.is_none()
                && phase.published.is_empty(),
            "native output discovery cannot replace a previously bound output contract"
        );
        phase.patterns = patterns;
        phase.native_outputs = Some(contract);
        // Keep the legacy target fallback until the selected compiler has
        // actually established its native naming convention. A non-Linux
        // target may decline discovery without losing a prepared phase; a
        // resolved native contract instead owns only project-relative files.
        next.phases.retain(|phase| !phase.custom_target);
        self.persist_next_recipe(next)
    }

    fn verify_native_outputs(&self, index: usize) -> anyhow::Result<()> {
        if self.recipe.phases[index].name == "project"
            && let Some(capture) = &self.recipe.go_coverage_capture
        {
            capture.validate(self.recipe.exit_code)?;
            anyhow::ensure!(
                capture.present() == Some(true),
                "Go coverage publication requires this attempt's confirmed fresh report"
            );
        }
        if let Some(contract) = &self.recipe.phases[index].native_outputs {
            contract.verify_staged(&self.stage(index))?;
        }
        Ok(())
    }
    fn verify_cargo_outputs(&self, index: usize) -> anyhow::Result<()> {
        self.recipe.validate_cargo_retrieval_policy()?;
        let phase = &self.recipe.phases[index];
        if self.recipe.cargo_output_capture.is_none() || !phase.output_gate {
            return Ok(());
        }
        phase
            .cargo_outputs
            .as_ref()
            .context("complete Cargo output evidence is required before publication")?
            .verify_staged(&self.stage(index))
    }
    pub(crate) fn completion_pipeline(&self, pipeline: TransferPipeline) -> TransferPipeline {
        pipeline
            .with_recovery_completion(self.recipe.completion.clone(), self.recipe.identity.clone())
    }

    /// The execution channel and the two holder sessions can fail independently.
    /// Only a proved exit and its matching durable receipt permit reattachment
    /// during the original call (bd-0jcjx). No command is available to replay.
    pub(super) async fn confirm_live_execution(
        &mut self,
        pipeline: &TransferPipeline,
        exit: i32,
        own_255: bool,
        sources: &mut Option<RemoteSourceAuthorityLock>,
        pair: &mut Option<RemoteSourceAuthorityLock>,
    ) -> anyhow::Result<()> {
        confirm_source_pair_execution(None, exit, own_255)?;
        let completed = read_completion_with_retry(pipeline, &self.recipe.worker)
            .await?
            .context(
                "SSH exit has no exact durable completion evidence; use jobs recover, never replay",
            )?;
        anyhow::ensure!(
            completed == exit,
            "SSH status disagrees with durable completion"
        );
        anyhow::ensure!(
            pair.is_some() == self.recipe.pair.is_some(),
            "source pair does not match the admitted execution"
        );
        if let Some(holder) = pair.as_mut() {
            let grant = sources
                .as_mut()
                .context("paired execution lost its source grant")?;
            if holder.ensure_held().is_err() || grant.ensure_held().is_err() {
                self.validate_source_pair()?;
                let namespace = self
                    .recipe
                    .source_authority_namespace
                    .context("paired execution has no recorded source namespace")?;
                self.verify_live_reattachment()?;
                // Drop only the transports. Their durable claims keep every
                // other writer out. Recheck both records under the worker's
                // locks, in pair-before-sources order, just as jobs recover does.
                drop(sources.take());
                drop(pair.take());
                let (mut recovered_pair, mut recovered_sources) =
                    self.recover_execution_locks(namespace).await?;
                self.verify_live_reattachment()?;
                recovered_sources.ensure_held()?;
                recovered_pair
                    .as_mut()
                    .context("missing recovered pair")?
                    .ensure_held()?;
                *pair = recovered_pair;
                *sources = Some(recovered_sources);
                tracing::info!(
                    worker = %self.recipe.worker.id,
                    build_id = self.recipe.build_id,
                    "reattached source locks after confirmed execution"
                );
            }
        }
        self.completed(completed)
    }

    fn verify_live_reattachment(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.recipe.exit_code.is_none()
                && self.recipe.returned.is_none()
                && !self.recipe.tree_retired
                && !self.recipe.pair_released
                && !self.recipe.sources_released,
            "source reattachment requires the original unfinished execution"
        );
        self.verify_live_owner()
    }

    fn verify_live_owner(&self) -> anyhow::Result<()> {
        let owner = self
            .writer
            .recovery_ownership
            .as_ref()
            .context("source reattachment requires exclusive journal ownership")?;
        // Keep the heartbeat from advancing the journal between the two
        // observations. Never hold the lease mutex across a worker call.
        let lease = self.writer.lease.lock().unwrap_or_else(|p| p.into_inner());
        let durable = owner.read_fully_modeled(&self.recipe.wrapper_id)?;
        anyhow::ensure!(
            durable == *lease
                && self.recipe.execution_started
                && !self.recipe.preparation_cancelled
                && self.recipe.source_cancellation_settled.is_none()
                && !self.recipe.retired
                && !lease.terminal_acknowledged
                && lease.exit_code.is_none()
                && lease.identity.local_wrapper_id == self.recipe.wrapper_id
                && lease.identity.remote_build_id == Some(self.recipe.build_id)
                && lease.worker_id.as_deref() == Some(self.recipe.worker.id.as_str())
                && lease.recovery == Some(self.recipe.storage_value()?),
            "source reattachment requires the original unfinished execution"
        );
        Ok(())
    }

    async fn recover_execution_locks(
        &self,
        namespace: SourceAuthorityNamespace,
    ) -> anyhow::Result<(Option<RemoteSourceAuthorityLock>, RemoteSourceAuthorityLock)> {
        let worker = &self.recipe.worker;
        let mut pair = if let Some((root, token)) = &self.recipe.pair {
            Some(
                super::super::ssh::recover_clean_overlay_source_pair(
                    worker, root, token, namespace,
                )
                .await?,
            )
        } else {
            None
        };
        let sources = super::super::ssh::recover_remote_source_authority_lock(
            worker,
            &self.recipe.source_roots,
            pair.as_mut(),
            &self.recipe.identity,
            namespace,
        )
        .await?;
        Ok((pair, sources))
    }

    pub(crate) fn completed(&mut self, exit: i32) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.recipe.execution_started,
            "completion requires an admitted execution attempt"
        );
        anyhow::ensure!(
            self.recipe
                .exit_code
                .is_none_or(|observed| observed == exit),
            "remote completion contradicts the recorded command outcome; ownership retained"
        );
        let mut next_recipe = self.recipe.clone();
        next_recipe.exit_code = Some(exit);
        if exit != 0 && next_recipe.go_coverage_capture.is_none() {
            // A failed command returns no project files, and its record stays.
            for phase in &mut next_recipe.phases {
                phase.uploaded.clear();
            }
        }
        self.persist_next_recipe(next_recipe)
    }
    /// Short-lived pre-execution suitability check of every local publication
    /// root and already-declared destination parent. Reuses the output-root
    /// lock, final publication ancestry checks, and exclusive `0600`
    /// ownership/UID probe before crossing `starting_execution`. This does not
    /// inventory broad artifact globs or reserve outputs across the build.
    /// Final publication revalidation remains unchanged.
    pub(crate) async fn verify_publication_suitability(&mut self) -> anyhow::Result<()> {
        #[cfg(unix)]
        let expected_uid = rustix::process::geteuid().as_raw();
        #[cfg(not(unix))]
        let expected_uid = 0;
        self.verify_publication_suitability_with(expected_uid, |_| Ok(()))
            .await
    }

    pub(super) async fn verify_publication_suitability_with<F>(
        &mut self,
        expected_uid: u32,
        observe: F,
    ) -> anyhow::Result<()>
    where
        F: FnMut(&Path) -> anyhow::Result<()> + Send + 'static,
    {
        self.verify_result_destination()?;
        anyhow::ensure!(
            self.recipe.prepared
                && !self.recipe.execution_started
                && !self.recipe.preparation_cancelled
                && !self.recipe.sources_released
                && !self.recipe.pair_released
                && !self.recipe.tree_retired
                && !self.recipe.retired
                && self.recipe.exit_code.is_none()
                && self.recipe.returned.is_none()
                && self.recipe.phases.iter().all(|phase| {
                    !phase.complete
                        && phase.published.is_empty()
                        && phase.pending.is_none()
                        && phase.missing_result.is_none()
                }),
            "pre-execution publication suitability requires an unconsumed prepared session"
        );
        let mut roots = Vec::new();
        for phase in &self.recipe.phases {
            if !roots.contains(&phase.local) {
                roots.push(phase.local.clone());
            }
        }
        let observe = std::sync::Arc::new(std::sync::Mutex::new(observe));
        for root in roots {
            let publication = lock_output_root(&root).await?;
            let observe = std::sync::Arc::clone(&observe);
            publication_runtime::run(self, publication, move |session| {
                publication_runtime::checkpoint()?;
                session.verify_result_destination()?;
                let directories = session.declared_publication_directories(&root)?;
                let mut identities = Vec::with_capacity(directories.len());
                let mut existing_directories = BTreeSet::new();
                for directory in directories {
                    publication_runtime::checkpoint()?;
                    let (identity, existing) =
                        output_root_identity_and_existing_prefix(&directory)?;
                    existing_directories.insert(existing.clone());
                    identities.push((directory, identity, existing));
                }
                // Several declared outputs can share the same parent, or the
                // same existing prefix when their suffixes do not exist yet.
                // Probe that directory once, without creating any suffix.
                #[cfg(unix)]
                let mut probed_directories = Vec::with_capacity(existing_directories.len());
                for existing in existing_directories {
                    publication_runtime::checkpoint()?;
                    #[cfg(unix)]
                    {
                        let directory = File::from(rustix::fs::open(
                            &existing,
                            rustix::fs::OFlags::RDONLY
                                | rustix::fs::OFlags::DIRECTORY
                                | rustix::fs::OFlags::NOFOLLOW
                                | rustix::fs::OFlags::CLOEXEC
                                | rustix::fs::OFlags::NONBLOCK,
                            rustix::fs::Mode::empty(),
                        )?);
                        let metadata = directory.metadata()?;
                        anyhow::ensure!(
                            metadata.is_dir(),
                            "output publication prefix is not a directory: {}",
                            existing.display()
                        );
                        publication_copy::probe_output_directory(
                            &existing,
                            &session.recipe.identity,
                            expected_uid,
                            |temporary| {
                                observe.lock().map_err(|_| {
                                    anyhow::anyhow!("publication suitability observer poisoned")
                                })?(temporary)
                            },
                        )?;
                        // Keep the inode pinned until every sibling probe has
                        // finished; a later probe may replace an earlier path.
                        probed_directories.push((existing, directory, metadata));
                    }
                    #[cfg(not(unix))]
                    let _ = (&existing, expected_uid, &observe);
                }
                // A successful probe is only a momentary suitability check.
                // Recheck the caller's exact paths before admitting execution;
                // final publication will acquire the same root lock again.
                session.declared_publication_directories(&root)?;
                #[cfg(unix)]
                for (path, directory, original) in probed_directories {
                    use std::os::unix::fs::MetadataExt;

                    publication_runtime::checkpoint()?;
                    let held = directory.metadata()?;
                    let named = std::fs::symlink_metadata(&path)?;
                    anyhow::ensure!(
                        held.is_dir()
                            && named.is_dir()
                            && held.dev() == original.dev()
                            && held.ino() == original.ino()
                            && named.dev() == original.dev()
                            && named.ino() == original.ino(),
                        "output publication directory changed during suitability probe: {}",
                        path.display()
                    );
                }
                for (directory, identity, existing) in identities {
                    publication_runtime::checkpoint()?;
                    let (after_identity, after_existing) =
                        output_root_identity_and_existing_prefix(&directory)?;
                    anyhow::ensure!(
                        after_identity == identity && after_existing == existing,
                        "output publication root changed during suitability probe: {}",
                        directory.display()
                    );
                }
                session.verify_result_destination()?;
                Ok(())
            })
            .await?;
        }
        Ok(())
    }

    fn declared_publication_directories(&self, root: &Path) -> anyhow::Result<BTreeSet<PathBuf>> {
        let mut directories = BTreeSet::from([root.to_owned()]);
        for phase in self
            .recipe
            .phases
            .iter()
            .filter(|phase| phase.local == root)
        {
            if let Some(contract) = &phase.native_outputs {
                for relative in &contract.required_files {
                    publication_runtime::checkpoint()?;
                    validate_output_ancestors(root, relative)?;
                    let _ = existing_output_metadata(&root.join(relative))?;
                    let parent = relative
                        .parent()
                        .context("native output has no publication parent")?;
                    directories.insert(root.join(parent));
                }
            }
            if let Some(directory) = &phase.result_dir {
                publication_runtime::checkpoint()?;
                // Validate the declared directory itself as well as its
                // parents. This sentinel is only an ancestry-check input;
                // no artifact or directory with this name is created.
                validate_output_ancestors(root, &directory.join(".rch-publication-suitability"))?;
                directories.insert(root.join(directory));
            }
        }
        Ok(directories)
    }

    pub(crate) fn require_prepared_dependencies(
        &mut self,
        request: &rch_common::prepared_dependencies::PreparedDependencyRequest,
    ) -> anyhow::Result<()> {
        request.validate()?;
        anyhow::ensure!(
            self.recipe.prepared
                && !self.recipe.execution_started
                && !self.recipe.preparation_cancelled
                && !self.recipe.sources_released
                && self.recipe.prepared_dependencies.is_none()
                && request.attempt_id == self.recipe.identity
                && request.source_owner == self.recipe.identity
                && request.build_id == self.recipe.build_id.to_string()
                && self.recipe.source_roots.contains(&request.source_root),
            "dependency preparation requires the current unconsumed source grant"
        );
        let mut next_recipe = self.recipe.clone();
        next_recipe.prepared_dependencies = Some(PreparedDependencyRequirement {
            request_digest: request.digest()?,
            source_content_root: request.source_content_root.clone(),
            command_sha256: request.command_sha256.clone(),
            source_root: request.source_root.clone(),
            project_relative: request.project_relative.clone(),
            preparation_relative: request.preparation_relative.clone(),
            attestation_digest: None,
        });
        self.persist_next_recipe(next_recipe)
    }

    pub(crate) fn accept_prepared_dependencies(
        &mut self,
        request: &rch_common::prepared_dependencies::PreparedDependencyRequest,
        attestation: &rch_common::prepared_dependencies::PreparedDependencyAttestation,
    ) -> anyhow::Result<()> {
        attestation.validate_for(request)?;
        let required = self
            .recipe
            .prepared_dependencies
            .as_ref()
            .context("dependency attestation has no persisted requirement")?;
        anyhow::ensure!(
            !self.recipe.execution_started
                && !self.recipe.preparation_cancelled
                && !self.recipe.sources_released
                && required.attestation_digest.is_none()
                && required.request_digest == request.digest()?,
            "dependency attestation does not match the pending preparation"
        );
        let mut next_recipe = self.recipe.clone();
        next_recipe
            .prepared_dependencies
            .as_mut()
            .context("dependency requirement disappeared")?
            .attestation_digest = Some(attestation.digest()?);
        self.persist_next_recipe(next_recipe)
    }

    pub(crate) fn starting_execution(&mut self) -> anyhow::Result<()> {
        self.verify_result_destination()?;
        self.recipe.validate_fresh_job_results_contract()?;
        anyhow::ensure!(
            self.recipe.prepared
                && !self.recipe.execution_started
                && !self.recipe.preparation_cancelled
                && !self.recipe.sources_released
                && self
                    .recipe
                    .fresh_job_results
                    .as_ref()
                    .is_none_or(|preparation| preparation.receipt.is_some())
                && self
                    .recipe
                    .prepared_dependencies
                    .as_ref()
                    .is_none_or(|required| { required.attestation_digest.is_some() }),
            "execution requires an unconsumed prepared source grant"
        );
        self.recipe.validate_go_compilation_only()?;
        if self.recipe.kind == Some(CompilationKind::GoBuild)
            && self.recipe.go_compilation_only.is_none()
        {
            self.recipe.go_output_phase()?;
        }
        self.recipe.validate_go_coverage_contract()?;
        let mut next_recipe = self.recipe.clone();
        next_recipe.execution_started = true;
        self.persist_next_recipe(next_recipe)
    }
    fn stage(&self, index: usize) -> PathBuf {
        self.recipe
            .staging_ownership
            .as_ref()
            .map(|ownership| ownership.base.clone())
            .or_else(|| self.recipe.transfer.retrieval_staging_dir.clone())
            .unwrap_or_else(|| default_job_lease_directory().join("retrieval"))
            .join(&self.recipe.identity)
            .join(index.to_string())
    }

    /// Ownership evidence demands a base nobody else can write. `DirBuilder`
    /// applies its private mode only to a directory it creates, so the default
    /// base keeps whatever mode an older client's umask gave it, and staging
    /// runs after the remote build: refusing it there fails a finished job.
    /// That directory belongs to rch, so clear those bits here. An operator
    /// may point `retrieval_staging_dir` at a shared directory, whose mode is
    /// not ours to change: refuse it before creating anything beneath it.
    #[cfg(unix)]
    fn ensure_private_staging_base(&self, base: &File, path: &Path) -> anyhow::Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let metadata = base.metadata()?;
        if metadata.mode() & 0o022 == 0 {
            return Ok(());
        }
        anyhow::ensure!(
            self.recipe.transfer.retrieval_staging_dir.is_none()
                && metadata.uid() == rustix::process::geteuid().as_raw(),
            "retrieval staging base must be owned by this user and not writable by group or others: {}",
            path.display()
        );
        base.set_permissions(std::fs::Permissions::from_mode(metadata.mode() & 0o7755))?;
        Ok(())
    }

    /// Acquire reclamation evidence only for a directory that this call just
    /// created. An existing legacy tree remains usable, but is never promoted
    /// into deletion authority from its current path, contents or permissions.
    fn prepare_staging(&mut self, index: usize) -> anyhow::Result<()> {
        let stage = self.stage(index);
        // First, for its error: that one also says how the job can end.
        self.verify_result_destination()?;
        if let Some(destination) = &self.recipe.result_destination {
            destination.verify_separate_from(&stage)?;
        }
        anyhow::ensure!(
            stage.is_absolute() && !self.recipe.staging_released && !self.recipe.retired,
            "retrieval staging requires an absolute, unreleased live stage"
        );
        let mut identity = Path::new(&self.recipe.identity).components();
        anyhow::ensure!(
            matches!(identity.next(), Some(std::path::Component::Normal(_)))
                && identity.next().is_none(),
            "retrieval staging requires one exact identity directory"
        );
        #[cfg(unix)]
        {
            use rustix::fs::Mode;
            use std::os::unix::fs::DirBuilderExt;
            let held = if let Some(evidence) = &self.recipe.staging_ownership {
                Some(HeldRetrievalStage::open(&self.recipe, evidence)?)
            } else {
                let base_path = stage
                    .parent()
                    .and_then(Path::parent)
                    .context("retrieval stage has no base directory")?;
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(base_path)?;
                let base = File::from(rustix::fs::open(
                    base_path,
                    HeldRetrievalStage::directory_flags(),
                    Mode::empty(),
                )?);
                self.ensure_private_staging_base(&base, base_path)?;
                match rustix::fs::mkdirat(
                    &base,
                    self.recipe.identity.as_str(),
                    Mode::RUSR | Mode::WUSR | Mode::XUSR,
                ) {
                    Ok(()) => {
                        let directory = File::from(rustix::fs::openat(
                            &base,
                            self.recipe.identity.as_str(),
                            HeldRetrievalStage::directory_flags(),
                            Mode::empty(),
                        )?);
                        let held = HeldRetrievalStage::record_created(
                            base,
                            directory,
                            base_path,
                            &self.recipe,
                        )?;
                        let mut next = self.recipe.clone();
                        next.staging_ownership = Some(held.evidence.clone());
                        self.persist_next_recipe(next)?;
                        held.verify_empty()?;
                        Some(held)
                    }
                    Err(rustix::io::Errno::EXIST) => None,
                    Err(error) => return Err(error).context("create owned retrieval stage"),
                }
            };
            if let Some(held) = held {
                held.verify()?;
                let phase = index.to_string();
                match rustix::fs::mkdirat(
                    &held.stage,
                    phase.as_str(),
                    Mode::RUSR | Mode::WUSR | Mode::XUSR,
                ) {
                    Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                    Err(error) => return Err(error).context("create owned retrieval phase"),
                }
                let _phase = rustix::fs::openat(
                    &held.stage,
                    phase.as_str(),
                    HeldRetrievalStage::directory_flags(),
                    Mode::empty(),
                )?;
                held.stage.sync_all()?;
                return held.verify();
            }
        }
        std::fs::create_dir_all(stage)?;
        Ok(())
    }

    /// Apply operator recovery settings under the exclusive journal claim.
    /// Only extend the transfer budget; all output and source authority stays
    /// bound to the original recipe. Never move or delete an old staging tree.
    fn apply_retrieval_config(&mut self, current: &TransferConfig) -> anyhow::Result<()> {
        let mut next = self.recipe.clone();
        if let Some(timeout) = current.max_transfer_time_ms.filter(|value| *value > 0) {
            anyhow::ensure!(
                timeout <= 86_400_000,
                "recovery transfer timeout must not exceed 24 hours"
            );
            // Zero, like None, means adaptive timing in TransferPipeline.
            // Do not turn that sentinel into a hard ceiling or compare an
            // extension against zero instead of the persisted retry floor.
            let explicit = next
                .transfer
                .max_transfer_time_ms
                .filter(|value| *value > 0);
            let floor = explicit.unwrap_or(next.transfer.retry.total_timeout_ms);
            if timeout > floor {
                if explicit.is_some() {
                    next.transfer.max_transfer_time_ms = Some(timeout);
                } else {
                    // Preserve size-derived budgets: an extension of the
                    // base must not introduce a smaller hard ceiling for a
                    // large retained output set.
                    next.transfer.retry.total_timeout_ms = timeout;
                }
            }
        }
        if let Some(root) = &current.retrieval_staging_dir {
            anyhow::ensure!(
                root.is_absolute(),
                "transfer.retrieval_staging_dir must be absolute"
            );
            if next.transfer.retrieval_staging_dir.as_ref() != Some(root) {
                let graph_disables_target = next
                    .build_system_output_capture
                    .as_ref()
                    .is_some_and(|capture| capture.resolved && capture.graph_available);
                anyhow::ensure!(
                    !next.sources_released
                        && next.returned.is_none()
                        && next.phases.iter().all(|phase| (!phase.complete
                            || (graph_disables_target
                                && phase.custom_target
                                && phase.patterns.is_empty()))
                            && phase.published.is_empty()
                            && phase.pending.is_none()),
                    "configuration alone cannot change retrieval staging after publication began. \
                     The retained staging and ownership are unchanged. Keep the recorded location or see \
                     `rch jobs recover --help` for wrapper-specific relocation."
                );
                next.transfer.retrieval_staging_dir = Some(root.clone());
                if next
                    .staging_ownership
                    .as_ref()
                    .is_some_and(|owned| &owned.base != root)
                {
                    next.staging_ownership = None;
                    next.staging_released = false;
                }
            }
        }
        next.transfer.retrieval_min_free_bytes = next
            .transfer
            .retrieval_min_free_bytes
            .max(current.retrieval_min_free_bytes);
        self.persist_next_recipe(next)
    }

    /// The complete command that ends this job without its outputs.
    pub(crate) fn without_outputs_command(&self) -> String {
        self.recipe.without_outputs_command()
    }

    pub(crate) fn staging_pipeline(
        &mut self,
        name: &str,
        pipeline: &TransferPipeline,
    ) -> anyhow::Result<TransferPipeline> {
        let index = self
            .recipe
            .phases
            .iter()
            .position(|phase| phase.name == name)
            .context("missing retrieval phase")?;
        self.prepare_staging(index)?;
        let stage = self.stage(index);
        Ok(pipeline
            .clone()
            .with_retrieval_reference_root(self.recipe.phases[index].local.clone())
            .with_local_root(stage))
    }
    pub(crate) async fn publish(&mut self, name: &str) -> anyhow::Result<()> {
        self.publish_with_observer(name, |_, _| Ok(())).await
    }

    async fn publish_with_observer(
        &mut self,
        name: &str,
        observe: impl FnMut(PublicationPoint, &Path) -> anyhow::Result<()> + Send + 'static,
    ) -> anyhow::Result<()> {
        let index = self
            .recipe
            .phases
            .iter()
            .position(|phase| phase.name == name)
            .context("missing retrieval phase")?;
        anyhow::ensure!(
            self.recipe.phases[index].missing_result.is_none(),
            "a missing required result cannot be published as complete"
        );
        if self.recipe.phases[index].complete {
            return Ok(());
        }
        // A legacy recipe may have opted in before the client rejected this
        // setting. Changing today's config cannot verify that attempt.
        crate::config::validate_artifact_verification(&self.recipe.transfer).context(
            "cannot publish this attempt with transfer.verify_artifacts enabled. \
             Start a new job with the setting disabled",
        )?;
        self.verify_result_destination()?;
        // Keep the asynchronous, cancellable lock wait. The worker owns the
        // acquired descriptor until it stops, including on future cancellation.
        let publication = lock_output_root(&self.recipe.phases[index].local).await?;
        publication_runtime::run(self, publication, move |session| {
            session.publish_blocking(index, observe)
        })
        .await
    }

    fn publish_blocking(
        &mut self,
        index: usize,
        mut observe: impl FnMut(PublicationPoint, &Path) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        publication_runtime::checkpoint()?;
        // The worker's mandatory replay can discover a durable terminal seal
        // absent from the caller's cached lease. Its staging may already have
        // been retired; historical delivery needs no second publication.
        if self.recipe.phases[index].complete {
            return Ok(());
        }
        self.verify_result_destination()?;
        anyhow::ensure!(
            self.recipe.phases[index].result_dir.is_some()
                || self
                    .recipe
                    .build_system_output_capture
                    .as_ref()
                    .is_none_or(|capture| capture.resolved),
            "build outputs cannot publish before their final graph is discovered"
        );
        // Validate the entire required set before the first journal/output
        // mutation. One executable or support library cannot satisfy another
        // selected Cargo target, and existing destination files are no proof.
        self.verify_cargo_outputs(index)?;
        publication_runtime::checkpoint()?;
        self.verify_native_outputs(index)?;
        publication_runtime::checkpoint()?;
        let stage = self.stage(index);
        #[cfg(unix)]
        let mut files = publication_copy::staged_regular_files(&stage)?;
        #[cfg(not(unix))]
        let mut files = regular_files(&stage)?;
        let phase = &self.recipe.phases[index];
        if let Some((relative, _)) = &phase.pending {
            // Check before the completed shortcut, policy fingerprint or
            // pending rename can observe a redirected descendant as ours.
            validate_output_ancestors(&phase.local, relative)?;
        }
        if let Some(directory) = &phase.result_dir {
            anyhow::ensure!(
                phase.pending.as_ref().is_none_or(|(relative, _)| {
                    !crate::transfer::is_internal_transfer_data(relative)
                }),
                "internal source archive has a pending publication; retained evidence requires inspection"
            );
            files.retain(|relative| !crate::transfer::is_internal_transfer_data(relative));
            for relative in &files {
                validate_result_member(directory, relative)?;
            }
        } else {
            // A resumed transfer can retain files selected by an older
            // collector. Ownership fingerprints alone do not authorize a
            // source file as an artifact, so only staged files the artifact
            // policy admits are ever published. The rest (retained Cargo
            // metadata such as `.rustc_info.json`) stay private to the stage:
            // refusing the whole publication instead left the job forever
            // unrecoverable and its worker-side source claim stranded.
            let policy = TransferPipeline::new(
                phase.local.clone(),
                "recovery-publication".into(),
                self.recipe.identity.clone(),
                self.recipe.transfer.clone(),
            );
            let (admitted, outside) =
                policy.partition_staged_artifact_paths(&files, &phase.patterns)?;
            if let Some(contract) = &phase.cargo_outputs {
                // Complete staging cannot prove delivery if current filters
                // remove a required file or any part of a required bundle.
                // Refuse before changing the publication journal or outputs.
                contract.validate_publication_selection(&outside)?;
            }
            for path in &outside {
                publication_runtime::checkpoint()?;
                // Warn: a skip means collector and recipe disagree about the
                // policy (as in bd-3kskq); keep that skew visible.
                warn!(
                    "recovery skips staged file outside the artifact policy: {}",
                    path.display()
                );
            }
            files = admitted;
            if let Some((relative, hash)) = &phase.pending {
                // A journaled write already began renaming this path into
                // place. It must be in policy to be finished; never skip it.
                let completed = !phase.baseline.contains_key(relative)
                    && fingerprint(&phase.local.join(relative))?.as_ref() == Some(hash);
                if !completed {
                    policy.validate_staged_artifact_paths(
                        std::slice::from_ref(relative),
                        &phase.patterns,
                    )?;
                }
            }
        }
        publication_runtime::checkpoint()?;
        if phase.publication_journal.is_none() {
            // Refuse an unsafe selected destination before migrating legacy
            // evidence or changing the lease. The locked baseline below is
            // still refreshed after the original pending rename is settled.
            for relative in &files {
                if !phase.published.contains_key(relative) {
                    validate_output_ancestors(&phase.local, relative)?;
                    fingerprint(&phase.local.join(relative))?;
                    publication_runtime::checkpoint()?;
                }
            }
        }
        self.ensure_publication_journal(index)?;
        if self.recipe.phases[index].complete {
            return Ok(());
        }
        if let Some((relative, hash)) = self.recipe.phases[index].pending.clone() {
            self.verify_result_destination()?;
            // Journal replay can discover an intent whose append completed
            // just before a previous publisher failed. Validate that hydrated
            // intent at the same boundary as an inline legacy checkpoint.
            let phase = &self.recipe.phases[index];
            validate_output_ancestors(&phase.local, &relative)?;
            if let Some(directory) = &phase.result_dir {
                validate_result_member(directory, &relative)?;
            } else if phase.baseline.contains_key(&relative)
                || fingerprint(&phase.local.join(&relative))?.as_ref() != Some(&hash)
            {
                TransferPipeline::new(
                    phase.local.clone(),
                    "recovery-publication".into(),
                    self.recipe.identity.clone(),
                    self.recipe.transfer.clone(),
                )
                .validate_staged_artifact_paths(std::slice::from_ref(&relative), &phase.patterns)?;
            }
            let destination = self.recipe.phases[index].local.join(&relative);
            let parent = destination
                .parent()
                .context("pending output missing parent")?;
            let temporary = parent.join(format!(".rch-return-{}", self.recipe.identity));
            let current = fingerprint(&destination)?;
            let copy_waits = existing_output_metadata(&temporary)?.is_some();
            let phase = &self.recipe.phases[index];
            let prior = phase.baseline.get(&relative);
            // An uploaded file with the right bytes was left in place, without
            // a copy. A later change to it is somebody's own.
            let left_in_place = !copy_waits
                && current.is_some()
                && prior == Some(&hash)
                && phase.cargo_outputs.is_none()
                && phase.uploaded.contains_key(&relative);
            // Put a waiting copy there even if the same bytes are here already:
            // it would be in the way of the next file in this folder.
            if copy_waits || (current.as_ref() != Some(&hash) && !left_in_place) {
                anyhow::ensure!(
                    current.as_ref() == prior || current.as_ref() == Some(&hash),
                    "interrupted output publication cannot prove ownership at {}; refusing overwrite",
                    destination.display()
                );
                let prepared = PreparedOutput::existing(File::open(parent)?, &temporary, &hash)?;
                self.verify_result_destination()?;
                validate_output_ancestors(&self.recipe.phases[index].local, &relative)?;
                prepared.publish(&destination)?;
            }
            self.verify_result_destination()?;
            self.persist_published_output(index, relative, hash)?;
        }
        // Observe the predecessors of this admitted staged set while holding
        // publication ownership. Legacy preparation-wide hashes are pruned
        // in the same transaction. A journaled pending rename was reconciled
        // against its ORIGINAL predecessor above, never a refreshed baseline.
        self.persist_publication_baseline(index, &files)?;
        let mut kept = Vec::new();
        for relative in files {
            publication_runtime::checkpoint()?;
            self.verify_result_destination()?;
            let phase = &self.recipe.phases[index];
            if phase.published.contains_key(&relative) {
                continue;
            }
            let destination = phase.local.join(&relative);
            observe(PublicationPoint::BeforeFile, &destination)?;
            publication_runtime::checkpoint()?;
            self.verify_result_destination()?;
            validate_output_ancestors(&phase.local, &relative)?;
            let source = stage.join(&relative);
            let hash = fingerprint(&source)?.context("staged output disappeared")?;
            let current = fingerprint(&destination)?;
            // A captured Cargo output must be published to count as delivered.
            if phase.cargo_outputs.is_none()
                && let Some(uploaded) = phase.uploaded.get(&relative)
            {
                if has_newer_changes(&destination, current.as_deref(), &source, &hash, uploaded)? {
                    kept.push(relative);
                    continue;
                }
                // The right bytes are here already. A shell may still write
                // to this file, and a rename would cut it off.
                if current.as_ref() == Some(&hash) && renew_in_place(&destination, &source) {
                    self.persist_pending_output(index, Some((relative.clone(), hash.clone())))?;
                    observe(PublicationPoint::PendingDurable, &destination)?;
                    self.persist_published_output(index, relative, hash)?;
                    continue;
                }
            }
            anyhow::ensure!(
                current.as_ref() == phase.baseline.get(&relative),
                "output ownership changed at {}; refusing to overwrite",
                destination.display()
            );
            let parent = destination.parent().context("output missing parent")?;
            let temporary = parent.join(format!(".rch-return-{}", self.recipe.identity));
            let prepared = prepare_output_temporary(&source, &temporary, &hash)?;
            prepared.directory.sync_all()?;
            self.verify_result_destination()?;
            self.persist_pending_output(index, Some((relative.clone(), hash.clone())))?;
            observe(PublicationPoint::PendingDurable, &destination)?;
            publication_runtime::checkpoint()?;
            self.verify_result_destination()?;
            validate_output_ancestors(&self.recipe.phases[index].local, &relative)?;
            anyhow::ensure!(
                fingerprint(&destination)?.as_ref()
                    == self.recipe.phases[index].baseline.get(&relative),
                "output changed while publishing {}",
                destination.display()
            );
            prepared.publish(&destination)?;
            observe(PublicationPoint::Renamed, &destination)?;
            publication_runtime::checkpoint()?;
            self.verify_result_destination()?;
            self.persist_published_output(index, relative, hash)?;
            observe(PublicationPoint::PublishedDurable, &destination)?;
        }
        if let Some(first) = kept.first() {
            warn!(
                "kept {} local file(s) with changes that this build did not have (such as {})",
                kept.len(),
                first.display()
            );
        }
        publication_runtime::checkpoint()?;
        self.verify_result_destination()?;
        self.seal_publication(index)?;
        let mut next_recipe = self.recipe.clone();
        next_recipe.phases[index].complete = true;
        // Finished job records are kept, and nothing reads this list again.
        next_recipe.phases[index].uploaded.clear();
        self.persist_next_recipe(next_recipe)?;
        // First caller-JSON delivery still needs this invocation's original
        // bytes if another build replaces the shared outputs. Ordinary jobs
        // release these duplicates at their existing retirement boundary.
        // Retained-source intent also protects out-of-policy staging inputs.
        let caller_delivery_pending = self.recipe.caller_json_policy.is_some()
            && self.recipe.caller_delivery.is_none()
            && self.recipe.phases[index].output_gate;
        if !self.retain_source_lifecycle_evidence()
            && !caller_delivery_pending
            && publication_runtime::checkpoint().is_ok()
        {
            let _ = std::fs::remove_dir_all(&stage);
        }
        Ok(())
    }

    /// The initial delivery observation is optional. Losing it to a full or
    /// read-only state directory must not erase a confirmed command exit.
    /// Re-read the held lease: a failed save may have passed rename, and the
    /// publication journal may already be ahead of the last lease checkpoint.
    pub(super) fn can_report_pending_job(&self, payload: i32, error: &anyhow::Error) -> bool {
        use std::io::ErrorKind;

        if !matches!(
            error.downcast_ref::<std::io::Error>().map(|e| e.kind()),
            Some(
                ErrorKind::PermissionDenied
                    | ErrorKind::ReadOnlyFilesystem
                    | ErrorKind::StorageFull
                    | ErrorKind::QuotaExceeded
            )
        ) || !self.writer.pending_delivery(payload)
        {
            return false;
        }
        let Some(owner) = self.writer.recovery_ownership.as_ref() else {
            return false;
        };
        let lease = self.writer.lease.lock().unwrap_or_else(|p| p.into_inner());
        let recipe = &self.recipe;
        lease.identity.remote_build_id == Some(recipe.build_id)
            && lease.worker_id.as_deref() == Some(recipe.worker.id.as_str())
            && lease.exit_code.is_none()
            && lease.recovery.as_ref().is_some_and(|saved| {
                saved["identity"] == recipe.identity && saved.get("initial_job_delivery").is_none()
            })
            && owner
                .read_fully_modeled(&recipe.wrapper_id)
                .is_ok_and(|durable| durable == *lease)
    }

    /// Record the live job's decision, after the supervisor and prelaunch
    /// refusal paths have returned. An exit of 102 alone cannot identify it.
    /// Recovery updates the publication checkpoints and returned code, never
    /// this first observation. A pending transfer still owns its source.
    pub(super) fn record_job_delivery(
        &mut self,
        payload: i32,
        collection_failed: bool,
        terminal: bool,
    ) -> anyhow::Result<()> {
        let recipe = &self.recipe;
        anyhow::ensure!(
            recipe.kind == Some(CompilationKind::Job)
                && recipe.prepared
                && recipe.execution_started
                && !recipe.preparation_cancelled
                && recipe.exit_code == Some(payload)
                && recipe.initial_job_delivery.is_none()
                && recipe.returned.is_none()
                && !recipe.retired
                && (terminal || collection_failed),
            "job delivery requires the original completed payload"
        );
        let initial = serde_json::to_value(InitialJobDelivery {
            version: 1,
            attempt_id: &recipe.identity,
            payload_exit_code: payload,
            result_count: recipe.phases.len(),
            collection_failed,
            terminal,
        })?;
        if terminal {
            let exit = if collection_failed {
                EXIT_ARTIFACT_TRANSFER_FAILED
            } else {
                payload
            };
            self.persist_returned(exit, Some(initial), None)
        } else {
            let mut next = recipe.clone();
            next.initial_job_delivery = Some(initial);
            self.persist_next_recipe(next)
        }
    }

    pub(crate) fn returned(&mut self, exit: i32) -> anyhow::Result<()> {
        self.persist_returned(exit, None, None)
    }

    fn abandon_lost_results(&mut self, observed: LostDestination) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.recipe.exit_code.is_some()
                && self.recipe.lost_result_destination() == Some(observed),
            "job completion or destination loss is no longer confirmed; delivery retained"
        );
        self.persist_returned(EXIT_ARTIFACT_TRANSFER_FAILED, None, Some(observed))
    }

    fn persist_returned(
        &mut self,
        exit: i32,
        initial: Option<serde_json::Value>,
        abandoned: Option<LostDestination>,
    ) -> anyhow::Result<()> {
        self.recipe.validate_go_delivery(Some(exit))?;
        anyhow::ensure!(
            self.recipe
                .go_coverage_capture
                .as_ref()
                .is_none_or(|capture| capture.rejection().is_none())
                || exit == EXIT_ARTIFACT_TRANSFER_FAILED,
            "rejected Go coverage evidence must remain a delivery failure"
        );
        anyhow::ensure!(
            exit == EXIT_ARTIFACT_TRANSFER_FAILED
                || self
                    .recipe
                    .go_coverage_capture
                    .as_ref()
                    .is_none_or(|capture| {
                        capture.present() != Some(true)
                            || self
                                .recipe
                                .phases
                                .iter()
                                .filter(|phase| phase.name == "project")
                                .all(|phase| phase.complete)
                    }),
            "Go test failure cannot acknowledge an undelivered coverage report"
        );
        anyhow::ensure!(
            exit != 0
                || self
                    .recipe
                    .build_system_output_capture
                    .as_ref()
                    .is_none_or(|capture| {
                        capture.resolved
                            && (!capture.graph_available
                                || self
                                    .recipe
                                    .phases
                                    .iter()
                                    .filter(|phase| phase.name == "project")
                                    .all(|phase| phase.complete))
                    }),
            "build-system execution cannot succeed before discovered outputs are published"
        );
        anyhow::ensure!(
            exit != 0
                || self
                    .recipe
                    .phases
                    .iter()
                    .all(|phase| { phase.native_outputs.is_none() || phase.complete }),
            "native compilation cannot succeed before every required output is published"
        );
        anyhow::ensure!(
            !result_recovery::has_missing_results(&self.recipe)
                || exit == EXIT_ARTIFACT_TRANSFER_FAILED,
            "missing required outputs must remain a delivery failure"
        );
        anyhow::ensure!(
            exit != 0
                || self.recipe.cargo_output_capture.is_none()
                || self.recipe.phases.iter().all(|phase| {
                    !phase.output_gate || (phase.cargo_outputs.is_some() && phase.complete)
                }),
            "captured Cargo build cannot succeed before all required outputs are published"
        );
        let mut next_recipe = self.recipe.clone();
        next_recipe.returned = Some(exit);
        if let Some(reason) = abandoned {
            next_recipe.abandoned_result_destination_v1 = Some(reason);
        }
        if initial.is_some() {
            next_recipe.initial_job_delivery = initial;
        }
        self.persist_next_recipe(next_recipe)
    }
    pub(crate) fn tree_retired(&mut self) -> anyhow::Result<()> {
        self.persist_tree_retirement(self.recipe.retained_materialized)
    }
    fn persist_tree_retirement(&mut self, materialized: Option<bool>) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.recipe.retained_root.is_none() || materialized.is_some(),
            "retained source retirement has no durable filesystem acknowledgment"
        );
        anyhow::ensure!(
            materialized != Some(false)
                || (!self.recipe.execution_started && self.recipe.preparation_cancelled),
            "an executed source pair cannot retire as unmaterialized preparation"
        );
        anyhow::ensure!(
            materialized.is_none() || self.recipe.retained_root.is_some(),
            "retained source acknowledgment has no original destination"
        );
        let mut next_recipe = self.recipe.clone();
        next_recipe.retained_materialized = materialized;
        next_recipe.tree_retired = true;
        self.persist_next_recipe(next_recipe)
    }
    /// The caller holds the complete active or drained cleanup grant. A lost
    /// acknowledgment leaves the recipe pending; the identity-bound rename
    /// protocol verifies the exact retained sibling on the next attempt.
    pub(crate) async fn retire_source_tree(
        &mut self,
        pipeline: &TransferPipeline,
    ) -> anyhow::Result<()> {
        if self.recipe.tree_retired {
            return Ok(());
        }
        let mut materialized = None;
        if let Some(root) = self.recipe.retire_root.as_deref() {
            if let Some(retained) = self.recipe.retained_root.as_deref() {
                materialized = Some(
                    pipeline
                        .retain_remote_tree(
                            &self.recipe.worker,
                            root,
                            retained,
                            &self.recipe.identity,
                            !self.recipe.execution_started && self.recipe.preparation_cancelled,
                        )
                        .await?,
                );
            } else {
                pipeline.reap_remote_tree(&self.recipe.worker, root).await?;
            }
        }
        self.persist_tree_retirement(materialized)
    }
    pub(crate) fn pair_released(&mut self) -> anyhow::Result<()> {
        let mut next_recipe = self.recipe.clone();
        next_recipe.pair_released = true;
        self.persist_next_recipe(next_recipe)
    }
    pub(crate) fn sources_released(&mut self) -> anyhow::Result<()> {
        let mut next_recipe = self.recipe.clone();
        next_recipe.sources_released = true;
        self.persist_next_recipe(next_recipe)
    }

    async fn bind_source_namespace(&mut self) -> anyhow::Result<SourceAuthorityNamespace> {
        self.bind_source_namespace_with(async |worker, roots, identity| {
            super::super::ssh::locate_remote_source_authority_namespace(worker, roots, identity)
                .await
        })
        .await
    }

    async fn bind_source_namespace_with(
        &mut self,
        mut locate: impl AsyncFnMut(
            &WorkerConfig,
            &[String],
            &str,
        ) -> anyhow::Result<SourceAuthorityNamespace>,
    ) -> anyhow::Result<SourceAuthorityNamespace> {
        if let Some(namespace) = self.recipe.source_authority_namespace {
            return Ok(namespace);
        }
        anyhow::ensure!(
            !self.recipe.source_roots.is_empty(),
            "legacy source namespace has no complete source intent; refusing to guess from pair metadata"
        );
        let before = self.writer.snapshot();
        anyhow::ensure!(
            serde_json::to_value(load_recipe(&self.writer)?)?
                == serde_json::to_value(&self.recipe)?,
            "source recovery recipe changed before namespace discovery"
        );
        if let Some(owner) = &self.writer.recovery_ownership {
            owner.verify()?;
        }
        let namespace = locate(
            &self.recipe.worker,
            &self.recipe.source_roots,
            &self.recipe.identity,
        )
        .await?;
        let mut latest = self.writer.snapshot();
        latest.heartbeat_unix_ms = before.heartbeat_unix_ms;
        latest.phase.clone_from(&before.phase);
        anyhow::ensure!(
            latest == before,
            "journal changed during source namespace discovery"
        );
        if let Some(owner) = &self.writer.recovery_ownership {
            owner.verify()?;
        }
        // Add only the discovered binding. Preserve unknown legacy custody
        // fields and original path spellings rather than reserializing them.
        let mut recovery = before
            .recovery
            .context("source recovery recipe disappeared")?;
        recovery
            .as_object_mut()
            .context("source recovery recipe is not an object")?
            .insert(
                "source_authority_namespace".into(),
                serde_json::to_value(namespace)?,
            );
        self.writer.set_recovery(recovery)?;
        self.recipe.source_authority_namespace = Some(namespace);
        Ok(namespace)
    }

    async fn reconcile_source_cancellation(&mut self) -> anyhow::Result<()> {
        if self.recipe.source_cancellation_settled == Some(true)
            || (!self.recipe.preparation_cancelled
                && self.recipe.source_cancellation_settled.is_none())
        {
            return Ok(());
        }
        anyhow::ensure!(
            self.recipe.returned.is_some_and(|exit| exit != 0)
                && self.recipe.source_resources_retired(),
            "source cancellation settlement requires durable failed delivery and complete resource retirement"
        );
        let namespace = if self.recipe.source_roots.is_empty() {
            SourceAuthorityNamespace::Current // No worker operation is performed.
        } else {
            self.bind_source_namespace().await?
        };
        self.reconcile_source_cancellation_with(async |worker, roots, identity| {
            super::super::ssh::settle_remote_source_cancellation(worker, roots, identity, namespace)
                .await
        })
        .await
    }

    /// Older executed cancellations could finish without recording either
    /// preparation_cancelled or the newer settlement obligation. Explicit
    /// recovery may discover that obligation from exact worker evidence only
    /// after the original journal proves complete retirement. This includes
    /// the crash frontier before daemon acknowledgement: an acknowledgement
    /// is not worker retirement evidence and must not hide this obligation.
    /// This path never grants source access or reopens a source/pair tree.
    async fn discover_terminal_source_cancellation(&mut self) -> anyhow::Result<()> {
        self.discover_terminal_source_cancellation_with(
            async |worker, roots, identity, recorded_namespace| {
                let namespace = match recorded_namespace {
                    Some(namespace) => namespace,
                    None => {
                        let Some(namespace) =
                            super::super::ssh::discover_remote_source_authority_namespace(
                                worker, roots, identity,
                            )
                            .await?
                        else {
                            return Ok(None);
                        };
                        namespace
                    }
                };
                if super::super::ssh::remote_source_intent_has_cancellation(
                    worker, roots, identity, namespace,
                )
                .await?
                {
                    Ok(Some(namespace))
                } else {
                    Ok(None)
                }
            },
        )
        .await?;
        Ok(())
    }

    async fn discover_terminal_source_cancellation_with(
        &mut self,
        mut observe: impl AsyncFnMut(
            &WorkerConfig,
            &[String],
            &str,
            Option<SourceAuthorityNamespace>,
        ) -> anyhow::Result<Option<SourceAuthorityNamespace>>,
    ) -> anyhow::Result<bool> {
        if self.recipe.preparation_cancelled
            || self.recipe.source_cancellation_settled.is_some()
            || self.recipe.source_roots.is_empty()
            || self.recipe.returned == Some(0)
        {
            return Ok(false);
        }
        let ownership = self
            .writer
            .recovery_ownership
            .as_ref()
            .context("terminal cancellation discovery has no journal owner")?;
        ownership.verify()?;
        let before = self.writer.snapshot();
        anyhow::ensure!(
            before.state != rch_common::job_identity::JobLifecycleState::FailedBeforeAdmission
                && (!before.terminal_acknowledged
                    || before.state == rch_common::job_identity::JobLifecycleState::Finished)
                && self.recipe.build_id > 0
                && !self.recipe.worker.id.as_str().is_empty()
                && self.recipe.returned.is_some_and(|exit| exit != 0)
                && before.exit_code == self.recipe.returned
                && self.recipe.retired
                && self.recipe.source_resources_retired()
                && serde_json::to_value(load_recipe(&self.writer)?)?
                    == serde_json::to_value(&self.recipe)?,
            "retired cancellation discovery lacks exact failed delivery and complete retirement"
        );
        super::super::ssh::validate_source_authority_intent(
            &self.recipe.source_roots,
            &self.recipe.identity,
        )?;
        self.validate_source_pair()?;
        let namespace = observe(
            &self.recipe.worker,
            &self.recipe.source_roots,
            &self.recipe.identity,
            self.recipe.source_authority_namespace,
        )
        .await?;
        ownership.verify()?;
        anyhow::ensure!(
            self.writer.snapshot() == before,
            "journal changed during terminal cancellation discovery; evidence retained"
        );
        let Some(namespace) = namespace else {
            return Ok(false);
        };
        anyhow::ensure!(
            self.recipe
                .source_authority_namespace
                .is_none_or(|recorded| recorded == namespace),
            "terminal cancellation discovery changed the source namespace"
        );
        // An absent observation writes nothing. A positive observation adds
        // only the namespace and outstanding obligation, preserving historical
        // spelling and unknown custody fields. Settlement remains a separate,
        // activity-drained worker acknowledgement, including after restart.
        let mut recovery = before
            .recovery
            .context("terminal recovery recipe disappeared")?;
        let object = recovery
            .as_object_mut()
            .context("terminal recovery recipe is not an object")?;
        object.insert(
            "source_authority_namespace".into(),
            serde_json::to_value(namespace)?,
        );
        object.insert(
            "source_cancellation_settled".into(),
            serde_json::json!(false),
        );
        self.writer.set_recovery(recovery)?;
        self.recipe.source_authority_namespace = Some(namespace);
        self.recipe.source_cancellation_settled = Some(false);
        Ok(true)
    }

    async fn reconcile_source_cancellation_with(
        &mut self,
        mut settle: impl AsyncFnMut(&WorkerConfig, &[String], &str) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        if self.recipe.source_cancellation_settled == Some(true)
            || (!self.recipe.preparation_cancelled
                && self.recipe.source_cancellation_settled.is_none())
        {
            return Ok(());
        }
        anyhow::ensure!(
            self.recipe.returned.is_some_and(|exit| exit != 0)
                && self.recipe.source_resources_retired(),
            "source cancellation settlement requires durable failed delivery and complete resource retirement"
        );
        let before = self.writer.snapshot();
        anyhow::ensure!(
            serde_json::to_value(load_recipe(&self.writer)?)?
                == serde_json::to_value(&self.recipe)?,
            "source cancellation recipe changed before worker reconciliation"
        );
        if let Some(owner) = &self.writer.recovery_ownership {
            owner.verify()?;
        }
        if !self.recipe.source_roots.is_empty() {
            // This is metadata reconciliation only. The worker independently
            // drains activity, verifies the exact identity/closure and keeps
            // the anti-replay fence. No output or source path is reopened.
            settle(
                &self.recipe.worker,
                &self.recipe.source_roots,
                &self.recipe.identity,
            )
            .await?;
        }
        let mut latest = self.writer.snapshot();
        // The live heartbeat loop can have one spawn_blocking publication in
        // flight when cancellation begins. Its final phase/time observation
        // cannot change admission, result or recovery authority. Preserve it
        // when checkpointing instead of mistaking progress for a new owner.
        latest.heartbeat_unix_ms = before.heartbeat_unix_ms;
        latest.phase.clone_from(&before.phase);
        anyhow::ensure!(
            latest == before,
            "job journal changed during source cancellation settlement; acknowledgement refused"
        );
        // A terminal reconciliation adds one fact. Preserve the rest of the
        // original JSON, including legacy root spellings and unknown custody
        // fields; parsing defaults must not rewrite historical evidence.
        let mut recovery = before.recovery.context("cancellation recipe disappeared")?;
        recovery
            .as_object_mut()
            .context("cancellation recipe is not an object")?
            .insert(
                "source_cancellation_settled".into(),
                serde_json::json!(true),
            );
        self.writer.set_recovery(recovery)?;
        self.recipe.source_cancellation_settled = Some(true);
        Ok(())
    }

    /// Recovery may use a pair only for this same identity and exact
    /// retirement root. Legacy non-retained recipes do not have the retained
    /// tree validator's stronger binding, so check before any cancellation
    /// checkpoint or RPC can select a cleanup pair for another source grant.
    fn validate_source_pair(&self) -> anyhow::Result<()> {
        let Some((root, token)) = self.recipe.pair.as_ref() else {
            return Ok(());
        };
        super::super::ssh::validate_source_authority_intent(
            &self.recipe.source_roots,
            &self.recipe.identity,
        )?;
        let canonical_root = super::super::ssh::canonical_source_authority_root(root);
        super::super::ssh::validate_source_authority_intent(
            std::slice::from_ref(&canonical_root),
            token,
        )?;
        anyhow::ensure!(
            token == &self.recipe.identity
                && self.recipe.source_roots.contains(&canonical_root)
                && self
                    .recipe
                    .retire_root
                    .as_deref()
                    .map(super::super::ssh::canonical_source_authority_root)
                    .as_ref()
                    == Some(&canonical_root),
            "source pair does not match its source identity and retirement root"
        );
        Ok(())
    }

    /// The caller has read this attempt's exact durable completion. Observe
    /// an old cancellation fence before normal recovery could reattach the
    /// grant, and checkpoint its outstanding cleanup before the first RPC.
    /// A fence is intent only: cancel_source_grant must still drain activity,
    /// acquire the actual cleanup grant, and retire every owned resource.
    async fn checkpoint_completed_source_cancellation_with(
        &mut self,
        exit: i32,
        mut has_cancellation: impl AsyncFnMut(&WorkerConfig, &[String], &str) -> anyhow::Result<bool>,
    ) -> anyhow::Result<bool> {
        let cancellation_started = self.recipe.source_cancellation_settled == Some(false);
        if !cancellation_started
            && self.recipe.pair.is_none()
            && self.recipe.source_roots.is_empty()
        {
            return Ok(false);
        }
        let ownership = self
            .writer
            .recovery_ownership
            .as_ref()
            .context("completed source cancellation has no journal owner")?;
        ownership.verify()?;
        let before = self.writer.snapshot();
        anyhow::ensure!(
            self.recipe.execution_started
                && self.recipe.returned.is_none()
                && !before.terminal_acknowledged
                && self.recipe.source_authority_namespace.is_some()
                && serde_json::to_value(load_recipe(&self.writer)?)?
                    == serde_json::to_value(&self.recipe)?,
            "completed source cancellation lacks its exact unfinished execution recipe"
        );
        self.validate_source_pair()?;
        let cancellation = cancellation_started
            || has_cancellation(
                &self.recipe.worker,
                &self.recipe.source_roots,
                &self.recipe.identity,
            )
            .await?;
        ownership.verify()?;
        anyhow::ensure!(
            self.writer.snapshot() == before,
            "recovery journal changed during completed cancellation discovery"
        );
        if !cancellation {
            return Ok(false);
        }
        anyhow::ensure!(
            self.recipe
                .exit_code
                .is_none_or(|observed| observed == exit),
            "remote completion contradicts the recorded command outcome; ownership retained"
        );
        anyhow::ensure!(
            before.exit_code != Some(0),
            "source cancellation contradicts the recorded successful wrapper result"
        );
        let mut next = self.recipe.clone();
        next.exit_code = Some(exit);
        next.source_cancellation_settled = Some(false);
        self.persist_next_recipe(next)?;
        Ok(true)
    }

    /// Resume cancellation after the tree was durably retired, without
    /// reacquiring source access or reading pooled source contents. A crash can leave the
    /// pair released while finish-cancel, its reply, or the local checkpoint
    /// is still outstanding. Normal pair recovery must refuse that old owner.
    async fn resume_retired_source_pair_cancellation(&mut self) -> anyhow::Result<Option<i32>> {
        if self.recipe.pair.is_none()
            || self.recipe.source_roots.is_empty()
            || !self.recipe.execution_started
            || !self.recipe.tree_retired
            || self.recipe.returned.is_some()
        {
            return Ok(None);
        }
        let namespace = self.bind_source_namespace().await?;
        self.resume_retired_source_pair_cancellation_with(
            async |worker, roots, identity| {
                super::super::ssh::remote_source_intent_has_cancellation(
                    worker, roots, identity, namespace,
                )
                .await
            },
            async |worker, root, token| {
                super::super::ssh::clean_overlay_source_pair_was_released(
                    worker, root, token, namespace,
                )
                .await
            },
            async |worker, roots, identity| {
                // The local cancellation checkpoint precedes the first RPC.
                // Re-establish its fence if that RPC never arrived, or its
                // receipt if retention collected it. This helper consumes no
                // cleanup authority even when the active claim still exists.
                if super::super::ssh::cancel_remote_source_authority_intent(
                    worker, roots, identity, namespace,
                )
                .await?
                {
                    super::super::ssh::finish_cancel_remote_source_authority_intent(
                        worker, roots, identity, namespace,
                    )
                    .await?;
                }
                Ok(())
            },
            async |session| session.reconcile_source_cancellation().await,
        )
        .await
    }

    async fn resume_retired_source_pair_cancellation_with(
        &mut self,
        mut has_cancellation: impl AsyncFnMut(&WorkerConfig, &[String], &str) -> anyhow::Result<bool>,
        mut pair_was_released: impl AsyncFnMut(&WorkerConfig, &str, &str) -> anyhow::Result<bool>,
        mut finish: impl AsyncFnMut(&WorkerConfig, &[String], &str) -> anyhow::Result<()>,
        mut reconcile: impl AsyncFnMut(&mut RecoverySession) -> anyhow::Result<()>,
    ) -> anyhow::Result<Option<i32>> {
        let Some((root, token)) = self.recipe.pair.clone() else {
            return Ok(None);
        };
        if self.recipe.source_roots.is_empty()
            || !self.recipe.execution_started
            || !self.recipe.tree_retired
            || self.recipe.returned.is_some()
        {
            return Ok(None);
        }
        let ownership = self
            .writer
            .recovery_ownership
            .as_ref()
            .context("source-pair cancellation recovery has no journal owner")?;
        ownership.verify()?;
        anyhow::ensure!(
            self.recipe.source_authority_namespace.is_some()
                && serde_json::to_value(load_recipe(&self.writer)?)?
                    == serde_json::to_value(&self.recipe)?,
            "source-pair cancellation recovery lacks its exact bound recipe"
        );
        self.validate_source_pair()?;
        let before = self.writer.snapshot();
        anyhow::ensure!(
            !before.terminal_acknowledged,
            "source-pair cancellation cannot replace an acknowledged result"
        );
        let cancellation_started = self.recipe.source_cancellation_settled == Some(false);
        if !cancellation_started {
            // Old journals did not persist the cancellation obligation. An
            // exact worker fence proves cancellation was requested even when
            // finish-cancel never ran or its receipt was collected. That
            // observation grants no cleanup or retirement: the durable tree
            // checkpoint and exact pair release below are still required.
            let cancellation = has_cancellation(
                &self.recipe.worker,
                &self.recipe.source_roots,
                &self.recipe.identity,
            )
            .await?;
            ownership.verify()?;
            anyhow::ensure!(
                self.writer.snapshot() == before,
                "source-pair recovery journal changed during cancellation discovery"
            );
            if !cancellation {
                return Ok(None);
            }
        }
        anyhow::ensure!(
            before.exit_code != Some(0),
            "source-pair cancellation contradicts the recorded successful wrapper result"
        );
        if !self.recipe.pair_released {
            let released = pair_was_released(&self.recipe.worker, &root, &token).await?;
            ownership.verify()?;
            anyhow::ensure!(
                self.writer.snapshot() == before,
                "source-pair recovery journal changed during pair reconciliation"
            );
            if !released {
                // The tree checkpoint can precede pair release, including in
                // a legacy journal without a cancellation-obligation field.
                // No retirement is proved here. Only the later execution-
                // complete or execution-lost path can resume cleanup with an
                // exact live pair guard; missing/changed owners still refuse.
                return Ok(None);
            }
        }
        ownership.verify()?;
        anyhow::ensure!(
            self.writer.snapshot() == before,
            "source-pair recovery journal changed before cancellation resumption"
        );
        let exit = if result_recovery::has_missing_results(&self.recipe) {
            EXIT_ARTIFACT_TRANSFER_FAILED
        } else {
            before.exit_code.unwrap_or(EXIT_BUILD_ERROR)
        };
        if !cancellation_started {
            let mut next = self.recipe.clone();
            next.source_cancellation_settled = Some(false);
            self.persist_next_recipe(next)?;
        }
        let cancellation_before = self.writer.snapshot();
        finish(
            &self.recipe.worker,
            &self.recipe.source_roots,
            &self.recipe.identity,
        )
        .await?;
        self.writer
            .recovery_ownership
            .as_ref()
            .context("source-pair cancellation recovery lost its journal owner")?
            .verify()?;
        anyhow::ensure!(
            self.writer.snapshot() == cancellation_before,
            "source-pair recovery journal changed during worker cancellation"
        );
        // No source or pair is reacquired. The tree checkpoint, exact pair
        // receipt and drained cancellation prove only these retirement facts.
        let mut next = self.recipe.clone();
        next.pair_released = true;
        next.sources_released = true;
        self.persist_next_recipe(next)?;
        self.returned(exit)?;
        reconcile(self).await?;
        self.retired()?;
        Ok(Some(exit))
    }

    pub(crate) fn retired(&mut self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.recipe.returned.is_some(),
            "cannot retire before output publication completes"
        );
        anyhow::ensure!(
            self.recipe.retire_root.is_none() || self.recipe.tree_retired,
            "remote tree retirement is outstanding"
        );
        anyhow::ensure!(
            self.recipe.pair.is_none() || self.recipe.pair_released,
            "source-pair release is outstanding"
        );
        anyhow::ensure!(
            self.recipe.source_roots.is_empty() || self.recipe.sources_released,
            "remote source release is outstanding"
        );
        anyhow::ensure!(
            self.recipe.source_cancellation_settled != Some(false)
                && (!self.recipe.preparation_cancelled
                    || self.recipe.source_roots.is_empty()
                    || self.recipe.source_cancellation_settled == Some(true)),
            "worker source cancellation settlement is outstanding"
        );
        let mut next_recipe = self.recipe.clone();
        next_recipe.retired = true;
        self.persist_next_recipe(next_recipe)?;
        self.release_retired_staging()
    }

    /// Retirement is durable before any staging bytes are discarded. Recovery
    /// must repeat this step before terminal acknowledgement: a process can
    /// stop after that journal write or partway through directory removal.
    fn release_retired_staging(&mut self) -> anyhow::Result<()> {
        self.release_retired_staging_with(&mut |_| Ok(()))
            .with_context(|| LocalRetirementPending {
                wrapper_id: self.recipe.wrapper_id.clone(),
            })
    }

    fn release_retired_staging_with(
        &mut self,
        observe: &mut impl FnMut(&Path) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        if !self.recipe.retired {
            return Ok(());
        }
        let mut writer = self.writer.clone();
        // Live Unix writers already retain this gate. Older test/legacy
        // writers acquire it here too, so cleanup never races another owner
        // publishing an unfinished or relocated recipe for this wrapper.
        if writer.recovery_ownership.is_none() {
            writer.recovery_ownership = Some(std::sync::Arc::new(recovery_owner::acquire_gate(
                &writer.path,
            )?));
        }
        let ownership = writer
            .recovery_ownership
            .as_deref()
            .context("staging release requires exclusive journal ownership")?;
        ownership.verify()?;
        let mut observed = ownership.read(&writer.wrapper_id())?;
        let latest = writer.snapshot();
        // A live writer's progress heartbeat can advance while cleanup reads
        // its journal; every lifecycle, identity and recipe field must match.
        observed.heartbeat_unix_ms = latest.heartbeat_unix_ms;
        observed.phase.clone_from(&latest.phase);
        anyhow::ensure!(
            observed == latest,
            "journal changed before staging release; retained staging is unchanged"
        );
        let durable = Self {
            recipe: load_recipe(&writer)?,
            writer: writer.clone(),
        };
        anyhow::ensure!(
            durable.recipe.wrapper_id == self.recipe.wrapper_id
                && durable.recipe.build_id == self.recipe.build_id
                && durable.recipe.identity == self.recipe.identity
                && durable.recipe.transfer.retrieval_staging_dir
                    == self.recipe.transfer.retrieval_staging_dir
                && durable.recipe.staging_ownership == self.recipe.staging_ownership,
            "retired staging identity changed; reload the original journal"
        );
        anyhow::ensure!(
            durable.recipe.retired
                && durable.recipe.returned.is_some()
                && durable.recipe.source_resources_retired()
                && durable.recipe.source_cancellation_settled != Some(false)
                && (!durable.recipe.preparation_cancelled
                    || durable.recipe.source_roots.is_empty()
                    || durable.recipe.source_cancellation_settled == Some(true)),
            "staging release requires complete durable retirement"
        );
        // Whole-stage removal also discards unpublished collector inputs. The
        // owner decided (bd-ra5aw, 2026-10-30) that a retained-source job's
        // local stage is not custody once a successful delivery is complete:
        // the worker's retained tree stays and the caller holds the published
        // bytes. Failed or unfinished deliveries keep their stage as evidence.
        if durable.recipe.retain_staging_evidence() {
            return Ok(());
        }
        if durable.recipe.staging_released {
            self.recipe.staging_released = true;
            return Ok(());
        }
        let Some(evidence) = durable.recipe.staging_ownership.as_ref() else {
            // Legacy or pre-existing staging has no creation-time ownership
            // receipt. Its path and successful job are not deletion authority.
            return Ok(());
        };
        let mut identity = Path::new(&durable.recipe.identity).components();
        anyhow::ensure!(
            matches!(identity.next(), Some(std::path::Component::Normal(_)))
                && identity.next().is_none(),
            "staging release requires one exact identity directory"
        );
        #[cfg(unix)]
        {
            // The owner may have removed the half-finished copy already to make
            // room, or its volume is gone. Nothing is left to discard here, and
            // the job must not stay open for that (bd-d4out).
            let gone = durable.recipe.outputs_given_up
                && evidence
                    .base
                    .join(&durable.recipe.identity)
                    .symlink_metadata()
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
            if gone {
                let mut next = durable.recipe.clone();
                next.staging_released = true;
                writer.set_recovery(next.storage_value()?)?;
                self.recipe = next;
                return ownership.verify();
            }
            let held = HeldRetrievalStage::open(&durable.recipe, evidence)
                .context("retired retrieval stage is not its original directory")?;
            let resolved =
                output_lock_root_identity(&evidence.base.join(&durable.recipe.identity))?;
            // The result folder was resolved when the job began. If a file or a
            // broken link stands in its place now, that path still says where
            // it was, and the job must not stay open for it (bd-d4out).
            let unusable_result_folder = durable
                .recipe
                .result_destination
                .as_ref()
                .filter(|_| durable.recipe.outputs_given_up)
                .map(JobResultDestination::root);
            for protected in std::iter::once(durable.recipe.project_root.as_path())
                .chain(
                    durable
                        .recipe
                        .phases
                        .iter()
                        .map(|phase| phase.local.as_path()),
                )
                .chain(writer.path.parent())
                .chain(
                    durable
                        .recipe
                        .cargo_stdout
                        .iter()
                        .filter_map(|receipt| receipt.path.parent()),
                )
                .chain(
                    durable
                        .recipe
                        .cargo_stderr
                        .iter()
                        .filter_map(|receipt| receipt.path.parent()),
                )
                .chain(durable.recipe.caller_delivery.iter().flat_map(|delivery| {
                    delivery
                        .path
                        .parent()
                        .into_iter()
                        .chain(std::iter::once(delivery.output_root.as_path()))
                }))
            {
                let place = match output_lock_root_identity(protected) {
                    Err(_) if unusable_result_folder == Some(protected) => protected.to_owned(),
                    place => place?,
                };
                anyhow::ensure!(
                    !place.starts_with(&resolved),
                    "retired retrieval stage contains caller outputs or retained receipts"
                );
            }
            ownership.verify()?;
            held.release_payloads(observe)?;
            // Tests interrupt here after the payload unlink/sync, before the
            // completion tombstone. The original root and marker still prove
            // ownership of an empty retry; no missing path needs to be adopted.
            observe(Path::new(""))?;
            ownership.verify()?;
            held.verify_empty()?;
            let mut next = durable.recipe.clone();
            next.staging_released = true;
            writer.set_recovery(next.storage_value()?)?;
            self.recipe = next;
            ownership.verify()?;
        }
        #[cfg(not(unix))]
        let _ = (evidence, observe);
        Ok(())
    }
    /// The live command already has its exact exit, delivery decision and
    /// retired tree. Keep the normal pair-before-sources release order. If a
    /// reply is lost, only the failed lock needs to be looked up again.
    pub(super) async fn retire_after_delivery(
        &mut self,
        sources: Option<RemoteSourceAuthorityLock>,
        pair: Option<RemoteSourceAuthorityLock>,
        reporter: &HookReporter,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.recipe.execution_started
                && self.recipe.exit_code.is_some()
                && self.recipe.returned.is_some()
                && self.recipe.tree_retired,
            crate::transfer::RemoteExecutionUnconfirmed
        );
        if let Some(pair) = pair {
            if let Err(error) = pair.release().await {
                return self
                    .finish_interrupted_release(error, sources, reporter)
                    .await;
            }
            self.pair_released()?;
        }
        if let Some(sources) = sources {
            if let Err(error) = sources.release().await {
                return self.finish_interrupted_release(error, None, reporter).await;
            }
            self.sources_released()?;
        }
        self.retire_returned().await
    }

    async fn finish_interrupted_release(
        &mut self,
        error: anyhow::Error,
        mut sources: Option<RemoteSourceAuthorityLock>,
        reporter: &HookReporter,
    ) -> anyhow::Result<()> {
        let Some(exit) = self.recipe.exit_code else {
            return Err(error);
        };
        if self.recipe.source_resources_retired() {
            return Err(error);
        }
        let error = if error.is::<super::super::ssh::SourceReleaseInterrupted>() {
            // Same path as jobs recover for a returned command. It probes
            // exact receipts first, reattaches only the existing grant and
            // never opens a retired tree. Keep any still-live holder.
            let window =
                rch_common::timing::scale_duration(rch_common::timing::SOURCE_RELEASE_WINDOW);
            let worker = self.recipe.worker.id.clone();
            tracing::warn!(%worker, exit, %error, "checking interrupted source release");
            reporter.summary(&format!(
                "[RCH] Checking the source release on {worker} without rerunning the command."
            ));
            let result = retry_while_worker_late(
                window,
                || tracing::debug!(%worker, "waiting for source release"),
                async || {
                    self.verify_live_owner()?;
                    self.validate_source_pair()?;
                    self.retire_returned_holding(sources.take(), None).await
                },
            )
            .await;
            match result {
                Ok(()) => return Ok(()),
                Err(failure) if self.recipe.source_resources_retired() => return Err(failure),
                Err(failure) => {
                    failure.context(format!("initial source release failed: {error:#}"))
                }
            }
        } else {
            error
        };
        // Never attach an old payload status to a different admission,
        // including a journal that changed during a worker call.
        self.verify_live_owner()
            .context(crate::transfer::RemoteExecutionUnconfirmed)?;
        Err(error
            .context(super::super::SourceReleasePending {
                worker: self.recipe.worker.id.clone(),
                build_id: self.recipe.build_id,
                wrapper_id: self.recipe.wrapper_id.clone(),
                payload_exit_code: exit,
            })
            .context(crate::transfer::RemoteExecutionUnconfirmed))
    }

    pub(crate) async fn retire_returned(&mut self) -> anyhow::Result<()> {
        self.retire_returned_holding(None, None).await
    }

    /// Settle a returned command with the source locks this dispatcher still
    /// holds. Dropping them first makes a loaded worker notice the lost
    /// sessions before it can grant the same locks again, and a clean
    /// pre-start refusal then ended "completion unconfirmed" instead of
    /// retrying on another worker (bd-j77zi). A lock whose session is gone is
    /// reattached.
    pub(in crate::hook) async fn retire_returned_holding(
        &mut self,
        held_sources: Option<RemoteSourceAuthorityLock>,
        held_pair: Option<RemoteSourceAuthorityLock>,
    ) -> anyhow::Result<()> {
        if self.recipe.retired {
            self.reconcile_source_cancellation().await?;
            return self.release_retired_staging();
        }
        anyhow::ensure!(
            self.recipe.returned.is_some(),
            "cannot retire outputs before durable return"
        );
        let namespace = if (!self.recipe.sources_released && !self.recipe.source_roots.is_empty())
            || (!self.recipe.pair_released && self.recipe.pair.is_some())
            || (!self.recipe.tree_retired && self.recipe.retire_root.is_some())
        {
            self.bind_source_namespace().await?
        } else {
            self.recipe
                .source_authority_namespace
                .unwrap_or(SourceAuthorityNamespace::Current)
        };
        let worker = self.recipe.worker.clone();
        let held_sources = held_sources.and_then(RemoteSourceAuthorityLock::if_held);
        let held_pair = held_pair.and_then(RemoteSourceAuthorityLock::if_held);
        let mut pair = if !self.recipe.pair_released {
            if held_pair.is_some() {
                held_pair
            } else if let Some((root, token)) = self.recipe.pair.clone() {
                if super::super::ssh::clean_overlay_source_pair_was_released(
                    &worker, &root, &token, namespace,
                )
                .await?
                {
                    self.pair_released()?;
                    None
                } else {
                    Some(
                        super::super::ssh::recover_clean_overlay_source_pair(
                            &worker, &root, &token, namespace,
                        )
                        .await?,
                    )
                }
            } else {
                None
            }
        } else {
            None
        };
        let mut sources = if self.recipe.sources_released || self.recipe.source_roots.is_empty() {
            None
        } else if held_sources.is_some() {
            held_sources
        } else if super::super::ssh::remote_source_authority_was_released(
            &worker,
            &self.recipe.source_roots,
            &self.recipe.identity,
            namespace,
        )
        .await?
        {
            // A release receipt is only a terminal reconciliation fact. It can
            // never reopen paths which a later invocation may now be writing.
            anyhow::ensure!(
                self.recipe.tree_retired,
                "source release preceded durable tree retirement; refusing path access"
            );
            self.sources_released()?;
            None
        } else {
            Some(
                super::super::ssh::recover_remote_source_authority_lock(
                    &worker,
                    &self.recipe.source_roots,
                    pair.as_mut(),
                    &self.recipe.identity,
                    namespace,
                )
                .await?,
            )
        };
        if self.recipe.tree_retired {
            // Do not reopen released worker paths. Any first caller delivery
            // must already have enough retained local evidence to verify here.
            self.prepare_caller_delivery().await?;
        }
        if !self.recipe.tree_retired {
            let sources = sources
                .as_mut()
                .context("tree retirement requires the active source grant")?;
            sources.ensure_held()?;
            if let Some(pair) = pair.as_mut() {
                pair.ensure_held()?;
            }
            // Compiler messages belong to the outputs. A lost log must not keep
            // the folder of a job whose owner does not want them (bd-d4out).
            if self.recipe.caller_json_policy.is_some() && !self.recipe.outputs_given_up {
                let pipeline = self.completion_pipeline(
                    TransferPipeline::new(
                        self.recipe.project_root.clone(),
                        "recovery".into(),
                        self.recipe.identity.clone(),
                        self.recipe.transfer.clone(),
                    )
                    .with_source_authority_in(self.recipe.identity.clone(), namespace)?,
                );
                self.collect_cargo_stderr(&pipeline, &worker).await?;
            }
            self.prepare_caller_delivery().await?;
            let pipeline = TransferPipeline::new(
                self.recipe.project_root.clone(),
                "recovery".into(),
                self.recipe.identity.clone(),
                self.recipe.transfer.clone(),
            )
            .with_source_authority_in(self.recipe.identity.clone(), namespace)?;
            self.retire_source_tree(&pipeline).await?;
        }
        if let Some(sources) = sources.take() {
            sources.release().await?;
            self.sources_released()?;
        }
        if let Some(pair) = pair.take() {
            pair.release().await?;
        }
        self.pair_released()?;
        self.reconcile_source_cancellation().await?;
        self.retired()?;
        self.discard_completion_receipts().await;
        Ok(())
    }
    /// Retained custody begins with the admitted intent, before a filesystem
    /// retirement acknowledgment. A pending or cancelled tree does not grant
    /// permission to discard the invocation's delivery/completion evidence.
    fn retain_source_lifecycle_evidence(&self) -> bool {
        self.recipe.retained_root.is_some()
    }

    fn retain_failed_delivery_evidence(&self) -> bool {
        self.recipe.retain_failed_delivery_evidence()
    }
    async fn discard_completion_receipts(&self) {
        // Retained source custody protects the original completion too. Keep
        // terminal required-output failure evidence under the existing policy.
        if self.retain_source_lifecycle_evidence() || self.retain_failed_delivery_evidence() {
            return;
        }
        let pipeline = self.completion_pipeline(TransferPipeline::new(
            self.recipe.project_root.clone(),
            "recovery".into(),
            self.recipe.identity.clone(),
            self.recipe.transfer.clone(),
        ));
        if let Err(error) = pipeline
            .discard_recovery_completion(&self.recipe.worker)
            .await
        {
            debug!(worker = %self.recipe.worker.id, %error, "completion receipt cleanup failed");
        }
    }
}

fn load_recipe(writer: &DurableLeaseWriter) -> anyhow::Result<RecoveryRecipe> {
    let lease = writer.snapshot();
    let mut recipe = decode_recipe_value(
        lease
            .recovery
            .context("job has no durable source/retrieval recipe")?,
        writer.recovery_ownership.as_deref(),
    )?;
    // Leases written before bd-4d1hs may carry a trailing-slash root that the
    // source-authority lock plan refuses; recover them under the canonical
    // spelling instead of failing forever.
    for root in &mut recipe.source_roots {
        *root = super::super::ssh::canonical_source_authority_root(root);
    }
    anyhow::ensure!(
        recipe.wrapper_id == lease.identity.local_wrapper_id
            && Some(recipe.build_id) == lease.identity.remote_build_id
            && lease.worker_id.as_deref() == Some(recipe.worker.id.as_str()),
        "recovery recipe identity mismatch or unsupported source ownership version"
    );
    recipe.validate_operation()?;
    // Structural validation only: an unavailable output root must not prevent
    // cancellation or retirement of a job that has not exposed any outputs.
    // Publication rechecks the original physical root before every write.
    anyhow::ensure!(
        !recipe.outputs_given_up
            || (recipe.prepared && recipe.execution_started && recipe.source_sync.is_none()),
        "outputs were given up for a command that never started"
    );
    recipe.validate_result_destination_contract()?;
    recipe.validate_fresh_job_results_contract()?;
    recipe.validate_cargo_retrieval_policy()?;
    anyhow::ensure!(
        recipe.source_cancellation_settled != Some(true)
            || (recipe.returned.is_some_and(|exit| exit != 0) && recipe.source_resources_retired()),
        "source cancellation settlement contradicts failed delivery or resource retirement evidence"
    );
    validate_retained_source_intent(
        &recipe.source_roots,
        recipe.pair.as_ref(),
        recipe.retire_root.as_deref(),
        recipe.retained_root.as_deref(),
        &recipe.identity,
    )?;
    anyhow::ensure!(
        recipe
            .transfer
            .retrieval_staging_dir
            .as_ref()
            .is_none_or(|path| path.is_absolute()),
        "persisted retrieval staging directory must be absolute"
    );
    if let Some(staging) = &recipe.staging_ownership {
        let marker_prefix = format!(
            "{}:{}:{}:",
            recipe.wrapper_id, recipe.build_id, recipe.identity
        );
        anyhow::ensure!(
            staging.base.is_absolute()
                && recipe
                    .transfer
                    .retrieval_staging_dir
                    .as_ref()
                    .is_none_or(|base| base == &staging.base)
                && staging
                    .marker
                    .strip_prefix(&marker_prefix)
                    .is_some_and(|nonce| {
                        nonce.len() == 32 && nonce.bytes().all(|byte| byte.is_ascii_hexdigit())
                    }),
            "retrieval staging ownership does not match its original recipe"
        );
    }
    anyhow::ensure!(
        !recipe.staging_released || (recipe.retired && recipe.staging_ownership.is_some()),
        "retrieval staging release has no durable retirement and ownership proof"
    );
    anyhow::ensure!(
        recipe.retained_materialized.is_none() || recipe.retained_root.is_some(),
        "retained source acknowledgment has no original destination"
    );
    if recipe.retained_root.is_some() {
        anyhow::ensure!(
            recipe.tree_retired == recipe.retained_materialized.is_some()
                && (!recipe.retired || recipe.tree_retired)
                && (recipe.retained_materialized != Some(false)
                    || (!recipe.execution_started && recipe.preparation_cancelled)),
            "retained source acknowledgment contradicts the execution or retirement boundary"
        );
    }
    anyhow::ensure!(
        recipe.cargo_output_capture.is_none()
            || (recipe.prepared
                && recipe
                    .phases
                    .iter()
                    .filter(|phase| phase.output_gate)
                    .count()
                    == 1),
        "captured Cargo recovery has an invalid output root contract"
    );
    anyhow::ensure!(
        recipe.phases.iter().all(|phase| {
            phase.cargo_outputs.is_none()
                || (recipe.cargo_output_capture.is_some() && phase.output_gate)
        }),
        "Cargo output evidence is attached to an unrelated recovery phase"
    );
    if let Some(policy) = recipe.caller_json_policy.as_ref() {
        let project = policy.root();
        let local_source = recipe.caller_local_source_root();
        anyhow::ensure!(
            recipe.prepared
                && policy
                    .packages()
                    .is_none_or(cargo_bins::literal_package_names)
                && project.is_absolute()
                && !project.to_string_lossy().chars().any(char::is_control)
                && local_source.is_absolute()
                && !local_source.to_string_lossy().chars().any(char::is_control)
                && recipe.project_root.starts_with(local_source)
                && !WorkerPlatform::from_worker(&recipe.worker).is_windows()
                && recipe
                    .cargo_output_capture
                    .as_ref()
                    .is_some_and(CargoOutputCapture::caller_json_supported),
            "caller Cargo JSON recovery has an invalid admitted source/output policy"
        );
    } else {
        anyhow::ensure!(
            recipe.cargo_stderr.is_none()
                && recipe.cargo_diagnostic_filter.is_none()
                && recipe.caller_delivery.is_none()
                && recipe.caller_json_local_source_root.is_none(),
            "retained caller Cargo output has no original opt-in policy"
        );
    }
    if let Some(producer) = recipe.cargo_stdout.as_ref() {
        anyhow::ensure!(
            recipe.execution_started
                && recipe.exit_code == Some(producer.exit_code)
                && recipe.cargo_output_capture.is_some()
                && (recipe.caller_json_policy.is_some() || producer.exit_code == 0)
                && (recipe.caller_json_policy.is_none() || producer.remote_project_root.is_some())
                && producer.bytes
                    <= super::super::cargo_output_contract::MAX_CARGO_OUTPUT_RECEIPT_BYTES as u64,
            "retained Cargo producer contradicts the original completion"
        );
    }
    if let Some(diagnostics) = recipe.cargo_stderr.as_ref() {
        anyhow::ensure!(
            recipe.execution_started && recipe.exit_code == Some(diagnostics.exit_code),
            "retained Cargo diagnostics contradict the original completion"
        );
    }
    if recipe.caller_delivery.is_some() {
        anyhow::ensure!(
            recipe.exit_code == Some(0)
                && recipe.returned == Some(0)
                && recipe
                    .cargo_stdout
                    .as_ref()
                    .is_some_and(|producer| producer.exit_code == 0)
                && recipe
                    .phases
                    .iter()
                    .filter(|phase| phase.output_gate)
                    .all(|phase| phase.complete && phase.pending.is_none()),
            "retained caller Cargo delivery precedes successful publication"
        );
    }
    result_recovery::validate_missing_results(&recipe)?;
    if let Some(capture) = &recipe.build_system_output_capture {
        let mut projects = recipe.phases.iter().filter(|phase| phase.name == "project");
        let project = projects
            .next()
            .context("build output capture has no project phase")?;
        anyhow::ensure!(
            recipe.prepared
                && projects.next().is_none()
                && BuildSystemOutputDiscovery::for_command(recipe.kind, &capture.command).is_some()
                && !WorkerPlatform::from_worker(&recipe.worker).is_windows()
                && project.local == recipe.project_root
                && !project.custom_target
                && project.result_dir.is_none()
                && project.native_outputs.is_none()
                && project.cargo_outputs.is_none()
                && (!capture.graph_available
                    || (capture.resolved
                        && recipe
                            .phases
                            .iter()
                            .filter(|phase| phase.custom_target)
                            .all(|phase| {
                                phase.complete
                                    && phase.patterns.is_empty()
                                    && phase.pending.is_none()
                                    && phase.published.is_empty()
                            })))
                && (capture.resolved
                    || (!project.complete
                        && project.pending.is_none()
                        && project.published.is_empty()
                        && recipe.returned != Some(0)))
                && (!capture.resolved || (recipe.execution_started && recipe.exit_code == Some(0))),
            "build output capture contradicts its admitted publication state"
        );
    }
    recipe.validate_go_delivery(recipe.returned)?;
    recipe.validate_go_coverage_contract()?;
    for phase in &recipe.phases {
        if let Some(contract) = &phase.native_outputs {
            anyhow::ensure!(
                recipe.prepared
                    && phase.name == "project"
                    && phase.result_dir.is_none()
                    && !phase.custom_target
                    && phase.local == recipe.project_root
                    && !WorkerPlatform::from_worker(&recipe.worker).is_windows()
                    && contract.patterns()? == phase.patterns,
                "native output contract is attached to an unrelated recovery phase"
            );
        }
    }
    Ok(recipe)
}

/// Cancel a failed attempt's preparation for its live client, so that the build
/// may go to another worker. A worker that is only busy is asked again: builds
/// were lost although the same step worked 11 to 51 seconds later (bd-k70be).
/// Like recovery, each try resumes from the journal.
pub(in crate::hook) async fn withdraw_failed_attempt(
    writer: &DurableLeaseWriter,
    exit: i32,
    reporter: &crate::hook::HookReporter,
) -> anyhow::Result<bool> {
    let worker = load_recipe(writer)?.worker.id;
    // A loaded worker may itself need this long for a release.
    let window = rch_common::timing::scale_duration(rch_common::timing::SOURCE_RELEASE_WINDOW);
    let announce = || {
        reporter.summary(&format!(
            "[RCH] {worker} is too busy to give up this build's source folder; asking again for up to {}s",
            window.as_secs()
        ));
    };
    retry_while_worker_late(window, announce, async || {
        cancel_preparation(writer, exit).await
    })
    .await
}

/// Retry source settlement while the worker is late. The last try can start at the
/// end of `window` and then takes its own time limits.
async fn retry_while_worker_late<T>(
    window: Duration,
    announce: impl FnOnce(),
    mut settle: impl AsyncFnMut() -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    const PAUSE: Duration = Duration::from_secs(1);
    let deadline = tokio::time::Instant::now() + window;
    let mut announce = Some(announce);
    loop {
        match settle().await {
            Err(error) if worker_was_late(&error) && tokio::time::Instant::now() < deadline => {
                tracing::debug!("source claim not settled yet: {error:#}");
                if let Some(announce) = announce.take() {
                    announce();
                }
                tokio::time::sleep(PAUSE).await;
            }
            result => return result,
        }
    }
}

/// The worker was busy or gave no answer in time. That says nothing about the
/// claim. Any other failure is an answer, and asking again cannot change it.
pub(in crate::hook) fn worker_was_late(error: &anyhow::Error) -> bool {
    let detail = format!("{error:#}");
    crate::hook::is_ssh_command_timeout_error(error)
        || crate::transfer::source_authority_busy(error)
        || detail.contains("RCH_SOURCE_SETTLEMENT_LOCK_BUSY")
        || detail.contains(&format!(
            "-unconfirmed: {}",
            rch_common::source_namespace_paths::CONTROL_TIME_LIMIT
        ))
}

/// Cancel only preparation. The remote activity fence drains surviving sync
/// processes and denies late arrivals before any root becomes writable again.
/// Once execution might have started, only its exact completion can retire it.
///
/// `exit` is what the command returns for this. The lease records the same
/// code, and a lease whose delivery says otherwise is never acknowledged.
async fn cancel_preparation(writer: &DurableLeaseWriter, exit: i32) -> anyhow::Result<bool> {
    let recipe = load_recipe(writer)?;
    // A complete source-only upload is an independent successful operation.
    // Lost release acknowledgments must retain that checkpoint for exact
    // release recovery, never turn it into cancelled preparation.
    if recipe.source_sync_complete() {
        return Ok(false);
    }
    if recipe.retired {
        RecoverySession {
            recipe,
            writer: writer.clone(),
        }
        .reconcile_source_cancellation()
        .await?;
        return Ok(true);
    }
    if recipe.execution_started {
        return Ok(false);
    }
    let mut session = RecoverySession {
        recipe,
        writer: writer.clone(),
    };
    let mut next_recipe = session.recipe.clone();
    next_recipe.preparation_cancelled = true;
    session.persist_next_recipe(next_recipe)?;
    cancel_source_grant(session, exit).await
}

/// Cancel the job's source grant (and pair), reap its remote tree, and retire
/// the recipe with the failure `exit`. Callers must have proven that nothing
/// of the job can still run remotely: execution never started, its exact
/// completion was read, or `remote_execution_lost` found it gone.
async fn cancel_source_grant(mut session: RecoverySession, exit: i32) -> anyhow::Result<bool> {
    session.validate_source_pair()?;
    // Preserve the obligation even when SSH loses the cancellation reply or
    // the wrapper dies after worker retirement. Executed-but-lost attempts use
    // this path too, so preparation_cancelled alone cannot identify it.
    let mut next_recipe = session.recipe.clone();
    next_recipe.source_cancellation_settled = Some(false);
    session.persist_next_recipe(next_recipe)?;
    let namespace = session.bind_source_namespace().await?;
    let worker = session.recipe.worker.clone();
    let owned = super::super::ssh::cancel_remote_source_authority_intent(
        &worker,
        &session.recipe.source_roots,
        &session.recipe.identity,
        namespace,
    )
    .await?;
    let mut pair = if let Some((root, token)) = session.recipe.pair.clone() {
        super::super::ssh::cancel_clean_overlay_source_pair_intent(
            &worker, &root, &token, namespace,
        )
        .await?
    } else {
        None
    };
    anyhow::ensure!(
        owned || pair.is_none(),
        "cancelled intent without a source grant cannot acquire a source pair"
    );
    if let Some((root, token)) = &session.recipe.pair
        && pair.is_none()
        && (owned || session.recipe.execution_started)
    {
        anyhow::ensure!(
            session.recipe.tree_retired,
            "source cancellation cannot retire an unverified tree without its exact pair guard"
        );
        anyhow::ensure!(
            session.recipe.pair_released
                || super::super::ssh::clean_overlay_source_pair_was_released(
                    &worker, root, token, namespace,
                )
                .await?,
            "source cancellation has no exact pair release receipt; ownership retained"
        );
    }
    if owned {
        if let Some(pair) = pair.as_mut() {
            pair.ensure_held()?;
        }
        // The full durable grant still excludes every overlapping owner.
        // Cleanup activity survives its SSH client and is drained again
        // before final cancellation can make these paths writable.
        let pipeline = TransferPipeline::new(
            session.recipe.project_root.clone(),
            "recovery".into(),
            session.recipe.identity.clone(),
            session.recipe.transfer.clone(),
        )
        .with_source_authority_cleanup(session.recipe.identity.clone(), namespace)?;
        session.retire_source_tree(&pipeline).await?;
        if let Some(pair) = pair.take() {
            pair.release().await?;
        }
        super::super::ssh::finish_cancel_remote_source_authority_intent(
            &worker,
            &session.recipe.source_roots,
            &session.recipe.identity,
            namespace,
        )
        .await?;
    }
    // Without a full grant, cancellation only fences delayed acquisition and
    // abandons pair metadata. The paths may belong to another parent-root job.
    if !owned && session.recipe.retained_root.is_some() && !session.recipe.tree_retired {
        anyhow::ensure!(
            !session.recipe.execution_started && session.recipe.preparation_cancelled,
            "an executed source pair cannot be retired without its full source grant"
        );
        // No activity was admitted for this identity. Do not inspect paths
        // now owned by someone else or manufacture a retained tree receipt.
        session.persist_tree_retirement(Some(false))?;
    } else {
        session.tree_retired()?;
    }
    session.pair_released()?;
    session.sources_released()?;
    session.returned(exit)?;
    session.reconcile_source_cancellation().await?;
    session.retired()?;
    Ok(true)
}

/// Recollect the admitted command's outputs; no execution path is reachable.
pub(crate) async fn recover_job(
    writer: &DurableLeaseWriter,
    abandon_lost_results: bool,
) -> anyhow::Result<(i32, DurableLeaseWriter)> {
    let owned = if abandon_lost_results {
        recovery_owner::claim_journal(writer).await?
    } else {
        recovery_owner::claim(writer).await?
    };
    let exit = Box::pin(recover_owned_job(&owned, abandon_lost_results)).await?;
    owned
        .recovery_ownership
        .as_ref()
        .context("recovery has no journal owner")?
        .verify()?;
    Ok((exit, owned))
}

/// End a job whose command has finished without copying its outputs (bd-d4out).
/// The worker's source folder and claim are released as after any other
/// recovery. `result_dirs` names the declared result directories that the
/// owner gives up as well.
pub(crate) async fn recover_job_without_outputs(
    writer: &DurableLeaseWriter,
    result_dirs: &[PathBuf],
) -> anyhow::Result<(i32, DurableLeaseWriter)> {
    // Also installs the timing scale for the worker's answer below.
    crate::config::load_config()?;
    let owned = recovery_owner::claim_journal(writer).await?;
    give_up_outputs(&owned, result_dirs).await?;
    let exit = Box::pin(recover_owned_job(&owned, false)).await?;
    owned
        .recovery_ownership
        .as_ref()
        .context("recovery has no journal owner")?
        .verify()?;
    Ok((exit, owned))
}

/// Record that the owner does not need the outputs, once the command is known
/// to have ended. From then on no recovery of this job copies any.
async fn give_up_outputs(
    writer: &DurableLeaseWriter,
    result_dirs: &[PathBuf],
) -> anyhow::Result<()> {
    let mut session = RecoverySession {
        recipe: load_recipe(writer)?,
        writer: writer.clone(),
    };
    let named = result_dirs
        .iter()
        .map(|directory| {
            let directory =
                crate::hook::normalize_repository_relative_path("result directory", directory)?;
            anyhow::ensure!(
                session
                    .recipe
                    .phases
                    .iter()
                    .any(|phase| phase.result_dir.as_ref() == Some(&directory)),
                "this job has no declared result directory '{}'; nothing was changed",
                directory.display()
            );
            Ok(directory)
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let recipe = &session.recipe;
    let delivered = recipe.returned.is_some() || recipe.phases.iter().all(|phase| phase.complete);
    // Cargo's JSON reply is made after that, from the compiler log on the worker
    // and a private copy of the outputs. Both can fail until the job is retired.
    let reply_open = recipe.caller_json_policy.is_some() && !recipe.retired;
    // These settle without copying anything, so there is nothing to give up.
    if writer.snapshot().terminal_acknowledged
        || recipe.outputs_given_up
        || recipe.source_sync.is_some()
        || recipe.source_cancellation_settled.is_some()
        || !recipe.execution_started
        || (delivered && !reply_open)
    {
        return Ok(());
    }
    anyhow::ensure!(
        recipe
            .undelivered_result_dirs()
            .all(|directory| named.contains(directory)),
        "this job declared result directories that have not come back; nothing was changed. \
         `rch jobs recover {}` tries to fetch them. To give them up as well, use `{}`",
        recipe.wrapper_id,
        recipe.without_outputs_command()
    );
    if recipe.exit_code.is_none() && recipe.returned.is_none() {
        let worker = recipe.worker.clone();
        let pipeline = session.completion_pipeline(TransferPipeline::new(
            recipe.project_root.clone(),
            "recovery".into(),
            recipe.identity.clone(),
            recipe.transfer.clone(),
        ));
        if read_dead_job_completion(&pipeline, &worker)
            .await?
            .is_none()
        {
            return Err(
                anyhow::Error::new(rch_common::job_recovery::WorkerSettlementPending).context(
                    format!(
                        "worker {} has no record that the command of this job has ended, so its \
                         source folder stays reserved; nothing was changed. If the command is \
                         gone, `rch jobs recover {}` settles the job",
                        worker.id, session.recipe.wrapper_id
                    ),
                ),
            );
        }
    }
    let mut next_recipe = session.recipe.clone();
    next_recipe.outputs_given_up = true;
    session.persist_next_recipe(next_recipe)
}

/// Complete only local daemon accounting after all worker obligations have
/// already settled. The daemon may admit this operation while a worker is
/// offline or explicitly disabled, so no worker recovery path is reachable.
pub(crate) async fn recover_job_locally(
    writer: &DurableLeaseWriter,
) -> anyhow::Result<(i32, DurableLeaseWriter)> {
    let owned = recovery_owner::claim_journal(writer).await?;
    let mut socket = None;
    let exit = recover_owned_job_locally_with_daemon(&owned, async |command: &str| {
        if socket.is_none() {
            socket = Some(crate::commands::jobs::job_daemon_socket(&owned.snapshot())?);
        }
        recovery_completion::request(socket.as_deref().expect("resolved socket"), command).await
    })
    .await?;
    Ok((exit, owned))
}

async fn recover_owned_job_locally_with_daemon(
    writer: &DurableLeaseWriter,
    daemon: impl AsyncFnMut(&str) -> anyhow::Result<String>,
) -> anyhow::Result<i32> {
    let ownership = writer
        .recovery_ownership
        .as_ref()
        .context("local recovery has no journal owner")?;
    ownership.verify()?;
    let before = writer.snapshot();
    // Selection happened before the child acquired the journal. Recheck the
    // freshly claimed snapshot so a new cancellation or unfinished source
    // obligation cannot turn a local admission into an SSH recovery attempt.
    anyhow::ensure!(
        rch_common::job_identity::local_terminal_settlement_candidate(&before),
        "local recovery requires exact retired delivery and settled worker obligations; journal retained"
    );
    let mut session = RecoverySession {
        recipe: load_recipe(writer)?,
        writer: writer.clone(),
    };
    let exit = session
        .recipe
        .returned
        .context("local recovery has no retained delivery result")?;
    if exit == 0 {
        // Reuse the original producer binding check, without opening any
        // released worker path or replacing absent legacy receipt evidence.
        session.retained_cargo_artifact_evidence()?;
    }
    writer.record_exit(exit)?;
    session.release_retired_staging()?;
    if !before.terminal_acknowledged {
        recovery_completion::finish(writer, daemon).await?;
    }
    ownership.verify()?;
    Ok(exit)
}

async fn recover_owned_job(
    writer: &DurableLeaseWriter,
    abandon_lost_results: bool,
) -> anyhow::Result<i32> {
    // The recipe is reloaded after claim. Persist extensions before collection
    // so a subsequent retry keeps them even without the invocation config.
    if !abandon_lost_results && !writer.snapshot().terminal_acknowledged {
        let config = crate::config::load_config()?;
        let mut session = RecoverySession {
            recipe: load_recipe(writer)?,
            writer: writer.clone(),
        };
        if session.recipe.returned.is_none() && !session.recipe.outputs_given_up {
            session.apply_retrieval_config(&config.transfer)?;
        }
    }
    // Resolve lazily: an acknowledged cancellation reconciles worker metadata,
    // but does not need to reopen completed daemon accounting. Ordinary
    // acknowledged delivery remains a local operation.
    let mut socket = None;
    Box::pin(recover_owned_job_with_daemon(
        writer,
        abandon_lost_results,
        async |command: &str| {
            if socket.is_none() {
                socket = Some(crate::commands::jobs::job_daemon_socket(
                    &writer.snapshot(),
                )?);
            }
            recovery_completion::request(socket.as_deref().expect("resolved socket"), command).await
        },
    ))
    .await
}

/// Recover only the original opt-in invocation, then return its durable stdout.
/// An ordinary job cannot acquire a Cargo output contract after execution.
pub(crate) async fn recover_job_cargo_json(
    writer: &DurableLeaseWriter,
) -> anyhow::Result<(i32, Option<Vec<u8>>, Vec<u8>)> {
    let owned = recovery_owner::claim(writer).await?;
    let writer = &owned;
    {
        let recipe = load_recipe(writer)?;
        anyhow::ensure!(
            recipe.execution_started
                && recipe.caller_json_policy.is_some()
                && recipe
                    .cargo_output_capture
                    .as_ref()
                    .is_some_and(CargoOutputCapture::caller_json_supported),
            "Cargo JSON recovery requires the original admitted opt-in named-binary invocation"
        );
    }
    let exit = Box::pin(recover_owned_job(writer, false)).await?;
    // Keep the same namespace and lock through acknowledgement and readback.
    let recipe = load_recipe(writer)?;
    let lease = writer.snapshot();
    anyhow::ensure!(
        lease.terminal_acknowledged
            && lease.exit_code == Some(exit)
            && recipe.returned == Some(exit)
            && recipe.retired
            && recipe.caller_json_policy.is_some(),
        "Cargo JSON recovery lacks its exact acknowledged delivery result"
    );
    let session = RecoverySession {
        recipe,
        writer: writer.clone(),
    };
    let stdout = if exit == 0 {
        anyhow::ensure!(
            session.recipe.exit_code == Some(0),
            "successful Cargo recovery contradicts its compiler completion"
        );
        let producer = session
            .recipe
            .cargo_stdout
            .as_ref()
            .context("successful Cargo recovery has no retained producer stdout")?;
        let delivery = session
            .recipe
            .caller_delivery
            .as_ref()
            .context("successful Cargo recovery has no retained caller delivery")?;
        Some(delivery.read(producer)?)
    } else if session
        .recipe
        .cargo_stdout
        .as_ref()
        .is_some_and(|receipt| receipt.exit_code != 0)
    {
        Some(session.failed_cargo_stdout()?)
    } else {
        // Compiler success with failed delivery must not advertise success.
        None
    };
    let diagnostics = session
        .recipe
        .cargo_stderr
        .as_ref()
        .context("Cargo recovery has no retained complete compiler stderr")?;
    anyhow::ensure!(
        session.recipe.exit_code == Some(diagnostics.exit_code),
        "recovered Cargo stderr contradicts its compiler completion"
    );
    let mut stderr = diagnostics.read()?;
    if let Some(filter) = &session.recipe.cargo_diagnostic_filter {
        filter.apply(&mut stderr);
    }
    writer
        .recovery_ownership
        .as_ref()
        .context("recovery has no journal owner")?
        .verify()?;
    Ok((exit, stdout, stderr))
}

#[cfg(test)]
async fn recover_job_with_daemon(
    writer: &DurableLeaseWriter,
    daemon: impl AsyncFnMut(&str) -> anyhow::Result<String>,
) -> anyhow::Result<i32> {
    let owned = recovery_owner::claim(writer).await?;
    let exit = Box::pin(recover_owned_job_with_daemon(&owned, false, daemon)).await?;
    owned
        .recovery_ownership
        .as_ref()
        .context("recovery has no journal owner")?
        .verify()?;
    Ok(exit)
}

async fn retire_already_released_source_grant(
    session: &mut RecoverySession,
    writer: &DurableLeaseWriter,
    observed_exit: Option<i32>,
) -> anyhow::Result<i32> {
    retire_already_released_source_grant_with(session, writer, observed_exit, async |session| {
        session.reconcile_source_cancellation().await
    })
    .await
}

async fn retire_already_released_source_grant_with(
    session: &mut RecoverySession,
    writer: &DurableLeaseWriter,
    observed_exit: Option<i32>,
    mut reconcile: impl AsyncFnMut(&mut RecoverySession) -> anyhow::Result<()>,
) -> anyhow::Result<i32> {
    if let Some(exit) = observed_exit {
        session.completed(exit)?;
    }
    let retired_exit = if result_recovery::has_missing_results(&session.recipe) {
        EXIT_ARTIFACT_TRANSFER_FAILED
    } else if let Some(existing) = writer.snapshot().exit_code.filter(|code| *code != 0) {
        existing
    } else if observed_exit == Some(0) || session.recipe.exit_code == Some(0) {
        EXIT_ARTIFACT_TRANSFER_FAILED
    } else {
        observed_exit
            .or(session.recipe.exit_code)
            .unwrap_or(EXIT_BUILD_ERROR)
    };
    tracing::warn!(
        identity = %session.recipe.identity,
        worker = %session.recipe.worker.id,
        ?observed_exit,
        retired_exit,
        "source grant was already released before outputs were returned; retiring lease without reopening worker paths"
    );
    if !session.recipe.tree_retired {
        session.tree_retired()?;
    }
    if !session.recipe.pair_released {
        session.pair_released()?;
    }
    if !session.recipe.sources_released {
        session.sources_released()?;
    }
    session.returned(retired_exit)?;
    // Cancellation may have durably released the worker before the process
    // died between sources_released and returned. Complete its remaining
    // metadata obligation before the retirement/acknowledgement gates.
    reconcile(session).await?;
    session.retired()?;
    session.discard_completion_receipts().await;
    Ok(retired_exit)
}

async fn settle_already_released_source_grant(
    session: &mut RecoverySession,
    writer: &DurableLeaseWriter,
    observed_exit: Option<i32>,
) -> anyhow::Result<Option<i32>> {
    if session.recipe.returned.is_some()
        || session.recipe.source_roots.is_empty()
        || (session.recipe.retained_root.is_some() && !session.recipe.tree_retired)
    {
        return Ok(None);
    }
    let worker = session.recipe.worker.clone();
    let namespace = session.bind_source_namespace().await?;
    if !session.recipe.sources_released
        && !super::super::ssh::remote_source_authority_was_released(
            &worker,
            &session.recipe.source_roots,
            &session.recipe.identity,
            namespace,
        )
        .await?
    {
        return Ok(None);
    }
    if !session.recipe.pair_released
        && let Some((root, token)) = session.recipe.pair.clone()
        && !super::super::ssh::clean_overlay_source_pair_was_released(
            &worker, &root, &token, namespace,
        )
        .await?
    {
        return Ok(None);
    }
    retire_already_released_source_grant(session, writer, observed_exit)
        .await
        .map(Some)
}

/// Whether a local `session.publish` error in detached recovery (`recover_owned_job_with_daemon`)
/// is a permanent local output-tree / `.rch-return` refusal that cannot improve on retry.
///
/// Transient or environmental errors (cancellation, lock contention, alias race while waiting
/// for the lock, storage exhaustion, or journal write failures) return `false` so recovery
/// keeps the source claim and remains retryable. Permanent local output-tree refusals
/// (e.g. a dangling symlink in `phase.local`, a pre-`96ca9bf3` `0644` `.rch-return-<id>`
/// temporary, a symlinked ancestor inside the output root, or conflicting local ownership)
/// return `true` so `recover_owned_job_with_daemon` can retire the build as
/// `EXIT_ARTIFACT_TRANSFER_FAILED`, release the worker source claim, and retain the staged
/// outputs locally (`bd-7e3bt`).
fn publication_failure_is_terminal_in_recovery(error: &anyhow::Error) -> bool {
    if crate::config::is_artifact_verification_error(error) {
        return true;
    }
    if error.is::<publication_runtime::PublicationCancelled>() {
        return false;
    }
    let detail = format!("{error:#}");
    const TERMINAL_REFUSALS: &[&str] = &[
        "cannot resolve existing output root entry ",
        "output publication root has a non-directory component:",
        "output publication requires a Unix directory path:",
        "retained output is not a private partial copy or a complete correctly-permissioned copy",
        "retained publication copy is not the exact staged prefix",
        "publication copy identity, length, permissions or links changed",
        "publication copy directory changed",
        "retained publication prefix changed during validation",
        "publication copy changed before writable open",
        "retained temporary is not a regular file",
        "retained output temporary is not a regular file:",
        "retained output temporary permissions or links changed:",
        "retained output temporary permissions changed",
        "held retained temporary permissions differ from staged output",
        "prepared output is not a regular file",
        "prepared output identity, permissions or links changed",
        "prepared output bytes changed:",
        "prepared output length changed",
        "output ownership changed at ",
        "interrupted output publication cannot prove ownership at ",
        "output changed while publishing ",
        "output is not a regular file:",
        "output ancestor is a symlink:",
        "output ancestor is not a directory:",
        "output ancestor escaped its phase root",
        "output parent is not a directory",
        "output publication requires a root-relative file path",
        "internal source archive has a pending publication",
        "outside the artifact policy",
    ];
    TERMINAL_REFUSALS
        .iter()
        .any(|needle| detail.contains(needle))
}

async fn recover_owned_job_with_daemon(
    writer: &DurableLeaseWriter,
    abandon_lost_results: bool,
    daemon: impl AsyncFnMut(&str) -> anyhow::Result<String>,
) -> anyhow::Result<i32> {
    recover_owned_job_with_reconciliation(writer, abandon_lost_results, daemon, async |session| {
        session.discover_terminal_source_cancellation().await?;
        session.reconcile_source_cancellation().await
    })
    .await
}

async fn recover_owned_job_with_reconciliation(
    writer: &DurableLeaseWriter,
    abandon_lost_results: bool,
    daemon: impl AsyncFnMut(&str) -> anyhow::Result<String>,
    reconcile: impl AsyncFnMut(&mut RecoverySession) -> anyhow::Result<()>,
) -> anyhow::Result<i32> {
    let exit = Box::pin(recover_owned_job_until_retired(
        writer,
        abandon_lost_results,
    ))
    .await?;
    finish_recovered_delivery_with(writer, exit, daemon, reconcile).await
}

/// Every detached recovery outcome passes this boundary. A legacy cancellation
/// can have retired its resources and returned a failure before its process
/// died or daemon accounting failed. Discover/checkpoint that worker obligation
/// before acknowledgement removes the lease from background recovery selection.
/// Existing terminal retries use the same proof without reopening accounting.
async fn finish_recovered_delivery_with(
    writer: &DurableLeaseWriter,
    exit: i32,
    mut daemon: impl AsyncFnMut(&str) -> anyhow::Result<String>,
    mut reconcile: impl AsyncFnMut(&mut RecoverySession) -> anyhow::Result<()>,
) -> anyhow::Result<i32> {
    let ownership = writer
        .recovery_ownership
        .as_ref()
        .context("recovery completion has no journal owner")?;
    ownership.verify()?;
    let before = writer.snapshot();
    let recipe = load_recipe(writer)?;
    anyhow::ensure!(
        recipe.retired
            && recipe.returned == Some(exit)
            && recipe.source_resources_retired()
            && recipe.build_id > 0
            && !recipe.worker.id.as_str().is_empty()
            && before.state != rch_common::job_identity::JobLifecycleState::FailedBeforeAdmission
            && (!before.terminal_acknowledged
                || (before.state == rch_common::job_identity::JobLifecycleState::Finished
                    && before.exit_code == Some(exit))),
        "recovery completion contradicts exact delivery or applicable resource retirement"
    );
    writer.record_exit(exit)?;
    let mut session = RecoverySession {
        recipe,
        writer: writer.clone(),
    };
    reconcile(&mut session).await?;
    ownership.verify()?;
    let after = writer.snapshot();
    anyhow::ensure!(
        after.identity == before.identity
            && after.worker_id == before.worker_id
            && after.exit_code == Some(exit)
            && after.terminal_acknowledged == before.terminal_acknowledged,
        "recovery completion changed during source reconciliation"
    );
    session.release_retired_staging()?;
    if !before.terminal_acknowledged {
        recovery_completion::finish(writer, &mut daemon).await?;
    }
    ownership.verify()?;
    Ok(exit)
}

/// Read the completion receipt of a dead job. The read first syncs the receipt,
/// and on a stalled disk that can outlast the read's own limit. The sync goes
/// on at the worker, so the next read is quick, while the next recovery starts
/// ten minutes or more later, when the disk may well be behind again.
async fn read_dead_job_completion(
    pipeline: &TransferPipeline,
    worker: &WorkerConfig,
) -> anyhow::Result<Option<i32>> {
    let mut read = pipeline.read_recovery_completion(worker).await;
    for _ in 0..2 {
        let timed_out = read.as_ref().is_err_and(|error| {
            error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::TimedOut)
        });
        if !timed_out {
            break;
        }
        read = pipeline.read_recovery_completion(worker).await;
    }
    read
}

async fn recover_owned_job_until_retired(
    writer: &DurableLeaseWriter,
    abandon_lost_results: bool,
) -> anyhow::Result<i32> {
    // Hold one journal owner across the ENTIRE detached recovery, including
    // worker probes, source release and final daemon reservation reconciliation.
    // claim reloads the latest disk state after acquisition and never mistakes
    // an unverified wrapper for a dead one.
    writer
        .recovery_ownership
        .as_ref()
        .context("recovery has no journal owner")?
        .verify()?;
    let recipe = load_recipe(writer)?;
    let mut session = RecoverySession {
        recipe,
        writer: writer.clone(),
    };
    // Repeated automatic recovery cannot repair a lost local result root.
    // Still obtain the first worker outcome and never hold up cancellation,
    // retirement or daemon acknowledgement for a finished delivery.
    let abandoned = if abandon_lost_results {
        Some(session.recipe.lost_result_destination().context(
            "--abandon-lost-results requires an unfinished mapped job with a confirmed lost destination",
        )?)
    } else {
        if session.recipe.exit_code.is_some()
            && let Some(loss) = session.recipe.lost_result_destination()
        {
            anyhow::bail!(
                "mapped result destination lost ({loss:?}); restore the original directory or \
                 give up outstanding results with rch jobs recover {} --abandon-lost-results",
                session.recipe.wrapper_id
            );
        }
        None
    };
    // Validate present producer custody before successful terminal
    // shortcut. These branches may only use local original evidence: a
    // released worker path is never reopened and an absent legacy receipt
    // remains absent. Retain the same verified bytes for unfinished recovery.
    // A recorded failed delivery must still reconcile/release its ownership;
    // it advertises no successful artifact or SDK evidence to borrow.
    let retained_cargo_evidence = if session.recipe.exit_code == Some(0)
        && session.recipe.returned.is_none_or(|exit| exit == 0)
        && !session.recipe.outputs_given_up
    {
        session.retained_cargo_artifact_evidence()?
    } else {
        None
    };
    let lease = writer.snapshot();
    if lease.terminal_acknowledged {
        let exit = session
            .recipe
            .returned
            .context("terminal recovery lacks a delivery result")?;
        anyhow::ensure!(
            session.recipe.retired
                && lease.state == rch_common::job_identity::JobLifecycleState::Finished
                && lease.exit_code == Some(exit)
                && (session.recipe.source_roots.is_empty() || session.recipe.sources_released)
                && (session.recipe.pair.is_none() || session.recipe.pair_released)
                && (session.recipe.retire_root.is_none() || session.recipe.tree_retired),
            "terminal recovery contradicts its retained delivery/retirement evidence"
        );
        return Ok(exit);
    }
    if session.recipe.retired {
        // Source/tree/pair work is already checkpointed. The common completion
        // boundary validates that proof and settles remaining metadata before
        // daemon acknowledgement, including a retry with a pending obligation.
        return session
            .recipe
            .returned
            .context("retired recovery lacks a delivery result");
    }
    if session.recipe.source_sync_complete() {
        session.finish_source_sync().await?;
        return Ok(0);
    }
    if !session.recipe.execution_started {
        // A cancellation that stopped halfway has already recorded its code.
        let exit = session.recipe.returned.unwrap_or(EXIT_BUILD_ERROR);
        cancel_preparation(writer, exit).await?;
        return Ok(exit);
    }
    if let Some(exit) = session.recipe.returned {
        session.retire_returned().await?;
        return Ok(exit);
    }
    if let Some(exit) = session.resume_retired_source_pair_cancellation().await? {
        return Ok(exit);
    }
    if session.recipe.sources_released
        && (session.recipe.pair.is_none() || session.recipe.pair_released)
        && (session.recipe.retained_root.is_none() || session.recipe.tree_retired)
    {
        return retire_already_released_source_grant(&mut session, writer, None).await;
    }
    let worker = session.recipe.worker.clone();
    let namespace = session.bind_source_namespace().await?;
    let base = TransferPipeline::new(
        session.recipe.project_root.clone(),
        "recovery".into(),
        session.recipe.identity.clone(),
        session.recipe.transfer.clone(),
    );
    let base = session.completion_pipeline(base);
    let Some(mut exit) = read_dead_job_completion(&base, &worker).await? else {
        anyhow::ensure!(
            abandoned.is_none(),
            "worker completion is unconfirmed; cannot abandon outstanding results"
        );
        // A supervisor that died without its receipt (worker reboot, OOM,
        // kill) never writes one, and waiting for it kept the lease's source
        // claim fencing the worker forever. When the probe proves the
        // execution is gone, retire it as a failed build: nothing is replayed.
        if !session.recipe.source_roots.is_empty()
            && super::super::ssh::remote_execution_lost(
                &worker,
                &session.recipe.identity,
                &session.recipe.completion,
                namespace,
            )
            .await?
        {
            if let Some(retired_exit) =
                settle_already_released_source_grant(&mut session, writer, None).await?
            {
                return Ok(retired_exit);
            }
            tracing::warn!(
                identity = %session.recipe.identity,
                worker = %worker.id,
                "remote execution ended without a completion receipt; retiring it as failed"
            );
            cancel_source_grant(session, EXIT_BUILD_ERROR).await?;
            return Ok(EXIT_BUILD_ERROR);
        }
        // This observation is expected when a wrapper dies before its worker
        // settles. Keep the source claim and retry without replaying the job.
        // The daemon distinguishes this typed pending state from failures so
        // an early safe probe does not impose a ten-minute failure backoff.
        return Err(rch_common::job_recovery::WorkerSettlementPending.into());
    };
    // A legacy cancellation can stop before finish-cancel or lose its
    // completed receipt to retention. Its exact marker still denies normal
    // recovery. This completion proves the execution ended, but only the
    // drained cancellation protocol below can grant cleanup and retire it.
    if session
        .checkpoint_completed_source_cancellation_with(exit, async |worker, roots, identity| {
            super::super::ssh::remote_source_intent_has_cancellation(
                worker, roots, identity, namespace,
            )
            .await
        })
        .await?
    {
        tracing::warn!(
            identity = %session.recipe.identity,
            worker = %worker.id,
            remote_exit = exit,
            "resuming source cancellation after execution; retiring it as failed without collecting outputs"
        );
        cancel_source_grant(session, EXIT_BUILD_ERROR).await?;
        return Ok(EXIT_BUILD_ERROR);
    }
    if let Some(retired_exit) =
        settle_already_released_source_grant(&mut session, writer, Some(exit)).await?
    {
        return Ok(retired_exit);
    }
    let (mut pair, mut sources) = session.recover_execution_locks(namespace).await?;
    let base = base.with_source_authority_in(session.recipe.identity.clone(), namespace)?;
    session.completed(exit)?;
    if let Some(loss) = abandoned {
        sources.ensure_held()?;
        if let Some(pair) = pair.as_mut() {
            pair.ensure_held()?;
        }
        session.abandon_lost_results(loss)?;
        session.retire_returned_holding(Some(sources), pair).await?;
        return Ok(EXIT_ARTIFACT_TRANSFER_FAILED);
    }
    if session.recipe.outputs_given_up {
        let exit = session.recipe.exit_without_outputs(exit);
        session.returned(exit)?;
        session.retire_returned_holding(Some(sources), pair).await?;
        return Ok(exit);
    }
    let command_exit = exit;
    let mut rejected_go_coverage = false;
    let go_coverage_present = match session.collect_go_coverage(&base, &worker).await {
        Ok(present) => present,
        Err(error) if error.is::<GoCoverageEvidenceRejected>() => {
            let _ = writeln!(
                std::io::stderr().lock(),
                "[RCH] recovered Go coverage evidence was rejected: {error:#}; \
                 no report published (exit {EXIT_ARTIFACT_TRANSFER_FAILED})"
            );
            rejected_go_coverage = true;
            exit = EXIT_ARTIFACT_TRANSFER_FAILED;
            false
        }
        Err(error) => return Err(error),
    };
    // A failed graph probe must not withhold separately declared reports.
    // Publish those phases below, then retain this retryable discovery error
    // before retirement can release the source grant or completion receipt.
    let build_output_error = session
        .collect_build_system_outputs(&base, &worker)
        .await
        .err();
    session.collect_cargo_stderr(&base, &worker).await?;
    // A wrapper can disappear after Cargo finishes but before it records the
    // output set locally. Re-read the complete same-attempt receipt; never
    // rerun Cargo and never silently downgrade to the old glob-only policy.
    let mut rejected_cargo_evidence = false;
    if command_exit == 0 && session.needs_cargo_artifact_evidence() {
        let root = session
            .cargo_artifact_remote_root()
            .context("captured Cargo recovery has no output root")?
            .to_owned();
        // Transport failure remains retryable. A complete but invalid Cargo
        // receipt cannot improve by repeating collection, so retire that
        // attempt as a delivery failure while retaining its receipt/stage.
        let evidence = if let Some(retained) = retained_cargo_evidence {
            Ok(retained)
        } else if let Some(policy) = session.recipe.caller_json_policy.as_ref() {
            // The generic recovery pipeline is not the executed source root.
            // Restore only the exact opt-in path persisted before execution.
            base.clone()
                .with_remote_path_override(
                    policy
                        .root()
                        .to_str()
                        .context("persisted Cargo source root is not UTF-8")?,
                )
                .read_cargo_stdout_evidence(&worker, &root, 0)
                .await
        } else {
            base.read_cargo_artifact_evidence(&worker, &root).await
        };
        match evidence {
            Ok(evidence) => {
                if let Err(error) = session.install_complete_cargo_evidence(&evidence) {
                    if !error.is::<CargoOutputContractRejected>() {
                        return Err(error);
                    }
                    let _ = writeln!(
                        std::io::stderr().lock(),
                        "[RCH] recovered Cargo output evidence is invalid: {error:#}; \
                         no build artifacts published (exit {EXIT_ARTIFACT_TRANSFER_FAILED})"
                    );
                    rejected_cargo_evidence = true;
                }
            }
            Err(error) if error.is::<crate::transfer::CargoArtifactEvidenceRejected>() => {
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "[RCH] recovered Cargo output evidence was rejected: {error:#}; \
                     no build artifacts published (exit {EXIT_ARTIFACT_TRANSFER_FAILED})"
                );
                rejected_cargo_evidence = true;
            }
            Err(error) if base.remote_path_absent(&worker, &root).await? => {
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "[RCH] recovered Cargo output root is gone ({root}): {error:#}; \
                     no build artifacts published (exit {EXIT_ARTIFACT_TRANSFER_FAILED})"
                );
                rejected_cargo_evidence = true;
            }
            Err(error) => return Err(error),
        }
        if rejected_cargo_evidence {
            exit = EXIT_ARTIFACT_TRANSFER_FAILED;
        }
    } else if let Some(retained) = retained_cargo_evidence {
        session.install_complete_cargo_evidence(&retained)?;
    }
    if command_exit != 0
        && let Some(policy) = &session.recipe.caller_json_policy
    {
        if session.recipe.cargo_stdout.is_none() {
            let source = policy
                .root()
                .to_str()
                .context("persisted Cargo source root is not UTF-8")?
                .to_owned();
            session
                .collect_failed_cargo_stdout(&base, &worker, &source, command_exit)
                .await?;
        } else {
            session.failed_cargo_stdout()?;
        }
    }
    for index in 0..session.recipe.phases.len() {
        let phase = session.recipe.phases[index].clone();
        if phase.complete
            || (((command_exit != 0 && !(go_coverage_present && phase.name == "project"))
                || rejected_go_coverage
                || rejected_cargo_evidence
                || build_output_error.is_some())
                && phase.result_dir.is_none())
        {
            continue;
        }
        sources.ensure_held()?;
        if let Some(pair) = pair.as_mut() {
            pair.ensure_held()?;
        }
        let pipeline = base
            .clone()
            .with_remote_path_override(phase.remote.clone())
            .with_retrieval_reference_root(phase.local.clone())
            .with_local_root(session.stage(index));
        session.prepare_staging(index)?;
        if phase.result_dir.is_some() {
            // The completion receipt and recovered source grant above fence
            // the producer. Absence is now a failed output contract, not an
            // endlessly retryable transfer. Still collect other result dirs.
            if !result_recovery::collect_result(&mut session, index, &pipeline, &worker).await? {
                exit = EXIT_ARTIFACT_TRANSFER_FAILED;
                continue;
            }
        } else {
            if phase.output_gate
                && !session.recipe.allow_foreign
                && kind_has_enumerable_output_contract(session.recipe.kind)
            {
                let preflight = preflight_artifact_platform(
                    &pipeline,
                    &worker,
                    &phase.patterns,
                    phase.custom_target,
                    &session.recipe.expected_triple,
                    session.recipe.pinned_triple.as_deref(),
                )
                .await;
                match preflight {
                    Ok(Some(_)) if session.recipe.program_run => {
                        // bd-l6y0x, as on the live path: the program's exit
                        // status stands; its executable stays on the worker.
                        let _ = writeln!(
                            std::io::stderr().lock(),
                            "[RCH] cargo run finished on {}; its executable was built for the \
                             worker's platform, not {}, so it stays on the worker and the local \
                             target directory was not updated ({}).",
                            worker.id,
                            session.recipe.expected_triple,
                            ErrorCode::BuildArtifactForeignTarget.code_string(),
                        );
                        break;
                    }
                    Ok(Some(rejection)) => {
                        let _ = writeln!(std::io::stderr().lock(), "[RCH] {rejection}");
                        exit = EXIT_ARTIFACT_TRANSFER_FAILED;
                        break;
                    }
                    Ok(None) => {}
                    Err(error) if pipeline.remote_path_absent(&worker, &phase.remote).await? => {
                        let _ = writeln!(
                            std::io::stderr().lock(),
                            "[RCH] recovered output root is gone before platform preflight: {error:#}"
                        );
                        exit = EXIT_ARTIFACT_TRANSFER_FAILED;
                        break;
                    }
                    Err(error) => return Err(error),
                }
            }
            let retrieved = match pipeline.retrieve_artifacts(&worker, &phase.patterns).await {
                Ok(retrieved) => retrieved,
                // Outputs whose remote tree is gone (e.g. a GC'd target pool)
                // can never come back: failing here stranded the job and its
                // worker-side source claim on every retry. Like a rejected
                // output set, it is a terminal build failure.
                Err(error) if pipeline.remote_path_absent(&worker, &phase.remote).await? => {
                    let _ = writeln!(
                        std::io::stderr().lock(),
                        "[RCH] recovered outputs are gone from the worker ({}): {error:#}; \
                         treating the recovered build as failed (exit {EXIT_ARTIFACT_TRANSFER_FAILED})",
                        phase.remote
                    );
                    exit = EXIT_ARTIFACT_TRANSFER_FAILED;
                    break;
                }
                Err(error) => return Err(error),
            };
            if let Err(error) = session.verify_native_outputs(index) {
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "[RCH] recovered native outputs are incomplete: {error:#}; \
                     no build artifacts published (exit {EXIT_ARTIFACT_TRANSFER_FAILED})"
                );
                exit = EXIT_ARTIFACT_TRANSFER_FAILED;
                break;
            }
            if phase.output_gate {
                // A rejected output set is a terminal build failure, exactly
                // as on the live path, not a recovery error: the remote outputs
                // never change, so an error would strand source ownership on
                // every retry. Publish nothing further, then retire normally.
                let rejection = if let Err(error) = session.verify_cargo_outputs(index) {
                    Some(format!("recovered Cargo outputs are incomplete: {error:#}"))
                } else if verified_zero_outputs_after_cargo_receipt(
                    &retrieved.manifest_regular_files,
                    retrieved.matched_regular_files,
                    session.recipe.kind,
                    phase.custom_target,
                    session.recipe.pinned_triple.as_deref(),
                    phase.cargo_outputs.as_ref(),
                ) || (session.recipe.package_archive
                    && retrieved.matched_regular_files == Some(0))
                {
                    Some("recovered transfer matched zero expected outputs".to_owned())
                } else if !session.recipe.allow_foreign
                    && kind_has_enumerable_output_contract(session.recipe.kind)
                {
                    let foreign = foreign_target_artifacts(
                        &session.stage(index),
                        &retrieved.manifest_regular_files,
                        phase.custom_target,
                        &session.recipe.expected_triple,
                        session.recipe.pinned_triple.as_deref(),
                    );
                    (!foreign.is_empty()).then(|| {
                        format!(
                            "recovered outputs target a foreign platform: {}",
                            describe_findings(&foreign)
                        )
                    })
                } else {
                    None
                };
                if let Some(rejection) = rejection {
                    let _ = writeln!(
                        std::io::stderr().lock(),
                        "[RCH] {rejection}; treating the recovered build as failed \
                         (exit {EXIT_ARTIFACT_TRANSFER_FAILED})"
                    );
                    exit = EXIT_ARTIFACT_TRANSFER_FAILED;
                    break;
                }
            }
        }
        if let Err(error) = session.publish(&phase.name).await {
            if !publication_failure_is_terminal_in_recovery(&error) {
                return Err(error);
            }
            let _ = writeln!(
                std::io::stderr().lock(),
                "[RCH] recovered output publication refused ({}): {error:#}; \
                 treating the recovered build as failed (exit {EXIT_ARTIFACT_TRANSFER_FAILED})",
                phase.name
            );
            exit = EXIT_ARTIFACT_TRANSFER_FAILED;
            break;
        }
    }
    if let Some(error) = build_output_error {
        return Err(error.context("build output discovery remains pending after result collection"));
    }
    // Publication is the durable terminal boundary. Retirement can be retried
    // independently and must never cause a second output write.
    session.returned(exit)?;
    session.prepare_caller_delivery().await?;
    session.retire_source_tree(&base).await?;
    if let Some(pair) = pair.take() {
        pair.release().await?;
    }
    session.pair_released()?;
    sources.release().await?;
    session.sources_released()?;
    session.retired()?;
    session.discard_completion_receipts().await;
    Ok(exit)
}

/// Exercise the same durable publication boundary with real Cargo records from
/// the selector's owned fixture, without running Cargo a second time here.
#[cfg(test)]
pub(crate) async fn assert_cargo_fixture_publication(
    kind: CompilationKind,
    command: &str,
    stdout: &[u8],
    remote_root: &Path,
    custom_target: bool,
) {
    tests::assert_cargo_fixture_publication(kind, command, stdout, remote_root, custom_target)
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use rch_common::test_guard;

    fn admitted_preparation_fixture() -> (tempfile::TempDir, DurableLeaseWriter, WorkerConfig) {
        // Retain construction failures too; calling keep only after setup
        // succeeds lets a panic delete evidence through TempDir's destructor.
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let worker = WorkerConfig {
            id: WorkerId::new("source-recovery"),
            host: "unreachable.invalid".into(),
            user: "worker".into(),
            identity_file: "/unused/test-key".into(),
            remote_base: None,
            total_slots: 1,
            priority: 100,
            tags: Vec::new(),
            tools: Vec::new(),
        };
        let writer = DurableLeaseWriter {
            path: directory.path().join("lease.json"),
            recovery_ownership: None,
            lease: Arc::new(Mutex::new(DurableJobLease::new(
                JobIdentity::new_local(),
                std::process::id(),
                None,
                None,
                0,
                false,
                false,
                "test-command-fingerprint".into(),
            ))),
        };
        writer.admit(41, &worker.id).unwrap();
        (directory, writer, worker)
    }

    fn preparation_fixture() -> (tempfile::TempDir, DurableLeaseWriter, WorkerConfig) {
        preparation_fixture_with_identity("abc123")
    }

    fn preparation_fixture_with_identity(
        identity: &str,
    ) -> (tempfile::TempDir, DurableLeaseWriter, WorkerConfig) {
        let (directory, writer, worker) = admitted_preparation_fixture();
        RecoverySession::begin(
            &writer,
            &worker,
            vec!["/data/projects/source-recovery".into()],
            None,
            None,
            None,
            TransferConfig::default(),
            directory.path().to_owned(),
            identity.into(),
        )
        .unwrap();
        (directory, writer, worker)
    }

    fn fresh_results_fixture() -> (
        tempfile::TempDir,
        RecoverySession,
        rch_common::job_results::JobResultsPreparationRequest,
    ) {
        let (directory, writer, worker) = admitted_preparation_fixture();
        let remote = "/data/projects/source-recovery";
        let result_dirs = vec![PathBuf::from("reports"), PathBuf::from("out/shards")];
        let request =
            crate::hook::fresh_job_results::request(remote, remote, &result_dirs).unwrap();
        let roots = vec![remote.to_owned(), request.retention_root.clone()];
        RecoverySession::begin(
            &writer,
            &worker,
            roots.clone(),
            None,
            None,
            None,
            TransferConfig::default(),
            directory.path().to_owned(),
            "abc123".into(),
        )
        .unwrap();
        let pipeline = TransferPipeline::new(
            directory.path().to_owned(),
            "fresh-result-recovery".into(),
            "fresh-result-recovery".into(),
            TransferConfig::default(),
        )
        .with_remote_path_override(remote);
        let session = RecoverySession::prepare(
            &writer,
            &worker,
            &pipeline,
            roots,
            None,
            None,
            None,
            TransferConfig::default(),
            directory.path().to_owned(),
            None,
            Some(CompilationKind::Job),
            "./run-gate",
            &result_dirs,
            "abc123".into(),
        )
        .unwrap();
        (directory, session, request)
    }

    /// bd-l6y0x: recovery must give a `cargo run` the same answer as the live
    /// path, so the recipe records it before execution; builds never qualify.
    #[test]
    fn prepared_recipe_records_cargo_run_for_platform_rejection_recovery() {
        for (command, expected) in [
            ("cargo run -q -p app -- --version", true),
            ("cargo r --release", true),
            ("cargo build -p app", false),
            ("cargo build --bin run", false),
        ] {
            let (directory, writer, worker) = preparation_fixture();
            let remote_source = "/data/projects/source-recovery";
            let pipeline = TransferPipeline::new(
                directory.path().to_owned(),
                "program-run-recovery".into(),
                "program-run-recovery".into(),
                TransferConfig::default(),
            )
            .with_remote_path_override(remote_source);
            let session = RecoverySession::prepare(
                &writer,
                &worker,
                &pipeline,
                vec![remote_source.into()],
                None,
                None,
                None,
                TransferConfig::default(),
                directory.path().to_owned(),
                None,
                Some(CompilationKind::CargoBuild),
                command,
                &[],
                "abc123".into(),
            )
            .unwrap();
            let restored: RecoveryRecipe = serde_json::from_value(
                writer.snapshot().recovery.expect("persisted output policy"),
            )
            .unwrap();
            assert_eq!(session.recipe.program_run, expected, "{command}");
            assert_eq!(restored.program_run, expected, "{command}");
        }
    }

    /// bd-bwjhf: only a caller who asks for Cargo's JSON with its own paths
    /// gets the library of a package, and then from wherever Cargo keeps it.
    #[cfg(unix)]
    #[test]
    fn caller_json_attaches_the_library_capture_an_ordinary_build_does_not_have() {
        let (directory, writer, worker) = preparation_fixture();
        std::fs::write(
            directory.path().join("Cargo.toml"),
            "[package]\nname='kit'\nversion='0.1.0'\n[lib]\nname='renamed'\n",
        )
        .unwrap();
        let source = "/data/projects/source-recovery";
        let target = "/data/projects/source-recovery/target";
        let pipeline = TransferPipeline::new(
            directory.path().to_owned(),
            "caller-library".into(),
            "caller-library".into(),
            TransferConfig::default(),
        )
        .with_remote_path_override(source)
        .with_remote_cargo_target_dir_override(target)
        .with_disk_budget(Some(rch_common::BuildDiskBudget {
            max_growth_bytes: 4096,
            min_free_bytes: 1024,
            uncapped_growth_bytes: None,
            growth_limit_bytes: None,
            warm_policy: None,
        }));
        let kind = Some(CompilationKind::CargoBuild);
        let command = "cargo build --lib -p kit --message-format=json";
        let mut session = RecoverySession::prepare(
            &writer,
            &worker,
            &pipeline,
            vec![source.into()],
            None,
            None,
            None,
            TransferConfig::default(),
            directory.path().to_owned(),
            Some(&directory.path().join("target")),
            kind,
            command,
            &[],
            "abc123".into(),
        )
        .unwrap();
        assert!(session.cargo_output_capture().is_none());
        let packages = cargo_bins::caller_packages(kind, command).unwrap();
        let request = |session: &mut RecoverySession| {
            session.request_caller_json(
                &pipeline,
                Path::new(source),
                directory.path(),
                packages.clone(),
            )
        };
        assert!(request(&mut session).is_err(), "nothing was captured");
        assert!(
            session
                .capture_for_caller_json(kind, "cargo build --lib --message-format=json")
                .is_err(),
            "the package is not named"
        );
        session.capture_for_caller_json(kind, command).unwrap();
        request(&mut session).unwrap();
        session.starting_execution().unwrap();
        session.completed(0).unwrap();

        let mut session = reload_publication(&session);
        assert!(session.needs_cargo_artifact_evidence());
        let library = "debug/build/kit/af8f42529ad65965/out/librenamed-af8f42529ad65965.rlib";
        let record = serde_json::json!({
            "reason": "compiler-artifact",
            "package_id": format!("path+file://{source}#kit@0.1.0"),
            "manifest_path": format!("{source}/Cargo.toml"),
            "target": {"name": "renamed", "kind": ["lib"], "crate_types": ["lib"]},
            "profile": {"test": false},
            "filenames": [format!("{target}/{library}")],
            "executable": null,
            "fresh": false,
        });
        session
            .install_complete_cargo_evidence(&crate::transfer::CargoArtifactEvidence {
                stdout: format!("{record}\n{{\"reason\":\"build-finished\",\"success\":true}}\n")
                    .into_bytes(),
                remote_root: target.into(),
                remote_project_root: Some(source.into()),
            })
            .unwrap();
        let session = reload_publication(&session);
        assert_eq!(
            session.cargo_output_contract(true).unwrap().required_files,
            BTreeSet::from([PathBuf::from(library)])
        );
        assert!(
            session
                .cargo_artifact_patterns("target")
                .unwrap()
                .contains(&format!("+ {library}"))
        );
    }

    fn fresh_results_receipt(
        request: &rch_common::job_results::JobResultsPreparationRequest,
    ) -> rch_common::job_results::JobResultsPreparationResponse {
        use rch_common::job_results::{
            JobResultsPreparationResponse, JobResultsPreparationResult, PreviousResultDirectory,
            SCHEMA_VERSION,
        };
        JobResultsPreparationResponse {
            schema_version: SCHEMA_VERSION,
            request: request.clone(),
            results: request
                .result_dirs
                .iter()
                .map(|directory| JobResultsPreparationResult {
                    result_dir: directory.clone(),
                    previous: PreviousResultDirectory::Retained,
                    retained_path: Some(format!("{}/old/{directory}", request.retention_root)),
                })
                .collect(),
        }
    }

    #[test]
    fn fresh_job_results_require_durable_exact_receipt_before_execution() {
        let (_directory, mut session, request) = fresh_results_fixture();
        session.require_fresh_job_results(&request).unwrap();
        let mut restored = reload_publication(&session);
        let before = restored.writer.snapshot().recovery;
        assert!(restored.starting_execution().is_err());
        assert_eq!(restored.writer.snapshot().recovery, before);
        assert!(!restored.recipe.execution_started);

        let receipt = fresh_results_receipt(&request);
        let mut unrelated = receipt.clone();
        unrelated.results.reverse();
        assert!(restored.accept_fresh_job_results(&unrelated).is_err());
        assert_eq!(restored.writer.snapshot().recovery, before);
        restored.accept_fresh_job_results(&receipt).unwrap();
        let mut ready = reload_publication(&restored);
        assert_eq!(
            ready.recipe.fresh_job_results.as_ref().unwrap().receipt,
            Some(receipt.clone())
        );
        ready.starting_execution().unwrap();
        let mut started = reload_publication(&ready);
        assert!(started.recipe.execution_started);
        let before = started.writer.snapshot().recovery;
        assert!(started.accept_fresh_job_results(&receipt).is_err());
        assert!(started.require_fresh_job_results(&request).is_err());
        assert_eq!(started.writer.snapshot().recovery, before);
    }

    #[test]
    fn fresh_job_results_refuse_unbound_grants_outputs_and_platforms() {
        for invalid in ["grant", "output", "kind", "platform", "namespace"] {
            let (_directory, mut session, request) = fresh_results_fixture();
            match invalid {
                "grant" => session
                    .recipe
                    .source_roots
                    .retain(|root| root != &request.retention_root),
                "output" => session.recipe.phases[0].result_dir = Some("unrelated".into()),
                "kind" => session.recipe.kind = Some(CompilationKind::CargoBuild),
                "platform" => session.recipe.worker.tags.push("os:macos".into()),
                "namespace" => session.recipe.source_authority_namespace = None,
                _ => unreachable!(),
            }
            let before = session.writer.snapshot().recovery;
            assert!(
                session.require_fresh_job_results(&request).is_err(),
                "{invalid}"
            );
            assert!(session.recipe.fresh_job_results.is_none(), "{invalid}");
            assert_eq!(session.writer.snapshot().recovery, before, "{invalid}");
        }
    }

    #[test]
    fn fresh_job_results_recovery_refuses_missing_or_forged_execution_receipts() {
        for forge_receipt in [false, true] {
            let (_directory, mut session, request) = fresh_results_fixture();
            session.require_fresh_job_results(&request).unwrap();
            if forge_receipt {
                let receipt = fresh_results_receipt(&request);
                session.accept_fresh_job_results(&receipt).unwrap();
                session
                    .recipe
                    .fresh_job_results
                    .as_mut()
                    .unwrap()
                    .receipt
                    .as_mut()
                    .unwrap()
                    .results[0]
                    .retained_path = Some("/another/job".into());
            }
            session.recipe.execution_started = true;
            // Corrupt on-disk evidence must fail the normal decoder as well as
            // the full recovery loader; neither may reinterpret this as an
            // ordinary merge-style job after a client restart.
            session.persist().unwrap();
            assert!(load_recipe(&session.writer).is_err());
            assert!(
                publication_state::decode_recipe_value(
                    session.writer.snapshot().recovery.unwrap(),
                    None,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn fresh_job_results_cancelled_preparation_rejects_late_receipt() {
        let (_directory, mut session, request) = fresh_results_fixture();
        session.require_fresh_job_results(&request).unwrap();
        session.recipe.preparation_cancelled = true;
        session.persist().unwrap();
        let mut cancelled = reload_publication(&session);
        let before = cancelled.writer.snapshot().recovery;
        assert!(
            cancelled
                .accept_fresh_job_results(&fresh_results_receipt(&request))
                .is_err()
        );
        assert!(cancelled.starting_execution().is_err());
        assert_eq!(cancelled.writer.snapshot().recovery, before);
    }

    #[test]
    fn diagnostic_recovery_skips_automatic_artifacts_but_keeps_declared_results() {
        let _guard = test_guard!();
        for (kind, command) in [
            (CompilationKind::CargoCheck, "cargo check --workspace"),
            (
                CompilationKind::CargoClippy,
                "cargo clippy --all-targets -- -D warnings",
            ),
        ] {
            for forwarded_target in [false, true] {
                for declared_results in [false, true] {
                    let (directory, writer, worker) = preparation_fixture();
                    let remote_source = "/data/projects/source-recovery";
                    let target = directory.path().join("separate-target");
                    let result_dirs = if declared_results {
                        vec![PathBuf::from("reports")]
                    } else {
                        Vec::new()
                    };
                    let pipeline = TransferPipeline::new(
                        directory.path().to_owned(),
                        "diagnostic-recovery".into(),
                        "diagnostic-recovery".into(),
                        TransferConfig::default(),
                    )
                    .with_remote_path_override(remote_source);
                    let session = RecoverySession::prepare(
                        &writer,
                        &worker,
                        &pipeline,
                        vec![remote_source.into()],
                        None,
                        None,
                        None,
                        TransferConfig::default(),
                        directory.path().to_owned(),
                        forwarded_target.then_some(target.as_path()),
                        Some(kind),
                        command,
                        &result_dirs,
                        "abc123".into(),
                    )
                    .unwrap();
                    let restored: RecoveryRecipe = serde_json::from_value(
                        writer.snapshot().recovery.expect("persisted output policy"),
                    )
                    .unwrap();
                    for recipe in [&session.recipe, &restored] {
                        assert!(recipe.prepared);
                        assert_eq!(recipe.kind, Some(kind));
                        assert_eq!(recipe.source_roots, [remote_source]);
                        assert!(!recipe.sources_released);
                        assert!(!recipe.retired);
                        assert!(recipe.cargo_output_capture.is_none());
                        assert_eq!(recipe.phases.len(), usize::from(declared_results));
                        if declared_results {
                            let phase = &recipe.phases[0];
                            assert_eq!(phase.name, "result:reports");
                            assert_eq!(phase.result_dir.as_deref(), Some(Path::new("reports")));
                            assert_eq!(phase.local, directory.path());
                            assert_eq!(phase.remote, remote_source);
                            assert!(!phase.complete);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn worker_remote_base_recovery_keeps_source_authority_and_cwd_outputs_separate() {
        let _guard = test_guard!();
        let (directory, writer, mut worker) = admitted_preparation_fixture();
        let selected_base = "/Users/builder/.cache/rch";
        worker.remote_base = Some(selected_base.into());
        let transfer = TransferConfig {
            remote_base: selected_base.into(),
            max_transfer_time_ms: Some(138_000),
            ..TransferConfig::default()
        };
        let repository_root = directory.path().join("checkout");
        let spec = CleanOverlaySpec {
            repository_root: repository_root.clone(),
            invocation_directory: "crates/app/src".into(),
            base_commit: "a".repeat(40),
            tree_object: "b".repeat(40),
            overlay_paths: Vec::new(),
            overlay_deletions: Vec::new(),
            overlay_fingerprint: "c".repeat(64),
            overlay_copy: None,
            submodules: Vec::new(),
            dependencies: Vec::new(),
            primary_directory: None,
        };
        std::fs::create_dir_all(spec.invocation_root()).unwrap();
        let remote_source = "/Users/builder/.cache/rch/selected/app";
        let remote_target = "/Users/builder/.cache/rch/targets/subdirectory-pool";
        let source_roots = vec![remote_source.to_owned(), remote_target.to_owned()];
        let identity = "0123456789abcdef0123456789abcdef";
        RecoverySession::begin(
            &writer,
            &worker,
            source_roots.clone(),
            None,
            Some(remote_source.into()),
            None,
            transfer.clone(),
            spec.invocation_root(),
            identity.into(),
        )
        .unwrap();
        let source = TransferPipeline::new(
            repository_root,
            "subdirectory".into(),
            identity.into(),
            transfer.clone(),
        )
        .with_build_id(Some(41))
        .with_remote_path_override(remote_source)
        .with_remote_cargo_target_dir_override(remote_target);
        let remote_invocation_root = spec.remote_invocation_root(remote_source);
        let pipeline =
            invocation_execution_pipeline(source, &spec.invocation_root(), &remote_invocation_root);
        let remote_cwd = format!("{remote_source}/crates/app/src");
        assert_eq!(pipeline.remote_path(), remote_cwd);
        assert_eq!(pipeline.remote_cargo_target_dir(), remote_target);
        assert_eq!(
            pipeline.remote_pgid_file_path(),
            Some(TransferPipeline::remote_pgid_file_path_for_root(
                &remote_cwd,
                41
            ))
        );
        assert_ne!(
            pipeline.remote_pgid_file_path(),
            Some(TransferPipeline::remote_pgid_file_path_for_root(
                remote_source,
                41
            ))
        );
        let local_target = spec.invocation_root().join("../../../returned-target");
        let mut session = RecoverySession::prepare(
            &writer,
            &worker,
            &pipeline,
            source_roots.clone(),
            None,
            Some(remote_source.into()),
            None,
            transfer,
            spec.invocation_root(),
            Some(&local_target),
            Some(CompilationKind::CargoBuild),
            "cargo build --manifest-path ../Cargo.toml --target-dir ../../../returned-target",
            &["results".into()],
            identity.into(),
        )
        .unwrap();
        // Configuration reloads may extend retrieval time or move local staging,
        // but must never redirect the old worker grant or its completion marker.
        worker.remote_base = Some("/Volumes/new-worker-store/rch".into());
        let current = TransferConfig {
            remote_base: "/srv/new-dispatcher-store/rch".into(),
            max_transfer_time_ms: Some(900_000),
            ..TransferConfig::default()
        };
        session.apply_retrieval_config(&current).unwrap();
        let persisted = reload_publication(&session).recipe;
        assert_eq!(persisted.worker.remote_base.as_deref(), Some(selected_base));
        assert_ne!(persisted.worker.remote_base, worker.remote_base);
        assert_eq!(persisted.transfer.remote_base, selected_base);
        assert_ne!(persisted.transfer.remote_base, current.remote_base);
        assert_eq!(persisted.transfer.max_transfer_time_ms, Some(900_000));
        assert_eq!(
            persisted.completion,
            format!("{selected_base}/recovery-41-{identity}.done")
        );
        assert_eq!(persisted.project_root, spec.invocation_root());
        assert_eq!(persisted.source_roots, source_roots);
        assert_eq!(persisted.retire_root.as_deref(), Some(remote_source));
        let target = persisted
            .phases
            .iter()
            .find(|phase| phase.name == "target")
            .unwrap();
        assert_eq!(target.remote, remote_target);
        assert_eq!(target.local, local_target);
        let results = persisted
            .phases
            .iter()
            .find(|phase| phase.name == "result:results")
            .unwrap();
        assert_eq!(results.remote, remote_cwd);
        assert_eq!(results.local, spec.invocation_root());
        assert_eq!(results.result_dir.as_deref(), Some(Path::new("results")));
    }

    #[test]
    fn an_in_place_build_keeps_its_receipt_on_the_workers_own_base() {
        let _guard = test_guard!();
        let identity = "0123456789abcdef0123456789abcdef";
        let source = "/Users/builder/projects/app";
        // An in-place source leaves the transfer base at the dispatcher's
        // global value, which a Mac worker may not have at all.
        let transfer = TransferConfig {
            remote_base: "/data/tmp/rch".into(),
            ..TransferConfig::default()
        };
        for (worker_base, expected) in [
            (Some("/Volumes/store/rch/"), "/Volumes/store/rch"),
            (None, "/data/tmp/rch"),
        ] {
            let (directory, writer, mut worker) = admitted_preparation_fixture();
            worker.remote_base = worker_base.map(Into::into);
            let expected = format!("{expected}/recovery-41-{identity}.done");
            RecoverySession::begin(
                &writer,
                &worker,
                vec![source.into()],
                None,
                None,
                None,
                transfer.clone(),
                directory.path().to_path_buf(),
                identity.into(),
            )
            .unwrap();
            assert_eq!(load_recipe(&writer).unwrap().completion, expected);
            let pipeline = TransferPipeline::new(
                directory.path().to_path_buf(),
                "app".into(),
                identity.into(),
                transfer.clone(),
            )
            .with_build_id(Some(41))
            .with_remote_path_override(source);
            let session = RecoverySession::prepare(
                &writer,
                &worker,
                &pipeline,
                vec![source.into()],
                None,
                None,
                None,
                transfer.clone(),
                directory.path().to_path_buf(),
                None,
                Some(CompilationKind::CargoBuild),
                "cargo build",
                &[],
                identity.into(),
            )
            .unwrap();
            assert_eq!(session.recipe.completion, expected);
            assert_eq!(load_recipe(&writer).unwrap().completion, expected);
        }
    }

    #[tokio::test]
    async fn new_source_intent_is_bound_before_worker_admission() {
        let (_directory, writer, _) = preparation_fixture();
        assert_eq!(
            writer.snapshot().recovery.as_ref().unwrap()["source_authority_namespace"],
            "current"
        );
        let before = std::fs::read(&writer.path).unwrap();
        let mut session = RecoverySession {
            recipe: load_recipe(&writer).unwrap(),
            writer: writer.clone(),
        };
        assert_eq!(
            session
                .bind_source_namespace_with(async |_, _, _| {
                    panic!("a persisted admission binding must never rediscover another namespace")
                })
                .await
                .unwrap(),
            SourceAuthorityNamespace::Current
        );
        assert_eq!(std::fs::read(&writer.path).unwrap(), before);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn legacy_namespace_binding_preserves_original_evidence_and_survives_reload() {
        for namespace in [
            SourceAuthorityNamespace::Current,
            SourceAuthorityNamespace::Legacy,
        ] {
            let (_directory, writer) = terminal_cancellation_fixture();
            let mut original = writer.snapshot().recovery.unwrap();
            original
                .as_object_mut()
                .unwrap()
                .remove("source_authority_namespace");
            original["source_roots"] = serde_json::json!(["/data//projects/source-recovery/"]);
            original["future_custody"] = serde_json::json!({"keep": true});
            writer.set_recovery(original.clone()).unwrap();
            let owned = recovery_owner::claim(&writer).await.unwrap();
            let mut session = RecoverySession {
                recipe: load_recipe(&owned).unwrap(),
                writer: owned.clone(),
            };
            assert_eq!(
                session
                    .bind_source_namespace_with(async |_, roots, identity| {
                        assert_eq!(roots, &["/data/projects/source-recovery"]);
                        assert_eq!(identity, "0123456789abcdef0123456789abcdef");
                        Ok(namespace)
                    })
                    .await
                    .unwrap(),
                namespace
            );
            original["source_authority_namespace"] = serde_json::to_value(namespace).unwrap();
            assert_eq!(owned.snapshot().recovery.unwrap(), original);
            drop(session);
            drop(owned);
            let reloaded = DurableLeaseWriter {
                path: writer.path.clone(),
                recovery_ownership: None,
                lease: Arc::new(Mutex::new(
                    DurableLeaseWriter::read_journal(&writer.path, &writer.wrapper_id()).unwrap(),
                )),
            };
            let owned = recovery_owner::claim(&reloaded).await.unwrap();
            let mut session = RecoverySession {
                recipe: load_recipe(&owned).unwrap(),
                writer: owned.clone(),
            };
            assert_eq!(
                session
                    .bind_source_namespace_with(async |_, _, _| {
                        panic!("restart must reuse the recorded namespace")
                    })
                    .await
                    .unwrap(),
                namespace
            );
            assert_eq!(owned.snapshot().recovery.unwrap(), original);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn namespace_binding_refuses_ambiguous_inventory_changed_journal_and_lost_owner() {
        for failure in ["inventory", "journal", "owner"] {
            let (directory, writer) = terminal_cancellation_fixture();
            let mut original = writer.snapshot().recovery.unwrap();
            original
                .as_object_mut()
                .unwrap()
                .remove("source_authority_namespace");
            writer.set_recovery(original.clone()).unwrap();
            let owned = recovery_owner::claim(&writer).await.unwrap();
            let before = std::fs::read(&writer.path).unwrap();
            let mut session = RecoverySession {
                recipe: load_recipe(&owned).unwrap(),
                writer: owned.clone(),
            };
            let result = session
                .bind_source_namespace_with(async |_, _, _| {
                    match failure {
                        "inventory" => anyhow::bail!("ambiguous worker identity"),
                        "journal" => {
                            let mut changed = original.clone();
                            changed["identity"] = serde_json::json!("abcdef");
                            owned.set_recovery(changed)?;
                        }
                        "owner" => {
                            std::fs::hard_link(
                                owned.path.with_extension("recovery.lock"),
                                directory.path().join("extra-owner-link"),
                            )?;
                        }
                        _ => unreachable!(),
                    }
                    Ok(SourceAuthorityNamespace::Legacy)
                })
                .await;
            assert!(result.is_err(), "{failure}");
            assert_eq!(session.recipe.source_authority_namespace, None);
            assert!(
                owned.snapshot().recovery.as_ref().unwrap()["source_authority_namespace"].is_null()
            );
            if failure != "journal" {
                assert_eq!(std::fs::read(&writer.path).unwrap(), before);
            }
        }
    }

    #[test]
    fn malformed_source_namespace_never_enters_recovery() {
        for value in [
            serde_json::json!("tmp"),
            serde_json::json!(true),
            serde_json::json!({"current": true}),
        ] {
            let (_directory, writer, _) = preparation_fixture();
            let mut recipe = writer.snapshot().recovery.unwrap();
            recipe["source_authority_namespace"] = value;
            writer.set_recovery(recipe).unwrap();
            assert!(load_recipe(&writer).is_err());
        }
    }

    fn terminal_cancellation_fixture() -> (tempfile::TempDir, DurableLeaseWriter) {
        let (directory, writer, _) =
            preparation_fixture_with_identity("0123456789abcdef0123456789abcdef");
        let mut recipe = load_recipe(&writer).unwrap();
        // Deliberately model an older acknowledged cancellation. These are
        // local lifecycle facts, not a substitute worker quiescence proof.
        recipe.preparation_cancelled = true;
        recipe.sources_released = true;
        recipe.tree_retired = true;
        recipe.pair_released = true;
        recipe.returned = Some(EXIT_BUILD_ERROR);
        recipe.retired = true;
        writer
            .set_recovery(serde_json::to_value(recipe).unwrap())
            .unwrap();
        writer.record_exit(EXIT_BUILD_ERROR).unwrap();
        // Old binaries acknowledged without the worker settlement field.
        // Today's acknowledgement gate must refuse creating that state.
        writer.lease.lock().unwrap().acknowledge_terminal(1);
        writer.persist().unwrap();
        (directory, writer)
    }

    fn terminal_legacy_cancellation_fixture(
        namespace: Option<SourceAuthorityNamespace>,
        paired: bool,
    ) -> (tempfile::TempDir, DurableLeaseWriter) {
        let (directory, writer) = terminal_cancellation_fixture();
        let mut recipe = load_recipe(&writer).unwrap();
        recipe.preparation_cancelled = false;
        recipe.prepared = true;
        recipe.execution_started = true;
        recipe.exit_code = Some(137);
        recipe.source_authority_namespace = namespace;
        if paired {
            let root = recipe.source_roots[0].clone();
            recipe.pair = Some((format!("{root}/./"), recipe.identity.clone()));
            recipe.retire_root = Some(format!("{root}//"));
        }
        let mut original = serde_json::to_value(recipe).unwrap();
        original["source_roots"] = serde_json::json!(["/data//projects/source-recovery/"]);
        original["future_custody"] = serde_json::json!({"original": true});
        writer.set_recovery(original).unwrap();
        (directory, writer)
    }

    #[cfg(unix)]
    fn retired_legacy_cancellation_fixture(
        namespace: Option<SourceAuthorityNamespace>,
        paired: bool,
        recorded_exit: Option<i32>,
    ) -> (tempfile::TempDir, DurableLeaseWriter) {
        let (directory, writer) = terminal_legacy_cancellation_fixture(namespace, paired);
        let mut original_owner = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let owner_pid = original_owner.id();
        assert!(original_owner.wait().unwrap().success());
        {
            let mut lease = writer.lease.lock().unwrap();
            lease.wrapper_pid = owner_pid;
            lease.process_start_ticks = None;
            lease.boot_id = None;
            lease.process_birth = None;
            lease.state = rch_common::job_identity::JobLifecycleState::Running;
            lease.terminal_acknowledged = false;
            lease.exit_code = recorded_exit;
            lease.phase = "retired_before_daemon_ack".into();
        }
        writer.persist().unwrap();
        if !paired {
            let mut original = writer.snapshot().recovery.unwrap();
            // Old recipes may omit these booleans because they never owned a
            // pair or retirement tree. Preserve absence, not invented ACKs.
            let fields = original.as_object_mut().unwrap();
            fields.remove("tree_retired");
            fields.remove("pair_released");
            writer.set_recovery(original).unwrap();
        }
        (directory, writer)
    }

    #[cfg(unix)]
    fn local_settlement_fixture(exit: i32) -> (tempfile::TempDir, DurableLeaseWriter) {
        let (directory, writer) = retired_legacy_cancellation_fixture(
            Some(SourceAuthorityNamespace::Current),
            true,
            None,
        );
        let mut recipe = writer.snapshot().recovery.unwrap();
        recipe["exit_code"] = serde_json::json!(if exit == 0 { 0 } else { 137 });
        recipe["returned"] = serde_json::json!(exit);
        recipe["source_cancellation_settled"] = if exit == 0 {
            serde_json::Value::Null
        } else {
            serde_json::json!(true)
        };
        writer.set_recovery(recipe).unwrap();
        (directory, writer)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn offline_worker_local_settlement_reloads_before_rejecting_new_worker_obligations() {
        for changed in [
            "unretired",
            "unreleased",
            "pending-cancellation",
            "legacy-failure",
        ] {
            let (_directory, writer) = local_settlement_fixture(0);
            let observed = DurableLeaseWriter {
                path: writer.path.clone(),
                recovery_ownership: None,
                lease: Arc::new(Mutex::new(writer.snapshot())),
            };
            assert!(
                rch_common::job_identity::local_terminal_settlement_candidate(&observed.snapshot())
            );
            let mut recipe = writer.snapshot().recovery.unwrap();
            match changed {
                "unretired" => recipe["retired"] = serde_json::json!(false),
                "unreleased" => recipe["sources_released"] = serde_json::json!(false),
                "pending-cancellation" => {
                    recipe["source_cancellation_settled"] = serde_json::json!(false);
                }
                "legacy-failure" => {
                    recipe["exit_code"] = serde_json::json!(137);
                    recipe["returned"] = serde_json::json!(EXIT_BUILD_ERROR);
                }
                _ => unreachable!(),
            }
            writer.set_recovery(recipe).unwrap();
            let before = std::fs::read(&writer.path).unwrap();
            let error = recover_job_locally(&observed)
                .await
                .err()
                .expect("new worker obligations must refuse local settlement");
            assert!(
                error
                    .to_string()
                    .contains("local recovery requires exact retired delivery"),
                "{changed}: {error:#}"
            );
            assert_eq!(std::fs::read(&writer.path).unwrap(), before, "{changed}");
            assert!(!observed.snapshot().terminal_acknowledged);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn offline_worker_local_settlement_preserves_exact_result_and_excludes_concurrent_recovery()
     {
        for exit in [0, EXIT_BUILD_ERROR] {
            let (_directory, writer) = local_settlement_fixture(exit);
            let original = writer.snapshot().recovery.unwrap();
            let daemon_exit = if exit == 0 { 0 } else { 130 };
            let owned = recovery_owner::claim_journal(&writer).await.unwrap();
            let mut requests = Vec::new();
            let settled = recover_owned_job_locally_with_daemon(&owned, async |request: &str| {
                assert!(recovery_owner::claim_journal(&writer).await.is_err());
                assert!(!owned.snapshot().terminal_acknowledged);
                requests.push(request.to_owned());
                let status = match requests.len() {
                    1 => serde_json::json!({
                        "status": "active",
                        "active": {"id": 41, "worker_id": "source-recovery",
                            "local_wrapper_id": owned.wrapper_id(), "slots": 3}
                    }),
                    2 => {
                        assert!(request.starts_with("POST /release-worker?"));
                        assert!(request.contains("slots=3&build_id=41&"));
                        // A lost release reply must still be followed by exact
                        // terminal readback before local acknowledgement.
                        anyhow::bail!("release reply lost after daemon settlement");
                    }
                    3 => serde_json::json!({
                        "status": "completed", "local_wrapper_id": owned.wrapper_id(),
                        "record": {"id": 41, "worker_id": "source-recovery", "exit_code": daemon_exit}
                    }),
                    _ => panic!("unexpected repeated daemon settlement: {request}"),
                };
                Ok(format!("HTTP/1.1 200 OK\r\n\r\n{status}"))
            })
            .await
            .unwrap();
            assert_eq!(settled, exit);
            assert_eq!(requests.len(), 3);
            assert!(owned.snapshot().terminal_acknowledged);
            let mut expected = original;
            expected["daemon_exit_code"] = serde_json::json!(daemon_exit);
            assert_eq!(owned.snapshot().recovery.unwrap(), expected);
            assert_eq!(owned.snapshot().exit_code, Some(exit));
            assert_eq!(
                load_recipe(&owned).unwrap().exit_code,
                Some(if exit == 0 { 0 } else { 137 })
            );
            let acknowledged = std::fs::read(&writer.path).unwrap();
            drop(owned);

            // A restart/retry uses the terminal receipt without reopening the
            // worker or releasing the same reservation for a second time.
            let reopened = recovery_owner::claim_journal(&writer).await.unwrap();
            assert_eq!(
                recover_owned_job_locally_with_daemon(&reopened, async |_request: &str| {
                    panic!("acknowledged local recovery must not contact the daemon")
                })
                .await
                .unwrap(),
                exit
            );
            assert_eq!(std::fs::read(&writer.path).unwrap(), acknowledged);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn retired_failed_recovery_settles_before_daemon_ack_and_survives_restart() {
        let _guard = test_guard!();
        for recorded in [
            None,
            Some(SourceAuthorityNamespace::Current),
            Some(SourceAuthorityNamespace::Legacy),
        ] {
            for paired in [false, true] {
                let (_directory, writer) = retired_legacy_cancellation_fixture(
                    recorded,
                    paired,
                    paired.then_some(EXIT_ARTIFACT_TRANSFER_FAILED),
                );
                let original = writer.snapshot().recovery.unwrap();
                let owned = recovery_owner::claim(&writer).await.unwrap();
                let selected = recorded.unwrap_or(SourceAuthorityNamespace::Legacy);
                let events = std::cell::RefCell::new(Vec::new());
                let error = recover_owned_job_with_reconciliation(
                    &owned,
                    false,
                    async |_request: &str| {
                        panic!("daemon acknowledgement preceded exact worker settlement")
                    },
                    async |session| {
                        assert!(!owned.snapshot().terminal_acknowledged);
                        assert_eq!(owned.snapshot().exit_code, Some(EXIT_BUILD_ERROR));
                        session
                            .discover_terminal_source_cancellation_with(
                                async |worker, roots, identity, namespace| {
                                    assert_eq!(worker.id.as_str(), "source-recovery");
                                    assert_eq!(roots, &["/data/projects/source-recovery"]);
                                    assert_eq!(identity, "0123456789abcdef0123456789abcdef");
                                    assert_eq!(namespace, recorded);
                                    assert!(recovery_owner::claim(&writer).await.is_err());
                                    events.borrow_mut().push("discover");
                                    Ok(Some(selected))
                                },
                            )
                            .await?;
                        session
                            .reconcile_source_cancellation_with(async |_, _, _| {
                                let durable = DurableLeaseWriter::read_journal(
                                    &writer.path,
                                    &writer.wrapper_id(),
                                )?;
                                assert!(!durable.terminal_acknowledged);
                                assert_eq!(durable.exit_code, Some(EXIT_BUILD_ERROR));
                                assert_eq!(
                                    durable.recovery.unwrap()["source_cancellation_settled"],
                                    false
                                );
                                events.borrow_mut().push("lost settlement reply");
                                anyhow::bail!("worker settlement reply was interrupted")
                            })
                            .await
                    },
                )
                .await
                .unwrap_err();
                assert!(
                    error
                        .to_string()
                        .contains("settlement reply was interrupted")
                );
                assert_eq!(*events.borrow(), ["discover", "lost settlement reply"]);
                assert!(!owned.snapshot().terminal_acknowledged);
                let mut pending = original.clone();
                pending["source_authority_namespace"] = serde_json::to_value(selected).unwrap();
                pending["source_cancellation_settled"] = serde_json::json!(false);
                assert_eq!(owned.snapshot().recovery.unwrap(), pending);
                drop(owned);

                let reloaded = DurableLeaseWriter {
                    path: writer.path.clone(),
                    recovery_ownership: None,
                    lease: Arc::new(Mutex::new(
                        DurableLeaseWriter::read_journal(&writer.path, &writer.wrapper_id())
                            .unwrap(),
                    )),
                };
                let owned = recovery_owner::claim(&reloaded).await.unwrap();
                let exit = recover_owned_job_with_reconciliation(
                    &owned,
                    false,
                    async |request: &str| {
                        assert!(request.starts_with("GET /builds/41?"));
                        let current = owned.snapshot();
                        assert!(!current.terminal_acknowledged);
                        assert_eq!(
                            current.recovery.unwrap()["source_cancellation_settled"],
                            true
                        );
                        events.borrow_mut().push("daemon");
                        Ok(format!(
                            "HTTP/1.1 200 OK\r\n\r\n{}",
                            serde_json::json!({
                                "status": "completed",
                                "local_wrapper_id": owned.wrapper_id(),
                                "record": {"id": 41, "worker_id": "source-recovery", "exit_code": 1}
                            })
                        ))
                    },
                    async |session| {
                        session
                            .discover_terminal_source_cancellation_with(async |_, _, _, _| {
                                panic!("restart lost its durable cancellation obligation")
                            })
                            .await?;
                        session
                            .reconcile_source_cancellation_with(async |_, _, _| {
                                assert!(recovery_owner::claim(&reloaded).await.is_err());
                                events.borrow_mut().push("settle");
                                Ok(())
                            })
                            .await
                    },
                )
                .await
                .unwrap();
                assert_eq!(exit, EXIT_BUILD_ERROR);
                assert_eq!(
                    *events.borrow(),
                    ["discover", "lost settlement reply", "settle", "daemon"]
                );
                assert!(owned.snapshot().terminal_acknowledged);
                pending["source_cancellation_settled"] = serde_json::json!(true);
                pending["daemon_exit_code"] = serde_json::json!(1);
                assert_eq!(owned.snapshot().recovery.unwrap(), pending);
                assert_eq!(load_recipe(&owned).unwrap().exit_code, Some(137));
                let finished = std::fs::read(&writer.path).unwrap();
                assert_eq!(
                    recover_owned_job_with_daemon(&owned, false, async |_request: &str| {
                        panic!("settled terminal retry reopened daemon accounting")
                    })
                    .await
                    .unwrap(),
                    EXIT_BUILD_ERROR
                );
                assert_eq!(std::fs::read(&writer.path).unwrap(), finished);
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn retired_failed_recovery_preserves_absence_and_unconfirmed_discovery() {
        let _guard = test_guard!();
        for unconfirmed in [false, true] {
            let (_directory, writer) =
                retired_legacy_cancellation_fixture(None, false, Some(EXIT_BUILD_ERROR));
            let original = writer.snapshot().recovery.unwrap();
            let owned = recovery_owner::claim(&writer).await.unwrap();
            let daemon_calls = std::cell::Cell::new(0);
            let result = recover_owned_job_with_reconciliation(
                &owned,
                false,
                async |_request: &str| {
                    assert!(
                        !unconfirmed,
                        "uncertain discovery must retain recovery scheduling"
                    );
                    daemon_calls.set(daemon_calls.get() + 1);
                    assert_eq!(owned.snapshot().recovery.as_ref(), Some(&original));
                    Ok(format!(
                        "HTTP/1.1 200 OK\r\n\r\n{}",
                        serde_json::json!({
                            "status": "completed",
                            "local_wrapper_id": owned.wrapper_id(),
                            "record": {"id": 41, "worker_id": "source-recovery", "exit_code": 1}
                        })
                    ))
                },
                async |session| {
                    session
                        .discover_terminal_source_cancellation_with(async |_, _, _, _| {
                            if unconfirmed {
                                anyhow::bail!("worker cancellation evidence is incomplete");
                            }
                            Ok(None)
                        })
                        .await?;
                    assert_eq!(owned.snapshot().recovery.as_ref(), Some(&original));
                    session
                        .reconcile_source_cancellation_with(async |_, _, _| {
                            panic!("absent cancellation evidence grants no settlement authority")
                        })
                        .await
                },
            )
            .await;
            let mut expected = original;
            if unconfirmed {
                assert!(result.is_err());
                assert_eq!(daemon_calls.get(), 0);
                assert!(!owned.snapshot().terminal_acknowledged);
            } else {
                assert_eq!(result.unwrap(), EXIT_BUILD_ERROR);
                assert_eq!(daemon_calls.get(), 1);
                assert!(owned.snapshot().terminal_acknowledged);
                expected["daemon_exit_code"] = serde_json::json!(1);
            }
            assert_eq!(owned.snapshot().recovery.unwrap(), expected);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn recovered_delivery_can_replace_an_unacknowledged_transfer_failure() {
        let _guard = test_guard!();
        let (_directory, writer) =
            retired_legacy_cancellation_fixture(None, false, Some(EXIT_ARTIFACT_TRANSFER_FAILED));
        let mut recipe = writer.snapshot().recovery.unwrap();
        recipe["exit_code"] = serde_json::json!(0);
        recipe["returned"] = serde_json::json!(0);
        writer.set_recovery(recipe.clone()).unwrap();
        let owned = recovery_owner::claim(&writer).await.unwrap();
        let exit = recover_owned_job_with_reconciliation(
            &owned,
            false,
            async |_request: &str| {
                assert_eq!(owned.snapshot().exit_code, Some(0));
                assert!(!owned.snapshot().terminal_acknowledged);
                Ok(format!(
                    "HTTP/1.1 200 OK\r\n\r\n{}",
                    serde_json::json!({
                        "status": "completed",
                        "local_wrapper_id": owned.wrapper_id(),
                        "record": {"id": 41, "worker_id": "source-recovery", "exit_code": EXIT_ARTIFACT_TRANSFER_FAILED}
                    })
                ))
            },
            async |session| {
                session
                    .discover_terminal_source_cancellation_with(async |_, _, _, _| {
                        panic!("verified successful delivery must not discover cancellation")
                    })
                    .await?;
                session
                    .reconcile_source_cancellation_with(async |_, _, _| {
                        panic!("verified successful delivery has no cancellation obligation")
                    })
                    .await
            },
        )
        .await
        .unwrap();
        assert_eq!(exit, 0);
        let terminal = owned.snapshot();
        assert!(terminal.terminal_acknowledged);
        assert_eq!(terminal.exit_code, Some(0));
        recipe["daemon_exit_code"] = serde_json::json!(EXIT_ARTIFACT_TRANSFER_FAILED);
        assert_eq!(terminal.recovery.unwrap(), recipe);
        let recovered = load_recipe(&owned).unwrap();
        assert_eq!(recovered.exit_code, Some(0));
        assert_eq!(recovered.returned, Some(0));
        assert_eq!(
            recovered.daemon_exit_code,
            Some(EXIT_ARTIFACT_TRANSFER_FAILED)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn terminal_legacy_cancellation_discovery_survives_lost_settlement_and_restart() {
        let _guard = test_guard!();
        for recorded in [
            None,
            Some(SourceAuthorityNamespace::Current),
            Some(SourceAuthorityNamespace::Legacy),
        ] {
            for paired in [false, true] {
                let (_directory, writer) = terminal_legacy_cancellation_fixture(recorded, paired);
                let original = writer.snapshot();
                let owned = recovery_owner::claim(&writer).await.unwrap();
                let mut session = RecoverySession {
                    recipe: load_recipe(&owned).unwrap(),
                    writer: owned.clone(),
                };
                let selected = recorded.unwrap_or(SourceAuthorityNamespace::Legacy);
                assert!(
                    session
                        .discover_terminal_source_cancellation_with(
                            async |worker, roots, identity, namespace| {
                                assert_eq!(worker.id.as_str(), "source-recovery");
                                assert_eq!(roots, &["/data/projects/source-recovery"]);
                                assert_eq!(identity, "0123456789abcdef0123456789abcdef");
                                assert_eq!(namespace, recorded);
                                assert!(recovery_owner::claim(&writer).await.is_err());
                                assert_eq!(owned.snapshot(), original);
                                Ok(Some(selected))
                            },
                        )
                        .await
                        .unwrap()
                );
                let mut expected = original.clone();
                let recipe = expected.recovery.as_mut().unwrap();
                recipe["source_authority_namespace"] = serde_json::to_value(selected).unwrap();
                recipe["source_cancellation_settled"] = serde_json::json!(false);
                assert_eq!(owned.snapshot(), expected);
                assert!(writer.ensure_released_for_retry().is_err());
                assert!(owned.ensure_released_for_retry().is_err());
                let pending = std::fs::read(&writer.path).unwrap();
                assert!(
                    session
                        .reconcile_source_cancellation_with(async |_, _, _| {
                            anyhow::bail!("lost worker settlement reply")
                        })
                        .await
                        .is_err()
                );
                assert_eq!(std::fs::read(&writer.path).unwrap(), pending);
                assert_eq!(session.recipe.source_cancellation_settled, Some(false));
                drop(session);
                drop(owned);

                let reloaded = DurableLeaseWriter {
                    path: writer.path.clone(),
                    recovery_ownership: None,
                    lease: Arc::new(Mutex::new(
                        DurableLeaseWriter::read_journal(&writer.path, &writer.wrapper_id())
                            .unwrap(),
                    )),
                };
                let owned = recovery_owner::claim(&reloaded).await.unwrap();
                let mut session = RecoverySession {
                    recipe: load_recipe(&owned).unwrap(),
                    writer: owned.clone(),
                };
                assert!(
                    !session
                        .discover_terminal_source_cancellation_with(async |_, _, _, _| {
                            panic!("restart must retain the discovered cancellation obligation")
                        })
                        .await
                        .unwrap()
                );
                session
                    .reconcile_source_cancellation_with(async |_, _, _| Ok(()))
                    .await
                    .unwrap();
                expected.recovery.as_mut().unwrap()["source_cancellation_settled"] =
                    serde_json::json!(true);
                assert_eq!(owned.snapshot(), expected);
                let settled = std::fs::read(&writer.path).unwrap();
                assert_eq!(
                    recover_owned_job_with_daemon(&owned, false, async |_request: &str| {
                        panic!("terminal settlement must not reopen daemon accounting")
                    })
                    .await
                    .unwrap(),
                    EXIT_BUILD_ERROR
                );
                assert_eq!(std::fs::read(&writer.path).unwrap(), settled);
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn terminal_legacy_cancellation_discovery_preserves_absent_and_unconfirmed_evidence() {
        let _guard = test_guard!();
        for recorded in [
            None,
            Some(SourceAuthorityNamespace::Current),
            Some(SourceAuthorityNamespace::Legacy),
        ] {
            for unconfirmed in [false, true] {
                let (_directory, writer) = terminal_legacy_cancellation_fixture(recorded, true);
                let owned = recovery_owner::claim(&writer).await.unwrap();
                let mut session = RecoverySession {
                    recipe: load_recipe(&owned).unwrap(),
                    writer: owned.clone(),
                };
                let before = std::fs::read(&writer.path).unwrap();
                let result = session
                    .discover_terminal_source_cancellation_with(async |_, _, _, namespace| {
                        assert_eq!(namespace, recorded);
                        if unconfirmed {
                            anyhow::bail!("worker cancellation evidence is conflicting")
                        }
                        Ok(None)
                    })
                    .await;
                if unconfirmed {
                    assert!(result.is_err());
                } else {
                    assert!(!result.unwrap());
                }
                assert_eq!(std::fs::read(&writer.path).unwrap(), before);
                assert_eq!(session.recipe.source_authority_namespace, recorded);
                assert_eq!(session.recipe.source_cancellation_settled, None);
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn terminal_legacy_cancellation_discovery_refuses_changed_proof_and_owner() {
        let _guard = test_guard!();
        for case in ["changed-recipe", "changed-gate", "changed-namespace"] {
            let (directory, writer) =
                terminal_legacy_cancellation_fixture(Some(SourceAuthorityNamespace::Current), true);
            let owned = recovery_owner::claim(&writer).await.unwrap();
            let mut session = RecoverySession {
                recipe: load_recipe(&owned).unwrap(),
                writer: owned.clone(),
            };
            let before = std::fs::read(&writer.path).unwrap();
            let changed = std::cell::RefCell::new(None);
            assert!(
                session
                    .discover_terminal_source_cancellation_with(async |_, _, _, _| {
                        match case {
                            "changed-recipe" => {
                                let mut next = owned.snapshot().recovery.unwrap();
                                next["future_custody"] = serde_json::json!({"changed": true});
                                owned.set_recovery(next)?;
                                *changed.borrow_mut() = Some(std::fs::read(&writer.path)?);
                            }
                            "changed-gate" => {
                                std::fs::hard_link(
                                    writer.path.with_extension("recovery.lock"),
                                    directory.path().join("aliased-gate.lock"),
                                )?;
                            }
                            "changed-namespace" => {
                                return Ok(Some(SourceAuthorityNamespace::Legacy));
                            }
                            _ => unreachable!(),
                        }
                        Ok(Some(SourceAuthorityNamespace::Current))
                    })
                    .await
                    .is_err(),
                "{case}"
            );
            assert_eq!(
                std::fs::read(&writer.path).unwrap(),
                changed.into_inner().unwrap_or(before),
                "{case}"
            );
            assert_eq!(session.recipe.source_cancellation_settled, None);
            assert_eq!(
                load_recipe(&owned).unwrap().source_cancellation_settled,
                None
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn terminal_legacy_cancellation_discovery_requires_exact_failed_retirement() {
        let _guard = test_guard!();
        for case in [
            "source-unreleased",
            "tree-unretired",
            "pair-unreleased",
            "unretired",
            "no-returned-outcome",
            "contradictory-exit",
            "wrong-state",
            "failed-before-admission",
            "invalid-source-intent",
            "other-pair-token",
            "missing-retirement-root",
            "other-retirement-root",
        ] {
            let (_directory, writer) = terminal_legacy_cancellation_fixture(None, true);
            let owned = recovery_owner::claim(&writer).await.unwrap();
            let mut recipe = load_recipe(&owned).unwrap();
            match case {
                "source-unreleased" => recipe.sources_released = false,
                "tree-unretired" => recipe.tree_retired = false,
                "pair-unreleased" => recipe.pair_released = false,
                "unretired" => recipe.retired = false,
                "no-returned-outcome" => recipe.returned = None,
                "invalid-source-intent" => recipe.source_roots.push("/data/../other".into()),
                "other-pair-token" => recipe.pair.as_mut().unwrap().1 = "abcdef".into(),
                "missing-retirement-root" => recipe.retire_root = None,
                "other-retirement-root" => recipe.retire_root = Some("/data/another-source".into()),
                _ => {}
            }
            owned
                .set_recovery(serde_json::to_value(recipe).unwrap())
                .unwrap();
            {
                let mut lease = owned.lease.lock().unwrap();
                match case {
                    "contradictory-exit" => lease.exit_code = Some(130),
                    "wrong-state" => {
                        lease.state = rch_common::job_identity::JobLifecycleState::Running
                    }
                    "failed-before-admission" => {
                        lease.terminal_acknowledged = false;
                        lease.state =
                            rch_common::job_identity::JobLifecycleState::FailedBeforeAdmission;
                    }
                    _ => {}
                }
            }
            owned.persist().unwrap();
            let before = std::fs::read(&writer.path).unwrap();
            let mut session = RecoverySession {
                recipe: load_recipe(&owned).unwrap(),
                writer: owned,
            };
            assert!(
                session
                    .discover_terminal_source_cancellation_with(async |_, _, _, _| {
                        panic!("{case}: contradictory terminal evidence must not contact worker")
                    })
                    .await
                    .is_err(),
                "{case}"
            );
            assert_eq!(std::fs::read(&writer.path).unwrap(), before, "{case}");
        }

        let (_directory, writer) = terminal_legacy_cancellation_fixture(None, false);
        let mut session = RecoverySession {
            recipe: load_recipe(&writer).unwrap(),
            writer: writer.clone(),
        };
        let before = std::fs::read(&writer.path).unwrap();
        assert!(
            session
                .discover_terminal_source_cancellation_with(async |_, _, _, _| {
                    panic!("unowned journal must not contact worker")
                })
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&writer.path).unwrap(), before);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn terminal_legacy_cancellation_discovery_keeps_success_and_known_obligations_local() {
        let _guard = test_guard!();
        for case in [
            "success",
            "known-preparation",
            "pending",
            "settled",
            "no-source",
        ] {
            let (_directory, writer) = terminal_legacy_cancellation_fixture(None, false);
            let mut recipe = load_recipe(&writer).unwrap();
            match case {
                "success" => {
                    recipe.returned = Some(0);
                    recipe.exit_code = Some(0);
                }
                "known-preparation" => recipe.preparation_cancelled = true,
                "pending" => recipe.source_cancellation_settled = Some(false),
                "settled" => recipe.source_cancellation_settled = Some(true),
                "no-source" => recipe.source_roots.clear(),
                _ => unreachable!(),
            }
            writer
                .set_recovery(serde_json::to_value(recipe).unwrap())
                .unwrap();
            let before = std::fs::read(&writer.path).unwrap();
            let mut session = RecoverySession {
                recipe: load_recipe(&writer).unwrap(),
                writer: writer.clone(),
            };
            assert!(
                !session
                    .discover_terminal_source_cancellation_with(async |_, _, _, _| {
                        panic!("{case}: no unknown cancellation needs discovery")
                    })
                    .await
                    .unwrap()
            );
            assert_eq!(std::fs::read(&writer.path).unwrap(), before, "{case}");
        }
    }

    #[test]
    fn terminal_acknowledgement_refuses_unsettled_source_cancellation() {
        for settled in [None, Some(false), Some(true)] {
            let (_directory, writer, worker) = preparation_fixture();
            let mut recipe = load_recipe(&writer).unwrap();
            recipe.preparation_cancelled = true;
            recipe.source_cancellation_settled = settled;
            recipe.sources_released = true;
            recipe.tree_retired = true;
            recipe.pair_released = true;
            recipe.returned = Some(EXIT_BUILD_ERROR);
            recipe.retired = true;
            writer
                .set_recovery(serde_json::to_value(recipe).unwrap())
                .unwrap();
            writer.record_exit(EXIT_BUILD_ERROR).unwrap();
            let before = std::fs::read(&writer.path).unwrap();
            if settled != Some(true) {
                assert!(writer.ensure_released_for_retry().is_err());
                assert!(writer.begin_retry_selection(Some(41)).is_err());
                assert!(writer.admit(42, &worker.id).is_err());
                assert_eq!(std::fs::read(&writer.path).unwrap(), before);
            }
            let result = writer.acknowledge_terminal();
            if settled != Some(true) {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("cancellation settlement")
                );
                assert!(!writer.snapshot().terminal_acknowledged);
                assert_eq!(std::fs::read(&writer.path).unwrap(), before);
            } else {
                result.unwrap();
                assert!(writer.snapshot().terminal_acknowledged);
            }
        }
        for malformed in [serde_json::json!("true"), serde_json::json!(1)] {
            let (_directory, writer) = terminal_cancellation_fixture();
            let mut recipe = writer.snapshot().recovery.unwrap();
            recipe["source_cancellation_settled"] = malformed;
            writer.set_recovery(recipe).unwrap();
            let before = std::fs::read(&writer.path).unwrap();
            assert!(writer.acknowledge_terminal().is_err());
            assert!(writer.ensure_released_for_retry().is_err());
            assert!(load_recipe(&writer).is_err());
            assert_eq!(std::fs::read(&writer.path).unwrap(), before);
        }
    }

    #[test]
    fn settled_cancellation_refuses_contradictory_terminal_evidence() {
        for (key, value) in [
            ("returned", serde_json::json!(0)),
            ("returned", serde_json::Value::Null),
            ("returned", serde_json::json!(i64::from(i32::MAX) + 1)),
            ("sources_released", serde_json::json!(false)),
            ("tree_retired", serde_json::json!(false)),
            ("pair_released", serde_json::json!(false)),
            ("tree_retired", serde_json::Value::Null),
            ("pair_released", serde_json::json!("true")),
        ] {
            let (_directory, writer, worker) = preparation_fixture();
            let mut recipe = load_recipe(&writer).unwrap();
            let root = recipe.source_roots[0].clone();
            recipe.pair = Some((root.clone(), recipe.identity.clone()));
            recipe.retire_root = Some(root);
            recipe.preparation_cancelled = true;
            recipe.source_cancellation_settled = Some(true);
            recipe.sources_released = true;
            recipe.tree_retired = true;
            recipe.pair_released = true;
            recipe.returned = Some(EXIT_BUILD_ERROR);
            recipe.retired = true;
            let mut contradictory = serde_json::to_value(recipe).unwrap();
            contradictory[key] = value;
            assert!(
                !DurableLeaseWriter::cancellation_allows_retirement(&contradictory),
                "{key}"
            );
            writer.set_recovery(contradictory).unwrap();
            writer.record_exit(EXIT_BUILD_ERROR).unwrap();
            let before = std::fs::read(&writer.path).unwrap();
            assert!(load_recipe(&writer).is_err(), "{key}");
            assert!(writer.acknowledge_terminal().is_err(), "{key}");
            assert!(writer.ensure_released_for_retry().is_err(), "{key}");
            assert!(writer.begin_retry_selection(Some(41)).is_err(), "{key}");
            assert!(writer.admit(42, &worker.id).is_err(), "{key}");
            assert_eq!(std::fs::read(&writer.path).unwrap(), before, "{key}");
        }

        let (_directory, writer, _) = preparation_fixture();
        let mut recipe = load_recipe(&writer).unwrap();
        recipe.preparation_cancelled = true;
        recipe.source_cancellation_settled = Some(true);
        recipe.sources_released = true;
        recipe.tree_retired = true;
        recipe.pair_released = true;
        recipe.returned = Some(EXIT_BUILD_ERROR);
        // Settlement is published immediately before retired, so that exact
        // interrupted checkpoint must remain readable after a restart.
        assert!(!recipe.retired);
        writer
            .set_recovery(serde_json::to_value(&recipe).unwrap())
            .unwrap();
        assert!(load_recipe(&writer).is_ok());
        assert!(DurableLeaseWriter::cancellation_allows_retirement(
            &writer.snapshot().recovery.unwrap()
        ));

        // Ordinary legacy delivery has no cancellation-settlement obligation.
        recipe.source_cancellation_settled = None;
        recipe.preparation_cancelled = false;
        recipe.returned = Some(0);
        recipe.sources_released = false;
        recipe.tree_retired = false;
        recipe.pair_released = false;
        writer
            .set_recovery(serde_json::to_value(recipe).unwrap())
            .unwrap();
        assert!(load_recipe(&writer).is_ok());
        assert!(DurableLeaseWriter::cancellation_allows_retirement(
            &writer.snapshot().recovery.unwrap()
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn terminal_cancellation_retries_worker_settlement_after_restart_without_replaying() {
        let (_directory, writer) = terminal_cancellation_fixture();
        let owned = recovery_owner::claim(&writer).await.unwrap();
        let mut session = RecoverySession {
            recipe: load_recipe(&owned).unwrap(),
            writer: owned.clone(),
        };
        let before = std::fs::read(&writer.path).unwrap();
        let error = session
            .reconcile_source_cancellation_with(async |worker, roots, identity| {
                assert_eq!(worker.id.as_str(), "source-recovery");
                assert_eq!(roots, &["/data/projects/source-recovery"]);
                assert_eq!(identity, "0123456789abcdef0123456789abcdef");
                anyhow::bail!("worker activity is still held")
            })
            .await
            .unwrap_err();
        assert!(error.to_string().contains("worker activity is still held"));
        assert_eq!(std::fs::read(&writer.path).unwrap(), before);
        assert_eq!(session.recipe.source_cancellation_settled, None);
        drop(session);
        drop(owned);

        // A new writer reloads the retained journal. The remote verdict here
        // is a supplied unit input; shell tests separately exercise its locks.
        let reloaded = DurableLeaseWriter {
            path: writer.path.clone(),
            recovery_ownership: None,
            lease: Arc::new(Mutex::new(
                DurableLeaseWriter::read_journal(&writer.path, &writer.wrapper_id()).unwrap(),
            )),
        };
        let owned = recovery_owner::claim(&reloaded).await.unwrap();
        let mut session = RecoverySession {
            recipe: load_recipe(&owned).unwrap(),
            writer: owned.clone(),
        };
        let calls = std::cell::Cell::new(0);
        session
            .reconcile_source_cancellation_with(async |_, _, _| {
                calls.set(calls.get() + 1);
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(
            load_recipe(&owned).unwrap().source_cancellation_settled,
            Some(true)
        );
        let after = std::fs::read(&writer.path).unwrap();
        session
            .reconcile_source_cancellation_with(async |_, _, _| {
                panic!("already settled cancellation must not contact the worker")
            })
            .await
            .unwrap();
        assert_eq!(std::fs::read(&writer.path).unwrap(), after);
        assert_eq!(owned.snapshot().identity, writer.snapshot().identity);
        assert_eq!(owned.snapshot().exit_code, Some(EXIT_BUILD_ERROR));
        assert!(owned.snapshot().terminal_acknowledged);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn terminal_cancellation_requires_complete_retirement_before_worker_contact() {
        for missing in ["sources", "tree", "pair", "returned"] {
            let (_directory, writer) = terminal_cancellation_fixture();
            let mut recipe = load_recipe(&writer).unwrap();
            let root = recipe.source_roots[0].clone();
            recipe.pair = Some((root.clone(), recipe.identity.clone()));
            recipe.retire_root = Some(root);
            match missing {
                "sources" => recipe.sources_released = false,
                "tree" => recipe.tree_retired = false,
                "pair" => recipe.pair_released = false,
                "returned" => recipe.returned = None,
                _ => unreachable!(),
            }
            writer
                .set_recovery(serde_json::to_value(recipe).unwrap())
                .unwrap();
            let owned = recovery_owner::claim(&writer).await.unwrap();
            let before = std::fs::read(&writer.path).unwrap();
            let mut session = RecoverySession {
                recipe: load_recipe(&owned).unwrap(),
                writer: owned,
            };
            let error = session
                .reconcile_source_cancellation_with(async |_, _, _| {
                    panic!("incomplete retirement must not contact the worker")
                })
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains("complete resource retirement"),
                "{error}"
            );
            assert_eq!(std::fs::read(&writer.path).unwrap(), before, "{missing}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn terminal_cancellation_checkpoint_preserves_original_recipe_evidence() {
        let (_directory, writer) = terminal_cancellation_fixture();
        let mut original = writer.snapshot().recovery.unwrap();
        original["source_roots"] = serde_json::json!(["/data//projects/source-recovery/"]);
        original["future_custody"] = serde_json::json!({"original": true});
        writer.set_recovery(original.clone()).unwrap();
        let owned = recovery_owner::claim(&writer).await.unwrap();
        let mut session = RecoverySession {
            recipe: load_recipe(&owned).unwrap(),
            writer: owned.clone(),
        };
        session
            .reconcile_source_cancellation_with(async |_, roots, _| {
                assert_eq!(roots, &["/data/projects/source-recovery"]);
                Ok(())
            })
            .await
            .unwrap();
        original["source_cancellation_settled"] = serde_json::json!(true);
        assert_eq!(owned.snapshot().recovery.unwrap(), original);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancellation_settlement_preserves_late_heartbeat_but_refuses_changed_recipe() {
        for change_recipe in [false, true] {
            let (_directory, writer) = terminal_cancellation_fixture();
            {
                let mut lease = writer.lease.lock().unwrap();
                lease.terminal_acknowledged = false;
                lease.state = rch_common::job_identity::JobLifecycleState::Running;
            }
            writer.persist().unwrap();
            let mut session = RecoverySession {
                recipe: load_recipe(&writer).unwrap(),
                writer: writer.clone(),
            };
            let result = session
                .reconcile_source_cancellation_with(async |_, _, _| {
                    writer.heartbeat("release_unconfirmed")?;
                    if change_recipe {
                        let mut changed = writer.snapshot().recovery.unwrap();
                        changed["identity"] = serde_json::json!("1123456789abcdef0123456789abcdef");
                        writer.set_recovery(changed)?;
                    }
                    Ok(())
                })
                .await;
            let current = writer.snapshot();
            assert_eq!(current.phase, "release_unconfirmed");
            assert!(current.heartbeat_unix_ms > 1);
            assert!(!current.terminal_acknowledged);
            if change_recipe {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("job journal changed")
                );
                assert_eq!(session.recipe.source_cancellation_settled, None);
                assert_eq!(
                    current.recovery.unwrap()["identity"],
                    "1123456789abcdef0123456789abcdef"
                );
            } else {
                result.unwrap();
                assert_eq!(
                    load_recipe(&writer).unwrap().source_cancellation_settled,
                    Some(true)
                );
                writer.acknowledge_terminal().unwrap();
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn concurrent_terminal_cancellation_recovery_keeps_one_journal_owner() {
        let (_directory, writer) = terminal_cancellation_fixture();
        let stale = DurableLeaseWriter {
            path: writer.path.clone(),
            recovery_ownership: None,
            lease: Arc::new(Mutex::new(writer.snapshot())),
        };
        let owned = recovery_owner::claim(&writer).await.unwrap();
        let mut session = RecoverySession {
            recipe: load_recipe(&owned).unwrap(),
            writer: owned.clone(),
        };
        session
            .reconcile_source_cancellation_with(async |_, _, _| {
                assert!(recovery_owner::claim(&stale).await.is_err());
                Ok(())
            })
            .await
            .unwrap();
        drop(session);
        drop(owned);
        let next = recovery_owner::claim(&stale).await.unwrap();
        assert_eq!(
            load_recipe(&next).unwrap().source_cancellation_settled,
            Some(true)
        );
        let mut session = RecoverySession {
            recipe: load_recipe(&next).unwrap(),
            writer: next,
        };
        session
            .reconcile_source_cancellation_with(async |_, _, _| {
                panic!("the second dispatcher must observe the settled journal")
            })
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn worker_cancellation_receipt_does_not_advance_a_failed_journal_publication() {
        let (directory, writer) = terminal_cancellation_fixture();
        let owned = recovery_owner::claim(&writer).await.unwrap();
        let mut session = RecoverySession {
            recipe: load_recipe(&owned).unwrap(),
            writer: owned.clone(),
        };
        let before = std::fs::read(&writer.path).unwrap();
        let gate = writer.path.with_extension("recovery.lock");
        let alias = directory.path().join("changed-gate.lock");
        let error = session
            .reconcile_source_cancellation_with(async |_, _, _| {
                std::fs::hard_link(&gate, &alias)?;
                Ok(())
            })
            .await;
        assert!(error.is_err());
        assert_eq!(session.recipe.source_cancellation_settled, None);
        assert_eq!(std::fs::read(&writer.path).unwrap(), before);
        assert_eq!(
            load_recipe(&owned).unwrap().source_cancellation_settled,
            None
        );
    }

    fn retained_preparation_fixture() -> (PathBuf, DurableLeaseWriter, WorkerConfig) {
        let (directory, writer, worker) = admitted_preparation_fixture();
        let directory = directory.keep();
        let identity = "0123456789abcdef0123456789abcdef";
        let root = "/data/tmp/rch/source-content-pair-recovery";
        let retained = format!("{root}.retained-{identity}");
        RecoverySession::begin(
            &writer,
            &worker,
            vec![root.into(), retained.clone()],
            Some((root.into(), identity.into())),
            Some(root.into()),
            Some(retained),
            TransferConfig::default(),
            directory.clone(),
            identity.into(),
        )
        .unwrap();
        (directory, writer, worker)
    }

    #[cfg(unix)]
    fn retired_pair_cancellation_fixture(
        cancellation_started: bool,
    ) -> (PathBuf, DurableLeaseWriter) {
        let (directory, writer, _) = retained_preparation_fixture();
        let mut recipe = load_recipe(&writer).unwrap();
        recipe.prepared = true;
        recipe.execution_started = true;
        recipe.tree_retired = true;
        recipe.retained_materialized = Some(true);
        recipe.source_cancellation_settled = cancellation_started.then_some(false);
        writer
            .set_recovery(serde_json::to_value(recipe).unwrap())
            .unwrap();
        let mut wrapper = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let wrapper_pid = wrapper.id();
        assert!(wrapper.wait().unwrap().success());
        {
            let mut lease = writer.lease.lock().unwrap();
            lease.wrapper_pid = wrapper_pid;
            lease.process_start_ticks = None;
            lease.boot_id = None;
            lease.process_birth = None;
        }
        writer.persist().unwrap();
        (directory, writer)
    }

    #[cfg(unix)]
    fn completed_cancellation_fixture() -> (PathBuf, DurableLeaseWriter) {
        let (directory, writer, _) = preparation_fixture();
        let directory = directory.keep();
        let mut recipe = load_recipe(&writer).unwrap();
        recipe.prepared = true;
        recipe.execution_started = true;
        recipe.source_authority_namespace = Some(SourceAuthorityNamespace::Legacy);
        writer
            .set_recovery(serde_json::to_value(recipe).unwrap())
            .unwrap();
        let mut wrapper = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let wrapper_pid = wrapper.id();
        assert!(wrapper.wait().unwrap().success());
        {
            let mut lease = writer.lease.lock().unwrap();
            lease.wrapper_pid = wrapper_pid;
            lease.process_start_ticks = None;
            lease.boot_id = None;
            lease.process_birth = None;
        }
        writer.persist().unwrap();
        (directory, writer)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn completed_source_cancellation_remains_pending_across_journal_restart() {
        let _guard = test_guard!();
        for (pending, paired) in [(false, false), (false, true), (true, false), (true, true)] {
            let (_directory, writer) = completed_cancellation_fixture();
            let mut recipe = load_recipe(&writer).unwrap();
            recipe.source_cancellation_settled = pending.then_some(false);
            if paired {
                let root = recipe.source_roots[0].clone();
                recipe.pair = Some((root.clone(), recipe.identity.clone()));
                recipe.retire_root = Some(root);
            }
            writer
                .set_recovery(serde_json::to_value(recipe).unwrap())
                .unwrap();
            let owned = recovery_owner::claim(&writer).await.unwrap();
            let mut session = RecoverySession {
                recipe: load_recipe(&owned).unwrap(),
                writer: owned.clone(),
            };
            let original = session.recipe.clone();
            assert!(session.recipe.exit_code.is_none());
            assert!(
                session
                    .checkpoint_completed_source_cancellation_with(
                        0,
                        async |worker, roots, token| {
                            assert!(!pending, "an existing obligation needs no rediscovery");
                            assert_eq!(worker.id, original.worker.id);
                            assert_eq!(roots, original.source_roots);
                            assert_eq!(token, original.identity);
                            // A supplied exact marker, not a completed receipt.
                            // The native registry tests exercise that distinction.
                            Ok(true)
                        }
                    )
                    .await
                    .unwrap()
            );
            let checkpoint = load_recipe(&owned).unwrap();
            assert_eq!(checkpoint.exit_code, Some(0));
            assert_eq!(checkpoint.source_cancellation_settled, Some(false));
            assert_eq!(
                checkpoint.source_authority_namespace,
                original.source_authority_namespace
            );
            assert!(checkpoint.returned.is_none());
            assert!(!checkpoint.tree_retired && !checkpoint.pair_released);
            assert!(!checkpoint.sources_released && !checkpoint.retired);
            assert!(owned.snapshot().exit_code.is_none());
            assert!(owned.acknowledge_terminal().is_err());
            assert!(owned.ensure_released_for_retry().is_err());
            assert!(recovery_owner::claim(&writer).await.is_err());
            drop(session);
            drop(owned);

            // Crash before the first cancel RPC: the next owner must resume
            // cleanup, even if discovery would now be unavailable. It cannot
            // advertise return or retirement from this checkpoint alone.
            let reloaded = DurableLeaseWriter {
                path: writer.path.clone(),
                recovery_ownership: None,
                lease: Arc::new(Mutex::new(
                    DurableLeaseWriter::read_journal(&writer.path, &writer.wrapper_id()).unwrap(),
                )),
            };
            let owned = recovery_owner::claim(&reloaded).await.unwrap();
            let mut session = RecoverySession {
                recipe: load_recipe(&owned).unwrap(),
                writer: owned.clone(),
            };
            assert!(
                session
                    .checkpoint_completed_source_cancellation_with(0, async |_, _, _| {
                        panic!("restart must resume the durably pending cancellation")
                    })
                    .await
                    .unwrap()
            );
            assert_eq!(session.recipe.source_cancellation_settled, Some(false));
            assert!(session.recipe.returned.is_none());
            assert!(!session.recipe.sources_released && !session.recipe.retired);
            assert!(!owned.snapshot().terminal_acknowledged);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn completed_source_cancellation_preserves_unconfirmed_and_changed_evidence() {
        let _guard = test_guard!();
        for case in [
            "absent",
            "unconfirmed",
            "changed-journal",
            "changed-owner",
            "conflicting-completion",
            "recorded-success",
            "unstarted",
            "paired-absent",
            "paired-unconfirmed",
        ] {
            let (directory, writer) = completed_cancellation_fixture();
            let mut recipe = load_recipe(&writer).unwrap();
            match case {
                "conflicting-completion" => recipe.exit_code = Some(137),
                "unstarted" => recipe.execution_started = false,
                "paired-absent" | "paired-unconfirmed" => {
                    let root = recipe.source_roots[0].clone();
                    recipe.pair = Some((root.clone(), recipe.identity.clone()));
                    recipe.retire_root = Some(root);
                }
                _ => {}
            }
            writer
                .set_recovery(serde_json::to_value(recipe).unwrap())
                .unwrap();
            if case == "recorded-success" {
                writer.record_exit(0).unwrap();
            }
            let owned = recovery_owner::claim(&writer).await.unwrap();
            let mut session = RecoverySession {
                recipe: load_recipe(&owned).unwrap(),
                writer: owned.clone(),
            };
            let before = std::fs::read(&writer.path).unwrap();
            let changed = std::cell::RefCell::new(None);
            let result = session
                .checkpoint_completed_source_cancellation_with(0, async |_, _, _| {
                    assert_ne!(case, "unstarted");
                    match case {
                        "absent" | "paired-absent" => return Ok(false),
                        "unconfirmed" | "paired-unconfirmed" => {
                            anyhow::bail!("unconfirmed worker cancellation")
                        }
                        "changed-journal" => {
                            let mut next = owned.snapshot().recovery.unwrap();
                            next["identity"] = serde_json::json!("abcdef1234");
                            owned.set_recovery(next)?;
                            *changed.borrow_mut() = Some(std::fs::read(&writer.path)?);
                        }
                        "changed-owner" => {
                            std::fs::hard_link(
                                writer.path.with_extension("recovery.lock"),
                                directory.join("changed-recovery-gate.lock"),
                            )?;
                        }
                        _ => {}
                    }
                    Ok(true)
                })
                .await;
            if matches!(case, "absent" | "paired-absent") {
                assert!(!result.unwrap(), "{case}");
            } else {
                assert!(result.is_err(), "{case}");
            }
            assert_eq!(
                std::fs::read(&writer.path).unwrap(),
                changed.borrow().as_ref().unwrap_or(&before).clone(),
                "{case}"
            );
            assert_eq!(session.recipe.source_cancellation_settled, None);
            assert!(session.recipe.returned.is_none());
            assert!(!session.recipe.sources_released && !session.recipe.retired);
            assert!(!owned.snapshot().terminal_acknowledged);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn paired_cancellation_recovery_requires_the_exact_cleanup_binding() {
        let _guard = test_guard!();
        for pending in [false, true] {
            for case in [
                "other-token",
                "pair-outside-closure",
                "other-retirement-root",
                "missing-retirement-root",
                "invalid-pair-root",
                "corrupt-source-closure",
                "empty-source-closure",
                "unbound-namespace",
                "returned-outcome",
            ] {
                let (_directory, writer) = completed_cancellation_fixture();
                let mut recipe = load_recipe(&writer).unwrap();
                let root = recipe.source_roots[0].clone();
                recipe.pair = Some((root.clone(), recipe.identity.clone()));
                recipe.retire_root = Some(root);
                recipe.source_cancellation_settled = pending.then_some(false);
                match case {
                    "other-token" => recipe.pair.as_mut().unwrap().1 = "abcdef1234".into(),
                    "pair-outside-closure" => {
                        let other = "/data/projects/another-source".to_string();
                        recipe.pair.as_mut().unwrap().0 = other.clone();
                        recipe.retire_root = Some(other);
                    }
                    "other-retirement-root" => {
                        recipe.retire_root = Some("/data/projects/another-source".into());
                    }
                    "missing-retirement-root" => recipe.retire_root = None,
                    "invalid-pair-root" => {
                        recipe.pair.as_mut().unwrap().0 = "../source-recovery".into();
                    }
                    "corrupt-source-closure" => {
                        recipe.source_roots.push("/data/projects/../other".into());
                    }
                    "empty-source-closure" => recipe.source_roots.clear(),
                    "unbound-namespace" => recipe.source_authority_namespace = None,
                    "returned-outcome" => recipe.returned = Some(EXIT_BUILD_ERROR),
                    _ => unreachable!(),
                }
                writer
                    .set_recovery(serde_json::to_value(recipe).unwrap())
                    .unwrap();
                let owned = recovery_owner::claim(&writer).await.unwrap();
                let mut session = RecoverySession {
                    recipe: load_recipe(&owned).unwrap(),
                    writer: owned.clone(),
                };
                let before = std::fs::read(&writer.path).unwrap();
                assert!(
                    session
                        .checkpoint_completed_source_cancellation_with(137, async |_, _, _| {
                            panic!("{case}: inconsistent ownership cannot query another intent")
                        })
                        .await
                        .is_err(),
                    "{case}, pending={pending}"
                );
                assert_eq!(std::fs::read(&writer.path).unwrap(), before, "{case}");
                if !matches!(case, "unbound-namespace" | "returned-outcome") {
                    // Pre-execution and execution-lost callers can enter
                    // directly. They must reject the same invalid binding
                    // before publishing intent or contacting the worker.
                    assert!(cancel_source_grant(session, 1).await.is_err(), "{case}");
                    assert_eq!(std::fs::read(&writer.path).unwrap(), before, "{case}");
                }
                assert!(!owned.snapshot().terminal_acknowledged, "{case}");
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn paired_cancellation_recovery_checks_canonical_binding_without_rewriting_evidence() {
        let _guard = test_guard!();
        for namespace in [
            SourceAuthorityNamespace::Current,
            SourceAuthorityNamespace::Legacy,
        ] {
            let (_directory, writer) = completed_cancellation_fixture();
            let mut recipe = load_recipe(&writer).unwrap();
            let root = recipe.source_roots[0].clone();
            recipe.source_roots[0] = format!("{root}/");
            recipe.pair = Some((format!("{root}/./"), recipe.identity.clone()));
            recipe.retire_root = Some(format!("{root}//"));
            recipe.source_authority_namespace = Some(namespace);
            writer
                .set_recovery(serde_json::to_value(recipe).unwrap())
                .unwrap();
            let owned = recovery_owner::claim(&writer).await.unwrap();
            let mut session = RecoverySession {
                recipe: load_recipe(&owned).unwrap(),
                writer: owned.clone(),
            };
            let before = std::fs::read(&writer.path).unwrap();
            assert!(
                !session
                    .checkpoint_completed_source_cancellation_with(137, async |_, roots, _| {
                        assert_eq!(roots, std::slice::from_ref(&root));
                        Ok(false)
                    })
                    .await
                    .unwrap()
            );
            assert_eq!(std::fs::read(&writer.path).unwrap(), before);
            assert_eq!(session.recipe.source_authority_namespace, Some(namespace));
            assert_eq!(
                session.recipe.pair.as_ref().unwrap().0,
                format!("{root}/./")
            );
            assert_eq!(session.recipe.retire_root, Some(format!("{root}//")));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn paired_cancellation_recovery_defers_unreleased_pair_to_guarded_cleanup() {
        let _guard = test_guard!();
        for pending in [false, true] {
            for tree_retired in [false, true] {
                let (_directory, writer) = retired_pair_cancellation_fixture(pending);
                let mut recipe = load_recipe(&writer).unwrap();
                recipe.tree_retired = tree_retired;
                recipe.retained_materialized = tree_retired.then_some(true);
                writer
                    .set_recovery(serde_json::to_value(recipe).unwrap())
                    .unwrap();
                let owned = recovery_owner::claim(&writer).await.unwrap();
                let mut session = RecoverySession {
                    recipe: load_recipe(&owned).unwrap(),
                    writer: owned.clone(),
                };
                let original = session.recipe.clone();
                let before = std::fs::read(&writer.path).unwrap();
                assert_eq!(
                    session
                        .resume_retired_source_pair_cancellation_with(
                            async |_, roots, token| {
                                assert!(tree_retired && !pending);
                                assert_eq!(roots, original.source_roots);
                                assert_eq!(token, original.identity);
                                Ok(true)
                            },
                            async |_, root, token| {
                                assert!(tree_retired);
                                assert_eq!(root, original.pair.as_ref().unwrap().0);
                                assert_eq!(token, original.identity);
                                Ok(false)
                            },
                            async |_, _, _| panic!("the pair has no release proof"),
                            async |_| panic!("cleanup has not retired the pair"),
                        )
                        .await
                        .unwrap(),
                    None
                );
                assert_eq!(std::fs::read(&writer.path).unwrap(), before);
                // A false release probe grants no source access. The exact
                // execution completion must instead durably route this
                // journal to cancel_source_grant's real cleanup guard.
                assert!(
                    session
                        .checkpoint_completed_source_cancellation_with(137, async |_, _, _| {
                            assert!(!pending);
                            Ok(true)
                        })
                        .await
                        .unwrap()
                );
                let checkpoint = load_recipe(&owned).unwrap();
                assert_eq!(checkpoint.exit_code, Some(137));
                assert_eq!(checkpoint.source_cancellation_settled, Some(false));
                assert_eq!(checkpoint.tree_retired, tree_retired);
                assert_eq!(
                    checkpoint.retained_materialized,
                    tree_retired.then_some(true)
                );
                assert_eq!(checkpoint.pair, original.pair);
                assert_eq!(checkpoint.retire_root, original.retire_root);
                assert!(!checkpoint.pair_released && !checkpoint.sources_released);
                assert!(checkpoint.returned.is_none() && !checkpoint.retired);
                assert!(owned.acknowledge_terminal().is_err());
                assert!(recovery_owner::claim(&writer).await.is_err());
                drop(session);
                drop(owned);

                let reloaded = DurableLeaseWriter {
                    path: writer.path.clone(),
                    recovery_ownership: None,
                    lease: Arc::new(Mutex::new(
                        DurableLeaseWriter::read_journal(&writer.path, &writer.wrapper_id())
                            .unwrap(),
                    )),
                };
                let owned = recovery_owner::claim(&reloaded).await.unwrap();
                let mut session = RecoverySession {
                    recipe: load_recipe(&owned).unwrap(),
                    writer: owned.clone(),
                };
                assert!(
                    session
                        .checkpoint_completed_source_cancellation_with(137, async |_, _, _| {
                            panic!("restart must retain the cleanup obligation")
                        })
                        .await
                        .unwrap()
                );
                assert_eq!(session.recipe.tree_retired, tree_retired);
                assert_eq!(
                    session.recipe.retained_materialized,
                    tree_retired.then_some(true)
                );
                assert!(!session.recipe.pair_released && !session.recipe.sources_released);
                assert!(session.recipe.returned.is_none() && !session.recipe.retired);
                assert!(!owned.snapshot().terminal_acknowledged);
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn paired_cancellation_recovery_settles_before_acknowledgement_and_survives_reload() {
        let _guard = test_guard!();
        for (started, recorded_pair_release, observed_exit) in [
            (false, false, None),
            (true, false, Some(137)),
            (true, true, None),
        ] {
            let (_directory, writer) = retired_pair_cancellation_fixture(started);
            let mut recipe = load_recipe(&writer).unwrap();
            recipe.pair_released = recorded_pair_release;
            recipe.source_authority_namespace = Some(SourceAuthorityNamespace::Legacy);
            writer
                .set_recovery(serde_json::to_value(recipe).unwrap())
                .unwrap();
            if let Some(exit) = observed_exit {
                writer.record_exit(exit).unwrap();
            }
            let expected_exit = observed_exit.unwrap_or(EXIT_BUILD_ERROR);
            let owned = recovery_owner::claim(&writer).await.unwrap();
            let mut session = RecoverySession {
                recipe: load_recipe(&owned).unwrap(),
                writer: owned.clone(),
            };
            let original = session.recipe.clone();
            let calls = std::cell::RefCell::new(Vec::new());
            let result = session
                .resume_retired_source_pair_cancellation_with(
                    async |worker, roots, identity| {
                        assert!(!started);
                        assert_eq!(worker.id, original.worker.id);
                        assert_eq!(roots, original.source_roots);
                        assert_eq!(identity, original.identity);
                        calls.borrow_mut().push("cancellation evidence");
                        Ok(true)
                    },
                    async |worker, root, token| {
                        assert!(!recorded_pair_release);
                        assert_eq!(worker.id, original.worker.id);
                        assert_eq!(
                            (root, token),
                            (
                                original.pair.as_ref().unwrap().0.as_str(),
                                original.identity.as_str()
                            )
                        );
                        calls.borrow_mut().push("pair receipt");
                        Ok(true)
                    },
                    async |worker, roots, identity| {
                        assert_eq!(worker.id, original.worker.id);
                        assert_eq!(roots, original.source_roots);
                        assert_eq!(identity, original.identity);
                        assert_eq!(
                            load_recipe(&owned)?.source_cancellation_settled,
                            Some(false)
                        );
                        assert!(owned.acknowledge_terminal().is_err());
                        assert!(recovery_owner::claim(&writer).await.is_err());
                        calls.borrow_mut().push("cancel and finish");
                        Ok(())
                    },
                    async |session| {
                        assert_eq!(session.recipe.returned, Some(expected_exit));
                        assert!(session.recipe.tree_retired && session.recipe.pair_released);
                        assert!(session.recipe.sources_released);
                        session
                            .reconcile_source_cancellation_with(async |_, _, _| {
                                calls.borrow_mut().push("settlement");
                                Ok(())
                            })
                            .await
                    },
                )
                .await
                .unwrap();
            assert_eq!(result, Some(expected_exit));
            let mut expected_calls = Vec::new();
            if !started {
                expected_calls.push("cancellation evidence");
            }
            if !recorded_pair_release {
                expected_calls.push("pair receipt");
            }
            expected_calls.extend(["cancel and finish", "settlement"]);
            assert_eq!(*calls.borrow(), expected_calls);
            assert!(!owned.snapshot().terminal_acknowledged);
            assert_eq!(
                session.recipe.source_authority_namespace,
                original.source_authority_namespace
            );
            assert_eq!(session.recipe.retained_root, original.retained_root);
            assert_eq!(session.recipe.retained_materialized, Some(true));
            assert_eq!(
                session.recipe.exit_code, None,
                "metadata retirement must not invent execution completion"
            );
            owned.record_exit(expected_exit).unwrap();
            let wrapper_id = owned.wrapper_id();
            recovery_completion::finish(&owned, async |_request: &str| {
                Ok(format!(
                    "HTTP/1.1 200 OK\r\n\r\n{}",
                    serde_json::json!({
                        "status": "completed",
                        "local_wrapper_id": wrapper_id,
                        "record": {"id": 41, "worker_id": "source-recovery", "exit_code": 130}
                    })
                ))
            })
            .await
            .unwrap();
            assert!(owned.snapshot().terminal_acknowledged);
            assert_eq!(load_recipe(&owned).unwrap().daemon_exit_code, Some(130));
            let acknowledged = std::fs::read(&writer.path).unwrap();
            drop(session);
            drop(owned);

            let reloaded = DurableLeaseWriter {
                path: writer.path.clone(),
                recovery_ownership: None,
                lease: Arc::new(Mutex::new(
                    DurableLeaseWriter::read_journal(&writer.path, &writer.wrapper_id()).unwrap(),
                )),
            };
            let owned = recovery_owner::claim(&reloaded).await.unwrap();
            assert_eq!(
                recover_owned_job_with_daemon(&owned, false, async |_request: &str| {
                    panic!("settled cancellation must not reopen daemon accounting")
                })
                .await
                .unwrap(),
                expected_exit
            );
            assert_eq!(std::fs::read(&writer.path).unwrap(), acknowledged);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn paired_cancellation_recovery_preserves_missing_and_conflicting_evidence() {
        let _guard = test_guard!();
        for case in [
            "legacy-no-cancellation",
            "legacy-unconfirmed-cancellation",
            "legacy-no-pair-receipt",
            "pending-live-pair",
            "pair-transport-error",
            "unretired-tree",
            "unbound-namespace",
            "other-pair-token",
            "recorded-success",
            "no-journal-owner",
        ] {
            let started = !case.starts_with("legacy-");
            let (_directory, writer) = retired_pair_cancellation_fixture(started);
            let mut recipe = load_recipe(&writer).unwrap();
            match case {
                "unretired-tree" => {
                    recipe.tree_retired = false;
                    recipe.retained_materialized = None;
                }
                "unbound-namespace" => recipe.source_authority_namespace = None,
                "other-pair-token" => {
                    recipe.retained_root = None;
                    recipe.retained_materialized = None;
                    recipe.pair.as_mut().unwrap().1 = "1123456789abcdef0123456789abcdef".into();
                }
                _ => {}
            }
            writer
                .set_recovery(serde_json::to_value(recipe).unwrap())
                .unwrap();
            if case == "recorded-success" {
                writer.record_exit(0).unwrap();
            }
            let owned = recovery_owner::claim(&writer).await.unwrap();
            let mut session = RecoverySession {
                recipe: load_recipe(&owned).unwrap(),
                writer: if case == "no-journal-owner" {
                    writer.clone()
                } else {
                    owned.clone()
                },
            };
            let before = std::fs::read(&writer.path).unwrap();
            let result = session
                .resume_retired_source_pair_cancellation_with(
                    async |_, _, _| {
                        if case == "legacy-unconfirmed-cancellation" {
                            anyhow::bail!("worker cancellation evidence is unconfirmed")
                        }
                        Ok(case != "legacy-no-cancellation")
                    },
                    async |_, _, _| {
                        assert_ne!(case, "legacy-no-cancellation");
                        assert_ne!(case, "legacy-unconfirmed-cancellation");
                        if case == "pair-transport-error" {
                            anyhow::bail!("unconfirmed pair receipt")
                        }
                        Ok(false)
                    },
                    async |_, _, _| panic!("{case}: no worker mutation is authorized"),
                    async |_| panic!("{case}: no settlement is authorized"),
                )
                .await;
            if matches!(
                case,
                "legacy-no-cancellation"
                    | "legacy-no-pair-receipt"
                    | "pending-live-pair"
                    | "unretired-tree"
            ) {
                assert_eq!(result.unwrap(), None, "{case}");
            } else {
                assert!(result.is_err(), "{case}");
            }
            assert!(!owned.snapshot().terminal_acknowledged, "{case}");
            assert_eq!(std::fs::read(&writer.path).unwrap(), before, "{case}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn paired_cancellation_recovery_reloads_legacy_fence_after_lost_reply() {
        let _guard = test_guard!();
        for lost_reply in ["cancellation", "settlement"] {
            let (_directory, writer) = retired_pair_cancellation_fixture(false);
            let owned = recovery_owner::claim(&writer).await.unwrap();
            let mut session = RecoverySession {
                recipe: load_recipe(&owned).unwrap(),
                writer: owned.clone(),
            };
            assert!(
                owned
                    .snapshot()
                    .recovery
                    .as_ref()
                    .unwrap()
                    .get("source_cancellation_settled")
                    .is_none(),
                "the old journal has no cancellation-obligation checkpoint"
            );
            // The supplied worker observation is a matching marker without
            // a completed receipt. Native registry/SSH tests exercise those
            // bytes and locks; this test checks durable journal restart after
            // discovery, and must not treat the marker as release authority.
            let worker_finished = std::cell::Cell::new(false);
            let result = session
                .resume_retired_source_pair_cancellation_with(
                    async |_, _, _| {
                        assert!(!worker_finished.get());
                        Ok(true)
                    },
                    async |_, _, _| {
                        assert!(!worker_finished.get());
                        Ok(true)
                    },
                    async |_, _, _| {
                        assert_eq!(
                            load_recipe(&owned)?.source_cancellation_settled,
                            Some(false)
                        );
                        worker_finished.set(true);
                        if lost_reply == "cancellation" {
                            anyhow::bail!("worker cancelled but its reply was lost")
                        }
                        Ok(())
                    },
                    async |session| {
                        assert!(worker_finished.get());
                        session
                            .reconcile_source_cancellation_with(async |_, _, _| {
                                anyhow::bail!("worker settled but its reply was lost")
                            })
                            .await
                    },
                )
                .await;
            assert!(result.is_err());
            let checkpoint = load_recipe(&owned).unwrap();
            assert_eq!(checkpoint.source_cancellation_settled, Some(false));
            assert!(worker_finished.get());
            assert_eq!(checkpoint.returned.is_some(), lost_reply == "settlement");
            assert!(!checkpoint.retired && !owned.snapshot().terminal_acknowledged);
            drop(session);
            drop(owned);

            let reloaded = DurableLeaseWriter {
                path: writer.path.clone(),
                recovery_ownership: None,
                lease: Arc::new(Mutex::new(
                    DurableLeaseWriter::read_journal(&writer.path, &writer.wrapper_id()).unwrap(),
                )),
            };
            let owned = recovery_owner::claim(&reloaded).await.unwrap();
            let mut session = RecoverySession {
                recipe: load_recipe(&owned).unwrap(),
                writer: owned.clone(),
            };
            if lost_reply == "cancellation" {
                assert_eq!(
                    session
                        .resume_retired_source_pair_cancellation_with(
                            async |_, _, _| panic!(
                                "the durable cancellation obligation survives restart"
                            ),
                            async |_, _, _| Ok(true),
                            async |_, _, _| Ok(()),
                            async |session| session
                                .reconcile_source_cancellation_with(async |_, _, _| Ok(()))
                                .await,
                        )
                        .await
                        .unwrap(),
                    Some(EXIT_BUILD_ERROR)
                );
            } else {
                // Production's returned-result branch reaches the same final
                // reconciliation; all tree/pair/source retirement is durable,
                // so no worker content or pair acquisition remains to repeat.
                assert!(
                    session.recipe.tree_retired
                        && session.recipe.pair_released
                        && session.recipe.sources_released
                );
                session
                    .reconcile_source_cancellation_with(async |_, _, _| Ok(()))
                    .await
                    .unwrap();
                session.retired().unwrap();
            }
            let settled = load_recipe(&owned).unwrap();
            assert_eq!(settled.returned, Some(EXIT_BUILD_ERROR));
            assert_eq!(settled.source_cancellation_settled, Some(true));
            assert!(settled.retired);
            assert!(
                !owned.snapshot().terminal_acknowledged,
                "daemon acknowledgement is still a separate gate"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn paired_cancellation_recovery_refuses_changed_journal_and_failed_publication() {
        let _guard = test_guard!();
        for failure in ["identity", "journal-gate"] {
            let (directory, writer) = retired_pair_cancellation_fixture(true);
            let owned = recovery_owner::claim(&writer).await.unwrap();
            let mut session = RecoverySession {
                recipe: load_recipe(&owned).unwrap(),
                writer: owned.clone(),
            };
            let before = std::fs::read(&writer.path).unwrap();
            let changed = std::cell::RefCell::new(None);
            let result = session
                .resume_retired_source_pair_cancellation_with(
                    async |_, _, _| panic!("current cancellation is already durable"),
                    async |_, _, _| Ok(true),
                    async |_, _, _| {
                        if failure == "identity" {
                            let mut next = owned.snapshot().recovery.unwrap();
                            next["identity"] =
                                serde_json::json!("1123456789abcdef0123456789abcdef");
                            owned.set_recovery(next)?;
                            *changed.borrow_mut() = Some(std::fs::read(&writer.path)?);
                        } else {
                            std::fs::hard_link(
                                writer.path.with_extension("recovery.lock"),
                                directory.join("changed-recovery-gate.lock"),
                            )?;
                        }
                        Ok(())
                    },
                    async |_| panic!("changed evidence cannot advance to settlement"),
                )
                .await;
            assert!(result.is_err(), "{failure}");
            assert!(!session.recipe.sources_released && !session.recipe.pair_released);
            assert!(session.recipe.returned.is_none());
            assert!(!owned.snapshot().terminal_acknowledged);
            assert_eq!(
                std::fs::read(&writer.path).unwrap(),
                changed.borrow().as_ref().unwrap_or(&before).clone(),
                "{failure}: recovery overwrote unverified evidence"
            );
        }
    }

    #[cfg(unix)]
    fn go_fixture_command(go: &str, args: &[&str], environment: &[&str]) -> String {
        shell_words::join(
            [
                "env",
                "GOENV=off",
                "GOTOOLCHAIN=local",
                "GOWORK=off",
                "GOFLAGS=",
                "GOOS=",
                "GOARCH=",
                "CGO_ENABLED=0",
                "GOMAXPROCS=1",
                "GOPROXY=off",
                "GOSUMDB=off",
            ]
            .into_iter()
            .chain(environment.iter().copied())
            .chain(std::iter::once(go))
            .chain(args.iter().copied()),
        )
    }

    #[cfg(unix)]
    async fn run_go_fixture(command: &mut tokio::process::Command) -> std::process::Output {
        run_published(command, Duration::from_secs(120))
            .await
            .expect("Go and rsync are required for the Go delivery regression")
    }

    /// Run a program that this test process may have published itself. A
    /// sibling test that forks meanwhile holds a copy of the write descriptor
    /// until its child execs, and running the program in that window fails
    /// with ETXTBSY before it starts. Retry only that error.
    #[cfg(unix)]
    async fn run_published(
        command: &mut tokio::process::Command,
        bound: Duration,
    ) -> std::io::Result<std::process::Output> {
        command.stdin(Stdio::null()).kill_on_drop(true);
        let mut attempts = 0;
        loop {
            match tokio::time::timeout(bound, command.output())
                .await
                .expect("output fixture exceeded its bound")
            {
                Err(error)
                    if error.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 50 =>
                {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                result => return result,
            }
        }
    }

    #[cfg(unix)]
    struct GoImplicitFixture {
        module: &'static str,
        args: &'static [&'static str],
        output: &'static str,
        source: &'static str,
        tagged: bool,
        expected_stdout: &'static [u8],
    }

    #[cfg(unix)]
    fn go_implicit_fixtures() -> [GoImplicitFixture; 5] {
        [
            GoImplicitFixture {
                module: "fixture.invalid/bare-command",
                args: &["build"],
                output: "bare-command",
                source: "main.go",
                tagged: false,
                expected_stdout: b"go-implicit-ok\n",
            },
            GoImplicitFixture {
                module: "fixture.invalid/dot-command",
                args: &["build", "-p=1", "-trimpath", "."],
                output: "dot-command",
                source: "main.go",
                tagged: false,
                expected_stdout: b"go-implicit-ok\n",
            },
            GoImplicitFixture {
                module: "fixture.invalid/named-files",
                args: &["build", "-p=1", "helper.go", "entry.go"],
                // The first named Go file determines the executable name,
                // even when the main function is in a different source file.
                output: "helper",
                source: "entry.go",
                tagged: false,
                expected_stdout: b"go-implicit-ok\n",
            },
            GoImplicitFixture {
                module: "fixture.invalid/versioned-command/v2",
                args: &[
                    "build",
                    "-p=1",
                    "-tags=selected",
                    "-ldflags",
                    "-s -w -X main.label=go-tagged-ok",
                    ".",
                ],
                output: "versioned-command",
                source: "main.go",
                tagged: true,
                expected_stdout: b"go-tagged-ok\n",
            },
            GoImplicitFixture {
                module: "fixture.invalid/glob-command",
                args: &["build", "-p=1", "./..."],
                output: "glob-command",
                source: "main.go",
                tagged: false,
                expected_stdout: b"go-implicit-ok\n",
            },
        ]
    }

    #[cfg(unix)]
    fn write_go_implicit_fixture(root: &Path, fixture: &GoImplicitFixture) {
        std::fs::create_dir_all(root).unwrap();
        std::fs::write(
            root.join("go.mod"),
            format!("module {}\n\ngo 1.20\n", fixture.module),
        )
        .unwrap();
        let tag = if fixture.tagged {
            "//go:build selected\n\n"
        } else {
            ""
        };
        std::fs::write(
            root.join(fixture.source),
            format!(
                "{tag}package main\nimport \"fmt\"\nvar label = \"go-implicit-ok\"\nfunc main() {{ fmt.Println(label) }}\n"
            ),
        )
        .unwrap();
        if fixture.source == "entry.go" {
            std::fs::write(root.join("helper.go"), b"package main\nfunc helper() {}\n").unwrap();
        }
    }

    #[cfg(unix)]
    fn go_fixture_tree(root: &Path) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;

        fn visit(root: &Path, relative: &Path, tree: &mut BTreeMap<PathBuf, (u32, Vec<u8>)>) {
            for entry in std::fs::read_dir(root.join(relative)).unwrap() {
                let entry = entry.unwrap();
                let relative = relative.join(entry.file_name());
                let path = root.join(&relative);
                let metadata = std::fs::symlink_metadata(&path).unwrap();
                let bytes = if metadata.file_type().is_symlink() {
                    std::fs::read_link(&path)
                        .unwrap()
                        .as_os_str()
                        .as_bytes()
                        .to_vec()
                } else if metadata.is_file() {
                    std::fs::read(&path).unwrap()
                } else {
                    assert!(metadata.is_dir(), "unexpected Go fixture path: {path:?}");
                    Vec::new()
                };
                tree.insert(relative.clone(), (metadata.mode(), bytes));
                if metadata.is_dir() {
                    visit(root, &relative, tree);
                }
            }
        }

        let mut tree = BTreeMap::new();
        visit(root, Path::new(""), &mut tree);
        tree
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn go_implicit_output_discovery_matches_native_names_without_source_mutation() {
        use super::super::artifact_patterns::direct_compiler::{
            go_build_execution_command, validate_go_build_output,
        };
        use tokio::process::Command;

        for fixture in go_implicit_fixtures() {
            let directory = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let root = directory.path();
            write_go_implicit_fixture(root, &fixture);
            std::fs::write(
                root.join(fixture.output),
                b"old executable must not qualify",
            )
            .unwrap();
            let before = go_fixture_tree(root);
            // The install target's directory is a machine-local property.
            // Only its compiler-selected basename defines this build output.
            let caller_bin = format!("GOBIN={}", root.join("caller-bin").display());
            let worker_bin = format!("GOBIN={}", root.join("worker-bin").display());
            let command = go_fixture_command("go", fixture.args, &[&caller_bin]);
            assert_eq!(
                rch_common::classify_command(&command).kind,
                Some(CompilationKind::GoBuild),
                "{command}"
            );
            let environment = validate_go_build_output(&command, root, root)
                .await
                .unwrap();
            assert_eq!(go_fixture_tree(root), before, "query changed {command}");
            let contract = environment.output_contract();
            assert_eq!(
                contract.required_files,
                std::collections::BTreeSet::from([PathBuf::from(fixture.output)]),
                "{command}"
            );
            let worker_command = go_fixture_command("go", fixture.args, &[&worker_bin]);
            let guarded = go_build_execution_command(&worker_command, &environment, None).unwrap();
            let mut compiler = Command::new("sh");
            compiler.args(["-c", &guarded]).current_dir(root);
            let output = run_go_fixture(&mut compiler).await;
            assert!(output.status.success(), "{command}: {output:?}");
            contract.verify_staged(root).unwrap();
            let mut executable = Command::new(root.join(fixture.output));
            let output = run_go_fixture(&mut executable).await;
            assert!(output.status.success(), "{command}: {output:?}");
            assert_eq!(output.stdout, fixture.expected_stdout, "{command}");
            let mut after = go_fixture_tree(root);
            after.insert(
                PathBuf::from(fixture.output),
                before[Path::new(fixture.output)].clone(),
            );
            assert_eq!(
                after, before,
                "build changed inputs or added outputs: {command}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn go_explicit_output_still_preserves_embedded_old_input_and_exact_delivery() {
        use super::super::artifact_patterns::direct_compiler::{
            go_build_execution_command, validate_go_build_output,
        };
        use tokio::process::Command;

        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let root = directory.path();
        std::fs::write(
            root.join("go.mod"),
            b"module fixture.invalid/explicit\n\ngo 1.20\n",
        )
        .unwrap();
        std::fs::write(
            root.join("main.go"),
            b"package main\nimport (\"fmt\"; _ \"embed\")\nvar label = \"unset\"\n//go:embed explicit-app\nvar previous string\nfunc main() { fmt.Println(label + \":\" + previous) }\n",
        )
        .unwrap();
        std::fs::write(root.join("explicit-app"), b"old executable input").unwrap();
        let before = go_fixture_tree(root);
        let command = go_fixture_command(
            "go",
            &[
                "build",
                "-p=1",
                "-o=explicit-app",
                "-ldflags",
                "-s -w -X main.label=go-explicit-ok",
                "main.go",
            ],
            &[],
        );
        assert_eq!(
            rch_common::classify_command(&command).kind,
            Some(CompilationKind::GoBuild)
        );
        let environment = validate_go_build_output(&command, root, root)
            .await
            .unwrap();
        assert_eq!(go_fixture_tree(root), before);
        let contract = environment.output_contract();
        assert_eq!(
            contract.required_files,
            std::collections::BTreeSet::from([PathBuf::from("explicit-app")])
        );
        let guarded = go_build_execution_command(&command, &environment, None).unwrap();
        let mut compiler = Command::new("sh");
        compiler.args(["-c", &guarded]).current_dir(root);
        let output = run_go_fixture(&mut compiler).await;
        assert!(output.status.success(), "{output:?}");
        contract.verify_staged(root).unwrap();
        let mut executable = Command::new(root.join("explicit-app"));
        let output = run_go_fixture(&mut executable).await;
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"go-explicit-ok:old executable input\n");
        let mut after = go_fixture_tree(root);
        after.insert(
            PathBuf::from("explicit-app"),
            before[Path::new("explicit-app")].clone(),
        );
        assert_eq!(after, before);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn go_implicit_package_probe_preserves_project_local_go_cache() {
        use super::super::artifact_patterns::direct_compiler::{
            go_build_execution_command, validate_go_build_output,
        };
        use std::os::unix::fs::symlink;
        use tokio::process::Command;

        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let checkout = directory.path().join("checkout");
        let root = checkout.as_path();
        let fixture = go_implicit_fixtures().into_iter().next().unwrap();
        write_go_implicit_fixture(root, &fixture);
        // Go can skip file-hash cache writes for files created less than two
        // seconds ago. Age the owned fixture deterministically so the probe
        // must also preserve the usual stable-checkout case, without sleeping.
        let modified = std::time::SystemTime::now() - Duration::from_secs(10);
        for relative in ["go.mod", fixture.source] {
            std::fs::File::open(root.join(relative))
                .unwrap()
                .set_times(std::fs::FileTimes::new().set_modified(modified))
                .unwrap();
        }
        let cache = root.join("local-go-cache");
        std::fs::create_dir(&cache).unwrap();
        std::fs::write(cache.join("sentinel"), b"existing caller cache bytes").unwrap();
        let cache_environment = format!("GOCACHE={}", cache.display());
        let command = go_fixture_command("go", fixture.args, &[&cache_environment]);
        let before = go_fixture_tree(root);
        let environment = validate_go_build_output(&command, root, root)
            .await
            .unwrap();
        assert_eq!(
            environment.output_contract().required_files,
            std::collections::BTreeSet::from([PathBuf::from(fixture.output)])
        );
        let after = go_fixture_tree(root);
        assert!(
            after == before,
            "package discovery changed the caller tree ({} entries before, {} after); first changed paths: {:?}",
            before.len(),
            after.len(),
            after
                .iter()
                .filter(|(path, value)| before.get(*path) != Some(*value))
                .map(|(path, _)| path)
                .take(8)
                .collect::<Vec<_>>()
        );

        // Module downloads and zip extraction can mutate GOMODCACHE even for
        // list -find with readonly go.mod/go.sum. Reject overlap with the
        // complete selected source tree before either endpoint asks for a
        // package, including a missing suffix under an outside symlink.
        let modules = root.join("local-module-cache");
        std::fs::create_dir(&modules).unwrap();
        std::fs::write(modules.join("sentinel"), b"existing module cache bytes").unwrap();
        let alias = directory.path().join("outside-module-cache-alias");
        symlink(&modules, &alias).unwrap();
        let invocation = root.join("nested-command");
        std::fs::create_dir(&invocation).unwrap();
        std::fs::write(
            invocation.join("main.go"),
            b"package main\nfunc main() {}\n",
        )
        .unwrap();
        for (cwd, module_cache) in [
            (root.to_path_buf(), modules.clone()),
            (root.to_path_buf(), root.join("missing-module-cache")),
            (root.to_path_buf(), alias.join("missing-child")),
            (invocation, modules),
        ] {
            let environment = validate_go_build_output(&command, &cwd, root)
                .await
                .unwrap();
            let module_cache_environment = format!("GOMODCACHE={}", module_cache.display());
            let refused = go_fixture_command(
                "go",
                fixture.args,
                &[&cache_environment, &module_cache_environment],
            );
            let before = go_fixture_tree(directory.path());
            let error = validate_go_build_output(&refused, &cwd, root)
                .await
                .unwrap_err();
            assert!(format!("{error:#}").contains("module cache"), "{error:#}");
            assert_eq!(go_fixture_tree(directory.path()), before);
            let guarded = go_build_execution_command(&refused, &environment, None).unwrap();
            let mut compiler = Command::new("sh");
            compiler.args(["-c", &guarded]).current_dir(&cwd);
            let output = run_go_fixture(&mut compiler).await;
            assert_eq!(output.status.code(), Some(113), "{output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("module cache"),
                "{output:?}"
            );
            assert_eq!(go_fixture_tree(directory.path()), before);
        }

        // Toolchain selection runs before most Go commands, including env
        // GOMODCACHE. Its downloader must not reach a protected source cache
        // before the cheap cache-location guard has rejected that overlap.
        let future = root.join("future-toolchain");
        std::fs::create_dir(&future).unwrap();
        std::fs::write(
            future.join("go.mod"),
            b"module fixture.invalid/future\n\ngo 1.99.0\n\ntoolchain go1.99.1\n",
        )
        .unwrap();
        std::fs::write(future.join("main.go"), b"package main\nfunc main() {}\n").unwrap();
        let module_cache_environment =
            format!("GOMODCACHE={}", root.join("local-module-cache").display());
        let future_command = go_fixture_command(
            "go",
            fixture.args,
            &[
                "GOTOOLCHAIN=auto",
                "GOPROXY=off",
                &cache_environment,
                &module_cache_environment,
            ],
        );
        let before = go_fixture_tree(directory.path());
        let error = validate_go_build_output(&future_command, &future, root)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("module cache"), "{error:#}");
        assert_eq!(go_fixture_tree(directory.path()), before);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn go_implicit_output_guards_refuse_changed_packages_and_stale_files() {
        use super::super::artifact_patterns::direct_compiler::{
            go_build_execution_command, validate_go_build_output,
        };
        use std::os::unix::fs::{PermissionsExt, symlink};
        use tokio::process::Command;

        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let root = directory.path();
        let fixture = GoImplicitFixture {
            module: "fixture.invalid/guard-main",
            args: &["build", "-p=1", "."],
            output: "guard-main",
            source: "main.go",
            tagged: false,
            expected_stdout: b"go-implicit-ok\n",
        };
        write_go_implicit_fixture(root, &fixture);
        for (name, source) in [
            (
                "library",
                "package library\nfunc Value() int { return 37 }\n",
            ),
            ("other", "package main\nfunc main() {}\n"),
        ] {
            std::fs::create_dir(root.join(name)).unwrap();
            std::fs::write(root.join(name).join("main.go"), source).unwrap();
        }
        std::fs::write(root.join(fixture.output), b"old executable must survive").unwrap();
        std::fs::set_permissions(root.join("go.mod"), std::fs::Permissions::from_mode(0o444))
            .unwrap();

        // This recording wrapper runs the authentic Go env/list commands.
        // Its marker detects a workload invocation on a refusal path; it is
        // not an alternate implementation of package discovery or compilation.
        let mut real_env = Command::new("sh");
        real_env
            .args(["-c", &go_fixture_command("go", &["env", "GOROOT"], &[])])
            .current_dir(root);
        let output = run_go_fixture(&mut real_env).await;
        assert!(output.status.success(), "{output:?}");
        let real_go =
            PathBuf::from(String::from_utf8(output.stdout).unwrap().trim()).join("bin/go");
        let real_go = shell_escape::escape(real_go.to_string_lossy());
        let shim = root.join("bin/go");
        std::fs::create_dir(shim.parent().unwrap()).unwrap();
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\ncase \"$1\" in\nenv|list) exec {real_go} \"$@\";;\nbuild) printf '%s\\n' invoked > workload-invoked; exec {real_go} \"$@\";;\nesac\nexit 114\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let command = go_fixture_command(shim.to_str().unwrap(), fixture.args, &[]);
        let before = go_fixture_tree(root);
        let environment = validate_go_build_output(&command, root, root)
            .await
            .unwrap();
        assert_eq!(go_fixture_tree(root), before);
        for args in [
            vec!["build", "-p=1", "./library"],
            vec!["build", "-p=1", ".", "./other"],
            vec!["build", "-p=1", ".", "./library"],
            vec!["build", "-p=1", "./..."],
            vec!["build", "-p=1", "./missing"],
        ] {
            let refused = go_fixture_command(shim.to_str().unwrap(), &args, &[]);
            assert!(
                validate_go_build_output(&refused, root, root)
                    .await
                    .is_err(),
                "{refused}"
            );
            assert_eq!(go_fixture_tree(root), before, "query changed {refused}");
        }
        // A workspace can write go.work.sum even under -mod=readonly. Keep
        // that path outside implicit output discovery before any build runs.
        let workspace = root.join("go.work");
        std::fs::write(&workspace, b"go 1.20\nuse .\n").unwrap();
        let workspace_env = format!("GOWORK={}", workspace.display());
        let workspace_command =
            go_fixture_command(shim.to_str().unwrap(), fixture.args, &[&workspace_env]);
        let with_workspace = go_fixture_tree(root);
        assert!(
            validate_go_build_output(&workspace_command, root, root)
                .await
                .is_err()
        );
        assert_eq!(go_fixture_tree(root), with_workspace);

        let guarded = go_build_execution_command(&command, &environment, None).unwrap();
        let original_source = std::fs::read(root.join("main.go")).unwrap();
        for source in [
            b"package library\nfunc Value() int { return 1 }\n".as_slice(),
            b"this is not a Go package declaration\n".as_slice(),
        ] {
            std::fs::write(root.join("main.go"), source).unwrap();
            let changed = go_fixture_tree(root);
            let mut compiler = Command::new("sh");
            compiler.args(["-c", &guarded]).current_dir(root);
            let output = run_go_fixture(&mut compiler).await;
            assert_eq!(output.status.code(), Some(113), "{output:?}");
            assert_eq!(go_fixture_tree(root), changed);
        }
        std::fs::write(root.join("main.go"), original_source).unwrap();
        // A renamed module changes the default executable even when the
        // package remains main. Admission cannot be reused for that name.
        let module = std::fs::read(root.join("go.mod")).unwrap();
        std::fs::set_permissions(root.join("go.mod"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        std::fs::write(
            root.join("go.mod"),
            b"module fixture.invalid/renamed\n\ngo 1.20\n",
        )
        .unwrap();
        let renamed = go_fixture_tree(root);
        let mut compiler = Command::new("sh");
        compiler.args(["-c", &guarded]).current_dir(root);
        let output = run_go_fixture(&mut compiler).await;
        assert_eq!(output.status.code(), Some(113), "{output:?}");
        assert_eq!(go_fixture_tree(root), renamed);
        std::fs::write(root.join("go.mod"), module).unwrap();

        // Failure injection only: real package discovery still succeeds, but
        // a zero-status compiler that produces no new output cannot publish
        // the stale file. The missing-output guard remains mandatory.
        std::fs::write(
            &shim,
            format!("#!/bin/sh\ncase \"$1\" in env|list) exec {real_go} \"$@\";; esac\nexit 0\n"),
        )
        .unwrap();
        let no_output = go_fixture_tree(root);
        let mut compiler = Command::new("sh");
        compiler.args(["-c", &guarded]).current_dir(root);
        let output = run_go_fixture(&mut compiler).await;
        assert_eq!(output.status.code(), Some(113), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("without its required output file")
        );
        assert_eq!(go_fixture_tree(root), no_output);
        assert!(!root.join("workload-invoked").exists());

        // Both admission and final staged verification reject a symlink
        // bearing the discovered name, even when its referent is regular.
        let linked = root.join("linked-checkout");
        write_go_implicit_fixture(&linked, &fixture);
        symlink(root.join(fixture.output), linked.join(fixture.output)).unwrap();
        let linked_before = go_fixture_tree(&linked);
        assert!(
            validate_go_build_output(&command, &linked, &linked)
                .await
                .is_err()
        );
        assert!(
            environment
                .output_contract()
                .verify_staged(&linked)
                .is_err()
        );
        assert_eq!(go_fixture_tree(&linked), linked_before);

        std::fs::rename(root.join(fixture.output), root.join("retained-old-output")).unwrap();
        symlink(root.join("retained-old-output"), root.join(fixture.output)).unwrap();
        let changed_destination = go_fixture_tree(root);
        let mut compiler = Command::new("sh");
        compiler.args(["-c", &guarded]).current_dir(root);
        let output = run_go_fixture(&mut compiler).await;
        assert_eq!(output.status.code(), Some(113), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("regular file"));
        assert_eq!(go_fixture_tree(root), changed_destination);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rustc_implicit_outputs_survive_recovery_and_require_complete_publication() {
        use super::super::artifact_patterns::direct_compiler::RustcOutputDiscovery;
        use tokio::process::Command;

        async fn run(command: &mut Command) -> std::process::Output {
            rch_common::ssh::capture_control_output(
                command,
                None,
                1024 * 1024,
                64 * 1024,
                tokio::time::Instant::now() + Duration::from_secs(30),
            )
            .await
            .expect("owned Rust output fixture failed or exceeded its deadline")
        }

        let _guard = test_guard!();
        for command in [
            "rustc main.rs",
            "rustc main.rs --crate-type=rlib --emit=link,metadata,dep-info --out-dir dist",
            "rustc main.rs -o dist/explicit",
            "rustc main.rs --emit=link,dep-info -o dist/adapted.bin",
            "rustc main.rs --crate-type=rlib,cdylib --emit=link,dep-info -o dist/libraries.bin",
        ] {
            let identity = uuid::Uuid::new_v4().to_string();
            let (_owner, writer, worker) = preparation_fixture_with_identity(&identity);
            let base = writer.path.parent().unwrap();
            let local = base.join("checkout");
            let remote = base.join("worker");
            let incomplete = base.join("incomplete");
            for root in [&local, &remote, &incomplete] {
                std::fs::create_dir_all(root.join("dist")).unwrap();
            }
            std::fs::write(remote.join("main.rs"),
                "#![crate_name = \"selected_crate\"]\npub fn value() -> u32 { 37 }\nfn main() { println!(\"rustc-delivery-ok\"); }\n"
            ).unwrap();
            std::fs::write(local.join("main.rs"), b"local source sentinel\n").unwrap();
            let pipeline = TransferPipeline::new(
                local.clone(),
                "rustc-fixture".into(),
                identity.clone(),
                TransferConfig::default(),
            )
            .with_remote_path_override(remote.to_str().unwrap().to_owned());
            let mut session = RecoverySession::prepare(
                &writer,
                &worker,
                &pipeline,
                vec!["/data/projects/source-recovery".into()],
                None,
                None,
                None,
                TransferConfig::default(),
                local.clone(),
                None,
                Some(CompilationKind::Rustc),
                command,
                &[],
                identity,
            )
            .unwrap();
            if let Some(discovery) = RustcOutputDiscovery::for_command(command) {
                let mut query = Command::new("sh");
                query.args(["-c", discovery.query()]).current_dir(&remote);
                let output = run(&mut query).await;
                assert!(output.status.success(), "{command}: {output:?}");
                let contract = discovery.resolve(&output.stdout).unwrap();
                session.require_native_outputs(contract.clone()).unwrap();
                assert!(session.require_native_outputs(contract).is_err());
            }
            assert!(session.has_native_output_contract());
            assert_eq!(session.recipe.phases.len(), 1);
            let required = session.recipe.phases[0]
                .native_outputs
                .as_ref()
                .unwrap()
                .required_files
                .clone();
            assert!(!required.is_empty());
            for relative in &required {
                std::fs::create_dir_all(local.join(relative).parent().unwrap()).unwrap();
                std::fs::write(local.join(relative), b"stale local output\n").unwrap();
            }
            session.starting_execution().unwrap();
            let mut compiler = Command::new("sh");
            compiler.args(["-c", command]).current_dir(&remote);
            let output = run(&mut compiler).await;
            assert!(output.status.success(), "{command}: {output:?}");
            assert!(output.stdout.is_empty());
            session.completed(0).unwrap();
            session = reload_publication(&session);
            assert_eq!(
                session.recipe.phases[0]
                    .native_outputs
                    .as_ref()
                    .unwrap()
                    .required_files,
                required
            );
            // A valid returned library cannot substitute for a missing depfile
            // or executable. Only the exact complete staged set may publish.
            if required.len() > 1 {
                let one = required.first().unwrap();
                std::fs::create_dir_all(incomplete.join(one).parent().unwrap()).unwrap();
                std::fs::copy(remote.join(one), incomplete.join(one)).unwrap();
            }
            for complete in [false, true] {
                let staged = session.staging_pipeline("project", &pipeline).unwrap();
                let patterns = session.cargo_artifact_patterns("project").unwrap();
                let mut rsync = staged.local_artifact_retrieval_for_test(
                    &worker,
                    if complete { &remote } else { &incomplete },
                    &patterns,
                );
                let output = run(&mut rsync).await;
                assert!(output.status.success(), "{output:?}");
                let before = std::fs::read(&writer.path).unwrap();
                if complete {
                    session.publish("project").await.unwrap();
                    session.returned(0).unwrap();
                    session = reload_publication(&session);
                    session.publish("project").await.unwrap();
                    for relative in &required {
                        assert_eq!(
                            std::fs::read(local.join(relative)).unwrap(),
                            std::fs::read(remote.join(relative)).unwrap()
                        );
                    }
                } else {
                    assert!(session.publish("project").await.is_err());
                    assert!(session.returned(0).is_err());
                    assert_eq!(std::fs::read(&writer.path).unwrap(), before);
                    for relative in &required {
                        assert_eq!(
                            std::fs::read(local.join(relative)).unwrap(),
                            b"stale local output\n"
                        );
                    }
                    session = reload_publication(&session);
                }
            }
            assert_eq!(
                std::fs::read(local.join("main.rs")).unwrap(),
                b"local source sentinel\n"
            );
            if !command.contains("--crate-type") {
                let mut executable = Command::new(local.join(required.first().unwrap()));
                let output = run(&mut executable).await;
                assert!(output.status.success(), "{output:?}");
                assert_eq!(output.stdout, b"rustc-delivery-ok\n");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn go_compilation_only_binding_survives_recovery_without_a_file_phase() {
        let _guard = test_guard!();
        for (packages, exit) in [
            ("", 0),
            ("library\nexample.invalid/library\n", 0),
            (
                "main\nexample.invalid/first\nmain\nexample.invalid/second\n",
                0,
            ),
            ("library\nexample.invalid/library\n", 1),
        ] {
            let identity = uuid::Uuid::new_v4().to_string();
            let (_owner, writer, worker) = preparation_fixture_with_identity(&identity);
            let base = writer.path.parent().unwrap();
            let local = base.join("checkout");
            let unrelated_target = base.join("cargo-target");
            std::fs::create_dir(&local).unwrap();
            std::fs::create_dir(&unrelated_target).unwrap();
            std::fs::write(local.join("source.go"), b"source sentinel").unwrap();
            std::fs::write(unrelated_target.join("sentinel"), b"unrelated target").unwrap();
            let pipeline = TransferPipeline::new(
                local.clone(),
                "go-compilation-only".into(),
                identity.clone(),
                TransferConfig::default(),
            )
            .with_remote_path_override("/data/projects/source-recovery");
            let mut session = RecoverySession::prepare(
                &writer,
                &worker,
                &pipeline,
                vec!["/data/projects/source-recovery".into()],
                None,
                None,
                None,
                TransferConfig::default(),
                local.clone(),
                Some(&unrelated_target),
                Some(CompilationKind::GoBuild),
                "go build ./...",
                &[],
                identity,
            )
            .unwrap();
            let load_changed = |session: &RecoverySession, edit: fn(&mut serde_json::Value)| {
                let mut changed = session.writer.snapshot();
                edit(changed.recovery.as_mut().unwrap());
                load_recipe(&DurableLeaseWriter {
                    path: session.writer.path.clone(),
                    recovery_ownership: None,
                    lease: Arc::new(Mutex::new(changed)),
                })
            };
            let selection: GoCompilationOnly = serde_json::from_value(serde_json::json!({
                "packages": packages
            }))
            .unwrap();
            assert_eq!(session.recipe.phases.len(), 1);
            let pending = std::fs::read(&writer.path).unwrap();
            assert!(session.starting_execution().is_err());
            assert!(session.returned(0).is_err());
            let main: GoCompilationOnly = serde_json::from_value(serde_json::json!({
                "packages": "main\nexample.invalid/server\n"
            }))
            .unwrap();
            assert!(session.require_go_compilation_only(main).is_err());
            assert_eq!(std::fs::read(&writer.path).unwrap(), pending);

            session
                .require_go_compilation_only(selection.clone())
                .unwrap();
            assert!(session.recipe.phases.is_empty());
            assert!(!session.has_native_output_contract());
            let bound = std::fs::read(&writer.path).unwrap();
            session
                .require_go_compilation_only(selection.clone())
                .unwrap();
            assert_eq!(std::fs::read(&writer.path).unwrap(), bound);
            let changed: GoCompilationOnly = serde_json::from_value(serde_json::json!({
                "packages": "other\nexample.invalid/other\n"
            }))
            .unwrap();
            assert!(session.require_go_compilation_only(changed).is_err());
            let executable = NativeOutputContract {
                required_files: std::collections::BTreeSet::from([PathBuf::from("server")]),
            };
            assert!(session.require_go_outputs(executable).is_err());
            assert!(session.returned(0).is_err());
            assert_eq!(std::fs::read(&writer.path).unwrap(), bound);
            session = reload_publication(&session);
            assert_eq!(
                session.recipe.go_compilation_only.as_ref(),
                Some(&selection)
            );
            assert!(session.recipe.phases.is_empty());
            session.starting_execution().unwrap();
            assert!(session.require_go_compilation_only(selection).is_err());
            assert!(session.returned(0).is_err());

            // A recovered running build must retain its no-file observation.
            // Missing or contradictory state cannot downgrade a file contract.
            assert!(
                load_changed(&session, |recipe| {
                    recipe["go_compilation_only"] = serde_json::Value::Null;
                })
                .is_err()
            );
            assert!(
                load_changed(&session, |recipe| {
                    recipe["go_compilation_only"]["packages"] =
                        "main\nexample.invalid/server\n".into();
                })
                .is_err()
            );
            session.completed(exit).unwrap();
            session = reload_publication(&session);
            if exit != 0 {
                assert!(session.returned(0).is_err());
            }
            session.returned(exit).unwrap();
            session = reload_publication(&session);
            assert_eq!(session.recipe.returned, Some(exit));
            assert!(session.recipe.phases.is_empty());
            assert_eq!(
                std::fs::read(local.join("source.go")).unwrap(),
                b"source sentinel"
            );
            assert_eq!(
                std::fs::read(unrelated_target.join("sentinel")).unwrap(),
                b"unrelated target"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn go_build_implicit_outputs_are_bound_before_execution_and_survive_recovery() {
        use super::super::artifact_patterns::direct_compiler::{
            go_build_execution_command, validate_go_build_output,
        };
        use tokio::process::Command;

        let _guard = test_guard!();
        for fixture in go_implicit_fixtures() {
            let identity = uuid::Uuid::new_v4().to_string();
            let (_owner, writer, worker) = preparation_fixture_with_identity(&identity);
            let base = writer.path.parent().unwrap();
            let local = base.join("checkout");
            let remote = base.join("worker");
            let missing = base.join("missing-worker");
            let unrelated_target = base.join("cargo-target");
            for root in [&local, &remote] {
                write_go_implicit_fixture(root, &fixture);
                std::fs::write(root.join(fixture.output), b"stale executable").unwrap();
            }
            std::fs::create_dir(&missing).unwrap();
            std::fs::create_dir(&unrelated_target).unwrap();
            std::fs::write(unrelated_target.join("sentinel"), b"unrelated Cargo target").unwrap();
            let command = go_fixture_command("go", fixture.args, &[]);
            assert_eq!(
                rch_common::classify_command(&command).kind,
                Some(CompilationKind::GoBuild),
                "{command}"
            );
            let before = go_fixture_tree(&local);
            let environment = validate_go_build_output(&command, &local, &local)
                .await
                .unwrap();
            assert_eq!(go_fixture_tree(&local), before);
            let contract = environment.output_contract();
            let pipeline = TransferPipeline::new(
                local.clone(),
                "go-implicit-fixture".into(),
                identity.clone(),
                TransferConfig::default(),
            )
            .with_remote_path_override(remote.to_str().unwrap().to_owned());
            let mut session = RecoverySession::prepare(
                &writer,
                &worker,
                &pipeline,
                vec!["/data/projects/source-recovery".into()],
                None,
                None,
                None,
                TransferConfig::default(),
                local.clone(),
                Some(&unrelated_target),
                Some(CompilationKind::GoBuild),
                &command,
                &[],
                identity,
            )
            .unwrap();
            assert_eq!(session.recipe.phases.len(), 1);
            assert_eq!(session.recipe.phases[0].name, "project");
            assert!(!session.has_native_output_contract());
            let pending = std::fs::read(&writer.path).unwrap();
            assert!(session.starting_execution().is_err());
            assert!(session.returned(0).is_err());
            assert_eq!(std::fs::read(&writer.path).unwrap(), pending);
            let load_changed = |session: &RecoverySession, edit: fn(&mut serde_json::Value)| {
                let mut changed = session.writer.snapshot();
                edit(changed.recovery.as_mut().unwrap());
                load_recipe(&DurableLeaseWriter {
                    path: session.writer.path.clone(),
                    recovery_ownership: None,
                    lease: Arc::new(Mutex::new(changed)),
                })
            };
            assert!(load_changed(&session, |recipe| recipe["returned"] = 0.into()).is_err());
            session = reload_publication(&session);
            session.require_go_outputs(contract.clone()).unwrap();
            let bound = std::fs::read(&writer.path).unwrap();
            session.require_go_outputs(contract.clone()).unwrap();
            assert_eq!(std::fs::read(&writer.path).unwrap(), bound);
            let different = NativeOutputContract {
                required_files: std::collections::BTreeSet::from([PathBuf::from("other-output")]),
            };
            assert!(session.require_go_outputs(different).is_err());
            assert_eq!(std::fs::read(&writer.path).unwrap(), bound);
            session = reload_publication(&session);
            session.starting_execution().unwrap();
            assert!(session.require_go_outputs(contract.clone()).is_err());

            // A recovered execution must retain the exact publication
            // contract. Dropping it cannot turn Go into glob-only delivery.
            assert!(
                load_changed(&session, |recipe| {
                    recipe["phases"][0]["native_outputs"] = serde_json::Value::Null;
                })
                .is_err()
            );

            let guarded = go_build_execution_command(&command, &environment, None).unwrap();
            let mut compiler = Command::new("sh");
            compiler.args(["-c", &guarded]).current_dir(&remote);
            let output = run_go_fixture(&mut compiler).await;
            assert!(output.status.success(), "{command}: {output:?}");
            session.completed(0).unwrap();
            session = reload_publication(&session);
            assert_eq!(session.recipe.phases[0].native_outputs, Some(contract));
            for complete in [false, true] {
                let staged = session.staging_pipeline("project", &pipeline).unwrap();
                let patterns = session.cargo_artifact_patterns("project").unwrap();
                let mut rsync = staged.local_artifact_retrieval_for_test(
                    &worker,
                    if complete { &remote } else { &missing },
                    &patterns,
                );
                let output = run_go_fixture(&mut rsync).await;
                assert!(output.status.success(), "{command}: {output:?}");
                let journal = std::fs::read(&writer.path).unwrap();
                if complete {
                    session.publish("project").await.unwrap();
                    session.returned(0).unwrap();
                    session = reload_publication(&session);
                    assert!(
                        load_changed(&session, |recipe| recipe["exit_code"] = 1.into()).is_err()
                    );
                    assert!(
                        load_changed(&session, |recipe| {
                            recipe["phases"][0]["published"] = serde_json::json!({});
                        })
                        .is_err()
                    );
                    session.publish("project").await.unwrap();
                    let mut executable = Command::new(local.join(fixture.output));
                    let output = run_go_fixture(&mut executable).await;
                    assert!(output.status.success(), "{command}: {output:?}");
                    assert_eq!(output.stdout, fixture.expected_stdout);
                } else {
                    assert!(session.publish("project").await.is_err());
                    assert!(session.returned(0).is_err());
                    assert!(session.retain_failed_delivery_evidence());
                    assert_eq!(std::fs::read(&writer.path).unwrap(), journal);
                    assert_eq!(go_fixture_tree(&local), before);
                    session = reload_publication(&session);
                    assert!(!session.recipe.phases[0].complete);
                    assert!(session.recipe.phases[0].published.is_empty());
                }
            }
            let mut after = go_fixture_tree(&local);
            after.insert(
                PathBuf::from(fixture.output),
                before[Path::new(fixture.output)].clone(),
            );
            assert_eq!(after, before);
            assert_eq!(
                std::fs::read(unrelated_target.join("sentinel")).unwrap(),
                b"unrelated Cargo target"
            );
        }
    }

    #[tokio::test]
    async fn go_build_explicit_output_survives_recovery_and_missing_delivery() {
        use super::super::artifact_patterns::direct_compiler::{
            go_build_execution_command, validate_go_build_output,
        };
        use tokio::process::Command;

        let _guard = test_guard!();
        for (relative, inline_output) in [
            ("app", false),
            ("products/app [dev]*?", false),
            ("target/app", true),
        ] {
            let identity = uuid::Uuid::new_v4().to_string();
            let (_owner, writer, worker) = preparation_fixture_with_identity(&identity);
            let base = writer.path.parent().unwrap();
            let local = base.join("checkout");
            let remote = base.join("worker");
            let missing = base.join("missing-worker");
            let unrelated_target = base.join("unrelated-cargo-target");
            for root in [&local, &remote, &missing, &unrelated_target] {
                std::fs::create_dir_all(root.join("products")).unwrap();
                std::fs::create_dir_all(root.join("target")).unwrap();
            }
            for root in [&local, &remote] {
                std::fs::write(
                    root.join("go.mod"),
                    b"module fixture.invalid/output\n\ngo 1.20\n",
                )
                .unwrap();
            }
            let (source, expected_stdout): (&[u8], &[u8]) = if relative == "app" {
                // The previous output can also be a build input. Moving it
                // away before compilation would break this real embed case.
                (
                    b"package main\nimport (\"fmt\"; _ \"embed\")\nvar label = \"unset\"\n//go:embed app\nvar previous string\nfunc main() { fmt.Println(label + \":\" + previous) }\n",
                    b"go-delivered-37:old remote output\n",
                )
            } else {
                (
                    b"package main\nimport \"fmt\"\nvar label = \"unset\"\nfunc main() { fmt.Println(label) }\n",
                    b"go-delivered-37\n",
                )
            };
            std::fs::write(remote.join("main.go"), source).unwrap();
            std::fs::write(local.join("main.go"), b"local source sentinel").unwrap();
            std::fs::write(local.join(relative), b"old local output").unwrap();
            std::fs::write(remote.join(relative), b"old remote output").unwrap();
            std::fs::write(local.join("foreign.o"), b"other job's object").unwrap();
            std::fs::write(unrelated_target.join("sentinel"), b"unrelated Cargo target").unwrap();
            let output_option = format!("-o={relative}");
            let mut argv = vec![
                "build",
                "-p=1",
                "-ldflags",
                "-s -w -X main.label=go-delivered-37",
            ];
            if inline_output {
                argv.push(&output_option);
            } else {
                argv.extend(["-o", relative]);
            }
            argv.push("main.go");
            let command = go_fixture_command("go", &argv, &[]);
            assert_eq!(
                rch_common::classify_command(&command).kind,
                Some(CompilationKind::GoBuild)
            );
            let environment = validate_go_build_output(&command, &local, &local)
                .await
                .unwrap();
            assert_eq!(
                std::fs::read(local.join(relative)).unwrap(),
                b"old local output"
            );
            let pipeline = TransferPipeline::new(
                local.clone(),
                "go-fixture".into(),
                identity.clone(),
                TransferConfig::default(),
            )
            .with_remote_path_override(remote.to_str().unwrap().to_owned());
            let mut session = RecoverySession::prepare(
                &writer,
                &worker,
                &pipeline,
                vec!["/data/projects/source-recovery".into()],
                None,
                None,
                None,
                TransferConfig::default(),
                local.clone(),
                Some(&unrelated_target),
                Some(CompilationKind::GoBuild),
                &command,
                &[],
                identity,
            )
            .unwrap();
            assert!(session.has_native_output_contract());
            session
                .require_go_outputs(environment.output_contract())
                .unwrap();
            assert_eq!(session.recipe.phases.len(), 1);
            assert_eq!(session.recipe.phases[0].name, "project");
            assert!(session.returned(0).is_err());
            session.starting_execution().unwrap();
            let guarded = go_build_execution_command(&command, &environment, None).unwrap();
            let mut compiler = Command::new("sh");
            compiler.args(["-c", &guarded]).current_dir(&remote);
            let output = run_go_fixture(&mut compiler).await;
            assert!(output.status.success(), "{output:?}");
            session.completed(0).unwrap();
            let mut session = reload_publication(&session);
            assert_eq!(
                session.recipe.phases[0]
                    .native_outputs
                    .as_ref()
                    .unwrap()
                    .required_files,
                std::collections::BTreeSet::from([PathBuf::from(relative)])
            );
            for root in [&remote, &missing] {
                std::fs::write(root.join("foreign.o"), b"unrelated remote object").unwrap();
                std::fs::write(root.join("source.go"), b"unselected remote source").unwrap();
                std::fs::write(root.join("products/app d-decoy"), b"wildcard decoy").unwrap();
            }
            for complete in [false, true] {
                let stage = session.stage(0);
                let staged = session.staging_pipeline("project", &pipeline).unwrap();
                let patterns = session.cargo_artifact_patterns("project").unwrap();
                let mut rsync = staged.local_artifact_retrieval_for_test(
                    &worker,
                    if complete { &remote } else { &missing },
                    &patterns,
                );
                let output = run_go_fixture(&mut rsync).await;
                assert!(output.status.success(), "{output:?}");
                assert!(!stage.join("foreign.o").exists());
                assert!(!stage.join("source.go").exists());
                assert!(!stage.join("products/app d-decoy").exists());
                let journal_before = std::fs::read(&writer.path).unwrap();
                if !complete {
                    assert!(session.publish("project").await.is_err());
                    assert!(session.returned(0).is_err());
                    assert!(session.retain_failed_delivery_evidence());
                    assert_eq!(std::fs::read(&writer.path).unwrap(), journal_before);
                    assert_eq!(
                        std::fs::read(local.join(relative)).unwrap(),
                        b"old local output"
                    );
                    session = reload_publication(&session);
                    assert!(session.recipe.phases[0].published.is_empty());
                    assert!(session.recipe.phases[0].pending.is_none());
                } else {
                    session.publish("project").await.unwrap();
                    session.returned(0).unwrap();
                    session = reload_publication(&session);
                    assert!(session.recipe.phases[0].complete);
                    session.publish("project").await.unwrap();
                    assert_eq!(
                        std::fs::read(local.join(relative)).unwrap(),
                        std::fs::read(remote.join(relative)).unwrap()
                    );
                    let mut executable = Command::new(local.join(relative));
                    let output = run_go_fixture(&mut executable).await;
                    assert!(output.status.success(), "{output:?}");
                    assert_eq!(output.stdout, expected_stdout);
                }
            }
            assert_eq!(
                std::fs::read(local.join("main.go")).unwrap(),
                b"local source sentinel"
            );
            assert_eq!(
                std::fs::read(local.join("foreign.o")).unwrap(),
                b"other job's object"
            );
            assert_eq!(
                std::fs::read(unrelated_target.join("sentinel")).unwrap(),
                b"unrelated Cargo target"
            );
        }
    }

    #[cfg(unix)]
    fn write_go_test_output_fixture(root: &Path, external_tests: bool) {
        write_go_test_package_fixture(
            root,
            "fixture.invalid/test-output",
            "fixture",
            external_tests,
        );
    }

    #[cfg(unix)]
    fn write_go_test_package_fixture(
        root: &Path,
        module: &str,
        package: &str,
        external_tests: bool,
    ) {
        std::fs::create_dir_all(root).unwrap();
        std::fs::write(root.join("go.mod"), format!("module {module}\n\ngo 1.20\n")).unwrap();
        std::fs::write(
            root.join("value.go"),
            format!("package {package}\nfunc Value() int {{ return 37 }}\n"),
        )
        .unwrap();
        let (package, import, value) = if external_tests {
            (
                format!("{package}_test"),
                format!("fixture \"{module}\""),
                "fixture.Value()",
            )
        } else {
            (package.to_owned(), String::new(), "Value()")
        };
        std::fs::write(
            root.join("value_test.go"),
            format!(
                r#"package {package}
import ("os"; "testing"; {import})
func TestMain(m *testing.M) {{
    marker := os.Getenv("RCH_GO_TEST_EXECUTION_MARKER")
    if marker == "" {{ os.Exit(91) }}
    if err := os.WriteFile(marker, []byte("explicit-test-execution\n"), 0600); err != nil {{ os.Exit(92) }}
    os.Exit(m.Run())
}}
func TestValue(t *testing.T) {{
    if {value} != 37 {{ t.Fatal("incorrect compiled test input") }}
    t.Log("go-test-output-ok")
}}
"#
            ),
        )
        .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn go_compile_only_test_binary_survives_recovery_without_running_tests() {
        use super::super::artifact_patterns::direct_compiler::{
            go_build_execution_command, validate_go_build_output,
        };
        use tokio::process::Command;

        let _guard = test_guard!();
        struct Fixture {
            relative: &'static str,
            module: &'static str,
            package: &'static str,
            external_tests: bool,
            legacy_gopath: bool,
            args: &'static [&'static str],
        }
        for fixture in [
            Fixture {
                relative: "fixture.test",
                module: "fixture.invalid/test-output",
                package: "fixture",
                external_tests: false,
                legacy_gopath: false,
                args: &["test", "-p=1", "-c", ".", "-o", "fixture.test"],
            },
            Fixture {
                relative: "products/test [dev]*?",
                module: "fixture.invalid/test-output",
                package: "fixture",
                external_tests: true,
                legacy_gopath: false,
                args: &["test", "-p=1", "-c", ".", "-o=products/test [dev]*?"],
            },
            Fixture {
                relative: "test-output.test",
                module: "fixture.invalid/test-output",
                package: "fixture",
                external_tests: true,
                legacy_gopath: false,
                args: &["test", "-p=1", "-c"],
            },
            Fixture {
                relative: "versioned-output.test",
                module: "fixture.invalid/versioned-output/v2",
                package: "fixture",
                external_tests: false,
                legacy_gopath: false,
                args: &["test", "-p=1", "-c", "-trimpath", "."],
            },
            Fixture {
                relative: "command-output.test",
                module: "fixture.invalid/command-output",
                package: "main",
                external_tests: false,
                legacy_gopath: false,
                args: &["test", "-p=1", ".", "-c=true"],
            },
            Fixture {
                relative: "fixture.test",
                module: "fixture.invalid/named-test-inputs",
                package: "fixture",
                external_tests: false,
                legacy_gopath: false,
                args: &["test", "-p=1", "-c", "value.go", "value_test.go"],
            },
            Fixture {
                relative: "v2.test",
                module: "fixture.invalid/legacy-output/v2",
                package: "fixture",
                external_tests: false,
                legacy_gopath: true,
                args: &["test", "-p=1", "-c", "."],
            },
        ] {
            let relative = fixture.relative;
            let identity = uuid::Uuid::new_v4().to_string();
            let (_owner, writer, worker) = preparation_fixture_with_identity(&identity);
            let base = writer.path.parent().unwrap();
            let project = |name: &str| {
                let root = base.join(name);
                if fixture.legacy_gopath {
                    root.join("src").join(fixture.module)
                } else {
                    root
                }
            };
            let local = project("checkout");
            let remote = project("worker");
            let stock = project("stock");
            let missing = base.join("missing-worker");
            let unrelated_target = base.join("unrelated-cargo-target");
            for root in [&local, &remote, &stock] {
                write_go_test_package_fixture(
                    root,
                    fixture.module,
                    fixture.package,
                    fixture.external_tests,
                );
            }
            for root in [&local, &remote, &missing, &unrelated_target] {
                std::fs::create_dir_all(root.join("products")).unwrap();
            }
            std::fs::write(local.join(relative), b"old local test executable").unwrap();
            std::fs::write(remote.join(relative), b"old worker test executable").unwrap();
            std::fs::write(local.join("foreign.o"), b"other job's object").unwrap();
            std::fs::write(unrelated_target.join("sentinel"), b"unrelated Cargo target").unwrap();
            let remote_marker = remote.join("tests-ran");
            let marker_assignment =
                format!("RCH_GO_TEST_EXECUTION_MARKER={}", remote_marker.display());
            let fixture_command = |name: &str| {
                if fixture.legacy_gopath {
                    let gopath = format!("GOPATH={}", base.join(name).display());
                    go_fixture_command(
                        "go",
                        fixture.args,
                        &[&marker_assignment, "GO111MODULE=off", &gopath],
                    )
                } else {
                    go_fixture_command("go", fixture.args, &[&marker_assignment, "GO111MODULE=on"])
                }
            };
            let command = fixture_command("checkout");
            assert_eq!(
                rch_common::classify_command(&command).kind,
                Some(CompilationKind::GoTest)
            );
            let explicit = rch_common::patterns::go_test_invocation(&command)
                .unwrap()
                .output
                .is_some();
            if !explicit {
                // Check the default name against the actual unwrapped Go
                // compiler, including library, main, v2, and named-file
                // selections, and GOPATH mode where /v2 remains the basename.
                let stock_before = go_fixture_tree(&stock);
                let mut compiler = Command::new("sh");
                compiler
                    .args(["-c", &fixture_command("stock")])
                    .current_dir(&stock);
                let output = run_go_fixture(&mut compiler).await;
                assert!(output.status.success(), "{command}: {output:?}");
                let mut stock_after = go_fixture_tree(&stock);
                assert!(
                    stock_after.remove(Path::new(relative)).is_some(),
                    "{command}"
                );
                assert_eq!(stock_after, stock_before, "unexpected stock Go output");
                assert!(!remote_marker.exists(), "stock compile-only ran tests");
            }
            let before = go_fixture_tree(&local);
            let environment = validate_go_build_output(&command, &local, &local)
                .await
                .unwrap();
            assert_eq!(
                go_fixture_tree(&local),
                before,
                "test discovery changed source"
            );
            assert!(!remote_marker.exists());
            let contract = environment.output_contract();
            assert_eq!(
                contract.required_files,
                std::collections::BTreeSet::from([PathBuf::from(relative)])
            );
            let pipeline = TransferPipeline::new(
                local.clone(),
                "go-test-fixture".into(),
                identity.clone(),
                TransferConfig::default(),
            )
            .with_remote_path_override(remote.to_str().unwrap().to_owned());
            let mut session = RecoverySession::prepare(
                &writer,
                &worker,
                &pipeline,
                vec!["/data/projects/source-recovery".into()],
                None,
                None,
                None,
                TransferConfig::default(),
                local.clone(),
                Some(&unrelated_target),
                Some(CompilationKind::GoTest),
                &command,
                &[],
                identity,
            )
            .unwrap();
            assert_eq!(session.has_native_output_contract(), explicit);
            if !explicit {
                assert!(session.starting_execution().is_err());
            }
            session.require_go_outputs(contract.clone()).unwrap();
            assert!(session.has_native_output_contract());
            assert_eq!(session.recipe.phases.len(), 1);
            assert_eq!(session.recipe.phases[0].name, "project");
            assert!(session.returned(0).is_err());
            session.starting_execution().unwrap();
            let guarded =
                go_build_execution_command(&fixture_command("worker"), &environment, None).unwrap();
            let mut compiler = Command::new("sh");
            compiler.args(["-c", &guarded]).current_dir(&remote);
            let output = run_go_fixture(&mut compiler).await;
            assert!(output.status.success(), "{command}: {output:?}");
            assert!(
                !remote_marker.exists(),
                "compile-only command executed the tests"
            );
            contract.verify_staged(&remote).unwrap();
            session.completed(0).unwrap();
            let mut session = reload_publication(&session);
            assert_eq!(
                session.recipe.phases[0].native_outputs.as_ref(),
                Some(&contract)
            );
            for root in [&remote, &missing] {
                std::fs::write(root.join("foreign.o"), b"unrelated remote object").unwrap();
                std::fs::write(root.join("source.go"), b"unselected remote source").unwrap();
                std::fs::write(root.join("products/test d-decoy"), b"wildcard decoy").unwrap();
            }
            for complete in [false, true] {
                let stage = session.stage(0);
                let staged = session.staging_pipeline("project", &pipeline).unwrap();
                let patterns = session.cargo_artifact_patterns("project").unwrap();
                let mut rsync = staged.local_artifact_retrieval_for_test(
                    &worker,
                    if complete { &remote } else { &missing },
                    &patterns,
                );
                let output = run_go_fixture(&mut rsync).await;
                assert!(output.status.success(), "{output:?}");
                for unselected in ["foreign.o", "source.go", "products/test d-decoy"] {
                    assert!(!stage.join(unselected).exists(), "retrieved {unselected}");
                }
                let journal = std::fs::read(&writer.path).unwrap();
                if !complete {
                    assert!(session.publish("project").await.is_err());
                    assert!(session.returned(0).is_err());
                    assert!(session.retain_failed_delivery_evidence());
                    assert_eq!(std::fs::read(&writer.path).unwrap(), journal);
                    assert_eq!(go_fixture_tree(&local), before);
                    session = reload_publication(&session);
                    assert!(!session.recipe.phases[0].complete);
                    assert!(session.recipe.phases[0].published.is_empty());
                } else {
                    session.publish("project").await.unwrap();
                    session.returned(0).unwrap();
                    session = reload_publication(&session);
                    assert!(session.recipe.phases[0].complete);
                    session.publish("project").await.unwrap();
                    assert_eq!(
                        std::fs::read(local.join(relative)).unwrap(),
                        std::fs::read(remote.join(relative)).unwrap()
                    );
                }
            }
            assert!(!remote_marker.exists(), "delivery or recovery ran tests");
            let mut after = go_fixture_tree(&local);
            after.insert(PathBuf::from(relative), before[Path::new(relative)].clone());
            assert_eq!(after, before, "publication changed unselected caller files");
            assert_eq!(
                std::fs::read(unrelated_target.join("sentinel")).unwrap(),
                b"unrelated Cargo target"
            );
            // The delivered file is a real test executable. It starts only
            // when the caller explicitly invokes it after durable recovery.
            let local_marker = local.join("explicit-tests-ran");
            let mut executable = Command::new(local.join(relative));
            executable
                .args(["-test.v", "-test.run=^TestValue$"])
                .env("RCH_GO_TEST_EXECUTION_MARKER", &local_marker)
                .current_dir(&local);
            let output = run_go_fixture(&mut executable).await;
            assert!(output.status.success(), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stdout).contains("go-test-output-ok"));
            assert_eq!(
                std::fs::read(local_marker).unwrap(),
                b"explicit-test-execution\n"
            );
            assert!(!remote_marker.exists());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn go_compile_only_gopath_runtime_refuses_rebound_package_without_touching_output() {
        use super::super::artifact_patterns::direct_compiler::{
            go_build_execution_command, validate_go_build_output,
        };
        use std::os::unix::fs::PermissionsExt;
        use tokio::process::Command;

        let _guard = test_guard!();
        let owner = tempfile::tempdir().unwrap();
        let base = owner.path();
        let caller_gopath = base.join("caller-gopath");
        let source = caller_gopath.join("src/fixture.invalid/legacy-output/v2");
        write_go_test_package_fixture(
            &source,
            "fixture.invalid/legacy-output/v2",
            "fixture",
            false,
        );
        std::fs::write(source.join("v2.test"), b"prior implicit test executable").unwrap();
        let mut goroot = Command::new("sh");
        goroot
            .args(["-c", &go_fixture_command("go", &["env", "GOROOT"], &[])])
            .current_dir(base);
        let output = run_go_fixture(&mut goroot).await;
        assert!(output.status.success(), "{output:?}");
        let real_go =
            PathBuf::from(String::from_utf8(output.stdout).unwrap().trim()).join("bin/go");
        let real_go = shell_escape::escape(real_go.to_string_lossy());
        let shim = base.join("toolbin/go");
        std::fs::create_dir(shim.parent().unwrap()).unwrap();
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\ncase \"$1\" in env|list) exec {real_go} \"$@\";; test) printf started > workload-invoked; exec {real_go} \"$@\";; esac\nexit 114\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let command = go_fixture_command(
            shim.to_str().unwrap(),
            &["test", "-p=1", "-c", "."],
            &[
                "GO111MODULE=off",
                &format!("GOPATH={}", caller_gopath.display()),
            ],
        );
        let before = go_fixture_tree(&source);
        let environment = validate_go_build_output(&command, &source, &source)
            .await
            .unwrap();
        assert_eq!(
            environment.output_contract().required_files,
            std::collections::BTreeSet::from([PathBuf::from("v2.test")])
        );

        // Production pins GOPATH below granted runtime storage, rather than
        // placing synchronized sources inside GOPATH/src. That changes the
        // legacy package import identity even though its basename is still
        // v2. The worker must refuse, not treat a helper-only naming fixture
        // with a manually rewritten GOPATH as portable source authority.
        let target = base.join("granted-runtime");
        let pipeline = TransferPipeline::new(
            source.clone(),
            "gopath-refusal".into(),
            "gopath-refusal-identity".into(),
            TransferConfig::default(),
        )
        .with_compilation_kind(Some(CompilationKind::GoTest))
        .with_go_test_output(true)
        .with_remote_path_override(source.to_str().unwrap())
        .with_remote_cargo_target_dir_override(target.to_str().unwrap());
        let runtime = pipeline.managed_go_runtime_environment().unwrap();
        assert_ne!(Path::new(&runtime["GOPATH"]), caller_gopath.as_path());
        for path in runtime.values() {
            std::fs::create_dir_all(path).unwrap();
        }
        let guarded = go_build_execution_command(&command, &environment, Some(&runtime)).unwrap();
        let mut compiler = Command::new("sh");
        compiler.args(["-c", &guarded]).current_dir(&source);
        let output = run_go_fixture(&mut compiler).await;
        assert_eq!(output.status.code(), Some(113), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("worker Go test package selection differs")
        );
        assert!(!source.join("workload-invoked").exists());
        assert_eq!(go_fixture_tree(&source), before);
        assert_eq!(
            std::fs::read(source.join("v2.test")).unwrap(),
            b"prior implicit test executable"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn go_compile_only_test_guards_reject_absent_or_changed_test_packages() {
        use super::super::artifact_patterns::direct_compiler::{
            go_build_execution_command, validate_go_build_output,
        };
        use std::os::unix::fs::PermissionsExt;
        use tokio::process::Command;

        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let root = directory.path();
        write_go_test_output_fixture(root, false);
        std::fs::write(root.join("fixture.test"), b"prior test executable").unwrap();
        std::fs::write(
            root.join("test-output.test"),
            b"prior implicit test executable",
        )
        .unwrap();
        for name in ["no-tests", "other"] {
            std::fs::create_dir(root.join(name)).unwrap();
            std::fs::write(
                root.join(name).join("value.go"),
                b"package fixture\nfunc Value() int { return 37 }\n",
            )
            .unwrap();
        }
        std::fs::write(
            root.join("other/value_test.go"),
            b"package fixture\nimport \"testing\"\nfunc TestOther(t *testing.T) {}\n",
        )
        .unwrap();
        let mut goroot = Command::new("sh");
        goroot
            .args(["-c", &go_fixture_command("go", &["env", "GOROOT"], &[])])
            .current_dir(root);
        let output = run_go_fixture(&mut goroot).await;
        assert!(output.status.success(), "{output:?}");
        let real_go =
            PathBuf::from(String::from_utf8(output.stdout).unwrap().trim()).join("bin/go");
        let real_go = shell_escape::escape(real_go.to_string_lossy());
        let shim = root.join("bin/go");
        std::fs::create_dir(shim.parent().unwrap()).unwrap();
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\ncase \"$1\" in env|list) exec {real_go} \"$@\";; test) printf started > workload-invoked; exec {real_go} \"$@\";; esac\nexit 114\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let command = go_fixture_command(
            shim.to_str().unwrap(),
            &["test", "-p=1", "-c", "-o", "fixture.test", "."],
            &[],
        );
        let before = go_fixture_tree(root);
        let environment = validate_go_build_output(&command, root, root)
            .await
            .unwrap();
        let implicit_command =
            go_fixture_command(shim.to_str().unwrap(), &["test", "-p=1", "-c", "."], &[]);
        let implicit_environment = validate_go_build_output(&implicit_command, root, root)
            .await
            .unwrap();
        assert_eq!(go_fixture_tree(root), before);
        for packages in [
            vec!["./no-tests"],
            vec![".", "./other"],
            vec!["./..."],
            vec!["./missing/..."],
        ] {
            for explicit in [false, true] {
                let mut args = vec!["test", "-p=1", "-c"];
                if explicit {
                    args.extend(["-o", "fixture.test"]);
                }
                args.extend(packages.iter().copied());
                let refused = go_fixture_command(shim.to_str().unwrap(), &args, &[]);
                assert!(
                    validate_go_build_output(&refused, root, root)
                        .await
                        .is_err(),
                    "{refused}"
                );
                assert_eq!(go_fixture_tree(root), before, "refusal changed {refused}");
            }
        }
        let guarded_commands = [
            go_build_execution_command(&command, &environment, None).unwrap(),
            go_build_execution_command(&implicit_command, &implicit_environment, None).unwrap(),
        ];
        let module = std::fs::read(root.join("go.mod")).unwrap();
        std::fs::write(
            root.join("go.mod"),
            b"module fixture.invalid/changed-test-selection\n\ngo 1.20\n",
        )
        .unwrap();
        let changed = go_fixture_tree(root);
        for guarded in &guarded_commands {
            let mut compiler = Command::new("sh");
            compiler.args(["-c", guarded]).current_dir(root);
            let output = run_go_fixture(&mut compiler).await;
            assert_eq!(output.status.code(), Some(113), "{output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("test package selection differs")
            );
            assert_eq!(go_fixture_tree(root), changed);
        }
        std::fs::write(root.join("go.mod"), module).unwrap();

        // A matching package identity without any selected test file must
        // refuse before test compilation, including after an upload race.
        std::fs::write(
            root.join("value_test.go"),
            b"//go:build rch_unselected_test\n\npackage fixture\nimport \"testing\"\nfunc TestHidden(t *testing.T) {}\n",
        )
        .unwrap();
        let changed = go_fixture_tree(root);
        for guarded in &guarded_commands {
            let mut compiler = Command::new("sh");
            compiler.args(["-c", guarded]).current_dir(root);
            let output = run_go_fixture(&mut compiler).await;
            assert_eq!(output.status.code(), Some(113), "{output:?}");
            assert_eq!(go_fixture_tree(root), changed);
        }
        assert!(!root.join("workload-invoked").exists());
        assert_eq!(
            std::fs::read(root.join("fixture.test")).unwrap(),
            b"prior test executable"
        );
        assert_eq!(
            std::fs::read(root.join("test-output.test")).unwrap(),
            b"prior implicit test executable"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn go_compile_only_test_compile_failure_preserves_previous_executable() {
        use super::super::artifact_patterns::direct_compiler::{
            go_build_execution_command, validate_go_build_output,
        };
        use tokio::process::Command;

        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let root = directory.path();
        write_go_test_output_fixture(root, false);
        std::fs::write(root.join("fixture.test"), b"prior test executable").unwrap();
        std::fs::write(
            root.join("test-output.test"),
            b"prior implicit test executable",
        )
        .unwrap();
        // go list -find loads test metadata but does not typecheck this body.
        // The real compiler must fail, leaving the prior caller output intact.
        std::fs::write(
            root.join("value_test.go"),
            b"package fixture\nimport \"testing\"\nfunc TestBroken(t *testing.T) { UndefinedFixtureSymbol() }\n",
        )
        .unwrap();
        let before = go_fixture_tree(root);
        for args in [
            vec!["test", "-p=1", "-c", "-o", "fixture.test", "."],
            vec!["test", "-p=1", "-c", "."],
        ] {
            let command = go_fixture_command("go", &args, &[]);
            let environment = validate_go_build_output(&command, root, root)
                .await
                .unwrap();
            assert_eq!(go_fixture_tree(root), before);
            let guarded = go_build_execution_command(&command, &environment, None).unwrap();
            let mut compiler = Command::new("sh");
            compiler.args(["-c", &guarded]).current_dir(root);
            let output = run_go_fixture(&mut compiler).await;
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stderr).contains("UndefinedFixtureSymbol"));
            assert_eq!(go_fixture_tree(root), before);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn go_coverage_reports_preserve_success_failure_absence_and_restarted_publication() {
        use super::super::artifact_patterns::direct_compiler::{
            go_build_execution_command, validate_go_build_output,
        };
        use tokio::process::Command;

        let _guard = test_guard!();
        let relative = "target/coverage [part]*.out";
        let old = b"previous coverage must not stand in for this attempt\n";
        for case in ["pass", "test-failure", "compile-failure", "invalid-count"] {
            let identity = uuid::Uuid::new_v4().to_string();
            let (_owner, writer, worker) = preparation_fixture_with_identity(&identity);
            let base = writer.path.parent().unwrap();
            let local = base.join("checkout");
            let remote = base.join("worker");
            let direct = base.join("ordinary-go");
            let unrelated_target = base.join("unrelated-cargo-target");
            std::fs::create_dir_all(&unrelated_target).unwrap();
            std::fs::write(unrelated_target.join("sentinel"), b"other output").unwrap();
            for root in [&local, &remote, &direct] {
                std::fs::create_dir_all(root.join("target")).unwrap();
                std::fs::write(root.join(relative), old).unwrap();
                std::fs::write(
                    root.join("go.mod"),
                    b"module fixture.invalid/coverage\n\ngo 1.20\n",
                )
                .unwrap();
                std::fs::write(
                    root.join("add.go"),
                    b"package coverage\nfunc Add(a, b int) int { return a+b }\n",
                )
                .unwrap();
                std::fs::write(
                    root.join("add_test.go"),
                    b"package coverage\nimport (\"testing\"; \"os\")\nfunc TestAdd(t *testing.T) { if Add(1,2) != 3 || os.Getenv(\"RCH_GO_TEST_FAILURE\") == \"1\" { t.Fatal(\"intentional coverage failure\") } }\n",
                ).unwrap();
                if case == "compile-failure" {
                    std::fs::write(
                        root.join("broken.go"),
                        b"package coverage\nfunc Broken() { UndefinedCoverageFixtureSymbol() }\n",
                    )
                    .unwrap();
                }
            }
            std::fs::write(
                remote.join("target/coverage p-decoy.out"),
                b"unselected report",
            )
            .unwrap();
            let count = if case == "invalid-count" {
                "not-an-integer"
            } else {
                "1"
            };
            let environment = if case == "test-failure" {
                vec!["RCH_GO_TEST_FAILURE=1"]
            } else {
                vec!["RCH_GO_TEST_FAILURE="]
            };
            let command = go_fixture_command(
                "go",
                &[
                    "test",
                    "-p=1",
                    "-count",
                    count,
                    "-coverprofile",
                    relative,
                    ".",
                ],
                &environment,
            );
            assert_eq!(
                rch_common::classify_command(&command).kind,
                Some(CompilationKind::GoTest)
            );
            let planned = validate_go_build_output(&command, &local, &local)
                .await
                .unwrap();
            let mut ordinary = Command::new("sh");
            ordinary.args(["-c", &command]).current_dir(&direct);
            let ordinary = run_go_fixture(&mut ordinary).await;
            let expected_exit = ordinary.status.code().unwrap();
            assert_eq!(expected_exit == 0, case == "pass", "{case}: {ordinary:?}");
            let expected_report = std::fs::read(direct.join(relative)).unwrap();
            let expected_present = expected_report != old;
            assert_eq!(
                expected_present,
                case != "invalid-count",
                "{case}: {ordinary:?}"
            );

            let pipeline = TransferPipeline::new(
                local.clone(),
                "coverage-fixture".into(),
                identity.clone(),
                TransferConfig::default(),
            )
            .with_remote_path_override(remote.to_str().unwrap());
            let mut session = RecoverySession::prepare(
                &writer,
                &worker,
                &pipeline,
                vec!["/data/projects/source-recovery".into()],
                None,
                None,
                None,
                TransferConfig::default(),
                local.clone(),
                Some(&unrelated_target),
                Some(CompilationKind::GoTest),
                &command,
                &[],
                identity,
            )
            .unwrap();
            session
                .require_go_outputs(planned.output_contract())
                .unwrap();
            session
                .require_go_coverage(planned.coverage_capture().unwrap())
                .unwrap();
            assert_eq!(session.recipe.phases.len(), 1);
            session.starting_execution().unwrap();
            let guarded = go_build_execution_command(&command, &planned, None).unwrap();
            let mut execution = Command::new("sh");
            execution.args(["-c", &guarded]).current_dir(&remote);
            let output = run_go_fixture(&mut execution).await;
            assert_eq!(
                output.status.code(),
                Some(expected_exit),
                "{case}: {output:?}"
            );
            if case == "test-failure" {
                assert!(
                    String::from_utf8_lossy(&output.stdout)
                        .contains("intentional coverage failure")
                );
            }
            if case == "compile-failure" {
                assert!(
                    String::from_utf8_lossy(&output.stderr)
                        .contains("UndefinedCoverageFixtureSymbol")
                );
            }
            session.completed(expected_exit).unwrap();
            let mut session = reload_publication(&session);
            let stage = session.staging_pipeline("project", &pipeline).unwrap();
            std::fs::create_dir_all(session.stage(0).join("target")).unwrap();
            std::fs::write(session.stage(0).join(relative), old).unwrap();
            let journal = std::fs::read(&writer.path).unwrap();
            assert!(
                session.publish("project").await.is_err(),
                "unproven old stage: {case}"
            );
            assert_eq!(std::fs::read(&writer.path).unwrap(), journal);
            assert_eq!(std::fs::read(local.join(relative)).unwrap(), old);
            // A valid coverage receipt can reach a dispatcher whose journal
            // cannot be updated. Retry from the original durable completion.
            let mut blocked = reload_publication(&session);
            blocked.writer.path = local.clone();
            let error = blocked.accept_go_coverage(&output.stderr).unwrap_err();
            assert!(!error.is::<GoCoverageEvidenceRejected>());
            assert!(blocked.writer.pending_delivery(expected_exit));
            assert_eq!(std::fs::read(&writer.path).unwrap(), journal);
            assert_eq!(
                session.accept_go_coverage(&output.stderr).unwrap(),
                expected_present
            );
            let mut session = reload_publication(&session);
            // Once journaled, a restart needs no compiler, receipt replay or SSH.
            assert_eq!(
                session
                    .collect_go_coverage(&pipeline, &worker)
                    .await
                    .unwrap(),
                expected_present
            );
            if expected_present {
                assert!(
                    session.returned(expected_exit).is_err(),
                    "report must be delivered on failure too"
                );
                let patterns = session.cargo_artifact_patterns("project").unwrap();
                let mut rsync =
                    stage.local_artifact_retrieval_for_test(&worker, &remote, &patterns);
                let transfer = run_go_fixture(&mut rsync).await;
                assert!(transfer.status.success(), "{case}: {transfer:?}");
                assert!(
                    !session
                        .stage(0)
                        .join("target/coverage p-decoy.out")
                        .exists()
                );
                session.publish("project").await.unwrap();
                assert_eq!(
                    std::fs::read(local.join(relative)).unwrap(),
                    expected_report,
                    "{case}"
                );
            } else {
                assert!(
                    session.publish("project").await.is_err(),
                    "absence cannot publish stale bytes"
                );
                assert_eq!(std::fs::read(local.join(relative)).unwrap(), old);
                assert_eq!(std::fs::read(remote.join(relative)).unwrap(), old);
            }
            session.returned(expected_exit).unwrap();
            let session = reload_publication(&session);
            assert_eq!(session.recipe.exit_code, Some(expected_exit));
            assert_eq!(session.recipe.returned, Some(expected_exit));
            assert_eq!(session.recipe.phases[0].complete, expected_present);
            assert_eq!(
                std::fs::read(unrelated_target.join("sentinel")).unwrap(),
                b"other output"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn go_coverage_rejected_receipts_are_terminal_and_retain_evidence_after_restart() {
        let _guard = test_guard!();
        let token = "a".repeat(32);
        for (exit, bad_log) in [
            (137, Vec::new()),
            (
                1,
                format!("RCH_GO_COVERAGE_V1 {} 1 present\n", "b".repeat(32)).into_bytes(),
            ),
            (
                0,
                format!("RCH_GO_COVERAGE_V1 {token} 0 absent\n").into_bytes(),
            ),
            (
                1,
                format!(
                    "RCH_GO_COVERAGE_V1 {token} 1 present\nRCH_GO_COVERAGE_V1 {token} 1 absent\n"
                )
                .into_bytes(),
            ),
        ] {
            let identity = uuid::Uuid::new_v4().to_string();
            let (_owner, writer, worker) = preparation_fixture_with_identity(&identity);
            let local = writer.path.parent().unwrap().join("checkout");
            std::fs::create_dir_all(&local).unwrap();
            std::fs::write(local.join("coverage.out"), b"old caller report").unwrap();
            let pipeline = TransferPipeline::new(
                local.clone(),
                "rejected-coverage".into(),
                identity.clone(),
                TransferConfig::default(),
            )
            .with_remote_path_override("/data/projects/coverage");
            let mut session = RecoverySession::prepare(
                &writer,
                &worker,
                &pipeline,
                vec!["/data/projects/source-recovery".into()],
                None,
                None,
                None,
                TransferConfig::default(),
                local.clone(),
                None,
                Some(CompilationKind::GoTest),
                "go test -coverprofile coverage.out .",
                &[],
                identity,
            )
            .unwrap();
            let capture: GoCoverageCapture = serde_json::from_value(serde_json::json!({
                "token": token, "outcome": null,
            }))
            .unwrap();
            session.require_go_coverage(capture).unwrap();
            session.starting_execution().unwrap();
            session.completed(exit).unwrap();
            session.staging_pipeline("project", &pipeline).unwrap();
            std::fs::write(
                session.stage(0).join("coverage.out"),
                b"unproven staged report",
            )
            .unwrap();
            let error = session.accept_go_coverage(&bad_log).unwrap_err();
            assert!(error.is::<GoCoverageEvidenceRejected>(), "{error:#}");
            let mut session = reload_publication(&session);
            let rejected = std::fs::read(&writer.path).unwrap();
            let valid_later = format!("RCH_GO_COVERAGE_V1 {token} {exit} present\n");
            assert!(
                session
                    .accept_go_coverage(valid_later.as_bytes())
                    .unwrap_err()
                    .is::<GoCoverageEvidenceRejected>()
            );
            // A rejected immutable log never triggers another worker request.
            assert!(
                session
                    .collect_go_coverage(&pipeline, &worker)
                    .await
                    .unwrap_err()
                    .is::<GoCoverageEvidenceRejected>()
            );
            assert!(session.publish("project").await.is_err());
            assert!(session.returned(exit).is_err());
            assert_eq!(std::fs::read(&writer.path).unwrap(), rejected);
            assert_eq!(
                std::fs::read(local.join("coverage.out")).unwrap(),
                b"old caller report"
            );
            assert!(session.retain_failed_delivery_evidence());
            session.returned(EXIT_ARTIFACT_TRANSFER_FAILED).unwrap();
            // Model the separately fenced source-release checkpoint, then
            // prove delivery can retire without resolving an impossible log.
            session.sources_released().unwrap();
            session.retired().unwrap();
            let session = reload_publication(&session);
            assert!(session.recipe.retired);
            assert_eq!(session.recipe.exit_code, Some(exit));
            assert_eq!(session.recipe.returned, Some(EXIT_ARTIFACT_TRANSFER_FAILED));
            assert!(session.retain_failed_delivery_evidence());
            assert_eq!(
                std::fs::read(session.stage(0).join("coverage.out")).unwrap(),
                b"unproven staged report"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn go_output_guards_preserve_old_files_on_invalid_or_empty_builds() {
        use super::super::artifact_patterns::direct_compiler::{
            go_build_execution_command, validate_go_build_output,
        };
        use std::os::unix::fs::{PermissionsExt, symlink};
        use tokio::process::Command;

        let _guard = test_guard!();
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::write(
            root.join("go.mod"),
            b"module fixture.invalid/guard\n\ngo 1.20\n",
        )
        .unwrap();
        std::fs::write(root.join("main.go"), b"package main\nfunc main() {}\n").unwrap();
        std::fs::write(
            root.join("broken.go"),
            b"package main\nthis is invalid Go\n",
        )
        .unwrap();
        std::fs::write(root.join("app"), b"old output must survive").unwrap();
        std::fs::create_dir(root.join("directory-output")).unwrap();
        std::fs::create_dir(root.join("outside")).unwrap();
        std::fs::write(root.join("outside/app"), b"outside sentinel").unwrap();
        symlink(root.join("outside/app"), root.join("linked-output")).unwrap();
        symlink(root.join("outside"), root.join("linked-parent")).unwrap();
        std::fs::write(root.join("file-parent"), b"parent sentinel").unwrap();
        let foreign_os = if std::env::consts::OS == "linux" {
            "GOOS=darwin"
        } else {
            "GOOS=linux"
        };
        let foreign_arch = if std::env::consts::ARCH == "x86_64" {
            "GOARCH=arm64"
        } else {
            "GOARCH=amd64"
        };
        let baseline_command =
            go_fixture_command("go", &["build", "-p=1", "-o", "app", "main.go"], &[]);
        let baseline = validate_go_build_output(&baseline_command, root, root)
            .await
            .unwrap();
        for (output_path, environment, reason) in [
            ("app", vec!["GOFLAGS=-n"], "empty GOFLAGS"),
            ("app", vec![foreign_os], "native GOOS/GOARCH"),
            ("app", vec![foreign_arch], "native GOOS/GOARCH"),
            ("directory-output", vec![], "regular file"),
            ("linked-output", vec![], "regular file"),
            ("linked-parent/app", vec![], "real directories"),
            ("file-parent/app", vec![], "real directories"),
        ] {
            let command = go_fixture_command(
                "go",
                &["build", "-p=1", "-o", output_path, "main.go"],
                &environment,
            );
            let error = validate_go_build_output(&command, root, root)
                .await
                .unwrap_err();
            assert!(format!("{error:#}").contains(reason), "{error:#}");
            if output_path == "app" {
                let guarded = go_build_execution_command(&command, &baseline, None).unwrap();
                let mut process = Command::new("sh");
                process.args(["-c", &guarded]).current_dir(root);
                let output = run_go_fixture(&mut process).await;
                assert_eq!(output.status.code(), Some(113), "{output:?}");
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains("settings differ"),
                    "{output:?}"
                );
            } else {
                // A captured explicit contract cannot authorize another
                // destination. Refuse before even constructing its command.
                assert!(go_build_execution_command(&command, &baseline, None).is_none());
            }
            assert_eq!(
                std::fs::read(root.join("app")).unwrap(),
                b"old output must survive"
            );
            assert_eq!(
                std::fs::read(root.join("outside/app")).unwrap(),
                b"outside sentinel"
            );
        }
        // An ambient build setting that is absent on the worker is a mismatch,
        // even when both endpoints still report the same GOOS/GOARCH.
        for changed in ["CGO_ENABLED=1", "GOEXPERIMENT=none", "GOAMD64=v2"] {
            let command =
                go_fixture_command("go", &["build", "-p=1", "-o", "app", "main.go"], &[changed]);
            validate_go_build_output(&command, root, root)
                .await
                .unwrap();
            let guarded = go_build_execution_command(&command, &baseline, None).unwrap();
            let mut process = Command::new("sh");
            process.args(["-c", &guarded]).current_dir(root);
            let output = run_go_fixture(&mut process).await;
            assert_eq!(output.status.code(), Some(113), "{changed}: {output:?}");
            assert!(String::from_utf8_lossy(&output.stderr).contains("settings differ"));
            assert_eq!(
                std::fs::read(root.join("app")).unwrap(),
                b"old output must survive"
            );
        }
        // Matching CGO_ENABLED=1 remains supported; the guard does not force
        // otherwise ordinary Go builds into a pure-Go-only policy.
        let cgo_command = go_fixture_command(
            "go",
            &["build", "-p=1", "-o", "cgo-enabled-app", "main.go"],
            &["CGO_ENABLED=1"],
        );
        let cgo_environment = validate_go_build_output(&cgo_command, root, root)
            .await
            .unwrap();
        let guarded = go_build_execution_command(&cgo_command, &cgo_environment, None).unwrap();
        let mut process = Command::new("sh");
        process.args(["-c", &guarded]).current_dir(root);
        let output = run_go_fixture(&mut process).await;
        assert!(output.status.success(), "{output:?}");
        assert!(root.join("cgo-enabled-app").is_file());

        // Both are real Go failures, including the explicit -o/no-packages
        // case. Neither may replace a previous successful build's output.
        for package in ["broken.go", "./missing/..."] {
            let command = go_fixture_command("go", &["build", "-p=1", "-o", "app", package], &[]);
            let environment = validate_go_build_output(&command, root, root)
                .await
                .unwrap();
            let guarded = go_build_execution_command(&command, &environment, None).unwrap();
            let mut process = Command::new("sh");
            process.args(["-c", &guarded]).current_dir(root);
            let output = run_go_fixture(&mut process).await;
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert_eq!(
                std::fs::read(root.join("app")).unwrap(),
                b"old output must survive"
            );
        }

        // Package loading must see exactly the caller's embed inputs. An
        // adjacent empty staging directory or a newly created output parent
        // changes `go:embed *` and makes an otherwise valid package fail.
        for (fixture, output_path) in [
            ("wildcard-root-output", "app"),
            ("wildcard-new-parent", "new-products/app"),
        ] {
            let project = root.join(fixture);
            std::fs::create_dir(&project).unwrap();
            std::fs::write(
                project.join("go.mod"),
                b"module fixture.invalid/embed\n\ngo 1.20\n",
            )
            .unwrap();
            std::fs::write(project.join("app"), b"embedded prior output").unwrap();
            std::fs::write(
                project.join("main.go"),
                b"package main\nimport (\"embed\"; \"fmt\")\n//go:embed *\nvar inputs embed.FS\nfunc main() { previous, err := inputs.ReadFile(\"app\"); if err != nil { panic(err) }; fmt.Println(string(previous)) }\n",
            )
            .unwrap();
            assert!(!project.join("new-products").exists());
            let command = go_fixture_command("go", &["build", "-p=1", "-o", output_path, "."], &[]);
            let environment = validate_go_build_output(&command, &project, &project)
                .await
                .unwrap();
            let guarded = go_build_execution_command(&command, &environment, None).unwrap();
            let mut compiler = Command::new("sh");
            compiler.args(["-c", &guarded]).current_dir(&project);
            let output = run_go_fixture(&mut compiler).await;
            assert!(output.status.success(), "{fixture}: {output:?}");
            let mut executable = Command::new(project.join(output_path));
            let output = run_go_fixture(&mut executable).await;
            assert!(output.status.success(), "{fixture}: {output:?}");
            assert_eq!(output.stdout, b"embedded prior output\n");
            if output_path != "app" {
                assert_eq!(
                    std::fs::read(project.join("app")).unwrap(),
                    b"embedded prior output"
                );
            }
        }

        // Failure injection: a Go shim reports success but creates no file.
        // Its env probe forwards to the actual compiler; an
        // old destination must still not satisfy the fresh-output contract.
        let mut real_env = Command::new("sh");
        real_env
            .args(["-c", &go_fixture_command("go", &["env", "GOROOT"], &[])])
            .current_dir(root);
        let goroot = run_go_fixture(&mut real_env).await;
        assert!(goroot.status.success(), "{goroot:?}");
        let go = PathBuf::from(String::from_utf8(goroot.stdout).unwrap().trim()).join("bin/go");
        let go = shell_escape::escape(go.to_string_lossy());
        let shim = root.join("shim/go");
        std::fs::create_dir(shim.parent().unwrap()).unwrap();
        std::fs::write(
            &shim,
            format!("#!/bin/sh\nif [ \"$1\" = env ]; then exec {go} \"$@\"; fi\nexit 0\n"),
        )
        .unwrap();
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let command = go_fixture_command(
            shim.to_str().unwrap(),
            &["build", "-o", "app", "main.go"],
            &[],
        );
        let environment = validate_go_build_output(&command, root, root)
            .await
            .unwrap();
        let guarded = go_build_execution_command(&command, &environment, None).unwrap();
        let mut process = Command::new("sh");
        process.args(["-c", &guarded]).current_dir(root);
        let output = run_go_fixture(&mut process).await;
        assert_eq!(output.status.code(), Some(113), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("without its required output file")
        );
        assert_eq!(
            std::fs::read(root.join("app")).unwrap(),
            b"old output must survive"
        );
        assert!(!std::fs::read_dir(root).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".rch-go-output.")
        }));
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn refused_cmake_query_keeps_broad_backend_staging_unpublishable_after_recovery() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::process::Command;

        let _guard = test_guard!();
        for failure in ["old-worker", "truncated-cache", "partial-listing"] {
            let identity = uuid::Uuid::new_v4().to_string();
            let (_owner, writer, worker) = preparation_fixture_with_identity(&identity);
            let base = writer.path.parent().unwrap();
            let local = base.join("checkout");
            let remote = base.join("worker");
            for root in [&local, &remote] {
                std::fs::create_dir_all(root.join("build")).unwrap();
            }
            let paths = [
                "build/Makefile",
                "build/CMakeCache.txt",
                "build/cmake_install.cmake",
                "build/app",
                "build/source.c",
            ];
            for path in paths {
                std::fs::write(local.join(path), b"caller sentinel\n").unwrap();
            }
            std::fs::write(
                remote.join("build/CMakeCache.txt"),
                if failure == "truncated-cache" {
                    "CMAKE_GENERATOR:INTERNAL=Unix Makefiles"
                } else {
                    "CMAKE_GENERATOR:INTERNAL=Unix Makefiles\n"
                },
            )
            .unwrap();
            let binary = base.join("worker-capability");
            let script = if failure == "partial-listing" {
                format!(
                    "#!/bin/sh\nif [ \"$2\" = probe ]; then printf '%s\\n' {}; else printf '%s\\n' {} {} {} 'build/app: cmake_link'; exit 73; fi\n",
                    shell_words::quote(rch_common::cmake_outputs::PROBE_REPLY),
                    shell_words::quote(rch_common::cmake_outputs::OUTPUT_HEADER),
                    shell_words::quote(remote.to_str().unwrap()),
                    shell_words::quote(remote.to_str().unwrap()),
                )
            } else {
                "#!/bin/sh\nexit 2\n".to_owned()
            };
            std::fs::write(&binary, script).unwrap();
            std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
            let command = "cmake --build build";
            let pipeline = TransferPipeline::new(
                local.clone(),
                "cmake-refusal".into(),
                identity.clone(),
                TransferConfig::default(),
            )
            .with_remote_path_override(remote.to_str().unwrap());
            let mut session = RecoverySession::prepare(
                &writer,
                &worker,
                &pipeline,
                vec!["/data/projects/source-recovery".into()],
                None,
                None,
                None,
                TransferConfig::default(),
                local.clone(),
                None,
                Some(CompilationKind::CmakeBuild),
                command,
                &[],
                identity,
            )
            .unwrap();
            session.starting_execution().unwrap();
            session.completed(0).unwrap();
            session.staging_pipeline("project", &pipeline).unwrap();
            let stage = session.stage(0);
            std::fs::create_dir_all(stage.join("build")).unwrap();
            for path in paths {
                std::fs::write(stage.join(path), b"worker backend or output\n").unwrap();
            }
            assert!(
                session.recipe.phases[0]
                    .patterns
                    .contains(&"build/**".into())
            );
            let journal = std::fs::read(&writer.path).unwrap();
            let discovery =
                BuildSystemOutputDiscovery::for_command(Some(CompilationKind::CmakeBuild), command)
                    .unwrap();
            // Exercise the actual query and the production reply/collection
            // boundary locally. No SSH ownership or transfer is simulated:
            // even an already-populated broad stage must remain unpublished.
            let output = rch_common::ssh::capture_control_output(
                Command::new("sh")
                    .args(["-c", discovery.query()])
                    .env("RCH_WKR_BIN", &binary)
                    .current_dir(&remote),
                None,
                1024 * 1024,
                64 * 1024,
                tokio::time::Instant::now() + Duration::from_secs(10),
            )
            .await
            .unwrap();
            assert_eq!(output.status.code(), Some(73), "{failure}: {output:?}");
            assert_eq!(output.stdout.is_empty(), failure != "partial-listing");
            let reply = TransferPipeline::build_system_output_reply(output);
            assert!(reply.is_err());
            assert!(
                session
                    .complete_build_system_output_query(&discovery, reply)
                    .is_err()
            );
            for recovered in [false, true] {
                if recovered {
                    session = reload_publication(&session);
                }
                assert_eq!(session.recipe.exit_code, Some(0));
                assert!(session.recipe.execution_started);
                assert!(session.retain_failed_delivery_evidence());
                assert!(
                    !session
                        .recipe
                        .build_system_output_capture
                        .as_ref()
                        .unwrap()
                        .resolved
                );
                assert!(session.publish("project").await.is_err());
                assert!(session.returned(0).is_err());
                assert!(session.recipe.phases[0].published.is_empty());
                assert!(!session.recipe.phases[0].complete);
                assert_eq!(std::fs::read(&writer.path).unwrap(), journal);
                for path in paths {
                    assert_eq!(
                        std::fs::read(local.join(path)).unwrap(),
                        b"caller sentinel\n"
                    );
                    assert_eq!(
                        std::fs::read(stage.join(path)).unwrap(),
                        b"worker backend or output\n"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn build_system_custom_directory_recovery_preserves_project_mapping() {
        let _guard = test_guard!();
        for (kind, command) in [
            (CompilationKind::CmakeBuild, "cmake --build target/native"),
            (CompilationKind::Ninja, "ninja -C target/native"),
            (CompilationKind::Meson, "meson compile -C target/native"),
        ] {
            let identity = uuid::Uuid::new_v4().to_string();
            let (_owner, writer, worker) = preparation_fixture_with_identity(&identity);
            let base = writer.path.parent().unwrap();
            let local = base.join("checkout");
            let remote = base.join("worker");
            let cargo_target = base.join("unrelated-cargo-target");
            for directory in [&local, &remote, &cargo_target] {
                std::fs::create_dir_all(directory).unwrap();
            }
            std::fs::write(local.join("source.c"), b"caller source\n").unwrap();
            std::fs::write(cargo_target.join("sentinel"), b"unrelated Cargo outputs\n").unwrap();
            let pipeline = TransferPipeline::new(
                local.clone(),
                "build-tree".into(),
                identity.clone(),
                TransferConfig::default(),
            )
            .with_remote_path_override(remote.to_str().unwrap().to_owned());
            let mut session = RecoverySession::prepare(
                &writer,
                &worker,
                &pipeline,
                vec!["/data/projects/source-recovery".into()],
                None,
                None,
                None,
                TransferConfig::default(),
                local.clone(),
                Some(&cargo_target),
                Some(kind),
                command,
                &[],
                identity,
            )
            .unwrap();
            assert_eq!(session.recipe.phases.len(), 2);
            assert_eq!(session.recipe.phases[0].name, "project");
            assert_eq!(session.recipe.phases[0].remote, remote.to_str().unwrap());
            assert!(session.returned(0).is_err());
            session.starting_execution().unwrap();
            session.completed(0).unwrap();
            session = reload_publication(&session);
            assert!(session.retain_failed_delivery_evidence());
            assert!(session.returned(0).is_err());
            session.staging_pipeline("project", &pipeline).unwrap();
            let stage = session.stage(0);
            std::fs::create_dir_all(stage.join("target/native")).unwrap();
            std::fs::write(stage.join("target/native/app"), b"current build output\n").unwrap();
            std::fs::create_dir_all(local.join("target/native")).unwrap();
            std::fs::write(
                local.join("target/native/source.c"),
                b"caller in-tree source\n",
            )
            .unwrap();
            std::fs::write(
                stage.join("target/native/source.c"),
                b"stale worker source\n",
            )
            .unwrap();
            assert!(session.publish("project").await.is_err());
            let discovery = BuildSystemOutputDiscovery::for_command(Some(kind), command).unwrap();
            let patterns = discovery
                .resolve(b"RCH_NINJA_OUTPUTS_V1\n/worker/project\n/worker/project\napp: cc\nsource.c: phony\nall: phony\n")
                .unwrap();
            session
                .install_build_system_outputs(Some(patterns.clone()))
                .unwrap();
            assert!(
                session
                    .install_build_system_outputs(Some(patterns))
                    .is_err()
            );
            session = reload_publication(&session);
            assert_eq!(session.recipe.phases.len(), 2);
            assert!(session.recipe.phases[1].complete);
            assert!(session.recipe.phases[1].patterns.is_empty());
            assert!(session.has_project_output_contract());
            let patterns = session.cargo_artifact_patterns("project").unwrap();
            assert!(
                patterns
                    .iter()
                    .any(|pattern| pattern == "target/native/app")
            );
            assert!(patterns.iter().any(|pattern| pattern == "build/**"));
            assert!(!patterns.iter().any(|pattern| pattern == "target/native/**"));
            session.publish("project").await.unwrap();
            session.returned(0).unwrap();
            assert_eq!(
                std::fs::read(local.join("target/native/app")).unwrap(),
                b"current build output\n"
            );
            assert_eq!(
                std::fs::read(local.join("source.c")).unwrap(),
                b"caller source\n"
            );
            assert_eq!(
                std::fs::read(local.join("target/native/source.c")).unwrap(),
                b"caller in-tree source\n"
            );
            assert_eq!(
                std::fs::read(cargo_target.join("sentinel")).unwrap(),
                b"unrelated Cargo outputs\n"
            );
            assert!(!cargo_target.join("native/app").exists());
        }
    }

    #[tokio::test]
    async fn build_system_result_directories_publish_before_graph_discovery() {
        let _guard = test_guard!();
        for (exit, interrupted_report) in [(0, false), (0, true), (1, false)] {
            let identity = uuid::Uuid::new_v4().to_string();
            let (_owner, writer, worker) = preparation_fixture_with_identity(&identity);
            let local = writer.path.parent().unwrap().join("checkout");
            let cargo_target = writer.path.parent().unwrap().join("cargo-target");
            std::fs::create_dir(&local).unwrap();
            std::fs::create_dir(&cargo_target).unwrap();
            let pipeline = TransferPipeline::new(
                local.clone(),
                "build-tree".into(),
                identity.clone(),
                TransferConfig::default(),
            );
            let mut session = RecoverySession::prepare(
                &writer,
                &worker,
                &pipeline,
                vec!["/data/projects/source-recovery".into()],
                None,
                None,
                None,
                TransferConfig::default(),
                local.clone(),
                Some(&cargo_target),
                Some(CompilationKind::Ninja),
                "ninja -C generated",
                &[PathBuf::from("reports")],
                identity,
            )
            .unwrap();
            session.starting_execution().unwrap();
            session.completed(exit).unwrap();
            session
                .staging_pipeline("result:reports", &pipeline)
                .unwrap();
            let result_index = session
                .recipe
                .phases
                .iter()
                .position(|phase| phase.result_dir.is_some())
                .unwrap();
            let stage = session.stage(result_index);
            assert_eq!(result_index, 2);
            std::fs::create_dir_all(stage.join("reports")).unwrap();
            std::fs::write(stage.join("reports/result.txt"), b"build diagnostics\n").unwrap();
            if interrupted_report {
                assert!(
                    session
                        .publish_with_observer("result:reports", |point, _| {
                            if point == PublicationPoint::PendingDurable {
                                anyhow::bail!("interrupted result publication");
                            }
                            Ok(())
                        })
                        .await
                        .is_err()
                );
                assert!(session.recipe.phases[result_index].pending.is_some());
            } else {
                session.publish("result:reports").await.unwrap();
            }
            let mut session = reload_publication(&session);
            assert_eq!(
                session.recipe.phases[result_index].complete,
                !interrupted_report
            );
            assert!(
                !session
                    .recipe
                    .build_system_output_capture
                    .as_ref()
                    .unwrap()
                    .resolved
            );
            if exit == 0 {
                assert!(session.returned(0).is_err());
                session
                    .install_build_system_outputs(Some(Vec::new()))
                    .unwrap();
                let mut session = reload_publication(&session);
                assert_eq!(session.stage(result_index), stage);
                assert_eq!(session.recipe.phases[result_index].name, "result:reports");
                session.staging_pipeline("project", &pipeline).unwrap();
                session.publish("project").await.unwrap();
                session.publish("result:reports").await.unwrap();
                session.returned(0).unwrap();
            } else {
                assert!(session.install_build_system_outputs(None).is_err());
                session.returned(exit).unwrap();
            }
            assert_eq!(
                std::fs::read(local.join("reports/result.txt")).unwrap(),
                b"build diagnostics\n"
            );
        }
    }

    #[tokio::test]
    async fn build_system_empty_graph_and_absent_backend_have_distinct_recovery_states() {
        let _guard = test_guard!();
        for exact_empty in [false, true] {
            let identity = uuid::Uuid::new_v4().to_string();
            let (_owner, writer, worker) = preparation_fixture_with_identity(&identity);
            let base = writer.path.parent().unwrap();
            let local = base.join("checkout");
            let target = base.join("cargo-target");
            std::fs::create_dir_all(&local).unwrap();
            std::fs::create_dir_all(&target).unwrap();
            let pipeline = TransferPipeline::new(
                local.clone(),
                "build-tree".into(),
                identity.clone(),
                TransferConfig::default(),
            );
            let mut session = RecoverySession::prepare(
                &writer,
                &worker,
                &pipeline,
                vec!["/data/projects/source-recovery".into()],
                None,
                None,
                None,
                TransferConfig::default(),
                local,
                Some(&target),
                Some(CompilationKind::CmakeBuild),
                "cmake --build generated",
                &[],
                identity,
            )
            .unwrap();
            let original_patterns: Vec<_> = session
                .recipe
                .phases
                .iter()
                .map(|phase| phase.patterns.clone())
                .collect();
            assert!(session.install_build_system_outputs(None).is_err());
            session.starting_execution().unwrap();
            session.completed(0).unwrap();
            assert!(session.returned(0).is_err());
            session
                .install_build_system_outputs(exact_empty.then(Vec::new))
                .unwrap();
            let mut session = reload_publication(&session);
            if exact_empty {
                assert_eq!(session.recipe.phases.len(), 2);
                assert!(session.recipe.phases[1].complete);
                assert!(session.recipe.phases[1].patterns.is_empty());
                assert!(!session.recipe.phases[0].complete);
                assert_eq!(session.recipe.phases[0].patterns, original_patterns[0]);
                assert!(session.has_project_output_contract());
                assert!(session.returned(0).is_err());
                let relocated = TransferConfig {
                    retrieval_staging_dir: Some(base.join("available-staging")),
                    ..TransferConfig::default()
                };
                session.apply_retrieval_config(&relocated).unwrap();
                session.staging_pipeline("project", &pipeline).unwrap();
                let stage = session.stage(0);
                std::fs::create_dir_all(stage.join("build")).unwrap();
                std::fs::write(
                    stage.join("build/generated-header.h"),
                    b"generated header\n",
                )
                .unwrap();
                session.publish("project").await.unwrap();
                assert_eq!(
                    std::fs::read(session.recipe.project_root.join("build/generated-header.h"))
                        .unwrap(),
                    b"generated header\n"
                );
                session.returned(0).unwrap();
            } else {
                assert!(!session.has_project_output_contract());
                assert_eq!(
                    session
                        .recipe
                        .phases
                        .iter()
                        .map(|phase| phase.patterns.clone())
                        .collect::<Vec<_>>(),
                    original_patterns
                );
                assert!(session.recipe.phases.iter().all(|phase| !phase.complete));
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_native_outputs_are_complete_before_publication_and_survive_recovery() {
        use super::super::artifact_patterns::direct_compiler::NativeOutputDiscovery;
        use tokio::process::Command;
        async fn run(command: &mut Command) -> std::process::Output {
            let output = run_published(command, Duration::from_secs(20))
                .await
                .expect("GCC and rsync are required for the native delivery regression");
            assert!(output.status.success(), "{output:?}");
            output
        }

        let _guard = test_guard!();
        let ordinary = [
            (vec!["main.c", "lib/helper.c"], vec!["a.out"], 0),
            (
                vec!["-E", "-P", "main.c", "-o", "products/preprocessed.i"],
                vec!["products/preprocessed.i"],
                0,
            ),
            (
                vec!["-E", "-P", "empty.c", "-o", "products/empty.i"],
                vec!["products/empty.i"],
                0,
            ),
            (
                vec!["-MM", "main.c", "-MF", "products/headers.d"],
                vec!["products/headers.d"],
                0,
            ),
            (
                vec!["-M", "main.c", "-o", "products/dependencies.txt"],
                vec!["products/dependencies.txt"],
                0,
            ),
            (
                vec!["-c", "main.c", "lib/helper.c"],
                vec!["helper.o", "main.o"],
                1,
            ),
            (
                vec!["-S", "main.c", "lib/helper.c"],
                vec!["helper.s", "main.s"],
                1,
            ),
            (
                vec![
                    "main.c",
                    "lib/helper.c",
                    "-o",
                    "products/app[dev]*?",
                    "-MMD",
                    "-MF",
                    "products/app.d",
                ],
                vec!["products/app.d", "products/app[dev]*?"],
                1,
            ),
            (
                vec![
                    "main.c",
                    "lib/helper.c",
                    "-o",
                    "target/app[dev]*?",
                    "-MMD",
                    "-MF",
                    "target/app.d",
                ],
                vec!["target/app.d", "target/app[dev]*?"],
                0,
            ),
        ];
        // The debug-link/split-DWARF extension is qualified against native
        // Linux driver targets. Keep all original POSIX cases on other hosts.
        let linux_debug = [
            (
                vec!["-g", "main.c", "lib/helper.c", "-o", "application"],
                vec!["application"],
                0,
            ),
            (
                vec!["-c", "-ggdb3", "main.c", "-o", "products/main.o", "-MMD"],
                vec!["products/main.d", "products/main.o"],
                1,
            ),
            (
                vec![
                    "-c",
                    "-g",
                    "-gsplit-dwarf",
                    "main.c",
                    "-o",
                    "products/main.o",
                    "-MMD",
                ],
                vec!["products/main.d", "products/main.dwo", "products/main.o"],
                1,
            ),
            (
                vec!["-c", "-g", "-gsplit-dwarf", "main.c", "lib/helper.c"],
                vec!["helper.dwo", "helper.o", "main.dwo", "main.o"],
                0,
            ),
        ];
        for (argv, expected, missing_index) in ordinary.into_iter().chain(
            linux_debug
                .into_iter()
                .filter(|_| cfg!(target_os = "linux")),
        ) {
            let identity = uuid::Uuid::new_v4().to_string();
            let (_owner, writer, worker) = preparation_fixture_with_identity(&identity);
            let base = writer.path.parent().unwrap();
            let local = base.join("checkout");
            let remote = base.join("worker");
            let partial = base.join("partial-worker");
            let unrelated_target = base.join("unrelated-cargo-target");
            for path in [&local, &remote, &partial, &unrelated_target] {
                std::fs::create_dir_all(path.join("products")).unwrap();
                std::fs::create_dir_all(path.join("target")).unwrap();
            }
            std::fs::create_dir(remote.join("lib")).unwrap();
            std::fs::write(remote.join("main.c"),
                b"#include <stdio.h>\nint helper(void); int main(void) { printf(\"native-%d\\n\", helper()); return 0; }\n").unwrap();
            std::fs::write(remote.join("empty.c"), b"").unwrap();
            std::fs::write(
                remote.join("lib/helper.c"),
                b"int helper(void) { return 37; }\n",
            )
            .unwrap();
            std::fs::write(local.join("main.c"), b"local source sentinel").unwrap();
            std::fs::write(local.join("foreign.o"), b"other job's object").unwrap();
            std::fs::write(unrelated_target.join("sentinel"), b"unrelated Cargo target").unwrap();
            for relative in &expected {
                std::fs::write(local.join(relative), b"old local output").unwrap();
            }
            let command = shell_words::join(std::iter::once("gcc").chain(argv.iter().copied()));
            let pipeline = TransferPipeline::new(
                local.clone(),
                "native-fixture".into(),
                identity.clone(),
                TransferConfig::default(),
            )
            .with_remote_path_override(remote.to_str().unwrap().to_owned());
            let mut session = RecoverySession::prepare(
                &writer,
                &worker,
                &pipeline,
                vec!["/data/projects/source-recovery".into()],
                None,
                None,
                None,
                TransferConfig::default(),
                local.clone(),
                Some(&unrelated_target),
                Some(CompilationKind::Gcc),
                &command,
                &[],
                identity,
            )
            .unwrap();
            if let Some(discovery) =
                NativeOutputDiscovery::for_command(Some(CompilationKind::Gcc), &command)
            {
                // Declining a non-Linux target must preserve both prepared
                // fallback phases, including a forwarded Cargo target. Only
                // a positively resolved contract may remove that phase.
                assert!(!session.has_native_output_contract());
                assert!(
                    discovery
                        .resolve(b"x86_64-apple-darwin24\n")
                        .unwrap()
                        .is_none()
                );
                assert!(
                    !session
                        .cargo_artifact_patterns("target")
                        .unwrap()
                        .is_empty()
                );
                let mut query = Command::new("sh");
                query.args(["-c", discovery.query()]).current_dir(&remote);
                let observed = run(&mut query).await;
                session
                    .require_native_outputs(
                        discovery
                            .resolve(&observed.stdout)
                            .unwrap()
                            .expect("Linux debug fixture requires a Linux compiler"),
                    )
                    .unwrap();
            }
            assert!(session.has_native_output_contract());
            assert_eq!(
                session.recipe.phases.len(),
                1,
                "ambient Cargo target must not displace native outputs"
            );
            assert_eq!(session.recipe.phases[0].name, "project");
            assert!(
                !session.recipe.phases[0].output_gate,
                "native completeness is independent of Cargo gating"
            );
            assert!(
                session.returned(0).is_err(),
                "pre-execution contract already forbids empty success"
            );
            session.starting_execution().unwrap();
            let mut compiler = Command::new("gcc");
            compiler
                .args(&argv)
                .current_dir(&remote)
                .env_remove("DEPENDENCIES_OUTPUT")
                .env_remove("SUNPRO_DEPENDENCIES");
            run(&mut compiler).await;
            if argv.contains(&"empty.c") {
                // The gcc executable may be Apple Clang, which preserves a
                // newline where GNU GCC emits zero bytes. Both are valid;
                // publication below must retain the exact emitted bytes.
                assert!(
                    std::fs::read(remote.join("products/empty.i"))
                        .unwrap()
                        .iter()
                        .all(u8::is_ascii_whitespace)
                );
            }
            session.completed(0).unwrap();
            let mut session = reload_publication(&session);
            assert_eq!(
                session.recipe.phases[0]
                    .native_outputs
                    .as_ref()
                    .unwrap()
                    .required_files,
                expected
                    .iter()
                    .map(PathBuf::from)
                    .collect::<std::collections::BTreeSet<_>>()
            );

            // A successful local rsync from this incomplete worker view must
            // not turn one object/depfile into proof of the entire contract.
            let missing = &expected[missing_index];
            for relative in expected.iter().filter(|relative| *relative != missing) {
                std::fs::copy(remote.join(relative), partial.join(relative)).unwrap();
            }
            for root in [&remote, &partial] {
                std::fs::write(root.join("foreign.o"), b"unrelated remote object").unwrap();
                std::fs::write(root.join("source.c"), b"unselected remote source").unwrap();
            }
            for complete in [false, true] {
                let stage = session.stage(0);
                let staged = session.staging_pipeline("project", &pipeline).unwrap();
                let patterns = session.cargo_artifact_patterns("project").unwrap();
                let mut rsync = staged.local_artifact_retrieval_for_test(
                    &worker,
                    if complete { &remote } else { &partial },
                    &patterns,
                );
                run(&mut rsync).await;
                assert!(!stage.join("foreign.o").exists());
                assert!(!stage.join("source.c").exists());
                let journal_before = std::fs::read(&writer.path).unwrap();
                if !complete {
                    assert!(session.publish("project").await.is_err());
                    assert_eq!(
                        std::fs::read(&writer.path).unwrap(),
                        journal_before,
                        "no durable publication frontier crossed"
                    );
                    assert!(session.returned(0).is_err());
                    assert!(session.retain_failed_delivery_evidence());
                    for relative in &expected {
                        assert_eq!(
                            std::fs::read(local.join(relative)).unwrap(),
                            b"old local output"
                        );
                    }
                    session = reload_publication(&session);
                    assert!(session.recipe.phases[0].published.is_empty());
                    assert!(session.recipe.phases[0].pending.is_none());
                } else {
                    session.publish("project").await.unwrap();
                    session.returned(0).unwrap();
                    session = reload_publication(&session);
                    assert!(session.recipe.phases[0].complete);
                    assert_eq!(session.recipe.phases[0].published.len(), expected.len());
                    session.publish("project").await.unwrap();
                    for relative in &expected {
                        assert_eq!(
                            std::fs::read(local.join(relative)).unwrap(),
                            std::fs::read(remote.join(relative)).unwrap()
                        );
                    }
                    if !argv
                        .iter()
                        .any(|argument| matches!(*argument, "-c" | "-S" | "-E" | "-M" | "-MM"))
                    {
                        let mut executable = Command::new(local.join(expected.last().unwrap()));
                        assert_eq!(run(&mut executable).await.stdout, b"native-37\n");
                    }
                }
            }
            assert_eq!(
                std::fs::read(local.join("main.c")).unwrap(),
                b"local source sentinel"
            );
            assert_eq!(
                std::fs::read(local.join("foreign.o")).unwrap(),
                b"other job's object"
            );
            assert_eq!(
                std::fs::read(unrelated_target.join("sentinel")).unwrap(),
                b"unrelated Cargo target"
            );
        }
    }

    fn publication_fixture() -> (tempfile::TempDir, tempfile::TempDir, RecoverySession) {
        let (directory, writer, _worker) = preparation_fixture();
        let stages = default_job_lease_directory().join("retrieval");
        std::fs::create_dir_all(&stages).unwrap();
        let stage_owner = tempfile::Builder::new()
            .prefix("publication-regression-")
            .disable_cleanup(true)
            .tempdir_in(stages)
            .unwrap();
        let mut recipe = load_recipe(&writer).unwrap();
        recipe.identity = stage_owner
            .path()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        recipe.project_root = directory.path().join("checkout");
        std::fs::create_dir(&recipe.project_root).unwrap();
        recipe.phases.push(RecoveryPhase {
            name: "project".into(),
            local: recipe.project_root.clone(),
            remote: "/unused/remote".into(),
            patterns: default_c_cpp_artifact_patterns(),
            result_dir: None,
            custom_target: false,
            output_gate: false,
            cargo_outputs: None,
            native_outputs: None,
            baseline: BTreeMap::new(),
            published: BTreeMap::new(),
            pending: None,
            publication_journal: None,
            complete: false,
            uploaded: BTreeMap::new(),
            missing_result: None,
        });
        let session = RecoverySession { recipe, writer };
        std::fs::create_dir(session.stage(0)).unwrap();
        (directory, stage_owner, session)
    }

    #[test]
    fn clean_overlay_recovery_config_persists_extensions_and_retains_old_stage() {
        let (_directory, _stage_owner, mut session) = publication_fixture();
        let old = session.stage(0);
        std::fs::write(old.join("worker-output"), b"retained").unwrap();
        session.recipe.transfer.max_transfer_time_ms = Some(138_000);
        let new = tempfile::tempdir().unwrap().keep();
        let config = TransferConfig {
            max_transfer_time_ms: Some(900_000),
            retrieval_staging_dir: Some(new.clone()),
            retrieval_min_free_bytes: 64 * 1024 * 1024,
            ..Default::default()
        };
        let original_identity = session.recipe.identity.clone();
        let original_phases = serde_json::to_value(&session.recipe.phases).unwrap();
        session.apply_retrieval_config(&config).unwrap();
        let mut reloaded = reload_publication(&session);
        assert_eq!(reloaded.recipe.transfer.max_transfer_time_ms, Some(900_000));
        assert_eq!(reloaded.stage(0), new.join(&original_identity).join("0"));
        assert_eq!(
            serde_json::to_value(&reloaded.recipe.phases).unwrap(),
            original_phases
        );
        assert!(!reloaded.writer.snapshot().terminal_acknowledged);
        assert_eq!(
            std::fs::read(old.join("worker-output")).unwrap(),
            b"retained"
        );
        reloaded
            .apply_retrieval_config(&TransferConfig {
                max_transfer_time_ms: Some(1),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            load_recipe(&reloaded.writer)
                .unwrap()
                .transfer
                .max_transfer_time_ms,
            Some(900_000)
        );
        assert_eq!(
            load_recipe(&reloaded.writer)
                .unwrap()
                .transfer
                .retrieval_min_free_bytes,
            64 * 1024 * 1024
        );
        reloaded.recipe.phases[0].pending = Some((PathBuf::from("worker-output"), "hash".into()));
        let journal = std::fs::read(&reloaded.writer.path).unwrap();
        let refused = reloaded
            .apply_retrieval_config(&TransferConfig {
                retrieval_staging_dir: Some(old),
                ..Default::default()
            })
            .unwrap_err();
        assert!(refused.to_string().contains("rch jobs recover --help"));
        assert_eq!(reloaded.stage(0), new.join(original_identity).join("0"));
        assert_eq!(std::fs::read(&reloaded.writer.path).unwrap(), journal);
        for invalid in [
            TransferConfig {
                retrieval_staging_dir: Some(PathBuf::from("relative")),
                ..Default::default()
            },
            TransferConfig {
                max_transfer_time_ms: Some(u64::MAX),
                ..Default::default()
            },
        ] {
            assert!(reloaded.apply_retrieval_config(&invalid).is_err());
            assert_eq!(std::fs::read(&reloaded.writer.path).unwrap(), journal);
        }
    }

    #[test]
    fn clean_overlay_recovery_extension_preserves_adaptive_budget() {
        for sentinel in [None, Some(0)] {
            for (initial_floor, requested, expected_floor) in [
                (138_000, 900_000, 900_000),
                (1_200_000, 900_000, 1_200_000),
                (900_000, 900_000, 900_000),
                (900_000, 0, 900_000),
            ] {
                let (_directory, _stage_owner, mut session) = publication_fixture();
                session.recipe.transfer.max_transfer_time_ms = sentinel;
                session.recipe.transfer.retry.total_timeout_ms = initial_floor;
                session.persist().unwrap();
                let mut expected = serde_json::to_value(&session.recipe).unwrap();
                expected["transfer"]["retry"]["total_timeout_ms"] = expected_floor.into();
                let stage = session.stage(0);
                std::fs::write(stage.join("worker-output"), b"retained output").unwrap();
                session
                    .apply_retrieval_config(&TransferConfig {
                        max_transfer_time_ms: Some(requested),
                        ..Default::default()
                    })
                    .unwrap();
                let mut reloaded = reload_publication(&session);
                assert_eq!(reloaded.recipe.transfer.max_transfer_time_ms, sentinel);
                assert_eq!(
                    reloaded.recipe.transfer.retry.total_timeout_ms,
                    expected_floor
                );
                // Compare the whole recipe, including worker/source authority,
                // output policy, publication checkpoints and original exit.
                assert_eq!(serde_json::to_value(&reloaded.recipe).unwrap(), expected);
                assert_eq!(reloaded.stage(0), stage);
                assert_eq!(
                    std::fs::read(stage.join("worker-output")).unwrap(),
                    b"retained output"
                );
                assert!(!reloaded.writer.snapshot().terminal_acknowledged);
                assert!(reloaded.recipe.returned.is_none());
                assert!(!reloaded.recipe.phases[0].complete);
                // A retry without an invocation override keeps the extension.
                reloaded
                    .apply_retrieval_config(&TransferConfig::default())
                    .unwrap();
                let reloaded = reload_publication(&reloaded);
                assert_eq!(serde_json::to_value(&reloaded.recipe).unwrap(), expected);
            }
        }
    }

    #[tokio::test]
    async fn clean_overlay_recovery_publication_skips_old_archive_without_acknowledging() {
        let _guard = test_guard!();
        let (_directory, _stage_owner, mut session) = publication_fixture();
        let phases = session.recipe.phases.clone();
        let project_root = session.recipe.project_root.clone();
        let (_retained_directory, retained_writer, _worker) = retained_preparation_fixture();
        session.recipe = load_recipe(&retained_writer).unwrap();
        session.recipe.phases = phases;
        session.recipe.project_root = project_root;
        session.writer = retained_writer;
        // Reproduce a persisted recipe from before the reserved exclusion.
        // Publication replays the durable recipe first and refuses metadata
        // that exists only in memory (aa4fa6d8), so persist it as a real
        // pre-exclusion journal would be.
        session.recipe.phases[0].patterns = vec!["*".into(), "build/**".into()];
        session.persist().unwrap();
        let stage = session.stage(0);
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::write(
            stage.join(".rch-clean-overlay-base.tar"),
            b"immutable input",
        )
        .unwrap();
        std::fs::write(stage.join("a.out"), b"worker executable").unwrap();
        session.publish("project").await.unwrap();
        assert_eq!(
            std::fs::read(session.recipe.project_root.join("a.out")).unwrap(),
            b"worker executable"
        );
        assert!(
            !session
                .recipe
                .project_root
                .join(".rch-clean-overlay-base.tar")
                .exists()
        );
        assert!(!session.writer.snapshot().terminal_acknowledged);
        assert!(!session.recipe.sources_released);
        assert!(session.recipe.phases[0].complete);
        assert_eq!(
            std::fs::read(stage.join(".rch-clean-overlay-base.tar")).unwrap(),
            b"immutable input"
        );
    }

    fn reload_publication(session: &RecoverySession) -> RecoverySession {
        let writer = DurableLeaseWriter {
            path: session.writer.path.clone(),
            recovery_ownership: None,
            lease: Arc::new(Mutex::new(
                serde_json::from_slice(&std::fs::read(&session.writer.path).unwrap()).unwrap(),
            )),
        };
        RecoverySession {
            recipe: load_recipe(&writer).unwrap(),
            writer,
        }
    }

    pub(super) fn mapped_result_fixture() -> (
        tempfile::TempDir,
        tempfile::TempDir,
        tempfile::TempDir,
        RecoverySession,
    ) {
        use std::os::unix::fs::PermissionsExt as _;
        let (source, stage, mut session) = publication_fixture();
        let output = tempfile::Builder::new()
            .prefix("mapped-result-")
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        // A result root must not be writable by other users; the README
        // creates one with `mkdir -m 700`. A plain tempdir follows the
        // caller's umask (0775 under the fleet's 002) and is refused
        // (bd-t19ig).
        std::fs::set_permissions(output.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        session.recipe.prepared = true;
        session.recipe.kind = Some(CompilationKind::Job);
        let phase = &mut session.recipe.phases[0];
        phase.name = "result:reports".into();
        phase.result_dir = Some("reports".into());
        phase.patterns.clear();
        let destination = JobResultDestination::resolve(output.path()).unwrap();
        session.set_result_destination(&destination).unwrap();
        (source, stage, output, session)
    }

    #[cfg(unix)]
    #[test]
    fn mapped_result_root_requires_existing_owned_directory_and_resolves_root_alias_once() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let root = directory.path().join("outputs");
        std::fs::create_dir(&root).unwrap();
        // Owner-only like a `mkdir -m 700` result root, whatever the umask
        // (bd-t19ig); the unsafe 0777 case below stays explicit.
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let alias = directory.path().join("outputs-alias");
        symlink(&root, &alias).unwrap();
        let selected = JobResultDestination::resolve(&alias).unwrap();
        assert_eq!(selected.root(), root.canonicalize().unwrap());
        selected.verify().unwrap();
        for invalid in [
            PathBuf::from("relative"),
            root.join("../outputs"),
            root.join("missing"),
        ] {
            assert!(
                JobResultDestination::resolve(&invalid).is_err(),
                "{invalid:?}"
            );
        }
        std::fs::write(root.join("file"), b"not a directory").unwrap();
        let file = JobResultDestination::resolve(&root.join("file"))
            .unwrap_err()
            .to_string();
        assert!(file.contains("must name a directory"), "{file}");
        let mut wrong_owner = selected.clone();
        wrong_owner.owner = wrong_owner.owner.wrapping_add(1);
        assert!(wrong_owner.verify().is_err());
        // 0775 is what a plain `mkdir` makes under umask 002, 0702 is writable
        // by others only.
        for mode in [0o775, 0o777, 0o702] {
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(mode)).unwrap();
            // A folder accepted earlier has changed since.
            let changed = selected.verify().unwrap_err().to_string();
            assert!(changed.contains("permissions changed"), "{changed}");
            // A folder named just now has not: the caller learns its mode and
            // what to do.
            let refused = JobResultDestination::resolve(&root)
                .unwrap_err()
                .to_string();
            assert!(!refused.contains("changed"), "{refused}");
            for part in [
                root.canonicalize().unwrap().to_str().unwrap(),
                &format!("mode {mode:04o}"),
                "chmod go-w",
            ] {
                assert!(refused.contains(part), "{part}: {refused}");
            }
        }
        // Group and others may read it.
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        JobResultDestination::resolve(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn mapped_result_source_closure_protects_workspace_metadata_and_aliases() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let root = directory.path().canonicalize().unwrap();
        let invocation = root.join("projects/app");
        let workspace = root.join("projects/owner");
        let metadata = workspace.join(".cargo");
        let output = root.join("outputs");
        // The tempdir root is itself resolved as a destination below, so it
        // needs an explicit owner-only mode too (0775 under umask 002,
        // bd-t19ig).
        for path in [&root, &invocation, &workspace, &metadata, &output] {
            std::fs::create_dir_all(path).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let alias = root.join("workspace-alias");
        symlink(&workspace, &alias).unwrap();
        let sources = [invocation.as_path(), workspace.as_path()];

        for path in [&workspace, &metadata, &alias] {
            let destination = JobResultDestination::resolve(path).unwrap();
            // All three pass the old cwd-only check, despite sharing source.
            destination.verify_separate_from(&invocation).unwrap();
            assert!(
                destination.verify_source_roots(sources).is_err(),
                "{} must remain source authority",
                path.display()
            );
        }
        let ancestor = JobResultDestination::resolve(&root).unwrap();
        assert!(ancestor.verify_source_roots(sources).is_err());

        let destination = JobResultDestination::resolve(&output).unwrap();
        destination.verify_source_roots(sources).unwrap();
        let missing_source = output.join("not-created/source");
        assert!(
            destination
                .verify_source_roots([missing_source.as_path()])
                .is_err()
        );
        let separate_missing_source = root.join("not-created/source");
        destination
            .verify_source_roots([separate_missing_source.as_path()])
            .unwrap();
        assert!(std::fs::read_dir(&output).unwrap().next().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn pending_job_delivery_requires_the_original_held_completion() {
        use std::io::ErrorKind;
        use std::os::unix::fs::PermissionsExt;

        let denied = anyhow::Error::from(std::io::Error::from(ErrorKind::PermissionDenied));
        for payload in [0, 17, 102] {
            let (directory, _stage, _output, mut session) = mapped_result_fixture();
            session.starting_execution().unwrap();
            assert!(!session.can_report_pending_job(payload, &denied));
            session.completed(payload).unwrap();
            assert!(!session.can_report_pending_job(payload, &denied));
            session.writer.recovery_ownership = Some(Arc::new(
                recovery_owner::acquire_gate(&session.writer.path).unwrap(),
            ));
            for kind in [
                ErrorKind::PermissionDenied,
                ErrorKind::ReadOnlyFilesystem,
                ErrorKind::StorageFull,
                ErrorKind::QuotaExceeded,
            ] {
                let error = anyhow::Error::from(std::io::Error::from(kind));
                assert!(session.can_report_pending_job(payload, &error));
            }
            assert!(!session.can_report_pending_job(payload + 1, &denied));
            assert!(!session.can_report_pending_job(payload, &anyhow::anyhow!("changed owner")));
            let collision = anyhow::Error::from(std::io::Error::from(ErrorKind::AlreadyExists));
            assert!(!session.can_report_pending_job(payload, &collision));

            // Vary only the live request. The held journal and cached lease
            // still agree, so a failed re-read cannot mask an identity error.
            let original = session.recipe.clone();
            session.recipe.build_id += 1;
            assert!(!session.can_report_pending_job(payload, &denied));
            session.recipe.build_id = original.build_id;
            session.recipe.worker.id = WorkerId::new("other-worker");
            assert!(!session.can_report_pending_job(payload, &denied));
            session.recipe.worker.id = original.worker.id;
            session.recipe.identity.push_str("-other");
            assert!(!session.can_report_pending_job(payload, &denied));
            session.recipe.identity = original.identity;
            assert!(session.can_report_pending_job(payload, &denied));

            let before = session.writer.snapshot();
            let permissions = std::fs::metadata(directory.path()).unwrap().permissions();
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o500))
                .unwrap();
            let control = std::fs::File::create_new(directory.path().join("write-probe"));
            let saved = session.record_job_delivery(payload, true, false);
            std::fs::set_permissions(directory.path(), permissions).unwrap();
            match control {
                Err(error) => {
                    assert_eq!(error.kind(), ErrorKind::PermissionDenied);
                    assert!(session.can_report_pending_job(payload, &saved.unwrap_err()));
                    assert_eq!(session.writer.snapshot(), before);
                    assert!(retained_job_result(&before).is_none());
                    session.record_job_delivery(payload, true, false).unwrap();
                }
                Ok(_) => {
                    // A privileged worker can still save the observation.
                    saved.unwrap();
                }
            }
            assert!(session.writer.pending_delivery(payload));
            assert!(!session.can_report_pending_job(payload, &denied));

            // Start with no delivery record even when the worker can write
            // through mode 0500. Each refusal must stand on its own.
            for recorded_exit in [false, true] {
                let (_directory, _stage, _output, mut session) = mapped_result_fixture();
                session.starting_execution().unwrap();
                session.completed(payload).unwrap();
                let owner = Arc::new(recovery_owner::acquire_gate(&session.writer.path).unwrap());
                session.writer.recovery_ownership = Some(owner.clone());
                assert!(session.can_report_pending_job(payload, &denied));
                if recorded_exit {
                    session
                        .writer
                        .record_exit(EXIT_ARTIFACT_TRANSFER_FAILED)
                        .unwrap();
                    assert_eq!(
                        owner
                            .read_fully_modeled(&session.recipe.wrapper_id)
                            .unwrap(),
                        session.writer.snapshot()
                    );
                } else {
                    let mut changed = session.writer.snapshot();
                    changed.identity.remote_build_id = Some(42);
                    owner
                        .publish(&serde_json::to_vec_pretty(&changed).unwrap())
                        .unwrap();
                }
                assert!(session.writer.pending_delivery(payload));
                assert!(!session.can_report_pending_job(payload, &denied));
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn job_outcomes_keep_the_original_decision_across_publication_and_retirement() {
        for (payload, pending, deliver) in [
            (102, false, true),
            (0, true, false),
            (17, true, false),
            (102, true, false),
            (17, true, true),
            (102, true, true),
        ] {
            let (_source, _stage, output, mut session) = mapped_result_fixture();
            assert!(session.record_job_delivery(payload, true, false).is_err());
            session.starting_execution().unwrap();
            session.completed(payload).unwrap();
            assert!(retained_job_result(&session.writer.snapshot()).is_none());
            if pending {
                session.record_job_delivery(payload, true, false).unwrap();
                session
                    .writer
                    .record_exit(EXIT_ARTIFACT_TRANSFER_FAILED)
                    .unwrap();
                let lease = session.writer.snapshot();
                let observation = retained_job_result(&lease).unwrap();
                assert_eq!(observation["delivery"], "pending");
                assert_eq!(observation["payload_exit_code"], payload);
                assert!(!lease.terminal_acknowledged);
                assert!(session.record_job_delivery(payload, true, false).is_err());
                session = reload_publication(&session);
            }
            if deliver {
                let reports = session.stage(0).join("reports");
                std::fs::create_dir_all(&reports).unwrap();
                std::fs::write(reports.join("sample"), b"job output").unwrap();
                session.publish("result:reports").await.unwrap();
                assert_eq!(
                    std::fs::read(output.path().join("reports/sample")).unwrap(),
                    b"job output"
                );
            }
            let exit = if deliver {
                payload
            } else {
                EXIT_ARTIFACT_TRANSFER_FAILED
            };
            if pending {
                session.returned(exit).unwrap();
            } else {
                session.record_job_delivery(payload, false, true).unwrap();
            }
            session.sources_released().unwrap();
            session.retired().unwrap();
            session.writer.record_exit(exit).unwrap();
            let lease = session.writer.snapshot();
            let observation = retained_job_result(&lease).unwrap();
            assert!(!lease.terminal_acknowledged);
            assert_eq!(observation["payload_exit_code"], payload);
            assert_eq!(observation["initial_exit_code"], 102);
            assert_eq!(
                observation["initial_delivery"],
                if pending { "pending" } else { "delivered" }
            );
            assert_eq!(
                observation["delivery"],
                if deliver {
                    "delivered"
                } else {
                    "collection_error"
                }
            );
            assert!(observation["daemon_exit_code"].is_null());
            session.writer.acknowledge_terminal().unwrap();
            let report = session
                .writer
                .terminal_job_report(
                    &lease.identity.local_wrapper_id,
                    if pending { "recovered" } else { "completed" },
                    Some(exit),
                )
                .unwrap();
            assert_eq!(report["job_result"], observation);
            assert_eq!(report["exit_code"], exit);
            assert_eq!(report["terminal_acknowledged"], true);
        }
    }

    #[cfg(unix)]
    #[test]
    fn job_without_result_directories_keeps_payload_102() {
        let (_source, writer, _worker) = preparation_fixture();
        let mut recipe = load_recipe(&writer).unwrap();
        recipe.prepared = true;
        recipe.kind = Some(CompilationKind::Job);
        let mut session = RecoverySession { writer, recipe };
        session.starting_execution().unwrap();
        session.completed(102).unwrap();
        session.record_job_delivery(102, false, true).unwrap();
        let observation = retained_job_result(&session.writer.snapshot()).unwrap();
        assert_eq!(observation["payload_exit_code"], 102);
        assert_eq!(observation["initial_exit_code"], 102);
        assert_eq!(observation["initial_delivery"], "not_requested");
        assert_eq!(observation["delivery"], "not_requested");
    }

    #[cfg(unix)]
    #[test]
    fn job_observation_rejects_unrelated_or_unsupported_checkpoints() {
        let (_source, _stage, _output, mut session) = mapped_result_fixture();
        session.starting_execution().unwrap();
        session.completed(17).unwrap();
        session.record_job_delivery(17, true, false).unwrap();
        let original = session.writer.snapshot();
        assert!(retained_job_result(&original).is_some());
        for (field, value) in [
            ("wrapper_id", serde_json::json!("another-wrapper")),
            ("worker", serde_json::json!({"id":"another-worker"})),
            ("build_id", serde_json::json!(42)),
            ("identity", serde_json::json!("another-attempt")),
            ("version", serde_json::json!(3)),
            ("kind", serde_json::json!("cargo_build")),
            ("exit_code", serde_json::json!(102)),
            ("execution_started", serde_json::json!(false)),
            ("preparation_cancelled", serde_json::json!(true)),
            ("source_cancellation_settled", serde_json::json!(true)),
            ("daemon_exit_code", serde_json::json!(130)),
            ("daemon_record_absent", serde_json::json!("false")),
            ("source_sync", serde_json::json!({})),
            ("phases", serde_json::json!([])),
            ("returned", serde_json::json!(17)),
            ("initial_job_delivery", serde_json::Value::Null),
        ] {
            let mut changed = original.clone();
            changed.recovery.as_mut().unwrap()[field] = value;
            assert!(retained_job_result(&changed).is_none(), "{field}");
        }
        let mut future = original.clone();
        future.recovery.as_mut().unwrap()["initial_job_delivery"]["version"] = 2.into();
        assert!(retained_job_result(&future).is_none());
        let mut wrong_exit = original.clone();
        wrong_exit.recovery.as_mut().unwrap()["phases"][0]["missing_result"] = serde_json::json!({
            "directory": "reports", "remote_root": "/unused/remote", "command_exit": 102
        });
        assert!(retained_job_result(&wrong_exit).is_none());
        let mut refused = original;
        refused.phase = "disk_admission_refused".into();
        assert!(retained_job_result(&refused).is_none());
    }

    /// bd-lvm60: the owner of a dead job removed its `--result-dest` folder. No
    /// outputs may go anywhere else, but the job must have a way to its end.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_job_whose_result_folder_is_gone_can_end_without_its_outputs() {
        // What stands at the folder's path when the job ends. The last two
        // cannot be resolved as a folder, which kept the job open for good.
        for in_its_place in ["nothing", "a file", "a broken link"] {
            let (_source, _stage, output, mut session) = mapped_result_fixture();
            // Only a stage that this job created is its own to discard.
            session.recipe.identity.push_str("-own");
            session.prepare_staging(0).unwrap();
            session.starting_execution().unwrap();
            let results = output.path().to_owned();
            let moved = results.with_extension("moved-away");
            std::fs::rename(&results, &moved).unwrap();
            // While the command may still run, there is nothing to give up yet.
            let early = format!("{:#}", session.verify_result_destination().unwrap_err());
            assert!(
                early.starts_with("mapped result root disappeared"),
                "{early}"
            );

            session.completed(7).unwrap();
            // The outputs are staged before they are published, so the caller sees
            // the first of these two. Both say what is wrong and what helps.
            let pipeline = TransferPipeline::new(
                session.recipe.project_root.clone(),
                "without-a-result-folder".into(),
                session.recipe.identity.clone(),
                session.recipe.transfer.clone(),
            );
            let wrapper = session.writer.wrapper_id();
            for (replaced, command, problem) in [
                (
                    false,
                    format!("`rch jobs recover {wrapper} --abandon-lost-results`"),
                    "mapped result root disappeared",
                ),
                // Another folder in its place is no proof of a loss, so that
                // command would refuse. The job still needs a way out.
                (
                    true,
                    format!(
                        "`rch jobs recover --without-outputs --without-result-dir reports {wrapper}`"
                    ),
                    "mapped result root identity",
                ),
            ] {
                if replaced {
                    std::fs::create_dir(&results).unwrap();
                }
                let staged = session.staging_pipeline("result:reports", &pipeline);
                let published = session.publish("result:reports").await;
                assert_eq!(command, format!("`{}`", session.without_outputs_command()));
                for refused in [staged.map(drop), published] {
                    let refused = format!("{:#}", refused.unwrap_err());
                    assert!(refused.contains(&command), "{refused}");
                    assert!(refused.contains(problem), "{refused}");
                }
            }

            give_up_outputs(&session.writer, &["reports".into()])
                .await
                .unwrap();
            let mut session = reload_publication(&session);
            assert!(session.recipe.outputs_given_up);
            // An ordinary recovery, also the daemon's own, now finishes the job. It
            // must not stop to ask again because the folder is provably gone.
            std::fs::rename(&results, results.with_extension("replacement")).unwrap();
            assert_eq!(session.recipe.lost_result_destination(), None);
            let nowhere = results.with_extension("nowhere");
            match in_its_place {
                "a file" => std::fs::write(&results, b"not a folder").unwrap(),
                "a broken link" => std::os::unix::fs::symlink(&nowhere, &results).unwrap(),
                _ => {}
            }
            let exit = session.recipe.exit_without_outputs(7);
            assert_eq!(exit, EXIT_ARTIFACT_TRANSFER_FAILED);
            session.returned(exit).unwrap();
            // The worker's part ran in `a_job_ended_without_outputs_leaves_…`.
            session.sources_released().unwrap();
            session
                .retired()
                .unwrap_or_else(|error| panic!("{in_its_place}: {error:#}"));
            assert!(session.recipe.staging_released, "{in_its_place}");
            assert!(!session.stage(0).exists(), "{in_its_place}");
            // Nothing may be changed in the old place, or appear there.
            match in_its_place {
                "a file" => assert_eq!(std::fs::read(&results).unwrap(), b"not a folder"),
                "a broken link" => assert_eq!(std::fs::read_link(&results).unwrap(), nowhere),
                _ => assert!(results.symlink_metadata().is_err()),
            }
            assert!(!nowhere.exists());
            assert_eq!(std::fs::read_dir(&moved).unwrap().count(), 0);
        }
    }

    #[tokio::test]
    async fn mapped_results_publish_failed_job_outputs_and_reopen_without_touching_checkout() {
        let (_source, _stage, output, mut session) = mapped_result_fixture();
        let checkout = session.recipe.project_root.clone();
        std::fs::write(checkout.join("source.rs"), b"caller source").unwrap();
        session.verify_publication_suitability().await.unwrap();
        session.starting_execution().unwrap();
        session.completed(7).unwrap();
        let stage = session.stage(0);
        std::fs::create_dir_all(stage.join("reports/nested")).unwrap();
        std::fs::write(
            stage.join("reports/nested/failure.json"),
            b"failed workload report",
        )
        .unwrap();
        let original_mapping = session.recipe.result_destination.clone();
        let mut reopened = reload_publication(&session);
        assert_eq!(reopened.recipe.result_destination, original_mapping);
        assert_eq!(reopened.recipe.phases[0].remote, "/unused/remote");
        assert_eq!(
            reopened.recipe.phases[0].local,
            output.path().canonicalize().unwrap()
        );
        reopened.publish("result:reports").await.unwrap();
        reopened.returned(7).unwrap();
        assert_eq!(
            std::fs::read(output.path().join("reports/nested/failure.json")).unwrap(),
            b"failed workload report"
        );
        assert!(!checkout.join("reports").exists());
        assert_eq!(
            std::fs::read(checkout.join("source.rs")).unwrap(),
            b"caller source"
        );
        assert_eq!(reload_publication(&reopened).recipe.returned, Some(7));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mapped_results_refuse_descendant_symlinks_and_out_of_contract_staging() {
        for escaped_stage in [false, true] {
            let (_source, _stage, output, mut session) = mapped_result_fixture();
            let elsewhere = tempfile::Builder::new()
                .disable_cleanup(true)
                .tempdir()
                .unwrap();
            let stage = session.stage(0);
            std::fs::create_dir(stage.join("reports")).unwrap();
            std::fs::write(stage.join("reports/result.json"), b"report").unwrap();
            if escaped_stage {
                std::fs::write(stage.join("not-declared.txt"), b"unowned").unwrap();
            } else {
                std::os::unix::fs::symlink(elsewhere.path(), output.path().join("reports"))
                    .unwrap();
            }
            let journal = std::fs::read(&session.writer.path).unwrap();
            assert!(session.publish("result:reports").await.is_err());
            assert_eq!(std::fs::read(&session.writer.path).unwrap(), journal);
            assert!(!elsewhere.path().join("result.json").exists());
            assert!(!output.path().join("not-declared.txt").exists());
            assert_eq!(
                std::fs::read(stage.join("reports/result.json")).unwrap(),
                b"report"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn mapped_result_loss_requires_the_original_parent_or_matching_remount_evidence() {
        use std::os::unix::fs::PermissionsExt;

        let (_source, _stage, output, mut session) = mapped_result_fixture();
        session.starting_execution().unwrap();
        let root = output.path().canonicalize().unwrap();
        let mut destination = session.recipe.result_destination.clone().unwrap();
        assert_eq!(destination.loss(), None);
        // Model the recorded device changing independently of the inode.
        destination.device ^= 1;
        assert_eq!(destination.loss(), Some(LostDestination::DeviceChanged));
        assert!(destination.verify().is_err());
        destination.inode ^= 1;
        assert_eq!(destination.loss(), None);
        destination.inode ^= 1;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(destination.loss(), None);
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

        let retained = root.with_extension("retained");
        std::fs::rename(&root, &retained).unwrap();
        assert_eq!(destination.loss(), None, "absent on a different device");
        let loss = session.recipe.lost_result_destination().unwrap();
        assert_eq!(loss, LostDestination::Missing);
        assert!(session.abandon_lost_results(loss).is_err(), "no completion");
        session.completed(0).unwrap();
        let before = std::fs::read(&session.writer.path).unwrap();
        destination.device ^= 1;
        destination.root = root.join("missing-leaf");
        assert_eq!(destination.loss(), None, "parent missing too");
        std::os::unix::fs::symlink(&retained, &root).unwrap();
        assert_eq!(destination.loss(), None, "parent replaced by symlink");
        assert_eq!(session.recipe.lost_result_destination(), None);
        std::fs::rename(&root, root.with_extension("alias")).unwrap();
        std::fs::rename(&retained, &root).unwrap();
        assert!(session.abandon_lost_results(loss).is_err());
        assert_eq!(std::fs::read(&session.writer.path).unwrap(), before);
        session.verify_result_destination().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mapped_result_abandonment_seals_failure_and_preserves_partial_publication() {
        for payload in [0, 17, 102] {
            let (_source, _stage, output, mut session) = mapped_result_fixture();
            session.starting_execution().unwrap();
            session.completed(payload).unwrap();
            session.record_job_delivery(payload, true, false).unwrap();
            let staged = session.stage(0).join("reports");
            std::fs::create_dir(&staged).unwrap();
            std::fs::write(staged.join("result"), b"retained").unwrap();
            let root = output.path().canonicalize().unwrap();
            let retained = root.with_extension("retained");
            let (from, to) = (root.clone(), retained.clone());
            session
                .publish_with_observer("result:reports", move |point, _| {
                    if point == PublicationPoint::PendingDurable {
                        std::fs::rename(&from, &to)?;
                    }
                    Ok(())
                })
                .await
                .unwrap_err();
            let mut session = reload_publication(&session);
            assert!(session.recipe.phases[0].pending.is_some());
            session
                .abandon_lost_results(LostDestination::Missing)
                .unwrap();
            let mut session = reload_publication(&session);
            assert_eq!(session.recipe.returned, Some(EXIT_ARTIFACT_TRANSFER_FAILED));
            assert_eq!(session.recipe.exit_code, Some(payload));
            assert!(session.recipe.retain_staging_evidence());
            assert!(
                session
                    .abandon_lost_results(LostDestination::Missing)
                    .is_err()
            );
            assert!(session.retired().is_err(), "unreleased source");
            assert!(abandoned_result_destination(&session.writer.snapshot()).is_none());
            // Exercise the journal boundary after a source release acknowledgement.
            session.sources_released().unwrap();
            session.retired().unwrap();
            session
                .writer
                .record_exit(EXIT_ARTIFACT_TRANSFER_FAILED)
                .unwrap();
            session.writer.acknowledge_terminal().unwrap();
            let report = session
                .writer
                .terminal_job_report(
                    &session.writer.wrapper_id(),
                    "recovered",
                    Some(EXIT_ARTIFACT_TRANSFER_FAILED),
                )
                .unwrap();
            assert_eq!(report["abandoned_result_destination"], "missing");
            assert_eq!(report["job_result"]["payload_exit_code"], payload);
            assert_eq!(report["job_result"]["delivery"], "collection_error");
            assert!(!root.exists());
            assert!(!retained.join("reports/result").exists());
            assert_eq!(std::fs::read(staged.join("result")).unwrap(), b"retained");
            let mut foreign = session.writer.snapshot();
            foreign.identity.remote_build_id = Some(42);
            assert!(abandoned_result_destination(&foreign).is_none());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mapped_result_root_replacement_refuses_execution_and_publication_but_keeps_recovery() {
        let (_source, _stage, output, mut session) = mapped_result_fixture();
        let original = output.path().to_owned();
        let retained = original.with_extension("original");
        std::fs::rename(&original, &retained).unwrap();
        std::fs::create_dir(&original).unwrap();
        // Same safe mode as the original, so only its identity differs under
        // any umask (bd-t19ig).
        std::fs::set_permissions(
            &original,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        let before = std::fs::read(&session.writer.path).unwrap();
        assert!(session.starting_execution().is_err());
        assert!(session.verify_publication_suitability().await.is_err());
        // Loading remains possible so the caller can cancel an unexecuted job.
        let mut reopened = reload_publication(&session);
        assert!(reopened.publish("result:reports").await.is_err());
        assert_eq!(std::fs::read(&session.writer.path).unwrap(), before);
        assert!(!reopened.recipe.execution_started);
        assert_eq!(std::fs::read_dir(&original).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mapped_result_pending_rename_cannot_follow_retargeted_root_and_resumes_original() {
        let (_source, _stage, output, mut session) = mapped_result_fixture();
        let root = output.path().to_owned();
        let retained = root.with_extension("retained");
        let redirected = root.with_extension("redirected");
        std::fs::create_dir(&redirected).unwrap();
        let stage = session.stage(0);
        std::fs::create_dir(stage.join("reports")).unwrap();
        std::fs::write(stage.join("reports/result.json"), b"exact retained output").unwrap();
        let (replace_root, retain_root, redirect_root) =
            (root.clone(), retained.clone(), redirected.clone());
        let error = session
            .publish_with_observer("result:reports", move |point, _| {
                if point == PublicationPoint::PendingDurable {
                    std::fs::rename(&replace_root, &retain_root)?;
                    std::os::unix::fs::symlink(&redirect_root, &replace_root)?;
                }
                Ok(())
            })
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("mapped result root"),
            "{error:#}"
        );
        assert!(!redirected.join("reports/result.json").exists());
        assert!(!retained.join("reports/result.json").exists());
        assert!(session.recipe.phases[0].pending.is_some());
        std::fs::rename(&root, root.with_extension("rejected-alias")).unwrap();
        std::fs::rename(&retained, &root).unwrap();
        let mut reopened = reload_publication(&session);
        reopened.publish("result:reports").await.unwrap();
        assert_eq!(
            std::fs::read(root.join("reports/result.json")).unwrap(),
            b"exact retained output"
        );
        assert!(reopened.recipe.phases[0].pending.is_none());
        assert!(reopened.recipe.phases[0].complete);
    }

    #[test]
    fn mapped_result_contract_refuses_overlapping_dirs_and_rewritten_destination() {
        let (_source, _stage, output, session) = mapped_result_fixture();
        let mut recipe = session.recipe.clone();
        let mut nested = recipe.phases[0].clone();
        nested.name = "result:reports/nested".into();
        nested.result_dir = Some("reports/nested".into());
        recipe.phases.push(nested);
        assert!(recipe.validate_result_destination_contract().is_err());
        let mut recipe = session.recipe.clone();
        recipe.phases[0].local = recipe.project_root.clone();
        assert!(recipe.validate_result_destination_contract().is_err());
        let mut recipe = session.recipe.clone();
        recipe.phases[0].pending = Some(("outside/file".into(), "digest".into()));
        assert!(recipe.validate_result_destination_contract().is_err());
        let mapping = session.recipe.result_destination.as_ref().unwrap();
        assert!(mapping.verify_separate_from(output.path()).is_err());
        assert!(
            mapping
                .verify_separate_from(&output.path().join("nested"))
                .is_err()
        );
        assert!(
            mapping
                .verify_separate_from(output.path().parent().unwrap())
                .is_err()
        );
        mapping
            .verify_separate_from(&session.recipe.project_root)
            .unwrap();
    }

    fn captured_publication_fixture(
        kind: CompilationKind,
        command: &str,
        remote_root: &Path,
        custom_target: bool,
    ) -> (tempfile::TempDir, tempfile::TempDir, RecoverySession) {
        let (directory, stage_owner, mut session) = publication_fixture();
        let kind = Some(kind);
        session.recipe.kind = artifact_delivery_kind(kind, Some(command));
        session.recipe.prepared = true;
        session.recipe.execution_started = true;
        session.recipe.exit_code = Some(0);
        session.recipe.cargo_output_capture = CargoOutputCapture::for_command(kind, command);
        assert!(session.recipe.cargo_output_capture.is_some());
        let phase = &mut session.recipe.phases[0];
        phase.name = if custom_target { "target" } else { "project" }.into();
        phase.remote = remote_root.to_str().unwrap().to_owned();
        phase.custom_target = custom_target;
        phase.output_gate = true;
        phase.patterns = if custom_target {
            get_custom_target_artifact_patterns(kind, Some(command))
        } else {
            get_project_artifact_patterns(kind, Some(command), false)
        };
        session.persist().unwrap();
        (directory, stage_owner, session)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn default_cargo_delivery_requires_every_output_before_publication_and_recovery() {
        // Durable source identities are lowercase hex and '-' only
        // (validate_source_identity); a unique one keeps this stage private.
        let identity = uuid::Uuid::new_v4().simple().to_string();
        let (directory, writer, worker) = preparation_fixture_with_identity(&identity);
        let remote = tempfile::tempdir().unwrap();
        let partial = tempfile::tempdir().unwrap();
        let local = directory.path().join("target");
        let outputs = [
            ("debug/app", &b"worker executable"[..]),
            ("debug/app.pdb", &b"worker debug symbols"[..]),
            ("debug/libmodel.rlib", &b"worker library"[..]),
        ];
        for (name, bytes) in outputs {
            let path = remote.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
            let old = local.join(name);
            std::fs::create_dir_all(old.parent().unwrap()).unwrap();
            std::fs::write(old, b"stale local output").unwrap();
        }
        std::fs::create_dir_all(partial.path().join("debug")).unwrap();
        std::fs::write(partial.path().join("debug/app"), b"worker executable").unwrap();
        let transfer = TransferConfig::default();
        assert!(transfer.cargo_retrieval_exclude_dirs.is_empty());
        let pipeline = TransferPipeline::new(
            directory.path().to_owned(),
            "default-cargo".into(),
            identity.clone(),
            transfer.clone(),
        )
        .with_remote_path_override("/data/projects/source-recovery")
        .with_remote_cargo_target_dir_override(remote.path().to_str().unwrap());
        let command = "cargo build --workspace";
        let mut session = RecoverySession::prepare(
            &writer,
            &worker,
            &pipeline,
            vec!["/data/projects/source-recovery".into()],
            None,
            None,
            None,
            transfer,
            directory.path().to_owned(),
            Some(&local),
            Some(CompilationKind::CargoBuild),
            command,
            &[],
            identity,
        )
        .unwrap();
        assert_eq!(session.recipe.phases.len(), 1);
        assert!(
            session
                .cargo_output_capture()
                .unwrap()
                .automatic_complete_outputs()
        );
        session.starting_execution().unwrap();
        session.completed(0).unwrap();
        let mut session = reload_publication(&session);
        assert!(session.needs_cargo_artifact_evidence());
        let artifact = |kind: &str, name: &str, paths: &[&str], executable: Option<&str>| {
            serde_json::json!({
                "reason": "compiler-artifact",
                "target": {"kind": [kind], "name": name},
                "filenames": paths.iter().map(|path| remote.path().join(path)).collect::<Vec<_>>(),
                "executable": executable.map(|path| remote.path().join(path)),
                "fresh": true,
            })
        };
        let stdout = format!(
            "{}\n{}\n{{\"reason\":\"build-finished\",\"success\":true}}\n",
            artifact(
                "bin",
                "app",
                &["debug/app", "debug/app.pdb"],
                Some("debug/app")
            ),
            artifact("lib", "model", &["debug/libmodel.rlib"], None),
        )
        .into_bytes();
        session
            .install_complete_cargo_evidence(&crate::transfer::CargoArtifactEvidence {
                stdout: stdout.clone(),
                remote_root: remote.path().to_owned(),
                remote_project_root: None,
            })
            .unwrap();
        let patterns = session.cargo_artifact_patterns("target").unwrap();
        assert_eq!(
            patterns,
            get_custom_target_artifact_patterns(Some(CompilationKind::CargoBuild), Some(command)),
            "complete proof must not replace the original output selection"
        );
        assert_eq!(
            session.recipe.phases[0]
                .cargo_outputs
                .as_ref()
                .unwrap()
                .required_files,
            outputs
                .iter()
                .map(|(name, _)| PathBuf::from(*name))
                .collect::<std::collections::BTreeSet<_>>()
        );
        // Current configuration cannot revise the original receipt's selection.
        session
            .apply_retrieval_config(&TransferConfig {
                cargo_retrieval_exclude_dirs: vec!["debug".into()],
                ..TransferConfig::default()
            })
            .unwrap();
        let mut session = reload_publication(&session);
        assert!(
            session
                .recipe
                .transfer
                .cargo_retrieval_exclude_dirs
                .is_empty()
        );
        assert_eq!(
            session
                .retained_cargo_artifact_evidence()
                .unwrap()
                .unwrap()
                .stdout,
            stdout
        );
        assert!(!session.needs_cargo_artifact_evidence());

        for complete in [false, true] {
            let staged = session.staging_pipeline("target", &pipeline).unwrap();
            let mut retrieve = staged.local_artifact_retrieval_for_test(
                &worker,
                if complete {
                    remote.path()
                } else {
                    partial.path()
                },
                &patterns,
            );
            let output = retrieve.output().await.unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(session.stage(0).join("debug/app").is_file());
            if !complete {
                // A successful nonempty transfer and stale destination files
                // cannot stand in for the missing library and debug sidecar.
                let before = std::fs::read(&session.writer.path).unwrap();
                assert!(session.publish("target").await.is_err());
                assert_eq!(std::fs::read(&session.writer.path).unwrap(), before);
                assert!(session.recipe.phases[0].published.is_empty());
                assert!(!session.recipe.phases[0].complete);
                assert!(session.recipe.returned.is_none());
                for (name, _) in outputs {
                    assert_eq!(
                        std::fs::read(local.join(name)).unwrap(),
                        b"stale local output"
                    );
                }
                session = reload_publication(&session);
                assert_eq!(
                    session
                        .retained_cargo_artifact_evidence()
                        .unwrap()
                        .unwrap()
                        .stdout,
                    stdout
                );
            } else {
                session.publish("target").await.unwrap();
                session.returned(0).unwrap();
                let recovered = reload_publication(&session);
                assert!(recovered.recipe.phases[0].complete);
                assert_eq!(recovered.recipe.returned, Some(0));
                assert_eq!(recovered.recipe.exit_code, Some(0));
                assert_eq!(recovered.recipe.phases[0].published.len(), outputs.len());
                assert_eq!(
                    recovered
                        .retained_cargo_artifact_evidence()
                        .unwrap()
                        .unwrap()
                        .stdout,
                    stdout
                );
                for (name, bytes) in outputs {
                    assert_eq!(std::fs::read(local.join(name)).unwrap(), bytes);
                }
                assert!(!recovered.writer.snapshot().terminal_acknowledged);
                assert!(!recovered.recipe.sources_released);
            }
        }
    }

    #[test]
    fn default_cargo_no_run_preparation_freezes_build_delivery_and_original_patterns() {
        for (kind, command) in [
            (CompilationKind::CargoTest, "cargo test --no-run"),
            (CompilationKind::CargoBench, "cargo bench --no-run"),
        ] {
            let (directory, writer, worker) = preparation_fixture();
            let pipeline = TransferPipeline::new(
                directory.path().to_owned(),
                "default-cargo-no-run".into(),
                "abc123".into(),
                TransferConfig::default(),
            )
            .with_remote_path_override("/data/projects/source-recovery")
            .with_remote_cargo_target_dir_override("/worker/target");
            let mut session = RecoverySession::prepare(
                &writer,
                &worker,
                &pipeline,
                vec!["/data/projects/source-recovery".into()],
                None,
                None,
                None,
                TransferConfig::default(),
                directory.path().to_owned(),
                Some(&directory.path().join("target")),
                Some(kind),
                command,
                &[],
                "abc123".into(),
            )
            .unwrap();
            let restored = reload_publication(&session);
            let expected = get_custom_target_artifact_patterns(Some(kind), Some(command));
            for recipe in [&session.recipe, &restored.recipe] {
                assert_eq!(recipe.kind, Some(CompilationKind::CargoBuild), "{command}");
                assert!(
                    recipe
                        .cargo_output_capture
                        .as_ref()
                        .unwrap()
                        .automatic_complete_outputs(),
                    "{command}"
                );
                assert!(recipe.transfer.cargo_retrieval_exclude_dirs.is_empty());
                let target = recipe
                    .phases
                    .iter()
                    .find(|phase| phase.custom_target)
                    .unwrap();
                assert!(target.output_gate);
                assert_eq!(target.patterns, expected, "{command}");
                recipe.validate_cargo_retrieval_policy().unwrap();
            }

            // A no-dependency package can return only its new-layout executable.
            // The same command's receipt must survive detachment and must never
            // credit a sibling output from a previous build.
            let unit = "debug/build/probe/0123456789abcdef/out/probe-0123456789abcdef";
            let target_kind = if kind == CompilationKind::CargoTest {
                "test"
            } else {
                "bench"
            };
            let absolute = format!("/worker/target/{unit}");
            let record = serde_json::json!({
                "reason": "compiler-artifact",
                "target": {"kind": [target_kind], "name": "probe"},
                "filenames": [&absolute],
                "executable": &absolute,
                "fresh": false,
            });
            let receipt = format!("{record}\n{{\"reason\":\"build-finished\",\"success\":true}}\n");
            session.starting_execution().unwrap();
            session.completed(0).unwrap();
            session
                .install_complete_cargo_evidence(&crate::transfer::CargoArtifactEvidence {
                    stdout: receipt.into_bytes(),
                    remote_root: PathBuf::from("/worker/target"),
                    remote_project_root: None,
                })
                .unwrap();
            let restored = reload_publication(&session);
            for collector in [&session, &restored] {
                let contract = collector.cargo_output_contract(true);
                for (path, empty) in [
                    (unit, false),
                    (
                        "debug/build/probe/0123456789abcdef/out/stale-1111111111111111",
                        true,
                    ),
                    ("CACHEDIR.TAG", true),
                ] {
                    assert_eq!(
                        verified_zero_outputs_after_cargo_receipt(
                            &[path.to_owned()],
                            Some(1),
                            collector.recipe.kind,
                            true,
                            None,
                            contract,
                        ),
                        empty,
                        "{command}: {path}"
                    );
                }
                assert!(collector.cargo_output_contract(false).is_none());
            }
        }
    }

    /// bd-3i4z8: after a library-only build with Cargo 1.102 the transfer can
    /// match only target metadata. The receipt decides whether that is the
    /// whole result, for the live collector and for a detached one.
    #[test]
    fn a_library_only_receipt_settles_the_zero_output_question_after_detachment() {
        let command = "cargo build -p core";
        let (directory, writer, worker) = preparation_fixture();
        let pipeline = TransferPipeline::new(
            directory.path().to_owned(),
            "library-only-build".into(),
            "abc123".into(),
            TransferConfig::default(),
        )
        .with_remote_path_override("/data/projects/source-recovery")
        .with_remote_cargo_target_dir_override("/worker/target");
        let mut session = RecoverySession::prepare(
            &writer,
            &worker,
            &pipeline,
            vec!["/data/projects/source-recovery".into()],
            None,
            None,
            None,
            TransferConfig::default(),
            directory.path().to_owned(),
            Some(&directory.path().join("target")),
            Some(CompilationKind::CargoBuild),
            command,
            &[],
            "abc123".into(),
        )
        .unwrap();
        let metadata_only = |contract: Option<&CargoOutputContract>| {
            verified_zero_outputs_after_cargo_receipt(
                &[".rustc_info.json".into(), "CACHEDIR.TAG".into()],
                Some(2),
                Some(CompilationKind::CargoBuild),
                true,
                None,
                contract,
            )
        };
        assert!(metadata_only(None));
        assert!(metadata_only(Some(&CargoOutputContract::default())));

        let record = serde_json::json!({
            "reason": "compiler-artifact",
            "target": {"kind": ["lib"], "name": "core"},
            "filenames": [
                "/worker/target/debug/build/core/af8f42529ad65965/out/libcore-af8f42529ad65965.rlib",
            ],
            "executable": null,
            "fresh": false,
        });
        session.starting_execution().unwrap();
        session.completed(0).unwrap();
        session
            .install_complete_cargo_evidence(&crate::transfer::CargoArtifactEvidence {
                stdout: format!("{record}\n{{\"reason\":\"build-finished\",\"success\":true}}\n")
                    .into_bytes(),
                remote_root: PathBuf::from("/worker/target"),
                remote_project_root: None,
            })
            .unwrap();
        let restored = reload_publication(&session);
        for collector in [&session, &restored] {
            let contract = collector.cargo_output_contract(true);
            assert!(contract.is_some_and(CargoOutputContract::is_proven));
            assert!(!metadata_only(contract));
            collector.recipe.validate_cargo_retrieval_policy().unwrap();
        }
    }

    #[test]
    fn windows_cargo_preparation_preserves_existing_capture_and_refuses_exclusions() {
        for (kind, command) in [
            (CompilationKind::CargoBuild, "cargo build"),
            (CompilationKind::CargoBuild, "cargo build --workspace"),
            (CompilationKind::CargoTest, "cargo test --no-run"),
            (CompilationKind::CargoBench, "cargo bench --no-run"),
            (CompilationKind::CargoBuild, "cargo build --bin app"),
            (
                CompilationKind::CargoBuild,
                "cargo build --bin app --message-format=json",
            ),
            (
                CompilationKind::CargoBuild,
                "cargo build --message-format=json",
            ),
        ] {
            for with_exclusions in [false, true] {
                let (directory, writer, mut worker) = admitted_preparation_fixture();
                worker.tags.push("os:windows".into());
                assert!(WorkerPlatform::from_worker(&worker).is_windows());
                let mut transfer = TransferConfig::default();
                if with_exclusions {
                    transfer.cargo_retrieval_exclude_dirs = vec!["incremental".into()];
                }
                RecoverySession::begin(
                    &writer,
                    &worker,
                    vec!["/data/projects/source-recovery".into()],
                    None,
                    None,
                    None,
                    transfer.clone(),
                    directory.path().to_owned(),
                    "abc123".into(),
                )
                .unwrap();
                let source_intent = writer.snapshot().recovery;
                let pipeline = TransferPipeline::new(
                    directory.path().to_owned(),
                    "windows-cargo-capture".into(),
                    "abc123".into(),
                    transfer.clone(),
                )
                .with_remote_path_override("/data/projects/source-recovery")
                .with_remote_cargo_target_dir_override("/worker/target");
                let result = RecoverySession::prepare(
                    &writer,
                    &worker,
                    &pipeline,
                    vec!["/data/projects/source-recovery".into()],
                    None,
                    None,
                    None,
                    transfer,
                    directory.path().to_owned(),
                    Some(&directory.path().join("target")),
                    Some(kind),
                    command,
                    &[],
                    "abc123".into(),
                );
                if with_exclusions {
                    assert!(result.is_err(), "{command}");
                    assert_eq!(writer.snapshot().recovery, source_intent, "{command}");
                    continue;
                }
                let session = result.unwrap();
                let restored = reload_publication(&session);
                let expected_capture = CargoOutputCapture::for_command(Some(kind), command);
                let expected_patterns =
                    get_custom_target_artifact_patterns(Some(kind), Some(command));
                for recipe in [&session.recipe, &restored.recipe] {
                    assert_eq!(recipe.cargo_output_capture, expected_capture, "{command}");
                    assert!(
                        recipe
                            .cargo_output_capture
                            .as_ref()
                            .is_none_or(|capture| !capture.automatic_complete_outputs()),
                        "{command}"
                    );
                    let target = recipe
                        .phases
                        .iter()
                        .find(|phase| phase.custom_target)
                        .unwrap();
                    assert_eq!(target.patterns, expected_patterns, "{command}");
                    recipe.validate_cargo_retrieval_policy().unwrap();
                }
            }
        }
    }

    #[test]
    fn default_cargo_failed_build_preserves_exit_without_claiming_output_delivery() {
        for exit in [101, 137] {
            let (directory, writer, worker) = preparation_fixture();
            let pipeline = TransferPipeline::new(
                directory.path().to_owned(),
                "failed-default-cargo".into(),
                "abc123".into(),
                TransferConfig::default(),
            )
            .with_remote_path_override("/data/projects/source-recovery")
            .with_remote_cargo_target_dir_override("/worker/target");
            let mut session = RecoverySession::prepare(
                &writer,
                &worker,
                &pipeline,
                vec!["/data/projects/source-recovery".into()],
                None,
                None,
                None,
                TransferConfig::default(),
                directory.path().to_owned(),
                Some(&directory.path().join("target")),
                Some(CompilationKind::CargoBuild),
                "cargo build --workspace",
                &[],
                "abc123".into(),
            )
            .unwrap();
            assert!(
                session
                    .cargo_output_capture()
                    .unwrap()
                    .automatic_complete_outputs()
            );
            session.starting_execution().unwrap();
            session.completed(exit).unwrap();
            session.returned(exit).unwrap();
            let restored = reload_publication(&session);
            assert_eq!(restored.recipe.exit_code, Some(exit));
            assert_eq!(restored.recipe.returned, Some(exit));
            assert!(restored.recipe.cargo_stdout.is_none());
            assert!(restored.recipe.phases[0].cargo_outputs.is_none());
            assert!(!restored.recipe.phases[0].complete);
            assert!(restored.recipe.phases[0].published.is_empty());
        }
    }

    #[test]
    fn default_cargo_recovery_rejects_lost_capture_provenance_or_selection() {
        let (_directory, _stage_owner, mut session) = captured_publication_fixture(
            CompilationKind::CargoBuild,
            "cargo build --bin app",
            Path::new("/worker/cargo-output"),
            true,
        );
        let command = "cargo build --workspace";
        let baseline =
            get_custom_target_artifact_patterns(Some(CompilationKind::CargoBuild), Some(command));
        session.recipe.cargo_output_capture = CargoOutputCapture::for_retrieval_policy(
            Some(CompilationKind::CargoBuild),
            command,
            &baseline,
            &[],
        )
        .unwrap();
        session.recipe.phases[0].patterns = baseline;
        session.persist().unwrap();
        let original = reload_publication(&session).recipe;
        original.validate_cargo_retrieval_policy().unwrap();
        for patch in [
            serde_json::json!({"automatic_complete_outputs": false}),
            serde_json::json!({"instrumented": false}),
            serde_json::json!({"retrieval_baseline": null}),
            serde_json::json!({"retrieval_baseline": []}),
        ] {
            let mut rejected = original.clone();
            let mut capture = serde_json::to_value(&rejected.cargo_output_capture).unwrap();
            capture
                .as_object_mut()
                .unwrap()
                .extend(patch.as_object().unwrap().clone());
            rejected.cargo_output_capture = Some(serde_json::from_value(capture).unwrap());
            assert!(
                rejected.validate_cargo_retrieval_policy().is_err(),
                "{patch}"
            );
        }
        let mut changed_policy = original.clone();
        changed_policy.transfer.cargo_retrieval_exclude_dirs = vec!["debug".into()];
        assert!(changed_policy.validate_cargo_retrieval_policy().is_err());
        let mut changed_phase = original.clone();
        changed_phase.phases[0].patterns = vec!["debug/app".into()];
        assert!(changed_phase.validate_cargo_retrieval_policy().is_err());

        // Old exclusion receipts must not acquire automatic authority merely
        // because their configured exclusions disappeared from a journal.
        let mut lost_exclusions = original.clone();
        lost_exclusions.cargo_output_capture = CargoOutputCapture::for_retrieval_policy(
            Some(CompilationKind::CargoBuild),
            command,
            &lost_exclusions.phases[0].patterns,
            &["debug/.wrapper-shims".into()],
        )
        .unwrap();
        assert!(
            lost_exclusions
                .transfer
                .cargo_retrieval_exclude_dirs
                .is_empty()
        );
        assert!(lost_exclusions.validate_cargo_retrieval_policy().is_err());
        original.validate_cargo_retrieval_policy().unwrap();
    }

    #[tokio::test]
    async fn cargo_retrieval_policy_survives_recovery_and_real_rsync_publication() {
        let remote = tempfile::tempdir().unwrap();
        let partial = tempfile::tempdir().unwrap();
        for (name, bytes) in [
            ("debug/app", &b"worker executable"[..]),
            ("debug/deps/libmodel.rlib", &b"worker library"[..]),
            (
                "debug/.wrapper-shims/helper.bin",
                &b"worker private cache"[..],
            ),
            (
                "debug/.wrapper-shims-other/keep",
                &b"unexcluded sibling"[..],
            ),
        ] {
            let path = remote.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        std::fs::create_dir_all(partial.path().join("debug")).unwrap();
        std::fs::write(partial.path().join("debug/app"), b"worker executable").unwrap();
        let (_directory, _stage_owner, mut session) = captured_publication_fixture(
            CompilationKind::CargoBuild,
            "cargo build --bin app",
            remote.path(),
            true,
        );
        let baseline = get_custom_target_artifact_patterns(
            Some(CompilationKind::CargoBuild),
            Some("cargo build"),
        );
        session.recipe.transfer.cargo_retrieval_exclude_dirs = vec!["debug/.wrapper-shims".into()];
        session.recipe.cargo_output_capture = CargoOutputCapture::for_retrieval_policy(
            Some(CompilationKind::CargoBuild),
            "cargo build",
            &baseline,
            &session.recipe.transfer.cargo_retrieval_exclude_dirs,
        )
        .unwrap();
        session.recipe.phases[0].patterns =
            cargo_retrieval_patterns(&baseline, &session.recipe.transfer, None).unwrap();
        session.persist().unwrap();
        let record = |kind: &str, name: &str, relative: &str, executable: bool| {
            let output = remote.path().join(relative);
            serde_json::json!({"reason":"compiler-artifact", "target":{"kind":[kind],"name":name}, "filenames":[output], "executable":executable.then_some(&output), "fresh":true})
        };
        let unsafe_stdout = format!(
            "{}\n{{\"reason\":\"build-finished\",\"success\":true}}\n",
            record("bin", "helper", "debug/.wrapper-shims/helper.bin", true)
        );
        assert!(
            session
                .install_cargo_artifact_evidence(unsafe_stdout.as_bytes(), remote.path())
                .is_err()
        );
        assert!(session.recipe.phases[0].cargo_outputs.is_none());
        assert!(session.recipe.phases[0].published.is_empty());
        let stdout = format!(
            "{}\n{}\n{{\"reason\":\"build-finished\",\"success\":true}}\n",
            record("bin", "app", "debug/app", true),
            record("lib", "model", "debug/deps/libmodel.rlib", false)
        );
        session
            .install_complete_cargo_evidence(&crate::transfer::CargoArtifactEvidence {
                stdout: stdout.into_bytes(),
                remote_root: remote.path().to_owned(),
                remote_project_root: None,
            })
            .unwrap();
        let patterns = session.cargo_artifact_patterns("target").unwrap();
        assert_eq!(
            patterns.len(),
            baseline.len() + 1,
            "full builds reuse the existing includes without one rsync rule per output"
        );
        session
            .apply_retrieval_config(&TransferConfig {
                cargo_retrieval_exclude_dirs: vec!["debug/deps".into()],
                ..TransferConfig::default()
            })
            .unwrap();
        let mut session = reload_publication(&session);
        assert_eq!(
            session.recipe.transfer.cargo_retrieval_exclude_dirs,
            ["debug/.wrapper-shims"]
        );
        assert_eq!(session.cargo_artifact_patterns("target").unwrap(), patterns);
        let mut corrupt = session.recipe.clone();
        corrupt.phases[0]
            .patterns
            .retain(|pattern| pattern != "- /debug/.wrapper-shims/");
        assert!(corrupt.validate_cargo_retrieval_policy().is_err());
        let local = session.recipe.phases[0].local.clone();
        std::fs::create_dir_all(local.join("debug")).unwrap();
        std::fs::write(local.join("debug/app"), b"old local executable").unwrap();
        let pipeline = TransferPipeline::new(
            local.clone(),
            "fixture".into(),
            "abc123".into(),
            session.recipe.transfer.clone(),
        );
        let worker = session.recipe.worker.clone();
        for complete in [false, true] {
            let staged = session.staging_pipeline("target", &pipeline).unwrap();
            let mut preview =
                staged.local_artifact_retrieval_for_test(&worker, remote.path(), &patterns);
            let preview = preview.arg("--dry-run").output().await.unwrap();
            assert!(
                preview.status.success(),
                "{}",
                String::from_utf8_lossy(&preview.stderr)
            );
            assert!(
                !String::from_utf8_lossy(&preview.stdout).contains(".wrapper-shims/helper.bin")
            );
            let mut retrieve = staged.local_artifact_retrieval_for_test(
                &worker,
                if complete {
                    remote.path()
                } else {
                    partial.path()
                },
                &patterns,
            );
            let result = retrieve.output().await.unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            assert!(
                !session
                    .stage(0)
                    .join("debug/.wrapper-shims/helper.bin")
                    .exists()
            );
            assert!(
                staged
                    .validate_staged_artifact_paths(
                        &["debug/.wrapper-shims/helper.bin".into()],
                        &patterns
                    )
                    .is_err()
            );
            if complete {
                session.publish("target").await.unwrap();
                assert_eq!(
                    std::fs::read(local.join("debug/app")).unwrap(),
                    b"worker executable"
                );
                assert_eq!(
                    std::fs::read(local.join("debug/deps/libmodel.rlib")).unwrap(),
                    b"worker library"
                );
                assert_eq!(
                    std::fs::read(local.join("debug/.wrapper-shims-other/keep")).unwrap(),
                    b"unexcluded sibling"
                );
                assert!(!local.join("debug/.wrapper-shims/helper.bin").exists());
                session = reload_publication(&session);
                assert!(session.recipe.phases[0].complete);
            } else {
                assert!(session.publish("target").await.is_err());
                assert_eq!(
                    std::fs::read(local.join("debug/app")).unwrap(),
                    b"old local executable"
                );
                assert!(session.recipe.phases[0].published.is_empty());
                session = reload_publication(&session);
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cargo_retrieval_recovery_publishes_complete_outputs_despite_changed_deps_ignore() {
        let remote_root = Path::new("/worker/cargo-output");
        let (_directory, _stage_owner, mut session) = captured_publication_fixture(
            CompilationKind::CargoBuild,
            "cargo build --bin app",
            remote_root,
            true,
        );
        let command = "cargo build --workspace";
        let baseline =
            get_custom_target_artifact_patterns(Some(CompilationKind::CargoBuild), Some(command));
        session.recipe.transfer.cargo_retrieval_exclude_dirs = vec!["debug/.wrapper-shims".into()];
        session.recipe.cargo_output_capture = CargoOutputCapture::for_retrieval_policy(
            Some(CompilationKind::CargoBuild),
            command,
            &baseline,
            &session.recipe.transfer.cargo_retrieval_exclude_dirs,
        )
        .unwrap();
        session.recipe.phases[0].patterns =
            cargo_retrieval_patterns(&baseline, &session.recipe.transfer, None).unwrap();
        session.persist().unwrap();
        let app = remote_root.join("debug/app");
        let library = remote_root.join("debug/deps/libsupport-123.rlib");
        let stdout = format!(
            "{}\n{}\n{{\"reason\":\"build-finished\",\"success\":true}}\n",
            serde_json::json!({
                "reason":"compiler-artifact", "target":{"name":"app","kind":["bin"]},
                "filenames":[app], "executable":app, "fresh":true,
            }),
            serde_json::json!({
                "reason":"compiler-artifact", "target":{"name":"support","kind":["lib"]},
                "filenames":[library], "executable":null, "fresh":true,
            }),
        )
        .into_bytes();
        session
            .install_complete_cargo_evidence(&crate::transfer::CargoArtifactEvidence {
                stdout: stdout.clone(),
                remote_root: remote_root.to_owned(),
                remote_project_root: None,
            })
            .unwrap();
        assert!(
            !session.recipe.phases[0]
                .patterns
                .iter()
                .any(|pattern| pattern.starts_with("+ "))
        );
        let local = session.recipe.phases[0].local.clone();
        let stage = session.stage(0);
        let required = ["debug/app", "debug/deps/libsupport-123.rlib"];
        for relative in required {
            std::fs::create_dir_all(local.join(relative).parent().unwrap()).unwrap();
            std::fs::create_dir_all(stage.join(relative).parent().unwrap()).unwrap();
            std::fs::write(local.join(relative), b"previous local output").unwrap();
            std::fs::write(stage.join(relative), relative.as_bytes()).unwrap();
        }
        let source = local.join("source-sentinel");
        std::fs::write(&source, b"original source evidence").unwrap();

        // Both outputs arrived before the disconnect. A later local `deps/`
        // rule must not turn the complete stage into a partial delivery.
        // Inherited directory rules never hide a Cargo profile's deps or
        // examples outputs (the same policy rsync retrieval applies), so
        // the retained attempt publishes the complete required set.
        let mut recovered = reload_publication(&session);
        let ignore = local.join(".rchignore");
        std::fs::write(&ignore, b"deps/\n").unwrap();
        recovered.verify_cargo_outputs(0).unwrap();
        recovered.publish("target").await.unwrap();
        for relative in required {
            assert_eq!(
                std::fs::read(local.join(relative)).unwrap(),
                relative.as_bytes()
            );
        }
        assert_eq!(std::fs::read(&source).unwrap(), b"original source evidence");
        assert_eq!(std::fs::read(&ignore).unwrap(), b"deps/\n");
        recovered.returned(0).unwrap();
        let recovered = reload_publication(&recovered);
        assert!(recovered.recipe.phases[0].complete);
        assert_eq!(
            recovered.recipe.phases[0]
                .published
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>(),
            required
                .iter()
                .map(PathBuf::from)
                .collect::<std::collections::BTreeSet<_>>()
        );
        assert_eq!(
            recovered
                .retained_cargo_artifact_evidence()
                .unwrap()
                .unwrap()
                .stdout,
            stdout
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cargo_retrieval_recovery_refuses_filtered_required_bundle_members() {
        for has_visible_member in [false, true] {
            let remote_root = Path::new("/worker/cargo-output");
            let command = "cargo build --bin app";
            let (_directory, _stage_owner, mut session) = captured_publication_fixture(
                CompilationKind::CargoBuild,
                command,
                remote_root,
                true,
            );
            let baseline = get_custom_target_artifact_patterns(
                Some(CompilationKind::CargoBuild),
                Some(command),
            );
            session.recipe.transfer.cargo_retrieval_exclude_dirs =
                vec!["debug/.wrapper-shims".into()];
            session.recipe.cargo_output_capture = CargoOutputCapture::for_retrieval_policy(
                Some(CompilationKind::CargoBuild),
                command,
                &baseline,
                &session.recipe.transfer.cargo_retrieval_exclude_dirs,
            )
            .unwrap();
            session.recipe.phases[0].patterns =
                cargo_retrieval_patterns(&baseline, &session.recipe.transfer, None).unwrap();
            session.persist().unwrap();
            let stdout = format!(
                "{}\n{{\"reason\":\"build-finished\",\"success\":true}}\n",
                serde_json::json!({
                    "reason":"compiler-artifact", "target":{"name":"app","kind":["bin"]},
                    "filenames":[remote_root.join("debug/app"), remote_root.join("debug/app.dSYM")],
                    "executable":remote_root.join("debug/app"), "fresh":true,
                }),
            )
            .into_bytes();
            session
                .install_complete_cargo_evidence(&crate::transfer::CargoArtifactEvidence {
                    stdout: stdout.clone(),
                    remote_root: remote_root.to_owned(),
                    remote_project_root: None,
                })
                .unwrap();
            assert_eq!(
                session.recipe.phases[0]
                    .cargo_outputs
                    .as_ref()
                    .unwrap()
                    .required_directories,
                [PathBuf::from("debug/app.dSYM")].into()
            );
            assert!(
                session.recipe.phases[0]
                    .patterns
                    .contains(&"+ debug/app.dSYM/**".into())
            );
            let local = session.recipe.phases[0].local.clone();
            let stage = session.stage(0);
            std::fs::create_dir_all(local.join("debug")).unwrap();
            std::fs::create_dir_all(stage.join("debug")).unwrap();
            std::fs::write(local.join("debug/app"), b"previous executable").unwrap();
            std::fs::write(stage.join("debug/app"), b"new executable").unwrap();
            let excluded = Path::new(
                "debug/app.dSYM/Contents/results.rch-job-results-0123456789abcdef0123456789abcdef/payload",
            );
            std::fs::create_dir_all(stage.join(excluded).parent().unwrap()).unwrap();
            std::fs::write(stage.join(excluded), b"retained internal bytes").unwrap();
            if has_visible_member {
                std::fs::write(
                    stage.join("debug/app.dSYM/Contents/Info.plist"),
                    b"bundle metadata",
                )
                .unwrap();
            }
            // Internal transfer data is always excluded, even under a priority
            // bundle rule. A nonempty bundle cannot prove every member arrived.
            assert!(crate::transfer::is_internal_transfer_data(excluded));
            let mut recovered = reload_publication(&session);
            recovered.verify_cargo_outputs(0).unwrap();
            let original = serde_json::to_value(&recovered.recipe).unwrap();
            let journal = std::fs::read(&recovered.writer.path).unwrap();
            let error = recovered.publish("target").await.unwrap_err();
            assert!(
                format!("{error:#}")
                    .contains("required Cargo output is outside the effective publication policy")
            );
            assert!(format!("{error:#}").contains(excluded.to_str().unwrap()));
            assert_eq!(serde_json::to_value(&recovered.recipe).unwrap(), original);
            assert_eq!(std::fs::read(&recovered.writer.path).unwrap(), journal);
            assert_eq!(
                std::fs::read(local.join("debug/app")).unwrap(),
                b"previous executable"
            );
            assert!(!local.join("debug/app.dSYM").exists());
            assert_eq!(
                std::fs::read(stage.join(excluded)).unwrap(),
                b"retained internal bytes"
            );
            assert!(!recovered.recipe.phases[0].complete);
            assert!(recovered.recipe.phases[0].published.is_empty());
            assert!(recovered.recipe.phases[0].publication_journal.is_none());
            assert!(!recovered.recipe.sources_released);
            assert!(recovered.returned(0).is_err());
            assert_eq!(
                recovered
                    .retained_cargo_artifact_evidence()
                    .unwrap()
                    .unwrap()
                    .stdout,
                stdout
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cargo_retrieval_bundle_keeps_its_subtree_and_contract_after_recovery() {
        let remote = tempfile::tempdir().unwrap();
        for (relative, bytes) in [
            ("debug/app", b"new executable".as_slice()),
            (
                "debug/app.dSYM/Contents/Info.plist",
                b"bundle metadata".as_slice(),
            ),
            (
                "debug/app.dSYM/Contents/Resources/DWARF/app",
                b"debug symbols".as_slice(),
            ),
            ("debug/.wrapper-shims/helper", b"private cache".as_slice()),
        ] {
            let path = remote.path().join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        let command = "cargo build --bin app";
        let (_directory, _stage_owner, mut session) =
            captured_publication_fixture(CompilationKind::CargoBuild, command, remote.path(), true);
        let baseline =
            get_custom_target_artifact_patterns(Some(CompilationKind::CargoBuild), Some(command));
        session.recipe.transfer.cargo_retrieval_exclude_dirs = vec!["debug/.wrapper-shims".into()];
        session.recipe.cargo_output_capture = CargoOutputCapture::for_retrieval_policy(
            Some(CompilationKind::CargoBuild),
            command,
            &baseline,
            &session.recipe.transfer.cargo_retrieval_exclude_dirs,
        )
        .unwrap();
        session.recipe.phases[0].patterns =
            cargo_retrieval_patterns(&baseline, &session.recipe.transfer, None).unwrap();
        session.persist().unwrap();
        let stdout = format!(
            "{}\n{{\"reason\":\"build-finished\",\"success\":true}}\n",
            serde_json::json!({"reason":"compiler-artifact", "target":{"kind":["bin"],"name":"app"}, "filenames":[remote.path().join("debug/app"), remote.path().join("debug/app.dSYM")], "executable":remote.path().join("debug/app"), "fresh":true}),
        );
        for excluded in ["debug", "debug/app.dSYM", "debug/app.dSYM/Contents"] {
            let mut rejected = RecoverySession {
                recipe: session.recipe.clone(),
                writer: session.writer.clone(),
            };
            rejected.recipe.transfer.cargo_retrieval_exclude_dirs = vec![excluded.into()];
            let before = rejected.writer.snapshot().recovery;
            let result = cargo_retrieval_patterns(&baseline, &rejected.recipe.transfer, None)
                .and_then(|patterns| {
                    rejected.recipe.phases[0].patterns = patterns;
                    rejected.install_cargo_artifact_evidence(stdout.as_bytes(), remote.path())
                });
            assert!(
                result.is_err(),
                "an exclusion hid required bundle contents: {excluded}"
            );
            assert!(rejected.recipe.phases[0].cargo_outputs.is_none());
            assert_eq!(rejected.writer.snapshot().recovery, before);
        }
        session
            .install_cargo_artifact_evidence(stdout.as_bytes(), remote.path())
            .unwrap();
        let original = session.recipe.phases[0].cargo_outputs.clone().unwrap();
        assert_eq!(
            original.required_directories,
            [PathBuf::from("debug/app.dSYM")].into()
        );
        session.recipe.phases[0]
            .cargo_outputs
            .as_mut()
            .unwrap()
            .required_directories
            .clear();
        assert!(
            session
                .install_cargo_artifact_evidence(stdout.as_bytes(), remote.path())
                .is_err()
        );
        session.recipe.phases[0].cargo_outputs = Some(original);
        let mut session = reload_publication(&session);
        let patterns = session.cargo_artifact_patterns("target").unwrap();
        assert!(patterns.contains(&"+ debug/app.dSYM".to_string()));
        assert!(patterns.contains(&"+ debug/app.dSYM/**".to_string()));
        let mut conflicting = session.recipe.clone();
        conflicting.transfer.cargo_retrieval_exclude_dirs = vec!["debug/app.dSYM/Contents".into()];
        assert!(conflicting.validate_cargo_retrieval_policy().is_err());

        let local = session.recipe.phases[0].local.clone();
        let stage = session.stage(0);
        for root in [&local, &stage] {
            std::fs::create_dir_all(root.join("debug")).unwrap();
        }
        // A required bundle must survive as a whole even when an ordinary
        // target-local ignore rule would otherwise hide some descendants.
        std::fs::write(
            local.join(".rchignore"),
            "debug/app.dSYM/Contents/Resources/\n",
        )
        .unwrap();
        std::fs::write(local.join("debug/app"), b"old executable").unwrap();
        std::fs::write(stage.join("debug/app"), b"new executable").unwrap();
        let before = std::fs::read(&session.writer.path).unwrap();
        assert!(session.publish("target").await.is_err());
        assert_eq!(std::fs::read(&session.writer.path).unwrap(), before);
        assert_eq!(
            std::fs::read(local.join("debug/app")).unwrap(),
            b"old executable"
        );
        let pipeline = TransferPipeline::new(
            local.clone(),
            "bundle-fixture".into(),
            "bundle-fixture".into(),
            session.recipe.transfer.clone(),
        );
        let staged = session.staging_pipeline("target", &pipeline).unwrap();
        let result = staged
            .local_artifact_retrieval_for_test(&session.recipe.worker, remote.path(), &patterns)
            .output()
            .await
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(!stage.join("debug/.wrapper-shims/helper").exists());
        let mut session = reload_publication(&session);
        session.publish("target").await.unwrap();
        for relative in [
            "debug/app",
            "debug/app.dSYM/Contents/Info.plist",
            "debug/app.dSYM/Contents/Resources/DWARF/app",
        ] {
            assert_eq!(
                std::fs::read(local.join(relative)).unwrap(),
                std::fs::read(remote.path().join(relative)).unwrap()
            );
        }
        assert!(session.recipe.phases[0].complete);
        assert!(!local.join("debug/.wrapper-shims/helper").exists());
    }

    #[test]
    fn cargo_retrieval_policy_does_not_narrow_streaming_or_native_commands() {
        for kind in [
            CompilationKind::CargoCheck,
            CompilationKind::CargoTest,
            CompilationKind::GoBuild,
            CompilationKind::Make,
            CompilationKind::Job,
        ] {
            let (_directory, _stage_owner, mut session) = publication_fixture();
            session.recipe.prepared = true;
            session.recipe.kind = Some(kind);
            session.recipe.transfer.cargo_retrieval_exclude_dirs =
                vec!["debug/.wrapper-shims".into()];
            session.recipe.validate_cargo_retrieval_policy().unwrap();
        }
    }

    #[test]
    fn cargo_retrieval_recovery_rejects_incomplete_saved_capture() {
        let command = "cargo build --workspace";
        let (_directory, _stage_owner, mut session) = captured_publication_fixture(
            CompilationKind::CargoBuild,
            "cargo build --bin app",
            Path::new("/worker/cargo-output"),
            true,
        );
        let baseline =
            get_custom_target_artifact_patterns(Some(CompilationKind::CargoBuild), Some(command));
        session.recipe.transfer.cargo_retrieval_exclude_dirs = vec!["debug/.wrapper-shims".into()];
        session.recipe.cargo_output_capture = CargoOutputCapture::for_retrieval_policy(
            Some(CompilationKind::CargoBuild),
            command,
            &baseline,
            &session.recipe.transfer.cargo_retrieval_exclude_dirs,
        )
        .unwrap();
        session.recipe.phases[0].patterns =
            cargo_retrieval_patterns(&baseline, &session.recipe.transfer, None).unwrap();
        session.persist().unwrap();
        let session = reload_publication(&session);
        session.recipe.validate_cargo_retrieval_policy().unwrap();
        let original =
            serde_json::to_value(session.recipe.cargo_output_capture.as_ref().unwrap()).unwrap();
        for patch in [
            serde_json::json!({"instrumented": false}),
            serde_json::json!({"retrieval_baseline": []}),
            serde_json::json!({"retrieval_baseline": ["- /debug/.wrapper-shims/"]}),
        ] {
            let mut encoded = original.clone();
            encoded
                .as_object_mut()
                .unwrap()
                .extend(patch.as_object().unwrap().clone());
            let mut rejected = session.recipe.clone();
            rejected.cargo_output_capture = Some(serde_json::from_value(encoded).unwrap());
            let error = rejected.validate_cargo_retrieval_policy().unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("Cargo delivery requires a supported complete Cargo output capture"),
                "{patch}: {error:#}"
            );
        }
        // Valid retained proof is unchanged by a failed restored-state check.
        session.recipe.validate_cargo_retrieval_policy().unwrap();
    }

    pub(super) async fn assert_cargo_fixture_publication(
        kind: CompilationKind,
        command: &str,
        stdout: &[u8],
        remote_root: &Path,
        custom_target: bool,
    ) {
        let (_directory, _stage_owner, session) =
            captured_publication_fixture(kind, command, remote_root, custom_target);
        // A detached collector must remember that evidence is still owed,
        // even if the wrapper stopped immediately after remote completion.
        let mut session = reload_publication(&session);
        assert!(session.needs_cargo_artifact_evidence());
        session
            .install_complete_cargo_evidence(&crate::transfer::CargoArtifactEvidence {
                stdout: stdout.to_vec(),
                remote_root: remote_root.to_path_buf(),
                remote_project_root: None,
            })
            .unwrap();
        let mut session = reload_publication(&session);
        let retained = session.retained_cargo_artifact_evidence().unwrap().unwrap();
        assert_eq!(retained.stdout, stdout);
        assert_eq!(retained.remote_root, remote_root);
        assert!(retained.remote_project_root.is_none());
        assert!(!session.needs_cargo_artifact_evidence());
        let required = session.recipe.phases[0]
            .cargo_outputs
            .as_ref()
            .unwrap()
            .required_files
            .clone();
        assert_eq!(
            required.len(),
            2,
            "fixture must select two named executables"
        );
        let missing = required
            .iter()
            .nth(1)
            .expect("fixture must contain a second executable");
        let local = session.recipe.phases[0].local.clone();
        let phase_name = session.recipe.phases[0].name.clone();
        let stage = session.stage(0);
        for relative in &required {
            let destination = local.join(relative);
            std::fs::create_dir_all(destination.parent().unwrap()).unwrap();
            std::fs::write(&destination, b"previous local executable").unwrap();
            if relative != missing {
                let staged = stage.join(relative);
                std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
                std::fs::copy(remote_root.join(relative), staged).unwrap();
            }
        }
        // A genuine non-empty support-file transfer used to hide a missing
        // requested executable from the old zero-output gate.
        let support = missing.parent().unwrap().join("deps/unrelated-runtime.so");
        std::fs::create_dir_all(stage.join(&support).parent().unwrap()).unwrap();
        std::fs::write(
            stage.join(&support),
            b"runtime support is not a requested binary",
        )
        .unwrap();
        let journal = std::fs::read(&session.writer.path).unwrap();
        assert!(session.publish(&phase_name).await.is_err());
        for relative in &required {
            assert_eq!(
                std::fs::read(local.join(relative)).unwrap(),
                b"previous local executable",
                "a missing executable must not partially replace {}",
                relative.display()
            );
        }
        assert!(!local.join(&support).exists());
        assert!(stage.join(&support).is_file());
        assert_eq!(std::fs::read(&session.writer.path).unwrap(), journal);
        assert!(session.recipe.phases[0].published.is_empty());
        assert!(!session.recipe.phases[0].complete);
        assert!(session.returned(0).is_err());

        // Supply the missing output on the same attempt, then recover solely
        // from the disk journal and staged bytes. No command is replayed.
        let mut resumed = reload_publication(&session);
        std::fs::create_dir_all(stage.join(missing).parent().unwrap()).unwrap();
        std::fs::copy(remote_root.join(missing), stage.join(missing)).unwrap();
        resumed.publish(&phase_name).await.unwrap();
        for relative in &required {
            assert_eq!(
                std::fs::read(local.join(relative)).unwrap(),
                std::fs::read(remote_root.join(relative)).unwrap()
            );
        }
        resumed.returned(0).unwrap();
        let finished = reload_publication(&resumed);
        assert!(finished.recipe.phases[0].complete);
        assert_eq!(finished.recipe.returned, Some(0));
        assert_eq!(
            finished.recipe.phases[0]
                .cargo_outputs
                .as_ref()
                .unwrap()
                .required_files,
            required
        );
        assert!(!stage.exists());
    }

    fn cargo_bin_receipt(root: &Path, custom_target: bool) -> Vec<u8> {
        let mut receipt = Vec::new();
        for name in ["app", "helper"] {
            let path = root
                .join(if custom_target { "lean" } else { "target/lean" })
                .join(name);
            let record = serde_json::json!({
                "reason": "compiler-artifact",
                "target": {"name": name, "kind": ["bin"]},
                "filenames": [path], "executable": path, "fresh": true
            });
            receipt.extend(serde_json::to_vec(&record).unwrap());
            receipt.push(b'\n');
        }
        receipt.extend_from_slice(b"{\"reason\":\"build-finished\",\"success\":true}\n");
        receipt
    }

    // These are retained journal/byte-binding regressions, not SSH, compiler,
    // native SDK or admission proof. They run only after the real quality gates
    // admit test execution; all fixture owners remain retained.
    #[test]
    fn ordinary_cargo_retains_complete_producer_across_contract_recovery() {
        let remote_root = Path::new("/retained-cargo-output");
        let (directory, stage_owner, mut session) = captured_publication_fixture(
            CompilationKind::CargoBuild,
            "cargo build --bin app --bin helper --profile lean",
            remote_root,
            false,
        );
        let _directory = directory.keep();
        let _stage = stage_owner.keep();
        let stdout = cargo_bin_receipt(remote_root, false);
        assert!(session.recipe.caller_json_policy.is_none());
        assert!(
            session
                .retained_cargo_artifact_evidence()
                .unwrap()
                .is_none()
        );
        // Model interruption after producer custody, before contract install.
        session
            .retain_cargo_stdout(&stdout, remote_root, None, 0)
            .unwrap();
        let mut recovered = reload_publication(&session);
        assert!(recovered.needs_cargo_artifact_evidence());
        let retained = recovered
            .retained_cargo_artifact_evidence()
            .unwrap()
            .unwrap();
        assert_eq!(retained.stdout, stdout);
        assert_eq!(retained.remote_root, remote_root);
        assert!(retained.remote_project_root.is_none());
        recovered
            .install_complete_cargo_evidence(&retained)
            .unwrap();
        let completed = reload_publication(&recovered);
        assert!(!completed.needs_cargo_artifact_evidence());
        assert_eq!(
            completed
                .retained_cargo_artifact_evidence()
                .unwrap()
                .unwrap()
                .stdout,
            stdout
        );
        assert!(completed.recipe.caller_json_policy.is_none());
        assert!(completed.recipe.cargo_stderr.is_none());
        assert!(completed.recipe.caller_delivery.is_none());
    }

    #[test]
    fn retained_cargo_corruption_and_missing_bytes_do_not_allow_rebaselining() {
        let remote_root = Path::new("/retained-cargo-output");
        let (directory, stage_owner, mut session) = captured_publication_fixture(
            CompilationKind::CargoBuild,
            "cargo build --bin app --bin helper --profile lean",
            remote_root,
            false,
        );
        let _directory = directory.keep();
        let _stage = stage_owner.keep();
        let stdout = cargo_bin_receipt(remote_root, false);
        session
            .install_complete_cargo_evidence(&crate::transfer::CargoArtifactEvidence {
                stdout: stdout.clone(),
                remote_root: remote_root.to_path_buf(),
                remote_project_root: None,
            })
            .unwrap();
        let path = session.recipe.cargo_stdout.as_ref().unwrap().path.clone();
        // A wrong present file exercises the immutable byte pin without
        // truncating the original retained producer evidence.
        let corrupt_path = _directory.join("wrong-present-producer");
        let corrupt_bytes = b"changed same-attempt producer bytes";
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&corrupt_path)
            .unwrap()
            .write_all(corrupt_bytes)
            .unwrap();
        session.recipe.cargo_stdout.as_mut().unwrap().path = corrupt_path.clone();
        session.persist().unwrap();
        let mut corrupted = reload_publication(&session);
        assert!(!corrupted.needs_cargo_artifact_evidence());
        assert!(corrupted.retained_cargo_artifact_evidence().is_err());
        assert!(
            corrupted
                .retain_cargo_stdout(&stdout, remote_root, None, 0)
                .is_err()
        );
        assert_eq!(
            corrupted.recipe.cargo_stdout.as_ref().unwrap().path,
            corrupt_path
        );
        assert_eq!(std::fs::read(&path).unwrap(), stdout);
        assert_eq!(std::fs::read(&corrupt_path).unwrap(), corrupt_bytes);
        // Preserve both original and wrong files while making the recorded
        // path absent. This is a missing-path probe, not a deletion probe.
        corrupted.recipe.cargo_stdout.as_mut().unwrap().path = _directory.join("absent-producer");
        corrupted.persist().unwrap();
        let mut missing = reload_publication(&corrupted);
        assert!(missing.retained_cargo_artifact_evidence().is_err());
        assert!(
            missing
                .retain_cargo_stdout(&stdout, remote_root, None, 0)
                .is_err()
        );
        missing.recipe.exit_code = Some(7);
        missing.persist().unwrap();
        assert!(load_recipe(&missing.writer).is_err());
    }

    #[test]
    fn legacy_caller_receipt_preserves_its_observed_source_root() {
        let receipt: RetainedCargoStdout = serde_json::from_value(serde_json::json!({
            "path": "/retained/producer",
            "blake3": blake3::hash(b"").to_hex().to_string(),
            "bytes": 0,
            "remote_root": "/worker/target",
            "remote_project_root": "/worker/source",
            "exit_code": 0,
        }))
        .unwrap();
        assert_eq!(
            receipt.remote_project_root.as_deref(),
            Some(Path::new("/worker/source"))
        );
    }

    #[test]
    fn retained_cargo_root_preserves_the_worker_transport_spelling() {
        // This stores declared receipt data; it does not prove a Windows
        // compiler/transport executed. The coordinator must not reinterpret a
        // worker's drive spelling with its own Unix Path::is_absolute rules.
        let remote_root = Path::new("C:/rch/retained-cargo-output");
        let (directory, stage_owner, mut session) = captured_publication_fixture(
            CompilationKind::CargoBuild,
            "cargo build --bin app --bin helper --profile lean",
            remote_root,
            false,
        );
        let _directory = directory.keep();
        let _stage = stage_owner.keep();
        let stdout = cargo_bin_receipt(remote_root, false);
        session
            .retain_cargo_stdout(&stdout, remote_root, None, 0)
            .unwrap();
        let recovered = reload_publication(&session);
        let retained = recovered
            .retained_cargo_artifact_evidence()
            .unwrap()
            .unwrap();
        assert_eq!(retained.remote_root, remote_root);
        assert_eq!(retained.stdout, stdout);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn terminal_cargo_recovery_checks_original_local_producer_before_shortcuts() {
        // Real held journal ownership and local files exercise the production
        // recovery consumer. Job fields below are unit inputs, not evidence
        // that a worker/compiler/SDK ran. No worker or daemon may be contacted.
        // Successful returned-but-unacknowledged recovery needs real daemon
        // reconciliation and remains in that service lane. These seven cases
        // are exactly the local terminal-readback/early-refusal coverage.
        for (acknowledged, receipt_case) in [
            (true, "valid"),
            (true, "wrong-present"),
            (true, "missing"),
            (true, "legacy-absent"),
            (true, "failed-delivery-unbound"),
            (false, "wrong-present"),
            (false, "missing"),
        ] {
            // A successful returned-but-unacknowledged negative needs an
            // absent real wrapper. Let an owned process exit naturally;
            // never fake owner absence or signal a process to force it.
            let mut wrapper = std::process::Command::new("/usr/bin/true").spawn().unwrap();
            let wrapper_pid = wrapper.id();
            assert!(wrapper.wait().unwrap().success());
            let remote_root = Path::new("/retained-cargo-output");
            let (directory, stage_owner, mut session) = captured_publication_fixture(
                CompilationKind::CargoBuild,
                "cargo build --bin app --bin helper --profile lean",
                remote_root,
                false,
            );
            let directory = directory.keep();
            let _stage = stage_owner.keep();
            let stdout = cargo_bin_receipt(remote_root, false);
            session
                .retain_cargo_stdout(&stdout, remote_root, None, 0)
                .unwrap();
            // Real collection installs the output contract before any
            // publication and checkpoints every required output; a
            // successful terminal journal always carries both.
            session
                .install_cargo_artifact_evidence(&stdout, remote_root)
                .unwrap();
            let required = session.recipe.phases[0]
                .cargo_outputs
                .as_ref()
                .unwrap()
                .required_files
                .clone();
            for relative in required {
                let hash = blake3::hash(relative.as_os_str().as_encoded_bytes());
                session.recipe.phases[0]
                    .published
                    .insert(relative, hash.to_hex().to_string());
            }
            let original = session.recipe.cargo_stdout.as_ref().unwrap().path.clone();
            let delivered_exit = if receipt_case == "failed-delivery-unbound" {
                EXIT_ARTIFACT_TRANSFER_FAILED
            } else {
                0
            };
            session.recipe.returned = Some(delivered_exit);
            session.recipe.phases[0].complete = true;
            session.recipe.tree_retired = true;
            session.recipe.pair_released = true;
            session.recipe.sources_released = true;
            session.recipe.retired = true;
            if delivered_exit != 0 {
                // The failed terminal fixture has already settled worker
                // cancellation. Otherwise generic recovery must discover its
                // legacy obligation, which is separate from producer custody.
                session.recipe.source_cancellation_settled = Some(true);
            }
            match receipt_case {
                "wrong-present" | "failed-delivery-unbound" => {
                    let path = directory.join("wrong-present-producer");
                    OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&path)
                        .unwrap()
                        .write_all(b"unbound producer bytes")
                        .unwrap();
                    session.recipe.cargo_stdout.as_mut().unwrap().path = path;
                }
                "missing" => {
                    session.recipe.cargo_stdout.as_mut().unwrap().path =
                        directory.join("absent-producer")
                }
                "legacy-absent" => session.recipe.cargo_stdout = None,
                "valid" => {}
                _ => unreachable!(),
            }
            {
                let mut lease = session.writer.lease.lock().unwrap();
                lease.wrapper_pid = wrapper_pid;
                lease.process_start_ticks = None;
                lease.boot_id = None;
                lease.process_birth = None;
            }
            session.persist().unwrap();
            session.writer.record_exit(delivered_exit).unwrap();
            if acknowledged {
                session.writer.acknowledge_terminal().unwrap();
            }
            let journal = std::fs::read(&session.writer.path).unwrap();
            {
                let owned = recovery_owner::claim_journal(&session.writer)
                    .await
                    .unwrap();
                let local =
                    recover_owned_job_locally_with_daemon(&owned, async |_request: &str| {
                        panic!("local producer check unexpectedly contacted daemon")
                    })
                    .await;
                if matches!(receipt_case, "wrong-present" | "missing") {
                    let error = local.expect_err("local settlement must verify original producer");
                    assert!(
                        format!("{error:#}").contains("retained Cargo stdout"),
                        "{receipt_case}: {error:#}"
                    );
                } else {
                    assert_eq!(local.unwrap(), delivered_exit);
                }
                assert_eq!(std::fs::read(&session.writer.path).unwrap(), journal);
            }
            let result = recover_job_with_daemon(&session.writer, async |_request: &str| {
                panic!("terminal producer check unexpectedly contacted daemon")
            })
            .await;
            if matches!(receipt_case, "wrong-present" | "missing") {
                let error = result.expect_err("invalid producer must not borrow terminal success");
                let description = format!("{error:#}");
                if receipt_case == "wrong-present" {
                    assert!(
                        description.contains(
                            "retained Cargo stdout bytes failed their exact invocation binding"
                        ),
                        "{receipt_case} did not reach the producer binding check: {description}"
                    );
                } else {
                    assert!(
                        description
                            .contains("retained Cargo stdout producer metadata is unavailable")
                            && error.chain().any(|cause| {
                                cause.downcast_ref::<std::io::Error>().is_some_and(|error| {
                                    error.kind() == std::io::ErrorKind::NotFound
                                })
                            }),
                        "{receipt_case} did not reach the producer read: {description}"
                    );
                }
            } else {
                assert_eq!(result.unwrap(), delivered_exit);
            }
            assert_eq!(std::fs::read(&original).unwrap(), stdout);
            assert_eq!(std::fs::read(&session.writer.path).unwrap(), journal);
        }
    }

    #[cfg(unix)]
    fn caller_delivery_fixture(
        retained_source: bool,
        custom_target: bool,
    ) -> (PathBuf, RecoverySession) {
        caller_delivery_fixture_with_bundle(retained_source, custom_target, false)
    }

    #[cfg(unix)]
    fn caller_delivery_fixture_with_bundle(
        retained_source: bool,
        custom_target: bool,
        bundle: bool,
    ) -> (PathBuf, RecoverySession) {
        let (directory, writer, _worker) = retained_preparation_fixture();
        caller_delivery_fixture_with_writer(
            directory,
            writer,
            retained_source,
            custom_target,
            bundle,
            true,
        )
    }

    #[cfg(unix)]
    fn caller_delivery_fixture_with_writer(
        directory: PathBuf,
        writer: DurableLeaseWriter,
        retained_source: bool,
        custom_target: bool,
        bundle: bool,
        caller_json: bool,
    ) -> (PathBuf, RecoverySession) {
        std::fs::create_dir_all(default_job_lease_directory()).unwrap();
        let mut session = RecoverySession {
            recipe: load_recipe(&writer).unwrap(),
            writer,
        };
        let local = directory.join("caller");
        std::fs::create_dir(&local).unwrap();
        std::fs::write(
            local.join("Cargo.toml"),
            "[package]\nname='tool-kit'\nversion='1.2.3'\n[workspace]\n",
        )
        .unwrap();
        let remote = PathBuf::from(session.recipe.retire_root.as_ref().unwrap());
        let (output_local, output_remote, output_relative) = if custom_target {
            session.recipe.phases.push(RecoveryPhase {
                name: "project".into(),
                local: local.clone(),
                remote: remote.to_str().unwrap().into(),
                patterns: Vec::new(),
                result_dir: None,
                custom_target: false,
                output_gate: false,
                cargo_outputs: None,
                native_outputs: None,
                baseline: BTreeMap::new(),
                published: BTreeMap::new(),
                pending: None,
                publication_journal: None,
                complete: true,
                uploaded: BTreeMap::new(),
                missing_result: None,
            });
            (
                local.join("custom-target"),
                remote.join("custom-target"),
                Path::new("lean"),
            )
        } else {
            (local.clone(), remote.clone(), Path::new("target/lean"))
        };
        let command = if bundle {
            "cargo build -p tool-kit --bin app --bin helper --example plugin --profile lean --message-format=json"
        } else {
            "cargo build --bin app --bin helper --profile lean --message-format=json"
        };
        session.recipe.project_root = local;
        session.recipe.transfer.retrieval_staging_dir = Some(directory.join("retrieval"));
        session.recipe.kind = Some(CompilationKind::CargoBuild);
        session.recipe.cargo_output_capture =
            CargoOutputCapture::for_command(Some(CompilationKind::CargoBuild), command);
        session.recipe.phases.push(RecoveryPhase {
            name: if custom_target {
                "custom-target"
            } else {
                "project"
            }
            .into(),
            local: output_local,
            remote: output_remote.to_str().unwrap().into(),
            patterns: if custom_target {
                get_custom_target_artifact_patterns(
                    Some(CompilationKind::CargoBuild),
                    Some(command),
                )
            } else {
                get_project_artifact_patterns(
                    Some(CompilationKind::CargoBuild),
                    Some(command),
                    false,
                )
            },
            result_dir: None,
            custom_target,
            output_gate: true,
            cargo_outputs: None,
            native_outputs: None,
            baseline: BTreeMap::new(),
            published: BTreeMap::new(),
            pending: None,
            publication_journal: None,
            complete: false,
            uploaded: BTreeMap::new(),
            missing_result: None,
        });
        session.recipe.prepared = true;
        if caller_json {
            let pipeline = TransferPipeline::new(
                session.recipe.project_root.clone(),
                "caller".into(),
                "12345678".into(),
                session.recipe.transfer.clone(),
            )
            .with_disk_budget(Some(rch_common::BuildDiskBudget {
                max_growth_bytes: 4096,
                min_free_bytes: 1024,
                uncapped_growth_bytes: None,
                growth_limit_bytes: None,
                warm_policy: None,
            }));
            session
                .request_caller_json(
                    &pipeline,
                    &remote,
                    &session.recipe.project_root.clone(),
                    cargo_bins::caller_packages(session.recipe.kind, command).unwrap(),
                )
                .unwrap();
        }
        session.starting_execution().unwrap();
        session.completed(0).unwrap();

        // Compiler output and source-release acknowledgments are unit inputs.
        // Publication, retained caller copies and terminal JSON recovery below
        // use the production paths and real files, without contacting a peer.
        let mut stdout = Vec::new();
        let package_id = format!(
            "path+{}#tool-kit@1.2.3",
            reqwest::Url::from_file_path(&remote).unwrap()
        );
        for name in ["app", "helper"] {
            let path = output_remote.join(output_relative).join(name);
            let mut filenames = vec![path.clone()];
            if bundle && name == "app" {
                filenames.push(path.with_extension("dSYM"));
            }
            let record = serde_json::json!({
                "reason": "compiler-artifact",
                "package_id": package_id,
                "target": {"name": name, "kind": ["bin"]},
                "profile": {"test": false},
                "manifest_path": remote.join("Cargo.toml"),
                "filenames": filenames, "executable": path, "fresh": true
            });
            stdout.extend(serde_json::to_vec(&record).unwrap());
            stdout.push(b'\n');
        }
        let library = output_relative.join("examples/libplugin.a");
        if bundle {
            let record = serde_json::json!({
                "reason": "compiler-artifact",
                "package_id": package_id,
                "target": {"name": "plugin", "kind": ["example"], "crate_types": ["staticlib"]},
                "profile": {"test": false}, "manifest_path": remote.join("Cargo.toml"),
                "filenames": [output_remote.join(&library)], "executable": null, "fresh": true
            });
            stdout.extend(serde_json::to_vec(&record).unwrap());
            stdout.push(b'\n');
        }
        stdout.extend_from_slice(b"{\"reason\":\"build-finished\",\"success\":true}\n");
        session
            .install_complete_cargo_evidence(&crate::transfer::CargoArtifactEvidence {
                stdout,
                remote_root: output_remote,
                remote_project_root: Some(remote),
            })
            .unwrap();
        // Production retains Cargo stderr only for the caller-JSON opt-in
        // (collect_cargo_stderr), and load_recipe refuses it without one.
        if caller_json {
            let crate::transfer::CargoDiagnosticFilter::V1 { nonce, .. } =
                session.recipe.cargo_diagnostic_filter.as_deref().unwrap();
            let usage = serde_json::json!({
                "max_growth_bytes": 4096, "min_free_bytes": 1024,
                "peak_output_bytes": 1024, "peak_growth_bytes": 10,
                "complete": true, "exit_code": 0
            });
            let receipt = format!("RCH_EXTERNAL_DEADLINE:{nonce}_DISK_USAGE:{usage}\n");
            let raw = format!("complete compiler diagnostics\n{receipt}{receipt}");
            let stderr = raw.as_bytes();
            let stderr_path =
                retain_cargo_bytes(&session.recipe.wrapper_id, "cargo-stderr", stderr).unwrap();
            session.recipe.cargo_stderr = Some(RetainedCargoStderr {
                path: stderr_path,
                blake3: blake3::hash(stderr).to_hex().to_string(),
                bytes: stderr.len() as u64,
                exit_code: 0,
            });
        }
        if !retained_source {
            session.recipe.source_roots.clear();
            session.recipe.pair = None;
            session.recipe.retire_root = None;
            session.recipe.retained_root = None;
        }
        session.persist().unwrap();
        session
            .prepare_staging(session.recipe.phases.len() - 1)
            .unwrap();
        let stage = session.stage(session.recipe.phases.len() - 1);
        std::fs::create_dir_all(stage.join(output_relative)).unwrap();
        std::fs::write(stage.join("collector-source.c"), b"private collector input").unwrap();
        for name in ["app", "helper"] {
            std::fs::write(stage.join(output_relative).join(name), name.as_bytes()).unwrap();
        }
        if bundle {
            std::fs::create_dir_all(stage.join(output_relative).join("examples")).unwrap();
            std::fs::write(stage.join(library), b"static library bytes").unwrap();
            let root = stage.join(output_relative).join("app.dSYM");
            std::fs::create_dir_all(root.join("Contents/Resources/DWARF")).unwrap();
            std::fs::write(root.join("Contents/Info.plist"), b"bundle metadata").unwrap();
            std::fs::write(root.join("Contents/Resources/DWARF/app"), b"debug symbols").unwrap();
        }
        (directory, session)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fresh_cargo_publication_releases_disposable_evidence_but_keeps_caller_json() {
        use rch_common::job_identity::journal::JobJournalGate;

        let _guard = test_guard!();
        for caller_json in [false, true] {
            let (directory, _fixture_writer, worker) = admitted_preparation_fixture();
            let directory = directory.keep();
            let writer = DurableLeaseWriter::create_in(
                &directory.join("leases"),
                "cargo build --message-format=json",
                true,
                false,
            )
            .unwrap();
            writer.admit(41, &worker.id).unwrap();
            let identity = "0123456789abcdef0123456789abcdef";
            let remote = "/data/tmp/rch/source-content-pair-recovery";
            let retained = format!("{remote}.retained-{identity}");
            RecoverySession::begin(
                &writer,
                &worker,
                vec![remote.into(), retained.clone()],
                Some((remote.into(), identity.into())),
                Some(remote.into()),
                Some(retained),
                TransferConfig::default(),
                directory.clone(),
                identity.into(),
            )
            .unwrap();
            let (_, mut session) = caller_delivery_fixture_with_writer(
                directory,
                writer,
                true,
                false,
                false,
                caller_json,
            );
            assert!(
                session
                    .writer
                    .recovery_ownership
                    .as_ref()
                    .unwrap()
                    .has_fresh_custody(),
                "the fixture must exercise the original live owner"
            );
            let lease_directory = session.writer.path.parent().unwrap().to_owned();
            let retain_beside_lease = |path: &mut PathBuf| {
                // Production uses the default lease directory. This live fixture
                // uses create_in, so copy only its own exact stream bytes beside
                // that canonical journal before persisting the custom location.
                let destination = lease_directory.join(path.file_name().unwrap());
                std::fs::copy(&*path, &destination).unwrap();
                File::open(&destination).unwrap().sync_all().unwrap();
                File::open(&lease_directory).unwrap().sync_all().unwrap();
                *path = destination;
            };
            retain_beside_lease(&mut session.recipe.cargo_stdout.as_mut().unwrap().path);
            assert_eq!(session.recipe.cargo_stderr.is_some(), caller_json);
            if let Some(stderr) = session.recipe.cargo_stderr.as_mut() {
                retain_beside_lease(&mut stderr.path);
            }
            session.persist().unwrap();
            let stage = session.stage(0);
            let marker = stage.parent().unwrap().join(STAGING_OWNERSHIP_MARKER);
            let marker_bytes = std::fs::read(&marker).unwrap();
            assert!(stage.join("collector-source.c").is_file());

            // The compiler records and worker release acknowledgments below are
            // fixture inputs. Publication, Cargo projection, owned-stage cleanup,
            // final lease publication and exact payload reclamation use real files.
            session.writer.record_exit(0).unwrap();
            assert!(session.writer.acknowledge_terminal().is_err());
            assert!(session.writer.snapshot().custody_release.is_none());
            session.publish("project").await.unwrap();
            session.returned(0).unwrap();
            let caller_stdout = if caller_json {
                let stdout = session.caller_cargo_json().await.unwrap();
                assert!(!stdout.is_empty());
                retain_beside_lease(&mut session.recipe.caller_delivery.as_mut().unwrap().path);
                session.persist().unwrap();
                Some(stdout)
            } else {
                assert!(session.recipe.caller_json_policy.is_none());
                assert!(session.recipe.caller_delivery.is_none());
                None
            };

            let phase = &session.recipe.phases[0];
            assert!(phase.complete && phase.pending.is_none());
            let publication =
                serde_json::to_value(phase.publication_journal.as_ref().unwrap()).unwrap();
            assert!(
                !publication["terminal"].is_null(),
                "publication must be sealed"
            );
            let publication_path = lease_directory.join(publication["name"].as_str().unwrap());
            let mut evidence_paths = vec![
                session.recipe.cargo_stdout.as_ref().unwrap().path.clone(),
                publication_path,
            ];
            evidence_paths.extend(
                session
                    .recipe
                    .cargo_stderr
                    .as_ref()
                    .map(|stderr| stderr.path.clone()),
            );
            let mut caller_files = Vec::new();
            for relative in phase.published.keys() {
                let path = phase.local.join(relative);
                caller_files.push((path.clone(), std::fs::read(path).unwrap()));
            }
            if let Some(delivery) = &session.recipe.caller_delivery {
                assert_eq!(
                    std::fs::read(&delivery.path).unwrap(),
                    caller_stdout.as_ref().unwrap().as_slice()
                );
                evidence_paths.push(delivery.path.clone());
                for relative in delivery.files.keys() {
                    let path = delivery.output_root.join(relative);
                    caller_files.push((path.clone(), std::fs::read(path).unwrap()));
                }
            }
            assert_eq!(
                caller_files.len(),
                if caller_json { 4 } else { 2 },
                "both binaries have their required published/caller copies"
            );
            assert_eq!(evidence_paths.len(), if caller_json { 4 } else { 2 });
            let manifest = session.recipe.project_root.join("Cargo.toml");
            let manifest_bytes = std::fs::read(&manifest).unwrap();

            session.persist_tree_retirement(Some(true)).unwrap();
            session.pair_released().unwrap();
            session.sources_released().unwrap();
            // A crash can leave the durable retired checkpoint before the local
            // stage is released. Neither acknowledgment nor custody may skip it.
            let mut retired = session.recipe.clone();
            retired.retired = true;
            session.persist_next_recipe(retired).unwrap();
            assert!(stage.is_dir());
            assert!(session.writer.acknowledge_terminal().is_err());
            assert!(session.writer.snapshot().custody_release.is_none());
            assert!(evidence_paths.iter().all(|path| path.is_file()));
            session.release_retired_staging().unwrap();
            assert!(!stage.exists());
            assert!(session.recipe.staging_released);
            assert_eq!(std::fs::read(&marker).unwrap(), marker_bytes);

            session.writer.acknowledge_terminal().unwrap();
            let completed = session.writer.snapshot();
            assert_eq!(completed.custody_release.is_some(), !caller_json);
            if let Some(release) = &completed.custody_release {
                release.validate_for(&completed).unwrap();
                assert_eq!(release.payloads.len(), evidence_paths.len());
                let expected: BTreeSet<_> = evidence_paths
                    .iter()
                    .map(|path| path.file_name().unwrap().to_str().unwrap().to_owned())
                    .collect();
                assert_eq!(
                    release
                        .payloads
                        .iter()
                        .map(|payload| payload.name.clone())
                        .collect::<BTreeSet<_>>(),
                    expected
                );
                for payload in &release.payloads {
                    let bytes = std::fs::read(lease_directory.join(&payload.name)).unwrap();
                    assert_eq!(payload.bytes, bytes.len() as u64);
                    assert_eq!(payload.blake3, blake3::hash(&bytes).to_hex().as_str());
                }
            } else {
                // Terminal acknowledgment precedes caller consumption. The first
                // JSON reply must remain replayable after a broken stdout pipe.
                assert_eq!(
                    session.caller_cargo_json().await.unwrap(),
                    caller_stdout.unwrap()
                );
            }
            let evidence_bytes: Vec<_> = evidence_paths
                .iter()
                .map(|path| std::fs::read(path).unwrap())
                .collect();
            let lease_path = session.writer.path.clone();
            assert_eq!(
                DurableLeaseWriter::read_journal(&lease_path, &session.writer.wrapper_id())
                    .unwrap(),
                completed
            );
            drop(session);

            let gate = crate::hook::after_gate_release(|| async {
                JobJournalGate::try_acquire(&lease_path)?
                    .ok_or_else(|| crate::hook::JobJournalBusy.into())
            })
            .await
            .unwrap();
            let (snapshot, bytes) = gate.read_snapshot().unwrap();
            if caller_json {
                let error = gate
                    .remove_released_payloads_if_unchanged(&snapshot, &bytes)
                    .unwrap_err();
                assert!(
                    error.to_string().contains("no explicit custody release"),
                    "{error:#}"
                );
                assert!(lease_path.is_file());
                for (path, expected) in evidence_paths.iter().zip(evidence_bytes) {
                    assert_eq!(std::fs::read(path).unwrap(), expected);
                }
            } else {
                assert!(
                    gate.remove_released_payloads_if_unchanged(&snapshot, &bytes)
                        .unwrap()
                );
                assert!(
                    lease_path.is_file(),
                    "the final recipe remains until payload removal is durable"
                );
                assert!(evidence_paths.iter().all(|path| !path.exists()));
                assert!(gate.remove_journal_if_unchanged(&snapshot, &bytes).unwrap());
                assert!(!lease_path.exists());
            }
            assert_eq!(std::fs::read(&marker).unwrap(), marker_bytes);
            assert_eq!(std::fs::read(&manifest).unwrap(), manifest_bytes);
            for (path, bytes) in caller_files {
                assert_eq!(std::fs::read(path).unwrap(), bytes);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn caller_package_policy_survives_reload_and_rejects_mismatched_evidence() {
        let _guard = test_guard!();
        let legacy = serde_json::json!("/worker/source");
        let restored: CallerJsonPolicy = serde_json::from_value(legacy.clone()).unwrap();
        assert!(restored.packages().is_none());
        assert_eq!(serde_json::to_value(restored).unwrap(), legacy);

        let (_directory, session) = caller_delivery_fixture_with_bundle(true, true, true);
        let stored = session.writer.snapshot().recovery.unwrap();
        let policy = &stored["caller_json_policy"];
        assert_eq!(
            policy["packages_v1"]["packages"],
            serde_json::json!(["tool-kit"])
        );
        assert!(serde_json::from_value::<PathBuf>(policy.clone()).is_err());
        let mut recovered = reload_publication(&session);
        let receipt = recovered.recipe.cargo_stdout.clone().unwrap();
        let stdout = receipt.read().unwrap();
        recovered
            .install_cargo_artifact_evidence(&stdout, &receipt.remote_root)
            .unwrap();
        let Some(CallerJsonPolicy::PackagesV1 { packages, .. }) =
            &mut recovered.recipe.caller_json_policy
        else {
            panic!("package selection lost during reload");
        };
        *packages = BTreeSet::from(["other".to_owned()]);
        let error = recovered
            .install_cargo_artifact_evidence(&stdout, &receipt.remote_root)
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("unrequested package"),
            "{error:#}"
        );
        assert_eq!(recovered.writer.snapshot().recovery.unwrap(), stored);
        assert!(
            recovered
                .recipe
                .phases
                .iter()
                .all(|phase| phase.published.is_empty())
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn caller_cargo_json_bundle_recovers_retained_descendant_copies() {
        let _guard = test_guard!();
        for custom_target in [false, true] {
            let (_directory, mut session) =
                caller_delivery_fixture_with_bundle(true, custom_target, true);
            let index = session.recipe.phases.len() - 1;
            let phase = session.recipe.phases[index].clone();
            let bundle = PathBuf::from(if custom_target {
                "lean/app.dSYM"
            } else {
                "target/lean/app.dSYM"
            });
            let contract = phase.cargo_outputs.as_ref().unwrap();
            assert!(contract.required_directories.contains(&bundle));
            assert!(!contract.required_files.contains(&bundle));
            let stage = session.stage(index);
            session.publish(&phase.name).await.unwrap();
            assert!(!session.recipe.phases[index].published.contains_key(&bundle));
            session.returned(0).unwrap();
            let stdout = session.caller_cargo_json().await.unwrap();
            let delivery = session.recipe.caller_delivery.clone().unwrap();
            assert_eq!(delivery.files.len(), 5);
            let library = bundle.parent().unwrap().join("examples/libplugin.a");
            assert!(delivery.files.contains_key(&library));
            assert!(!delivery.files.contains_key(&bundle));
            for line in std::str::from_utf8(&stdout).unwrap().lines() {
                let record: serde_json::Value = serde_json::from_str(line).unwrap();
                if record["target"]["name"] == "app" {
                    let filenames = record["filenames"].as_array().unwrap();
                    assert!(
                        filenames.contains(&serde_json::json!(delivery.output_root.join(&bundle)))
                    );
                    assert!(delivery.output_root.join(&bundle).is_dir());
                } else if record["target"]["name"] == "plugin" {
                    assert!(record["executable"].is_null());
                    assert_eq!(
                        record["filenames"],
                        serde_json::json!([delivery.output_root.join(&library)])
                    );
                    assert_eq!(
                        record["rch"]["file_blake3"][library.to_str().unwrap()],
                        blake3::hash(b"static library bytes").to_hex().to_string()
                    );
                }
            }
            session.persist_tree_retirement(Some(true)).unwrap();
            session.pair_released().unwrap();
            session.sources_released().unwrap();
            session.retired().unwrap();
            session.writer.record_exit(0).unwrap();
            session.writer.acknowledge_terminal().unwrap();
            assert!(!stage.exists());
            for relative in delivery.files.keys() {
                std::fs::write(phase.local.join(relative), b"a later build's bytes").unwrap();
            }
            let recovered = reload_publication(&session);
            let (exit, recovered_stdout, _) =
                recover_job_cargo_json(&recovered.writer).await.unwrap();
            assert_eq!(exit, 0);
            assert_eq!(recovered_stdout.as_deref(), Some(stdout.as_slice()));
            assert_eq!(
                std::fs::read(delivery.output_root.join(&library)).unwrap(),
                b"static library bytes"
            );
            assert_eq!(
                std::fs::read(
                    delivery
                        .output_root
                        .join(&bundle)
                        .join("Contents/Info.plist")
                )
                .unwrap(),
                b"bundle metadata"
            );
            assert_eq!(
                std::fs::read(
                    delivery
                        .output_root
                        .join(&bundle)
                        .join("Contents/Resources/DWARF/app")
                )
                .unwrap(),
                b"debug symbols"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn clean_overlay_subdirectory_caller_json_recovers_ancestor_source_mapping() {
        let _guard = test_guard!();
        let (_directory, mut session) = caller_delivery_fixture(false, true);
        let source_root = session.recipe.project_root.clone();
        let cwd = source_root.join("nested/src");
        std::fs::create_dir_all(&cwd).unwrap();
        session.recipe.project_root = cwd.clone();
        let remote_source = session.recipe.caller_json_policy.as_ref().unwrap().root();
        let project = session
            .recipe
            .phases
            .iter_mut()
            .find(|phase| phase.name == "project")
            .unwrap();
        project.local = cwd.clone();
        project.remote = remote_source
            .join("nested/src")
            .to_str()
            .unwrap()
            .to_owned();
        session.persist().unwrap();
        let mut recovered = reload_publication(&session);
        assert_eq!(recovered.recipe.project_root, cwd);
        assert_eq!(recovered.recipe.caller_local_source_root(), source_root);
        let receipt = recovered.recipe.cargo_stdout.clone().unwrap();
        recovered
            .install_cargo_artifact_evidence(&receipt.read().unwrap(), &receipt.remote_root)
            .unwrap();
        recovered.publish("custom-target").await.unwrap();
        recovered.returned(0).unwrap();
        let projected = recovered.caller_cargo_json().await.unwrap();
        for line in std::str::from_utf8(&projected).unwrap().lines() {
            let record: serde_json::Value = serde_json::from_str(line).unwrap();
            if record["reason"] == "compiler-artifact" {
                assert_eq!(
                    record["manifest_path"],
                    serde_json::json!(source_root.join("Cargo.toml"))
                );
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn legacy_cargo_diagnostics_without_a_nonce_replay_the_verified_log_verbatim() {
        let _guard = test_guard!();
        let (_directory, mut session) = caller_delivery_fixture(true, false);
        session.recipe.cargo_diagnostic_filter = None;
        session.persist().unwrap();
        let raw = session
            .recipe
            .cargo_stderr
            .as_ref()
            .unwrap()
            .read()
            .unwrap();
        assert!(String::from_utf8_lossy(&raw).contains("_DISK_USAGE:"));
        session.publish("project").await.unwrap();
        session.returned(0).unwrap();
        let expected = session.caller_cargo_json().await.unwrap();
        session.persist_tree_retirement(Some(true)).unwrap();
        session.pair_released().unwrap();
        session.sources_released().unwrap();
        session.retired().unwrap();
        session.writer.record_exit(0).unwrap();
        session.writer.acknowledge_terminal().unwrap();
        let recovered = reload_publication(&session);
        let (exit, stdout, stderr) = recover_job_cargo_json(&recovered.writer).await.unwrap();
        assert_eq!(exit, 0);
        assert_eq!(stdout, Some(expected));
        assert_eq!(stderr, raw);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn terminal_cargo_json_recovery_uses_delivery_outside_original_stage() {
        let _guard = test_guard!();
        let (_directory, mut session) = caller_delivery_fixture(true, false);
        let writer = session.writer.clone();
        let local = session.recipe.project_root.clone();
        let stage = session.stage(0);
        let stdout = session
            .recipe
            .cargo_stdout
            .as_ref()
            .unwrap()
            .read()
            .unwrap();
        let stderr = b"complete compiler diagnostics\n";
        let stderr_path = session.recipe.cargo_stderr.as_ref().unwrap().path.clone();
        let supervisor_log = std::fs::read(&stderr_path).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&supervisor_log)
                .matches("_DISK_USAGE:")
                .count(),
            2
        );
        session.publish("project").await.unwrap();
        session.returned(0).unwrap();
        let expected_stdout = session.caller_cargo_json().await.unwrap();
        session.persist_tree_retirement(Some(true)).unwrap();
        session.pair_released().unwrap();
        session.sources_released().unwrap();
        session.retired().unwrap();
        writer.record_exit(0).unwrap();
        writer.acknowledge_terminal().unwrap();

        let producer = session.recipe.cargo_stdout.as_ref().unwrap().path.clone();
        let delivery = session.recipe.caller_delivery.as_ref().unwrap().clone();
        let original_stage = stage.parent().unwrap().to_owned();
        for retained in [
            &producer,
            &stderr_path,
            &delivery.path,
            &delivery.output_root,
        ] {
            assert!(!retained.starts_with(&original_stage));
        }
        assert_eq!(delivery.files.len(), 2);
        // A successful retained delivery releases its local stage at
        // retirement (bd-ra5aw, owner decision 2026-10-30), so recovery below
        // must work from the copies outside it.
        assert!(!stage.exists());
        assert!(original_stage.join(STAGING_OWNERSHIP_MARKER).is_file());
        for name in ["app", "helper"] {
            std::fs::write(
                local.join("target/lean").join(name),
                b"a later build's shared output",
            )
            .unwrap();
        }
        let recovered = reload_publication(&session);
        let journal = std::fs::read(&writer.path).unwrap();
        let (exit, recovered_stdout, recovered_stderr) =
            recover_job_cargo_json(&recovered.writer).await.unwrap();
        assert_eq!(exit, 0);
        assert_eq!(
            recovered_stdout.as_deref(),
            Some(expected_stdout.as_slice())
        );
        assert_eq!(recovered_stderr, stderr);
        assert_eq!(std::fs::read(&writer.path).unwrap(), journal);
        assert!(!stage.exists());
        assert!(original_stage.join(STAGING_OWNERSHIP_MARKER).is_file());
        assert_eq!(std::fs::read(producer).unwrap(), stdout);
        assert_eq!(std::fs::read(stderr_path).unwrap(), supervisor_log);
        assert_eq!(std::fs::read(&delivery.path).unwrap(), expected_stdout);
        for name in ["app", "helper"] {
            let relative = Path::new("target/lean").join(name);
            assert_eq!(
                std::fs::read(delivery.output_root.join(&relative)).unwrap(),
                name.as_bytes()
            );
            assert_eq!(
                std::fs::read(local.join(relative)).unwrap(),
                b"a later build's shared output"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn caller_cargo_delivery_uses_original_stage_after_shared_output_replacement() {
        let _guard = test_guard!();
        for retained_source in [false, true] {
            for custom_target in [false, true] {
                let (_directory, mut session) =
                    caller_delivery_fixture(retained_source, custom_target);
                let index = session.recipe.phases.len() - 1;
                assert_eq!(index, usize::from(custom_target));
                let stage = session.stage(index);
                let phase = session.recipe.phases[index].clone();
                session.publish(&phase.name).await.unwrap();
                // Ordinary jobs need the stage too: their first caller copy
                // has not yet crossed its durable delivery boundary.
                assert!(stage.is_dir());
                session.returned(0).unwrap();
                let published = session.recipe.phases[index].published.clone();
                assert_eq!(published.len(), 2);
                for relative in published.keys() {
                    std::fs::write(phase.local.join(relative), b"a later build's shared output")
                        .unwrap();
                }

                // Crash after durable returned(0), before the first caller
                // receipt. Recovery must finish from the same staged bytes.
                let mut recovered = reload_publication(&session);
                assert!(recovered.recipe.caller_delivery.is_none());
                let stdout = recovered.caller_cargo_json().await.unwrap();
                let delivery = recovered.recipe.caller_delivery.as_ref().unwrap();
                assert_eq!(delivery.files, published);
                assert_eq!(recovered.recipe.phases[index].published, published);
                assert_eq!(recovered.recipe.returned, Some(0));
                assert!(!recovered.recipe.retired);
                assert_eq!(
                    std::fs::read(stage.join("collector-source.c")).unwrap(),
                    b"private collector input"
                );
                for relative in published.keys() {
                    let expected = relative.file_name().unwrap().to_str().unwrap().as_bytes();
                    assert_eq!(std::fs::read(stage.join(relative)).unwrap(), expected);
                    assert_eq!(
                        std::fs::read(delivery.output_root.join(relative)).unwrap(),
                        expected
                    );
                    assert_eq!(
                        std::fs::read(phase.local.join(relative)).unwrap(),
                        b"a later build's shared output"
                    );
                }
                assert_eq!(
                    reload_publication(&recovered)
                        .caller_cargo_json()
                        .await
                        .unwrap(),
                    stdout
                );
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn caller_cargo_delivery_rejects_present_invalid_stage_without_shared_fallback() {
        let _guard = test_guard!();
        for invalid in [
            "changed-file",
            "missing-file",
            "symlink-file",
            "symlink-stage",
            "file-stage",
            "dangling-parent",
        ] {
            let (directory, mut session) = caller_delivery_fixture(true, false);
            session.publish("project").await.unwrap();
            session.returned(0).unwrap();
            let stage = session.stage(0);
            let source = stage.join("target/lean/app");
            let preserved = directory.join("preserved-stage-input");
            match invalid {
                "changed-file" => std::fs::write(&source, b"changed staged output").unwrap(),
                "missing-file" | "symlink-file" => {
                    std::fs::rename(&source, &preserved).unwrap();
                    if invalid == "symlink-file" {
                        std::os::unix::fs::symlink(&preserved, &source).unwrap();
                    }
                }
                "symlink-stage" | "file-stage" => {
                    std::fs::rename(&stage, &preserved).unwrap();
                    if invalid == "symlink-stage" {
                        std::os::unix::fs::symlink(&preserved, &stage).unwrap();
                    } else {
                        std::fs::write(&stage, b"not a staging directory").unwrap();
                    }
                }
                "dangling-parent" => {
                    let parent = stage.parent().unwrap();
                    std::fs::rename(parent, &preserved).unwrap();
                    std::os::unix::fs::symlink(directory.join("absent-target"), parent).unwrap();
                }
                _ => unreachable!(),
            }
            let before = std::fs::read(&session.writer.path).unwrap();
            let mut recovered = reload_publication(&session);
            let error = recovered.caller_cargo_json().await.unwrap_err();
            assert!(
                recovered.recipe.caller_delivery.is_none(),
                "{invalid}: {error:#}"
            );
            assert_eq!(std::fs::read(&session.writer.path).unwrap(), before);
            // Valid shared bytes cannot hide a corrupt or incomplete stage.
            for name in ["app", "helper"] {
                assert_eq!(
                    std::fs::read(session.recipe.project_root.join("target/lean").join(name))
                        .unwrap(),
                    name.as_bytes()
                );
            }
        }
    }

    /// bd-d4out: Cargo's JSON reply needs a copy of its own after the delivery
    /// is recorded. Where that copy failed, for example on a full disk, the job
    /// stayed open for good, also after its owner had given up its outputs.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_delivered_build_can_end_without_its_json_reply() {
        let _guard = test_guard!();
        let (_directory, mut session) = caller_delivery_fixture(true, false);
        session.publish("project").await.unwrap();
        session.returned(0).unwrap();
        // The first of two files can be copied, the second cannot.
        std::fs::write(session.stage(0).join("target/lean/helper"), b"changed").unwrap();
        // The worker's part is a unit input here.
        session.persist_tree_retirement(Some(true)).unwrap();
        session.pair_released().unwrap();
        session.sources_released().unwrap();
        let target = session.recipe.project_root.join("target");
        let entries = || {
            std::fs::read_dir(&target)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<BTreeSet<_>>()
        };
        let before = entries();
        for _ in 0..2 {
            let mut recovered = reload_publication(&session);
            let error = format!("{:#}", recovered.retire_returned().await.unwrap_err());
            assert!(error.contains("changed before stdout delivery"), "{error}");
            // A partial copy would use up the room that the next attempt needs.
            assert_eq!(entries(), before);
        }

        give_up_outputs(&session.writer, &[]).await.unwrap();
        let mut session = reload_publication(&session);
        assert!(session.recipe.outputs_given_up);
        session.retire_returned().await.unwrap();
        let journal = load_recipe(&session.writer).unwrap();
        assert!(journal.retired && journal.staging_released);
        // The outputs themselves had arrived, so the job ends with its own status.
        assert_eq!(journal.returned, Some(0));
        assert_eq!(entries(), before);
        for name in ["app", "helper"] {
            assert_eq!(
                std::fs::read(target.join("lean").join(name)).unwrap(),
                name.as_bytes()
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn caller_cargo_delivery_without_legacy_stage_requires_original_shared_bytes() {
        let _guard = test_guard!();
        for matching in [true, false] {
            let (directory, mut session) = caller_delivery_fixture(false, false);
            session.publish("project").await.unwrap();
            session.returned(0).unwrap();
            let stage = session.stage(0);
            let preserved = directory.join("preserved-legacy-stage");
            // Model an older ordinary recipe whose completed phase was
            // removed, while preserving every fixture byte for inspection.
            std::fs::rename(&stage, &preserved).unwrap();
            if !matching {
                std::fs::write(
                    session.recipe.project_root.join("target/lean/app"),
                    b"a later build's shared output",
                )
                .unwrap();
            }
            let before = std::fs::read(&session.writer.path).unwrap();
            let mut recovered = reload_publication(&session);
            let result = recovered.caller_cargo_json().await;
            if matching {
                result.unwrap();
                let delivery = recovered.recipe.caller_delivery.as_ref().unwrap();
                for name in ["app", "helper"] {
                    assert_eq!(
                        std::fs::read(delivery.output_root.join("target/lean").join(name)).unwrap(),
                        name.as_bytes()
                    );
                }
            } else {
                assert!(result.is_err());
                assert!(recovered.recipe.caller_delivery.is_none());
                assert_eq!(std::fs::read(&session.writer.path).unwrap(), before);
            }
            assert!(!stage.exists());
            for name in ["app", "helper"] {
                assert_eq!(
                    std::fs::read(preserved.join("target/lean").join(name)).unwrap(),
                    name.as_bytes()
                );
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cargo_no_run_delivers_every_real_named_test_and_bench_after_recovery() {
        use std::process::Stdio;
        use tokio::process::Command;

        for (kind, subcommand, selector, target_kind, custom_target) in [
            (CompilationKind::CargoTest, "test", "test", "test", false),
            (CompilationKind::CargoTest, "test", "test", "test", true),
            (
                CompilationKind::CargoBench,
                "bench",
                "bench",
                "bench",
                false,
            ),
            (CompilationKind::CargoBench, "bench", "bench", "bench", true),
        ] {
            let fixture = tempfile::tempdir().unwrap();
            let source = fixture.path().join("source project");
            for directory in ["src", "tests", "benches"] {
                std::fs::create_dir_all(source.join(directory)).unwrap();
            }
            std::fs::write(source.join("Cargo.toml"), concat!(
                "[package]\nname = \"rch_named_no_run_fixture\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
                "[workspace]\n",
                "[[test]]\nname = \"alpha\"\npath = \"tests/alpha.rs\"\n",
                "[[test]]\nname = \"beta\"\npath = \"tests/beta.rs\"\n",
                "[[bench]]\nname = \"alpha\"\npath = \"benches/alpha.rs\"\nharness = false\n",
                "[[bench]]\nname = \"beta\"\npath = \"benches/beta.rs\"\nharness = false\n",
                "[profile.contract-fixture]\ninherits = \"dev\"\ndebug = 0\n",
            )).unwrap();
            std::fs::write(source.join("src/lib.rs"), "pub fn answer() -> u8 { 42 }\n").unwrap();
            for name in ["alpha", "beta"] {
                std::fs::write(
                    source.join("tests").join(format!("{name}.rs")),
                    format!("#[test] fn {name}_must_not_run() {{ panic!(\"no-run executed a test\"); }}\n"),
                ).unwrap();
                std::fs::write(
                    source.join("benches").join(format!("{name}.rs")),
                    "fn main() { panic!(\"no-run executed a benchmark\"); }\n",
                )
                .unwrap();
            }
            let remote_target = if custom_target {
                fixture.path().join("worker target")
            } else {
                source.join("target")
            };
            let remote_root = if custom_target {
                &remote_target
            } else {
                &source
            };
            let command = format!(
                "cargo {subcommand} --no-run --{selector} alpha --{selector} beta --profile contract-fixture --offline --jobs=1"
            );
            let capture = CargoOutputCapture::for_command(Some(kind), &command).unwrap();
            let instrumented = capture.execution_command(&command);
            let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
            let mut compile = Command::new(cargo);
            compile
                .current_dir(&source)
                .args(instrumented.split_ascii_whitespace().skip(1))
                // The live command pins build.build-dir into the worker output
                // tree. Exercise the real new layout, including executable
                // files beneath normally excluded build-cache directories.
                .arg("--config")
                .arg(format!(
                    "build.build-dir={}",
                    serde_json::to_string(remote_target.to_str().unwrap()).unwrap()
                ))
                .env("CARGO_HOME", fixture.path().join("cargo-home"))
                .env("CARGO_TARGET_DIR", &remote_target)
                .env_remove("RUSTC_WRAPPER")
                .env_remove("RUSTC_WORKSPACE_WRAPPER")
                .env_remove("RUSTFLAGS")
                .env_remove("CARGO_ENCODED_RUSTFLAGS")
                .env_remove("CARGO_BUILD_TARGET")
                .env_remove("CARGO_BUILD_TARGET_DIR")
                .env_remove("CARGO_BUILD_BUILD_DIR")
                .env_remove("CARGO_MAKEFLAGS")
                .env_remove("MAKEFLAGS")
                .stdin(Stdio::null())
                .kill_on_drop(true);
            let mut completed_stdout = Vec::new();
            for warm in [false, true] {
                let output = tokio::time::timeout(Duration::from_secs(90), compile.output())
                    .await
                    .expect("owned no-run Cargo fixture timed out")
                    .expect("Cargo is required for the named no-run delivery regression");
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let records: Vec<serde_json::Value> = std::str::from_utf8(&output.stdout)
                    .unwrap()
                    .lines()
                    .filter_map(|line| serde_json::from_str(line).ok())
                    .filter(|record: &serde_json::Value| {
                        record["reason"] == "compiler-artifact"
                            && record["target"]["kind"] == serde_json::json!([target_kind])
                    })
                    .collect();
                assert_eq!(records.len(), 2, "both requested targets must be emitted");
                assert!(records.iter().all(|record| record["fresh"] == warm));
                let contract = capture.parse_receipt(&output.stdout, remote_root).unwrap();
                assert_eq!(contract.required_files.len(), 2);
                assert!(
                    contract
                        .required_files
                        .iter()
                        .all(|path| { path.components().any(|part| part.as_os_str() == "build") }),
                    "fixture must exercise the managed build directory: {contract:?}"
                );
                completed_stdout = output.stdout;
            }

            let (_local_owner, _stage_owner, mut session) =
                captured_publication_fixture(kind, &command, remote_root, custom_target);
            session
                .install_cargo_artifact_evidence(&completed_stdout, remote_root)
                .unwrap();
            let mut session = reload_publication(&session);
            let phase = &session.recipe.phases[0];
            let required = phase.cargo_outputs.as_ref().unwrap().required_files.clone();
            let patterns = phase.patterns.clone();
            let name = phase.name.clone();
            let local = phase.local.clone();
            let stage = session.stage(0);
            let missing = required.iter().next_back().unwrap();
            for relative in &required {
                std::fs::create_dir_all(local.join(relative).parent().unwrap()).unwrap();
                std::fs::write(local.join(relative), b"previous local executable").unwrap();
            }
            let source_sentinel = local.join("source.rs");
            std::fs::write(&source_sentinel, b"local source remains owned locally").unwrap();
            for complete_transfer in [false, true] {
                let mut transfer = Command::new("rsync");
                transfer.args(["-a", "--checksum", "--safe-links", "--prune-empty-dirs"]);
                if !complete_transfer {
                    // Simulate a successful but incomplete artifact transfer.
                    // The other executable makes the old nonempty gate pass.
                    transfer.arg(format!("--exclude=/{}", missing.display()));
                }
                for rule in crate::transfer::priority_rsync_includes(&patterns) {
                    transfer.arg(format!("--include={rule}"));
                }
                for pattern in &patterns {
                    if let Some(excluded) = pattern.strip_prefix("- ") {
                        transfer.arg(format!("--exclude={excluded}"));
                    }
                }
                transfer.arg("--include=*/");
                for pattern in &patterns {
                    if !pattern.starts_with("- ") {
                        transfer.arg(format!(
                            "--include=/{}",
                            pattern.strip_prefix("+ ").unwrap_or(pattern)
                        ));
                    }
                }
                transfer
                    .arg("--exclude=*")
                    .arg(format!("{}/", remote_root.display()))
                    .arg(format!("{}/", stage.display()))
                    .stdin(Stdio::null())
                    .kill_on_drop(true);
                let copied = tokio::time::timeout(Duration::from_secs(15), transfer.output())
                    .await
                    .expect("owned no-run rsync fixture timed out")
                    .expect("rsync is required for the named no-run delivery regression");
                assert!(copied.status.success(), "{copied:?}");
                if !complete_transfer {
                    assert!(
                        required
                            .iter()
                            .any(|relative| stage.join(relative).is_file())
                    );
                    assert!(!stage.join(missing).exists());
                    let journal = std::fs::read(&session.writer.path).unwrap();
                    assert!(session.publish(&name).await.is_err());
                    assert_eq!(std::fs::read(&session.writer.path).unwrap(), journal);
                    assert!(session.returned(0).is_err());
                    for relative in &required {
                        assert_eq!(
                            std::fs::read(local.join(relative)).unwrap(),
                            b"previous local executable"
                        );
                    }
                    session = reload_publication(&session);
                } else {
                    session.publish(&name).await.unwrap();
                    session.returned(0).unwrap();
                    for relative in &required {
                        assert_eq!(
                            std::fs::read(local.join(relative)).unwrap(),
                            std::fs::read(remote_root.join(relative)).unwrap()
                        );
                    }
                    let restored = reload_publication(&session);
                    assert_eq!(restored.recipe.returned, Some(0));
                    assert!(restored.recipe.phases[0].complete);
                }
                assert_eq!(
                    std::fs::read(&source_sentinel).unwrap(),
                    b"local source remains owned locally"
                );
            }
        }
    }

    #[tokio::test]
    async fn cargo_missing_named_bin_preserves_all_outputs_until_disk_reloaded_retry() {
        for custom_target in [false, true] {
            let remote = tempfile::tempdir().unwrap();
            let outputs = remote
                .path()
                .join(if custom_target { "lean" } else { "target/lean" });
            std::fs::create_dir_all(&outputs).unwrap();
            std::fs::write(outputs.join("app"), b"new app executable").unwrap();
            std::fs::write(outputs.join("helper"), b"new helper executable").unwrap();
            assert_cargo_fixture_publication(
                CompilationKind::CargoBuild,
                "cargo build --bin app --bin helper --profile lean",
                &cargo_bin_receipt(remote.path(), custom_target),
                remote.path(),
                custom_target,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn cargo_awaiting_receipt_cannot_publish_or_report_success_and_retains_failure_stage() {
        let remote = tempfile::tempdir().unwrap();
        let (_directory, _stage_owner, session) = captured_publication_fixture(
            CompilationKind::CargoBuild,
            "cargo build --bin app --bin helper --profile lean",
            remote.path(),
            false,
        );
        let mut session = reload_publication(&session);
        let stage = session.stage(0);
        std::fs::create_dir_all(stage.join("target/lean")).unwrap();
        std::fs::write(stage.join("target/lean/app"), b"new app").unwrap();
        let before = std::fs::read(&session.writer.path).unwrap();
        assert!(session.publish("project").await.is_err());
        assert!(session.returned(0).is_err());
        assert!(
            !session.recipe.phases[0]
                .local
                .join("target/lean/app")
                .exists()
        );
        assert_eq!(std::fs::read(&session.writer.path).unwrap(), before);
        session.returned(EXIT_ARTIFACT_TRANSFER_FAILED).unwrap();
        session.sources_released().unwrap();
        session.retired().unwrap();
        assert!(session.retain_failed_delivery_evidence());
        assert_eq!(
            std::fs::read(stage.join("target/lean/app")).unwrap(),
            b"new app"
        );
        let retired = reload_publication(&session);
        assert!(retired.recipe.retired);
        assert!(!retired.recipe.phases[0].complete);
        assert_eq!(retired.recipe.returned, Some(EXIT_ARTIFACT_TRANSFER_FAILED));
    }

    #[test]
    fn cargo_invalid_evidence_cannot_expand_policy_or_replace_sources() {
        let remote = tempfile::tempdir().unwrap();
        let (_directory, _stage_owner, mut session) = captured_publication_fixture(
            CompilationKind::CargoBuild,
            "cargo build --bin app --bin helper --profile lean",
            remote.path(),
            false,
        );
        let before = std::fs::read(&session.writer.path).unwrap();
        let patterns = session.recipe.phases[0].patterns.clone();
        let receipt = cargo_bin_receipt(remote.path(), false);
        let finished_start = receipt[..receipt.len() - 1]
            .iter()
            .rposition(|byte| *byte == b'\n')
            .unwrap()
            + 1;
        let missing_finished = &receipt[..finished_start];
        let error = session
            .install_cargo_artifact_evidence(missing_finished, remote.path())
            .unwrap_err();
        assert!(error.is::<CargoOutputContractRejected>());
        let forged = String::from_utf8(cargo_bin_receipt(remote.path(), false))
            .unwrap()
            .replace("target/lean/app", "Cargo.toml");
        assert!(
            session
                .install_cargo_artifact_evidence(forged.as_bytes(), remote.path())
                .is_err()
        );
        assert_eq!(session.recipe.phases[0].patterns, patterns);
        assert!(session.recipe.phases[0].cargo_outputs.is_none());
        assert_eq!(std::fs::read(&session.writer.path).unwrap(), before);
    }

    #[cfg(unix)]
    #[test]
    fn pending_diagnostics_keep_the_confirmed_exit_when_the_held_journal_is_read_only() {
        use std::os::unix::fs::PermissionsExt;

        let (directory, mut writer, _) = retained_preparation_fixture();
        let mut recipe = load_recipe(&writer).unwrap();
        recipe.prepared = true;
        recipe.execution_started = true;
        recipe.exit_code = Some(101);
        writer.recovery_ownership = Some(Arc::new(
            recovery_owner::acquire_gate(&writer.path).unwrap(),
        ));
        writer
            .set_recovery(recipe.storage_value().unwrap())
            .unwrap();
        let before = std::fs::read(&writer.path).unwrap();
        let snapshot = writer.snapshot();
        assert!(writer.pending_delivery(101));

        // A privileged worker may write through 0500. Check the same
        // directory independently before predicting the result of openat.
        let permissions = std::fs::metadata(&directory).unwrap().permissions();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o500)).unwrap();
        let control = std::fs::File::create_new(directory.join("write-probe"));
        let saved = writer.record_exit(101);
        std::fs::set_permissions(&directory, permissions).unwrap();
        match control {
            Err(error) => {
                assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
                let failure = saved.unwrap_err();
                let io = failure.downcast_ref::<std::io::Error>().unwrap();
                assert_eq!(io.kind(), error.kind());
                assert_eq!(writer.snapshot(), snapshot);
                assert_eq!(std::fs::read(&writer.path).unwrap(), before);
                writer.record_exit(101).unwrap();
            }
            Ok(_) => saved.unwrap(),
        }
        assert!(writer.pending_delivery(101));
        assert!(!writer.pending_delivery(0));
        let durable = DurableLeaseWriter::read_journal(&writer.path, &writer.wrapper_id()).unwrap();
        assert_eq!(durable.exit_code, Some(101));
        assert!(!durable.terminal_acknowledged);
    }

    #[cfg(unix)]
    #[test]
    fn pending_diagnostics_keep_the_completed_attempt_across_cargo_journal_write_failures() {
        let (directory, mut session) = caller_delivery_fixture(false, false);
        // Model the completed command before either stream is collected.
        // The journal and both retained stream files use real I/O.
        session.recipe.exit_code = Some(101);
        session.recipe.cargo_stdout = None;
        session.recipe.cargo_stderr = None;
        session.recipe.phases[0].cargo_outputs = None;
        session.persist().unwrap();
        let journal = session.writer.path.clone();
        let policy = session.recipe.caller_json_policy.as_ref().unwrap();
        let root = policy.root().to_owned();
        let stderr = b"compiler diagnostics\n";
        let stdout = b"{\"reason\":\"build-finished\",\"success\":false}\n";
        for stream in ["stderr", "stdout"] {
            let before = std::fs::read(&journal).unwrap();
            let mut blocked = reload_publication(&session);
            // A private lease file cannot be published over a directory,
            // including under privileged worker accounts.
            blocked.writer.path = directory.clone();
            let retain = |attempt: &mut RecoverySession| match stream {
                "stderr" => attempt.retain_cargo_stderr(stderr, 101),
                _ => attempt.retain_cargo_stdout(stdout, &root, Some(root.as_path()), 101),
            };
            let error = retain(&mut blocked).unwrap_err();
            assert!(!error.is::<CargoOutputContractRejected>());
            assert_eq!(std::fs::read(&journal).unwrap(), before);
            assert!(blocked.writer.pending_delivery(101));
            assert!(!blocked.writer.pending_delivery(0));
            assert!(!blocked.writer.snapshot().terminal_acknowledged);
            assert!(blocked.recipe.cargo_stdout.is_none());
            assert_eq!(blocked.recipe.cargo_stderr.is_some(), stream == "stdout");
            let mut resumed = reload_publication(&session);
            retain(&mut resumed).unwrap();
            session = reload_publication(&resumed);
        }
        assert_eq!(session.failed_cargo_stdout().unwrap(), stdout);
        let retained = session.recipe.cargo_stderr.as_ref().unwrap();
        assert_eq!(retained.read().unwrap(), stderr);
        session.returned(101).unwrap();
        assert!(!session.writer.pending_delivery(101));
        assert!(session.writer.acknowledge_terminal().is_err());
    }

    #[test]
    fn cargo_evidence_journal_failure_remains_retryable_and_cannot_authorize_publication() {
        let remote = tempfile::tempdir().unwrap();
        let (directory, _stage_owner, mut session) = captured_publication_fixture(
            CompilationKind::CargoBuild,
            "cargo build --bin app --bin helper --profile lean",
            remote.path(),
            false,
        );
        let journal = session.writer.path.clone();
        let before = std::fs::read(&journal).unwrap();
        // Atomic publication cannot replace a directory with the lease file.
        // This is a real filesystem failure, not an invalid Cargo receipt.
        session.writer.path = directory.path().to_owned();
        let error = session
            .install_cargo_artifact_evidence(
                &cargo_bin_receipt(remote.path(), false),
                remote.path(),
            )
            .unwrap_err();
        assert!(!error.is::<CargoOutputContractRejected>());
        assert!(session.needs_cargo_artifact_evidence());
        assert_eq!(std::fs::read(journal).unwrap(), before);
    }

    #[tokio::test]
    async fn recovery_publication_refuses_retained_or_pending_source_before_any_write() {
        for pending in [false, true] {
            let (_directory, _stage_owner, mut session) = publication_fixture();
            let local = session.recipe.project_root.clone();
            let stage = session.stage(0);
            let original = b"int main(void) { return 0; }\n";
            let remote = b"changed source from an earlier collector\n";
            std::fs::write(local.join("main.c"), original).unwrap();
            session.recipe.phases[0].baseline.insert(
                PathBuf::from("main.c"),
                fingerprint(&local.join("main.c")).unwrap().unwrap(),
            );
            std::fs::create_dir(stage.join("build")).unwrap();
            std::fs::write(stage.join("build/app"), b"valid artifact").unwrap();
            let retained = if pending {
                let temporary = local.join(format!(".rch-return-{}", session.recipe.identity));
                std::fs::write(&temporary, remote).unwrap();
                session.recipe.phases[0].pending = Some((
                    PathBuf::from("main.c"),
                    fingerprint(&temporary).unwrap().unwrap(),
                ));
                temporary
            } else {
                let retained = stage.join("main.c");
                std::fs::write(&retained, remote).unwrap();
                retained
            };
            session.persist().unwrap();
            let journal = std::fs::read(&session.writer.path).unwrap();

            let published = session.publish("project").await;
            // Source is never overwritten.
            assert_eq!(std::fs::read(local.join("main.c")).unwrap(), original);
            if pending {
                // The refused publication keeps its journaled copy for a retry.
                assert_eq!(std::fs::read(&retained).unwrap(), remote);
                // An interrupted write of an out-of-policy path cannot be
                // finished or skipped: refuse before any write.
                assert!(published.is_err());
                assert!(!local.join("build/app").exists());
                assert_eq!(std::fs::read(&session.writer.path).unwrap(), journal);
                assert!(session.recipe.phases[0].published.is_empty());
            } else {
                // A retained out-of-policy file is skipped, not fatal: the
                // job's real outputs still publish, so recovery can retire
                // and release the worker-side source claim.
                published.unwrap();
                assert_eq!(
                    std::fs::read(local.join("build/app")).unwrap(),
                    b"valid artifact"
                );
                assert!(
                    !session.recipe.phases[0]
                        .published
                        .contains_key(&PathBuf::from("main.c"))
                );
                // Completion drops the stage, retained copy included; it was
                // never published and nothing reads it again.
                assert!(!stage.exists());
            }
        }
    }

    #[tokio::test]
    async fn publication_overwrites_outputs_another_job_replaced_after_preparation() {
        // Dispatchers share one CARGO_TARGET_DIR: between this job's
        // preparation snapshot and its publication, another job may replace
        // the same output. That is not an ownership conflict; publishing must
        // re-baseline under the publication lock and write, not refuse.
        let (_directory, _stage_owner, mut session) = publication_fixture();
        let local = session.recipe.project_root.clone();
        let stage = session.stage(0);
        std::fs::create_dir(local.join("build")).unwrap();
        std::fs::write(local.join("build/app"), b"snapshot at preparation").unwrap();
        session.recipe.phases[0].baseline.insert(
            PathBuf::from("build/app"),
            fingerprint(&local.join("build/app")).unwrap().unwrap(),
        );
        std::fs::write(local.join("build/app"), b"written by a concurrent job").unwrap();
        std::fs::create_dir(stage.join("build")).unwrap();
        std::fs::write(stage.join("build/app"), b"this job's output").unwrap();
        session.persist().unwrap();

        session.publish("project").await.unwrap();
        assert_eq!(
            std::fs::read(local.join("build/app")).unwrap(),
            b"this job's output"
        );
        assert!(session.recipe.phases[0].complete);
        assert!(
            !stage.exists(),
            "a completed publication must not keep its duplicate stage"
        );
    }

    /// The output root may sit behind system symlinks (macOS `/tmp`, `/var`,
    /// a symlinked `/data`): publication must accept that root, while a
    /// symlink BELOW it, which could redirect a write, is still refused.
    #[cfg(unix)]
    #[tokio::test]
    async fn publication_accepts_symlinked_root_but_refuses_symlinks_inside_it() {
        let (directory, _stage_owner, mut session) = publication_fixture();
        let real = directory.path().join("real-target");
        std::fs::create_dir(&real).unwrap();
        let link = directory.path().join("linked-target");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        session.recipe.phases[0].local = link;
        let stage = session.stage(0);
        std::fs::create_dir(stage.join("build")).unwrap();
        std::fs::write(stage.join("build/app"), b"output").unwrap();
        session.persist().unwrap();
        session.publish("project").await.unwrap();
        assert_eq!(std::fs::read(real.join("build/app")).unwrap(), b"output");

        let (directory, _stage_owner, mut session) = publication_fixture();
        let local = session.recipe.project_root.clone();
        let elsewhere = directory.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, local.join("build")).unwrap();
        let stage = session.stage(0);
        std::fs::create_dir(stage.join("build")).unwrap();
        std::fs::write(stage.join("build/app"), b"output").unwrap();
        session.persist().unwrap();
        assert!(session.publish("project").await.is_err());
        assert!(!elsewhere.join("app").exists());
    }

    #[tokio::test]
    async fn publication_lock_is_released_between_publications() {
        let (_directory, _stage_owner, session) = publication_fixture();
        let root = session.recipe.project_root.clone();
        let first = lock_output_root(&root).await.unwrap();
        // Simulate a concurrent fork() in another thread holding a duplicated
        // open-file-description fd before execve() closes O_CLOEXEC handles.
        let inherited_pre_exec = first.0.try_clone().unwrap();
        drop(first);
        // A second wrapper can publish into the same root immediately because
        // Drop explicitly issues flock(LOCK_UN) on the open file description.
        let _second = tokio::time::timeout(Duration::from_millis(250), lock_output_root(&root))
            .await
            .expect("OutputRootLock drop must release flock even with a duplicated descriptor")
            .unwrap();
        drop(inherited_pre_exec);
    }

    /// Keep a real kernel lock held independently of the Tokio reactor. The
    /// watchdog makes a regression to a blocking wait fail in seconds instead
    /// of hanging the test for the production ten-minute publication budget.
    fn hold_publication_lock(
        lock: OutputRootLock,
    ) -> (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>) {
        let (release, released) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let _ = released.recv_timeout(Duration::from_secs(2));
            drop(lock);
        });
        (release, holder)
    }

    #[cfg(unix)]
    #[test]
    fn publication_identity_resolves_symlinks_before_parent_components_without_creating_outputs() {
        let directory = tempfile::tempdir().unwrap();
        let real = directory.path().join("real");
        std::fs::create_dir_all(real.join("nested")).unwrap();
        let alias = directory.path().join("alias");
        std::os::unix::fs::symlink(real.join("nested"), &alias).unwrap();
        let expected = std::fs::canonicalize(&real).unwrap().join("target");
        for path in [
            real.join("target"),
            alias.join("../target"),
            alias.join("missing/../../target"),
        ] {
            assert_eq!(output_lock_root_identity(&path).unwrap(), expected);
        }
        assert!(!real.join("target").exists());
        assert!(!real.join("nested/missing").exists());

        let dangling = directory.path().join("dangling");
        std::os::unix::fs::symlink(directory.path().join("absent"), &dangling).unwrap();
        assert!(output_lock_root_identity(&dangling.join("target")).is_err());
        std::fs::write(real.join("file"), b"not a directory").unwrap();
        assert!(output_lock_root_identity(&real.join("file/../target")).is_err());
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn symlinked_and_canonical_output_roots_share_publication_ownership() {
        let (directory, _stage_owner, session) = publication_fixture();
        let root = session.recipe.project_root.clone();
        let alias = directory.path().join("output-alias");
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        let lock = lock_output_root(&root).await.unwrap();
        let (release, holder) = hold_publication_lock(lock);
        let alias_lock =
            tokio::time::timeout(Duration::from_millis(25), lock_output_root(&alias)).await;
        let _ = release.send(());
        holder.join().unwrap();
        assert!(
            alias_lock.is_err(),
            "path alias bypassed the existing publication owner"
        );
        let _after_release = lock_output_root(&alias).await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn missing_output_root_keeps_its_lock_when_another_job_creates_the_directory() {
        let directory = tempfile::tempdir().unwrap();
        let real = directory.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let alias = directory.path().join("alias");
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let root = real.join("new-target/profile");
        let aliased_root = alias.join("new-target/profile");
        let lock = lock_output_root(&aliased_root).await.unwrap();
        assert!(
            !root.exists(),
            "lock discovery created the caller's output tree"
        );
        let (release, holder) = hold_publication_lock(lock);
        std::fs::create_dir_all(&root).unwrap();
        let created_lock =
            tokio::time::timeout(Duration::from_millis(25), lock_output_root(&root)).await;
        let _ = release.send(());
        holder.join().unwrap();
        assert!(
            created_lock.is_err(),
            "creating the output tree changed its ownership identity"
        );
        let _after_release = lock_output_root(&root).await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn retargeted_output_alias_refuses_publication_and_retains_the_journal() {
        let (directory, _stage_owner, mut session) = publication_fixture();
        let original = session.recipe.project_root.clone();
        let replacement = directory.path().join("other-output");
        std::fs::create_dir(&replacement).unwrap();
        let alias = directory.path().join("output-alias");
        std::os::unix::fs::symlink(&original, &alias).unwrap();
        session.recipe.phases[0].local = alias.clone();
        let stage = session.stage(0);
        std::fs::create_dir(stage.join("build")).unwrap();
        std::fs::write(stage.join("build/app"), b"completed remote output").unwrap();
        session.persist().unwrap();
        let before = std::fs::read(&session.writer.path).unwrap();
        let lock = lock_output_root(&original).await.unwrap();
        let (release, holder) = hold_publication_lock(lock);
        let mut publication = Box::pin(session.publish("project"));
        // Borrow the future so the first deadline leaves its original lock
        // identity pending, then retarget the alias before ownership arrives.
        assert!(
            tokio::time::timeout(Duration::from_millis(25), &mut publication)
                .await
                .is_err()
        );
        std::fs::rename(&alias, directory.path().join("previous-output-alias")).unwrap();
        std::os::unix::fs::symlink(&replacement, &alias).unwrap();
        let _ = release.send(());
        holder.join().unwrap();
        let error = tokio::time::timeout(Duration::from_secs(1), publication)
            .await
            .expect("publication did not resume after its original owner released the lock")
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("output root changed while waiting")
        );
        assert_eq!(std::fs::read(&session.writer.path).unwrap(), before);
        assert!(!original.join("build/app").exists());
        assert!(!replacement.join("build/app").exists());
        assert_eq!(
            std::fs::read(stage.join("build/app")).unwrap(),
            b"completed remote output"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn publication_deadline_keeps_staged_outputs_and_journal_for_same_job_retry() {
        let (_directory, _stage_owner, mut session) = publication_fixture();
        let local = session.recipe.project_root.clone();
        let stage = session.stage(0);
        std::fs::create_dir(local.join("build")).unwrap();
        std::fs::write(local.join("build/app"), b"previous output").unwrap();
        std::fs::create_dir(stage.join("build")).unwrap();
        std::fs::write(stage.join("build/app"), b"completed remote output").unwrap();
        session.persist().unwrap();
        let before = std::fs::read(&session.writer.path).unwrap();
        let lock = lock_output_root(&local).await.unwrap();
        let (release, holder) = hold_publication_lock(lock);

        // This is the same cancellation boundary as jobs recover's deadline:
        // dropping the wait must not begin publication or retire ownership.
        let publication =
            tokio::time::timeout(Duration::from_millis(25), session.publish("project")).await;
        let _ = release.send(());
        holder.join().unwrap();
        assert!(
            publication.is_err(),
            "contended publication blocked its caller's deadline"
        );
        assert_eq!(std::fs::read(&session.writer.path).unwrap(), before);
        assert_eq!(
            std::fs::read(local.join("build/app")).unwrap(),
            b"previous output"
        );
        assert_eq!(
            std::fs::read(stage.join("build/app")).unwrap(),
            b"completed remote output"
        );
        assert!(!session.recipe.phases[0].complete);
        assert!(session.recipe.phases[0].pending.is_none());
        assert!(session.recipe.phases[0].published.is_empty());
        assert!(!session.recipe.sources_released);

        // Resume from the retained disk journal, not the cancelled future's
        // in-memory session. Only the already-staged bytes are published.
        let writer = DurableLeaseWriter {
            path: session.writer.path.clone(),
            recovery_ownership: None,
            lease: Arc::new(Mutex::new(serde_json::from_slice(&before).unwrap())),
        };
        let mut resumed = RecoverySession {
            recipe: load_recipe(&writer).unwrap(),
            writer,
        };
        resumed.publish("project").await.unwrap();
        assert_eq!(
            std::fs::read(local.join("build/app")).unwrap(),
            b"completed remote output"
        );
        assert!(resumed.recipe.phases[0].complete);
        assert!(!stage.exists());
        assert_eq!(resumed.recipe.wrapper_id, session.recipe.wrapper_id);
        assert_eq!(resumed.recipe.build_id, session.recipe.build_id);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn same_root_publishers_wait_without_stalling_runtime_progress() {
        let (_first_dir, _first_stage_owner, mut first) = publication_fixture();
        let (_second_dir, _second_stage_owner, mut second) = publication_fixture();
        let local = first.recipe.project_root.clone();
        second.recipe.phases[0].local = local.clone();
        std::fs::create_dir(local.join("build")).unwrap();
        std::fs::write(local.join("build/app"), b"before both jobs").unwrap();
        for (session, name, bytes) in [
            (&mut first, "first.o", b"first job".as_slice()),
            (&mut second, "second.o", b"second job".as_slice()),
        ] {
            let stage = session.stage(0);
            std::fs::create_dir(stage.join("build")).unwrap();
            std::fs::write(stage.join("build/app"), bytes).unwrap();
            std::fs::write(stage.join("build").join(name), bytes).unwrap();
            session.persist().unwrap();
        }
        let lock = lock_output_root(&local).await.unwrap();
        let (release, holder) = hold_publication_lock(lock);
        // Two durable publications take as long as the disk needs, so this bound
        // only catches a hang. The holder's 2 s limit is what catches a stall.
        let publications = tokio::time::timeout(Duration::from_secs(60), async {
            tokio::join!(first.publish("project"), second.publish("project"), async {
                // A heartbeat/recovery timer must still run while both jobs
                // wait. Neither may touch the shared output before ownership.
                tokio::time::sleep(Duration::from_millis(25)).await;
                assert_eq!(
                    std::fs::read(local.join("build/app")).unwrap(),
                    b"before both jobs",
                    "a waiting publication stalled the timer past the holder's limit"
                );
                release
                    .send(())
                    .expect("a waiting publication stalled the timer past the holder's limit");
            })
        })
        .await;
        drop(release);
        holder.join().unwrap();
        let (first_result, second_result, ()) =
            publications.expect("publications did not finish after their owner released the lock");
        first_result.unwrap();
        second_result.unwrap();
        assert!(first.recipe.phases[0].complete);
        assert!(second.recipe.phases[0].complete);
        assert_eq!(
            std::fs::read(local.join("build/first.o")).unwrap(),
            b"first job"
        );
        assert_eq!(
            std::fs::read(local.join("build/second.o")).unwrap(),
            b"second job"
        );
        let final_output = std::fs::read(local.join("build/app")).unwrap();
        assert!(matches!(
            final_output.as_slice(),
            b"first job" | b"second job"
        ));
        assert!(!first.stage(0).exists());
        assert!(!second.stage(0).exists());
    }

    #[tokio::test]
    async fn recovery_publication_finishes_journaled_new_outputs_without_rewriting_them() {
        let (_directory, _stage_owner, mut session) = publication_fixture();
        let local = session.recipe.project_root.clone();
        let stage = session.stage(0);
        for (path, bytes) in [("a.out", b"first output"), ("b.out", b"other output")] {
            std::fs::write(local.join(path), bytes).unwrap();
            std::fs::write(stage.join(path), b"stale retained staging bytes").unwrap();
        }
        let first = fingerprint(&local.join("a.out")).unwrap().unwrap();
        session.recipe.phases[0].pending = Some((PathBuf::from("a.out"), first.clone()));
        session.recipe.phases[0].published.insert(
            PathBuf::from("b.out"),
            fingerprint(&local.join("b.out")).unwrap().unwrap(),
        );
        std::fs::create_dir(stage.join("build")).unwrap();
        std::fs::write(stage.join("build/next.o"), b"next output").unwrap();
        session.persist().unwrap();

        session.publish("project").await.unwrap();
        assert_eq!(std::fs::read(local.join("a.out")).unwrap(), b"first output");
        assert_eq!(std::fs::read(local.join("b.out")).unwrap(), b"other output");
        assert_eq!(
            std::fs::read(local.join("build/next.o")).unwrap(),
            b"next output"
        );
        assert_eq!(session.recipe.phases[0].published.len(), 3);
        assert_eq!(
            session.recipe.phases[0].published[Path::new("a.out")],
            first
        );
        assert!(session.recipe.phases[0].pending.is_none());
        assert!(session.recipe.phases[0].complete);
    }

    #[tokio::test]
    async fn recovery_publication_retains_declared_result_directory_contract() {
        let (_directory, _stage_owner, mut session) = publication_fixture();
        let local = session.recipe.project_root.clone();
        let stage = session.stage(0);
        std::fs::create_dir(local.join("reports")).unwrap();
        std::fs::create_dir(stage.join("reports")).unwrap();
        std::fs::write(local.join("reports/result.json"), b"old report").unwrap();
        std::fs::write(stage.join("reports/result.json"), b"new report").unwrap();
        session.recipe.phases[0].patterns.clear();
        session.recipe.phases[0].result_dir = Some(PathBuf::from("reports"));
        session.recipe.phases[0].baseline.insert(
            PathBuf::from("reports/result.json"),
            fingerprint(&local.join("reports/result.json"))
                .unwrap()
                .unwrap(),
        );
        session.persist().unwrap();

        session.publish("project").await.unwrap();
        assert_eq!(
            std::fs::read(local.join("reports/result.json")).unwrap(),
            b"new report"
        );
        assert!(session.recipe.phases[0].complete);
    }

    #[test]
    fn clean_overlay_retention_without_cargo_pool_binds_container_and_siblings() {
        let _guard = test_guard!();
        for suffix in ["", "/repository/nested"] {
            let (directory, writer, worker) = admitted_preparation_fixture();
            let directory = directory.keep();
            let root = "/data/tmp/rch/unpooled-bun-source";
            let identity = "0123456789abcdef0123456789abcdef";
            let retained = format!("{root}.retained-{identity}");
            let pair =
                super::super::planned_source_pair(Some(root), false, Some(&retained), identity);
            let plan = [SyncClosurePlanEntry {
                local_root: directory.clone(),
                remote_root: format!("{root}{suffix}"),
                project_id: "bun-source".into(),
                root_hash: "bun-source".into(),
                is_primary: true,
                mode: SyncClosureMode::Full,
            }];
            let roots = super::super::source_namespace::build_source_roots(
                &plan,
                pair.as_ref().map(|(root, _)| root.as_str()),
                Some(&retained),
                None,
                None,
            );
            let before = std::fs::read(&writer.path).unwrap();
            assert!(
                RecoverySession::begin(
                    &writer,
                    &worker,
                    roots.clone(),
                    None,
                    Some(root.into()),
                    Some(retained.clone()),
                    TransferConfig::default(),
                    directory.clone(),
                    identity.into(),
                )
                .is_err(),
                "retention without a real source pair must not journal"
            );
            assert_eq!(std::fs::read(&writer.path).unwrap(), before);
            RecoverySession::begin(
                &writer,
                &worker,
                roots,
                pair,
                Some(root.into()),
                Some(retained.clone()),
                TransferConfig::default(),
                directory,
                identity.into(),
            )
            .unwrap();
            let recipe: RecoveryRecipe =
                serde_json::from_value(writer.snapshot().recovery.unwrap()).unwrap();
            assert_eq!(recipe.pair, Some((root.into(), identity.into())));
            assert_eq!(recipe.retained_root.as_deref(), Some(retained.as_str()));
            assert!(recipe.source_roots.iter().any(|path| path == root));
            assert!(recipe.source_roots.contains(&retained));
            assert!(recipe.source_roots.contains(&format!("{root}{suffix}")));
        }
    }

    #[test]
    fn retained_source_intent_binds_siblings_pair_and_authority_before_journaling() {
        let _guard = test_guard!();
        for case in [
            "different-sibling",
            "missing-original-authority",
            "missing-retained-authority",
            "missing-pair",
            "different-pair-root",
            "different-pair-token",
            "missing-original-root",
            "noncanonical-identity",
        ] {
            let (directory, writer, worker) = admitted_preparation_fixture();
            let directory = directory.keep();
            let root = "/data/tmp/rch/source-content-pair-recovery".to_owned();
            let mut identity = "0123456789abcdef0123456789abcdef".to_owned();
            let mut retained = format!("{root}.retained-{identity}");
            let mut roots = vec![root.clone(), retained.clone()];
            let mut pair = Some((root.clone(), identity.clone()));
            let mut retire_root = Some(root.clone());
            match case {
                "different-sibling" => {
                    retained = format!("{root}.retained-1123456789abcdef0123456789abcdef");
                    roots[1] = retained.clone();
                }
                "missing-original-authority" => roots = vec![retained.clone()],
                "missing-retained-authority" => roots = vec![root.clone()],
                "missing-pair" => pair = None,
                "different-pair-root" => {
                    pair = Some((format!("{root}-other"), identity.clone()));
                }
                "different-pair-token" => {
                    pair = Some((root.clone(), "1123456789abcdef0123456789abcdef".into()));
                }
                "missing-original-root" => retire_root = None,
                "noncanonical-identity" => {
                    identity = "ABCDEF0123456789ABCDEF0123456789".into();
                    retained = format!("{root}.retained-{identity}");
                    roots[1] = retained.clone();
                    pair = Some((root.clone(), identity.clone()));
                }
                _ => unreachable!(),
            }
            let before = std::fs::read(&writer.path).unwrap();
            let result = RecoverySession::begin(
                &writer,
                &worker,
                roots,
                pair,
                retire_root,
                Some(retained),
                TransferConfig::default(),
                directory,
                identity,
            );
            assert!(result.is_err(), "admitted invalid retained intent: {case}");
            assert_eq!(std::fs::read(&writer.path).unwrap(), before, "{case}");
            assert!(writer.snapshot().recovery.is_none(), "{case}");
            assert_eq!(writer.snapshot().identity.remote_build_id, Some(41));
        }
    }

    #[test]
    fn retained_source_prepare_cannot_drop_or_change_the_admitted_destination() {
        let _guard = test_guard!();
        let (directory, writer, worker) = retained_preparation_fixture();
        let intent = load_recipe(&writer).unwrap();
        let pipeline = TransferPipeline::new(
            directory.clone(),
            "retained-recovery".into(),
            intent.identity.clone(),
            intent.transfer.clone(),
        )
        .with_remote_path_override(format!(
            "{}/projects/app",
            intent.retire_root.as_deref().unwrap()
        ));
        let before = std::fs::read(&writer.path).unwrap();
        for changed in [
            None,
            Some(format!(
                "{}-other",
                intent.retained_root.as_deref().unwrap()
            )),
        ] {
            let result = RecoverySession::prepare(
                &writer,
                &worker,
                &pipeline,
                intent.source_roots.clone(),
                intent.pair.clone(),
                intent.retire_root.clone(),
                changed,
                intent.transfer.clone(),
                directory.clone(),
                None,
                Some(CompilationKind::CargoBuild),
                "cargo build",
                &[],
                intent.identity.clone(),
            );
            assert!(
                result.is_err(),
                "preparation replaced retained-source authority"
            );
            assert_eq!(std::fs::read(&writer.path).unwrap(), before);
        }
        let session = RecoverySession::prepare(
            &writer,
            &worker,
            &pipeline,
            intent.source_roots.clone(),
            intent.pair.clone(),
            intent.retire_root.clone(),
            intent.retained_root.clone(),
            intent.transfer.clone(),
            directory,
            None,
            Some(CompilationKind::CargoBuild),
            "cargo build",
            &[],
            intent.identity.clone(),
        )
        .unwrap();
        let persisted = reload_publication(&session).recipe;
        assert!(persisted.prepared);
        assert_eq!(persisted.retained_root, intent.retained_root);
        assert_eq!(persisted.retire_root, intent.retire_root);
        assert_eq!(persisted.pair, intent.pair);
        assert_eq!(persisted.source_roots, intent.source_roots);
        assert_eq!(persisted.retained_materialized, None);
        assert!(!persisted.tree_retired);
        assert!(!persisted.execution_started);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pending_publication_refuses_redirected_descendants_before_any_shortcut() {
        use std::os::unix::fs::symlink;
        let _guard = test_guard!();
        for already_published in [false, true] {
            let (directory, _stages, mut session) = publication_fixture();
            let local = session.recipe.phases[0].local.clone();
            let outside = directory.path().join("outside-phase");
            std::fs::create_dir(&outside).unwrap();
            symlink(&outside, local.join("build")).unwrap();
            let relative = PathBuf::from("build/app");
            let destination = outside.join("app");
            let temporary = outside.join(format!(".rch-return-{}", session.recipe.identity));
            let original = if already_published {
                &b"pending bytes"[..]
            } else {
                &b"prior outside bytes"[..]
            };
            std::fs::write(&destination, original).unwrap();
            std::fs::write(&temporary, b"pending bytes").unwrap();
            let hash = fingerprint(&temporary).unwrap().unwrap();
            let phase = &mut session.recipe.phases[0];
            if !already_published {
                phase.baseline.insert(
                    relative.clone(),
                    fingerprint(&destination).unwrap().unwrap(),
                );
            }
            phase.pending = Some((relative.clone(), hash));
            session.persist().unwrap();
            let recipe_before = serde_json::to_value(&session.recipe).unwrap();
            let lease_before = session.writer.snapshot();
            let journal_before = std::fs::read(&session.writer.path).unwrap();
            assert!(session.publish("project").await.is_err());
            assert_eq!(
                serde_json::to_value(&session.recipe).unwrap(),
                recipe_before
            );
            assert_eq!(session.writer.snapshot(), lease_before);
            assert_eq!(std::fs::read(&session.writer.path).unwrap(), journal_before);
            assert_eq!(std::fs::read(&destination).unwrap(), original);
            assert_eq!(std::fs::read(&temporary).unwrap(), b"pending bytes");
            assert!(!session.recipe.phases[0].complete);
            assert!(session.recipe.phases[0].pending.is_some());
            assert!(session.recipe.phases[0].published.is_empty());
            let alias = directory.path().join("caller-root-alias");
            symlink(&local, &alias).unwrap();
            std::fs::create_dir(local.join("real-directory")).unwrap();
            validate_output_ancestors(&alias, Path::new("real-directory/app")).unwrap();
            for escaped in [Path::new("../outside-phase/app"), destination.as_path()] {
                assert!(validate_output_ancestors(&local, escaped).is_err());
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn prepared_output_refuses_same_inode_rewrites_and_growth_without_moving_its_cursor() {
        use std::io::Seek;
        use std::os::unix::fs::{FileExt, MetadataExt};
        let _guard = test_guard!();
        for reuse in [false, true] {
            for mutation in ["byte", "growth"] {
                let directory = tempfile::Builder::new()
                    .disable_cleanup(true)
                    .tempdir()
                    .unwrap();
                let source = directory.path().join("source");
                let temporary = directory.path().join("prepared-copy");
                let destination = directory.path().join("destination");
                let original = b"staged executable bytes";
                std::fs::write(&source, original).unwrap();
                std::fs::write(&destination, b"prior destination bytes").unwrap();
                let hash = fingerprint(&source).unwrap().unwrap();
                let first = prepare_output_temporary(&source, &temporary, &hash).unwrap();
                let prepared = if reuse {
                    prepare_output_temporary(&source, &temporary, &hash).unwrap()
                } else {
                    first
                };
                let metadata = prepared.file.metadata().unwrap();
                let mut cursor = prepared.file.try_clone().unwrap();
                let original_position = cursor.stream_position().unwrap();
                prepared.verify_content().unwrap();
                assert_eq!(cursor.stream_position().unwrap(), original_position);
                let rewrite = OpenOptions::new().write(true).open(&temporary).unwrap();
                let offset = if mutation == "byte" {
                    0
                } else {
                    metadata.len()
                };
                assert_eq!(rewrite.write_at(b"X", offset).unwrap(), 1);
                rewrite.sync_all().unwrap();
                assert_eq!(rewrite.metadata().unwrap().ino(), metadata.ino());
                assert_eq!(rewrite.metadata().unwrap().nlink(), metadata.nlink());
                assert_eq!(rewrite.metadata().unwrap().mode(), metadata.mode());
                assert!(prepared.publish(&destination).is_err());
                assert_eq!(
                    std::fs::read(&destination).unwrap(),
                    b"prior destination bytes"
                );
                assert_eq!(std::fs::read(&source).unwrap(), original);
                let changed = std::fs::read(&temporary).unwrap();
                if mutation == "byte" {
                    assert_eq!(changed.len(), original.len());
                    assert_eq!(changed[0], b'X');
                    assert_eq!(&changed[1..], &original[1..]);
                } else {
                    assert_eq!(&changed[..original.len()], original);
                    assert_eq!(changed[original.len()], b'X');
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn output_temporary_reuses_complete_copies_and_preserves_conflicting_evidence() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
        let _guard = test_guard!();
        let directory = tempfile::Builder::new()
            .disable_cleanup(true)
            .tempdir()
            .unwrap();
        let source = directory.path().join("source");
        let temporary = directory.path().join("complete-copy");
        let bytes = b"staged executable bytes";
        std::fs::write(&source, bytes).unwrap();
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o755)).unwrap();
        let hash = fingerprint(&source).unwrap().unwrap();
        prepare_output_temporary(&source, &temporary, &hash).unwrap();
        let inode = std::fs::metadata(&temporary).unwrap().ino();
        assert_eq!(std::fs::read(&temporary).unwrap(), bytes);
        assert_eq!(
            std::fs::metadata(&temporary).unwrap().mode() & 0o7777,
            0o755
        );
        let prepared = prepare_output_temporary(&source, &temporary, &hash).unwrap();
        assert_eq!(std::fs::metadata(&temporary).unwrap().ino(), inode);
        assert_eq!(std::fs::read(&temporary).unwrap(), bytes);
        for (name, original) in [("conflict", &b"other bytes"[..]), ("partial", &b""[..])] {
            let conflict = directory.path().join(name);
            std::fs::write(&conflict, original).unwrap();
            std::fs::set_permissions(&conflict, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(prepare_output_temporary(&source, &conflict, &hash).is_err());
            assert_eq!(std::fs::read(&conflict).unwrap(), original);
        }
        let link = directory.path().join("additional-copy-link");
        std::fs::hard_link(&temporary, &link).unwrap();
        let destination = directory.path().join("prior-destination");
        std::fs::write(&destination, b"prior destination bytes").unwrap();
        // Mutation AFTER preparation must invalidate actual publication too.
        // Preserve both original names and all bytes; no gate move or mock.
        assert!(prepared.publish(&destination).is_err());
        assert_eq!(
            std::fs::read(&destination).unwrap(),
            b"prior destination bytes"
        );
        assert!(prepare_output_temporary(&source, &temporary, &hash).is_err());
        assert_eq!(std::fs::read(&temporary).unwrap(), bytes);
        assert_eq!(std::fs::read(&link).unwrap(), bytes);
        let redirect = directory.path().join("redirect-copy");
        symlink(&source, &redirect).unwrap();
        assert!(prepare_output_temporary(&source, &redirect, &hash).is_err());
        assert!(
            std::fs::symlink_metadata(&redirect)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let wrong_mode = directory.path().join("wrong-mode-copy");
        std::fs::write(&wrong_mode, bytes).unwrap();
        std::fs::set_permissions(&wrong_mode, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(prepare_output_temporary(&source, &wrong_mode, &hash).is_err());
        assert_eq!(std::fs::read(&wrong_mode).unwrap(), bytes);
        assert_eq!(
            std::fs::metadata(&wrong_mode).unwrap().mode() & 0o7777,
            0o644
        );
        let publish_copy = directory.path().join("publish-copy");
        let published = directory.path().join("published-copy");
        let prepared = prepare_output_temporary(&source, &publish_copy, &hash).unwrap();
        let held_inode = prepared.file.metadata().unwrap().ino();
        prepared.publish(&published).unwrap();
        assert_eq!(std::fs::read(&published).unwrap(), bytes);
        assert_eq!(std::fs::metadata(&published).unwrap().ino(), held_inode);
        assert_eq!(
            std::fs::metadata(&published).unwrap().mode() & 0o7777,
            0o755
        );
        assert!(!publish_copy.exists());
        assert_eq!(std::fs::read(&source).unwrap(), bytes);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn output_checkpoints_restore_the_durable_epoch_on_publication_failure() {
        let _guard = test_guard!();
        for checkpoint in ["pending", "published-new", "published-existing", "baseline"] {
            for refuse_publication in [false, true] {
                let (directory, stages, mut session) = publication_fixture();
                let directory = directory.keep();
                let _stages = stages.keep();
                let local = session.recipe.phases[0].local.clone();
                let relative = PathBuf::from("build/app");
                let added = PathBuf::from("build/added");
                let absent = PathBuf::from("build/absent");
                let skip = PathBuf::from("build/published");
                std::fs::create_dir(local.join("build")).unwrap();
                std::fs::write(local.join(&relative), b"current app").unwrap();
                std::fs::write(local.join(&added), b"current addition").unwrap();
                std::fs::write(local.join(&skip), b"another job's later output").unwrap();
                let hash = fingerprint(&local.join(&relative)).unwrap().unwrap();
                let added_hash = fingerprint(&local.join(&added)).unwrap().unwrap();
                let phase = &mut session.recipe.phases[0];
                phase
                    .baseline
                    .insert(relative.clone(), "old baseline".into());
                phase
                    .baseline
                    .insert(absent.clone(), "absent baseline".into());
                phase
                    .baseline
                    .insert(skip.clone(), "published baseline".into());
                phase
                    .published
                    .insert(skip.clone(), "already published".into());
                phase.pending = Some((relative.clone(), "previous pending".into()));
                if checkpoint == "published-existing" {
                    phase
                        .published
                        .insert(relative.clone(), "previous published".into());
                }
                session.persist().unwrap();
                // Claim the actual journal after a real local owner exits.
                // The inputs above model checkpoints, not a compiler result.
                let mut owner = std::process::Command::new("sh")
                    .args(["-c", "exit 0"])
                    .spawn()
                    .unwrap();
                let owner_pid = owner.id();
                assert!(owner.wait().unwrap().success());
                {
                    let mut lease = session.writer.lease.lock().unwrap();
                    lease.wrapper_pid = owner_pid;
                    lease.process_start_ticks = None;
                    lease.boot_id = None;
                    lease.process_birth = None;
                }
                session.writer.persist().unwrap();
                session.writer = recovery_owner::claim(&session.writer).await.unwrap();
                let original_recipe = serde_json::to_value(&session.recipe).unwrap();
                let original_lease = session.writer.snapshot();
                let original_bytes = std::fs::read(&session.writer.path).unwrap();
                let gate = session.writer.path.with_extension("recovery.lock");
                let gate_alias = directory.join("additional-output-checkpoint-link.lock");
                if refuse_publication {
                    std::fs::hard_link(&gate, &gate_alias).unwrap();
                }
                let result = match checkpoint {
                    "pending" => {
                        session.persist_pending_output(0, Some((added.clone(), added_hash.clone())))
                    }
                    "published-new" | "published-existing" => {
                        session.persist_published_output(0, relative.clone(), hash.clone())
                    }
                    "baseline" => session.persist_output_baseline(
                        0,
                        &[
                            relative.clone(),
                            added.clone(),
                            absent.clone(),
                            skip.clone(),
                        ],
                    ),
                    _ => unreachable!(),
                };
                if refuse_publication {
                    assert!(result.is_err(), "{checkpoint}: refused gate was accepted");
                    assert_eq!(
                        serde_json::to_value(&session.recipe).unwrap(),
                        original_recipe
                    );
                    assert_eq!(session.writer.snapshot(), original_lease);
                    assert_eq!(std::fs::read(&session.writer.path).unwrap(), original_bytes);
                    assert!(gate_alias.is_file() && gate.is_file());
                } else {
                    result.unwrap();
                    assert_eq!(
                        serde_json::to_value(load_recipe(&session.writer).unwrap()).unwrap(),
                        serde_json::to_value(&session.recipe).unwrap()
                    );
                    let phase = &session.recipe.phases[0];
                    match checkpoint {
                        "pending" => {
                            assert_eq!(phase.pending, Some((added.clone(), added_hash.clone())))
                        }
                        "published-new" | "published-existing" => {
                            assert_eq!(phase.published.get(&relative), Some(&hash));
                            assert!(phase.pending.is_none());
                        }
                        "baseline" => {
                            assert_eq!(phase.baseline.get(&relative), Some(&hash));
                            assert_eq!(phase.baseline.get(&added), Some(&added_hash));
                            assert!(!phase.baseline.contains_key(&absent));
                            assert_eq!(phase.baseline.get(&skip).unwrap(), "published baseline");
                        }
                        _ => unreachable!(),
                    }
                }
                assert_eq!(
                    std::fs::read(local.join(&relative)).unwrap(),
                    b"current app"
                );
                assert_eq!(
                    std::fs::read(local.join(&added)).unwrap(),
                    b"current addition"
                );
                assert_eq!(
                    std::fs::read(local.join(&skip)).unwrap(),
                    b"another job's later output"
                );
            }
        }
    }

    #[test]
    fn baseline_inspection_failure_preserves_all_prior_entries() {
        let _guard = test_guard!();
        let (_directory, _stages, mut session) = publication_fixture();
        let local = session.recipe.phases[0].local.clone();
        let first = PathBuf::from("build/first");
        let invalid = PathBuf::from("build/directory");
        std::fs::create_dir_all(local.join(&invalid)).unwrap();
        std::fs::write(local.join(&first), b"later output").unwrap();
        session.recipe.phases[0]
            .baseline
            .insert(first.clone(), "prior baseline".into());
        session.persist().unwrap();
        let original_recipe = serde_json::to_value(&session.recipe).unwrap();
        let original_lease = session.writer.snapshot();
        let original_bytes = std::fs::read(&session.writer.path).unwrap();
        assert!(
            session
                .persist_output_baseline(0, &[first.clone(), invalid.clone()])
                .is_err()
        );
        assert_eq!(
            serde_json::to_value(&session.recipe).unwrap(),
            original_recipe
        );
        assert_eq!(session.writer.snapshot(), original_lease);
        assert_eq!(std::fs::read(&session.writer.path).unwrap(), original_bytes);
        assert_eq!(std::fs::read(local.join(&first)).unwrap(), b"later output");
        assert!(local.join(&invalid).is_dir());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn lifecycle_publication_keeps_session_and_journal_in_one_epoch_on_failure() {
        let _guard = test_guard!();
        for transition in [
            "execution",
            "completed",
            "returned",
            "retained-tree",
            "absent-tree",
            "pair",
            "sources",
            "retired",
        ] {
            for refuse_publication in [false, true] {
                let (directory, writer, _worker) = retained_preparation_fixture();
                // Use a genuinely exited local owner, not a fabricated owner
                // inspection result or a substitute publication function.
                let mut owner = std::process::Command::new("sh")
                    .args(["-c", "exit 0"])
                    .spawn()
                    .unwrap();
                let owner_pid = owner.id();
                assert!(owner.wait().unwrap().success());
                {
                    let mut lease = writer.lease.lock().unwrap();
                    lease.wrapper_pid = owner_pid;
                    lease.process_start_ticks = None;
                    lease.boot_id = None;
                    lease.process_birth = None;
                }
                writer.persist().unwrap();
                let writer = recovery_owner::claim(&writer).await.unwrap();
                let mut session = RecoverySession {
                    recipe: load_recipe(&writer).unwrap(),
                    writer: writer.clone(),
                };
                // These remote lifecycle flags are unit inputs only. No
                // compiler, SDK, remote source rename or slot release ran.
                session.recipe.prepared = true;
                session.recipe.execution_started =
                    transition != "execution" && transition != "absent-tree";
                if !matches!(transition, "execution" | "completed" | "absent-tree") {
                    session.recipe.exit_code = Some(7);
                }
                if matches!(transition, "pair" | "sources" | "retired") {
                    session.recipe.returned = Some(7);
                    session.recipe.tree_retired = true;
                    session.recipe.retained_materialized = Some(true);
                }
                session.recipe.pair_released = matches!(transition, "sources" | "retired");
                session.recipe.sources_released = transition == "retired";
                session.recipe.preparation_cancelled = transition == "absent-tree";
                session.persist().unwrap();
                let original_recipe = serde_json::to_value(&session.recipe).unwrap();
                let original_lease = writer.snapshot();
                let original_bytes = std::fs::read(&writer.path).unwrap();
                let gate = writer.path.with_extension("recovery.lock");
                let gate_alias = directory.join("additional-recovery-link.lock");
                if refuse_publication {
                    // Preserve the original path and bytes. A second actual
                    // link invalidates the existing publisher's single-link
                    // ownership fence, without moving or replacing the gate.
                    std::fs::hard_link(&gate, &gate_alias).unwrap();
                }
                let result = match transition {
                    "execution" => session.starting_execution(),
                    "completed" => session.completed(7),
                    "returned" => session.returned(7),
                    "retained-tree" => session.persist_tree_retirement(Some(true)),
                    "absent-tree" => session.persist_tree_retirement(Some(false)),
                    "pair" => session.pair_released(),
                    "sources" => session.sources_released(),
                    "retired" => session.retired(),
                    _ => unreachable!(),
                };
                if refuse_publication {
                    assert!(result.is_err(), "{transition}: refused gate was accepted");
                    assert_eq!(
                        serde_json::to_value(&session.recipe).unwrap(),
                        original_recipe,
                        "{transition}"
                    );
                    assert_eq!(writer.snapshot(), original_lease, "{transition}");
                    assert_eq!(
                        std::fs::read(&writer.path).unwrap(),
                        original_bytes,
                        "{transition}"
                    );
                    assert!(gate_alias.is_file() && gate.is_file());
                    if transition == "retired" {
                        // A failed write must not permit the actual retry's
                        // retired shortcut to return success. All remote
                        // release flags above are already true, so this
                        // reaches local publication without worker contact.
                        assert!(session.retire_returned().await.is_err());
                        assert_eq!(std::fs::read(&writer.path).unwrap(), original_bytes);
                    }
                } else {
                    assert!(result.is_ok(), "{transition}: {result:?}");
                    let recovered = load_recipe(&writer).unwrap();
                    assert_eq!(
                        serde_json::to_value(recovered).unwrap(),
                        serde_json::to_value(&session.recipe).unwrap()
                    );
                    assert_ne!(
                        serde_json::to_value(&session.recipe).unwrap(),
                        original_recipe
                    );
                    match transition {
                        "execution" => assert!(session.recipe.execution_started),
                        "completed" => assert_eq!(session.recipe.exit_code, Some(7)),
                        "returned" => assert_eq!(session.recipe.returned, Some(7)),
                        "retained-tree" | "absent-tree" => {
                            assert!(session.recipe.tree_retired);
                            assert_eq!(
                                session.recipe.retained_materialized,
                                Some(transition == "retained-tree")
                            );
                        }
                        "pair" => assert!(session.recipe.pair_released),
                        "sources" => assert!(session.recipe.sources_released),
                        "retired" => {
                            assert!(session.recipe.retired);
                            session.retire_returned().await.unwrap();
                        }
                        _ => unreachable!(),
                    }
                }
            }
        }
    }

    #[test]
    fn retained_source_tree_retirement_requires_an_acknowledged_filesystem_outcome() {
        let _guard = test_guard!();
        let (_directory, writer, _worker) = retained_preparation_fixture();
        let mut session = RecoverySession {
            recipe: load_recipe(&writer).unwrap(),
            writer: writer.clone(),
        };
        let before = std::fs::read(&writer.path).unwrap();
        assert!(session.tree_retired().is_err());
        assert!(!session.recipe.tree_retired);
        assert_eq!(std::fs::read(&writer.path).unwrap(), before);
        session.recipe.retained_materialized = Some(false);
        assert!(session.tree_retired().is_err());
        assert!(!session.recipe.tree_retired);
        assert_eq!(std::fs::read(&writer.path).unwrap(), before);
        assert!(writer.ensure_released_for_retry().is_err());
    }

    #[cfg(unix)]
    fn staging_base_session() -> (PathBuf, RecoverySession) {
        let (directory, writer, _worker) = retained_preparation_fixture();
        let mut session = RecoverySession {
            recipe: load_recipe(&writer).unwrap(),
            writer,
        };
        session.recipe.phases.push(RecoveryPhase {
            name: "project".into(),
            local: directory.join("caller"),
            remote: "/data/tmp/rch/staging-base".into(),
            patterns: Vec::new(),
            result_dir: None,
            custom_target: false,
            output_gate: false,
            cargo_outputs: None,
            native_outputs: None,
            baseline: BTreeMap::new(),
            published: BTreeMap::new(),
            pending: None,
            publication_journal: None,
            complete: false,
            uploaded: BTreeMap::new(),
            missing_result: None,
        });
        (directory, session)
    }

    /// The default base comes from the process environment, which concurrent
    /// tests also read, so this runs in a child of the test binary.
    #[cfg(unix)]
    #[test]
    fn default_staging_base_loses_group_write_so_a_finished_job_can_stage() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        const CHILD: &str = "RCH_TEST_STAGING_BASE_CHILD";
        const PATH: &str = concat!(
            module_path!(),
            "::default_staging_base_loses_group_write_so_a_finished_job_can_stage"
        );
        let _guard = test_guard!();
        if std::env::var_os(CHILD).is_none() {
            let state = tempfile::tempdir().unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", PATH.split_once("::").unwrap().1, "--nocapture"])
                .env(CHILD, "1")
                .env("RCH_STATE_HOME", state.path())
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let base = default_job_lease_directory().join("retrieval");
        assert!(base.starts_with(std::env::var_os("RCH_STATE_HOME").unwrap()));
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o775)).unwrap();
        let (_directory, mut session) = staging_base_session();
        assert!(session.recipe.transfer.retrieval_staging_dir.is_none());

        session.prepare_staging(0).unwrap();

        assert_eq!(std::fs::metadata(&base).unwrap().mode() & 0o7777, 0o755);
        let evidence = session.recipe.staging_ownership.clone().unwrap();
        assert_eq!(evidence.base, base);
        assert!(session.stage(0).is_dir());
        // Retirement reopens the stage through this exact check.
        HeldRetrievalStage::open(&session.recipe, &evidence).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn operator_staging_base_is_refused_with_its_mode_and_contents_unchanged() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let _guard = test_guard!();
        let (directory, mut session) = staging_base_session();
        let shared = directory.join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o775)).unwrap();
        session.recipe.transfer.retrieval_staging_dir = Some(shared.clone());

        let error = session.prepare_staging(0).unwrap_err();

        assert!(
            format!("{error:#}").contains("not writable by group or others"),
            "{error:#}"
        );
        assert_eq!(std::fs::metadata(&shared).unwrap().mode() & 0o7777, 0o775);
        assert_eq!(std::fs::read_dir(&shared).unwrap().count(), 0);
        assert!(session.recipe.staging_ownership.is_none());
    }

    #[cfg(unix)]
    async fn retired_staging_crash_fixture() -> (PathBuf, RecoverySession) {
        use std::os::unix::fs::MetadataExt;
        let (directory, mut session) = caller_delivery_fixture(true, false);
        let evidence = session.recipe.staging_ownership.as_ref().unwrap();
        assert_eq!(std::fs::metadata(&evidence.base).unwrap().mode() & 0o077, 0);
        session.publish("project").await.unwrap();
        session.returned(0).unwrap();
        session.caller_cargo_json().await.unwrap();
        session.persist_tree_retirement(Some(true)).unwrap();
        session.pair_released().unwrap();
        session.sources_released().unwrap();
        // Publication and caller delivery use real files. Worker retirement
        // flags are unit inputs; no compiler or source-tree operation ran.
        // A live, unretired wrapper still owns the full stage at this boundary.
        assert!(!session.recipe.retired);
        session.release_retired_staging().unwrap();
        assert!(session.stage(0).join("collector-source.c").is_file());
        assert!(
            recovery_owner::claim_journal(&session.writer)
                .await
                .is_err()
        );

        // Model interruption immediately after retired() durably writes its
        // checkpoint, before it can remove any local staging bytes.
        let mut next = session.recipe.clone();
        next.retired = true;
        session.persist_next_recipe(next).unwrap();
        let mut wrapper = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let wrapper_pid = wrapper.id();
        assert!(wrapper.wait().unwrap().success());
        {
            let mut lease = session.writer.lease.lock().unwrap();
            lease.wrapper_pid = wrapper_pid;
            lease.process_start_ticks = None;
            lease.boot_id = None;
            lease.process_birth = None;
        }
        session.writer.persist().unwrap();
        (directory, session)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn retired_staging_cleanup_resumes_before_acknowledgement_and_is_idempotent() {
        let _guard = test_guard!();
        for local_only in [false, true] {
            for acknowledged in [false, true] {
                let (directory, session) = retired_staging_crash_fixture().await;
                let writer = session.writer.clone();
                let stage = session.stage(0);
                let stages = stage.parent().unwrap();
                assert!(load_recipe(&writer).unwrap().retired);
                assert_eq!(
                    std::fs::read(stage.join("target/lean/app")).unwrap(),
                    b"app"
                );
                let neighbor = directory.join("retrieval/another-live-job/0");
                std::fs::create_dir_all(&neighbor).unwrap();
                std::fs::write(neighbor.join("output"), b"another job's pending bytes").unwrap();
                let manifest = session.recipe.project_root.join("Cargo.toml");
                let expected_manifest = std::fs::read(&manifest).unwrap();
                let delivery = session.recipe.caller_delivery.as_ref().unwrap().clone();
                let producer = session.recipe.cargo_stdout.as_ref().unwrap();
                let expected_stdout = delivery.read(producer).unwrap();
                let expected_producer = producer.read().unwrap();
                let expected_stderr = session
                    .recipe
                    .cargo_stderr
                    .as_ref()
                    .unwrap()
                    .read()
                    .unwrap();
                if acknowledged {
                    // Explicit recovery of an older terminal journal follows
                    // the same local cleanup rule without reopening accounting.
                    // Model a persisted acknowledgment from before the local
                    // cleanup gate existed; current writers must refuse it.
                    writer.record_exit(0).unwrap();
                    assert!(writer.acknowledge_terminal().is_err());
                    writer
                        .lease
                        .lock()
                        .unwrap()
                        .acknowledge_terminal(now_unix_ms());
                    writer.persist().unwrap();
                }
                let mut requests = 0;
                let mut daemon = async |request: &str| {
                    assert!(request.starts_with("GET /builds/41?"));
                    assert!(
                        !stage.exists(),
                        "cleanup must precede terminal acknowledgement"
                    );
                    requests += 1;
                    let response = serde_json::json!({
                        "status": "completed", "local_wrapper_id": writer.wrapper_id(),
                        "record": {"id": 41, "worker_id": "source-recovery", "exit_code": 0}
                    });
                    Ok(format!("HTTP/1.1 200 OK\r\n\r\n{response}"))
                };
                let exit = if local_only {
                    let owned = recovery_owner::claim_journal(&writer).await.unwrap();
                    recover_owned_job_locally_with_daemon(&owned, &mut daemon)
                        .await
                        .unwrap()
                } else {
                    Box::pin(recover_job_with_daemon(&writer, &mut daemon))
                        .await
                        .unwrap()
                };
                assert_eq!(exit, 0);
                assert_eq!(requests, usize::from(!acknowledged));
                assert!(writer.snapshot().terminal_acknowledged);
                assert!(!stage.exists());
                assert!(stages.join(STAGING_OWNERSHIP_MARKER).is_file());
                assert!(load_recipe(&writer).unwrap().staging_released);
                assert_eq!(
                    std::fs::read(neighbor.join("output")).unwrap(),
                    b"another job's pending bytes"
                );
                assert_eq!(std::fs::read(&manifest).unwrap(), expected_manifest);
                assert_eq!(producer.read().unwrap(), expected_producer);
                assert_eq!(delivery.read(producer).unwrap(), expected_stdout);
                assert_eq!(
                    session
                        .recipe
                        .cargo_stderr
                        .as_ref()
                        .unwrap()
                        .read()
                        .unwrap(),
                    expected_stderr
                );
                for name in ["app", "helper"] {
                    assert_eq!(
                        std::fs::read(session.recipe.project_root.join("target/lean").join(name))
                            .unwrap(),
                        name.as_bytes()
                    );
                }
                // Released authority is final: a later writer can place new
                // bytes here without an acknowledged recovery deleting them.
                let late = stages.join("late-unrelated-bytes");
                std::fs::write(&late, b"created after successful release").unwrap();
                let journal = std::fs::read(&writer.path).unwrap();
                assert_eq!(
                    crate::hook::after_gate_release(|| Box::pin(recover_job_with_daemon(
                        &writer,
                        async |_: &str| { panic!("already acknowledged cleanup contacted a peer") }
                    )))
                    .await
                    .unwrap(),
                    0
                );
                assert_eq!(std::fs::read(&writer.path).unwrap(), journal);
                assert!(!stage.exists());
                assert!(stages.join(STAGING_OWNERSHIP_MARKER).is_file());
                assert_eq!(
                    std::fs::read(late).unwrap(),
                    b"created after successful release"
                );
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn retired_staging_cleanup_refuses_changed_path_and_retries_without_acknowledgement() {
        let _guard = test_guard!();
        let (directory, session) = retired_staging_crash_fixture().await;
        let writer = session.writer.clone();
        let stage = session.stage(0);
        let stages = stage.parent().unwrap();
        let preserved = directory.join("original-staging-evidence");
        std::fs::rename(stages, &preserved).unwrap();
        std::os::unix::fs::symlink(&session.recipe.project_root, stages).unwrap();
        let error = Box::pin(recover_job_with_daemon(&writer, async |_: &str| {
            panic!("unverified staging cleanup must not acknowledge the job")
        }))
        .await
        .unwrap_err();
        assert!(error.is::<LocalRetirementPending>());
        assert!(
            format!("{error:#}").contains("retired retrieval stage is not its original directory")
        );
        assert!(!writer.snapshot().terminal_acknowledged);
        assert!(load_recipe(&writer).unwrap().retired);
        assert_eq!(
            std::fs::read(preserved.join("0/collector-source.c")).unwrap(),
            b"private collector input"
        );
        assert_eq!(
            std::fs::read(session.recipe.project_root.join("target/lean/app")).unwrap(),
            b"app"
        );
        // Retain the substituted link as evidence, then restore the exact
        // original stage; the retry removes only its already-delivered copies.
        std::fs::rename(stages, directory.join("substituted-stage-link")).unwrap();
        std::fs::rename(&preserved, stages).unwrap();
        let exit = crate::hook::after_gate_release(|| {
            Box::pin(recover_job_with_daemon(&writer, async |_: &str| {
                assert!(!stage.exists());
                let response = serde_json::json!({
                    "status": "completed", "local_wrapper_id": writer.wrapper_id(),
                    "record": {"id": 41, "worker_id": "source-recovery", "exit_code": 0}
                });
                Ok(format!("HTTP/1.1 200 OK\r\n\r\n{response}"))
            }))
        })
        .await
        .unwrap();
        assert_eq!(exit, 0);
        assert!(writer.snapshot().terminal_acknowledged);
        assert!(!stage.exists());
        assert!(stages.join(STAGING_OWNERSHIP_MARKER).is_file());
        assert!(directory.join("substituted-stage-link").is_symlink());
    }

    /// Models a reboot between the build and its recovery: the same folders,
    /// on a filesystem that has another device number now.
    #[cfg(unix)]
    #[tokio::test]
    async fn retired_staging_cleanup_survives_a_renumbered_filesystem() {
        let _guard = test_guard!();
        for (fields, accepted) in [
            (&["base_device", "stage_device"][..], true),
            (&["stage_device"][..], false),
        ] {
            let (_directory, session) = retired_staging_crash_fixture().await;
            let writer = session.writer.clone();
            let stage = session.stage(0);
            {
                let mut lease = writer.lease.lock().unwrap();
                let recipe = lease.recovery.as_mut().unwrap();
                for field in fields {
                    let device = &mut recipe["staging_ownership"][*field];
                    *device = (device.as_u64().unwrap() + 1).into();
                }
            }
            writer.persist().unwrap();
            let outcome = Box::pin(recover_job_with_daemon(&writer, async |_: &str| {
                let response = serde_json::json!({
                    "status": "completed", "local_wrapper_id": writer.wrapper_id(),
                    "record": {"id": 41, "worker_id": "source-recovery", "exit_code": 0}
                });
                Ok(format!("HTTP/1.1 200 OK\r\n\r\n{response}"))
            }))
            .await;
            if accepted {
                assert_eq!(outcome.unwrap(), 0);
                assert!(!stage.exists());
            } else {
                let error = format!("{:#}", outcome.unwrap_err());
                assert!(
                    error.contains("retired retrieval stage is not its original directory"),
                    "{error}"
                );
                assert!(stage.join("collector-source.c").is_file());
            }
            assert_eq!(writer.snapshot().terminal_acknowledged, accepted);
        }
    }

    /// bd-d4out: outputs are given up when they do not fit, so their owner may
    /// remove the half-finished copy first, or the volume it was on is gone.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_job_without_outputs_ends_without_its_local_copy() {
        let _guard = test_guard!();
        for (given_up, lost, replaced, settles) in [
            (true, "stage", false, true),
            (true, "base", false, true),
            // Somebody else's folder at the old path is not a missing one.
            (true, "stage", true, false),
            (false, "stage", false, false),
        ] {
            let case = format!("given up: {given_up}, lost: {lost}, replaced: {replaced}");
            let (directory, mut session) = retired_staging_crash_fixture().await;
            let mut next = session.recipe.clone();
            next.outputs_given_up = given_up;
            session.persist_next_recipe(next).unwrap();
            let writer = session.writer.clone();
            let base = session.recipe.staging_ownership.as_ref().unwrap();
            let base = base.base.clone();
            let gone = match lost {
                "stage" => base.join(&session.recipe.identity),
                _ => base,
            };
            std::fs::rename(&gone, directory.join("moved-away")).unwrap();
            if replaced {
                std::fs::create_dir(&gone).unwrap();
                std::fs::write(gone.join("unrelated"), b"not ours").unwrap();
            }
            let outcome = crate::hook::after_gate_release(|| {
                Box::pin(recover_job_with_daemon(&writer, async |_: &str| {
                    let response = serde_json::json!({
                        "status": "completed", "local_wrapper_id": writer.wrapper_id(),
                        "record": {"id": 41, "worker_id": "source-recovery", "exit_code": 0}
                    });
                    Ok(format!("HTTP/1.1 200 OK\r\n\r\n{response}"))
                }))
            })
            .await;
            assert_eq!(gone.exists(), replaced, "{case}");
            if replaced {
                assert_eq!(std::fs::read(gone.join("unrelated")).unwrap(), b"not ours");
            }
            if settles {
                assert_eq!(outcome.unwrap(), 0, "{case}");
            } else {
                let error = outcome.unwrap_err();
                assert!(error.is::<LocalRetirementPending>(), "{case}: {error:#}");
            }
            assert_eq!(writer.snapshot().terminal_acknowledged, settles, "{case}");
            let released = load_recipe(&writer).unwrap().staging_released;
            assert_eq!(released, settles, "{case}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn retired_staging_cleanup_preserves_an_ordinary_replacement_and_legacy_stage() {
        let _guard = test_guard!();
        for legacy in [false, true] {
            let (directory, mut session) = retired_staging_crash_fixture().await;
            let stage = session.stage(0);
            let stages = stage.parent().unwrap();
            if legacy {
                let mut next = session.recipe.clone();
                next.staging_ownership = None;
                session.persist_next_recipe(next).unwrap();
                session.release_retired_staging().unwrap();
                assert!(stage.join("collector-source.c").is_file());
            } else {
                let preserved = directory.join("original-stage");
                std::fs::rename(stages, &preserved).unwrap();
                std::fs::create_dir(stages).unwrap();
                std::fs::write(stages.join("unrelated"), b"ordinary replacement directory")
                    .unwrap();
                assert!(session.release_retired_staging().is_err());
                assert_eq!(
                    std::fs::read(stages.join("unrelated")).unwrap(),
                    b"ordinary replacement directory"
                );
                assert_eq!(
                    std::fs::read(preserved.join("0/collector-source.c")).unwrap(),
                    b"private collector input"
                );
            }
            assert!(!load_recipe(&session.writer).unwrap().staging_released);
            assert!(!session.writer.snapshot().terminal_acknowledged);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn retired_staging_cleanup_refuses_base_swap_before_and_during_descriptor_walk() {
        let _guard = test_guard!();
        for during in [false, true] {
            let (directory, mut session) = retired_staging_crash_fixture().await;
            let evidence = session.recipe.staging_ownership.as_ref().unwrap().clone();
            let identity = session.recipe.identity.clone();
            let preserved = directory.join("original-staging-base");
            let mut injected = false;
            let mut replace_base = || -> anyhow::Result<()> {
                std::fs::rename(&evidence.base, &preserved)?;
                let replacement = evidence.base.join(&identity).join("0");
                std::fs::create_dir_all(&replacement)?;
                std::fs::write(replacement.join("unrelated"), b"new base's unrelated bytes")?;
                injected = true;
                Ok(())
            };
            let result = if during {
                session.release_retired_staging_with(&mut |relative| {
                    if relative == Path::new("0") {
                        replace_base()?;
                    }
                    Ok(())
                })
            } else {
                replace_base().unwrap();
                session.release_retired_staging()
            };
            assert!(injected);
            assert!(result.is_err());
            assert_eq!(
                std::fs::read(evidence.base.join(&identity).join("0/unrelated")).unwrap(),
                b"new base's unrelated bytes"
            );
            assert_eq!(
                std::fs::read(preserved.join(&identity).join("0/collector-source.c")).unwrap(),
                b"private collector input"
            );
            assert!(!load_recipe(&session.writer).unwrap().staging_released);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn retired_staging_cleanup_requires_the_original_private_marker() {
        let _guard = test_guard!();
        let (directory, mut session) = retired_staging_crash_fixture().await;
        let stage = session.stage(0);
        let marker = stage.parent().unwrap().join(STAGING_OWNERSHIP_MARKER);
        let original = directory.join("retained-original-marker");
        std::fs::rename(&marker, &original).unwrap();
        let mut changed = std::fs::read(&original).unwrap();
        changed[0] ^= 1;
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&marker)
            .unwrap()
            .write_all(&changed)
            .unwrap();
        assert!(session.release_retired_staging().is_err());
        assert_eq!(std::fs::read(&marker).unwrap(), changed);
        assert_eq!(
            std::fs::read(stage.join("collector-source.c")).unwrap(),
            b"private collector input"
        );
        assert!(!load_recipe(&session.writer).unwrap().staging_released);
        assert!(!session.writer.snapshot().terminal_acknowledged);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn retired_staging_cleanup_retries_after_payload_sync_before_tombstone() {
        let _guard = test_guard!();
        let (_directory, mut session) = retired_staging_crash_fixture().await;
        let stage = session.stage(0);
        let stages = stage.parent().unwrap();
        let result = session.release_retired_staging_with(&mut |relative| {
            anyhow::ensure!(
                !relative.as_os_str().is_empty(),
                "interrupt before cleanup tombstone"
            );
            Ok(())
        });
        assert!(result.is_err());
        assert!(!stage.exists());
        assert!(stages.join(STAGING_OWNERSHIP_MARKER).is_file());
        assert!(!load_recipe(&session.writer).unwrap().staging_released);
        assert!(!session.writer.snapshot().terminal_acknowledged);
        let writer = session.writer.clone();
        let exit = Box::pin(recover_job_with_daemon(&writer, async |_: &str| {
            assert!(load_recipe(&writer).unwrap().staging_released);
            let response = serde_json::json!({
                "status": "completed", "local_wrapper_id": writer.wrapper_id(),
                "record": {"id": 41, "worker_id": "source-recovery", "exit_code": 0}
            });
            Ok(format!("HTTP/1.1 200 OK\r\n\r\n{response}"))
        }))
        .await
        .unwrap();
        assert_eq!(exit, 0);
        assert!(writer.snapshot().terminal_acknowledged);
        assert!(!stage.exists());
        assert!(stages.join(STAGING_OWNERSHIP_MARKER).is_file());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn local_staging_retirement_failure_blocks_live_replay_until_original_recovery() {
        let _guard = test_guard!();
        let (directory, mut session) = retired_staging_crash_fixture().await;
        let writer = session.writer.clone();
        let stage = session.stage(0);
        let marker = stage.parent().unwrap().join(STAGING_OWNERSHIP_MARKER);
        let original_marker = directory.join("retained-ownership-marker");
        std::fs::rename(&marker, &original_marker).unwrap();

        // This is the live pipeline's retirement entry point, after actual
        // local publication and durable source-retirement fixture receipts.
        // A missing local marker cannot turn the completed command into a
        // retryable worker failure or erase its original recovery identity.
        let error = session
            .retire_returned()
            .await
            .unwrap_err()
            .context("live pipeline retirement failed");
        assert!(error.is::<LocalRetirementPending>());
        let before = writer.snapshot();
        let journal = std::fs::read(&writer.path).unwrap();
        assert!(cancel_preparation(&writer, 1).await.unwrap());
        assert_eq!(writer.snapshot(), before);
        assert_eq!(std::fs::read(&writer.path).unwrap(), journal);
        let recipe = load_recipe(&writer).unwrap();
        assert!(recipe.retired && !recipe.staging_released);
        assert_eq!(recipe.exit_code, Some(0));
        assert_eq!(recipe.returned, Some(0));

        // Both run_exec and the hook use these same release and replay
        // decisions. Local custody must not enter ProcessObservation bypass.
        assert!(crate::hook::requires_recovery_before_release(&error));
        assert_eq!(
            crate::hook::classify_remote_pipeline_failure(&error),
            crate::hook::RemotePipelineFailurePolicy::FailClosedNoLocalFallback
        );
        assert!(!crate::hook::is_remote_execution_unconfirmed(&error));
        assert!(!crate::hook::is_remote_process_observation_failure(&error));
        let summary = crate::hook::remote_pipeline_failure_summary(&recipe.worker.id, &error);
        assert!(summary.contains("local staging retirement remains pending"));
        assert!(summary.contains(&writer.wrapper_id()));
        assert!(!summary.contains("completion unconfirmed"));
        assert!(!summary.contains("SSH command timed out"));

        // Exercise every raw writer transition that could otherwise hide or
        // replace the still-needed cleanup receipt, including heartbeat ack.
        for (gate, result) in [
            ("retry permission", writer.ensure_released_for_retry()),
            (
                "retry selection",
                writer.begin_retry_selection(Some(41)).map(|_| ()),
            ),
            (
                "admission",
                writer.admit(42, &WorkerId::new("other-worker")),
            ),
            ("terminal acknowledgement", writer.acknowledge_terminal()),
            (
                "observed completion",
                writer.acknowledge_observed_completion(&before, 0),
            ),
        ] {
            assert!(result.unwrap_err().is::<LocalRetirementPending>(), "{gate}");
        }
        let completion = recovery_completion::finish(&writer, async |_: &str| {
            panic!("pending local cleanup must not contact or release the daemon")
        })
        .await
        .unwrap_err();
        assert!(completion.is::<LocalRetirementPending>());
        assert_eq!(writer.snapshot(), before);
        assert_eq!(std::fs::read(&writer.path).unwrap(), journal);
        assert_eq!(
            std::fs::read(stage.join("collector-source.c")).unwrap(),
            b"private collector input"
        );
        assert_eq!(
            std::fs::read(recipe.project_root.join("target/lean/app")).unwrap(),
            b"app"
        );

        // Restore the original ownership proof and run real local recovery.
        // Only after cleanup may its identity-bound daemon release report the
        // original successful result. No command/worker transport is invoked.
        std::fs::rename(&original_marker, &marker).unwrap();
        let owned = recovery_owner::claim_journal(&writer).await.unwrap();
        let mut requests = 0;
        let exit = recover_owned_job_locally_with_daemon(&owned, async |request: &str| {
            assert!(!stage.exists());
            assert!(load_recipe(&writer).unwrap().staging_released);
            requests += 1;
            let response = match requests {
                1 => {
                    assert!(request.starts_with("GET /builds/41?"));
                    serde_json::json!({"status": "active", "active": {
                        "id": 41, "worker_id": "source-recovery", "slots": 1,
                        "local_wrapper_id": writer.wrapper_id()
                    }})
                }
                2 => {
                    assert!(request.starts_with("POST /release-worker?"));
                    assert!(request.contains("&exit_code=0"));
                    serde_json::json!({"status": "ok"})
                }
                3 => {
                    assert!(request.starts_with("GET /builds/41?"));
                    serde_json::json!({
                        "status": "completed", "local_wrapper_id": writer.wrapper_id(),
                        "record": {"id": 41, "worker_id": "source-recovery", "exit_code": 0}
                    })
                }
                _ => panic!("unexpected recovery request: {request}"),
            };
            Ok(format!("HTTP/1.1 200 OK\r\n\r\n{response}"))
        })
        .await
        .unwrap();
        assert_eq!(requests, 3);
        assert_eq!(exit, 0);
        assert_eq!(writer.snapshot().exit_code, Some(0));
        assert!(writer.snapshot().terminal_acknowledged);
        let recipe = load_recipe(&writer).unwrap();
        assert_eq!(recipe.returned, Some(0));
        assert_eq!(recipe.exit_code, Some(0));
        assert!(recipe.staging_released);
        ensure_local_retirement_complete(&writer.snapshot(), writer.recovery_ownership.as_deref())
            .unwrap();
    }

    /// bd-j77zi: a refused build still holds both of its source locks. Settling
    /// it releases those sessions and never asks the worker for the same locks
    /// again. This worker cannot be reached, so any such request fails.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_refused_build_is_settled_with_the_source_locks_it_still_holds() {
        use crate::hook::ssh::local_lock_holder;

        let _guard = test_guard!();
        for lost in [None, Some("sources"), Some("pair")] {
            let (directory, writer, worker) = admitted_preparation_fixture();
            let directory = directory.keep();
            let identity = uuid::Uuid::new_v4().simple().to_string();
            let remote = format!("/data/tmp/rch/held-locks-{identity}");
            RecoverySession::begin(
                &writer,
                &worker,
                vec![remote.clone()],
                Some((remote, identity.clone())),
                None,
                None,
                TransferConfig::default(),
                directory.clone(),
                identity.clone(),
            )
            .unwrap();
            let mut session = RecoverySession {
                recipe: load_recipe(&writer).unwrap(),
                writer: writer.clone(),
            };
            session.recipe.prepared = true;
            session.starting_execution().unwrap();
            session.completed(120).unwrap();
            session.returned(120).unwrap();

            // Each holder answers its release request the way a worker does,
            // after recording it. A lost holder has already exited.
            let released = directory.join("released");
            let mut held = Vec::new();
            for (kind, name) in [("AUTHORITY", "sources"), ("PAIR", "pair")] {
                let script = if lost == Some(name) {
                    "echo READY".to_owned()
                } else {
                    format!(
                        "echo READY; IFS= read -r request; \
                         printf '%s\\n' \"$request\" >> '{}'; printf '%s\\n' \"$request\"",
                        released.display()
                    )
                };
                let request = format!("RCH_SOURCE_{kind}_RELEASE:{identity}");
                let mut holder = local_lock_holder(&script, request).await;
                while lost == Some(name) && holder.ensure_held().is_ok() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                held.push(holder);
            }
            let pair = held.pop();
            let settled = session.retire_returned_holding(held.pop(), pair).await;

            let recipe = load_recipe(&writer).unwrap();
            assert_eq!(recipe.returned, Some(120), "{lost:?}");
            if lost.is_none() {
                settled.unwrap();
                assert!(recipe.retired && recipe.sources_released && recipe.pair_released);
                assert_eq!(
                    std::fs::read_to_string(&released).unwrap(),
                    format!(
                        "RCH_SOURCE_AUTHORITY_RELEASE:{identity}\n\
                         RCH_SOURCE_PAIR_RELEASE:{identity}\n"
                    )
                );
            } else {
                // Only the worker can settle a lost session. Until it answers,
                // ownership stays recorded and the other lock is not released.
                assert!(settled.is_err(), "{lost:?}");
                assert!(!recipe.retired && !recipe.sources_released && !recipe.pair_released);
                assert!(!released.exists(), "{lost:?}");
            }
        }
    }

    #[tokio::test]
    async fn retained_source_retirement_releases_a_successful_stage_and_keeps_a_failed_one() {
        let _guard = test_guard!();
        for command_exit in [0, 7] {
            let (directory, writer, worker) = admitted_preparation_fixture();
            let directory = directory.keep();
            let identity = uuid::Uuid::new_v4().simple().to_string();
            let remote = format!("/data/tmp/rch/retained-lifecycle-{identity}");
            let retained = format!("{remote}.retained-{identity}");
            RecoverySession::begin(
                &writer,
                &worker,
                vec![remote.clone(), retained.clone()],
                Some((remote.clone(), identity.clone())),
                Some(remote),
                Some(retained),
                TransferConfig::default(),
                directory.clone(),
                identity,
            )
            .unwrap();
            let mut session = RecoverySession {
                recipe: load_recipe(&writer).unwrap(),
                writer: writer.clone(),
            };
            let local = directory.join("caller-outputs");
            std::fs::create_dir(&local).unwrap();
            session.recipe.project_root = local.clone();
            session.recipe.phases.push(RecoveryPhase {
                name: "project".into(),
                local: local.clone(),
                remote: "/unused/remote-output".into(),
                patterns: default_c_cpp_artifact_patterns(),
                result_dir: None,
                custom_target: false,
                output_gate: false,
                cargo_outputs: None,
                native_outputs: None,
                baseline: BTreeMap::new(),
                published: BTreeMap::new(),
                pending: None,
                publication_journal: None,
                complete: false,
                uploaded: BTreeMap::new(),
                missing_result: None,
            });
            let stage = session.stage(0);
            session.prepare_staging(0).unwrap();
            std::fs::create_dir(stage.join("build")).unwrap();
            for (path, bytes) in [
                (local.join("source.c"), b"original caller source".as_slice()),
                (
                    stage.join("source.c"),
                    b"private collector input".as_slice(),
                ),
                (
                    stage.join("build/app"),
                    b"retained delivery bytes".as_slice(),
                ),
            ] {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path)
                    .unwrap()
                    .write_all(bytes)
                    .unwrap();
            }
            // The actual local publisher consumes real owned files. Compiler,
            // source-retirement and release flags below are unit inputs, not
            // evidence that a worker, SDK, source seal or slot release ran.
            session.recipe.prepared = true;
            session.starting_execution().unwrap();
            session.completed(command_exit).unwrap();
            session.publish("project").await.unwrap();
            session.returned(command_exit).unwrap();
            let before_retirement = std::fs::read(&writer.path).unwrap();
            assert!(session.tree_retired().is_err());
            assert!(session.retired().is_err());
            assert_eq!(std::fs::read(&writer.path).unwrap(), before_retirement);
            assert!(!session.recipe.pair_released && !session.recipe.sources_released);

            session.recipe.retained_materialized = Some(true);
            session.tree_retired().unwrap();
            assert!(session.retired().is_err());
            session.pair_released().unwrap();
            assert!(session.retired().is_err());
            session.sources_released().unwrap();
            // Planted negative: every release flag is set, but the job has not
            // retired, so its stage is still whole.
            assert_eq!(
                std::fs::read(stage.join("build/app")).unwrap(),
                b"retained delivery bytes"
            );
            session.retired().unwrap();
            session.retire_returned().await.unwrap();
            let recovered = reload_publication(&session);
            assert!(recovered.recipe.retired);
            assert!(recovered.recipe.phases[0].complete);
            assert_eq!(recovered.recipe.returned, Some(command_exit));
            assert!(recovered.retain_source_lifecycle_evidence());
            // Intentionally retained failed-delivery evidence is settled too;
            // it must not block the same terminal or readmission gates.
            ensure_local_retirement_complete(
                &writer.snapshot(),
                writer.recovery_ownership.as_deref(),
            )
            .unwrap();
            // The caller's source and its published output are never touched.
            for (path, bytes) in [
                (local.join("source.c"), b"original caller source".as_slice()),
                (
                    local.join("build/app"),
                    b"retained delivery bytes".as_slice(),
                ),
            ] {
                assert_eq!(std::fs::read(path).unwrap(), bytes);
            }
            // bd-ra5aw (owner decision 2026-10-30): a successful delivery
            // releases the local stage; a failed command keeps all of it,
            // unpublished collector input included.
            if command_exit == 0 {
                assert!(!stage.exists());
                #[cfg(unix)]
                assert!(
                    stage
                        .parent()
                        .unwrap()
                        .join(STAGING_OWNERSHIP_MARKER)
                        .is_file()
                );
            } else {
                for (path, bytes) in [
                    (
                        stage.join("source.c"),
                        b"private collector input".as_slice(),
                    ),
                    (
                        stage.join("build/app"),
                        b"retained delivery bytes".as_slice(),
                    ),
                ] {
                    assert_eq!(std::fs::read(path).unwrap(), bytes);
                }
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_retained_delivery_keeps_incomplete_and_pending_phase_evidence() {
        let _guard = test_guard!();
        let (directory, writer, _worker) = retained_preparation_fixture();
        let mut session = RecoverySession {
            recipe: load_recipe(&writer).unwrap(),
            writer: writer.clone(),
        };
        session.recipe.project_root = directory.join("caller");
        session.recipe.transfer.retrieval_staging_dir = Some(directory.join("retrieval"));
        std::fs::create_dir_all(session.recipe.project_root.join("reports")).unwrap();
        for (name, result_dir) in [
            ("project", None),
            ("result:reports", Some(PathBuf::from("reports"))),
        ] {
            session.recipe.phases.push(RecoveryPhase {
                name: name.into(),
                local: session.recipe.project_root.clone(),
                remote: session.recipe.retire_root.as_ref().unwrap().clone(),
                patterns: if result_dir.is_some() {
                    Vec::new()
                } else {
                    default_c_cpp_artifact_patterns()
                },
                result_dir,
                custom_target: false,
                output_gate: false,
                cargo_outputs: None,
                native_outputs: None,
                baseline: BTreeMap::new(),
                published: BTreeMap::new(),
                pending: None,
                publication_journal: None,
                complete: false,
                uploaded: BTreeMap::new(),
                missing_result: None,
            });
        }
        session.prepare_staging(0).unwrap();
        session.prepare_staging(1).unwrap();
        let artifact_stage = session.stage(0);
        let result_stage = session.stage(1);
        std::fs::create_dir_all(artifact_stage.join("build")).unwrap();
        std::fs::create_dir_all(result_stage.join("reports")).unwrap();
        std::fs::write(artifact_stage.join("source.c"), b"private collector input").unwrap();
        std::fs::write(artifact_stage.join("build/app"), b"unpublished artifact").unwrap();
        std::fs::write(result_stage.join("reports/result"), b"collected report").unwrap();
        let destination = session.recipe.project_root.join("reports/result");
        std::fs::write(&destination, b"original caller report").unwrap();
        let predecessor = fingerprint(&destination).unwrap().unwrap();
        let temporary = destination
            .parent()
            .unwrap()
            .join(format!(".rch-return-{}", session.recipe.identity));
        let temporary_alias = directory.join("preserved-publication-copy");
        let observed_temporary = temporary.clone();
        let observed_alias = temporary_alias.clone();
        session.recipe.prepared = true;
        session.starting_execution().unwrap();
        session.completed(7).unwrap();
        // Failed commands skip ordinary artifacts but still collect explicit
        // result directories. Change the real prepared copy at PendingDurable
        // so the production publisher refuses it before replacing the caller's
        // predecessor. A second link preserves both names and all their bytes.
        let error = session
            .publish_with_observer("result:reports", move |point, _| {
                if point == PublicationPoint::PendingDurable {
                    std::fs::hard_link(&observed_temporary, &observed_alias)?;
                }
                Ok(())
            })
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("prepared output identity, permissions or links changed")
        );
        assert!(publication_failure_is_terminal_in_recovery(&error));
        let pending = (
            PathBuf::from("reports/result"),
            fingerprint(&result_stage.join("reports/result"))
                .unwrap()
                .unwrap(),
        );
        assert_eq!(session.recipe.phases[1].pending, Some(pending.clone()));
        assert_eq!(
            session.recipe.phases[1]
                .baseline
                .get(Path::new("reports/result")),
            Some(&predecessor)
        );
        session.returned(EXIT_ARTIFACT_TRANSFER_FAILED).unwrap();
        // A failed command need not have one of the narrower required-output
        // failure classifications. Its pending and private bytes still belong
        // to retained-source custody after all release flags are acknowledged.
        assert!(!session.retain_failed_delivery_evidence());
        session.persist_tree_retirement(Some(true)).unwrap();
        session.pair_released().unwrap();
        session.sources_released().unwrap();
        session.retired().unwrap();
        session.retire_returned().await.unwrap();
        let recovered = reload_publication(&session);
        assert!(recovered.recipe.retired);
        assert_eq!(recovered.recipe.exit_code, Some(7));
        assert_eq!(
            recovered.recipe.returned,
            Some(EXIT_ARTIFACT_TRANSFER_FAILED)
        );
        assert!(!recovered.retain_failed_delivery_evidence());
        assert_eq!(recovered.recipe.phases[1].pending, Some(pending));
        assert_eq!(
            recovered.recipe.phases[1]
                .baseline
                .get(Path::new("reports/result")),
            Some(&predecessor)
        );
        assert!(recovered.recipe.phases.iter().all(|phase| !phase.complete));
        assert_eq!(
            std::fs::read(recovered.stage(0).join("source.c")).unwrap(),
            b"private collector input"
        );
        assert_eq!(
            std::fs::read(recovered.stage(0).join("build/app")).unwrap(),
            b"unpublished artifact"
        );
        assert_eq!(
            std::fs::read(recovered.stage(1).join("reports/result")).unwrap(),
            b"collected report"
        );
        for path in [temporary, temporary_alias] {
            assert_eq!(std::fs::read(path).unwrap(), b"collected report");
        }
        assert_eq!(
            std::fs::read(destination).unwrap(),
            b"original caller report"
        );
        assert!(!session.recipe.project_root.join("build/app").exists());
    }

    #[test]
    fn retained_source_recovery_rejects_contradictory_durable_acknowledgments() {
        let _guard = test_guard!();
        for case in [
            "tree-without-acknowledgment",
            "acknowledgment-before-tree",
            "acknowledgment-without-destination",
            "absent-after-execution",
            "absent-without-cancellation",
            "terminal-without-tree",
            "changed-destination",
            "changed-pair-token",
            "missing-retained-authority",
        ] {
            let (_directory, writer, _worker) = retained_preparation_fixture();
            let mut recipe = load_recipe(&writer).unwrap();
            match case {
                "tree-without-acknowledgment" => recipe.tree_retired = true,
                "acknowledgment-before-tree" => recipe.retained_materialized = Some(true),
                "acknowledgment-without-destination" => {
                    recipe.retained_root = None;
                    recipe.retained_materialized = Some(true);
                    recipe.tree_retired = true;
                }
                "absent-after-execution" => {
                    recipe.prepared = true;
                    recipe.execution_started = true;
                    recipe.preparation_cancelled = true;
                    recipe.retained_materialized = Some(false);
                    recipe.tree_retired = true;
                }
                "absent-without-cancellation" => {
                    recipe.retained_materialized = Some(false);
                    recipe.tree_retired = true;
                }
                "terminal-without-tree" => recipe.retired = true,
                "changed-destination" => {
                    recipe.retained_root = Some(format!(
                        "{}-other",
                        recipe.retained_root.as_deref().unwrap()
                    ));
                }
                "changed-pair-token" => {
                    recipe.pair.as_mut().unwrap().1 = "1123456789abcdef0123456789abcdef".into();
                }
                "missing-retained-authority" => {
                    recipe.source_roots = vec![recipe.retire_root.clone().unwrap()];
                }
                _ => unreachable!(),
            }
            writer
                .set_recovery(serde_json::to_value(recipe).unwrap())
                .unwrap();
            let before = std::fs::read(&writer.path).unwrap();
            let disk_writer = DurableLeaseWriter {
                path: writer.path.clone(),
                recovery_ownership: None,
                lease: Arc::new(Mutex::new(serde_json::from_slice(&before).unwrap())),
            };
            assert!(
                load_recipe(&disk_writer).is_err(),
                "accepted contradictory state: {case}"
            );
            assert_eq!(std::fs::read(&writer.path).unwrap(), before, "{case}");
        }
    }

    #[test]
    fn retained_source_recovery_distinguishes_retained_bytes_from_cancelled_absence() {
        let _guard = test_guard!();
        for materialized in [true, false] {
            let (_directory, writer, _worker) = retained_preparation_fixture();
            let mut session = RecoverySession {
                recipe: load_recipe(&writer).unwrap(),
                writer: writer.clone(),
            };
            if materialized {
                session.recipe.prepared = true;
                session.starting_execution().unwrap();
                session.completed(0).unwrap();
            } else {
                session.recipe.preparation_cancelled = true;
                session.persist().unwrap();
            }
            // This fixture supplies the filesystem acknowledgment to exercise
            // journal validation. The rename protocol has separate OS tests.
            session.recipe.retained_materialized = Some(materialized);
            session.tree_retired().unwrap();
            let persisted = reload_publication(&session).recipe;
            assert!(persisted.tree_retired);
            assert_eq!(persisted.retained_materialized, Some(materialized));
            assert_eq!(persisted.execution_started, materialized);
            assert_eq!(persisted.preparation_cancelled, !materialized);
            assert_eq!(persisted.retained_root, session.recipe.retained_root);
            assert_eq!(persisted.pair, session.recipe.pair);
            assert!(!persisted.sources_released);
            assert!(!persisted.pair_released);
            assert!(!persisted.retired);
            assert!(writer.ensure_released_for_retry().is_err());
        }
    }

    #[test]
    fn source_intent_rejects_invalid_paths_and_identity_before_journaling() {
        let invalid_roots = [
            "relative",
            "/data/projects/source-recovery/",
            "/data/projects//source-recovery",
            "/data/projects/./source-recovery",
            "/data/projects/../source-recovery",
            "/data/projects/source\nrecovery",
            "/data/projects/source\rrecovery",
            "/data/projects/source\0recovery",
        ];
        for (roots, identity) in invalid_roots
            .into_iter()
            .map(|root| (vec![root.to_owned()], "abc123"))
            .chain([
                (Vec::new(), "abc123"),
                (vec!["/data/projects/source-recovery".into()], ""),
                (vec!["/data/projects/source-recovery".into()], "bad/token"),
            ])
        {
            let (directory, writer, worker) = admitted_preparation_fixture();
            let before = std::fs::read(&writer.path).unwrap();
            let result = RecoverySession::begin(
                &writer,
                &worker,
                roots.clone(),
                None,
                None,
                None,
                TransferConfig::default(),
                directory.path().to_owned(),
                identity.into(),
            );
            assert!(
                result.is_err(),
                "admitted invalid intent {roots:?}/{identity:?}"
            );
            assert_eq!(std::fs::read(&writer.path).unwrap(), before);
            assert!(writer.snapshot().recovery.is_none());
            assert_eq!(writer.snapshot().identity.remote_build_id, Some(41));
        }
    }

    #[test]
    fn source_intent_is_durable_before_remote_acquisition_and_blocks_re_admission() {
        let (_directory, writer, worker) = preparation_fixture();
        let disk: DurableJobLease =
            serde_json::from_slice(&std::fs::read(&writer.path).unwrap()).unwrap();
        let recipe: RecoveryRecipe = serde_json::from_value(disk.recovery.unwrap()).unwrap();
        assert_eq!(recipe.identity, "abc123");
        assert_eq!(recipe.source_roots, ["/data/projects/source-recovery"]);
        assert!(!recipe.prepared);
        assert!(!recipe.execution_started);
        assert!(recipe.phases.is_empty());
        assert!(writer.ensure_released_for_retry().is_err());
        assert!(writer.admit(42, &worker.id).is_err());
        assert_eq!(writer.snapshot().identity.remote_build_id, Some(41));
        assert!(writer.acknowledge_terminal().is_err());
    }

    fn source_sync_fixture() -> (tempfile::TempDir, RecoverySession, SourceSyncReport) {
        let (directory, writer, _worker) = preparation_fixture();
        let report = SourceSyncReport {
            roots: vec![SourceSyncRoot {
                local_root: directory.path().to_owned(),
                remote_root: "/data/projects/source-recovery".into(),
                mode: "full".into(),
            }],
        };
        let session = RecoverySession::require_source_sync(&writer, report.clone()).unwrap();
        (directory, session, report)
    }

    #[test]
    fn source_sync_requires_exact_admitted_closure_before_success() {
        let (_directory, mut session, report) = source_sync_fixture();
        let writer = session.writer.clone();
        let before = writer.snapshot();
        let pending = load_recipe(&writer).unwrap();
        assert_eq!(pending.version, 3);
        assert!(!pending.source_sync_complete());
        assert!(!pending.prepared);
        assert!(!pending.execution_started);
        assert!(session.starting_execution().is_err());
        assert!(session.returned(0).is_err());
        let mut wrong_remote = report.clone();
        wrong_remote.roots[0].remote_root = "/data/projects/unadmitted".into();
        assert!(session.source_sync_uploaded(&wrong_remote).is_err());
        assert!(
            session
                .source_sync_uploaded(&SourceSyncReport { roots: Vec::new() })
                .is_err()
        );
        let mut wrong_mode = report.clone();
        wrong_mode.roots[0].mode = "workspace_metadata".into();
        assert!(session.source_sync_uploaded(&wrong_mode).is_err());
        let mut wrong_local = report.clone();
        wrong_local.roots[0].local_root = PathBuf::from("/different/local/source");
        assert!(session.source_sync_uploaded(&wrong_local).is_err());
        assert_eq!(writer.snapshot(), before);

        session.source_sync_uploaded(&report).unwrap();
        assert!(load_recipe(&writer).unwrap().source_sync_complete());
        assert!(
            session.returned(0).is_err(),
            "upload success is not release acknowledgment"
        );
        assert!(session.source_sync_uploaded(&report).is_err());
        session.sources_released().unwrap();
        session.returned(0).unwrap();
        session.retired().unwrap();
        let finished = load_recipe(&writer).unwrap();
        assert_eq!(finished.returned, Some(0));
        assert_eq!(finished.exit_code, None);
        assert!(
            !finished.prepared && !finished.execution_started && !finished.preparation_cancelled
        );
        assert!(!finished.tree_retired && !finished.pair_released);
        assert!(finished.retired && finished.sources_released);
        assert!(finished.phases.is_empty());
        writer.record_exit(0).unwrap();
        writer.acknowledge_terminal().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fresh_success_releases_custody_but_archived_or_recovered_jobs_keep_it() {
        // Source-only success exercises the real live writer, final transition
        // and retained snapshot gate without pretending a worker executed.
        for custody in ["fresh", "archived", "recovered", "unknown-recipe-field"] {
            let (directory, _fixture_writer, worker) = admitted_preparation_fixture();
            let mut writer =
                DurableLeaseWriter::create_in(directory.path(), "source sync", true, false)
                    .unwrap();
            writer.admit(41, &worker.id).unwrap();
            RecoverySession::begin(
                &writer,
                &worker,
                vec!["/data/projects/source-recovery".into()],
                None,
                None,
                None,
                TransferConfig::default(),
                directory.path().to_owned(),
                "abc123".into(),
            )
            .unwrap();
            let report = SourceSyncReport {
                roots: vec![SourceSyncRoot {
                    local_root: directory.path().to_owned(),
                    remote_root: "/data/projects/source-recovery".into(),
                    mode: "full".into(),
                }],
            };
            let mut session =
                RecoverySession::require_source_sync(&writer, report.clone()).unwrap();
            session.source_sync_uploaded(&report).unwrap();
            session.sources_released().unwrap();
            session.returned(0).unwrap();
            session.retired().unwrap();
            drop(session);
            let retained = if custody == "archived" {
                Some(
                    writer
                        .recovery_ownership
                        .as_ref()
                        .unwrap()
                        .retain_snapshot(&writer.snapshot())
                        .unwrap(),
                )
            } else {
                None
            };
            if custody == "recovered" {
                let path = writer.path.clone();
                writer.recovery_ownership = None;
                writer.recovery_ownership = Some(Arc::new(
                    crate::hook::after_gate_release(|| async {
                        recovery_owner::acquire_gate(&path)
                    })
                    .await
                    .unwrap(),
                ));
            }
            if custody == "unknown-recipe-field" {
                let mut recipe = writer.snapshot().recovery.unwrap();
                recipe["future_retained_evidence"] = serde_json::json!("must remain indexed");
                writer.set_recovery(recipe).unwrap();
            }
            writer.record_exit(0).unwrap();
            writer.acknowledge_terminal().unwrap();
            let completed = writer.snapshot();
            assert_eq!(
                completed.custody_release.is_some(),
                custody == "fresh",
                "{custody}"
            );
            if let Some(release) = &completed.custody_release {
                release.validate_for(&completed).unwrap();
                assert!(release.payloads.is_empty());
                assert!(
                    writer
                        .recovery_ownership
                        .as_ref()
                        .unwrap()
                        .retain_snapshot(&completed)
                        .is_err()
                );
                assert!(
                    writer.admit(42, &worker.id).is_err(),
                    "final release cannot be readmitted"
                );
                writer.acknowledge_terminal().unwrap();
            }
            if let Some(retained) = retained {
                assert!(retained.is_file());
            }
            let persisted =
                DurableLeaseWriter::read_journal(&writer.path, &writer.wrapper_id()).unwrap();
            assert_eq!(persisted, writer.snapshot());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fresh_artifact_free_job_releases_custody_and_its_history_is_reclaimed() {
        // `rch exec --job` syncs no artifacts back: its recipe has no retrieval
        // phase, so it never creates or adopts a staging tree. A successful run
        // must still hand off its spent recipe, or the daemon keeps the journal
        // forever (bd-q4403).
        use rch_common::job_identity::journal::{lease_reap_candidate, prune_job_leases};

        let _guard = test_guard!();
        let (directory, _fixture_writer, worker) = admitted_preparation_fixture();
        let lease_directory = directory.path().join("leases");
        let writer =
            DurableLeaseWriter::create_in(&lease_directory, "./run-gate", true, false).unwrap();
        writer.admit(41, &worker.id).unwrap();
        let remote = "/data/projects/source-recovery";
        RecoverySession::begin(
            &writer,
            &worker,
            vec![remote.into()],
            None,
            None,
            None,
            TransferConfig::default(),
            directory.path().to_owned(),
            "abc123".into(),
        )
        .unwrap();
        let pipeline = TransferPipeline::new(
            directory.path().to_owned(),
            "job-recovery".into(),
            "job-recovery".into(),
            TransferConfig::default(),
        )
        .with_remote_path_override(remote);
        let mut session = RecoverySession::prepare(
            &writer,
            &worker,
            &pipeline,
            vec![remote.into()],
            None,
            None,
            None,
            TransferConfig::default(),
            directory.path().to_owned(),
            None,
            Some(CompilationKind::Job),
            "./run-gate",
            &[],
            "abc123".into(),
        )
        .unwrap();
        assert!(session.recipe.phases.is_empty());
        // The terminal checkpoints the live orchestration persists for a job.
        session.starting_execution().unwrap();
        session.completed(0).unwrap();
        session.returned(0).unwrap();
        session.tree_retired().unwrap();
        session.pair_released().unwrap();
        session.sources_released().unwrap();
        session.retired().unwrap();
        drop(session);
        let finished = load_recipe(&writer).unwrap();
        assert!(finished.retired && finished.staging_ownership.is_none());

        writer.record_exit(0).unwrap();
        writer.acknowledge_terminal().unwrap();
        let completed = writer.snapshot();
        let release = completed
            .custody_release
            .as_ref()
            .expect("a fresh successful job without retrieval phases releases its spent recipe");
        release.validate_for(&completed).unwrap();
        assert!(release.payloads.is_empty());
        let hour_ms = 60 * 60 * 1000;
        assert!(lease_reap_candidate(
            &writer.path,
            &completed,
            completed.heartbeat_unix_ms + hour_ms,
            hour_ms
        ));

        // Once the live owner is gone, the supported reclaimer removes it.
        let lease_path = writer.path.clone();
        let wrapper = writer.wrapper_id();
        drop(writer);
        tokio::time::sleep(Duration::from_millis(5)).await;
        let report = crate::hook::after_gate_release(|| async {
            let report = prune_job_leases(&lease_directory, Duration::from_millis(1), true)?;
            if report.busy > 0 {
                return Err(crate::hook::JobJournalBusy.into());
            }
            Ok(report)
        })
        .await
        .unwrap();
        assert_eq!(report.reclaimed, vec![wrapper]);
        assert!(!lease_path.exists());
    }

    #[test]
    fn source_sync_recovery_rejects_conflicting_operation_and_grant_evidence() {
        let (_directory, mut session, report) = source_sync_fixture();
        session.source_sync_uploaded(&report).unwrap();
        let original = session.writer.snapshot().recovery.unwrap();
        for (field, value) in [
            ("version", serde_json::json!(2)),
            ("source_sync", serde_json::Value::Null),
            ("prepared", serde_json::json!(true)),
            ("execution_started", serde_json::json!(true)),
            ("exit_code", serde_json::json!(0)),
            ("preparation_cancelled", serde_json::json!(true)),
            ("source_cancellation_settled", serde_json::json!(false)),
            ("tree_retired", serde_json::json!(true)),
            ("pair_released", serde_json::json!(true)),
            ("retired", serde_json::json!(true)),
            ("source_roots", serde_json::json!(["/data/projects/other"])),
            ("source_authority_namespace", serde_json::Value::Null),
        ] {
            let mut changed = original.clone();
            changed[field] = value;
            let mut lease = session.writer.snapshot();
            lease.recovery = Some(changed);
            let forged = DurableLeaseWriter {
                path: session.writer.path.clone(),
                recovery_ownership: None,
                lease: Arc::new(Mutex::new(lease)),
            };
            assert!(
                load_recipe(&forged).is_err(),
                "accepted contradictory {field}"
            );
        }
        let mut changed = original;
        changed["source_sync"]["report"]["roots"][0]["mode"] = serde_json::json!("unknown");
        assert!(
            serde_json::from_value::<RecoveryRecipe>(changed)
                .unwrap()
                .validate_operation()
                .is_err()
        );
    }

    #[tokio::test]
    async fn completed_source_sync_recovers_release_without_execution_or_cancellation() {
        let (_directory, mut session, report) = source_sync_fixture();
        session.source_sync_uploaded(&report).unwrap();
        let writer = session.writer.clone();
        assert!(!cancel_preparation(&writer, 1).await.unwrap());
        let pending = writer.snapshot();
        let calls = std::cell::Cell::new(0);
        assert!(
            session
                .finish_source_sync_with(async |_, _, _, _| {
                    calls.set(calls.get() + 1);
                    anyhow::bail!("release confirmation lost")
                })
                .await
                .is_err()
        );
        assert_eq!(writer.snapshot(), pending);
        assert!(!writer.snapshot().terminal_acknowledged);
        let mut resumed = RecoverySession {
            recipe: load_recipe(&writer).unwrap(),
            writer: writer.clone(),
        };
        resumed
            .finish_source_sync_with(async |worker, roots, identity, namespace| {
                calls.set(calls.get() + 1);
                assert_eq!(worker.id.as_str(), "source-recovery");
                assert_eq!(roots, ["/data/projects/source-recovery"]);
                assert_eq!(identity, "abc123");
                assert_eq!(namespace, SourceAuthorityNamespace::Current);
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(calls.get(), 2);
        assert!(!cancel_preparation(&writer, 1).await.unwrap());
        let mut settled = RecoverySession {
            recipe: load_recipe(&writer).unwrap(),
            writer: writer.clone(),
        };
        settled
            .finish_source_sync_with(async |_, _, _, _| {
                panic!("acknowledged source release must not reopen the worker")
            })
            .await
            .unwrap();
        let finished = load_recipe(&writer).unwrap();
        assert_eq!(finished.returned, Some(0));
        assert!(finished.retired && finished.sources_released);
        assert!(
            !finished.execution_started && !finished.prepared && !finished.preparation_cancelled
        );
        assert!(finished.exit_code.is_none());
    }

    #[tokio::test]
    async fn interrupted_source_sync_before_upload_checkpoint_stays_failed_preparation() {
        let (_directory, mut session, _report) = source_sync_fixture();
        assert!(
            session
                .finish_source_sync_with(async |_, _, _, _| {
                    panic!("partial uploads cannot use successful release")
                })
                .await
                .is_err()
        );
        let mut cancelled = session.recipe.clone();
        cancelled.preparation_cancelled = true;
        session.persist_next_recipe(cancelled).unwrap();
        session.tree_retired().unwrap();
        session.pair_released().unwrap();
        session.sources_released().unwrap();
        session.returned(EXIT_BUILD_ERROR).unwrap();
        session
            .reconcile_source_cancellation_with(async |_, _, _| Ok(()))
            .await
            .unwrap();
        session.retired().unwrap();
        let finished = load_recipe(&session.writer).unwrap();
        assert!(!finished.source_sync_complete());
        assert_eq!(finished.returned, Some(EXIT_BUILD_ERROR));
        assert!(finished.preparation_cancelled && finished.retired);
        assert_eq!(finished.source_cancellation_settled, Some(true));
        assert!(!finished.execution_started);
    }

    #[test]
    fn source_execution_requires_preparation_and_persists_before_launch() {
        let (_directory, writer, _worker) = preparation_fixture();
        let mut session = RecoverySession {
            recipe: load_recipe(&writer).unwrap(),
            writer: writer.clone(),
        };
        assert!(session.starting_execution().is_err());
        session.recipe.prepared = true;
        session.starting_execution().unwrap();
        let disk: DurableJobLease =
            serde_json::from_slice(&std::fs::read(&writer.path).unwrap()).unwrap();
        let recipe: RecoveryRecipe = serde_json::from_value(disk.recovery.unwrap()).unwrap();
        assert!(recipe.execution_started);
        assert!(
            session.starting_execution().is_err(),
            "a prepared execution is consumed once"
        );
    }

    #[test]
    fn prepared_dependencies_must_be_accepted_and_durable_before_execution() {
        use rch_common::prepared_dependencies::{
            PREPARED_DEPENDENCY_VERSION, PreparedDependencyAttestation,
            PreparedDependencyDisposition, PreparedDependencyFile, PreparedDependencyFileKind,
            PreparedDependencyInventory, PreparedDependencyRequest, PreparedDependencyState,
        };
        let (_directory, writer, _worker) = preparation_fixture();
        let mut session = RecoverySession {
            recipe: load_recipe(&writer).unwrap(),
            writer: writer.clone(),
        };
        session.recipe.prepared = true;
        let request = PreparedDependencyRequest {
            schema_version: PREPARED_DEPENDENCY_VERSION,
            attempt_id: session.recipe.identity.clone(),
            source_owner: session.recipe.identity.clone(),
            build_id: session.recipe.build_id.to_string(),
            command_sha256: "a".repeat(64),
            source_content_root: "b".repeat(64),
            source_root: session.recipe.source_roots[0].clone(),
            project_relative: String::new(),
            preparation_relative: None,
            files: vec![PreparedDependencyFile {
                path: "package.json".into(),
                kind: PreparedDependencyFileKind::Regular,
                sha256: "c".repeat(64),
                byte_count: 2,
                executable: false,
                symlink_target: None,
            }],
            directories: Vec::new(),
        };
        session.require_prepared_dependencies(&request).unwrap();
        let pending = load_recipe(&writer).unwrap();
        assert!(pending.prepared_dependencies.is_some());
        assert!(
            pending
                .prepared_dependencies
                .unwrap()
                .attestation_digest
                .is_none()
        );
        assert!(session.starting_execution().is_err());

        let inventory = PreparedDependencyInventory::default();
        let state = PreparedDependencyState {
            version: PREPARED_DEPENDENCY_VERSION,
            project: request.source_root.clone(),
            root_device: 1,
            root_inode: 2,
            input_fingerprint: "d".repeat(64),
            package_manager: "bun".into(),
            frozen: true,
            inventory_digest: inventory.digest().unwrap(),
            inventory,
        };
        let attestation = PreparedDependencyAttestation {
            version: PREPARED_DEPENDENCY_VERSION,
            request_digest: request.digest().unwrap(),
            state_digest: state.digest().unwrap(),
            state,
            disposition: PreparedDependencyDisposition::Fresh,
        };
        let mut other_attempt = request.clone();
        other_attempt.attempt_id.push_str("-other");
        assert!(
            session
                .accept_prepared_dependencies(&other_attempt, &attestation)
                .is_err()
        );
        assert!(session.starting_execution().is_err());
        session
            .accept_prepared_dependencies(&request, &attestation)
            .unwrap();
        let accepted = load_recipe(&writer).unwrap();
        assert_eq!(
            accepted.prepared_dependencies.unwrap().attestation_digest,
            Some(attestation.digest().unwrap())
        );
        assert!(!accepted.execution_started);
        session.starting_execution().unwrap();
        assert!(load_recipe(&writer).unwrap().execution_started);
        assert!(
            session
                .accept_prepared_dependencies(&request, &attestation)
                .is_err()
        );
    }

    #[test]
    fn delayed_heartbeat_publication_cannot_roll_back_execution_admission() {
        let (_directory, writer, _worker) = preparation_fixture();
        let mut recipe = load_recipe(&writer).unwrap();
        recipe.prepared = true;
        let mut session = RecoverySession {
            recipe,
            writer: writer.clone(),
        };
        let (captured_tx, captured_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let heartbeat_writer = writer.clone();
        let older = std::thread::spawn(move || {
            heartbeat_writer.persist_snapshot(|path, bytes| {
                captured_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                atomic_write_private(path, bytes)
            })
        });
        captured_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let (starting_tx, starting_rx) = std::sync::mpsc::channel();
        let (finished_tx, finished_rx) = std::sync::mpsc::channel();
        let newer = std::thread::spawn(move || {
            starting_tx.send(()).unwrap();
            let result = session.starting_execution();
            finished_tx.send(()).unwrap();
            result
        });
        starting_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let overtook = finished_rx.recv_timeout(Duration::from_millis(200)).is_ok();
        // Release both threads before asserting so a failed ordering assertion
        // never strands a blocked publisher in the test process.
        release_tx.send(()).unwrap();
        older.join().unwrap().unwrap();
        newer.join().unwrap().unwrap();
        assert!(
            !overtook,
            "new execution admission overtook an older pending disk publication"
        );
        let disk: DurableJobLease =
            serde_json::from_slice(&std::fs::read(&writer.path).unwrap()).unwrap();
        let persisted: RecoveryRecipe = serde_json::from_value(disk.recovery.unwrap()).unwrap();
        assert!(
            persisted.execution_started,
            "a delayed heartbeat replaced the durable execution boundary with Preparing"
        );
    }

    #[tokio::test]
    async fn started_source_intent_cannot_be_cancelled_as_preparation() {
        let (_directory, writer, _worker) = preparation_fixture();
        let mut recipe = load_recipe(&writer).unwrap();
        recipe.prepared = true;
        recipe.execution_started = true;
        writer
            .set_recovery(serde_json::to_value(&recipe).unwrap())
            .unwrap();
        let before = std::fs::read(&writer.path).unwrap();
        assert!(!cancel_preparation(&writer, 1).await.unwrap());
        assert_eq!(
            std::fs::read(&writer.path).unwrap(),
            before,
            "a started attempt cannot contact the worker's cancellation path or rewrite its journal"
        );
    }

    /// bd-k70be: only a worker that was late is asked again, and not forever.
    #[tokio::test(start_paused = true)]
    async fn a_withdrawal_is_repeated_only_while_the_worker_is_late() {
        const WINDOW: Duration = Duration::from_secs(120);
        const TRY: Duration = Duration::from_secs(5);
        let unsettled = |reason: &str| {
            anyhow::anyhow!(
                "cannot cancel durable source intent: RCH_SOURCE_NAMESPACE_CONTROL_UNSETTLED \
                 cause=execution-or-process-settlement-unconfirmed: {reason}"
            )
        };
        let failure = |case: &str| match case {
            "busy lock" => anyhow::anyhow!(
                "cannot settle terminal source cancellation on w (status Some(73)): \
                 RCH_SOURCE_CANCELLATION_UNSETTLED RCH_SOURCE_SETTLEMENT_LOCK_BUSY identity=aa01 \
                 lock=/registry/metadata.lock elapsed_ms=5000"
            ),
            "worker's time limit" => {
                unsettled("the time limit passed io_psi_full_avg10=51.39 io_psi_full_avg60=53.39")
            }
            "no answer" => anyhow::anyhow!("SSH command timed out after 30s"),
            "lost lock" => anyhow::Error::new(crate::transfer::SourceAuthorityBusy(
                "timed out waiting 60s for source-authority locks on w".into(),
            )),
            "other verdict" => unsettled("the guardian ended without a result"),
            "old worker" => anyhow::anyhow!(
                "RCH_SOURCE_CANCELLATION_UNSETTLED deploy the matching rch-wkr with \
                 source-settlement support"
            ),
            other => panic!("unknown case {other}"),
        };
        for (case, late) in [
            ("busy lock", true),
            ("worker's time limit", true),
            ("no answer", true),
            ("lost lock", true),
            ("other verdict", false),
            ("old worker", false),
        ] {
            // The third try would work.
            let (mut tries, mut told) = (0, 0);
            let result = retry_while_worker_late(
                WINDOW,
                || told += 1,
                async || {
                    tokio::time::sleep(TRY).await;
                    tries += 1;
                    if tries < 3 {
                        Err(failure(case))
                    } else {
                        Ok(())
                    }
                },
            )
            .await;
            assert_eq!(result.is_ok(), late, "{case}");
            assert_eq!((tries, told), if late { (3, 1) } else { (1, 0) }, "{case}");

            // No try works. The last one starts when the window ends.
            let started = tokio::time::Instant::now();
            let error = retry_while_worker_late(
                WINDOW,
                || (),
                async || {
                    tokio::time::sleep(TRY).await;
                    Err::<(), _>(failure(case))
                },
            )
            .await
            .unwrap_err();
            assert_eq!(error.to_string(), failure(case).to_string());
            let expected = if late { WINDOW + TRY } else { TRY };
            let took = started.elapsed();
            assert!(
                took >= expected && took < expected + Duration::from_secs(1),
                "{case}: {took:?}"
            );
        }
    }

    /// A worker that refuses to hold room ends the build with 120 while its
    /// source is still being prepared (bd-xehux.3). The settled source grant
    /// must say 120 too, or the job is never acknowledged. Only the worker's
    /// answers come from a fixture.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_build_refused_before_its_upload_is_settled_with_its_own_exit_code() {
        const CHILD: &str = "RCH_TEST_REFUSED_PREPARATION_ROOT";
        const TEST: &str = concat!(
            module_path!(),
            "::a_build_refused_before_its_upload_is_settled_with_its_own_exit_code"
        );
        let Some(root) = std::env::var_os(CHILD).map(PathBuf::from) else {
            let root = tempfile::tempdir().unwrap().keep();
            rch_common::testing::write_program(
                &root.join("ssh"),
                r#"#!/bin/sh
cat >/dev/null
late_once() {
  [ -e "$RCH_TEST_REFUSED_PREPARATION_ROOT/$1" ] || return 0
  mv "$RCH_TEST_REFUSED_PREPARATION_ROOT/$1" "$RCH_TEST_REFUSED_PREPARATION_ROOT/$1-answered"
  printf '%s\n' "$2" >&2
  exit 73
}
case "$*" in
  *'set -- RCH_SOURCE_AUTHORITY_NAMESPACE'*) echo 'RCH_SOURCE_AUTHORITY_NAMESPACE current' ;;
  *'set -- RCH_SOURCE_INTENT_CANCEL'*)
    late_once late-cancel 'RCH_SOURCE_NAMESPACE_CONTROL_UNSETTLED cause=execution-or-process-settlement-unconfirmed: the time limit passed io_psi_full_avg10=51.39 io_psi_full_avg60=53.39'
    printf owned ;;
  *'set -- RCH_SOURCE_INTENT_FINISHED'*) echo RCH_SOURCE_INTENT_FINISHED ;;
  *'set -- RCH_SOURCE_CANCELLATION_SETTLED'*)
    late_once late-settle 'RCH_SOURCE_CANCELLATION_UNSETTLED RCH_SOURCE_SETTLEMENT_LOCK_BUSY identity=aa01 lock=/var/tmp/rch-source-authority-locks/claims-v1/metadata.lock elapsed_ms=5000'
    if [ -e "$RCH_TEST_REFUSED_PREPARATION_ROOT/lose-answer" ]; then
      mv "$RCH_TEST_REFUSED_PREPARATION_ROOT/lose-answer" "$RCH_TEST_REFUSED_PREPARATION_ROOT/lost"
      exit 255
    fi
    echo RCH_SOURCE_CANCELLATION_SETTLED ;;
  *) exit 11 ;;
esac
"#,
                0o755,
            );
            let path = std::env::join_paths(std::iter::once(root.clone()).chain(
                std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
            ))
            .unwrap();
            let output = tokio::time::timeout(
                Duration::from_secs(30),
                tokio::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", TEST.split_once("::").unwrap().1, "--nocapture"])
                    .env(CHILD, &root)
                    .env("PATH", path)
                    .env_remove("RCH_MOCK_SSH")
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .expect("bounded cancellation fixture")
            .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            return;
        };

        let refusal = anyhow::Error::new(crate::transfer::RemoteBuildCpuBudgetExceeded {
            worker_id: "source-recovery".into(),
            reason: "capacity_busy".into(),
            requested_slots: 2,
            capacity_slots: 4,
            reserved_slots: 4,
            memory: None,
            started: false,
            detail: "every slot is held".into(),
        });
        let exit = crate::hook::remote_failure_exit_code(&refusal);
        assert_eq!(exit, 120);
        let acknowledged = |writer: &DurableLeaseWriter| {
            writer.record_exit(exit).unwrap();
            writer.acknowledge_terminal().unwrap();
            assert!(writer.snapshot().terminal_acknowledged);
        };

        let (_directory, writer, _worker) = preparation_fixture();
        assert!(cancel_preparation(&writer, exit).await.unwrap());
        writer.ensure_released_for_retry().unwrap();
        acknowledged(&writer);

        // Two steps meet a busy worker (bd-k70be), with the answers of the two
        // builds that were lost. The same client still settles the claim.
        let (_directory, writer, _worker) = preparation_fixture();
        for step in ["late-cancel", "late-settle"] {
            std::fs::write(root.join(step), b"").unwrap();
        }
        let reporter = crate::hook::HookReporter::new(OutputVisibility::None);
        assert!(
            withdraw_failed_attempt(&writer, exit, &reporter)
                .await
                .unwrap()
        );
        for step in ["late-cancel", "late-settle"] {
            assert!(root.join(format!("{step}-answered")).exists(), "{step}");
        }
        writer.ensure_released_for_retry().unwrap();
        acknowledged(&writer);

        // The worker's last answer is lost. Recovery ends with the same code.
        let (_directory, writer, _worker) = preparation_fixture();
        std::fs::write(root.join("lose-answer"), b"").unwrap();
        assert!(cancel_preparation(&writer, exit).await.is_err());
        assert!(root.join("lost").exists());
        assert!(!load_recipe(&writer).unwrap().retired);
        // Recovery takes over only from a client that has ended.
        let mut wrapper = std::process::Command::new("true").spawn().unwrap();
        wrapper.wait().unwrap();
        {
            let mut lease = writer.lease.lock().unwrap();
            lease.wrapper_pid = wrapper.id();
            lease.process_start_ticks = None;
            lease.boot_id = None;
            lease.process_birth = None;
        }
        writer.persist().unwrap();
        let owned = recovery_owner::claim_journal(&writer).await.unwrap();
        let recovered = recover_owned_job_until_retired(&owned, false)
            .await
            .unwrap();
        assert_eq!(recovered, exit);
        acknowledged(&owned);
    }

    /// Record a real process that has ended as the job's client.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn client_dies_while_its_command_runs(writer: &DurableLeaseWriter) {
        use rch_common::process_identity::{
            OwnerPresence, ProcessObservation, observe_process, owner_presence,
        };
        use std::process::Stdio;

        let mut wrapper = std::process::Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = wrapper.id();
        let observation = observe_process(pid);
        wrapper.kill().unwrap();
        wrapper.wait().unwrap();
        let ProcessObservation::Present(birth) = observation else {
            panic!("fixture wrapper has no precise process identity: {observation:?}");
        };
        {
            let mut lease = writer.lease.lock().unwrap();
            lease.wrapper_pid = pid;
            lease.process_birth = Some(birth.clone());
            lease.phase = "execute".into();
        }
        writer.persist().unwrap();
        assert_eq!(owner_presence(pid, Some(&birth)), OwnerPresence::Absent);
    }

    /// A real local wrapper dies; the isolated SSH-process fixture supplies
    /// worker observations. This exercises detached recovery's production
    /// entry point, not a live SSH worker or a compiler execution.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn dead_execute_wrapper_waits_for_worker_settlement_without_retirement() {
        use rch_common::job_recovery::WorkerSettlementPending;
        use std::os::unix::fs::PermissionsExt;

        const CHILD: &str = "RCH_TEST_PENDING_RECOVERY_ROOT";
        const TEST: &str = concat!(
            module_path!(),
            "::dead_execute_wrapper_waits_for_worker_settlement_without_retirement"
        );
        if std::env::var_os(CHILD).is_none() {
            let root = tempfile::tempdir().unwrap().keep();
            let ssh = root.join("ssh");
            std::fs::write(
                &ssh,
                r#"#!/bin/sh
set -eu
root=$RCH_TEST_PENDING_RECOVERY_ROOT
mode=$(cat "$root/mode")
case "$*" in
  *'if [ -f '*)
    printf 'completion\n' >> "$root/calls"
    case "$mode" in
      receipt-failed) exit 7 ;;
      foreign-receipt) printf 'another-execution 0\n' ;;
      slow-receipt) [ "$(grep -c completion "$root/calls")" -gt 1 ] || exec sleep 12 ;;
    esac
    ;;
  *'sh -s'*)
    payload=$(cat)
    case "$payload" in
      *'rch-exec-probe'*) ;;
      *) printf 'unexpected\n' >> "$root/calls"; exit 8 ;;
    esac
    printf 'probe\n' >> "$root/calls"
    case "$mode" in
      active|slow-receipt) printf 'RCH_EXEC_ACTIVE\n' ;;
      completion-race) printf 'RCH_EXEC_COMPLETED\n' ;;
      malformed) printf 'RCH_EXEC_ACTIVE\nRCH_EXEC_LOST\n' ;;
      failed) printf 'RCH_EXEC_ACTIVE\n'; exit 9 ;;
      *) exit 10 ;;
    esac
    ;;
  *) printf 'unexpected\n' >> "$root/calls"; exit 11 ;;
esac
"#,
            )
            .unwrap();
            std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
            let path = std::env::join_paths(std::iter::once(root.clone()).chain(
                std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
            ))
            .unwrap();
            let output = tokio::time::timeout(
                Duration::from_secs(30),
                tokio::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", TEST.split_once("::").unwrap().1, "--nocapture"])
                    .env(CHILD, &root)
                    .env("PATH", path)
                    .env_remove("RCH_MOCK_SSH")
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .expect("bounded pending-worker recovery fixture")
            .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            return;
        }

        let root = PathBuf::from(std::env::var_os(CHILD).unwrap());
        let (_directory, writer, _worker) = preparation_fixture();
        let mut recipe = load_recipe(&writer).unwrap();
        recipe.prepared = true;
        recipe.execution_started = true;
        writer
            .set_recovery(serde_json::to_value(&recipe).unwrap())
            .unwrap();
        client_dies_while_its_command_runs(&writer);
        let before = writer.snapshot();
        let journal = std::fs::read(&writer.path).unwrap();
        for (mode, pending, calls) in [
            ("active", true, "completion\nprobe\n"),
            ("completion-race", true, "completion\nprobe\n"),
            ("malformed", false, "completion\nprobe\n"),
            ("failed", false, "completion\nprobe\n"),
            ("receipt-failed", false, "completion\n"),
            ("foreign-receipt", false, "completion\n"),
            // The first read outlasts its ten seconds, as on a stalled disk.
            ("slow-receipt", true, "completion\ncompletion\nprobe\n"),
        ] {
            std::fs::write(root.join("mode"), mode).unwrap();
            std::fs::write(root.join("calls"), b"").unwrap();
            let error = Box::pin(recover_job_with_daemon(&writer, async |_: &str| {
                panic!("unsettled worker must not release daemon ownership")
            }))
            .await
            .unwrap_err();
            assert_eq!(
                error.is::<WorkerSettlementPending>(),
                pending,
                "{mode}: {error:#}"
            );
            assert_eq!(
                std::fs::read_to_string(root.join("calls")).unwrap(),
                calls,
                "{mode}"
            );
            assert_eq!(writer.snapshot(), before, "{mode}");
            assert_eq!(std::fs::read(&writer.path).unwrap(), journal, "{mode}");
            assert!(!load_recipe(&writer).unwrap().retired);
            assert!(!writer.snapshot().terminal_acknowledged);
            assert!(!cancel_preparation(&writer, 1).await.unwrap());
            assert!(writer.ensure_released_for_retry().is_err());
            // A pending observation must release the local recovery gate so
            // another bounded attempt can inspect later worker settlement.
            drop(recovery_owner::claim_journal(&writer).await.unwrap());
        }

        // The dead wrapper already recorded its payload. The default path
        // must not contact the worker again until the root is restored. An
        // explicit abandonment still requires a matching worker receipt.
        let (_source, _stage, output, mut mapped) = mapped_result_fixture();
        mapped.starting_execution().unwrap();
        mapped.completed(17).unwrap();
        {
            let mut lease = mapped.writer.lease.lock().unwrap();
            lease.wrapper_pid = before.wrapper_pid;
            lease.process_birth = before.process_birth.clone();
        }
        mapped.writer.persist().unwrap();
        std::fs::rename(output.path(), output.path().with_extension("retained")).unwrap();
        std::fs::write(root.join("mode"), "active").unwrap();
        std::fs::write(root.join("calls"), b"").unwrap();
        let owned = recovery_owner::claim_journal(&mapped.writer).await.unwrap();
        let before = std::fs::read(&owned.path).unwrap();
        let error = Box::pin(recover_owned_job_until_retired(&owned, false))
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("--abandon-lost-results"),
            "{error:#}"
        );
        assert_eq!(std::fs::read(root.join("calls")).unwrap(), b"");
        let error = Box::pin(recover_owned_job_until_retired(&owned, true))
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("completion is unconfirmed"),
            "{error:#}"
        );
        assert_eq!(std::fs::read(root.join("calls")).unwrap(), b"completion\n");
        assert_eq!(std::fs::read(&owned.path).unwrap(), before);
    }

    fn undelivered_phase(name: &str, result_dir: Option<&str>) -> RecoveryPhase {
        RecoveryPhase {
            name: name.into(),
            local: "/unused/caller".into(),
            remote: "/data/projects/source-recovery".into(),
            patterns: Vec::new(),
            result_dir: result_dir.map(PathBuf::from),
            custom_target: false,
            output_gate: false,
            cargo_outputs: None,
            native_outputs: None,
            baseline: BTreeMap::new(),
            published: BTreeMap::new(),
            pending: None,
            publication_journal: None,
            uploaded: BTreeMap::new(),
            complete: false,
            missing_result: None,
        }
    }

    /// bd-d4out: leaving outputs behind is a missing delivery whenever normal
    /// recovery would have owed them, and never changes the command's status.
    #[test]
    fn a_job_ended_without_outputs_reports_what_it_still_owed() {
        let build = || undelivered_phase("project", None);
        let reports = || undelivered_phase("result:reports", Some("reports"));
        let done = |mut phase: RecoveryPhase| {
            phase.complete = true;
            phase
        };
        for (command, phases, expected) in [
            (0, vec![build()], EXIT_ARTIFACT_TRANSFER_FAILED),
            (
                0,
                vec![done(build()), reports()],
                EXIT_ARTIFACT_TRANSFER_FAILED,
            ),
            (0, vec![done(build()), done(reports())], 0),
            // A failed command returns no build outputs anyway.
            (101, vec![build()], 101),
            (101, vec![build(), done(reports())], 101),
            (101, vec![build(), reports()], EXIT_ARTIFACT_TRANSFER_FAILED),
        ] {
            let (_directory, writer, _worker) = preparation_fixture();
            let mut session = RecoverySession {
                recipe: load_recipe(&writer).unwrap(),
                writer,
            };
            session.recipe.prepared = true;
            session.recipe.execution_started = true;
            session.recipe.phases = phases;
            session.recipe.outputs_given_up = true;
            session.completed(command).unwrap();
            assert_eq!(
                session.recipe.exit_without_outputs(command),
                expected,
                "command {command}"
            );
            session.returned(expected).unwrap();
            let journal = load_recipe(&session.writer).unwrap();
            assert_eq!(journal.returned, Some(expected));
            assert_eq!(journal.exit_code, Some(command));
            let mut report = serde_json::json!({});
            crate::hook::report_given_up_outputs(&session.writer.snapshot(), &mut report);
            assert_eq!(
                report,
                serde_json::json!({"outputs_given_up": true, "command_exit_code": command})
            );
        }

        let (_directory, writer, _worker) = retained_preparation_fixture();
        let mut recipe = load_recipe(&writer).unwrap();
        recipe.phases = vec![build()];
        // A failed `go test` can still have written the coverage report that
        // its caller asked for. The client may have died before it looked.
        for (outcome, expected) in [
            (serde_json::json!(null), EXIT_ARTIFACT_TRANSFER_FAILED),
            (
                serde_json::json!({"state": "present", "exit": 1}),
                EXIT_ARTIFACT_TRANSFER_FAILED,
            ),
            (serde_json::json!({"state": "absent", "exit": 1}), 1),
        ] {
            recipe.go_coverage_capture = Some(
                serde_json::from_value(
                    serde_json::json!({"token": "a".repeat(32), "outcome": outcome}),
                )
                .unwrap(),
            );
            assert_eq!(recipe.exit_without_outputs(1), expected, "{outcome}");
        }

        // A half-finished local copy is evidence only while somebody wants it.
        recipe.go_coverage_capture = None;
        assert!(recipe.retain_staging_evidence());
        recipe.outputs_given_up = true;
        assert!(!recipe.retain_staging_evidence());
    }

    /// The command that the refusal names must carry every declared result
    /// directory that is still missing. Nothing here may reach the worker.
    #[tokio::test]
    async fn declared_results_are_given_up_only_by_name() {
        let _guard = test_guard!();
        let (_directory, writer, _worker) = preparation_fixture();
        let mut recipe = load_recipe(&writer).unwrap();
        recipe.prepared = true;
        recipe.execution_started = true;
        recipe.exit_code = Some(0);
        recipe.phases = vec![
            undelivered_phase("project", None),
            undelivered_phase("result:reports", Some("reports")),
            undelivered_phase("result:out/my shards", Some("out/my shards")),
        ];
        let mut arrived = undelivered_phase("result:logs", Some("logs"));
        arrived.complete = true;
        recipe.phases.push(arrived);
        writer
            .set_recovery(recipe.storage_value().unwrap())
            .unwrap();
        let before = std::fs::read(&writer.path).unwrap();
        let complete_command = format!(
            "`rch jobs recover --without-outputs --without-result-dir reports \
             --without-result-dir 'out/my shards' {}`",
            writer.wrapper_id()
        );
        // Other messages have only the stored record. Once a delivery has begun,
        // its progress is in a file that only the owner of the job may read.
        let mut stored = recipe.storage_value().unwrap();
        let begun = stored["phases"][1].as_object_mut().unwrap();
        for field in ["baseline", "published", "pending"] {
            begun.remove(field).unwrap();
        }
        let head = [0_u8; 32];
        begun.insert(
            "publication_journal".into(),
            serde_json::json!({
                "version": 1, "name": "progress", "directory_device": 1, "directory_inode": 1,
                "device": 1, "inode": 1, "owner": 1, "binding": "a",
                "initial": {"offset": 0, "sequence": 0, "head": head, "count": 0},
            }),
        );
        assert!(decode_recipe_value(stored.clone(), None).is_err());
        assert_eq!(
            command_without_outputs(&stored).map(|command| format!("`{command}`")),
            Some(complete_command.clone())
        );
        for (named, says) in [
            (&[][..], complete_command.clone()),
            // Also the one named already, or the printed command is refused too.
            (&["./reports"][..], complete_command),
            (
                &["reports", "report"][..],
                "no declared result directory 'report'; nothing was changed".into(),
            ),
        ] {
            let named = named.iter().map(PathBuf::from).collect::<Vec<_>>();
            let error = give_up_outputs(&writer, &named).await.unwrap_err();
            assert!(format!("{error:#}").contains(&says), "{error:#}");
            assert_eq!(std::fs::read(&writer.path).unwrap(), before);
        }
        give_up_outputs(&writer, &["reports".into(), "out/my shards".into()])
            .await
            .unwrap();
        let given_up = load_recipe(&writer).unwrap();
        assert!(given_up.outputs_given_up);
        assert_eq!(given_up.returned, None, "settling comes afterwards");

        // A job with nothing left to copy keeps its ordinary recovery.
        recipe
            .phases
            .iter_mut()
            .for_each(|phase| phase.complete = true);
        for prepare in [
            (|_| {}) as fn(&mut RecoveryRecipe),
            |recipe| recipe.returned = Some(0),
            |recipe| (recipe.execution_started, recipe.exit_code) = (false, None),
        ] {
            let mut settled = recipe.clone();
            prepare(&mut settled);
            writer
                .set_recovery(settled.storage_value().unwrap())
                .unwrap();
            let before = std::fs::read(&writer.path).unwrap();
            give_up_outputs(&writer, &[]).await.unwrap();
            assert_eq!(std::fs::read(&writer.path).unwrap(), before);
        }
        recipe.execution_started = false;
        recipe.outputs_given_up = true;
        writer
            .set_recovery(recipe.storage_value().unwrap())
            .unwrap();
        assert!(load_recipe(&writer).is_err(), "it never ran");
    }

    #[cfg(target_os = "linux")]
    struct PrivateSourceJob {
        base: PathBuf,
        case: String,
        session: RecoverySession,
        sources: RemoteSourceAuthorityLock,
        pair: RemoteSourceAuthorityLock,
    }

    /// Only ssh is replaced. Each child runs the real rch-wkr and lock
    /// programs with an independent registry, source tree and job journal.
    #[cfg(target_os = "linux")]
    async fn private_source_job(test: &str, cases: &[&str]) -> Option<PrivateSourceJob> {
        use super::super::super::ssh;

        const CHILD: &str = "RCH_TEST_PRIVATE_SOURCE_ROOT";
        const CASE: &str = "RCH_TEST_PRIVATE_SOURCE_CASE";
        if std::env::var_os(CHILD).is_none() {
            for case in cases {
                // Removed afterwards: kept on a worker, the retained folder in
                // it would hold the whole mirror for good (bd-q7vsu).
                let fixture = tempfile::tempdir().unwrap();
                let root = fixture.path().to_owned();
                let bin = root.join("bin");
                std::fs::create_dir(&bin).unwrap();
                let ssh = bin.join("ssh");
                // The umask is that of a login on many workers. The lock folder
                // does not exist yet, so the first command creates it, and the
                // reserve refuses one that is group-writable.
                // sed passes the worker's lock session on line by line. It must not
                // hold the session's stderr open after the remote command ended.
                rch_common::testing::write_program(
                    &ssh,
                    r#"#!/bin/sh
set -eu
umask 002
root=$RCH_TEST_PRIVATE_SOURCE_ROOT
echo ssh >> "$root/logins"
while [ "$#" -gt 0 ]; do
    case $1 in fixture.invalid | worker@fixture.invalid) break ;; esac
    shift
done
[ "$#" -gt 1 ] || exit 99
shift
here="s#/var/tmp/rch-source-authority-locks#$root/locks#g
s#/tmp/rch-source-authority-locks#$root/old-locks#g"
command=$(printf '%s\n' "$*" | sed "$here")
case $command in *rsync*) printf '%s\n' "$command" >> "$root/copies" ;; esac
case $command in
    *"command -v flock"*)
        if [ -f "$root/pause-reclaim" ]; then
            : > "$root/reclaiming"
            i=0
            while [ ! -f "$root/resume-reclaim" ]; do
                i=$((i+1))
                [ "$i" -lt 500 ] || exit 98
                sleep 0.02
            done
        fi
        ;;
esac
input=$root/input.$$
mkfifo "$input"
exec 3<&0
sed -u "$here" <&3 > "$input" 2> /dev/null &
feeder=$!
code=0
sh -c "$command" < "$input" 3<&- || code=$?
kill "$feeder" 2> /dev/null || :
exit "$code"
"#,
                    0o755,
                );
                let path = std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(
                    &std::env::var_os("PATH").unwrap_or_default(),
                )))
                .unwrap();
                let output = tokio::time::timeout(
                    Duration::from_secs(150),
                    tokio::process::Command::new(std::env::current_exe().unwrap())
                        .args(["--exact", test.split_once("::").unwrap().1, "--nocapture"])
                        .env(CHILD, &root)
                        .env(ssh::TEST_LOCK_FOLDERS, &root)
                        .env(CASE, case)
                        .env("RCH_STATE_HOME", root.join("state"))
                        .env(
                            "RCH_WKR_BIN",
                            crate::transfer::native_control_worker_for_test(),
                        )
                        .env("PATH", path)
                        .env("RCH_MOCK_SSH", "0")
                        .kill_on_drop(true)
                        .output(),
                )
                .await
                .expect("bounded private source job")
                .unwrap();
                assert!(output.status.success(), "case {case}: {output:?}");
                assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            }
            return None;
        }

        let base = PathBuf::from(std::env::var_os(CHILD).unwrap());
        let journals = default_job_lease_directory();
        assert!(journals.starts_with(&base), "{}", journals.display());
        std::fs::create_dir_all(&journals).unwrap();
        std::fs::create_dir(base.join("remote")).unwrap();
        let project = base.join("project");
        std::fs::create_dir(&project).unwrap();
        let folder = base.join("mirror/pool");
        let root = folder.to_str().unwrap();
        let first = "0123456789abcdef0123456789abcdef";
        let retained = format!("{root}.retained-{first}");
        let roots = vec![root.to_owned(), retained.clone()];
        let worker = WorkerConfig {
            id: WorkerId::new("source-recovery"),
            host: "fixture.invalid".into(),
            user: "worker".into(),
            identity_file: "/unused/test-key".into(),
            remote_base: Some(base.join("remote").to_str().unwrap().into()),
            ..WorkerConfig::default()
        };
        let identity = JobIdentity::new_local();
        let wrapper = identity.local_wrapper_id.clone();
        let client = DurableLeaseWriter {
            path: journals.join(format!("{wrapper}.json")),
            recovery_ownership: None,
            lease: Arc::new(Mutex::new(DurableJobLease::new(
                identity,
                std::process::id(),
                None,
                None,
                0,
                false,
                false,
                "test-command-fingerprint".into(),
            ))),
        };
        client.admit(41, &worker.id).unwrap();

        let limit = Duration::from_secs(60);
        let mut pair = ssh::acquire_clean_overlay_source_pair(&worker, root, first, limit)
            .await
            .unwrap();
        // The host may be a real worker. Its own lock folder is not for tests.
        assert!(
            std::fs::read_dir(base.join("locks"))
                .unwrap()
                .any(|entry| entry.unwrap().path().extension() == Some("owner".as_ref())),
            "the claim went to the lock folder of this host"
        );
        let sources = ssh::acquire_remote_source_authority_lock(
            &worker,
            &roots,
            Some(&mut pair),
            first,
            limit,
        )
        .await
        .unwrap();
        std::fs::create_dir_all(folder.join("target")).unwrap();
        std::fs::write(folder.join("target/app"), b"bytes that nobody needs").unwrap();
        RecoverySession::begin(
            &client,
            &worker,
            roots,
            Some((root.into(), first.into())),
            Some(root.into()),
            Some(retained),
            TransferConfig::default(),
            project,
            first.into(),
        )
        .unwrap();
        Some(PrivateSourceJob {
            base,
            case: std::env::var(CASE).unwrap(),
            session: RecoverySession {
                recipe: load_recipe(&client).unwrap(),
                writer: client,
            },
            sources,
            pair,
        })
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn live_execution_recovers_only_the_finished_source_owner() {
        use super::super::super::ssh;

        const TEST: &str = concat!(
            module_path!(),
            "::live_execution_recovers_only_the_finished_source_owner"
        );
        let cases = [
            "healthy",
            "pair",
            "sources",
            "both",
            "changed",
            "cancelled",
            "journal",
            "journal-during-reclaim",
            "release-committed",
            "release-late",
            "release-pair",
            "release-wrong-ack",
            "release-journal",
        ];
        let Some(PrivateSourceJob {
            base,
            case,
            mut session,
            mut sources,
            mut pair,
        }) = private_source_job(TEST, &cases).await
        else {
            return;
        };
        let worker = session.recipe.worker.clone();
        let folder = base.join("mirror/pool");
        let retained = PathBuf::from(session.recipe.retained_root.as_ref().unwrap());
        session.writer.recovery_ownership = Some(Arc::new(
            recovery_owner::acquire_gate(&session.writer.path).unwrap(),
        ));
        let pipeline = session.completion_pipeline(
            TransferPipeline::new(
                session.recipe.project_root.clone(),
                "holder-test".into(),
                "12345678".into(),
                TransferConfig::default(),
            )
            .with_remote_path_override(folder.to_str().unwrap())
            .with_source_authority(session.recipe.identity.clone())
            .unwrap(),
        );
        session.recipe.prepared = true;
        session.starting_execution().unwrap();
        let client = session.writer.clone();
        let journal = client.snapshot().recovery;
        let exit = match case.as_str() {
            "both" | "release-late" => 101,
            "sources" => 255,
            _ => 0,
        };
        let command = format!(
            "sh -c 'echo start >> starts; i=0; while [ ! -f finish ]; do \
             i=$((i+1)); [ $i -lt 600 ] || exit 88; sleep 0.1; done; exit {exit}'"
        );
        let mut run =
            Box::pin(pipeline.execute_remote_streaming(&worker, &command, None, |_| {}, |_| {}));
        tokio::select! {
            result = &mut run => panic!("execution ended before interruption: {result:?}"),
            _ = async {
                while !folder.join("starts").exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            } => {}
        }
        if case != "healthy" && case != "sources" && !case.starts_with("release-") {
            pair.interrupt_heartbeat_for_test().await;
        }
        if case == "sources" || case == "both" {
            sources.interrupt_heartbeat_for_test().await;
        }
        let mut pair = Some(pair);
        let mut sources = Some(sources);
        // A bare 255 fails the channel check before any receipt lookup.
        // Then exercise the receipt check independently: even if the caller
        // attributes 255 to the payload, a running job has no completion.
        let own_255 = case == "sources";
        if own_255 {
            let ambiguous = session
                .confirm_live_execution(&pipeline, exit, false, &mut sources, &mut pair)
                .await
                .unwrap_err();
            assert!(ambiguous.is::<crate::transfer::RemoteExecutionUnconfirmed>());
            assert!(format!("{ambiguous:#}").contains("SSH execution exit 255"));
            assert_eq!(client.snapshot().recovery, journal);
            assert!(sources.is_some() && pair.is_some());
        }
        let missing = session
            .confirm_live_execution(&pipeline, exit, own_255, &mut sources, &mut pair)
            .await
            .unwrap_err();
        assert!(
            missing.to_string().contains("no exact durable completion"),
            "{missing:#}"
        );
        assert_eq!(client.snapshot().recovery, journal);
        assert!(sources.is_some() && pair.is_some());
        assert!(!retained.exists());
        std::fs::write(folder.join("finish"), b"").unwrap();
        let result = run.await.unwrap();
        assert_eq!(result.exit_code, exit, "{result:?}");

        // Neither a lost execution channel nor a different exit can borrow
        // this receipt. They must leave the same live job able to settle.
        for wrong in [-1, 255, 42] {
            let error = session
                .confirm_live_execution(&pipeline, wrong, false, &mut sources, &mut pair)
                .await
                .unwrap_err();
            if wrong == 42 {
                assert!(error.to_string().contains("disagrees"), "{error:#}");
            } else {
                assert!(error.is::<crate::transfer::RemoteExecutionUnconfirmed>());
            }
            assert_eq!(client.snapshot().recovery, journal);
            assert!(sources.is_some() && pair.is_some());
        }
        if case == "changed" {
            let owner = std::fs::read_dir(base.join("locks"))
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|path| path.extension() == Some("owner".as_ref()))
                .unwrap();
            std::fs::write(owner, b"fedcba9876543210fedcba9876543210\n").unwrap();
        } else if case == "cancelled" {
            assert!(
                ssh::cancel_remote_source_authority_intent(
                    &worker,
                    &session.recipe.source_roots,
                    &session.recipe.identity,
                    SourceAuthorityNamespace::Current,
                )
                .await
                .unwrap()
            );
        }
        let change_admission = || {
            // The live handle still remembers this grant but the durable
            // journal now describes another admission.
            let mut other = client.snapshot();
            other.identity.remote_build_id = Some(42);
            client
                .recovery_ownership
                .as_ref()
                .unwrap()
                .publish(&serde_json::to_vec_pretty(&other).unwrap())
                .unwrap();
        };
        if case == "journal" {
            change_admission();
        } else if case == "journal-during-reclaim" {
            std::fs::write(base.join("pause-reclaim"), b"").unwrap();
        }
        let logins = || {
            std::fs::read_to_string(base.join("logins"))
                .unwrap()
                .lines()
                .count()
        };
        let before = logins();
        // The real caller also requires the independent supervisor evidence
        // checked by DiskUsageCapture::observed_exit_255. Exercise both
        // decisions with the same worker receipt, including false above.
        let confirm = session.confirm_live_execution(
            &pipeline,
            result.exit_code,
            own_255,
            &mut sources,
            &mut pair,
        );
        let confirmed = if case == "journal-during-reclaim" {
            // The first journal check passed. Hold the worker call open
            // until the durable admission changes underneath this client.
            let change = async {
                while !base.join("reclaiming").exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                change_admission();
                std::fs::write(base.join("resume-reclaim"), b"").unwrap();
            };
            let (outcome, ()) = tokio::time::timeout(Duration::from_secs(30), async {
                tokio::join!(confirm, change)
            })
            .await
            .expect("worker did not reattach after the journal change");
            outcome
        } else {
            confirm.await
        };
        assert_eq!(std::fs::read(folder.join("starts")).unwrap(), b"start\n");
        if case == "journal" || case == "journal-during-reclaim" {
            let error = confirmed.unwrap_err();
            assert!(error.to_string().contains("original unfinished execution"));
            if case == "journal" {
                assert_eq!(logins() - before, 1, "no reattachment attempted");
            } else {
                assert!(sources.is_none() && pair.is_none());
                assert_eq!(client.snapshot().recovery, journal);
            }
            let disk = DurableLeaseWriter::load(&session.recipe.wrapper_id).unwrap();
            assert_eq!(disk.snapshot().identity.remote_build_id, Some(42));
            assert!(!retained.exists() && !base.join("copies").exists());
            return;
        }
        if case == "changed" || case == "cancelled" {
            assert!(confirmed.is_err());
            assert!(sources.is_none() && pair.is_none(), "reattachment refused");
            assert_eq!(client.snapshot().recovery, journal);
            assert!(!client.snapshot().terminal_acknowledged);
            assert!(!retained.exists() && !base.join("copies").exists());
            return;
        }
        confirmed.unwrap();
        if case == "healthy" {
            assert_eq!(logins() - before, 1, "only the ordinary receipt read");
        }
        pair.as_mut().unwrap().ensure_held().unwrap();
        sources.as_mut().unwrap().ensure_held().unwrap();
        assert_eq!(load_recipe(&client).unwrap().exit_code, Some(exit));
        session.returned(exit).unwrap();
        if case.starts_with("release-") {
            let reporter = HookReporter::new(OutputVisibility::None);
            let before = client.snapshot();
            let early = session
                .retire_after_delivery(None, None, &reporter)
                .await
                .unwrap_err();
            assert!(crate::hook::requires_recovery_before_release(&early));
            assert_eq!(client.snapshot(), before);
            assert!(folder.join("starts").exists());
            assert!(!retained.exists());

            // Only interrupt the reply channel. The actual command, source
            // grants, retained tree and worker receipts are all real.
            session.retire_source_tree(&pipeline).await.unwrap();
            let (holder, kind) = if case == "release-pair" || case == "release-journal" {
                (&mut pair, "PAIR")
            } else {
                (&mut sources, "AUTHORITY")
            };
            let original = holder.take().unwrap();
            let reply = match case.as_str() {
                "release-committed" => {
                    original.release().await.unwrap();
                    "exit 255"
                }
                "release-wrong-ack" => {
                    drop(original);
                    "echo RCH_SOURCE_AUTHORITY_RELEASE:foreign"
                }
                _ => {
                    drop(original);
                    "echo 'RCH_SOURCE_LOCK_RELEASE_TIMEOUT: durable ownership retained; release_window_seconds=120' >&2; exit 73"
                }
            };
            *holder = Some(
                ssh::local_lock_holder(
                    &format!("echo READY; IFS= read -r request; {reply}"),
                    format!("RCH_SOURCE_{kind}_RELEASE:{}", session.recipe.identity),
                )
                .await,
            );
            if case == "release-journal" {
                change_admission();
            }
            let before = logins();
            let release = session
                .retire_after_delivery(sources, pair, &reporter)
                .await;
            if case == "release-wrong-ack" || case == "release-journal" {
                let error = release.unwrap_err();
                assert!(crate::hook::requires_recovery_before_release(&error));
                assert_eq!(
                    crate::hook::pending_release_exit(
                        &error,
                        worker.id.as_str(),
                        41,
                        &client.wrapper_id()
                    ),
                    (case == "release-wrong-ack").then_some(exit)
                );
                assert_eq!(logins(), before, "must not try to claim a different owner");
                assert!(!session.recipe.retired);
                assert!(!client.snapshot().terminal_acknowledged);
                assert_eq!(std::fs::read(retained.join("starts")).unwrap(), b"start\n");
                return;
            }
            release.unwrap();
        } else {
            session
                .retire_returned_holding(sources, pair)
                .await
                .unwrap();
        }
        client.record_exit(exit).unwrap();
        client.acknowledge_terminal().unwrap();
        let done = DurableLeaseWriter::load(&session.recipe.wrapper_id).unwrap();
        assert!(done.snapshot().terminal_acknowledged);
        assert_eq!(done.snapshot().exit_code, Some(exit));
        assert!(load_recipe(&done).unwrap().source_resources_retired());
        assert!(!folder.exists());
        assert_eq!(std::fs::read(retained.join("starts")).unwrap(), b"start\n");
        ssh::acquire_clean_overlay_source_pair(
            &worker,
            folder.to_str().unwrap(),
            "fedcba9876543210fedcba9876543210",
            Duration::from_secs(60),
        )
        .await
        .unwrap()
        .release()
        .await
        .unwrap();
    }

    /// bd-d4out: a job whose outputs cannot come back keeps its source folder
    /// on the worker, and every later build of that folder is refused there.
    /// Its owner can end it without them.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_job_ended_without_outputs_leaves_its_folder_to_the_next_build() {
        use super::super::super::ssh;
        use rch_common::job_recovery::WorkerSettlementPending;

        const TEST: &str = concat!(
            module_path!(),
            "::a_job_ended_without_outputs_leaves_its_folder_to_the_next_build"
        );
        let Some(PrivateSourceJob {
            base,
            case,
            mut session,
            sources,
            pair,
        }) = private_source_job(TEST, &["no", "yes"]).await
        else {
            return;
        };
        let client = session.writer.clone();
        let wrapper = session.recipe.wrapper_id.clone();
        let worker = session.recipe.worker.clone();
        let project = session.recipe.project_root.clone();
        let first = session.recipe.identity.clone();
        let next = "fedcba9876543210fedcba9876543210";
        let folder = base.join("mirror/pool");
        let root = folder.to_str().unwrap();
        let retained = format!("{root}.retained-{first}");
        let limit = Duration::from_secs(60);
        let command = "cargo build --bin app --message-format=json";
        let kind = Some(CompilationKind::CargoBuild);
        let lost_log = case == "yes";
        session.recipe.prepared = true;
        session.recipe.phases.push(RecoveryPhase {
            local: project.clone(),
            remote: root.into(),
            patterns: get_project_artifact_patterns(kind, Some(command), false),
            output_gate: lost_log,
            ..undelivered_phase("project", None)
        });
        if lost_log {
            // Its caller asked for Cargo's JSON, so every settlement saves the
            // compiler log first. This worker has no such log any more.
            session.recipe.kind = kind;
            session.recipe.cargo_output_capture = CargoOutputCapture::for_command(kind, command);
            let pipeline = TransferPipeline::new(
                project.clone(),
                "caller".into(),
                "12345678".into(),
                TransferConfig::default(),
            );
            session
                .request_caller_json(&pipeline, &folder, &project, BTreeSet::new())
                .unwrap();
        }
        session.recipe.execution_started = true;
        session.persist().unwrap();
        let receipt = PathBuf::from(&session.recipe.completion);
        client_dies_while_its_command_runs(&client);
        drop((sources, pair));

        // While the worker has no record that the command ended, the owner
        // cannot give the folder away and the next build is told who holds it.
        let load = || DurableLeaseWriter::load(&wrapper).unwrap();
        let journal = std::fs::read(&client.path).unwrap();
        let owned = recovery_owner::claim_journal(&load()).await.unwrap();
        let error = give_up_outputs(&owned, &[]).await.unwrap_err();
        assert!(error.is::<WorkerSettlementPending>(), "{error:#}");
        drop(owned);
        assert_eq!(std::fs::read(&client.path).unwrap(), journal);
        let mut asked = 0;
        let error = loop {
            asked += 1;
            let limit = Duration::from_secs(12);
            let error = ssh::acquire_clean_overlay_source_pair(&worker, root, next, limit)
                .await
                .err()
                .expect("the first job still owns the folder");
            // On a loaded host the dropped sessions can outlast the first wait.
            if crate::transfer::source_authority_busy(&error) || asked == 5 {
                break error;
            }
        };
        assert!(crate::transfer::source_authority_busy(&error), "{error:#}");
        let says = format!(
            "Job {wrapper} of this dispatcher holds the folder, but its client is gone; \
             `rch jobs recover {wrapper}` settles it"
        );
        assert!(format!("{error:#}").contains(&says), "{error:#}");

        // Now the command has ended. The decision outlives the process that
        // took it: any later recovery settles the job without a copy.
        std::fs::write(&receipt, format!("{first} 0\n")).unwrap();
        crate::hook::after_gate_release(async || {
            let owned = recovery_owner::claim_journal(&load()).await?;
            give_up_outputs(&owned, &[]).await
        })
        .await
        .unwrap();
        let job = load();
        let exit = crate::hook::after_gate_release(|| {
            Box::pin(recover_job_with_daemon(&job, async |_: &str| {
                let response = serde_json::json!({
                    "status": "completed", "local_wrapper_id": wrapper,
                    "record": {
                        "id": 41, "worker_id": "source-recovery",
                        "exit_code": EXIT_ARTIFACT_TRANSFER_FAILED
                    }
                });
                Ok(format!("HTTP/1.1 200 OK\r\n\r\n{response}"))
            }))
        })
        .await
        .unwrap();
        assert_eq!(exit, EXIT_ARTIFACT_TRANSFER_FAILED);
        let report = load()
            .terminal_job_report(&wrapper, "recovered", Some(exit))
            .unwrap();
        assert_eq!(report["outputs_given_up"], true);
        assert_eq!(report["command_exit_code"], 0);
        assert!(!base.join("copies").exists(), "something was copied");
        assert_eq!(std::fs::read_dir(&project).unwrap().count(), 0);
        // As after every job, the worker keeps the finished copy for a while.
        assert_eq!(
            std::fs::read(Path::new(&retained).join("target/app")).unwrap(),
            b"bytes that nobody needs"
        );

        // The next build gets the folder at once and can give it back.
        assert!(!folder.exists());
        ssh::acquire_clean_overlay_source_pair(&worker, root, next, limit)
            .await
            .unwrap()
            .release()
            .await
            .unwrap();
    }

    #[test]
    fn returned_outputs_do_not_authorize_terminal_ack_until_sources_release() {
        let (_directory, writer, worker) = preparation_fixture();
        let mut session = RecoverySession {
            recipe: load_recipe(&writer).unwrap(),
            writer: writer.clone(),
        };
        session.returned(0).unwrap();
        session.tree_retired().unwrap();
        session.pair_released().unwrap();
        assert!(session.retired().is_err());
        assert!(writer.acknowledge_terminal().is_err());
        session.sources_released().unwrap();
        session.retired().unwrap();
        writer.record_exit(0).unwrap();
        writer.acknowledge_terminal().unwrap();
        writer.ensure_released_for_retry().unwrap();
        writer.admit(42, &worker.id).unwrap();
        let next = writer.snapshot();
        assert!(next.recovery.is_none());
        assert!(!next.terminal_acknowledged);
        assert_eq!(next.exit_code, None);
        assert_eq!(next.identity.remote_build_id, Some(42));
    }

    #[test]
    fn unsupported_or_mismatched_source_intent_never_enters_recovery() {
        let (_directory, writer, _worker) = preparation_fixture();
        let original = load_recipe(&writer).unwrap();
        for changed in [
            {
                let mut recipe = original.clone();
                recipe.version = 1;
                recipe
            },
            {
                let mut recipe = original.clone();
                recipe.build_id += 1;
                recipe
            },
            {
                let mut recipe = original.clone();
                recipe.worker.id = WorkerId::new("other");
                recipe
            },
        ] {
            writer
                .set_recovery(serde_json::to_value(changed).unwrap())
                .unwrap();
            assert!(load_recipe(&writer).is_err());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn already_released_source_grant_settles_without_reopening_worker_paths() {
        let _guard = test_guard!();
        for (observed_exit, expected_exit, pending_cancellation) in [
            (None, EXIT_BUILD_ERROR, false),
            (Some(0), EXIT_ARTIFACT_TRANSFER_FAILED, false),
            (Some(101), 101, false),
            (None, EXIT_BUILD_ERROR, true),
        ] {
            let mut wrapper = std::process::Command::new("/usr/bin/true").spawn().unwrap();
            let wrapper_pid = wrapper.id();
            assert!(wrapper.wait().unwrap().success());

            let (_directory, writer, worker) = preparation_fixture();
            let mut session = RecoverySession {
                recipe: load_recipe(&writer).unwrap(),
                writer: writer.clone(),
            };
            session.recipe.prepared = true;
            session.starting_execution().unwrap();
            if pending_cancellation {
                session.recipe.sources_released = true;
                session.recipe.tree_retired = true;
                session.recipe.pair_released = true;
            }
            session.recipe.source_cancellation_settled = pending_cancellation.then_some(false);
            {
                let mut lease = session.writer.lease.lock().unwrap();
                lease.wrapper_pid = wrapper_pid;
                lease.process_start_ticks = None;
                lease.boot_id = None;
                lease.process_birth = None;
            }
            session.persist().unwrap();
            let wrapper_id = session.writer.snapshot().identity.local_wrapper_id;
            let worker_id = worker.id.as_str().to_owned();
            let owned = recovery_owner::claim(&session.writer).await.unwrap();
            let mut claimed_session = RecoverySession {
                recipe: load_recipe(&owned).unwrap(),
                writer: owned.clone(),
            };
            let mut daemon = async |_request: &str| {
                Ok(format!(
                    "HTTP/1.1 200 OK\r\n\r\n{}",
                    serde_json::json!({
                        "status": "completed",
                        "local_wrapper_id": wrapper_id,
                        "record": {
                            "id": 41,
                            "worker_id": worker_id,
                            "exit_code": expected_exit
                        }
                    })
                ))
            };
            let worker_calls = std::cell::Cell::new(0);
            let result = retire_already_released_source_grant_with(
                &mut claimed_session,
                &owned,
                observed_exit,
                async |session| {
                    // The worker boundary is a unit input here. Native worker
                    // qualifications exercise the actual registry coordinator.
                    assert_eq!(session.recipe.returned, Some(expected_exit));
                    session
                        .reconcile_source_cancellation_with(async |_, _, _| {
                            worker_calls.set(worker_calls.get() + 1);
                            anyhow::bail!("interrupted worker settlement reply")
                        })
                        .await
                },
            )
            .await;
            let retired = if pending_cancellation {
                assert!(result.is_err());
                let checkpoint = load_recipe(&owned).unwrap();
                assert_eq!(checkpoint.returned, Some(expected_exit));
                assert_eq!(checkpoint.source_cancellation_settled, Some(false));
                assert!(!checkpoint.retired);
                assert!(!owned.snapshot().terminal_acknowledged);
                claimed_session.recipe = checkpoint;
                retire_already_released_source_grant_with(
                    &mut claimed_session,
                    &owned,
                    None,
                    async |session| {
                        session
                            .reconcile_source_cancellation_with(async |_, _, _| {
                                worker_calls.set(worker_calls.get() + 1);
                                Ok(())
                            })
                            .await
                    },
                )
                .await
                .unwrap()
            } else {
                result.unwrap()
            };
            assert_eq!(worker_calls.get(), if pending_cancellation { 2 } else { 0 });
            assert_eq!(retired, expected_exit);
            assert!(!owned.snapshot().terminal_acknowledged);
            finish_recovered_delivery_with(&owned, retired, &mut daemon, async |session| {
                // An exact released grant has no cancellation intent.
                // Known cancellation was settled above. The common
                // completion boundary still checks before daemon ACK.
                session
                    .discover_terminal_source_cancellation_with(async |_, _, _, _| Ok(None))
                    .await?;
                session
                    .reconcile_source_cancellation_with(async |_, _, _| {
                        panic!("retired release must not acquire a new cleanup obligation")
                    })
                    .await
            })
            .await
            .unwrap();
            let settled_lease = owned.snapshot();
            assert!(settled_lease.terminal_acknowledged);
            assert_eq!(settled_lease.exit_code, Some(expected_exit));
            let settled_recipe = load_recipe(&owned).unwrap();
            assert!(settled_recipe.tree_retired);
            assert!(settled_recipe.pair_released);
            assert!(settled_recipe.sources_released);
            assert!(settled_recipe.retired);
            assert_eq!(settled_recipe.returned, Some(expected_exit));
            assert_eq!(
                settled_recipe.source_cancellation_settled,
                pending_cancellation.then_some(true)
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn legacy_artifact_verification_request_preserves_destination_and_stage() {
        let (_directory, _stage_owner, mut session) = publication_fixture();
        let local = session.recipe.project_root.join("build");
        let stage = session.stage(0).join("build");
        std::fs::create_dir(&local).unwrap();
        std::fs::create_dir(&stage).unwrap();
        std::fs::write(local.join("app"), b"previous").unwrap();
        std::fs::write(stage.join("app"), b"unverified").unwrap();
        session.recipe.transfer.verify_artifacts = true;
        session.persist().unwrap();
        let mut session = reload_publication(&session);
        let error = session.publish("project").await.unwrap_err();
        assert!(crate::config::is_artifact_verification_error(&error));
        assert!(publication_failure_is_terminal_in_recovery(&error));
        assert!(!session.recipe.phases[0].complete);
        assert_eq!(std::fs::read(local.join("app")).unwrap(), b"previous");
        assert_eq!(std::fs::read(stage.join("app")).unwrap(), b"unverified");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn permanent_local_publication_refusals_are_classified_terminal_in_recovery() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = test_guard!();

        // 1. Dangling symlink in output root path (Class 2: e.g. /data -> absent)
        {
            let (directory, _stage_owner, mut session) = publication_fixture();
            let dangling = directory.path().join("dangling-data");
            std::os::unix::fs::symlink(directory.path().join("missing-mount"), &dangling).unwrap();
            session.recipe.phases[0].local = dangling.join("projects/frankenterm/target");
            let stage = session.stage(0);
            std::fs::create_dir_all(stage.join("build")).unwrap();
            std::fs::write(stage.join("build/app"), b"compiled artifact").unwrap();
            session.persist().unwrap();

            let err = session.publish("project").await.unwrap_err();
            assert!(
                publication_failure_is_terminal_in_recovery(&err),
                "dangling output root symlink must be terminal in recovery: {err:#}"
            );
        }

        // 2. Pre-96ca9bf3 0644 .rch-return-<id> partial temporary (Class 3)
        {
            let (_directory, _stage_owner, mut session) = publication_fixture();
            let local = session.recipe.project_root.clone();
            let stage = session.stage(0);
            std::fs::create_dir_all(local.join("build")).unwrap();
            std::fs::create_dir_all(stage.join("build")).unwrap();
            std::fs::write(stage.join("build/app"), b"complete staged binary payload").unwrap();
            let legacy_temp = local
                .join("build")
                .join(format!(".rch-return-{}", session.recipe.identity));
            std::fs::write(&legacy_temp, b"complete").unwrap();
            std::fs::set_permissions(&legacy_temp, std::fs::Permissions::from_mode(0o644)).unwrap();
            session.persist().unwrap();

            let err = session.publish("project").await.unwrap_err();
            assert!(
                publication_failure_is_terminal_in_recovery(&err),
                "0644 partial .rch-return temporary must be terminal in recovery: {err:#}"
            );
            assert!(
                session
                    .returned(EXIT_ARTIFACT_TRANSFER_FAILED)
                    .map(|()| {
                        session.recipe.exit_code = Some(0);
                        session.retain_failed_delivery_evidence()
                    })
                    .unwrap(),
                "terminal failed delivery in recovery must retain staged outputs"
            );
        }

        // 3. Symlinked output ancestor inside output root
        {
            let (directory, _stage_owner, mut session) = publication_fixture();
            let local = session.recipe.project_root.clone();
            let elsewhere = directory.path().join("elsewhere");
            std::fs::create_dir(&elsewhere).unwrap();
            std::os::unix::fs::symlink(&elsewhere, local.join("build")).unwrap();
            let stage = session.stage(0);
            std::fs::create_dir_all(stage.join("build")).unwrap();
            std::fs::write(stage.join("build/app"), b"output").unwrap();
            session.persist().unwrap();

            let err = session.publish("project").await.unwrap_err();
            assert!(
                publication_failure_is_terminal_in_recovery(&err),
                "symlinked output ancestor must be terminal in recovery: {err:#}"
            );
        }

        // 4. Retryable errors (cancellation, lock contention, storage full) must NOT be terminal
        for retryable in [
            anyhow::Error::new(publication_runtime::PublicationCancelled),
            anyhow::anyhow!(
                "output publication into /tmp/target is held by another wrapper: Resource temporarily unavailable"
            ),
            anyhow::anyhow!(
                "output root changed while waiting for publication ownership: /tmp/target; journal retained"
            ),
            anyhow::anyhow!(
                "insufficient controller publication storage: need 4096 additional bytes, available 0; staged output and retained copy remain retryable"
            ),
        ] {
            assert!(
                !publication_failure_is_terminal_in_recovery(&retryable),
                "retryable error was misclassified as terminal: {retryable:#}"
            );
        }
    }
}
