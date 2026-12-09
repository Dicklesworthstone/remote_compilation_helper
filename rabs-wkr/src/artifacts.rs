//! Declared compiler artifacts, captured from one private canonical output mount.
//!
//! The worker chooses the physical backing. Exact-file declarations remain
//! strict. Explicit tree-files-v1 declarations name a minimum required file set
//! and export the complete bounded regular-file closure (directories implicit).
//! Harvesting runs AFTER the process group and drains have resolved, never over
//! a caller-selected host directory. Every file is copied into immutable bounded
//! diagnostic-range storage. This is a transport offer, not a CAS publication.

use crate::output::{
    CapturedRange, MAX_OUTPUT_CHUNK_BYTES, MAX_RETAINED_STREAM_BYTES, PreparedChunk, snapshot_file,
};
use crate::source_transfer::DependencyOutputInputs;
use rabs_sandbox::artifact_tree::{
    MAX_TREE_ENTRIES, MAX_TREE_FILES, MAX_TREE_MANIFEST_BYTES, TREE_FILES_VERSION,
};
use rabs_sandbox::canonical_mounts::UnitMount;
use rabs_sandbox::cargo_artifacts::test_threads::ExplicitTestExecution;
use rabs_sandbox::cargo_artifacts::{self, CargoArtifactMode, CargoArtifactReport};
use rabs_sandbox::process_context::CommandContext;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Maximum names in an exact declaration or a tree's minimum required set.
pub const MAX_ARTIFACT_FILES: usize = 128;
/// Total retained artifact bytes per execution; not a limit on compiler writes.
pub const MAX_ARTIFACT_BYTES: u64 = MAX_RETAINED_STREAM_BYTES;
/// Version of the named-file range protocol.
pub const ARTIFACT_TRANSFER: &str = "files-v1";

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// A validated output contract. Cargo may discover its nonempty required set
/// after compilation; no physical path is carried here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactPlan {
    unit: String,
    files: BTreeSet<String>,
    directories: BTreeSet<String>,
    tree: bool,
    cargo: Option<CargoArtifactMode>,
    nextest: Option<cargo_artifacts::nextest::NextestTree>,
    explicit_test_execution: Option<(ExplicitTestExecution, CommandContext)>,
    private_incremental: Option<Vec<String>>,
}

impl ArtifactPlan {
    /// Reject aliases, traversal, duplicate files and file/directory conflicts
    /// before execution. Path spelling is preserved, never silently normalized.
    pub fn new(unit: String, paths: Vec<String>) -> io::Result<Self> {
        Self::bounded(unit, paths, MAX_ARTIFACT_FILES, false)
    }

    /// Opt in to the complete regular-file output tree, with mandatory final
    /// outputs. Old workers reject the unknown declaration field before launch;
    /// neither endpoint may silently downgrade it to an exact-file request.
    pub fn new_tree(unit: String, required: Vec<String>) -> io::Result<Self> {
        let mut plan = Self::new(unit, required)?;
        if !cfg!(target_os = "linux") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "artifact tree capture requires Linux",
            ));
        }
        rabs_sandbox::artifact_tree::validate_tree_names(plan.files())?;
        plan.tree = true;
        Ok(plan)
    }

    /// Cargo supplies hashed target names only after compilation. Its explicit
    /// JSON contract must be resolved before this plan can capture any output.
    fn new_cargo_tree(
        required: Vec<String>,
        mode: CargoArtifactMode,
        private_incremental: Option<Vec<String>>,
    ) -> io::Result<Self> {
        if !cfg!(target_os = "linux") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Cargo artifact tree capture requires Linux",
            ));
        }
        let mut plan = Self::bounded("cargo".to_owned(), required, MAX_ARTIFACT_FILES, true)?;
        if !plan.files.is_empty() {
            rabs_sandbox::artifact_tree::validate_tree_names(plan.files())?;
        }
        plan.tree = true;
        plan.cargo = Some(mode);
        plan.private_incremental = private_incremental;
        Ok(plan)
    }

    /// A sealed result contains its COMPLETE exact set, not the original tree's
    /// minimum. Rehydration reconstructs only these names and never rediscovers
    /// outputs or permits a caller's exact declaration to exceed its own bound.
    pub(crate) fn from_retained(unit: String, paths: Vec<String>) -> io::Result<Self> {
        Self::bounded(unit, paths, MAX_TREE_FILES, false)
    }

    fn bounded(
        unit: String,
        paths: Vec<String>,
        limit: usize,
        allow_empty: bool,
    ) -> io::Result<Self> {
        if unit.is_empty()
            || unit.len() > 64
            || matches!(unit.as_str(), "." | "..")
            || !unit
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(invalid("invalid artifact unit"));
        }
        if (!allow_empty && paths.is_empty()) || paths.len() > limit {
            return Err(invalid("artifact file count outside its bound"));
        }
        let mut files = BTreeSet::new();
        let mut directories = BTreeSet::new();
        for path in paths {
            if path.len() > 1024
                || path.chars().any(char::is_control)
                || path.contains(['\\', ':'])
                || path.split('/').count() > 32
                || path
                    .split('/')
                    .any(|part| part.is_empty() || matches!(part, "." | ".."))
            {
                return Err(invalid("unsafe artifact path"));
            }
            for (offset, _) in path.match_indices('/') {
                directories.insert(path[..offset].to_owned());
            }
            if !files.insert(path) {
                return Err(invalid("duplicate artifact path"));
            }
        }
        if files.iter().any(|path| directories.contains(path)) {
            return Err(invalid("artifact file overlaps an output directory"));
        }
        Ok(Self {
            unit,
            files,
            directories,
            tree: false,
            cargo: None,
            nextest: None,
            explicit_test_execution: None,
            private_incremental: None,
        })
    }

    /// Visible output root the compiler must be instructed to use explicitly.
    #[must_use]
    pub fn virtual_root(&self) -> String {
        format!("/__rabs/out/{}", self.unit)
    }

    /// Declared required names in bytewise lexical order. For a completed tree,
    /// the full output set is in CapturedArtifacts::manifest, not this minimum.
    pub fn files(&self) -> impl Iterator<Item = &str> {
        self.files.iter().map(String::as_str)
    }

    pub(crate) const fn cargo_mode(&self) -> Option<CargoArtifactMode> {
        self.cargo
    }

    /// Only parse_plan can attach this intent after validating its exact
    /// program, argv, environment and fixed compiler grant.
    pub(crate) fn nextest(&self) -> Option<&cargo_artifacts::nextest::NextestTree> {
        self.nextest.as_ref()
    }

    /// Fresh test admission binds the original actual argv and command context.
    /// A changed execution request cannot borrow an earlier artifact plan.
    pub(crate) fn explicit_test_execution(
        &self,
    ) -> Option<(&ExplicitTestExecution, &CommandContext)> {
        self.explicit_test_execution
            .as_ref()
            .map(|(execution, context)| (execution, context))
    }

    /// A compiler-unit result must declare every file before execution.
    /// Whole-Cargo tree discovery cannot replace the archive output contract.
    pub(crate) const fn is_exact(&self) -> bool {
        !self.tree
    }

    /// Exact worker-private roots under the explicit incremental Cargo output
    /// contract. Target-state keys bind this projection separately from mode.
    pub(crate) fn private_incremental_roots(&self) -> Option<&[String]> {
        self.private_incremental.as_deref()
    }

    /// Only descendants of independently derived Cargo incremental roots may
    /// remain in a private target seed without entering the exported bundle.
    pub(crate) fn is_private_incremental_file(&self, name: &str) -> bool {
        self.private_incremental_roots()
            .is_some_and(|roots| cargo_artifacts::is_private_incremental_file(roots, name))
    }
}

/// Fresh output backing owned by exactly one execution. The host path is never
/// selected by a peer. Only this directory is mounted writable for this unit.
#[derive(Debug)]
pub struct PreparedArtifacts {
    plan: ArtifactPlan,
    directory: tempfile::TempDir,
    snapshot_directory: tempfile::TempDir,
}

impl PreparedArtifacts {
    /// Prepare fresh backing and declared parent directories. A later attempt
    /// cannot observe stale output files from an earlier successful compile.
    pub fn new(plan: ArtifactPlan) -> io::Result<Self> {
        Self::new_in(plan, &std::env::temp_dir())
    }

    /// Prepare on an existing worker-owned storage root. Both compiler backing
    /// and its eventual immutable snapshots stay on this selected storage; an
    /// unavailable root is an error, never permission to use ambient TMPDIR.
    pub fn new_in(plan: ArtifactPlan, parent: &Path) -> io::Result<Self> {
        let mut builder = tempfile::Builder::new();
        builder.prefix("rabs-artifacts-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let directory = builder.tempdir_in(parent)?;
        Self::with_directory(plan, directory)
    }

    fn with_directory(plan: ArtifactPlan, directory: tempfile::TempDir) -> io::Result<Self> {
        // Keep capture scratch outside the inventoried compiler output. Even a
        // temporary create/unlink inside that tree can change a retained directory
        // generation on filesystems without anonymous-file creation support.
        let mut builder = tempfile::Builder::new();
        builder.prefix("rabs-artifact-snapshots-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let snapshot_directory = builder.tempdir_in(
            directory
                .path()
                .parent()
                .ok_or_else(|| invalid("artifact backing has no storage parent"))?,
        )?;
        for relative in &plan.directories {
            fs::create_dir_all(directory.path().join(relative))?;
        }
        Ok(Self {
            plan,
            directory,
            snapshot_directory,
        })
    }

    /// Stable physical fixture paths model canonical mount destinations without
    /// pretending a host test has entered the production mount namespace.
    #[cfg(test)]
    pub(crate) fn fixture(plan: ArtifactPlan, parent: &Path) -> io::Result<Self> {
        let mut builder = tempfile::Builder::new();
        builder.prefix("target").rand_bytes(0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        Self::with_directory(plan, builder.tempdir_in(parent)?)
    }

    /// Worker-local backing for the canonical mount, not a wire destination.
    #[must_use]
    pub fn backing(&self) -> &Path {
        self.directory.path()
    }

    /// The execution-owned output contract, including Cargo's dynamic mode.
    #[cfg(target_os = "linux")]
    pub(crate) fn plan(&self) -> &ArtifactPlan {
        &self.plan
    }

    /// Reuse D005's canonical output-unit mount, rather than constructing argv.
    #[must_use]
    pub fn mount(&self) -> UnitMount {
        UnitMount {
            unit: self.plan.unit.clone(),
            backing: self.directory.path().to_path_buf(),
        }
    }

    /// Capture after successful exit, zero residual group members and no
    /// interruption. The backing must remain quiescent through final verification.
    /// Exact mode rejects any undeclared entry and every hard link as before.
    /// Tree mode captures all regular files and admits only closed internal hard
    /// links, copying aliases independently; it never follows symlinks or mounts.
    pub fn capture(self, stopped: impl Fn() -> bool) -> io::Result<CapturedArtifacts> {
        self.capture_with_dependency_inputs(None, stopped)
    }

    /// Resolve Cargo's actual target files after process/drain cleanup, then
    /// capture the complete tree using the ordinary descriptor-anchored path.
    /// A caller cannot turn an unresolved Cargo plan into a successful capture.
    pub(crate) fn capture_with_cargo_output(
        &self,
        dependency_inputs: Option<&DependencyOutputInputs>,
        stdout: impl Read,
        stopped: impl Fn() -> bool,
    ) -> io::Result<CapturedArtifacts> {
        self.capture_cargo_output_at(
            dependency_inputs,
            stdout,
            stopped,
            &self.plan.virtual_root(),
        )
    }

    /// Host fixtures exercise actual Cargo reports at stable physical paths.
    /// Production always resolves reports against the canonical mount above.
    #[cfg(test)]
    pub(crate) fn capture_fixture_cargo_output(
        &self,
        stdout: impl Read,
        stopped: impl Fn() -> bool,
    ) -> io::Result<CapturedArtifacts> {
        let root = self
            .backing()
            .to_str()
            .ok_or_else(|| invalid("non-UTF-8 Cargo fixture target"))?;
        self.capture_cargo_output_at(None, stdout, stopped, root)
    }

    fn capture_cargo_output_at(
        &self,
        dependency_inputs: Option<&DependencyOutputInputs>,
        stdout: impl Read,
        stopped: impl Fn() -> bool,
        output_root: &str,
    ) -> io::Result<CapturedArtifacts> {
        let Some(mode) = self.plan.cargo else {
            return self.capture_with_dependency_inputs(dependency_inputs, stopped);
        };
        if dependency_inputs.is_some() || stopped() {
            return Err(invalid(
                "Cargo artifact capture interrupted or has dependency-only inputs",
            ));
        }
        if mode.is_nextest() {
            // Nextest's own report format is not Cargo artifact JSON. The
            // versioned contract promises the settled target tree, with only
            // independently derived incremental state omitted when selected;
            // native execution status was checked before entering capture.
            let mut resolved = self.plan.clone();
            resolved.cargo = None;
            let mut captured = self.capture_tree(&resolved, true, stopped)?;
            captured.plan = self.plan.clone();
            return Ok(captured);
        }
        let report = CargoArtifactReport::read(stdout, output_root, mode)?;
        if report
            .files()
            .any(|name| self.plan.is_private_incremental_file(name))
        {
            return Err(invalid(
                "Cargo reported an output inside private incremental state",
            ));
        }
        let mut resolved = self.plan.clone();
        resolved.files.extend(report.files().map(str::to_owned));
        rabs_sandbox::artifact_tree::validate_tree_names(resolved.files())?;
        resolved.cargo = None;
        let mut captured = self.capture_tree(&resolved, false, stopped)?;
        report.validate_outputs(
            captured
                .files
                .iter()
                .map(|(name, file)| (name.as_str(), file.executable)),
        )?;
        // Dynamic names constrain capture; they do not change the declaration
        // admitted by ExecutionControl or the durable request fingerprint.
        captured.plan = self.plan.clone();
        Ok(captured)
    }

    /// A shared Cargo input/output directory contains owned mountpoints for
    /// retained dependency files. These may never collide with output names,
    /// become required parent directories, or silently enter a tree result.
    pub(crate) fn validate_dependency_inputs(
        &self,
        inputs: &DependencyOutputInputs,
    ) -> io::Result<()> {
        inputs.verify(self.backing())?;
        for name in inputs.relative_paths() {
            if self.plan.tree {
                return Err(invalid(
                    "shared dependency inputs require an exact artifact declaration",
                ));
            }
            if self.plan.files.contains(name) || self.plan.directories.contains(name) {
                return Err(invalid("dependency input collides with a declared output"));
            }
        }
        Ok(())
    }

    /// Exclude only placeholders held by the source owner's verified input
    /// guard. Arbitrary undeclared files remain errors. The original output
    /// directory stays owned until both capture and the final guard check end.
    pub(crate) fn capture_with_dependency_inputs(
        &self,
        dependency_inputs: Option<&DependencyOutputInputs>,
        stopped: impl Fn() -> bool,
    ) -> io::Result<CapturedArtifacts> {
        if self.plan.cargo.is_some() {
            return Err(invalid(
                "Cargo artifact capture requires its complete JSON output",
            ));
        }
        if let Some(inputs) = dependency_inputs {
            self.validate_dependency_inputs(inputs)?;
        }
        if self.plan.tree {
            #[cfg(target_os = "linux")]
            {
                let captured = self.capture_tree(&self.plan, false, stopped)?;
                if let Some(inputs) = dependency_inputs {
                    inputs.verify(self.backing())?;
                }
                return Ok(captured);
            }
            #[cfg(not(target_os = "linux"))]
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "artifact tree capture requires Linux",
            ));
        }
        let excluded: BTreeSet<_> = dependency_inputs
            .into_iter()
            .flat_map(DependencyOutputInputs::relative_paths)
            .collect();
        let mut pending = vec![PathBuf::new()];
        let mut found = BTreeSet::new();
        let mut entries = 0_usize;
        while let Some(relative) = pending.pop() {
            if stopped() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "artifact capture interrupted",
                ));
            }
            for entry in fs::read_dir(self.backing().join(&relative))? {
                entries += 1;
                if entries > MAX_TREE_ENTRIES {
                    return Err(invalid("artifact directory entry limit exceeded"));
                }
                let entry = entry?;
                let path = relative.join(entry.file_name());
                let name = path
                    .to_str()
                    .ok_or_else(|| invalid("non-UTF-8 artifact path"))?;
                let metadata = fs::symlink_metadata(entry.path())?;
                if metadata.is_dir() {
                    if !self.plan.directories.contains(name) {
                        return Err(invalid(format!("undeclared artifact directory: {name}")));
                    }
                    pending.push(path);
                } else {
                    regular_private_file(&metadata)?;
                    if excluded.contains(name) {
                        continue;
                    }
                    if !self.plan.files.contains(name) {
                        return Err(invalid(format!("undeclared artifact: {name}")));
                    }
                    found.insert(name.to_owned());
                }
            }
        }
        if found != self.plan.files {
            return Err(invalid("compiler did not produce every declared artifact"));
        }
        let mut data = snapshot_file(self.snapshot_directory.path())?;
        let mut files = BTreeMap::new();
        let mut total_bytes = 0_u64;
        for name in &self.plan.files {
            // No sandbox process remains to replace these private paths. Inspect
            // both the directory entry and opened file; retrieval never reopens it.
            regular_private_file(&fs::symlink_metadata(self.backing().join(name))?)?;
            let file = File::open(self.backing().join(name))?;
            let metadata = file.metadata()?;
            regular_private_file(&metadata)?;
            total_bytes = total_bytes
                .checked_add(metadata.len())
                .filter(|size| *size <= MAX_ARTIFACT_BYTES)
                .ok_or_else(|| invalid("artifact byte limit exceeded"))?;
            #[cfg(unix)]
            let executable = {
                use std::os::unix::fs::PermissionsExt;
                metadata.permissions().mode() & 0o111 != 0
            };
            #[cfg(not(unix))]
            let executable = false;
            let bytes = CapturedRange::append(
                &mut data,
                CaptureReader {
                    file,
                    stopped: &stopped,
                },
                metadata.len(),
            )?;
            files.insert(name.clone(), CapturedArtifact { executable, bytes });
        }
        if stopped() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "artifact capture interrupted",
            ));
        }
        let captured = finish_capture(self.plan.clone(), data, files)?;
        if let Some(inputs) = dependency_inputs {
            inputs.verify(self.backing())?;
        }
        Ok(captured)
    }

    #[cfg(not(target_os = "linux"))]
    fn capture_tree(
        &self,
        _plan: &ArtifactPlan,
        _complete_without_required: bool,
        _stopped: impl Fn() -> bool,
    ) -> io::Result<CapturedArtifacts> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "artifact tree capture requires Linux",
        ))
    }

    #[cfg(target_os = "linux")]
    fn capture_tree(
        &self,
        plan: &ArtifactPlan,
        complete_without_required: bool,
        stopped: impl Fn() -> bool,
    ) -> io::Result<CapturedArtifacts> {
        use rabs_sandbox::artifact_tree::{
            MAX_PRIVATE_TREE_BYTES, TreeInventory, validate_tree_names,
        };
        use std::os::unix::fs::PermissionsExt;

        let inventory = match (
            plan.private_incremental_roots().is_some(),
            complete_without_required && plan.files.is_empty(),
        ) {
            (true, true) => TreeInventory::scan_complete_private(
                self.backing(),
                MAX_PRIVATE_TREE_BYTES,
                &stopped,
            )?,
            (true, false) => TreeInventory::scan_private(
                self.backing(),
                &plan.files,
                MAX_PRIVATE_TREE_BYTES,
                &stopped,
            )?,
            (false, true) => {
                TreeInventory::scan_complete(self.backing(), MAX_ARTIFACT_BYTES, &stopped)?
            }
            (false, false) => {
                TreeInventory::scan(self.backing(), &plan.files, MAX_ARTIFACT_BYTES, &stopped)?
            }
        };
        // The complete private tree has its own inventory budget. Only the
        // independently derived compiler-state roots are omitted, and the
        // exported namespace keeps its original file/directory limits.
        let exported = validate_tree_names(
            inventory
                .names()
                .filter(|name| !plan.is_private_incremental_file(name)),
        )?;
        let exported_entries = exported.len()
            + inventory
                .directory_names()
                .filter(|name| !name.is_empty() && !plan.is_private_incremental_file(name))
                .count();
        if exported_entries > MAX_TREE_ENTRIES {
            return Err(invalid("artifact tree directory entry limit exceeded"));
        }
        let mut data = snapshot_file(self.snapshot_directory.path())?;
        let mut files = BTreeMap::new();
        let mut exported_bytes = 0_u64;
        for name in exported.iter().map(String::as_str) {
            // Scan the COMPLETE tree above, including private state, before
            // reading any payload. Symlinks, mounts, special files, external
            // hard links and mutation remain errors even in an omitted root.
            let file = inventory.open_file(name)?;
            let metadata = file.metadata()?;
            exported_bytes = exported_bytes
                .checked_add(metadata.len())
                .filter(|bytes| *bytes <= MAX_ARTIFACT_BYTES)
                .ok_or_else(|| invalid("artifact byte limit exceeded"))?;
            // Retain the same inode for the post-read check even though the
            // copying reader owns its descriptor. No original output is linked.
            let witness = file.try_clone()?;
            let bytes = CapturedRange::append(
                &mut data,
                CaptureReader {
                    file,
                    stopped: &stopped,
                },
                metadata.len(),
            )?;
            inventory.verify_file(name, &witness)?;
            files.insert(
                name.to_owned(),
                CapturedArtifact {
                    executable: metadata.permissions().mode() & 0o111 != 0,
                    bytes,
                },
            );
        }
        inventory.verify(&stopped)?;
        let bundle = finish_capture(plan.clone(), data, files)?;
        if bundle.total_bytes != exported_bytes {
            return Err(invalid("artifact tree changed length during capture"));
        }
        Ok(bundle)
    }
}

fn regular_private_file(metadata: &Metadata) -> io::Result<()> {
    if !metadata.is_file() {
        return Err(invalid(
            "artifact must be a regular file, never a symlink or special file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 {
            return Err(invalid("hard-linked artifact refused"));
        }
    }
    Ok(())
}

struct CaptureReader<'a, F> {
    file: File,
    stopped: &'a F,
}

impl<F: Fn() -> bool> Read for CaptureReader<'_, F> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if (self.stopped)() {
            // Interrupted would be retried by read_exact, defeating cancellation.
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "artifact capture interrupted",
            ));
        }
        self.file.read(bytes)
    }
}

fn hash_field(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

#[derive(Debug)]
struct CapturedArtifact {
    executable: bool,
    bytes: CapturedRange,
}

/// Complete immutable artifact bundle. Fields are private so a successful
/// capture cannot later change its declared names, modes, hashes or lengths.
#[derive(Debug)]
pub struct CapturedArtifacts {
    plan: ArtifactPlan,
    data: File,
    files: BTreeMap<String, CapturedArtifact>,
    total_bytes: u64,
    manifest_sha256: String,
}

fn finish_capture(
    plan: ArtifactPlan,
    data: File,
    files: BTreeMap<String, CapturedArtifact>,
) -> io::Result<CapturedArtifacts> {
    let mut total_bytes = 0_u64;
    let mut hasher = Sha256::new();
    hash_field(&mut hasher, b"rabs.worker-artifact-manifest.v1");
    hash_field(&mut hasher, plan.unit.as_bytes());
    hasher.update((files.len() as u64).to_be_bytes());
    for (name, file) in &files {
        total_bytes = total_bytes
            .checked_add(file.bytes.len())
            .filter(|total| *total <= MAX_ARTIFACT_BYTES)
            .ok_or_else(|| invalid("artifact byte limit exceeded"))?;
        hash_field(&mut hasher, name.as_bytes());
        hasher.update([u8::from(file.executable)]);
        hasher.update(file.bytes.len().to_be_bytes());
        hash_field(&mut hasher, file.bytes.sha256().as_bytes());
    }
    let manifest_sha256 = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let bundle = CapturedArtifacts {
        plan,
        data,
        files,
        total_bytes,
        manifest_sha256,
    };
    if serde_json::to_vec(&bundle.manifest())?.len() > MAX_TREE_MANIFEST_BYTES {
        return Err(invalid(
            "artifact manifest exceeds transport/retention bound",
        ));
    }
    Ok(bundle)
}

impl CapturedArtifacts {
    /// Restore a sealed, complete exact set directly into private range storage.
    /// The caller supplies a bounded reader for each sealed item and verifies
    /// the rebuilt manifest against the journal before exposing this bundle.
    pub(crate) fn restore<R: Read>(
        plan: ArtifactPlan,
        directory: &Path,
        mut open: impl FnMut(usize, &str) -> io::Result<(R, u64, bool)>,
    ) -> io::Result<Self> {
        let mut data = snapshot_file(directory)?;
        let mut files = BTreeMap::new();
        let mut total = 0_u64;
        for (index, name) in plan.files().enumerate() {
            let (file, len, executable) = open(index, name)?;
            total = total
                .checked_add(len)
                .filter(|bytes| *bytes <= MAX_ARTIFACT_BYTES)
                .ok_or_else(|| invalid("artifact byte limit exceeded"))?;
            let bytes = CapturedRange::append(&mut data, file, len)?;
            files.insert(name.to_owned(), CapturedArtifact { executable, bytes });
        }
        finish_capture(plan, data, files)
    }

    /// Original declaration, including whether its files were a tree minimum.
    #[must_use]
    pub fn plan(&self) -> &ArtifactPlan {
        &self.plan
    }

    /// Digest over the canonical unit, names, executable bits, sizes and hashes.
    #[must_use]
    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }

    /// Total bytes retained, bounded independently of the number of files.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Read ONLY a previously declared and captured name; this never opens a path.
    pub fn read_chunk(&mut self, name: &str, offset: u64, size: usize) -> io::Result<Vec<u8>> {
        self.files
            .get(name)
            .ok_or_else(|| invalid("unknown artifact"))?
            .bytes
            .read_chunk(&mut self.data, offset, size)
    }

    /// Retain exactly one captured extent for the session's blocking I/O task.
    /// Its descriptor stays valid independently of the bundle's ownership.
    pub fn prepare_chunk(&self, name: &str, offset: u64, size: usize) -> io::Result<PreparedChunk> {
        self.files
            .get(name)
            .ok_or_else(|| invalid("unknown artifact"))?
            .bytes
            .prepare_chunk(&self.data, offset, size)
    }

    /// Stable COMPLETE descriptors for negotiation/ACK; no physical backing is
    /// disclosed. Both declaration modes use the same exact-set manifest hash.
    #[must_use]
    pub fn manifest(&self) -> serde_json::Value {
        let files: Vec<_> = self
            .files
            .iter()
            .map(|(name, artifact)| {
                serde_json::json!({
                    "name": name, "bytes": artifact.bytes.len(), "sha256": artifact.bytes.sha256(),
                    "executable": artifact.executable,
                })
            })
            .collect();
        serde_json::json!({
            "unit": self.plan.unit, "files": files, "total_bytes": self.total_bytes,
            "manifest_sha256": self.manifest_sha256,
        })
    }

    /// Identity of one retained file for independently verified range responses.
    pub fn file_identity(&self, name: &str) -> Option<(u64, &str, bool)> {
        self.files
            .get(name)
            .map(|file| (file.bytes.len(), file.bytes.sha256(), file.executable))
    }

    pub(crate) fn file_names(&self) -> impl Iterator<Item = &str> {
        self.files.keys().map(String::as_str)
    }

    /// Populate only disposable input-byte storage, never an action result.
    /// A following dependency request can then negotiate these exact bytes
    /// without uploading the worker's own output back to it. Readers retain
    /// the captured anonymous file; mutable compiler paths are never reopened.
    pub(crate) fn seed_source_cache(
        &mut self,
        cache: &crate::source_transfer::SourceCache,
        deadline: Instant,
    ) -> io::Result<u64> {
        use rabs_sandbox::source_transfer::{
            MAX_SOURCE_BYTES, MAX_SOURCE_FILES, SourceFile, SourceManifest,
        };

        let mut files = Vec::new();
        let mut identities = BTreeSet::new();
        let mut total = 0_u64;
        // Metadata is useful to both check and codegen consumers. Prefer it
        // when selecting the bounded projection of eligible library outputs.
        for suffix in [".rmeta", ".rlib"] {
            for (name, artifact) in &self.files {
                let basename = name.rsplit('/').next().unwrap_or(name);
                let len = artifact.bytes.len();
                if artifact.executable
                    || !basename.starts_with("lib")
                    || !basename.ends_with(suffix)
                    || len == 0
                    || len > MAX_SOURCE_BYTES
                    || files.len() == MAX_SOURCE_FILES
                    || len > MAX_SOURCE_BYTES - total
                {
                    continue;
                }
                let encoded = artifact.bytes.sha256();
                if encoded.len() != 64 || !encoded.is_ascii() {
                    return Err(invalid("captured artifact has an invalid digest"));
                }
                let mut sha256 = [0_u8; 32];
                for (index, byte) in sha256.iter_mut().enumerate() {
                    *byte = u8::from_str_radix(&encoded[index * 2..index * 2 + 2], 16)
                        .map_err(|_| invalid("captured artifact has an invalid digest"))?;
                }
                if !identities.insert((len, sha256)) {
                    continue;
                }
                files.push(SourceFile {
                    path: name.clone(),
                    len,
                    sha256,
                    executable: false,
                });
                total += len;
            }
        }
        if files.is_empty() {
            return Ok(0);
        }
        let manifest = SourceManifest::new(files)?;
        cache.remember_streamed(&manifest, deadline, |name, offset, count| {
            self.read_chunk(name, offset, count)
        })
    }
}

/// Decode a request's optional artifact declaration without accepting any host
/// backing path. Unsupported declaration fields are refusals, not ignored hints.
/// `tree: "tree-files-v1"` makes `files` the mandatory minimum rather than the
/// entire set. Old workers reject that field instead of executing a weaker plan.
pub fn parse_plan(request: &serde_json::Value) -> Result<Option<ArtifactPlan>, String> {
    let Some(value) = request.get("artifacts") else {
        return Ok(None);
    };
    let object = value.as_object().ok_or("artifacts must be an object")?;
    if object
        .keys()
        .any(|key| key != "unit" && key != "files" && key != "tree" && key != "cargo")
    {
        return Err("unsupported artifact declaration field".to_owned());
    }
    let tree = match value.get("tree") {
        None => false,
        Some(value) if value.as_str() == Some(TREE_FILES_VERSION) => true,
        Some(_) => return Err("unsupported artifact tree declaration".to_owned()),
    };
    let cargo = cargo_artifacts::requested(request).map_err(|error| error.to_string())?;
    let private_incremental =
        cargo_artifacts::private_incremental_roots(request).map_err(|error| error.to_string())?;
    let unit = value
        .get("unit")
        .and_then(serde_json::Value::as_str)
        .ok_or("artifact unit must be a string")?;
    let files = value
        .get("files")
        .and_then(serde_json::Value::as_array)
        .filter(|files| (cargo.is_some() || !files.is_empty()) && files.len() <= MAX_ARTIFACT_FILES)
        .ok_or("artifact files require a bounded required set or a Cargo artifact contract")?;
    let paths = files
        .iter()
        .map(|file| {
            file.as_str()
                .map(str::to_owned)
                .ok_or_else(|| "artifact names must be strings".to_owned())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let plan = if let Some(mode) = cargo {
        ArtifactPlan::new_cargo_tree(paths, mode, private_incremental)
    } else if tree {
        ArtifactPlan::new_tree(unit.to_owned(), paths)
    } else {
        ArtifactPlan::new(unit.to_owned(), paths)
    };
    let mut plan = plan.map_err(|error| error.to_string())?;
    if cargo.is_some_and(CargoArtifactMode::is_nextest) {
        plan.nextest = Some(
            serde_json::from_value(value["cargo"].clone()).map_err(|error| error.to_string())?,
        );
    }
    if let Some(execution) =
        cargo_artifacts::test_threads::requested(request).map_err(|error| error.to_string())?
    {
        plan.explicit_test_execution =
            Some((execution, crate::session::parse_command_context(request)?));
    }
    Ok(Some(plan))
}

/// An absent selection keeps artifact capture disabled. No unknown version may
/// silently fall back to a successful digest-only result for requested files.
pub fn transfer_requested(ack: &str) -> Result<bool, String> {
    let value: serde_json::Value = serde_json::from_str(ack).map_err(|e| e.to_string())?;
    match value.get("artifact_transfer") {
        None => Ok(false),
        Some(value) if value.as_str() == Some(ARTIFACT_TRANSFER) => Ok(true),
        Some(_) => Err("unsupported artifact_transfer selection".to_owned()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ArtifactAck {
    request_id: u64,
    manifest_sha256: String,
    total_bytes: u64,
}

impl ArtifactAck {
    fn new(request_id: u64, bundle: &CapturedArtifacts) -> Self {
        Self {
            request_id,
            manifest_sha256: bundle.manifest_sha256().to_owned(),
            total_bytes: bundle.total_bytes(),
        }
    }

    fn parse(value: &serde_json::Value) -> Option<Self> {
        Some(Self {
            request_id: value.get("request_id")?.as_u64()?,
            manifest_sha256: value.get("manifest_sha256")?.as_str()?.to_owned(),
            total_bytes: value.get("total_bytes")?.as_u64()?,
        })
    }
}

/// Session-owned delivery state: at most one unacknowledged bundle, no global
/// file registry and no implicit eviction on new work. An ACK is a receiver's
/// acceptance claim, never proof of cache publication or independent execution.
#[derive(Debug, Default)]
pub struct ArtifactTransferState {
    pending: Option<(ArtifactAck, CapturedArtifacts)>,
    last_ack: Option<ArtifactAck>,
}

impl ArtifactTransferState {
    /// Whether admitting new execution would discard undelivered artifacts.
    #[must_use]
    pub fn is_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// Request holding the session's bounded retention capacity.
    #[must_use]
    pub fn pending_request_id(&self) -> Option<u64> {
        self.pending
            .as_ref()
            .map(|(identity, _)| identity.request_id)
    }

    /// Transfer a completed bundle into the session without evicting another.
    pub fn retain(&mut self, request_id: u64, bundle: CapturedArtifacts) -> Result<(), String> {
        if self.pending.is_some() {
            return Err("artifacts-unacknowledged".to_owned());
        }
        self.pending = Some((ArtifactAck::new(request_id, &bundle), bundle));
        Ok(())
    }

    /// Serve a bounded, repeatable range of a captured name. No caller-selected
    /// path is reopened; replacing original compiler files cannot affect reads.
    pub fn read_frame(&mut self, value: &serde_json::Value) -> Result<String, String> {
        let (chunk, frame) = self.prepare_read_frame(value)?;
        chunk.read_frame(frame).map_err(|error| error.to_string())
    }

    /// Validate routing/ranges and retain their exact snapshot descriptor
    /// without reading disk or encoding payload bytes on the control reactor.
    pub fn prepare_read_frame(
        &self,
        value: &serde_json::Value,
    ) -> Result<(PreparedChunk, serde_json::Value), String> {
        let (identity, bundle) = self.pending.as_ref().ok_or("unknown-artifact-request")?;
        if value.get("request_id").and_then(serde_json::Value::as_u64) != Some(identity.request_id)
        {
            return Err("unknown-artifact-request".to_owned());
        }
        if value.get("path").is_some() || value.get("backing").is_some() {
            return Err("artifact-host-paths-not-accepted".to_owned());
        }
        let name = value
            .get("name")
            .and_then(serde_json::Value::as_str)
            .ok_or("artifact name required")?;
        let offset = value
            .get("offset")
            .and_then(serde_json::Value::as_u64)
            .ok_or("artifact offset required")?;
        let size = match value.get("max_bytes") {
            None => MAX_OUTPUT_CHUNK_BYTES,
            Some(value) => value
                .as_u64()
                .and_then(|size| usize::try_from(size).ok())
                .filter(|size| *size > 0 && *size <= MAX_OUTPUT_CHUNK_BYTES)
                .ok_or("invalid artifact chunk size")?,
        };
        let chunk = bundle
            .prepare_chunk(name, offset, size)
            .map_err(|error| error.to_string())?;
        let (_, _, executable) = bundle.file_identity(name).ok_or("unknown artifact")?;
        Ok((
            chunk,
            serde_json::json!({
                "kind": "artifact-chunk", "request_id": identity.request_id, "name": name,
                "executable": executable, "manifest_sha256": identity.manifest_sha256,
            }),
        ))
    }

    /// Release only an exactly acknowledged bundle. The last ACK may be retried
    /// without releasing a later execution's files. Disconnect drops all state.
    pub fn acknowledge(&mut self, value: &serde_json::Value) -> Result<String, String> {
        let ack = ArtifactAck::parse(value).ok_or("artifact-ack-mismatch")?;
        let already_released = if self
            .pending
            .as_ref()
            .is_some_and(|(identity, _)| identity == &ack)
        {
            drop(self.pending.take());
            self.last_ack = Some(ack.clone());
            false
        } else if self.last_ack.as_ref() == Some(&ack) {
            true
        } else {
            return Err("artifact-ack-mismatch".to_owned());
        };
        Ok(serde_json::json!({
            "kind": "artifact-acknowledged", "request_id": ack.request_id,
            "already_released": already_released,
        })
        .to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(paths: &[&str]) -> ArtifactPlan {
        ArtifactPlan::new("dep".into(), paths.iter().map(|s| (*s).into()).collect()).unwrap()
    }

    #[test]
    fn prepared_artifact_range_retains_only_its_original_extent_and_identity() {
        let prepared = PreparedArtifacts::new(plan(&["a.rlib", "z.rmeta"])).unwrap();
        std::fs::write(
            prepared.backing().join("a.rlib"),
            b"earlier artifact extent",
        )
        .unwrap();
        std::fs::write(prepared.backing().join("z.rmeta"), b"metadata\0\xff").unwrap();
        let captured = prepared.capture(|| false).unwrap();
        let manifest = captured.manifest();
        let mut state = ArtifactTransferState::default();
        state.retain(42, captured).unwrap();
        let (range, routing) = state
            .prepare_read_frame(&serde_json::json!({
                "kind":"artifact-read", "request_id":42, "name":"z.rmeta",
                "offset":3, "max_bytes":6
            }))
            .unwrap();
        let ack = serde_json::json!({
            "kind":"artifact-ack", "request_id":42,
            "manifest_sha256":manifest["manifest_sha256"], "total_bytes":manifest["total_bytes"]
        });
        state.acknowledge(&ack).unwrap();
        assert!(!state.is_pending());
        assert!(
            state
                .prepare_read_frame(&serde_json::json!({
                    "kind":"artifact-read", "request_id":42, "name":"z.rmeta",
                    "offset":0, "max_bytes":6
                }))
                .is_err()
        );
        let frame = range.read_frame(routing).unwrap();
        let frame: serde_json::Value = serde_json::from_str(&frame).unwrap();
        assert_eq!(frame["data_hex"], crate::source_transfer::hex(b"adata\0"));
        assert_eq!(
            frame["sha256"],
            crate::session::sha256_hex(b"metadata\0\xff")
        );
        assert_eq!(
            frame["chunk_sha256"],
            crate::session::sha256_hex(b"adata\0")
        );
        assert_eq!(frame["manifest_sha256"], manifest["manifest_sha256"]);
        assert_eq!(frame["name"], "z.rmeta");
        assert_eq!(frame["offset"], 3);
        assert_eq!(frame["next_offset"], 9);
        assert_eq!(frame["total_bytes"], 10);
        assert_eq!(frame["eof"], false);
    }

    #[cfg(unix)]
    #[test]
    fn produced_libraries_negotiate_as_private_inputs_without_a_return_upload() {
        use crate::source_transfer::{SourceCache, SourceTransferState, hex};
        use rabs_sandbox::source_transfer::{MAX_SOURCE_CHUNK, SourceFile, SourceManifest};
        use serde_json::json;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::time::Duration;

        let archive = vec![37_u8; MAX_SOURCE_CHUNK * 2 + 19];
        let files: [(&str, &[u8], bool); 6] = [
            ("libleaf.rlib", &archive, false),
            ("libalias.rlib", &archive, false),
            ("libleaf.rmeta", b"produced metadata", false),
            ("leaf.d", b"dependency diagnostics", false),
            ("libexecutable.rlib", b"executable bytes", true),
            ("unrelated.rmeta", b"unrelated bytes", false),
        ];
        let prepared = PreparedArtifacts::new(plan(&files.map(|(name, _, _)| name))).unwrap();
        for (name, bytes, executable) in files {
            let path = prepared.backing().join(name);
            std::fs::write(&path, bytes).unwrap();
            std::fs::set_permissions(
                &path,
                std::fs::Permissions::from_mode(if executable { 0o700 } else { 0o600 }),
            )
            .unwrap();
        }
        let mut captured = prepared
            .capture_with_cargo_output(None, &b""[..], || false)
            .unwrap();
        let original_manifest = captured.manifest();
        let parent = tempfile::tempdir().unwrap();
        std::fs::set_permissions(parent.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let cache = SourceCache::open(parent.path(), 1024 * 1024).unwrap();
        let manifest = SourceManifest::new(
            files
                .iter()
                .map(|(name, bytes, executable)| SourceFile {
                    path: format!("dependencies/0007/{name}"),
                    len: bytes.len() as u64,
                    sha256: Sha256::digest(bytes).into(),
                    executable: *executable,
                })
                .collect(),
        )
        .unwrap();
        let wire = json!({"manifest_sha256":hex(&manifest.digest()),"files":manifest.files().iter().map(|file| json!({
            "path":file.path,"bytes":file.len,"sha256":hex(&file.sha256),"executable":file.executable,
        })).collect::<Vec<_>>()});
        let begin = json!({"kind":"source-begin","request_id":71,"manifest":wire,"allow_cached_files":true});
        let seal =
            json!({"kind":"source-seal","request_id":71,"manifest_sha256":hex(&manifest.digest())});
        let request = json!({"request_id":71,"source_manifest":wire});
        let mut cold = SourceTransferState::default().with_cache(Some(cache.clone()));
        let baseline = cold.handle(&begin, true, false).unwrap();
        assert_eq!(
            baseline["missing_files"].as_array().unwrap().len(),
            files.len()
        );
        assert_eq!(baseline["source_reused_bytes"], 0);
        drop(cold);

        // Mutating the abandoned compiler paths cannot substitute bytes for
        // capture's anonymous files, either for input reuse or result delivery.
        for (name, _, _) in files {
            std::fs::write(prepared.backing().join(name), b"changed after capture").unwrap();
        }
        assert_eq!(
            captured
                .seed_source_cache(&cache, Instant::now() + Duration::from_secs(30))
                .unwrap(),
            2
        );
        assert_eq!(captured.manifest(), original_manifest);
        for (name, bytes, _) in files {
            assert_eq!(
                captured.read_chunk(name, 0, MAX_SOURCE_CHUNK).unwrap(),
                bytes[..bytes.len().min(MAX_SOURCE_CHUNK)]
            );
        }

        let mut warm = SourceTransferState::default().with_cache(Some(cache.clone()));
        let ready = warm.handle(&begin, true, false).unwrap();
        assert_eq!(
            ready["missing_files"],
            json!([
                "dependencies/0007/leaf.d",
                "dependencies/0007/libexecutable.rlib",
                "dependencies/0007/unrelated.rmeta",
            ])
        );
        assert_eq!(
            ready["source_reused_bytes"],
            2 * archive.len() + b"produced metadata".len()
        );
        assert_eq!(ready["sealed"], false);
        assert!(warm.prepared_path(&request, true).is_err());
        for (name, bytes, _) in files.iter().skip(3) {
            warm.handle(
                &json!({
                    "kind":"source-chunk","request_id":71,"manifest_sha256":hex(&manifest.digest()),
                    "path":format!("dependencies/0007/{name}"),"offset":0,"data_hex":hex(bytes),
                    "chunk_sha256":hex(&Sha256::digest(bytes)),
                }),
                true,
                false,
            )
            .unwrap();
        }
        assert!(
            warm.prepared_path(&request, true).is_err(),
            "reused and uploaded bytes still require the final seal"
        );
        assert_eq!(warm.handle(&seal, true, false).unwrap()["sealed"], true);
        let root = std::path::PathBuf::from(warm.prepared_path(&request, true).unwrap().unwrap());
        let owner = warm.take_prepared(&request).unwrap().unwrap();
        let installed = root.join("dependencies/0007/libleaf.rlib");
        assert_eq!(std::fs::read(&installed).unwrap(), archive);
        let cached = parent
            .path()
            .join("source-files-v1")
            .join(format!("{}.src", hex(&Sha256::digest(&archive))));
        assert_ne!(
            std::fs::metadata(&installed).unwrap().ino(),
            std::fs::metadata(cached).unwrap().ino()
        );
        drop(owner);

        let mut opted_out = SourceTransferState::default().with_cache(Some(cache));
        let mut disabled = begin;
        disabled["allow_cached_files"] = json!(false);
        let ready = opted_out.handle(&disabled, true, false).unwrap();
        assert!(ready.get("missing_files").is_none());
        assert!(opted_out.handle(&seal, true, false).is_err());
        assert!(opted_out.prepared_path(&request, true).is_err());
    }

    /// Exercise the real transfer seal and source-owner handoff. The guard is
    /// obtained from production preparation, never constructed from names by
    /// the capture test. Source and output owners remain alive through capture.
    fn shared_input_capture(
        plan: ArtifactPlan,
    ) -> io::Result<(
        PreparedArtifacts,
        crate::source_transfer::SourceOwner,
        DependencyOutputInputs,
    )> {
        use crate::source_transfer::{SourceTransferState, hex};
        use rabs_sandbox::dependency_context::{DependencyArtifactRoot, DependencyExecContext};
        use rabs_sandbox::source_transfer::{SourceFile, SourceManifest};
        use serde_json::json;

        let inputs = [
            (
                "package/src/lib.rs",
                b"pub fn answer() -> u8 { 42 }\n".as_slice(),
            ),
            (
                "dependencies/0000/libleaf.rmeta",
                b"retained metadata\0\xff".as_slice(),
            ),
            (
                "dependencies/0000/libarchive.rlib",
                b"retained full archive\0\xfe".as_slice(),
            ),
        ];
        let manifest = SourceManifest::new(
            inputs
                .iter()
                .map(|(path, bytes)| SourceFile {
                    path: (*path).to_owned(),
                    len: bytes.len() as u64,
                    sha256: Sha256::digest(bytes).into(),
                    executable: false,
                })
                .collect(),
        )
        .unwrap();
        let wire_manifest = json!({
            "manifest_sha256":hex(&manifest.digest()),
            "files":inputs.iter().map(|(path, bytes)| json!({
                "path":path,"bytes":bytes.len(),"sha256":hex(&Sha256::digest(bytes)),
                "executable":false,
            })).collect::<Vec<_>>(),
        });
        let request_id = 591;
        let request = json!({
            "kind":"canonical-exec","request_id":request_id,
            "source_manifest":wire_manifest,
        });
        let mut transfer = SourceTransferState::default();
        transfer
            .handle(
                &json!({
                    "kind":"source-begin","request_id":request_id,"manifest":wire_manifest,
                }),
                true,
                false,
            )
            .unwrap();
        for (path, bytes) in inputs {
            transfer
                .handle(
                    &json!({
                        "kind":"source-chunk","request_id":request_id,
                        "manifest_sha256":hex(&manifest.digest()),"path":path,"offset":0,
                        "data_hex":hex(bytes),"chunk_sha256":hex(&Sha256::digest(bytes)),
                    }),
                    true,
                    false,
                )
                .unwrap();
        }
        transfer
            .handle(
                &json!({
                    "kind":"source-seal","request_id":request_id,
                    "manifest_sha256":hex(&manifest.digest()),
                }),
                true,
                false,
            )
            .unwrap();
        let source = transfer.take_prepared(&request).unwrap().unwrap();
        let context = DependencyExecContext::new_with_artifacts(
            "/source/package".to_owned(),
            "/source/package".to_owned(),
            "/toolchains/pinned".to_owned(),
            "/toolchains/pinned/bin/rustc".to_owned(),
            "/target/deps".to_owned(),
            vec!["/target/deps".to_owned()],
            Vec::new(),
            vec![DependencyArtifactRoot {
                path: "/target/deps".to_owned(),
                prefix: "dependencies/0000".to_owned(),
            }],
            Vec::new(),
            [7; 32],
        )
        .unwrap();
        let output = PreparedArtifacts::new(plan)?;
        let toolchain = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let empty = tempfile::tempdir().unwrap();
        context.prepare_empty_backings(empty.path()).unwrap();
        let mut spec = context
            .namespace(
                &source.dependency_root(request_id, &context).unwrap(),
                toolchain.path(),
                output.backing(),
                empty.path(),
                home.path(),
            )
            .unwrap();
        let guard = source.prepare_dependency_output(request_id, &context, &mut spec)?;
        source.protect_dependency(request_id, &context, &spec)?;
        Ok((output, source, guard))
    }

    #[test]
    fn shared_input_capture_exports_only_declared_outputs_and_keeps_exact_bytes() {
        let (prepared, _source, guard) =
            shared_input_capture(plan(&["top.d", "libtop.rmeta"])).unwrap();
        prepared.validate_dependency_inputs(&guard).unwrap();
        for name in ["libleaf.rmeta", "libarchive.rlib"] {
            assert_eq!(fs::read(prepared.backing().join(name)).unwrap(), b"");
        }
        let metadata = b"compiled metadata\0\xff";
        let dep_info = b"libtop.rmeta: src/lib.rs\n";
        fs::write(prepared.backing().join("libtop.rmeta"), metadata).unwrap();
        fs::write(prepared.backing().join("top.d"), dep_info).unwrap();
        let mut captured = prepared
            .capture_with_dependency_inputs(Some(&guard), || false)
            .unwrap();
        assert_eq!(
            captured.plan().files().collect::<Vec<_>>(),
            ["libtop.rmeta", "top.d"]
        );
        assert_eq!(captured.manifest()["files"].as_array().unwrap().len(), 2);
        assert_eq!(
            captured.total_bytes(),
            (metadata.len() + dep_info.len()) as u64
        );
        assert_eq!(
            captured.read_chunk("libtop.rmeta", 0, 128).unwrap(),
            metadata
        );
        assert_eq!(captured.read_chunk("top.d", 0, 128).unwrap(), dep_info);
        for name in ["libleaf.rmeta", "libarchive.rlib"] {
            assert!(captured.file_identity(name).is_none());
            assert!(captured.read_chunk(name, 0, 1).is_err());
        }

        // Neither a familiar suffix nor an absent guard makes another file
        // eligible for exclusion from the exact output declaration.
        for unguarded in [false, true] {
            let (prepared, _source, guard) = shared_input_capture(plan(&["libtop.rmeta"])).unwrap();
            fs::write(prepared.backing().join("libtop.rmeta"), metadata).unwrap();
            if unguarded {
                assert!(prepared.capture(|| false).is_err());
            } else {
                fs::write(prepared.backing().join("libunmapped.rmeta"), b"unexpected").unwrap();
                assert!(
                    prepared
                        .capture_with_dependency_inputs(Some(&guard), || false)
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn shared_input_capture_refuses_output_collisions_before_execution() {
        for name in ["libleaf.rmeta", "libarchive.rlib"] {
            let (prepared, _source, guard) = shared_input_capture(plan(&[name])).unwrap();
            guard.verify(prepared.backing()).unwrap();
            let refused = prepared.validate_dependency_inputs(&guard).unwrap_err();
            assert!(
                refused
                    .to_string()
                    .contains("collides with a declared output")
            );
            assert_eq!(fs::read(prepared.backing().join(name)).unwrap(), b"");
            assert!(
                prepared
                    .capture_with_dependency_inputs(Some(&guard), || false)
                    .is_err()
            );
        }
        assert!(
            shared_input_capture(plan(&["libarchive.rlib/nested.out"])).is_err(),
            "an input file cannot become a declared output parent directory"
        );
        #[cfg(target_os = "linux")]
        {
            let tree =
                ArtifactPlan::new_tree("dep".to_owned(), vec!["libtop.rmeta".to_owned()]).unwrap();
            let (prepared, _source, guard) = shared_input_capture(tree).unwrap();
            assert!(prepared.validate_dependency_inputs(&guard).is_err());
        }
    }

    #[test]
    fn shared_input_capture_detects_placeholder_changes_after_initial_validation() {
        use std::cell::Cell;

        for replace in [false, true] {
            let (prepared, _source, guard) = shared_input_capture(plan(&["libtop.rmeta"])).unwrap();
            fs::write(prepared.backing().join("libtop.rmeta"), b"compiled output").unwrap();
            let placeholder = prepared.backing().join("libleaf.rmeta");
            let retained = tempfile::tempdir().unwrap();
            let mutated = Cell::new(false);
            // The ordinary cancellation callback supplies a deterministic
            // interleaving after the guard's initial validation. Cancellation
            // stays false: only the changed input identity may reject capture.
            let captured = prepared.capture_with_dependency_inputs(Some(&guard), || {
                if !mutated.replace(true) {
                    if replace {
                        fs::rename(&placeholder, retained.path().join("original-input")).unwrap();
                        fs::write(&placeholder, b"").unwrap();
                    } else {
                        fs::write(&placeholder, b"unexpected replacement bytes").unwrap();
                    }
                }
                false
            });
            assert!(mutated.get());
            let refused = captured.unwrap_err();
            assert!(
                refused
                    .to_string()
                    .contains("dependency input mountpoint or retained backing changed"),
                "changed or replaced input escaped the final capture guard: {refused}"
            );
        }
    }

    #[test]
    fn declarations_refuse_aliases_and_overlapping_files_before_execution() {
        for path in [
            "", "/abs", "../x", "x/../y", "./x", "a//b", "a/", "a\\b", "x:y", "a\0b",
        ] {
            assert!(
                ArtifactPlan::new("dep".into(), vec![path.into()]).is_err(),
                "{path:?}"
            );
        }
        for unit in ["", ".", "..", "a/b", "x\\y", "a:b"] {
            assert!(ArtifactPlan::new(unit.into(), vec!["x".into()]).is_err());
        }
        for paths in [
            vec![],
            vec!["x"; MAX_ARTIFACT_FILES + 1],
            vec!["x", "x"],
            vec!["a", "a-z", "a/b"],
        ] {
            assert!(
                ArtifactPlan::new("dep".into(), paths.into_iter().map(str::to_owned).collect())
                    .is_err()
            );
        }
        assert_eq!(
            plan(&["obj/a.rlib", "dep.d"]).virtual_root(),
            "/__rabs/out/dep"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn selected_storage_snapshots_do_not_mutate_the_output_inventory() {
        let root = tempfile::tempdir().unwrap();
        let bytes: Vec<u8> = (0..MAX_OUTPUT_CHUNK_BYTES + 19)
            .map(|index| (index % 256) as u8)
            .collect();
        for tree in [false, true] {
            let plan = if tree {
                ArtifactPlan::new_tree("dep".into(), vec!["nested/a".into()]).unwrap()
            } else {
                plan(&["nested/a"])
            };
            let prepared = PreparedArtifacts::new_in(plan, root.path()).unwrap();
            assert_eq!(prepared.backing().parent(), Some(root.path()));
            assert_eq!(
                prepared.snapshot_directory.path().parent(),
                Some(root.path())
            );
            assert_ne!(prepared.backing(), prepared.snapshot_directory.path());
            fs::write(prepared.backing().join("nested/a"), &bytes).unwrap();
            let mut captured = prepared.capture(|| false).unwrap();
            // Both private directories are gone; only anonymous readable copies
            // remain, and the complete tree's generation checks succeeded.
            assert!(fs::read_dir(root.path()).unwrap().next().is_none());
            let mut restored = captured
                .read_chunk("nested/a", 0, MAX_OUTPUT_CHUNK_BYTES)
                .unwrap();
            restored.extend(
                captured
                    .read_chunk("nested/a", restored.len() as u64, MAX_OUTPUT_CHUNK_BYTES)
                    .unwrap(),
            );
            assert_eq!(restored, bytes);
            assert_eq!(
                captured.file_identity("nested/a").unwrap().1,
                crate::session::sha256_hex(&bytes)
            );
        }
    }

    #[test]
    fn selected_artifact_storage_failure_never_falls_back() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("not-a-directory");
        fs::write(&file, b"owned").unwrap();
        for directory in [file, root.path().join("missing")] {
            assert!(PreparedArtifacts::new_in(plan(&["a"]), &directory).is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn many_tree_files_share_one_descriptor_and_ranges_stop_at_each_file() {
        let root = tempfile::tempdir().unwrap();
        let plan = ArtifactPlan::new_tree("doc".into(), vec!["empty".into()]).unwrap();
        let prepared = PreparedArtifacts::new_in(plan, root.path()).unwrap();
        fs::write(prepared.backing().join("empty"), []).unwrap();
        for index in 0_u16..256 {
            fs::write(
                prepared.backing().join(format!("page-{index}")),
                index.to_be_bytes(),
            )
            .unwrap();
        }
        let snapshot_directory = prepared.snapshot_directory.path().to_owned();
        let mut captured = prepared.capture(|| false).unwrap();
        // Count only our anonymous snapshots; other libtest threads may open
        // and close unrelated files concurrently.
        let descriptors = fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| fs::read_link(entry.ok()?.path()).ok())
            .filter(|path| path.starts_with(&snapshot_directory))
            .count();
        assert_eq!(descriptors, 1);
        assert!(captured.read_chunk("empty", 0, 8).unwrap().is_empty());
        for index in (0_u16..256).rev() {
            let name = format!("page-{index}");
            assert_eq!(
                captured.read_chunk(&name, 0, 8).unwrap(),
                index.to_be_bytes()
            );
            assert!(captured.read_chunk(&name, 2, 8).unwrap().is_empty());
            assert!(captured.read_chunk(&name, 3, 1).is_err());
        }
    }

    #[test]
    fn fresh_backing_and_binary_artifacts_are_snapshotted_as_one_exact_set() {
        let plan = plan(&["obj/lib.rlib", "dep.d"]);
        let prepared = PreparedArtifacts::new(plan.clone()).unwrap();
        let next = PreparedArtifacts::new(plan.clone()).unwrap();
        assert_ne!(prepared.backing(), next.backing());
        fs::write(prepared.backing().join("obj/lib.rlib"), b"archive\0\xff").unwrap();
        fs::write(prepared.backing().join("dep.d"), b"target: source.rs\n").unwrap();
        assert!(!next.backing().join("obj/lib.rlib").exists());
        let mut captured = prepared.capture(|| false).unwrap();
        assert_eq!(captured.plan(), &plan);
        assert_eq!(
            captured.read_chunk("obj/lib.rlib", 0, 64).unwrap(),
            b"archive\0\xff"
        );
        assert_eq!(
            captured.file_identity("obj/lib.rlib").unwrap().1,
            crate::session::sha256_hex(b"archive\0\xff")
        );
        assert!(captured.read_chunk("../secret", 0, 64).is_err());
        assert!(captured.read_chunk("dep.d", u64::MAX, 1).is_err());
        assert_eq!(captured.manifest()["files"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn missing_extra_oversized_and_interrupted_artifacts_never_form_an_offer() {
        for case in 0..4 {
            let prepared = PreparedArtifacts::new(plan(&["a"])).unwrap();
            match case {
                0 => {}
                1 => {
                    fs::write(prepared.backing().join("a"), b"ok").unwrap();
                    fs::write(prepared.backing().join("extra"), b"bad").unwrap();
                }
                2 => {
                    File::create(prepared.backing().join("a"))
                        .unwrap()
                        .set_len(MAX_ARTIFACT_BYTES + 1)
                        .unwrap();
                }
                _ => {
                    fs::write(prepared.backing().join("a"), b"ok").unwrap();
                }
            }
            assert!(prepared.capture(|| case == 3).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_directories_and_hard_links_cannot_export_host_files() {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret"), b"private").unwrap();
        for case in 0..3 {
            let prepared = PreparedArtifacts::new(plan(&["a"])).unwrap();
            let a = prepared.backing().join("a");
            match case {
                0 => symlink(outside.path().join("secret"), a).unwrap(),
                1 => fs::hard_link(outside.path().join("secret"), a).unwrap(),
                _ => fs::create_dir(a).unwrap(),
            }
            assert!(prepared.capture(|| false).is_err());
        }
        let prepared = PreparedArtifacts::new(plan(&["nested/a"])).unwrap();
        // Replace a declared directory with a symlink without deleting its data.
        fs::rename(
            prepared.backing().join("nested"),
            prepared.backing().join("saved"),
        )
        .unwrap();
        symlink(outside.path(), prepared.backing().join("nested")).unwrap();
        assert!(prepared.capture(|| false).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn canonical_manifest_is_order_independent_but_binds_modes_and_bytes() {
        use std::os::unix::fs::PermissionsExt;
        let capture = |paths: &[&str], executable, bytes: &[u8]| {
            let prepared = PreparedArtifacts::new(plan(paths)).unwrap();
            fs::write(prepared.backing().join("a"), bytes).unwrap();
            fs::write(prepared.backing().join("b"), b"b").unwrap();
            fs::set_permissions(
                prepared.backing().join("a"),
                fs::Permissions::from_mode(if executable { 0o755 } else { 0o644 }),
            )
            .unwrap();
            fs::set_permissions(
                prepared.backing().join("b"),
                fs::Permissions::from_mode(0o644),
            )
            .unwrap();
            prepared
                .capture(|| false)
                .unwrap()
                .manifest_sha256()
                .to_owned()
        };
        let original = capture(&["a", "b"], false, b"a");
        assert_eq!(original, capture(&["b", "a"], false, b"a"));
        assert_ne!(original, capture(&["a", "b"], true, b"a"));
        assert_ne!(original, capture(&["a", "b"], false, b"changed"));
    }

    fn bundle() -> CapturedArtifacts {
        let prepared = PreparedArtifacts::new(plan(&["a"])).unwrap();
        fs::write(prepared.backing().join("a"), b"A\0\xffB").unwrap();
        prepared.capture(|| false).unwrap()
    }

    #[test]
    fn named_ranges_and_ack_retries_never_evict_a_newer_bundle() {
        let first = bundle();
        // Independent SHA-256/framing golden for binary bytes A 00 ff B,
        // unit=dep, name=a, executable=false. This is a wire contract.
        assert_eq!(
            first.manifest_sha256(),
            "548324c3a5c96511944c6ec6af94ee9bbb6683170bb0143f9d99cd192f80bfd6"
        );
        let ack = serde_json::json!({"request_id": 1, "manifest_sha256": first.manifest_sha256(), "total_bytes": 4});
        let mut state = ArtifactTransferState::default();
        state.retain(1, first).unwrap();
        assert!(state.retain(2, bundle()).is_err());
        let read = serde_json::json!({"request_id": 1, "name": "a", "offset": 1, "max_bytes": 2});
        let response = state.read_frame(&read).unwrap();
        assert_eq!(state.read_frame(&read).unwrap(), response);
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(response["data_hex"], "00ff");
        assert_eq!(
            response["chunk_sha256"],
            crate::session::sha256_hex(b"\0\xff")
        );
        let mut wrong = ack.clone();
        wrong["total_bytes"] = serde_json::json!(3);
        assert!(state.acknowledge(&wrong).is_err());
        assert!(state.is_pending());
        state.acknowledge(&ack).unwrap();
        state.retain(2, bundle()).unwrap();
        let duplicate: serde_json::Value =
            serde_json::from_str(&state.acknowledge(&ack).unwrap()).unwrap();
        assert_eq!(duplicate["already_released"], true);
        assert_eq!(state.pending_request_id(), Some(2));
        assert!(ArtifactTransferState::default().read_frame(&read).is_err());
    }

    #[test]
    fn artifact_ranges_refuse_unknown_names_paths_ids_and_bounds() {
        let mut state = ArtifactTransferState::default();
        state.retain(1, bundle()).unwrap();
        let read = serde_json::json!({"request_id": 1, "name": "a", "offset": 0, "max_bytes": 4});
        for (key, value) in [
            ("request_id", serde_json::json!(2)),
            ("name", serde_json::json!("../a")),
            ("path", serde_json::json!("/etc/passwd")),
            ("offset", serde_json::json!(u64::MAX)),
            ("max_bytes", serde_json::json!(0)),
            ("max_bytes", serde_json::json!(65537)),
        ] {
            let mut bad = read.clone();
            bad[key] = value;
            assert!(state.read_frame(&bad).is_err());
        }
        assert!(state.read_frame(&read).is_ok());
    }

    #[test]
    fn full_artifact_chunks_keep_exact_wire_bytes_retries_and_empty_eof() {
        let bytes: Vec<u8> = (0..=u8::MAX)
            .cycle()
            .take(2 * MAX_OUTPUT_CHUNK_BYTES + 19)
            .collect();
        let prepared = PreparedArtifacts::new(plan(&["libpayload.rlib"])).unwrap();
        fs::write(prepared.backing().join("libpayload.rlib"), &bytes).unwrap();
        let captured = prepared.capture(|| false).unwrap();
        let manifest = captured.manifest_sha256().to_owned();
        let digest = crate::session::sha256_hex(&bytes);
        let mut state = ArtifactTransferState::default();
        state.retain(42, captured).unwrap();

        for offset in [
            0,
            MAX_OUTPUT_CHUNK_BYTES,
            2 * MAX_OUTPUT_CHUNK_BYTES,
            bytes.len(),
        ] {
            let request = serde_json::json!({
                "request_id":42, "name":"libpayload.rlib", "offset":offset,
                "max_bytes":MAX_OUTPUT_CHUNK_BYTES,
            });
            let end = (offset + MAX_OUTPUT_CHUNK_BYTES).min(bytes.len());
            let chunk = &bytes[offset..end];
            let original_hex: String = chunk.iter().map(|byte| format!("{byte:02x}")).collect();
            let expected = serde_json::json!({
                "kind":"artifact-chunk", "request_id":42, "name":"libpayload.rlib",
                "offset":offset, "next_offset":end, "total_bytes":bytes.len(),
                "eof":end == bytes.len(), "data_hex":original_hex, "sha256":digest,
                "executable":false, "chunk_sha256":crate::session::sha256_hex(chunk),
                "manifest_sha256":manifest,
            })
            .to_string();
            assert_eq!(state.read_frame(&request).unwrap(), expected);
            assert_eq!(state.read_frame(&request).unwrap(), expected);
        }
        assert_eq!(state.pending_request_id(), Some(42));
        state
            .acknowledge(&serde_json::json!({
                "request_id":42, "manifest_sha256":manifest, "total_bytes":bytes.len(),
            }))
            .unwrap();
        assert!(!state.is_pending());
    }

    #[test]
    fn declarations_and_transfer_versions_are_never_lossily_interpreted() {
        assert!(parse_plan(&serde_json::json!({})).unwrap().is_none());
        let valid = serde_json::json!({"unit": "dep", "files": ["a", "nested/b"]});
        assert!(
            parse_plan(&serde_json::json!({"artifacts": valid}))
                .unwrap()
                .is_some()
        );
        for invalid in [
            serde_json::Value::Null,
            serde_json::json!({"unit": "dep", "files": ["a", 1]}),
            serde_json::json!({"unit": "dep", "files": ["a"], "backing": "/tmp"}),
            serde_json::json!({"unit": "dep", "files": ["a", "a/b"]}),
        ] {
            assert!(parse_plan(&serde_json::json!({"artifacts": invalid})).is_err());
        }
        assert!(!transfer_requested("{}").unwrap());
        assert!(transfer_requested(r#"{"artifact_transfer":"files-v1"}"#).unwrap());
        for selection in [
            serde_json::Value::Null,
            serde_json::json!(true),
            serde_json::json!("files-v2"),
        ] {
            assert!(
                transfer_requested(
                    &serde_json::json!({"artifact_transfer": selection}).to_string()
                )
                .is_err()
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tree_mode_captures_cargo_outputs_and_closed_hardlinks_without_changing_exact_mode() {
        use std::os::unix::fs::PermissionsExt;
        let plan = ArtifactPlan::new_tree("build".into(), vec!["debug/app".into()]).unwrap();
        let prepared = PreparedArtifacts::new(plan.clone()).unwrap();
        fs::create_dir_all(prepared.backing().join("debug/deps")).unwrap();
        fs::create_dir_all(prepared.backing().join("debug/.fingerprint/app-hash")).unwrap();
        fs::create_dir_all(prepared.backing().join("debug/incremental/empty")).unwrap();
        fs::write(prepared.backing().join("debug/deps/app-hash"), b"ELF\0\xff").unwrap();
        fs::set_permissions(
            prepared.backing().join("debug/deps/app-hash"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::hard_link(
            prepared.backing().join("debug/deps/app-hash"),
            prepared.backing().join("debug/app"),
        )
        .unwrap();
        fs::write(
            prepared
                .backing()
                .join("debug/.fingerprint/app-hash/bin-app"),
            b"fingerprint",
        )
        .unwrap();
        fs::write(prepared.backing().join("debug/.cargo-lock"), b"").unwrap();
        let mut bundle = prepared.capture(|| false).unwrap();
        assert_eq!(bundle.plan(), &plan);
        assert_eq!(bundle.manifest()["files"].as_array().unwrap().len(), 4);
        assert_eq!(bundle.read_chunk("debug/app", 0, 64).unwrap(), b"ELF\0\xff");
        assert_eq!(
            bundle.read_chunk("debug/deps/app-hash", 0, 64).unwrap(),
            b"ELF\0\xff"
        );
        assert!(bundle.file_identity("debug/app").unwrap().2);
        assert_eq!(bundle.total_bytes(), 21);
        let exact = PreparedArtifacts::new(
            ArtifactPlan::new("build".into(), vec!["debug/app".into()]).unwrap(),
        )
        .unwrap();
        fs::write(exact.backing().join("debug/app"), b"ok").unwrap();
        fs::write(exact.backing().join("debug/unrequested"), b"extra").unwrap();
        assert!(
            exact.capture(|| false).is_err(),
            "exact mode must not widen its contract"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tree_mode_never_omits_invalid_or_external_outputs() {
        use std::os::unix::fs::symlink;
        for case in 0..4 {
            let prepared = PreparedArtifacts::new(
                ArtifactPlan::new_tree("build".into(), vec!["app".into()]).unwrap(),
            )
            .unwrap();
            let outside = tempfile::tempdir().unwrap();
            fs::write(outside.path().join("secret"), b"secret").unwrap();
            if case != 0 {
                fs::write(prepared.backing().join("app"), b"ok").unwrap();
            }
            match case {
                0 => {
                    fs::write(prepared.backing().join("other"), b"not the required output").unwrap()
                }
                1 => symlink(
                    outside.path().join("secret"),
                    prepared.backing().join("extra"),
                )
                .unwrap(),
                2 => fs::hard_link(
                    outside.path().join("secret"),
                    prepared.backing().join("extra"),
                )
                .unwrap(),
                _ => fs::write(prepared.backing().join("APP"), b"case alias").unwrap(),
            }
            assert!(prepared.capture(|| false).is_err(), "case {case}");
        }
    }

    #[test]
    fn tree_declaration_versions_never_downgrade_and_retained_bounds_are_separate() {
        let request = serde_json::json!({"artifacts":{"unit":"build", "files":["debug/app"]}});
        assert!(!parse_plan(&request).unwrap().unwrap().tree);
        for version in [
            serde_json::Value::Null,
            serde_json::json!(true),
            serde_json::json!("tree-files-v2"),
        ] {
            let mut bad = request.clone();
            bad["artifacts"]["tree"] = version;
            assert!(parse_plan(&bad).is_err());
        }
        let names: Vec<_> = (0..MAX_ARTIFACT_FILES + 1)
            .map(|index| format!("f{index}"))
            .collect();
        assert!(ArtifactPlan::new("build".into(), names.clone()).is_err());
        assert!(ArtifactPlan::from_retained("build".into(), names).is_ok());
        #[cfg(target_os = "linux")]
        {
            let mut tree = request;
            tree["artifacts"]["tree"] = serde_json::json!(TREE_FILES_VERSION);
            assert!(parse_plan(&tree).unwrap().unwrap().tree);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cargo_capture_requires_reported_outputs_and_keeps_the_full_tree() {
        use rabs_sandbox::cargo_artifacts::CARGO_ARTIFACTS_VERSION;
        let request = serde_json::json!({
            "program":"/__rabs/toolchain/bin/cargo",
            "args":["check", "--workspace", "--message-format=json", "--target-dir", "/__rabs/out/cargo"],
            "artifacts":{"unit":"cargo", "tree":TREE_FILES_VERSION, "files":[], "cargo":CARGO_ARTIFACTS_VERSION},
        });
        let plan = parse_plan(&request).unwrap().unwrap();
        assert_eq!(plan.cargo, Some(CargoArtifactMode::Compilation));
        assert!(plan.tree && plan.files.is_empty());
        let report = concat!(
            "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"lib\"]},",
            "\"filenames\":[\"/__rabs/out/cargo/debug/deps/libapp-123.rmeta\"],\"executable\":null}\n",
            "{\"reason\":\"build-finished\",\"success\":true}\n",
        );
        for case in 0..4 {
            let prepared = PreparedArtifacts::new(plan.clone()).unwrap();
            fs::create_dir_all(prepared.backing().join("debug/deps")).unwrap();
            fs::write(
                prepared.backing().join("debug/cargo-owned-extra"),
                b"keep intermediate",
            )
            .unwrap();
            if case != 1 {
                fs::write(
                    prepared.backing().join("debug/deps/libapp-123.rmeta"),
                    b"compiler metadata",
                )
                .unwrap();
            }
            if case == 2 {
                assert!(
                    prepared.capture(|| false).is_err(),
                    "unresolved Cargo plan must refuse"
                );
                continue;
            }
            let stdout = if case == 3 {
                b"{\"reason\":\"build-finished\",\"success\":true}\n".as_slice()
            } else {
                report.as_bytes()
            };
            let captured = prepared.capture_with_cargo_output(None, stdout, || false);
            if case == 0 {
                let captured = captured.unwrap();
                assert_eq!(captured.manifest()["files"].as_array().unwrap().len(), 2);
                assert!(captured.file_identity("debug/cargo-owned-extra").is_some());
                assert!(
                    captured
                        .file_identity("debug/deps/libapp-123.rmeta")
                        .is_some()
                );
            } else {
                assert!(captured.is_err(), "case {case}");
            }
        }
        let mut invalid = request.clone();
        invalid["args"][0] = serde_json::json!("test");
        assert!(
            parse_plan(&invalid).is_err(),
            "running tests requires a separate execution contract"
        );
        invalid = request;
        invalid["artifacts"]["cargo"] = serde_json::json!("cargo-json-v2");
        assert!(parse_plan(&invalid).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nextest_capture_uses_complete_tree_custody_and_never_interprets_runner_output() {
        use rabs_sandbox::cargo_artifacts::nextest::{NextestTree, PROGRAM};
        use rabs_sandbox::cargo_check::CompilationSelection;

        for no_run in [false, true] {
            let contract = NextestTree::new(
                "Cargo.toml".into(),
                CompilationSelection {
                    no_run,
                    ..Default::default()
                },
                1,
            )
            .unwrap();
            let request = serde_json::json!({
                "program":PROGRAM,"args":contract.arguments().unwrap(),"jobserver_grant":1,
                "command_context":{"version":"env-cwd-v1","cwd":"/__rabs/workspace",
                    "env":{"CARGO":"/__rabs/toolchain/bin/cargo","RUSTC":"/__rabs/toolchain/bin/rustc","CARGO_INCREMENTAL":"0"}},
                "artifacts":{"unit":"cargo","tree":TREE_FILES_VERSION,"files":[],"cargo":contract},
            });
            let plan = parse_plan(&request).unwrap().unwrap();
            assert!(plan.cargo.unwrap().is_nextest());
            assert_eq!(plan.cargo.unwrap().is_execution(), !no_run);
            assert_eq!(plan.nextest(), Some(&contract));
            assert_eq!(
                plan.nextest().unwrap().execution_slots().is_ok(),
                no_run,
                "retained v1 validation must not become fresh execution admission",
            );
            // Deliberately resembles Cargo JSON followed by non-UTF-8 runner
            // output. Neither can announce, suppress or redirect target files.
            let stdout: &[u8] = b"{\"reason\":\"compiler-artifact\",\"filenames\":[\"/outside/fake\"]}\n\0\xffopaque test output";
            for case in 0..4 {
                let prepared = PreparedArtifacts::new(plan.clone()).unwrap();
                fs::create_dir_all(prepared.backing().join("debug/deps")).unwrap();
                if case != 1 {
                    fs::write(
                        prepared.backing().join("debug/deps/test-app"),
                        b"test executable",
                    )
                    .unwrap();
                    fs::write(
                        prepared.backing().join("debug/runner-metadata"),
                        b"complete target tree",
                    )
                    .unwrap();
                }
                if case == 2 {
                    std::os::unix::fs::symlink(
                        "/outside/secret",
                        prepared.backing().join("debug/unsafe"),
                    )
                    .unwrap();
                }
                let captured = prepared.capture_with_cargo_output(None, stdout, || case == 3);
                if case == 0 {
                    let captured = captured.unwrap();
                    assert_eq!(captured.manifest()["files"].as_array().unwrap().len(), 2);
                    assert!(captured.file_identity("debug/deps/test-app").is_some());
                    assert!(captured.file_identity("debug/runner-metadata").is_some());
                } else {
                    assert!(captured.is_err(), "case {case}");
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nextest_private_incremental_capture_retains_state_and_validates_omitted_tree_custody() {
        use rabs_sandbox::cargo_artifacts::nextest::{NextestTree, PROGRAM};
        use rabs_sandbox::cargo_check::CompilationSelection;

        let contract = NextestTree::new_private_incremental(
            "Cargo.toml".into(),
            CompilationSelection {
                profile: Some("incremental".into()),
                runner_profile: Some("ci".into()),
                target: vec!["aarch64-unknown-linux-gnu".into()],
                test_threads: Some(1),
                ..Default::default()
            },
            1,
        )
        .unwrap();
        let request = serde_json::json!({
            "program":PROGRAM,"args":contract.arguments().unwrap(),"jobserver_grant":1,
            "command_context":{"version":"env-cwd-v1","cwd":"/__rabs/workspace",
                "env":{"CARGO":"/__rabs/toolchain/bin/cargo","RUSTC":"/__rabs/toolchain/bin/rustc","CARGO_INCREMENTAL":"1"}},
            "artifacts":{"unit":"cargo","tree":TREE_FILES_VERSION,"files":[],"cargo":contract},
        });
        let plan = parse_plan(&request).unwrap().unwrap();
        assert!(plan.cargo.unwrap().is_execution());
        assert_eq!(
            plan.private_incremental_roots().unwrap(),
            [
                "aarch64-unknown-linux-gnu/incremental/incremental",
                "incremental/incremental",
            ]
        );
        let public = [
            "aarch64-unknown-linux-gnu/incremental/deps/test-app",
            "incremental/build/pkg/out/incremental/test-data",
            "incremental/incremental-data/ordinary",
            "ci/incremental/runner-output",
        ];
        let state = [
            "incremental/incremental/host/query-cache.bin",
            "aarch64-unknown-linux-gnu/incremental/incremental/target/work-products.bin",
        ];
        for case in 0..4 {
            let prepared = PreparedArtifacts::new(plan.clone()).unwrap();
            for name in public.into_iter().chain(state) {
                let path = prepared.backing().join(name);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, name.as_bytes()).unwrap();
            }
            let outside = tempfile::tempdir().unwrap();
            let unowned = outside.path().join("state");
            fs::write(&unowned, b"unowned state").unwrap();
            let hidden = prepared
                .backing()
                .join("incremental/incremental/host/unsafe");
            if case == 1 {
                std::os::unix::fs::symlink(&unowned, &hidden).unwrap();
            } else if case == 2 {
                fs::hard_link(&unowned, &hidden).unwrap();
            }
            let captured = prepared.capture_with_cargo_output(
                None,
                b"{not Cargo JSON}\n\0\xffactual test output".as_slice(),
                || case == 3,
            );
            if case == 0 {
                let captured = captured.unwrap();
                assert_eq!(
                    captured.manifest()["files"].as_array().unwrap().len(),
                    public.len()
                );
                for name in public {
                    assert!(captured.file_identity(name).is_some(), "{name}");
                }
                for name in state {
                    assert!(captured.file_identity(name).is_none(), "{name}");
                    assert!(prepared.backing().join(name).is_file(), "retained {name}");
                }
                assert_eq!(captured.plan(), &plan);
            } else {
                assert!(captured.is_err(), "unsafe or cancelled case {case}");
            }
        }
        let mut old_version = request;
        old_version["artifacts"]["cargo"]["version"] =
            serde_json::json!(cargo_artifacts::nextest::VERSION);
        assert!(parse_plan(&old_version).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn installed_cargo_doc_capture_keeps_unreported_pages_assets_and_exact_range_bytes() {
        use rabs_sandbox::cargo_artifacts::CARGO_ARTIFACTS_VERSION;
        use std::process::Command;

        let cargo =
            fs::canonicalize(std::env::var_os("CARGO").expect("Cargo test runner")).unwrap();
        let tools = cargo.parent().unwrap();
        let rustc = tools.join("rustc");
        let rustdoc = tools.join("rustdoc");
        assert!(rustc.is_file() && rustdoc.is_file());
        let version = Command::new(&rustc).arg("-vV").output().unwrap();
        assert!(version.status.success());
        let version = String::from_utf8(version.stdout).unwrap();
        let host = version
            .lines()
            .find_map(|line| line.strip_prefix("host: "))
            .unwrap();
        let fixture = tempfile::tempdir().unwrap();
        let workspace = fixture.path().join("workspace");
        let home = fixture.path().join("home");
        let cargo_home = fixture.path().join("cargo-home");
        for directory in [workspace.join("src"), home.clone(), cargo_home.clone()] {
            fs::create_dir_all(directory).unwrap();
        }
        fs::write(
            workspace.join("Cargo.toml"),
            "[package]\nname='doc-api'\nversion='0.1.0'\nedition='2024'\n[workspace]\n",
        )
        .unwrap();
        fs::write(
            workspace.join("Cargo.lock"),
            "version = 4\n[[package]]\nname = 'doc-api'\nversion = '0.1.0'\n",
        )
        .unwrap();
        fs::write(
            workspace.join("src/lib.rs"),
            "//! Delivered documentation.\n/// Public API.\npub fn visible() {}\n\
             /// Private API must also be delivered.\nfn hidden_api() {}\n",
        )
        .unwrap();

        for target in [None, Some(host)] {
            let mut request = serde_json::json!({
                "program":"/__rabs/toolchain/bin/cargo",
                "args":["doc", "--locked", "--offline", "--no-deps", "--document-private-items",
                    "--jobs", "1",
                    "--message-format=json", "--target-dir", "/__rabs/out/cargo"],
                "command_context":{"env":{"RUSTC":"/__rabs/toolchain/bin/rustc",
                    "RUSTDOC":"/__rabs/toolchain/bin/rustdoc"}},
                "artifacts":{"unit":"cargo", "tree":TREE_FILES_VERSION,
                    "files":[], "cargo":CARGO_ARTIFACTS_VERSION},
            });
            if let Some(target) = target {
                request["args"]
                    .as_array_mut()
                    .unwrap()
                    .extend([serde_json::json!("--target"), serde_json::json!(target)]);
            }
            let prepared = PreparedArtifacts::new(parse_plan(&request).unwrap().unwrap()).unwrap();
            let doc = target.map_or_else(|| "doc".to_owned(), |host| format!("{host}/doc"));
            for warm in [false, true] {
                // Ordinary installed Cargo supplies real bytes and real reports.
                // This tests capture/delivery, not namespace or process ownership.
                let mut command = Command::new(&cargo);
                command
                    .env_clear()
                    .env("HOME", &home)
                    .env("CARGO_HOME", &cargo_home)
                    .env("CARGO_INCREMENTAL", "0")
                    .env("RUSTC", &rustc)
                    .env("RUSTDOC", &rustdoc)
                    .env(
                        "PATH",
                        std::env::join_paths([tools, Path::new("/usr/bin"), Path::new("/bin")])
                            .unwrap(),
                    )
                    .current_dir(&workspace)
                    .args([
                        "doc",
                        "--locked",
                        "--offline",
                        "--no-deps",
                        "--document-private-items",
                        "--jobs",
                        "1",
                        "--message-format=json",
                        "--target-dir",
                    ])
                    .arg(prepared.backing());
                if let Some(target) = target {
                    command.args(["--target", target]);
                }
                let output = command.output().unwrap();
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let report = CargoArtifactReport::read(
                    output.stdout.as_slice(),
                    prepared.backing().to_str().unwrap(),
                    CargoArtifactMode::Compilation,
                )
                .unwrap();
                let index = format!("{doc}/doc_api/index.html");
                let private = format!("{doc}/doc_api/fn.hidden_api.html");
                let source = format!("{doc}/src/doc_api/lib.rs.html");
                assert!(report.files().any(|file| file == index));
                assert!(!report.files().any(|file| file == private));
                if warm {
                    assert!(output.stdout.split(|byte| *byte == b'\n').any(|line| {
                        serde_json::from_slice::<serde_json::Value>(line).is_ok_and(|value| {
                            value["reason"] == "compiler-artifact" && value["fresh"] == true
                        })
                    }));
                }
                let mut captured = prepared
                    .capture_fixture_cargo_output(output.stdout.as_slice(), || false)
                    .unwrap();
                let mut expected = BTreeMap::new();
                let mut pending = vec![prepared.backing().to_owned()];
                while let Some(directory) = pending.pop() {
                    for entry in fs::read_dir(directory).unwrap() {
                        let entry = entry.unwrap();
                        if entry.file_type().unwrap().is_dir() {
                            pending.push(entry.path());
                        } else {
                            assert!(entry.file_type().unwrap().is_file());
                            let path = entry.path();
                            let name = path
                                .strip_prefix(prepared.backing())
                                .unwrap()
                                .to_str()
                                .unwrap();
                            expected.insert(name.to_owned(), fs::read(&path).unwrap());
                        }
                    }
                }
                assert_eq!(
                    captured.file_names().collect::<Vec<_>>(),
                    expected.keys().map(String::as_str).collect::<Vec<_>>()
                );
                for required in [&index, &private, &source] {
                    assert!(expected.contains_key(required), "{required}");
                }
                for extension in [".css", ".js"] {
                    assert!(expected.keys().any(|name| {
                        name.starts_with(&format!("{doc}/static.files/"))
                            && name.ends_with(extension)
                    }));
                }
                assert!(captured.file_names().count() > report.files().count());
                for (name, bytes) in expected {
                    assert_eq!(captured.file_identity(&name).unwrap().0, bytes.len() as u64);
                    for (index, chunk) in bytes.chunks(MAX_OUTPUT_CHUNK_BYTES).enumerate() {
                        assert_eq!(
                            captured
                                .read_chunk(
                                    &name,
                                    (index * MAX_OUTPUT_CHUNK_BYTES) as u64,
                                    chunk.len()
                                )
                                .unwrap(),
                            chunk,
                            "{name}"
                        );
                    }
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn private_incremental_capture_omits_only_exact_state_payloads() {
        use rabs_sandbox::cargo_artifacts::{
            CARGO_ARTIFACTS_VERSION, CARGO_PRIVATE_INCREMENTAL_ARTIFACTS_VERSION,
        };
        for private in [false, true] {
            let request = serde_json::json!({
                "program":"/__rabs/toolchain/bin/cargo",
                "args":["build", "--profile=incremental", "--target=aarch64-unknown-linux-gnu",
                    "--message-format=json", "--target-dir", "/__rabs/out/cargo"],
                "command_context":{"env":{"CARGO_INCREMENTAL":"1"}},
                "artifacts":{"unit":"cargo", "tree":TREE_FILES_VERSION, "files":[],
                    "cargo":if private { CARGO_PRIVATE_INCREMENTAL_ARTIFACTS_VERSION } else { CARGO_ARTIFACTS_VERSION }},
            });
            let prepared = PreparedArtifacts::new(parse_plan(&request).unwrap().unwrap()).unwrap();
            let public = [
                (
                    "aarch64-unknown-linux-gnu/incremental/deps/libapp.rlib",
                    b"artifact".as_slice(),
                ),
                (
                    "incremental/build/pkg/out/incremental/data",
                    b"user generated".as_slice(),
                ),
                (
                    "incremental/incremental-data/ordinary",
                    b"ordinary".as_slice(),
                ),
            ];
            let state = [
                "incremental/incremental/host/query-cache.bin",
                "aarch64-unknown-linux-gnu/incremental/incremental/target/work-products.bin",
            ];
            for (name, bytes) in public
                .into_iter()
                .chain(state.map(|name| (name, b"private compiler state".as_slice())))
            {
                let path = prepared.backing().join(name);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, bytes).unwrap();
            }
            let report = format!(
                "{}\n{}\n",
                serde_json::json!({"reason":"compiler-artifact", "target":{"kind":["lib"]},
                    "filenames":[format!("/__rabs/out/cargo/{}", public[0].0)], "executable":null}),
                serde_json::json!({"reason":"build-finished", "success":true}),
            );
            let captured = prepared
                .capture_with_cargo_output(None, report.as_bytes(), || false)
                .unwrap();
            for (name, _) in public {
                assert!(
                    captured.file_identity(name).is_some(),
                    "public output {name}"
                );
            }
            for name in state {
                assert_eq!(captured.file_identity(name).is_none(), private, "{name}");
                assert!(
                    prepared.backing().join(name).is_file(),
                    "private state remains for target retention"
                );
            }
            let public_bytes: u64 = public.iter().map(|(_, bytes)| bytes.len() as u64).sum();
            assert_eq!(
                captured.total_bytes(),
                public_bytes
                    + if private {
                        0
                    } else {
                        2 * b"private compiler state".len() as u64
                    }
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn private_incremental_inventory_has_a_separate_budget_from_delivery() {
        use rabs_sandbox::cargo_artifacts::{
            CARGO_ARTIFACTS_VERSION, CARGO_PRIVATE_INCREMENTAL_ARTIFACTS_VERSION,
        };
        let report = concat!(
            "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"lib\"]},",
            "\"filenames\":[\"/__rabs/out/cargo/debug/deps/libapp.rmeta\"],\"executable\":null}\n",
            "{\"reason\":\"build-finished\",\"success\":true}\n",
        );
        for private in [false, true] {
            for case in [
                "private-files",
                "private-bytes",
                "public-files",
                "public-bytes",
            ] {
                let request = serde_json::json!({
                    "program":"/__rabs/toolchain/bin/cargo",
                    "args":["check", "--message-format=json", "--target-dir", "/__rabs/out/cargo"],
                    "command_context":{"env":{"CARGO_INCREMENTAL":"1"}},
                    "artifacts":{"unit":"cargo", "tree":TREE_FILES_VERSION, "files":[],
                        "cargo":if private { CARGO_PRIVATE_INCREMENTAL_ARTIFACTS_VERSION } else { CARGO_ARTIFACTS_VERSION }},
                });
                let prepared =
                    PreparedArtifacts::new(parse_plan(&request).unwrap().unwrap()).unwrap();
                fs::create_dir_all(prepared.backing().join("debug/deps")).unwrap();
                fs::create_dir_all(prepared.backing().join("debug/incremental/unit")).unwrap();
                fs::write(
                    prepared.backing().join("debug/deps/libapp.rmeta"),
                    b"metadata",
                )
                .unwrap();
                let directory = if case.starts_with("private-") {
                    prepared.backing().join("debug/incremental/unit")
                } else {
                    prepared.backing().join("debug/deps")
                };
                if case.ends_with("files") {
                    for index in 0..MAX_TREE_FILES {
                        fs::write(directory.join(format!("state{index}")), []).unwrap();
                    }
                } else {
                    // Only metadata is inventoried; private payloads must not
                    // be read, copied or charged as exported artifact bytes.
                    File::create(directory.join("state"))
                        .unwrap()
                        .set_len(MAX_ARTIFACT_BYTES + 1)
                        .unwrap();
                }
                let captured =
                    prepared.capture_with_cargo_output(None, report.as_bytes(), || false);
                if private && case.starts_with("private-") {
                    let captured = captured.unwrap();
                    assert_eq!(captured.total_bytes(), 8);
                    assert_eq!(
                        captured.file_names().collect::<Vec<_>>(),
                        ["debug/deps/libapp.rmeta"]
                    );
                } else {
                    assert!(captured.is_err(), "{case}, private={private}");
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn private_incremental_capture_refuses_hidden_reported_outputs_and_unsafe_state() {
        use rabs_sandbox::cargo_artifacts::CARGO_PRIVATE_INCREMENTAL_ARTIFACTS_VERSION;
        use std::os::unix::fs::symlink;
        let request = serde_json::json!({
            "program":"/__rabs/toolchain/bin/cargo",
            "args":["check", "--message-format=json", "--target-dir", "/__rabs/out/cargo"],
            "command_context":{"env":{"CARGO_INCREMENTAL":"1"}},
            "artifacts":{"unit":"cargo", "tree":TREE_FILES_VERSION, "files":[], "cargo":CARGO_PRIVATE_INCREMENTAL_ARTIFACTS_VERSION},
        });
        for case in 0..3 {
            let prepared = PreparedArtifacts::new(parse_plan(&request).unwrap().unwrap()).unwrap();
            fs::create_dir_all(prepared.backing().join("debug/deps")).unwrap();
            fs::create_dir_all(prepared.backing().join("debug/incremental/pkg")).unwrap();
            fs::write(
                prepared.backing().join("debug/deps/libapp.rmeta"),
                b"metadata",
            )
            .unwrap();
            let outside = tempfile::tempdir().unwrap();
            fs::write(outside.path().join("state"), b"unowned").unwrap();
            let private = prepared.backing().join("debug/incremental/pkg/state");
            match case {
                0 => fs::write(&private, b"reported output cannot be hidden").unwrap(),
                1 => symlink(outside.path().join("state"), &private).unwrap(),
                _ => fs::hard_link(outside.path().join("state"), &private).unwrap(),
            }
            let name = if case == 0 {
                "debug/incremental/pkg/state"
            } else {
                "debug/deps/libapp.rmeta"
            };
            let report = format!(
                "{}\n{}\n",
                serde_json::json!({"reason":"compiler-artifact", "target":{"kind":["lib"]},
                    "filenames":[format!("/__rabs/out/cargo/{name}")], "executable":null}),
                serde_json::json!({"reason":"build-finished", "success":true}),
            );
            let error = prepared
                .capture_with_cargo_output(None, report.as_bytes(), || false)
                .unwrap_err();
            if case == 0 {
                assert!(
                    error
                        .to_string()
                        .contains("reported an output inside private")
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cargo_test_capture_keeps_execution_intent_and_ignores_harness_json() {
        use std::os::unix::fs::PermissionsExt;
        let request = serde_json::json!({
            "program":"/__rabs/toolchain/bin/cargo",
            "args":["test", "--message-format=json", "--target-dir", "/__rabs/out/cargo", "--", "--nocapture"],
            "artifacts":{"unit":"cargo", "tree":TREE_FILES_VERSION, "files":[], "cargo":"cargo-test-json-v1"},
        });
        let plan = parse_plan(&request).unwrap().unwrap();
        assert_eq!(plan.cargo, Some(CargoArtifactMode::TestExecution));
        let prepared = PreparedArtifacts::new(plan.clone()).unwrap();
        fs::create_dir_all(prepared.backing().join("debug/deps")).unwrap();
        let executable = prepared.backing().join("debug/deps/integration-123");
        fs::write(&executable, b"test executable fixture").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        let stdout = concat!(
            "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"test\"]},",
            "\"filenames\":[\"/__rabs/out/cargo/debug/deps/integration-123\"],",
            "\"executable\":\"/__rabs/out/cargo/debug/deps/integration-123\"}\n",
            "{\"reason\":\"build-finished\",\"success\":true}\n",
            "{\"reason\":\"compiler-artifact\",\"filenames\":[\"/outside/fake\"]}\n",
            "{literal unterminated test output",
        );
        let captured = prepared
            .capture_with_cargo_output(None, stdout.as_bytes(), || false)
            .unwrap();
        assert_eq!(captured.plan(), &plan);
        assert_eq!(captured.manifest()["files"].as_array().unwrap().len(), 1);
        assert!(
            captured
                .file_identity("debug/deps/integration-123")
                .is_some()
        );
    }
}
