//! Edge-host observation for the live dependency lane (bd-14t4j /
//! bd-k52xe): the facts `rabs_key::live_dependency` keys, read from this
//! host's filesystem and compiler, memoized by file identity.
//!
//! `rabs-key` is pure; something has to look at real bytes. This module is
//! that something, with three rules:
//!
//! 1. **Descriptor-verified reads.** A file is hashed through an open
//!    descriptor whose identity (device, inode, size, mtime, ctime) must be
//!    unchanged before and after the read. A file that moves while it is
//!    read produces an error, never a digest.
//! 2. **Memoization never outlives identity.** Every memoized digest is
//!    re-validated against a fresh `lstat` of the same path on every use;
//!    a differing identity re-reads. ctime is included because a write can
//!    restore mtime but never ctime.
//! 3. **Slow facts are warmed, not awaited.** Hashing a toolchain sysroot
//!    (hundreds of MiB) or a large package must not sit on a compiler's
//!    critical path. The first request starts a bounded background warm and
//!    is answered [`FactsMiss::Pending`]; the compiler then runs exactly as
//!    it would without RABS.

use crate::coord::live_dependency::canonical::CanonicalGeneratedRoot;
use rabs_cas::digest_set::DigestRequest;
#[cfg(test)]
use rabs_cas::digest_set::StreamingObjectWriter;
use rabs_key::canonical::CanonicalEncoder;
use rabs_key::live_dependency::{
    DependencyActionPlan, DependencyDirectoryFact, DependencySourceKind, ExternFact, ToolchainFacts,
};
use rabs_key::typed_digest::compute;
use rabs_protocol::input_evidence::{
    ActionInputManifest, DirectoryEnumeration, InputFileType, PositiveInput,
};
use rabs_protocol::raw_bytes::RawBytes;
use rabs_protocol::result_identity::{ObjectId, TypedDigest};
use rabs_sandbox::snapshot_capture::{
    MemberDisposition, MemberKind, SealedSourceSnapshot, capture_sealed_source, member_disposition,
};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod dependency_artifacts;
mod package_capture;
mod stable_file;
mod toolchain_hashing;
mod toolchain_observation;
mod toolchain_probe;
mod toolchain_runtime;

pub(crate) use dependency_artifacts::RetainedDependencyArtifact;
use dependency_artifacts::{MAX_DEPENDENCY_BYTES, MAX_DEPENDENCY_FILES};
pub use stable_file::{FileSig, digest_stable, read_stable};
use stable_file::{digest_stable_at, lstat_regular};

/// Domain of the sysroot tree digest.
pub const DOMAIN_SYSROOT_TREE: &str = "rabs.live-dependency.sysroot-tree.v1";
/// Logical root name of a captured package in its sealed snapshot.
pub const PACKAGE_ROOT: &str = "package";
/// Separate sealed root for compiler inputs produced by a Cargo build script.
pub const GENERATED_ROOT: &str = "generated";

/// A separate root in the same coherent snapshot for each propagated OUT_DIR.
pub fn native_snapshot_root(index: usize) -> String {
    format!("native-{index:04}")
}

/// Largest package tree the lane captures at all.
const MAX_PACKAGE_BYTES: u64 = 64 * 1024 * 1024;
/// Packages up to this size are captured on the request path.
const SYNCHRONOUS_PACKAGE_BYTES: u64 = 4 * 1024 * 1024;
/// Most files one package may contain.
const MAX_PACKAGE_FILES: usize = 20_000;
/// Maximum number of file generations with a retained digest.
const MAX_MEMOIZED_FILES: usize = 65_536;
/// Bound simultaneous dependency digest reservations independently of memo retention.
const MAX_DEPENDENCY_READS: usize = 128;
/// Bound on retained package snapshots (their bytes stay in memory).
const MAX_RETAINED_PACKAGE_BYTES: u64 = 512 * 1024 * 1024;
/// A failed toolchain probe is retried after this long.
const PROBE_RETRY: Duration = Duration::from_secs(30);
/// Concurrent background warms (each hashes a lot of bytes).
const MAX_WARMING: usize = 2;
const MAX_DEPENDENCY_MEMOS: usize = 128;

/// Why a fact is not available for this request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FactsMiss {
    /// Being computed in the background; run the compiler normally.
    Pending,
    /// Not keyable on this host (reason code + detail).
    Refused(String),
}

impl std::fmt::Display for FactsMiss {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pending => f.write_str("facts-pending"),
            Self::Refused(detail) => write!(f, "facts-refused: {detail}"),
        }
    }
}

/// Files and directory generations observed BEFORE running either probe.
/// Unlike Cargo output directories, a toolchain must not change while an
/// action uses it. Retaining only positive files misses newly installed
/// libraries, newly populated target directories and transient membership.
#[derive(Debug)]
struct ToolchainInputs {
    compiler: (PathBuf, FileSig),
    runtime_libraries: Vec<(PathBuf, FileSig)>,
    sysroot_files: Vec<(PathBuf, FileSig)>,
    directories: Vec<(PathBuf, FileSig)>,
}

impl ToolchainInputs {
    fn record_directory(&mut self, path: &Path) -> Result<(), String> {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|error| format!("toolchain directory {}: {error}", path.display()))?;
        if !meta.is_dir() {
            return Err(format!(
                "toolchain directory is not a real directory: {}",
                path.display()
            ));
        }
        self.directories
            .push((path.to_path_buf(), FileSig::of(&meta)));
        Ok(())
    }

    fn still_current(&self) -> bool {
        let directories_current = || {
            self.directories.iter().all(|(path, sig)| {
                std::fs::symlink_metadata(path)
                    .is_ok_and(|meta| meta.is_dir() && FileSig::of(&meta) == *sig)
            })
        };
        directories_current()
            && std::iter::once(&self.compiler)
                .chain(&self.runtime_libraries)
                .chain(&self.sysroot_files)
                .all(|(path, sig)| lstat_regular(path).is_ok_and(|now| now == *sig))
            && directories_current()
    }
}

/// Enumeration errors are unknown input closure, never an absent member.
fn toolchain_entries(directory: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = std::fs::read_dir(directory)
        .map_err(|error| format!("read {}: {error}", directory.display()))?;
    let mut paths = entries
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|error| format!("enumerate {}: {error}", directory.display()))?;
    paths.sort();
    Ok(paths)
}

fn observe_toolchain_inputs(
    compiler: &Path,
    sysroot: &Path,
) -> Result<(ToolchainInputs, toolchain_runtime::Aliases), String> {
    let compiler_sig = lstat_regular(compiler).map_err(|error| format!("compiler: {error}"))?;
    let mut inputs = ToolchainInputs {
        compiler: (compiler.to_path_buf(), compiler_sig),
        runtime_libraries: Vec::new(),
        sysroot_files: Vec::new(),
        directories: Vec::new(),
    };
    let lib = sysroot.join("lib");
    let rustlib = lib.join("rustlib");
    for root in [
        sysroot.to_path_buf(),
        sysroot.join("bin"),
        lib.clone(),
        rustlib.clone(),
    ] {
        inputs.record_directory(&root)?;
    }
    // SONAME aliases are admitted only through a closed sibling-link profile.
    // Terminal files retain the existing selected-name order and stable hasher;
    // the separate alias witness binds their layout and original generations.
    let runtime = toolchain_runtime::observe(&lib)?;
    inputs.runtime_libraries = runtime.files;
    let mut pending = Vec::new();
    for target in toolchain_entries(&rustlib)? {
        let meta = std::fs::symlink_metadata(&target)
            .map_err(|error| format!("toolchain target {}: {error}", target.display()))?;
        if meta.is_file() {
            // rustup's installer/component records are not target libraries.
            // The containing directory still binds their membership changes.
            continue;
        }
        inputs.record_directory(&target)?;
        let target_lib = target.join("lib");
        match std::fs::symlink_metadata(&target_lib) {
            Ok(meta) if meta.is_dir() => pending.push(target_lib),
            // Keep the target parent even when lib/ does not yet exist. A
            // later target install must invalidate the warm toolchain memo.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => return Err("toolchain target library root is not a real directory".into()),
            Err(error) => return Err(format!("toolchain target library root: {error}")),
        }
    }
    while let Some(directory) = pending.pop() {
        inputs.record_directory(&directory)?;
        for path in toolchain_entries(&directory)? {
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|error| format!("toolchain input {}: {error}", path.display()))?;
            if meta.is_dir() {
                pending.push(path);
            } else if meta.is_file() {
                inputs.sysroot_files.push((path, FileSig::of(&meta)));
            } else {
                // No silent omission of a library or directory link. Linked
                // toolchains need a separately closed link/target profile.
                return Err(format!("non-regular toolchain input: {}", path.display()));
            }
        }
    }
    inputs.sysroot_files.sort_by(|a, b| a.0.cmp(&b.0));
    if !inputs.still_current() || !runtime.aliases.still_current() {
        return Err("toolchain inputs changed during enumeration".into());
    }
    Ok((inputs, runtime.aliases))
}

/// A probed toolchain plus its complete observed file/directory closure.
#[derive(Debug)]
struct ProbedToolchain {
    facts: ToolchainFacts,
    inputs: ToolchainInputs,
    runtime_aliases: toolchain_runtime::Aliases,
}

impl ProbedToolchain {
    fn still_current(&self) -> bool {
        self.runtime_aliases.still_current()
            && self.inputs.still_current()
            && self.runtime_aliases.still_current()
    }
}

/// Retain the exact toolchain observation used to key one live request.
/// This is a read-only witness, not a filesystem lock or execution lease.
/// A refreshed shared memo must never replace an in-flight request's original
/// file/directory generations, even when the replacement has identical bytes.
#[derive(Debug, Clone)]
pub struct ToolchainGuard {
    observed: Arc<ProbedToolchain>,
}

impl ToolchainGuard {
    /// The original sysroot observed for this request, never a refreshed probe.
    #[must_use]
    pub fn sysroot(&self) -> &Path {
        // Admission constructs guards only for <sysroot>/bin/rustc.
        self.observed
            .inputs
            .compiler
            .0
            .parent()
            .and_then(Path::parent)
            .expect("admitted compiler has a sysroot")
    }

    /// Exact file membership in the sysroot observation used by this request's
    /// key. A path merely residing below the sysroot is not a captured input.
    /// The caller must still revalidate this guard before and after capture.
    #[must_use]
    pub(crate) fn contains_sysroot_file(&self, path: &Path) -> bool {
        self.observed
            .inputs
            .sysroot_files
            .binary_search_by(|(observed, _)| observed.as_path().cmp(path))
            .is_ok()
    }

    /// Recheck the original compiler path and all its observed inputs without
    /// warming, probing, or adopting a newer memo generation.
    ///
    /// # Errors
    /// The request names another compiler, or its toolchain changed since keying.
    pub fn verify_unchanged(&self, compiler: &Path) -> Result<(), String> {
        if compiler != self.observed.inputs.compiler.0.as_path() {
            return Err("toolchain guard names a different compiler".into());
        }
        if !self.observed.still_current() {
            return Err("toolchain inputs changed after request keying".into());
        }
        Ok(())
    }
}

#[derive(Debug)]
enum Slot<T> {
    Warming(Arc<()>),
    Ready(Arc<T>),
    Failed { reason: String, at: Instant },
}

/// A captured package: the sealed bytes the key was computed from and the
/// identity of every member, for re-verification after execution.
#[derive(Debug)]
pub struct PackageFacts {
    /// Sealed bytes of the complete package tree.
    pub snapshot: Arc<SealedSourceSnapshot>,
    /// Every regular file: relative path, CAS object id of its sealed
    /// bytes, executable bit — sorted by path.
    pub files: Vec<(String, TypedDigest, bool)>,
    /// Every regular file in the captured generated-input tree, if any.
    pub generated_files: Vec<(String, TypedDigest, bool)>,
    /// Exact Cargo build-script stdout record, bound into the action key.
    pub build_script_output: Option<Vec<u8>>,
    /// Complete propagated native trees, in the planner's sorted root order.
    pub native: Vec<NativePackageFacts>,
    /// Every `env!`/`option_env!` name spelled in a captured package or
    /// generated file (`rabs_key::live_dependency::source_env_reads`),
    /// sorted: what `dependency-env-v3` keys among ambient variables.
    pub source_env_reads: Vec<String>,
    source_kind: DependencySourceKind,
    members: Vec<(String, MemberSig)>,
    generated: Option<GeneratedObservation>,
    native_observations: Vec<GeneratedObservation>,
    bytes: u64,
}

#[derive(Debug)]
pub struct NativePackageFacts {
    pub files: Vec<(String, TypedDigest, bool)>,
    pub build_script_output: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum MemberSig {
    Directory,
    File(FileSig),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct GeneratedObservation {
    root: PathBuf,
    // Cargo writes the compiler-visible spelling. Ordinary execution uses
    // `root`; canonical execution retains a driver-owned logical name here.
    record_root: PathBuf,
    members: Vec<(String, MemberSig)>,
    // Unlike compiler output directories this is a read-only input tree.
    // Retain every directory generation to detect transient added inputs.
    directories: Vec<(PathBuf, FileSig)>,
    script_output: (PathBuf, FileSig),
    root_output: (PathBuf, FileSig),
}

impl PackageFacts {
    /// Exact directory topology from the same sealed image as the generated
    /// file bytes. Root and empty directory listings are semantic inputs too:
    /// `empty/../value.rs` cannot be opened unless `empty` actually exists.
    pub fn generated_directory_enumerations(
        &self,
        plan: &DependencyActionPlan,
    ) -> Result<Vec<DirectoryEnumeration>, String> {
        match (
            self.snapshot.manifest(GENERATED_ROOT),
            plan.generated_root.as_ref(),
        ) {
            (None, None) => return Ok(Vec::new()),
            (Some(_), Some(_)) => {}
            _ => return Err("generated directory capture differs from the action plan".into()),
        }
        self.directory_enumerations(GENERATED_ROOT, &plan.generated_virtual_root())
    }

    /// Complete workspace membership from the exact sealed bytes used for this
    /// fresh execution. Sibling packages and empty directories remain inputs.
    pub fn source_directory_enumerations(
        &self,
        plan: &DependencyActionPlan,
    ) -> Result<Vec<DirectoryEnumeration>, String> {
        if !self.source_kind.is_workspace()
            || plan.source_kind != self.source_kind
            || !plan.canonical_cargo
            || plan.source_root != rabs_sandbox::layout::WORKSPACE
        {
            return Err(
                "workspace directory capture requires its retained execution profile".into(),
            );
        }
        self.directory_enumerations(PACKAGE_ROOT, &plan.source_virtual_root())
    }

    /// Bind every propagated tree and its completed Cargo stdout record to the
    /// action's input evidence. The record is evidence, not a compiler mount.
    pub fn append_native_inputs(
        &self,
        plan: &DependencyActionPlan,
        inputs: &mut ActionInputManifest,
    ) -> Result<(), String> {
        if self.native.len() != plan.native_roots.len()
            || self.native_observations.len() != plan.native_roots.len()
        {
            return Err("native input capture differs from the action plan".into());
        }
        for (index, (native, observed)) in self
            .native
            .iter()
            .zip(&self.native_observations)
            .enumerate()
        {
            if observed.record_root != Path::new(&plan.native_roots[index]) {
                return Err("native input record differs from the canonical root".into());
            }
            inputs
                .directory_enumerations
                .extend(self.directory_enumerations(
                    &native_snapshot_root(index),
                    &plan.native_input_virtual_root(index),
                )?);
            inputs
                .inputs
                .extend(
                    native
                        .files
                        .iter()
                        .map(|(relative, object, executable)| PositiveInput {
                            virtual_path: RawBytes::new(
                                plan.native_input_virtual_path(index, relative).into_bytes(),
                            ),
                            object: ObjectId(object.clone()),
                            file_type: InputFileType::Regular,
                            executable: *executable,
                            symlink_resolution: Vec::new(),
                        }),
                );
            let record = rabs_cas::digest_set::digest_set(
                &native.build_script_output,
                DigestRequest::default(),
                None,
            )
            .map_err(|error| format!("native Cargo record digest: {error:?}"))?;
            inputs.inputs.push(PositiveInput {
                virtual_path: RawBytes::new(plan.native_record_virtual_path(index).into_bytes()),
                object: ObjectId(record.atp_content_id),
                file_type: InputFileType::Regular,
                executable: false,
                symlink_resolution: Vec::new(),
            });
        }
        Ok(())
    }

    fn directory_enumerations(
        &self,
        root: &str,
        virtual_root: &str,
    ) -> Result<Vec<DirectoryEnumeration>, String> {
        let captured = self
            .snapshot
            .manifest(root)
            .ok_or("input root was not captured")?;
        let mut directories = BTreeMap::<String, Vec<RawBytes>>::new();
        directories.insert(String::new(), Vec::new());
        for (path, member) in &captured.members {
            match member {
                MemberKind::Directory => {
                    directories.insert(path.clone(), Vec::new());
                }
                MemberKind::Regular { .. } => {}
                MemberKind::Symlink { .. } => {
                    return Err("input directory capture contains a symlink".into());
                }
            }
        }
        rabs_sandbox::generated_source::validate_generated_directories(
            &directories
                .keys()
                .filter(|path| !path.is_empty())
                .cloned()
                .collect::<Vec<_>>(),
        )
        .map_err(|error| format!("input directory capture: {error}"))?;
        for path in captured.members.keys() {
            let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
            directories
                .get_mut(parent)
                .ok_or("input directory capture is missing a parent")?
                .push(RawBytes::new(name.as_bytes().to_vec()));
        }
        Ok(directories
            .into_iter()
            .map(|(relative, entries)| DirectoryEnumeration {
                virtual_path: RawBytes::new(if relative.is_empty() {
                    virtual_root.as_bytes().to_vec()
                } else {
                    format!("{virtual_root}/{relative}").into_bytes()
                }),
                entries,
            })
            .collect())
    }

    /// Re-walk `root` and require exactly the captured members with the
    /// captured identities. Used after the compiler ran against the live
    /// tree: a result is only publishable if its inputs never moved.
    ///
    /// # Errors
    /// A description of the first difference.
    pub fn verify_unchanged(&self, root: &Path) -> Result<(), String> {
        let (members, _) = walk_package(root, self.source_kind)?;
        for generated in self.generated.iter().chain(&self.native_observations) {
            if observe_generated(&generated.root, &generated.record_root)?.0 != *generated {
                return Err("generated inputs changed during execution".into());
            }
        }
        if members == self.members {
            Ok(())
        } else {
            Err("the package tree changed during execution".into())
        }
    }

    /// Generated inputs must never alias directories or files the compiler
    /// or a cache installation can write. Rechecked at both delivery gates.
    pub fn verify_generated_disjoint(&self, plan: &DependencyActionPlan) -> Result<(), String> {
        match (&self.generated, &plan.generated_root) {
            (None, None) => {}
            (Some(generated), Some(root)) if generated.root == Path::new(root) => {}
            _ => return Err("generated inputs differ from the observed compiler plan".into()),
        }
        if self.native_observations.len() != plan.native_roots.len()
            || self
                .native_observations
                .iter()
                .zip(&plan.native_roots)
                .any(|(observed, root)| observed.root != Path::new(root))
        {
            return Err("native inputs differ from the observed compiler plan".into());
        }
        if self.generated.is_none() && self.native_observations.is_empty() {
            return Ok(());
        }
        let output = std::fs::symlink_metadata(&plan.out_dir)
            .map_err(|error| format!("output directory: {error}"))?;
        let source = std::fs::symlink_metadata(&plan.source_root)
            .map_err(|error| format!("source directory: {error}"))?;
        if !output.is_dir() || !source.is_dir() {
            return Err("source/output root is not a real directory".into());
        }
        for generated in self.generated.iter().chain(&self.native_observations) {
            for other in [&plan.out_dir, &plan.source_root] {
                let canonical = std::fs::canonicalize(other)
                    .map_err(|error| format!("source/output topology: {error}"))?;
                if generated.root.starts_with(&canonical) || canonical.starts_with(&generated.root)
                {
                    return Err("generated input tree overlaps source or compiler output".into());
                }
            }
            for (_, sig) in &generated.directories {
                if [(output.dev(), output.ino()), (source.dev(), source.ino())]
                    .contains(&(sig.dev, sig.ino))
                {
                    return Err(
                        "generated input directory aliases source or compiler output".into(),
                    );
                }
            }
            for name in plan.output_names() {
                let path = Path::new(&plan.out_dir).join(name);
                let meta = match std::fs::symlink_metadata(&path) {
                    Ok(meta) => meta,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(format!("output identity: {error}")),
                };
                if [(generated.script_output.1.dev, generated.script_output.1.ino), (generated.root_output.1.dev, generated.root_output.1.ino)].contains(&(meta.dev(), meta.ino())) || generated.members.iter().any(|(_, member)| {
                matches!(member, MemberSig::File(sig) if sig.dev == meta.dev() && sig.ino == meta.ino())
            }) {
                return Err("generated input aliases a declared compiler output".into());
            }
            }
        }
        Ok(())
    }
}

/// Exact regular-file candidate closure for compiler dependency resolution.
/// Rechecked before a hit installs and after a local compiler exits.
#[derive(Debug)]
pub struct DependencyFacts {
    /// Pure facts bound to the action key, in first-use directory order.
    pub directories: Vec<DependencyDirectoryFact>,
    roots: DependencyRoots,
    members: Vec<Vec<(String, FileSig)>>,
    output: DependencyOutput,
    // Each root must remain the same real directory. Its generation is NOT
    // bound: Cargo's parallel, pipelined compiles churn scratch entries in
    // dependency directories that rustc never opens as crates. Candidate
    // membership and identity are compared exactly instead. What this gives
    // up: a crate-named file created AND removed between two walks is not
    // seen. rustc and Cargo only rename finished crates into place and never
    // remove them during a build; another local writer could, as it could
    // equally rewrite package sources the instant after a check.
    root_identities: Vec<(u64, u64)>,
    artifact_bytes: dependency_artifacts::ArtifactCache,
}

impl DependencyFacts {
    /// Original path, generation and object identity of every retained Rust
    /// candidate. These observations do not establish committed provenance.
    pub(crate) fn candidate_generations(
        &self,
    ) -> Result<Vec<(PathBuf, FileSig, TypedDigest)>, String> {
        self.verify_unchanged()?;
        if self.roots.len() != self.members.len() || self.roots.len() != self.directories.len() {
            return Err("dependency candidate observation is incomplete".into());
        }
        let mut candidates = Vec::new();
        for ((root, _, _), (members, directory)) in self
            .roots
            .iter()
            .zip(self.members.iter().zip(&self.directories))
        {
            if root.to_str() != Some(directory.path.as_str())
                || members.len() != directory.artifacts.len()
            {
                return Err(
                    "dependency candidate facts differ from their original inventory".into(),
                );
            }
            for ((name, signature), fact) in members.iter().zip(&directory.artifacts) {
                let path = root.join(name);
                if path.to_str() != Some(fact.path.as_str())
                    || candidates.len() >= MAX_DEPENDENCY_FILES
                {
                    return Err("dependency candidate path or count is invalid".into());
                }
                candidates.push((path, *signature, fact.content_digest.clone()));
            }
        }
        self.verify_unchanged()?;
        Ok(candidates)
    }

    /// Retain the exact candidate bytes for a remote metadata action.
    ///
    /// Paths are relative to the shared source transfer manifest:
    /// `dependencies/{first-use-directory-index:04}/{basename}`. Empty roots
    /// contribute no files but keep their index, so the execution context can
    /// reproduce every original search directory without reordering it.
    ///
    /// This acquisition runs after remote acceptance in the bounded execution
    /// lane. It does not borrow cached digests as permission to upload newer
    /// bytes: each descriptor, path, content digest and complete inventory is
    /// checked against the observation used to compute this action's key.
    pub(crate) fn retained_artifacts(
        &self,
        stopped: impl Fn() -> bool,
    ) -> Result<Vec<(String, Arc<RetainedDependencyArtifact>)>, String> {
        if stopped() {
            return Err("dependency artifact retention cancelled".into());
        }
        self.verify_unchanged()?;
        if self.roots.len() != self.members.len() || self.roots.len() != self.directories.len() {
            return Err("retained dependency inventory is incomplete".into());
        }
        let mut retained = Vec::new();
        let mut remaining = MAX_DEPENDENCY_BYTES;
        for (index, ((root, _, _), (members, directory))) in self
            .roots
            .iter()
            .zip(self.members.iter().zip(&self.directories))
            .enumerate()
        {
            if root.to_str() != Some(directory.path.as_str())
                || members.len() != directory.artifacts.len()
            {
                return Err("retained dependency facts differ from the captured inventory".into());
            }
            for ((name, signature), fact) in members.iter().zip(&directory.artifacts) {
                if retained.len() >= MAX_DEPENDENCY_FILES {
                    return Err("retained dependency file count exceeds its bound".into());
                }
                let path = root.join(name);
                if path.to_str() != Some(fact.path.as_str()) {
                    return Err("retained dependency candidate path differs from its key".into());
                }
                remaining = remaining
                    .checked_sub(signature.size)
                    .ok_or("retained dependency bytes exceed their bound")?;
                let artifact = self.artifact_bytes.acquire(
                    &path,
                    *signature,
                    &fact.content_digest,
                    &stopped,
                )?;
                retained.push((format!("dependencies/{index:04}/{name}"), artifact));
            }
        }
        if stopped() {
            return Err("dependency artifact retention cancelled".into());
        }
        self.verify_unchanged()?;
        Ok(retained)
    }

    /// Refuse changes to any candidate, member name, root or root type.
    pub fn verify_unchanged(&self) -> Result<(), String> {
        let (members, _) = walk_dependencies(&self.roots)?;
        reject_dependency_output_aliases(&self.roots, &members, &self.output)?;
        if dependency_root_identities(&self.roots)? != self.root_identities {
            return Err("dependency directory was replaced".into());
        }
        if members != self.members {
            return Err("dependency directory candidates changed".into());
        }
        Ok(())
    }
}

// Real root, excluded owned outputs, and exact --extern rlib basenames.
// Selection belongs to the observation identity as well as its rechecks:
// a metadata-only waiter must not lend its projected inventory to an
// invocation that explicitly consumes an archive in the same directory.
type DependencyRoots = Vec<(PathBuf, Vec<String>, Vec<String>)>;
type DependencyMembers = Vec<Vec<(String, FileSig)>>;
type DependencyOutput = (PathBuf, Vec<String>);

fn dependency_roots(plan: &DependencyActionPlan) -> DependencyRoots {
    use rabs_key::live_dependency::PlannedExtern;
    plan.dependency_dirs
        .iter()
        .map(|root| {
            let mut explicit_rlibs: Vec<String> = plan
                .externs
                .iter()
                .filter_map(|entry| match entry {
                    PlannedExtern::File { path, .. } => {
                        let (parent, name) = path.rsplit_once('/')?;
                        (parent == root.as_str() && name.ends_with(".rlib"))
                            .then(|| name.to_owned())
                    }
                    PlannedExtern::Toolchain { .. } => None,
                })
                .collect();
            explicit_rlibs.sort();
            explicit_rlibs.dedup();
            (
                PathBuf::from(root),
                if root == &plan.out_dir {
                    plan.output_names()
                } else {
                    Vec::new()
                },
                explicit_rlibs,
            )
        })
        .collect()
}

fn dependency_root_identities(roots: &DependencyRoots) -> Result<Vec<(u64, u64)>, String> {
    roots
        .iter()
        .map(|(root, _, _)| dependency_root_identity(root))
        .collect()
}

fn reject_dependency_output_aliases(
    roots: &DependencyRoots,
    members: &DependencyMembers,
    (out_dir, output_names): &DependencyOutput,
) -> Result<(), String> {
    let optional_metadata = |path: &Path| match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.to_string()),
    };
    if let Some(output) = optional_metadata(out_dir)? {
        if !output.is_dir() {
            return Err("output root is not a real directory".into());
        }
        for (root, _, _) in roots {
            let dependency = std::fs::symlink_metadata(root).map_err(|error| error.to_string())?;
            if root != out_dir
                && dependency.dev() == output.dev()
                && dependency.ino() == output.ino()
            {
                return Err("dependency root aliases the output directory".into());
            }
        }
    }
    for name in output_names {
        if let Some(output) = optional_metadata(&out_dir.join(name))? {
            if !output.is_file() {
                return Err("declared output is not a regular file".into());
            }
            if members.iter().flatten().any(|(_, candidate)| {
                candidate.dev == output.dev() && candidate.ino == output.ino()
            }) {
                return Err("dependency candidate aliases a declared output".into());
            }
        }
    }
    Ok(())
}

/// Whether rustc's crate locator can ever consider `name` as a crate.
/// Candidate families start with `lib`, but so do the ordinary outputs of
/// crates named `libc`, `libm` or `libloading`. Their dep-info and codegen
/// intermediates are NOT crate candidates. Exclude only these known suffixes;
/// interface (.rs), static-library (.a), and unknown lib-prefixed names keep
/// their conservative refusal in the walker. See rustc_metadata::locator's
/// prefix AND suffix queries, not just its prefix prefilter.
///
/// Dynamic candidates cannot be dismissed as unrelated merely because no
/// explicit `--extern` names them. A regular metadata dependency can reexport
/// a procedural macro, which rustc loads transitively from `-L dependency`.
/// That macro can read files or environment values absent from dep-info. Until
/// the complete transitive macro closure is proven, these directories must
/// refuse live serving even for a metadata-only consumer.
fn crate_locator_may_open(name: &std::ffi::OsStr) -> bool {
    let bytes = name.as_encoded_bytes();
    bytes.starts_with(b"lib")
        && ![b".d".as_slice(), b".o", b".bc", b".ll", b".s", b".dwo"]
            .iter()
            .any(|suffix| bytes.ends_with(suffix))
}

/// The same real directory, ignoring the generation churn that other
/// compiles' scratch files cause; candidate changes are compared exactly.
fn dependency_root_identity(root: &Path) -> Result<(u64, u64), String> {
    let meta = std::fs::symlink_metadata(root).map_err(|e| e.to_string())?;
    if !meta.is_dir() {
        return Err("dependency root is not a real directory".to_owned());
    }
    Ok((meta.dev(), meta.ino()))
}

fn walk_dependencies(roots: &DependencyRoots) -> Result<(DependencyMembers, u64), String> {
    let mut inventories = Vec::new();
    let mut bytes = 0_u64;
    let mut count = 0_usize;
    for (root, excluded_outputs, explicit_rlibs) in roots {
        let before = dependency_root_identity(root)?;
        let mut members = Vec::new();
        for entry in std::fs::read_dir(root).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            if !crate_locator_may_open(&entry.file_name()) {
                continue;
            }
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| "non-UTF-8 dependency candidate")?;
            // These exact files are this invocation's writes, never inputs.
            if excluded_outputs.contains(&name) {
                continue;
            }
            // An admitted regular --extern may reexport a proc macro. The
            // dynamic artifact is executable input even when it is absent
            // from argv, and hashing its bytes would not close its reads.
            if name.ends_with(".so") || name.ends_with(".dylib") {
                return Err(format!(
                    "dynamic dependency candidate {name} may provide an untracked transitive procedural macro"
                ));
            }
            count += 1;
            if count > MAX_DEPENDENCY_FILES {
                return Err("dependency candidate count exceeds class bound".into());
            }
            let meta = std::fs::symlink_metadata(entry.path()).map_err(|e| e.to_string())?;
            // Interface (`.rs`), static-library and unknown lib-prefixed
            // candidates remain refusals: the admitted class has no proof
            // that rustc cannot select these names.
            if !meta.is_file() || !(name.ends_with(".rlib") || name.ends_with(".rmeta")) {
                return Err(format!("unsupported dependency directory member {name}"));
            }
            members.push((name, FileSig::of(&meta)));
        }
        if dependency_root_identity(root)? != before {
            return Err("dependency directory changed while enumerating".into());
        }
        let members = metadata_shadowed_rlibs_removed(members, explicit_rlibs)?;
        for (_, sig) in &members {
            bytes = bytes
                .checked_add(sig.size)
                .ok_or("dependency byte count overflow")?;
            if bytes > MAX_DEPENDENCY_BYTES {
                return Err("dependency candidate bytes exceed class bound".into());
            }
        }
        inventories.push(members);
    }
    Ok((inventories, bytes))
}

/// The class only compiles libraries, so rustc needs nothing but crate
/// METADATA from dependencies (`only_needs_metadata` in the locator): once a
/// crate's `.rmeta` fills the candidate slot, `extract_one` returns before
/// opening any `.rlib` of that crate. Under Cargo pipelining a dependency's
/// `.rlib` is still being written while its dependents compile, so keying
/// it made identical builds disagree by timing. The locator skips an empty
/// `.rmeta`, so only a non-empty sibling shadows the `.rlib`. An `.rlib`
/// strictly OLDER than its `.rmeta` comes from a different compile than the
/// metadata and might still be selected by hash: refuse that mixed pair.
/// This search-path optimization does NOT apply to an archive named by an
/// exact `--extern`: rustc's exact-path lookup does not discover its sibling
/// rmeta. Those bytes remain inputs even if a sibling exists or is newer.
fn metadata_shadowed_rlibs_removed(
    mut members: Vec<(String, FileSig)>,
    explicit_rlibs: &[String],
) -> Result<Vec<(String, FileSig)>, String> {
    let metadata: BTreeMap<String, FileSig> = members
        .iter()
        .filter_map(|(name, sig)| Some((name.strip_suffix(".rmeta")?.to_owned(), *sig)))
        .collect();
    let mut kept = Vec::with_capacity(members.len());
    for (name, sig) in members.drain(..) {
        if !explicit_rlibs.contains(&name)
            && let Some(stem) = name.strip_suffix(".rlib")
            && let Some(rmeta) = metadata.get(stem)
            && rmeta.size > 0
        {
            if sig.mtime_ns < rmeta.mtime_ns {
                return Err(format!(
                    "dependency {name} is older than its metadata sibling"
                ));
            }
            continue;
        }
        kept.push((name, sig));
    }
    kept.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(kept)
}

fn capture_dependencies(
    facts: &LiveFacts,
    roots: DependencyRoots,
    members: DependencyMembers,
    output: DependencyOutput,
    mut cold_budget: Option<u64>,
) -> Result<DependencyFacts, FactsMiss> {
    let root_identities = dependency_root_identities(&roots).map_err(FactsMiss::Refused)?;
    let mut directories = Vec::new();
    for ((root, _, _), inventory) in roots.iter().zip(&members) {
        let mut artifacts = Vec::new();
        for (name, sig) in inventory {
            let path = root.join(name);
            artifacts.push(ExternFact {
                path: path
                    .to_str()
                    .ok_or_else(|| FactsMiss::Refused("non-UTF-8 dependency path".into()))?
                    .to_owned(),
                content_digest: facts.dependency_digest(&path, *sig, &mut cold_budget)?,
            });
        }
        directories.push(DependencyDirectoryFact {
            path: root
                .to_str()
                .ok_or_else(|| FactsMiss::Refused("non-UTF-8 dependency root".into()))?
                .to_owned(),
            artifacts,
        });
    }
    let captured = DependencyFacts {
        directories,
        roots,
        members,
        output,
        root_identities,
        artifact_bytes: facts.artifact_bytes.clone(),
    };
    captured.verify_unchanged().map_err(FactsMiss::Refused)?;
    Ok(captured)
}

/// Walk a package tree: every directory and regular file with its
/// identity, sorted by relative path. Symlinks and special files refuse:
/// the class keys a plain tree. Cargo Git checkouts exclude their root
/// `.git` entry before inspecting it: Git metadata is neither an admitted
/// source input nor a capability to read/upload repository credentials.
fn walk_package(
    root: &Path,
    source_kind: DependencySourceKind,
) -> Result<(Vec<(String, MemberSig)>, u64), String> {
    let root_identity = || {
        let meta = std::fs::symlink_metadata(root)
            .map_err(|error| format!("lstat package root {}: {error}", root.display()))?;
        if !meta.file_type().is_dir() {
            return Err("package root is not a real directory".to_owned());
        }
        Ok(FileSig::of(&meta))
    };
    // Warm memo lookups and post-execution verification do not repeat the
    // sealed capture's root checks. They must independently reject a root
    // symlink, even if it resolves to the same captured member inodes.
    let root_before = root_identity()?;
    let mut members = Vec::new();
    let mut total = 0_u64;
    let mut pending = vec![(root.to_path_buf(), String::new())];
    while let Some((directory, prefix)) = pending.pop() {
        let entries = std::fs::read_dir(&directory)
            .map_err(|error| format!("read_dir {}: {error}", directory.display()))?;
        for entry in entries {
            let entry = entry.map_err(|error| format!("read_dir entry: {error}"))?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| "non-UTF-8 package path".to_owned())?;
            if source_kind == DependencySourceKind::GitCheckout
                && prefix.is_empty()
                && name == ".git"
            {
                continue;
            }
            let relative = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let meta = std::fs::symlink_metadata(entry.path())
                .map_err(|error| format!("lstat {relative}: {error}"))?;
            if meta.file_type().is_dir() {
                members.push((relative.clone(), MemberSig::Directory));
                pending.push((entry.path(), relative));
            } else if meta.file_type().is_file() {
                total = total.saturating_add(meta.len());
                members.push((relative, MemberSig::File(FileSig::of(&meta))));
            } else {
                return Err(format!("non-regular package member {relative}"));
            }
            if members.len() > MAX_PACKAGE_FILES || total > MAX_PACKAGE_BYTES {
                return Err("package exceeds the capture bounds".into());
            }
        }
    }
    if root_identity()? != root_before {
        return Err("package root changed while its members were observed".into());
    }
    members.sort_by(|a, b| a.0.cmp(&b.0));
    Ok((members, total))
}

fn observe_generated(
    root: &Path,
    record_root: &Path,
) -> Result<(GeneratedObservation, u64), String> {
    // A lexical root reached through an ancestor symlink may overlap the
    // compiler's writable tree despite the planner's disjoint-path check.
    for ancestor in root.ancestors() {
        if !std::fs::symlink_metadata(ancestor)
            .map_err(|error| format!("generated input ancestor: {error}"))?
            .is_dir()
        {
            return Err("generated input ancestor is not a real directory".into());
        }
    }
    let before = FileSig::of(
        &std::fs::symlink_metadata(root).map_err(|error| format!("generated root: {error}"))?,
    );
    let (members, bytes) = walk_package(root, DependencySourceKind::RegistryPackage)?;
    let mut directories = vec![(root.to_path_buf(), before)];
    for (relative, member) in &members {
        if member_disposition(relative, false) != MemberDisposition::Include {
            return Err(format!(
                "generated member {relative} is outside the capture policy"
            ));
        }
        if matches!(member, MemberSig::Directory) {
            let path = root.join(relative);
            let metadata = std::fs::symlink_metadata(&path)
                .map_err(|error| format!("generated directory: {error}"))?;
            if !metadata.is_dir() {
                return Err("generated member ceased to be a directory".into());
            }
            directories.push((path, FileSig::of(&metadata)));
        }
    }
    let after = FileSig::of(
        &std::fs::symlink_metadata(root).map_err(|error| format!("generated root: {error}"))?,
    );
    if after != before {
        return Err("generated root changed during observation".into());
    }
    // Cargo's completed run record for this OUT_DIR. The build-dir layout
    // keeps it in a `run/` sibling of OUT_DIR (`root-output`, `stdout`);
    // the classic `build/<pkg>-<hash>/` layout that stable Cargo uses keeps
    // the same two records beside `out/` (`root-output`, `output`). Any
    // other layout remains unserved; root-output binds the record to our
    // unit either way, and both directories' identities are revalidated.
    let unit = root.parent().ok_or("generated root has no parent")?;
    let (run, script_record) = match std::fs::symlink_metadata(unit.join("run")) {
        Ok(meta) if meta.is_dir() => (unit.join("run"), "stdout"),
        Ok(_) => return Err("build-script run directory is not real".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            (unit.to_path_buf(), "output")
        }
        Err(error) => return Err(format!("build-script run directory: {error}")),
    };
    let run_meta = std::fs::symlink_metadata(&run)
        .map_err(|error| format!("build-script run directory: {error}"))?;
    if !run_meta.is_dir() {
        return Err("build-script run directory is not real".into());
    }
    directories.push((run.clone(), FileSig::of(&run_meta)));
    let root_output = run.join("root-output");
    let (root_sig, root_bytes) = read_stable(&root_output, 64 * 1024)
        .map_err(|error| format!("build-script root-output: {error}"))?;
    if root_bytes
        != record_root
            .to_str()
            .ok_or("non-UTF-8 generated record root")?
            .as_bytes()
    {
        return Err("Cargo build-script record names a different OUT_DIR".into());
    }
    let script_output = run.join(script_record);
    let script_sig =
        lstat_regular(&script_output).map_err(|error| format!("build-script stdout: {error}"))?;
    if script_sig.size > 1024 * 1024 {
        return Err("build-script output record exceeds limit".into());
    }
    Ok((
        GeneratedObservation {
            root: root.to_path_buf(),
            record_root: record_root.to_path_buf(),
            members,
            directories,
            script_output: (script_output, script_sig),
            root_output: (root_output, root_sig),
        },
        bytes
            .saturating_add(script_sig.size)
            .saturating_add(root_sig.size),
    ))
}

fn captured_files(
    snapshot: &SealedSourceSnapshot,
    logical_root: &str,
    observed: &[(String, MemberSig)],
) -> Result<Vec<(String, TypedDigest, bool)>, String> {
    let manifest = snapshot
        .manifest(logical_root)
        .ok_or("capture lost its root")?;
    if manifest.members.len() != observed.len()
        || manifest.members.iter().zip(observed).any(
            |((captured_path, captured), (observed_path, observed))| {
                captured_path != observed_path
                    || !matches!(
                        (captured, observed),
                        (MemberKind::Directory, MemberSig::Directory)
                            | (MemberKind::Regular { .. }, MemberSig::File(_))
                    )
            },
        )
    {
        return Err("capture does not cover the complete input tree".into());
    }
    let mut files = Vec::new();
    for (relative, member) in &manifest.members {
        if let MemberKind::Regular { mode, .. } = member {
            let bytes = snapshot
                .file_bytes(logical_root, relative)
                .ok_or("sealed bytes missing for a captured member")?;
            let object = rabs_cas::digest_set::digest_set(bytes, DigestRequest::default(), None)
                .map_err(|error| format!("digest: {error:?}"))?
                .atp_content_id;
            files.push((relative.clone(), object, mode & 0o111 != 0));
        }
    }
    Ok(files)
}

/// The environment names every sealed regular file of `roots` spells in an
/// `env!`/`option_env!` literal. Any file may be `include!`d, so none is
/// skipped by extension; a spurious name only keys more.
fn sealed_env_reads(snapshot: &SealedSourceSnapshot, roots: &[&str]) -> Vec<String> {
    let mut names = std::collections::BTreeSet::new();
    for root in roots {
        let Some(manifest) = snapshot.manifest(root) else {
            continue;
        };
        for (relative, member) in &manifest.members {
            if matches!(member, MemberKind::Regular { .. })
                && let Some(bytes) = snapshot.file_bytes(root, relative)
            {
                names.extend(rabs_key::live_dependency::source_env_reads(bytes));
            }
        }
    }
    names.into_iter().collect()
}

fn capture_package(
    root: &Path,
    source_kind: DependencySourceKind,
    generated_root: Option<&Path>,
    generated_record_root: Option<&Path>,
    native_roots: &[(PathBuf, PathBuf)],
) -> Result<PackageFacts, String> {
    if native_roots.len() > rabs_key::live_dependency::remote::MAX_CANONICAL_NATIVE_ROOTS {
        return Err("too many propagated native input trees".into());
    }
    let (before, bytes) = walk_package(root, source_kind)?;
    let (generated, generated_bytes) = match (generated_root, generated_record_root) {
        (Some(root), Some(record_root)) => {
            let (observation, size) = observe_generated(root, record_root)?;
            (Some(observation), size)
        }
        (None, None) => (None, 0),
        _ => return Err("generated tree lacks its Cargo record binding".into()),
    };
    let mut bytes = bytes.saturating_add(generated_bytes);
    let mut native_observations = Vec::with_capacity(native_roots.len());
    for (root, record_root) in native_roots {
        let (observed, size) = observe_generated(root, record_root)?;
        bytes = bytes.saturating_add(size);
        native_observations.push(observed);
    }
    if bytes > MAX_PACKAGE_BYTES
        || before.len()
            + generated.as_ref().map_or(0, |tree| tree.members.len())
            + native_observations
                .iter()
                .map(|tree| tree.members.len())
                .sum::<usize>()
            > MAX_PACKAGE_FILES
    {
        return Err("combined source and generated inputs exceed capture bounds".into());
    }
    // The key's "complete package tree" claim requires the capture policy
    // to have excluded nothing a compiler could read.
    for (relative, _) in &before {
        if member_disposition(relative, false) != MemberDisposition::Include {
            return Err(format!(
                "package member {relative} is outside the capture policy"
            ));
        }
    }
    let mut roots = vec![(PACKAGE_ROOT.to_owned(), root.to_path_buf())];
    if let Some(root) = generated_root {
        roots.push((GENERATED_ROOT.to_owned(), root.to_path_buf()));
    }
    for (index, (root, _)) in native_roots.iter().enumerate() {
        roots.push((native_snapshot_root(index), root.clone()));
    }
    let snapshot = capture_sealed_source(&roots, false, 3, MAX_PACKAGE_BYTES)
        .map_err(|error| format!("capture: {error:?}"))?;
    let (after, _) = walk_package(root, source_kind)?;
    if after != before {
        return Err("package changed during capture".into());
    }
    let (generated_files, build_script_output) = match &generated {
        Some(tree) => {
            let (sig, output) = read_stable(&tree.script_output.0, 1024 * 1024)
                .map_err(|error| format!("build-script stdout capture: {error}"))?;
            if sig != tree.script_output.1 {
                return Err("build-script output record changed during capture".into());
            }
            if observe_generated(&tree.root, &tree.record_root)?.0 != *tree {
                return Err("generated inputs changed during capture".into());
            }
            (
                captured_files(&snapshot, GENERATED_ROOT, &tree.members)?,
                Some(output),
            )
        }
        None => (Vec::new(), None),
    };
    let mut native = Vec::with_capacity(native_observations.len());
    for (index, tree) in native_observations.iter().enumerate() {
        let (sig, output) = read_stable(&tree.script_output.0, 1024 * 1024)
            .map_err(|error| format!("native build-script stdout capture: {error}"))?;
        if sig != tree.script_output.1
            || observe_generated(&tree.root, &tree.record_root)?.0 != *tree
        {
            return Err("native inputs changed during capture".into());
        }
        native.push(NativePackageFacts {
            files: captured_files(&snapshot, &native_snapshot_root(index), &tree.members)?,
            build_script_output: output,
        });
    }
    // Revalidate the complete set together after all record reads. No tree may
    // borrow an earlier observation while another root is being sealed.
    for tree in generated.iter().chain(&native_observations) {
        if observe_generated(&tree.root, &tree.record_root)?.0 != *tree {
            return Err("generated input set changed during capture".into());
        }
    }
    let files = captured_files(&snapshot, PACKAGE_ROOT, &before)?;
    let source_env_reads = sealed_env_reads(&snapshot, &[PACKAGE_ROOT, GENERATED_ROOT]);
    Ok(PackageFacts {
        snapshot: Arc::new(snapshot),
        files,
        generated_files,
        build_script_output,
        native,
        source_env_reads,
        source_kind,
        members: before,
        generated,
        native_observations,
        bytes,
    })
}

fn probe_toolchain(compiler: &Path, env: &[(String, String)]) -> Result<ProbedToolchain, String> {
    let bin = compiler.parent().ok_or("compiler has no parent")?;
    if compiler.file_name().and_then(|n| n.to_str()) != Some("rustc")
        || bin.file_name().and_then(|n| n.to_str()) != Some("bin")
    {
        return Err("compiler is not <sysroot>/bin/rustc".into());
    }
    let sysroot = bin.parent().ok_or("compiler has no sysroot")?;
    // Probe output, binary bytes and library facts must belong to this one
    // observed generation, not successive stages of a toolchain update.
    let (inputs, runtime_aliases) = observe_toolchain_inputs(compiler, sysroot)?;
    // The shared warm pool must not be held forever by a hung version/sysroot
    // child, an inherited pipe, or unbounded diagnostic output. The existing
    // process supervisor owns cleanup before a failed observation is returned.
    let (verbose_version, printed) = toolchain_probe::identity(compiler, env)?;
    let verbose_version = verbose_version.trim_end().to_owned();
    if Path::new(printed.trim_end()) != sysroot {
        return Err(
            "compiler resolves a different sysroot (a proxy, not a toolchain binary)".into(),
        );
    }

    // One bounded batch owns every read. Its size-aware scheduling and
    // hardlink coalescing never change canonical compiler/library ordering.
    let digests = toolchain_hashing::hash(&inputs)?;

    // Every file below lib/rustlib/<target>/lib: std and friends, which a
    // compile links metadata and inlinable code from.
    let mut tree = Vec::new();
    for ((path, _), digest) in inputs.sysroot_files.iter().zip(digests.sysroot) {
        let relative = path
            .strip_prefix(sysroot)
            .map_err(|_| "sysroot member escaped")?
            .to_str()
            .ok_or("non-UTF-8 sysroot member")?
            .to_owned();
        tree.push((relative, digest));
    }
    tree.sort_by(|a, b| a.0.cmp(&b.0));
    let mut enc = CanonicalEncoder::new();
    enc.u64(tree.len() as u64);
    for (relative, digest) in &tree {
        enc.str(relative).str(digest.domain).bytes(&digest.bytes);
    }
    let mut runtime_libraries = digests.runtime;
    runtime_aliases.bind_layout(&mut runtime_libraries);
    let probed = ProbedToolchain {
        facts: ToolchainFacts {
            compiler_binary_digest: digests.compiler,
            verbose_version,
            sysroot_root_digest: compute(DOMAIN_SYSROOT_TREE, &enc.finish()),
            runtime_libraries,
        },
        inputs,
        runtime_aliases,
    };
    if !probed.still_current() {
        return Err("toolchain inputs changed while it was probed".into());
    }
    Ok(probed)
}

/// A hardlinked Cargo artifact can appear in several inventories. Keep one
/// digest per exact generation, with its original path for the same-path
/// fast path. Evict one old generation at capacity, even during long builds.
#[derive(Debug, Default)]
struct FileDigests {
    entries: HashMap<FileSig, (PathBuf, TypedDigest)>,
    order: VecDeque<FileSig>,
    reading: HashMap<FileSig, Arc<()>>,
}

impl FileDigests {
    fn cached(&self, path: &Path, sig: FileSig) -> Option<(bool, TypedDigest)> {
        self.entries
            .get(&sig)
            .map(|(original, digest)| (original.as_path() != path, digest.clone()))
    }

    fn insert(&mut self, path: &Path, sig: FileSig, digest: TypedDigest, capacity: usize) {
        if self.entries.contains_key(&sig) {
            return;
        }
        if self.entries.len() >= capacity
            && let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
        }
        self.entries.insert(sig, (path.to_path_buf(), digest));
        self.order.push_back(sig);
    }
}

/// Own one exact dependency file read, independently of its inventory/output
/// mapping. Background followers return Pending rather than blocking a warm
/// thread; foreground followers retain their bounded synchronous read. The
/// completed digest enters the existing memo before this owner retires;
/// failure and unwinding release only this reservation's token.
struct DependencyRead<'a> {
    files: &'a Mutex<FileDigests>,
    signature: FileSig,
    token: Arc<()>,
}

impl Drop for DependencyRead<'_> {
    fn drop(&mut self) {
        if let Ok(mut files) = self.files.lock()
            && files
                .reading
                .get(&self.signature)
                .is_some_and(|token| Arc::ptr_eq(token, &self.token))
        {
            files.reading.remove(&self.signature);
        }
    }
}

/// The memoized observation state shared by every edge connection.
#[derive(Debug, Default)]
pub struct LiveFacts {
    files: Mutex<FileDigests>,
    toolchains: Mutex<HashMap<PathBuf, Slot<ProbedToolchain>>>,
    packages: Mutex<package_capture::PackageMemos>,
    dependencies: Mutex<DependencyMemos>,
    artifact_bytes: dependency_artifacts::ArtifactCache,
    warming: Mutex<usize>,
}

// Both generated spellings identify an observation. Equal physical bytes
// cannot lend a memo to another expected Cargo `root-output` record.
type PackageKey = (
    PathBuf,
    DependencySourceKind,
    Option<PathBuf>,
    Option<PathBuf>,
);

/// Host-local memo identity, NOT an action key or serving authority. A
/// reservation/backoff for one observed inventory must not mask a newer
/// generation of the same directories. Keeping generations in separate
/// entries also keeps old in-flight work inside MAX_DEPENDENCY_MEMOS.
#[derive(Debug, PartialEq, Eq, Hash)]
struct DependencyObservation {
    roots: DependencyRoots,
    output: DependencyOutput,
    members: DependencyMembers,
    root_identities: Vec<(u64, u64)>,
}

#[derive(Debug)]
enum DependencySlot {
    Warming(Arc<()>),
    Ready {
        captured: Arc<DependencyFacts>,
        last_used: Instant,
    },
    Failed {
        reason: String,
        at: Instant,
    },
}

impl DependencySlot {
    /// Retention recency is advisory: the caller has already reobserved every
    /// dependency candidate and root before looking up this exact generation.
    fn reuse(&mut self, now: Instant) -> Option<Result<Arc<DependencyFacts>, FactsMiss>> {
        match self {
            Self::Ready {
                captured,
                last_used,
            } => {
                *last_used = (*last_used).max(now);
                Some(Ok(Arc::clone(captured)))
            }
            Self::Warming(_) => Some(Err(FactsMiss::Pending)),
            Self::Failed { reason, at } if now.saturating_duration_since(*at) < PROBE_RETRY => {
                Some(Err(FactsMiss::Refused(reason.clone())))
            }
            Self::Failed { .. } => None,
        }
    }

    fn eviction_rank(&self, now: Instant) -> Option<(u8, Instant)> {
        match self {
            Self::Failed { at, .. } if now.saturating_duration_since(*at) >= PROBE_RETRY => {
                Some((0, *at))
            }
            Self::Ready { last_used, .. } => Some((1, *last_used)),
            Self::Failed { at, .. } => Some((2, *at)),
            Self::Warming(_) => None,
        }
    }
}

type DependencyMemos = HashMap<Arc<DependencyObservation>, DependencySlot>;

/// At capacity, make room for one observation rather than discarding every
/// ready inventory. An expired failure for this key already owns its slot.
/// Active captures are never evicted, including superseded generations.
fn make_dependency_entry_room(
    memos: &mut DependencyMemos,
    incoming: &Arc<DependencyObservation>,
    now: Instant,
) -> bool {
    if memos.contains_key(incoming) {
        return true;
    }
    while memos.len() >= MAX_DEPENDENCY_MEMOS {
        let victim = memos
            .iter()
            .filter_map(|(observation, slot)| {
                slot.eviction_rank(now)
                    .map(|rank| (rank, Arc::clone(observation)))
            })
            .min_by_key(|(rank, _)| *rank);
        let Some((_, victim)) = victim else {
            return false;
        };
        memos.remove(&victim);
    }
    true
}

/// One capture owns only its exact observation and reservation token.
/// Abandonment must not erase another capture or leave a permanent Warming
/// entry. The token also fences identical observations after eviction/retry.
struct DependencyReservation {
    facts: Arc<LiveFacts>,
    observation: Arc<DependencyObservation>,
    token: Arc<()>,
}

impl DependencyReservation {
    fn insert(
        facts: &Arc<LiveFacts>,
        memos: &mut DependencyMemos,
        observation: Arc<DependencyObservation>,
    ) -> Self {
        let token = Arc::new(());
        memos.insert(
            Arc::clone(&observation),
            DependencySlot::Warming(Arc::clone(&token)),
        );
        Self {
            facts: Arc::clone(facts),
            observation,
            token,
        }
    }

    fn finish(
        self,
        captured: Result<DependencyFacts, FactsMiss>,
        retain_failure: bool,
    ) -> Result<Arc<DependencyFacts>, FactsMiss> {
        let captured = captured.and_then(|captured| {
            if captured.roots != self.observation.roots
                || captured.output != self.observation.output
                || captured.members != self.observation.members
                || captured.root_identities != self.observation.root_identities
            {
                return Err(FactsMiss::Refused(
                    "dependency capture does not match its admitted observation".into(),
                ));
            }
            Ok(Arc::new(captured))
        });
        {
            let mut memos = self
                .facts
                .dependencies
                .lock()
                .map_err(|_| FactsMiss::Refused("dependency memo poisoned".into()))?;
            if !matches!(
                memos.get(&self.observation),
                Some(DependencySlot::Warming(token)) if Arc::ptr_eq(token, &self.token)
            ) {
                return Err(FactsMiss::Pending);
            }
            match &captured {
                Ok(captured) => {
                    memos.insert(
                        Arc::clone(&self.observation),
                        DependencySlot::Ready {
                            captured: Arc::clone(captured),
                            last_used: Instant::now(),
                        },
                    );
                }
                Err(FactsMiss::Refused(reason)) if retain_failure => {
                    memos.insert(
                        Arc::clone(&self.observation),
                        DependencySlot::Failed {
                            reason: reason.clone(),
                            at: Instant::now(),
                        },
                    );
                }
                Err(_) => {}
            }
        }
        captured
    }
}

impl Drop for DependencyReservation {
    fn drop(&mut self) {
        if let Ok(mut memos) = self.facts.dependencies.lock()
            && matches!(
                memos.get(&self.observation),
                Some(DependencySlot::Warming(token)) if Arc::ptr_eq(token, &self.token)
            )
        {
            memos.remove(&self.observation);
        }
    }
}

/// Own the shared warm-pool slot through thread-start failure and unwinding,
/// not only the happy-path tail of the work closure.
struct WarmPermit {
    facts: Arc<LiveFacts>,
}

impl WarmPermit {
    /// The work closure owns its capture reservations. Calling it inside the
    /// permit's thread frame retires that work before releasing shared warm
    /// capacity, including when a capture unwinds.
    fn start(self, work: impl FnOnce(&LiveFacts) + Send + 'static) -> bool {
        std::thread::Builder::new()
            .name("rabs-facts-warm".to_owned())
            .spawn(move || {
                let active_permit = self;
                work(&active_permit.facts);
            })
            .is_ok()
    }
}

impl Drop for WarmPermit {
    fn drop(&mut self) {
        if let Ok(mut warming) = self.facts.warming.lock() {
            *warming = warming.saturating_sub(1);
        }
    }
}

impl LiveFacts {
    /// Empty state.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Capture exact dependency directory contents with bounded cold hashing.
    /// Only bytes missing from the identity-validated file memo consume the
    /// request budget. A large inventory of known outputs needs no background
    /// slot merely because this invocation has a different output mapping.
    pub fn dependencies(
        self: &Arc<Self>,
        plan: &DependencyActionPlan,
    ) -> Result<Arc<DependencyFacts>, FactsMiss> {
        let roots = dependency_roots(plan);
        let (members, _) = walk_dependencies(&roots).map_err(FactsMiss::Refused)?;
        let output = (PathBuf::from(&plan.out_dir), plan.output_names());
        reject_dependency_output_aliases(&roots, &members, &output).map_err(FactsMiss::Refused)?;
        let root_identities = dependency_root_identities(&roots).map_err(FactsMiss::Refused)?;
        let observation = Arc::new(DependencyObservation {
            roots,
            output,
            members,
            root_identities,
        });
        let (reservation, warm) = {
            let mut memos = self
                .dependencies
                .lock()
                .map_err(|_| FactsMiss::Refused("dependency memo poisoned".into()))?;
            let now = Instant::now();
            if let Some(result) = memos.get_mut(&observation).and_then(|slot| slot.reuse(now)) {
                return result;
            }
            // A request known to need background hashing must own its warm
            // capacity BEFORE any useful inventory is evicted. The budget
            // estimate only reads the digest memo, with no filesystem I/O.
            // Actual foreground reads independently enforce the same budget.
            let warm =
                if self.dependency_budget_fits(&observation.members, SYNCHRONOUS_PACKAGE_BYTES) {
                    None
                } else {
                    let Some(permit) = self.reserve_warm() else {
                        return Err(FactsMiss::Pending);
                    };
                    Some(permit)
                };
            if !make_dependency_entry_room(&mut memos, &observation, now) {
                return Err(FactsMiss::Pending);
            }
            (
                DependencyReservation::insert(self, &mut memos, Arc::clone(&observation)),
                warm,
            )
        };

        let warm = match warm {
            Some(permit) => permit,
            None => {
                let captured = capture_dependencies(
                    self,
                    observation.roots.clone(),
                    observation.members.clone(),
                    observation.output.clone(),
                    Some(SYNCHRONOUS_PACKAGE_BYTES),
                );
                if !matches!(captured, Err(FactsMiss::Pending)) {
                    return reservation.finish(captured, false);
                }
                // A digest evicted after the estimate can exhaust the bounded
                // foreground read. Continue only with real shared capacity;
                // otherwise dropping this owner releases its exact inventory.
                let Some(permit) = self.reserve_warm() else {
                    return Err(FactsMiss::Pending);
                };
                permit
            }
        };
        // Keep the already reserved permit across thread creation. The work
        // closure retires its inventory owner before the permit is released.
        warm.start(move |facts| {
            let captured = capture_dependencies(
                facts,
                observation.roots.clone(),
                observation.members.clone(),
                observation.output.clone(),
                None,
            );
            let _ = reservation.finish(captured, true);
        });
        Err(FactsMiss::Pending)
    }

    /// Reserve the existing shared warm pool without starting a thread. This
    /// lets cold observation admission precede advisory cache eviction.
    fn reserve_warm(self: &Arc<Self>) -> Option<WarmPermit> {
        let mut warming = self.warming.lock().ok()?;
        if *warming >= MAX_WARMING {
            return None;
        }
        *warming += 1;
        Some(WarmPermit {
            facts: Arc::clone(self),
        })
    }

    /// Scheduling estimate only. The foreground capture independently charges
    /// each actual cache miss, without holding this mutex over filesystem I/O.
    fn dependency_budget_fits(&self, members: &DependencyMembers, mut budget: u64) -> bool {
        let files = self.files.lock().ok();
        let mut cold = HashSet::new();
        for (_, sig) in members.iter().flatten() {
            if files
                .as_ref()
                .is_some_and(|files| files.entries.contains_key(sig))
                || !cold.insert(*sig)
            {
                continue;
            }
            let Some(remaining) = budget.checked_sub(sig.size) else {
                return false;
            };
            budget = remaining;
        }
        true
    }

    /// Callers have already checked the requested path's signature. A new
    /// spelling must also open successfully in its own right before sharing
    /// another path's digest. Never hold the memo lock during that open.
    fn cached_digest(&self, path: &Path, sig: FileSig) -> std::io::Result<Option<TypedDigest>> {
        let hit = self
            .files
            .lock()
            .ok()
            .and_then(|files| files.cached(path, sig));
        let Some((alias, digest)) = hit else {
            return Ok(None);
        };
        if alias {
            drop(stable_file::open(path, sig)?);
        }
        Ok(Some(digest))
    }

    /// Charge only a real memo miss, using the inventory's admitted size.
    /// Eviction after the estimate must never permit an unbounded cold read.
    fn dependency_digest(
        &self,
        path: &Path,
        expected: FileSig,
        cold_budget: &mut Option<u64>,
    ) -> Result<TypedDigest, FactsMiss> {
        self.dependency_digest_with(path, expected, cold_budget, digest_stable_at)
    }

    fn dependency_digest_with(
        &self,
        path: &Path,
        expected: FileSig,
        cold_budget: &mut Option<u64>,
        read: impl FnOnce(&Path, FileSig) -> std::io::Result<(FileSig, TypedDigest)>,
    ) -> Result<TypedDigest, FactsMiss> {
        let now = lstat_regular(path).map_err(|error| FactsMiss::Refused(error.to_string()))?;
        if now != expected {
            return Err(FactsMiss::Refused(
                "dependency changed after enumeration".into(),
            ));
        }
        // Lookup and read reservation are atomic, but no filesystem operation
        // runs under this mutex. In particular an alias must still open using
        // its OWN name before borrowing the completed generation's digest.
        let (cached, _reservation) = match self.files.lock() {
            Ok(mut files) => match files.cached(path, expected) {
                Some(cached) => (Some(cached), None),
                None if files.reading.contains_key(&expected) => {
                    if cold_budget.is_none() {
                        return Err(FactsMiss::Pending);
                    }
                    // A small foreground capture can still complete within
                    // its byte budget. Turning contention into Pending here
                    // would forfeit this request's cache lookup/offload. Keep
                    // the existing owner while allowing that bounded read.
                    (None, None)
                }
                None if files.reading.len() < MAX_DEPENDENCY_READS => {
                    let token = Arc::new(());
                    files.reading.insert(expected, Arc::clone(&token));
                    (
                        None,
                        Some(DependencyRead {
                            files: &self.files,
                            signature: expected,
                            token,
                        }),
                    )
                }
                // Saturated/poisoned advisory state falls back to an ordinary
                // budgeted verified read. Existing owners are never evicted.
                None => (None, None),
            },
            Err(_) => (None, None),
        };
        if let Some((alias, digest)) = cached {
            if alias {
                drop(
                    stable_file::open(path, expected)
                        .map_err(|error| FactsMiss::Refused(error.to_string()))?,
                );
            }
            return Ok(digest);
        }
        if let Some(remaining) = cold_budget {
            *remaining = remaining
                .checked_sub(expected.size)
                .ok_or(FactsMiss::Pending)?;
        }
        let (sig, digest) =
            read(path, expected).map_err(|error| FactsMiss::Refused(error.to_string()))?;
        self.remember(path, sig, digest.clone());
        Ok(digest)
    }

    /// The content digest of a regular file, memoized by identity.
    ///
    /// # Errors
    /// I/O failures and identity movement while hashing.
    pub fn file_digest(&self, path: &Path) -> std::io::Result<TypedDigest> {
        let now = lstat_regular(path)?;
        if let Some(digest) = self.cached_digest(path, now)? {
            return Ok(digest);
        }
        let (sig, digest) = digest_stable_at(path, now)?;
        self.remember(path, sig, digest.clone());
        Ok(digest)
    }

    /// Record a digest the caller established by reading or writing the
    /// exact bytes (ingested outputs, materialized hits).
    pub fn remember(&self, path: &Path, sig: FileSig, digest: TypedDigest) {
        if let Ok(mut files) = self.files.lock() {
            files.insert(path, sig, digest, MAX_MEMOIZED_FILES);
        }
    }

    /// Facts for an absolute `<sysroot>/bin/rustc`. A first request warms
    /// in the background and answers [`FactsMiss::Pending`].
    ///
    /// # Errors
    /// [`FactsMiss`].
    pub fn toolchain(
        self: &Arc<Self>,
        compiler: &Path,
        env: &[(String, String)],
    ) -> Result<ToolchainFacts, FactsMiss> {
        toolchain_observation::observe(self, compiler, env)
    }

    /// Retain the ready observation that produced `expected` for this request.
    /// The memo lock protects only acquisition; later validation uses the
    /// retained observation and does not block unrelated requests on this lock.
    ///
    /// # Errors
    /// No matching ready observation remains, or its filesystem inputs changed.
    pub fn toolchain_guard(
        &self,
        compiler: &Path,
        expected: &ToolchainFacts,
    ) -> Result<ToolchainGuard, FactsMiss> {
        let observed = {
            let toolchains = self
                .toolchains
                .lock()
                .map_err(|_| FactsMiss::Refused("toolchain memo poisoned".into()))?;
            match toolchains.get(compiler) {
                Some(Slot::Ready(probed)) if &probed.facts == expected => Arc::clone(probed),
                _ => return Err(FactsMiss::Pending),
            }
        };
        let guard = ToolchainGuard { observed };
        guard
            .verify_unchanged(compiler)
            .map_err(FactsMiss::Refused)?;
        Ok(guard)
    }

    /// The sealed source tree of a registry package or complete Cargo Git
    /// checkout. Git metadata is excluded only for a Git checkout; all
    /// other source-policy exclusions refuse the capture. Small trees are
    /// captured on the request path; larger ones warm in the background.
    ///
    /// # Errors
    /// [`FactsMiss`].
    pub fn package(
        self: &Arc<Self>,
        root: &Path,
        source_kind: DependencySourceKind,
        generated_root: Option<&Path>,
    ) -> Result<Arc<PackageFacts>, FactsMiss> {
        package_capture::observe(self, root, source_kind, generated_root)
    }

    /// Observe canonical generated inputs through an opaque driver binding.
    /// The physical plan is for I/O only; its environment and the captured
    /// Cargo stdout/root-output records keep their exact logical bytes.
    pub(crate) fn package_canonical(
        self: &Arc<Self>,
        physical: &DependencyActionPlan,
        generated: Option<&CanonicalGeneratedRoot>,
        native: &[CanonicalGeneratedRoot],
    ) -> Result<Arc<PackageFacts>, FactsMiss> {
        let mut recorded = physical
            .execution_env
            .iter()
            .filter(|(name, _)| name == "OUT_DIR")
            .map(|(_, value)| value.as_str());
        if !physical.canonical_cargo
            || physical.generated_root.as_deref().map(Path::new)
                != generated.map(CanonicalGeneratedRoot::physical)
            || recorded.next() != generated.and_then(|root| root.logical().to_str())
            || recorded.next().is_some()
            || physical.native_roots.len() != native.len()
            || physical
                .native_roots
                .iter()
                .zip(native)
                .any(|(root, binding)| Path::new(root) != binding.physical())
        {
            return Err(FactsMiss::Refused(
                "canonical package capture lacks its generated-root binding".into(),
            ));
        }
        package_capture::observe_canonical(
            self,
            Path::new(&physical.source_root),
            physical.source_kind,
            generated,
            native,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dependency_observation(plan: &DependencyActionPlan) -> Arc<DependencyObservation> {
        let roots = dependency_roots(plan);
        let (members, _) = walk_dependencies(&roots).unwrap();
        let output = (PathBuf::from(&plan.out_dir), plan.output_names());
        reject_dependency_output_aliases(&roots, &members, &output).unwrap();
        let root_identities = dependency_root_identities(&roots).unwrap();
        Arc::new(DependencyObservation {
            roots,
            output,
            members,
            root_identities,
        })
    }

    fn dependency_reservation(
        facts: &Arc<LiveFacts>,
        observation: &Arc<DependencyObservation>,
    ) -> DependencyReservation {
        let mut memos = facts.dependencies.lock().unwrap();
        assert!(!memos.contains_key(observation));
        DependencyReservation::insert(facts, &mut memos, Arc::clone(observation))
    }

    // These exercise observation/admission, not rustc metadata validity or
    // serving qualification. The files are regular dependency candidates.
    fn dependency_budget_fixture(
        sizes: &[u64],
    ) -> (tempfile::TempDir, DependencyActionPlan, Vec<PathBuf>) {
        let (dir, mut plan) = generated_fixture();
        plan.dependency_dirs = vec![plan.out_dir.clone()];
        let paths = sizes
            .iter()
            .enumerate()
            .map(|(index, size)| {
                let path = Path::new(&plan.out_dir).join(format!("libbudget{index}.rmeta"));
                std::fs::File::create(&path)
                    .unwrap()
                    .set_len(*size)
                    .unwrap();
                path
            })
            .collect();
        (dir, plan, paths)
    }

    fn fill_dependency_memos(
        facts: &Arc<LiveFacts>,
        root: &Path,
        plan: &DependencyActionPlan,
        count: usize,
    ) -> Vec<(DependencyActionPlan, Arc<DependencyFacts>)> {
        (0..count)
            .map(|index| {
                let mut mapping = plan.clone();
                mapping.out_dir = root
                    .join(format!("output-{index}"))
                    .to_str()
                    .unwrap()
                    .to_owned();
                let captured = facts.dependencies(&mapping).unwrap();
                (mapping, captured)
            })
            .collect()
    }

    #[test]
    fn dependency_memo_pressure_keeps_recent_hits_and_active_captures() {
        let (dir, plan, _paths) = dependency_budget_fixture(&[17]);
        let facts = LiveFacts::new();
        let active_observation = dependency_observation(&plan);
        let active = dependency_reservation(&facts, &active_observation);
        let ready = fill_dependency_memos(&facts, dir.path(), &plan, MAX_DEPENDENCY_MEMOS - 1);
        let before = Instant::now() - Duration::from_secs(2);
        {
            let mut memos = facts.dependencies.lock().unwrap();
            for (index, (mapping, _)) in ready.iter().enumerate() {
                let DependencySlot::Ready { last_used, .. } =
                    memos.get_mut(&dependency_observation(mapping)).unwrap()
                else {
                    panic!("completed dependency capture must remain ready");
                };
                *last_used = before + Duration::from_millis(index as u64);
            }
        }
        // The formerly oldest inventory was just used. The next eviction must
        // choose output-1, not flush it and every unrelated completed capture.
        assert!(Arc::ptr_eq(
            &ready[0].1,
            &facts.dependencies(&ready[0].0).unwrap()
        ));
        let mut incoming = plan.clone();
        incoming.out_dir = dir
            .path()
            .join("incoming-output")
            .to_str()
            .unwrap()
            .to_owned();
        let incoming = facts.dependencies(&incoming).unwrap();
        incoming.verify_unchanged().unwrap();
        {
            let memos = facts.dependencies.lock().unwrap();
            assert_eq!(memos.len(), MAX_DEPENDENCY_MEMOS);
            assert!(!memos.contains_key(&dependency_observation(&ready[1].0)));
            assert!(matches!(memos.get(&active_observation),
                Some(DependencySlot::Warming(token)) if Arc::ptr_eq(token, &active.token)));
        }
        for (index, (mapping, captured)) in ready.iter().enumerate() {
            if index != 1 {
                assert!(Arc::ptr_eq(captured, &facts.dependencies(mapping).unwrap()));
                captured.verify_unchanged().unwrap();
            }
        }
        drop(active);
        assert_eq!(
            facts.dependencies.lock().unwrap().len(),
            MAX_DEPENDENCY_MEMOS - 1
        );
    }

    #[test]
    fn saturated_dependency_warmer_cannot_flush_ready_inventories() {
        let (dir, plan, _paths) = dependency_budget_fixture(&[17]);
        let (_cold_dir, cold_plan, cold_paths) =
            dependency_budget_fixture(&[SYNCHRONOUS_PACKAGE_BYTES + 1]);
        let facts = LiveFacts::new();
        let ready = fill_dependency_memos(&facts, dir.path(), &plan, MAX_DEPENDENCY_MEMOS);
        let permits: Vec<_> = (0..MAX_WARMING)
            .map(|_| facts.reserve_warm().unwrap())
            .collect();
        assert!(matches!(
            facts.dependencies(&cold_plan),
            Err(FactsMiss::Pending)
        ));
        assert_eq!(
            facts.dependencies.lock().unwrap().len(),
            MAX_DEPENDENCY_MEMOS
        );
        assert!(
            !facts
                .files
                .lock()
                .unwrap()
                .entries
                .contains_key(&lstat_regular(&cold_paths[0]).unwrap())
        );
        for (mapping, captured) in &ready {
            assert!(Arc::ptr_eq(captured, &facts.dependencies(mapping).unwrap()));
        }
        assert_eq!(*facts.warming.lock().unwrap(), MAX_WARMING);
        drop(permits);
        assert_eq!(*facts.warming.lock().unwrap(), 0);
    }

    #[test]
    fn dependency_pressure_reclaims_expired_failures_before_ready_inventories() {
        let (dir, plan, _paths) = dependency_budget_fixture(&[17]);
        let facts = LiveFacts::new();
        let ready = fill_dependency_memos(&facts, dir.path(), &plan, MAX_DEPENDENCY_MEMOS);
        let expired = dependency_observation(&ready[0].0);
        let recent = dependency_observation(&ready[1].0);
        let now = Instant::now();
        {
            let mut memos = facts.dependencies.lock().unwrap();
            memos.insert(
                Arc::clone(&expired),
                DependencySlot::Failed {
                    reason: "expired observation failure".into(),
                    at: now - PROBE_RETRY,
                },
            );
            memos.insert(
                Arc::clone(&recent),
                DependencySlot::Failed {
                    reason: "recent observation failure".into(),
                    at: now,
                },
            );
        }
        facts
            .dependencies(&plan)
            .unwrap()
            .verify_unchanged()
            .unwrap();
        assert_eq!(
            facts.dependencies.lock().unwrap().len(),
            MAX_DEPENDENCY_MEMOS
        );
        assert!(!facts.dependencies.lock().unwrap().contains_key(&expired));
        assert!(matches!(facts.dependencies(&ready[1].0),
            Err(FactsMiss::Refused(reason)) if reason == "recent observation failure"));
        for (mapping, captured) in &ready[2..] {
            assert!(Arc::ptr_eq(captured, &facts.dependencies(mapping).unwrap()));
        }
    }

    #[test]
    fn dependency_retry_reuses_its_expired_slot_without_evicting_a_neighbor() {
        let (dir, plan, _paths) = dependency_budget_fixture(&[17]);
        let facts = LiveFacts::new();
        let ready = fill_dependency_memos(&facts, dir.path(), &plan, MAX_DEPENDENCY_MEMOS);
        let expired = dependency_observation(&ready[0].0);
        facts.dependencies.lock().unwrap().insert(
            expired,
            DependencySlot::Failed {
                reason: "expired observation failure".into(),
                at: Instant::now() - PROBE_RETRY,
            },
        );
        let retried = facts.dependencies(&ready[0].0).unwrap();
        assert!(!Arc::ptr_eq(&retried, &ready[0].1));
        retried.verify_unchanged().unwrap();
        assert_eq!(
            facts.dependencies.lock().unwrap().len(),
            MAX_DEPENDENCY_MEMOS
        );
        for (mapping, captured) in &ready[1..] {
            assert!(Arc::ptr_eq(captured, &facts.dependencies(mapping).unwrap()));
        }
    }

    #[test]
    fn cold_dependency_entry_pressure_returns_its_reserved_warm_capacity() {
        let (dir, plan, _paths) = dependency_budget_fixture(&[SYNCHRONOUS_PACKAGE_BYTES + 1]);
        let facts = LiveFacts::new();
        let owners: Vec<_> = (0..MAX_DEPENDENCY_MEMOS)
            .map(|index| {
                let mut mapping = plan.clone();
                mapping.out_dir = dir
                    .path()
                    .join(format!("active-{index}"))
                    .to_str()
                    .unwrap()
                    .to_owned();
                dependency_reservation(&facts, &dependency_observation(&mapping))
            })
            .collect();
        assert!(matches!(facts.dependencies(&plan), Err(FactsMiss::Pending)));
        assert_eq!(*facts.warming.lock().unwrap(), 0);
        assert!(facts.files.lock().unwrap().entries.is_empty());
        let memos = facts.dependencies.lock().unwrap();
        assert_eq!(memos.len(), MAX_DEPENDENCY_MEMOS);
        for owner in &owners {
            assert!(matches!(memos.get(&owner.observation),
                Some(DependencySlot::Warming(token)) if Arc::ptr_eq(token, &owner.token)));
        }
        drop(memos);
        drop(owners);
        assert!(facts.dependencies.lock().unwrap().is_empty());
    }

    #[test]
    fn warm_dependency_bytes_admit_new_output_mappings_without_a_warm_slot() {
        let (dir, mut plan, paths) = dependency_budget_fixture(&[SYNCHRONOUS_PACKAGE_BYTES + 1]);
        let facts = LiveFacts::new();
        let expected = facts.file_digest(&paths[0]).unwrap();
        // Forbid a background rescue: warm identities must suffice even
        // while the background pool is occupied with other observations.
        *facts.warming.lock().unwrap() = MAX_WARMING;
        let first = facts.dependencies(&plan).expect("warm dependency admitted");
        first.verify_unchanged().unwrap();
        assert_eq!(first.directories[0].artifacts[0].content_digest, expected);
        assert!(Arc::ptr_eq(&first, &facts.dependencies(&plan).unwrap()));
        let other = dir.path().join("another-output-mapping");
        std::fs::create_dir(&other).unwrap();
        plan.out_dir = other.to_str().unwrap().to_owned();
        let second = facts
            .dependencies(&plan)
            .expect("new mapping, same warm bytes");
        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!(second.directories[0].artifacts[0].content_digest, expected);
        assert_eq!(*facts.warming.lock().unwrap(), MAX_WARMING);
    }

    #[test]
    fn small_cold_tail_in_a_large_warm_inventory_is_admitted() {
        let (_dir, plan, paths) = dependency_budget_fixture(&[SYNCHRONOUS_PACKAGE_BYTES + 1, 17]);
        let facts = LiveFacts::new();
        let warm = facts.file_digest(&paths[0]).unwrap();
        *facts.warming.lock().unwrap() = MAX_WARMING;
        let captured = facts.dependencies(&plan).expect("only 17 bytes are cold");
        assert_eq!(captured.directories[0].artifacts.len(), 2);
        assert_eq!(captured.directories[0].artifacts[0].content_digest, warm);
        assert_eq!(
            captured.directories[0].artifacts[1].content_digest,
            digest_stable(&paths[1]).unwrap().1
        );
        captured.verify_unchanged().unwrap();
    }

    #[test]
    fn hardlinked_candidates_share_one_cold_read_but_keep_both_names() {
        let size = SYNCHRONOUS_PACKAGE_BYTES / 2 + 1;
        let (_dir, plan, paths) = dependency_budget_fixture(&[size]);
        let alias = Path::new(&plan.out_dir).join("libalias.rmeta");
        std::fs::hard_link(&paths[0], &alias).unwrap();
        let facts = LiveFacts::new();
        *facts.warming.lock().unwrap() = MAX_WARMING;
        let captured = facts.dependencies(&plan).expect("one cold generation fits");
        let artifacts = &captured.directories[0].artifacts;
        assert_eq!(artifacts.len(), 2);
        assert_ne!(artifacts[0].path, artifacts[1].path);
        assert_eq!(artifacts[0].content_digest, artifacts[1].content_digest);
        captured.verify_unchanged().unwrap();

        std::fs::remove_file(&alias).unwrap();
        std::fs::write(&alias, b"replacement").unwrap();
        assert!(captured.verify_unchanged().is_err());
        assert_eq!(
            facts.dependency_digest(&alias, lstat_regular(&alias).unwrap(), &mut Some(0)),
            Err(FactsMiss::Pending)
        );
    }

    #[test]
    fn refreshing_a_full_file_memo_preserves_unrelated_warm_generations() {
        let (_dir, _plan, paths) = dependency_budget_fixture(&[1, 2, 3]);
        let mut memo = FileDigests::default();
        let known: Vec<_> = paths
            .iter()
            .map(|path| digest_stable(path).unwrap())
            .collect();
        for &i in &[0, 1, 0, 2] {
            memo.insert(&paths[i], known[i].0, known[i].1.clone(), 2);
        }
        assert_eq!(memo.entries.len(), 2);
        assert_eq!(memo.order.len(), 2);
        assert!(!memo.entries.contains_key(&known[0].0));
        assert!(memo.entries.contains_key(&known[1].0));
        assert!(memo.entries.contains_key(&known[2].0));
    }

    #[test]
    fn dependency_read_budget_is_shared_and_memo_hits_are_free() {
        let (_dir, _plan, paths) = dependency_budget_fixture(&[9, 7]);
        let facts = LiveFacts::new();
        let first = lstat_regular(&paths[0]).unwrap();
        let second = lstat_regular(&paths[1]).unwrap();
        let mut budget = Some(9);
        let digest = facts
            .dependency_digest(&paths[0], first, &mut budget)
            .unwrap();
        assert_eq!(budget, Some(0));
        assert_eq!(
            facts
                .dependency_digest(&paths[0], first, &mut budget)
                .unwrap(),
            digest
        );
        assert_eq!(budget, Some(0));
        assert_eq!(
            facts.dependency_digest(&paths[1], second, &mut budget),
            Err(FactsMiss::Pending)
        );
        assert_eq!(budget, Some(0));
        assert!(!facts.files.lock().unwrap().entries.contains_key(&second));
    }

    #[test]
    fn concurrent_background_dependency_inventories_share_one_read_without_waiting() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::mpsc;

        let size = SYNCHRONOUS_PACKAGE_BYTES + 1;
        let (dir, plan, paths) = dependency_budget_fixture(&[size]);
        let alias = Path::new(&plan.out_dir).join("libshared.rmeta");
        std::fs::hard_link(&paths[0], &alias).unwrap();
        let signature = lstat_regular(&paths[0]).unwrap();
        assert_eq!(lstat_regular(&alias).unwrap(), signature);
        let expected = digest_stable(&paths[0]).unwrap().1;
        let facts = LiveFacts::new();
        let reads = AtomicUsize::new(0);
        let (entered, entering) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let mut other_plan = plan.clone();
        let other_output = dir.path().join("another-output");
        std::fs::create_dir(&other_output).unwrap();
        other_plan.out_dir = other_output.to_str().unwrap().to_owned();
        // Pending input must release its inventory reservation even when the
        // warm pool is already full. Neither output mapping owns this read.
        *facts.warming.lock().unwrap() = MAX_WARMING;

        std::thread::scope(|scope| {
            let owner_facts = &facts;
            let owner_path = &paths[0];
            let owner_reads = &reads;
            let owner = scope.spawn(move || {
                let mut budget = None;
                let digest = owner_facts.dependency_digest_with(
                    owner_path,
                    signature,
                    &mut budget,
                    |path, observed| {
                        owner_reads.fetch_add(1, Ordering::SeqCst);
                        assert!(
                            owner_facts.files.try_lock().is_ok(),
                            "read holds the memo mutex"
                        );
                        entered.send(()).unwrap();
                        released.recv_timeout(Duration::from_secs(5)).unwrap();
                        digest_stable_at(path, observed)
                    },
                );
                assert_eq!(budget, None);
                digest
            });
            entering.recv_timeout(Duration::from_secs(5)).unwrap();
            for path in [&paths[0], &alias] {
                let mut budget = None;
                assert_eq!(
                    facts.dependency_digest_with(path, signature, &mut budget, |_, _| {
                        reads.fetch_add(1, Ordering::SeqCst);
                        panic!("an active generation must not start another read")
                    }),
                    Err(FactsMiss::Pending)
                );
                assert_eq!(budget, None);
            }
            for mapping in [&plan, &other_plan] {
                assert!(matches!(
                    facts.dependencies(mapping),
                    Err(FactsMiss::Pending)
                ));
                assert!(facts.dependencies.lock().unwrap().is_empty());
            }
            assert_eq!(reads.load(Ordering::SeqCst), 1);
            assert_eq!(facts.files.lock().unwrap().reading.len(), 1);
            release.send(()).unwrap();
            assert_eq!(owner.join().unwrap().unwrap(), expected);
        });

        assert!(facts.files.lock().unwrap().reading.is_empty());
        // The alias must independently open, but no bytes are read or charged.
        let mut budget = Some(0);
        assert_eq!(
            facts
                .dependency_digest_with(&alias, signature, &mut budget, |_, _| {
                    panic!("completed shared bytes must remain memoized")
                })
                .unwrap(),
            expected
        );
        for mapping in [&plan, &other_plan] {
            let captured = facts.dependencies(mapping).unwrap();
            captured.verify_unchanged().unwrap();
            assert!(
                captured.directories[0]
                    .artifacts
                    .iter()
                    .all(|artifact| artifact.content_digest == expected)
            );
        }
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        assert_eq!(*facts.warming.lock().unwrap(), MAX_WARMING);
    }

    #[test]
    fn foreground_dependency_follower_keeps_bounded_read_and_original_owner() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::mpsc;

        let (_dir, plan, paths) = dependency_budget_fixture(&[17]);
        let signature = lstat_regular(&paths[0]).unwrap();
        let expected = digest_stable(&paths[0]).unwrap().1;
        let facts = LiveFacts::new();
        let reads = AtomicUsize::new(0);
        let (entered, entering) = mpsc::channel();
        let (release, released) = mpsc::channel();
        *facts.warming.lock().unwrap() = MAX_WARMING;

        std::thread::scope(|scope| {
            let owner_facts = &facts;
            let owner_path = &paths[0];
            let owner_reads = &reads;
            let owner = scope.spawn(move || {
                let mut budget = Some(17);
                let result = owner_facts.dependency_digest_with(
                    owner_path,
                    signature,
                    &mut budget,
                    |path, observed| {
                        owner_reads.fetch_add(1, Ordering::SeqCst);
                        entered.send(()).unwrap();
                        released.recv_timeout(Duration::from_secs(5)).unwrap();
                        digest_stable_at(path, observed)
                    },
                );
                assert_eq!(budget, Some(0));
                result
            });
            entering.recv_timeout(Duration::from_secs(5)).unwrap();
            let owner_token = facts.files.lock().unwrap().reading[&signature].clone();
            assert_eq!(
                facts.dependency_digest_with(&paths[0], signature, &mut None, |_, _| {
                    panic!("background work should share the foreground owner")
                }),
                Err(FactsMiss::Pending)
            );

            let mut budget = Some(17);
            let actual = facts
                .dependency_digest_with(&paths[0], signature, &mut budget, |path, observed| {
                    reads.fetch_add(1, Ordering::SeqCst);
                    assert!(facts.files.try_lock().is_ok());
                    digest_stable_at(path, observed)
                })
                .expect("a bounded foreground follower must still complete");
            assert_eq!(budget, Some(0));
            assert_eq!(actual, expected);
            assert!(Arc::ptr_eq(
                facts.files.lock().unwrap().reading.get(&signature).unwrap(),
                &owner_token
            ));
            assert_eq!(reads.load(Ordering::SeqCst), 2);
            assert_eq!(
                facts
                    .dependency_digest_with(&paths[0], signature, &mut Some(0), |_, _| {
                        panic!("foreground completion must publish its verified digest")
                    })
                    .unwrap(),
                expected
            );
            let captured = facts.dependencies(&plan).unwrap();
            captured.verify_unchanged().unwrap();
            assert_eq!(
                captured.directories[0].artifacts[0].content_digest,
                expected
            );
            assert_eq!(*facts.warming.lock().unwrap(), MAX_WARMING);

            release.send(()).unwrap();
            assert_eq!(owner.join().unwrap().unwrap(), expected);
        });
        assert_eq!(reads.load(Ordering::SeqCst), 2);
        assert!(facts.files.lock().unwrap().reading.is_empty());
    }

    #[test]
    fn changed_dependency_generation_and_unrelated_files_do_not_wait_for_old_reader() {
        use std::sync::mpsc;

        let (dir, _plan, paths) = dependency_budget_fixture(&[17, 7]);
        let facts = LiveFacts::new();
        let original = lstat_regular(&paths[0]).unwrap();
        let (entered, entering) = mpsc::channel();
        let (release, released) = mpsc::channel();
        std::thread::scope(|scope| {
            let owner_facts = &facts;
            let owner_path = &paths[0];
            let owner = scope.spawn(move || {
                owner_facts.dependency_digest_with(
                    owner_path,
                    original,
                    &mut None,
                    |path, observed| {
                        entered.send(()).unwrap();
                        released.recv_timeout(Duration::from_secs(5)).unwrap();
                        digest_stable_at(path, observed)
                    },
                )
            });
            entering.recv_timeout(Duration::from_secs(5)).unwrap();
            let unrelated = facts
                .dependency_digest(&paths[1], lstat_regular(&paths[1]).unwrap(), &mut Some(7))
                .unwrap();
            assert_eq!(unrelated, digest_stable(&paths[1]).unwrap().1);

            std::fs::rename(&paths[0], dir.path().join("prior-generation")).unwrap();
            std::fs::write(&paths[0], b"new-generation").unwrap();
            let current = lstat_regular(&paths[0]).unwrap();
            assert_ne!(original, current);
            let actual = facts
                .dependency_digest(&paths[0], current, &mut Some(current.size))
                .unwrap();
            assert_eq!(actual, digest_stable(&paths[0]).unwrap().1);
            assert_eq!(facts.files.lock().unwrap().reading.len(), 1);
            release.send(()).unwrap();
            assert!(matches!(owner.join().unwrap(), Err(FactsMiss::Refused(_))));
            assert!(facts.files.lock().unwrap().reading.is_empty());
            assert!(!facts.files.lock().unwrap().entries.contains_key(&original));
            assert_eq!(
                facts
                    .dependency_digest(&paths[0], current, &mut Some(0))
                    .unwrap(),
                actual
            );
        });
    }

    #[test]
    fn memoized_dependency_alias_must_still_open_independently() {
        use std::os::unix::fs::PermissionsExt;

        let (_dir, _plan, paths) = dependency_budget_fixture(&[17]);
        let alias = paths[0].with_file_name("libunreadable-alias.rmeta");
        std::fs::hard_link(&paths[0], &alias).unwrap();
        let digest = digest_stable(&paths[0]).unwrap().1;
        std::fs::set_permissions(&paths[0], std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&alias).is_ok() {
            // Root/CAP_DAC_OVERRIDE can bypass this ordinary DAC denial.
            eprintln!("unreadable alias check requires an unprivileged test user");
            return;
        }
        let facts = LiveFacts::new();
        let signature = lstat_regular(&paths[0]).unwrap();
        // chmod changed no bytes. This models a caller that already established
        // them, while the new alias has never supplied an independent open.
        facts.remember(&paths[0], signature, digest);
        let mut budget = Some(0);
        assert!(matches!(
            facts.dependency_digest_with(&alias, signature, &mut budget, |_, _| {
                panic!("an alias hit must not turn into a cold read")
            }),
            Err(FactsMiss::Refused(_))
        ));
        assert_eq!(budget, Some(0));
        assert!(facts.files.lock().unwrap().reading.is_empty());
    }

    #[test]
    fn failed_or_panicking_dependency_reads_release_their_exact_reservations() {
        let (_dir, _plan, paths) = dependency_budget_fixture(&[17]);
        let signature = lstat_regular(&paths[0]).unwrap();
        for panic in [false, true] {
            let facts = LiveFacts::new();
            let mut budget = Some(17);
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                facts.dependency_digest_with(&paths[0], signature, &mut budget, |_, _| {
                    assert!(facts.files.try_lock().is_ok());
                    if panic {
                        panic!("injected dependency reader unwind");
                    }
                    Err(std::io::Error::other("injected dependency read failure"))
                })
            }));
            if panic {
                assert!(result.is_err());
            } else {
                assert!(matches!(result.unwrap(), Err(FactsMiss::Refused(_))));
            }
            assert_eq!(budget, Some(0));
            let files = facts.files.lock().unwrap();
            assert!(files.reading.is_empty());
            assert!(files.entries.is_empty());
            drop(files);
            assert_eq!(
                facts
                    .dependency_digest(&paths[0], signature, &mut Some(17))
                    .unwrap(),
                digest_stable(&paths[0]).unwrap().1
            );
        }
    }

    #[test]
    fn insufficient_dependency_budget_releases_read_ownership_without_reading() {
        let (_dir, _plan, paths) = dependency_budget_fixture(&[17]);
        let facts = LiveFacts::new();
        let signature = lstat_regular(&paths[0]).unwrap();
        let mut budget = Some(16);
        assert_eq!(
            facts.dependency_digest_with(&paths[0], signature, &mut budget, |_, _| {
                panic!("an exhausted foreground budget cannot authorize a read")
            }),
            Err(FactsMiss::Pending)
        );
        assert_eq!(budget, Some(16));
        assert!(facts.files.lock().unwrap().reading.is_empty());
        assert!(facts.files.lock().unwrap().entries.is_empty());
        facts
            .dependency_digest(&paths[0], signature, &mut None)
            .unwrap();
    }

    #[test]
    fn saturated_dependency_read_tracking_preserves_owners_and_falls_back_to_verified_reads() {
        let (_dir, _plan, paths) = dependency_budget_fixture(&[17]);
        let facts = LiveFacts::new();
        let signature = lstat_regular(&paths[0]).unwrap();
        {
            let mut files = facts.files.lock().unwrap();
            for index in 0..MAX_DEPENDENCY_READS {
                files.reading.insert(
                    FileSig {
                        size: index as u64 + 100,
                        ..signature
                    },
                    Arc::new(()),
                );
            }
        }
        assert_eq!(
            facts
                .dependency_digest(&paths[0], signature, &mut Some(17))
                .unwrap(),
            digest_stable(&paths[0]).unwrap().1
        );
        assert_eq!(
            facts.files.lock().unwrap().reading.len(),
            MAX_DEPENDENCY_READS
        );
        assert!(facts.files.lock().unwrap().entries.contains_key(&signature));
    }

    #[test]
    fn obsolete_dependency_read_owner_cannot_retire_a_successor() {
        let (_dir, _plan, paths) = dependency_budget_fixture(&[17]);
        let facts = LiveFacts::new();
        let signature = lstat_regular(&paths[0]).unwrap();
        let previous = Arc::new(());
        let successor = Arc::new(());
        facts
            .files
            .lock()
            .unwrap()
            .reading
            .insert(signature, Arc::clone(&successor));
        drop(DependencyRead {
            files: &facts.files,
            signature,
            token: previous,
        });
        assert!(Arc::ptr_eq(
            facts.files.lock().unwrap().reading.get(&signature).unwrap(),
            &successor
        ));
    }

    #[test]
    fn memo_eviction_after_estimation_cannot_authorize_a_cold_read() {
        let (_dir, plan, paths) = dependency_budget_fixture(&[17]);
        let facts = LiveFacts::new();
        facts.file_digest(&paths[0]).unwrap();
        let roots = dependency_roots(&plan);
        let (members, _) = walk_dependencies(&roots).unwrap();
        assert!(facts.dependency_budget_fits(&members, 0));
        *facts.files.lock().unwrap() = FileDigests::default();
        assert!(matches!(
            capture_dependencies(
                &facts,
                roots,
                members,
                (PathBuf::from(&plan.out_dir), plan.output_names()),
                Some(0),
            ),
            Err(FactsMiss::Pending)
        ));
        assert!(facts.files.lock().unwrap().entries.is_empty());
    }

    #[test]
    fn dependency_replacement_after_enumeration_refuses_before_spending_budget() {
        let (dir, _plan, paths) = dependency_budget_fixture(&[17]);
        let facts = LiveFacts::new();
        let observed = lstat_regular(&paths[0]).unwrap();
        std::fs::rename(&paths[0], dir.path().join("retained-old-input")).unwrap();
        std::fs::write(&paths[0], b"replacement bytes").unwrap();
        let mut budget = Some(17);
        assert!(matches!(
            facts.dependency_digest(&paths[0], observed, &mut budget),
            Err(FactsMiss::Refused(reason)) if reason.contains("after enumeration")
        ));
        assert_eq!(budget, Some(17));
        assert!(facts.files.lock().unwrap().entries.is_empty());
    }

    #[test]
    fn replaced_warm_candidate_becomes_cold_and_cannot_reuse_its_old_digest() {
        let (dir, plan, paths) = dependency_budget_fixture(&[SYNCHRONOUS_PACKAGE_BYTES + 1]);
        let facts = LiveFacts::new();
        let old = facts.file_digest(&paths[0]).unwrap();
        *facts.warming.lock().unwrap() = MAX_WARMING;
        let captured = facts.dependencies(&plan).unwrap();
        std::fs::rename(&paths[0], dir.path().join("retained-old-input")).unwrap();
        std::fs::write(
            &paths[0],
            vec![1; usize::try_from(SYNCHRONOUS_PACKAGE_BYTES + 1).unwrap()],
        )
        .unwrap();
        assert!(captured.verify_unchanged().is_err());
        assert!(matches!(facts.dependencies(&plan), Err(FactsMiss::Pending)));
        // Failed warm admission releases this inventory's reservation.
        // After observing the new bytes the next request can try again.
        let new = facts.file_digest(&paths[0]).unwrap();
        assert_ne!(old, new);
        let changed = facts.dependencies(&plan).unwrap();
        assert_eq!(changed.directories[0].artifacts[0].content_digest, new);
        changed.verify_unchanged().unwrap();
    }

    #[test]
    fn warm_admission_preserves_negative_candidates_and_output_alias_refusals() {
        let (_dir, plan, paths) = dependency_budget_fixture(&[SYNCHRONOUS_PACKAGE_BYTES + 1]);
        let facts = LiveFacts::new();
        facts.file_digest(&paths[0]).unwrap();
        *facts.warming.lock().unwrap() = MAX_WARMING;
        let before = facts.dependencies(&plan).unwrap();
        std::fs::write(Path::new(&plan.out_dir).join("libnew.rmeta"), b"new").unwrap();
        assert!(before.verify_unchanged().is_err());
        let after = facts.dependencies(&plan).unwrap();
        assert_eq!(after.directories[0].artifacts.len(), 2);
        let output = Path::new(&plan.out_dir).join(&plan.output_names()[0]);
        std::fs::hard_link(&paths[0], output).unwrap();
        assert!(matches!(
            facts.dependencies(&plan),
            Err(FactsMiss::Refused(reason)) if reason.contains("aliases a declared output")
        ));
    }

    #[test]
    fn cold_dependency_still_warms_in_the_existing_bounded_pool() {
        let (_dir, plan, _paths) = dependency_budget_fixture(&[SYNCHRONOUS_PACKAGE_BYTES + 1]);
        let facts = LiveFacts::new();
        assert!(matches!(facts.dependencies(&plan), Err(FactsMiss::Pending)));
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            assert!(Instant::now() < deadline, "dependency warm did not finish");
            match facts.dependencies(&plan) {
                Ok(captured) => {
                    captured.verify_unchanged().unwrap();
                    assert_eq!(captured.directories[0].artifacts.len(), 1);
                    break;
                }
                Err(FactsMiss::Pending) => std::thread::sleep(Duration::from_millis(5)),
                Err(error) => panic!("dependency warm refused: {error}"),
            }
        }
    }

    #[test]
    fn large_cold_inventory_does_not_spend_the_foreground_budget_before_deferral() {
        let (_dir, plan, _paths) =
            dependency_budget_fixture(&[SYNCHRONOUS_PACKAGE_BYTES / 2 + 1; 2]);
        let facts = LiveFacts::new();
        *facts.warming.lock().unwrap() = MAX_WARMING;
        assert!(matches!(facts.dependencies(&plan), Err(FactsMiss::Pending)));
        assert!(facts.files.lock().unwrap().entries.is_empty());
    }

    #[test]
    fn foreground_capture_reservations_keep_the_inventory_memo_bounded() {
        let (dir, plan, _paths) = dependency_budget_fixture(&[17]);
        let facts = LiveFacts::new();
        {
            let mut memos = facts.dependencies.lock().unwrap();
            for index in 0..MAX_DEPENDENCY_MEMOS {
                memos.insert(
                    Arc::new(DependencyObservation {
                        roots: Vec::new(),
                        output: (dir.path().join(format!("out-{index}")), Vec::new()),
                        members: Vec::new(),
                        root_identities: Vec::new(),
                    }),
                    DependencySlot::Warming(Arc::new(())),
                );
            }
        }
        assert!(matches!(facts.dependencies(&plan), Err(FactsMiss::Pending)));
        assert_eq!(
            facts.dependencies.lock().unwrap().len(),
            MAX_DEPENDENCY_MEMOS
        );
        assert!(facts.files.lock().unwrap().entries.is_empty());
        assert_eq!(*facts.warming.lock().unwrap(), 0);
    }

    #[test]
    fn newer_dependency_generation_is_not_blocked_by_older_reservation() {
        let (_dir, plan, _paths) = dependency_budget_fixture(&[17]);
        let facts = LiveFacts::new();
        let original = dependency_observation(&plan);
        let owner = dependency_reservation(&facts, &original);
        std::fs::write(Path::new(&plan.out_dir).join("libnew.rmeta"), b"new").unwrap();

        *facts.warming.lock().unwrap() = MAX_WARMING;
        let newer = facts.dependencies(&plan).expect("new generation admitted");
        assert_eq!(newer.directories[0].artifacts.len(), 2);
        drop(owner);
        assert!(Arc::ptr_eq(&newer, &facts.dependencies(&plan).unwrap()));
        newer.verify_unchanged().unwrap();
    }

    #[test]
    fn stale_reservation_token_cannot_replace_identical_successor() {
        let (_dir, plan, _paths) = dependency_budget_fixture(&[17]);
        let facts = LiveFacts::new();
        let observation = dependency_observation(&plan);
        let original = dependency_reservation(&facts, &observation);
        facts.dependencies.lock().unwrap().remove(&observation);
        let successor = dependency_reservation(&facts, &observation);
        let successor_token = Arc::clone(&successor.token);

        let captured = capture_dependencies(
            &facts,
            observation.roots.clone(),
            observation.members.clone(),
            observation.output.clone(),
            None,
        );
        assert!(matches!(
            original.finish(captured, true),
            Err(FactsMiss::Pending)
        ));
        assert!(matches!(
            facts.dependencies.lock().unwrap().get(&observation),
            Some(DependencySlot::Warming(current)) if Arc::ptr_eq(current, &successor_token)
        ));

        let captured = capture_dependencies(
            &facts,
            observation.roots.clone(),
            observation.members.clone(),
            observation.output.clone(),
            None,
        );
        successor.finish(captured, true).unwrap();
        facts
            .dependencies(&plan)
            .unwrap()
            .verify_unchanged()
            .unwrap();
    }

    #[test]
    fn failed_observation_backoff_does_not_follow_changed_generation() {
        let (_dir, plan, paths) = dependency_budget_fixture(&[17]);
        let facts = LiveFacts::new();
        let original = dependency_observation(&plan);
        dependency_reservation(&facts, &original)
            .finish(
                Err(FactsMiss::Refused("old generation failed".into())),
                true,
            )
            .unwrap_err();

        assert!(matches!(
            facts.dependencies(&plan),
            Err(FactsMiss::Refused(reason)) if reason == "old generation failed"
        ));

        std::fs::write(&paths[0], b"changed generation").unwrap();
        facts
            .dependencies(&plan)
            .unwrap()
            .verify_unchanged()
            .unwrap();
    }

    #[test]
    fn observed_hashing_keeps_streaming_identity() {
        let dir = tempfile::tempdir().unwrap();
        for (name, bytes) in [
            ("empty", Vec::new()),
            ("binary", vec![0, 255, 10, 0, 128]),
            ("multiple-buffers", vec![137; 512 * 1024 + 17]),
        ] {
            let path = dir.path().join(name);
            std::fs::write(&path, &bytes).unwrap();
            let observed = lstat_regular(&path).unwrap();
            let mut writer =
                StreamingObjectWriter::new(DigestRequest::default(), Some(bytes.len() as u64));
            writer.write(&bytes).unwrap();
            let expected = writer.finish().unwrap().atp_content_id;
            assert_eq!(
                digest_stable_at(&path, observed).unwrap(),
                (observed, expected)
            );
        }
    }

    #[test]
    fn observed_hashing_refuses_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libdep.rmeta");
        std::fs::write(&path, b"before").unwrap();
        let observed = lstat_regular(&path).unwrap();
        std::fs::rename(&path, dir.path().join("retained-original")).unwrap();
        std::fs::write(&path, b"after!").unwrap();
        assert!(digest_stable_at(&path, observed).is_err());
        assert!(digest_stable(&path).is_ok());
    }

    #[test]
    fn observed_hashing_refuses_growth_shrinkage_and_symlink_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libdep.rmeta");
        std::fs::write(&path, b"small").unwrap();
        let observed = lstat_regular(&path).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(16 * 1024 * 1024)
            .unwrap();
        assert!(digest_stable_at(&path, observed).is_err());

        let grown = lstat_regular(&path).unwrap();
        std::fs::write(&path, b"x").unwrap();
        assert!(digest_stable_at(&path, grown).is_err());

        let current = lstat_regular(&path).unwrap();
        let retained = dir.path().join("retained-bytes");
        std::fs::rename(&path, &retained).unwrap();
        std::os::unix::fs::symlink(&retained, &path).unwrap();
        assert!(digest_stable_at(&path, current).is_err());
    }

    pub(super) fn generated_fixture() -> (tempfile::TempDir, DependencyActionPlan) {
        let dir = tempfile::tempdir().unwrap();
        let cargo_home = dir.path().join("cargo-home");
        let source = cargo_home.join("registry/src/index/generated-1.0");
        let generated = dir.path().join("build-script/out");
        let output = dir.path().join("compiler-output");
        for root in [&source, &generated, &output] {
            std::fs::create_dir_all(root).unwrap();
        }
        std::fs::write(
            source.join("lib.rs"),
            b"include!(concat!(env!(\"OUT_DIR\"), \"/value.rs\"));",
        )
        .unwrap();
        std::fs::write(generated.join("value.rs"), b"pub const VALUE:u32=17;").unwrap();
        std::fs::create_dir(generated.parent().unwrap().join("run")).unwrap();
        std::fs::write(
            generated.parent().unwrap().join("run/stdout"),
            b"cargo::rustc-cfg=generated\n",
        )
        .unwrap();
        std::fs::write(
            generated.parent().unwrap().join("run/root-output"),
            generated.to_str().unwrap(),
        )
        .unwrap();
        let argv = vec![
            "/toolchain/bin/rustc".into(),
            source.join("lib.rs").to_str().unwrap().into(),
            "--crate-name=generated".into(),
            "--crate-type=rlib".into(),
            "--emit=dep-info,metadata,link".into(),
            "--error-format=json".into(),
            "--cap-lints=allow".into(),
            "--out-dir".into(),
            output.to_str().unwrap().into(),
        ];
        let env = vec![
            ("CARGO_HOME".into(), cargo_home.to_str().unwrap().into()),
            ("CARGO_MANIFEST_DIR".into(), source.to_str().unwrap().into()),
            ("CARGO_PKG_NAME".into(), "generated".into()),
            ("OUT_DIR".into(), generated.to_str().unwrap().into()),
        ];
        let plan = rabs_key::live_dependency::plan_dependency_action(
            rabs_key::live_dependency::LiveRustcRequest {
                argv: &argv,
                cwd: source.to_str().unwrap(),
                env: &env,
            },
            "x86_64-unknown-linux-gnu",
        )
        .unwrap();
        (dir, plan)
    }

    #[test]
    fn generated_directory_listings_are_sealed_with_files_and_include_empty_subtrees() {
        let (_dir, plan) = generated_fixture();
        let source = Path::new(&plan.source_root);
        let generated = Path::new(plan.generated_root.as_ref().unwrap());
        std::fs::create_dir_all(generated.join("empty/child")).unwrap();
        std::fs::create_dir(generated.join("nested")).unwrap();
        std::fs::write(generated.join("nested/value.rs"), b"captured").unwrap();
        let facts = LiveFacts::new();
        let captured = facts
            .package(source, plan.source_kind, Some(generated))
            .unwrap();
        let listings = captured.generated_directory_enumerations(&plan).unwrap();
        let readable = listings
            .iter()
            .map(|listing| {
                (
                    String::from_utf8(listing.virtual_path.as_bytes().to_vec()).unwrap(),
                    listing
                        .entries
                        .iter()
                        .map(|name| String::from_utf8(name.as_bytes().to_vec()).unwrap())
                        .collect::<Vec<_>>(),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            readable,
            vec![
                (
                    plan.generated_virtual_root(),
                    vec!["empty".into(), "nested".into(), "value.rs".into()]
                ),
                (
                    plan.generated_input_virtual_path("empty"),
                    vec!["child".into()]
                ),
                (plan.generated_input_virtual_path("empty/child"), vec![]),
                (
                    plan.generated_input_virtual_path("nested"),
                    vec!["value.rs".into()]
                ),
            ]
        );
        std::fs::rename(
            generated.join("empty/child"),
            generated.join("empty/renamed"),
        )
        .unwrap();
        assert!(captured.verify_unchanged(source).is_err());
        assert_eq!(
            captured.generated_directory_enumerations(&plan).unwrap(),
            listings,
            "retained listings must not reopen a mutable OUT_DIR"
        );
        let next = facts
            .package(source, plan.source_kind, Some(generated))
            .unwrap();
        assert_ne!(
            next.generated_directory_enumerations(&plan).unwrap(),
            listings
        );
    }

    #[test]
    fn generated_inputs_capture_revalidate_bytes_members_and_script_record() {
        let (_dir, plan) = generated_fixture();
        let source = Path::new(&plan.source_root);
        let generated = Path::new(plan.generated_root.as_ref().unwrap());
        let facts = LiveFacts::new();
        let capture = || {
            facts
                .package(source, plan.source_kind, Some(generated))
                .unwrap()
        };
        let first = capture();
        assert_eq!(first.generated_files.len(), 1);
        assert_eq!(
            first.snapshot.file_bytes(GENERATED_ROOT, "value.rs"),
            Some(b"pub const VALUE:u32=17;".as_slice())
        );
        assert!(Arc::ptr_eq(&first, &capture()));
        first.verify_unchanged(source).unwrap();
        first.verify_generated_disjoint(&plan).unwrap();
        // The same source root requested without generated inputs has a
        // distinct memo and cannot inherit the broader capture accidentally.
        let plain = facts.package(source, plan.source_kind, None).unwrap();
        assert!(plain.generated_files.is_empty());
        assert!(plain.snapshot.manifest(GENERATED_ROOT).is_none());
        std::fs::write(generated.join("value.rs"), b"pub const VALUE:u32=23;").unwrap();
        assert!(first.verify_unchanged(source).is_err());
        let changed = capture();
        assert_ne!(first.generated_files, changed.generated_files);
        let hidden = generated.join("transient.rs");
        std::fs::write(&hidden, b"a new generated member").unwrap();
        assert!(changed.verify_unchanged(source).is_err());
        let added = capture();
        assert_eq!(added.generated_files.len(), 2);
        std::fs::rename(
            &hidden,
            generated.parent().unwrap().join("moved-transient.rs"),
        )
        .unwrap();
        assert!(added.verify_unchanged(source).is_err());
        assert!(
            changed.verify_unchanged(source).is_err(),
            "directory generation remembers transient membership"
        );
        let current = capture();
        std::fs::write(
            generated.parent().unwrap().join("run/stdout"),
            b"cargo::rustc-env=MY_VALUE=example\n",
        )
        .unwrap();
        assert!(current.verify_unchanged(source).is_err());
        assert_ne!(current.build_script_output, capture().build_script_output);
    }

    #[test]
    fn warmed_generated_capture_retains_canonical_recorded_root_and_rejects_rebinding() {
        use crate::coord::live_dependency::canonical::CanonicalPaths;
        use rabs_key::live_dependency::{
            LiveRustcRequest, plan_canonical_remote_dependency_action,
        };
        use std::os::unix::fs::PermissionsExt;

        let (directory, _) = generated_fixture();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let owner = Arc::new(directory);
        let mappings = [
            ("/__rabs/workspace", "workspace"),
            ("/__rabs/cargo-home", "cargo-home"),
            ("/__rabs/toolchain", "toolchain"),
            ("/__rabs/out/cargo", "canonical-target"),
            ("/__rabs/home", "home"),
        ]
        .into_iter()
        .map(|(visible, relative)| {
            let backing = owner.path().join(relative);
            std::fs::create_dir_all(&backing).unwrap();
            std::fs::set_permissions(&backing, std::fs::Permissions::from_mode(0o700)).unwrap();
            (PathBuf::from(visible), backing)
        })
        .collect();
        let target = owner.path().join("canonical-target");
        std::fs::create_dir_all(target.join("debug/build")).unwrap();
        std::fs::create_dir_all(target.join("debug/deps")).unwrap();
        std::fs::rename(
            owner.path().join("build-script"),
            target.join("debug/build/generated-123"),
        )
        .unwrap();
        let paths = CanonicalPaths::new(Arc::clone(&owner), mappings).unwrap();
        let package = "/__rabs/cargo-home/registry/src/index/generated-1.0";
        let visible = "/__rabs/out/cargo/debug/build/generated-123/out";
        let argv = vec![
            "/__rabs/toolchain/bin/rustc".into(),
            "--crate-name=generated".into(),
            "--crate-type=lib".into(),
            "--emit=dep-info,metadata".into(),
            "--cap-lints=allow".into(),
            "--error-format=json".into(),
            "--out-dir=/__rabs/out/cargo/debug/deps".into(),
            format!("{package}/lib.rs"),
        ];
        let env = vec![
            ("CARGO_HOME".into(), "/__rabs/cargo-home".into()),
            ("HOME".into(), "/__rabs/home".into()),
            ("CARGO_MANIFEST_DIR".into(), package.into()),
            ("CARGO_PKG_NAME".into(), "generated".into()),
            ("OUT_DIR".into(), visible.into()),
        ];
        let logical = plan_canonical_remote_dependency_action(
            LiveRustcRequest {
                argv: &argv,
                cwd: package,
                env: &env,
            },
            "x86_64-unknown-linux-gnu",
            None,
        )
        .unwrap();
        let physical = paths.project_plan(&logical).unwrap();
        let binding = paths.generated_root(&logical, &physical).unwrap().unwrap();
        let source = Path::new(&physical.source_root);
        let record = binding.physical().parent().unwrap().join("run/root-output");
        std::fs::write(&record, visible).unwrap();
        // Force the actual background capture path: the borrowed logical name
        // must survive in its owned observation, not fall back to the backing.
        std::fs::File::create(source.join("large-input.bin"))
            .unwrap()
            .set_len(SYNCHRONOUS_PACKAGE_BYTES + 1)
            .unwrap();
        let facts = LiveFacts::new();
        assert!(matches!(
            facts.package_canonical(&physical, Some(&binding), &[]),
            Err(FactsMiss::Pending)
        ));
        let deadline = Instant::now() + Duration::from_secs(30);
        let captured = loop {
            match facts.package_canonical(&physical, Some(&binding), &[]) {
                Ok(captured) => break captured,
                Err(FactsMiss::Pending) => {
                    assert!(
                        Instant::now() < deadline,
                        "generated capture did not finish"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("canonical generated capture refused: {error}"),
            }
        };
        assert_eq!(
            captured.generated.as_ref().unwrap().record_root,
            Path::new(visible)
        );
        assert!(Arc::ptr_eq(
            &captured,
            &facts
                .package_canonical(&physical, Some(&binding), &[])
                .unwrap()
        ));
        captured.verify_unchanged(source).unwrap();
        captured.verify_generated_disjoint(&physical).unwrap();
        let mut rebound = physical.clone();
        rebound
            .execution_env
            .iter_mut()
            .find(|(name, _)| name == "OUT_DIR")
            .unwrap()
            .1 = "/__rabs/out/cargo/debug/build/different/out".into();
        assert!(matches!(
            facts.package_canonical(&rebound, Some(&binding), &[]),
            Err(FactsMiss::Refused(_))
        ));
        std::fs::write(&record, binding.physical().to_str().unwrap()).unwrap();
        assert!(captured.verify_unchanged(source).is_err());
        assert!(matches!(
            facts.package_canonical(&physical, Some(&binding), &[]),
            Err(FactsMiss::Refused(_))
        ));
    }

    #[test]
    fn generated_inputs_refuse_symlinks_and_compiler_output_aliases() {
        let (dir, plan) = generated_fixture();
        let source = Path::new(&plan.source_root);
        let generated = Path::new(plan.generated_root.as_ref().unwrap());
        let facts = LiveFacts::new();
        let captured = facts
            .package(source, plan.source_kind, Some(generated))
            .unwrap();
        let output = Path::new(&plan.out_dir).join(plan.output_names()[0].clone());
        std::fs::hard_link(generated.join("value.rs"), &output).unwrap();
        assert!(
            captured
                .verify_generated_disjoint(&plan)
                .unwrap_err()
                .contains("aliases a declared compiler output")
        );
        std::fs::rename(&output, dir.path().join("displaced-output")).unwrap();
        let alias = dir.path().join("script-parent-alias");
        std::os::unix::fs::symlink(generated.parent().unwrap(), &alias).unwrap();
        assert!(
            facts
                .package(source, plan.source_kind, Some(&alias.join("out")))
                .is_err()
        );
        let moved = generated.parent().unwrap().join("moved-out");
        std::fs::rename(generated, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, generated).unwrap();
        assert!(captured.verify_unchanged(source).is_err());
        assert!(
            facts
                .package(source, plan.source_kind, Some(generated))
                .is_err()
        );

        let (_other, other_plan) = generated_fixture();
        let other_generated = Path::new(other_plan.generated_root.as_ref().unwrap());
        std::os::unix::fs::symlink("value.rs", other_generated.join("alias.rs")).unwrap();
        assert!(
            LiveFacts::new()
                .package(
                    Path::new(&other_plan.source_root),
                    other_plan.source_kind,
                    Some(other_generated)
                )
                .is_err()
        );
    }

    #[test]
    fn classic_cargo_layout_binds_the_run_record_beside_out_dir() {
        // Stable Cargo: target/<profile>/build/<pkg>-<hash>/{out,output,root-output}.
        let dir = tempfile::tempdir().unwrap();
        let unit = dir.path().join("build/anyhow-5c8e82dba5ceda6b");
        let out = unit.join("out");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("value.rs"), b"pub const VALUE: u32 = 17;").unwrap();
        std::fs::write(unit.join("output"), b"cargo:rustc-cfg=std_backtrace\n").unwrap();
        std::fs::write(unit.join("root-output"), out.to_str().unwrap()).unwrap();
        std::fs::write(unit.join("stderr"), b"").unwrap();
        std::fs::write(unit.join("invoked.timestamp"), b"This file has an mtime").unwrap();
        let (observed, _) = observe_generated(&out, &out).unwrap();
        assert_eq!(observed.script_output.0, unit.join("output"));
        assert_eq!(observed.root_output.0, unit.join("root-output"));
        assert_eq!(observe_generated(&out, &out).unwrap().0, observed);
        // A rerun of the build script rewrites the record: never the same.
        std::fs::write(unit.join("output"), b"cargo:rustc-cfg=other\n").unwrap();
        assert_ne!(observe_generated(&out, &out).unwrap().0, observed);
        // The record must name THIS OUT_DIR.
        std::fs::write(unit.join("root-output"), b"/elsewhere/out").unwrap();
        assert!(
            observe_generated(&out, &out)
                .unwrap_err()
                .contains("different OUT_DIR")
        );
        // A `run` entry that is not a directory is neither layout: refuse.
        std::fs::write(unit.join("root-output"), out.to_str().unwrap()).unwrap();
        std::fs::write(unit.join("run"), b"not a directory").unwrap();
        assert!(
            observe_generated(&out, &out)
                .unwrap_err()
                .contains("not real")
        );
        // Without any record there is nothing to bind: refuse.
        std::fs::remove_file(unit.join("run")).unwrap();
        std::fs::remove_file(unit.join("output")).unwrap();
        assert!(
            observe_generated(&out, &out)
                .unwrap_err()
                .contains("stdout")
        );
    }

    #[test]
    fn generated_inputs_empty_tree_still_requires_real_cargo_output_record() {
        let (dir, plan) = generated_fixture();
        let generated = Path::new(plan.generated_root.as_ref().unwrap());
        std::fs::rename(
            generated.join("value.rs"),
            dir.path().join("displaced-value.rs"),
        )
        .unwrap();
        let facts = LiveFacts::new();
        let captured = facts
            .package(
                Path::new(&plan.source_root),
                plan.source_kind,
                Some(generated),
            )
            .unwrap();
        assert!(captured.generated_files.is_empty());
        assert!(
            captured
                .snapshot
                .manifest(GENERATED_ROOT)
                .unwrap()
                .members
                .is_empty()
        );
        std::fs::rename(
            generated.parent().unwrap().join("run/stdout"),
            dir.path().join("displaced-cargo-output"),
        )
        .unwrap();
        assert!(
            captured
                .verify_unchanged(Path::new(&plan.source_root))
                .is_err()
        );
        assert!(
            facts
                .package(
                    Path::new(&plan.source_root),
                    plan.source_kind,
                    Some(generated)
                )
                .is_err()
        );
    }

    fn retained_dependency_fixture() -> (tempfile::TempDir, DependencyFacts) {
        let directory = tempfile::tempdir().unwrap();
        let empty = directory.path().join("empty");
        let first = directory.path().join("z-first");
        let second = directory.path().join("a-second");
        for root in [&empty, &first, &second] {
            std::fs::create_dir(root).unwrap();
        }
        std::fs::write(first.join("libmiddle.rmeta"), [0, 255, 10, 128]).unwrap();
        std::fs::write(first.join("libtransitive.rmeta"), b"transitive metadata").unwrap();
        std::fs::write(first.join("middle.d"), b"ignored dependency placement").unwrap();
        std::fs::write(
            second.join("libarchive.rlib"),
            b"complete archive object bytes",
        )
        .unwrap();
        std::fs::write(second.join("libarchive.rmeta"), b"archive metadata only").unwrap();
        // A direct archive stays whole even when its metadata sibling exists.
        let roots = vec![
            (empty, Vec::new(), Vec::new()),
            (first, Vec::new(), Vec::new()),
            (second, Vec::new(), vec!["libarchive.rlib".into()]),
        ];
        let (members, _) = walk_dependencies(&roots).unwrap();
        let captured = capture_dependencies(
            &LiveFacts::new(),
            roots,
            members,
            (directory.path().join("out"), Vec::new()),
            None,
        )
        .unwrap();
        (directory, captured)
    }

    #[test]
    fn retained_dependencies_preserve_first_use_roots_and_exact_complete_artifacts() {
        let (_directory, captured) = retained_dependency_fixture();
        let retained = captured.retained_artifacts(|| false).unwrap();
        assert_eq!(
            retained
                .iter()
                .map(|(path, artifact)| (path.clone(), artifact.bytes().to_vec()))
                .collect::<Vec<_>>(),
            [
                (
                    "dependencies/0001/libmiddle.rmeta".into(),
                    vec![0, 255, 10, 128],
                ),
                (
                    "dependencies/0001/libtransitive.rmeta".into(),
                    b"transitive metadata".to_vec(),
                ),
                (
                    "dependencies/0002/libarchive.rlib".into(),
                    b"complete archive object bytes".to_vec(),
                ),
                (
                    "dependencies/0002/libarchive.rmeta".into(),
                    b"archive metadata only".to_vec(),
                ),
            ]
        );
        // Acquisition owns the bytes: a later source mutation cannot change
        // this upload, and cannot obtain another upload under the original key.
        std::fs::write(
            &captured.directories[2].artifacts[0].path,
            b"changed archive object bytes",
        )
        .unwrap();
        assert_eq!(retained[2].1.bytes(), b"complete archive object bytes");
        assert!(captured.retained_artifacts(|| false).is_err());
    }

    #[test]
    fn empty_metadata_keeps_its_generation_transport_bytes_and_output_alias_fence() {
        use rabs_key::live_dependency::is_empty_metadata_artifact;

        for mutation in ["filled", "replaced", "symlink", "output-alias"] {
            let directory = tempfile::tempdir().unwrap();
            let root = directory.path().join("deps");
            std::fs::create_dir(&root).unwrap();
            let empty = root.join("libchecked_binary.rmeta");
            std::fs::write(&empty, b"").unwrap();
            std::fs::write(root.join("libdependency.rmeta"), b"real metadata").unwrap();
            let roots = vec![(root.clone(), vec!["libcurrent.rmeta".into()], Vec::new())];
            let output = (root.clone(), vec!["libcurrent.rmeta".into()]);
            let (members, _) = walk_dependencies(&roots).unwrap();
            let observed =
                capture_dependencies(&LiveFacts::new(), roots, members, output, None).unwrap();
            let candidates = observed.candidate_generations().unwrap();
            assert_eq!(candidates.len(), 2);
            assert_eq!(candidates[0].0, empty);
            assert_eq!(candidates[0].1.size(), 0);
            assert!(is_empty_metadata_artifact(
                empty.to_str().unwrap(),
                &candidates[0].2,
            ));
            let retained = observed.retained_artifacts(|| false).unwrap();
            assert_eq!(retained.len(), 2);
            assert_eq!(retained[0].0, "dependencies/0000/libchecked_binary.rmeta");
            assert!(retained[0].1.bytes().is_empty());
            assert_eq!(retained[1].1.bytes(), b"real metadata");
            match mutation {
                "filled" => std::fs::write(&empty, b"new unregistered crate bytes").unwrap(),
                "replaced" => {
                    std::fs::rename(&empty, root.join("old-placeholder")).unwrap();
                    std::fs::write(&empty, b"").unwrap();
                }
                "symlink" => {
                    std::fs::rename(&empty, root.join("old-placeholder")).unwrap();
                    std::os::unix::fs::symlink("old-placeholder", &empty).unwrap();
                }
                _ => std::fs::hard_link(&empty, root.join("libcurrent.rmeta")).unwrap(),
            }
            if mutation == "output-alias" {
                let (current_members, _) = walk_dependencies(&observed.roots).unwrap();
                assert!(matches!(
                    capture_dependencies(
                        &LiveFacts::new(),
                        observed.roots.clone(),
                        current_members,
                        observed.output.clone(),
                        None,
                    ),
                    Err(FactsMiss::Refused(reason)) if reason.contains("aliases a declared output")
                ));
            }
            assert!(observed.verify_unchanged().is_err(), "{mutation}");
            assert!(observed.candidate_generations().is_err(), "{mutation}");
            assert!(observed.retained_artifacts(|| false).is_err(), "{mutation}");
            assert!(retained[0].1.bytes().is_empty(), "sealed bytes changed");
        }
    }

    #[test]
    fn overlapping_dependency_actions_reuse_bytes_while_each_inventory_stays_exact() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("deps");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("libfirst.rmeta"), b"first real dependency bytes").unwrap();
        let facts = LiveFacts::new();
        let roots = vec![(root.clone(), Vec::new(), Vec::new())];
        let capture = |output: &str| {
            let (members, _) = walk_dependencies(&roots).unwrap();
            capture_dependencies(
                &facts,
                roots.clone(),
                members,
                (directory.path().join(output), Vec::new()),
                None,
            )
            .unwrap()
        };
        let first = capture("first-output");
        let retained = first.retained_artifacts(|| false).unwrap();
        let different_output = capture("second-output");
        let reused = different_output.retained_artifacts(|| false).unwrap();
        assert!(Arc::ptr_eq(&retained[0].1, &reused[0].1));

        // Cargo can finish another crate before the next action observes its
        // search directory. Only that fresh inventory may include the new file.
        std::fs::write(root.join("libsecond.rmeta"), b"new real dependency bytes").unwrap();
        assert!(first.retained_artifacts(|| false).is_err());
        let later = capture("third-output");
        let extended = later.retained_artifacts(|| false).unwrap();
        assert_eq!(extended.len(), 2);
        assert!(Arc::ptr_eq(&retained[0].1, &extended[0].1));
        assert_eq!(extended[1].1.bytes(), b"new real dependency bytes");
    }

    #[test]
    fn warm_artifact_reuse_keeps_the_final_complete_inventory_fence() {
        let (directory, captured) = retained_dependency_fixture();
        let warm = captured.retained_artifacts(|| false).unwrap();
        let first = Arc::clone(&warm[0].1);
        let owners = Arc::strong_count(&first);
        let changed = std::cell::Cell::new(false);
        let result = captured.retained_artifacts(|| {
            // A temporary cache-hit lease proves acquisition has crossed its
            // first inventory fence. The original artifact itself stays intact.
            if Arc::strong_count(&first) > owners && !changed.replace(true) {
                std::fs::write(
                    directory.path().join("z-first/libnew.rmeta"),
                    b"new candidate during a warm acquisition",
                )
                .unwrap();
            }
            false
        });
        assert!(changed.get());
        assert!(result.unwrap_err().contains("candidates changed"));
        assert_eq!(first.bytes(), [0, 255, 10, 128]);
    }

    #[test]
    fn retained_dependencies_require_key_facts_to_match_the_observed_inventory() {
        for corruption in 0..3 {
            let (_directory, mut captured) = retained_dependency_fixture();
            // A warm object must not hide corruption of the action's facts.
            let _warm = captured.retained_artifacts(|| false).unwrap();
            match corruption {
                0 => {
                    captured.directories[1].artifacts[0].content_digest =
                        compute("rabs.test.v1", b"not the candidate content identity")
                }
                1 => {
                    captured.directories[1].artifacts[0].path = "/unobserved/libother.rmeta".into()
                }
                2 => {
                    captured.directories[1].artifacts.pop();
                }
                _ => unreachable!(),
            }
            assert!(
                captured.retained_artifacts(|| false).is_err(),
                "altered key facts must not authorize an upload: {corruption}"
            );
        }
    }

    #[test]
    fn retained_dependencies_refuse_new_candidates_or_replaced_roots() {
        for replace_root in [false, true] {
            let (directory, captured) = retained_dependency_fixture();
            let _warm = captured.retained_artifacts(|| false).unwrap();
            let root = directory.path().join("z-first");
            if replace_root {
                let moved = directory.path().join("retained-original");
                std::fs::rename(&root, &moved).unwrap();
                std::os::unix::fs::symlink(&moved, &root).unwrap();
            } else {
                std::fs::write(root.join("libnew.rmeta"), b"new transitive candidate").unwrap();
            }
            assert!(captured.retained_artifacts(|| false).is_err());
        }
    }

    #[test]
    fn dependency_candidates_revalidate_content_membership_and_root_type() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("deps");
        std::fs::create_dir(&root).unwrap();
        let artifact = root.join("libdep.rmeta");
        std::fs::write(&artifact, b"first").unwrap();
        std::fs::write(root.join("dep.d"), b"arbitrary dep-info placement").unwrap();
        let roots = vec![(root.clone(), vec!["libcurrent.rmeta".into()], Vec::new())];
        let memo = LiveFacts::new();
        let capture = || {
            let (members, _) = walk_dependencies(&roots).unwrap();
            capture_dependencies(
                &memo,
                roots.clone(),
                members,
                (root.clone(), vec!["libcurrent.rmeta".into()]),
                None,
            )
            .unwrap()
        };
        let first = capture();
        // Dep-info is never opened as a crate: it is neither listed nor keyed.
        assert_eq!(first.directories[0].artifacts.len(), 1);
        // This invocation's exact declared outputs may appear while executing.
        std::fs::write(root.join("libcurrent.rmeta"), b"new output").unwrap();
        first.verify_unchanged().unwrap();
        std::fs::remove_file(root.join("dep.d")).unwrap();
        first.verify_unchanged().unwrap();
        std::fs::write(&artifact, b"other").unwrap();
        assert!(first.verify_unchanged().is_err());
        let changed = capture();
        assert_ne!(
            changed.directories[0].artifacts,
            first.directories[0].artifacts
        );
        std::fs::write(root.join("libtransitive.rlib"), b"another candidate").unwrap();
        assert!(changed.verify_unchanged().is_err());
        let added = capture();
        assert_eq!(added.directories[0].artifacts.len(), 2);
        // Move the SAME member inodes behind a root symlink: warm facts must
        // refuse, even though every candidate signature would still match.
        let moved = dir.path().join("moved");
        std::fs::rename(&root, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &root).unwrap();
        assert!(added.verify_unchanged().is_err());
        assert!(walk_dependencies(&roots).is_err());
    }

    #[test]
    fn dynamic_candidates_refuse_new_and_previously_observed_dependency_closures() {
        for name in ["libderive-1111.so", "libderive-2222.dylib"] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().to_path_buf();
            std::fs::write(root.join("libdep-0123.rmeta"), b"metadata").unwrap();
            let roots = vec![(root.clone(), Vec::new(), Vec::new())];
            let (members, _) = walk_dependencies(&roots).unwrap();
            let captured = capture_dependencies(
                &LiveFacts::new(),
                roots.clone(),
                members,
                (dir.path().join("out"), Vec::new()),
                None,
            )
            .unwrap();
            // No explicit dynamic extern is necessary: a normal metadata
            // dependency may reexport this macro to the current consumer.
            std::fs::write(root.join(name), b"proc macro").unwrap();
            assert!(
                walk_dependencies(&roots)
                    .unwrap_err()
                    .contains("untracked transitive procedural macro"),
                "{name}"
            );
            assert!(captured.verify_unchanged().is_err(), "{name}");
            assert!(captured.retained_artifacts(|| false).is_err(), "{name}");
        }
    }

    #[test]
    fn dependency_candidates_refuse_unmodeled_crate_files_and_symlinks() {
        // Interface, static-library and unknown lib-prefixed candidates have
        // no argument-level proof that this admitted class cannot select them.
        for name in ["libnative.a", "libiface.rs", "libunknown"] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join(name), b"not a Rust candidate").unwrap();
            assert!(
                walk_dependencies(&vec![(dir.path().to_path_buf(), Vec::new(), Vec::new())])
                    .is_err(),
                "{name}"
            );
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("libnested.rlib")).unwrap();
        assert!(
            walk_dependencies(&vec![(dir.path().to_path_buf(), Vec::new(), Vec::new())]).is_err()
        );
        let dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("missing", dir.path().join("libalias.rmeta")).unwrap();
        assert!(
            walk_dependencies(&vec![(dir.path().to_path_buf(), Vec::new(), Vec::new())]).is_err()
        );
    }

    #[test]
    fn entries_the_crate_locator_never_opens_are_not_inputs() {
        // The scratch real Cargo leaves in a shared or pipelined dependency
        // directory while OTHER crates compile, observed on crates.io builds.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        std::fs::write(root.join("libdep-0123.rmeta"), b"metadata").unwrap();
        let roots = vec![(root.clone(), Vec::new(), Vec::new())];
        let (members, _) = walk_dependencies(&roots).unwrap();
        let captured = capture_dependencies(
            &LiveFacts::new(),
            roots.clone(),
            members.clone(),
            (dir.path().join("out"), Vec::new()),
            None,
        )
        .unwrap();
        std::fs::write(
            root.join("regex_syntax-0123.regex_syntax.ab12-cgu.13.rcgu.o"),
            b"codegen unit",
        )
        .unwrap();
        std::fs::create_dir(root.join("rmeta9POLSO")).unwrap();
        std::fs::write(root.join("rmeta9POLSO/full.rmeta"), b"in flight").unwrap();
        std::fs::write(root.join("serde_derive-0123.d"), b"dep-info").unwrap();
        std::fs::write(root.join("app-0123"), b"executable").unwrap();
        std::fs::create_dir(root.join(".tmpQx.temp-archive")).unwrap();
        assert_eq!(walk_dependencies(&roots).unwrap().0, members);
        captured.verify_unchanged().unwrap();
        // A crate the locator CAN open still changes the inputs.
        std::fs::write(root.join("libother-4567.rmeta"), b"other metadata").unwrap();
        assert!(
            captured
                .verify_unchanged()
                .unwrap_err()
                .contains("candidates changed")
        );
    }

    #[test]
    fn lib_prefixed_crate_scratch_does_not_invalidate_live_dependency_facts() {
        let (_dir, mut plan, _) = dependency_budget_fixture(&[17]);
        let facts = LiveFacts::new();
        let first = facts.dependencies(&plan).unwrap();
        let root = PathBuf::from(&plan.out_dir);
        for name in [
            "libc-a123.d",
            "libc-a123.libc.abcd-cgu.0.rcgu.o",
            "libloading-b234.libloading.ef01-cgu.1.rcgu.bc",
            "libm-c345.ll",
            "libm-c345.s",
            "libc-a123.libc.abcd-cgu.0.rcgu.dwo",
        ] {
            std::fs::write(root.join(name), b"not crate metadata").unwrap();
            first.verify_unchanged().unwrap();
            assert!(Arc::ptr_eq(&first, &facts.dependencies(&plan).unwrap()));
        }
        // This is not an own-output exemption: another operation with a
        // different output root sees exactly the same dependency candidates.
        plan.out_dir = root
            .parent()
            .unwrap()
            .join("other-output")
            .to_str()
            .unwrap()
            .into();
        let other = facts.dependencies(&plan).unwrap();
        assert_eq!(other.directories, first.directories);
        std::fs::write(root.join("libnew-4567.rmeta"), b"new candidate").unwrap();
        assert!(first.verify_unchanged().is_err());
        assert!(other.verify_unchanged().is_err());
    }

    #[test]
    fn scratch_suffixes_are_checked_before_following_any_filesystem_entry() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let dir = crate::test_util::private_tempdir();
        let root = dir.path();
        let roots = vec![(root.to_path_buf(), Vec::new(), Vec::new())];
        std::fs::write(root.join("libreal.rmeta"), b"metadata").unwrap();
        let before = walk_dependencies(&roots).unwrap();
        std::os::unix::fs::symlink("missing", root.join("libc-123.d")).unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(root.join("libc-123.o")).unwrap();
        std::fs::create_dir(root.join("libc-123.bc")).unwrap();
        let raw = OsString::from_vec(b"libc-\xff.d".to_vec());
        std::fs::write(root.join(raw), b"unrelated byte-path dep-info").unwrap();
        assert_eq!(walk_dependencies(&roots).unwrap(), before);
        // The same suffix embedded INSIDE a candidate must not hide it.
        std::os::unix::fs::symlink("missing", root.join("libc-123.d.rmeta")).unwrap();
        assert!(walk_dependencies(&roots).is_err());
    }

    #[test]
    fn lib_prefixed_scratch_does_not_spend_the_crate_candidate_quota() {
        let dir = tempfile::tempdir().unwrap();
        for index in 0..=MAX_DEPENDENCY_FILES {
            std::fs::write(dir.path().join(format!("libc-{index}.d")), b"scratch").unwrap();
        }
        std::fs::write(dir.path().join("libreal.rmeta"), b"metadata").unwrap();
        let roots = vec![(dir.path().to_path_buf(), Vec::new(), Vec::new())];
        let (members, bytes) =
            walk_dependencies(&roots).expect("scratch count is not the candidate count");
        assert_eq!(members[0].len(), 1);
        assert_eq!(members[0][0].0, "libreal.rmeta");
        assert_eq!(bytes, 8);
    }

    #[test]
    fn scratch_exemption_does_not_widen_the_admitted_crate_formats() {
        for name in [
            "libnative.a",
            "libiface.rs",
            "libunknown",
            "libfoo.d.rmeta",
            "libfoo.o.rlib",
            "libfoo.dwo.so",
            "libfoo.bc.dylib",
        ] {
            assert!(crate_locator_may_open(std::ffi::OsStr::new(name)), "{name}");
        }
        for name in ["libunknown", "libnative.a", "libiface.rs", "libfoo.d.rmeta"] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir(dir.path().join(name)).unwrap();
            assert!(
                walk_dependencies(&vec![(dir.path().to_path_buf(), Vec::new(), Vec::new())])
                    .is_err()
            );
        }
    }

    #[test]
    fn a_pipelined_rlib_is_shadowed_by_its_metadata_and_stale_pairs_refuse() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let roots = vec![(root.clone(), Vec::new(), Vec::new())];
        let rmeta = root.join("libdep-0123.rmeta");
        std::fs::write(&rmeta, b"metadata").unwrap();
        let (before, _) = walk_dependencies(&roots).unwrap();
        let captured = capture_dependencies(
            &LiveFacts::new(),
            roots.clone(),
            before.clone(),
            (dir.path().join("out"), Vec::new()),
            None,
        )
        .unwrap();
        // rustc finishes the dependency's codegen while its dependent runs:
        // the library compile only ever reads the metadata, so nothing moved.
        std::thread::sleep(Duration::from_millis(5));
        std::fs::write(root.join("libdep-0123.rlib"), b"archive").unwrap();
        assert_eq!(walk_dependencies(&roots).unwrap().0, before);
        captured.verify_unchanged().unwrap();
        assert_eq!(captured.directories[0].artifacts.len(), 1);

        // Metadata rewritten AFTER the archive: the pair is from two compiles.
        std::thread::sleep(Duration::from_millis(5));
        std::fs::write(&rmeta, b"newer metadata").unwrap();
        assert!(
            walk_dependencies(&roots)
                .unwrap_err()
                .contains("older than its metadata")
        );

        // The locator skips an empty rmeta, so the archive is the candidate.
        std::fs::write(&rmeta, b"").unwrap();
        std::fs::write(root.join("libdep-0123.rlib"), b"archive").unwrap();
        let (members, _) = walk_dependencies(&roots).unwrap();
        let names: Vec<_> = members[0].iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["libdep-0123.rlib", "libdep-0123.rmeta"]);

        // Without any metadata sibling the archive is keyed like before.
        let lone = tempfile::tempdir().unwrap();
        std::fs::write(lone.path().join("libsolo-89.rlib"), b"archive").unwrap();
        let (members, _) =
            walk_dependencies(&vec![(lone.path().to_path_buf(), Vec::new(), Vec::new())]).unwrap();
        assert_eq!(members[0].len(), 1);
    }

    fn require_archive(plan: &mut DependencyActionPlan, path: &Path) {
        use rabs_key::extern_resolution::DependencyArtifactKind;
        use rabs_key::live_dependency::PlannedExtern;
        let path = path.to_str().unwrap().to_owned();
        plan.invocation
            .externs
            .push(("upstream".into(), Some(path.clone())));
        plan.externs.push(PlannedExtern::File {
            name: "upstream".into(),
            path,
            kind: DependencyArtifactKind::Rlib,
        });
    }

    fn dependency_archive_pair(root: &Path, archive_time: u64) -> PathBuf {
        let metadata = root.join("libupstream-0123.rmeta");
        let archive = root.join("libupstream-0123.rlib");
        std::fs::write(&metadata, b"metadata").unwrap();
        std::fs::write(&archive, b"archive-v1").unwrap();
        // Explicit ordering, not a filesystem-resolution-sensitive sleep.
        for (path, seconds) in [(&metadata, 20), (&archive, archive_time)] {
            std::fs::File::open(path)
                .unwrap()
                .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(seconds))
                .unwrap();
        }
        archive
    }

    #[test]
    fn exact_extern_archives_are_never_replaced_by_a_metadata_sibling() {
        for archive_time in [10, 30] {
            let (_dir, mut plan, _) = dependency_budget_fixture(&[]);
            let archive = dependency_archive_pair(Path::new(&plan.out_dir), archive_time);
            require_archive(&mut plan, &archive);
            let facts = LiveFacts::new();
            let captured = facts
                .dependencies(&plan)
                .expect("exact rlib remains an input");
            let candidates = &captured.directories[0].artifacts;
            assert_eq!(candidates.len(), 2);
            assert_eq!(candidates[0].path, archive.to_str().unwrap());
            assert_eq!(
                candidates[0].content_digest,
                digest_stable(&archive).unwrap().1
            );
            captured.verify_unchanged().unwrap();
            std::fs::write(&archive, b"archive-v2").unwrap();
            assert!(captured.verify_unchanged().is_err());
            let changed = facts.dependencies(&plan).unwrap();
            assert_ne!(
                changed.directories[0].artifacts,
                captured.directories[0].artifacts
            );
        }
    }

    #[test]
    fn metadata_projection_and_exact_archive_consumption_keep_separate_memos() {
        let (_dir, plan, _) = dependency_budget_fixture(&[]);
        let archive = dependency_archive_pair(Path::new(&plan.out_dir), 30);
        let facts = LiveFacts::new();
        let projected = facts.dependencies(&plan).unwrap();
        assert_eq!(projected.directories[0].artifacts.len(), 1);
        let mut exact = plan.clone();
        require_archive(&mut exact, &archive);
        let full = facts.dependencies(&exact).unwrap();
        assert_eq!(full.directories[0].artifacts.len(), 2);
        assert!(!Arc::ptr_eq(&projected, &full));
        assert!(Arc::ptr_eq(&projected, &facts.dependencies(&plan).unwrap()));
        std::fs::write(&archive, b"a later completed archive").unwrap();
        projected.verify_unchanged().unwrap();
        assert!(full.verify_unchanged().is_err());
        assert!(Arc::ptr_eq(&projected, &facts.dependencies(&plan).unwrap()));
    }

    #[test]
    fn explicit_archive_selection_is_scoped_to_its_real_directory() {
        let (dir, mut plan, _) = dependency_budget_fixture(&[]);
        let first = dependency_archive_pair(Path::new(&plan.out_dir), 30);
        let other = dir.path().join("other-dependencies");
        std::fs::create_dir(&other).unwrap();
        let second = dependency_archive_pair(&other, 30);
        plan.dependency_dirs.push(other.to_str().unwrap().into());
        require_archive(&mut plan, &first);
        let facts = LiveFacts::new();
        let captured = facts.dependencies(&plan).unwrap();
        assert_eq!(captured.directories[0].artifacts.len(), 2);
        assert_eq!(captured.directories[1].artifacts.len(), 1);
        std::fs::write(&second, b"unconsumed archive replacement").unwrap();
        captured.verify_unchanged().unwrap();
        std::fs::write(&first, b"consumed archive replacement").unwrap();
        assert!(captured.verify_unchanged().is_err());
    }

    #[test]
    fn a_projected_capture_reservation_cannot_hide_an_explicit_archive_request() {
        let (_dir, mut plan, _) = dependency_budget_fixture(&[]);
        let archive = dependency_archive_pair(Path::new(&plan.out_dir), 30);
        let facts = LiveFacts::new();
        let projected = dependency_observation(&plan);
        let owner = dependency_reservation(&facts, &projected);
        require_archive(&mut plan, &archive);
        let captured = facts.dependencies(&plan).expect("distinct input selection");
        assert_eq!(captured.directories[0].artifacts.len(), 2);
        drop(owner);
        assert!(Arc::ptr_eq(&captured, &facts.dependencies(&plan).unwrap()));
    }

    #[test]
    fn explicit_archives_spend_the_actual_cold_byte_and_total_inventory_budgets() {
        for size in [SYNCHRONOUS_PACKAGE_BYTES + 1, MAX_DEPENDENCY_BYTES + 1] {
            let (_dir, mut plan, _) = dependency_budget_fixture(&[]);
            let archive = dependency_archive_pair(Path::new(&plan.out_dir), 30);
            std::fs::File::options()
                .write(true)
                .open(&archive)
                .unwrap()
                .set_len(size)
                .unwrap();
            let facts = LiveFacts::new();
            *facts.warming.lock().unwrap() = MAX_WARMING;
            assert_eq!(
                facts.dependencies(&plan).unwrap().directories[0]
                    .artifacts
                    .len(),
                1
            );
            require_archive(&mut plan, &archive);
            if size > MAX_DEPENDENCY_BYTES {
                assert!(matches!(
                    facts.dependencies(&plan),
                    Err(FactsMiss::Refused(reason)) if reason.contains("bytes exceed")
                ));
            } else {
                assert!(matches!(facts.dependencies(&plan), Err(FactsMiss::Pending)));
                let sig = lstat_regular(&archive).unwrap();
                assert!(!facts.files.lock().unwrap().entries.contains_key(&sig));
                facts.file_digest(&archive).unwrap();
                assert_eq!(
                    facts.dependencies(&plan).unwrap().directories[0]
                        .artifacts
                        .len(),
                    2
                );
            }
        }
    }

    #[test]
    fn exact_archive_capture_still_rejects_output_aliases_and_replaced_roots() {
        let (dir, mut plan, _) = dependency_budget_fixture(&[]);
        let archive = dependency_archive_pair(Path::new(&plan.out_dir), 30);
        require_archive(&mut plan, &archive);
        let facts = LiveFacts::new();
        let captured = facts.dependencies(&plan).unwrap();
        let output = Path::new(&plan.out_dir).join(&plan.output_names()[0]);
        std::fs::hard_link(&archive, output).unwrap();
        assert!(matches!(
            facts.dependencies(&plan),
            Err(FactsMiss::Refused(reason)) if reason.contains("aliases a declared output")
        ));
        assert!(captured.verify_unchanged().is_err());
        let root = PathBuf::from(&plan.out_dir);
        let retained = dir.path().join("retained-dependencies");
        std::fs::rename(&root, &retained).unwrap();
        std::os::unix::fs::symlink(retained, &root).unwrap();
        assert!(captured.verify_unchanged().is_err());
        assert!(facts.dependencies(&plan).is_err());
    }

    #[test]
    fn dependency_candidates_refuse_physical_output_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let real_parent = dir.path().join("real");
        let dependencies = real_parent.join("deps");
        let out = dir.path().join("out");
        std::fs::create_dir_all(&dependencies).unwrap();
        std::fs::create_dir(&out).unwrap();
        std::fs::write(dependencies.join("libdep.rlib"), b"dependency bytes").unwrap();
        let roots = vec![(dependencies.clone(), Vec::new(), Vec::new())];
        let output = (out.clone(), vec!["libcurrent.rlib".into()]);
        let (members, _) = walk_dependencies(&roots).unwrap();
        let captured =
            capture_dependencies(&LiveFacts::new(), roots, members, output, None).unwrap();
        captured.verify_unchanged().unwrap();
        // An alias created after keying must also refuse at pre-hit / completion.
        std::fs::hard_link(
            dependencies.join("libdep.rlib"),
            out.join("libcurrent.rlib"),
        )
        .unwrap();
        assert!(
            captured
                .verify_unchanged()
                .unwrap_err()
                .contains("aliases a declared output")
        );

        // The root itself is not a symlink; its parent is. Lexically disjoint
        // roots still identify the same real directory and cannot be input/output.
        let alias_parent = dir.path().join("alias");
        std::os::unix::fs::symlink(&real_parent, &alias_parent).unwrap();
        let alias_roots = vec![(alias_parent.join("deps"), Vec::new(), Vec::new())];
        let (members, _) = walk_dependencies(&alias_roots).unwrap();
        assert!(
            reject_dependency_output_aliases(&alias_roots, &members, &(dependencies, Vec::new()))
                .unwrap_err()
                .contains("aliases the output directory")
        );
    }

    #[test]
    fn dependency_roots_are_bound_by_identity_not_generation() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("dependency");
        let out = dir.path().join("out");
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(&out).unwrap();
        std::fs::write(root.join("libstable.rlib"), b"stable").unwrap();
        let roots = vec![(root.clone(), Vec::new(), Vec::new())];
        let (members, _) = walk_dependencies(&roots).unwrap();
        let captured = capture_dependencies(
            &LiveFacts::new(),
            roots.clone(),
            members.clone(),
            (out, Vec::new()),
            None,
        )
        .unwrap();
        // Scratch churn bumps the directory generation; it is not an input.
        std::fs::write(root.join("stable-0.stable.1-cgu.0.rcgu.o"), b"o").unwrap();
        std::fs::remove_file(root.join("stable-0.stable.1-cgu.0.rcgu.o")).unwrap();
        captured.verify_unchanged().unwrap();
        // Deliberately NOT detected any more: a crate-named file renamed in
        // and out again between two walks. rustc and Cargo never do this
        // (they rename finished crates into place and keep them for the
        // build); binding the generation instead refused every pipelined
        // compile whose dependency was still writing codegen units.
        let outside = dir.path().join("transient.rmeta");
        std::fs::write(&outside, b"transient candidate").unwrap();
        std::fs::rename(&outside, root.join("libtransient.rmeta")).unwrap();
        std::fs::rename(root.join("libtransient.rmeta"), &outside).unwrap();
        captured.verify_unchanged().unwrap();
        // The same path naming a DIFFERENT directory is still refused, even
        // when it holds the very same candidate inode.
        let moved = dir.path().join("moved");
        std::fs::rename(&root, &moved).unwrap();
        std::fs::create_dir(&root).unwrap();
        std::fs::rename(moved.join("libstable.rlib"), root.join("libstable.rlib")).unwrap();
        assert_eq!(
            walk_dependencies(&roots).unwrap().0[0][0].0,
            "libstable.rlib"
        );
        assert!(
            captured
                .verify_unchanged()
                .unwrap_err()
                .contains("was replaced")
        );
    }

    #[test]
    fn stable_reads_bind_identity_and_memo_revalidates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libdep.rmeta");
        std::fs::write(&path, b"first").unwrap();
        let facts = LiveFacts::new();
        let first = facts.file_digest(&path).unwrap();
        assert_eq!(facts.file_digest(&path).unwrap(), first);
        let (_, bytes) = read_stable(&path, 1024).unwrap();
        assert_eq!(bytes, b"first");
        assert!(read_stable(&path, 2).is_err());
        // Same length, new content: the memo must not answer stale.
        std::fs::write(&path, b"other").unwrap();
        assert_ne!(facts.file_digest(&path).unwrap(), first);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(facts.file_digest(&link).is_err());
    }

    #[test]
    fn package_capture_covers_the_complete_tree_and_detects_change() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("itoa-1.0.15");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("Cargo.toml"), b"[package]\n").unwrap();
        std::fs::write(root.join("src/lib.rs"), b"pub fn f() {}\n").unwrap();
        let facts = LiveFacts::new();
        let captured = facts
            .package(&root, DependencySourceKind::RegistryPackage, None)
            .unwrap();
        assert_eq!(
            captured
                .snapshot
                .file_bytes(PACKAGE_ROOT, "src/lib.rs")
                .unwrap(),
            b"pub fn f() {}\n"
        );
        assert!(Arc::ptr_eq(
            &captured,
            &facts
                .package(&root, DependencySourceKind::RegistryPackage, None)
                .unwrap()
        ));
        captured.verify_unchanged(&root).unwrap();
        assert!(captured.source_env_reads.is_empty());
        // Any captured file may be include!d: every one is scanned.
        std::fs::write(
            root.join("src/extra.rs"),
            b"const V: Option<&str> = option_env!(\"ITOA_FLAVOR\");\n",
        )
        .unwrap();
        std::fs::write(root.join("table.in"), b"env!(\"TABLE_SEED\")").unwrap();
        assert!(captured.verify_unchanged(&root).is_err());
        let rescanned = facts
            .package(&root, DependencySourceKind::RegistryPackage, None)
            .unwrap();
        assert!(!Arc::ptr_eq(&captured, &rescanned));
        assert_eq!(rescanned.source_env_reads, ["ITOA_FLAVOR", "TABLE_SEED"]);
        std::os::unix::fs::symlink("lib.rs", root.join("src/alias.rs")).unwrap();
        assert!(matches!(
            facts.package(&root, DependencySourceKind::RegistryPackage, None),
            Err(FactsMiss::Refused(_))
        ));
    }

    fn write_git_checkout(root: &Path) {
        std::fs::create_dir_all(root.join("crates/dep/src")).unwrap();
        std::fs::create_dir_all(root.join(".git/objects")).unwrap();
        std::fs::write(root.join("Cargo.toml"), b"[workspace]\n").unwrap();
        std::fs::write(root.join("crates/dep/Cargo.toml"), b"[package]\n").unwrap();
        std::fs::write(
            root.join("crates/dep/src/lib.rs"),
            b"pub const README: &str = include_str!(\"../../../README.md\");\n",
        )
        .unwrap();
        std::fs::write(root.join("README.md"), b"first\n").unwrap();
        std::fs::write(root.join(".git/config"), b"private repository metadata\n").unwrap();
        // Traversing metadata would encounter an unsupported member. The
        // source walk must prune `.git` before inspecting its children.
        std::os::unix::fs::symlink("missing-object", root.join(".git/objects/link")).unwrap();
    }

    #[test]
    fn git_capture_never_reads_metadata_and_metadata_edits_preserve_the_memo() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("checkout");
        write_git_checkout(&root);
        let facts = LiveFacts::new();
        let captured = facts
            .package(&root, DependencySourceKind::GitCheckout, None)
            .unwrap();
        assert_eq!(captured.source_kind, DependencySourceKind::GitCheckout);
        assert_eq!(captured.files.len(), 4);
        assert!(
            captured
                .files
                .iter()
                .all(|(path, _, _)| path != ".git" && !path.starts_with(".git/"))
        );
        assert!(
            captured
                .snapshot
                .manifest(PACKAGE_ROOT)
                .unwrap()
                .members
                .keys()
                .all(|path| path != ".git" && !path.starts_with(".git/"))
        );
        assert!(
            captured
                .snapshot
                .file_bytes(PACKAGE_ROOT, ".git/config")
                .is_none()
        );

        std::fs::write(root.join(".git/config"), b"changed private metadata\n").unwrap();
        std::fs::write(root.join(".git/index"), b"new metadata\n").unwrap();
        captured.verify_unchanged(&root).unwrap();
        assert!(Arc::ptr_eq(
            &captured,
            &facts
                .package(&root, DependencySourceKind::GitCheckout, None)
                .unwrap()
        ));

        // A strict registry request for this same physical root must not
        // inherit the Git cache's permission to omit metadata.
        assert!(matches!(
            facts.package(&root, DependencySourceKind::RegistryPackage, None),
            Err(FactsMiss::Refused(_))
        ));
        assert!(Arc::ptr_eq(
            &captured,
            &facts
                .package(&root, DependencySourceKind::GitCheckout, None)
                .unwrap()
        ));
    }

    #[test]
    fn git_capture_binds_dirty_sibling_bytes_and_new_checkout_members() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("checkout");
        write_git_checkout(&root);
        let facts = LiveFacts::new();
        let captured = facts
            .package(&root, DependencySourceKind::GitCheckout, None)
            .unwrap();
        let file_digest = |capture: &PackageFacts, relative: &str| {
            capture
                .files
                .iter()
                .find(|(path, _, _)| path == relative)
                .unwrap()
                .1
                .clone()
        };
        let original = file_digest(&captured, "README.md");
        assert_eq!(
            captured.snapshot.file_bytes(PACKAGE_ROOT, "README.md"),
            Some(b"first\n".as_slice())
        );

        // The package lives at crates/dep, but its whole checkout is the
        // source closure. A same-length dirty sibling edit changes bytes
        // without changing the Cargo revision directory's name.
        std::fs::write(root.join("README.md"), b"other\n").unwrap();
        assert!(captured.verify_unchanged(&root).is_err());
        let dirty = facts
            .package(&root, DependencySourceKind::GitCheckout, None)
            .unwrap();
        assert!(!Arc::ptr_eq(&captured, &dirty));
        assert_ne!(file_digest(&dirty, "README.md"), original);
        assert_eq!(
            captured.snapshot.file_bytes(PACKAGE_ROOT, "README.md"),
            Some(b"first\n".as_slice()),
            "the admitted snapshot retains its original bytes"
        );
        std::fs::write(root.join("README.md"), b"first\n").unwrap();
        assert!(dirty.verify_unchanged(&root).is_err());
        let restored = facts
            .package(&root, DependencySourceKind::GitCheckout, None)
            .unwrap();
        assert_eq!(file_digest(&restored, "README.md"), original);

        std::fs::write(root.join("crates/new.rs"), b"// untracked input\n").unwrap();
        assert!(restored.verify_unchanged(&root).is_err());
        let added = facts
            .package(&root, DependencySourceKind::GitCheckout, None)
            .unwrap();
        assert_eq!(added.files.len(), restored.files.len() + 1);
        assert_eq!(
            added.snapshot.file_bytes(PACKAGE_ROOT, "crates/new.rs"),
            Some(b"// untracked input\n".as_slice())
        );
    }

    #[test]
    fn identical_source_trees_keep_distinct_capture_policy_memos() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("lib.rs"), b"pub fn f() {}\n").unwrap();
        let facts = LiveFacts::new();
        let git = facts
            .package(dir.path(), DependencySourceKind::GitCheckout, None)
            .unwrap();
        let registry = facts
            .package(dir.path(), DependencySourceKind::RegistryPackage, None)
            .unwrap();
        assert_eq!(git.files, registry.files);
        assert!(!Arc::ptr_eq(&git, &registry));
        assert_eq!(git.source_kind, DependencySourceKind::GitCheckout);
        assert_eq!(registry.source_kind, DependencySourceKind::RegistryPackage);
        assert!(Arc::ptr_eq(
            &git,
            &facts
                .package(dir.path(), DependencySourceKind::GitCheckout, None)
                .unwrap()
        ));
        assert!(Arc::ptr_eq(
            &registry,
            &facts
                .package(dir.path(), DependencySourceKind::RegistryPackage, None)
                .unwrap()
        ));
    }

    #[test]
    fn warm_package_and_verification_refuse_a_symlink_to_the_same_member_inodes() {
        for source_kind in [
            DependencySourceKind::RegistryPackage,
            DependencySourceKind::GitCheckout,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("source");
            std::fs::create_dir_all(root.join("src")).unwrap();
            std::fs::write(root.join("src/lib.rs"), b"pub fn f() {}\n").unwrap();
            let facts = LiveFacts::new();
            let captured = facts.package(&root, source_kind, None).unwrap();
            let (members, _) = walk_package(&root, source_kind).unwrap();

            let moved = dir.path().join("another-parent/source");
            std::fs::create_dir_all(moved.parent().unwrap()).unwrap();
            std::fs::rename(&root, &moved).unwrap();
            std::os::unix::fs::symlink(&moved, &root).unwrap();
            assert_eq!(
                walk_package(&moved, source_kind).unwrap().0,
                members,
                "the symlink points at precisely the original member identities"
            );
            assert!(matches!(
                facts.package(&root, source_kind, None),
                Err(FactsMiss::Refused(reason)) if reason.contains("root is not a real directory")
            ));
            assert!(
                captured
                    .verify_unchanged(&root)
                    .unwrap_err()
                    .contains("root is not a real directory")
            );
        }
    }

    #[test]
    fn git_metadata_file_or_link_is_pruned_but_other_exclusions_still_refuse() {
        for metadata_is_link in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("lib.rs"), b"pub fn f() {}\n").unwrap();
            if metadata_is_link {
                std::os::unix::fs::symlink("absent", dir.path().join(".git")).unwrap();
            } else {
                std::fs::write(dir.path().join(".git"), b"gitdir: private-location\n").unwrap();
            }
            let facts = LiveFacts::new();
            let captured = facts
                .package(dir.path(), DependencySourceKind::GitCheckout, None)
                .unwrap();
            assert_eq!(captured.files.len(), 1);
            assert!(captured.snapshot.file_bytes(PACKAGE_ROOT, ".git").is_none());
            assert!(matches!(
                facts.package(dir.path(), DependencySourceKind::RegistryPackage, None),
                Err(FactsMiss::Refused(_))
            ));
        }

        for excluded in ["target/generated.rs", ".package-cache", ".env", "alias.rs"] {
            let dir = tempfile::tempdir().unwrap();
            write_git_checkout(dir.path());
            let path = dir.path().join(excluded);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            if excluded == "alias.rs" {
                std::os::unix::fs::symlink("README.md", &path).unwrap();
            } else {
                std::fs::write(&path, b"excluded bytes\n").unwrap();
            }
            assert!(
                matches!(
                    LiveFacts::new().package(dir.path(), DependencySourceKind::GitCheckout, None),
                    Err(FactsMiss::Refused(_))
                ),
                "Git capture must still refuse {excluded}"
            );
        }
    }

    // A scripted version/sysroot probe over real filesystem inputs. This
    // exercises toolchain observation, not a real compiler or cache hit.
    pub(super) fn toolchain_fixture() -> (tempfile::TempDir, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        // Short paths also fit macOS's smaller Unix-domain socket address.
        let dir = tempfile::Builder::new()
            .prefix("rt-")
            .tempdir_in("/tmp")
            .unwrap();
        let root = dir.path().join("toolchain");
        for relative in [
            "bin",
            "lib/rustlib/test-host/lib/self-contained",
            "lib/rustlib/future-target",
        ] {
            std::fs::create_dir_all(root.join(relative)).unwrap();
        }
        std::fs::write(root.join("lib/libdriver.so"), b"runtime-v1").unwrap();
        std::fs::write(
            root.join("lib/rustlib/test-host/lib/libcore.rlib"),
            b"core-v1",
        )
        .unwrap();
        std::fs::write(
            root.join("lib/rustlib/test-host/lib/self-contained/crt.o"),
            b"startup-v1",
        )
        .unwrap();
        let compiler = root.join("bin/rustc");
        std::fs::write(
            &compiler,
            br#"#!/bin/sh
root=${0%/bin/rustc}
if [ -n "${RABS_TEST_LOG:-}" ]; then
    printf 'probe\n' >> "$RABS_TEST_LOG"
fi
case "$*" in
    '-vV')
        case "${RABS_TEST_MUTATE:-}" in
            add) printf 'new\n' > "$root/lib/rustlib/test-host/lib/libinjected.rlib" ;;
            change) printf 'runtime-v2' > "$root/lib/libdriver.so" ;;
        esac
        printf 'rustc fixture\nhost: x86_64-unknown-linux-gnu\n'
        ;;
    '--print sysroot') printf '%s\n' "$root" ;;
    *) exit 64 ;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&compiler, std::fs::Permissions::from_mode(0o700)).unwrap();
        (dir, compiler)
    }

    #[test]
    fn complete_unchanged_toolchain_inputs_preserve_fact_identity() {
        let (_dir, compiler) = toolchain_fixture();
        let first = probe_toolchain(&compiler, &[]).unwrap();
        assert!(first.still_current());
        assert_eq!(first.inputs.runtime_libraries.len(), 1);
        assert_eq!(first.inputs.sysroot_files.len(), 2);
        assert_eq!(first.facts, probe_toolchain(&compiler, &[]).unwrap().facts);
        assert!(first.still_current());
    }

    #[test]
    fn binary_dep_info_sysroot_membership_uses_the_original_keyed_observation() {
        let (_dir, compiler) = toolchain_fixture();
        let root = compiler.parent().unwrap().parent().unwrap();
        let guard = ToolchainGuard {
            observed: Arc::new(probe_toolchain(&compiler, &[]).unwrap()),
        };
        let core = root.join("lib/rustlib/test-host/lib/libcore.rlib");
        let new = root.join("lib/rustlib/test-host/lib/libnew.rmeta");
        assert!(guard.contains_sysroot_file(&core));
        assert!(!guard.contains_sysroot_file(&compiler));
        assert!(!guard.contains_sysroot_file(&root.join("lib/libdriver.so")));
        assert!(!guard.contains_sysroot_file(&new));
        guard.verify_unchanged(&compiler).unwrap();
        std::fs::write(&new, b"added after keying").unwrap();
        assert!(!guard.contains_sysroot_file(&new));
        assert!(guard.verify_unchanged(&compiler).is_err());
        let refreshed = ToolchainGuard {
            observed: Arc::new(probe_toolchain(&compiler, &[]).unwrap()),
        };
        assert!(refreshed.contains_sysroot_file(&new));
        assert!(!guard.contains_sysroot_file(&new));
        std::fs::write(&core, b"changed original binary input").unwrap();
        assert!(refreshed.verify_unchanged(&compiler).is_err());
    }

    #[test]
    fn added_toolchain_libraries_and_target_roots_invalidate_warm_facts() {
        for relative in [
            "lib/libanother.so",
            "lib/rustlib/test-host/lib/libanother.rlib",
            "lib/rustlib/test-host/lib/self-contained/another.o",
            "lib/rustlib/new-target/lib/libcore.rlib",
            "lib/rustlib/future-target/lib/libcore.rlib",
        ] {
            let (_dir, compiler) = toolchain_fixture();
            let root = compiler.parent().unwrap().parent().unwrap();
            let first = probe_toolchain(&compiler, &[]).unwrap();
            let new = root.join(relative);
            std::fs::create_dir_all(new.parent().unwrap()).unwrap();
            std::fs::write(&new, b"new compiler input").unwrap();
            // The old positive-file-only check accepts all of these: no
            // previously hashed file has moved or changed its bytes.
            assert!(
                std::iter::once(&first.inputs.compiler)
                    .chain(&first.inputs.runtime_libraries)
                    .chain(&first.inputs.sysroot_files)
                    .all(|(path, sig)| lstat_regular(path).unwrap() == *sig)
            );
            assert!(
                !first.still_current(),
                "missed new toolchain input {relative}"
            );
            let changed = probe_toolchain(&compiler, &[]).unwrap();
            assert!(changed.still_current());
            assert_ne!(first.facts, changed.facts, "new bytes must key {relative}");
        }
    }

    #[test]
    fn transient_toolchain_membership_invalidates_observation_not_canonical_bytes() {
        let (dir, compiler) = toolchain_fixture();
        let root = compiler.parent().unwrap().parent().unwrap();
        let outside = dir.path().join("transient.rlib");
        std::fs::write(&outside, b"temporary input").unwrap();
        let first = probe_toolchain(&compiler, &[]).unwrap();
        let inside = root.join("lib/rustlib/test-host/lib/libtransient.rlib");
        std::fs::rename(&outside, &inside).unwrap();
        std::fs::rename(&inside, &outside).unwrap();
        assert!(!first.still_current());
        // Directory generations are freshness evidence, NOT action-key
        // fields. Re-observing the same complete bytes retains the same key.
        let refreshed = probe_toolchain(&compiler, &[]).unwrap();
        assert!(refreshed.still_current());
        assert_eq!(first.facts, refreshed.facts);
    }

    #[test]
    fn toolchain_root_links_cannot_reuse_the_same_positive_file_identities() {
        for relative in [
            "",
            "lib",
            "lib/rustlib/test-host/lib",
            "lib/rustlib/test-host/lib/self-contained",
        ] {
            let (dir, compiler) = toolchain_fixture();
            let root = compiler.parent().unwrap().parent().unwrap();
            let first = probe_toolchain(&compiler, &[]).unwrap();
            let selected = if relative.is_empty() {
                root.to_path_buf()
            } else {
                root.join(relative)
            };
            let retained = dir.path().join("retained-directory");
            std::fs::rename(&selected, &retained).unwrap();
            std::os::unix::fs::symlink(&retained, &selected).unwrap();
            assert!(
                std::iter::once(&first.inputs.compiler)
                    .chain(&first.inputs.runtime_libraries)
                    .chain(&first.inputs.sysroot_files)
                    .all(|(path, sig)| lstat_regular(path).unwrap() == *sig)
            );
            assert!(!first.still_current(), "linked directory {relative}");
            assert!(probe_toolchain(&compiler, &[]).is_err());
        }
    }

    #[test]
    fn linked_toolchain_members_refuse_before_running_a_probe() {
        for (relative, target) in [
            ("lib/libalias.so", "../libdriver.so"),
            ("lib/rustlib/test-host/lib/libalias.rlib", "libcore.rlib"),
            ("lib/rustlib/test-host/lib/nested", "self-contained"),
            ("lib/rustlib/linked-target", "test-host"),
            ("lib/rustlib/future-target/lib", "missing"),
        ] {
            let (dir, compiler) = toolchain_fixture();
            let root = compiler.parent().unwrap().parent().unwrap();
            std::os::unix::fs::symlink(target, root.join(relative)).unwrap();
            let log = dir.path().join("probe.log");
            let env = vec![("RABS_TEST_LOG".to_owned(), log.to_str().unwrap().to_owned())];
            assert!(probe_toolchain(&compiler, &env).is_err(), "{relative}");
            assert!(!log.exists(), "an incomplete inventory reached the probe");
        }
    }

    #[test]
    fn special_toolchain_library_members_are_not_silently_omitted() {
        for relative in [
            "lib/libsocket.so",
            "lib/rustlib/test-host/lib/libsocket.rlib",
        ] {
            let (dir, compiler) = toolchain_fixture();
            let root = compiler.parent().unwrap().parent().unwrap();
            let _socket = std::os::unix::net::UnixListener::bind(root.join(relative)).unwrap();
            let log = dir.path().join("probe.log");
            let env = vec![("RABS_TEST_LOG".to_owned(), log.to_str().unwrap().to_owned())];
            assert!(probe_toolchain(&compiler, &env).is_err());
            assert!(!log.exists());
        }
    }

    #[test]
    fn a_probe_cannot_mix_version_output_with_changed_library_inputs() {
        for mutation in ["add", "change"] {
            let (dir, compiler) = toolchain_fixture();
            let log = dir.path().join("probe.log");
            let env = vec![
                ("RABS_TEST_LOG".to_owned(), log.to_str().unwrap().to_owned()),
                ("RABS_TEST_MUTATE".to_owned(), mutation.to_owned()),
            ];
            assert!(probe_toolchain(&compiler, &env).is_err(), "{mutation}");
            assert_eq!(std::fs::read_to_string(&log).unwrap(), "probe\nprobe\n");
            // A subsequent clean observation can accept the new generation.
            assert!(probe_toolchain(&compiler, &[]).unwrap().still_current());
        }
    }

    #[test]
    fn public_toolchain_lookup_never_serves_stale_facts_when_rewarming_is_full() {
        let (_dir, compiler) = toolchain_fixture();
        let root = compiler.parent().unwrap().parent().unwrap();
        let probed = probe_toolchain(&compiler, &[]).unwrap();
        let expected = probed.facts.clone();
        let facts = LiveFacts::new();
        facts
            .toolchains
            .lock()
            .unwrap()
            .insert(compiler.clone(), Slot::Ready(Arc::new(probed)));
        *facts.warming.lock().unwrap() = MAX_WARMING;
        assert_eq!(facts.toolchain(&compiler, &[]).unwrap(), expected);
        std::fs::write(root.join("lib/rustlib/test-host/lib/libnew.rlib"), b"new").unwrap();
        assert_eq!(facts.toolchain(&compiler, &[]), Err(FactsMiss::Pending));
        assert!(!facts.toolchains.lock().unwrap().contains_key(&compiler));
        assert_eq!(*facts.warming.lock().unwrap(), MAX_WARMING);
    }

    #[test]
    fn toolchain_guard_requires_the_matching_ready_observation() {
        let (_dir, compiler) = toolchain_fixture();
        let probed = probe_toolchain(&compiler, &[]).unwrap();
        let expected = probed.facts.clone();
        let facts = LiveFacts::new();
        assert!(matches!(
            facts.toolchain_guard(&compiler, &expected),
            Err(FactsMiss::Pending)
        ));
        facts
            .toolchains
            .lock()
            .unwrap()
            .insert(compiler.clone(), Slot::Ready(Arc::new(probed)));
        let guard = facts.toolchain_guard(&compiler, &expected).unwrap();
        guard.verify_unchanged(&compiler).unwrap();
        let mut wrong_facts = expected;
        wrong_facts.verbose_version.push_str(" changed");
        assert!(matches!(
            facts.toolchain_guard(&compiler, &wrong_facts),
            Err(FactsMiss::Pending)
        ));
        assert!(
            guard
                .verify_unchanged(&compiler.with_file_name("another-rustc"))
                .unwrap_err()
                .contains("different compiler")
        );
    }

    #[test]
    fn retained_toolchain_guard_cannot_adopt_a_refreshed_equal_byte_generation() {
        let (_dir, compiler) = toolchain_fixture();
        let root = compiler.parent().unwrap().parent().unwrap();
        let probed = probe_toolchain(&compiler, &[]).unwrap();
        let expected = probed.facts.clone();
        let facts = LiveFacts::new();
        facts
            .toolchains
            .lock()
            .unwrap()
            .insert(compiler.clone(), Slot::Ready(Arc::new(probed)));
        let original = facts.toolchain_guard(&compiler, &expected).unwrap();
        facts.toolchains.lock().unwrap().clear();
        original.verify_unchanged(&compiler).unwrap();

        let library = root.join("lib/libdriver.so");
        let retained = root.join("lib/retained-runtime");
        std::fs::rename(&library, &retained).unwrap();
        std::fs::write(&library, b"runtime-v1").unwrap();
        let refreshed = probe_toolchain(&compiler, &[]).unwrap();
        assert_eq!(refreshed.facts, expected, "canonical bytes did not change");
        facts
            .toolchains
            .lock()
            .unwrap()
            .insert(compiler.clone(), Slot::Ready(Arc::new(refreshed)));
        facts
            .toolchain_guard(&compiler, &expected)
            .unwrap()
            .verify_unchanged(&compiler)
            .unwrap();
        assert!(original.verify_unchanged(&compiler).is_err());
    }

    #[test]
    fn retained_toolchain_guard_detects_membership_without_consuming_warm_capacity() {
        let (_dir, compiler) = toolchain_fixture();
        let root = compiler.parent().unwrap().parent().unwrap();
        let probed = probe_toolchain(&compiler, &[]).unwrap();
        let expected = probed.facts.clone();
        let facts = LiveFacts::new();
        facts
            .toolchains
            .lock()
            .unwrap()
            .insert(compiler.clone(), Slot::Ready(Arc::new(probed)));
        let guard = facts.toolchain_guard(&compiler, &expected).unwrap();
        *facts.warming.lock().unwrap() = MAX_WARMING;
        std::fs::write(root.join("lib/rustlib/test-host/lib/libnew.rlib"), b"new").unwrap();
        assert!(guard.verify_unchanged(&compiler).is_err());
        assert!(matches!(
            facts.toolchain_guard(&compiler, &expected),
            Err(FactsMiss::Refused(_))
        ));
        assert_eq!(*facts.warming.lock().unwrap(), MAX_WARMING);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_probe_processes_release_the_actual_shared_warm_pool() {
        let (first_dir, first) = toolchain_fixture();
        let (second_dir, second) = toolchain_fixture();
        let (_healthy_dir, healthy) = toolchain_fixture();
        let facts = LiveFacts::new();
        // Hold two real probe processes until both warm slots are in use.
        // Marker files are outside the observed toolchain, not keyed inputs.
        let script = br#"#!/bin/sh
printf started > "$STARTED"
while [ ! -f "$RELEASE" ]; do /bin/sleep 0.01; done
trap 'exit 0' TERM
while :; do printf '%0200d' 0; done
"#;
        let probes = [(&first, first_dir.path()), (&second, second_dir.path())];
        for (compiler, root) in probes {
            std::fs::write(compiler, script).unwrap();
            let env = vec![
                (
                    "STARTED".into(),
                    root.join("started").to_str().unwrap().into(),
                ),
                (
                    "RELEASE".into(),
                    root.join("release").to_str().unwrap().into(),
                ),
            ];
            assert_eq!(facts.toolchain(compiler, &env), Err(FactsMiss::Pending));
        }
        let deadline = Instant::now() + Duration::from_secs(8);
        while probes
            .iter()
            .any(|(_, root)| !root.join("started").exists())
        {
            assert!(Instant::now() < deadline, "probe processes did not start");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(*facts.warming.lock().unwrap(), MAX_WARMING);
        assert_eq!(facts.toolchain(&healthy, &[]), Err(FactsMiss::Pending));
        assert!(!facts.toolchains.lock().unwrap().contains_key(&healthy));

        for (_, root) in probes {
            std::fs::write(root.join("release"), b"continue").unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(8);
        while *facts.warming.lock().unwrap() != 0 {
            assert!(
                Instant::now() < deadline,
                "failed probes stranded warm capacity"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        for (compiler, _) in probes {
            assert!(matches!(
                facts.toolchain(compiler, &[]),
                Err(FactsMiss::Refused(reason)) if reason.contains("capture exceeds")
            ));
            assert!(matches!(
                facts.toolchains.lock().unwrap().get(compiler),
                Some(Slot::Failed { .. })
            ));
        }
        // This is the ordinary public lookup, not an injected Ready slot or
        // a manual capacity reset. Unrelated toolchains can now warm again.
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            match facts.toolchain(&healthy, &[]) {
                Ok(toolchain) => {
                    facts
                        .toolchain_guard(&healthy, &toolchain)
                        .unwrap()
                        .verify_unchanged(&healthy)
                        .unwrap();
                    break;
                }
                Err(FactsMiss::Pending) => {
                    assert!(
                        Instant::now() < deadline,
                        "healthy toolchain could not recover"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("healthy probe refused after capacity recovery: {error}"),
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_reprobe_cannot_resurrect_an_old_toolchain_guard() {
        let (_dir, compiler) = toolchain_fixture();
        let facts = LiveFacts::new();
        let observed = probe_toolchain(&compiler, &[]).unwrap();
        let expected = observed.facts.clone();
        facts
            .toolchains
            .lock()
            .unwrap()
            .insert(compiler.clone(), Slot::Ready(Arc::new(observed)));
        let guard = facts.toolchain_guard(&compiler, &expected).unwrap();
        std::fs::write(
            &compiler,
            b"#!/bin/sh\nwhile :; do printf '%0200d' 0 >&2; done\n",
        )
        .unwrap();
        assert!(guard.verify_unchanged(&compiler).is_err());
        assert_eq!(facts.toolchain(&compiler, &[]), Err(FactsMiss::Pending));
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            match facts.toolchain(&compiler, &[]) {
                Err(FactsMiss::Refused(reason)) => {
                    assert!(reason.contains("capture exceeds"), "{reason}");
                    break;
                }
                Err(FactsMiss::Pending) => {
                    assert!(Instant::now() < deadline, "failed reprobe stayed pending");
                    std::thread::sleep(Duration::from_millis(5));
                }
                Ok(_) => panic!("a partial failed probe became ready toolchain facts"),
            }
        }
        assert!(facts.toolchain_guard(&compiler, &expected).is_err());
        assert!(guard.verify_unchanged(&compiler).is_err());
    }

    #[test]
    fn a_first_toolchain_request_warms_without_blocking() {
        let facts = LiveFacts::new();
        assert_eq!(
            facts.toolchain(Path::new("rustc"), &[]),
            Err(FactsMiss::Refused("compiler path is not absolute".into()))
        );
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("bin/rustc");
        std::fs::create_dir_all(fake.parent().unwrap()).unwrap();
        std::fs::write(&fake, b"not a compiler").unwrap();
        assert_eq!(facts.toolchain(&fake, &[]), Err(FactsMiss::Pending));
        // The warm fails (not executable); the failure is remembered.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match facts.toolchain(&fake, &[]) {
                Err(FactsMiss::Refused(_)) => break,
                Err(FactsMiss::Pending) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                other => panic!("unexpected probe outcome {other:?}"),
            }
        }
    }
}
