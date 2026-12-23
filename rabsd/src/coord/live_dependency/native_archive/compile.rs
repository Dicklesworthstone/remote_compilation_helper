//! Complete, conservative source inventories for the first native compiler lane.
//!
//! A successful depfile is not an absence proof. Every declared search tree is
//! copied, including empty directories; missing roots and exact membership are
//! revalidated before publication and installation. The admitted source syntax
//! cannot manufacture paths, inspect timestamps, or issue assembler file reads.
//! Debug modes additionally bind captured file modification times to remain
//! conservative across the supported captured compiler SDKs.

use super::*;
use rabs_key::native_compile::source::{literal_includes, reject_indirect_tokens};
use rabs_key::native_compile::{
    DOMAIN_NATIVE_COMPILE_TOOLCHAIN, NativeCompileInputMetadata, NativeCompilePlan,
    native_compile_key,
};
use rabs_key::native_header_closure::{HeaderRead, NativeHeaderClosure, enforce_closed_view};
use rabs_protocol::input_evidence::{
    DirectoryEnumeration, NegativeDependency, NegativeDependencySet,
};
use rabs_sandbox::canonical_namespace::Bind;

const MAX_ENTRIES: usize = 4096;
const COMPILE_ROOTS: [(&str, &str); 4] = [
    ("workspace", "/__rabs/workspace"),
    ("cargo-home", "/__rabs/cargo-home"),
    ("native-output", "/__rabs/out/cargo"),
    ("native-headers", "/__rabs/toolchain"),
];

#[derive(Debug)]
struct DirectoryGeneration {
    visible: String,
    physical: PathBuf,
    device: u64,
    inode: u64,
    mode: u32,
    entries: Vec<String>,
}

#[derive(Debug)]
pub(super) struct CompileInventory {
    pub(super) plan: NativeCompilePlan,
    directories: Vec<DirectoryGeneration>,
    missing: Vec<String>,
    metadata: Vec<NativeCompileInputMetadata>,
    pub(super) header_closure: NativeHeaderClosure,
}

impl CompileInventory {
    pub(super) fn directory_paths(&self) -> Vec<String> {
        self.directories
            .iter()
            .map(|entry| entry.visible.clone())
            .collect()
    }

    pub(super) fn verify_private_input(
        &self,
        visible: &Path,
        observed: &std::fs::Metadata,
    ) -> Result<(), String> {
        let visible = visible
            .to_str()
            .ok_or_else(|| error("non-Unicode private compiler input"))?;
        let index = self
            .metadata
            .binary_search_by(|entry| entry.virtual_path.as_str().cmp(visible))
            .map_err(|_| error("private compiler input has no captured metadata"))?;
        let expected = &self.metadata[index];
        if expected.directory || !observed.is_file() || observed.mode() & 0o777 != expected.mode {
            return Err(error(
                "private compiler input mode differs from captured metadata",
            ));
        }
        if self.plan.debug_info
            && (observed.mtime() != expected.modified_seconds
                || observed.mtime_nsec() != i64::from(expected.modified_nanoseconds))
        {
            return Err(error(
                "private compiler input modification time differs from captured metadata",
            ));
        }
        Ok(())
    }

    pub(super) fn verify(
        &self,
        paths: &canonical::CanonicalPaths,
        require_absent: bool,
    ) -> Result<(), String> {
        for directory in &self.directories {
            if paths.physical(Path::new(&directory.visible))? != directory.physical {
                return Err(error("compiler input directory mapping changed"));
            }
            let metadata = std::fs::symlink_metadata(&directory.physical).map_err(error)?;
            if !metadata.is_dir()
                || metadata.dev() != directory.device
                || metadata.ino() != directory.inode
                || metadata.mode() & 0o777 != directory.mode
            {
                return Err(error("compiler input directory generation changed"));
            }
            let mut entries = directory_entries(&directory.physical)?;
            // Only the exact output created by this action is outside its
            // input closure. Any other membership change invalidates it.
            if !require_absent && directory.visible == self.plan.output_dir {
                entries.retain(|name| name != &self.plan.output_name);
            }
            if entries != directory.entries {
                return Err(error("compiler input directory membership changed"));
            }
        }
        for missing in &self.missing {
            absent(&paths.physical(Path::new(missing))?)?;
        }
        Ok(())
    }
}

fn directory_entries(path: &Path) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(path).map_err(error)? {
        let name = entry.map_err(error)?.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| error("non-Unicode compiler input entry"))?;
        if name.is_empty() || name.bytes().any(|byte| byte < 32 || byte == 127) {
            return Err(error("unsupported compiler input entry"));
        }
        names.push(name.to_owned());
        if names.len() > MAX_ENTRIES {
            return Err(error("compiler directory exceeds entry bound"));
        }
    }
    names.sort();
    Ok(names)
}

fn staging_path(
    staging: &Path,
    roots: &mut BTreeMap<String, PathBuf>,
    visible: &str,
) -> Result<PathBuf, String> {
    for (root, prefix) in COMPILE_ROOTS {
        if let Ok(relative) = Path::new(visible).strip_prefix(prefix) {
            let backing = roots
                .entry(root.into())
                .or_insert_with(|| staging.join(root));
            return Ok(backing.join(relative));
        }
    }
    Err(error("compiler input leaves captured namespaces"))
}

fn validate_sources(
    plan: &NativeCompilePlan,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<(), String> {
    // Command-line macros can introduce the same otherwise forbidden tokens.
    // Inspect every argv/env string conservatively, including literal values.
    for value in plan
        .argv
        .iter()
        .chain(plan.env.iter().flat_map(|(name, value)| [name, value]))
    {
        reject_indirect_tokens(value.as_bytes(), false).map_err(error)?;
    }
    let mut args = plan.argv.iter().skip(1);
    while let Some(arg) = args.next() {
        if matches!(arg.as_str(), "-D" | "-U") {
            let value = args
                .next()
                .ok_or_else(|| error("macro operand missing from prepared plan"))?;
            reject_indirect_tokens(value.as_bytes(), true).map_err(error)?;
        } else if arg.starts_with("-D") || arg.starts_with("-U") {
            reject_indirect_tokens(&arg.as_bytes()[2..], true).map_err(error)?;
        }
    }
    // Forced includes and macro-only headers are real translation inputs even
    // when the primary source has no #include. Require the exact cwd-resolved
    // or canonical file; a same-named file found only through -I must not stand
    // in for that witnessed path in this bounded profile.
    for header in &plan.forced_headers {
        if !files.contains_key(header) {
            return Err(error("forced header is not in captured inventory"));
        }
    }
    let mut todo = plan.forced_headers.clone();
    todo.push(plan.source.clone());
    let mut visited = BTreeSet::new();
    while let Some(path) = todo.pop() {
        if !visited.insert(path.clone()) {
            continue;
        }
        let bytes = files
            .get(&path)
            .ok_or_else(|| error("source is not in captured inventory"))?;
        for include in literal_includes(bytes).map_err(error)? {
            let suffix = format!("/{include}");
            // Scan every possible matching header, not only today's winning
            // search result. All roots and complete directory memberships are
            // keyed separately, so newly winning headers force a new key.
            for candidate in files
                .keys()
                .filter(|candidate| candidate.ends_with(&suffix))
            {
                todo.push(candidate.clone());
            }
        }
    }
    Ok(())
}

impl PreparedArchive {
    pub(super) fn prepare_compile(
        plan: NativeCompilePlan,
        paths: Arc<canonical::CanonicalPaths>,
        stopped: &AtomicBool,
        cleanup_failed: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        checkpoint(stopped)?;
        if paths.native_compile_tool(plan.language) != Some(plan.tool.as_str()) {
            return Err(error("compiler differs from the operation-selected tool"));
        }
        // A directory inventory cannot infer paths injected by an automatic
        // driver configuration, nor helper-tool search precedence. This first
        // served profile requires the caller's exact command to disable both.
        // GCC and other driver families retain their original stock execution.
        if !matches!(
            Path::new(&plan.tool)
                .file_name()
                .and_then(|name| name.to_str()),
            Some("clang" | "clang++")
        ) || !plan.argv.iter().any(|arg| arg == "--no-default-config")
            || !plan.argv.iter().any(|arg| arg == "-fintegrated-as")
            || plan.argv.iter().any(|arg| arg == "-fno-integrated-as")
        {
            return Err(error(
                "served native compilation requires Clang with explicit --no-default-config and -fintegrated-as",
            ));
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
            return Err(error("compiler SDK mount differs"));
        }
        let physical_tool = paths.physical(Path::new(&plan.tool))?;
        let tool_meta = std::fs::symlink_metadata(&physical_tool).map_err(error)?;
        if !tool_meta.is_file() || tool_meta.mode() & 0o111 == 0 {
            return Err(error("captured compiler is not an ordinary executable"));
        }
        let physical_output = paths.physical(Path::new(&plan.output))?;
        let physical_directory = paths.physical(Path::new(&plan.output_dir))?;
        if !std::fs::symlink_metadata(&physical_directory)
            .map_err(error)?
            .is_dir()
        {
            return Err(error("object parent is not an existing ordinary directory"));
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
        // The compiler's runtime is retained in this folder too, and that
        // refuses a folder the group can write, as umask 002 would make it.
        let staging = tempfile::Builder::new()
            .prefix("rabs-compile-inputs-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(paths.operation_owner().path())
            .map_err(error)?;
        let mut roots = BTreeMap::new();
        let mut inputs = ActionInputManifest {
            schema_version: INPUT_EVIDENCE_SCHEMA_VERSION,
            ..Default::default()
        };
        let mut negatives = NegativeDependencySet {
            schema_version: INPUT_EVIDENCE_SCHEMA_VERSION,
            entries: Vec::new(),
        };
        negatives.entries.push(NegativeDependency::MissingPath {
            virtual_path: RawBytes::from(plan.output.as_str()),
        });
        let mut inventory = CompileInventory {
            plan: plan.clone(),
            directories: Vec::new(),
            missing: Vec::new(),
            metadata: Vec::new(),
            header_closure: NativeHeaderClosure::capture(&[]).expect("empty closure is canonical"),
        };
        let mut generations = Vec::new();
        let mut input_backings = Vec::new();
        let mut files = BTreeMap::new();
        let mut seen = BTreeSet::new();
        let mut todo = plan.include_roots.clone();
        let mut total = 0_u64;
        while let Some(visible) = todo.pop() {
            checkpoint(stopped)?;
            if !seen.insert(visible.clone()) {
                continue;
            }
            if seen.len() > MAX_ENTRIES {
                return Err(error("compiler inventory exceeds entry bound"));
            }
            let physical = paths.physical(Path::new(&visible))?;
            let metadata = match std::fs::symlink_metadata(&physical) {
                Ok(metadata) => metadata,
                Err(cause)
                    if cause.kind() == std::io::ErrorKind::NotFound
                        && plan.include_roots.contains(&visible) =>
                {
                    inventory.missing.push(visible.clone());
                    negatives.entries.push(NegativeDependency::MissingPath {
                        virtual_path: RawBytes::from(visible.as_str()),
                    });
                    continue;
                }
                Err(cause) => return Err(error(cause)),
            };
            let destination = staging_path(staging.path(), &mut roots, &visible)?;
            if visible == plan.output
                || [".gch", ".pch", ".pcm", ".pchi"]
                    .iter()
                    .any(|suffix| visible.ends_with(suffix))
            {
                return Err(error(
                    "existing output or precompiled header in compiler inventory",
                ));
            }
            inventory.metadata.push(NativeCompileInputMetadata {
                virtual_path: visible.clone(),
                directory: metadata.is_dir(),
                mode: metadata.mode() & 0o777,
                modified_seconds: metadata.mtime(),
                modified_nanoseconds: u32::try_from(metadata.mtime_nsec()).map_err(error)?,
            });
            if metadata.is_dir() {
                let entries = directory_entries(&physical)?;
                std::fs::create_dir_all(&destination).map_err(error)?;
                inputs.directory_enumerations.push(DirectoryEnumeration {
                    virtual_path: RawBytes::from(visible.as_str()),
                    entries: entries
                        .iter()
                        .map(|entry| RawBytes::from(entry.as_str()))
                        .collect(),
                });
                for entry in &entries {
                    todo.push(format!("{visible}/{entry}"));
                }
                inventory.directories.push(DirectoryGeneration {
                    visible,
                    physical,
                    device: metadata.dev(),
                    inode: metadata.ino(),
                    mode: metadata.mode() & 0o777,
                    entries,
                });
            } else if metadata.is_file() && metadata.nlink() == 1 {
                let (signature, bytes) = read_stable(&physical, MAX_INPUT_BYTES).map_err(error)?;
                if signature != FileSig::of(&metadata) {
                    return Err(error("compiler input changed during capture"));
                }
                total = total
                    .checked_add(bytes.len() as u64)
                    .filter(|total| *total <= MAX_INPUT_BYTES)
                    .ok_or_else(|| error("compiler inventory exceeds byte bound"))?;
                std::fs::create_dir_all(
                    destination
                        .parent()
                        .ok_or_else(|| error("input has no parent"))?,
                )
                .map_err(error)?;
                std::fs::write(&destination, &bytes).map_err(error)?;
                std::fs::set_permissions(
                    &destination,
                    std::fs::Permissions::from_mode(metadata.mode() & 0o777),
                )
                .map_err(error)?;
                std::fs::File::open(&destination)
                    .map_err(error)?
                    .set_modified(metadata.modified().map_err(error)?)
                    .map_err(error)?;
                input_backings.push(Bind::new(&destination, &visible));
                inputs.inputs.push(PositiveInput {
                    virtual_path: RawBytes::from(visible.as_str()),
                    object: ObjectId(object_id(&bytes)?),
                    file_type: InputFileType::Regular,
                    executable: metadata.mode() & 0o111 != 0,
                    symlink_resolution: Vec::new(),
                });
                generations.push(InputGeneration {
                    visible: visible.clone(),
                    physical,
                    signature,
                });
                files.insert(visible, bytes);
            } else {
                return Err(error(
                    "compiler input is a symlink, hardlink or special file",
                ));
            }
        }
        validate_sources(&plan, &files)?;
        let header_reads: Vec<HeaderRead> = inputs
            .inputs
            .iter()
            .map(|input| {
                let path = input.virtual_path.as_bytes().to_vec();
                let generated = path.starts_with(b"/__rabs/out/");
                HeaderRead {
                    path,
                    content: input.object.0.clone(),
                    generated,
                }
            })
            .collect();
        let header_closure = NativeHeaderClosure::capture(&header_reads)
            .map_err(|violations| error(format!("noncanonical header closure: {violations:?}")))?;
        enforce_closed_view(&header_closure, &header_reads)
            .map_err(|violations| error(format!("closed-view header violation: {violations:?}")))?;
        inventory.header_closure = header_closure;
        drop(files);
        inventory.verify(&paths, true)?;
        inputs.inputs.sort_by(|left, right| {
            left.virtual_path
                .as_bytes()
                .cmp(right.virtual_path.as_bytes())
        });
        inputs.directory_enumerations.sort_by(|left, right| {
            left.virtual_path
                .as_bytes()
                .cmp(right.virtual_path.as_bytes())
        });
        inventory
            .metadata
            .sort_by(|left, right| left.virtual_path.cmp(&right.virtual_path));
        let mappings = COMPILE_ROOTS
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
            return Err(error("compiler runtime changed during capture"));
        }
        let mut identity = rabs_key::canonical::CanonicalEncoder::new();
        identity
            .bytes(&image.identity().sha256)
            .u64(image.identity().files)
            .u64(image.identity().bytes);
        let toolchain = compute(DOMAIN_NATIVE_COMPILE_TOOLCHAIN, &identity.finish());
        let key = native_compile_key(
            &plan,
            &inputs,
            &negatives,
            &toolchain,
            &runtime,
            &inventory.metadata,
        )
        .map_err(error)?;
        let common_plan = NativeArchivePlan {
            tool: plan.tool,
            argv: plan.argv,
            cwd: plan.cwd,
            env: plan.env,
            output: plan.output,
            output_dir: plan.output_dir,
            output_name: plan.output_name,
            inputs: inputs
                .inputs
                .iter()
                .map(|input| {
                    String::from_utf8(input.virtual_path.as_bytes().to_vec())
                        .expect("validated Unicode path")
                })
                .collect(),
        };
        let prepared = Self {
            plan: common_plan,
            key: NativeArchiveKey {
                descriptor: key.descriptor,
                action_key: key.action_key,
                descriptor_digest: key.descriptor_digest,
            },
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
            compile: Some(inventory),
        };
        prepared.verify(true)?;
        prepared.verify_private_inputs()?;
        checkpoint(stopped)?;
        Ok(prepared)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rabs_key::native_compile::{
        NativeCompileLanguage, NativeCompileRequest, plan_native_compile,
    };
    use rabs_sandbox::toolchain_dataset::{ToolchainLimits, capture_toolchain};

    const TOOL: &str = "/__rabs/toolchain/bin/clang";
    const SOURCE: &str = "/__rabs/workspace/answer.c";
    const OUTPUT: &str = "/__rabs/out/cargo/answer.o";

    struct InventoryFixture {
        owner: Arc<tempfile::TempDir>,
        paths: Arc<canonical::CanonicalPaths>,
    }

    impl InventoryFixture {
        fn new() -> Self {
            let sdk_source = crate::test_util::private_tempdir();
            std::fs::create_dir(sdk_source.path().join("bin")).unwrap();
            // These tests exercise observation, not compiler execution. A tiny
            // ordinary ELF keeps the real runtime-capture boundary in scope;
            // it can never mint a compile result because it emits no object.
            std::fs::copy("/usr/bin/true", sdk_source.path().join("bin/clang")).unwrap();
            Self::with_sdk(sdk_source.path())
        }

        fn with_sdk(sdk_source: &Path) -> Self {
            use std::os::unix::fs::DirBuilderExt as _;

            let owner = Arc::new(crate::test_util::private_tempdir());
            let image = Arc::new(
                capture_toolchain(
                    sdk_source,
                    &owner.path().join("toolchain"),
                    None,
                    &ToolchainLimits::default(),
                    || false,
                )
                .unwrap(),
            );
            let mappings = [
                "/__rabs/workspace",
                "/__rabs/cargo-home",
                "/__rabs/toolchain",
                "/__rabs/out/cargo",
                "/__rabs/home",
            ]
            .iter()
            .enumerate()
            .map(|(index, visible)| {
                let backing = if *visible == "/__rabs/toolchain" {
                    image.root().to_owned()
                } else {
                    let backing = owner.path().join(format!("root-{index}"));
                    std::fs::DirBuilder::new()
                        .mode(0o700)
                        .create(&backing)
                        .unwrap();
                    backing
                };
                (PathBuf::from(visible), backing)
            })
            .collect();
            let paths = canonical::CanonicalPaths::new(Arc::clone(&owner), mappings)
                .unwrap()
                .with_captured_toolchain(Some(image))
                .unwrap()
                .with_native_compile_tool(NativeCompileLanguage::C, TOOL)
                .unwrap()
                .require_closed_dependency_execution()
                .unwrap();
            let fixture = Self { owner, paths };
            std::fs::create_dir(fixture.path("/__rabs/workspace/include")).unwrap();
            fixture.write(
                SOURCE,
                b"#include <value.h>\nint answer(void) { return VALUE; }\n",
            );
            fixture.write("/__rabs/workspace/include/value.h", b"#define VALUE 42\n");
            fixture
        }

        fn path(&self, visible: &str) -> PathBuf {
            self.paths.physical(Path::new(visible)).unwrap()
        }

        fn write(&self, visible: &str, bytes: &[u8]) {
            std::fs::write(self.path(visible), bytes).unwrap();
        }

        fn plan(&self) -> NativeCompilePlan {
            let argv = [
                TOOL,
                "--no-default-config",
                "-fintegrated-as",
                "-nostdinc",
                "-c",
                "answer.c",
                "-I",
                "earlier",
                "-I",
                "include",
                "-o",
                OUTPUT,
            ]
            .map(str::to_owned);
            let env = [
                ("LC_ALL".into(), "C".into()),
                ("SOURCE_DATE_EPOCH".into(), "1700000000".into()),
            ];
            plan_native_compile(NativeCompileRequest {
                argv: &argv,
                cwd: "/__rabs/workspace",
                env: &env,
            })
            .unwrap()
        }

        fn prepared(&self) -> Arc<PreparedArchive> {
            self.prepared_with_flags(&[])
        }

        fn prepared_with_flags(&self, flags: &[&str]) -> Arc<PreparedArchive> {
            let original = self.plan();
            let mut argv = original.argv.clone();
            argv.extend(flags.iter().map(|flag| (*flag).to_owned()));
            let plan = plan_native_compile(NativeCompileRequest {
                argv: &argv,
                cwd: &original.cwd,
                env: &original.env,
            })
            .unwrap();
            self.prepare(plan).unwrap()
        }

        fn prepare(&self, plan: NativeCompilePlan) -> Result<Arc<PreparedArchive>, String> {
            PreparedArchive::prepare_compile(
                plan,
                Arc::clone(&self.paths),
                &AtomicBool::new(false),
                Arc::new(AtomicBool::new(false)),
            )
            .map(Arc::new)
        }

        fn with_forced_headers(&self, headers: &[(&str, &str)]) -> NativeCompilePlan {
            let mut plan = self.plan();
            for (flag, header) in headers {
                plan.argv.extend([(*flag).to_owned(), (*header).to_owned()]);
            }
            plan_native_compile(NativeCompileRequest {
                argv: &plan.argv,
                cwd: &plan.cwd,
                env: &plan.env,
            })
            .unwrap()
        }
    }

    /// An unavailable namespace cannot silently make this a passing stock-only
    /// comparison. This test demands actual capture, qualification and serving.
    #[test]
    #[ignore = "requires RABS_NATIVE_TEST_TOOLCHAIN with real Clang and measured Rlib namespaces"]
    fn native_compile_real_clang_cold_publication_qualification_hit_and_link() {
        use crate::janitor::store::{LiveCas, mount_and_reconcile};
        use rabs_sandbox::dependency_context::{
            DependencyExecutionMode, DependencyIsolationSupport,
        };
        use std::process::{Command, Stdio};

        assert!(
            DependencyIsolationSupport::probe(DependencyExecutionMode::Rlib).is_supported(),
            "closed compiler namespace support is required for a real native cache proof"
        );
        let sdk = std::env::var_os("RABS_NATIVE_TEST_TOOLCHAIN")
            .expect("set RABS_NATIVE_TEST_TOOLCHAIN to an ordinary captured-style Clang SDK");
        let fixture = InventoryFixture::with_sdk(Path::new(&sdk));
        fixture.write(
            SOURCE,
            b"#include <value.h>\n\
                #define API __attribute__((visibility(\"default\")))\n\
                struct __attribute__((packed)) record { char tag; int value; };\n\
                _Static_assert(sizeof(struct record) == 5, \"packed record\");\n\
                API __attribute__((noinline, const)) int answer(void) { return VALUE; }\n",
        );
        let cas: Arc<LiveCas> =
            Arc::new(mount_and_reconcile(&fixture.owner.path().join("cas")).unwrap());
        let coord = Arc::new(CoordLive::with_cas(Arc::clone(&cas)));
        coord
            .acquire_boot_authority("native-compile-fixture")
            .unwrap();
        coord.mark_up();
        let lane = LiveDependencyLane::new(Arc::clone(&coord));
        let request = fixture.prepared();
        let mut stock = None;
        for (index, expected) in [
            CompletionOutcome::Committed,
            CompletionOutcome::Verified,
            CompletionOutcome::Verified,
        ]
        .into_iter()
        .enumerate()
        {
            let attempt = match lane.decide_native_archive(Arc::clone(&request)) {
                NativeDecision::Execute(attempt) => attempt,
                NativeDecision::PassThrough(reason) => {
                    panic!("real compiler admission refused: {reason}")
                }
                _ => panic!("qualification requires independently admitted executions"),
            };
            // Same source spelling and relative include operands in the
            // physical cwd; the daemon independently runs canonical argv.
            let result = Command::new(fixture.path(TOOL))
                .env_clear()
                .envs(request.plan.env.iter().map(|(key, value)| (key, value)))
                .current_dir(fixture.path("/__rabs/workspace"))
                .args([
                    "--no-default-config",
                    "-fintegrated-as",
                    "-nostdinc",
                    "-c",
                    "answer.c",
                    "-I",
                    "earlier",
                    "-I",
                    "include",
                    "-o",
                ])
                .arg(fixture.path(OUTPUT))
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let bytes = std::fs::read(fixture.path(OUTPUT)).unwrap();
            assert!(stock.as_ref().is_none_or(|previous| previous == &bytes));
            stock = Some(bytes);
            let report = CompletionReport {
                exit_code: result.status.code(),
                signal: None,
                stdout: result.stdout,
                stderr: result.stderr,
            };
            let captured = attempt.capture(&report).unwrap();
            std::fs::rename(
                fixture.path(OUTPUT),
                fixture.owner.path().join(format!("original-{index}.o")),
            )
            .unwrap();
            assert_eq!(captured.publish().0, expected);
        }
        let pending = match lane.decide_native_archive(Arc::clone(&request)) {
            NativeDecision::Hit(pending) => pending,
            NativeDecision::PassThrough(reason) => {
                panic!("qualified native compiler hit refused: {reason}")
            }
            _ => panic!("three verified executions must qualify the real compiler action"),
        };
        assert!(!fixture.path(OUTPUT).exists());
        match pending.install() {
            InstallResult::Served {
                transcript,
                installed,
            } => {
                assert!(transcript.is_empty());
                assert_eq!(installed.len(), 1);
            }
            other => panic!("qualified object installation failed: {other:?}"),
        }
        assert_eq!(std::fs::read(fixture.path(OUTPUT)).unwrap(), stock.unwrap());
        let consumer = fixture.owner.path().join("consumer.c");
        let executable = fixture.owner.path().join("consumer");
        std::fs::write(
            &consumer,
            b"int answer(void); int main(void) { return answer() == 42 ? 0 : 1; }\n",
        )
        .unwrap();
        let linked = Command::new("cc")
            .arg(&consumer)
            .arg(fixture.path(OUTPUT))
            .arg("-o")
            .arg(&executable)
            .output()
            .unwrap();
        assert!(
            linked.status.success(),
            "{}",
            String::from_utf8_lossy(&linked.stderr)
        );
        assert!(Command::new(executable).status().unwrap().success());
        std::fs::rename(
            fixture.path(OUTPUT),
            fixture.owner.path().join("installed.o"),
        )
        .unwrap();
        fixture.write("/__rabs/workspace/include/value.h", b"#define VALUE 17\n");
        let changed = fixture.prepared();
        assert_ne!(request.key.action_key, changed.key.action_key);
        assert!(matches!(
            lane.decide_native_archive(changed),
            NativeDecision::Execute(_)
        ));
    }

    #[test]
    fn native_compile_inventory_keys_headers_membership_and_absent_roots() {
        let fixture = InventoryFixture::new();
        let first = fixture.prepared();
        let submission = ActionSubmission::from_snapshot(
            first.key.descriptor.clone(),
            &first.inputs,
            Arc::clone(&first.snapshot),
            &first.mappings,
        )
        .unwrap();
        assert_eq!(submission.key(), first.key.action_key);
        assert!(
            first
                .compile
                .as_ref()
                .unwrap()
                .missing
                .iter()
                .any(|path| path == "/__rabs/workspace/earlier")
        );

        fixture.write("/__rabs/workspace/include/value.h", b"#define VALUE 17\n");
        assert!(
            first.verify(true).is_err(),
            "captured input generations cannot be replaced"
        );
        let header_edit = fixture.prepared();
        assert_ne!(first.key.action_key, header_edit.key.action_key);

        std::fs::create_dir(fixture.path("/__rabs/workspace/earlier")).unwrap();
        assert!(
            header_edit.verify(true).is_err(),
            "a missing search root appeared"
        );
        let empty_root = fixture.prepared();
        assert_ne!(header_edit.key.action_key, empty_root.key.action_key);

        fixture.write("/__rabs/workspace/earlier/value.h", b"#define VALUE 99\n");
        assert!(
            empty_root.verify(true).is_err(),
            "a newly winning header changed the listing"
        );
        assert_ne!(empty_root.key.action_key, fixture.prepared().key.action_key);
    }

    #[test]
    fn native_compile_literal_attributes_capture_exact_headers_and_reject_macro_substitution() {
        let fixture = InventoryFixture::new();
        fixture.write(
            SOURCE,
            b"#include <value.h>\nAPI NOINLINE int answer(void) { return VALUE; }\n",
        );
        let header = "/__rabs/workspace/include/value.h";
        let original = b"#define API __attribute__((visibility(\"default\")))\n\
            #define NOINLINE __attribute__((__noinline__))\n#define VALUE 42\n";
        fixture.write(header, original);
        let first = fixture.prepared();
        assert!(first.inputs.inputs.iter().any(|input| {
            input.virtual_path.as_bytes() == header.as_bytes()
                && input.object == ObjectId(object_id(original).unwrap())
        }));
        fixture.write(
            header,
            b"#define API __attribute__((visibility(\"hidden\")))\n\
                #define NOINLINE __attribute__((__noinline__))\n#define VALUE 42\n",
        );
        assert!(first.verify(true).is_err());
        let hidden = fixture.prepared();
        assert_ne!(first.key.action_key, hidden.key.action_key);

        // A separately retained header must not alter the meaning of a group
        // whose apparent spelling passed in the primary translation unit.
        fixture.write(
            SOURCE,
            b"#include <value.h>\n__attribute__((unused)) int answer(void) { return 42; }\n",
        );
        for source in [
            b"#define unused external_source_symbol(language=\"Swift\")\n".as_slice(),
            b"#define API __attribute__((target(\"arch=native\")))\n",
            b"#define ATTR(unused) __attribute__((unused))\n",
        ] {
            fixture.write(header, source);
            assert!(fixture.prepare(fixture.plan()).is_err());
        }
    }

    #[test]
    fn native_compile_spliced_sources_retain_raw_bytes_and_reachable_header_facts() {
        let fixture = InventoryFixture::new();
        let source = b"#inc\\\nlude <val\\\nue.h>\n\
            const char *message = \"answer\\n\\\"quoted\\\"\";\n\
            int answer(void) { return VALUE; }\n";
        fixture.write(SOURCE, source);
        fixture.write(
            "/__rabs/workspace/include/value.h",
            b"# /* a block-comment newline is directive whitespace\n*/ include \\\n\"nested.h\"\n#define VALUE \\\n    NESTED\n",
        );
        let nested = "/__rabs/workspace/include/nested.h";
        fixture.write(nested, b"#define NESTED 42\n");
        let first = fixture.prepared();
        assert!(first.inputs.inputs.iter().any(|input| {
            input.virtual_path.as_bytes() == nested.as_bytes()
                && input.object == ObjectId(object_id(b"#define NESTED 42\n").unwrap())
        }));

        // Removing a splice can change __LINE__ and diagnostics even when the
        // resulting tokens are identical. Admission must not normalize keys.
        fixture.write(
            SOURCE,
            b"#include <value.h>\n\
                const char *message = \"answer\\n\\\"quoted\\\"\";\n\
                int answer(void) { return VALUE; }\n",
        );
        assert!(first.verify(true).is_err());
        let unspliced = fixture.prepared();
        assert_ne!(first.key.action_key, unspliced.key.action_key);

        fixture.write(nested, b"#define NESTED 17\n");
        assert!(unspliced.verify(true).is_err());
        assert_ne!(unspliced.key.action_key, fixture.prepared().key.action_key);

        // The directive crosses a block-comment newline as well as a splice.
        // A dangerous token in its transitive header still refuses before
        // execution, including in an inactive preprocessor branch.
        for content in [
            b"#if 0\nconst char *stamp = __TI\\\nMESTAMP__;\n#endif\n".as_slice(),
            b"#prag\\\nma GCC dependency \"secret\"\n",
            b"__as\\\nm__(\".incbin secret\");\n",
        ] {
            fixture.write(nested, content);
            assert!(
                PreparedArchive::prepare_compile(
                    fixture.plan(),
                    Arc::clone(&fixture.paths),
                    &AtomicBool::new(false),
                    Arc::new(AtomicBool::new(false)),
                )
                .is_err(),
                "spliced transitive input must retain source admission"
            );
        }
    }

    #[test]
    fn native_compile_forced_headers_capture_generated_and_transitive_inputs() {
        let fixture = InventoryFixture::new();
        let generated = "/__rabs/out/cargo/generated";
        std::fs::create_dir(fixture.path(generated)).unwrap();
        let config = "/__rabs/out/cargo/generated/config.h";
        let detail = "/__rabs/out/cargo/generated/detail.h";
        let macros = "/__rabs/workspace/macros.h";
        fixture.write(SOURCE, b"int answer(void) { return CONFIG + FACTOR; }\n");
        fixture.write(config, b"#include \"detail.h\"\n#define CONFIG DETAIL\n");
        fixture.write(detail, b"#define DETAIL 40\n");
        fixture.write(macros, b"#define FACTOR 2\n");
        let plan = fixture.with_forced_headers(&[("-include", config), ("-imacros", "macros.h")]);
        let first = fixture.prepare(plan.clone()).unwrap();
        assert_eq!(
            first.plan.argv, plan.argv,
            "preserve compiler flag ordering"
        );
        for path in [config, detail, macros] {
            assert!(
                first
                    .inputs
                    .inputs
                    .iter()
                    .any(|input| input.virtual_path.as_bytes() == path.as_bytes()),
                "forced translation input was not captured: {path}"
            );
        }
        assert!(
            first
                .compile
                .as_ref()
                .unwrap()
                .directory_paths()
                .iter()
                .any(|path| path == generated)
        );

        fixture.write(detail, b"#define DETAIL 15\n");
        assert!(first.verify(true).is_err());
        let changed_header = fixture.prepare(plan.clone()).unwrap();
        assert_ne!(first.key.action_key, changed_header.key.action_key);
        fixture.write(macros, b"#define FACTOR 5\n");
        assert!(changed_header.verify(true).is_err());
        assert_ne!(
            changed_header.key.action_key,
            fixture.prepare(plan.clone()).unwrap().key.action_key
        );

        // Only a forced header reaches this file. Its own indirect inputs
        // must be refused just as they are for source-written includes.
        fixture.write(detail, b"#pragma GCC dependency \"outside-capture\"\n");
        assert!(fixture.prepare(plan).is_err());
    }

    #[test]
    fn native_compile_forced_headers_require_exact_files_and_check_macro_only_inputs() {
        for flag in ["-include", "-imacros"] {
            let fixture = InventoryFixture::new();
            fixture.write("/__rabs/workspace/include/config.h", b"#define CONFIG 42\n");
            let plan = fixture.with_forced_headers(&[(flag, "config.h")]);
            let reason = fixture.prepare(plan.clone()).unwrap_err();
            assert!(
                reason.contains("forced header is not in captured inventory"),
                "{reason}"
            );

            fixture.write("/__rabs/workspace/config.h", b"#define CONFIG 17\n");
            let admitted = fixture.prepare(plan.clone()).unwrap();
            fixture.write(
                "/__rabs/workspace/config.h",
                b"#define CONFIG __TIMESTAMP__\n",
            );
            assert!(admitted.verify(true).is_err());
            assert!(
                fixture.prepare(plan).is_err(),
                "macro-only forced inputs require the same source policy"
            );
        }
    }

    #[test]
    fn native_compile_time_independent_inputs_reuse_keys_but_keep_generation_fences() {
        let fixture = InventoryFixture::new();
        let first = fixture.prepared();
        std::fs::File::open(fixture.path(SOURCE))
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1234))
            .unwrap();
        assert!(first.verify(true).is_err());
        let second = fixture.prepared();
        assert_eq!(
            first.key.action_key, second.key.action_key,
            "source time is not observable in the admitted profile"
        );

        // Output is not a hidden input merely because a caller creates it;
        // any unrelated new source member still invalidates the capture.
        fixture.write(OUTPUT, b"object generation owned by this attempt");
        assert!(second.verify(false).is_ok());
        assert!(second.verify(true).is_err());
        fixture.write("/__rabs/workspace/extra.h", b"#define EXTRA 1\n");
        assert!(second.verify(false).is_err());
    }

    #[test]
    fn native_compile_debug_keys_bind_file_times_but_ignore_directory_times() {
        use std::time::{Duration, UNIX_EPOCH};

        let fixture = InventoryFixture::new();
        let source = std::fs::File::open(fixture.path(SOURCE)).unwrap();
        let header =
            std::fs::File::open(fixture.path("/__rabs/workspace/include/value.h")).unwrap();
        source
            .set_modified(UNIX_EPOCH + Duration::new(1234, 1))
            .unwrap();
        header
            .set_modified(UNIX_EPOCH - Duration::new(4, 3))
            .unwrap();
        let first = fixture.prepared_with_flags(&["-g", "-gdwarf-4"]);
        assert!(first.compile.as_ref().unwrap().plan.debug_info);
        assert!(first.verify_private_inputs().is_ok());

        // Even subsecond changes are part of conservative debug metadata.
        // The original generations remain independently fenced.
        source
            .set_modified(UNIX_EPOCH + Duration::new(1234, 2))
            .unwrap();
        assert!(first.verify(true).is_err());
        let source_changed = fixture.prepared_with_flags(&["-g", "-gdwarf-4"]);
        assert_ne!(first.key.action_key, source_changed.key.action_key);

        header
            .set_modified(UNIX_EPOCH - Duration::new(3, 3))
            .unwrap();
        assert!(source_changed.verify(true).is_err());
        let header_changed = fixture.prepared_with_flags(&["-g", "-gdwarf-4"]);
        assert_ne!(source_changed.key.action_key, header_changed.key.action_key);
        assert!(header_changed.verify_private_inputs().is_ok());

        std::fs::File::open(fixture.path("/__rabs/workspace/include"))
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::new(5678, 9))
            .unwrap();
        assert!(header_changed.verify(true).is_ok());
        assert_eq!(
            header_changed.key.action_key,
            fixture
                .prepared_with_flags(&["-g", "-gdwarf-4"])
                .key
                .action_key,
            "directory timestamps do not enter debug metadata"
        );
    }

    #[test]
    fn native_compile_final_g0_keeps_source_and_header_times_neutral() {
        use std::time::{Duration, UNIX_EPOCH};

        let fixture = InventoryFixture::new();
        let flags = ["-gdwarf-5", "-g0"];
        let first = fixture.prepared_with_flags(&flags);
        assert!(!first.compile.as_ref().unwrap().plan.debug_info);
        for visible in [SOURCE, "/__rabs/workspace/include/value.h"] {
            std::fs::File::open(fixture.path(visible))
                .unwrap()
                .set_modified(UNIX_EPOCH + Duration::new(4321, 5))
                .unwrap();
        }
        assert!(first.verify(true).is_err());
        let second = fixture.prepared_with_flags(&flags);
        assert_eq!(first.key.action_key, second.key.action_key);

        // A no-debug private view still checks bytes and modes; a different
        // modification time has no semantic authority in this source profile.
        let backing = second
            .input_backings
            .iter()
            .find(|bind| bind.visible == Path::new(SOURCE))
            .unwrap();
        std::fs::File::open(&backing.backing)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::new(5678, 9))
            .unwrap();
        assert!(second.verify_private_inputs().is_ok());
    }

    #[test]
    fn native_compile_private_debug_file_times_cannot_differ_from_keyed_facts() {
        use std::time::Duration;

        let fixture = InventoryFixture::new();
        for visible in [SOURCE, "/__rabs/workspace/include/value.h"] {
            let prepared = fixture.prepared_with_flags(&["-g0", "-gdwarf-5"]);
            assert!(prepared.compile.as_ref().unwrap().plan.debug_info);
            assert!(prepared.verify_private_inputs().is_ok());
            let backing = prepared
                .input_backings
                .iter()
                .find(|bind| bind.visible == Path::new(visible))
                .unwrap();
            let file = std::fs::File::open(&backing.backing).unwrap();
            let original = file.metadata().unwrap().modified().unwrap();
            file.set_modified(original + Duration::from_nanos(1))
                .unwrap();
            assert!(
                prepared.verify(true).is_ok(),
                "source generation was unchanged"
            );
            let reason = prepared.verify_private_inputs().unwrap_err();
            assert!(reason.contains("modification time"), "{reason}");
        }
    }

    #[test]
    fn native_compile_private_modes_are_verified_beyond_the_executable_bit() {
        let fixture = InventoryFixture::new();
        for flags in [vec![], vec!["-g"]] {
            let prepared = fixture.prepared_with_flags(&flags);
            // Private on every host, whatever the umask is.
            let private = std::fs::metadata(prepared.private_inputs.path()).unwrap();
            assert_eq!(private.mode() & 0o777, 0o700);
            let backing = prepared
                .input_backings
                .iter()
                .find(|bind| bind.visible == Path::new(SOURCE))
                .unwrap();
            let permissions = std::fs::metadata(&backing.backing).unwrap().mode() & 0o777;
            std::fs::set_permissions(
                &backing.backing,
                std::fs::Permissions::from_mode(permissions ^ 0o020),
            )
            .unwrap();
            assert!(
                prepared.verify(true).is_ok(),
                "source generation was unchanged"
            );
            let reason = prepared.verify_private_inputs().unwrap_err();
            assert!(reason.contains("mode differs"), "{reason}");
        }
    }

    #[test]
    fn native_compile_cargo_loader_search_requires_a_retained_empty_witness() {
        let fixture = InventoryFixture::new();
        let loader = "/__rabs/out/cargo/debug";
        std::fs::create_dir(fixture.path(loader)).unwrap();
        let mut plan = fixture.plan();
        plan.env.push((
            "LD_LIBRARY_PATH".into(),
            format!("{loader}:/__rabs/toolchain/lib"),
        ));
        let plan = plan_native_compile(NativeCompileRequest {
            argv: &plan.argv,
            cwd: &plan.cwd,
            env: &plan.env,
        })
        .unwrap();
        let prepared = PreparedArchive::prepare_compile(
            plan.clone(),
            Arc::clone(&fixture.paths),
            &AtomicBool::new(false),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert!(prepared.verify(true).is_ok());
        fixture.write(
            "/__rabs/out/cargo/debug/libunobserved.so",
            b"unexpected loader candidate",
        );
        assert!(
            prepared.verify(true).is_err(),
            "publication and hits must revalidate loader absence"
        );
        assert!(
            PreparedArchive::prepare_compile(
                plan,
                Arc::clone(&fixture.paths),
                &AtomicBool::new(false),
                Arc::new(AtomicBool::new(false)),
            )
            .is_err(),
            "a populated Cargo loader directory must retain exact stock fallback"
        );
    }

    #[test]
    fn native_compile_rejects_reachable_indirect_reads_and_driver_defaults_before_execution() {
        let fixture = InventoryFixture::new();
        for content in [
            b"#pragma GCC dependency \"secret\"\n".as_slice(),
            b"__asm__(\".incbin secret\");\n",
            b"[[gnu::target(\"arch=native\")]] int f();\n",
        ] {
            fixture.write("/__rabs/workspace/include/value.h", content);
            assert!(
                PreparedArchive::prepare_compile(
                    fixture.plan(),
                    Arc::clone(&fixture.paths),
                    &AtomicBool::new(false),
                    Arc::new(AtomicBool::new(false))
                )
                .is_err()
            );
        }
        for disabled in ["--no-default-config", "-fintegrated-as"] {
            let mut plan = fixture.plan();
            plan.argv.retain(|arg| arg != disabled);
            let reason = PreparedArchive::prepare_compile(
                plan,
                Arc::clone(&fixture.paths),
                &AtomicBool::new(false),
                Arc::new(AtomicBool::new(false)),
            )
            .unwrap_err();
            assert!(reason.contains("explicit --no-default-config"), "{reason}");
        }
    }
}
